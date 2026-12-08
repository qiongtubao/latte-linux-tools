#include "metrics.h"
#include "mem_trace.h"
#include "mem_trace.skel.h"
#include "trace.h"

#include <bpf/bpf.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>

static const struct {
	const char *label;
	const char *event_prefix;
} trace_info[TRACE_KIND_COUNT] = {
	[DIRECT_RECLAIM] = { "direct_reclaim", "mm_vmscan_direct_reclaim" },
	[MEMCG_RECLAIM] = { "memcg_reclaim", "mm_vmscan_memcg_reclaim" },
	[COMPACTION] = { "compaction", "mm_compaction" },
};

struct tracing {
	struct mem_trace *skeleton;
	struct trace_stats *per_cpu;
	int cpu_count;
	struct trace_stats previous[TRACE_KIND_COUNT];
	bool baseline[TRACE_KIND_COUNT];
	bool attached[TRACE_KIND_COUNT];
};

static struct bpf_link *attach(struct bpf_program *program, const char *name)
{
	errno = 0;
	struct bpf_link *link = bpf_program__attach_raw_tracepoint(program, name);
	long error = libbpf_get_error(link);

	if (!link || error) {
		int code = error < 0 ? (int)-error : (errno ? errno : EIO);
		fprintf(stderr, "eBPF %s: %s\n", name, strerror(code));
		return NULL;
	}
	return link;
}

static bool attach_pair(unsigned kind, struct bpf_program *begin, struct bpf_program *end,
			struct bpf_link **begin_link, struct bpf_link **end_link)
{
	char name[96];

	snprintf(name, sizeof(name), "%s_end", trace_info[kind].event_prefix);
	*end_link = attach(end, name);
	if (!*end_link)
		return false;
	snprintf(name, sizeof(name), "%s_begin", trace_info[kind].event_prefix);
	*begin_link = attach(begin, name);
	if (!*begin_link) {
		bpf_link__destroy(*end_link);
		*end_link = NULL;
		return false;
	}
	return true;
}

struct tracing *trace_open(void)
{
	struct rlimit limit = { RLIM_INFINITY, RLIM_INFINITY };
	/* Older kernels account BPF maps against RLIMIT_MEMLOCK. */
	if (setrlimit(RLIMIT_MEMLOCK, &limit) != 0 && getrlimit(RLIMIT_MEMLOCK, &limit) == 0) {
		limit.rlim_cur = limit.rlim_max;
		(void)setrlimit(RLIMIT_MEMLOCK, &limit);
	}

	struct tracing *trace = calloc(1, sizeof(*trace));
	if (!trace)
		return NULL;
	trace->skeleton = mem_trace__open_and_load();
	if (!trace->skeleton)
		goto failed;

	struct mem_trace *skel = trace->skeleton;
	skel->links.task_exit = attach(skel->progs.task_exit, "sched_process_exit");
	if (!skel->links.task_exit)
		goto failed;
	trace->attached[DIRECT_RECLAIM] = attach_pair(DIRECT_RECLAIM, skel->progs.direct_begin,
		skel->progs.direct_end, &skel->links.direct_begin, &skel->links.direct_end);
	trace->attached[MEMCG_RECLAIM] = attach_pair(MEMCG_RECLAIM, skel->progs.memcg_begin,
		skel->progs.memcg_end, &skel->links.memcg_begin, &skel->links.memcg_end);
	trace->attached[COMPACTION] = attach_pair(COMPACTION, skel->progs.compact_begin,
		skel->progs.compact_end, &skel->links.compact_begin, &skel->links.compact_end);
	if (!trace->attached[DIRECT_RECLAIM] && !trace->attached[MEMCG_RECLAIM] &&
	    !trace->attached[COMPACTION])
		goto failed;

	trace->cpu_count = libbpf_num_possible_cpus();
	if (trace->cpu_count <= 0) {
		fprintf(stderr, "eBPF: cannot determine possible CPU count\n");
		goto failed;
	}
	trace->per_cpu = calloc((size_t)trace->cpu_count, sizeof(*trace->per_cpu));
	if (!trace->per_cpu)
		goto failed;
	return trace;

failed:
	trace_close(trace);
	return NULL;
}

void trace_close(struct tracing *trace)
{
	if (!trace)
		return;
	mem_trace__destroy(trace->skeleton);
	free(trace->per_cpu);
	free(trace);
}

static bool read_stats(struct tracing *trace, unsigned kind, struct trace_stats *sum)
{
	int fd = bpf_map__fd(trace->skeleton->maps.stats);

	if (bpf_map_lookup_elem(fd, &kind, trace->per_cpu)) {
		fprintf(stderr, "eBPF %s counters: %s\n", trace_info[kind].label, strerror(errno));
		return false;
	}
	for (int cpu = 0; cpu < trace->cpu_count; cpu++) {
		const struct trace_stats *row = &trace->per_cpu[cpu];
		sum->total_ns += row->total_ns;
		sum->unmatched += row->unmatched;
		sum->insert_failed += row->insert_failed;
		for (unsigned bucket = 0; bucket < LATENCY_BUCKETS; bucket++)
			sum->buckets[bucket] += row->buckets[bucket];
	}
	return true;
}

static uint64_t percentile(const uint64_t buckets[LATENCY_BUCKETS], uint64_t count,
			   unsigned pct)
{
	uint64_t threshold = (count / 100) * pct + ((count % 100) * pct + 99) / 100;
	uint64_t running = 0;

	for (unsigned i = 0; i < LATENCY_BUCKETS; i++) {
		running += buckets[i];
		if (running >= threshold)
			return UINT64_C(1) << i;
	}
	return 0;
}

void trace_report(struct tracing *trace, struct output *out, const char *inactive_reason)
{
	out_begin(out, "ebpf");
	if (!trace) {
		out_string(out, "status", inactive_reason);
		out_end(out);
		return;
	}
	out_string(out, "status", "active");
	for (unsigned kind = 0; kind < TRACE_KIND_COUNT; kind++) {
		const char *label = trace_info[kind].label;
		if (!trace->attached[kind]) {
			out_null(out, label);
			continue;
		}
		struct trace_stats now = {0};
		if (!read_stats(trace, kind, &now)) {
			trace->baseline[kind] = false;
			out_null(out, label);
			continue;
		}
		out_begin(out, label);
		if (!trace->baseline[kind]) {
			out_null(out, "interval_count");
		} else {
			const struct trace_stats *before = &trace->previous[kind];
			uint64_t buckets[LATENCY_BUCKETS], count = 0;
			for (unsigned i = 0; i < LATENCY_BUCKETS; i++) {
				buckets[i] = now.buckets[i] - before->buckets[i];
				count += buckets[i];
			}
			out_value(out, "interval_count", count, COUNT);
			out_value(out, "unmatched_end", now.unmatched - before->unmatched, COUNT);
			out_value(out, "start_update_failed", now.insert_failed - before->insert_failed, COUNT);
			if (count) {
				out_float(out, "mean_us", (double)(now.total_ns - before->total_ns)
					  / ((double)count * 1000));
				out_float(out, "p50_lower_us", (double)percentile(buckets, count, 50) / 1000);
				out_float(out, "p99_lower_us", (double)percentile(buckets, count, 99) / 1000);
			}
		}
		trace->baseline[kind] = true;
		trace->previous[kind] = now;
		out_end(out);
	}
	out_end(out);
}
