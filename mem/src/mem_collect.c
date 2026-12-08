#define _GNU_SOURCE
#include "metrics.h"
#include "trace.h"

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stopping;

static const char *const host_text_keys[] = {
	"MemTotal", "MemAvailable", "MemUsedEstimate", "MemFree", "AnonPages",
	"Buffers", "Cached", "Dirty", "Writeback", "Slab", "SReclaimable",
	"PageTables", "SwapTotal", "SwapFree", "SwapUsed", "AnonHugePages",
	"HugePages_Total", "HugePages_Free", "Hugepagesize", NULL,
};

static const char *const vmstat_keys[] = {
	"pgfault", "pgmajfault", "pswpin", "pswpout", "pgscan_kswapd", "pgsteal_kswapd",
	"pgscan_direct", "pgsteal_direct", "pgscan_anon", "pgscan_file",
	"pgsteal_anon", "pgsteal_file", "pgscan_direct_throttle",
	"workingset_refault", "workingset_refault_anon", "workingset_refault_file",
	"allocstall", "pgmigrate_success", "pgmigrate_fail", "oom_kill",
	"compact_stall", "compact_fail", "compact_success", "thp_fault_alloc",
	"thp_fault_fallback", "thp_collapse_alloc", "thp_collapse_alloc_failed",
	"numa_pte_updates", "numa_hint_faults", "numa_hint_faults_local", "numa_pages_migrated",
	NULL,
};

static const char *const node_text_keys[] = {
	"MemTotal", "MemFree", "MemUsed", "FilePages", "AnonPages",
	"Dirty", "Writeback", "Slab", "AnonHugePages", "HugePages_Total", "HugePages_Free", NULL,
};

static const char *const process_keys[] = {
	"Threads", "VmSize", "VmHWM", "VmRSS", "RssAnon", "RssFile", "RssShmem",
	"VmSwap", "VmLck", "HugetlbPages", NULL,
};

static const char *const smaps_keys[] = {
	"Rss", "Pss", "Pss_Anon", "Pss_File", "Pss_Shmem", "Private_Clean", "Private_Dirty", "Swap", "SwapPss", NULL,
};

static const char *const cgroup_stat_keys[] = {
	"anon", "file", "kernel", "slab", "pagetables", "shmem", "file_dirty",
	"file_writeback", "anon_thp", "pgfault", "pgmajfault", "pgscan", "pgsteal", NULL,
};

struct options {
	uint64_t *nodes;
	uint64_t *pids;
	size_t node_count;
	size_t pid_count;
	const char *cgroup;
	double interval;
	uint64_t count;
	bool json;
	bool smaps;
	bool no_bpf;
	bool require_bpf;
};

struct node_sample {
	uint64_t id;
	struct metrics counts;
};

struct sample {
	struct metrics vmstat;
	struct psi host_psi;
	struct node_sample *nodes;
	size_t node_count;
	struct metrics cgroup_events;
	struct metrics cgroup_local;
	struct psi cgroup_psi;
	struct stat cgroup_id;
	bool cgroup_valid;
	struct timespec started;
};

static void *allocate(size_t count, size_t size)
{
	void *memory = calloc(count ? count : 1, size);
	if (!memory) {
		fputs("mem_collect: out of memory\n", stderr);
		exit(EXIT_FAILURE);
	}
	return memory;
}

static bool selected(const uint64_t *ids, size_t count, uint64_t id)
{
	for (size_t i = 0; i < count; i++) {
		if (ids[i] == id)
			return true;
	}
	return false;
}

static void difference(struct metrics *metrics, const char *key, const char *total,
		       const char *free_name)
{
	const struct metric *full = get_metric(metrics, total);
	const struct metric *free = get_metric(metrics, free_name);

	if (full && free && full->value >= free->value)
		put_metric(metrics, key, full->value - free->value, BYTES);
}

static bool known_counter(const char *name)
{
	for (size_t i = 0; vmstat_keys[i]; i++) {
		if (!strcmp(name, vmstat_keys[i]))
			return true;
	}
	/* Older kernels export some reclaim counters by zone. */
	const char *const prefixes[] = { "allocstall_", "pgscan_kswapd_", "pgsteal_kswapd_",
		"pgscan_direct_", "pgsteal_direct_" };
	const char *const zones[] = { "dma", "dma32", "normal", "high", "highmem", "movable", "device" };
	for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
		size_t length = strlen(prefixes[i]);
		if (strncmp(name, prefixes[i], length))
			continue;
		for (size_t j = 0; j < sizeof(zones) / sizeof(zones[0]); j++) {
			if (!strcmp(name + length, zones[j]))
				return true;
		}
	}
	return false;
}

static bool report_host(struct output *out, struct sample *now, const struct sample *before,
			double elapsed)
{
	struct metrics info = read_metrics("/proc/meminfo", MEMINFO, false);
	struct metrics vmstat = read_metrics("/proc/vmstat", COUNTERS, false);

	difference(&info, "MemUsedEstimate", "MemTotal", "MemAvailable");
	difference(&info, "SwapUsed", "SwapTotal", "SwapFree");
	now->host_psi = read_psi("/proc/pressure/memory");
	now->vmstat.available = vmstat.available;
	for (size_t i = 0; i < vmstat.len; i++) {
		const struct metric *metric = &vmstat.items[i];
		if (known_counter(metric->name))
			put_metric(&now->vmstat, metric->name, metric->value, COUNT);
	}

	out_begin(out, "host");
	out_metrics(out, "meminfo", &info, host_text_keys);
	out_metrics(out, "vmstat", &now->vmstat, NULL);
	out_rates(out, &now->vmstat, before ? &before->vmstat : NULL, elapsed);
	out_psi(out, &now->host_psi, before ? &before->host_psi : NULL, elapsed);
	out_end(out);
	bool available = info.available && vmstat.available;
	free_metrics(&info);
	free_metrics(&vmstat);
	return available;
}

static struct metrics online_nodes(void)
{
	struct metrics ids = {0};
	const char *path = "/sys/devices/system/node/online";
	char *list = read_string(path, false);
	char *state;

	if (!list)
		return ids;
	for (char *part = strtok_r(list, ",", &state); part; part = strtok_r(NULL, ",", &state)) {
		char *dash = strchr(part, '-');
		uint64_t first, last;
		if (dash)
			*dash = '\0';
		if (!parse_u64(part, &first))
			goto invalid;
		last = first;
		if (dash && !parse_u64(dash + 1, &last))
			goto invalid;
		if (last < first || last > INT_MAX || (ids.len && first <= ids.items[ids.len - 1].value))
			goto invalid;
		for (uint64_t id = first; id <= last; id++) {
			char name[24];
			snprintf(name, sizeof(name), "N%" PRIu64, id);
			put_metric(&ids, name, id, COUNT);
		}
	}
	ids.available = true;
	free(list);
	return ids;

invalid:
	fprintf(stderr, "%s: invalid node list\n", path);
	free_metrics(&ids);
	free(list);
	return ids;
}

static struct metrics read_distances(const char *path, const struct metrics *online)
{
	struct metrics distances = {0};
	char *line = read_string(path, false);
	char *state;

	if (!line)
		return distances;
	size_t i = 0;
	bool valid = true;
	for (char *word = strtok_r(line, " \t", &state); word; word = strtok_r(NULL, " \t", &state)) {
		uint64_t distance;
		if (i >= online->len || !parse_u64(word, &distance)) {
			valid = false;
			break;
		}
		put_metric(&distances, online->items[i++].name, distance, COUNT);
	}
	distances.available = valid && i == online->len;
	if (!distances.available) {
		fprintf(stderr, "%s: distance columns changed during topology sampling\n", path);
		free_metrics(&distances);
	}
	free(line);
	return distances;
}

static const struct metrics *previous_node(const struct sample *before, uint64_t id)
{
	if (before) {
		for (size_t i = 0; i < before->node_count; i++) {
			if (before->nodes[i].id == id)
				return &before->nodes[i].counts;
		}
	}
	return NULL;
}

static void report_nodes(struct output *out, const struct options *options, struct sample *now,
			 const struct sample *before, double elapsed)
{
	struct metrics online = online_nodes();

	if (!online.available) {
		out_null(out, "nodes");
		return;
	}
	for (size_t i = 0; i < options->node_count; i++) {
		char name[24];
		snprintf(name, sizeof(name), "N%" PRIu64, options->nodes[i]);
		if (!get_metric(&online, name))
			fprintf(stderr, "NUMA %s: node is not online\n", name);
	}
	now->nodes = allocate(online.len, sizeof(*now->nodes));
	out_begin(out, "nodes");
	for (size_t i = 0; i < online.len; i++) {
		const struct metric *node = &online.items[i];
		uint64_t id = node->value;
		if (options->node_count && !selected(options->nodes, options->node_count, id))
			continue;
		struct node_sample *row = &now->nodes[now->node_count++];
		row->id = id;
		char path[128];
		snprintf(path, sizeof(path), "/sys/devices/system/node/node%" PRIu64 "/cpulist", id);
		char *cpus = read_string(path, false);
		snprintf(path, sizeof(path), "/sys/devices/system/node/node%" PRIu64 "/distance", id);
		struct metrics distances = read_distances(path, &online);
		snprintf(path, sizeof(path), "/sys/devices/system/node/node%" PRIu64 "/meminfo", id);
		struct metrics info = read_metrics(path, NODE_MEMINFO, false);
		snprintf(path, sizeof(path), "/sys/devices/system/node/node%" PRIu64 "/numastat", id);
		row->counts = read_metrics(path, COUNTERS, false);
		const struct metrics *prior = previous_node(before, id);

		out_begin(out, node->name);
		out_string(out, "cpus", cpus);
		out_metrics(out, "distance", &distances, NULL);
		out_metrics(out, "meminfo", &info, node_text_keys);
		out_metrics(out, "numastat_pages", &row->counts, NULL);
		out_rates(out, &row->counts, prior, elapsed);
		uint64_t local, other;
		if (counter_delta(&row->counts, prior, "local_node", &local) &&
		    counter_delta(&row->counts, prior, "other_node", &other) && (local || other))
			out_float(out, "other_node_alloc_pct", 100.0 * other / ((double)local + other));
		else
			out_null(out, "other_node_alloc_pct");
		out_end(out);
		free_metrics(&info);
		free_metrics(&distances);
		free(cpus);
	}
	out_end(out);
	free_metrics(&online);
}

static void report_buddy(struct output *out, const struct options *options)
{
	const char *path = "/proc/buddyinfo";
	FILE *input = open_input(path, false);
	char *line = NULL;
	size_t capacity = 0;

	if (!input) {
		out_null(out, "buddy_free_blocks");
		return;
	}
	out_begin(out, "buddy_free_blocks");
	while (getline(&line, &capacity, input) >= 0) {
		uint64_t node;
		char zone[32], key[64];
		int offset = 0;
		if (sscanf(line, "Node %" SCNu64 ", zone %31s%n", &node, zone, &offset) != 2 ||
		    (options->node_count && !selected(options->nodes, options->node_count, node)))
			continue;
		snprintf(key, sizeof(key), "N%" PRIu64 "/%s", node, zone);
		struct metrics blocks = { .available = true };
		char *state;
		unsigned order = 0;
		for (char *word = strtok_r(line + offset, " \t\n", &state); word;
		     word = strtok_r(NULL, " \t\n", &state)) {
			uint64_t count;
			char label[24];
			if (!parse_u64(word, &count))
				break;
			snprintf(label, sizeof(label), "order%u", order++);
			put_metric(&blocks, label, count, COUNT);
		}
		out_metrics(out, key, &blocks, NULL);
		free_metrics(&blocks);
	}
	if (ferror(input))
		fprintf(stderr, "%s: read failed\n", path);
	free(line);
	fclose(input);
	out_end(out);
}

static void report_process(struct output *out, uint64_t pid, bool smaps)
{
	char proc_path[64], path[96], label[32];
	snprintf(proc_path, sizeof(proc_path), "/proc/%" PRIu64, pid);
	snprintf(label, sizeof(label), "%" PRIu64, pid);
	/* A proc directory FD keeps subsequent reads tied to the same process. */
	int fd = open(proc_path, O_DIRECTORY | O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "%s: %s\n", proc_path, strerror(errno));
		out_null(out, label);
		return;
	}
	out_begin(out, label);
	snprintf(path, sizeof(path), "/proc/self/fd/%d/status", fd);
	struct metrics status = read_metrics(path, MEMINFO, false);
	out_metrics(out, "status", &status, process_keys);
	free_metrics(&status);

	FILE *input = open_input(path, false);
	if (input) {
		char *line = NULL;
		size_t capacity = 0;
		while (getline(&line, &capacity, input) >= 0) {
			char *name = strchr(line, ':');
			if (!name)
				continue;
			*name++ = '\0';
			if (strcmp(line, "Name") && strcmp(line, "Cpus_allowed_list") &&
			    strcmp(line, "Mems_allowed_list"))
				continue;
			name += strspn(name, " \t");
			name[strcspn(name, "\n")] = '\0';
			out_string(out, line, name);
		}
		free(line);
		fclose(input);
	}
	snprintf(path, sizeof(path), "/proc/self/fd/%d/numa_maps", fd);
	struct placement placement = read_placement(path);
	out_metrics(out, "numa_mapped_pages", &placement.pages, NULL);
	out_metrics(out, "numa_mapped_bytes", &placement.bytes, NULL);
	if (placement.pages.available)
		out_bool(out, "numa_mapped_bytes_partial", placement.partial);
	free_placement(&placement);
	if (smaps) {
		snprintf(path, sizeof(path), "/proc/self/fd/%d/smaps_rollup", fd);
		struct metrics stats = read_metrics(path, MEMINFO, false);
		out_metrics(out, "smaps_rollup", &stats, smaps_keys);
		free_metrics(&stats);
	}
	out_end(out);
	close(fd);
}

static void cgroup_limits(struct output *out, const char *fd_path)
{
	const char *const properties[] = {
		"memory.current", "memory.peak", "memory.min", "memory.low", "memory.high",
		"memory.max", "memory.swap.current", "memory.swap.max",
	};
	struct metrics limits = { .available = true };
	char path[128];

	for (size_t i = 0; i < sizeof(properties) / sizeof(properties[0]); i++) {
		snprintf(path, sizeof(path), "%s/%s", fd_path, properties[i]);
		char *value = read_string(path, true);
		uint64_t number;
		if (parse_u64(value, &number))
			put_metric(&limits, properties[i], number, BYTES);
		else if (value && !strcmp(value, "max"))
			put_metric(&limits, properties[i], 0, LIMIT);
		free(value);
	}
	out_metrics(out, "limits", &limits, NULL);
	free_metrics(&limits);
}

static void report_cgroup(struct output *out, const char *dir, struct sample *now,
			  const struct sample *before, double elapsed)
{
	char fd_path[64], path[128];
	int fd = open(dir, O_DIRECTORY | O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "%s: %s\n", dir, strerror(errno));
		out_null(out, "cgroup");
		return;
	}
	snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", fd);
	snprintf(path, sizeof(path), "%s/cgroup.controllers", fd_path);
	if (fstat(fd, &now->cgroup_id) || access(path, F_OK)) {
		fprintf(stderr, "%s: cgroup v2 directory required (%s)\n", dir, strerror(errno));
		out_null(out, "cgroup");
		close(fd);
		return;
	}
	now->cgroup_valid = true;
	bool comparable = before && before->cgroup_valid &&
		before->cgroup_id.st_dev == now->cgroup_id.st_dev &&
		before->cgroup_id.st_ino == now->cgroup_id.st_ino;
	out_begin(out, "cgroup");
	out_string(out, "path", dir);
	cgroup_limits(out, fd_path);
	snprintf(path, sizeof(path), "%s/memory.stat", fd_path);
	struct metrics stat = read_metrics(path, COUNTERS, false);
	out_metrics(out, "memory_stat", &stat, cgroup_stat_keys);
	free_metrics(&stat);
	snprintf(path, sizeof(path), "%s/memory.numa_stat", fd_path);
	struct metrics numa = read_metrics(path, CGROUP_NUMA, true);
	out_metrics(out, "numa_bytes", &numa, NULL);
	free_metrics(&numa);
	const char *const cpusets[] = { "cpuset.cpus.effective", "cpuset.mems.effective" };
	for (size_t i = 0; i < sizeof(cpusets) / sizeof(cpusets[0]); i++) {
		snprintf(path, sizeof(path), "%s/%s", fd_path, cpusets[i]);
		char *value = read_string(path, true);
		out_string(out, cpusets[i], value);
		free(value);
	}
	snprintf(path, sizeof(path), "%s/memory.events", fd_path);
	now->cgroup_events = read_metrics(path, COUNTERS, true);
	snprintf(path, sizeof(path), "%s/memory.events.local", fd_path);
	now->cgroup_local = read_metrics(path, COUNTERS, true);
	out_begin(out, "events");
	out_metrics(out, "counters", &now->cgroup_events, NULL);
	out_rates(out, &now->cgroup_events, comparable ? &before->cgroup_events : NULL, elapsed);
	out_end(out);
	out_begin(out, "events_local");
	out_metrics(out, "counters", &now->cgroup_local, NULL);
	out_rates(out, &now->cgroup_local, comparable ? &before->cgroup_local : NULL, elapsed);
	out_end(out);
	snprintf(path, sizeof(path), "%s/memory.pressure", fd_path);
	now->cgroup_psi = read_psi(path);
	out_psi(out, &now->cgroup_psi, comparable ? &before->cgroup_psi : NULL, elapsed);
	out_end(out);
	close(fd);
}

static void free_sample(struct sample *sample)
{
	free_metrics(&sample->vmstat);
	for (size_t i = 0; i < sample->node_count; i++)
		free_metrics(&sample->nodes[i].counts);
	free(sample->nodes);
	free_metrics(&sample->cgroup_events);
	free_metrics(&sample->cgroup_local);
}

static void signal_stop(int signum)
{
	(void)signum;
	stopping = 1;
}

static void usage(FILE *target)
{
	fputs(
		"Usage: mem_collect [options]\n"
		"  -i, --interval SECONDS  sample immediately, then repeat at this interval\n"
		"  -n, --count N           stop after N snapshots (one by default without -i)\n"
		"      --node ID           filter NUMA node and buddy output (repeatable)\n"
		"  -p, --pid PID           include a process snapshot (repeatable)\n"
		"      --smaps             include smaps_rollup for each selected process\n"
		"      --cgroup PATH       include a cgroup v2 directory\n"
		"      --json              output one JSON object per snapshot\n"
		"      --no-bpf            skip eBPF attachment\n"
		"      --require-bpf       fail unless a latency probe pair attaches\n"
		"  -h, --help              show usage\n", target);
}

static bool parse_options(int argc, char **argv, struct options *options)
{
	enum { OPT_NODE = 256, OPT_SMAPS, OPT_CGROUP, OPT_JSON, OPT_NO_BPF, OPT_REQUIRE_BPF };
	static const struct option flags[] = {
		{ "interval", required_argument, NULL, 'i' }, { "count", required_argument, NULL, 'n' },
		{ "pid", required_argument, NULL, 'p' }, { "node", required_argument, NULL, OPT_NODE },
		{ "smaps", no_argument, NULL, OPT_SMAPS }, { "cgroup", required_argument, NULL, OPT_CGROUP },
		{ "json", no_argument, NULL, OPT_JSON }, { "no-bpf", no_argument, NULL, OPT_NO_BPF },
		{ "require-bpf", no_argument, NULL, OPT_REQUIRE_BPF }, { "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 },
	};
	int choice;
	while ((choice = getopt_long(argc, argv, "i:n:p:h", flags, NULL)) != -1) {
		uint64_t id;
		char *end;
		switch (choice) {
		case 'i':
			errno = 0;
			options->interval = strtod(optarg, &end);
			if (errno || *end || !isfinite(options->interval) ||
			    options->interval < 0.001 || options->interval > INT_MAX)
				return false;
			break;
		case 'n':
			if (!parse_u64(optarg, &options->count) || !options->count)
				return false;
			break;
		case 'p':
			if (!parse_u64(optarg, &id) || !id || id > INT_MAX)
				return false;
			if (!selected(options->pids, options->pid_count, id))
				options->pids[options->pid_count++] = id;
			break;
		case OPT_NODE:
			if (!parse_u64(optarg, &id) || id > INT_MAX)
				return false;
			if (!selected(options->nodes, options->node_count, id))
				options->nodes[options->node_count++] = id;
			break;
		case OPT_SMAPS: options->smaps = true; break;
		case OPT_CGROUP: options->cgroup = optarg; break;
		case OPT_JSON: options->json = true; break;
		case OPT_NO_BPF: options->no_bpf = true; break;
		case OPT_REQUIRE_BPF: options->require_bpf = true; break;
		case 'h': usage(stdout); exit(EXIT_SUCCESS);
		default: return false;
		}
	}
	if (optind != argc || (options->smaps && !options->pid_count) ||
	    (options->no_bpf && options->require_bpf) || (!options->interval && options->count > 1))
		return false;
	if (!options->interval)
		options->count = 1;
	return true;
}

static double elapsed_time(struct timespec now, struct timespec before)
{
	return (double)(now.tv_sec - before.tv_sec) +
		(double)(now.tv_nsec - before.tv_nsec) / 1000000000;
}

static void wait_next(struct timespec deadline, double interval)
{
	time_t seconds = (time_t)interval;
	deadline.tv_sec += seconds;
	deadline.tv_nsec += (long)((interval - (double)seconds) * 1000000000);
	if (deadline.tv_nsec >= 1000000000) {
		deadline.tv_sec++;
		deadline.tv_nsec -= 1000000000;
	}
	int error;
	while (!stopping && (error = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &deadline, NULL))) {
		if (error == EINTR)
			continue;
		fprintf(stderr, "timer: %s\n", strerror(error));
		stopping = 1;
	}
}

int main(int argc, char **argv)
{
	struct options options = {
		.nodes = allocate((size_t)argc, sizeof(uint64_t)),
		.pids = allocate((size_t)argc, sizeof(uint64_t)),
	};
	struct tracing *trace = NULL;
	struct sample previous = {0};
	int status = EXIT_FAILURE;
	if (!parse_options(argc, argv, &options)) {
		usage(stderr);
		goto done;
	}

	struct sigaction action = { .sa_handler = signal_stop };
	sigemptyset(&action.sa_mask);
	sigaction(SIGINT, &action, NULL);
	sigaction(SIGTERM, &action, NULL);
	signal(SIGPIPE, SIG_IGN);
	if (!options.no_bpf)
		trace = trace_open();
	if (!trace && !options.no_bpf) {
		fputs("mem_collect: eBPF unavailable; see probe or libbpf diagnostics above\n", stderr);
		if (options.require_bpf)
			goto done;
	}

	status = EXIT_SUCCESS;
	for (uint64_t number = 1; !stopping; number++) {
		struct sample current = {0};
		struct output out = { .json = options.json };
		clock_gettime(CLOCK_MONOTONIC, &current.started);
		const struct sample *before = number > 1 ? &previous : NULL;
		double elapsed = before ? elapsed_time(current.started, before->started) : 0;
		time_t wall = time(NULL);
		struct tm utc;
		char timestamp[32] = "";
		if (gmtime_r(&wall, &utc))
			strftime(timestamp, sizeof(timestamp), "%Y-%m-%dT%H:%M:%SZ", &utc);

		out_begin(&out, NULL);
		out_string(&out, "timestamp_utc", timestamp);
		out_value(&out, "sample", number, COUNT);
		long page_size = sysconf(_SC_PAGESIZE);
		if (page_size > 0)
			out_value(&out, "page_size_bytes", (uint64_t)page_size, BYTES);
		else
			out_null(&out, "page_size_bytes");
		if (before)
			out_float(&out, "elapsed_seconds", elapsed);
		else
			out_null(&out, "elapsed_seconds");
		if (!report_host(&out, &current, before, elapsed))
			status = EXIT_FAILURE;
		report_nodes(&out, &options, &current, before, elapsed);
		report_buddy(&out, &options);
		if (options.pid_count) {
			out_begin(&out, "processes");
			for (size_t i = 0; i < options.pid_count; i++)
				report_process(&out, options.pids[i], options.smaps);
			out_end(&out);
		}
		if (options.cgroup)
			report_cgroup(&out, options.cgroup, &current, before, elapsed);
		trace_report(trace, &out, options.no_bpf ? "disabled" : "unavailable");
		out_end(&out);
		putchar('\n');
		int output_result = fflush(stdout);
		free_sample(&previous);
		previous = current;
		if (output_result == EOF || ferror(stdout)) {
			if (errno != EPIPE)
				status = EXIT_FAILURE;
			break;
		}
		if (number == options.count || status != EXIT_SUCCESS)
			break;
		wait_next(current.started, options.interval);
	}
done:
	free_sample(&previous);
	trace_close(trace);
	free(options.nodes);
	free(options.pids);
	return status;
}
