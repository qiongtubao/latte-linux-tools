#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "mem_trace.h"

struct trace_key {
	__u64 task;
	__u32 kind;
	__u32 reserved;
};

struct trace_start {
	__u64 ns;
	__u32 depth;
	__u32 reserved;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct trace_key);
	__type(value, struct trace_start);
} starts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, TRACE_KIND_COUNT);
	__type(key, __u32);
	__type(value, struct trace_stats);
} stats SEC(".maps");

static __always_inline int record_start(__u32 kind)
{
	struct trace_key key = { .task = bpf_get_current_pid_tgid(), .kind = kind };
	struct trace_start *active = bpf_map_lookup_elem(&starts, &key);

	if (active) {
		active->depth++;
		return 0;
	}

	struct trace_start start = { .ns = bpf_ktime_get_ns(), .depth = 1 };
	if (bpf_map_update_elem(&starts, &key, &start, BPF_NOEXIST)) {
		struct trace_stats *row = bpf_map_lookup_elem(&stats, &kind);
		if (row)
			__sync_fetch_and_add(&row->insert_failed, 1);
	}
	return 0;
}

static __always_inline __u32 log2_bucket(__u64 elapsed)
{
	__u32 bucket = 0;

	if (elapsed >= (1ULL << 32)) { elapsed >>= 32; bucket += 32; }
	if (elapsed >= (1ULL << 16)) { elapsed >>= 16; bucket += 16; }
	if (elapsed >= (1ULL << 8)) { elapsed >>= 8; bucket += 8; }
	if (elapsed >= (1ULL << 4)) { elapsed >>= 4; bucket += 4; }
	if (elapsed >= (1ULL << 2)) { elapsed >>= 2; bucket += 2; }
	if (elapsed >= (1ULL << 1))
		bucket++;
	return bucket;
}

static __always_inline int record_end(__u32 kind)
{
	struct trace_key key = { .task = bpf_get_current_pid_tgid(), .kind = kind };
	struct trace_start *start = bpf_map_lookup_elem(&starts, &key);
	struct trace_stats *row = bpf_map_lookup_elem(&stats, &kind);

	if (!row)
		return 0;
	if (!start) {
		__sync_fetch_and_add(&row->unmatched, 1);
		return 0;
	}
	if (start->depth > 1) {
		start->depth--;
		return 0;
	}
	__u64 elapsed = bpf_ktime_get_ns() - start->ns;
	__u32 bucket = log2_bucket(elapsed) & (LATENCY_BUCKETS - 1);

	bpf_map_delete_elem(&starts, &key);
	__sync_fetch_and_add(&row->total_ns, elapsed);
	__sync_fetch_and_add(&row->buckets[bucket], 1);
	return 0;
}

#define TRACE_PAIR(event, label, kind) \
	SEC("raw_tp/" #event "_begin") int label##_begin(void *ctx) { return record_start(kind); } \
	SEC("raw_tp/" #event "_end") int label##_end(void *ctx) { return record_end(kind); }

TRACE_PAIR(mm_vmscan_direct_reclaim, direct, DIRECT_RECLAIM)
TRACE_PAIR(mm_vmscan_memcg_reclaim, memcg, MEMCG_RECLAIM)
TRACE_PAIR(mm_compaction, compact, COMPACTION)

SEC("raw_tp/sched_process_exit")
int task_exit(void *ctx)
{
	struct trace_key key = { .task = bpf_get_current_pid_tgid() };

	key.kind = DIRECT_RECLAIM;
	bpf_map_delete_elem(&starts, &key);
	key.kind = MEMCG_RECLAIM;
	bpf_map_delete_elem(&starts, &key);
	key.kind = COMPACTION;
	bpf_map_delete_elem(&starts, &key);
	return 0;
}
char LICENSE[] SEC("license") = "GPL";
