#ifndef MEM_TRACE_H
#define MEM_TRACE_H

#ifdef __BPF__
typedef __u64 mem_u64;
#else
#include <stdint.h>
typedef uint64_t mem_u64;
#endif

enum trace_kind {
	DIRECT_RECLAIM,
	MEMCG_RECLAIM,
	COMPACTION,
	TRACE_KIND_COUNT
};

#define LATENCY_BUCKETS 64

struct trace_stats {
	mem_u64 total_ns;
	mem_u64 unmatched;
	mem_u64 insert_failed;
	mem_u64 buckets[LATENCY_BUCKETS];
};

#endif
