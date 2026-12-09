/* SPDX-License-Identifier: GPL-2.0
 * BPF 与用户态共享的定义 */
#ifndef NVME_LATENCY_H
#define NVME_LATENCY_H

#define N_STAGES 10
#define MAX_DISK_DETAILS 4096
#define DISK_COMM_LEN 16
#define DISK_HCTX_UNKNOWN ((__u32)-1)
#define MAX_DEVS 64
#define MAX_TRACKED_REQUESTS 65536
#define N_BUCKETS 64 /* log2(ns)，桶 [2^b, 2^(b+1)) */
#define DEPTH_LINEAR_BUCKETS 32 /* 深度 1..32 精确分桶，以上按 log2 */
#define DEPTH_LOG_BASE 5 /* log2(DEPTH_LINEAR_BUCKETS) */
#define N_RW 3 /* 0=read 1=write 2=other */

enum {
	STAGE_V2Q = 0, /* VFS 提交 -> Q（FS 处理耗时） */
	STAGE_Q2I, /* Q -> I */
	STAGE_A2I, /* A(remap) -> I（仅发生 remap 时有效） */
	STAGE_Q2D, /* Q -> 首次 D */
	STAGE_I2D, /* I -> D */
	STAGE_D2S, /* D -> S */
	STAGE_S2C, /* S -> C */
	STAGE_D2C, /* D -> C */
	STAGE_Q2C, /* Q -> C */
	STAGE_V2C, /* V -> C（vfs 起点总延迟） */
};

enum vfs_read_result {
	VFS_READ_WITH_BIO,
	VFS_READ_NO_BIO,
	VFS_READ_OTHER_FILE,
	VFS_READ_DIRECT,
	VFS_READ_NO_DATA,
	VFS_READ_UNPAIRED,
	N_VFS_READ_RESULTS,
};

struct vfs_read_counts {
	__u64 count[N_VFS_READ_RESULTS];
};

struct queue_counts {
	__s64 waiting[N_RW];
	__s64 inflight[N_RW];
};

enum disk_detail_kind {
	DISK_ORIGIN,
	DISK_HWQ,
	DISK_FSYNC,
	DISK_FLUSH,
	DISK_FUA,
};

struct disk_actor {
	__u64 cgroup;
	__u32 pid;
	char comm[DISK_COMM_LEN];
	__u32 _pad;
};

struct disk_detail_key {
	struct disk_actor actor;
	__u64 inode;
	__u32 dev;
	__u32 hwq;
	__u32 kind;
	__u32 rw;
};

struct disk_detail_stat {
	__u64 count;
	__u64 bytes;
	__u64 ns;
	__u64 errors;
	__u64 dispatches;
	__u64 retired;
	__u64 requeues;
	__u64 driver_wait;
	__u64 sched_wait;
	__u64 bucket[N_BUCKETS];
};

struct disk_detail_health {
	__u64 dropped;
	__u64 writeback_starts;
	__u64 writeback_pages;
};

struct hists {
	__u64 count[N_RW][N_STAGES];
	__u64 total_ns[N_RW][N_STAGES];
	__u64 bucket[N_RW][N_STAGES][N_BUCKETS];
	/* 队列并发：D 时采样当前在途请求数 */
	__u64 depth[N_RW][N_BUCKETS];
	__u64 depth_sum[N_RW];
	__u64 depth_max[N_RW];
};

/* 慢请求明细事件（ringbuf）：一次完成的完整阶段耗时 */
struct slow_evt {
	__u64 ts;          /* 完成时刻 bpf_ktime_get_ns */
	__u64 total;       /* 总延迟（V2C，无 V 则 Q2C） */
	__u64 d[N_STAGES]; /* 各阶段耗时 ns，0=该阶段不可用 */
	__u32 dev;         /* dev_t 编码 major<<20|minor */
	__u32 rw;          /* 0=read 1=write 2=other */
	__u64 sector;
	__u32 bytes;
	__u32 _pad;
};

#endif
