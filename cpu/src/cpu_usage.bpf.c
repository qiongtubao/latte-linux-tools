// SPDX-License-Identifier: GPL-2.0
/* cpu_usage.bpf.c — 每 CPU 忙闲分布 + 每任务 on-CPU 时间
 *
 * 回答的问题: CPU 时间花在哪个核、哪个任务?
 * 支持 -p 进程过滤(公共组件 filter.bpf.h): 只统计目标任务的 on-CPU。
 */
#include "vmlinux.h"
#include "common/compat.bpf.h"

/* 与内核版本无关的容量上限 */
#define MAX_CPU 512
#define MAX_TASKS 16384

#include "common/filter.bpf.h"

char LICENSE[] SEC("license") = "GPL";

/* 每 CPU 累计忙 ns(窗口内) */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MAX_CPU);
	__type(key, __u32);
	__type(value, __u64);
} cpu_busy SEC(".maps");

/* 每 CPU 上次事件时刻: 事件间隔近似该 CPU 的运行时长 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MAX_CPU);
	__type(key, __u32);
	__type(value, __u64);
} cpu_last SEC(".maps");

struct task_val {
	__u64 ns;
	__u64 cnt;
};

struct task_key {
	__u32 pid;
	char comm[16];			/* TASK_COMM_LEN=16 */
};

/* 任务 on-CPU 聚合: (tid,comm) -> (累计 ns, 次数) */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_TASKS);
	__type(key, struct task_key);
	__type(value, struct task_val);
} task_oncpu SEC(".maps");

/* 任务上次切入时刻: 切出时配对算 on-CPU 时长 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_TASKS);
	__type(key, __u32);
	__type(value, __u64);
} task_last SEC(".maps");

SEC("tp/sched/sched_switch")
int sched_switch(struct trace_event_raw_sched_switch *ctx)
{
	__u32 cpu = bpf_get_smp_processor_id();
	__u64 now = bpf_ktime_get_ns();
	__u64 *last, delta;
	__u32 pid = (__u32)ctx->prev_pid;
	__u32 next = (__u32)ctx->next_pid;

	/* CPU 忙闲: 上次事件到现在, 若之前跑的不是 idle(0) 则为忙 */
	last = bpf_map_lookup_elem(&cpu_last, &cpu);
	if (last && *last && now > *last) {
		delta = now - *last;
		if (pid) {
			__u64 *busy = bpf_map_lookup_elem(&cpu_busy, &cpu);

			if (busy)
				*busy += delta;
		}
	}
	bpf_map_update_elem(&cpu_last, &cpu, &now, BPF_ANY);

	/* 任务 on-CPU: 切出时刻减上次切入时刻. -p: prev 命中才统计 */
	if (pid && pass_filter(pid)) {
		__u64 *tlast = bpf_map_lookup_elem(&task_last, &pid);

		if (tlast && now > *tlast) {
			struct task_val v = { now - *tlast, 1 };
			struct task_val *acc;
			struct task_key k = {};

			k.pid = pid;
			/* 旧 verifier 要求直接读取 ctx 时使用原始基址。 */
			bpf_probe_read(k.comm, sizeof(k.comm), ctx->prev_comm);
			acc = bpf_map_lookup_elem(&task_oncpu, &k);
			if (acc) {
				acc->ns += v.ns;
				acc->cnt += 1;
			} else {
				bpf_map_update_elem(&task_oncpu, &k, &v, BPF_NOEXIST);
			}
		}
		bpf_map_delete_elem(&task_last, &pid);
	}

	/* 新任务切入时刻(下次它切出时配对) */
	if (next && pass_filter(next))
		bpf_map_update_elem(&task_last, &next, &now, BPF_ANY);
	return 0;
}
