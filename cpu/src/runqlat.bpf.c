// SPDX-License-Identifier: GPL-2.0
/* runqlat.bpf.c — 调度延迟(唤醒 -> 真正上 CPU 的排队时间) log2 微秒直方图
 *
 * CPU 饱和时 runqlat 抬高, 是"CPU 不够用"的最直接证据。
 * 支持 -p 进程过滤(公共组件 filter.bpf.h): 只统计目标任务。
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define MAX_CPU 512
#define BUCKETS 64	/* 2^63 us 覆盖 */

#include "common/filter.bpf.h"

/* pid -> 唤醒时刻(切入上 CPU 时配对) */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);		/* pid */
	__type(value, __u64);		/* 唤醒时刻 */
} wake_ts SEC(".maps");

/* 全局 log2(us) 直方图 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, BUCKETS);
	__type(key, __u32);
	__type(value, __u64);
} runqlat SEC(".maps");

/* 每 CPU 排队事件数 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MAX_CPU);
	__type(key, __u32);
	__type(value, __u64);
} rq_events SEC(".maps");

/* 每 CPU 窗口内最大排队 us */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MAX_CPU);
	__type(key, __u32);
	__type(value, __u64);
} rq_max_us SEC(".maps");

/* 唤醒入口: 记录时刻. is_new 仅区分 sched_wakeup_new, 逻辑一致 */
static __always_inline int on_wakeup(__u32 pid, int target_cpu, int is_new)
{
	__u64 now = bpf_ktime_get_ns();

	(void)target_cpu;
	(void)is_new;
	if (!pid || !pass_filter(pid))
		return 0;
	bpf_map_update_elem(&wake_ts, &pid, &now, BPF_ANY);
	return 0;
}

/* 新内核(>=5.?)与旧内核的唤醒 tracepoint 结构差异由 vmlinux.h 统一:
 * 两者字段布局一致(pid/target_cpu 在前), 模板结构可互换 */
SEC("tp/sched/sched_wakeup")
int sched_wakeup(struct trace_event_raw_sched_wakeup_template *ctx)
{
	return on_wakeup((__u32)ctx->pid, ctx->target_cpu, 0);
}

SEC("tp/sched/sched_wakeup_new")
int sched_wakeup_new(struct trace_event_raw_sched_wakeup_template *ctx)
{
	return on_wakeup((__u32)ctx->pid, ctx->target_cpu, 1);
}

SEC("tp/sched/sched_switch")
int sched_switch(struct trace_event_raw_sched_switch *ctx)
{
	__u32 npid = (__u32)ctx->next_pid;
	__u32 cpu = bpf_get_smp_processor_id();
	__u64 *ts;

	if (!npid)
		return 0;
	ts = bpf_map_lookup_elem(&wake_ts, &npid);
	if (!ts)
		return 0;

	{
		__u64 now = bpf_ktime_get_ns();
		__u64 delta = now > *ts ? now - *ts : 0;
		__u32 slot = 0;
		__u64 us = delta / 1000;
		__u64 *h, *ev, *mx;
		__u64 v = us;

		/* log2 桶: 有界循环(clang BPF 后端不支持 __builtin_clzll) */
		for (int i = 0; i < 64 && v > 1; i++) {
			v >>= 1;
			slot++;
		}
		h = bpf_map_lookup_elem(&runqlat, &slot);
		if (h)
			*h += 1;
		ev = bpf_map_lookup_elem(&rq_events, &cpu);
		if (ev)
			*ev += 1;

		mx = bpf_map_lookup_elem(&rq_max_us, &cpu);
		if (mx && us > *mx)
			*mx = us;
	}
	bpf_map_delete_elem(&wake_ts, &npid);
	return 0;
}
