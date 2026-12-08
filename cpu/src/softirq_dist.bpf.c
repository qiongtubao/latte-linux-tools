// SPDX-License-Identifier: GPL-2.0
/* softirq_dist.bpf.c — 软中断每 CPU 每向量 次数+耗时; 硬中断每 CPU 次数+耗时
 *
 * 回答的问题: 内核态(软/硬中断)在哪个核吃 CPU? 耗时多少?
 * 全机事件, 无进程维度, 不接 -p 过滤。
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define NR_SOFTIRQ 16		/* 内核 softirq 向量数上限 */
#define MAX_CPU 512

/* 每向量次数 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, NR_SOFTIRQ);
	__type(key, __u32);
	__type(value, __u64);
} si_cnt SEC(".maps");

/* 每向量累计耗时 ns */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, NR_SOFTIRQ);
	__type(key, __u32);
	__type(value, __u64);
} si_ns SEC(".maps");

/* entry/exit 配对: 每 CPU 每向量开始时刻 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, NR_SOFTIRQ);
	__type(key, __u32);	/* vec */
	__type(value, __u64);
} si_last SEC(".maps");

struct hi_val {
	__u64 cnt;
	__u64 ns;
};

/* 每 CPU 硬中断次数+总耗时 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MAX_CPU);
	__type(key, __u32);
	__type(value, struct hi_val);
} hi_cnt SEC(".maps");

/* entry/exit 配对: 每 irq 开始时刻 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);	/* irq 号 */
	__type(value, __u64);
} hi_last SEC(".maps");

/* 每 irq 累计耗时 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, __u64);
} hi_ns SEC(".maps");

SEC("tp/irq/softirq_entry")
int softirq_entry(struct trace_event_raw_softirq *ctx)
{
	__u64 now = bpf_ktime_get_ns();
	__u32 vec = ctx->vec;
	__u64 *c;

	c = bpf_map_lookup_elem(&si_cnt, &vec);
	if (c)
		(*c)++;
	bpf_map_update_elem(&si_last, &vec, &now, BPF_ANY);
	return 0;
}

SEC("tp/irq/softirq_exit")
int softirq_exit(struct trace_event_raw_softirq *ctx)
{
	__u64 now = bpf_ktime_get_ns();
	__u32 vec = ctx->vec;
	__u64 *last, *ns;

	last = bpf_map_lookup_elem(&si_last, &vec);
	if (last && now > *last) {
		ns = bpf_map_lookup_elem(&si_ns, &vec);
		if (ns)
			*ns += now - *last;
	}
	return 0;
}

SEC("tp/irq/irq_handler_entry")
int irq_entry(struct trace_event_raw_irq_handler_entry *ctx)
{
	struct hi_val *c;
	__u32 cpu = bpf_get_smp_processor_id();
	__u64 now = bpf_ktime_get_ns();
	__u32 irq = (__u32)ctx->irq;

	c = bpf_map_lookup_elem(&hi_cnt, &cpu);
	if (c)
		c->cnt++;
	bpf_map_update_elem(&hi_last, &irq, &now, BPF_ANY);
	return 0;
}

SEC("tp/irq/irq_handler_exit")
int irq_exit(struct trace_event_raw_irq_handler_exit *ctx)
{
	struct hi_val *c;
	__u64 now = bpf_ktime_get_ns();
	__u32 irq = (__u32)ctx->irq;
	__u32 cpu = bpf_get_smp_processor_id();
	__u64 *last, *ns, d;

	last = bpf_map_lookup_elem(&hi_last, &irq);
	if (!last || now < *last)
		return 0;
	d = now - *last;
	c = bpf_map_lookup_elem(&hi_cnt, &cpu);
	if (c)
		c->ns += d;
	ns = bpf_map_lookup_elem(&hi_ns, &irq);
	if (ns)
		*ns += d;
	return 0;
}
