// SPDX-License-Identifier: GPL-2.0
/* numa_topo.bpf.c — 任务跨 NUMA 节点迁移统计
 *
 * 用户态从 /sys 建 CPU->node 映射填入 cpu_node; BPF 侧比对迁移前后节点。
 * 支持 -p 进程过滤(公共组件 filter.bpf.h)。
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define MAX_CPU 512

#include "common/filter.bpf.h"

/* 用户态填充: cpu -> numa node */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_CPU);
	__type(key, __u32);
	__type(value, __u32);
} cpu_node SEC(".maps");

/* 0=同节点迁移 1=跨节点迁移 2=迁移总次数 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} mig_stat SEC(".maps");

struct mig_key {
	__u32 pid;
	char comm[16];			/* TASK_COMM_LEN=16 */
};

/* 每任务迁移次数 Top */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, struct mig_key);
	__type(value, __u64);
} mig_task SEC(".maps");

SEC("tp/sched/sched_migrate_task")
int sched_migrate(struct trace_event_raw_sched_migrate_task *ctx)
{
	__u32 *src, *dst;
	__u32 orig_cpu = ctx->orig_cpu, dest_cpu = ctx->dest_cpu;
	__u32 key;
	__u64 *c;

	/* -p: 只统计目标进程的迁移 */
	if (!pass_filter((__u32)ctx->pid))
		return 0;
	/* 越界防御: 事件里的 cpu 号可能来自更大机器的格式 */
	if (orig_cpu >= MAX_CPU || dest_cpu >= MAX_CPU)
		return 0;
	src = bpf_map_lookup_elem(&cpu_node, &orig_cpu);
	dst = bpf_map_lookup_elem(&cpu_node, &dest_cpu);
	if (!src || !dst || !*src || !*dst)
		return 0;

	key = 2;
	c = bpf_map_lookup_elem(&mig_stat, &key);
	if (c)
		(*c)++;
	key = (*src == *dst) ? 0 : 1;
	c = bpf_map_lookup_elem(&mig_stat, &key);
	if (c)
		(*c)++;

	/* 每任务迁移计数 */
	{
		struct mig_key mk = {};
		__u64 one = 1, *mc;

		mk.pid = (__u32)ctx->pid;
		mc = bpf_map_lookup_elem(&mig_task, &mk);
		if (mc)
			(*mc)++;
		else
			bpf_map_update_elem(&mig_task, &mk, &one, BPF_NOEXIST);
	}
	return 0;
}
