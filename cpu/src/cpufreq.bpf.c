// SPDX-License-Identifier: GPL-2.0
/* cpufreq.bpf.c — 每 CPU 频率切换次数 + 各频率驻留时间(降频/卡顿排查)
 *
 * 全机硬件事件, 无进程维度, 不接 -p 过滤。
 * vmlinux.h(旧内核 BTF)可能缺 trace_event_raw_cpu_frequency,
 * 按(tracefs)格式自定义 cpu_frequency_ctx: state(kHz), cpu_id —— 两字段
 * 自 2.6.38 起布局未变, 跨版本安全。
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define MAX_CPU 512
#define MAX_FREQ 256

/* power:cpu_frequency 事件布局(与 tracefs format 一致) */
struct cpu_frequency_ctx {
	struct trace_entry ent;
	unsigned int state;	/* kHz */
	unsigned int cpu_id;
};

/* 每 CPU 当前频率 kHz */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_CPU);
	__type(key, __u32);
	__type(value, __u64);
} cur_freq SEC(".maps");

/* 每 CPU 上次频率事件时刻 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MAX_CPU);
	__type(key, __u32);
	__type(value, __u64);
} last_ts SEC(".maps");

/* 每 CPU 频率切换次数 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MAX_CPU);
	__type(key, __u32);
	__type(value, __u64);
} transitions SEC(".maps");

/* 各频率累计驻留 ns */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, MAX_FREQ);
	__type(key, __u32);	/* 频率 kHz */
	__type(value, __u64);
} dwell_ns SEC(".maps");

SEC("tp/power/cpu_frequency")
int cpu_frequency(struct cpu_frequency_ctx *ctx)
{
	__u32 cpu = ctx->cpu_id;
	__u32 khz = ctx->state;
	__u64 now = bpf_ktime_get_ns();
	__u64 *last, *tr, *d, k = khz;

	if (cpu >= MAX_CPU)
		return 0;

	last = bpf_map_lookup_elem(&last_ts, &cpu);
	if (last && now > *last) {
		/* 上一档频率驻留 = now - last, 记到上一档的驻留时间 */
		__u64 *prev_khz = bpf_map_lookup_elem(&cur_freq, &cpu);

		if (prev_khz && *prev_khz) {
			__u32 fk = (__u32)*prev_khz;

			d = bpf_map_lookup_elem(&dwell_ns, &fk);
			if (d)
				*d += now - *last;
			else
				bpf_map_update_elem(&dwell_ns, &fk,
						    &(__u64){ now - *last },
						    BPF_NOEXIST);
		}
		tr = bpf_map_lookup_elem(&transitions, &cpu);
		if (tr)
			(*tr)++;
	}
	bpf_map_update_elem(&last_ts, &cpu, &now, BPF_ANY);
	bpf_map_update_elem(&cur_freq, &cpu, &k, BPF_ANY);
	return 0;
}
