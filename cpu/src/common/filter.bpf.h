// SPDX-License-Identifier: GPL-2.0
/* filter.bpf.h — BPF 侧公共组件: 线程过滤
 *
 * 各工具 BPF 程序 include 本头文件, 获得统一的线程过滤能力:
 *   - 映射 ftarget_pid: 用户态写入目标 pid(0=不过滤), 并可开关开关
 *   - 映射 ftarget_on:  过滤开关(1=启用), 避免频繁改 pid 值
 * 使用: 在事件入口处调用 pass_filter(ctx_pid) 做早期丢弃。
 * 注意: 本头文件依赖已 include "vmlinux.h" 与 bpf_helpers.h。
 */
#ifndef CPU_TOOLS_FILTER_BPF_H
#define CPU_TOOLS_FILTER_BPF_H

/* 目标 TID，由用户态在挂载前写入。 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} ftarget_pid SEC(".maps");

/* 过滤开关: 1=只统计 ftarget_pid, 0=全部 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} ftarget_on SEC(".maps");

/* 返回 1=放行, 0=丢弃. pid 是 tracepoint 提供的线程 ID。 */
static __always_inline int pass_filter(__u32 pid)
{
	__u32 key = 0;
	__u32 *on, *target;

	/* map 常量 max_entries=1, key 恒 0, lookup 失败只可能是内核态异常 */
	on = bpf_map_lookup_elem(&ftarget_on, &key);
	if (on && *on) {
		target = bpf_map_lookup_elem(&ftarget_pid, &key);
		if (!target || *target != pid)
			return 0;
	}
	return 1;
}

#endif /* CPU_TOOLS_FILTER_BPF_H */
