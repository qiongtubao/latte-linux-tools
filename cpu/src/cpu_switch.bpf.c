// SPDX-License-Identifier: GPL-2.0
/* cpu_switch.bpf.c — 调度切换原因分类 + 每 CPU 切换次数 + off-CPU 等待
 *
 * 回答的问题: CPU 在切换, 为什么? 谁在等? 谁抢占了谁?
 * 切换原因按 prev_state 分类:
 *   prev_state == 0 (TASK_RUNNING)      -> 被抢占(时间片用完/更高优先级, 非自愿)
 *   prev_state &  TASK_INTERRUPTIBLE    -> 自愿睡眠(等 IO/锁/条件, 可中断)
 *   prev_state &  TASK_UNINTERRUPTIBLE  -> 不可中断等待(通常 IO)
 *   prev_state &  TASK_STOPPED/TRACED   -> 停止/被跟踪
 *   prev_state &  EXIT_*                -> 退出
 * 支持 -p 进程过滤(公共组件 filter.bpf.h)。
 */
#include "vmlinux.h"
#include "common/compat.bpf.h"

/* 与内核版本无关的手写位值(不依赖 vmlinux.h 的 TASK_* 宏) */
#define MAX_STATE	6
#define MAX_CPU		512
#define MAX_TASKS	16384

#include "common/filter.bpf.h"

char LICENSE[] SEC("license") = "GPL";

/* comm 用 bpf_probe_read 复制，旧 verifier 要求直接读取 ctx 时使用原始基址。 */

/* sched_switch tracepoint 将 TASK_REPORT_MAX (R+) 用作抢占标志。 */
#define SCHED_PREEMPT_FLAG 0x100

/* 每原因切换次数(见文件头分类) */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MAX_STATE);
	__type(key, __u32);
	__type(value, __u64);
} reason SEC(".maps");			/* 每原因次数 */

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MAX_CPU);
	__type(key, __u32);
	__type(value, __u64);
} cpu_switches SEC(".maps");		/* 每 CPU 切换次数 */
/* 每 CPU 切换次数 */

/* off-CPU 配对: pid -> 切出时刻(切入时配对算等待) */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_TASKS);
	__type(key, __u32);		/* pid (tid) */
	__type(value, __u64);		/* 切出时刻 */
} last_out SEC(".maps");

struct offcpu_val {
	__u64 ns;
	__u64 cnt;
};

/* off-CPU 聚合: 任务 -> (累计等待 ns, 次数) */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_TASKS);
	__type(key, __u64);		/* 旧版遗留: 直接以 pid 聚合(未用) */
	__type(value, struct offcpu_val);
} offcpu SEC(".maps");

struct task_key {
	__u32 pid;
	char comm[16];			/* TASK_COMM_LEN=16 */
};
/* off-CPU 聚合(按任务) */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_TASKS);
	__type(key, struct task_key);
	__type(value, struct offcpu_val);
} offcpu_task SEC(".maps");

struct task_stat {
	__u64 voluntary;		/* 自愿睡眠切出 */
	__u64 involuntary;		/* 被抢占切出 */
};
/* 每任务自愿/非自愿切换计数 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_TASKS);
	__type(key, struct task_key);
	__type(value, struct task_stat);
} task_stat SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct task_key);
	__type(value, __u64);
} preemptor SEC(".maps");

SEC("tp/sched/sched_switch")
int sched_switch(struct trace_event_raw_sched_switch *ctx)
{
	__u32 cpu = bpf_get_smp_processor_id();
	__u64 now = bpf_ktime_get_ns();
	__u32 pid = (__u32)ctx->prev_pid;
	__u64 *c;
	__u32 st;

	/* 每 CPU 切换次数 */
	c = bpf_map_lookup_elem(&cpu_switches, &cpu);
	if (c)
		(*c)++;

	/* 记录切出时刻, 供下次切入时算 off-CPU */
	if (pid && pass_filter(pid) && !(ctx->prev_state & (0x10 | 0x20)))
		bpf_map_update_elem(&last_out, &pid, &now, BPF_ANY);

	/* 切换原因分类 + 每任务自愿/非自愿计数 */
	if (ctx->prev_state & SCHED_PREEMPT_FLAG)
		st = 0;					/* 被抢占(非自愿) */
	else if (ctx->prev_state & 0x2)		/* TASK_UNINTERRUPTIBLE */
		st = 2;
	else if (ctx->prev_state & 0x1)		/* TASK_INTERRUPTIBLE */
		st = 1;
	else if (ctx->prev_state & (0x4 | 0x8))	/* STOPPED | TRACED */
		st = 3;
	else if (ctx->prev_state & (0x10 | 0x20))
		st = 4;				/* EXIT_DEAD / EXIT_ZOMBIE */
	else
		st = 5;				/* R、parked 或 idle 等 */
	c = bpf_map_lookup_elem(&reason, &st);
	if (c)
		(*c)++;
	if (pid && pass_filter(pid)) {
		struct task_key tk = {};
		struct task_stat *ts;

		tk.pid = pid;
		bpf_probe_read(tk.comm, sizeof(tk.comm), ctx->prev_comm);
		ts = bpf_map_lookup_elem(&task_stat, &tk);
		if (ts) {
			if (st == 0 || ctx->prev_state == 0)
				ts->involuntary++;
			else
				ts->voluntary++;
		} else {
			struct task_stat v = {};

			if (st == 0 || ctx->prev_state == 0)
				v.involuntary = 1;
			else
				v.voluntary = 1;
			bpf_map_update_elem(&task_stat, &tk, &v, BPF_NOEXIST);
		}
		/* 被抢占时记录抢占者(next 任务) */
		if (st == 0 && ctx->next_pid) {
			struct task_key pk = {};
			__u64 *pc, one = 1;

			pk.pid = (__u32)ctx->next_pid;
			bpf_probe_read(pk.comm, sizeof(pk.comm), ctx->next_comm);
			pc = bpf_map_lookup_elem(&preemptor, &pk);
			if (pc)
				(*pc)++;
			else
				bpf_map_update_elem(&preemptor, &pk, &one, BPF_NOEXIST);
		}
	}
	/* 新任务切入: 若它之前被切出, 统计其等待时长(off-CPU 配对) */
	{
		__u32 npid = (__u32)ctx->next_pid;
		__u64 *ts;
		struct offcpu_val v = {};

		if (!npid || !pass_filter(npid))
			return 0;
		ts = bpf_map_lookup_elem(&last_out, &npid);
		if (!ts)
			return 0;
		/* 等待上限 60s: 超长视为伪配对(如 tid 复用), 丢弃 */
		if (now > *ts && now - *ts < (60ULL * 1000 * 1000 * 1000)) {
			struct task_key k = {};
			struct offcpu_val *acc;

			k.pid = npid;
			bpf_probe_read(k.comm, sizeof(k.comm), ctx->next_comm);
			v.ns = now - *ts;
			v.cnt = 1;
			acc = bpf_map_lookup_elem(&offcpu_task, &k);
			if (acc) {
				acc->ns += v.ns;
				acc->cnt += 1;
			} else {
				bpf_map_update_elem(&offcpu_task, &k, &v, BPF_NOEXIST);
			}
		}
		bpf_map_delete_elem(&last_out, &npid);
	}
	return 0;
}
