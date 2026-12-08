// SPDX-License-Identifier: GPL-2.0
/* cpu_switch.c — 用户态: 周期打印切换原因分布 / 每 CPU 切换次数 / off-CPU Top N
 * 用法: sudo ./cpu_switch [-i 秒] [-n 条数] [-p pid]
 */
#include <bpf/bpf.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "common/common.h"
#include "cpu_switch.skel.h"

#define MAX_STATE 8
#define MAX_TOP 16

static const char *reason_names[MAX_STATE] = {
	"被抢占(非自愿)", "自愿睡眠(等事件)", "不可中断等待(IO)", "停止/被跟踪",
	"退出", "保留", "保留", "保留",
};

/* 与 BPF 侧结构对应, 字段布局必须一致 */
struct offcpu_val { uint64_t ns; uint64_t cnt; };
struct task_stat { uint64_t voluntary; uint64_t involuntary; };
struct task_key { uint32_t pid; char comm[16]; };

/* off-CPU Top-N 聚合回调: hash_for_each 逐键调用 */
struct offcpu_top { struct { struct task_key k; struct offcpu_val v; } e[MAX_TOP]; unsigned n; };

static void offcpu_cb(const void *key, size_t key_sz, const void *val, size_t val_sz, void *ctx)
{
	struct offcpu_top *t = ctx;
	const struct task_key *k = key;
	const struct offcpu_val *v = val;
	unsigned i;

	(void)key_sz; (void)val_sz;
	for (i = 0; i < t->n; i++)
		if (v->ns > t->e[i].v.ns)
			break;
	if (i == t->n)
		return;
	memmove(&t->e[i + 1], &t->e[i], (t->n - i - 1) * sizeof(t->e[0]));
	t->e[i].k = *k;
	t->e[i].v = *v;
}

/* 每任务自愿/非自愿切换 Top5 聚合回调 */
struct ts_top { struct { struct task_key k; uint64_t tot, v, iv; } e[5]; unsigned n; };

static void task_stat_cb(const void *key, size_t key_sz, const void *val, size_t val_sz, void *ctx)
{
	struct ts_top *t = ctx;
	const struct task_key *k = key;
	const struct task_stat *st = val;
	uint64_t tot = st->voluntary + st->involuntary;
	unsigned i;

	(void)key_sz; (void)val_sz;
	for (i = 0; i < t->n; i++)
		if (tot > t->e[i].tot)
			break;
	if (i == t->n)
		return;
	memmove(&t->e[i + 1], &t->e[i], (t->n - i - 1) * sizeof(t->e[0]));
	t->e[i].k = *k;
	t->e[i].tot = tot;
	t->e[i].v = st->voluntary;
	t->e[i].iv = st->involuntary;
}

/* Top 抢占者 Top5 聚合回调 */
struct pk_top { struct { struct task_key k; uint64_t n; } e[5]; unsigned n; };

static void preemptor_cb(const void *key, size_t key_sz, const void *val, size_t val_sz, void *ctx)
{
	struct pk_top *t = ctx;
	const struct task_key *k = key;
	uint64_t n = *(const uint64_t *)val;
	unsigned i;

	(void)key_sz; (void)val_sz;
	for (i = 0; i < t->n; i++)
		if (n > t->e[i].n)
			break;
	if (i == t->n)
		return;
	memmove(&t->e[i + 1], &t->e[i], (t->n - i - 1) * sizeof(t->e[0]));
	t->e[i].k = *k;
	t->e[i].n = n;
}

int main(int argc, char **argv)
{
	struct tool_opts o;
	struct cpu_switch_bpf *skel;
	struct pcpu_reader *r_reason = NULL, *r_sw = NULL;
	unsigned ncpu = compat_possible_cpus();
	int interval;

	/* -p 过滤 off-CPU/任务统计/抢占者; 全机口径(原因分布/每CPU速率)照常 */
	if (!tool_parse_opts(argc, argv, &o, "[cpu_switch: 切换原因/off-CPU/抢占者]"))
		return 1;
	interval = o.interval;

	skel = cpu_switch_bpf__open();
	if (!skel) { fprintf(stderr, "open 失败: %s\n", strerror(errno)); return 1; }
	/* -p: 打开过滤开关并写入目标 pid */
	bpf_map_update_elem(bpf_map__fd(skel->maps.ftarget_pid), &(uint32_t){0},
			    &o.pid, 0);
	{
		uint32_t on = o.filter_pid;
		bpf_map_update_elem(bpf_map__fd(skel->maps.ftarget_on), &(uint32_t){0},
				    &on, 0);
	}
	if (cpu_switch_bpf__load(skel)) { fprintf(stderr, "load 失败(需 root/BPF 权限): %s\n", strerror(errno)); return 1; }
	if (cpu_switch_bpf__attach(skel)) { fprintf(stderr, "attach 失败: %s\n", strerror(errno)); return 1; }

	r_reason = pcpu_reader_new(bpf_map__fd(skel->maps.reason), ncpu);
	r_sw = pcpu_reader_new(bpf_map__fd(skel->maps.cpu_switches), ncpu);
	if (!r_reason || !r_sw)
		goto out;

	install_signal_handlers();
	printf("每 %d 秒打印一次, Ctrl-C 退出 (%u CPU)%s\n", interval, ncpu,
	       o.filter_pid ? ", 过滤进程" : "");

	while (!g_exiting) {
		char ts[32];
		uint64_t reason[MAX_STATE] = {}, sw_total = 0;
		struct offcpu_top ot = { .n = o.top_n };
		struct ts_top tt = { .n = 5 };
		struct pk_top pk = { .n = 5 };

		sleep(interval);
		if (g_exiting)
			break;

		/* 读并清零 percpu 计数 */
		for (uint32_t k = 0; k < MAX_STATE; k++)
			pcpu_read_u64(r_reason, k, &reason[k]);
		for (uint32_t k = 0; k < ncpu && k < 512; k++) {
			uint64_t v;
			if (pcpu_read_u64(r_sw, k, &v))
				sw_total += v;
		}

		/* off-CPU Top: 遍历(读后清零) */
		hash_for_each(bpf_map__fd(skel->maps.offcpu_task),
			      sizeof(struct task_key), sizeof(struct offcpu_val),
			      offcpu_cb, &ot, 1);
		/* 每任务自愿/非自愿 + 抢占者: 遍历(读后清零) */
		hash_for_each(bpf_map__fd(skel->maps.task_stat),
			      sizeof(struct task_key), sizeof(struct task_stat),
			      task_stat_cb, &tt, 1);
		hash_for_each(bpf_map__fd(skel->maps.preemptor),
			      sizeof(struct task_key), sizeof(uint64_t),
			      preemptor_cb, &pk, 1);

		now_str(ts, sizeof(ts));
		printf("\n[%s] 切换总数 %.1f/s (全机)\n", ts,
		       (double)sw_total / interval);
		for (int k = 0; k < 5; k++) {
			uint64_t sum = reason[0] + reason[1] + reason[2] + reason[3] + reason[4];
			if (!reason[k] && k > 3)
				break;
			printf("  %-18s %12llu  %5.1f%%\n", reason_names[k],
			       (unsigned long long)reason[k],
			       sum ? 100.0 * reason[k] / sum : 0.0);
		}
		printf("  off-CPU Top %u:\n", o.top_n);
		printf("    %-10s %-16s %12s %10s\n", "PID", "进程", "累计等待", "次数");
		for (unsigned i = 0; i < o.top_n && i < ot.n && ot.e[i].k.pid; i++)
			printf("    %-10u %-16.16s %10llu ms %10llu\n",
			       ot.e[i].k.pid, ot.e[i].k.comm,
			       (unsigned long long)(ot.e[i].v.ns / 1000000),
			       (unsigned long long)ot.e[i].v.cnt);
		printf("  每任务切换 Top(自愿/被抢占):\n");
		printf("    %-10s %-16s %10s %10s\n", "PID", "任务", "自愿", "被抢占");
		for (unsigned i = 0; i < 5 && tt.e[i].k.pid; i++)
			printf("    %-10u %-16.16s %10llu %10llu\n",
			       tt.e[i].k.pid, tt.e[i].k.comm,
			       (unsigned long long)tt.e[i].v,
			       (unsigned long long)tt.e[i].iv);
		printf("  Top 抢占者(谁抢占了别人):\n");
		for (unsigned i = 0; i < 5 && pk.e[i].k.pid; i++)
			printf("    %-10u %-16.16s %10llu\n",
			       pk.e[i].k.pid, pk.e[i].k.comm,
			       (unsigned long long)pk.e[i].n);
	}

out:
	pcpu_reader_free(r_reason);
	pcpu_reader_free(r_sw);
	cpu_switch_bpf__destroy(skel);
	return 0;
}
