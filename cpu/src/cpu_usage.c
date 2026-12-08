// SPDX-License-Identifier: GPL-2.0
/* cpu_usage.c — 用户态: 周期打印每 CPU 忙闲% + 任务 CPU Top N
 * 用法: sudo ./cpu_usage [-i 秒] [-n 条数] [-p pid]
 */
#include <bpf/bpf.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "common/common.h"
#include "cpu_usage.skel.h"

#define MAX_TOP 16

struct task_val { uint64_t ns; uint64_t cnt; };
struct task_key { uint32_t pid; char comm[16]; };

/* 任务 CPU Top-N 聚合回调 */
struct top { struct { struct task_key k; struct task_val v; } e[MAX_TOP]; unsigned n; };

static void top_cb(const void *key, size_t key_sz, const void *val, size_t val_sz, void *ctx)
{
	struct top *t = ctx;
	const struct task_key *k = key;
	const struct task_val *v = val;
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

int main(int argc, char **argv)
{
	struct tool_opts o;
	struct cpu_usage_bpf *skel;
	struct pcpu_reader *r_busy = NULL;
	int possible_cpus;
	unsigned ncpu;
	int interval;

	/* -p: 只统计目标任务的 on-CPU(每 CPU 忙闲仍为全机口径) */
	if (!tool_parse_opts(argc, argv, &o, "[cpu_usage: 每 CPU 忙闲/任务 CPU Top]"))
		return 1;
	interval = o.interval;
	possible_cpus = compat_possible_cpus();
	if (possible_cpus < 1)
		return 1;
	ncpu = (unsigned)possible_cpus;

	skel = cpu_usage_bpf__open();
	if (!skel) { fprintf(stderr, "open 失败: %s\n", strerror(errno)); return 1; }
	raise_bpf_memlock();
	if (cpu_usage_bpf__load(skel)) {
		fprintf(stderr, "load 失败: %s\n", strerror(errno));
		cpu_usage_bpf__destroy(skel);
		return 1;
	}
	if (set_task_filter(&o, skel->maps.ftarget_pid, skel->maps.ftarget_on)) {
		cpu_usage_bpf__destroy(skel);
		return 1;
	}
	if (cpu_usage_bpf__attach(skel)) {
		fprintf(stderr, "attach 失败: %s\n", strerror(errno));
		cpu_usage_bpf__destroy(skel);
		return 1;
	}

	r_busy = pcpu_reader_new(bpf_map__fd(skel->maps.cpu_busy), ncpu);
	if (!r_busy)
		goto out;

	install_signal_handlers();
	printf("每 %d 秒打印一次, Ctrl-C 退出 (%u CPU)%s\n", interval, ncpu,
	       o.filter_pid ? ", 过滤线程" : "");

	while (!g_exiting) {
		char ts[32];
		uint64_t busy[MAX_TOP] = {}, tot_busy = 0, tot_cap;
		struct top t = { .n = o.top_n };
		unsigned show = ncpu > MAX_TOP ? MAX_TOP : ncpu;

		sleep(interval);
		if (g_exiting)
			break;

		/* 每 CPU 忙 ns: percpu array 读后清零 */
		for (uint32_t c = 0; c < show; c++) {
			uint64_t v;
			if (pcpu_read_u64(r_busy, c, &v))
				busy[c] = v;
		}

		tot_cap = (unsigned long long)interval * 1000000000ULL * ncpu;
		now_str(ts, sizeof(ts));
		printf("\n[%s] 每 CPU 忙闲:\n", ts);
		printf("  CPU   busy%%   busy(ms)\n");
		for (unsigned c = 0; c < show; c++) {
			tot_busy += busy[c];
			printf("  %-4u  %5.1f%%  %10llu\n", c,
			       (double)busy[c] / (interval * 1000000000.0) * 100.0,
			       (unsigned long long)(busy[c] / 1000000));
		}
		printf("  全机平均 busy: %.1f%%\n",
		       tot_cap ? 100.0 * tot_busy / tot_cap : 0.0);

		/* 任务 CPU Top: 遍历取 Top 后清零 */
		hash_for_each(bpf_map__fd(skel->maps.task_oncpu), top_cb, &t);

		printf("  任务 CPU Top %u:\n", o.top_n);
		printf("    %-10s %-16s %10s %8s\n", "PID", "任务", "on-CPU", "占比");
		for (unsigned i = 0; i < o.top_n && i < t.n && t.e[i].k.pid; i++)
			printf("    %-10u %-16.16s %8llu ms %7.2f%%\n",
			       t.e[i].k.pid, t.e[i].k.comm,
			       (unsigned long long)(t.e[i].v.ns / 1000000),
			       tot_cap ? 100.0 * t.e[i].v.ns / tot_cap : 0.0);
	}

out:
	pcpu_reader_free(r_busy);
	cpu_usage_bpf__destroy(skel);
	return 0;
}
