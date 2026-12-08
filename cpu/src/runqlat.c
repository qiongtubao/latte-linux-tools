// SPDX-License-Identifier: GPL-2.0
/* runqlat.c — 用户态: 周期打印调度延迟直方图(全局) + 每 CPU 排队统计
 * 用法: sudo ./runqlat [-i 秒] [-p pid]
 */
#include <bpf/bpf.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "common/common.h"
#include "runqlat.skel.h"

#define BUCKETS 64
#define MAX_CPU 512

/* us -> 自动单位( us/ms/s ) */
static const char *unit(unsigned long long v)
{
	static const char *u[] = { "us", "ms", "s" };
	int i = 0;

	while (v >= 10000 && i < 2) {
		v /= 1000;
		i++;
	}
	return u[i];
}

int main(int argc, char **argv)
{
	struct tool_opts o;
	struct runqlat_bpf *skel;
	struct pcpu_reader *r_hist = NULL, *r_ev = NULL, *r_mx = NULL;
	int possible_cpus;
	unsigned ncpu;
	int interval;

	/* -p: 只统计目标进程的调度延迟 */
	if (!tool_parse_opts(argc, argv, &o, "[runqlat: 调度延迟直方图]"))
		return 1;
	interval = o.interval;
	possible_cpus = compat_possible_cpus();
	if (possible_cpus < 1)
		return 1;
	ncpu = (unsigned)possible_cpus;

	skel = runqlat_bpf__open();
	if (!skel) { fprintf(stderr, "open 失败: %s\n", strerror(errno)); return 1; }
	raise_bpf_memlock();
	if (runqlat_bpf__load(skel)) {
		fprintf(stderr, "load 失败: %s\n", strerror(errno));
		runqlat_bpf__destroy(skel);
		return 1;
	}
	if (set_task_filter(&o, skel->maps.ftarget_pid, skel->maps.ftarget_on)) {
		runqlat_bpf__destroy(skel);
		return 1;
	}
	if (runqlat_bpf__attach(skel)) {
		fprintf(stderr, "attach 失败: %s\n", strerror(errno));
		runqlat_bpf__destroy(skel);
		return 1;
	}

	r_hist = pcpu_reader_new(bpf_map__fd(skel->maps.runqlat), ncpu);
	r_ev = pcpu_reader_new(bpf_map__fd(skel->maps.rq_events), ncpu);
	r_mx = pcpu_reader_new(bpf_map__fd(skel->maps.rq_max_us), ncpu);
	if (!r_hist || !r_ev || !r_mx)
		goto out;

	install_signal_handlers();
	printf("每 %d 秒打印一次, Ctrl-C 退出 (%u CPU)%s\n", interval, ncpu,
	       o.filter_pid ? ", 过滤线程" : "");

	while (!g_exiting) {
		char ts[32];
		uint64_t hist[BUCKETS] = {};
		uint64_t ev[MAX_CPU] = {}, mx[MAX_CPU] = {};
		uint64_t total = 0, usecs = 0;

		sleep(interval);
		if (g_exiting)
			break;

		for (uint32_t b = 0; b < BUCKETS; b++) {
			uint64_t v;
			if (pcpu_read_u64(r_hist, b, &v))
				hist[b] = v;
			total += hist[b];
			usecs += hist[b] * (1ULL << b);
		}
		for (uint32_t c = 0; c < ncpu && c < MAX_CPU; c++) {
			pcpu_read_u64(r_ev, c, &ev[c]);
			pcpu_read_u64(r_mx, c, &mx[c]);
		}

		now_str(ts, sizeof(ts));
		printf("\n[%s] 调度延迟(唤醒->上CPU):\n", ts);
		printf("  事件 %llu/s  平均 %.0f us\n",
		       (unsigned long long)(total / interval),
		       total ? (double)usecs / total : 0.0);
		printf("  %-16s %10s  %-8s\n", "延迟区间", "次数", "分布");
		for (uint32_t b = 0; b < BUCKETS && total; b++) {
			if (!hist[b])
				continue;
			printf("  %-16llu %10llu  %5.1f%%  ", 1ULL << b,
			       (unsigned long long)hist[b],
			       100.0 * hist[b] / total);
			for (int bar = 0; bar < 32 && bar * total / 32 < hist[b]; bar++)
				putchar('#');
			putchar('\n');
		}
		printf("  每 CPU: 最大排队 us > 1000 的核:");
		for (unsigned c = 0; c < ncpu && c < MAX_CPU; c++)
			if (mx[c] > 1000)
				printf(" cpu%u(max %llu%s, %llu 次)", c,
				       (unsigned long long)mx[c], unit(mx[c]),
				       (unsigned long long)ev[c]);
		printf("\n");
	}

out:
	pcpu_reader_free(r_hist);
	pcpu_reader_free(r_ev);
	pcpu_reader_free(r_mx);
	runqlat_bpf__destroy(skel);
	return 0;
}
