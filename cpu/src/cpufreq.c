// SPDX-License-Identifier: GPL-2.0
/* cpufreq.c — 用户态: 周期打印每 CPU 当前频率/切换次数 + 各频率驻留占比
 * 用法: sudo ./cpufreq [-i 秒]
 * 全机硬件事件, 无进程维度(不支持 -p)。
 */
#include <bpf/bpf.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "common/common.h"
#include "cpufreq.skel.h"

#define MAX_CPU 512
#define FREQ_TOP 16

struct frequency_top {
	struct {
		uint32_t khz;
		uint64_t ns;
	} entries[FREQ_TOP];
	uint64_t total_ns;
};

static void collect_dwell(const void *key, size_t key_sz, const void *value,
			  size_t value_sz, void *ctx)
{
	struct frequency_top *top = ctx;
	const uint64_t *slots = value;
	uint64_t ns = 0;
	int i;

	(void)key_sz;
	for (size_t cpu = 0; cpu < value_sz / sizeof(*slots); cpu++)
		ns += slots[cpu];
	top->total_ns += ns;
	for (i = 0; i < FREQ_TOP && ns <= top->entries[i].ns; i++)
		;
	if (i == FREQ_TOP)
		return;
	memmove(&top->entries[i + 1], &top->entries[i],
		(FREQ_TOP - 1 - i) * sizeof(top->entries[0]));
	top->entries[i].khz = *(const uint32_t *)key;
	top->entries[i].ns = ns;
}

int main(int argc, char **argv)
{
	struct tool_opts o;
	struct cpufreq_bpf *skel;
	struct pcpu_reader *r_tr = NULL;
	int possible_cpus;
	unsigned ncpu;
	int interval;

	if (!tool_parse_opts(argc, argv, &o, "[cpufreq: CPU 频率/驻留]"))
		return 1;
	interval = o.interval;
	possible_cpus = compat_possible_cpus();
	if (possible_cpus < 1)
		return 1;
	ncpu = (unsigned)possible_cpus;

	skel = cpufreq_bpf__open();
	if (!skel) { fprintf(stderr, "open 失败: %s\n", strerror(errno)); return 1; }
	raise_bpf_memlock();
	if (cpufreq_bpf__load(skel)) { fprintf(stderr, "load 失败(需 root/BPF 权限): %s\n", strerror(errno)); return 1; }
	if (cpufreq_bpf__attach(skel)) { fprintf(stderr, "attach 失败: %s\n", strerror(errno)); return 1; }

	r_tr = pcpu_reader_new(bpf_map__fd(skel->maps.transitions), ncpu);
	if (!r_tr)
		goto out;

	install_signal_handlers();
	printf("每 %d 秒打印一次, Ctrl-C 退出 (%u CPU)\n", interval, ncpu);

	while (!g_exiting) {
		char ts[32];
		uint64_t cur[MAX_CPU] = {}, tr[MAX_CPU] = {}, tot_tr = 0;
		struct frequency_top top = {};

		sleep(interval);
		if (g_exiting)
			break;

		/* 每 CPU: 当前频率(ARRAY, 非清零) + 窗口切换次数(读后清零) */
		for (uint32_t c = 0; c < ncpu && c < MAX_CPU; c++) {
			uint64_t v = 0;

			if (!bpf_map_lookup_elem(bpf_map__fd(skel->maps.cur_freq), &c, &v))
				cur[c] = v;
			pcpu_read_u64(r_tr, c, &tr[c]);
			tot_tr += tr[c];
		}

		hash_for_each(bpf_map__fd(skel->maps.dwell_ns), collect_dwell, &top);

		now_str(ts, sizeof(ts));
		printf("\n[%s] 每 CPU 当前频率/窗口切换次数:\n", ts);
		for (unsigned c = 0; c < ncpu && c < MAX_CPU; c++)
			if (cur[c])
				printf("  cpu%-3u %5llu MHz  %llu 次\n", c,
				       (unsigned long long)(cur[c] / 1000),
				       (unsigned long long)tr[c]);
		printf("  全机切换 %llu 次/s\n", (unsigned long long)(tot_tr / interval));
		printf("  频率驻留 Top:\n");
		printf("    %10s %12s %8s\n", "频率", "驻留", "占比");
		for (int i = 0; i < FREQ_TOP && top.entries[i].khz; i++)
			printf("    %7u MHz %10.1fs %7.1f%%\n",
			       top.entries[i].khz / 1000,
			       top.entries[i].ns / 1e9,
			       100.0 * top.entries[i].ns / top.total_ns);
	}

out:
	pcpu_reader_free(r_tr);
	cpufreq_bpf__destroy(skel);
	return 0;
}
