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

int main(int argc, char **argv)
{
	struct tool_opts o;
	struct cpufreq_bpf *skel;
	struct pcpu_reader *r_tr = NULL;
	unsigned ncpu = compat_possible_cpus();
	int interval;

	if (!tool_parse_opts(argc, argv, &o, "[cpufreq: CPU 频率/驻留]"))
		return 1;
	interval = o.interval;

	skel = cpufreq_bpf__open();
	if (!skel) { fprintf(stderr, "open 失败: %s\n", strerror(errno)); return 1; }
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
		struct { uint32_t khz; uint64_t ns; } top[FREQ_TOP] = {};

		sleep(interval);
		if (g_exiting)
			break;

		/* 每 CPU: 当前频率(ARRAY, 非清零) + 窗口切换次数(读后清零) */
		for (uint32_t c = 0; c < ncpu && c < MAX_CPU; c++) {
			uint64_t v = 0;

			pcpu_peek_slot(bpf_map__fd(skel->maps.cur_freq), c, c, &v, ncpu);
			cur[c] = v;
			pcpu_read_u64(r_tr, c, &tr[c]);
			tot_tr += tr[c];
		}

		/* 各频率驻留: percpu hash, 取 Top 后清零 */
		{
			uint32_t k, nk;
			int have = !bpf_map_get_next_key(bpf_map__fd(skel->maps.dwell_ns), NULL, &k);

			while (have) {
				uint64_t per[512] = {};
				uint64_t ns = 0;
				int i;

				if (!bpf_map_lookup_elem(bpf_map__fd(skel->maps.dwell_ns), &k, per)) {
					for (unsigned c = 0; c < ncpu; c++)
						ns += per[c];
					for (i = 0; i < FREQ_TOP; i++) {
						if (!top[i].khz)
							break;
						if (ns > top[i].ns)
							break;
					}
					if (i < FREQ_TOP) {
						memmove(&top[i + 1], &top[i],
							(FREQ_TOP - 1 - i) * sizeof(top[0]));
						top[i].khz = k;
						top[i].ns = ns;
					}
					/* 读后清零 */
					bpf_map_update_elem(bpf_map__fd(skel->maps.dwell_ns),
							    &k, (uint64_t[512]){}, 0);
				}
				have = !bpf_map_get_next_key(bpf_map__fd(skel->maps.dwell_ns), &k, &nk);
				bpf_map_delete_elem(bpf_map__fd(skel->maps.dwell_ns), &k);
				if (have)
					k = nk;
			}
		}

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
		{
			uint64_t total_ns = 0;

			for (int i = 0; i < FREQ_TOP; i++)
				total_ns += top[i].ns;
			for (int i = 0; i < FREQ_TOP && top[i].khz; i++)
				printf("    %7llu MHz %10.1fs %7.1f%%\n",
				       (unsigned long long)(top[i].khz / 1000),
				       top[i].ns / 1e9,
				       total_ns ? 100.0 * top[i].ns / total_ns : 0.0);
		}
	}

out:
	pcpu_reader_free(r_tr);
	cpufreq_bpf__destroy(skel);
	return 0;
}
