// SPDX-License-Identifier: GPL-2.0
/* softirq_dist.c — 用户态: 周期打印每 CPU 软中断向量分布 + 硬中断次数/耗时
 * 用法: sudo ./softirq_dist [-i 秒]
 * 全机事件, 无进程维度(不支持 -p)。
 */
#include <bpf/bpf.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "common/common.h"
#include "softirq_dist.skel.h"

#define NR_SOFTIRQ 16
#define MAX_CPU 512

static const char *vec_names[NR_SOFTIRQ] = {
	"HI", "TIMER", "NET_TX", "NET_RX", "BLOCK", "IRQ_POLL", "TASKLET",
	"SCHED", "HRTIMER", "RCU", "10", "11", "12", "13", "14", "15",
};

struct hi_val { uint64_t cnt; uint64_t ns; };

/* CPU 数供回调使用(回调签名无参数, 用全局) */
unsigned g_ncpu = 1;

/* 每 irq 耗时 Top5 聚合回调 */
struct irq_top { struct { uint32_t irq; uint64_t ns; } e[5]; unsigned n; };

static void irq_ns_cb(const void *key, size_t key_sz, const void *val, size_t val_sz, void *ctx)
{
	struct irq_top *t = ctx;
	uint32_t irq = *(const uint32_t *)key;
	uint64_t n = 0;
	const uint64_t *v = val;
	unsigned i;

	(void)key_sz; (void)val_sz;
	for (unsigned c = 0; c < g_ncpu; c++)
		n += v[c];
	for (i = 0; i < t->n; i++)
		if (n > t->e[i].ns)
			break;
	if (i == t->n)
		return;
	memmove(&t->e[i + 1], &t->e[i], (t->n - i - 1) * sizeof(t->e[0]));
	t->e[i].irq = irq;
	t->e[i].ns = n;
}

int main(int argc, char **argv)
{
	struct tool_opts o;
	struct softirq_dist_bpf *skel;
	struct pcpu_reader *r_cnt = NULL, *r_ns = NULL, *r_hi = NULL, *r_irq = NULL;
	unsigned ncpu = compat_possible_cpus();
	int interval;

	if (!tool_parse_opts(argc, argv, &o, "[softirq_dist: 软/硬中断分布]"))
		return 1;
	interval = o.interval;
	g_ncpu = ncpu;

	skel = softirq_dist_bpf__open();
	if (!skel) { fprintf(stderr, "open 失败: %s\n", strerror(errno)); return 1; }
	if (softirq_dist_bpf__load(skel)) { fprintf(stderr, "load 失败(需 root/BPF 权限): %s\n", strerror(errno)); return 1; }
	if (softirq_dist_bpf__attach(skel)) { fprintf(stderr, "attach 失败: %s\n", strerror(errno)); return 1; }

	r_cnt = pcpu_reader_new(bpf_map__fd(skel->maps.si_cnt), ncpu);
	r_ns = pcpu_reader_new(bpf_map__fd(skel->maps.si_ns), ncpu);
	r_hi = pcpu_reader_new(bpf_map__fd(skel->maps.hi_cnt), ncpu);
	r_irq = pcpu_reader_new(bpf_map__fd(skel->maps.hi_ns), ncpu);
	if (!r_cnt || !r_ns || !r_hi || !r_irq)
		goto out;

	install_signal_handlers();
	printf("每 %d 秒打印一次, Ctrl-C 退出 (%u CPU)\n", interval, ncpu);

	while (!g_exiting) {
		char ts[32];
		uint64_t cnt[NR_SOFTIRQ] = {}, ns[NR_SOFTIRQ] = {};
		uint64_t hi[MAX_CPU] = {}, hi_nsc[MAX_CPU] = {}, hi_tot = 0, hi_time = 0, si_tot = 0;
		struct irq_top it = { .n = 5 };

		sleep(interval);
		if (g_exiting)
			break;

		for (uint32_t v = 0; v < NR_SOFTIRQ; v++) {
			pcpu_read_u64(r_cnt, v, &cnt[v]);
			pcpu_read_u64(r_ns, v, &ns[v]);
			si_tot += cnt[v];
		}
		for (uint32_t c = 0; c < ncpu && c < MAX_CPU; c++) {
			struct hi_val hv = {};
			/* 结构体槽位: 用 raw 读整块 */
			if (pcpu_read_raw(r_hi, c, &hv, sizeof(hv))) {
				hi[c] = hv.cnt;
				hi_nsc[c] = hv.ns;
			}
			hi_tot += hi[c];
			hi_time += hi_nsc[c];
		}

		/* 每 irq 耗时 Top: percpu hash 遍历(读后清零) */
		hash_for_each(bpf_map__fd(skel->maps.hi_ns),
			      sizeof(uint32_t), ncpu * sizeof(uint64_t),
			      irq_ns_cb, &it, 1);

		now_str(ts, sizeof(ts));
		printf("\n[%s] 软中断(窗口 %ds):\n", ts, interval);
		printf("  %-10s %12s %12s %12s\n", "向量", "次数", "总耗时ms", "均耗时us");
		for (int v = 0; v < NR_SOFTIRQ; v++) {
			if (!cnt[v])
				continue;
			printf("  %-10s %12llu %12.1f %12.1f\n", vec_names[v],
			       (unsigned long long)cnt[v],
			       (double)ns[v] / 1000000.0,
			       cnt[v] ? (double)ns[v] / cnt[v] / 1000.0 : 0.0);
		}
		printf("  软中断合计 %llu/s, 硬中断合计 %llu/s (%.1f ms/s)\n",
		       (unsigned long long)(si_tot / interval),
		       (unsigned long long)(hi_tot / interval),
		       hi_time / 1000000.0 / interval);
		printf("  硬中断每 CPU(次数/耗时ms):");
		for (unsigned c = 0; c < ncpu && c < MAX_CPU; c++)
			if (hi[c])
				printf(" cpu%u=%llu/%.1f", c, (unsigned long long)hi[c],
				       hi_nsc[c] / 1000000.0);
		printf("\n");
		printf("  硬中断耗时 Top(irq 号, 窗口累计):\n");
		for (unsigned i = 0; i < 5 && it.e[i].irq; i++)
			printf("    irq%-3u %10llu us\n", it.e[i].irq,
			       (unsigned long long)(it.e[i].ns / 1000));
	}

out:
	pcpu_reader_free(r_cnt);
	pcpu_reader_free(r_ns);
	pcpu_reader_free(r_hi);
	pcpu_reader_free(r_irq);
	softirq_dist_bpf__destroy(skel);
	return 0;
}
