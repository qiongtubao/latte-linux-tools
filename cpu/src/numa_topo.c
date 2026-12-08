// SPDX-License-Identifier: GPL-2.0
/* numa_topo.c — 用户态: 打印 CPU->NUMA 拓扑、各节点内存, 统计跨节点迁移
 * 用法: sudo ./numa_topo [-i 秒] [-p pid]
 */
#include <bpf/bpf.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "common/common.h"
#include "numa_topo.skel.h"

#define MAX_CPU 512
#define MAX_NODE 64

struct mig_key { uint32_t pid; char comm[16]; };

/* 解析 "0-3,8,10-11" 风格的 CPU 列表 -> node_of[] */
static void parse_cpulist(const char *s, int *node_of, int node)
{
	while (*s) {
		unsigned a, b;

		while (*s && (*s == ',' || isspace((unsigned char)*s)))
			s++;
		if (!*s)
			break;
		if (sscanf(s, "%u-%u", &a, &b) != 2)
			break;
		while (*s && *s != ',')
			s++;
		for (unsigned c = a; c <= b && c < MAX_CPU; c++)
			node_of[c] = node;
	}
}

/* 读 nodeN/meminfo 打印节点内存(仅关注几项关键指标) */
static void print_node_mem(int node)
{
	char path[256];
	FILE *f;
	char line[256];

	snprintf(path, sizeof(path), "/sys/devices/system/node/node%d/meminfo", node);
	f = fopen(path, "r");
	if (!f)
		return;
	printf("  node%d:\n", node);
	while (fgets(line, sizeof(line), f)) {
		unsigned long kb;
		char what[128];

		if (sscanf(line, "Node %*d %127s: %lu kB", what, &kb) == 2) {
			if (!strcmp(what, "MemTotal") || !strcmp(what, "MemFree") ||
			    !strcmp(what, "MemUsed") || !strcmp(what, "Active") ||
			    !strcmp(what, "Inactive") || !strcmp(what, "Slab"))
				printf("    %-12s %10lu MB\n", what, kb / 1024);
		}
	}
	fclose(f);
}

/* 每任务迁移 Top5 聚合回调 */
struct mt_top { struct { uint32_t pid; char comm[16]; uint64_t n; } e[5]; unsigned n; };

static void mig_task_cb(const void *key, size_t key_sz, const void *val, size_t val_sz, void *ctx)
{
	struct mt_top *t = ctx;
	const struct mig_key *k = key;
	uint64_t n = *(const uint64_t *)val;
	unsigned i;

	(void)key_sz; (void)val_sz;
	for (i = 0; i < t->n; i++)
		if (n > t->e[i].n)
			break;
	if (i == t->n)
		return;
	memmove(&t->e[i + 1], &t->e[i], (t->n - i - 1) * sizeof(t->e[0]));
	t->e[i].pid = k->pid;
	memcpy(t->e[i].comm, k->comm, sizeof(t->e[i].comm));
	t->e[i].n = n;
}

int main(int argc, char **argv)
{
	struct tool_opts o;
	struct numa_topo_bpf *skel;
	struct pcpu_reader *r_mig = NULL;
	int possible_cpus;
	unsigned ncpu;
	int node_of[MAX_CPU];
	int interval;

	if (!tool_parse_opts(argc, argv, &o, "[numa_topo: NUMA 拓扑/跨节点迁移]"))
		return 1;
	interval = o.interval;
	possible_cpus = compat_possible_cpus();
	if (possible_cpus < 1)
		return 1;
	ncpu = (unsigned)possible_cpus;

	memset(node_of, -1, sizeof(node_of));

	/* CPU -> node 拓扑: /sys/devices/system/node/nodeN/cpulist */
	{
		char path[256];
		int node = 0;
		int filled = 0;

		for (; node < MAX_NODE; node++) {
			FILE *f;
			char buf[512];

			snprintf(path, sizeof(path),
				 "/sys/devices/system/node/node%d/cpulist", node);
			f = fopen(path, "r");
			if (!f)
				break;
			if (fgets(buf, sizeof(buf), f)) {
				parse_cpulist(buf, node_of, node);
				filled = 1;
			}
			fclose(f);
		}
		if (!filled) {
			fprintf(stderr, "读 /sys/devices/system/node 失败(非 NUMA 机器?)\n");
			return 1;
		}
	}

	skel = numa_topo_bpf__open();
	if (!skel) { fprintf(stderr, "open 失败: %s\n", strerror(errno)); return 1; }
	raise_bpf_memlock();
	if (numa_topo_bpf__load(skel)) {
		fprintf(stderr, "load 失败: %s\n", strerror(errno));
		numa_topo_bpf__destroy(skel);
		return 1;
	}
	if (set_task_filter(&o, skel->maps.ftarget_pid, skel->maps.ftarget_on)) {
		numa_topo_bpf__destroy(skel);
		return 1;
	}
	for (uint32_t c = 0; c < MAX_CPU; c++) {
		/* 0 表示未知节点，已知 node N 存 N+1。 */
		uint32_t node = node_of[c] + 1;

		if (node && bpf_map_update_elem(bpf_map__fd(skel->maps.cpu_node), &c,
					       &node, BPF_ANY)) {
			fprintf(stderr, "写入 CPU %u 的 NUMA 节点失败: %s\n",
				c, strerror(errno));
			numa_topo_bpf__destroy(skel);
			return 1;
		}
	}
	if (numa_topo_bpf__attach(skel)) {
		fprintf(stderr, "attach 失败: %s\n", strerror(errno));
		numa_topo_bpf__destroy(skel);
		return 1;
	}

	r_mig = pcpu_reader_new(bpf_map__fd(skel->maps.mig_stat), ncpu);
	if (!r_mig)
		goto out;

	printf("CPU -> NUMA 拓扑 (%u CPU):\n", ncpu);
	{
		int nnodes = 0;

		for (unsigned c = 0; c < MAX_CPU; c++) {
			if (node_of[c] < 0)
				continue;
			nnodes = node_of[c] + 1 > nnodes ? node_of[c] + 1 : nnodes;
		}
		printf("  节点数: %d\n", nnodes);
		for (int n = 0; n < nnodes; n++) {
			printf("  node%d CPUs:", n);
			for (unsigned c = 0; c < MAX_CPU; c++)
				if (node_of[c] == n)
					printf(" %u", c);
			printf("\n");
		}
	}

	install_signal_handlers();
	printf("\n节点内存:\n");
	for (int n = 0; node_of[0] >= 0 && n < MAX_NODE; n++) {
		char path[256];

		snprintf(path, sizeof(path),
			 "/sys/devices/system/node/node%d/meminfo", n);
		if (access(path, R_OK))
			break;
		print_node_mem(n);
	}

	printf("\n每 %d 秒打印迁移统计, Ctrl-C 退出%s\n", interval,
	       o.filter_pid ? "(过滤进程)" : "");
	while (!g_exiting) {
		char ts[32];
		uint64_t stat[4] = {};
		struct mt_top mt = { .n = 5 };

		sleep(interval);
		if (g_exiting)
			break;
		for (uint32_t k = 0; k < 3; k++)
			pcpu_read_u64(r_mig, k, &stat[k]);

		/* 每任务迁移 Top 5: 遍历取 Top 后清零 */
		hash_for_each(bpf_map__fd(skel->maps.mig_task), mig_task_cb, &mt);

		now_str(ts, sizeof(ts));
		printf("[%s] 迁移: 总 %llu  同节点 %llu  跨节点 %llu (%.1f%%)\n",
		       ts, (unsigned long long)stat[2],
		       (unsigned long long)stat[0], (unsigned long long)stat[1],
		       stat[2] ? 100.0 * stat[1] / stat[2] : 0.0);
		printf("  迁移 Top:\n");
		for (unsigned i = 0; i < 5 && mt.e[i].pid; i++)
			printf("    %-10u %-16.16s %10llu 次\n", mt.e[i].pid,
			       mt.e[i].comm, (unsigned long long)mt.e[i].n);
	}

out:
	pcpu_reader_free(r_mig);
	numa_topo_bpf__destroy(skel);
	return 0;
}
