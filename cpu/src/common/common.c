// SPDX-License-Identifier: GPL-2.0
/* common.c — cpu 工具集公共组件实现(用户态)
 *
 * 职责:
 *   - 信号(SIGINT/SIGTERM)与命令行参数解析
 *   - percpu map 读出求和/清零组件(所有工具的主力动作)
 *   - hash map 遍历(带窗口清零语义)组件
 *   - Top-N 聚合组件
 *   - libbpf 新旧版本兼容(不同版本走不同函数)
 *   - 进程过滤辅助(-p)
 */
#include "common.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>

/* 全局退出标志: 信号置位, 各工具主循环轮询 */
volatile sig_atomic_t g_exiting;

static void on_sig(int sig)
{
	(void)sig;
	g_exiting = 1;
}

void install_signal_handlers(void)
{
	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);
}

/* ---------------- 参数解析 ---------------- */

static void usage(const char *prog, const char *extra)
{
	fprintf(stderr,
		"用法: sudo %s [-i 秒] [-n 条数] [-p pid] [-q]%s%s\n",
		prog, extra ? " " : "", extra ? extra : "");
	fprintf(stderr,
		"  -i 秒    打印间隔(默认 5)\n"
		"  -n 条数  Top N 条数(默认 10, 最大 16)\n"
		"  -p pid   只统计指定进程(按 TGID/TID 过滤)\n"
		"  -q       静默模式(只输出数据行)\n");
}

bool tool_parse_opts(int argc, char **argv, struct tool_opts *o,
		     const char *extra_usage)
{
	*o = (struct tool_opts)TOOL_OPTS_DEFAULT;

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-i") && i + 1 < argc) {
			o->interval = atoi(argv[++i]);
		} else if (!strcmp(argv[i], "-n") && i + 1 < argc) {
			o->top_n = (unsigned)atoi(argv[++i]);
		} else if (!strcmp(argv[i], "-p") && i + 1 < argc) {
			char *end = NULL;
			unsigned long v = strtoul(argv[++i], &end, 10);

			if (!end || *end || !v || v > UINT32_MAX) {
				fprintf(stderr, "无效 pid: %s\n", argv[i]);
				return false;
			}
			o->pid = (uint32_t)v;
			o->filter_pid = true;
		} else if (!strcmp(argv[i], "-q")) {
			o->quiet = true;
		} else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
			usage(argv[0], extra_usage);
			exit(0);
		} else {
			fprintf(stderr, "未知参数: %s\n", argv[i]);
			usage(argv[0], extra_usage);
			return false;
		}
	}

	if (o->interval <= 0 || o->top_n > 16) {
		usage(argv[0], extra_usage);
		return false;
	}
	/* -p 给的 pid 必须存在: 提前发现手误 */
	if (o->filter_pid && !pid_exists(o->pid)) {
		fprintf(stderr, "进程 %u 不存在(或无权限)\n", o->pid);
		return false;
	}
	return true;
}

/* ---------------- 时间戳 ---------------- */

/* "HH:MM:SS" 打印时间戳 */
void now_str(char *buf, size_t len)
{
	time_t t = time(NULL);

	strftime(buf, len, "%H:%M:%S", localtime(&t));
}

/* CPU 数: 优先 libbpf 提供, 不可用时自己数 /sys(所有版本可用) */
int compat_possible_cpus(void)
{
#if defined(LIBBPF_MAJOR_VERSION) && LIBBPF_MAJOR_VERSION >= 1
	int n = libbpf_num_possible_cpus();

	return n > 0 ? n : 1;
#else
	int n = 0;
	DIR *d = opendir("/sys/devices/system/cpu");

	if (!d)
		return 1;
	for (struct dirent *e = readdir(d); e; e = readdir(d))
		if (!strncmp(e->d_name, "cpu", 3) &&
		    isdigit((unsigned char)e->d_name[3]))
			n++;
	closedir(d);
	return n > 0 ? n : 1;
#endif
}

/* ---------------- percpu map 读清零组件 ---------------- */

struct pcpu_reader {
	int map_fd;
	unsigned ncpu;
	size_t slot;		/* 单 CPU 槽位字节数(map info 查询得到) */
	uint8_t *buf;		/* ncpu*slot 聚合缓冲 */
	uint8_t *zeros;		/* 读后清零写回缓冲 */
};

struct pcpu_reader *pcpu_reader_new(int map_fd, unsigned ncpu)
{
	struct bpf_map_info info = {};
	__u32 info_sz = sizeof(info);
	struct pcpu_reader *r;

	/* 槽位大小不硬编码 8: 软中断 hi_val 等结构体槽位也能复用 */
	if (bpf_obj_get_info_by_fd(map_fd, &info, &info_sz))
		return NULL;
	if (!info.value_size || info.value_size > 256)
		return NULL;
	r = calloc(1, sizeof(*r));
	if (!r)
		return NULL;
	r->map_fd = map_fd;
	r->ncpu = ncpu;
	r->slot = info.value_size;
	r->buf = malloc(r->slot * ncpu);
	r->zeros = calloc(1, r->slot * ncpu);
	if (!r->buf || !r->zeros) {
		pcpu_reader_free(r);
		return NULL;
	}
	return r;
}

void pcpu_reader_free(struct pcpu_reader *r)
{
	if (!r)
		return;
	free(r->buf);
	free(r->zeros);
	free(r);
}

/* 读 key 的全部 percpu 槽位到 buf, 并将 map 该 key 清零 */
bool pcpu_read_clear(struct pcpu_reader *r, uint32_t key)
{
	if (bpf_map_lookup_elem(r->map_fd, &key, r->buf))
		return false;
	if (bpf_map_update_elem(r->map_fd, &key, r->zeros, 0))
		return false;
	return true;
}
/* 读 key 全部 percpu 槽位到 out(不清零); 结构体槽位(如 hi_val)用 */
bool pcpu_read_raw(struct pcpu_reader *r, uint32_t key, void *out, size_t sz)
{
	if (bpf_map_lookup_elem(r->map_fd, &key, r->buf))
		return false;
	memcpy(out, r->buf, sz);
	return true;
}

/* 8 字节槽位: 全 CPU 求和 */
bool pcpu_read_u64(struct pcpu_reader *r, uint32_t key, uint64_t *sum)
{
	uint64_t *v = (uint64_t *)r->buf;
	unsigned c;

	if (!pcpu_read_clear(r, key))
		return false;
	*sum = 0;
	for (c = 0; c < r->ncpu; c++)
		*sum += v[c];
	return true;
}

/* 8 字节槽位: 保留第 slot 个 CPU 的值(不清零, 当前值表用) */
bool pcpu_peek_slot(int map_fd, uint32_t key, unsigned slot, uint64_t *out,
		    unsigned ncpu)
{
	uint64_t *v;
	bool ok;
	struct pcpu_reader *r = pcpu_reader_new(map_fd, ncpu);

	if (!r)
		return false;
	ok = !!bpf_map_lookup_elem(map_fd, &key, r->buf);
	if (ok) {
		v = (uint64_t *)r->buf;
		*out = slot < ncpu ? v[slot] : 0;
	}
	pcpu_reader_free(r);
	return ok;
}

/* ---------------- hash 遍历组件 ---------------- */

void hash_for_each(int map_fd, size_t key_sz, size_t val_sz,
		   hash_iter_fn fn, void *ctx, int del)
{
	uint8_t key[64], next[64], val[256];
	void *k = NULL;

	if (key_sz > sizeof(key) || val_sz > sizeof(val))
		return;

	/* 逐键遍历; 读值/删除与 BPF 侧并发之间键可能消失, 属正常竞争 */
	while (!bpf_map_get_next_key(map_fd, k, key)) {
		if (del)
			bpf_map_delete_elem(map_fd, key);
		if (!bpf_map_lookup_elem(map_fd, key, val))
			fn(key, key_sz, val, val_sz, ctx);
		memcpy(next, key, key_sz);
		k = next;	/* prev 键换到备份缓冲, key 留给下一轮输出 */
	}
}

/* ---------------- Top-N 组件 ---------------- */

void top_insert(struct top_entry *top, unsigned n,
		uint32_t pid, const char *comm, uint64_t val)
{
	unsigned i;

	for (i = 0; i < n; i++) {
		if (!top[i].pid)
			break;
		if (val > top[i].val)
			break;
	}
	if (i == n)
		return;
	memmove(&top[i + 1], &top[i], (n - i - 1) * sizeof(top[0]));
	top[i].pid = pid;
	snprintf(top[i].comm, sizeof(top[i].comm), "%.16s", comm);
	top[i].val = val;
}

/* ---------------- 进程过滤辅助 ---------------- */

bool pid_exists(uint32_t pid)
{
	char path[32];

	snprintf(path, sizeof(path), "/proc/%u", pid);
	return access(path, F_OK) == 0;
}
