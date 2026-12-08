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

#include <bpf/bpf.h>
#include <errno.h>
#include <sys/resource.h>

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
		"  -p pid   只统计指定线程(TID)\n"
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
				fprintf(stderr, "无效 TID: %s\n", argv[i]);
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
	/* -p 指定的 TID 必须存在。 */
	if (o->filter_pid && !pid_exists(o->pid)) {
		fprintf(stderr, "线程 %u 不存在(或无权限)\n", o->pid);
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

void raise_bpf_memlock(void)
{
	const struct rlimit unlimited = { RLIM_INFINITY, RLIM_INFINITY };
	struct rlimit limit;

	if (getrlimit(RLIMIT_MEMLOCK, &limit) || limit.rlim_cur == RLIM_INFINITY)
		return;

	/* 旧内核通过 memlock 计量 BPF 对象，旧 libbpf 可能不自动调整。 */
	if (!setrlimit(RLIMIT_MEMLOCK, &unlimited))
		return;

	/* 没有提高硬限制的权限时，仍可使用现有硬限制。 */
	if (limit.rlim_cur < limit.rlim_max) {
		limit.rlim_cur = limit.rlim_max;
		if (!setrlimit(RLIMIT_MEMLOCK, &limit))
			return;
	}

	fprintf(stderr, "无法提高 RLIMIT_MEMLOCK: %s\n", strerror(errno));
}

int compat_possible_cpus(void)
{
	int n = libbpf_num_possible_cpus();

	if (n < 1)
		fprintf(stderr, "获取 possible CPU 数失败: %s\n",
			strerror(n < 0 ? -n : EINVAL));
	return n;
}

int set_task_filter(const struct tool_opts *opts, struct bpf_map *pid_map,
		    struct bpf_map *enable_map)
{
	const uint32_t key = 0, enabled = 1;

	if (!opts->filter_pid)
		return 0;
	if (bpf_map_update_elem(bpf_map__fd(pid_map), &key, &opts->pid, BPF_ANY) ||
	    bpf_map_update_elem(bpf_map__fd(enable_map), &key, &enabled, BPF_ANY)) {
		fprintf(stderr, "设置 TID 过滤失败: %s\n", strerror(errno));
		return -1;
	}
	return 0;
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
	if (!ncpu || info.type != BPF_MAP_TYPE_PERCPU_ARRAY || !info.value_size)
		return NULL;
	r = calloc(1, sizeof(*r));
	if (!r)
		return NULL;
	r->map_fd = map_fd;
	r->ncpu = ncpu;
	r->slot = ((size_t)info.value_size + 7) & ~(size_t)7;
	if (r->slot > SIZE_MAX / ncpu) {
		free(r);
		return NULL;
	}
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
static bool pcpu_read_clear(struct pcpu_reader *r, uint32_t key)
{
	if (bpf_map_lookup_elem(r->map_fd, &key, r->buf))
		return false;
	if (bpf_map_update_elem(r->map_fd, &key, r->zeros, 0))
		return false;
	return true;
}
bool pcpu_read_u64s(struct pcpu_reader *r, uint32_t key, uint64_t *sums,
		    size_t count)
{
	if (count > r->slot / sizeof(*sums) || !pcpu_read_clear(r, key))
		return false;

	memset(sums, 0, count * sizeof(*sums));
	for (unsigned cpu = 0; cpu < r->ncpu; cpu++) {
		const uint64_t *values = (const uint64_t *)(r->buf + cpu * r->slot);

		for (size_t i = 0; i < count; i++)
			sums[i] += values[i];
	}
	return true;
}

bool pcpu_read_u64(struct pcpu_reader *r, uint32_t key, uint64_t *sum)
{
	return pcpu_read_u64s(r, key, sum, 1);
}

void hash_for_each(int map_fd, hash_iter_fn fn, void *ctx)
{
	struct bpf_map_info info = {};
	__u32 info_sz = sizeof(info);
	bool atomic_delete = true;
	unsigned char *key, *next, *value;
	size_t value_size;
	int rc;

	if (bpf_obj_get_info_by_fd(map_fd, &info, &info_sz))
		return;
	value_size = info.value_size;
	if (info.type == BPF_MAP_TYPE_PERCPU_HASH) {
		int ncpu = compat_possible_cpus();

		value_size = (value_size + 7) & ~(size_t)7;
		if (ncpu < 1 || value_size > SIZE_MAX / (size_t)ncpu)
			return;
		value_size *= (size_t)ncpu;
	}
	key = malloc(info.key_size);
	next = malloc(info.key_size);
	value = malloc(value_size);
	if (!key || !next || !value)
		goto out;

	rc = bpf_map_get_next_key(map_fd, NULL, key);
	for (uint32_t i = 0; !rc && i < info.max_entries; i++) {
		int read_rc;
		unsigned char *prev = key;

		/* 删除当前键前保存后继，避免用已删除的键重启遍历。 */
		rc = bpf_map_get_next_key(map_fd, key, next);
		if (atomic_delete) {
			read_rc = bpf_map_lookup_and_delete_elem(map_fd, key, value);
			if (read_rc && (errno == EINVAL || errno == EOPNOTSUPP))
				atomic_delete = false;
		}
		/* 旧内核的 HASH 不支持原子取出，允许这里有一次窗口竞争。 */
		if (!atomic_delete) {
			read_rc = bpf_map_lookup_elem(map_fd, key, value);
			if (!read_rc)
				bpf_map_delete_elem(map_fd, key);
		}
		if (!read_rc)
			fn(key, info.key_size, value, value_size, ctx);
		key = next;
		next = prev;
	}

out:
	free(value);
	free(next);
	free(key);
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
	snprintf(top[i].comm, sizeof(top[i].comm), "%.*s", (int)sizeof(top[i].comm) - 1, comm);
	top[i].val = val;
}

/* ---------------- 进程过滤辅助 ---------------- */

bool pid_exists(uint32_t pid)
{
	char path[32];

	snprintf(path, sizeof(path), "/proc/%u", pid);
	return access(path, F_OK) == 0;
}
