// SPDX-License-Identifier: GPL-2.0
/* common.h — cpu 工具集公共组件(用户态)
 *
 * 组件化设计: 各工具用户态程序只保留各自的采样/打印逻辑,
 * 参数解析、信号处理、map 读写、top-N、进程过滤等公共能力收敛到这里。
 */
#ifndef CPU_TOOLS_COMMON_H
#define CPU_TOOLS_COMMON_H

#include <bpf/libbpf.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---------- 全局退出标志 + SIGINT/SIGTERM 处理 ---------- */
extern volatile sig_atomic_t g_exiting;
void install_signal_handlers(void);

/* ---------- 命令行参数(所有工具共用) ---------- */
struct tool_opts {
	int interval;		/* 打印间隔秒数, 默认 5 */
	unsigned top_n;		/* Top N 条数, 默认 10 */
	bool filter_pid;	/* 是否启用进程过滤 */
	uint32_t pid;		/* 过滤的线程 TID */
	bool quiet;		/* 静默(只打印数据行) */
};

#define TOOL_OPTS_DEFAULT { 5, 10, false, 0, false }

/* 解析 -i/-n/-p/-h; 传入各自的 extra 用法说明. 非法参数打印用法并返回 false */
bool tool_parse_opts(int argc, char **argv, struct tool_opts *o,
		     const char *extra_usage);

/* ---------- 时间戳 ---------- */
void now_str(char *buf, size_t len);	/* "HH:MM:SS" */

void raise_bpf_memlock(void);
int compat_possible_cpus(void);
int set_task_filter(const struct tool_opts *opts, struct bpf_map *pid_map,
		    struct bpf_map *enable_map);

/* ---------- map 读清零组件 ----------
 * percpu array/hash 槽位读出求和后清零, 是所有工具的主力动作。
 */
struct pcpu_reader;

/* 打开一个 percpu map 的读取器, 预分配聚合缓冲 */
struct pcpu_reader *pcpu_reader_new(int map_fd, unsigned ncpu);
void pcpu_reader_free(struct pcpu_reader *r);

/* 读 key 并清零，按字段汇总所有 possible CPU 槽位。 */
bool pcpu_read_u64(struct pcpu_reader *r, uint32_t key, uint64_t *sum);
bool pcpu_read_u64s(struct pcpu_reader *r, uint32_t key, uint64_t *sums,
		    size_t count);

typedef void (*hash_iter_fn)(const void *key, size_t key_sz,
			     const void *val, size_t val_sz, void *ctx);
void hash_for_each(int map_fd, hash_iter_fn fn, void *ctx);

/* ---------- Top-N 组件(按 u64 数值降序) ---------- */
struct top_entry {
	uint32_t pid;		/* 0 = 空 */
	char comm[16];
	uint64_t val;
};

/* 插入/更新一个 top-N 表(线性插入, n<=16) */
void top_insert(struct top_entry *top, unsigned n,
		uint32_t pid, const char *comm, uint64_t val);

/* ---------- 进程过滤: 用户态查 /proc 校验 pid 存在 ---------- */
bool pid_exists(uint32_t pid);

#ifdef __cplusplus
}
#endif
#endif /* CPU_TOOLS_COMMON_H */
