// SPDX-License-Identifier: GPL-2.0
/* common.h — cpu 工具集公共组件(用户态)
 *
 * 组件化设计: 各工具用户态程序只保留各自的采样/打印逻辑,
 * 参数解析、信号处理、map 读写、top-N、进程过滤等公共能力收敛到这里。
 * 不同 libbpf 版本的兼容由 configure 探测 + weak 兜底处理。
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
	uint32_t pid;		/* 过滤的进程/线程 TGID/TID */
	bool quiet;		/* 静默(只打印数据行) */
};

#define TOOL_OPTS_DEFAULT { 5, 10, false, 0, false }

/* 解析 -i/-n/-p/-h; 传入各自的 extra 用法说明. 非法参数打印用法并返回 false */
bool tool_parse_opts(int argc, char **argv, struct tool_opts *o,
		     const char *extra_usage);

/* ---------- 时间戳 ---------- */
void now_str(char *buf, size_t len);	/* "HH:MM:SS" */

/* ---------- libbpf 版本兼容组件 ----------
 * libbpf < 0.6 无 libbpf_num_possible_cpus 导出? (0.6 起才有符号版本化)
 * 0.7~0.8 与 1.x 的 API 命名差异用弱符号 + 运行时探测兜底。
 */
/* CPU 数: 优先 libbpf, 不可用时兜底(common.c 实现) */
int compat_possible_cpus(void);

/* ---------- map 读清零组件 ----------
 * percpu array/hash 槽位读出求和后清零, 是所有工具的主力动作。
 */
struct pcpu_reader;

/* 打开一个 percpu map 的读取器, 预分配聚合缓冲 */
struct pcpu_reader *pcpu_reader_new(int map_fd, unsigned ncpu);
void pcpu_reader_free(struct pcpu_reader *r);

/* 读 key 并清零. 8 字节槽位: 和写入 *sum, 结构体槽位(如 hi_val)整体拷到 out */
bool pcpu_read_u64(struct pcpu_reader *r, uint32_t key, uint64_t *sum);
bool pcpu_read_raw(struct pcpu_reader *r, uint32_t key, void *out, size_t sz);

/* 非清零读取(ARRAY 型当前值表, 如 cur_freq) */
bool pcpu_peek_u64(int map_fd, uint32_t key, uint64_t *sum, unsigned ncpu);

/* ---------- hash 遍历组件: 回调式遍历 + 可选清零 ---------- */
typedef void (*hash_iter_fn)(const void *key, size_t key_sz,
			     const void *val, size_t val_sz, void *ctx);
/* 遍历 hash 全部键值; del=1 时读后删除(窗口清零语义) */
void hash_for_each(int map_fd, size_t key_sz, size_t val_sz,
		   hash_iter_fn fn, void *ctx, int del);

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
