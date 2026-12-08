// SPDX-License-Identifier: GPL-2.0
// nvme_latency: 多块盘一起监控，周期打印各设备 I/O 阶段延迟与队列深度
#include <argp.h>
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/sysmacros.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#include <bpf/libbpf.h>
/* libbpf >= 0.6 才有 libbpf_version.h；更老的 0.x 视为 0.0 */
#if __has_include(<bpf/libbpf_version.h>)
#include <bpf/libbpf_version.h>
#else
#ifndef LIBBPF_MAJOR_VERSION
#define LIBBPF_MAJOR_VERSION 0
#define LIBBPF_MINOR_VERSION 0
#endif
#endif

/* bpf_map__update_elem/lookup_elem/get_next_key 封装自 libbpf 0.8 引入 */
#if LIBBPF_MAJOR_VERSION == 0 && LIBBPF_MINOR_VERSION < 8

/* libbpf 0.x 没有带 size 参数的 bpf_map__*_elem 封装，用 fd 系 API 等价实现 */
static inline int bpf_map__update_elem(struct bpf_map *map, const void *key,
				       size_t key_sz, const void *value,
				       size_t value_sz, __u64 flags)
{
	(void)key_sz; (void)value_sz;
	return bpf_map_update_elem(bpf_map__fd(map), key, value, flags);
}

static inline int bpf_map__lookup_elem(struct bpf_map *map, const void *key,
				       size_t key_sz, void *value,
				       size_t value_sz, __u64 flags)
{
	(void)key_sz; (void)value_sz; (void)flags;
	return bpf_map_lookup_elem(bpf_map__fd(map), key, value);
}

static inline int bpf_map__get_next_key(struct bpf_map *map, const void *key,
					void *next_key, size_t key_sz)
{
	(void)key_sz;
	return bpf_map_get_next_key(bpf_map__fd(map), key, next_key);
}
#endif

#include "nvme_latency.skel.h"
#include "nvme_latency.h"

#define MAX_DEVS 64

/* libbpf 0.x 的 bpf_program__attach 返回 link 指针，1.x 返回 fd；统一 <0 为失败 */
static long attach_prog(struct bpf_program *p)
{
#if defined(LIBBPF_MAJOR_VERSION) && LIBBPF_MAJOR_VERSION >= 1
	return (long)bpf_program__attach(p);
#else
	return (long)(intptr_t)bpf_program__attach(p);
#endif
}

static volatile sig_atomic_t exiting;

static const char *stage_names[N_STAGES] = {
	"V2Q", "Q2I", "A2I", "I2D", "D2S", "S2C", "D2C", "Q2C", "V2C",
};
static const char *stage_desc[N_STAGES] = {
	"FS处理(V->Q)", "调度器等待(Q->I)", "remap到插入(A->I)",
	"调度到下发(I->D)", "块层到驱动(D->S)", "硬件/设备耗时(S->C)",
	"下发到完成(D->C)", "块层总延迟(Q->C)", "VFS总延迟(V->C)",
};
static const char *rw_names[N_RW] = { "READ ", "WRITE", "OTHER" };

/* 设备名解析：读 /sys/block/<name>/dev 得到 major:minor */
static void dev_name(unsigned dev, char *buf, size_t len)
{
	DIR *d = opendir("/sys/block");
	struct dirent *e;

	buf[0] = '\0';
	if (!d)
		return;
	while ((e = readdir(d))) {
		char path[512];
		FILE *f;
		unsigned maj, min;

		snprintf(path, sizeof(path), "/sys/block/%s/dev", e->d_name);
		f = fopen(path, "r");
		if (!f)
			continue;
		if (fscanf(f, "%u:%u", &maj, &min) == 2 &&
		    (maj << 20 | min) == dev)
			snprintf(buf, len, "%s", e->d_name);
		fclose(f);
		if (buf[0])
			break;
	}
	closedir(d);
}

static const struct argp_option opts[] = {
	{ "device", 'd', "DEV[,DEV...]", 0,
	  "只统计指定块设备，可逗号分隔或多次 -d；缺省全部", 0 },
	{ "interval", 'i', "SEC", 0, "输出间隔秒数（默认 5）", 0 },
	{ "mode", 'm', "hist|max|top", 0,
	  "hist=默认直方图；max=任一阶段打破纪录打印完整阶段耗时；"
	  "top=上报总延迟超过阈值者", 0 },
	{ "topn", 'n', "N", 0, "top 模式保留条数（默认 10）", 0 },
	{},
};

struct env {
	char *devs[MAX_DEVS];
	int n_devs;
	int interval;
	int mode; /* 0=hist 1=max 2=top */
	int topn;
} env = { .interval = 5, .topn = 10 };

static error_t parse_arg(int key, char *arg, struct argp_state *state)
{
	switch (key) {
	case 'd': {
		char *tok, *save = NULL;
		for (tok = strtok_r(arg, ",", &save); tok;
		     tok = strtok_r(NULL, ",", &save)) {
			if (env.n_devs >= MAX_DEVS) {
				fprintf(stderr, "最多 %d 个设备\n", MAX_DEVS);
				return ARGP_ERR_UNKNOWN;
			}
			env.devs[env.n_devs++] = tok;
		}
		break;
	}
	case 'i':
		env.interval = atoi(arg);
		if (env.interval <= 0)
			argp_usage(state);
		break;
	case 'm':
		if (!strcmp(arg, "hist"))
			env.mode = 0;
		else if (!strcmp(arg, "max"))
			env.mode = 1;
		else if (!strcmp(arg, "top"))
			env.mode = 2;
		else
			argp_usage(state);
		break;
	case 'n':
		env.topn = atoi(arg);
		if (env.topn <= 0)
			argp_usage(state);
		break;
	default:
		return ARGP_ERR_UNKNOWN;
	}
	return 0;
}

static const struct argp argp = {
	.options = opts,
	.parser = parse_arg,
	.doc = "eBPF: 多盘 I/O 各阶段延迟与队列并发 (V/Q/A/I/D/S/C)",
};

/* 信号处理：置退出标志，主循环 sleep 返回后收尾 */
static void handle_sig(int sig) { exiting = 1; }
/* 明细输出的阶段缩写（顺序与 enum STAGE_* 一致） */
static const char *stage_keys[N_STAGES] = { "V2Q", "Q2I", "A2I", "I2D",
					    "D2S", "S2C", "D2C", "Q2C",
					    "V2C" };


/* dev 名缓存，避免每事件扫 sysfs */
static struct {
	__u32 dev;
	char name[32];
} dev_cache[MAX_DEVS];
static int n_cached;

static const char *dev_cached(__u32 dev)
{
	char name[32];

	for (int i = 0; i < n_cached; i++)
		if (dev_cache[i].dev == dev)
			return dev_cache[i].name;
	if (n_cached < MAX_DEVS) {
		dev_name(dev, name, sizeof(name));
		dev_cache[n_cached].dev = dev;
		snprintf(dev_cache[n_cached].name,
			 sizeof(dev_cache[n_cached].name), "%s", name);
		return dev_cache[n_cached++].name;
	}
	return "?";
}

static const char *fmt_ns(__u64 ns, char *buf, size_t len)
{
	if (ns >= 1000000000ULL)
		snprintf(buf, len, "%.2fs", ns / 1e9);
	else if (ns >= 1000000ULL)
		snprintf(buf, len, "%.2fms", ns / 1e6);
	else if (ns >= 1000ULL)
		snprintf(buf, len, "%.1fus", ns / 1e3);
	else
		snprintf(buf, len, "%lluns", (unsigned long long)ns);
	return buf;
}

/* 打印一条慢请求明细：设备、读写、LBA/长度、总延迟与全部非零阶段耗时 */
static void print_evt(const struct slow_evt *e)
{
	char buf[2][16];
	char s[512];
	int n;

	n = snprintf(s, sizeof(s), "  %s %c sec=%llu len=%u total=%s |",
		     dev_cached(e->dev), "RWO"[e->rw & 3],
		     (unsigned long long)e->sector, e->bytes,
		     fmt_ns(e->total, buf[0], sizeof(buf[0])));
	if (n < 0)
		return;
	for (int i = 0; i < N_STAGES; i++) {
		if (!e->d[i] || (size_t)n >= sizeof(s) - 8)
			continue;
		n += snprintf(s + n, sizeof(s) - n, " %s=%s", stage_keys[i],
			      fmt_ns(e->d[i], buf[1], sizeof(buf[1])));
		if (n < 0)
			break;
	}
	printf("%s\n", s);
}

/* top 模式事件缓冲 */
static struct slow_evt *evbuf;
static int evn, evcap;

static int evt_cmp(const void *a, const void *b)
{
	const struct slow_evt *x = a, *y = b;

	if (x->total < y->total)
		return 1;
	if (x->total > y->total)
		return -1;
	return 0;
}

/* ringbuf 回调：max 模式即时打印；top 模式入缓冲，周期统一排序输出 */
static int on_evt(void *ctx, void *data, size_t sz)
{
	const struct slow_evt *e = data;

	if (sz < sizeof(*e))
		return 0;
	if (env.mode == 1) {
		print_evt(e);
	} else if (env.mode == 2) {
		if (evn == evcap) {
			int cap = evcap ? evcap * 2 : 256;
			struct slow_evt *nb = realloc(evbuf,
						      cap * sizeof(*nb));

			if (!nb)
				return -1;
			evbuf = nb;
			evcap = cap;
		}
		evbuf[evn++] = *e;
	}
	return 0;
}

/* 本周期 topN：按总延迟降序打印，并把上报阈值抬到第 N 名（单调不减） */
static void print_topN(struct nvme_latency_bpf *skel, __u64 *thresh)
{
	__u32 zero = 0;
	int n;

	if (!evn)
		return;
	qsort(evbuf, evn, sizeof(*evbuf), evt_cmp);
	n = evn < env.topn ? evn : env.topn;
	printf("  ---- 本周期 top %d（共 %d 条超阈值）----\n", n, evn);
	for (int i = 0; i < n; i++) {
		printf("  #%d", i + 1);
		print_evt(&evbuf[i]);
	}
	if (evn >= env.topn && evbuf[n - 1].total > *thresh) {
		*thresh = evbuf[n - 1].total;
		bpf_map__update_elem(skel->maps.threshold, &zero, sizeof(zero),
				     thresh, sizeof(*thresh), 0);
	}
	evn = 0;
}

/* 返回内核 dev_t（major<<20|minor），失败返回 0 */
static unsigned resolve_dev(const char *name)
{
	char path[256];
	struct stat st;
	unsigned maj, min;
	FILE *f;

	snprintf(path, sizeof(path), "/dev/%s", name);
	if (stat(path, &st) == 0 && S_ISBLK(st.st_rdev))
		return (unsigned)(major(st.st_rdev) << 20 | minor(st.st_rdev));
	/* /dev 节点缺失（受限 devtmpfs/容器）时改读 sysfs 的 MAJ:MIN */
	snprintf(path, sizeof(path), "/sys/class/block/%s/dev", name);
	f = fopen(path, "r");
	if (f) {
		if (fscanf(f, "%u:%u", &maj, &min) == 2) {
			fclose(f);
			return maj << 20 | min;
		}
		fclose(f);
	}
	fprintf(stderr, "不是块设备或不存在: /dev/%s\n", name);
	return 0;
}

/* log2 直方图差分 */
static void diff_bucket(unsigned long long *out, const unsigned long long *cur,
			const unsigned long long *prev)
{
	for (int b = 0; b < N_BUCKETS; b++)
		out[b] = cur[b] > prev[b] ? cur[b] - prev[b] : 0;
}

/* 分位数（桶 [2^b,2^(b+1)) 线性插值）；us=true 时输出微秒 */
static double percentile_raw(const unsigned long long *buckets, double target,
			     int us)
{
	unsigned long long total = 0, cum = 0;

	for (int b = 0; b < N_BUCKETS; b++)
		total += buckets[b];
	if (!total)
		return 0.0;
	for (int b = 0; b < N_BUCKETS; b++) {
		if (!buckets[b])
			continue;
		double lo = b ? (double)(1ULL << b) : 1.0;
		double span = b ? (double)(1ULL << b) : 1.0;
		if (cum + buckets[b] >= target) {
			double frac = (target - cum) / buckets[b];
			return (lo + frac * span) / (us ? 1000.0 : 1.0);
		}
		cum += buckets[b];
	}
	return (double)(1ULL << (N_BUCKETS - 1)) / (us ? 1000.0 : 1.0);
}

static double percentile(const unsigned long long *buckets, double target)
{
	return percentile_raw(buckets, target, 1);
}
/* 周期报告：每读/写方向一张表，输出各阶段 COUNT/AVG/P50/P99/MAX，
 * 末行 DEPTH 为 S 时采样的在途请求数分布（AVG 即平均队列长度，
 * MAX 为启动以来峰值，其余数值为本周期） */
static void print_device_report(const struct hists *prev, const struct hists *cur)
{
	for (int rw = 0; rw < N_RW; rw++) {
		int any = 0;

		for (int s = 0; s < N_STAGES; s++)
			if (cur->count[rw][s] > prev->count[rw][s])
				any = 1;
		if (cur->depth_sum[rw] > prev->depth_sum[rw])
			any = 1;
		if (!any)
			continue;
		printf("--- %s ---\n", rw_names[rw]);
		printf("%-5s %-20s %8s %10s %10s %10s %10s\n", "STAGE", "说明",
		       "COUNT", "AVG(us)", "P50(us)", "P99(us)", "MAX(us)");
		for (int s = 0; s < N_STAGES; s++) {
			unsigned long long n =
				cur->count[rw][s] > prev->count[rw][s]
					? cur->count[rw][s] - prev->count[rw][s]
					: 0;
			unsigned long long tn =
				cur->total_ns[rw][s] > prev->total_ns[rw][s]
					? cur->total_ns[rw][s] -
					      prev->total_ns[rw][s]
					: 0;
			unsigned long long buckets[N_BUCKETS];

			if (!n)
				continue;
			diff_bucket(buckets, cur->bucket[rw][s],
				    prev->bucket[rw][s]);
			int bmax = N_BUCKETS - 1;
			while (bmax > 0 && !buckets[bmax])
				bmax--;
			printf("%-5s %-20s %8llu %10.1f %10.1f %10.1f %10.1f\n",
			       stage_names[s], stage_desc[s], n,
			       (double)tn / n / 1000.0, percentile(buckets, n * 0.5),
			       percentile(buckets, n * 0.99),
			       (double)(1ULL << (bmax + 1)) / 1000.0);
		}
		/* 队列并发：S 时采样的在途请求数分布（MAX 为启动以来峰值） */
		if (cur->depth_sum[rw] > prev->depth_sum[rw]) {
			unsigned long long dsum = cur->depth_sum[rw] -
						  prev->depth_sum[rw];
			unsigned long long buckets[N_BUCKETS], dn = 0;

			diff_bucket(buckets, cur->depth[rw], prev->depth[rw]);
			for (int b = 0; b < N_BUCKETS; b++)
				dn += buckets[b];
			if (dn)
				printf("%-5s %-20s %8llu %10.1f %10.1f %10.1f %10.1f\n",
				       "DEPTH", "驱动队列在途数", dn,
				       (double)dsum / dn,
				       percentile_raw(buckets, dn * 0.5, 0),
				       percentile_raw(buckets, dn * 0.99, 0),
				       (double)cur->depth_max[rw]);
		}
	}
}
/* 主流程：解析参数 -> 打开/加载/attach 骨架 -> 主循环（周期直方图 +
 * 明细事件上报），Ctrl-C 退出后释放资源 */
int main(int argc, char **argv)
{
	struct nvme_latency_bpf *skel;
	unsigned targets[MAX_DEVS];
	int n_targets = 0;
	struct hists prev[MAX_DEVS], cur[MAX_DEVS];
	__u32 dev_ids[MAX_DEVS];
	int n_seen = 0;
	int err;
	int kv_maj, kv_min;
	int have_remap;
	struct ring_buffer *rb;
	int mode_armed = 0;
	__u64 top_thresh = 0;

	memset(prev, 0, sizeof(prev));
	memset(cur, 0, sizeof(cur));
	memset(dev_ids, 0, sizeof(dev_ids));

	err = argp_parse(&argp, argc, argv, 0, NULL, NULL);
	if (err)
		return err;

	signal(SIGINT, handle_sig);
	signal(SIGTERM, handle_sig);

	/* libbpf 0.x 不会自动放宽 memlock；内核 <5.11 加载 BPF 受其限制 */
	{
		struct rlimit r = { RLIM_INFINITY, RLIM_INFINITY };

		if (setrlimit(RLIMIT_MEMLOCK, &r))
			fprintf(stderr, "setrlimit(RLIMIT_MEMLOCK): %s\n",
				strerror(errno));
	}

	skel = nvme_latency_bpf__open();
	if (!skel) {
		fprintf(stderr, "open: %s\n", strerror(errno));
		return 1;
	}
	for (int i = 0; i < env.n_devs; i++) {
		unsigned dev = resolve_dev(env.devs[i]);

		if (!dev)
			return 1;
		targets[n_targets++] = dev;
	}
	skel->rodata->filter_all = n_targets == 0;
	if (n_targets)
		printf("只统计 %d 个设备\n", n_targets);
	/* 老 libbpf（<0.6）不识别 "?" 前缀 section，显式指定程序类型，
	 * 否则按 UNSPEC/SOCKET 加载直接 EINVAL */
	{
		struct bpf_program *p;

		bpf_object__for_each_program(p, skel->obj) {
			const char *sec = bpf_program__section_name(p);

			if (sec[0] == '?')
				sec++;
			if (!strncmp(sec, "tp_btf/", 7)) {
				bpf_program__set_type(p, BPF_PROG_TYPE_TRACING);
				bpf_program__set_expected_attach_type(
					p, BPF_TRACE_RAW_TP);
			} else {
				bpf_program__set_type(p, BPF_PROG_TYPE_KPROBE);
			}
		}
	}
	/* A 阶段 tp_btf 需内核 >=5.5、内核 BTF 可用，且 libbpf >=0.7
	 * （0.6 不识别 "?" 前缀 section，解析 attach btf_id 直接失败） */
	kv_maj = kv_min = 0;
	{
		struct utsname u;

		have_remap = uname(&u) == 0 &&
			     sscanf(u.release, "%d.%d", &kv_maj, &kv_min) == 2 &&
			     (kv_maj > 5 || (kv_maj == 5 && kv_min >= 5)) &&
			     !access("/sys/kernel/btf/vmlinux", F_OK) &&
			     (LIBBPF_MAJOR_VERSION > 0 ||
			      LIBBPF_MINOR_VERSION >= 7);
	}
	if (!have_remap) {
		printf("A 阶段 block_bio_remap 禁用（内核/libbpf 不满足）\n");
		bpf_program__set_autoload(skel->progs.tp_block_bio_remap,
					  false);
	}
	err = nvme_latency_bpf__load(skel);
	if (err) {
		fprintf(stderr, "load: %s\n", strerror(-err));
		if (access("/sys/kernel/btf/vmlinux", F_OK))
			fprintf(stderr, "提示: /sys/kernel/btf/vmlinux 不存在，"
				"内核未开启 CONFIG_DEBUG_INFO_BTF，"
				"CO-RE 程序无法加载\n");
		return 1;
	}
	for (int i = 0; i < n_targets; i++) {
		__u8 one = 1;

		bpf_map__update_elem(skel->maps.dev_filter, &targets[i],
				     sizeof(targets[i]), &one, sizeof(one),
				     0);
	}
	/* 逐程序 attach：跳过老内核禁用的 A 阶段，可选 SEC 失败不致命 */
	err = 0;
	{
		struct bpf_program *p;

		bpf_object__for_each_program(p, skel->obj) {
			const char *sec = bpf_program__section_name(p);
			int fd;

			if (!have_remap &&
			    p == skel->progs.tp_block_bio_remap)
				continue;
			fd = attach_prog(p);
			if (fd >= 0)
				continue;
			if (sec[0] == '?') {
				fprintf(stderr, "跳过可选探针 %s (%s)\n",
					bpf_program__name(p), sec);
				continue;
			}
			fprintf(stderr, "attach %s (%s): %s\n",
				bpf_program__name(p), sec, strerror(errno));
			err = -1;
			break;
		}
	}
	if (err)
		return 1;
	printf("已挂载: vfs_read/write(V) submit_bio_noacct(Q) "
	       "blk_mq_insert_request(I) blk_mq_start_request(D) "
	       "*_queue_rq(S,按驱动可选) blk_mq_end_request(C)%s\n"
	       "每 %d 秒输出一次区间统计（按设备分节），Ctrl-C 退出\n",
	       have_remap ? " block_bio_remap(A)"
			  : " (内核 <5.5，无 A 阶段)",
	       env.interval);
	if (env.mode == 1)
		printf("明细模式 max：首周期建立各阶段基线，之后仅打印破纪录请求的完整阶段耗时\n");
	else if (env.mode == 2)
		printf("明细模式 top：首周期建立阈值基线，之后每周期打印 top %d\n",
		       env.topn);
	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_evt, NULL,
			      NULL);
	if (!rb) {
		fprintf(stderr, "ring_buffer__new: %s\n", strerror(errno));
		return 1;
	}

	while (!exiting) {
		__u32 key = 0, next;
		int have;

		sleep(env.interval);
		ring_buffer__poll(rb, 0);
		printf("\n[%lu]", (unsigned long)time(NULL));
		n_seen = 0;
		have = bpf_map__get_next_key(skel->maps.hists, NULL, &next,
					     sizeof(next));
		while (!have && n_seen < MAX_DEVS) {
			__u32 infl;
			__u64 n = 0;
			char name[256];

			bpf_map__lookup_elem(skel->maps.hists, &next,
					     sizeof(next), &cur[n_seen],
					     sizeof(cur[n_seen]), 0);
			dev_ids[n_seen] = next;
			bpf_map__lookup_elem(skel->maps.inflight, &next,
					     sizeof(next), &n, sizeof(n), 0);
			dev_name(next, name, sizeof(name));
			printf("  %s(%u:%u): inflight=%llu", name,
			       next >> 20, next & 0xfffff,
			       (unsigned long long)n);
			(void)infl;
			n_seen++;
			key = next;
			have = bpf_map__get_next_key(skel->maps.hists, &key,
						     &next, sizeof(next));
		}
		printf("\n");
		for (int i = 0; i < n_seen; i++) {
			char name[256] = "";

			dev_name(dev_ids[i], name, sizeof(name));
			printf("\n=== %s (%u:%u) ===\n", name, dev_ids[i] >> 20,
			       dev_ids[i] & 0xfffff);
			print_device_report(&prev[i], &cur[i]);
			prev[i] = cur[i];
		}
		if (env.mode && !mode_armed) {
			__u32 zero = 0, one = (__u32)env.mode;

			/* 首周期基线已建立：启用明细上报；top 模式阈值取
			 * 各设备 V2C/Q2C 基线最大值，避免首期刷屏 */
			bpf_map__update_elem(skel->maps.cfg, &zero,
					     sizeof(zero), &one, sizeof(one),
					     0);
			if (env.mode == 2) {
				__u64 m[N_STAGES];

				for (int i = 0; i < n_seen; i++) {
					if (bpf_map__lookup_elem(
						    skel->maps.stage_max,
						    &dev_ids[i], sizeof(dev_ids[i]),
						    m, sizeof(m), 0))
						continue;
					if (m[STAGE_V2C] > top_thresh)
						top_thresh = m[STAGE_V2C];
					if (!top_thresh &&
					    m[STAGE_Q2C] > top_thresh)
						top_thresh = m[STAGE_Q2C];
				}
				bpf_map__update_elem(skel->maps.threshold,
						     &zero, sizeof(zero),
						     &top_thresh,
						     sizeof(top_thresh), 0);
			}
			mode_armed = 1;
			printf("明细上报已启用\n");
		}
		if (env.mode == 2 && mode_armed)
			print_topN(skel, &top_thresh);
	}
	ring_buffer__free(rb);
	free(evbuf);
	nvme_latency_bpf__destroy(skel);
	return 0;
}
