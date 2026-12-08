// SPDX-License-Identifier: GPL-2.0
// nvme_latency: 多块盘一起监控，周期打印各设备 I/O 阶段延迟与队列深度
#define _GNU_SOURCE
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#include <argp.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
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

#include "nvme_latency.h"
#include "nvme_latency.skel.h"

/* BTF 回调原型有一个额外的前置 data 参数，raw tracepoint 上下文没有它。 */
static int trace_arg(const struct btf *btf, const char *type,
		     const char *pointee_name, int trailing)
{
	const struct btf_type *proto, *arg, *pointee;
	int id, nargs;

	id = btf__find_by_name_kind(btf, type, BTF_KIND_TYPEDEF);
	if (id <= 0)
		return -1;
	id = btf__resolve_type(btf, id);
	if (id <= 0)
		return -1;
	arg = btf__type_by_id(btf, id);
	if (!btf_is_ptr(arg))
		return -1;
	proto = btf__type_by_id(btf, arg->type);
	if (!btf_is_func_proto(proto))
		return -1;
	nargs = btf_vlen(proto) - trailing;
	if (nargs != 2 && nargs != 3)
		return -1;
	arg = btf__type_by_id(btf, btf_params(proto)[nargs - 1].type);
	if (!btf_is_ptr(arg))
		return -1;
	pointee = btf__type_by_id(btf, arg->type);
	if (!btf_is_struct(pointee) ||
	    strcmp(btf__name_by_offset(btf, pointee->name_off), pointee_name))
		return -1;
	return nargs - 2;
}

static int attach_prog(struct bpf_program *prog, struct bpf_link **slot)
{
	struct bpf_link *link = bpf_program__attach(prog);
	int err = libbpf_get_error(link);

	if (err)
		return err;
	*slot = link;
	return 0;
}

static void attach_vfs(struct nvme_latency_bpf *skel)
{
#define ATTACH_VFS(fn)                                                        \
	do {                                                                   \
		int err = attach_prog(skel->progs.krp_v_##fn,                    \
				      &skel->links.krp_v_##fn);                 \
		if (!err)                                                      \
			err = attach_prog(skel->progs.kp_v_##fn,                \
					  &skel->links.kp_v_##fn);             \
		if (err) {                                                     \
			bpf_link__destroy(skel->links.krp_v_##fn);              \
			skel->links.krp_v_##fn = NULL;                         \
			fprintf(stderr, "跳过 VFS 探针 %s: %s\n",             \
				#fn, strerror(-err));                         \
		}                                                              \
	} while (0)

	ATTACH_VFS(vfs_read);
	ATTACH_VFS(vfs_write);
	ATTACH_VFS(vfs_readv);
	ATTACH_VFS(vfs_writev);
	ATTACH_VFS(vfs_iocb_iter_read);
	ATTACH_VFS(vfs_iocb_iter_write);
#undef ATTACH_VFS
}

static const char *attach_insert(struct nvme_latency_bpf *skel, int arg)
{
	int err;

	if (arg == 0) {
		err = attach_prog(skel->progs.raw_block_rq_insert,
				  &skel->links.raw_block_rq_insert);
	} else if (arg == 1) {
		err = attach_prog(skel->progs.raw_block_rq_insert_legacy,
				  &skel->links.raw_block_rq_insert_legacy);
	} else {
		err = -EOPNOTSUPP;
	}
	if (!err)
		return "block_rq_insert";
	fprintf(stderr, "block_rq_insert 挂载不可用 (%s)，尝试 blk_mq_insert_request\n",
		strerror(-err));
	err = attach_prog(skel->progs.kp_blk_mq_insert_request,
			  &skel->links.kp_blk_mq_insert_request);
	if (!err)
		return "blk_mq_insert_request";
	fprintf(stderr, "I 阶段禁用，跳过 Q2I/A2I/I2D（blk_mq_insert_request: %s）\n",
		strerror(-err));
	return "禁用";
}

static volatile sig_atomic_t exiting;

static const char *stage_names[N_STAGES] = {
	"V2Q", "Q2I", "A2I", "I2D", "D2S", "S2C", "D2C", "Q2C", "V2C",
};
static const char *stage_desc[N_STAGES] = {
	"FS处理(V->Q)", "块层到插入(Q->I)", "remap到插入(A->I)",
	"调度到下发(I->D)", "块层到驱动(D->S)", "驱动入口到完成(S->C)",
	"下发到完成(D->C)", "块层总延迟(Q->C)", "VFS总延迟(V->C)",
};
static const char *rw_names[N_RW] = { "READ ", "WRITE", "OTHER" };

/* /sys/dev/block 同时覆盖整盘和分区。 */
static void dev_name(unsigned dev, char *buf, size_t len)
{
	char path[64], target[512];
	ssize_t n;
	char *name;

	buf[0] = '\0';
	snprintf(path, sizeof(path), "/sys/dev/block/%u:%u", dev >> 20,
		 dev & 0xfffff);
	n = readlink(path, target, sizeof(target) - 1);
	if (n < 0)
		return;
	target[n] = '\0';
	name = strrchr(target, '/');
	snprintf(buf, len, "%.*s", (int)(len - 1), name ? name + 1 : target);
}

static bool read_sysfs_uint(const char *path, unsigned *n)
{
	FILE *file = fopen(path, "r");
	bool ok;

	if (!file)
		return false;
	ok = fscanf(file, "%u", n) == 1;
	fclose(file);
	return ok;
}

static void print_queue_limits(__u32 dev)
{
	char disk[64], mq_path[80], path[384];
	unsigned nr_requests, hw_queues = 0, tag_queues = 0;
	unsigned min_tags = 0, max_tags = 0, partition;
	struct dirent *entry;
	bool have_nr_requests;
	DIR *mq;

	snprintf(disk, sizeof(disk), "/sys/dev/block/%u:%u", dev >> 20,
		 dev & 0xfffff);
	snprintf(path, sizeof(path), "%s/partition", disk);
	if (read_sysfs_uint(path, &partition))
		strcat(disk, "/..");
	snprintf(path, sizeof(path), "%s/queue/nr_requests", disk);
	have_nr_requests = read_sysfs_uint(path, &nr_requests);
	snprintf(mq_path, sizeof(mq_path), "%s/mq", disk);
	mq = opendir(mq_path);
	if (mq) {
		while ((entry = readdir(mq))) {
			unsigned tags;

			if (entry->d_name[strspn(entry->d_name, "0123456789")])
				continue;
			hw_queues++;
			snprintf(path, sizeof(path), "%s/%s/nr_tags", mq_path, entry->d_name);
			if (!read_sysfs_uint(path, &tags))
				continue;
			if (!tag_queues || tags < min_tags)
				min_tags = tags;
			if (tags > max_tags)
				max_tags = tags;
			tag_queues++;
		}
		closedir(mq);
	}
	if (!have_nr_requests && !hw_queues)
		return;
	printf("QUEUE_LIMITS");
	if (have_nr_requests)
		printf("  nr_requests=%u", nr_requests);
	if (hw_queues)
		printf("  hw_queues=%u", hw_queues);
	if (hw_queues && tag_queues == hw_queues) {
		printf("  tags/hctx=%u", min_tags);
		if (min_tags != max_tags)
			printf("..%u", max_tags);
	}
	printf("\n");
}

static void print_queue_count(const char *name, const __s64 *counts, bool available)
{
	__s64 total = 0;

	printf("  %s=", name);
	if (!available) {
		printf("N/A");
		return;
	}
	for (int rw = 0; rw < N_RW; rw++) {
		if (counts[rw] < 0 || counts[rw] > MAX_TRACKED_REQUESTS) {
			printf("无效");
			return;
		}
		total += counts[rw];
	}
	if (total > MAX_TRACKED_REQUESTS) {
		printf("无效");
		return;
	}
	printf("%lld (R=%lld W=%lld O=%lld)", total, counts[0], counts[1], counts[2]);
}

static void remember_device(__u32 dev, __u32 *ids, int *n_seen)
{
	for (int i = 0; i < *n_seen; i++)
		if (ids[i] == dev)
			return;
	if (*n_seen < MAX_DEVS)
		ids[(*n_seen)++] = dev;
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

/* 延迟分位数（桶 [2^b,2^(b+1)) 线性插值，单位微秒）。 */
static double percentile(const unsigned long long *buckets, double target)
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
			return (lo + frac * span) / 1000.0;
		}
		cum += buckets[b];
	}
	return (double)(1ULL << (N_BUCKETS - 1)) / 1000.0;
}

static unsigned long long depth_percentile(const unsigned long long *buckets,
					   double target)
{
	unsigned long long cum = 0;

	for (int b = 0; b < N_BUCKETS; b++) {
		cum += buckets[b];
		if (cum < target)
			continue;
		if (b < DEPTH_LINEAR_BUCKETS)
			return b + 1;
		if (b == DEPTH_LINEAR_BUCKETS)
			return DEPTH_LINEAR_BUCKETS + 1;
		return 1ULL << (b - DEPTH_LINEAR_BUCKETS + DEPTH_LOG_BASE);
	}
	return 0;
}
/* 延迟单位为微秒，DEPTH 单独以请求数展示。 */
static void print_device_report(const struct hists *prev, const struct hists *cur)
{
	for (int rw = 0; rw < N_RW; rw++) {
		int any = 0;

		for (int s = 0; s < N_STAGES; s++)
			if (cur->count[rw][s] > prev->count[rw][s])
				any = 1;
		if (memcmp(cur->depth[rw], prev->depth[rw], sizeof(cur->depth[rw])))
			any = 1;
		if (!any)
			continue;
		printf("--- %s ---\n", rw_names[rw]);
		printf("%-5s %-20s %8s %10s %10s %10s %10s\n", "STAGE", "说明",
		       "COUNT", "AVG(us)", "P50(us)", "P99(us)", "MAX上界(us)");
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
			       (double)(1ULL << bmax) * 2.0 / 1000.0);
		}
		{
			unsigned long long dsum = cur->depth_sum[rw] -
						  prev->depth_sum[rw];
			unsigned long long buckets[N_BUCKETS], dn = 0;

			diff_bucket(buckets, cur->depth[rw], prev->depth[rw]);
			for (int b = 0; b < N_BUCKETS; b++)
				dn += buckets[b];
			if (dn)
				printf("DEPTH (请求数)  COUNT=%llu AVG=%.1f P50=%llu P99=%llu MAX=%llu\n",
				       dn, (double)dsum / dn,
				       depth_percentile(buckets, dn * 0.5),
				       depth_percentile(buckets, dn * 0.99),
				       cur->depth_max[rw]);
			else
				printf("DEPTH (请求数)  COUNT=0\n");
		}
	}
}
static void print_vfs_read_report(struct bpf_map *map, struct vfs_read_counts *per_cpu,
				  int n_cpus, struct vfs_read_counts *prev)
{
	struct vfs_read_counts cur = {}, delta;
	__u64 total = 0, with_bio, no_bio, buffered;
	__u32 zero = 0;

	if (!per_cpu || bpf_map__lookup_elem(map, &zero, sizeof(zero), per_cpu,
					     n_cpus * sizeof(*per_cpu), 0)) {
		printf("VFS_READ (全机)  N/A\n");
		return;
	}
	for (int cpu = 0; cpu < n_cpus; cpu++)
		for (int r = 0; r < N_VFS_READ_RESULTS; r++)
			cur.count[r] += per_cpu[cpu].count[r];
	for (int r = 0; r < N_VFS_READ_RESULTS; r++) {
		delta.count[r] = cur.count[r] - prev->count[r];
		total += delta.count[r];
	}
	*prev = cur;
	with_bio = delta.count[VFS_READ_WITH_BIO];
	no_bio = delta.count[VFS_READ_NO_BIO];
	buffered = with_bio + no_bio;
	printf("VFS_READ (全机)  TOTAL=%llu BUFFERED_OK=%llu WITH_BIO=%llu NO_BIO=%llu NO_BIO%%=",
	       total, buffered, with_bio, no_bio);
	if (buffered)
		printf("%.1f%%", 100.0 * no_bio / buffered);
	else
		printf("N/A");
	printf("  DIRECT_OK=%llu OTHER_FILE=%llu RET_LE_ZERO=%llu UNPAIRED=%llu\n",
	       delta.count[VFS_READ_DIRECT], delta.count[VFS_READ_OTHER_FILE],
	       delta.count[VFS_READ_NO_DATA], delta.count[VFS_READ_UNPAIRED]);
}

/* 主流程：解析参数 -> 打开/加载/attach 骨架 -> 主循环（周期直方图 +
 * 明细事件上报），Ctrl-C 退出后释放资源 */
int main(int argc, char **argv)
{
	struct nvme_latency_bpf *skel;
	unsigned targets[MAX_DEVS];
	int n_targets = 0;
	struct hists prev[MAX_DEVS], cur;
	struct vfs_read_counts vfs_prev = {}, *vfs_per_cpu = NULL;
	int n_cpus = 0;
	__u32 dev_ids[MAX_DEVS];
	int n_seen = 0;
	int err;
	bool have_remap = false, have_waiting;
	struct btf *btf;
	int insert_arg = -1, requeue_arg = -1, queue_arg = -1, split_arg = -1;
	const char *insert_probe, *complete_probe = "block_rq_complete";
	const char *queue_probe = "block_bio_queue";
	struct ring_buffer *rb;
	int mode_armed = 0;
	__u64 top_thresh = 0;

	memset(prev, 0, sizeof(prev));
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
			goto fail;
		targets[n_targets++] = dev;
		remember_device(dev, dev_ids, &n_seen);
	}
	skel->rodata->filter_all = n_targets == 0;
	skel->rodata->direct_open_flag = O_DIRECT;
	if (n_targets)
		printf("只统计 %d 个设备\n", n_targets);
#ifdef HAVE_BTF__LOAD_VMLINUX_BTF
	btf = btf__load_vmlinux_btf();
#else
	btf = libbpf_find_kernel_btf();
#endif
	if (!libbpf_get_error(btf)) {
		insert_arg = trace_arg(btf, "btf_trace_block_rq_insert", "request", 0);
		requeue_arg = trace_arg(btf, "btf_trace_block_rq_requeue", "request", 0);
		queue_arg = trace_arg(btf, "btf_trace_block_bio_queue", "bio", 0);
		split_arg = trace_arg(btf, "btf_trace_block_split", "bio", 1);
		have_remap = (LIBBPF_MAJOR_VERSION > 0 || LIBBPF_MINOR_VERSION >= 7) &&
			     btf__find_by_name_kind(btf, "btf_trace_block_bio_remap",
						    BTF_KIND_TYPEDEF) > 0;
		btf__free(btf);
	}
	if (!have_remap)
		printf("A 阶段 block_bio_remap 禁用（内核/libbpf 不满足）\n");
	bpf_program__set_autoload(skel->progs.tp_block_bio_remap, have_remap);
	bpf_program__set_autoload(skel->progs.raw_block_rq_insert,
				  insert_arg == 0);
	bpf_program__set_autoload(skel->progs.raw_block_rq_insert_legacy,
				  insert_arg == 1);
	bpf_program__set_autoload(skel->progs.raw_block_rq_requeue,
				  requeue_arg == 0);
	bpf_program__set_autoload(skel->progs.raw_block_rq_requeue_legacy,
				  requeue_arg == 1);
	bpf_program__set_autoload(skel->progs.raw_block_bio_queue,
				  queue_arg == 0);
	bpf_program__set_autoload(skel->progs.raw_block_bio_queue_legacy,
				  queue_arg == 1);
	bpf_program__set_autoload(skel->progs.raw_block_split, split_arg == 0);
	bpf_program__set_autoload(skel->progs.raw_block_split_legacy, split_arg == 1);
	err = nvme_latency_bpf__load(skel);
	if (err) {
		fprintf(stderr, "load: %s\n", strerror(-err));
		if (access("/sys/kernel/btf/vmlinux", F_OK))
			fprintf(stderr, "提示: /sys/kernel/btf/vmlinux 不存在，"
				"内核未开启 CONFIG_DEBUG_INFO_BTF，"
				"CO-RE 程序无法加载\n");
		goto fail;
	}
	for (int i = 0; i < n_targets; i++) {
		__u8 one = 1;

		bpf_map__update_elem(skel->maps.dev_filter, &targets[i],
				     sizeof(targets[i]), &one, sizeof(one),
				     0);
	}
	err = attach_prog(skel->progs.raw_block_rq_complete,
			  &skel->links.raw_block_rq_complete);
	if (err) {
		fprintf(stderr, "block_rq_complete 挂载不可用 (%s)，"
			"尝试 blk_mq_end_request（仅单个完成）\n", strerror(-err));
		err = attach_prog(skel->progs.kp_blk_mq_end_request,
				  &skel->links.kp_blk_mq_end_request);
		if (err) {
			fprintf(stderr, "blk_mq_end_request 挂载失败: %s\n",
				strerror(-err));
			goto fail;
		}
		complete_probe = "blk_mq_end_request";
	}
	err = -EOPNOTSUPP;
	if (queue_arg == 0)
		err = attach_prog(skel->progs.raw_block_bio_queue,
				  &skel->links.raw_block_bio_queue);
	else if (queue_arg == 1)
		err = attach_prog(skel->progs.raw_block_bio_queue_legacy,
				  &skel->links.raw_block_bio_queue_legacy);
	if (err) {
		fprintf(stderr, "block_bio_queue 挂载不可用 (%s)，尝试 submit_bio_noacct\n",
			strerror(-err));
		err = attach_prog(skel->progs.kp_submit_bio_noacct,
				  &skel->links.kp_submit_bio_noacct);
		if (err) {
			fprintf(stderr, "submit_bio_noacct 挂载失败: %s\n",
				strerror(-err));
			goto fail;
		}
		queue_probe = "submit_bio_noacct";
	}
	insert_probe = attach_insert(skel, insert_arg);
	/* 将挂载返回的 link 交给 skeleton，退出时统一释放。 */
	for (int i = 0; i < skel->skeleton->prog_cnt; i++) {
		struct bpf_prog_skeleton *entry = &skel->skeleton->progs[i];
		struct bpf_program *p = *entry->prog;
		const char *sec = bpf_program__section_name(p);
		const char *name = bpf_program__name(p);

		if (!bpf_program__autoload(p) ||
		    !strncmp(name, "kp_v_", 5) || !strncmp(name, "krp_v_", 6) ||
		    p == skel->progs.raw_block_bio_queue ||
		    p == skel->progs.raw_block_bio_queue_legacy ||
		    p == skel->progs.kp_submit_bio_noacct ||
		    p == skel->progs.raw_block_rq_complete ||
		    p == skel->progs.kp_blk_mq_end_request ||
		    p == skel->progs.raw_block_rq_insert ||
		    p == skel->progs.raw_block_rq_insert_legacy ||
		    p == skel->progs.kp_blk_mq_insert_request)
			continue;
		err = attach_prog(p, entry->link);
		if (!err)
			continue;
		if (p == skel->progs.tp_block_bio_remap ||
		    p == skel->progs.kp_blk_mq_free_request ||
		    p == skel->progs.kp_bio_uninit ||
		    p == skel->progs.raw_vfs_sys_exit ||
		    p == skel->progs.raw_vfs_task_exit ||
		    p == skel->progs.raw_block_split ||
		    p == skel->progs.raw_block_split_legacy ||
		    p == skel->progs.raw_block_rq_requeue ||
		    p == skel->progs.raw_block_rq_requeue_legacy ||
		    !strncmp(name, "kp_s_", 5)) {
			fprintf(stderr, "跳过可选探针 %s (%s): %s\n",
				name, sec, strerror(-err));
			continue;
		}
		fprintf(stderr, "attach %s (%s): %s\n",
			name, sec, strerror(-err));
		goto fail;
	}
	have_waiting = skel->links.kp_blk_mq_free_request &&
		       (skel->links.raw_block_rq_insert ||
			skel->links.raw_block_rq_insert_legacy ||
			skel->links.kp_blk_mq_insert_request);
	if (!have_waiting)
		fprintf(stderr, "等待队列统计不可用，需要 I 阶段和 blk_mq_free_request 探针\n");
	attach_vfs(skel);
	if (skel->links.krp_v_vfs_read || skel->links.krp_v_vfs_readv ||
	    skel->links.krp_v_vfs_iocb_iter_read) {
		n_cpus = libbpf_num_possible_cpus();
		if (n_cpus > 0)
			vfs_per_cpu = calloc(n_cpus, sizeof(*vfs_per_cpu));
		if (!vfs_per_cpu)
			fprintf(stderr, "无法分配 VFS 读统计缓冲区\n");
	}
	if (!skel->links.raw_block_rq_requeue &&
	    !skel->links.raw_block_rq_requeue_legacy)
		fprintf(stderr, "block_rq_requeue 未挂载，在途计数将保留到请求完成\n");
	if (!skel->links.raw_block_split && !skel->links.raw_block_split_legacy)
		fprintf(stderr, "block_split 未挂载，拆分后的 bio 可能缺少 Q 时间戳\n");
	printf("已挂载: %s(Q)%s blk_mq_start_request(D) "
	       "%s(C)，I 阶段: %s\n"
	       "每 %d 秒输出一次区间统计（按设备分节），Ctrl-C 退出\n",
	       queue_probe, skel->links.tp_block_bio_remap ? " block_bio_remap(A)" : "",
	       complete_probe, insert_probe,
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
		goto fail;
	}

	while (!exiting) {
		__u32 key = 0, next;
		int have;

		sleep(env.interval);
		ring_buffer__poll(rb, 0);
		printf("\n[%lu]\n", (unsigned long)time(NULL));
		print_vfs_read_report(skel->maps.vfs_reads, vfs_per_cpu, n_cpus, &vfs_prev);
		have = bpf_map__get_next_key(skel->maps.queues, NULL, &next,
					     sizeof(next));
		for (int i = 0; !have && i < MAX_DEVS; i++) {
			remember_device(next, dev_ids, &n_seen);
			key = next;
			have = bpf_map__get_next_key(skel->maps.queues, &key,
						     &next, sizeof(next));
		}
		for (int i = 0; i < n_seen; i++) {
			__u32 dev = dev_ids[i];
			struct queue_counts counts = {};
			char name[256];

			dev_name(dev, name, sizeof(name));
			bpf_map__lookup_elem(skel->maps.queues, &dev, sizeof(dev),
					     &counts, sizeof(counts), 0);
			printf("\n=== %s (%u:%u) ===\n", name, dev >> 20, dev & 0xfffff);
			printf("QUEUES (请求数)");
			print_queue_count("waiting", counts.waiting, have_waiting);
			print_queue_count("inflight", counts.inflight, true);
			printf("\n");
			print_queue_limits(dev);
			if (bpf_map__lookup_elem(skel->maps.hists, &dev, sizeof(dev),
						 &cur, sizeof(cur), 0))
				continue;
			print_device_report(&prev[i], &cur);
			prev[i] = cur;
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
	free(vfs_per_cpu);
	free(evbuf);
	nvme_latency_bpf__destroy(skel);
	return 0;

fail:
	free(vfs_per_cpu);
	nvme_latency_bpf__destroy(skel);
	return 1;
}
