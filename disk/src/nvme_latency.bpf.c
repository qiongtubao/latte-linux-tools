// SPDX-License-Identifier: GPL-2.0
// 块层 I/O 各阶段延迟：V(VFS 提交) -> Q(块层) -> [A(remap,仅DM)] -> I -> D -> S -> C
// 按设备分桶统计；同时采样驱动队列在途请求数（并发深度）。
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "nvme_latency.h"

char LICENSE[] SEC("license") = "GPL";

/* REQ_OP_BITS 不在 BTF 里，上游 blk-mq.h 同值 */
#define REQ_OP_BITS 6
#define REQ_OP_MASK ((1U << REQ_OP_BITS) - 1)

/* 1 = 跟踪所有设备；0 = 只跟踪 dev_filter 白名单 */
volatile const __u8 filter_all = 1;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32); /* dev_t */
	__type(value, __u8);
} dev_filter SEC(".maps");

static __always_inline int dev_allowed(__u32 dev)
{
	__u8 *ok;

	if (filter_all)
		return 1;
	ok = bpf_map_lookup_elem(&dev_filter, &dev);
	return ok && *ok;
}

/* VFS 时间戳：每任务最近一次 vfs_read/write 进入时刻 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32); /* pid */
	__type(value, __u64);
} vfs_ts SEC(".maps");

/* V/A 时间戳按 (dev, sector, bytes, rw) 记录。
 * merge/split 后 key 会变（记不到），I 阶段查不到就置 0。 */
struct bio_key {
	__u32 dev;
	__u32 rw;
	__u32 bytes;
	__u32 _pad;
	__u64 sector;
};

struct bio_ts {
	__u64 t_v;
	__u64 t_q;
	__u64 t_a; /* remap 时刻，仅 DM */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct bio_key);
	__type(value, struct bio_ts);
} bio_ts SEC(".maps");

/* 请求生命周期状态，按 request 指针（内核对象地址）跟踪 */
struct rq_info {
	__u64 t_v; /* V：VFS 读写入口时刻（无则 0） */
	__u64 t_q; /* Q：submit_bio_noacct 时刻 */
	__u64 t_a; /* A：block_bio_remap 时刻（仅 DM 层叠） */
	__u64 t_i; /* I：请求进入调度队列的时刻 */
	__u64 t_d; /* D：blk_mq_start_request 时刻 */
	__u64 t_s; /* S：驱动 queue_rq 时刻 */
	__u32 dev; /* dev_t（major<<20|minor） */
	__u32 rw;  /* 0=read 1=write 2=other */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, struct rq_info);
} rq_map SEC(".maps");

/* 驱动队列在途计数，key = dev_t */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u64);
} inflight SEC(".maps");

/* 统计直方图，按设备分桶 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32); /* dev_t */
	__type(value, struct hists);
} hists SEC(".maps");

/* 直方图太大，不能在 BPF 栈上构造初值。 */
static const struct hists empty_hist = {};

static __always_inline struct hists *get_device_hist(__u32 dev)
{
	struct hists *h = bpf_map_lookup_elem(&hists, &dev);

	if (h)
		return h;
	/* 并发执行时保留其他 CPU 已创建的直方图及其样本。 */
	bpf_map_update_elem(&hists, &dev, &empty_hist, BPF_NOEXIST);
	return bpf_map_lookup_elem(&hists, &dev);
}

/* 明细模式：0=hist 直方图（默认）1=max 破纪录即报 2=top 阈值上报 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64); /* 模式值 */
} cfg SEC(".maps");

/* max 模式：每设备每阶段运行最大值（ns） */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u64[N_STAGES]);
} stage_max SEC(".maps");

/* top/max 模式的明细上报 */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

/* top 模式上报阈值（ns），用户态随 topN 动态抬高 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} threshold SEC(".maps");

/* floor(log2(v))，v=0 视为 0。无循环、无前跳的实现：每步之后 x 的
 * 上界递减可被 5.10 verifier 静态证明（goto 版在低 32 位路径上
 * 跳过归约分支，x 带满 32 位掩码汇入后续分支，精度回溯失败报
 * unbounded memory access，且桶号算错）。 */
static __always_inline __u32 log2_u64(__u64 v)
{
	__u32 b = 0;
	__u32 x;

	x = (__u32)(v >> 32);
	if (x)
		b = 32;
	else
		x = (__u32)v;
	if (x > 0xffff) {
		x >>= 16;
		b += 16;
	}
	if (x > 0xff) {
		x >>= 8;
		b += 8;
	}
	if (x > 0xf) {
		x >>= 4;
		b += 4;
	}
	if (x > 0x3) {
		x >>= 2;
		b += 2;
	}
	if (x > 0x1)
		b += 1;
	return b;
}

/* 全局 BPF 子程序由 verifier 独立校验，避免各阶段的分桶分支叠加。
 * 参数范围须在子程序内检查。stage 用 64 位，让 5.10 verifier 能将
 * 检查得到的上界用于后续的 map 偏移计算。 */
__noinline int hist_add(__u32 dev, __u32 rw, __u64 stage, __u64 ns)
{
	struct hists *h;

	if (stage >= N_STAGES || !ns)
		return 0;
	h = get_device_hist(dev);
	if (!h)
		return 0;
	/* rw 经 hash map 中转后 verifier 丢失 rw_of 的 0..2 界，须重钳，
	 * 否则 h->*[*][...] 的相对偏移无界，load 时报 unbounded access */
	if (rw > 2)
		rw = 2;
	h->count[rw][stage]++;
	h->total_ns[rw][stage] += ns;
	h->bucket[rw][stage][log2_u64(ns) & (N_BUCKETS - 1)]++;
	return 0;
}

static __always_inline __u32 rw_of(__u32 cmd_flags)
{
	__u32 op = cmd_flags & REQ_OP_MASK;

	if (op == REQ_OP_READ)
		return 0;
	if (op == REQ_OP_WRITE)
		return 1;
	return 2;
}

/* 用 CO-RE 类型变体声明两套字段，使任一布局的 vmlinux.h 都能编译。 */
struct bio___bdev {
	struct block_device *bi_bdev;
} __attribute__((preserve_access_index));

struct bio___disk {
	struct gendisk *bi_disk;
} __attribute__((preserve_access_index));

struct request___bdev {
	struct block_device *part;
} __attribute__((preserve_access_index));

struct request___disk {
	struct gendisk *rq_disk;
} __attribute__((preserve_access_index));

static __always_inline __u32 dev_of_bdev(struct block_device *bdev)
{
	return (__u32)BPF_CORE_READ(bdev, bd_dev);
}

static __always_inline __u32 dev_of_disk(struct gendisk *disk)
{
	if (!disk)
		return 0;
	return ((__u32)BPF_CORE_READ(disk, major) << 20) |
	       (__u32)BPF_CORE_READ(disk, first_minor);
}

static __always_inline __u32 dev_of_bio(struct bio *bio)
{
	struct bio___bdev *bdev_bio = (void *)bio;
	struct bio___disk *disk_bio = (void *)bio;

	if (bpf_core_field_exists(bdev_bio->bi_bdev))
		return dev_of_bdev(BPF_CORE_READ(bdev_bio, bi_bdev));

	/* 旧块层的 bio_dev() 使用整盘设备号，与 rq_disk 一致。 */
	return dev_of_disk(BPF_CORE_READ(disk_bio, bi_disk));
}

static __always_inline __u32 dev_of_rq(struct request *rq)
{
	struct request___bdev *bdev_rq = (void *)rq;
	struct request___disk *disk_rq = (void *)rq;
	struct bio___bdev *bio = 0;

	/* 两种布局都有 request.part，旧布局的 part 指向 hd_struct。 */
	if (bpf_core_field_exists(bio->bi_bdev))
		return dev_of_bdev(BPF_CORE_READ(bdev_rq, part));

	return dev_of_disk(BPF_CORE_READ(disk_rq, rq_disk));
}

/* V: VFS 层读写入口，记每任务时间戳（可选挂载，符号缺失跳过） */
#define DEF_V_PROBE(fn)                                        \
	SEC("kprobe/" #fn)                                     \
	int BPF_KPROBE(kp_v_##fn)                              \
	{                                                      \
		__u64 ts = bpf_ktime_get_ns();                 \
		__u32 pid = (u32)bpf_get_current_pid_tgid();   \
							       \
		bpf_map_update_elem(&vfs_ts, &pid, &ts, BPF_ANY); \
		return 0;                                      \
	}

DEF_V_PROBE(vfs_read)
DEF_V_PROBE(vfs_write)
DEF_V_PROBE(vfs_readv)
DEF_V_PROBE(vfs_writev)

/* Q: bio 进入块层 */
SEC("kprobe/submit_bio_noacct")
int BPF_KPROBE(kp_submit_bio_noacct, struct bio *bio)
{
	struct bio_key k = {};
	struct bio_ts t = {};
	__u32 pid = (u32)bpf_get_current_pid_tgid();
	__u64 *v;

	k.dev = dev_of_bio(bio);
	k.sector = BPF_CORE_READ(bio, bi_iter.bi_sector);
	k.bytes = BPF_CORE_READ(bio, bi_iter.bi_size);
	k.rw = rw_of(BPF_CORE_READ(bio, bi_opf) & REQ_OP_MASK);
	if (!dev_allowed(k.dev))
		return 0;
	v = bpf_map_lookup_elem(&vfs_ts, &pid);
	if (v)
		t.t_v = *v;
	t.t_q = bpf_ktime_get_ns();
	bpf_map_update_elem(&bio_ts, &k, &t, BPF_NOEXIST);
	return 0;
}

/* A: remap（仅 device-mapper 层叠触发；底层设备的新 key 下记录 remap 时刻） */
SEC("tp_btf/block_bio_remap")
int BPF_PROG(tp_block_bio_remap, struct bio *bio, dev_t dev, sector_t from)
{
	struct bio_key k = {};
	struct bio_ts *t;
	__u64 now = bpf_ktime_get_ns();

	k.dev = dev_of_bio(bio);
	k.sector = BPF_CORE_READ(bio, bi_iter.bi_sector);
	k.bytes = BPF_CORE_READ(bio, bi_iter.bi_size);
	k.rw = rw_of(BPF_CORE_READ(bio, bi_opf) & REQ_OP_MASK);
	if (!dev_allowed(k.dev))
		return 0;
	t = bpf_map_lookup_elem(&bio_ts, &k);
	if (t) {
		t->t_a = now;
	} else {
		struct bio_ts nt = {};

		nt.t_a = now;
		bpf_map_update_elem(&bio_ts, &k, &nt, BPF_NOEXIST);
	}
	return 0;
}

/* 将 bio 时间戳转移到请求。未匹配的请求仍可统计后续阶段。 */
static __always_inline void init_rq(struct rq_info *info, struct request *rq)
{
	struct bio_key k = {};
	struct bio_ts *t;

	info->rw = rw_of(BPF_CORE_READ(rq, cmd_flags));
	k.dev = info->dev;
	k.rw = info->rw;
	k.bytes = BPF_CORE_READ(rq, __data_len);
	k.sector = BPF_CORE_READ(rq, __sector);
	t = bpf_map_lookup_elem(&bio_ts, &k);
	if (t) {
		info->t_v = t->t_v;
		info->t_q = t->t_q;
		info->t_a = t->t_a;
		bpf_map_delete_elem(&bio_ts, &k);
	}
}

/* I: 请求进入调度器队列 */
static __always_inline int record_insert(struct request *rq)
{
	struct rq_info new = {};
	__u64 key = (__u64)rq;

	new.dev = dev_of_rq(rq);
	if (!dev_allowed(new.dev))
		return 0;
	new.t_i = bpf_ktime_get_ns();
	init_rq(&new, rq);
	bpf_map_update_elem(&rq_map, &key, &new, BPF_ANY);
	return 0;
}

SEC("raw_tracepoint/block_rq_insert")
int BPF_PROG(raw_block_rq_insert, struct request *rq)
{
	return record_insert(rq);
}

/* 旧 tracepoint 原型在 request 前还有一个 request_queue 参数。 */
SEC("raw_tracepoint/block_rq_insert")
int BPF_PROG(raw_block_rq_insert_legacy, struct request_queue *q,
	     struct request *rq)
{
	return record_insert(rq);
}

SEC("kprobe/blk_mq_insert_request")
int BPF_KPROBE(kp_blk_mq_insert_request, struct request *rq)
{
	return record_insert(rq);
}

/* D: 块层开始下发 */
SEC("kprobe/blk_mq_start_request")
int BPF_KPROBE(kp_blk_mq_start_request, struct request *rq)
{
	__u64 key = (__u64)rq;
	struct rq_info *info = bpf_map_lookup_elem(&rq_map, &key);

	if (!info) {
		/* 请求绕过 I 或 I 未挂载时，在 D 建立条目并关联 bio。 */
		struct rq_info new = {};

		new.dev = dev_of_rq(rq);
		new.t_d = bpf_ktime_get_ns();
		if (!dev_allowed(new.dev))
			return 0;
		init_rq(&new, rq);
		bpf_map_update_elem(&rq_map, &key, &new, BPF_NOEXIST);
		return 0;
	}
	if (!dev_allowed(info->dev))
		return 0;
	info->t_d = bpf_ktime_get_ns();
	return 0;
}

/* S: 驱动把命令提交到设备；各驱动 queue_rq 前两参一致 (hctx, bd)，
 * 用户态按驱动可选挂载。提交时采样该设备在途深度。 */
#define DEF_S_PROBE(fn)                                                     \
	SEC("kprobe/" #fn)                                                      \
	int BPF_KPROBE(kp_s_##fn, struct blk_mq_hw_ctx *hctx,                   \
		       const struct blk_mq_queue_data *bd)                      \
	{                                                                       \
		struct request *rq = BPF_CORE_READ(bd, rq);                     \
		__u64 key;                                                      \
		struct rq_info *info;                                           \
										\
		if (!rq)                                                        \
			return 0;                                               \
		key = (__u64)rq;                                                \
		info = bpf_map_lookup_elem(&rq_map, &key);                      \
		if (!info)                                                      \
			return 0;                                               \
		if (!dev_allowed(info->dev))                                    \
			return 0;                                               \
		info->t_s = bpf_ktime_get_ns();                                 \
		__u64 *n = bpf_map_lookup_elem(&inflight, &info->dev);          \
		__u64 one = 1, d;                                               \
										\
		if (n) {                                                        \
			/* 传统 XADD（内核 4.13+）；避免 BPF_ATOMIC fetch 指令 */ \
			__sync_fetch_and_add(n, 1);                             \
			d = (*n);                                               \
		} else {                                                        \
			bpf_map_update_elem(&inflight, &info->dev, &one,        \
					    BPF_NOEXIST);                       \
			d = 1;                                                  \
		}                                                               \
		{                                                             \
			__u32 rw = info->rw;                                  \
			struct hists *h;                                      \
									      \
			/* 同 hist_add：hash 中转丢界，先钳到 0..2 */           \
			if (rw > 2)                                           \
				rw = 2;                                       \
			h = get_device_hist(info->dev);                       \
			if (h) {                                              \
				h->depth[rw][log2_u64(d)]++;                  \
				h->depth_sum[rw] += d;                        \
				if (d > h->depth_max[rw])                     \
					h->depth_max[rw] = d;                 \
			}                                                     \
		}                                                             \
		return 0;                                                       \
	}

DEF_S_PROBE(nvme_queue_rq)
DEF_S_PROBE(scsi_queue_rq)
DEF_S_PROBE(virtio_queue_rq)
DEF_S_PROBE(loop_queue_rq)

/* C: 通用完成点（任何 mq 驱动），首个参数为 request */
SEC("kprobe/blk_mq_end_request")
int BPF_KPROBE(kp_blk_mq_end_request, struct request *rq)
{
	__u64 key = (__u64)rq, now;
	struct rq_info *info = bpf_map_lookup_elem(&rq_map, &key);
	__u64 *n;

	if (!info || !dev_allowed(info->dev))
		return 0;
	now = bpf_ktime_get_ns();

	/* 一次算全 9 阶段耗时；0=该阶段不可用 */
	{
		__u64 d[N_STAGES] = {};
		struct slow_evt *e;
		__u64 *modep, *threshp, *maxp, total = 0;
		__u32 zero = 0;
		int i, hit = 0;

		if (info->t_q && info->t_v && info->t_q > info->t_v)
			d[STAGE_V2Q] = info->t_q - info->t_v;
		if (info->t_i && info->t_q && info->t_i > info->t_q)
			d[STAGE_Q2I] = info->t_i - info->t_q;
		if (info->t_i && info->t_a && info->t_i > info->t_a)
			d[STAGE_A2I] = info->t_i - info->t_a;
		if (info->t_i && info->t_d > info->t_i)
			d[STAGE_I2D] = info->t_d - info->t_i;
		if (info->t_d && now > info->t_d)
			d[STAGE_D2C] = now - info->t_d;
		if (info->t_s && info->t_d) {
			if (info->t_s > info->t_d)
				d[STAGE_D2S] = info->t_s - info->t_d;
			d[STAGE_S2C] = now - info->t_s;
		}
		if (info->t_q && now > info->t_q)
			d[STAGE_Q2C] = now - info->t_q;
		if (info->t_v && now > info->t_v)
			d[STAGE_V2C] = now - info->t_v;

#pragma unroll
		for (i = 0; i < N_STAGES; i++)
			hist_add(info->dev, info->rw, i, d[i]);

		modep = bpf_map_lookup_elem(&cfg, &zero);
		if (!modep)
			goto out;
		if (*modep == 0)
			goto out;

		e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
		if (!e)
			goto out;
		e->ts = now;
		e->dev = info->dev;
		e->rw = info->rw;
		e->sector = BPF_CORE_READ(rq, __sector);
		e->bytes = (__u32)BPF_CORE_READ(rq, __data_len);
		e->total = d[STAGE_V2C] ? d[STAGE_V2C] : d[STAGE_Q2C];
		total = e->total;
#pragma unroll
		for (i = 0; i < N_STAGES; i++)
			e->d[i] = d[i];

		if (*modep == 1) {
			/* max 模式：任一阶段打破已有纪录才上报；
			 * 首周期只建基线（旧纪录为 0 不算破） */
			maxp = bpf_map_lookup_elem(&stage_max, &info->dev);
			if (!maxp) {
				__u64 z[N_STAGES] = {};

				bpf_map_update_elem(&stage_max, &info->dev,
						    z, BPF_NOEXIST);
				maxp = bpf_map_lookup_elem(&stage_max,
							   &info->dev);
				if (!maxp) {
					bpf_ringbuf_discard(e, 0);
					goto out;
				}
			}
#pragma unroll
			for (i = 0; i < N_STAGES; i++) {
				if (d[i] > maxp[i]) {
					if (maxp[i])
						hit = 1;
					maxp[i] = d[i];
				}
			}
			if (!hit) {
				bpf_ringbuf_discard(e, 0);
				goto out;
			}
		} else {
			/* top 模式：超用户态阈值才上报 */
			threshp = bpf_map_lookup_elem(&threshold, &zero);
			if (!threshp || total <= *threshp) {
				bpf_ringbuf_discard(e, 0);
				goto out;
			}
		}
		bpf_ringbuf_submit(e, 0);
	}
out:

	n = bpf_map_lookup_elem(&inflight, &info->dev);
	if (n && *n)
		__sync_fetch_and_add(n, -1);
	bpf_map_delete_elem(&rq_map, &key);
	return 0;
}
