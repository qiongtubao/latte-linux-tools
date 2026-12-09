// SPDX-License-Identifier: GPL-2.0
// 块层 I/O 各阶段延迟：V(VFS 提交) -> Q(块层) -> [A(remap)] -> I -> D -> S -> C
// 按设备分桶统计；同时采样块层已下发的在途请求数（并发深度）。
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
volatile const bool extended = false;
volatile const __u32 fua_mask = 0;
volatile const __u32 direct_open_flag = 0; /* 用户态按本机 O_DIRECT 传入 */

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_DEVS);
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

/* 当前任务最近进入、尚未返回的 VFS 读写。 */
struct vfs_stamp {
	__u64 ts;
	__u32 rw;
	__u16 probe;
	__u8 file_kind;
	__u8 saw_bio;
};

enum vfs_file_kind {
	VFS_OTHER_FILE,
	VFS_BUFFERED_FILE,
	VFS_DIRECT_FILE,
};

enum vfs_probe_id {
	VFS_WRITE_PROBE,
	VFS_READ_PROBE,
	VFS_READV_PROBE,
	VFS_IOCB_ITER_READ_PROBE,
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct vfs_read_counts);
} vfs_reads SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64); /* pid_tgid */
	__type(value, struct vfs_stamp);
} vfs_ts SEC(".maps");

/* 按 bio 对象关联，扇区和长度在 remap/merge/split 中可能变化。 */
struct bio_ts {
	struct disk_actor actor;
	__u64 t_v;
	__u64 t_q;
	__u64 t_a; /* remap 时刻 */
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64); /* bio 指针 */
	__type(value, struct bio_ts);
} bio_ts SEC(".maps");

/* 请求生命周期状态，按 request 指针（内核对象地址）跟踪 */
struct rq_info {
	struct disk_actor actor;
	__u64 first_d;
	__u32 first_bytes;
	__u32 hwq;
	__u64 t_v; /* V：VFS 读写入口时刻（无则 0） */
	__u64 t_q; /* Q：bio 入块层时刻 */
	__u64 t_a; /* A：block_bio_remap 时刻 */
	__u64 t_i; /* I：请求进入调度队列的时刻 */
	__u64 t_d; /* D：blk_mq_start_request 时刻 */
	__u64 t_s; /* S：进入驱动 queue_rq 的时刻 */
	__u32 dev; /* dev_t（major<<20|minor） */
	__u32 rw;  /* 0=read 1=write 2=other */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_TRACKED_REQUESTS);
	__type(key, __u64);
	__type(value, struct rq_info);
} rq_map SEC(".maps");

struct queue_owner {
	__u32 dev;
	__u32 rw;
	__u32 hwq;
};

/* 每个状态单独登记，只有删除成功的结束路径才扣减。 */
struct queue_requests {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_TRACKED_REQUESTS);
	__type(key, __u64); /* request 指针 */
	__type(value, struct queue_owner);
};

struct queue_requests waiting_requests SEC(".maps");
struct queue_requests active_requests SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_DEVS);
	__type(key, __u32); /* dev_t */
	__type(value, struct queue_counts);
} queues SEC(".maps");

/* 统计直方图，按设备分桶 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_DEVS);
	__type(key, __u32); /* dev_t */
	__type(value, struct hists);
} hists SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_DISK_DETAILS);
	__type(key, struct disk_detail_key);
	__type(value, struct disk_detail_stat);
} disk_details SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct disk_detail_health);
} disk_health SEC(".maps");

struct sync_stamp {
	struct disk_detail_key key;
	__u64 start;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64); /* pid_tgid */
	__type(value, struct sync_stamp);
} sync_calls SEC(".maps");

static const struct disk_detail_stat empty_detail = {};

static __always_inline struct disk_detail_health *detail_health(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&disk_health, &zero);
}

static __always_inline struct disk_detail_stat *
get_detail(const struct disk_detail_key *key)
{
	struct disk_detail_stat *stat = bpf_map_lookup_elem(&disk_details, key);

	if (!stat) {
		bpf_map_update_elem(&disk_details, key, &empty_detail, BPF_NOEXIST);
		stat = bpf_map_lookup_elem(&disk_details, key);
		if (!stat) {
			struct disk_detail_health *health = detail_health();

			if (health)
				__sync_fetch_and_add(&health->dropped, 1);
		}
	}
	return stat;
}

static __always_inline void read_actor(struct disk_actor *actor)
{
	actor->pid = bpf_get_current_pid_tgid() >> 32;
	actor->cgroup = bpf_get_current_cgroup_id();
	bpf_get_current_comm(actor->comm, sizeof(actor->comm));
}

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
	__uint(max_entries, MAX_DEVS);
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

static __noinline int detail_sample(const struct disk_detail_key *key,
				   __u64 ns, __u64 bytes, __u32 error)
{
	struct disk_detail_stat *stat = get_detail(key);

	if (!stat)
		return 0;
	__sync_fetch_and_add(&stat->count, 1);
	__sync_fetch_and_add(&stat->bytes, bytes);
	__sync_fetch_and_add(&stat->ns, ns);
	if (error)
		__sync_fetch_and_add(&stat->errors, 1);
	__sync_fetch_and_add(&stat->bucket[log2_u64(ns) & (N_BUCKETS - 1)], 1);
	return 0;
}

enum hwq_event {
	HWQ_DISPATCH,
	HWQ_RETIRE,
	HWQ_REQUEUE,
	HWQ_DRIVER_WAIT,
	HWQ_SCHED_WAIT,
};

__noinline int hwq_event(__u32 dev, __u32 hwq, __u32 event)
{
	struct disk_detail_key key = { .dev = dev, .hwq = hwq, .kind = DISK_HWQ };
	struct disk_detail_stat *stat = get_detail(&key);

	if (!stat)
		return 0;
	switch (event) {
	case HWQ_DISPATCH:
		__sync_fetch_and_add(&stat->dispatches, 1);
		break;
	case HWQ_REQUEUE:
		__sync_fetch_and_add(&stat->requeues, 1);
		/* fall through */
	case HWQ_RETIRE:
		__sync_fetch_and_add(&stat->retired, 1);
		break;
	case HWQ_DRIVER_WAIT:
		__sync_fetch_and_add(&stat->driver_wait, 1);
		break;
	case HWQ_SCHED_WAIT:
		__sync_fetch_and_add(&stat->sched_wait, 1);
		break;
	}
	return 0;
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
	__sync_fetch_and_add(&h->count[rw][stage], 1);
	__sync_fetch_and_add(&h->total_ns[rw][stage], ns);
	__sync_fetch_and_add(&h->bucket[rw][stage][log2_u64(ns) & (N_BUCKETS - 1)], 1);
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

struct request_queue___disk {
	struct gendisk *disk;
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

static __always_inline __u32 dev_of_queue(struct request_queue *q)
{
	struct request_queue___disk *queue = (void *)q;

	if (bpf_core_field_exists(queue->disk))
		return dev_of_disk(BPF_CORE_READ(queue, disk));
	return 0;
}

static __always_inline __u32 dev_of_rq(struct request *rq)
{
	struct request___bdev *bdev_rq = (void *)rq;
	struct request___disk *disk_rq = (void *)rq;
	struct bio___bdev *bio = 0;

	/* 两种布局都有 request.part，旧布局的 part 指向 hd_struct。 */
	if (bpf_core_field_exists(bio->bi_bdev)) {
		__u32 dev = dev_of_bdev(BPF_CORE_READ(bdev_rq, part));

		if (dev)
			return dev;
		return dev_of_queue(BPF_CORE_READ(rq, q));
	}

	return dev_of_disk(BPF_CORE_READ(disk_rq, rq_disk));
}

static __always_inline int vfs_enter(struct file *file, __u32 rw,
				     enum vfs_probe_id probe)
{
	__u64 task = bpf_get_current_pid_tgid();
	struct vfs_stamp stamp = {
		.ts = bpf_ktime_get_ns(), .rw = rw, .probe = probe,
	};

	/* S_IFMT / S_IFREG 是内核头文件中的宏，不在 BTF 中。 */
	if (rw == 0 && (BPF_CORE_READ(file, f_inode, i_mode) & 0170000) == 0100000)
		stamp.file_kind = (BPF_CORE_READ(file, f_flags) & direct_open_flag)
				  ? VFS_DIRECT_FILE : VFS_BUFFERED_FILE;
	/* kretprobe 可能漏报；新调用总是覆盖之前的时间戳。 */
	bpf_map_update_elem(&vfs_ts, &task, &stamp, BPF_ANY);
	return 0;
}

static __always_inline int clear_vfs_stamp(void)
{
	__u64 task = bpf_get_current_pid_tgid();

	if (bpf_map_lookup_elem(&vfs_ts, &task))
		bpf_map_delete_elem(&vfs_ts, &task);
	return 0;
}

static __always_inline int vfs_read_return(long ret, enum vfs_probe_id probe)
{
	__u64 task = bpf_get_current_pid_tgid();
	struct vfs_stamp *stamp = bpf_map_lookup_elem(&vfs_ts, &task);
	enum vfs_read_result result;
	struct vfs_read_counts *counts;
	__u32 zero = 0;

	if (ret <= 0)
		result = VFS_READ_NO_DATA;
	else if (!stamp || stamp->probe != probe)
		result = VFS_READ_UNPAIRED;
	else if (stamp->file_kind == VFS_OTHER_FILE)
		result = VFS_READ_OTHER_FILE;
	else if (stamp->file_kind == VFS_DIRECT_FILE)
		result = VFS_READ_DIRECT;
	else if (stamp->saw_bio)
		result = VFS_READ_WITH_BIO;
	else
		result = VFS_READ_NO_BIO;
	if (stamp)
		bpf_map_delete_elem(&vfs_ts, &task);
	counts = bpf_map_lookup_elem(&vfs_reads, &zero);
	if (counts)
		counts->count[result]++;
	return 0;
}

/* 清理漏过 kretprobe 的时间戳，避免跨 syscall 或线程生命周期关联。 */
static __always_inline int clear_task_stamps(void)
{
	__u64 task = bpf_get_current_pid_tgid();

	if (extended && bpf_map_lookup_elem(&sync_calls, &task))
		bpf_map_delete_elem(&sync_calls, &task);
	return clear_vfs_stamp();
}

SEC("raw_tracepoint/sys_exit")
int BPF_PROG(raw_vfs_sys_exit)
{
	return clear_task_stamps();
}

SEC("raw_tracepoint/sched_process_exit")
int BPF_PROG(raw_vfs_task_exit)
{
	return clear_task_stamps();
}

/* 嵌套时取最近入口；任一返回都清理，避免残留未配对的内层记录。 */
#define DEF_V_PROBE(fn, rw, probe)                         \
	SEC("kprobe/" #fn)                                \
	int BPF_KPROBE(kp_v_##fn, struct file *file)         \
	{                                                   \
		return vfs_enter(file, rw, probe);         \
	}                                                   \
	SEC("kretprobe/" #fn)                             \
	int BPF_KRETPROBE(krp_v_##fn, long ret)             \
	{                                                   \
		if (rw == 0)                              \
			return vfs_read_return(ret, probe); \
		return clear_vfs_stamp();                 \
	}

DEF_V_PROBE(vfs_read, 0, VFS_READ_PROBE)
DEF_V_PROBE(vfs_write, 1, VFS_WRITE_PROBE)
DEF_V_PROBE(vfs_readv, 0, VFS_READV_PROBE)
DEF_V_PROBE(vfs_writev, 1, VFS_WRITE_PROBE)
DEF_V_PROBE(vfs_iocb_iter_read, 0, VFS_IOCB_ITER_READ_PROBE)
DEF_V_PROBE(vfs_iocb_iter_write, 1, VFS_WRITE_PROBE)

/* Q: bio 进入块层 */
static __always_inline int record_bio_queue(struct bio *bio)
{
	__u64 key = (__u64)bio;
	struct bio_ts t = {}, *prev;
	__u64 task = bpf_get_current_pid_tgid();
	struct vfs_stamp *v = bpf_map_lookup_elem(&vfs_ts, &task);

	if (v && v->rw == rw_of(BPF_CORE_READ(bio, bi_opf))) {
		t.t_v = v->ts;
		/* 调用统计是全机口径，要先于设备过滤标记 bio。 */
		if (v->rw == 0 && v->file_kind == VFS_BUFFERED_FILE)
			v->saw_bio = 1;
	}
	if (!dev_allowed(dev_of_bio(bio)))
		return 0;
	t.t_q = bpf_ktime_get_ns();
	if (extended)
		read_actor(&t.actor);
	/* 某些下层 bio 在提交前已经触发 remap。 */
	prev = bpf_map_lookup_elem(&bio_ts, &key);
	if (prev)
		t.t_a = prev->t_a;
	bpf_map_update_elem(&bio_ts, &key, &t, BPF_ANY);
	return 0;
}

SEC("raw_tracepoint/block_bio_queue")
int BPF_PROG(raw_block_bio_queue, struct bio *bio)
{
	return record_bio_queue(bio);
}

SEC("raw_tracepoint/block_bio_queue")
int BPF_PROG(raw_block_bio_queue_legacy, struct request_queue *q, struct bio *bio)
{
	return record_bio_queue(bio);
}

SEC("kprobe/submit_bio_noacct")
int BPF_KPROBE(kp_submit_bio_noacct, struct bio *bio)
{
	return record_bio_queue(bio);
}

/* block_split 在 bio_chain 后触发，拆出的 bio 的 bi_private 指向原 bio。 */
static __always_inline int record_bio_split(struct bio *split)
{
	__u64 key = (__u64)split;
	__u64 parent = (__u64)BPF_CORE_READ(split, bi_private);
	struct bio_ts *t;

	if (!parent)
		return 0;
	t = bpf_map_lookup_elem(&bio_ts, &parent);
	if (t)
		bpf_map_update_elem(&bio_ts, &key, t, BPF_ANY);
	else
		bpf_map_delete_elem(&bio_ts, &key);
	return 0;
}

SEC("raw_tracepoint/block_split")
int BPF_PROG(raw_block_split, struct bio *split)
{
	return record_bio_split(split);
}

SEC("raw_tracepoint/block_split")
int BPF_PROG(raw_block_split_legacy, struct request_queue *q, struct bio *split)
{
	return record_bio_split(split);
}

/* 合入其他请求或未生成请求的 bio 也要清理。 */
SEC("kprobe/bio_endio")
int BPF_KPROBE(kp_bio_endio, struct bio *bio)
{
	__u64 key = (__u64)bio;

	bpf_map_delete_elem(&bio_ts, &key);
	return 0;
}

/* 链式完成可能在 bio_endio 内部迭代，原 bio 不会再次经过函数入口。 */
SEC("kprobe/bio_uninit")
int BPF_KPROBE(kp_bio_uninit, struct bio *bio)
{
	__u64 key = (__u64)bio;

	bpf_map_delete_elem(&bio_ts, &key);
	return 0;
}

/* A: remap 后用同一个 bio 指针保留原来的 Q。 */
SEC("tp_btf/block_bio_remap")
int BPF_PROG(tp_block_bio_remap, struct bio *bio, dev_t dev, sector_t from)
{
	__u64 key = (__u64)bio;
	struct bio_ts *t;
	struct bio_ts new = { .t_a = bpf_ktime_get_ns() };

	if (!dev_allowed(dev_of_bio(bio)))
		return 0;
	t = bpf_map_lookup_elem(&bio_ts, &key);
	if (t)
		t->t_a = new.t_a;
	else
		bpf_map_update_elem(&bio_ts, &key, &new, BPF_NOEXIST);
	return 0;
}

/* 使用 request 中首个 bio 的时间戳。D 再试一次，以覆盖直发和入队后才关联到 bio 的请求。 */
static __always_inline void link_bio(struct rq_info *info, struct request *rq,
				     bool consume)
{
	__u64 key = (__u64)BPF_CORE_READ(rq, bio);
	struct bio_ts *t;

	if (!key)
		return;
	t = bpf_map_lookup_elem(&bio_ts, &key);
	if (!t)
		return;
	if (!info->t_q) {
		info->t_v = t->t_v;
		info->t_q = t->t_q;
		if (extended)
			info->actor = t->actor;
	}
	if (!info->t_a)
		info->t_a = t->t_a;
	if (consume)
		bpf_map_delete_elem(&bio_ts, &key);
}

/* 请求可能从 I、S 或 D 开始。重试时保留同一个请求的早期时间戳。 */
static __always_inline struct rq_info *get_rq(struct request *rq)
{
	__u64 key = (__u64)rq;
	struct rq_info *info = bpf_map_lookup_elem(&rq_map, &key);
	struct rq_info new = { .hwq = DISK_HCTX_UNKNOWN };

	if (info)
		return info;
	new.dev = dev_of_rq(rq);
	if (!new.dev || !dev_allowed(new.dev))
		return 0;
	new.rw = rw_of(BPF_CORE_READ(rq, cmd_flags));
	bpf_map_update_elem(&rq_map, &key, &new, BPF_NOEXIST);
	return bpf_map_lookup_elem(&rq_map, &key);
}

static __always_inline __s64 *queue_counter(struct queue_counts *counts,
					     __u64 rw, bool dispatched)
{
	/* 旧 verifier 会丢掉栈重载值的范围。让编译器保留访问前的检查。 */
	asm volatile("" : "+r"(rw));
	if (rw >= N_RW)
		return 0;
	return dispatched ? &counts->inflight[rw] : &counts->waiting[rw];
}

static __always_inline struct queue_counts *
enter_queue(__u64 key, const struct rq_info *info, bool dispatched)
{
	struct queue_owner owner = {
		.dev = info->dev,
		.rw = info->rw,
		.hwq = info->hwq,
	};
	void *requests = dispatched ? (void *)&active_requests : (void *)&waiting_requests;
	struct queue_counts *counts = bpf_map_lookup_elem(&queues, &owner.dev);
	__s64 *n;

	if (!counts) {
		struct queue_counts zero = {};

		bpf_map_update_elem(&queues, &owner.dev, &zero, BPF_NOEXIST);
		counts = bpf_map_lookup_elem(&queues, &owner.dev);
		if (!counts)
			return 0;
	}
	n = queue_counter(counts, owner.rw, dispatched);
	if (!n)
		return 0;
	/* 先加计数，再发布记录。发布失败要撤销本次加计数。 */
	__sync_fetch_and_add(n, 1);
	if (bpf_map_update_elem(requests, &key, &owner, BPF_NOEXIST)) {
		__sync_fetch_and_add(n, -1);
		return 0;
	}
	if (extended && dispatched && owner.hwq != DISK_HCTX_UNKNOWN)
		hwq_event(owner.dev, owner.hwq, HWQ_DISPATCH);
	return counts;
}

static __always_inline void leave_queue(__u64 key, bool dispatched, bool requeue)
{
	void *requests = dispatched ? (void *)&active_requests : (void *)&waiting_requests;
	struct queue_owner *owner = bpf_map_lookup_elem(requests, &key);
	struct queue_counts *counts;
	__u32 dev, rw, hwq;
	__s64 *n;

	if (!owner)
		return;
	dev = owner->dev;
	rw = owner->rw;
	hwq = owner->hwq;
	if (bpf_map_delete_elem(requests, &key))
		return;
	if (extended && dispatched && hwq != DISK_HCTX_UNKNOWN)
		hwq_event(dev, hwq, requeue ? HWQ_REQUEUE : HWQ_RETIRE);
	counts = bpf_map_lookup_elem(&queues, &dev);
	if (!counts)
		return;
	n = queue_counter(counts, rw, dispatched);
	if (n)
		__sync_fetch_and_add(n, -1);
}

/* I: 请求进入调度器队列 */
static __always_inline int record_insert(struct request *rq)
{
	struct rq_info *info = get_rq(rq);

	if (info) {
		info->t_i = bpf_ktime_get_ns();
		link_bio(info, rq, false);
		enter_queue((__u64)rq, info, false);
	}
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

/* D: 块层开始下发。以设备为单位，在每次下发时采样总在途数。 */
static __always_inline void start_inflight(__u64 key, struct rq_info *info)
{
	struct queue_counts *counts = enter_queue(key, info, true);
	__u32 rw = info->rw, bucket;
	struct hists *h;
	__s64 depth;

	if (!counts)
		return;
	/* 兼容仅支持 XADD 的内核，各方向读回值为近似的并发快照。 */
	depth = counts->inflight[0] + counts->inflight[1] + counts->inflight[2];
	if (depth <= 0 || depth > MAX_TRACKED_REQUESTS)
		return;
	h = get_device_hist(info->dev);
	if (!h)
		return;
	if (rw >= N_RW)
		rw = N_RW - 1;
	if (depth <= DEPTH_LINEAR_BUCKETS)
		bucket = depth - 1;
	else
		bucket = DEPTH_LINEAR_BUCKETS - DEPTH_LOG_BASE + log2_u64(depth);
	if (bucket >= N_BUCKETS)
		bucket = N_BUCKETS - 1;
	__sync_fetch_and_add(&h->depth[rw][bucket], 1);
	__sync_fetch_and_add(&h->depth_sum[rw], depth);
	if (depth > h->depth_max[rw])
		h->depth_max[rw] = depth;
}

SEC("kprobe/blk_mq_start_request")
int BPF_KPROBE(kp_blk_mq_start_request, struct request *rq)
{
	__u64 now = bpf_ktime_get_ns();
	struct rq_info *info = get_rq(rq);

	if (!info)
		return 0;
	link_bio(info, rq, true);
	leave_queue((__u64)rq, false, false);
	if (!info->first_d) {
		info->first_d = now;
		if (extended) {
			struct bio *head = BPF_CORE_READ(rq, bio);
			struct bio *tail = BPF_CORE_READ(rq, biotail);

			info->first_bytes = BPF_CORE_READ(rq, __data_len);
			/* 多个 bio 可能来自不同任务，保留为未归因。 */
			if (head != tail)
				info->actor = (struct disk_actor){};
		}
	}
	if (!info->t_d) {
		if (extended) {
			struct blk_mq_hw_ctx *hctx = BPF_CORE_READ(rq, mq_hctx);

			info->hwq = hctx ? BPF_CORE_READ(hctx, queue_num) : DISK_HCTX_UNKNOWN;
		}
		start_inflight((__u64)rq, info);
	}
	info->t_d = now;
	return 0;
}

static __always_inline int record_requeue(struct request *rq)
{
	__u64 key = (__u64)rq;
	struct rq_info *info = get_rq(rq);

	leave_queue(key, true, true);
	if (info) {
		info->t_d = 0;
		info->t_s = 0;
		enter_queue(key, info, false);
	}
	return 0;
}

SEC("raw_tracepoint/block_rq_requeue")
int BPF_PROG(raw_block_rq_requeue, struct request *rq)
{
	return record_requeue(rq);
}

SEC("raw_tracepoint/block_rq_requeue")
int BPF_PROG(raw_block_rq_requeue_legacy, struct request_queue *q,
	     struct request *rq)
{
	return record_requeue(rq);
}

/* S: 进入驱动 queue_rq，可能早于驱动内部调用的 D。 */
#define DEF_S_PROBE(fn)                                                   \
	SEC("kprobe/" #fn)                                                \
	int BPF_KPROBE(kp_s_##fn, struct blk_mq_hw_ctx *hctx,               \
		       const struct blk_mq_queue_data *bd)                \
	{                                                                  \
		__u64 now = bpf_ktime_get_ns();                            \
		struct request *rq = BPF_CORE_READ(bd, rq);                \
		struct rq_info *info;                                     \
		                                                           \
		if (!rq)                                                  \
			return 0;                                         \
		info = get_rq(rq);                                        \
		if (info)                                                 \
			info->t_s = now;                                  \
		return 0;                                                 \
	}

DEF_S_PROBE(nvme_queue_rq)
DEF_S_PROBE(scsi_queue_rq)
DEF_S_PROBE(virtio_queue_rq)
DEF_S_PROBE(loop_queue_rq)

SEC("raw_tracepoint/block_rq_tag_wait")
int BPF_PROG(raw_block_rq_tag_wait, struct request_queue *q,
	     struct blk_mq_hw_ctx *hctx, bool is_sched_tag)
{
	__u32 dev = dev_of_queue(q);

	if (hctx && dev && dev_allowed(dev))
		hwq_event(dev, BPF_CORE_READ(hctx, queue_num),
			  is_sched_tag ? HWQ_SCHED_WAIT : HWQ_DRIVER_WAIT);
	return 0;
}

static __noinline int record_detail_complete(struct request *rq,
					     const struct rq_info *info,
					     __u64 now, __u32 error)
{
	struct disk_detail_key key = { .dev = info->dev, .rw = info->rw };
	__u64 ns;
	__u32 flags = BPF_CORE_READ(rq, cmd_flags);

	if (!info->t_d || now <= info->t_d)
		return 0;
	ns = now - info->t_d;
	if ((flags & REQ_OP_MASK) == REQ_OP_FLUSH) {
		key.kind = DISK_FLUSH;
		detail_sample(&key, ns, 0, error);
	} else if (flags & fua_mask) {
		key.kind = DISK_FUA;
		detail_sample(&key, ns, info->first_bytes, error);
	}
	if (info->rw == 0 || info->rw == 1) {
		key.kind = DISK_ORIGIN;
		key.actor = info->actor;
		detail_sample(&key, ns, info->first_bytes, error);
	}
	if (info->hwq != DISK_HCTX_UNKNOWN) {
		struct disk_detail_key hw = {
			.dev = info->dev, .hwq = info->hwq, .kind = DISK_HWQ,
		};

		detail_sample(&hw, ns, info->first_bytes, error);
	}
	return 0;
}

/* C: 记录一次请求的最终完成。 */
static __always_inline int record_complete(struct request *rq, __u32 error)
{
	__u64 key = (__u64)rq, now;
	struct rq_info *info = bpf_map_lookup_elem(&rq_map, &key);

	if (!info)
		return 0;
	now = bpf_ktime_get_ns();
	leave_queue(key, false, false);
	leave_queue(key, true, false);

	if (extended)
		record_detail_complete(rq, info, now, error);

	/* 0 表示该阶段不可用。 */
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
		if (info->t_q && info->first_d > info->t_q)
			d[STAGE_Q2D] = info->first_d - info->t_q;
		if (info->t_i && info->t_d > info->t_i)
			d[STAGE_I2D] = info->t_d - info->t_i;
		if (info->t_d && now > info->t_d)
			d[STAGE_D2C] = now - info->t_d;
		if (info->t_s && info->t_d && now > info->t_s) {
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
	bpf_map_delete_elem(&rq_map, &key);
	return 0;
}

/* 单个与批量完成都会触发。部分完成时，请求仍然在途。 */
SEC("raw_tracepoint/block_rq_complete")
int BPF_PROG(raw_block_rq_complete, struct request *rq,
	     unsigned int error, unsigned int nr_bytes)
{
	if (nr_bytes < BPF_CORE_READ(rq, __data_len))
		return 0;
	return record_complete(rq, error);
}

SEC("kprobe/blk_mq_end_request")
int BPF_KPROBE(kp_blk_mq_end_request, struct request *rq, blk_status_t error)
{
	return record_complete(rq, error);
}

/* 已插入的请求可能被合并后释放，从而没有 C。 */
SEC("kprobe/blk_mq_free_request")
int BPF_KPROBE(kp_blk_mq_free_request, struct request *rq)
{
	__u64 key = (__u64)rq;
	leave_queue(key, false, false);
	leave_queue(key, true, false);
	bpf_map_delete_elem(&rq_map, &key);
	return 0;
}

SEC("kprobe/vfs_fsync_range")
int BPF_KPROBE(kp_vfs_fsync_range, struct file *file, loff_t start, loff_t end,
	       int datasync)
{
	__u64 task = bpf_get_current_pid_tgid();
	struct inode *inode = BPF_CORE_READ(file, f_inode);
	struct sync_stamp stamp = { .start = bpf_ktime_get_ns() };

	stamp.key.kind = DISK_FSYNC;
	stamp.key.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	stamp.key.inode = BPF_CORE_READ(inode, i_ino);
	stamp.key.rw = datasync != 0;
	read_actor(&stamp.key.actor);
	bpf_map_update_elem(&sync_calls, &task, &stamp, BPF_ANY);
	return 0;
}

SEC("kretprobe/vfs_fsync_range")
int BPF_KRETPROBE(krp_vfs_fsync_range, long ret)
{
	__u64 task = bpf_get_current_pid_tgid();
	struct sync_stamp *stamp = bpf_map_lookup_elem(&sync_calls, &task);

	if (stamp) {
		__u64 now = bpf_ktime_get_ns();
		struct disk_detail_key key = stamp->key;
		__u64 start = stamp->start;

		bpf_map_delete_elem(&sync_calls, &task);
		if (now > start)
			detail_sample(&key, now - start, 0, ret < 0);
	}
	return 0;
}

SEC("raw_tracepoint/writeback_start")
int BPF_PROG(raw_writeback_start)
{
	struct disk_detail_health *health = detail_health();

	if (health)
		__sync_fetch_and_add(&health->writeback_starts, 1);
	return 0;
}

SEC("raw_tracepoint/writeback_pages_written")
int BPF_PROG(raw_writeback_pages_written, long pages)
{
	struct disk_detail_health *health = detail_health();

	if (health && pages > 0)
		__sync_fetch_and_add(&health->writeback_pages, pages);
	return 0;
}
