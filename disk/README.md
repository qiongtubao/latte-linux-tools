# 块层 I/O 各阶段延迟（VFS 起点，通用）

eBPF（libbpf CO-RE）从 VFS 读写入口开始跟踪**任何块设备**（文件系统底下的 sda/nvme/loop/virtio 等）的 I/O 各阶段延迟，并采样块层已下发的在途请求数（并发深度）：

```
V ──> Q ──> [A] ──> [I] ──> D ──> C
VFS   bio 提交  remap    请求插入  开始请求  完成
```

| 阶段 | 挂载点 | 含义 |
|---|---|---|
| V2Q | `vfs_read` / `vfs_write` / `vfs_readv` / `vfs_writev` → `block_bio_queue` | 最近一次同任务、同方向 VFS 调用到 bio 入块层（另尝试挂载 `vfs_iocb_iter_read/write`） |
| Q2I | `block_bio_queue` → `block_rq_insert` | bio 进块层到请求插入 |
| A2I | `block_bio_remap` → `block_rq_insert` | remap 到插入（如分区映射或 DM 层叠） |
| Q2D | `block_bio_queue` → 首次 `blk_mq_start_request` | 按完成请求统计从 bio 进入块层到首次下发的延迟，包含有 Q 的直发路径 |
| I2D | `block_rq_insert` → `blk_mq_start_request` | 调度器内等待下发 |
| D2S | `blk_mq_start_request` → `*_queue_rq` | 块层开始请求到驱动入口，仅 S 在 D 之后时统计 |
| S2C | `*_queue_rq` → `block_rq_complete` | 驱动入口到块层完成 |
| D2C / Q2C / V2C | — | 各起点总延迟 |

每块设备的 `QUEUES` 显示当前请求数，按读（R）、写（W）和其他（O）拆分：

- `waiting` 统计已进入 I 或重新排队、尚未到 D 的请求。直发请求可能跳过 I，尚处于任务 plug 中的请求也可能未触发 I。插入或释放探针不可用时显示 `N/A`。
- `inflight` 统计已到 D、尚未完成、重新排队或释放的请求。这是主机侧观测的在途数。缺少重新排队探针时，计数保留到请求完成或释放。
- `QUEUE_LIMITS` 读取 sysfs。`nr_requests` 是块层请求分配配置，`hw_queues` 是 blk-mq 硬件上下文的数量，`tags/hctx` 是各硬件上下文的 tag 数或范围。tag 可能共享，实际可用并发还受驱动和设备影响。

每次 D 也会采样该设备的总在途请求数。READ/WRITE 下的 `DEPTH` 分别汇总由读/写下发触发的采样，单位是请求数。COUNT、AVG、P50、P99 为本周期统计，MAX 为启动以来的采样峰值。1～32 个请求的分位数精确分桶，更大深度显示所在桶的下界。

每个周期的 `VFS_READ (全机)` 按已观察到的 VFS 读函数返回计数。它覆盖成功挂载的 `vfs_read`、`vfs_readv` 和 `vfs_iocb_iter_read`，使用全机口径，`-d` 只筛选块设备报表。

- `TOTAL` 为本周期观察到的读调用总数。`BUFFERED_OK` 统计返回正字节、能配对入口且没有以 `O_DIRECT` 打开的普通文件读。每次读只计一次，按是否在同一任务内观察到读 bio 分为 `WITH_BIO` 和 `NO_BIO`。
- `NO_BIO = BUFFERED_OK - WITH_BIO`。`NO_BIO% = NO_BIO / BUFFERED_OK` 是粗略的缓存命中代理指标。预读、异步提交、伪文件以及部分命中都会影响这项指标。
- `DIRECT_OK`、`OTHER_FILE`、`RET_LE_ZERO` 和 `UNPAIRED` 分别统计成功的 `O_DIRECT` 普通文件读、成功的其他文件读、返回值小于等于零的读、以及返回正字节但找不到匹配入口的读。这些调用计入 `TOTAL`。

S 按驱动尝试挂载 `nvme_queue_rq`、`scsi_queue_rq`、`virtio_queue_rq`、`loop_queue_rq`，挂载失败时跳过对应探针。驱动可能在 `*_queue_rq` 内部调用 D，此时 S 早于 D。批量下发也可能绕过这些 S 探针。

说明：
- 文件系统读写最终落到块层才可见；页缓存命中不产生 I/O，天然不会出现。Q 优先使用 `block_bio_queue`，挂载失败时回退到 `submit_bio_noacct`。
- A 只覆盖触发 `block_bio_remap` 的路径。C 优先使用 `block_rq_complete` 覆盖单个和批量完成，并忽略部分完成。挂载失败时回退到 `blk_mq_end_request`，仅覆盖单个完成。
- 每个 request 通过首个 bio 对象关联 Q/A，避免合并或重映射改变扇区和长度导致配对失败。`block_split` 将原 bio 的时间戳传给拆出的 bio。其他克隆路径如果没有经过 Q 探针，对应请求仍可能缺少 Q。
- I 阶段优先挂载 `block_rq_insert` raw tracepoint，挂载失败时尝试 `blk_mq_insert_request` kprobe。两者都不可用时，Q2I、A2I 和 I2D 无样本，其余阶段继续采集。
- 直发请求可能不经过 I。异步提交如果跨任务或绕过已挂载的 VFS 入口，也可能没有 V。各延迟阶段只显示本周期有样本的行。
- VFS 入口每次刷新 V，受监控的函数返回、系统调用退出和任务退出都会清理时间戳。嵌套 VFS 调用使用最近的入口，内层返回后的 bio 可能缺少 V。
- 直方图为 log2 桶（64 桶，[2^b, 2^(b+1)) ns），输出区间差分的 COUNT/AVG/P50/P99，延迟表的 MAX 上界为最高非空桶的上界。

## 构建

拷贝整个目录到目标机器后直接 `make`：构建前自动检查依赖（clang ≥10、bpftool、libbpf 头文件与库、zlib/libelf、内核 BTF `/sys/kernel/btf/vmlinux`），缺什么打印对应的 `apt install` / `dnf install` 命令并中止。`make check` 只做检查不构建。

`vmlinux.h` 在目标机首次 `make` 时自动生成（读目标机自己的内核 BTF，CO-RE 在此重定位，换机器/换内核无需改代码）。

## 运行（需 root）

```
sudo ./nvme_latency                        # 所有块设备，5s 一报
sudo ./nvme_latency -d sda -d nvme0n1      # ## 扩展诊断

```sh
sudo ./nvme_latency -d nvme1n1 -i 1 -x -n 10
```

- `Q2D` 在默认报表中就可用，按完成请求统计首次下发前的延迟。重排后的 `D2C` 从最后一次 D 起算，两者的时间范围不同。
- `SUBMITTER` 按设备、读写、bio 提交时的 PID、进程名和 cgroup ID 聚合。按请求字节数排序，输出 IOPS、MiB/s 和 D2C 延迟。多 bio 请求和缺少提交记录的请求归为 `unknown`。后台写回归到实际提交线程。
- `CGROUP` 对同一设备和方向汇总各提交者，按请求字节数排序。吞吐和 IOPS 使用实际采样间隔，可用 cgroup v2 的 `io.stat` 核对趋势。
- `HWQ` 按硬件上下文输出下发次数、当前在途数、重排次数和完成延迟。内核有 `block_rq_tag_wait` 时区分驱动与调度器 tag 等待事件，缺少探针时显示 `tag_wait=N/A`。等待事件按队列所属磁盘记录，分区筛选可能缺少这部分样本。
- `FSYNC` 按文件系统设备号、inode、PID、cgroup 和同步类型统计 `vfs_fsync_range` 耗时、次数及返回错误，按累计耗时排序。`WRITEBACK (全机)` 同时显示脏页量、正在回写的页量以及观察到的后台写回事件和页数。每盘的 `FLUSH` 和 `FUA` 显示相应块请求的完成统计，可和这两行按周期对照。
- `-n` 限制进程、cgroup 和同步排行行数。诊断 map 最多保存 4096 个键，超出后未能更新的次数在 `diag_dropped` 中显示。

采集口径、示例和后续方向见 [磁盘 I/O 采集与排障手册](disk_diagnostics.html)。

多盘：多次 -d
sudo ./nvme_latency -d sda,nvme0n1,nvme1n1 # 或逗号分隔
sudo ./nvme_latency -d sda -i 1            # 1s 间隔
```

多盘：统计按设备分桶（hash keyed `dev_t`，上限 64 盘），每周期按设备分节打印队列快照、队列配置、阶段延迟和 DEPTH。设备号自动解析为 sysfs 名称。

也可以直接查看内核导出的在途计数和队列配置。以 `nvme1n1` 为例：

```sh
cat /sys/block/nvme1n1/inflight
cat /sys/block/nvme1n1/queue/nr_requests
awk '{print FILENAME, $1}' /sys/block/nvme1n1/mq/*/nr_tags
```

`inflight` 的两列为读、写，使用内核设备统计的记账口径。程序的等待数和下发在途数来自所挂载的探针，两者各自独立采样。

输出示例：

```
VFS_READ (全机)  TOTAL=105  BUFFERED_OK=100 WITH_BIO=20 NO_BIO=80 NO_BIO%=80.0%  DIRECT_OK=2 OTHER_FILE=1 RET_LE_ZERO=2 UNPAIRED=0

=== nvme1n1 (259:3) ===
QUEUES (请求数)  waiting=3 (R=2 W=1 O=0)  inflight=7 (R=6 W=1 O=0)
QUEUE_LIMITS  nr_requests=1023  hw_queues=8  tags/hctx=1023
--- READ ---
STAGE 说明                  COUNT    AVG(us)    P50(us)    P99(us)    MAX上界(us)
D2C   下发到完成(D->C)        128      95.3       88.0      190.0      256.0
Q2C   块层总延迟(Q->C)        128     120.7      104.0      240.0      384.0
DEPTH (请求数)  COUNT=128 AVG=3.0 P50=3 P99=7 MAX=8
```
