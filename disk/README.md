# 块层 I/O 各阶段延迟（VFS 起点，通用）

eBPF（libbpf CO-RE）从 VFS 读写入口开始跟踪**任何块设备**（文件系统底下的 sda/nvme/loop/virtio 等）的 I/O 各阶段延迟，并采样驱动队列在途请求数（并发深度）：

```
V ──> Q ──> [A] ──> I ──> D ──> S ──> C
vfs_read/write  submit_bio_noacct  block_bio_remap  block_rq_insert  blk_mq_start_request  *_queue_rq  blk_mq_end_request
```

| 阶段 | 挂载点 | 含义 |
|---|---|---|
| V2Q | `vfs_read` / `vfs_write` / `vfs_readv` / `vfs_writev` → `submit_bio_noacct` | VFS 提交到块层（FS 处理耗时；每任务时间戳近似） |
| Q2I | `submit_bio_noacct` → `block_rq_insert` | bio 进块层到进调度器 |
| A2I | `block_bio_remap` → `block_rq_insert` | remap 到插入（**仅 DM 层叠时 A 存在**，直连盘无 A） |
| I2D | `block_rq_insert` → `blk_mq_start_request` | 调度器内等待下发 |
| D2S | `blk_mq_start_request` → `*_queue_rq` | 块层到驱动提交 |
| S2C | `*_queue_rq` → `blk_mq_end_request` | 驱动提交 → 硬件/设备/中断完成 |
| D2C / Q2C / V2C | — | 各起点总延迟 |

队列并发：每次 S 提交时采样该设备在途请求数，输出 DEPTH 行（AVG/P50/P99 为区间分布，MAX 为启动以来峰值）；头部每周期打印当前在途数（per device）。

S 按驱动尝试挂载 `nvme_queue_rq`、`scsi_queue_rq`、`virtio_queue_rq`、`loop_queue_rq`，挂载失败时跳过对应探针。

说明：
- 文件系统读写最终落到块层才可见；页缓存命中不产生 I/O，天然不会出现。Q 起点即"文件系统真正下发 I/O"的时刻。
- blktrace 的 **A（remap）只在 device-mapper 层叠时触发**，直连设备无此事件；需要时可挂 `block:block_bio_remap`。
- merge/split 会改 bio key，这部分请求记不到 Q，退化为从 I/D 起算。
- I 阶段优先挂载 `block_rq_insert` raw tracepoint，挂载失败时尝试 `blk_mq_insert_request` kprobe。两者都不可用时，Q2I、A2I 和 I2D 无样本，其余阶段继续采集。
- 请求绕过 I 阶段时，D 探针会补建跟踪条目并尝试关联已有的 bio 时间戳。
- 直方图为 log2 桶（64 桶，[2^b, 2^(b+1)) ns），输出区间差分的 COUNT/AVG/P50/P99/MAX。

## 构建

拷贝整个目录到目标机器后直接 `make`：构建前自动检查依赖（clang ≥10、bpftool、libbpf 头文件与库、zlib/libelf、内核 BTF `/sys/kernel/btf/vmlinux`），缺什么打印对应的 `apt install` / `dnf install` 命令并中止。`make check` 只做检查不构建。

`vmlinux.h` 在目标机首次 `make` 时自动生成（读目标机自己的内核 BTF，CO-RE 在此重定位，换机器/换内核无需改代码）。

## 运行（需 root）

```
sudo ./nvme_latency                        # 所有块设备，5s 一报
sudo ./nvme_latency -d sda -d nvme0n1      # 多盘：多次 -d
sudo ./nvme_latency -d sda,nvme0n1,nvme1n1 # 或逗号分隔
sudo ./nvme_latency -d sda -i 1            # 1s 间隔
```

多盘：统计按设备分桶（hash keyed `dev_t`，上限 64 盘），每周期按设备分节打印各阶段延迟与 DEPTH 并发行，头部列出每个设备的实时在途数；设备号自动解析为 sysfs 名称。

输出示例（每行为一个阶段一个读写方向）：

```
--- READ ---
STAGE 说明                  COUNT    AVG(us)    P50(us)    P99(us)    MAX(us)
D2C   下发到完成(D->C)        128      95.3       88.0      190.0      256.0
Q2C   总延迟(Q->C)            128     120.7      104.0      240.0      384.0
```
