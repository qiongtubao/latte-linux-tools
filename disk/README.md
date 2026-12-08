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
| I2D | `block_rq_insert` → `blk_mq_start_request` | 调度器内等待下发 |
| D2S | `blk_mq_start_request` → `*_queue_rq` | 块层开始请求到驱动入口，仅 S 在 D 之后时统计 |
| S2C | `*_queue_rq` → `block_rq_complete` | 驱动入口到块层完成 |
| D2C / Q2C / V2C | — | 各起点总延迟 |

每次 D 采样该设备的总在途请求数。READ/WRITE 下的 DEPTH 分别汇总由读/写下发触发的采样，单位是请求数。COUNT、AVG、P50、P99 为本周期统计，MAX 为启动以来的采样峰值。1～32 个请求的分位数精确分桶，更大深度显示所在桶的下界。报告头部的 `inflight` 为设备当前在途数。每次下发最多扣减一次，扣减发生在请求完成、重新排队或释放时。缺少重新排队探针时，计数保留到请求完成或释放。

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
sudo ./nvme_latency -d sda -d nvme0n1      # 多盘：多次 -d
sudo ./nvme_latency -d sda,nvme0n1,nvme1n1 # 或逗号分隔
sudo ./nvme_latency -d sda -i 1            # 1s 间隔
```

多盘：统计按设备分桶（hash keyed `dev_t`，上限 64 盘），每周期按设备分节打印各阶段延迟与 DEPTH 并发行，头部列出每个设备的实时在途数；设备号自动解析为 sysfs 名称。

输出示例（每行为一个阶段一个读写方向）：

```
--- READ ---
STAGE 说明                  COUNT    AVG(us)    P50(us)    P99(us)    MAX上界(us)
D2C   下发到完成(D->C)        128      95.3       88.0      190.0      256.0
Q2C   块层总延迟(Q->C)        128     120.7      104.0      240.0      384.0
DEPTH (请求数)  COUNT=128 AVG=3.0 P50=3 P99=7 MAX=8
```
