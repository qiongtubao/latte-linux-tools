# cpu — CPU 可观测性 eBPF 工具集

基于 CO-RE + libbpf（与上层 `ebpf_nvme_latency` 同一套约定），tracepoint 挂载，零内核补丁。
运行需 root。六个工具互相独立，可同时运行。

| 工具 | 回答的问题 | 挂载点 | 主要数据 |
|---|---|---|---|
| `cpu_switch` | CPU 在切换，为什么？谁在等？谁抢占了谁？ | `tp/sched/sched_switch` | 切换原因分类、每 CPU 切换速率、off-CPU Top、每任务自愿/非自愿计数、Top 抢占者 |
| `cpu_usage` | CPU 时间花在哪个核、哪个任务？ | `tp/sched/sched_switch` | 每 CPU 忙闲%、任务 on-CPU Top |
| `runqlat` | 唤醒后排队多久才上 CPU（CPU 饱和度）？ | `tp/sched/sched_wakeup(+_new)` + `sched_switch` | log2 μs 调度延迟直方图、每 CPU 最大排队 |
| `softirq_dist` | 内核态（软/硬中断）在哪个核吃 CPU？耗时多少？ | `tp/irq/softirq_{entry,exit}`、`tp/irq/irq_handler_{entry,exit}` | 每向量每 CPU 次数/耗时、每 irq 耗时 Top、每 CPU 硬中断次数/耗时 |
| `numa_topo` | CPU 属哪个 NUMA 节点、节点内存多少、迁移跨不跨节点？谁在频繁迁移？ | `tp/sched/sched_migrate_task` | CPU→node 拓扑、节点 meminfo、跨节点迁移率、每任务迁移 Top |
| `cpufreq` | CPU 是否降频？频率驻留在哪档？ | `tp/power/cpu_frequency` | 每 CPU 当前频率/切换次数、各频率驻留占比 |

## 1. cpu_switch — 切换原因 + off-CPU

按 `prev_state` 分类（`tp/sched/sched_switch` 上下文）：

| prev_state | 原因 | 典型含义 |
|---|---|---|
| `R+`（`TASK_REPORT_MAX`） | 被抢占 | 时间片耗尽 / 更高优先级到来 |
| `TASK_INTERRUPTIBLE` | 自愿睡眠 | 等 IO/锁/条件变量/epoll |
| `TASK_UNINTERRUPTIBLE` | 不可中断等待 | 通常磁盘 IO、内核锁 |
| `TASK_STOPPED\|TRACED` | 停止/跟踪 | gdb、SIGSTOP |
| `EXIT_DEAD` / `EXIT_ZOMBIE` | 退出 | 进程终止 |
| `0`（TASK_RUNNING）及其余状态 | 可运行 / 其他 | 包括仍可运行的切换、parked 和 idle |

- 被抢占占比高 → CPU 竞争激烈；不可中断高 → 块 IO 瓶颈（配合 `ebpf_nvme_latency`）。
- off-CPU Top：任务切出→切入间隔累计，显示谁在等待、等多久。
- 增强：被抢占时按 next 任务记"Top 抢占者"；每任务自愿/非自愿切换计数。
  自愿睡眠多 = 等事件（正常）；非自愿多 = 该任务常在仍可运行时被切出。

```sh
sudo ./cpu_switch -i 5 -n 10   # 5s 一打印, Top 10
```

## 2. cpu_usage — 每 CPU 忙闲 + 任务 CPU 分布

- 每 CPU 忙闲：sched_switch 事件间隔内，上一任务非 idle 即计忙，窗口清零后按 CPU 打印 busy%。
- 任务 on-CPU Top：任务切入→切出的运行时长按 tid+comm 聚合，占全机容量百分比。
- 线程级统计（key 为 tid），想看进程级可按 comm 自行聚合。

```sh
sudo ./cpu_usage -i 5 -n 10
```

查指定进程的函数热点时，把 PID 传给 `perf_hotspots.sh`。脚本用系统的
`perf` 采样，默认 10 秒，可用 `-t 秒数` 指定时长。输出按函数自身的 CPU
采样占比排序，显示 0.1% 及以上的函数。

```sh
sudo ./perf_hotspots.sh 1234
sudo ./perf_hotspots.sh -t 60 1234
```

### 整机 CPU 排查

```sh
sudo ./cpu_collect.sh -t 30
```

默认采集 10 秒。终端和 `summary.txt` 自动列出最忙的 CPU、中断来源、
CPU 占用与切换最多的线程，以及 8 条活跃热点和简短调用栈。完整数据保存在
同一目录下，含 `mpstat.txt`、`pidstat.txt`、`perf-report.txt` 和 `perf.data`。
工具缺失或权限不足时，`status.txt` 会列出缺失项。

用 `-r` 可以读取已有目录并打印同一份精简报告。可用 `-c` 筛选 perf 的任务名，
或用 `-s` 筛选函数名，多个名称用逗号分隔。

```sh
sudo ./cpu_collect.sh -r /tmp/cpu-collect.XXXXXX
```

## 3. runqlat — 调度延迟（唤醒 → 上 CPU）

off-CPU（睡眠等待）与 runqlat（可运行但没 CPU 用）是两个不同维度：runqlat 高 = CPU 算力不够或调度不公。
唤醒时刻记在 hash，`sched_switch` 切入时算差值，进 log2 微秒直方图；附每 CPU 窗口最大排队。

```sh
sudo ./runqlat -i 5
```

## 4. softirq_dist — 软/硬中断 CPU 分布

- `softirq_entry/exit` 成对计时：每向量（TIMER/NET_RX/BLOCK/RCU…）次数 + 累计耗时 + 平均耗时。
- `irq_handler_entry/exit` 配对计时：每 irq 耗时 Top、每 CPU 硬中断次数/总耗时。
- 中断集中少数核 / NET_RX 软中断过高 → RPS/RFS、irqaffinity 调优方向。

```sh
sudo ./softirq_dist -i 5
```

## 5. numa_topo — NUMA 拓扑 + 跨节点迁移

- 用户态读 `/sys/devices/system/node/nodeN/{cpulist,meminfo}`：CPU→node 映射、各节点内存（MemTotal/MemFree/Active/Inactive/Slab）。
- BPF 侧（`tp/sched/sched_migrate_task`）：用预填的 `cpu_node` 数组比对 `orig_cpu`/`dest_cpu` 所在节点，统计同节点 vs 跨节点迁移；每任务迁移次数 Top。
- 跨节点比例高 → 调度器布局或绑核问题；某任务迁移次数异常多 → 该线程抖动。
- 内存 locality（远端内存访问）本工具不测；需要时用 `perf c2c` 或 `numastat` 补充。

```sh
sudo ./numa_topo -i 5
```

## 6. cpufreq — CPU 频率 / P-state

- `power:cpu_frequency` 记录每次调频：各频率驻留时间累计、每 CPU 窗口切换次数、当前频率。
- 降频导致卡顿、或频率频繁抖动（每秒上千次切换 = governor 参数问题）一眼可见。
- 注：vmlinux.h 缺该 tracepoint 结构，按 tracefs format 自定义 `cpu_frequency_ctx`。

```sh
sudo ./cpufreq -i 5
```

## 构建(autotools)

```sh
./autogen.sh          # 生成 configure(首次或 configure.ac 变更后)
./configure           # 检查宿主编译器、Clang BPF 后端和目标内核 BTF
make                  # 构建期自动: bpftool btf dump 生成 vmlinux.h(不入库)
make install          # 安装六个可执行文件，支持 DESTDIR
make clean            # 清理生成的头文件、对象和可执行文件
```

可用 `CLANG=clang-15`、`BPFTOOL=/path/to/bpftool` 或 `BPF_CPU=v3` 覆盖默认设置。
默认使用 BPF ISA v1，避免 Clang 升级时隐式改变指令集。
为其他内核编译时，使用 `--with-vmlinux-btf=/path/to/vmlinux` 提供该内核的 ELF 或原始 BTF。
交叉编译同时指定 Autoconf 的 `--host` 和目标用户态工具链。

`configure` 使用目标 BTF 编译一个 CO-RE BPF 程序，再用选定的 bpftool 生成 skeleton，
并与用户态 libbpf 头文件和库编译链接。支持提供 skeleton API 的旧版 libbpf，
包括缺少 `bpf/libbpf_version.h` 的版本。非系统路径下可设置 `LIBBPF_CFLAGS` 和
`LIBBPF_LIBS`。如果生成的 skeleton 与旧版 libbpf 不兼容，可通过 `BPFTOOL` 选择匹配的工具。

## 使用方式

所有工具需 root, 共用参数:

| 参数 | 说明 |
|---|---|
| `-i 秒` | 打印间隔(默认 5) |
| `-n 条数` | Top N 条数(默认 10, 最大 16) |
| `-p tid` | 按线程 ID 过滤任务统计 |
| `-q` | 静默模式 |
| `-h` | 帮助 |

```sh
sudo ./cpu_switch -i 5 -n 10          # 全机
sudo ./cpu_switch -i 5 -p 1234        # 只看线程 1234
sudo ./cpu_usage -i 5 -p 1234         # 线程 1234 的 CPU 使用
sudo ./runqlat -i 5 -p 1234           # 线程 1234 的调度延迟
sudo ./numa_topo -i 5 -p 1234         # 线程 1234 的跨节点迁移
sudo ./softirq_dist -i 5              # 软/硬中断(全机事件, 无进程维度)
sudo ./cpufreq -i 5                   # CPU 频率(全机硬件事件, 无进程维度)
```

`-p` 使用 tracepoint 中的线程 ID。进程号作为参数时只匹配主线程。
`cpu_switch` 的切换原因和每 CPU 速率、`cpu_usage` 的 CPU 忙闲均按全机统计。
`softirq_dist` 和 `cpufreq` 仅采集全机事件。

## 架构

```text
src/
├── common/            公共组件(用户态 libcommon.a + BPF 侧头文件)
│   ├── common.c/.h    参数解析/信号/percpu 读清零/hash 遍历/Top-N/libbpf 版本兼容
│   └── filter.bpf.h   BPF 侧线程过滤(ftarget_pid/ftarget_on 映射 + pass_filter)
├── *.bpf.c            BPF 程序(tracepoint 挂载, include filter.bpf.h 接过滤)
├── *.c                各工具用户态逻辑(采样/聚合/打印)
build/vmlinux.h        构建期由 bpftool 生成
```

## 内核运行条件

- 目标内核需要启用 BPF syscall，并提供 CO-RE 所需的 BTF 和各工具对应的 tracepoint。CPU 频率事件是否可用还取决于平台。
- 在依赖 memlock 计量 BPF 对象的内核上，工具会在加载前尝试提高当前进程的 `RLIMIT_MEMLOCK`。提高硬限制需要 `CAP_SYS_RESOURCE`。
- `runqlat` 通过移位计算 log2 桶，BPF 程序无需有界循环。
- 每 CPU 显示和 NUMA 拓扑的 CPU ID 上限为 511。per-CPU map 的读写缓冲按内核 possible CPU 数分配。
- `make` 验证构建。具备 BPF 权限时，运行各工具以验证实际内核的 verifier、挂载和采样。
