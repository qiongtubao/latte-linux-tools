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
| `0` (TASK_RUNNING) | 被抢占（非自愿） | 时间片耗尽 / 更高优先级到来 |
| `TASK_INTERRUPTIBLE` | 自愿睡眠 | 等 IO/锁/条件变量/epoll |
| `TASK_UNINTERRUPTIBLE` | 不可中断等待 | 通常磁盘 IO、内核锁 |
| `TASK_STOPPED\|TRACED` | 停止/跟踪 | gdb、SIGSTOP |
| 其余（EXIT_*） | 退出 | 进程终止 |

- 被抢占占比高 → CPU 竞争激烈；不可中断高 → 块 IO 瓶颈（配合 `ebpf_nvme_latency`）。
- off-CPU Top：任务切出→切入间隔累计，显示谁在等待、等多久。
- 增强：被抢占时按 next 任务记"Top 抢占者"；每任务自愿/非自愿切换计数。
  自愿睡眠多 = 等事件（正常）；非自愿多 = 该任务被频繁抢占或抢占别人。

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
./configure           # 环境检查: gcc/clang(BPF 后端)/bpftool/libbpf>=0.6/zlib/libelf/内核 BTF
make                  # 构建期自动: bpftool btf dump 生成 vmlinux.h(不入库)
make clean            # 清理 build/(vmlinux.h、骨架、BPF 对象、可执行文件)
```

可覆盖项: `./configure CLANG=clang-15 BPFTOOL=/path/bpftool`、
`--with-vmlinux-btf=/path/to/vmlinux`(BTF 不在默认路径时)。

configure 打印配置摘要(CC/clang 版本/BPF 架构/libbpf/内核版本/BTF 路径);
环境不满足时直接报错并给出安装命令(Ubuntu/RHEL/Arch/openSUSE)。

## 使用方式

所有工具需 root, 共用参数:

| 参数 | 说明 |
|---|---|
| `-i 秒` | 打印间隔(默认 5) |
| `-n 条数` | Top N 条数(默认 10, 最大 16) |
| `-p pid` | 只统计指定进程(按 TGID/TID 过滤) |
| `-q` | 静默模式 |
| `-h` | 帮助 |

```sh
sudo ./cpu_switch -i 5 -n 10          # 全机
sudo ./cpu_switch -i 5 -p 1234        # 只看进程 1234
sudo ./cpu_usage -i 5 -p 1234         # 进程 1234 的 CPU 使用
sudo ./runqlat -i 5 -p 1234           # 进程 1234 的调度延迟
sudo ./numa_topo -i 5 -p 1234         # 进程 1234 的跨节点迁移
sudo ./softirq_dist -i 5              # 软/硬中断(全机事件, 无进程维度)
sudo ./cpufreq -i 5                   # CPU 频率(全机硬件事件, 无进程维度)
```

-p 过滤在 BPF 侧早期丢弃(公共组件 `src/common/filter.bpf.h`);
cpu_switch 的 off-CPU 配对按 prev/next 双向命中放行;
softirq_dist/cpufreq 为全机事件, 不支持 -p。

## 架构

```text
src/
├── common/            公共组件(用户态 libcommon.a + BPF 侧头文件)
│   ├── common.c/.h    参数解析/信号/percpu 读清零/hash 遍历/Top-N/libbpf 版本兼容
│   └── filter.bpf.h   BPF 侧进程过滤(ftarget_pid/ftarget_on 映射 + pass_filter)
├── *.bpf.c            BPF 程序(tracepoint 挂载, include filter.bpf.h 接过滤)
├── *.c                各工具用户态逻辑(采样/聚合/打印)
└── vmlinux.h          构建期由 bpftool 生成(不入库)
```

版本兼容策略:
- 不同内核: CO-RE 重定位(5.2+ 且 CONFIG_DEBUG_INFO_BTF=y), vmlinux.h 从本机 BTF 生成;
- 不同 libbpf(>=0.6): configure 探测 + `common.h` 按版本宏分派(CPU 数探测等走 compat 组件);
- 不同 clang(>=10)/bpftool(>=5.6): configure 做功能探测(gen skeleton/btf dump)。

## 验证

- 编译：`make` 用户态与 BPF 侧零 warning（仅 vmlinux.h 自身 5 条既有声明警告，与 `ebpf_nvme_latency` 相同）。
- 运行需 root 与 `CONFIG_BPF_SYSCALL`；无 root 时报 `load 失败(需 root/BPF 权限): Operation not permitted`，属预期。
- `runqlat` 的 log2 桶用有界循环实现（clang 18 BPF 后端不支持 `__builtin_clzll`）。
