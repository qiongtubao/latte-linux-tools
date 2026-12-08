# cpu — CPU 可观测性 eBPF 工具集(automake)
# 流程: ./autogen.sh && ./configure && make
# 构建期自动生成 vmlinux.h(bpftool btf dump 内核 BTF), 生成物全在 build/,
# make clean 一并清理(vmlinux.h/.o/skel.h/可执行文件)。

AUTOMAKE_OPTIONS = -Wno-portability
ACLOCAL_AMFLAGS = -I m4

# ---------- 工具链(configure 探测, 可 make CLANG=... 覆盖) ----------
CLANG = @CLANG@
BPFTOOL = @BPFTOOL@
LIBBPF_CFLAGS = @LIBBPF_CFLAGS@
LIBBPF_LIBS = @LIBBPF_LIBS@
BPF_ARCH = @BPF_ARCH@
BPF_TARGET = @BPF_TARGET@
BPF_CPU = @BPF_CPU@
VMLINUX_BTF = @VMLINUX_BTF@
KERNEL_RELEASE = @KERNEL_RELEASE@

# ---------- 编译选项 ----------
# BPF 侧: -g 保留 BTF(CO-RE 重定位必需); -D__TARGET_ARCH_ 供 bpf_tracing.h
BPFCFLAGS = -O2 -g -Wall -I$(srcdir)/src -I$(srcdir)/src/common \
	-I$(top_builddir)/build $(LIBBPF_CFLAGS) \
	-target $(BPF_TARGET) -mcpu=$(BPF_CPU) -D__TARGET_ARCH_$(BPF_ARCH)
# 用户态: config.h 提供版本分派宏; 公共组件在 src/common
AM_CFLAGS = -O2 -g -Wall -DHAVE_CONFIG_H \
	-I$(top_builddir) -I$(top_builddir)/build -I$(srcdir)/src \
	-I$(srcdir)/src/common $(LIBBPF_CFLAGS)

# .bpf.o 是 skeleton 的中间产物, 禁止 make 自动删除
.SECONDARY:
.DELETE_ON_ERROR:
PROGS = cpu_switch cpu_usage softirq_dist numa_topo runqlat cpufreq

# ---------- 用户态(automake 原生管理: 编译/链接/清理) ----------
bin_PROGRAMS = $(PROGS)
dist_bin_SCRIPTS = perf_hotspots.sh cpu_collect.sh

# 公共组件静态库(组件形式: 各工具只链公共库)
noinst_LIBRARIES = libcommon.a
libcommon_a_SOURCES = src/common/common.c src/common/common.h
libcommon_a_CFLAGS = $(AM_CFLAGS)

# 每工具: 用户态源码 + 公共库 + libbpf
cpu_switch_SOURCES = src/cpu_switch.c src/common/common.h
cpu_usage_SOURCES = src/cpu_usage.c src/common/common.h
softirq_dist_SOURCES = src/softirq_dist.c src/common/common.h
numa_topo_SOURCES = src/numa_topo.c src/common/common.h
runqlat_SOURCES = src/runqlat.c src/common/common.h
cpufreq_SOURCES = src/cpufreq.c src/common/common.h
LDADD = libcommon.a $(LIBBPF_LIBS)

# ---------- BPF 侧(生成物隔离在 build/, 不入 dist) ----------
BPF_SRC = src/cpu_switch.bpf.c src/cpu_usage.bpf.c src/softirq_dist.bpf.c \
	src/numa_topo.bpf.c src/runqlat.bpf.c src/cpufreq.bpf.c
EXTRA_DIST = $(BPF_SRC) src/common/compat.bpf.h src/common/filter.bpf.h autogen.sh README.md

BUILD = build

$(BUILD)/stamp:
	@mkdir -p $(BUILD) && touch $@

# vmlinux.h: 构建期由 bpftool 从内核 BTF dump 生成(不入库, clean 清理)
empty :=
space := $(empty) $(empty)
escaped_btf = $(subst $(space),\$(space),$(VMLINUX_BTF))

$(BUILD)/vmlinux.h: $(escaped_btf) Makefile | $(BUILD)/stamp
	@echo "  GEN      $@ ($(VMLINUX_BTF), kernel $(KERNEL_RELEASE))"
	$(BPFTOOL) btf dump file "$(VMLINUX_BTF)" format c > $@

$(BUILD)/%.bpf.o: $(srcdir)/src/%.bpf.c $(BUILD)/vmlinux.h \
		$(srcdir)/src/common/compat.bpf.h $(srcdir)/src/common/filter.bpf.h Makefile | $(BUILD)/stamp
	@echo "  BPF      $@"
	$(CLANG) $(BPFCFLAGS) -c $< -o $@

$(BUILD)/%.skel.h: $(BUILD)/%.bpf.o Makefile
	@echo "  SKEL     $@"
	$(BPFTOOL) gen skeleton $< > $@

# 单独构建某个程序时也先生成该程序的 skeleton。
src/cpu_switch.$(OBJEXT): $(BUILD)/cpu_switch.skel.h
src/cpu_usage.$(OBJEXT): $(BUILD)/cpu_usage.skel.h
src/softirq_dist.$(OBJEXT): $(BUILD)/softirq_dist.skel.h
src/numa_topo.$(OBJEXT): $(BUILD)/numa_topo.skel.h
src/runqlat.$(OBJEXT): $(BUILD)/runqlat.skel.h
src/cpufreq.$(OBJEXT): $(BUILD)/cpufreq.skel.h

BUILT_SOURCES = $(BUILD)/vmlinux.h $(PROGS:%=$(BUILD)/%.skel.h)
MAINTAINERCLEANFILES = $(BUILT_SOURCES)

# ---------- 检查/安装/清理 ----------
.PHONY: envcheck distclean-local
envcheck: all
	@echo "== 环境 =="
	$(CLANG) --version | head -1
	$(BPFTOOL) version | head -1
	@echo "kernel: $(KERNEL_RELEASE)  BTF: $(VMLINUX_BTF)"
	@test -r "$(VMLINUX_BTF)"

# 清理全部生成物(vmlinux.h/骨架/BPF 对象/可执行文件) — 需求: clean 要清掉
clean-local:
	rm -rf $(BUILD)

distclean-local:
	rm -rf autom4te.cache
