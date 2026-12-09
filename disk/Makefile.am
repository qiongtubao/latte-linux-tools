# disk — 块层 I/O 延迟 eBPF 工具集(automake)
# 流程: ./autogen.sh && ./configure && make
# 构建期自动生成 vmlinux.h(bpftool btf dump 内核 BTF), 生成物全在 build/,
# make clean 一并清理(vmlinux.h/.o/skel.h/可执行文件)。

ACLOCAL_AMFLAGS = -I m4

# ---------- 工具链(configure 探测, 可 make CLANG=... 覆盖) ----------
CLANG = @CLANG@
BPFTOOL = @BPFTOOL@
LIBBPF_CFLAGS = @LIBBPF_CFLAGS@
LIBBPF_LIBS = @LIBBPF_LIBS@
BPF_ARCH = @BPF_ARCH@
VMLINUX_BTF = @VMLINUX_BTF@
KERNEL_RELEASE = @KERNEL_RELEASE@

# ---------- 编译选项 ----------
# BPF 侧: -g 保留 BTF(CO-RE 重定位必需); -D__TARGET_ARCH_ 供 bpf_tracing.h
BPFCFLAGS = -O2 -g -Wall -I$(srcdir)/src \
	-I$(top_builddir)/build -target bpf -D__TARGET_ARCH_$(BPF_ARCH)
# 用户态: config.h 提供版本分派宏; skeleton 在 build/
AM_CFLAGS = -O2 -g -Wall -DHAVE_CONFIG_H \
	-I$(top_builddir) -I$(top_builddir)/build -I$(srcdir)/src $(LIBBPF_CFLAGS)

# .bpf.o 是 skeleton 的中间产物, 禁止 make 自动删除
.SECONDARY:
PROGS = nvme_latency

# ---------- 用户态(automake 原生管理: 编译/链接/清理) ----------
bin_PROGRAMS = $(PROGS)

nvme_latency_SOURCES = src/nvme_latency.c src/nvme_latency.h
LDADD = $(LIBBPF_LIBS)

# ---------- BPF 侧(生成物隔离在 build/, 不入 dist) ----------
BPF_SRC = src/nvme_latency.bpf.c
EXTRA_DIST = $(BPF_SRC) src/vmlinux.fallback.h autogen.sh README.md disk_diagnostics.html

BUILD = build

$(BUILD)/stamp:
	@mkdir -p $(BUILD) && touch $@

# vmlinux.h: 构建期由 bpftool 从内核 BTF dump 生成(不入库, clean 清理);
# 内核 BTF 不可用时退回仓库自带 fallback
$(BUILD)/vmlinux.h: $(VMLINUX_BTF) $(BUILD)/stamp
	@echo "  GEN      $@ ($(VMLINUX_BTF), kernel $(KERNEL_RELEASE))"
	$(BPFTOOL) btf dump file $(VMLINUX_BTF) format c > $@

$(BUILD)/%.bpf.o: $(srcdir)/src/%.bpf.c $(BUILD)/vmlinux.h \
		$(srcdir)/src/nvme_latency.h $(BUILD)/stamp
	@echo "  BPF      $@"
	$(CLANG) $(BPFCFLAGS) -c $< -o $@

$(BUILD)/%.skel.h: $(BUILD)/%.bpf.o
	@echo "  SKEL     $@"
	$(BPFTOOL) gen skeleton $< > $@

# 用户态目标依赖 skeleton: automake 禁止覆盖 prog$(EXEEXT) 目标,
# 改用 BUILT_SOURCES(在 all 前先构建全部 skeleton)。
BUILT_SOURCES = $(BUILD)/vmlinux.h $(PROGS:%=$(BUILD)/%.skel.h)
MAINTAINERCLEANFILES = $(BUILT_SOURCES)

# ---------- 检查/安装/清理 ----------
.PHONY: envcheck distclean-local
envcheck: all
	@echo "== 环境 =="
	$(CLANG) --version | head -1
	$(BPFTOOL) version | head -1
	@echo "kernel: $(KERNEL_RELEASE)  BTF: $(VMLINUX_BTF)"
	@test -f $(VMLINUX_BTF)

install-exec-hook:
	@for p in $(PROGS); do \
		[ -f $(BUILD)/$$p ] && install -m755 $(BUILD)/$$p \
			$(DESTDIR)$(bindir)/$$p; done

# 清理全部生成物(vmlinux.h/骨架/BPF 对象/可执行文件) — 需求: clean 要清掉
clean-local:
	rm -rf $(BUILD)

distclean-local:
	rm -rf autom4te.cache
