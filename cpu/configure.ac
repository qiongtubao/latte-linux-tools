# -*- Autoconf -*-
# cpu 工具集 — autoconf 环境探测
# 从目标内核 BTF 生成头文件，并检查 Clang、bpftool 和 libbpf 是否兼容。
AC_PREREQ([2.69])
AC_INIT([cpu-tools],[1.0.0],[dong@example.com],[cpu])
AC_CONFIG_SRCDIR([src/cpu_switch.c])
AC_CONFIG_AUX_DIR([build-aux])
AC_CONFIG_MACRO_DIRS([m4])
AC_CONFIG_HEADERS([config.h:config.h.in])
AM_INIT_AUTOMAKE([foreign subdir-objects -Wall])
AC_CANONICAL_HOST
AC_PROG_CC
AC_PROG_RANLIB
AM_PROG_AR

# 交叉编译时使用目标体系结构与字节序。
AC_ARG_VAR([BPF_ARCH],[bpf_tracing.h 的目标架构名称])
AS_IF([test -z "$BPF_ARCH"], [
	AS_CASE([$host_cpu],
		[x86_64|i?86],[BPF_ARCH=x86],
		[aarch64*],[BPF_ARCH=arm64],
		[arm*],[BPF_ARCH=arm],
		[riscv64],[BPF_ARCH=riscv],
		[loongarch64],[BPF_ARCH=loongarch],
		[mips*],[BPF_ARCH=mips],
		[powerpc*],[BPF_ARCH=powerpc],
		[s390*],[BPF_ARCH=s390],
		[sparc*],[BPF_ARCH=sparc],
		[AC_MSG_ERROR([未知目标架构 $host_cpu，请设置 BPF_ARCH])])
])
AC_C_BIGENDIAN([BPF_TARGET=bpfeb],[BPF_TARGET=bpfel],
	[AC_MSG_ERROR([无法确定目标字节序])],
	[AC_MSG_ERROR([请分别为每种字节序构建])])
AC_ARG_VAR([BPF_CPU],[BPF 指令集目标，默认 v1])
AS_IF([test -z "$BPF_CPU"], [BPF_CPU=v1])
AC_SUBST([BPF_TARGET])

AC_ARG_VAR([CLANG],[clang 编译器路径，需含 BPF 后端])
AC_ARG_VAR([BPFTOOL],[bpftool 路径，需支持 gen skeleton 和 btf dump])
AC_CHECK_PROGS([BPFTOOL],[bpftool])
AS_IF([test -z "$BPFTOOL"], [AC_MSG_ERROR([未找到 bpftool])])

# pkg-config 可选。统一以头文件版本和实际编译链接结果为准。
PKG_CHECK_MODULES([LIBBPF],[libbpf >= 0.6],[],[
	LIBBPF_LIBS="-lbpf"
])
AC_CHECK_HEADER([elf.h],[],[AC_MSG_ERROR([缺 elf.h(elfutils-libelf-devel)])])
AC_CHECK_LIB([z],[uncompress],[],[AC_MSG_ERROR([缺 zlib])])
AC_CHECK_LIB([elf],[elf_memory],[],[AC_MSG_ERROR([缺 libelf])])
cpu_saved_CPPFLAGS=$CPPFLAGS
CPPFLAGS="$CPPFLAGS $LIBBPF_CFLAGS"
AC_COMPILE_IFELSE([AC_LANG_PROGRAM([[#include <bpf/libbpf_version.h>
#if LIBBPF_MAJOR_VERSION == 0 && LIBBPF_MINOR_VERSION < 6
#error libbpf 0.6 or newer required
#endif
]], [[]])], [], [AC_MSG_ERROR([需要 libbpf >= 0.6 的开发头文件])])

# ---------- 内核 BTF(vmlinux.h 由 bpftool 从它生成) ----------
AC_ARG_WITH([vmlinux-btf],
	[AS_HELP_STRING([--with-vmlinux-btf=PATH],[内核 BTF 路径(默认 /sys/kernel/btf/vmlinux)])],
	[VMLINUX_BTF=$withval],[VMLINUX_BTF=/sys/kernel/btf/vmlinux])
AS_CASE([$VMLINUX_BTF], [/*], [], [VMLINUX_BTF="$PWD/$VMLINUX_BTF"])
AC_SUBST([VMLINUX_BTF])
AC_MSG_CHECKING([whether $BPFTOOL can read kernel BTF at $VMLINUX_BTF])
if test -r "$VMLINUX_BTF" &&
	"$BPFTOOL" btf dump file "$VMLINUX_BTF" format c > conftest-vmlinux.h 2>&AS_MESSAGE_LOG_FD; then
	AC_MSG_RESULT([yes])
else
	rm -f conftest-vmlinux.h
	AC_MSG_ERROR([无法读取目标内核 BTF，请提供可用的 --with-vmlinux-btf=PATH])
fi

AC_MSG_CHECKING([for Clang with $BPF_TARGET $BPF_CPU and CO-RE support])
cat > conftest-cpu.bpf.c <<'_ACEOF'
#if !__has_attribute(preserve_access_index)
#error Clang CO-RE support required
#endif
#include "conftest-vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

SEC("tp/sched/sched_switch")
int test_switch(struct trace_event_raw_sched_switch *ctx)
{
	__u32 key = 0;
	__u64 *count = bpf_map_lookup_elem(&stats, &key);

	if (count && ctx->prev_pid)
		(*count)++;
	return 0;
}

char LICENSE[[]] SEC("license") = "GPL";
_ACEOF
cpu_clang_candidates="clang clang-23 clang-22 clang-21 clang-20 clang-19 clang-18 clang-17 clang-16 clang-15 clang-14 clang-13 clang-12 clang-11 clang-10"
cpu_try_clang () {
	"[$]1" -O2 -g -target "$BPF_TARGET" -mcpu="$BPF_CPU" \
		-D__TARGET_ARCH_$BPF_ARCH $LIBBPF_CFLAGS -c conftest-cpu.bpf.c \
		-o conftest-cpu.bpf.o >&AS_MESSAGE_LOG_FD 2>&1
}
if test -n "$CLANG"; then
	cpu_try_clang "$CLANG" || CLANG=
else
	for cpu_clang_candidate in $cpu_clang_candidates; do
		if command -v "$cpu_clang_candidate" >/dev/null 2>&1 &&
			cpu_try_clang "$cpu_clang_candidate"; then
			CLANG=$cpu_clang_candidate
			break
		fi
	done
fi
rm -f conftest-vmlinux.h conftest-cpu.bpf.c
AS_IF([test -z "$CLANG"], [AC_MSG_ERROR([Clang 无法编译带 CO-RE 的 BPF 程序，请检查 config.log])])
AC_MSG_RESULT([$CLANG])

AC_MSG_CHECKING([whether bpftool skeletons compile and link with libbpf])
if ! "$BPFTOOL" gen skeleton conftest-cpu.bpf.o name cpu_probe > conftest-cpu.skel.h 2>&AS_MESSAGE_LOG_FD; then
	rm -f conftest-cpu.bpf.o conftest-cpu.skel.h
	AC_MSG_ERROR([bpftool 无法生成 skeleton，请检查 config.log])
fi
cpu_saved_LIBS=$LIBS
LIBS="$LIBBPF_LIBS $LIBS"
AC_LINK_IFELSE([AC_LANG_PROGRAM([[#include <bpf/bpf.h>
#include "conftest-cpu.skel.h"
]], [[
	struct cpu_probe *probe = cpu_probe__open();
	int ret = probe ? cpu_probe__load(probe) : -1;
	if (!ret)
		ret = cpu_probe__attach(probe);
	cpu_probe__destroy(probe);
	return ret || libbpf_num_possible_cpus() < 1;
]])], [cpu_skeleton_ok=yes], [cpu_skeleton_ok=no])
LIBS=$cpu_saved_LIBS
CPPFLAGS=$cpu_saved_CPPFLAGS
rm -f conftest-cpu.bpf.o conftest-cpu.skel.h
AC_MSG_RESULT([$cpu_skeleton_ok])
AS_IF([test "$cpu_skeleton_ok" != yes],
	[AC_MSG_ERROR([bpftool 生成的 skeleton 与当前 libbpf/CC 不兼容，请检查 config.log])])

# 内核版本
KERNEL_RELEASE=`uname -r`
AC_SUBST([KERNEL_RELEASE])

AC_CONFIG_FILES([Makefile])
AC_OUTPUT

# ---------- 配置摘要 ----------
AS_BOX([cpu 工具集配置完成])
echo "
  CC:               $CC
  CLANG:            $CLANG ($BPF_TARGET, $BPF_CPU, arch: $BPF_ARCH)
  BPFTOOL:          $BPFTOOL
  libbpf CFLAGS:    $LIBBPF_CFLAGS
  libbpf LIBS:      $LIBBPF_LIBS
  kernel:           $KERNEL_RELEASE
  kernel BTF:       $VMLINUX_BTF
  vmlinux.h:        构建时由 bpftool btf dump 生成
  build:            make
  clean:            make clean (清理生成的 vmlinux.h/骨架/BPF 对象)
"
