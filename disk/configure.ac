# -*- Autoconf -*-
# disk 工具集 — autoconf 环境探测
# 检查: gcc/clang(BPF 后端)、bpftool(skeleton 能力)、libbpf(版本区分)、
#       zlib/libelf、内核 BTF(vmlinux.h 由 bpftool 从 /sys/kernel/btf/vmlinux 生成)
AC_PREREQ([2.69])
AC_INIT([disk-tools],[1.0.0],[dong@example.com],[disk])
AC_CONFIG_SRCDIR([src/nvme_latency.c])
AC_CONFIG_AUX_DIR([build-aux])
AC_CONFIG_MACRO_DIRS([m4])
AC_CONFIG_HEADERS([config.h:config.h.in])
AM_INIT_AUTOMAKE([foreign subdir-objects -Wall])
AC_PROG_CC
AC_PROG_RANLIB
AM_PROG_AR

# ---------- 目标体系结构(BPF -D__TARGET_ARCH_xxx) ----------
# 映射 uname -m -> vmlinux.h/BPF 目标命名
AC_MSG_CHECKING([target arch for BPF])
case "$(uname -m)" in
	x86_64)		BPF_ARCH=x86 ;;
	aarch64)	BPF_ARCH=arm64 ;;
	riscv64)	BPF_ARCH=riscv ;;
	loongarch64)	BPF_ARCH=loongarch ;;
	mips64*)	BPF_ARCH=mips ;;
	s390x)		BPF_ARCH=s390 ;;
	*)		BPF_ARCH=x86
			AC_MSG_WARN([未知架构 $(uname -m), 按 x86 处理]) ;;
esac
AC_MSG_RESULT([$BPF_ARCH])
AC_SUBST([BPF_ARCH])

# ---------- clang(带 BPF 后端) ----------
AC_ARG_VAR([CLANG],[clang 编译器路径(需含 BPF 后端)])
if test -z "$CLANG"; then
	AC_CHECK_PROGS([CLANG],[clang clang-18 clang-17 clang-16 clang-15 clang-14 clang-13 clang-12 clang-11 clang-10])
fi
if test -z "$CLANG"; then
	AC_MSG_ERROR([未找到 clang(>=10, 需含 BPF 后端): Ubuntu: apt install clang / RHEL: dnf install clang])
fi
AC_MSG_CHECKING([whether $CLANG has BPF backend])
AC_LANG_PUSH([C])
# BPF 目标 + -mno-red-zone 类检查: 直接编译一个空函数
cat > conftest.bpf.c <<_ACEOF
int __conftest(void) { return 0; }
_ACEOF
if $CLANG -O2 -g -target bpf -c conftest.bpf.c -o conftest.bpf.o 2>conftest.err; then
	AC_MSG_RESULT([yes])
else
	AC_MSG_RESULT([no])
	cat conftest.err >&AS_MESSAGE_LOG_FD
	AC_MSG_ERROR([$CLANG 不支持 BPF 后端(-target bpf), 请安装完整 clang 工具链])
fi
AC_LANG_POP([C])

# 最低版本检查: BTF/骨架/环形缓冲等特性要求 clang >= 10
CLANG_MAJOR=`$CLANG --version 2>/dev/null | sed -n 's/.*version \([[0-9]]*\).*/\1/p'`
test -z "$CLANG_MAJOR" && CLANG_MAJOR=0
if test "$CLANG_MAJOR" -lt 10; then
	AC_MSG_ERROR([clang 版本过低($CLANG_MAJOR < 10), BTF 重新定位需要 clang>=10])
fi

# ---------- bpftool(生成骨架 + 从 BTF 生成 vmlinux.h) ----------
AC_ARG_VAR([BPFTOOL],[bpftool 路径(需要 gen skeleton 与 btf dump)])
if test -z "$BPFTOOL"; then
	AC_CHECK_PROGS([BPFTOOL],[bpftool])
fi
if test -z "$BPFTOOL"; then
	AC_MSG_ERROR([未找到 bpftool: Ubuntu: apt install bpftool / RHEL: dnf install bpftool])
fi
# 功能探测: 能否从 BPF 对象生成 skeleton(老 bpftool 无 gen skeleton)
AC_MSG_CHECKING([whether $BPFTOOL can gen skeleton])
if $BPFTOOL gen skeleton conftest.bpf.o > conftest.skel.h 2>conftest.err; then
	AC_MSG_RESULT([yes])
else
	AC_MSG_RESULT([no])
	AC_MSG_ERROR([$BPFTOOL 不支持 gen skeleton(需要 bpftool >= 5.6 / kernel 5.2+)])
fi
# btf dump 子命令(vmlinux.h 生成用)
AC_MSG_CHECKING([whether $BPFTOOL has btf dump])
if $BPFTOOL btf dump file conftest.bpf.o format c > conftest.dump.h 2>/dev/null; then
	AC_MSG_RESULT([yes])
else
	AC_MSG_RESULT([no])
	AC_MSG_ERROR([$BPFTOOL 不支持 btf dump, 无法生成 vmlinux.h(需要 bpftool >= 5.6)])
fi

# ---------- libbpf(>=0.6; 1.x 直接支持; 版本区分由代码按宏分派) ----------
PKG_CHECK_MODULES([LIBBPF],[libbpf >= 0.6],[],[
	# 无 pkg-config 或版本太老: 直接查头文件+库
	AC_CHECK_HEADER([bpf/libbpf.h],[],[AC_MSG_ERROR([缺 libbpf 头文件: apt install libbpf-dev / dnf install libbpf-devel])])
	AC_CHECK_HEADER([bpf/bpf_helpers.h],[],[AC_MSG_ERROR([缺 bpf_helpers.h(libbpf 头文件包)])],
		[[#include <linux/types.h>]])
	AC_CHECK_LIB([bpf],[bpf_object__open],[],[AC_MSG_ERROR([缺 libbpf 库])])
	LIBBPF_LIBS="-lbpf"
	LIBBPF_CFLAGS=""
])
AC_SUBST([LIBBPF_CFLAGS])
AC_SUBST([LIBBPF_LIBS])
CPPFLAGS="$CPPFLAGS $LIBBPF_CFLAGS"
LIBS="$LIBS $LIBBPF_LIBS"

# libbpf 版本宏(libbpf_version.h, >=0.6 提供): 供 nvme_latency.c 做版本分派
AC_CHECK_HEADER([bpf/libbpf_version.h],[],[
	AC_MSG_WARN([缺 bpf/libbpf_version.h(<0.6?), 按旧 libbpf API 兜底编译])
])
AC_CHECK_DECL([bpf_map__set_initial_value],
	[AC_DEFINE([HAVE_BPF_MAP__SET_INITIAL_VALUE],[1],[libbpf 提供 bpf_map__set_initial_value])],
	[],[[#include <bpf/libbpf.h>]])
AC_CHECK_DECL([bpf_map_update_elem],
	[AC_DEFINE([HAVE_BPF_MAP_UPDATE_ELEM],[1],[libbpf 提供 bpf_map_update_elem])],
	[],[[#include <bpf/bpf.h>]])

# ---------- zlib / libelf(libbpf 链接依赖) ----------
AC_CHECK_HEADER([elf.h],[],[AC_MSG_ERROR([缺 elf.h(elfutils-libelf-devel)])])
AC_CHECK_LIB([elf],[elf_memory],[],[AC_MSG_ERROR([缺 libelf: apt install libelf-dev / dnf install elfutils-libelf-devel])])
AC_CHECK_LIB([z],[uncompress],[],[AC_MSG_ERROR([缺 zlib: apt install zlib1g-dev / dnf install zlib-devel])])

# libbpf 0.5 起提供新版内核 BTF 加载接口。
AC_CHECK_FUNCS([btf__load_vmlinux_btf])

# ---------- 内核 BTF(vmlinux.h 由 bpftool 从它生成) ----------
AC_ARG_WITH([vmlinux-btf],
	[AS_HELP_STRING([--with-vmlinux-btf=PATH],[内核 BTF 路径(默认 /sys/kernel/btf/vmlinux)])],
	[VMLINUX_BTF=$withval],[VMLINUX_BTF=/sys/kernel/btf/vmlinux])
AC_SUBST([VMLINUX_BTF])
AC_MSG_CHECKING([kernel BTF at $VMLINUX_BTF])
if test -f "$VMLINUX_BTF"; then
	AC_MSG_RESULT([yes])
else
	AC_MSG_RESULT([no])
	AC_MSG_ERROR([未找到内核 BTF($VMLINUX_BTF).
需要内核 >= 5.2 且 CONFIG_DEBUG_INFO_BTF=y.
若 BTF 在别处: ./configure --with-vmlinux-btf=/path/to/vmlinux])
fi
# 内核版本
KERNEL_RELEASE=`uname -r`
AC_SUBST([KERNEL_RELEASE])

AC_CONFIG_FILES([Makefile])
AC_OUTPUT

# ---------- 配置摘要 ----------
AS_BOX([disk 工具集配置完成])
echo "
  CC:               $CC
  CLANG:            $CLANG (major $CLANG_MAJOR, BPF arch: $BPF_ARCH)
  BPFTOOL:          $BPFTOOL
  libbpf CFLAGS:    $LIBBPF_CFLAGS
  libbpf LIBS:      $LIBBPF_LIBS
  kernel:           $KERNEL_RELEASE
  kernel BTF:       $VMLINUX_BTF
  vmlinux.h:        构建时由 bpftool btf dump 生成
  build:            make
  clean:            make clean (清理生成的 vmlinux.h/骨架/BPF 对象)
"
