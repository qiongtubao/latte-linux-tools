AC_PREREQ([2.69])
AC_INIT([net-tools], [1.0.0], [], [net-tools])
AC_CONFIG_SRCDIR([src/net_stats.c])
AC_CONFIG_AUX_DIR([build-aux])
AM_INIT_AUTOMAKE([foreign subdir-objects -Wall])
AC_PROG_CC
PKG_CHECK_MODULES([LIBBPF], [libbpf >= 0.6])

AC_ARG_VAR([CLANG], [clang with the BPF backend])
AC_ARG_VAR([BPFTOOL], [bpftool with BTF dump and skeleton generation])
AC_CHECK_PROGS([CLANG], [clang clang-21 clang-20 clang-19 clang-18 clang-17 clang-16 clang-15 clang-14 clang-13 clang-12 clang-11 clang-10])
AC_CHECK_PROGS([BPFTOOL], [bpftool])
test -n "$CLANG" || AC_MSG_ERROR([install clang with the BPF backend])
test -n "$BPFTOOL" || AC_MSG_ERROR([install bpftool])

AC_ARG_WITH([vmlinux-btf],
  [AS_HELP_STRING([--with-vmlinux-btf=PATH], [BTF for generating vmlinux.h (default /sys/kernel/btf/vmlinux)])],
  [VMLINUX_BTF=$withval], [VMLINUX_BTF=/sys/kernel/btf/vmlinux])
case "$VMLINUX_BTF" in
  /*) ;;
  *) VMLINUX_BTF="$(pwd)/$VMLINUX_BTF" ;;
esac
test -r "$VMLINUX_BTF" || AC_MSG_ERROR([cannot read kernel BTF at $VMLINUX_BTF])
AC_SUBST([VMLINUX_BTF])

AC_MSG_CHECKING([whether clang and bpftool can build a BPF skeleton])
cat > conftest.bpf.c <<'_ACEOF'
int probe(void) __attribute__((section("socket"), used));
int probe(void) { return 0; }
_ACEOF
if "$CLANG" -target bpf -O2 -g -c conftest.bpf.c -o conftest.bpf.o >&AS_MESSAGE_LOG_FD 2>&1 &&
   "$BPFTOOL" gen skeleton conftest.bpf.o >/dev/null 2>&AS_MESSAGE_LOG_FD &&
   "$BPFTOOL" btf dump file conftest.bpf.o format c >/dev/null 2>&AS_MESSAGE_LOG_FD; then
  AC_MSG_RESULT([yes])
else
  AC_MSG_RESULT([no])
  AC_MSG_ERROR([install a BPF-capable clang and a bpftool supporting gen skeleton and btf dump])
fi
rm -f conftest.bpf.c conftest.bpf.o
AC_CONFIG_FILES([Makefile])
AC_OUTPUT
