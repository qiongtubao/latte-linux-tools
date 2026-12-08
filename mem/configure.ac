AC_PREREQ([2.69])
AC_INIT([mem-tools], [1.0.0])
AC_CONFIG_SRCDIR([src/mem_collect.c])
AC_CONFIG_AUX_DIR([build-aux])
AC_CONFIG_MACRO_DIRS([m4])
AC_CONFIG_HEADERS([config.h])
AM_INIT_AUTOMAKE([foreign subdir-objects -Wall])
AC_PROG_CC
AC_C_BIGENDIAN([BPF_TARGET=bpfeb], [BPF_TARGET=bpfel],
    [AC_MSG_ERROR([could not determine the target byte order])])
AC_SUBST([BPF_TARGET])

AC_ARG_VAR([CLANG], [clang with a BPF backend])
AC_ARG_VAR([BPFTOOL], [bpftool with skeleton generation support])
AC_PATH_PROG([BPFTOOL], [bpftool])
AS_IF([test -z "$BPFTOOL"], [AC_MSG_ERROR([bpftool not found])])

cat > conftest.bpf.c <<'_ACEOF'
__attribute__((section("raw_tp/sched_process_exit"), used))
int probe(void *ctx) { return 0; }
__attribute__((section("license"), used))
char probe_license[[]] = "GPL";
_ACEOF
AC_MSG_CHECKING([for clang with a working $BPF_TARGET backend])
mem_check_clang () {
    "$[]1" -target "$BPF_TARGET" -mcpu=v1 -O2 -g \
        -c conftest.bpf.c -o conftest.bpf.o >>config.log 2>&1
}
mem_clang=
AS_IF([test -n "$CLANG"], [
    AS_IF([mem_check_clang "$CLANG"], [mem_clang="$CLANG"])
], [
    for mem_candidate in clang clang-23 clang-22 clang-21 clang-20 clang-19 clang-18 clang-17 clang-16 clang-15 clang-14 clang-13 clang-12 clang-11 clang-10; do
        if mem_check_clang "$mem_candidate"; then
            mem_clang="$mem_candidate"
            break
        fi
    done
])
AS_IF([test -z "$mem_clang"], [
    AC_MSG_RESULT([no])
    AC_MSG_ERROR([install clang with BPF support or set CLANG=/path/to/clang])
])
CLANG="$mem_clang"
AC_MSG_RESULT([$CLANG])
AC_MSG_CHECKING([whether $BPFTOOL can generate a skeleton])
AS_IF(["$BPFTOOL" gen skeleton conftest.bpf.o name mem_probe > conftest.skel.h 2>>config.log],
    [AC_MSG_RESULT([yes])],
    [AC_MSG_RESULT([no]); AC_MSG_ERROR([bpftool with gen skeleton support is required])])

PKG_CHECK_MODULES([LIBBPF], [libbpf >= 0.6])
mem_save_CPPFLAGS="$CPPFLAGS"
mem_save_LIBS="$LIBS"
CPPFLAGS="$CPPFLAGS $LIBBPF_CFLAGS"
LIBS="$LIBBPF_LIBS $LIBS"
AC_MSG_CHECKING([whether the generated skeleton builds with libbpf])
AC_LINK_IFELSE([AC_LANG_PROGRAM([[#include "conftest.skel.h"]], [[
    struct mem_probe *probe = mem_probe__open();
    struct bpf_link *link = bpf_program__attach_raw_tracepoint(probe->progs.probe, "sched_process_exit");
    bpf_link__destroy(link);
    mem_probe__destroy(probe);
]])], [AC_MSG_RESULT([yes])], [
    AC_MSG_RESULT([no])
    AC_MSG_ERROR([bpftool skeleton and libbpf headers/library are incompatible; see config.log])
])
CPPFLAGS="$mem_save_CPPFLAGS"
LIBS="$mem_save_LIBS"
rm -f conftest.bpf.c conftest.bpf.o conftest.skel.h

AC_ARG_WITH([vmlinux-btf],
    [AS_HELP_STRING([--with-vmlinux-btf=PATH], [use BTF at PATH to generate vmlinux.h])
     AS_HELP_STRING([--without-vmlinux-btf], [use the bundled BPF type header])],
    [mem_btf="$withval"], [mem_btf=auto])
AC_MSG_CHECKING([which vmlinux.h source to use])
VMLINUX_BTF=
AS_CASE([$mem_btf],
    [no], [],
    [auto], [AS_IF([test -r /sys/kernel/btf/vmlinux], [VMLINUX_BTF=/sys/kernel/btf/vmlinux])],
    [yes], [VMLINUX_BTF=/sys/kernel/btf/vmlinux],
    [AS_IF([test ! -r "$mem_btf"], [AC_MSG_ERROR([cannot read requested BTF file: $mem_btf])])
     AS_CASE([$mem_btf], [/*], [VMLINUX_BTF="$mem_btf"], [VMLINUX_BTF="$(pwd)/$mem_btf"])])
AS_IF([test -n "$VMLINUX_BTF"], [
    printf '%s\n' '#include "conftest.vmlinux.h"' > conftest.vmlinux.c
    AS_IF(["$BPFTOOL" btf dump file "$VMLINUX_BTF" format c >conftest.vmlinux.h 2>>config.log &&
        "$CLANG" -target "$BPF_TARGET" -Wno-missing-declarations -fsyntax-only conftest.vmlinux.c >>config.log 2>&1], [],
        [AS_IF([test "$mem_btf" = auto],
            [AC_MSG_WARN([bpftool/clang cannot use host BTF; using bundled BPF types]); VMLINUX_BTF=],
            [AC_MSG_ERROR([bpftool/clang could not use the requested BTF file; see config.log])])])
    rm -f conftest.vmlinux.h conftest.vmlinux.c
])
AS_IF([test -n "$VMLINUX_BTF"], [AC_MSG_RESULT([$VMLINUX_BTF])], [AC_MSG_RESULT([bundled BPF types])])
AC_SUBST([VMLINUX_BTF])
AM_CONDITIONAL([USE_VMLINUX_BTF], [test -n "$VMLINUX_BTF"])
AC_CONFIG_FILES([Makefile])
AC_OUTPUT
