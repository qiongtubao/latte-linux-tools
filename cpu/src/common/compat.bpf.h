// SPDX-License-Identifier: GPL-2.0
#ifndef CPU_TOOLS_COMPAT_BPF_H
#define CPU_TOOLS_COMPAT_BPF_H

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

/* 旧内核的 BTF 可能省略这些匿名枚举成员，数值由 Linux BPF UAPI 定义。 */
#ifndef BPF_ANY
#define BPF_ANY 0
#endif
#ifndef BPF_NOEXIST
#define BPF_NOEXIST 1
#endif

#endif
