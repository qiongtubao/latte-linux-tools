// SPDX-License-Identifier: GPL-2.0
#include <vmlinux.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include "pid_stats.h"

const volatile __u64 pidns_dev, pidns_ino;
const volatile __u32 target_tgid;
const volatile int would_block_errno;

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct pid_net_counts);
} process_io SEC(".maps");

static __always_inline void count_io(const struct sock *sk, int result, int direction)
{
	struct { __u32 pid, tgid; } identity = {};
	__u32 key = 0;
	struct pid_net_counts *counts;
	unsigned short family;

	if (!sk)
		return;
	if (target_tgid &&
	    (bpf_get_ns_current_pid_tgid(pidns_dev, pidns_ino, (void *)&identity, sizeof(identity)) ||
	     identity.tgid != target_tgid))
		return;

	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != 2 && family != 10) /* AF_INET, AF_INET6 */
		return;
	if (bpf_core_field_exists(sk->sk_kern_sock) && BPF_CORE_READ_BITFIELD_PROBED(sk, sk_kern_sock))
		return;
	counts = bpf_map_lookup_elem(&process_io, &key);
	if (!counts)
		return;
	counts->direction[direction].calls++;
	if (result > 0)
		counts->direction[direction].bytes += result;
	else if (result == -would_block_errno)
		counts->direction[direction].would_block++;
	else if (result < 0)
		counts->direction[direction].errors++;
}

SEC("raw_tp/sock_send_length")
int process_send(struct bpf_raw_tracepoint_args *ctx)
{
	count_io((const void *)ctx->args[0], (int)ctx->args[1], PID_TX);
	return 0;
}

SEC("raw_tp/sock_recv_length")
int process_recv(struct bpf_raw_tracepoint_args *ctx)
{
	int flags = (int)ctx->args[2];

	if (!(flags & (0x02 | 0x2000))) /* MSG_PEEK | MSG_ERRQUEUE */
		count_io((const void *)ctx->args[0], (int)ctx->args[1], PID_RX);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
