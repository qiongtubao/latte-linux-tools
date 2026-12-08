// SPDX-License-Identifier: GPL-2.0
#include <vmlinux.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include "net_stats.h"

/* CO-RE flavors keep the build independent of optional fields in its BTF. */
struct trace_event_raw_kfree_skb___reason {
	enum { DROP_REASON_PLACEHOLDER } reason;
} __attribute__((preserve_access_index));

struct net___stats {
	struct { unsigned int inum; } ns;
} __attribute__((preserve_access_index));

struct net_device___stats {
	struct { struct net___stats *net; } nd_net;
} __attribute__((preserve_access_index));

const volatile __u32 target_ifindex;
const volatile __u32 target_netns;

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct event_counts);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, DROP_REASONS_MAX);
	__type(key, __u32);
	__type(value, __u64);
} drop_reasons SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SOFT_COUNT);
	__type(key, __u32);
	__type(value, struct softirq_time);
} irq_times SEC(".maps");

static __always_inline struct event_counts *for_device(const struct net_device *dev)
{
	const struct net_device___stats *ns_dev = (const void *)dev;
	__u32 zero = 0;

	if (!dev || (__u32)BPF_CORE_READ(dev, ifindex) != target_ifindex)
		return 0;
	if (!bpf_core_field_exists(ns_dev->nd_net.net) ||
	    BPF_CORE_READ(ns_dev, nd_net.net, ns.inum) != target_netns)
		return 0;
	return bpf_map_lookup_elem(&events, &zero);
}

static __always_inline void count_skb(const struct sk_buff *skb, enum net_event event)
{
	struct event_counts *counts = for_device(BPF_CORE_READ(skb, dev));

	if (counts)
		counts->value[event]++;
}

SEC("raw_tp/netif_receive_skb")
int on_receive(struct bpf_raw_tracepoint_args *ctx)
{
	count_skb((const void *)ctx->args[0], NET_RX_SKB);
	return 0;
}

SEC("raw_tp/net_dev_queue")
int on_queue(struct bpf_raw_tracepoint_args *ctx)
{
	count_skb((const void *)ctx->args[0], NET_TX_QUEUE);
	return 0;
}

SEC("raw_tp/net_dev_xmit")
int on_xmit(struct bpf_raw_tracepoint_args *ctx)
{
	struct event_counts *counts = for_device((const void *)ctx->args[2]);
	int rc = (int)ctx->args[1];

	if (counts) {
		counts->value[NET_TX_XMIT]++;
		if (rc == 0x10) /* NETDEV_TX_BUSY */
			counts->value[NET_TX_BUSY]++;
		else if (rc)
			counts->value[NET_TX_OTHER]++;
	}
	return 0;
}

SEC("raw_tp/net_dev_xmit_timeout")
int on_timeout(struct bpf_raw_tracepoint_args *ctx)
{
	struct event_counts *counts = for_device((const void *)ctx->args[0]);

	if (counts)
		counts->value[NET_TX_TIMEOUT]++;
	return 0;
}

SEC("raw_tp/napi_poll")
int on_napi(struct bpf_raw_tracepoint_args *ctx)
{
	const struct napi_struct *napi = (const void *)ctx->args[0];
	struct event_counts *counts = for_device(BPF_CORE_READ(napi, dev));
	int work = (int)ctx->args[1];
	int budget = (int)ctx->args[2];

	if (counts) {
		counts->value[NET_NAPI_POLL]++;
		if (work > 0)
			counts->value[NET_NAPI_WORK] += work;
		if (budget > 0 && work >= budget)
			counts->value[NET_NAPI_BUDGET]++;
	}
	return 0;
}

SEC("tracepoint/skb/kfree_skb")
int on_free(struct trace_event_raw_kfree_skb *ctx)
{
	const struct trace_event_raw_kfree_skb___reason *reason_ctx = (const void *)ctx;
	const struct sk_buff *skb = (const void *)ctx->skbaddr;
	struct event_counts *counts = for_device(BPF_CORE_READ(skb, dev));
	__u32 reason = DROP_REASON_UNKNOWN;
	__u64 one = 1, *value;

	if (!counts)
		return 0;
	counts->value[NET_SKB_FREE]++;
	if (bpf_core_field_exists(reason_ctx->reason))
		reason = reason_ctx->reason;
	value = bpf_map_lookup_elem(&drop_reasons, &reason);
	if (!value) {
		if (!bpf_map_update_elem(&drop_reasons, &reason, &one, BPF_NOEXIST))
			return 0;
		value = bpf_map_lookup_elem(&drop_reasons, &reason);
	}
	if (value)
		(*value)++;
	else
		counts->value[NET_REASON_LOST]++;
	return 0;
}

static __always_inline struct softirq_time *network_irq(unsigned long vector)
{
	__u32 key;

	/* Linux softirq vectors NET_TX=2 and NET_RX=3. */
	if (vector != 2 && vector != 3)
		return 0;
	key = vector - 2;
	return bpf_map_lookup_elem(&irq_times, &key);
}

SEC("raw_tp/softirq_entry")
int on_softirq_entry(struct bpf_raw_tracepoint_args *ctx)
{
	struct softirq_time *time = network_irq(ctx->args[0]);

	if (time)
		time->start_ns = bpf_ktime_get_ns();
	return 0;
}

SEC("raw_tp/softirq_exit")
int on_softirq_exit(struct bpf_raw_tracepoint_args *ctx)
{
	struct softirq_time *time = network_irq(ctx->args[0]);

	if (time && time->start_ns) {
		time->total_ns += bpf_ktime_get_ns() - time->start_ns;
		time->count++;
		time->start_ns = 0;
	}
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
