/* SPDX-License-Identifier: GPL-2.0 */
#ifndef NET_STATS_H
#define NET_STATS_H

enum net_event {
	NET_RX_SKB, NET_TX_QUEUE, NET_TX_XMIT, NET_TX_BUSY, NET_TX_OTHER,
	NET_TX_TIMEOUT, NET_NAPI_POLL, NET_NAPI_WORK, NET_NAPI_BUDGET,
	NET_SKB_FREE, NET_REASON_LOST, NET_EVENT_COUNT
};

enum { SOFT_TX, SOFT_RX, SOFT_COUNT };

struct event_counts {
	__u64 value[NET_EVENT_COUNT];
};

struct softirq_time {
	__u64 start_ns;
	__u64 count;
	__u64 total_ns;
};

#define DROP_REASONS_MAX 256
#define DROP_REASON_UNKNOWN ((__u32)-1)

#endif
