/* SPDX-License-Identifier: GPL-2.0 */
#ifndef NET_COUNTERS_H
#define NET_COUNTERS_H

#include <stdbool.h>
#include <stddef.h>
#include <linux/if_link.h>
#include "net_stats.h"

struct link_sample {
	struct rtnl_link_stats64 stats;
	__u32 carrier_changes, carrier_up, carrier_down;
	int speed_mbps, carrier;
	bool stats_ok, changes_ok, up_ok, down_ok;
};

enum protocol_field {
	TCP_OUT, TCP_RETRANS, TCP_IN_ERR, UDP_IN_ERR, UDP_NO_PORT,
	UDP_RCVBUF, UDP_SNDBUF, UDP6_IN_ERR, UDP6_NO_PORT,
	UDP6_RCVBUF, UDP6_SNDBUF, PROTOCOL_FIELDS
};

struct cpu_sample {
	unsigned int id;
	bool softnet_ok, softirq_ok[SOFT_COUNT];
	__u32 processed, dropped, squeeze;
	__u64 softirq[SOFT_COUNT];
};

struct irq_sample {
	unsigned int number;
	size_t count;
	struct irq_cpu {
		unsigned int id;
		__u64 count;
	} *cpu;
};

struct counter_sample {
	struct link_sample link;
	struct cpu_sample *cpus;
	size_t cpu_count, cpu_capacity;
	struct irq_sample *irqs;
	size_t irq_count;
	bool irq_readable, softnet_ok, softirq_ok[SOFT_COUNT];
	__u64 protocol[PROTOCOL_FIELDS];
	bool protocol_ok[PROTOCOL_FIELDS];
};

int counters_read(struct counter_sample *sample, const char *name, unsigned int ifindex,
		  const unsigned int *manual_irqs, size_t irq_count, bool device_sysfs);
void counters_free(struct counter_sample *sample);

#endif
