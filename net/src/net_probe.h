/* SPDX-License-Identifier: GPL-2.0 */
#ifndef NET_PROBE_H
#define NET_PROBE_H

#include <stdbool.h>
#include <linux/types.h>
#include "net_stats.h"

struct net_probe;

struct drop_count {
	__u32 reason;
	__u64 count;
};

struct probe_sample {
	struct event_counts *events;
	struct softirq_time *irq[SOFT_COUNT];
	struct drop_count drops[DROP_REASONS_MAX];
	unsigned int drop_count;
	bool events_ok, irq_ok[SOFT_COUNT], drops_ok;
};

struct net_probe *net_probe_open(unsigned int ifindex, unsigned int netns);
void net_probe_close(struct net_probe *probe);
int net_probe_cpu_count(const struct net_probe *probe);
unsigned int net_probe_cpu_id(const struct net_probe *probe, int slot);
bool net_probe_has_event(const struct net_probe *probe, enum net_event event);
int probe_sample_init(struct probe_sample *sample, int cpus);
void probe_sample_free(struct probe_sample *sample);
void net_probe_read(const struct net_probe *probe, struct probe_sample *sample);
const char *net_probe_drop_name(const struct net_probe *probe, __u32 reason);

#endif
