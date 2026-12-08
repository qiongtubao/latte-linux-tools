// SPDX-License-Identifier: GPL-2.0
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include "net_probe.h"
#include "net_stats.skel.h"

struct net_probe {
	struct net_stats_bpf *skel;
	struct btf *btf;
	const struct btf_type *reasons;
	int cpus;
	unsigned int *cpu_ids;
	bool enabled[NET_EVENT_COUNT];
	bool irq_enabled;
	__u64 *reason_per_cpu;
};

static int read_cpu_ids(unsigned int *ids, int cpus)
{
	FILE *file = fopen("/sys/devices/system/cpu/possible", "r");
	unsigned int first, last;
	int slot = 0, delimiter = 0;

	if (!file)
		return -1;
	do {
		if (fscanf(file, "%u", &first) != 1)
			break;
		delimiter = fgetc(file);
		last = first;
		if (delimiter == '-') {
			if (fscanf(file, "%u", &last) != 1)
				break;
			delimiter = fgetc(file);
		}
		if (last < first || last - first >= (unsigned int)(cpus - slot))
			break;
		for (unsigned int offset = 0; offset <= last - first; offset++)
			ids[slot++] = first + offset;
	} while (delimiter == ',');
	fclose(file);
	return slot == cpus && (delimiter == '\n' || delimiter == EOF) ? 0 : -1;
}

static bool attach(struct bpf_link **link, struct bpf_program *program)
{
	struct bpf_link *result = bpf_program__attach(program);
	long error = libbpf_get_error(result);

	if (!result || error) {
		fprintf(stderr, "eBPF %s unavailable: %s\n", bpf_program__section_name(program),
			strerror(error ? (int)-error : (errno ? errno : EIO)));
		return false;
	}
	*link = result;
	return true;
}

struct net_probe *net_probe_open(unsigned int ifindex, unsigned int netns)
{
	struct net_probe *probe = calloc(1, sizeof(*probe));
	struct net_stats_bpf *skel;
	bool entry, exit;
	int id, status;

	if (!probe)
		return NULL;
	probe->cpus = libbpf_num_possible_cpus();
	if (probe->cpus <= 0)
		goto fail;
	probe->reason_per_cpu = calloc(probe->cpus, sizeof(*probe->reason_per_cpu));
	probe->cpu_ids = calloc(probe->cpus, sizeof(*probe->cpu_ids));
	if (!probe->reason_per_cpu || !probe->cpu_ids)
		goto fail;
	if (read_cpu_ids(probe->cpu_ids, probe->cpus)) {
		fputs("Cannot resolve possible CPU IDs for eBPF maps\n", stderr);
		goto fail;
	}
	skel = probe->skel = net_stats_bpf__open();
	if (!skel)
		goto fail;
	skel->rodata->target_ifindex = ifindex;
	skel->rodata->target_netns = netns;
	status = net_stats_bpf__load(skel);
	if (status) {
		fprintf(stderr, "eBPF load failed: %s\n", strerror(-status));
		goto fail;
	}

	probe->enabled[NET_RX_SKB] = attach(&skel->links.on_receive, skel->progs.on_receive);
	probe->enabled[NET_TX_QUEUE] = attach(&skel->links.on_queue, skel->progs.on_queue);
	probe->enabled[NET_TX_XMIT] = attach(&skel->links.on_xmit, skel->progs.on_xmit);
	probe->enabled[NET_TX_BUSY] = probe->enabled[NET_TX_OTHER] = probe->enabled[NET_TX_XMIT];
	probe->enabled[NET_TX_TIMEOUT] = attach(&skel->links.on_timeout, skel->progs.on_timeout);
	probe->enabled[NET_NAPI_POLL] = attach(&skel->links.on_napi, skel->progs.on_napi);
	probe->enabled[NET_NAPI_WORK] = probe->enabled[NET_NAPI_BUDGET] = probe->enabled[NET_NAPI_POLL];
	probe->enabled[NET_SKB_FREE] = attach(&skel->links.on_free, skel->progs.on_free);
	probe->enabled[NET_REASON_LOST] = probe->enabled[NET_SKB_FREE];

	exit = attach(&skel->links.on_softirq_exit, skel->progs.on_softirq_exit);
	entry = exit && attach(&skel->links.on_softirq_entry, skel->progs.on_softirq_entry);
	if (exit && !entry) {
		bpf_link__destroy(skel->links.on_softirq_exit);
		skel->links.on_softirq_exit = NULL;
	}
	probe->irq_enabled = entry;
	probe->btf = btf__load_vmlinux_btf();
	if (libbpf_get_error(probe->btf))
		probe->btf = NULL;
	if (probe->btf) {
		id = btf__find_by_name_kind(probe->btf, "skb_drop_reason", BTF_KIND_ENUM);
		if (id > 0)
			probe->reasons = btf__type_by_id(probe->btf, id);
	}
	return probe;

fail:
	net_probe_close(probe);
	return NULL;
}

void net_probe_close(struct net_probe *probe)
{
	if (!probe)
		return;
	btf__free(probe->btf);
	net_stats_bpf__destroy(probe->skel);
	free(probe->reason_per_cpu);
	free(probe->cpu_ids);
	free(probe);
}

int net_probe_cpu_count(const struct net_probe *probe)
{
	return probe ? probe->cpus : 0;
}

unsigned int net_probe_cpu_id(const struct net_probe *probe, int slot)
{
	return probe->cpu_ids[slot];
}

bool net_probe_has_event(const struct net_probe *probe, enum net_event event)
{
	return probe && probe->enabled[event];
}

int probe_sample_init(struct probe_sample *sample, int cpus)
{
	if (!cpus)
		return 0;
	sample->events = calloc(cpus, sizeof(*sample->events));
	for (int i = 0; i < SOFT_COUNT; i++)
		sample->irq[i] = calloc(cpus, sizeof(*sample->irq[i]));
	return sample->events && sample->irq[SOFT_TX] && sample->irq[SOFT_RX] ? 0 : -1;
}

void probe_sample_free(struct probe_sample *sample)
{
	free(sample->events);
	for (int i = 0; i < SOFT_COUNT; i++)
		free(sample->irq[i]);
}

void net_probe_read(const struct net_probe *probe, struct probe_sample *sample)
{
	__u32 zero = 0, current, next;
	int fd;

	if (!probe)
		return;
	sample->events_ok = !bpf_map_lookup_elem(bpf_map__fd(probe->skel->maps.events),
						 &zero, sample->events);
	fd = bpf_map__fd(probe->skel->maps.irq_times);
	for (__u32 i = 0; i < SOFT_COUNT; i++)
		sample->irq_ok[i] = probe->irq_enabled && !bpf_map_lookup_elem(fd, &i, sample->irq[i]);

	sample->drop_count = 0;
	sample->drops_ok = probe->enabled[NET_SKB_FREE];
	if (!sample->drops_ok)
		return;
	fd = bpf_map__fd(probe->skel->maps.drop_reasons);
	while (sample->drop_count < DROP_REASONS_MAX) {
		struct drop_count *drop = &sample->drops[sample->drop_count];

		if (bpf_map_get_next_key(fd, sample->drop_count ? &current : NULL, &next)) {
			sample->drops_ok = errno == ENOENT;
			return;
		}
		if (bpf_map_lookup_elem(fd, &next, probe->reason_per_cpu)) {
			sample->drops_ok = false;
			return;
		}
		drop->reason = next;
		drop->count = 0;
		for (int cpu = 0; cpu < probe->cpus; cpu++)
			drop->count += probe->reason_per_cpu[cpu];
		sample->drop_count++;
		current = next;
	}
}

const char *net_probe_drop_name(const struct net_probe *probe, __u32 reason)
{
	const struct btf_enum *values;

	if (reason == DROP_REASON_UNKNOWN)
		return "UNKNOWN";
	if (!probe->reasons)
		return NULL;
	values = btf_enum(probe->reasons);
	for (unsigned int i = 0; i < btf_vlen(probe->reasons); i++)
		if ((__u32)values[i].val == reason)
			return btf__name_by_offset(probe->btf, values[i].name_off);
	return NULL;
}
