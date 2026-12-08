// SPDX-License-Identifier: GPL-2.0
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include "net_counters.h"
#include "net_probe.h"
#include "pid_stats.h"

struct options {
	const char *device;
	unsigned int interval, count, pid;
	unsigned int *irqs;
	size_t irq_count;
	bool no_bpf, no_device_sysfs;
};

struct sample {
	struct counter_sample counters;
	struct probe_sample bpf;
	struct timespec time;
};

static volatile sig_atomic_t stopped;

static void stop(int unused)
{
	(void)unused;
	stopped = 1;
}

static void usage(FILE *out)
{
	fputs("Usage: net_stats -d IFACE [-i SECONDS] [-n COUNT] [--irq IRQ] [--no-bpf]\n"
	      "       net_stats [-p PID] [-i SECONDS] [-n COUNT]\n"
	      "  With neither -d nor -p, report system-wide IPv4/IPv6 socket I/O.\n"
	      "  -d, --device IFACE       Interface in the current network namespace\n"
	      "  -p, --pid PID            Socket I/O for one process and its threads\n"
	      "  -i, --interval SECONDS   Sample interval (default 1)\n"
	      "  -n, --count COUNT        Stop after COUNT reports\n"
	      "      --irq IRQ            Also track this IRQ (repeatable)\n"
	      "      --no-bpf             Collect kernel counters without eBPF\n"
	      "      --no-device-sysfs    Skip device sysfs (for a different network namespace)\n"
	      "  -h, --help               Show usage\n", out);
}

static bool parse_uint(const char *arg, unsigned int min, unsigned int max, unsigned int *out)
{
	unsigned long value;
	char *end;

	if (*arg < '0' || *arg > '9')
		return false;
	errno = 0;
	value = strtoul(arg, &end, 10);
	if (errno || *end || value < min || value > max)
		return false;
	*out = (unsigned int)value;
	return true;
}

static int parse_options(int argc, char **argv, struct options *opts)
{
	enum { IRQ = 256, NO_BPF, NO_DEVICE_SYSFS };
	static const struct option flags[] = {
		{ "device", required_argument, NULL, 'd' },
		{ "pid", required_argument, NULL, 'p' },
		{ "interval", required_argument, NULL, 'i' },
		{ "count", required_argument, NULL, 'n' },
		{ "irq", required_argument, NULL, IRQ },
		{ "no-bpf", no_argument, NULL, NO_BPF },
		{ "no-device-sysfs", no_argument, NULL, NO_DEVICE_SYSFS },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};
	int opt;

	while ((opt = getopt_long(argc, argv, "d:p:i:n:h", flags, NULL)) != -1) {
		switch (opt) {
		case 'd':
			opts->device = optarg;
			break;
		case 'p':
			if (!parse_uint(optarg, 1, INT_MAX, &opts->pid))
				goto invalid;
			break;
		case 'i':
			if (!parse_uint(optarg, 1, INT_MAX, &opts->interval))
				goto invalid;
			break;
		case 'n':
			if (!parse_uint(optarg, 1, UINT_MAX, &opts->count))
				goto invalid;
			break;
		case IRQ: {
			unsigned int irq;

			if (!parse_uint(optarg, 0, INT_MAX, &irq))
				goto invalid;
			opts->irqs[opts->irq_count++] = irq;
			break;
		}
		case NO_BPF:
			opts->no_bpf = true;
			break;
		case NO_DEVICE_SYSFS:
			opts->no_device_sysfs = true;
			break;
		case 'h':
			usage(stdout);
			return 1;
		default:
			return -1;
		}
	}
	if (optind != argc)
		return -1;
	if (opts->device)
		return *opts->device && !opts->pid ? 0 : -1;
	if (opts->irq_count || opts->no_bpf || opts->no_device_sysfs) {
		fputs("--irq, --no-bpf and --no-device-sysfs require -d IFACE\n", stderr);
		return -1;
	}
	return 0;
invalid:
	fprintf(stderr, "Invalid numeric option: %s\n", optarg);
	return -1;
}

static bool increased(__u64 now, __u64 before)
{
	return now > before;
}

static void print_delta(const char *name, __u64 now, __u64 before, bool available)
{
	if (available && now >= before)
		printf(" %s=%llu", name, (unsigned long long)(now - before));
	else
		printf(" %s=N/A", name);
}

static void print_link(const struct link_sample *now, const struct link_sample *old,
		       double seconds)
{
	bool stats = now->stats_ok && old->stats_ok;
	bool capacity = now->speed_mbps > 0 && now->speed_mbps == old->speed_mbps &&
			now->carrier == 1 && old->carrier == 1;
	double rx = now->stats.rx_bytes >= old->stats.rx_bytes && stats ?
		(now->stats.rx_bytes - old->stats.rx_bytes) * 8.0 / seconds / 1e6 : -1;
	double tx = now->stats.tx_bytes >= old->stats.tx_bytes && stats ?
		(now->stats.tx_bytes - old->stats.tx_bytes) * 8.0 / seconds / 1e6 : -1;

	printf("LINK carrier=%s", now->carrier == 1 ? "up" : now->carrier == 0 ? "down" : "N/A");
	if (now->speed_mbps > 0)
		printf(" speed=%dMb/s", now->speed_mbps);
	else
		printf(" speed=N/A");
	print_delta("changes", now->carrier_changes, old->carrier_changes, now->changes_ok && old->changes_ok);
	print_delta("up", now->carrier_up, old->carrier_up, now->up_ok && old->up_ok);
	print_delta("down", now->carrier_down, old->carrier_down, now->down_ok && old->down_ok);
	putchar('\n');

	printf("TRAFFIC");
	if (rx >= 0)
		printf(" rx=%.2fMb/s", rx);
	else
		printf(" rx=N/A");
	if (tx >= 0)
		printf(" tx=%.2fMb/s", tx);
	else
		printf(" tx=N/A");
	if (stats && now->stats.rx_packets >= old->stats.rx_packets)
		printf(" rx_pps=%.1f", (now->stats.rx_packets - old->stats.rx_packets) / seconds);
	else
		printf(" rx_pps=N/A");
	if (stats && now->stats.tx_packets >= old->stats.tx_packets)
		printf(" tx_pps=%.1f", (now->stats.tx_packets - old->stats.tx_packets) / seconds);
	else
		printf(" tx_pps=N/A");
	if (capacity && rx >= 0)
		printf(" rx_util=%.1f%%", rx * 100 / now->speed_mbps);
	if (capacity && tx >= 0)
		printf(" tx_util=%.1f%%", tx * 100 / now->speed_mbps);
	putchar('\n');

	printf("LINK_ERRORS");
#define LINK_DELTA(field) print_delta(#field, now->stats.field, old->stats.field, stats)
	LINK_DELTA(rx_errors);
	LINK_DELTA(rx_dropped);
	LINK_DELTA(rx_missed_errors);
	LINK_DELTA(rx_fifo_errors);
	LINK_DELTA(rx_over_errors);
	LINK_DELTA(rx_crc_errors);
	LINK_DELTA(tx_errors);
	LINK_DELTA(tx_dropped);
	LINK_DELTA(tx_fifo_errors);
	LINK_DELTA(tx_carrier_errors);
#undef LINK_DELTA
	putchar('\n');

	if (capacity && (rx >= now->speed_mbps * 0.9 || tx >= now->speed_mbps * 0.9))
		puts("SIGNAL link utilization >=90% in at least one direction");
	if (stats && (increased(now->stats.rx_missed_errors, old->stats.rx_missed_errors) ||
		      increased(now->stats.rx_fifo_errors, old->stats.rx_fifo_errors) ||
		      increased(now->stats.rx_over_errors, old->stats.rx_over_errors)))
		puts("SIGNAL RX missed/FIFO/overrun grew. Inspect NIC and per-queue driver counters.");
	if (stats && increased(now->stats.rx_crc_errors, old->stats.rx_crc_errors))
		puts("SIGNAL RX CRC errors grew. Inspect the link and peer port.");
}

static const struct cpu_sample *find_cpu(const struct counter_sample *sample, unsigned int id)
{
	for (size_t i = 0; i < sample->cpu_count; i++)
		if (sample->cpus[i].id == id)
			return &sample->cpus[i];
	return NULL;
}

static void print_host_cpu(const struct counter_sample *now, const struct counter_sample *old)
{
	bool rx = now->softirq_ok[SOFT_RX] && old->softirq_ok[SOFT_RX];
	bool tx = now->softirq_ok[SOFT_TX] && old->softirq_ok[SOFT_TX];
	bool softnet = now->softnet_ok && old->softnet_ok;
	bool pressure = false, active = false;

	printf("HOST_CPU softnet=%s net_rx=%s net_tx=%s\n",
	       softnet ? "ok" : "N/A", rx ? "ok" : "N/A", tx ? "ok" : "N/A");
	for (size_t i = 0; i < now->cpu_count; i++) {
		const struct cpu_sample *cpu = &now->cpus[i], *base = find_cpu(old, cpu->id);
		bool have_softnet, have_rx, have_tx;
		__u32 processed = 0, dropped = 0, squeeze = 0, rx_count = 0, tx_count = 0;

		if (!base)
			continue;
		have_softnet = softnet && cpu->softnet_ok && base->softnet_ok;
		have_rx = rx && cpu->softirq_ok[SOFT_RX] && base->softirq_ok[SOFT_RX];
		have_tx = tx && cpu->softirq_ok[SOFT_TX] && base->softirq_ok[SOFT_TX];
		if (have_softnet) {
			processed = cpu->processed - base->processed;
			dropped = cpu->dropped - base->dropped;
			squeeze = cpu->squeeze - base->squeeze;
		}
		if (have_rx)
			rx_count = (__u32)(cpu->softirq[SOFT_RX] - base->softirq[SOFT_RX]);
		if (have_tx)
			tx_count = (__u32)(cpu->softirq[SOFT_TX] - base->softirq[SOFT_TX]);
		if (!processed && !dropped && !squeeze && !rx_count && !tx_count)
			continue;
		active = true;
		pressure |= dropped || squeeze;
		printf("  CPU%u", cpu->id);
		print_delta("net_rx", rx_count, 0, have_rx);
		print_delta("net_tx", tx_count, 0, have_tx);
		print_delta("processed", processed, 0, have_softnet);
		print_delta("dropped", dropped, 0, have_softnet);
		print_delta("time_squeeze", squeeze, 0, have_softnet);
		putchar('\n');
	}
	if (!active && (rx || tx || softnet))
		puts("  no activity on CPUs present in both samples");
	if (pressure)
		puts("SIGNAL host softnet backlog drops or receive processing limits grew");
}

static const struct irq_sample *find_irq(const struct counter_sample *sample, unsigned int irq)
{
	for (size_t i = 0; i < sample->irq_count; i++)
		if (sample->irqs[i].number == irq)
			return &sample->irqs[i];
	return NULL;
}

static void print_irqs(const struct counter_sample *now, const struct counter_sample *old)
{
	if (!now->irq_count) {
		puts("NIC_IRQ N/A (no IRQ mapping. Use --irq for known interrupt numbers.)");
		return;
	}
	if (!now->irq_readable) {
		puts("NIC_IRQ N/A (/proc/interrupts unavailable)");
		return;
	}
	puts("NIC_IRQ (tracked IRQ lines)");
	for (size_t i = 0; i < now->irq_count; i++) {
		const struct irq_sample *entry = &now->irqs[i], *base = find_irq(old, entry->number);
		__u64 total = 0;
		size_t matched = 0;
		bool partial = false;

		printf("  IRQ%u", entry->number);
		for (size_t j = 0; base && j < entry->count; j++) {
			for (size_t k = 0; k < base->count; k++) {
				__u64 current = entry->cpu[j].count, before = base->cpu[k].count;

				if (entry->cpu[j].id != base->cpu[k].id)
					continue;
				if (current >= before) {
					total += current - before;
					matched++;
					if (current != before)
						printf(" CPU%u=%llu", entry->cpu[j].id,
						       (unsigned long long)(current - before));
				} else {
					partial = true;
				}
				break;
			}
		}
		print_delta("total", total, 0, matched > 0);
		if (matched && (partial || matched != entry->count || matched != base->count))
			printf(" (partial CPU coverage)");
		putchar('\n');
	}
}

static void print_protocol(const struct counter_sample *now, const struct counter_sample *old)
{
	static const char *const fields[PROTOCOL_FIELDS] = {
		"tcp_out_segs", "tcp_retrans_segs", "tcp_in_errors", "udp_in_errors",
		"udp_no_ports", "udp_rcvbuf_errors", "udp_sndbuf_errors", "udp6_in_errors",
		"udp6_no_ports", "udp6_rcvbuf_errors", "udp6_sndbuf_errors"
	};

	printf("PROTOCOL (netns)");
	for (int i = 0; i < PROTOCOL_FIELDS; i++)
		print_delta(fields[i], now->protocol[i], old->protocol[i],
			    now->protocol_ok[i] && old->protocol_ok[i]);
	putchar('\n');
}

static void print_drop_reasons(const struct net_probe *probe, const struct probe_sample *now,
			       const struct probe_sample *old)
{
	bool changed = false;

	if (!now->drops_ok || !old->drops_ok) {
		puts("SKB_REASONS N/A");
		return;
	}
	printf("SKB_REASONS");
	for (unsigned int i = 0; i < now->drop_count; i++) {
		const struct drop_count *drop = &now->drops[i];
		const char *name;
		__u64 before = 0;

		for (unsigned int j = 0; j < old->drop_count; j++)
			if (old->drops[j].reason == drop->reason) {
				before = old->drops[j].count;
				break;
			}
		if (drop->count <= before)
			continue;
		changed = true;
		name = net_probe_drop_name(probe, drop->reason);
		if (name)
			print_delta(name, drop->count, before, true);
		else
			printf(" reason_%u=%llu", drop->reason, (unsigned long long)(drop->count - before));
	}
	if (!changed)
		printf(" none");
	putchar('\n');
}

static void print_bpf(const struct net_probe *probe, const struct probe_sample *now,
		      const struct probe_sample *old, double seconds)
{
	static const char *const names[NET_EVENT_COUNT] = {
		"receive_skb", "tx_queue", "tx_xmit", "tx_busy", "tx_other_rc",
		"tx_timeout", "napi_poll", "napi_work", "napi_budget_full", "skb_free", "reason_untracked"
	};
	static const char *const irq_names[SOFT_COUNT] = { "NET_TX", "NET_RX" };
	int cpus = net_probe_cpu_count(probe);
	__u64 totals[NET_EVENT_COUNT] = {0};
	bool events = now->events_ok && old->events_ok;

	if (!probe) {
		puts("EBPF N/A");
		return;
	}
	if (events)
		for (int cpu = 0; cpu < cpus; cpu++)
			for (int e = 0; e < NET_EVENT_COUNT; e++)
				totals[e] += now->events[cpu].value[e] - old->events[cpu].value[e];
	printf("EBPF");
	for (int e = 0; e < NET_EVENT_COUNT; e++)
		print_delta(names[e], totals[e], 0, events && net_probe_has_event(probe, e));
	putchar('\n');
	if (totals[NET_TX_BUSY] || totals[NET_TX_TIMEOUT])
		puts("SIGNAL TX busy or timeout. Inspect qdisc and driver queues.");
	if (net_probe_has_event(probe, NET_NAPI_POLL) && events)
		for (int cpu = 0; cpu < cpus; cpu++) {
			const __u64 *a = now->events[cpu].value, *b = old->events[cpu].value;

			if (a[NET_NAPI_POLL] != b[NET_NAPI_POLL])
				printf("  NAPI CPU%u poll=%llu work=%llu budget_full=%llu\n",
				       net_probe_cpu_id(probe, cpu),
				       a[NET_NAPI_POLL] - b[NET_NAPI_POLL],
				       a[NET_NAPI_WORK] - b[NET_NAPI_WORK],
				       a[NET_NAPI_BUDGET] - b[NET_NAPI_BUDGET]);
		}
	print_drop_reasons(probe, now, old);
	for (int i = 0; i < SOFT_COUNT; i++) {
		bool available = now->irq_ok[i] && old->irq_ok[i];

		printf("SOFTIRQ_TIME %s (host)%s\n", irq_names[i], available ? "" : " N/A");
		for (int cpu = 0; available && cpu < cpus; cpu++) {
			const struct softirq_time *a = &now->irq[i][cpu], *b = &old->irq[i][cpu];
			__u64 count = a->count - b->count, ns = a->total_ns - b->total_ns;

			if (count)
				printf("  CPU%u count=%llu elapsed_ms=%.3f avg_us=%.2f window=%.1f%%\n",
				       net_probe_cpu_id(probe, cpu), count, ns / 1e6,
				       ns / (double)count / 1000, ns / (seconds * 1e7));
		}
	}
}

static int read_sample(struct sample *sample, const struct options *opts,
		       unsigned int ifindex, const struct net_probe *probe)
{
	int error;

	counters_free(&sample->counters);
	error = counters_read(&sample->counters, opts->device, ifindex, opts->irqs, opts->irq_count,
			      !opts->no_device_sysfs);
	if (error)
		return error;
	net_probe_read(probe, &sample->bpf);
	if (clock_gettime(CLOCK_MONOTONIC, &sample->time))
		return -errno;
	return 0;
}

static void report(const struct sample *now, const struct sample *old,
		   const struct net_probe *probe, const char *device, unsigned int ifindex)
{
	double seconds = (now->time.tv_sec - old->time.tv_sec) +
			 (now->time.tv_nsec - old->time.tv_nsec) / 1e9;

	printf("\n=== %s ifindex=%u window=%.3fs ===\n", device, ifindex, seconds);
	print_link(&now->counters.link, &old->counters.link, seconds);
	print_irqs(&now->counters, &old->counters);
	print_host_cpu(&now->counters, &old->counters);
	print_protocol(&now->counters, &old->counters);
	print_bpf(probe, &now->bpf, &old->bpf, seconds);
	fflush(stdout);
}

int main(int argc, char **argv)
{
	struct sigaction action = { .sa_handler = stop };
	struct options opts = { .interval = 1 };
	struct sample samples[2] = {0};
	struct net_probe *probe = NULL;
	struct stat netns;
	unsigned int ifindex;
	int parsed, error, current = 0, status = EXIT_FAILURE;

	opts.irqs = calloc((size_t)argc, sizeof(*opts.irqs));
	if (!opts.irqs) {
		perror("calloc");
		return EXIT_FAILURE;
	}
	parsed = parse_options(argc, argv, &opts);
	if (parsed) {
		if (parsed < 0)
			usage(stderr);
		else
			status = EXIT_SUCCESS;
		goto out;
	}
	if (!opts.device) {
		status = pid_stats_run(opts.pid, opts.interval, opts.count);
		goto out;
	}
	ifindex = if_nametoindex(opts.device);
	if (!ifindex) {
		fprintf(stderr, "Cannot find interface %s: %s\n", opts.device, strerror(errno));
		goto out;
	}
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGINT, &action, NULL) || sigaction(SIGTERM, &action, NULL)) {
		perror("sigaction");
		goto out;
	}
	if (!opts.no_bpf) {
		if (stat("/proc/self/ns/net", &netns))
			perror("/proc/self/ns/net");
		else
			probe = net_probe_open(ifindex, (unsigned int)netns.st_ino);
		if (!probe)
			fputs("eBPF unavailable. Continuing with kernel counters.\n", stderr);
	}
	for (int i = 0; i < 2; i++)
		if (probe_sample_init(&samples[i].bpf, net_probe_cpu_count(probe))) {
			perror("Allocating BPF samples");
			goto out;
		}
	error = read_sample(&samples[current], &opts, ifindex, probe);
	if (error)
		goto read_failed;
	for (unsigned int done = 0; !stopped && (!opts.count || done < opts.count); done++) {
		struct timespec deadline = samples[current].time;

		deadline.tv_sec += opts.interval;
		do {
			error = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &deadline, NULL);
		} while (error == EINTR && !stopped);
		if (stopped)
			break;
		if (error) {
			fprintf(stderr, "Cannot wait for next sample: %s\n", strerror(error));
			goto out;
		}
		error = read_sample(&samples[1 - current], &opts, ifindex, probe);
		if (error)
			goto read_failed;
		report(&samples[1 - current], &samples[current], probe, opts.device, ifindex);
		current = 1 - current;
	}
	status = EXIT_SUCCESS;
	goto out;
read_failed:
	if (stopped)
		status = EXIT_SUCCESS;
	else
		fprintf(stderr, "Cannot sample %s: %s\n", opts.device, strerror(-error));
out:
	for (int i = 0; i < 2; i++) {
		counters_free(&samples[i].counters);
		probe_sample_free(&samples[i].bpf);
	}
	net_probe_close(probe);
	free(opts.irqs);
	return status;
}
