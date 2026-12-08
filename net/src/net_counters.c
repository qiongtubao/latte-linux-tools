// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <linux/ethtool.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include "net_counters.h"

static bool read_int(const char *path, int *value)
{
	FILE *file = fopen(path, "r");
	bool ok;

	if (!file)
		return false;
	ok = fscanf(file, "%d", value) == 1;
	fclose(file);
	return ok;
}

static void link_attrs(struct link_sample *sample, struct ifinfomsg *info, int len)
{
	struct rtattr *attr;

	for (attr = IFLA_RTA(info); RTA_OK(attr, len); attr = RTA_NEXT(attr, len)) {
		size_t size = RTA_PAYLOAD(attr);

		switch (attr->rta_type) {
		case IFLA_STATS64:
			if (size >= offsetof(struct rtnl_link_stats64, rx_missed_errors) +
			    sizeof(sample->stats.rx_missed_errors)) {
				if (size > sizeof(sample->stats))
					size = sizeof(sample->stats);
				memcpy(&sample->stats, RTA_DATA(attr), size);
				sample->stats_ok = true;
			}
			break;
		case IFLA_CARRIER:
			if (size >= 1)
				sample->carrier = *(__u8 *)RTA_DATA(attr);
			break;
		case IFLA_CARRIER_CHANGES:
			if (size >= sizeof(__u32)) {
				memcpy(&sample->carrier_changes, RTA_DATA(attr), sizeof(__u32));
				sample->changes_ok = true;
			}
			break;
		case IFLA_CARRIER_UP_COUNT:
			if (size >= sizeof(__u32)) {
				memcpy(&sample->carrier_up, RTA_DATA(attr), sizeof(__u32));
				sample->up_ok = true;
			}
			break;
		case IFLA_CARRIER_DOWN_COUNT:
			if (size >= sizeof(__u32)) {
				memcpy(&sample->carrier_down, RTA_DATA(attr), sizeof(__u32));
				sample->down_ok = true;
			}
			break;
		}
	}
}

static int namespace_link_speed(const char *name)
{
	struct ethtool_cmd command = { .cmd = ETHTOOL_GSET };
	struct ifreq request = { .ifr_data = (void *)&command };
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), speed = -1;

	if (fd < 0)
		return -1;
	snprintf(request.ifr_name, sizeof(request.ifr_name), "%s", name);
	if (!ioctl(fd, SIOCETHTOOL, &request) && ethtool_cmd_speed(&command) <= INT_MAX)
		speed = (int)ethtool_cmd_speed(&command);
	close(fd);
	return speed;
}

static int read_link(struct link_sample *sample, const char *name, unsigned int ifindex,
		     bool device_sysfs)
{
	const struct timeval timeout = { .tv_sec = 2 };
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	struct {
		struct nlmsghdr header;
		struct ifinfomsg info;
	} request = {
		.header = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)),
			    .nlmsg_type = RTM_GETLINK, .nlmsg_flags = NLM_F_REQUEST, .nlmsg_seq = 1 },
		.info = { .ifi_index = (int)ifindex },
	};
	union { struct nlmsghdr align; char data[65536]; } buffer;
	struct iovec iov = { .iov_base = buffer.data, .iov_len = sizeof(buffer.data) };
	struct msghdr response = { .msg_name = &kernel, .msg_namelen = sizeof(kernel),
				   .msg_iov = &iov, .msg_iovlen = 1 };
	char path[128];
	int length, error = EIO, fd;

	sample->speed_mbps = -1;
	sample->carrier = -1;
	fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (fd < 0)
		return -errno;
	if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
	    sendto(fd, &request, request.header.nlmsg_len, 0,
		   (struct sockaddr *)&kernel, sizeof(kernel)) < 0 ||
	    (length = recvmsg(fd, &response, 0)) < 0) {
		error = errno;
		goto out;
	}
	if ((response.msg_flags & MSG_TRUNC) || kernel.nl_pid != 0)
		goto out;
	for (struct nlmsghdr *msg = &buffer.align; NLMSG_OK(msg, (unsigned int)length);
	     msg = NLMSG_NEXT(msg, length)) {
		struct ifinfomsg *info = NLMSG_DATA(msg);

		if (msg->nlmsg_seq != 1)
			continue;
		if (msg->nlmsg_type == NLMSG_ERROR &&
		    msg->nlmsg_len >= NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
			error = -((struct nlmsgerr *)info)->error;
			break;
		}
		if (msg->nlmsg_type != RTM_NEWLINK || msg->nlmsg_len < NLMSG_LENGTH(sizeof(*info)) ||
		    info->ifi_index != (int)ifindex)
			continue;
		link_attrs(sample, info, IFLA_PAYLOAD(msg));
		if (if_nametoindex(name) != ifindex) {
			error = ENODEV;
			break;
		}
		if (device_sysfs) {
			snprintf(path, sizeof(path), "/sys/class/net/%s/speed", name);
			read_int(path, &sample->speed_mbps);
		} else {
			sample->speed_mbps = namespace_link_speed(name);
		}
		error = 0;
		break;
	}
out:
	close(fd);
	return -error;
}

static struct cpu_sample *cpu_slot(struct counter_sample *sample, unsigned int id)
{
	struct cpu_sample *cpu;

	for (size_t i = 0; i < sample->cpu_count; i++)
		if (sample->cpus[i].id == id)
			return &sample->cpus[i];
	if (sample->cpu_count == sample->cpu_capacity) {
		size_t capacity = sample->cpu_capacity ? sample->cpu_capacity * 2 : 32;

		cpu = reallocarray(sample->cpus, capacity, sizeof(*cpu));
		if (!cpu)
			return NULL;
		sample->cpus = cpu;
		sample->cpu_capacity = capacity;
	}
	cpu = &sample->cpus[sample->cpu_count++];
	*cpu = (struct cpu_sample){ .id = id };
	return cpu;
}

static size_t read_cpu_header(char *line, unsigned int **ids)
{
	size_t count = 0;
	unsigned int id;
	int used;

	*ids = NULL;
	while (sscanf(line, " CPU%u%n", &id, &used) == 1) {
		unsigned int *next = reallocarray(*ids, count + 1, sizeof(**ids));

		if (!next) {
			free(*ids);
			*ids = NULL;
			return 0;
		}
		*ids = next;
		next[count++] = id;
		line += used;
	}
	return count;
}

static void read_softirqs(struct counter_sample *sample)
{
	unsigned int *ids = NULL;
	char *line = NULL;
	size_t cap = 0, cpus;
	FILE *file = fopen("/proc/softirqs", "r");

	if (!file)
		return;
	cpus = getline(&line, &cap, file) > 0 ? read_cpu_header(line, &ids) : 0;
	while (cpus && getline(&line, &cap, file) > 0) {
		char *p = line + strspn(line, " \t");
		int type;

		if (!strncmp(p, "NET_RX:", 7))
			type = SOFT_RX;
		else if (!strncmp(p, "NET_TX:", 7))
			type = SOFT_TX;
		else
			continue;
		p += 7;
		sample->softirq_ok[type] = true;
		for (size_t i = 0; i < cpus; i++) {
			unsigned long long count;
			struct cpu_sample *cpu;
			int used;

			if (sscanf(p, "%llu%n", &count, &used) != 1 ||
			    !(cpu = cpu_slot(sample, ids[i]))) {
				sample->softirq_ok[type] = false;
				break;
			}
			cpu->softirq[type] = count;
			cpu->softirq_ok[type] = true;
			p += used;
		}
	}
	free(ids);
	free(line);
	fclose(file);
}

static void read_softnet(struct counter_sample *sample)
{
	FILE *file = fopen("/proc/net/softnet_stat", "r");
	char *line = NULL;
	size_t cap = 0;
	unsigned int row = 0;
	unsigned int *online = NULL;

	if (!file)
		return;

	/* Older kernels omit the CPU ID. Their rows are ordered by online CPU. */
	{
		FILE *stat_file = fopen("/proc/stat", "r");
		unsigned int id;

		while (stat_file && getline(&line, &cap, stat_file) > 0) {
			unsigned int *next;

			if (sscanf(line, "cpu%u", &id) != 1) {
				if (row)
					break;
				continue;
			}
			next = reallocarray(online, row + 1, sizeof(*online));
			if (!next) {
				row = 0;
				break;
			}
			online = next;
			online[row++] = id;
		}
		if (stat_file)
			fclose(stat_file);
	}
	for (unsigned int i = 0; getline(&line, &cap, file) > 0; i++) {
		unsigned int cols[13];
		size_t n = 0;
		char *p = line;
		int used;
		struct cpu_sample *cpu;

		while (n < 13 && sscanf(p, "%x%n", &cols[n], &used) == 1) {
			n++;
			p += used;
		}
		if (n < 3 || (n < 13 && i >= row))
			continue;
		cpu = cpu_slot(sample, n >= 13 ? cols[12] : online[i]);
		if (!cpu)
			break;
		cpu->softnet_ok = sample->softnet_ok = true;
		cpu->processed = cols[0];
		cpu->dropped = cols[1];
		cpu->squeeze = cols[2];
	}
	free(online);
	free(line);
	fclose(file);
}

static void select_irq(struct counter_sample *sample, unsigned int irq)
{
	struct irq_sample *next;

	for (size_t i = 0; i < sample->irq_count; i++)
		if (sample->irqs[i].number == irq)
			return;
	next = reallocarray(sample->irqs, sample->irq_count + 1, sizeof(*next));
	if (next) {
		sample->irqs = next;
		next[sample->irq_count++] = (struct irq_sample){ .number = irq };
	}
}

static void find_device_irqs(struct counter_sample *sample, const char *name)
{
	char path[128];
	DIR *dir;
	int legacy;

	snprintf(path, sizeof(path), "/sys/class/net/%s/device/msi_irqs", name);
	dir = opendir(path);
	if (dir) {
		struct dirent *entry;
		unsigned int irq;
		char extra;

		while ((entry = readdir(dir)))
			if (sscanf(entry->d_name, "%u%c", &irq, &extra) == 1)
				select_irq(sample, irq);
		closedir(dir);
	}
	if (sample->irq_count)
		return;
	snprintf(path, sizeof(path), "/sys/class/net/%s/device/irq", name);
	if (read_int(path, &legacy) && legacy > 0)
		select_irq(sample, (unsigned int)legacy);
}

static void read_irqs(struct counter_sample *sample, const char *name,
		      const unsigned int *manual, size_t count, bool device_sysfs)
{
	size_t cap = 0, cpus;
	unsigned int *ids = NULL;
	char *line = NULL;
	FILE *file;

	if (device_sysfs)
		find_device_irqs(sample, name);
	for (size_t i = 0; i < count; i++)
		select_irq(sample, manual[i]);
	if (!sample->irq_count)
		return;
	file = fopen("/proc/interrupts", "r");
	if (!file)
		return;
	cpus = getline(&line, &cap, file) > 0 ? read_cpu_header(line, &ids) : 0;
	sample->irq_readable = cpus > 0;
	while (cpus && getline(&line, &cap, file) > 0) {
		unsigned int irq;
		int used = 0;

		if (sscanf(line, " %u:%n", &irq, &used) != 1 || !used)
			continue;
		char *p = line + used;
		for (size_t i = 0; i < sample->irq_count; i++) {
			struct irq_sample *entry = &sample->irqs[i];

			if (entry->number != irq || entry->cpu)
				continue;
			entry->cpu = calloc(cpus, sizeof(*entry->cpu));
			if (!entry->cpu)
				break;
			for (size_t j = 0; j < cpus; j++) {
				unsigned long long value;

				if (sscanf(p, "%llu%n", &value, &used) != 1)
					break;
				entry->cpu[j] = (struct irq_cpu){ .id = ids[j], .count = value };
				entry->count++;
				p += used;
			}
			break;
		}
	}
	free(ids);
	free(line);
	fclose(file);
}

static void read_protocol(struct counter_sample *sample)
{
	static const char *const fields[PROTOCOL_FIELDS] = {
		"OutSegs", "RetransSegs", "InErrs", "InErrors", "NoPorts", "RcvbufErrors", "SndbufErrors"
	};
	char *header = NULL, *data = NULL;
	size_t header_cap = 0, data_cap = 0;
	FILE *file = fopen("/proc/net/snmp", "r");

	if (!file)
		return;
	while (getline(&header, &header_cap, file) > 0) {
		char *names, *values, *field, *value;
		int first, last;

		if (!strncmp(header, "Tcp:", 4)) {
			first = TCP_OUT;
			last = UDP_IN_ERR;
		} else if (!strncmp(header, "Udp:", 4)) {
			first = UDP_IN_ERR;
			last = UDP6_IN_ERR;
		} else {
			continue;
		}
		if (getline(&data, &data_cap, file) <= 0 || strncmp(data, header, 4))
			break;
		field = strtok_r(header + 4, " \t\n", &names);
		value = strtok_r(data + 4, " \t\n", &values);
		while (field && value) {
			for (int i = first; i < last; i++) {
				char *end;

				if (strcmp(field, fields[i]))
					continue;
				errno = 0;
				sample->protocol[i] = strtoull(value, &end, 10);
				sample->protocol_ok[i] = !errno && !*end && *value != '-';
				break;
			}
			field = strtok_r(NULL, " \t\n", &names);
			value = strtok_r(NULL, " \t\n", &values);
		}
	}
	free(data);
	free(header);
	fclose(file);
}

static void read_protocol6(struct counter_sample *sample)
{
	static const char *const fields[] = {
		"Udp6InErrors", "Udp6NoPorts", "Udp6RcvbufErrors", "Udp6SndbufErrors"
	};
	FILE *file = fopen("/proc/net/snmp6", "r");
	char *line = NULL;
	size_t capacity = 0;

	if (!file)
		return;
	while (getline(&line, &capacity, file) > 0) {
		char field[64];
		unsigned long long value;

		if (sscanf(line, "%63s %llu", field, &value) != 2)
			continue;
		for (int i = UDP6_IN_ERR; i < PROTOCOL_FIELDS; i++)
			if (!strcmp(field, fields[i - UDP6_IN_ERR])) {
				sample->protocol[i] = value;
				sample->protocol_ok[i] = true;
				break;
			}
	}
	free(line);
	fclose(file);
}

int counters_read(struct counter_sample *sample, const char *name, unsigned int ifindex,
		  const unsigned int *manual_irqs, size_t irq_count, bool device_sysfs)
{
	int error = read_link(&sample->link, name, ifindex, device_sysfs);

	if (error)
		return error;
	read_softirqs(sample);
	read_softnet(sample);
	read_irqs(sample, name, manual_irqs, irq_count, device_sysfs);
	read_protocol(sample);
	read_protocol6(sample);
	return 0;
}

void counters_free(struct counter_sample *sample)
{
	for (size_t i = 0; i < sample->irq_count; i++)
		free(sample->irqs[i].cpu);
	free(sample->irqs);
	free(sample->cpus);
	*sample = (struct counter_sample){0};
}
