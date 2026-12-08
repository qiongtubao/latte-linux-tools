// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "pid_stats.h"
#include "pid_stats.skel.h"

static volatile sig_atomic_t stopped;

static void stop_pid_stats(int signum)
{
	(void)signum;
	stopped = 1;
}

static int open_pidfd(unsigned int pid)
{
#ifdef SYS_pidfd_open
	return syscall(SYS_pidfd_open, pid, 0);
#else
	(void)pid;
	errno = ENOSYS;
	return -1;
#endif
}

static int read_identity(unsigned int pid, struct stat *ns, unsigned int *tgid)
{
	char path[64], self[64];
	char *line = NULL;
	size_t capacity = 0;
	int directory, status, result = -1;
	ssize_t length;
	FILE *file;

	length = readlink("/proc/self", self, sizeof(self) - 1);
	if (length < 0)
		return -1;
	self[length] = '\0';
	snprintf(path, sizeof(path), "%ld", (long)getpid());
	if (strcmp(self, path)) {
		fputs("PID tracing requires /proc for the caller's PID namespace\n", stderr);
		errno = EINVAL;
		return -1;
	}
	snprintf(path, sizeof(path), "/proc/%u", pid);
	directory = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (directory < 0)
		return -1;
	if (fstatat(directory, "ns/pid", ns, 0))
		goto close_dir;
	status = openat(directory, "status", O_RDONLY | O_CLOEXEC);
	if (status < 0)
		goto close_dir;
	file = fdopen(status, "r");
	if (!file) {
		close(status);
		goto close_dir;
	}
	while (getline(&line, &capacity, file) > 0) {
		char *p;
		unsigned int id;
		int used;

		if (strncmp(line, "NStgid:", 7))
			continue;
		p = line + 7;
		while (sscanf(p, " %u%n", &id, &used) == 1) {
			*tgid = id;
			p += used;
		}
		if (*tgid)
			result = 0;
		break;
	}
	free(line);
	fclose(file);
	if (result)
		errno = ESRCH;
close_dir:
	close(directory);
	return result;
}

static int read_counts(int fd, struct pid_net_counts *values, int cpus,
		       struct pid_net_counts *total)
{
	__u32 key = 0;

	if (bpf_map_lookup_elem(fd, &key, values))
		return -1;
	*total = (struct pid_net_counts){0};
	for (int cpu = 0; cpu < cpus; cpu++)
		for (int d = 0; d < PID_DIRECTIONS; d++) {
			const struct pid_io_counts *value = &values[cpu].direction[d];
			struct pid_io_counts *sum = &total->direction[d];

			sum->bytes += value->bytes;
			sum->calls += value->calls;
			sum->errors += value->errors;
			sum->would_block += value->would_block;
		}
	return 0;
}

static void report_socket_io(unsigned int pid, const struct pid_net_counts *now,
			     const struct pid_net_counts *previous, double seconds)
{
	static const char *const direction[] = { "TX", "RX" };

	if (pid)
		printf("\n=== PID %u window=%.3fs ===\n", pid, seconds);
	else
		printf("\n=== GLOBAL SOCKET I/O window=%.3fs ===\n", seconds);
	for (int d = 0; d < PID_DIRECTIONS; d++) {
		const struct pid_io_counts *a = &now->direction[d], *b = &previous->direction[d];
		__u64 bytes = a->bytes - b->bytes;

		printf("%s bytes=%llu B/s=%.1f calls=%llu errors=%llu would_block=%llu\n",
		       direction[d], bytes, bytes / seconds, a->calls - b->calls,
		       a->errors - b->errors, a->would_block - b->would_block);
	}
	fflush(stdout);
}

int pid_stats_run(unsigned int pid, unsigned int interval, unsigned int count)
{
	struct sigaction action = { .sa_handler = stop_pid_stats };
	struct pid_stats_bpf *skel = NULL;
	struct pid_net_counts previous, now, *per_cpu = NULL;
	struct timespec before, after, timeout = { .tv_sec = interval };
	struct pollfd target = { .fd = -1, .events = POLLIN };
	struct stat ns = {0};
	sigset_t signals, previous_mask, wait_mask;
	bool masked = false;
	unsigned int tgid = 0;
	int cpus, error, map, result = EXIT_FAILURE;

	if (pid) {
		target.fd = open_pidfd(pid);
		if (target.fd < 0 || read_identity(pid, &ns, &tgid)) {
			fprintf(stderr, "Cannot identify PID %u: %s\n", pid, strerror(errno));
			goto out;
		}
	}
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGINT, &action, NULL) || sigaction(SIGTERM, &action, NULL)) {
		perror("sigaction");
		goto out;
	}
	sigemptyset(&signals);
	sigaddset(&signals, SIGINT);
	sigaddset(&signals, SIGTERM);
	if (sigprocmask(SIG_BLOCK, &signals, &previous_mask)) {
		perror("sigprocmask");
		goto out;
	}
	masked = true;
	wait_mask = previous_mask;
	sigdelset(&wait_mask, SIGINT);
	sigdelset(&wait_mask, SIGTERM);
	cpus = libbpf_num_possible_cpus();
	if (cpus <= 0 || !(per_cpu = calloc(cpus, sizeof(*per_cpu)))) {
		fputs("Cannot allocate per-CPU process counters\n", stderr);
		goto out;
	}
	skel = pid_stats_bpf__open();
	if (!skel) {
		perror("Cannot open process eBPF");
		goto out;
	}
	skel->rodata->target_tgid = tgid;
	skel->rodata->pidns_dev = ns.st_dev;
	skel->rodata->pidns_ino = ns.st_ino;
	skel->rodata->would_block_errno = EAGAIN;
	error = pid_stats_bpf__load(skel);
	if (!error)
		error = pid_stats_bpf__attach(skel);
	if (error) {
		fprintf(stderr, "Cannot start socket I/O tracing: %s (requires sock_send_length and sock_recv_length)\n",
			strerror(-error));
		goto out;
	}
	map = bpf_map__fd(skel->maps.process_io);
	if (read_counts(map, per_cpu, cpus, &previous) || clock_gettime(CLOCK_MONOTONIC, &before))
		goto read_failed;

	for (unsigned int done = 0; !stopped && (!count || done < count); done++) {
		error = ppoll(&target, pid ? 1 : 0, &timeout, &wait_mask);
		if (stopped)
			break;
		if (error < 0) {
			perror("Waiting for process sample");
			goto out;
		}
		if (error) {
			fprintf(stderr, "PID %u exited\n", pid);
			break;
		}
		if (read_counts(map, per_cpu, cpus, &now) || clock_gettime(CLOCK_MONOTONIC, &after))
			goto read_failed;
		if (pid) {
			error = poll(&target, 1, 0);
			if (error < 0) {
				perror("Checking target process");
				goto out;
			}
			if (error) {
				fprintf(stderr, "PID %u exited\n", pid);
				break;
			}
		}
		report_socket_io(pid, &now, &previous,
				 (after.tv_sec - before.tv_sec) + (after.tv_nsec - before.tv_nsec) / 1e9);
		previous = now;
		before = after;
	}
	result = EXIT_SUCCESS;
	goto out;
read_failed:
	perror("Cannot read process sample");
out:
	pid_stats_bpf__destroy(skel);
	free(per_cpu);
	if (target.fd >= 0)
		close(target.fd);
	if (masked)
		sigprocmask(SIG_SETMASK, &previous_mask, NULL);
	return result;
}
