// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void usage(FILE *out)
{
	fputs("Usage: netns_stats -p PID -d IFACE [-i SECONDS] [-n COUNT] [--irq IRQ] [--no-bpf]\n"
	      "Enter PID's network namespace and report statistics for IFACE.\n", out);
}

static int open_netns(const char *pid)
{
	char path[64], *end;
	unsigned long value;

	errno = 0;
	value = strtoul(pid, &end, 10);
	if (*pid < '0' || *pid > '9' || *end || errno || !value || value > INT_MAX) {
		errno = EINVAL;
		return -1;
	}
	snprintf(path, sizeof(path), "/proc/%lu/ns/net", value);
	return open(path, O_RDONLY | O_CLOEXEC);
}

static int enter_netns(int fd, bool *changed)
{
	struct stat target, current;

	if (fstat(fd, &target) || stat("/proc/self/ns/net", &current))
		return -1;
	*changed = target.st_dev != current.st_dev || target.st_ino != current.st_ino;
	if (*changed && setns(fd, CLONE_NEWNET))
		return -1;
	return 0;
}

int main(int argc, char **argv)
{
	char path[PATH_MAX], *name;
	const char program[] = "net_stats";
	char **args;
	ssize_t length;
	bool changed;
	int ns, used = 0;

	if (argc == 2 && (!strcmp(argv[1], "-h") || !strcmp(argv[1], "--help"))) {
		usage(stdout);
		return EXIT_SUCCESS;
	}
	if (argc < 5 || (strcmp(argv[1], "-p") && strcmp(argv[1], "--pid")) ||
	    (strcmp(argv[3], "-d") && strcmp(argv[3], "--device")) || !*argv[4]) {
		usage(stderr);
		return EXIT_FAILURE;
	}
	ns = open_netns(argv[2]);
	if (ns < 0) {
		fprintf(stderr, "Cannot open network namespace for PID %s: %s\n", argv[2], strerror(errno));
		return EXIT_FAILURE;
	}
	if (enter_netns(ns, &changed)) {
		fprintf(stderr, "Cannot enter network namespace for PID %s: %s\n", argv[2], strerror(errno));
		close(ns);
		return EXIT_FAILURE;
	}
	close(ns);

	length = readlink("/proc/self/exe", path, sizeof(path) - 1);
	if (length < 0) {
		perror("Cannot locate net_stats");
		return EXIT_FAILURE;
	}
	if ((size_t)length == sizeof(path) - 1) {
		fputs("Executable path is too long to locate net_stats\n", stderr);
		return EXIT_FAILURE;
	}
	path[length] = '\0';
	name = strrchr(path, '/');
	if (!name || (size_t)(name + 1 - path) + sizeof(program) > sizeof(path)) {
		fputs("Cannot construct path to net_stats\n", stderr);
		return EXIT_FAILURE;
	}
	memcpy(name + 1, program, sizeof(program));
	args = calloc((size_t)argc, sizeof(*args));
	if (!args) {
		perror("calloc");
		return EXIT_FAILURE;
	}
	args[used++] = path;
	if (changed)
		args[used++] = "--no-device-sysfs";
	for (int i = 3; i < argc; i++)
		args[used++] = argv[i];
	execv(path, args);
	fprintf(stderr, "Cannot run %s: %s\n", path, strerror(errno));
	free(args);
	return EXIT_FAILURE;
}
