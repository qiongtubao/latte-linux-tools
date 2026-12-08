/* SPDX-License-Identifier: GPL-2.0 */
#ifndef PID_STATS_H
#define PID_STATS_H

enum { PID_TX, PID_RX, PID_DIRECTIONS };

struct pid_io_counts {
	__u64 bytes, calls, errors, would_block;
};

struct pid_net_counts {
	struct pid_io_counts direction[PID_DIRECTIONS];
};

#ifndef __VMLINUX_H__
int pid_stats_run(unsigned int pid, unsigned int interval, unsigned int count);
#endif

#endif
