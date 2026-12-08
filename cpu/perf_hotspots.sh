#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
set -eu

usage()
{
	printf '用法 %s [-t 秒数] PID（默认 10 秒）\n' "${0##*/}" >&2
	exit 2
}

duration=10
case "$#" in
	1)
		pid=$1
		;;
	3)
		if [ "$1" = -t ]; then
			duration=$2
			pid=$3
		elif [ "$2" = -t ]; then
			pid=$1
			duration=$3
		else
			usage
		fi
		;;
	*) usage ;;
esac

case "$duration" in
	''|0*|*[!0-9]*)
		printf '采样秒数必须是正整数\n' >&2
		exit 2
		;;
esac

case "$pid" in
	''|0*|*[!0-9]*)
		printf 'PID 必须是正整数\n' >&2
		exit 2
		;;
esac

if [ ! -d "/proc/$pid" ]; then
	printf '进程 %s 不存在或不可见\n' "$pid" >&2
	exit 1
fi

if ! command -v perf >/dev/null 2>&1; then
	printf '找不到 perf，请安装目标系统的 perf 工具\n' >&2
	exit 1
fi

sample_dir=$(mktemp -d)
trap 'rm -rf -- "$sample_dir"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

data=$sample_dir/perf.data
printf '正在对 PID %s 采样 %s 秒\n' "$pid" "$duration" >&2
LC_ALL=C perf record -q -e cpu-clock -F 99 -p "$pid" -o "$data" -- sleep "$duration"

printf '\n函数自身 CPU 采样占比（Overhead），显示占比至少 0.1%% 的函数\n'
LC_ALL=C perf report --stdio --stdio-color=never --no-children -i "$data" \
	--sort=overhead,symbol,dso --fields=overhead,symbol,dso \
	--percentage=absolute --percent-limit=0.1
