#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
set -eu
export LC_ALL=C
umask 077

usage()
{
	printf '用法 %s [-t 秒数]（默认 10 秒）\n' "${0##*/}"
}

duration=10
while getopts ':ht:' opt; do
	case "$opt" in
		h) usage; exit 0 ;;
		t) duration=$OPTARG ;;
		*) usage >&2; exit 2 ;;
	esac
done
shift "$((OPTIND - 1))"

if [ "$#" -ne 0 ]; then
	usage >&2
	exit 2
fi
case "$duration" in
	''|0*|*[!0-9]*)
		printf '采集秒数必须是正整数\n' >&2
		exit 2
		;;
esac

out=$(mktemp -d "${TMPDIR:-/tmp}/cpu-collect.XXXXXX")
jobs=''
trap 'stop_collection 129' HUP
trap 'stop_collection 130' INT
trap 'stop_collection 143' TERM

stop_collection()
{
	for pid in $jobs; do
		kill "$pid" 2>/dev/null || :
	done
	printf '采集中断，已采集的数据在 %s\n' "$out" >&2
	exit "$1"
}

snapshot()
{
	stage=$1
	cat /proc/uptime > "$out/$stage.uptime"
	cat /proc/stat > "$out/$stage.stat"
	for entry in loadavg interrupts softirqs pressure/cpu pressure/io pressure/memory; do
		if [ -r "/proc/$entry" ]; then
			cat "/proc/$entry" > "$out/$stage.${entry##*/}" 2>/dev/null || :
		fi
	done
}

start_capture()
{
	name=$1
	shift
	last_pid=''
	if command -v "$1" >/dev/null 2>&1; then
		"$@" > "$out/$name.txt" 2> "$out/$name.err" &
		last_pid=$!
		jobs="$jobs $last_pid"
	fi
}

capture_status()
{
	if [ -z "$2" ]; then
		printf '%s 跳过，命令不可用\n' "$1"
	elif wait "$2"; then
		printf '%s 已采集\n' "$1"
	else
		printf '%s 失败，详见 %s.err\n' "$1" "$1"
	fi
}

printf '正在采集整机 CPU，采样窗口 %s 秒。输出目录 %s\n' "$duration" "$out" >&2
snapshot before
start_capture mpstat mpstat -P ALL 1 "$duration"
mpstat_pid=$last_pid
start_capture pidstat pidstat -u -w -t 1 "$duration"
pidstat_pid=$last_pid
start_capture perf-record perf record -q -a -e cpu-clock -F 49 -g \
	-o "$out/perf.data" -- sleep "$duration"
perf_pid=$last_pid
sleep "$duration" &
timer_pid=$!
jobs="$jobs $timer_pid"
wait "$timer_pid"
snapshot after

capture_status mpstat "$mpstat_pid" > "$out/status.txt"
capture_status pidstat "$pidstat_pid" >> "$out/status.txt"
perf_report_ok=no
if [ -z "$perf_pid" ]; then
	printf 'perf 跳过，命令不可用\n' >> "$out/status.txt"
elif wait "$perf_pid"; then
	if perf report --stdio --stdio-color=never --no-children \
		--sort=comm,dso,symbol --percent-limit=0.1 -i "$out/perf.data" \
		> "$out/perf-report.txt" 2> "$out/perf-report.err"; then
		perf_report_ok=yes
		printf 'perf 已采集，函数排行见 perf-report.txt，原始调用栈见 perf.data\n' >> "$out/status.txt"
	else
		printf 'perf 生成报告失败，详见 perf-report.err\n' >> "$out/status.txt"
	fi
else
	printf 'perf 采样失败，详见 perf-record.err\n' >> "$out/status.txt"
fi
jobs=''

elapsed=$(awk 'NR == 1 { start=$1; next } { printf "%.2f", $1-start }' \
	"$out/before.uptime" "$out/after.uptime")

# /proc/stat 的 user 和 nice 已包含 guest 时间，汇总时只累加前八项。
awk '
	BEGIN {
		printf "%-8s %7s %7s %7s %7s %7s %7s %7s %7s\n",
			"CPU", "busy%", "usr%", "sys%", "irq%", "soft%", "wait%", "steal%", "idle%"
	}
	$1 !~ /^cpu[0-9]*$/ { next }
	NR == FNR {
		seen[$1]=1
		for (i=2; i<=9; i++) start[$1,i]=$i
		next
	}
	$1 in seen {
		total=0
		for (i=2; i<=9; i++) {
			delta[i]=$i-start[$1,i]
			if (delta[i]<0) delta[i]=0
			total+=delta[i]
		}
		if (total>0) {
			printf "%-8s %7.1f %7.1f %7.1f %7.1f %7.1f %7.1f %7.1f %7.1f\n",
				$1, 100*(total-delta[5]-delta[6]-delta[9])/total,
				100*(delta[2]+delta[3])/total, 100*delta[4]/total,
				100*delta[7]/total, 100*delta[8]/total, 100*delta[6]/total,
				100*delta[9]/total, 100*delta[5]/total
		}
	}
' "$out/before.stat" "$out/after.stat" > "$out/cpu-usage.txt"

{
	printf '内核 %s，采集窗口 %s 秒\n\n' "$(uname -r)" "$elapsed"
	printf '整机和最忙的 8 个逻辑 CPU（busy%% 为实际执行占比）\n'
	awk 'NR == 1 || $1 == "cpu"' "$out/cpu-usage.txt"
	awk '$1 ~ /^cpu[0-9]+$/ { print }' "$out/cpu-usage.txt" | sort -k2,2nr | head -8
	printf '\n调度及中断（次/秒）\n'
	awk -v elapsed="$elapsed" '
		$1 ~ /^(ctxt|intr|softirq)$/ {
			if (NR == FNR) start[$1]=$2
			else if (elapsed>0 && $2>=start[$1]) printf "%-8s %.1f\n", $1, ($2-start[$1])/elapsed
		}
	' "$out/before.stat" "$out/after.stat"
	if [ -s "$out/before.softirqs" ] && [ -s "$out/after.softirqs" ]; then
		printf '\n软中断分类（采集窗口，按次数排序）\n'
		printf '%12s %12s  %s\n' '次数' '次/秒' '类型'
		awk -v elapsed="$elapsed" '
			$1 !~ /:$/ { next }
			{
				total=0
				for (i=2; i<=NF; i++) total+=$i
			}
			NR == FNR { start[$1]=total; next }
			elapsed>0 && $1 in start && total>=start[$1] {
				count=total-start[$1]
				sub(/:$/, "", $1)
				printf "%12.0f %12.1f  %s\n", count, count/elapsed, $1
			}
		' "$out/before.softirqs" "$out/after.softirqs" | sort -k1,1nr
	fi
	printf '\n采样结束时的资源压力（PSI avg10/60/300 为滚动值）\n'
	for resource in cpu io memory; do
		if [ -s "$out/after.$resource" ]; then
			printf '%s\n' "$resource"
			cat "$out/after.$resource"
		fi
	done
	if [ "$perf_report_ok" = yes ]; then
		printf '\n全机 perf 热点前 25 条（函数自身采样占比）\n'
		awk '
			/^#[[:space:]]+(Overhead|Self)[[:space:]]/ { print }
			/^[[:space:]]*[0-9]+([.][0-9]+)?%[[:space:]]/ {
				print
				if (++rows == 25) exit
			}
			END { if (!rows) print "没有达到 0.1% 的热点条目" }
		' "$out/perf-report.txt"
	fi
	printf '\n采集状态\n'
	cat "$out/status.txt"
	printf '\n结果目录 %s\n' "$out"
} > "$out/summary.txt"
cat "$out/summary.txt"
