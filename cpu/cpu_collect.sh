#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
set -eu
export LC_ALL=C
umask 077

usage()
{
	printf '用法 %s [-t 秒数 | -r 采集目录] [-c 任务名列表] [-s 函数名列表]\n' "${0##*/}"
	printf '默认采集 10 秒，-r 读取已有数据，名称列表用逗号分隔\n'
}

duration=10
report_dir=''
comms=''
symbols=''
while getopts ':ht:r:c:s:' opt; do
	case "$opt" in
		h) usage; exit 0 ;;
		t) duration=$OPTARG ;;
		r) [ -n "$OPTARG" ] || { usage >&2; exit 2; }; report_dir=$OPTARG ;;
		c) comms=$OPTARG ;;
		s) symbols=$OPTARG ;;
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

sample_elapsed()
{
	if [ -s "$out/before.uptime" ] && [ -s "$out/after.uptime" ]; then
		awk 'NR==1 { start=$1; next } { printf "%.2f", $1-start }' \
			"$out/before.uptime" "$out/after.uptime"
	fi
}

interrupt_report()
{
	if [ ! -s "$1" ] || [ ! -s "$2" ]; then
		return
	fi
	printf '\n%s（窗口次数、次/秒、类型或 IRQ、最忙 CPU、该 CPU 占比、来源）\n' "$3"
	awk -v elapsed="$elapsed" '
		FNR == 1 {
			ncpu=NF
			for (i=1; i<=ncpu; i++) cpu[i+1]=$i
			next
		}
		$1 !~ /:$/ || NF<ncpu+1 { next }
		{
			total=peak=0
			for (i=2; i<=ncpu+1 && $i~/^[0-9]+$/; i++) {
				key=$1 SUBSEP cpu[i]
				if (NR == FNR) before[key]=$i
				else if (key in before && $i>before[key]) {
					delta=$i-before[key]
					total+=delta
					if (delta>peak) { peak=delta; peak_cpu=cpu[i] }
				}
			}
			if (i==ncpu+2 && total>0) {
				label=""
				for (j=i; j<=NF; j++) label=label (j==i ? "" : " ") $j
				rate=elapsed>0 ? sprintf("%.1f", total/elapsed) : "-"
				printf "%12.0f  %10s  %-9s %-7s %5.1f%%  %s\n",
					total, rate, $1, peak_cpu, 100*peak/total, substr(label, 1, 150)
			}
		}
	' "$1" "$2" | sort -k1,1nr | head -8
}

thread_report()
{
	awk -v metric="$1" '
		$1 != "Average:" { next }
		$NF == "Command" {
			id=value=other=0
			for (i=2; i<NF; i++) {
				if ($i=="TID" || $i=="PID") id=i
				if ($i==metric) value=i
				if (metric=="cswch/s" && $i=="nvcswch/s") other=i
			}
			command=NF
			next
		}
		id && value && $id ~ /^[0-9]+$/ {
			score=$value+(other ? $other : 0)
			if (score<=0) next
			name=$command
			for (i=command+1; i<=NF; i++) name=name " " $i
			printf "%10.2f  %-8s %s\n", score, $id, substr(name, 1, 150)
		}
	' "$out/pidstat.txt" | sort -k1,1nr | head -5
}

cached_hotspots()
{
	if [ ! -r "$out/perf-report.txt" ]; then
		return
	fi
	printf '\n活跃热点前 10 条（占比沿用全机样本）\n'
	awk '
		$1 ~ /^[0-9]+([.][0-9]+)?%$/ {
			if ($2=="swapper" && $0 ~ /\[k\][[:space:]]+(cpuidle_enter_state|poll_idle|native_safe_halt|default_idle|arch_cpu_idle)([[:space:]]|$)/)
				next
			sub(/[[:blank:]]+$/, "")
			sub(/[[:blank:]]+-[[:blank:]]+-$/, "")
			gsub(/[[:blank:]][[:blank:]][[:blank:]]+/, "  ")
			print (length($0)>220 ? substr($0, 1, 217) "..." : $0)
			if (++rows==10) exit
		}
		END { if (!rows) print "未找到活跃热点条目" }
	' "$out/perf-report.txt"
}

perf_summary()
(
	if [ ! -s "$out/perf.data" ] || [ ! -r "$out/perf.data" ] || ! command -v perf >/dev/null 2>&1; then
		printf '\n调用栈不可用，缺少有效的 perf.data 或 perf 命令\n'
		cached_hotspots
		exit 0
	fi

	tmp=$(mktemp -d)
	trap 'rm -rf -- "$tmp"' EXIT
	trap 'exit 129' HUP
	trap 'exit 130' INT
	trap 'exit 143' TERM

	printf '\nperf 热点和调用栈（占比沿用全机样本，最多 8 条热点，每条最多 2 条栈）\n'
	set -- --stdio --stdio-color=never --no-children --sort=comm,dso,symbol \
		--fields=overhead,comm,dso,symbol --field-separator='|' --max-stack=10 \
		--percentage=absolute --percent-limit=0.1 -g folded,0.5,2,caller \
		-i "$out/perf.data"
	if [ -n "$comms" ]; then
		set -- "$@" --comms="$comms"
	fi
	include_idle=no
	if [ -n "$symbols" ]; then
		set -- "$@" --symbols="$symbols"
		include_idle=yes
	fi
	if ! perf report "$@" > "$tmp/report" 2> "$tmp/error"; then
		printf 'perf 调用者报告失败\n'
		head -5 "$tmp/error"
		cached_hotspots
		exit 0
	fi

	awk -v include_idle="$include_idle" '
		BEGIN { columns=4; symbol_col=4 }
		function short(line) {
			return length(line)>220 ? substr(line, 1, 217) "..." : line
		}
		/^#[[:space:]]+(Overhead|Self)[[:space:]]*[|]/ {
			split($0, fields, /[|]/)
			columns=4
			for (i=2; i<=4; i++) {
				if (fields[i] ~ /^[[:space:]]*Symbol[[:space:]]*$/) symbol_col=i
				if (fields[i] ~ /^[[:space:]]*IPC/) { columns=i-1; break }
			}
		}
		/^[[:space:]]*[0-9]+([.][0-9]+)?%[[:space:]]*[|]/ {
			n=split($0, fields, /[|]/)
			skip=include_idle=="no" && fields[symbol_col] ~ /^[[:space:]]*\[k\][[:space:]]+(cpuidle_enter_state|poll_idle|native_safe_halt|default_idle|arch_cpu_idle|do_idle|default_idle_call)([[:space:]]|$)/
			if (skip) next
			if (rows==8) exit
			rows++
			stacks=0
			line=""
			for (i=1; i<=n && i<=columns; i++) {
				gsub(/^[[:space:]]+|[[:space:]]+$/, "", fields[i])
				line=line (i==1 ? "" : " | ") fields[i]
			}
			print short(line)
			next
		}
		rows && !skip && stacks<2 && /^[[:space:]]*[0-9]+([.][0-9]+)?%[[:space:]]+[^|[:space:]]/ {
			sub(/^[[:space:]]+/, "")
			gsub(/[|]/, " -> ")
			print "  " short($0)
			stacks++
		}
		END { if (!rows) print "本次采样未找到匹配的热点函数" }
	' "$tmp/report"
)

write_summary()
{
	printf '%s\n' "$summary_header"
	if [ -r "$out/cpu-usage.txt" ]; then
		printf '\n整机和最忙的 8 个逻辑 CPU（busy%% 为实际执行占比）\n'
		awk 'NR==1 || $1=="cpu"' "$out/cpu-usage.txt"
		awk '$1 ~ /^cpu[0-9]+$/ { print }' "$out/cpu-usage.txt" | sort -k2,2nr | head -8
	fi
	if [ -s "$out/before.stat" ] && [ -s "$out/after.stat" ]; then
		printf '\n调度及中断（次/秒）\n'
		awk -v elapsed="$elapsed" '
			$1 ~ /^(ctxt|intr|softirq)$/ {
				if (NR==FNR) start[$1]=$2
				else if (elapsed>0 && $2>=start[$1]) printf "%-8s %.1f\n", $1, ($2-start[$1])/elapsed
			}
		' "$out/before.stat" "$out/after.stat"
	fi
	interrupt_report "$out/before.softirqs" "$out/after.softirqs" '软中断前 8 类'
	interrupt_report "$out/before.interrupts" "$out/after.interrupts" '中断来源前 8 条'

	if [ -s "$out/after.cpu" ] || [ -s "$out/after.io" ] || [ -s "$out/after.memory" ]; then
		printf '\n采样结束时的资源压力（PSI avg10/60/300 为滚动值）\n'
		for resource in cpu io memory; do
			if [ -s "$out/after.$resource" ]; then
				printf '%s\n' "$resource"
				cat "$out/after.$resource"
			fi
		done
	fi
	if [ -s "$out/pidstat.txt" ]; then
		printf '\nCPU 占用最高的线程（%%CPU、TID、任务）\n'
		thread_report %CPU
		printf '\n上下文切换最多的线程（次/秒、TID、任务）\n'
		thread_report cswch/s
	fi

	perf_summary
	if [ -r "$out/status.txt" ]; then
		printf '\n采集状态\n'
		cat "$out/status.txt"
	fi
	printf '\n结果目录 %s\n' "$out"
}

if [ -n "$report_dir" ]; then
	case "$report_dir" in
		/*) out=$report_dir ;;
		*) out=./$report_dir ;;
	esac
	if [ ! -d "$out" ] || [ ! -x "$out" ]; then
		printf '无法访问采集目录 %s\n' "$out" >&2
		exit 1
	fi
	elapsed=$(sample_elapsed)
	summary_header='整机 CPU 精简报告'
	if [ -s "$out/summary.txt" ]; then
		summary_header=$(head -1 "$out/summary.txt")
	fi
	write_summary
	exit 0
fi

out=$(mktemp -d "${TMPDIR:-/tmp}/cpu-collect.XXXXXX")
jobs=''
trap 'stop_collection 129' HUP
trap 'stop_collection 130' INT
trap 'stop_collection 143' TERM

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
if [ -z "$perf_pid" ]; then
	printf 'perf 跳过，命令不可用\n' >> "$out/status.txt"
elif wait "$perf_pid"; then
	if perf report --stdio --stdio-color=never --no-children \
		--sort=comm,dso,symbol --percent-limit=0.1 -i "$out/perf.data" \
		> "$out/perf-report.txt" 2> "$out/perf-report.err"; then
		printf 'perf 已采集，函数排行见 perf-report.txt，原始调用栈见 perf.data\n' >> "$out/status.txt"
	else
		printf 'perf 生成报告失败，详见 perf-report.err\n' >> "$out/status.txt"
	fi
else
	printf 'perf 采样失败，详见 perf-record.err\n' >> "$out/status.txt"
fi
jobs=''

elapsed=$(sample_elapsed)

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

summary_header=$(printf '内核 %s，采集窗口 %s 秒' "$(uname -r)" "$elapsed")
write_summary > "$out/summary.txt"
cat "$out/summary.txt"
