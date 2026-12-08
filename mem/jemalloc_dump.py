#!/usr/bin/env python3
"""Analyze Linux jemalloc heap_v2 profiles using their recorded counters."""

import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from contextlib import contextmanager
from dataclasses import dataclass
import gzip
from html import escape
import io
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Optional
import zlib


METRICS = ('inuse-objects', 'inuse-bytes', 'alloc-objects', 'alloc-bytes')
COUNTER = re.compile(
    r't(\*|[0-9]+):\s*([0-9]+):\s*([0-9]+)\s*\[\s*([0-9]+):\s*([0-9]+)\s*\]'
    r'(?:\s+(.+))?'
)
MAP = re.compile(
    r'([0-9a-fA-F]+)-([0-9a-fA-F]+)\s+([r-][w-][x-][ps])\s+'
    r'([0-9a-fA-F]+)\s+[0-9a-fA-F]+:[0-9a-fA-F]+\s+[0-9]+(?:\s+(.*))?'
)
ZERO = (0, 0, 0, 0)


class ProfileError(ValueError):
    pass


@dataclass(frozen=True)
class Mapping:
    start: int
    end: int
    offset: int
    path: str


@dataclass(frozen=True)
class Frame:
    module: Optional[str]
    address: int

    def label(self):
        if self.module is None:
            return f'0x{self.address:x}'
        return f'{self.module}+0x{self.address:x}'


@dataclass
class Profile:
    path: Path
    interval: int
    totals: dict
    stacks: dict
    warnings: list


@contextmanager
def open_profile(path):
    with path.open('rb') as raw:
        stream = gzip.GzipFile(fileobj=raw) if raw.peek(2).startswith(b'\x1f\x8b') else raw
        with io.TextIOWrapper(stream, encoding='utf-8', errors='replace') as source:
            yield source


def parse_profile(path, thread, index):
    totals = {}
    raw_stacks = Counter()
    mappings = []
    warnings = []
    stack = None
    rows = totals
    in_maps = False
    bad_maps = 0

    def finish_section():
        if '*' not in rows:
            raise ProfileError(f'{path}:{section_line}: missing t* counter')
        if stack is not None:
            value = rows.get(thread, ZERO)[index]
            if value:
                raw_stacks[stack] += value

    with open_profile(path) as source:
        header = re.fullmatch(r'heap_v2/([0-9]+)', source.readline().strip())
        if not header or not int(header[1]):
            raise ProfileError(f'{path}:1: expected heap_v2/<positive sample interval>')
        interval = int(header[1])
        section_line = 1

        for number, line in enumerate(source, start=2):
            line = line.strip()
            if not line:
                continue
            if in_maps:
                mapping = MAP.fullmatch(line)
                if mapping:
                    start, end = int(mapping[1], 16), int(mapping[2], 16)
                    module = mapping[5]
                    if start >= end:
                        bad_maps += 1
                    elif mapping[3][2] == 'x' and module and not module.startswith('['):
                        mappings.append(Mapping(start, end, int(mapping[4], 16), module))
                else:
                    bad_maps += 1
                continue
            if line == 'MAPPED_LIBRARIES:':
                finish_section()
                in_maps = True
            elif line.startswith('@'):
                finish_section()
                addresses = line[1:].split()
                if not all(re.fullmatch(r'0x[0-9a-fA-F]+', pc) for pc in addresses):
                    raise ProfileError(f'{path}:{number}: invalid stack address')
                stack = tuple(int(pc, 16) for pc in addresses)
                rows = {}
                section_line = number
            else:
                counts = COUNTER.fullmatch(line)
                if not counts or (counts[6] and (stack is not None or counts[1] == '*')):
                    raise ProfileError(f'{path}:{number}: expected a counter or a stack')
                name = counts[1]
                if name in rows:
                    raise ProfileError(f'{path}:{number}: duplicate t{name} counter')
                rows[name] = tuple(int(value) for value in counts.group(2, 3, 4, 5))

    if not in_maps:
        finish_section()
        warnings.append(f'{path} 缺少 MAPPED_LIBRARIES，使用绝对地址。')
    if bad_maps:
        warnings.append(f'{path} 有 {bad_maps} 行无法识别的内存映射。')
    mappings.sort(key=lambda mapping: mapping.start)
    if any(left.end > right.start for left, right in zip(mappings, mappings[1:])):
        raise ProfileError(f'{path}: overlapping executable mappings')
    starts = [mapping.start for mapping in mappings]
    frames = {}
    stacks = Counter()
    for addresses, value in raw_stacks.items():
        for pc in addresses:
            if pc not in frames:
                address = max(0, pc - 1)
                position = bisect_right(starts, address) - 1
                if position >= 0 and address < mappings[position].end:
                    mapping = mappings[position]
                    frames[pc] = Frame(mapping.path, address - mapping.start + mapping.offset)
                else:
                    frames[pc] = Frame(None, address)
        stacks[tuple(frames[pc] for pc in addresses)] += value
    total = totals.get(thread, ZERO)[index]
    stack_total = sum(stacks.values())
    if stack_total != total:
        warnings.append(f'{path} 的头部计数 ({total}) 与逐栈合计 ({stack_total}) 不一致。')
    return Profile(path, interval, totals, stacks, warnings)


def executable_segments(binary):
    result = subprocess.run(
        ['readelf', '-lW', '--', str(binary)], check=True,
        capture_output=True, text=True, errors='replace',
    )
    segments = []
    for line in result.stdout.splitlines():
        columns = line.split()
        if len(columns) >= 8 and columns[0] == 'LOAD' and 'E' in columns[6:-1]:
            offset, address, size = (int(columns[i], 16) for i in (1, 2, 4))
            segments.append((offset, offset + size, address))
    return segments


def symbolize(stacks, binaries, warnings):
    symbols = {}
    by_module = defaultdict(set)
    for stack in stacks:
        for frame in stack:
            if frame.module in binaries:
                by_module[frame.module].add(frame)
    for module, binary in binaries.items():
        if module not in by_module:
            continue
        try:
            segments = executable_segments(binary)
            if not segments:
                warnings.append(f'{binary} 缺少可执行的 ELF 加载段。')
                continue
            addresses = defaultdict(list)
            for frame in by_module[module]:
                for start, end, address in segments:
                    if start <= frame.address < end:
                        addresses[address + frame.address - start].append(frame)
                        break
            if not addresses:
                warnings.append(f'{binary} 的可执行段未匹配 {module} 的任何栈帧。')
                continue
            result = subprocess.run(
                ['addr2line', '-fC', '-e', str(binary)], check=True,
                input=''.join(f'0x{address:x}\n' for address in addresses),
                capture_output=True, text=True, errors='replace',
            )
            lines = result.stdout.splitlines()
            if len(lines) != 2 * len(addresses):
                warnings.append(f'{binary} 的 addr2line 输出行数与查询地址数不匹配。')
                continue
            for frames, function, location in zip(addresses.values(), lines[::2], lines[1::2]):
                for frame in frames:
                    symbols[frame] = (None if function == '??' else function,
                                      None if location in ('??:0', '??:?') else location)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            detail = getattr(error, 'stderr', None) or str(error)
            warnings.append(f'{binary} 符号化失败：{detail.strip()}')
    return symbols


def analyze(current, base, thread, index, top, binaries):
    if base and current.interval != base.interval:
        raise ProfileError(f'sample intervals differ ({current.interval} vs {base.interval})')
    if thread not in current.totals and (not base or thread not in base.totals):
        raise ProfileError(f'thread t{thread} was not found in the profile(s)')

    warnings = list(current.warnings)
    if base:
        warnings.extend(base.warnings)
    current_total = current.totals.get(thread, ZERO)[index]
    base_total = base.totals.get(thread, ZERO)[index] if base else None
    if index >= 2 and not current_total and not base_total:
        warnings.append('累计计数为零。采集累计数据需要启用 prof_accum。')

    changes = current.stacks.copy()
    if base:
        changes.subtract(base.stacks)
        if any(frame.module is None for stack, value in changes.items() if value for frame in stack):
            warnings.append('部分栈帧使用绝对地址，加载地址变化时这些栈可能无法对齐。')
    ranked = sorted(
        ((stack, value) for stack, value in changes.items() if value),
        key=lambda item: (-abs(item[1]), -item[1],
                          tuple((frame.module or '', frame.address) for frame in item[0])),
    )
    displayed = ranked[:top] if top else ranked
    symbols = symbolize((stack for stack, _ in displayed), binaries, warnings)
    rows = []
    for stack, value in displayed:
        frames = []
        for frame in stack:
            function, location = symbols.get(frame, (None, None))
            frames.append({
                'module': frame.module, 'address': f'0x{frame.address:x}',
                'label': frame.label(), 'function': function, 'location': location,
            })
        rows.append({
            'value': value, 'current': current.stacks.get(stack, 0),
            'base': base.stacks.get(stack, 0) if base else None, 'frames': frames,
        })
    return {
        'metric': METRICS[index], 'thread': None if thread == '*' else int(thread),
        'sample_interval': current.interval, 'current_file': str(current.path),
        'base_file': str(base.path) if base else None,
        'current_total': current_total, 'base_total': base_total,
        'delta_total': current_total - base_total if base else None,
        'matching_stacks': len(ranked), 'warnings': warnings, 'stacks': rows,
    }


def frame_label(frame):
    parts = [frame['function'], frame['label'], frame['location']]
    return ' · '.join(part for part in parts if part)


def stack_summary(frames):
    if not frames:
        return '无可用的栈帧'
    leaf = frames[0]
    caller = next((frame for frame in frames[1:]
                   if frame['function'] and frame['module'] != leaf['module']), None)
    if caller:
        return caller['function']
    first_symbol = next((frame['function'] for frame in frames if frame['function']), None)
    return first_symbol or leaf['label']


def human_number(value, metric, signed=False):
    sign = '+' if signed and value > 0 else ''
    unit = ' B' if metric.endswith('-bytes') else ''
    return f'{sign}{value:,}{unit}'


def report_details(report):
    metric = report['metric']
    thread = '全进程' if report['thread'] is None else f't{report["thread"]}'
    details = [
        ('指标', metric), ('线程', thread),
        ('平均采样间隔', f'{report["sample_interval"]:,} B'),
        ('当前快照', report['current_file']),
        ('当前总计', human_number(report['current_total'], metric)),
    ]
    if report['base_file'] is not None:
        details.extend([
            ('基线快照', report['base_file']),
            ('基线总计', human_number(report['base_total'], metric)),
            ('净变化', human_number(report['delta_total'], metric, signed=True)),
        ])
    return details


def render_text(report, target):
    for label, value in report_details(report):
        print(f'{label}  {value}', file=target)
    for warning in report['warnings']:
        print(f'提示  {warning}', file=target)
    print(f'显示 {len(report["stacks"])} / {report["matching_stacks"]} 个非零分配栈', file=target)
    diff = report['base_file'] is not None
    for number, row in enumerate(report['stacks'], start=1):
        metric = report['metric']
        value = human_number(row['value'], metric, signed=diff)
        if diff:
            before = human_number(row['base'], metric)
            after = human_number(row['current'], metric)
            value += f'  ({before} → {after})'
        print(f'\n{number}. {value}', file=target)
        for frame in row['frames']:
            print(f'   {frame_label(frame)}', file=target)
        if not row['frames']:
            print('   无可用的栈帧', file=target)


HTML_START = '''<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>jemalloc Heap Dump 分析报告</title>
<style>
:root { font-family: system-ui, sans-serif; color: #172936; background: #edf2f2; }
body { margin: 0; }
header { background: #142e39; color: #fff; padding: 2rem 1.25rem; }
header > div, main { max-width: 70rem; margin: auto; }
h1 { margin: 0 0 .4rem; } header p { color: #c1e0df; margin: 0; }
main { padding: 1.25rem; }
section { margin-bottom: 1rem; padding: 1.15rem; border-radius: .75rem; background: white; }
h2 { margin: 0 0 .85rem; font-size: 1.25rem; }
dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: .45rem 1.2rem; margin: 0; }
dt { color: #445964; } dd { margin: 0; overflow-wrap: anywhere; }
.warning { color: #764300; }
.toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: .5rem; margin-bottom: .85rem; }
input { padding: .5rem; font: inherit; border: 1px solid #718c95; border-radius: .3rem; max-width: 100%; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th, td { padding: .65rem .5rem; text-align: left; vertical-align: top; border-bottom: 1px solid #d6e0e0; }
th { background: #e7f2ef; }
.number { font-variant-numeric: tabular-nums; white-space: nowrap; }
.positive { color: #a03922; } .negative { color: #006258; }
meter { display: block; width: 100%; min-width: 4rem; margin-top: .25rem; }
summary { cursor: pointer; overflow-wrap: anywhere; }
ol { margin: .6rem 0 0; padding-left: 1.6rem; } li { overflow-wrap: anywhere; }
code { font-family: ui-monospace, monospace; }
</style>
</head>
<body>
<header><div><h1>jemalloc Heap Dump 分析报告</h1><p>快照记录值</p></div></header>
<main>
<section><h2>快照汇总</h2><dl>
'''

HTML_END = '''</tbody></table></div></section>
</main>
<script>
const search = document.querySelector('#stack-search');
const rows = [...document.querySelectorAll('tbody tr')];
const status = document.querySelector('#stack-status');
const total = status.dataset.total;
const text = rows.map(row => row.querySelector('details').textContent.toLowerCase());
search.addEventListener('input', () => {
  const query = search.value.trim().toLowerCase();
  let visible = 0;
  rows.forEach((row, i) => {
    row.hidden = !text[i].includes(query);
    if (!row.hidden) visible++;
  });
  status.textContent = `显示 ${visible} / ${total} 个非零分配栈`;
});
</script>
</body>
</html>
'''


def render_html(report, target):
    target.write(HTML_START)
    for label, value in report_details(report):
        target.write(f'<dt>{escape(label)}</dt><dd>{escape(value)}</dd>\n')
    target.write('</dl>')
    if report['warnings']:
        target.write('<ul class="warning">')
        for warning in report['warnings']:
            target.write(f'<li>{escape(warning)}</li>\n')
        target.write('</ul>')
    target.write('</section>\n<section><h2>分配栈</h2>\n')
    count = len(report['stacks'])
    total = report['matching_stacks']
    target.write('<div class="toolbar"><label for="stack-search">搜索栈帧</label>'
                 '<input id="stack-search" type="search">'
                 f'<span id="stack-status" role="status" data-total="{total}">'
                 f'显示 {count} / {total} 个非零分配栈</span></div>\n')
    diff = report['base_file'] is not None
    target.write('<div class="table-wrap"><table><thead><tr>')
    if diff:
        target.write('<th scope="col">基线</th><th scope="col">当前</th><th scope="col">变化</th>')
    else:
        target.write('<th scope="col">计数</th>')
    target.write('<th scope="col">调用栈（分配点 → 调用者）</th></tr></thead><tbody>\n')
    metric = report['metric']
    maximum = max((abs(row['value']) for row in report['stacks']), default=1)
    for row in report['stacks']:
        target.write('<tr>')
        if diff:
            for key in ('base', 'current'):
                target.write(f'<td class="number">{human_number(row[key], metric)}</td>')
        value = row['value']
        style = ('positive' if value > 0 else 'negative') if diff else ''
        target.write(f'<td class="number {style}">{human_number(value, metric, signed=diff)}'
                     f'<meter max="{maximum}" value="{abs(value)}" aria-label="相对于最大条目的幅度"></meter></td>')
        frames = row['frames']
        summary = escape(stack_summary(frames))
        target.write(f'<td><details><summary><code>{summary}</code></summary>')
        if frames:
            target.write('<ol>')
            for frame in frames:
                target.write(f'<li><code>{escape(frame_label(frame))}</code></li>')
            target.write('</ol>')
        target.write('</details></td></tr>\n')
    target.write(HTML_END)


def render_json(report, target):
    json.dump(report, target, ensure_ascii=False, indent=2)
    target.write('\n')


def nonnegative(value):
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError('expected a nonnegative integer')
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dump', type=Path, help='current heap_v2 dump (plain or gzip)')
    parser.add_argument('--base', type=Path, help='baseline dump for a signed diff')
    parser.add_argument('--thread', type=nonnegative, help='jemalloc profile thread number')
    parser.add_argument('--metric', choices=METRICS, default='inuse-bytes')
    parser.add_argument('--top', type=nonnegative, default=20, help='stack limit (default: 20; 0: all)')
    parser.add_argument('--binary', action='append', default=[], metavar='DUMP_PATH=LOCAL_ELF',
                        help='symbolize a mapped module using the given ELF (repeatable)')
    parser.add_argument('--format', choices=('text', 'json', 'html'),
                        help='output format (inferred from --output, or text)')
    parser.add_argument('-o', '--output', type=Path, help='write the report to this file')
    args = parser.parse_args()

    binaries = {}
    for argument in args.binary:
        module, separator, local = argument.partition('=')
        if not separator or not module or not local or module in binaries:
            parser.error('--binary requires a unique DUMP_PATH=LOCAL_ELF mapping')
        binaries[module] = Path(local).absolute()
    index = METRICS.index(args.metric)
    thread = '*' if args.thread is None else str(args.thread)
    suffix = args.output.suffix.lower() if args.output else ''
    output_format = args.format or {'.html': 'html', '.json': 'json'}.get(suffix, 'text')
    render = {'text': render_text, 'json': render_json, 'html': render_html}[output_format]
    try:
        current = parse_profile(args.dump, thread, index)
        base = parse_profile(args.base, thread, index) if args.base is not None else None
        report = analyze(current, base, thread, index, args.top, binaries)
        if args.output is None:
            render(report, sys.stdout)
        else:
            if args.output.exists() and any(
                args.output.samefile(path) for path in (args.dump, args.base, *binaries.values())
                if path is not None and path.exists()
            ):
                raise ProfileError('output path refers to an input file')
            with args.output.open('w', encoding='utf-8') as target:
                render(report, target)
    except BrokenPipeError:
        return 0
    except (OSError, EOFError, ValueError, zlib.error) as error:
        print(f'{parser.prog}: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
