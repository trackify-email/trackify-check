#!/usr/bin/env python3
"""Regenerate docs/demo.svg from a real colored run of the CLI.

    script -qc "node bin/trackify-check.js trackify.email" /dev/null > /tmp/run.ansi
    python3 docs/make-demo.py /tmp/run.ansi docs/demo.svg
"""
import html
import re
import sys

COLORS = {'31': '#f87171', '32': '#4ade80', '33': '#facc15', '36': '#22d3ee', '38;5;208': '#ff7a18', '2': '#7c8597'}
CHAR_W, LINE_H, TOP = 7.85, 21, 56

raw = open(sys.argv[1], encoding='utf8').read().replace('\r', '')
lines = raw.split('\n')
while lines and not lines[-1].strip():
    lines.pop()
while lines and not lines[0].strip():
    lines.pop(0)
plain = lambda s: re.sub(r'\x1b\[[0-9;]*m', '', s)
domain = re.search(r'trackify-check\S*\s+(\S+)', plain(lines[0])).group(1)

W = int(max(760, 36 + CHAR_W * max(len(plain(l)) for l in lines)))
H = TOP + LINE_H * (len(lines) + 2) + 10
svg = [
    f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
    f'font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,\'Liberation Mono\',monospace" font-size="13">',
    f'<rect width="{W}" height="{H}" rx="12" fill="#0b1020"/>',
    '<circle cx="22" cy="20" r="6" fill="#ff5f57"/><circle cx="42" cy="20" r="6" fill="#febc2e"/><circle cx="62" cy="20" r="6" fill="#28c840"/>',
    f'<text x="{W / 2}" y="24" fill="#7c8597" text-anchor="middle" font-size="12">bash</text>',
    f'<text x="18" y="{TOP}" xml:space="preserve"><tspan fill="#ff7a18">$</tspan><tspan fill="#e5e7eb"> npx trackify-check {html.escape(domain)}</tspan></text>',
]
for i, line in enumerate(lines):
    fill, weight, spans = '#e5e7eb', 'normal', []
    for part in re.split(r'(\x1b\[[0-9;]*m)', line):
        m = re.match(r'\x1b\[([0-9;]*)m', part)
        if m:
            code = m.group(1)
            if code == '0':
                fill, weight = '#e5e7eb', 'normal'
            elif code == '1':
                weight = 'bold'
            elif code in COLORS:
                fill = COLORS[code]
            continue
        if part:
            spans.append(f'<tspan fill="{fill}" font-weight="{weight}">{html.escape(part)}</tspan>')
    svg.append(f'<text x="18" y="{TOP + (i + 2) * LINE_H}" xml:space="preserve">{"".join(spans)}</text>')
svg.append('</svg>')
open(sys.argv[2], 'w', encoding='utf8').write('\n'.join(svg) + '\n')
print(f'{sys.argv[2]}: {W}x{H}')
