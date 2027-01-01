"""
Builds `PYTHON_BUGS.md`, the overview of all defects found in the Python reference
implementation, from the detailed reports in `bugs/*.md`.

Every report file starts with a level-one heading and has one level-two heading per defect, of
the form `## <number>. <summary>`.

usage: bug_index.py
"""
from __future__ import annotations

import re

from pathlib import Path

ROOT = Path(__file__).parent.parent.parent

ORDER = ['core', 'meta', 'blockwise', 'encoding', 'strings', 'crypto-hash', 'crypto-cipher', 'compression', 'pyre']

TITLES = {
    'core': 'Core: argument parsing, expressions, frames, meta variables',
    'meta': 'Units: meta',
    'blockwise': 'Units: blockwise',
    'encoding': 'Units: encoding',
    'strings': 'Units: strings and misc',
    'crypto-hash': 'Units: crypto.hash and crypto.keyderive',
    'crypto-cipher': 'Units: crypto.cipher',
    'compression': 'Units: compression',
    'pyre': 'Regular expression patterns (refinery.lib.patterns)',
}

HEAD = '''# Defects found in the Python implementation

This is the list of defects in [Binary Refinery](https://github.com/binref/refinery) that were
found while re-implementing it in Rust. Each one was found by comparing the two implementations
or by reading the Python code that was being ported, and — unless its report says otherwise —
reproduced against the checkout in `P:\\refinery` (`upstream/master` at `8a6dca615`, version
0.11.4). The detailed reports are in `bugs/`: what happens, what should happen, the exact
reproduction, the file and line, and a suggested fix.

Unless a report says otherwise, Rustfinery reproduces the behaviour of the reference, so that
both give the same output; each such place in the Rust code has a comment that points here.

**{count} defects** in {areas} areas.

'''


def anchor(heading: str) -> str:
    text = heading.strip().lower()
    text = re.sub(r'[^\w\- ]', '', text)
    return text.replace(' ', '-')


def main():
    folder = ROOT / 'bugs'
    files = {path.stem: path for path in folder.glob('*.md')}
    names = [n for n in ORDER if n in files] + sorted(n for n in files if n not in ORDER)
    sections = []
    count = 0
    for name in names:
        rows = []
        for line in files[name].read_text(encoding='utf8').splitlines():
            match = re.match(r'^#{2,4} (?:[A-Z]+)?(\d+)[.:] (.*)$', line)
            if not match:
                continue
            number, summary = match.groups()
            link = F'bugs/{name}.md#{anchor(F"{number}. {summary}")}'
            summary = summary.replace('|', '\\|')
            rows.append(F'| [{name}-{number}]({link}) | {summary} |')
        if not rows:
            continue
        count += len(rows)
        sections.append('\n'.join([
            F'## {TITLES.get(name, name)}',
            '',
            F'{len(rows)} defects, details in [`bugs/{name}.md`](bugs/{name}.md).',
            '',
            '| Id | Summary |',
            '|----|---------|',
            *rows,
            '',
        ]))
    text = HEAD.format(count=count, areas=len(sections)) + '\n'.join(sections)
    (ROOT / 'PYTHON_BUGS.md').write_text(text, encoding='utf8', newline='\n')
    print(F'{count} defects in {len(sections)} files')


if __name__ == '__main__':
    main()
