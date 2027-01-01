"""
Collects the refinery pipelines that are published in the Python checkout: the README, the
tutorial notebooks, and the docstrings and help texts of the package. Writes one JSON object per
pipeline to the given file:

    {"source": "<path>:<line>", "command": "<one line>", "raw": "<text as written>", "note": ...}

Multi-line examples are joined the way the respective medium joins them: shell continuations
(`\\` and CMD's `^`) are replaced by one space, notebook cell magics are joined like the magic in
`tutorials/boilerplate.py` does it.

usage: published_collect.py <refinery checkout> <output.jsonl>
"""
from __future__ import annotations

import json
import re
import sys

from pathlib import Path

from refinery.__unit__ import UNITS

NAMES = set(UNITS) | {n.replace('_', '-') for n in UNITS}
STARTERS = NAMES


def first_word(text: str) -> str:
    text = text.strip()
    if text.startswith('$ '):
        text = text[2:]
    return text.split(' ', 1)[0] if text else ''


def is_pipeline(text: str) -> bool:
    text = text.strip()
    if text.startswith('$ '):
        text = text[2:]
    if first_word(text) not in STARTERS:
        return False
    if '<this>' in text or re.search(r'(^|\s)\.\.\.(\s|$)', text) or '(1)' in text:
        return False
    stages = re.split(r'\[?\|', text)
    if len(stages) < 2:
        return '[' in text.split()
    words = [first_word(stage.lstrip('[] ')) for stage in stages[1:]]
    return any(word in NAMES for word in words)


def join_shell(lines: list[str]) -> list[tuple[int, str, str]]:
    """
    Joins continuation lines. Returns (index of the first line, joined, raw).
    """
    out = []
    k = 0
    while k < len(lines):
        start = k
        raw = [lines[k]]
        text = lines[k].rstrip()
        while k + 1 < len(lines):
            if text.endswith('\\') or text.endswith('^'):
                k += 1
                raw.append(lines[k])
                text = text[:-1].rstrip() + ' ' + lines[k].strip()
            elif text.endswith('|') or text.endswith('[') and lines[k + 1].strip().startswith('> '):
                # an interactive shell session: the prompt `>` continues the command
                if not lines[k + 1].strip().startswith('> '):
                    break
                k += 1
                raw.append(lines[k])
                text = re.sub(r'\s+', ' ', text + ' ' + lines[k].strip()[2:])
            else:
                break
        out.append((start, text.strip(), '\n'.join(raw)))
        k += 1
    return out


def from_markdown(path: Path, root: Path):
    lines = path.read_text(encoding='utf8').splitlines()
    fence = False
    block: list[str] = []
    block_start = 0
    for number, line in enumerate(lines):
        if line.strip().startswith('```'):
            if fence:
                for offset, text, raw in join_shell(block):
                    if is_pipeline(text):
                        yield F'{path.relative_to(root).as_posix()}:{block_start + offset + 1}', text, raw
                block.clear()
            else:
                block_start = number + 1
            fence = not fence
            continue
        if fence:
            block.append(line)
            continue
        for match in re.finditer(r'`([^`]+)`', line):
            if is_pipeline(match.group(1)):
                yield F'{path.relative_to(root).as_posix()}:{number + 1}', match.group(1).strip(), match.group(1)


def from_python(path: Path, root: Path):
    lines = path.read_text(encoding='utf8').splitlines()
    rel = path.relative_to(root).as_posix()
    for offset, text, raw in join_shell(lines):
        stripped = text.strip()
        candidates = [m.group(1) for m in re.finditer(r'`([^`]+)`', stripped)]
        if not candidates:
            candidates = [stripped]
        for candidate in candidates:
            if is_pipeline(candidate):
                yield F'{rel}:{offset + 1}', candidate.strip(), raw if candidate == stripped else candidate


def from_notebook(path: Path, root: Path):
    notebook = json.loads(path.read_text(encoding='utf8'))
    rel = path.relative_to(root).as_posix()
    for index, cell in enumerate(notebook['cells']):
        if cell['cell_type'] != 'code':
            continue
        source = ''.join(cell['source'])
        if source.startswith('%%emit') or source.startswith('%%ef'):
            head = source.split('\n', 1)
            magic, _, line = head[0].partition(' ')
            cell_text = head[1] if len(head) > 1 else ''
            line = line + re.sub(r'[\r\n]+\s*', ' ', cell_text)
            line = re.sub(r'(?<=\[|\])\x20*\|', '|', line)
            command = F'{magic[2:]} {line}'.strip()
            if '|' in command or '[' in command.split():
                yield F'{rel}#cell{index}', command, source
        elif source.startswith('%emit') or source.startswith('%ef'):
            for line in source.splitlines():
                if line.startswith('%emit') or line.startswith('%ef'):
                    command = line[1:].strip()
                    if '|' in command or '[' in command.split():
                        yield F'{rel}#cell{index}', command, line


def main(checkout: str, target: str):
    root = Path(checkout)
    found = []
    found.extend(from_markdown(root / 'README.md', root))
    for path in sorted((root / 'tutorials').rglob('*.md')):
        found.extend(from_markdown(path, root))
    for path in sorted((root / 'tutorials').rglob('*.ipynb')):
        found.extend(from_notebook(path, root))
    for path in sorted((root / 'refinery').rglob('*.py')):
        found.extend(from_python(path, root))
    seen = set()
    with open(target, 'w', encoding='utf8', newline='\n') as stream:
        for source, command, raw in found:
            if command.startswith('$ '):
                command = command[2:]
            if command in seen:
                continue
            seen.add(command)
            stream.write(json.dumps({'source': source, 'command': command, 'raw': raw}, ensure_ascii=False) + '\n')
    print(F'{len(seen)} pipelines')


if __name__ == '__main__':
    main(*sys.argv[1:])
