"""
Builds `conformance/pipelines/catalog.jsonl` from the collected raw lists:

- `temp/pipelines/local.jsonl` (from `published_collect.py`: README, tutorials, docstrings),
- `temp/pipelines/web_*.jsonl` (collected from the web by hand: source URL, command, note).

Every record gets a stable id derived from the command line. The note says what input the
pipeline expects; `conformance/pipelines/execution.json` (written by `published_exec.py`) adds
whether and how the pipeline is driven with a constructed benign input.

usage: published_catalog.py
"""
from __future__ import annotations

import hashlib
import json
import re

import sys

from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

BASE = Path(__file__).parent.parent.parent
OUT = BASE / 'conformance' / 'pipelines'
TEMP = BASE / 'temp' / 'pipelines'


def ident(command: str) -> str:
    return 'p' + hashlib.sha256(command.encode('utf8')).hexdigest()[:10]


# Words that the publications use as names of files (samples, intermediate results) without an
# extension; `emit` would treat a missing file as literal text.
FILENAMES = {
    'data', 'sample', 'shellcode', 'secret', 'output', 'moogle', 'transaction', 'chat_client', 'FILE',
    'something', 'CosmicRust_arm64', 'macshare', 'x-ray', 'base64by32', 'zulu', 'file', 'lut', 'uid',
    'b8a_intel_binary', 'dc.rat', 'q.bot', 'chacha_encrypted_data', 'stack_it.bin', '-h',
}


def input_note(command: str) -> str:
    from published_parse import shell_stages, unit_name
    try:
        stages, _ = shell_stages(command)
    except ValueError:
        return 'the command line cannot be split by a POSIX shell'
    if not stages:
        return ''
    words = stages[0]
    first = unit_name(words[0])
    if first == 'ef':
        return F'reads files from disk matching {words[1:2]}'
    if first != 'emit':
        return 'reads its input from standard input'
    args = [w for w in words[1:] if w.strip('[]')]
    if not args:
        return 'emit without arguments: reads the clipboard'
    if all(re.fullmatch(r'[0-9a-fA-F]{64}', a) for a in args):
        return 'a malware sample given by its SHA-256 (refinery test data store); not downloaded'
    if any(re.search(r'\.[A-Za-z0-9_]{1,12}$', a) or '/' in a or '*' in a for a in args) or args[0] in FILENAMES:
        return F'a file named {" ".join(args)} from the publication'
    return 'self-contained: the emitted literal is the input'


def main():
    records = []
    seen = set()
    sources = [TEMP / 'local.jsonl', *sorted(TEMP.glob('web_*.jsonl'))]
    execution = {}
    exec_path = OUT / 'execution.json'
    if exec_path.exists():
        execution = json.loads(exec_path.read_text(encoding='utf8'))
    for path in sources:
        if not path.exists():
            continue
        for line in path.read_text(encoding='utf8').splitlines():
            if not line.strip():
                continue
            entry = json.loads(line)
            command = entry['command'].strip()
            if command in seen:
                continue
            seen.add(command)
            note = entry.get('note') or input_note(command)
            key = ident(command)
            if key in execution:
                note = F'{note}. Execution: {execution[key]}'
            record = {'id': key, 'source': entry['source'], 'command': command, 'note': note}
            raw = entry.get('raw')
            if raw is not None and raw.strip() != command:
                record['raw'] = raw
            records.append(record)
    OUT.mkdir(parents=True, exist_ok=True)
    with open(OUT / 'catalog.jsonl', 'w', encoding='utf8', newline='\n') as stream:
        for record in records:
            stream.write(json.dumps(record, ensure_ascii=False) + '\n')
    print(F'{len(records)} pipelines in the catalog')


if __name__ == '__main__':
    main()
