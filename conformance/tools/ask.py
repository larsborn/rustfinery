"""
Asks the Python reference implementation what a unit does for inputs of your choice and stores
the answers as conformance vectors in `conformance/vectors/extra/<unit>.jsonl`.

Each line of the question file (or of standard input) is a JSON object:

    {"unit": "b64", "argv": ["-R"], "input": "t:Hello", "meta": {"x": {"i": "5"}}}

- `input` is prefixed with `t:` for printable ASCII text or `h:` for hexadecimal bytes.
- `argv` (optional) are the command line arguments of the unit.
- `meta` (optional) are meta variables of the input chunk, typed like in recorded vectors:
  `{"i": "123"}`, `{"s": "text"}`, `{"b": "h:00ff"}`, `{"B": true}`, `{"f": "1.5"}`, `{"l": [...]}`.

Only the input is chosen here; the expected output always comes from the reference implementation.

usage: ask.py [questions.jsonl]
"""
from __future__ import annotations

import hashlib
import json
import sys

from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from rf_recorder import enc, meta_of  # noqa: E402

from refinery.lib.frame import Chunk  # noqa: E402
from refinery.lib.loader import resolve  # noqa: E402
from refinery.units import LogLevel  # noqa: E402

ROOT = Path(__file__).parent.parent / 'vectors' / 'extra'


def dec(text: str) -> bytes:
    if text.startswith('t:'):
        return text[2:].encode('ascii')
    if text.startswith('h:'):
        return bytes.fromhex(text[2:])
    raise ValueError('data has to be prefixed with t: or h:')


def value(item):
    if item is None:
        return None
    (kind, payload), = item.items()
    if kind == 'i':
        return int(payload)
    if kind == 'f':
        return float(payload)
    if kind == 's':
        return payload
    if kind == 'b':
        return dec(payload)
    if kind == 'B':
        return bool(payload)
    if kind == 'l':
        return [value(v) for v in payload]
    raise ValueError(F'unknown meta value type {kind}')


def ask(question: dict) -> dict:
    name = question['unit']
    argv = list(question.get('argv', []))
    cls = resolve(name)
    record = {
        'kind': 'act',
        'unit': cls.name,
        'argv': argv,
        'input': question['input'],
        'meta': question.get('meta', {}),
        'index': question.get('index'),
        'outputs': [],
    }
    key = json.dumps(record, sort_keys=True)
    record['id'] = 'x' + hashlib.sha256(key.encode()).hexdigest()[:11]
    record['tests'] = ['extra']
    try:
        unit = cls.assemble(*argv)
        unit.log_level = LogLevel.DETACHED
        chunk = Chunk(dec(question['input']))
        for k, v in record['meta'].items():
            chunk.meta[k] = value(v)
        chunk.meta.index = record['index']
        for out in unit.act(chunk):
            record['outputs'].append({'data': enc(out), 'meta': meta_of(out)})
    except BaseException as error:
        record['error'] = type(error).__name__
        record['message'] = str(error)[:300]
        partial = getattr(error, 'partial', None)
        if isinstance(partial, (bytes, bytearray, memoryview)):
            record['partial'] = enc(partial)
    return record


def main():
    source = open(sys.argv[1], encoding='utf8') if len(sys.argv) > 1 else sys.stdin
    ROOT.mkdir(parents=True, exist_ok=True)
    added = 0
    for line in source:
        line = line.strip()
        if not line:
            continue
        record = ask(json.loads(line))
        path = ROOT / F'{record["unit"].replace("-", "_")}.jsonl'
        known = set()
        if path.exists():
            with open(path, encoding='utf8') as stream:
                known = {json.loads(row)['id'] for row in stream if row.strip()}
        if record['id'] in known:
            continue
        with open(path, 'a', encoding='utf8', newline='\n') as stream:
            stream.write(json.dumps(record, sort_keys=True))
            stream.write('\n')
        added += 1
        outcome = record.get('error') or F'{len(record["outputs"])} outputs'
        print(F'{record["id"]} {record["unit"]} {" ".join(record["argv"])}: {outcome}')
    print(F'{added} vectors added')


if __name__ == '__main__':
    main()
