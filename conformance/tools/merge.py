"""
Turns the raw records of `rf_recorder` into the conformance vectors: duplicates are removed,
records whose outcome differs between two observations of the same input are set aside as
nondeterministic, and every vector gets a stable identifier.

usage: merge.py <record-dir> <vector-dir>
"""
from __future__ import annotations

import collections
import hashlib
import json
import sys

from pathlib import Path

OUTCOME = ('outputs', 'output', 'error', 'message', 'partial')


def main(source: str, target: str):
    groups: dict[str, dict] = {}
    for path in sorted(Path(source).glob('*.jsonl')):
        with open(path, encoding='utf8') as stream:
            for line in stream:
                item = json.loads(line)
                record = item['record']
                # Where exactly a chunk sits in its frame does not matter to a unit, only whether
                # it is in a frame at all; the identifier of a vector is kept stable for
                # unframed chunks.
                question = {k: v for k, v in record.items() if k not in OUTCOME and k not in ('path', 'view')}
                if record.get('path'):
                    question['framed'] = True
                key = json.dumps(question, sort_keys=True)
                outcome = json.dumps({k: record[k] for k in OUTCOME if k in record and k != 'message'}, sort_keys=True)
                slot = groups.setdefault(key, {'record': record, 'outcomes': set(), 'tests': set()})
                slot['outcomes'].add(outcome)
                slot['tests'].add(item['test'])
    files: dict[Path, list] = collections.defaultdict(list)
    flaky = []
    root = Path(target)
    for key, slot in groups.items():
        record = dict(slot['record'])
        record['id'] = hashlib.sha256(key.encode()).hexdigest()[:12]
        record['tests'] = sorted(slot['tests'])[:3]
        if len(slot['outcomes']) > 1:
            flaky.append(record)
            continue
        if record['kind'] == 'act':
            path = root / 'act' / F'{record["unit"]}.jsonl'
        elif len(record['pipeline']) == 1:
            path = root / 'stream' / F'{record["pipeline"][0][0]}.jsonl'
        else:
            path = root / 'pipeline' / F'{record["pipeline"][0][0]}.jsonl'
        files[path].append(record)
    # Files are replaced one at a time, so that a test run that reads the vectors while they are
    # being renewed never sees a folder without them.
    stale = set()
    for folder in ('act', 'stream', 'pipeline'):
        (root / folder).mkdir(parents=True, exist_ok=True)
        stale.update((root / folder).glob('*.jsonl'))
    count = 0
    for path, records in files.items():
        records.sort(key=lambda r: r['id'])
        fresh = path.with_suffix('.tmp')
        with open(fresh, 'w', encoding='utf8', newline='\n') as stream:
            for record in records:
                stream.write(json.dumps(record, sort_keys=True))
                stream.write('\n')
                count += 1
        fresh.replace(path)
        stale.discard(path)
    for old in stale:
        old.unlink()
    with open(root / 'nondeterministic.jsonl', 'w', encoding='utf8', newline='\n') as stream:
        for record in sorted(flaky, key=lambda r: r['id']):
            stream.write(json.dumps(record, sort_keys=True))
            stream.write('\n')
    kinds = collections.Counter(p.parent.name for p, r in files.items() for _ in r)
    print(F'{count} vectors in {len(files)} files; {dict(kinds)}; {len(flaky)} nondeterministic')


if __name__ == '__main__':
    main(*sys.argv[1:])
