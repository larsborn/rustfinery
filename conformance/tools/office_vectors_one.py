"""
Dumps what pyOneNote computes for the OneNote corpus into `conformance/core/office_one.jsonl`;
the test `tests/office/one.rs` compares the port of the parts that `xtone` uses
(`rustfinery::ole::onenote`) with it.

The documents are the corpus that `temp/office/one/onecorpus.py` writes to
`temp/office/one/corpus/one` (synthetic sections written byte by byte by
`temp/office/one/onegen.py`, plus truncations and mutations); the input is stored in the vectors.

Every line is a JSON object: `name`, `input` (hex) and `result`, which is one of
- `{"open": "error"}`: the constructor `OneDocment(MemoryFile(data))` raises;
- `{"files": "error"}`: `get_files()` raises;
- `{"files": [[guid, extension, content], ...]}` in the order of the dictionary, where content is
  the hex of the data or null when it is the string `''`.

usage: oracle/.venv/Scripts/python.exe -I conformance/tools/office_vectors_one.py
"""
from __future__ import annotations

import json
import sys

from pathlib import Path

import pyOneNote.OneDocument as OD

from refinery.lib.structures import MemoryFile

ROOT = Path(__file__).parent.parent
CORPUS = ROOT.parent / 'temp' / 'office' / 'one' / 'corpus' / 'one'
OUT = ROOT / 'core' / 'office_one.jsonl'


def analyze(data: bytes):
    try:
        with MemoryFile(memoryview(data)) as stream:
            one = OD.OneDocment(stream)
    except BaseException:
        return {'open': 'error'}
    try:
        files = one.get_files()
    except BaseException:
        return {'files': 'error'}
    out = []
    for guid, file in files.items():
        content = file['content']
        out.append([guid, file['extension'], None if isinstance(content, str) else bytes(content).hex()])
    return {'files': out}


def main():
    rows = []
    for path in sorted(CORPUS.iterdir()):
        data = path.read_bytes()
        rows.append({'name': path.name, 'input': data.hex(), 'result': analyze(data)})
    with open(OUT, 'w', encoding='utf8', newline='\n') as f:
        for row in rows:
            f.write(json.dumps(row, sort_keys=True, ensure_ascii=True))
            f.write('\n')
    print(F'{len(rows)} vectors written to {OUT}', file=sys.stderr)


if __name__ == '__main__':
    main()
