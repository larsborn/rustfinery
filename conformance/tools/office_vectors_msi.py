"""
Library vectors for `rustfinery::ole::cab` (port of `refinery.lib.cab`), compared by
`tests/office/msi.rs`.

Writes `conformance/core/office_msi_cab.jsonl`. Every line is one of:

    {"kind": "checksum", "data": hex, "seed": int, "value": int}
    {"kind": "cab", "name": str, "input": hex, "result": RESULT}

RESULT describes what the Python library computes for the cabinet as a single disk:

    {"parse": null | [exception class],
     "disk": {"signature", "size", "file_offset", "version", "flags", "id", "index", "prev", "next",
              "check": null | [class, message]},
     "check": null | [class, message],               # Cabinet.check
     "process": null | [class],                       # Cabinet.process + get_files
     "files": [{"name", "repr", "timestamp", "offset", "size", "data": DATA}],   # forward order
     "reverse": [DATA, ...]}                          # the same files read in reverse order

DATA is hex for at most 512 bytes, ["sha256", hex, length] above, or ["error", class].

Inputs: temp/office/doc/corpus/cab/*.cab (written by temp/office/doc/mkmsi2.py), the cabinets
embedded in temp/office/doc/corpus/msi/*.msi (msilib / makecab: MSZIP, LZX, stored), and a few
small cabinets of the Windows installation.

Run: oracle/.venv/Scripts/python.exe -I conformance/tools/office_vectors_msi.py
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, 'temp', 'office', 'doc'))

from privacy import check  # noqa: E402

from refinery.lib.cab import Cabinet, cab_data_checksum  # noqa: E402
from refinery.lib.ole.file import OleFile  # noqa: E402

OUT = os.path.join(ROOT, 'conformance', 'core', 'office_msi_cab.jsonl')
MAX_HEX = 512


def blob(data) -> object:
    data = bytes(data)
    if len(data) <= MAX_HEX:
        return data.hex()
    return ['sha256', hashlib.sha256(data).hexdigest(), len(data)]


def cls(e: BaseException) -> str:
    return type(e).__name__


def analyze(data: bytes) -> dict:
    result: dict = {'parse': None, 'disk': None, 'check': None, 'process': None, 'files': [], 'reverse': []}
    try:
        cabinet = Cabinet(memoryview(data))
    except Exception as e:
        result['parse'] = [cls(e)]
        return result
    (disk,), = cabinet.disks.values()
    try:
        disk.check()
        disk_check = None
    except Exception as e:
        disk_check = [cls(e), str(e)]
    result['disk'] = {
        'signature': bytes(disk.signature).hex(),
        'size': disk.size,
        'file_offset': disk.file_offset,
        'version': list(disk.version),
        'flags': int(disk.flags),
        'id': disk.id,
        'index': disk.index,
        'prev': list(disk.prev) if disk.prev else None,
        'next': list(disk.next) if disk.next else None,
        'check': disk_check,
    }
    try:
        cabinet.check()
    except Exception as e:
        result['check'] = [cls(e), str(e)]
    try:
        files = cabinet.process().get_files()
    except Exception as e:
        result['process'] = [cls(e)]
        return result

    def read(file):
        try:
            return blob(file.decompress())
        except Exception as e:
            return ['error', cls(e)]

    for file in files:
        result['files'].append({
            'name': file.name,
            'repr': repr(file),
            'timestamp': file.timestamp.isoformat(' ') if file.timestamp else None,
            'offset': file.offset,
            'size': file.size,
            'data': read(file),
        })
    # a fresh cabinet, so that the reverse order decodes the folders again
    files = Cabinet(memoryview(data)).process().get_files()
    extractors = [f.extractor() for f in files]
    reverse = []
    for extractor in reversed(extractors):
        try:
            reverse.append(blob(extractor()))
        except Exception as e:
            reverse.append(['error', cls(e)])
    result['reverse'] = reverse[::-1]
    return result


def inputs():
    for path in sorted(glob.glob(os.path.join(ROOT, 'temp', 'office', 'doc', 'corpus', 'cab', '*.cab'))):
        with open(path, 'rb') as f:
            yield os.path.basename(path), f.read()
    for path in sorted(glob.glob(os.path.join(ROOT, 'temp', 'office', 'doc', 'corpus', 'msi', '*.msi'))):
        with open(path, 'rb') as f:
            ole = OleFile(f.read())
        for item in ole.listdir():
            data = bytes(ole.openstream('/'.join(item)).read())
            if data[:4] == b'MSCF':
                yield F'{os.path.basename(path)}:stream', data
    for path in (
        r'C:\Windows\System32\SecureBootUpdates\DBXUpdateLegacy.cab',
        r'C:\Windows\appcompat\cloudsdb.cab',
    ):
        try:
            with open(path, 'rb') as f:
                data = f.read()
        except OSError:
            continue
        if len(data) < 120_000:
            yield 'system:' + os.path.basename(path), data


def main():
    lines = []
    rng = random.Random(0xCAB)
    for n in (*range(0, 12), 255, 256, 1023, 4096):
        data = bytes(rng.getrandbits(8) for _ in range(n))
        seed = rng.getrandbits(32) if n % 2 else 0
        lines.append({'kind': 'checksum', 'data': data.hex(), 'seed': seed, 'value': cab_data_checksum(memoryview(data), seed)})
    seen = set()
    for name, data in inputs():
        if not check(data) or data in seen:
            continue
        seen.add(data)
        lines.append({'kind': 'cab', 'name': name, 'input': data.hex(), 'result': analyze(data)})
    with open(OUT, 'w', encoding='utf8') as f:
        for line in lines:
            f.write(json.dumps(line, ensure_ascii=False) + '\n')
    print(len(lines), 'vectors written to', OUT, os.path.getsize(OUT) // 1024, 'KiB')


if __name__ == '__main__':
    main()
