"""
Dumps what `refinery.lib.access` computes into `conformance/core/office_mdb.jsonl`; the test
`tests/office/mdb.rs` compares the Rust port (`rustfinery::ole::access`) with it.

The databases are the corpus that `temp/office/one/mdbcorpus.py` writes to
`temp/office/one/corpus/mdb` (synthetic Jet3 / Jet4 / ACE files, written byte by byte by
`temp/office/one/mdbgen.py`, plus truncations and mutations); the input is stored in the vectors.

Every line is a JSON object with a `kind`:

- `db`: `input` (hex) and `analysis`, the structure built by `analyze` below. Cells are typed:
  `null`, `{"b": bool}`, `{"i": "int"}`, `{"f": "repr"}`, `{"s": "str"}`, `{"x": "hex"}`,
  `{"d": "isoformat"}`, `{"u": "uuid"}`. A table is a list of `[column, [cells]]`. An exception
  is `{"error": true}` (the class is not compared).
- `date`: `raw` (int) and `value`: `_mdb_date(raw)` as isoformat or null.
- `numeric`: `data` (hex, 17 bytes), `scale`, `value`: `_numeric_to_string`.
- `type`: `type`, `data` (hex), `length` (or null), `v3`, `value`: `_parse_type` as a cell or error.
- `refs`: `data` (hex), `value`: `_parse_vba_references` as lists of five strings.
- `imex`: `data` (hex), `value`: `_parse_import_export_spec`.
- `profile`: `paths`, `value`: `AccessDatabase._profile_paths(paths)`.

usage: oracle/.venv/Scripts/python.exe -I conformance/tools/office_vectors_mdb.py
"""
from __future__ import annotations

import json
import random
import struct
import sys

from datetime import datetime
from pathlib import Path
from uuid import UUID

from refinery.lib import access as A

ROOT = Path(__file__).parent.parent
CORPUS = ROOT.parent / 'temp' / 'office' / 'one' / 'corpus' / 'mdb'
OUT = ROOT / 'core' / 'office_mdb.jsonl'


def cell(v):
    if v is None:
        return None
    if isinstance(v, bool):
        return {'b': v}
    if isinstance(v, int):
        return {'i': str(v)}
    if isinstance(v, float):
        return {'f': repr(v)}
    if isinstance(v, str):
        return {'s': v}
    if isinstance(v, (bytes, bytearray, memoryview)):
        return {'x': bytes(v).hex()}
    if isinstance(v, datetime):
        return {'d': v.isoformat()}
    if isinstance(v, UUID):
        return {'u': str(v)}
    raise TypeError(type(v))


def table(t: dict):
    return [[k, [cell(x) for x in v]] for k, v in t.items()]


def guarded(fn):
    try:
        return fn()
    except Exception:
        return {'error': True}


def analyze(data: bytes):
    result = {'is_access': A.is_access_database(data)}
    try:
        db = A.AccessDatabase(data)
    except Exception:
        result['db'] = {'error': True}
        return result
    out = {}
    out['version'] = int(db._version)
    out['tables'] = [[name, cell(tid)] for name, tid in db.tables]
    out['objects'] = table(db._objects)
    out['parsed'] = [[name, guarded(lambda: table(db.parse_table_id(tid)))] for name, tid in db.tables]
    names = ['MSysObjects', 'MSysAccessStorage', 'MSysAccessObjects', 'Nope']
    names += [n for n, _ in db.tables]
    out['by_name'] = [[n, guarded(lambda: table(db.parse_table(n)))] for n in names]
    out['table_id'] = [[n, cell(db.table_id(n))] for n in names]
    meta = db.metadata()
    out['metadata'] = {
        k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in meta.items()
    }

    def tree():
        vba = db.open_vba()
        if vba is None:
            return None
        return [['/'.join(p), bytes(vba.openentry(e).read()).hex()] for p, e in vba.walk()]
    out['vba'] = guarded(tree)
    out['refs'] = [list(r) for r in db.vba_references()]
    out['imex'] = db.import_export_paths()
    result['db'] = out
    return result


def main():
    rows = []
    for path in sorted(CORPUS.iterdir()):
        data = path.read_bytes()
        rows.append({'kind': 'db', 'name': path.name, 'input': data.hex(), 'analysis': analyze(data)})

    rng = random.Random(0xACCE55)
    raws = [0, 1, 0x7FF0000000000000, 0xFFF0000000000000, 0x7FF8000000000000, 0x8000000000000000]
    specials = [0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 2958465.0, 2958465.999999, 2958465.9999999999, 2958466.0,
                -693593.0, -693594.0, -693593.5, -693592.999999, 1e-12, -1e-12, 1e10, 999999999.0,
                1000000000.0, -999999999.0, 36525.5, 0.25 / 86400e6, 0.5 / 86400e6, 1.5 / 86400e6,
                2.5 / 86400e6, -0.5 / 86400e6, 1 / 3, 2 / 3, 45000.000000005787, 44000.99999999999]
    for x in specials:
        raws.append(struct.unpack('<Q', struct.pack('<d', x))[0])
    for _ in range(600):
        x = rng.uniform(-700000, 3000000)
        if rng.random() < 0.3:
            x = float(int(x)) + rng.choice((0.5, 0.25, 0.125, 1e-9, 0.999999999)) * rng.choice((1, -1))
        raws.append(struct.unpack('<Q', struct.pack('<d', x))[0])
    for _ in range(100):
        raws.append(rng.getrandbits(64))
    for raw in raws:
        v = A._mdb_date(raw)
        rows.append({'kind': 'date', 'raw': raw, 'value': None if v is None else v.isoformat()})

    for _ in range(80):
        d = bytes([rng.choice((0, 1, 7))]) + rng.randbytes(16)
        if rng.random() < 0.5:
            d = d[:1] + bytes(rng.randrange(16)) + d[1 + rng.randrange(16):]
            d = (d + bytes(17))[:17]
        scale = rng.choice((0, 1, 2, 6, 10, 28, 40))
        rows.append({'kind': 'numeric', 'data': d.hex(), 'scale': scale, 'value': A._numeric_to_string(d, scale)})

    samples = [b'', b'\x01', b'\x01\x02', b'abc\x00d', b'\xff\xfeabc', b'\xfe\xffab\xc3\xa4', b'\xff\xfe\xe4\xf6',
               'Grüße'.encode('utf-16-le'), b'\x00\xd8\x41\x00', b'\x00\xdcA\x00B', b'\x3d\xd8\x00\xde',
               b'\x12\x34\x56\x78\x9a\xbc\xde\xf0\x11\x22\x33\x44\x55\x66\x77\x88\x99',
               struct.pack('<d', 36525.75), struct.pack('<d', float('nan')), b'\xc3\x28abc', 'ab'.encode()]
    for _ in range(30):
        samples.append(rng.randbytes(rng.randrange(0, 24)))
    for t in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 16, 18, 19):
        for d in samples:
            for length in (None, 0, 3, 100):
                for v3 in (True, False):
                    if length is not None and t not in (9, 12, 13, 19):
                        continue
                    try:
                        value = cell(A._parse_type(t, memoryview(d), length, v3))
                    except Exception:
                        value = {'error': True}
                    rows.append({'kind': 'type', 'type': t, 'data': d.hex(), 'length': length, 'v3': v3, 'value': value})

    def libid(text, extra=b''):
        enc = text.encode('utf-16-le')
        return struct.pack('<H', len(enc)) + enc + extra
    streams = [
        b'', b'\xcc\x61', b'\xcc\x61\x00\x00\x00\x00\x00', b'\xcd\x61' + libid('*\\G{0}#1#2#3#4'),
        b'\xcc\x61\x00\x00\x00' + libid('*\\G{00020430-0000-0000-C000-000000000046}#2.0#0#C:\\Windows\\stdole2.tlb#OLE'),
        b'\xcc\x61\x00\x00\x00' + libid('*\\G{X}#1#2#C:\\Users\\a\\b.dll') + libid('*\\H{Y}#1#2#3#4') + libid('*\\G{Z}#1#2#3#4#5#6'),
        b'\xcc\x61\x00\x00\x00' + libid('*\\G{X}#1#2') + libid('*\\G(X)#1#2#3'),
        b'\xcc\x61\x00\x00\x00' + struct.pack('<H', 7) + '*\\G{A}#1#2#3'.encode('utf-16-le'),
        b'\xcc\x61\x00\x00\x00' + struct.pack('<H', 500) + '*\\G{A}#1#2#3'.encode('utf-16-le'),
        b'\xcc\x61\x00\x00\x00' + struct.pack('<H', 12) + '*\\G\x00{A}#1#2#3'.encode('utf-16-le'),
        b'\xcc\x61\x00\x00\x00' + libid('*\\G{A}#1#2#\ud800x#4'.encode('utf-16-le', 'surrogatepass').decode('utf-16-le', 'surrogatepass')
                                        if False else '*\\G{A}#1#2#\ufffd#4'),
        b'*\x00\\\x00' + b'\xcc\x61',
        b'\xcc\x61' + b'*\x00\\\x00G\x00{\x00',
    ]
    raw_bad = b'\xcc\x61\x00\x00\x00' + struct.pack('<H', 14) + b'*\x00\\\x00G\x00{\x00\x00\xd8#\x00#\x00'
    streams.append(raw_bad)
    for s in streams:
        rows.append({'kind': 'refs', 'data': s.hex(), 'value': [list(r) for r in A._parse_vba_references(s)]})

    def spec(path=None, root='ImportExportSpecification', ns=True, tail=b'', attr='Path', declare=True):
        head = '<?xml version="1.0" encoding="utf-8"?>' if declare else ''
        xmlns = ' xmlns="urn:www.microsoft.com/office/access/imexspec"' if ns else ''
        p = f' {attr}="{path}"' if path is not None else ''
        return (f'{head}<{root}{p}{xmlns}><Inner/></{root}>' + ('</ImportExportSpecification>' if root != 'ImportExportSpecification' else '')).encode('utf-16-le') + tail
    blobs = [b'', spec('C:\\Users\\x\\data.csv'), spec('D:\\a.txt', ns=False), spec(''), spec(None),
             spec('C:\\x', tail=b'\x00\x00garbage'), spec('C:\\x', root='Other'), spec('C:\\x', attr='path'),
             spec('&lt;&amp;'), spec('C:\\x', declare=False), b'\x00' + spec('C:\\x'),
             '<ImportExportSpecification Path="a"></ImportExportSpecification>'.encode('utf-8'),
             '<ImportExportSpecification Path="a"><broken></ImportExportSpecification>'.encode('utf-16-le'),
             '<ImportExportSpecification Path="\ud800"></ImportExportSpecification>'.encode('utf-16-le', 'surrogatepass')]
    for b in blobs:
        rows.append({'kind': 'imex', 'data': b.hex(), 'value': A._parse_import_export_spec(b)})

    path_sets = [
        ['C:\\Users\\bob\\x.dll', 'c:/users/alice/y', 'C:\\Users\\', 'C:\\Users\\\\x', 'C:\\Windows\\x',
         'CC:\\Users\\x', 'C:\\Users\\bob\\x.dll', '1:\\Users\\x', 'C:\\USERS\\carl', ' C:\\Users\\x'],
        ['\u212a:\\Users\\k', '\u0130:\\Users\\i', '\u0131:/users/i', '\u017f:\\Users\\s', 'C:\\U\u017fers\\x',
         'C:\\User\u017f\\x', 'C:\\Users\\\u00e9', 'C:\\Ueers\\x', 'Z:/Users/z/z', 'C:\\Users\\a\nb'],
        [],
    ]
    for ps in path_sets:
        rows.append({'kind': 'profile', 'paths': ps, 'value': A.AccessDatabase._profile_paths(ps)})

    with open(OUT, 'w', encoding='utf8', newline='\n') as f:
        for row in rows:
            f.write(json.dumps(row, sort_keys=True, ensure_ascii=True))
            f.write('\n')
    print(F'{len(rows)} vectors written to {OUT}', file=sys.stderr)


if __name__ == '__main__':
    main()
