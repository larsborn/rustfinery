"""
Dumps what refinery.lib.ole.rtf (RtfObjParser, RtfInfoParser) and refinery.lib.rtfc compute for
the corpus of the office_rtf area into conformance/core/office_rtf.jsonl.

usage: oracle/.venv/Scripts/python.exe -I conformance/tools/office_vectors_rtf.py
"""
from __future__ import annotations

import datetime
import json
import random
import sys

from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT.parent / 'temp' / 'office' / 'rtf' / 'scripts'))

from rtfcorpus import corpus, info_corpus  # noqa: E402

from refinery.lib import rtfc  # noqa: E402
from refinery.lib.ole.rtf import RtfInfoParser, RtfObjParser  # noqa: E402


def h(b):
    return None if b is None else bytes(b).hex()


def obj_record(o):
    return {
        'start': o.start,
        'end': o.end,
        'hexdata': h(o.hexdata),
        'rawdata': h(o.rawdata),
        'is_ole': o.is_ole,
        'oledata': h(o.oledata),
        'oledata_size': o.oledata_size,
        'format_id': o.format_id.name if o.format_id else None,
        'class_name': h(o.class_name),
        'is_package': o.is_package,
        'olepkgdata': h(o.olepkgdata),
        'filename': o.filename,
        'src_path': o.src_path,
        'temp_path': o.temp_path,
        'clsid': o.clsid,
        'clsid_desc': o.clsid_desc,
    }


def info_value(v):
    if isinstance(v, datetime.datetime):
        return {'date': v.isoformat(' ', 'seconds')}
    if isinstance(v, int):
        return {'int': str(v)}
    return {'text': v}


def main():
    records = []
    for name, data in corpus() + info_corpus():
        rec = {'kind': 'rtf', 'name': name, 'input': data.hex()}
        try:
            rec['objects'] = [obj_record(o) for o in RtfObjParser(data).objects]
        except Exception as E:
            rec['objects_error'] = F'{type(E).__name__}: {E}'
        try:
            rec['info'] = [[k, info_value(v)] for k, v in RtfInfoParser(data).info.items()]
        except Exception as E:
            rec['info_error'] = F'{type(E).__name__}: {E}'
        records.append(rec)

    rng = random.Random(77)
    texts = [b'', b'x', b'{\\rtf1\\ansi Hello}', b'A' * 40, bytes(range(256)), b'ab' * 700]
    for _ in range(40):
        n = rng.choice([1, 3, 9, 33, 128, 600])
        alphabet = rng.choice([b'ab', b'{\\rtf1 par}\r\n', bytes(range(256))])
        texts.append(bytes(rng.choice(alphabet) for _ in range(n)))
    for t in texts:
        for mode in (True, False):
            c = rtfc.compress(t, compressed=mode)
            records.append({'kind': 'compress', 'compressed': mode, 'input': t.hex(), 'output': c.hex()})
            for d in (c, c[:len(c) // 2], c[:16], c[:-1]):
                rec = {'kind': 'decompress', 'input': d.hex()}
                try:
                    rec['output'] = rtfc.decompress(d).hex()
                except Exception as E:
                    rec['error'] = F'{type(E).__name__}: {E}'
                records.append(rec)
        records.append({'kind': 'crc32', 'input': t.hex(), 'output': rtfc._crc32(t)})

    out = ROOT / 'core' / 'office_rtf.jsonl'
    with open(out, 'w', encoding='utf8', newline='\n') as f:
        for r in records:
            f.write(json.dumps(r, sort_keys=True) + '\n')
    print(F'{len(records)} records written to {out}')


if __name__ == '__main__':
    main()
