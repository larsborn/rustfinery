"""
Dumps what `refinery.lib.ole.vba` and `refinery.lib.ole.forms` compute into
`conformance/core/office_vba.jsonl`, for `tests/office/vba.rs`.

Run with the oracle: oracle/.venv/Scripts/python.exe -I conformance/tools/office_vectors_vba.py

Each line is one JSON object with a `kind`:

- `decompress`: `input` (hex) -> `output` (hex) or `error` (true) of `decompress_stream`.
- `codepage`: `cp` -> `codec` of `_codepage_to_codec`.
- `file`: `name`, `input` (hex), and `result`, the structure that `analyze` builds:
  `container` (is_vba_container), `error` (true when `vba_compound_files` raises), `reports`
  (the locations passed to the reporter, in order), and `files`: for every compound file its
  `part`, its `projects` (storage, name, codec, syskind, is_64bit, module_count, modules with
  name, path, location, record fields and `source` or `source_error`, and `modules_error`), its
  `forms` (storage, `variables` or `form_error` = "parsing" / "other") and `strings` of every
  form (`vba_form_strings`, or null if it fails).
  Byte strings are hex, `str` values are JSON strings, `None` is null.

The corpus is built by temp/office/vba/make_corpus.py; the decompressor inputs here.
"""
from __future__ import annotations

import json
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, 'temp', 'office', 'vba'))

import ovba  # noqa: E402
from make_corpus import corpus  # noqa: E402

from refinery.lib.ole.forms import OleFormParsingError, extract_OleFormVariables  # noqa: E402
from refinery.lib.ole.vba import (  # noqa: E402
    _codepage_to_codec,
    decompress_stream,
    is_vba_container,
    vba_compound_files,
    vba_form_storages,
    vba_form_strings,
)

OUT = os.path.join(ROOT, 'conformance', 'core', 'office_vba.jsonl')


def value(v):
    if v is None:
        return None
    if isinstance(v, str):
        return {'s': v}
    if isinstance(v, (bytes, bytearray, memoryview)):
        return {'b': bytes(v).hex()}
    if isinstance(v, int):
        return v
    raise TypeError(type(v))


def analyze(data: bytes) -> dict:
    reports = []

    def report(location, error):
        reports.append(location)

    result = {'container': is_vba_container(data), 'files': [], 'error': False}
    try:
        files = list(vba_compound_files(data, report))
    except Exception:
        result['error'] = True
        files = []
    for cf in files:
        entry = {'part': cf.part, 'projects': [], 'forms': []}
        for project in cf.projects:
            p = {
                'storage': project.storage,
                'name': project.name,
                'codec': project.codec,
                'syskind': project.directory.syskind,
                'is_64bit': project.is_64bit,
                'module_count': project.directory.module_count,
                'modules': [],
                'modules_error': False,
            }
            modules = []
            try:
                for module in project.modules():
                    modules.append(module)
            except Exception:
                p['modules_error'] = True
            for module in modules:
                r = module.record
                m = {
                    'name': module.name,
                    'path': module.path,
                    'location': module.location,
                    'record': [r.name, r.name_unicode, r.stream_name, r.stream_name_unicode, r.text_offset],
                }
                try:
                    m['source'] = module.source()
                except Exception:
                    m['source_error'] = True
                p['modules'].append(m)
            entry['projects'].append(p)
        for form in vba_form_storages(cf.ole):
            f = {'storage': form}
            try:
                variables = extract_OleFormVariables(cf.ole, form)
            except OleFormParsingError:
                f['form_error'] = 'parsing'
            except Exception:
                f['form_error'] = 'other'
            else:
                f['variables'] = [{
                    'name': value(v['name']),
                    'tag': value(v['tag']),
                    'id': v['id'],
                    'tabindex': v['tabindex'],
                    'cci': v['ClsidCacheIndex'],
                    'value': value(v['value']),
                    'caption': value(v['caption']),
                    'tip': value(v['control_tip_text']),
                    'group_name': value(v['group_name']) if 'group_name' in v else 'absent',
                } for v in variables]
            try:
                f['strings'] = [s.hex() for s in vba_form_strings(cf.ole, form)]
            except Exception:
                f['strings'] = None
            entry['forms'].append(f)
        result['files'].append(entry)
    result['reports'] = reports
    return result


def decompress_inputs():
    rng = random.Random(1234)
    texts = [
        b'',
        b'a',
        b'abc',
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        b'Attribute VB_Name = "Module1"\r\n' * 200,
        bytes(range(256)) * 20,
        bytes(rng.randrange(256) for _ in range(5000)),
        b'#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa',
        b'abcdefghijklmnopqrstuv.',
        b'x' * 4096 + b'y' * 4096 + b'z',
    ]
    inputs = []
    for t in texts:
        for mode in ('normal', 'literal', 'raw', 'greedy3'):
            c = ovba.compress(t, mode)
            inputs.append(c)
    base = ovba.compress(texts[4])
    for cut in range(0, min(len(base), 80)):
        inputs.append(base[:cut])
    for k in range(120):
        m = bytearray(base)
        for _ in range(1 + k % 4):
            pos = rng.randrange(1, len(m))
            m[pos] = rng.randrange(256)
        inputs.append(bytes(m))
    # copy tokens that reach before the start, chunks that decompress beyond 4096 bytes
    inputs.append(b'\x01\x05\xb0\x02\x41\xff\xff')
    inputs.append(b'\x01\x05\xb0\x02\x41\x01\x00')
    inputs.append(b'\x01\x0f\xb0\xfe' + b'\xff\xff' * 7)
    big = bytearray(b'\x01\xfc\xbf\x00A')
    for _ in range(511):
        big += b'\xff' + b'\xff\x0f' * 8
    inputs.append(bytes(big[:4099]))
    inputs.append(b'\x00')
    inputs.append(b'\x01\x00\x30' + b'q' * 5000)
    inputs.append(b'\x01\xff\x3f' + b'r' * 4096 + b'\x05\xb0\x00abc')
    for _ in range(60):
        n = rng.randrange(1, 60)
        inputs.append(b'\x01' + bytes(rng.randrange(256) for _ in range(n)))
    return inputs


def main():
    lines = []
    for data in decompress_inputs():
        try:
            out = bytes(decompress_stream(data))
        except Exception:
            lines.append({'kind': 'decompress', 'input': data.hex(), 'error': True})
        else:
            lines.append({'kind': 'decompress', 'input': data.hex(), 'output': out.hex()})
    for cp in list(range(0, 1300, 1)) + [10000, 10006, 10007, 10029, 10079, 10081, 20127, 20866, 20932, 21866,
                                         28591, 28592, 28593, 28594, 28595, 28596, 28597, 28598, 28599, 28603,
                                         28605, 50220, 50225, 51932, 51949, 65000, 65001, 65535, 1361, 936]:
        lines.append({'kind': 'codepage', 'cp': cp, 'codec': _codepage_to_codec(cp)})
    for name, data in corpus():
        lines.append({'kind': 'file', 'name': name, 'input': data.hex(), 'result': analyze(data)})
    with open(OUT, 'w', encoding='utf8', newline='\n') as f:
        for line in lines:
            f.write(json.dumps(line, sort_keys=True) + '\n')
    print(F'{len(lines)} vectors written to {OUT}')


if __name__ == '__main__':
    main()
