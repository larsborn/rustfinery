"""
Dumps what the scanners of uncompyle6 make of the code objects of a vector set when they run with
a version that is not the one of the pyc file, for the differential tests of the scanner port
(src/decompile/uncompyle6/scanner/tests.rs). The vector sets only have CPython 2.7 and 3.8 pyc
files; the scanners do not look at the version of the code object, so running, say, the scanner
of Python 2.4 on 2.7 bytecode (both have the same instruction format) covers its code paths with
real bytecode.

    decompile_u6_scan_dump.py <vector set> <output name> <variant>[,<variant>...] [<per file> [<step>]]

A variant is a version like `2.4` or `pypy3.5`. With <per file>, each pyc file is only scanned by
that many variants (chosen round-robin), and with <step> only every <step>-th file of the vector
set is used, which keeps the output small. For instance

    decompile_u6_scan_dump.py py27 u6scan_27 1.0,1.1,1.3,1.4,1.5,1.6,2.1,2.2,2.3,2.4,2.5,2.6 3

reads conformance/core/decompile_py27.jsonl and writes conformance/core/decompile_stage_u6scan_27*.jsonl
(named like the stage dumps, so that `decompile::stage::load` reads them). Each line:

    {"id": ..., "input": <pyc hex>, "version": [2, 4], "is_pypy": bool,
     "ingest": [<entry as in decompile_stage_dump_u6.py, with "classname">...]} or {..., "hang": true}

with one `scanner.ingest(co, classname)` per code object in depth-first order of co_consts, one
scanner per file. An entry without "insts" and "offset2inst_index" has the same ones as the entry
before it (the stages after the first of a call do not change them). Every class that defines `ingest` is wrapped, so a call of a scanner whose
class post-processes the tokens of its base class (Scanner15, Scanner36, Scanner37, Scanner38)
has one entry per class, innermost first. `classname` is the name of a class that a mangled name
of the code object (`_C__x`) refers to, or None. "hang" marks a file on which the scanner did not
finish within the time limit.

Run with the oracle interpreter.
"""
from __future__ import annotations

import importlib
import importlib.util
import json
import multiprocessing
import pkgutil
import queue
import re
import sys

from pathlib import Path

HERE = Path(__file__).absolute().parent
ROOT = HERE.parent.parent
CORE = ROOT / 'conformance' / 'core'
TIMEOUT = 20


def load_module(name):
    spec = importlib.util.spec_from_file_location(name, HERE / F'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def parse_variant(v: str):
    is_pypy = v.startswith('pypy')
    if is_pypy:
        v = v[4:]
    major, minor = v.split('.')
    return (int(major), int(minor)), is_pypy


def classname_of(co):
    for attr in ('co_names', 'co_varnames', 'co_cellvars', 'co_freevars'):
        for name in getattr(co, attr, ()) or ():
            if isinstance(name, str) and type(name) is str:
                m = re.match(r'_([^_].*?)__', name)
                if m:
                    return m.group(1)
    return None


def worker(items, out):
    sys.setrecursionlimit(5000)
    u6 = load_module('decompile_stage_dump_u6')
    base = u6.base
    import uncompyle6.scanners
    from uncompyle6.scanner import get_scanner
    from refinery.lib.py import extract_code_from_buffer

    record = []

    for info in pkgutil.iter_modules(uncompyle6.scanners.__path__):
        try:
            module = importlib.import_module(F'uncompyle6.scanners.{info.name}')
        except Exception:
            continue
        for obj in list(vars(module).values()):
            if isinstance(obj, type) and 'ingest' in vars(obj) and not getattr(obj.ingest, '_wrapped', False):
                original = obj.ingest

                def ingest(self, co, classname=None, *a, __original=original, **k):
                    entry = {'code': base.PATHS.get(id(co)), 'classname': classname}
                    try:
                        tokens, customize = __original(self, co, classname, *a, **k)
                    except Exception as e:
                        entry['error'] = type(e).__name__
                        entry['message'] = str(e)
                        record.append(entry)
                        raise
                    entry['tokens'] = [u6.enc_token(t) for t in tokens]
                    entry['customize'] = dict(customize)
                    entry['insts'] = [u6.enc_inst(i) for i in self.insts]
                    entry['offset2inst_index'] = [[k, v] for k, v in self.offset2inst_index.items()]
                    record.append(entry)
                    return tokens, customize
                ingest._wrapped = True
                obj.ingest = ingest

    for index, (v, version, is_pypy) in items:
        data = bytes.fromhex(v['input'])
        try:
            codes = list(extract_code_from_buffer(data))
        except Exception:
            out.put((index, None))
            continue
        top = codes[0].container
        base.PATHS.clear()
        base.PATHS.update(base.code_paths(top))
        record.clear()
        order = []

        def walk(co):
            order.append(co)
            for c in getattr(co, 'co_consts', ()) or ():
                if hasattr(c, 'co_code'):
                    walk(c)
        if hasattr(top, 'co_code'):
            walk(top)
        scanner = get_scanner(version, is_pypy=is_pypy)
        for co in order:
            try:
                scanner.ingest(co, classname_of(co))
            except Exception:
                pass
        # the stages after the first of a call leave the instructions as they are: keep them once
        for prev, entry in zip(record, record[1:]):
            if entry.get('insts') is not None and entry.get('code') == prev.get('code') and entry.get(
                    'insts') == prev.get('insts') and entry.get('offset2inst_index') == prev.get('offset2inst_index'):
                entry['insts_as_before'] = True
        for entry in record:
            if entry.pop('insts_as_before', False):
                del entry['insts'], entry['offset2inst_index']
        line = {'id': v['id'], 'input': v['input'], 'version': list(version), 'is_pypy': is_pypy,
            'ingest': list(record)}
        out.put((index, json.dumps(line, sort_keys=True, default=base.enc)))


def main():
    src, name, variants = sys.argv[1], sys.argv[2], [parse_variant(v) for v in sys.argv[3].split(',')]
    per_file = int(sys.argv[4]) if len(sys.argv) > 4 else len(variants)
    step = int(sys.argv[5]) if len(sys.argv) > 5 else 1
    vectors = [json.loads(line) for line in open(CORE / F'decompile_{src}.jsonl', encoding='utf8')][::step]
    items = []
    for k, v in enumerate(vectors):
        for j in range(per_file):
            version, is_pypy = variants[(k * per_file + j) % len(variants)]
            items.append((v, version, is_pypy))
    results: dict[int, str | None] = {}
    start = 0
    while start < len(items):
        out = multiprocessing.Queue()
        proc = multiprocessing.Process(target=worker, args=(list(enumerate(items))[start:], out))
        proc.start()
        expected = start
        while expected < len(items):
            try:
                index, line = out.get(timeout=TIMEOUT)
            except queue.Empty:
                proc.terminate()
                proc.join()
                v, version, is_pypy = items[expected]
                results[expected] = json.dumps({'id': v['id'], 'input': v['input'], 'version': list(version),
                    'is_pypy': is_pypy, 'hang': True}, sort_keys=True)
                print(F'hang: {v["id"]} {version} {is_pypy}', file=sys.stderr)
                expected += 1
                break
            results[index] = line
            expected = index + 1
        else:
            proc.join()
        start = expected
    out_lines = [results[k] for k in sorted(results) if results[k] is not None]
    chunks, current, size = [], [], 0
    for line in out_lines:
        if current and size + len(line) > 9_000_000:
            chunks.append(current)
            current, size = [], 0
        current.append(line)
        size += len(line) + 1
    chunks.append(current)
    for k, chunk in enumerate(chunks):
        path = CORE / (F'decompile_stage_{name}.jsonl' if k == 0 else F'decompile_stage_{name}_{k}.jsonl')
        path.write_text('\n'.join(chunk) + '\n', encoding='utf8', newline='\n')
        print(F'{path.name}: {len(chunk)} files, {path.stat().st_size} bytes')


if __name__ == '__main__':
    main()
