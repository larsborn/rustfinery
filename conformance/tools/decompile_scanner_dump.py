"""
Dumps what the scanners of decompyle3 make of the code objects of a vector set when they run
with another version than the one of the pyc file: the scanners of Python 3.7, PyPy 3.7 and
PyPy 3.8 on the (CPython 3.8) code objects of decompile_vectors.py. decompyle3 only picks these
scanners for pyc files of those versions, which the vector sets do not have; the scanners do not
look at the version of the code object, so this covers their code paths (the SETUP_LOOP, CONTINUE
and POP_EXCEPT cases of 3.7, the opcode tables of PyPy) with real bytecode.

    decompile_scanner_dump.py <vector set> <output name> [all]

With `all`, the scanner of CPython 3.8 runs as well (for vector sets that have no stage dump).

for instance `decompile_scanner_dump.py py38 d3_scan_38` reads conformance/core/decompile_py38.jsonl
and writes conformance/core/decompile_stage_d3_scan_38.jsonl (named like the stage dumps, so that
`decompile::stage::load` reads them). Each line:

    {"id": ..., "input": <pyc hex>, "version": [3, 7], "is_pypy": bool,
     "ingest": [<entry as in decompile_stage_dump.py>...]} or {..., "hang": true}

with the entries of all code objects in depth-first order of co_consts, one scanner per file (as
decompyle3 uses one per file). For the 3.8 scanners there are two entries per code object, the
result of Scanner37.ingest and that of Scanner38.ingest, as in the stage dumps. "hang" marks a
file on which a scanner did not finish within the time limit (decompyle3 loops forever).

Run with the oracle interpreter.
"""
from __future__ import annotations

import importlib.util
import json
import multiprocessing
import queue
import sys

from pathlib import Path

HERE = Path(__file__).absolute().parent
ROOT = HERE.parent.parent
CORE = ROOT / 'conformance' / 'core'

VARIANTS = [((3, 7), False), ((3, 7), True), ((3, 8), True)]
TIMEOUT = 20


def load_stage_dump():
    spec = importlib.util.spec_from_file_location('decompile_stage_dump', HERE / 'decompile_stage_dump.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def worker(items, out):
    sys.setrecursionlimit(5000)
    dump = load_stage_dump()
    from decompyle3.scanner import get_scanner
    from decompyle3.scanners.scanner37 import Scanner37
    from decompyle3.scanners.scanner38 import Scanner38
    from refinery.lib.py import extract_code_from_buffer

    record = []

    def wrap_ingest(cls):
        original = cls.ingest

        def ingest(self, co, *a, **k):
            entry = {'code': dump.PATHS.get(id(co))}
            try:
                tokens, customize = original(self, co, *a, **k)
            except Exception as e:
                entry['error'] = type(e).__name__
                entry['message'] = str(e)
                record.append(entry)
                raise
            entry['tokens'] = [dump.enc_token(t) for t in tokens]
            entry['customize'] = {k: v for k, v in customize.items()}
            entry['insts'] = [dump.enc_inst(i) for i in self.insts]
            entry['offset2inst_index'] = [[k, v] for k, v in self.offset2inst_index.items()]
            record.append(entry)
            return tokens, customize
        cls.ingest = ingest

    wrap_ingest(Scanner37)
    wrap_ingest(Scanner38)

    for index, (v, version, is_pypy) in items:
        data = bytes.fromhex(v['input'])
        try:
            codes = list(extract_code_from_buffer(data))
        except Exception:
            out.put((index, None))
            continue
        top = codes[0].container
        dump.PATHS.clear()
        dump.PATHS.update(dump.code_paths(top))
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
                scanner.ingest(co)
            except Exception:
                pass
        line = {'id': v['id'], 'input': v['input'], 'version': list(version), 'is_pypy': is_pypy,
            'ingest': list(record)}
        out.put((index, json.dumps(line, sort_keys=True, default=dump.enc)))


def main():
    src, name = sys.argv[1], sys.argv[2]
    vectors = [json.loads(line) for line in open(CORE / F'decompile_{src}.jsonl', encoding='utf8')]
    variants = VARIANTS + [((3, 8), False)] if sys.argv[3:] == ['all'] else VARIANTS
    items = [(v, version, is_pypy) for version, is_pypy in variants for v in vectors]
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
