"""
Generator for the differential tests of the decompiler port (`src/decompile`, `tests/decompile.rs`).

    decompile_vectors.py [--py38 <python38.dll>] [--py27 <python.exe of Python 2.7>]

Compiles the snippets of decompile_snippets.py with real compilers of old Python versions that are
installed on this machine, wraps each code object in a pyc file, adds mutations of the bytecode,
and writes what `refinery.lib.py.decompile_buffer` returns for each pyc file (or the exception it
raises) to conformance/core/decompile_<set>.jsonl.

- CPython 3.8: python38.dll of an installed application, through decompile_compile38.py.
- CPython 2.7: python.exe of an installed application (GIMP 2 ships one).

Run with the oracle interpreter: oracle/.venv/Scripts/python.exe -I conformance/tools/decompile_vectors.py
"""
from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import io
import json
import os
import random
import subprocess
import sys

from pathlib import Path

HERE = Path(__file__).absolute().parent
ROOT = HERE.parent.parent
OUT = ROOT / 'conformance' / 'core'

sys.path.insert(0, str(HERE))

from decompile_snippets import COMMON, PY2, PY3  # noqa: E402

DEFAULT_PY38 = R'C:\Program Files\Hardcoded Software\dupeGuru\python38.dll'
DEFAULT_PY27 = R'C:\Program Files\GIMP 2\bin\python.exe'

COMPILE27 = R'''
import sys, json, marshal
out = []
for name, src in json.load(sys.stdin):
    try:
        co = compile(src.encode('utf8'), str(name), 'exec')
    except SyntaxError:
        out.append(None)
        continue
    out.append(marshal.dumps(co).encode('hex'))
sys.stdout.write(json.dumps(out))
'''

BAD = [b'born', b'ryland']
MAX_FILE = 9_000_000
# seconds; the decompilers take very long on some mutated inputs, which are left out
TIMEOUT = 30


def compile38(dll: str, sources):
    p = subprocess.run(
        [sys.executable, '-I', str(HERE / 'decompile_compile38.py'), dll],
        input=json.dumps(sources).encode(), capture_output=True, check=True)
    return json.loads(p.stdout)


def compile27(exe: str, sources):
    p = subprocess.run([exe, '-E', '-S', '-c', COMPILE27], input=json.dumps(sources).encode(),
        capture_output=True, check=True)
    return json.loads(p.stdout)


def pyc38(marshalled: bytes) -> bytes:
    return b'U\r\r\n' + b'\0' * 4 + (0x5F000000).to_bytes(4, 'little') + len(marshalled).to_bytes(4, 'little') + marshalled


def pyc27(marshalled: bytes) -> bytes:
    return b'\x03\xf3\r\n' + (0x5F000000).to_bytes(4, 'little') + marshalled


def code_span(marshalled: bytes, version):
    """The offset and length of co_code of the top level code object in a marshal stream."""
    header = 25 if version >= (3, 0) else 17
    assert marshalled[0] & 0x7F == ord('c')
    assert marshalled[header] & 0x7F == ord('s')
    size = int.from_bytes(marshalled[header + 1:header + 5], 'little')
    return header + 5, size


def mutations(marshalled: bytes, version, rng: random.Random, count: int):
    from xdis.op_imports import op_imports
    opc = op_imports['.'.join(map(str, version))]
    valid = [k for k, name in enumerate(opc.opname) if not name.startswith('<')]
    start, size = code_span(marshalled, version)
    if size == 0:
        return
    wordcode = version >= (3, 6)
    for k in range(count):
        data = bytearray(marshalled)
        kind = rng.randrange(4)
        if wordcode:
            n = size // 2
            i = rng.randrange(n)
            if kind == 0:
                data[start + 2 * i] = rng.choice(valid)
            elif kind == 1:
                data[start + 2 * i + 1] = rng.randrange(8)
            elif kind == 2 and n > 1:
                j = rng.randrange(n)
                a, b = data[start + 2 * i:start + 2 * i + 2], data[start + 2 * j:start + 2 * j + 2]
                data[start + 2 * i:start + 2 * i + 2], data[start + 2 * j:start + 2 * j + 2] = b, a
            else:
                data[start + 2 * i:start + 2 * i + 2] = bytes([opc.opmap.get('NOP', 9), 0])
        else:
            i = rng.randrange(size)
            if kind in (0, 2):
                data[start + i] = rng.choice(valid)
            else:
                data[start + i] = rng.randrange(8)
        yield F'm{k}', bytes(data)


def compute(job):
    import refinery.lib.py as rpy
    data = bytes.fromhex(job['input'])
    sink = io.StringIO()
    result = dict(job)
    try:
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            output = rpy.decompile_buffer(data)
    except Exception as e:
        result['error'] = type(e).__name__
        result['message'] = str(e)
    else:
        if isinstance(output, str):
            output = output.encode('utf8')
        try:
            result['output'] = bytes(output).decode('utf8')
        except UnicodeDecodeError:
            result['output_hex'] = bytes(output).hex()
    return result


def clean(data: bytes) -> bool:
    low = data.lower()
    return not any(b in low for b in BAD)


def write(name: str, results):
    results = sorted(results, key=lambda r: r['id'])
    lines = [json.dumps(r, ensure_ascii=False, sort_keys=True) for r in results]
    chunks, current, size = [], [], 0
    for line in lines:
        if current and size + len(line) > MAX_FILE:
            chunks.append(current)
            current, size = [], 0
        current.append(line)
        size += len(line) + 1
    chunks.append(current)
    for k, chunk in enumerate(chunks):
        path = OUT / (F'decompile_{name}.jsonl' if k == 0 else F'decompile_{name}_{k}.jsonl')
        with open(path, 'w', encoding='utf8', newline='\n') as f:
            f.write('\n'.join(chunk) + '\n')
        print(F'{path.name}: {len(chunk)} vectors')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--py38', default=DEFAULT_PY38)
    parser.add_argument('--py27', default=DEFAULT_PY27)
    parser.add_argument('--mutations', type=int, default=3)
    parser.add_argument('--fill', nargs='*', default=None, help=(
        'only add the outputs of decompile_buffer to these existing sets of {"id", "input"} lines, '
        'which other generators write (decompile_py37ify.py, decompile_scanner_mutate.py, '
        'decompile_semantics_snippets.py)'))
    args = parser.parse_args()
    rng = random.Random(0xDEC0)
    sets: dict[str, list] = {}
    if args.fill is not None:
        for name in args.fill:
            sets[name] = [{'id': v['id'], 'input': v['input']} for v in map(json.loads, open(
                OUT / F'decompile_{name}.jsonl', encoding='utf8'))]
        run_sets(sets)
        return

    compilers = []
    if os.path.exists(args.py38):
        compilers.append(('py38', (3, 8), COMMON + PY3, lambda s: compile38(args.py38, s), pyc38))
    else:
        print('skipping 3.8, no compiler at', args.py38)
    if os.path.exists(args.py27):
        compilers.append(('py27', (2, 7), COMMON + PY2, lambda s: compile27(args.py27, s), pyc27))
    else:
        print('skipping 2.7, no compiler at', args.py27)

    for tag, version, snippets, compiler, wrap in compilers:
        sources = [(F'{name}.py', source) for name, source in snippets]
        compiled = compiler(sources)
        plain, mutated = [], []
        for (name, _), marshalled in zip(snippets, compiled):
            if marshalled is None:
                print(F'{tag}: {name} does not compile')
                continue
            marshalled = bytes.fromhex(marshalled)
            data = wrap(marshalled)
            if not clean(data):
                continue
            plain.append({'id': F'{tag}/{name}', 'input': data.hex()})
            for mname, m in mutations(marshalled, version, rng, args.mutations):
                mutated.append({'id': F'{tag}/{name}:{mname}', 'input': wrap(m).hex()})
        sets[tag] = plain
        sets[tag + '_mut'] = mutated

    run_sets(sets)


def run_sets(sets):
    timeouts = []

    def run(job):
        try:
            p = subprocess.run([sys.executable, '-I', __file__, '--job'], input=json.dumps(job).encode(),
                capture_output=True, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            timeouts.append(job['id'])
            return None
        return json.loads(p.stdout)

    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        for name, jobs in sets.items():
            write(name, [r for r in pool.map(run, jobs) if r is not None])
    for t in sorted(timeouts):
        print('timeout (left out):', t)


if __name__ == '__main__':
    if sys.argv[1:] == ['--job']:
        sys.stdout.write(json.dumps(compute(json.load(sys.stdin))))
    else:
        main()
