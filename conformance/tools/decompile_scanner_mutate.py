"""
Mutates the bytecode of the pyc files of vector sets for the error paths of the scanners of
decompyle3: in each mutant, one to three instructions of every code object get another opcode
(from the opcodes that the scanners treat specially) and/or another argument. co_code keeps its
length, so the marshal stream is patched in place. Deterministic (seeded by the file id).

    decompile_scanner_mutate.py <output set> <vector set>...

for instance `decompile_scanner_mutate.py scanmut py38 py37ify` writes
conformance/core/decompile_scanmut.jsonl with lines {"id": ..., "input": <pyc hex>}. Run with the
oracle interpreter.
"""
from __future__ import annotations

import io
import json
import random
import struct
import sys

from pathlib import Path

ROOT = Path(__file__).absolute().parent.parent.parent
CORE = ROOT / 'conformance' / 'core'

MUTANTS = 6
OPS = [
    113, 110, 114, 115, 111, 112, 93, 120, 121, 122, 89, 87, 88, 83, 144, 132, 103, 104, 156, 116,
    130, 94, 108, 125, 100, 142, 155, 157, 124, 2, 1, 145, 68, 107, 80, 119, 4, 143, 141, 151, 158,
]


def codes_of(pyc: bytes):
    from xdis.load import load_module_from_file_object
    top = load_module_from_file_object(io.BytesIO(pyc), filename='x.pyc')[3]
    out = []

    def walk(co):
        out.append(co)
        for c in co.co_consts:
            if hasattr(c, 'co_code'):
                walk(c)
    walk(top)
    return out


def mutate(pyc: bytes, rng: random.Random):
    data = bytearray(pyc)
    changed = False
    for co in codes_of(pyc):
        code = bytes(co.co_code)
        if len(code) < 4:
            continue
        for flag in (0x80, 0):
            pattern = bytes((ord('s') | flag,)) + struct.pack('<I', len(code)) + code
            k = data.find(pattern)
            if k >= 0:
                break
        else:
            continue
        new = bytearray(code)
        for _ in range(rng.randint(1, 3)):
            i = rng.randrange(0, len(code) // 2) * 2
            choice = rng.random()
            if choice < 0.6:
                new[i] = rng.choice(OPS)
            if choice > 0.3:
                new[i + 1] = rng.choice([0, 1, 2, 4, rng.randrange(0, len(code) + 4) & ~1, rng.randrange(256), 255])
        data[k + 5:k + 5 + len(code)] = new
        changed = changed or new != code
    return bytes(data) if changed else None


def main():
    dst, sources = sys.argv[1], sys.argv[2:]
    out = []
    for src in sources:
        for line in open(CORE / F'decompile_{src}.jsonl', encoding='utf8'):
            v = json.loads(line)
            rng = random.Random(v['id'])
            pyc = bytes.fromhex(v['input'])
            for m in range(MUTANTS):
                try:
                    data = mutate(pyc, rng)
                except Exception:
                    continue
                if data is not None:
                    out.append(json.dumps({'id': F'{dst}/{v["id"]}/{m}', 'input': data.hex()}))
    path = CORE / F'decompile_{dst}.jsonl'
    path.write_text('\n'.join(out) + '\n', encoding='utf8', newline='\n')
    print(F'{path.name}: {len(out)} files')


if __name__ == '__main__':
    main()
