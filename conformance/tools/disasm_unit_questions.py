"""
Writes questions for the units `opc` and `asm` (see ask.py) to standard output:

    oracle/.venv/Scripts/python.exe -I conformance/tools/disasm_unit_questions.py > temp/q.jsonl
    oracle/.venv/Scripts/python.exe -I conformance/tools/ask.py temp/q.jsonl

Inputs are random bytes, short hand-assembled snippets, and small pieces of the code sections of
benign system binaries (files that contain the user or machine name are skipped).
"""
from __future__ import annotations

import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from disasm_vectors import pe_text, private_markers  # noqa: E402

MODES = ['x16', 'x32', 'x64', 'ppc32', 'ppc64', 'mips32', 'mips64']

SNIPPETS = {
    'x64': [
        '4831c948f7e1043b48bb0a2f62696e2f2f736852530a545f5257545e0f05',
        '554889e54883ec20c745fc00000000837dfc0a7d0a8345fc01ebf0c9c3',
        'f3a4f0ff00c5f877f3c3e800000000ff2500000000e9fbffffff',
        '48b8efcdab8967452301ffd0c3',
        '6690488d0500000000488b04254000000083e0f04881ec80000000c3',
    ],
    'x32': [
        '5589e583ec10c745fc000000008b45fc83c0018945fcc9c3',
        '31c050682f2f7368682f62696e89e3505389e1b00bcd80',
        'f3abf2ae66a5e8fbffffffeb00740075fecc',
        'b8785634126a0568ff0000006681c3ff7f24f00c0f340f35',
    ],
    'x16': [
        'b80000cd10b44ccd21eafeca0000',
        'e9fdff6a05c3c20400cbca0800fa fb f4'.replace(' ', ''),
        '8b4600890e3412a1cdab26c4370f01e0',
    ],
    'mips32': [
        '2402000a0000000c03e00008000000002508ffff27bdffe8afbf0014',
        '0800000400000000aaaaaaaa3c011234',
        '0a0002242000c0affeff0010',
    ],
    'mips64': [
        '2402000a0000000c03e00008000000006508fffff8a40008dfbf0000',
        '64420001fc410000',
    ],
    'ppc32': [
        '7c0802a69421fff0386000004e8000207c631a14',
        '480000054bfffffc3c60123460634567',
    ],
    'ppc64': [
        '7c0802a6f8010010f821ff914e8000207c631a14',
        'e8610020fbe1fff8',
    ],
}


def q(unit, argv, data: bytes):
    print(json.dumps({'unit': unit, 'argv': argv, 'input': 'h:' + data.hex()}))


def pe_snippets(rng: random.Random, bits: int, count: int) -> list[bytes]:
    base = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'SysWOW64' if bits == 32 else 'System32')
    machine = 0x14c if bits == 32 else 0x8664
    markers = private_markers()
    out = []
    names = sorted(n for n in os.listdir(base) if n.lower().endswith('.dll'))
    rng.shuffle(names)
    for n in names:
        p = os.path.join(base, n)
        try:
            if not 20_000 <= os.path.getsize(p) <= 120_000:
                continue
        except OSError:
            continue
        text = pe_text(p, machine, markers)
        if not text or len(text) < 600:
            continue
        for _ in range(3):
            k = rng.randrange(0, len(text) - 300)
            out.append(text[k:k + rng.choice([32, 80, 200])])
        if len(out) >= count:
            break
    return out


def main():
    rng = random.Random(0xD15A)
    inputs = {m: [bytes.fromhex(s) for s in SNIPPETS.get(m, [])] for m in MODES}
    for m in MODES:
        inputs[m] += [b'', rng.randbytes(1), rng.randbytes(3)]
        inputs[m] += [rng.randbytes(n) for n in (8, 16, 40, 100, 300)]
    inputs['x32'] += pe_snippets(rng, 32, 12)
    inputs['x64'] += pe_snippets(rng, 64, 12)

    # opc: every mode, default options
    for m in MODES:
        for data in inputs[m]:
            q('opc', [m], data)
            q('asm', [m], data)
    q('opc', [], inputs['x32'][0])
    q('asm', [], inputs['x32'][0])
    q('opc', ['X64'], inputs['x64'][0])
    q('asm', ['MIPS32'], inputs['mips32'][0])
    q('opc', ['arm'], inputs['x32'][0])
    q('asm', ['x128'], inputs['x32'][0])

    # count and until
    for m in ('x16', 'x32', 'x64', 'mips32', 'ppc64'):
        d = inputs[m][0]
        for c in ('0', '1', '2', '5', '-1', '0x10', '18446744073709551617'):
            q('opc', [m, '-c', c], d)
            q('asm', [m, '-c', c], d)
        for u in ('ret', 'RET', 'push', '', 'rax', 'eax', '0x', 'ptr', 'zzz', 'syscall', '$', 'r3', 'sp', ','):
            q('opc', [m, '-u', u], d)
            q('asm', [m, '-u', u], d)
        q('opc', [m, '-c', '3', '-u', 'zzz'], d)
        q('asm', [m, '-u', 'push', '-c', '1'], d)

    # variable names
    d64 = inputs['x64'][0]
    d32 = inputs['x32'][1]
    for argv in (['-n', 'mnem'], ['-a', 'where'], ['-o', 'op'], ['-o', ''], ['-n', 'x', '-a', 'x'],
                 ['-n', 'args', '-o', 'arg'], ['-a', 'arg1'], ['-n', 'size'], ['-a', 'index'], ['-o', 'magic'],
                 ['-o', 'crc3'], ['-o', 'md'], ['-n', 'entropy'], ['-a', 'sha256'], ['-o', 'mag'],
                 ['-n', 'my var'], ['-a', '1x'], ['-o', 'a.b']):
        q('opc', ['x64'] + argv, d64)
        q('opc', ['x32'] + argv, d32)
    q('opc', ['x32', '-o', 'crc3'], bytes.fromhex('b8785634126a05'))
    q('opc', ['x32', '-o', 'crc3'], bytes.fromhex('6a05b878563412'))

    # asm switches
    for m in MODES:
        for data in inputs[m][:3] + inputs[m][-2:]:
            for argv in (['-A'], ['-X'], ['-A', '-X'], ['-X', '-c', '2'], ['-A', '-u', 'ret']):
                q('asm', [m] + argv, data)
    for data in inputs['x64'][-12:] + inputs['x32'][-12:]:
        q('asm', ['x64'], data)
        q('asm', ['x32', '-A'], data)
        q('opc', ['x16'], data)


if __name__ == '__main__':
    main()
