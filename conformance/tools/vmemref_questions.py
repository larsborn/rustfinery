"""
Questions for `ask.py` about the unit `vmemref`: the synthetic PE32, PE32+ and ELF files of
`smda_corpus.py` (functions that reference strings and data, pointer chains, jump tables,
calls), with the function addresses that smda finds, addresses next to them, several
addresses, and the options -t, -b, -c and -d; plus error paths, the inputs that reproduce
defects of smda, and small real executables (Go test data, Windows).

usage: vmemref_questions.py [count [all|synthetic|real]] > questions.jsonl
"""
from __future__ import annotations

import json
import random
import sys

from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from smda_corpus import bug_inputs, build_elf, build_pe, corpus, program, real_inputs  # noqa: E402
from smda_vectors import disassemble  # noqa: E402


def q(argv, data: bytes):
    print(json.dumps({'unit': 'vmemref', 'argv': [str(a) for a in argv], 'input': 'h:' + data.hex()}))


def functions(data: bytes):
    try:
        graph = disassemble(data)
        if graph.xcfg is None:
            return []
        return sorted(graph.xcfg)
    except Exception:
        return []


def questions(rng: random.Random, name: str, data: bytes):
    fns = functions(data)
    q([], data)
    if not fns:
        q(['0x401000'], data)
        return
    picks = rng.sample(fns, min(3, len(fns)))
    for f in picks:
        q([hex(f)], data)
    f = rng.choice(fns)
    q([hex(f + rng.randint(1, 20))], data)
    q([hex(max(f - rng.randint(1, 20), 0))], data)
    if len(fns) > 1:
        q([hex(a) for a in rng.sample(fns, 2)], data)
    q([hex(f), hex(f)], data)
    q(['0'], data)
    options = [
        ['-t', '4'], ['-t', '0'], ['-t', '100'], ['-t', '1'], ['-c', '0'], ['-c', '2'], ['-c', '3'], ['-d', '0'],
        ['-d', '1'], ['-d', '5'], ['-c', '2', '-d', '0'], ['-c', '3', '-d', '4'], ['-b', '0x10000000'], ['-b', '0'],
        ['-t', '8', '-c', '2'], ['-d', '-1'], ['-c', '-1'], ['-t', '-3'],
    ]
    for opt in rng.sample(options, 4):
        q(opt, data)
    for opt in rng.sample(options, 2):
        q(opt + [hex(rng.choice(fns))], data)


def odd():
    p = program(2000, 32, 4, {'switch', 'regcall'})
    pe = build_pe(p)
    yield pe[:0x150]
    yield pe[:0x500]
    yield b'MZ' + b'\0' * 100
    yield b'\x7fELF' + b'\0' * 60
    yield build_elf(program(2001, 32, 3, set()), zero_align='section')
    yield build_elf(program(2002, 64, 3, set()), zero_align='segment')
    yield build_elf(program(2003, 64, 5, {'switch'}), sections_table=False)
    yield build_pe(program(2004, 64, 8, {'exports', 'imports', 'switch', 'regcall'}))
    yield build_pe(program(2005, 32, 8, {'exports', 'imports', 'switch', 'regcall'}))
    yield build_pe(program(2006, 64, 30, {'imports', 'switch', 'regcall', 'junk', 'tailcall'}))
    yield build_elf(program(2007, 32, 30, {'switch', 'regcall', 'junk', 'tailcall', 'pushret'}))


def real_questions(rng: random.Random, data: bytes):
    # real files have large sections; every output is limited with -t
    fns = functions(data)
    q(['-t', '16'], data)
    q(['-t', '8', '-c', '2', '-d', '3'], data)
    if fns:
        q(['-t', '32', hex(rng.choice(fns))], data)


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 30
    part = sys.argv[2] if len(sys.argv) > 2 else 'all'
    rng = random.Random(0x5EED)
    if part in ('all', 'synthetic'):
        for name, data in corpus(count, start=100):
            questions(rng, name, data)
        for data in odd():
            questions(rng, 'odd', data)
        q([], b'')
        q([], b'not an executable')
    if part in ('all', 'real'):
        rng = random.Random(0xBEEF)
        for name, data in bug_inputs():
            q(['-t', '16'], data)
            q(['-t', '16', '0x401000'], data)
        windows = 0
        for name, data in real_inputs():
            if len(data) > 40000:
                continue
            if name.startswith('win_'):
                windows += 1
                if windows > 3:
                    continue
            real_questions(rng, data)


if __name__ == '__main__':
    main()
