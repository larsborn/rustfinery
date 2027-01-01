"""
Makes pyc files with the block structure of Python 3.7 bytecode out of the CPython 3.8 pyc files of
a vector set, for the tests of the Python 3.7 scanner of decompyle3 (there is no Python 3.7
compiler on this machine). In every code object without EXTENDED_ARG:

- a loop (the instructions from the target L of a backward JUMP_ABSOLUTE to the last such jump
  J) gets `SETUP_LOOP` before L (before the GET_ITER of a FOR_ITER at L) and `POP_BLOCK` after J,
  as the 3.7 compiler writes them; jumps to the instruction after J go to the POP_BLOCK, the
  SETUP_LOOP to the instruction after it;
- `SETUP_FINALLY` of a try/except (handler starting with DUP_TOP or POP_TOP) becomes
  `SETUP_EXCEPT`;
- the jump arguments and co_lnotab are recomputed; a code object whose arguments would not fit
  into one byte stays as it is.

The result is not what CPython 3.7 writes, but it exercises the SETUP_LOOP, SETUP_EXCEPT and
CONTINUE paths of the scanner. The pyc files keep the 3.8 magic (the marshal layout of 3.8 code
objects); decompile_scanner_dump.py runs the 3.7 scanners on them.

    decompile_py37ify.py <vector set> <output set>

for instance `decompile_py37ify.py py38 py37ify` writes conformance/core/decompile_py37ify.jsonl
with lines {"id": ..., "input": <pyc hex>}. Run with the oracle interpreter.
"""
from __future__ import annotations

import json
import struct
import sys

from pathlib import Path

ROOT = Path(__file__).absolute().parent.parent.parent
CORE = ROOT / 'conformance' / 'core'

import xdis.opcodes.opcode_38 as op38  # noqa: E402

SETUP_LOOP = 120
SETUP_EXCEPT = 121
POP_BLOCK = op38.opmap['POP_BLOCK']
JUMP_ABSOLUTE = op38.opmap['JUMP_ABSOLUTE']
FOR_ITER = op38.opmap['FOR_ITER']
GET_ITER = op38.opmap['GET_ITER']
SETUP_FINALLY = op38.opmap['SETUP_FINALLY']
DUP_TOP = op38.opmap['DUP_TOP']
POP_TOP = op38.opmap['POP_TOP']
EXTENDED_ARG = op38.opmap['EXTENDED_ARG']
JREL = set(op38.hasjrel) | {SETUP_LOOP, SETUP_EXCEPT}
JABS = set(op38.hasjabs)


def linestarts(code: bytes, lnotab: bytes, firstlineno: int):
    out = []
    lastlineno = None
    lineno = firstlineno
    offset = 0
    for byte_incr, line_delta in zip(lnotab[0::2], lnotab[1::2]):
        if byte_incr:
            if lineno != lastlineno:
                out.append((offset, lineno))
                lastlineno = lineno
            offset += byte_incr
        if line_delta >= 0x80:
            line_delta -= 0x100
        lineno += line_delta
    if lineno != lastlineno:
        out.append((offset, lineno))
    return out


def encode_lnotab(starts, firstlineno: int) -> bytes:
    out = bytearray()
    last_offset, last_line = 0, firstlineno
    for offset, line in starts:
        d, n = offset - last_offset, line - last_line
        while d > 255:
            out += bytes((255, 0))
            d -= 255
        while n > 127:
            out += bytes((d, 127))
            d, n = 0, n - 127
        while n < -128:
            out += bytes((d, 0x80))
            d, n = 0, n + 128
        out += bytes((d, n & 0xFF))
        last_offset, last_line = offset, line
    return bytes(out)


def transform(code: bytes, lnotab: bytes, firstlineno: int):
    if len(code) % 2 or not code:
        return None
    ops = [code[k] for k in range(0, len(code), 2)]
    args = [code[k + 1] for k in range(0, len(code), 2)]
    n = len(ops)
    if EXTENDED_ARG in ops:
        return None
    # jump targets as instruction indices
    targets = [None] * n
    for i, (op, arg) in enumerate(zip(ops, args)):
        if op in op38.hasjrel:
            t = (2 * i + 2 + arg) // 2
        elif op in op38.hasjabs:
            t = arg // 2
        else:
            continue
        if (op in op38.hasjrel and arg % 2) or (op in op38.hasjabs and arg % 2) or t > n:
            return None
        targets[i] = t
    loops = {}
    for i, op in enumerate(ops):
        if op == JUMP_ABSOLUTE and targets[i] is not None and targets[i] <= i:
            loops[targets[i]] = max(loops.get(targets[i], i), i)
    if not loops:
        return None
    # new instruction list: entries (op, arg, target) where target is ('old', index) or ('new', k)
    setup_before = {}
    pop_block_at = {}
    for head, last in loops.items():
        start = head - 1 if ops[head] == FOR_ITER and head > 0 and ops[head - 1] == GET_ITER else head
        setup_before.setdefault(start, []).append(last + 1)
        pop_block_at.setdefault(last + 1, []).append(head)
    new = []
    old2new = {}
    pop_block_pos = {}
    for i in range(n + 1):
        # POP_BLOCKs of loops that end before old instruction i: inner loops (higher head) first
        for head in sorted(pop_block_at.get(i, []), reverse=True):
            pop_block_pos.setdefault(i, len(new))
            new.append([POP_BLOCK, 0, None, ('after_pop', i, head)])
        if i == n:
            break
        # SETUP_LOOPs of loops that start at old instruction i: outer loops (later end) first
        for end in sorted(setup_before.get(i, []), reverse=True):
            new.append([SETUP_LOOP, 0, ('setup', end, i), None])
        old2new[i] = len(new)
        op = ops[i]
        if op == SETUP_FINALLY and targets[i] is not None and targets[i] < n and ops[targets[i]] in (DUP_TOP, POP_TOP):
            op = SETUP_EXCEPT
        new.append([op, args[i], ('old', targets[i]) if targets[i] is not None else None, ('old', i)])
    after_pop = {}
    for k, entry in enumerate(new):
        if entry[3] and entry[3][0] == 'after_pop':
            after_pop[(entry[3][1], entry[3][2])] = k + 1

    def resolve(t, source):
        if t[0] == 'old':
            index = t[1]
            # forward jumps to the end of a loop go to its POP_BLOCK
            if index in pop_block_pos and source is not None and index > source:
                return pop_block_pos[index]
            return old2new.get(index, len(new))
        # SETUP_LOOP: the instruction after the POP_BLOCK of its loop
        _, end, start = t
        for (pos, head), k in after_pop.items():
            if pos == end:
                return k
        return len(new)
    out = bytearray()
    for k, (op, arg, target, source) in enumerate(new):
        if target is not None:
            t = resolve(target, source[1] if source and source[0] == 'old' else None)
            if op in JREL:
                arg = 2 * t - (2 * k + 2)
            else:
                arg = 2 * t
            if not 0 <= arg <= 255:
                return None
        out += bytes((op, arg))
    starts = [(2 * old2new[o // 2], line) for o, line in linestarts(code, lnotab, firstlineno) if o // 2 in old2new]
    return bytes(out), encode_lnotab(starts, firstlineno)


def marshal_bytes(data: bytes, flag: int) -> bytes:
    return bytes((ord('s') | flag,)) + struct.pack('<I', len(data)) + data


def convert(pyc: bytes):
    from xdis.load import load_module_from_file_object
    import io
    result = load_module_from_file_object(io.BytesIO(pyc), filename='x.pyc')
    top = result[3]
    codes = []

    def walk(co):
        codes.append(co)
        for c in co.co_consts:
            if hasattr(c, 'co_code'):
                walk(c)
    walk(top)
    data = bytearray(pyc)
    changed = False
    for co in codes:
        t = transform(bytes(co.co_code), bytes(co.co_lnotab), co.co_firstlineno)
        if t is None:
            continue
        new_code, new_lnotab = t
        for flag in (0x80, 0):
            pattern = marshal_bytes(bytes(co.co_code), flag)
            k = data.find(pattern)
            if k >= 0 and data.find(pattern, k + 1) < 0:
                break
        else:
            continue
        lflag = None
        for f in (0x80, 0):
            lp = marshal_bytes(bytes(co.co_lnotab), f)
            m = data.find(lp, k + len(pattern))
            if m >= 0:
                lflag = f
                break
        if lflag is None:
            continue
        # replace the line table first (it comes later in the stream)
        data[m:m + len(lp)] = marshal_bytes(new_lnotab, lflag)
        data[k:k + len(pattern)] = marshal_bytes(new_code, flag)
        changed = True
    return bytes(data) if changed else None


def main():
    src, dst = sys.argv[1], sys.argv[2]
    out = []
    for line in open(CORE / F'decompile_{src}.jsonl', encoding='utf8'):
        v = json.loads(line)
        try:
            data = convert(bytes.fromhex(v['input']))
        except Exception:
            continue
        if data is not None:
            out.append(json.dumps({'id': v['id'].replace(src, dst, 1), 'input': data.hex()}))
    path = CORE / F'decompile_{dst}.jsonl'
    path.write_text('\n'.join(out) + '\n', encoding='utf8', newline='\n')
    print(F'{path.name}: {len(out)} files')


if __name__ == '__main__':
    main()
