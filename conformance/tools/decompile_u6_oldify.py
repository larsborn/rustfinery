"""
Makes pyc files with bytecode in the style of older Python versions out of the CPython 2.7 pyc
files of a vector set, for the tests of the uncompyle6 scanners of Python 1.0 to 2.6 and 3.0
(there are no compilers of these versions on this machine). In every code object without
EXTENDED_ARG:

- `ji`: `POP_JUMP_IF_FALSE`/`POP_JUMP_IF_TRUE` to L become `JUMP_IF_FALSE`/`JUMP_IF_TRUE` (relative,
  to a `POP_TOP` inserted before L) followed by a `POP_TOP`, and `JUMP_IF_FALSE_OR_POP`/
  `JUMP_IF_TRUE_OR_POP` become `JUMP_IF_FALSE`/`JUMP_IF_TRUE`, as Python 2.6 and 3.0 write
  conditions; the opcodes get the numbers of Python 2.6 where the name exists there;
- `sl`: a `SET_LINENO <line>` is inserted at the start of every line, as Python 2.2 and earlier
  write them (jumps to the line go to the SET_LINENO);
- the jump arguments and co_lnotab are recomputed; a code object whose arguments would not fit
  into two bytes stays as it is.

The result is not what those compilers write, but it exercises the code paths of the scanners for
them. The pyc files keep the 2.7 magic (the marshal layout of 2.7 code objects);
decompile_u6_scan_dump.py runs the scanners of the older versions on them.

    decompile_u6_oldify.py <vector set> <output set> <transform>[,<transform>]

for instance `decompile_u6_oldify.py py27 py27old ji,sl` writes conformance/core/decompile_py27old.jsonl
with lines {"id": ..., "input": <pyc hex>}. Run with the oracle interpreter.
"""
from __future__ import annotations

import io
import json
import struct
import sys

from pathlib import Path

ROOT = Path(__file__).absolute().parent.parent.parent
CORE = ROOT / 'conformance' / 'core'

import xdis.opcodes.opcode_26 as op26  # noqa: E402
import xdis.opcodes.opcode_27 as op27  # noqa: E402

HAVE_ARGUMENT = 90
SET_LINENO = 127
POP_TOP = op26.opmap['POP_TOP']
JUMP_IF_FALSE = op26.opmap['JUMP_IF_FALSE']
JUMP_IF_TRUE = op26.opmap['JUMP_IF_TRUE']
PJIF = op27.opmap['POP_JUMP_IF_FALSE']
PJIT = op27.opmap['POP_JUMP_IF_TRUE']
JIFOP = op27.opmap['JUMP_IF_FALSE_OR_POP']
JITOP = op27.opmap['JUMP_IF_TRUE_OR_POP']
EXTENDED_ARG = op27.opmap['EXTENDED_ARG']


def linestarts(lnotab: bytes, firstlineno: int):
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
        lineno += line_delta
    if lineno != lastlineno:
        out.append((offset, lineno))
    return out


def encode_lnotab(starts, firstlineno: int) -> bytes:
    out = bytearray()
    last_offset, last_line = 0, firstlineno
    for offset, line in starts:
        d, n = offset - last_offset, line - last_line
        if n < 0:
            continue
        while d > 255:
            out += bytes((255, 0))
            d -= 255
        while n > 255:
            out += bytes((d, 255))
            d, n = 0, n - 255
        out += bytes((d, n))
        last_offset, last_line = offset, line
    return bytes(out)


def transform(code: bytes, lnotab: bytes, firstlineno: int, transforms):
    insts = []
    offset = 0
    while offset < len(code):
        op = code[offset]
        if op >= HAVE_ARGUMENT:
            if offset + 2 >= len(code):
                return None
            insts.append((offset, op, code[offset + 1] | code[offset + 2] << 8))
            offset += 3
        else:
            insts.append((offset, op, None))
            offset += 1
    if any(op == EXTENDED_ARG for _, op, _ in insts):
        return None
    index = {o: k for k, (o, _, _) in enumerate(insts)}
    n = len(insts)
    targets = [None] * n
    for k, (o, op, arg) in enumerate(insts):
        if op in op27.hasjrel:
            t = o + 3 + arg
        elif op in op27.hasjabs:
            t = arg
        else:
            continue
        if t == len(code):
            targets[k] = n
        elif t in index:
            targets[k] = index[t]
        else:
            return None
    starts = dict((index[o], line) for o, line in linestarts(lnotab, firstlineno) if o in index)
    pop_top_at = set()
    if 'ji' in transforms:
        for k, (o, op, arg) in enumerate(insts):
            if op in (PJIF, PJIT) and targets[k] is not None:
                pop_top_at.add(targets[k])
    # new instructions: [op, arg, target] with target ('old', k) or ('pop', k)
    new = []
    start_of = {}
    pop_of = {}
    for k in range(n + 1):
        start_of[k] = len(new)
        if k < n and 'sl' in transforms and k in starts:
            new.append([SET_LINENO, starts[k], None])
        if k in pop_top_at:
            pop_of[k] = len(new)
            new.append([POP_TOP, None, None])
        if k == n:
            break
        _, op, arg = insts[k]
        target = ('old', targets[k]) if targets[k] is not None else None
        if 'ji' in transforms:
            if op in (PJIF, PJIT):
                new.append([JUMP_IF_FALSE if op == PJIF else JUMP_IF_TRUE, 0, ('pop', targets[k])])
                new.append([POP_TOP, None, None])
                continue
            if op in (JIFOP, JITOP):
                new.append([JUMP_IF_FALSE if op == JIFOP else JUMP_IF_TRUE, 0, target])
                continue
            name = op27.opname[op]
            if name in op26.opmap and (op26.opmap[name] >= HAVE_ARGUMENT) == (op >= HAVE_ARGUMENT):
                op = op26.opmap[name]
        new.append([op, arg, target])
    offsets = []
    o = 0
    for op, arg, _ in new:
        offsets.append(o)
        o += 3 if op >= HAVE_ARGUMENT else 1
    offsets.append(o)
    jrel = set(op26.hasjrel) if 'ji' in transforms else set(op27.hasjrel)
    out = bytearray()
    for k, (op, arg, target) in enumerate(new):
        if target is not None:
            kind, t = target
            t = pop_of[t] if kind == 'pop' else start_of[t]
            arg = offsets[t] - (offsets[k] + 3) if op in jrel else offsets[t]
        if op >= HAVE_ARGUMENT:
            if not 0 <= arg <= 0xFFFF:
                return None
            out += bytes((op, arg & 0xFF, arg >> 8))
        else:
            out.append(op)
    new_starts = [(offsets[start_of[k]], line) for k, line in sorted(starts.items())]
    return bytes(out), encode_lnotab(new_starts, firstlineno)


def marshal_bytes(data: bytes) -> bytes:
    return b's' + struct.pack('<I', len(data)) + data


def convert(pyc: bytes, transforms):
    from xdis.load import load_module_from_file_object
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
    def raw(s):
        return s.encode('latin-1') if isinstance(s, str) else bytes(s)

    for co in codes:
        t = transform(raw(co.co_code), raw(co.co_lnotab), co.co_firstlineno, transforms)
        if t is None:
            continue
        new_code, new_lnotab = t
        pattern = marshal_bytes(raw(co.co_code))
        k = data.find(pattern)
        if k < 0 or data.find(pattern, k + 1) >= 0:
            continue
        lp = marshal_bytes(raw(co.co_lnotab))
        m = data.find(lp, k + len(pattern))
        if m < 0:
            continue
        # replace the line table first (it comes later in the stream)
        data[m:m + len(lp)] = marshal_bytes(new_lnotab)
        data[k:k + len(pattern)] = marshal_bytes(new_code)
        changed = True
    return bytes(data) if changed else None


def main():
    src, dst, transforms = sys.argv[1], sys.argv[2], sys.argv[3].split(',')
    out = []
    for line in open(CORE / F'decompile_{src}.jsonl', encoding='utf8'):
        v = json.loads(line)
        try:
            data = convert(bytes.fromhex(v['input']), transforms)
        except Exception:
            continue
        if data is not None:
            out.append(json.dumps({'id': v['id'].replace(src, dst, 1), 'input': data.hex()}))
    path = CORE / F'decompile_{dst}.jsonl'
    path.write_text('\n'.join(out) + '\n', encoding='utf8', newline='\n')
    print(F'{path.name}: {len(out)} files')


if __name__ == '__main__':
    main()
