"""
Dumps what `refinery.lib.ole.pcode` and `refinery.lib.ole.decompiler` compute for synthetic VBA
module streams into `conformance/core/office_pcode*.jsonl`; `tests/office/pcode.rs` compares the
Rust port with them.

The module streams and `_VBA_PROJECT` streams are written by `temp/office/pcode/pcbuild.py`:
programs that cover the opcode families of the decompiler, the four layouts (VBA5, VBA6, VBA7
32-bit, VBA7 64-bit, also big-endian), random instruction sequences, truncations and byte
mutations. Records (one JSON object per line):

    {"kind": "dump", "name", "module": hex, "project": hex, "is64", "codec",
     "ids": [...], "error": bool, "raw": str, "code": str}
        ids   = _get_identifiers(project, codec)
        error = _pcode_dump raised (the stream has less than 4 bytes)
        raw   = format_pcode_text('Module', len(module), lines)
        code  = PCodeParser().decompile_module(PCodeModule('Module', lines))
    {"kind": "ids", "name", "project": hex, "codec", "ids": [...]}
    {"kind": "literal", "input": str, "output": str}       vba_string_literal

usage: office_vectors_pcode.py   (run from the repository root with the oracle venv)
"""
from __future__ import annotations

import json
import math
import random
import struct
import sys

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / 'temp' / 'office' / 'pcode'))

import pcbuild as B  # noqa: E402

from refinery.lib.ole import pcode as P  # noqa: E402
from refinery.lib.ole.decompiler import PCodeParser, vba_string_literal  # noqa: E402

OUT = ROOT / 'conformance' / 'core'

CONFIGS = [
    # vba_ver, is64, version, be
    (7, False, 0xB2, False),
    (7, True, 0xB2, False),
    (7, True, 0x97, False),
    (7, False, 0x97, False),
    (6, False, 0x80, False),
    (6, True, 0x80, False),
    (5, False, 0x5E, False),
    (7, False, 0xB2, True),
    (5, False, 0x5E, True),
]


def f32_words(value: float):
    bits = struct.unpack('<I', struct.pack('<f', value))[0]
    return bits & 0xFFFF, bits >> 16


def f64_words(value: float):
    bits = struct.unpack('<Q', struct.pack('<d', value))[0]
    return bits & 0xFFFF, (bits >> 16) & 0xFFFF, (bits >> 32) & 0xFFFF, bits >> 48


def q_words(value: int):
    value &= 0xFFFFFFFFFFFFFFFF
    return value & 0xFFFF, (value >> 16) & 0xFFFF, (value >> 32) & 0xFFFF, value >> 48


def bits_f32(bits):
    return bits & 0xFFFF, bits >> 16


# ------------------------------------------------------------------------------------------------
# programs: each takes a Module and appends lines
# ------------------------------------------------------------------------------------------------

def prog_procedures(m: B.Module):
    I = m.ins
    is64 = m.is64
    # Sub with many argument kinds
    args = [
        m.arg('a', flags=0x20, arg_type=0xFFFF0003, opts=0x4),
        m.arg('b', flags=0x20, arg_type=0xFFFF0008, opts=0x2),
        m.arg('c', flags=0x00, arg_type=0xFFFF0008, opts=0),
        m.arg('d', flags=0x00, arg_type=0xFFFF0002, opts=0x200, tag=2, value=0xFFFE),
        m.arg('e', flags=0x20, arg_type=0xFFFF0003, opts=0x200, tag=3, value=0x80000000),
        m.arg('f', flags=0x20, arg_type=0xFFFF0004, opts=0x200, tag=4, value=struct.unpack('<I', struct.pack('<f', 2.5))[0]),
        m.arg('g', flags=0x20, arg_type=0xFFFF0005, opts=0x200, tag=5, value=m.double(0.1)),
        m.arg('h', flags=0x20, arg_type=0xFFFF0006, opts=0x200, tag=6, value=12345),
        m.arg('i', flags=0x20, arg_type=0xFFFF0008, opts=0x200, tag=8, value=m.bstr(b'q"uote\r\nx')),
        m.arg('j', flags=0x20, arg_type=0xFFFF000B, opts=0x200, tag=11, value=1),
        m.arg('k', flags=0x20, arg_type=0xFFFF0011, opts=0x200, tag=17, value=0x1FF),
        m.arg('l', flags=0x20, arg_type=0xFFFF000C, opts=0x200, tag=99, value=0),
        m.arg('n', flags=0x20, arg_type=0xFFFF0008, opts=0x200, tag=8, value=m.bstr(b'')),
    ]
    f = m.func('Proc1', flags=0x1000, args=args, new_flags=0x02)
    m.line(I('FuncDefn', 4, f))
    m.line(I('EndSub'))
    # Function with suffix return type and paramarray-like last arg
    td_arr = m.typedesc(flags=0x0802, type_id=12)
    args = [m.arg('x', flags=0x00, arg_type=0xFFFF0003), m.arg('rest', flags=0x20, arg_type=td_arr)]
    f = m.func('Fn2', flags=0x1000, args=args, ret=0xFFFF0008, new_flags=0x06)
    m.line(I('FuncDefn', 2, f))
    m.line(I('Ld', 0, 'x'), I('St', 3, 'Fn2'))
    m.line(I('EndFunc'))
    # Function with an object return type via the object table and an external type
    w_obj = m.ot_entry('Collection')
    w_ext = m.ot_entry(None)
    m.ext_record([('Excel', 'Range')])
    td_obj = m.typedesc(flags=0x00, ot_word=w_obj)
    td_ext = m.typedesc(flags=0x00, ot_word=w_ext)
    td_udt = m.typedesc(flags=0x02, type_id=0x1D, udt_word=w_obj)
    args = [m.arg('r', flags=0x20, arg_type=td_ext, opts=0x4), m.arg('u', flags=0x20, arg_type=td_udt)]
    f = m.func('Fn3', flags=0x1020, args=args, ret=td_obj, new_flags=0x02)
    m.line(I('FuncDefn', 6, f))
    m.line(I('EndFunc'))
    # Property procedures, Static, Friend, Private
    f = m.func('Prop', flags=0x2020, ret=0xFFFF0003, new_flags=0x02)
    m.line(I('FuncDefn', 4, f))
    m.line(I('EndProp'))
    f = m.func('Prop', flags=0x4000, args=[m.arg('v', flags=0x20, arg_type=0xFFFF000C, opts=0x4)], new_flags=0x04)
    m.line(I('FuncDefn', 0, f))
    m.line(I('EndProp'))
    f = m.func('Prop', flags=0x8080, args=[m.arg('o', flags=0x20, arg_type=0xFFFF0009)], new_flags=0x00)
    m.line(I('FuncDefnSave', 0, f))
    m.line(I('ExitProp'))
    m.line(I('EndProp'))
    # array argument without type -> paramarray candidate, explicit paramarray
    f = m.func('Pa', flags=0x1000, args=[m.arg('p', flags=0x00, arg_type=td_arr)], new_flags=0x02)
    m.line(I('FuncDefn', 4, f))
    m.line(I('EndSub'))
    f = m.func('Pb', flags=0x1000, args=[m.arg('q', flags=0x20, arg_type=td_arr, opts=0x1)], new_flags=0x02)
    m.line(I('FuncDefn', 4, f))
    m.line(I('EndSub'))
    # Declare
    if not is64:
        d1 = m.decl_entry32('kernel32', b'GetTickCountA')
        d2 = m.decl_entry32('user32', None)
        d3 = m.decl_entry32('shell32', b'ShellEx')
    else:
        m.decl.extend(b'Private Declare PtrSafe Function ShellEx Lib "shell32" Alias "ShellExecuteA" (ByVal h As LongPtr) As Long\0\0')
        d1 = len(m.decl)
        m.decl.extend(bytes(0x20) + b'GetTickCountA\0\0\0' + bytes(8))
        d2 = len(m.decl)
        m.decl.extend(bytes(0x40))
        d3 = 0
    f = m.func('GetTickCount', flags=0x1020, ret=0xFFFF0003, decl_offset=d1, c_options=0x00, new_flags=0x22)
    m.line(I('FuncDefn', 6, f))
    f = m.func('Beep', flags=0x1000, args=[m.arg('n', flags=0x20, arg_type=0xFFFF0003, opts=0x4)], decl_offset=d2, c_options=0x00, new_flags=0x02)
    m.line(I('FuncDefn', 4, f))
    f = m.func('ShellEx', flags=0x1020, ret=0xFFFF0003, decl_offset=d3, c_options=0x00, new_flags=0x20)
    m.line(I('FuncDefn', 2, f))
    # Event, Implements, DefType, Option
    m.line(I('EventDecl', 0, m.func('Changed', flags=0x1000, new_flags=0x02)))
    m.line(I('Ld', 0, 'IFoo'), I('Implements', 0, 0, 0, 0, 0))
    m.line(I('DefType', 2, 0, 25))
    m.line(I('DefType', 8, 3, 3))
    m.line(I('DefType', 17, 1, 2))
    for k in (0, 1, 2, 3, 4, 5, 6, 7, 9):
        m.line(I('Option', k))
    m.line(I('LineCont', 0, b'\x01\x00\x02\x00'), I('ExitSub'))


def prog_declarations(m: B.Module):
    I = m.ins
    w_obj = m.ot_entry('Dictionary')
    td_obj = m.typedesc(flags=0x00, ot_word=w_obj)
    td_arr = m.typedesc(flags=0x0802, type_id=8)
    v1 = m.var('x', flag1=0x20, type_id=3)
    v2 = m.var('s', flag1=0x00, type_id=8)
    v3 = m.var('o', flag1=0x20, flag2=0x20, type_desc=td_obj)
    v4 = m.var('arr', flag1=0x00, type_desc=td_arr)
    v5 = m.var('w', flag1=0x20, type_desc=td_obj)
    v6 = m.var('c', flag1=0x00, raw_type_word=0)
    v7 = m.var('n', flag1=0x10, type_id=0x42)
    m.line(I('Dim'), I('VarDefn', 0, v1))
    m.line(I('Dim', 0x08), I('VarDefn', 0, v2))
    m.line(I('Dim', 0x10), I('VarDefn', 0, v3))
    m.line(I('Dim', 0x04), I('VarDefn', 0, v4))
    m.line(I('Dim', 0x20), I('VarDefn', 0x20, v5))
    m.line(I('Dim', 0x11), I('LitDI2', 0, 5), I('VarDefn', 0, v1))
    m.line(I('Dim', 0x01), I('LitStr', 0, 'abc'), I('VarDefn', 0, v2))
    m.line(I('Dim'), I('LitDI2', 0, 10), I('VarDefn', 0, v6))
    m.line(I('Dim'), I('LitDI2', 0, 1), I('LitDI2', 0, 5), I('OptionBase'), I('LitDI2', 0, 3), I('VarDefn', 0, v6))
    m.line(I('Dim'), I('LitDI2', 0, 20), I('VarDefn', 0, v2))
    m.line(I('Dim'), I('VarDefn', 0, v1), I('VarDefn', 0, v2), I('VarDefn', 0, v7))
    m.line(I('DimImplicit'), I('VarDefn', 0, v1))
    m.line(I('Dim'), I('LitDI2', 0, 1), I('LitDI2', 0, 2), I('LitDI2', 0, 3), I('VarDefn', 0, v6))
    m.line(I('Dim', 0x01), I('LitDI2', 0, 1), I('LitDI2', 0, 2), I('VarDefn', 0, v1))
    m.line(I('Dim'), I('VarDefn', 0x10, v1, 0x1234))
    m.line(I('VarDefn', 0, v1))
    m.line(I('VarDefn', 0, 0xFFFFFF))
    # Type / Enum
    r1 = m.rec('Point', public=True)
    r2 = m.rec('Colors', public=False)
    m.line(I('Type', 0, r1))
    m.line(I('VarDefn', 0, m.var('px', flag1=0x20, type_id=3)))
    m.line(I('EndType'))
    m.line(I('Type', 0x10, r2))
    m.line(I('Ld', 0, 'Red'), I('LitDI2', 0, 1), I('St', 0, 'Red'))
    m.line(I('EndEnum'))
    m.line(I('Type', 0, 0xFFFFF0))
    m.line(I('EndType'))
    # ReDim
    m.line(I('LitDI2', 0, 0), I('LitDI2', 0, 10), I('Redim', 0, 'arr', 1, m.type_entry(8)))
    m.line(I('OptionBase'), I('LitDI2', 0, 7), I('Redim', 16, 'arr', 1, m.type_entry(3)))
    m.line(I('LitDI2', 0, 1), I('LitDI2', 0, 2), I('LitDI2', 0, 3), I('LitDI2', 0, 4), I('RedimAs', 0, 'arr', 2, m.type_entry(2)))
    m.line(I('LitDI2', 0, 1), I('LitDI2', 0, 2), I('RedimAs', 0, 'arr', 1, m.type_entry(12)))
    m.line(I('Ld', 0, 'obj'), I('LitDI2', 0, 1), I('LitDI2', 0, 2), I('MemRedim', 0, 'items', 1, m.type_entry(8)))
    m.line(I('LitDI2', 0, 1), I('LitDI2', 0, 2), I('MemRedimWith', 0, 'items', 1, m.type_entry(8)))
    m.line(I('Ld', 0, 'obj'), I('LitDI2', 0, 1), I('LitDI2', 0, 2), I('MemRedimAs', 0, 'items', 1, m.type_entry(5)))
    m.line(I('LitDI2', 0, 1), I('LitDI2', 0, 2), I('MemRedimAsWith', 0, 'items', 1, m.type_entry(0x1D)))
    m.line(I('LitDI2', 0, 1), I('Redim', 0, 'arr', 1, 0xFFFFFF))
    m.line(I('Redim', 0, 'arr', 1, m.type_entry(8)))
    m.line(I('LitDI2', 0, 1), I('LitDI2', 0, 2), I('Redim', 0, 'a', 1, m.type_entry(8)), I('LitDI2', 0, 3), I('LitDI2', 0, 4), I('Redim', 0, 'b', 1, m.type_entry(8)))


def prog_statements(m: B.Module):
    I = m.ins
    m.line(I('Ld', 0, 'a'), I('Ld', 0, 'b'), I('Add'), I('St', 0, 'c'))
    for op in ('Imp', 'Eqv', 'Xor', 'Or', 'And', 'Eq', 'Ne', 'Le', 'Ge', 'Lt', 'Gt', 'Sub', 'Mod', 'IDiv', 'Mul', 'Div', 'Concat', 'Like', 'Pwr', 'Is'):
        m.line(I('Ld', 0, 'a'), I('LitDI2', 0, 2), I(op), I('St', 0, 'r'))
    for op in ('Not', 'UMi', 'Paren', 'Sharp', 'FnAbs', 'FnFix', 'FnInt', 'FnSgn', 'FnLen', 'FnLenB'):
        m.line(I('Ld', 0, 'a'), I(op), I('St', 0, 'r'))
    m.line(I('Ld', 0, 'obj'), I('MemLd', 0, 'Value'), I('Ld', 0, 'd'), I('DictLd', 0, 'Key'), I('Concat'), I('St', 0, 'r'))
    m.line(I('LitDI2', 0, 1), I('Ld', 0, 'arr'), I('IndexLd', 0, 1), I('St', 0, 'r'))
    m.line(I('LitDI2', 0, 1), I('LitDI2', 0, 2), I('ArgsLd', 0, 'Cells', 2), I('St', 0, 'r'))
    m.line(I('LitDI2', 0, 1), I('Ld', 0, 'ws'), I('ArgsMemLd', 0, 'Cells', 1), I('St', 0, 'r'))
    m.line(I('LitDI2', 0, 1), I('Ld', 0, 'd'), I('ArgsDictLd', 0, 'k', 1), I('St', 0, 'r'))
    m.line(I('LitDI2', 0, 5), I('Ld', 0, 'obj'), I('MemSt', 0, 'Value'))
    m.line(I('LitDI2', 0, 5), I('Ld', 0, 'obj'), I('DictSt', 0, 'Key'))
    m.line(I('LitDI2', 0, 5), I('LitDI2', 0, 1), I('Ld', 0, 'arr'), I('IndexSt', 0, 1))
    m.line(I('LitDI2', 0, 5), I('LitDI2', 0, 1), I('ArgsSt', 0, 'arr', 1))
    m.line(I('LitDI2', 0, 5), I('Ld', 0, 'obj'), I('LitDI2', 0, 1), I('ArgsMemSt', 0, 'Item', 1))
    m.line(I('LitDI2', 0, 5), I('Ld', 0, 'obj'), I('LitDI2', 0, 1), I('ArgsDictSt', 0, 'Item', 1))
    m.line(I('Ld', 0, 'x'), I('Set', 0, 'o'))
    m.line(I('LitNothing'), I('Ld', 0, 'obj'), I('Memset', 0, 'Parent'))
    m.line(I('LitNothing'), I('Ld', 0, 'obj'), I('Dictset', 0, 'Parent'))
    m.line(I('LitNothing'), I('LitDI2', 0, 1), I('Ld', 0, 'arr'), I('Indexset', 0, 1))
    m.line(I('LitNothing'), I('LitDI2', 0, 1), I('ArgsSet', 0, 'arr', 1))
    m.line(I('LitNothing'), I('Ld', 0, 'obj'), I('LitDI2', 0, 1), I('ArgsMemSet', 0, 'Item', 1))
    m.line(I('LitNothing'), I('Ld', 0, 'obj'), I('LitDI2', 0, 1), I('ArgsDictSet', 0, 'Item', 1))
    m.line(I('Ld', 0, 'id_FFFF' if False else 0xFFFF), I('MemLd', 0, 'Name'), I('St', 0, 'n'))
    # with
    m.line(I('StartWithExpr'), I('Ld', 0, 'ws'), I('With'))
    m.line(I('MemLdWith', 0, 'Name'), I('DictLdWith', 0, 'Key'), I('Concat'), I('St', 0, 'r'))
    m.line(I('LitDI2', 0, 1), I('ArgsMemLdWith', 0, 'Cells', 1), I('LitDI2', 0, 1), I('ArgsDictLdWith', 0, 'k', 1), I('Add'), I('St', 0, 'r'))
    m.line(I('LitDI2', 0, 1), I('MemStWith', 0, 'Visible'))
    m.line(I('LitDI2', 0, 1), I('DictStWith', 0, 'Visible'))
    m.line(I('LitDI2', 0, 1), I('LitDI2', 0, 2), I('ArgsMemStWith', 0, 'Cells', 1))
    m.line(I('LitDI2', 0, 1), I('LitDI2', 0, 2), I('ArgsDictStWith', 0, 'Cells', 1))
    m.line(I('LitNothing'), I('MemSetWith', 0, 'Font'))
    m.line(I('LitNothing'), I('DictSetWith', 0, 'Font'))
    m.line(I('LitNothing'), I('LitDI2', 0, 1), I('ArgsMemSetWith', 0, 'Item', 1))
    m.line(I('LitNothing'), I('LitDI2', 0, 1), I('ArgsDictSetWith', 0, 'Item', 1))
    m.line(I('LitStr', 0, 'x'), I('ArgsMemCallWith', 0, 'Add', 1))
    m.line(I('LitStr', 0, 'x'), I('ArgsMemCallWith', 16, 'Add', 1))
    m.line(I('EndWith'))
    # calls
    m.line(I('ArgsCall', 16, 'DoIt', 0))
    m.line(I('LitStr', 0, 'a'), I('ArgsCall', 16, 'MsgBox', 1))
    m.line(I('LitStr', 0, 'a'), I('Paren'), I('ArgsCall', 16, 'MsgBox', 1))
    m.line(I('LitStr', 0, 'a'), I('LitDI2', 0, 3), I('ArgsCall', 0, 'MsgBox', 2))
    m.line(I('LitStr', 0, 'a'), I('ParamNamed', 0, 'Title'), I('LitDI2', 0, 1), I('ParamByVal'), I('ParamOmitted'), I('ArgsCall', 16, 'Foo', 3))
    m.line(I('Ld', 0, 'obj'), I('ArgsMemCall', 16, 'Run', 0))
    m.line(I('LitStr', 0, 'p'), I('Ld', 0, 'obj'), I('ArgsMemCall', 0, 'Run', 1))
    m.line(I('LitStr', 0, 'p'), I('Paren'), I('Ld', 0, 'obj'), I('ArgsMemCall', 16, 'Run', 1))
    m.line(I('LitDI2', 0, 1), I('ArgsArray', 0, 'arr', 1), I('St', 0, 'r'))
    m.line(I('LdAddressOf', 0, 'Callback'), I('Ld', 0, 'obj'), I('MemAddressOf', 0, 'Cb'), I('ArgsCall', 16, 'Hook', 2))
    m.line(I('Me'), I('MemLd', 0, 'Caption'), I('St', 0, 'c'))
    m.line(I('Ld', 0, 'x'), I('Assert'))
    m.line(I('LitDI2', 0, 1), I('SetOrSt', 0, 'x'))
    m.line(I('Ld', 0, 'x'), I('Let'), I('St', 0, 'y'))


def prog_control(m: B.Module):
    I = m.ins
    f = m.func('Ctl', flags=0x1000, new_flags=0x02)
    m.line(I('FuncDefn', 4, f))
    m.line(I('Ld', 0, 'a'), I('LitDI2', 0, 1), I('Gt'), I('IfBlock'))
    m.line(I('Ld', 0, 'b'), I('ElseIfBlock'))
    m.line(I('Ld', 0, 'o'), I('ElseIfTypeBlock', 0, m.ot_entry('Worksheet')))
    m.line(I('ElseBlock'))
    m.line(I('EndIfBlock'))
    m.line(I('Ld', 0, 'a'), I('If'), I('BoSImplicit'), I('ArgsCall', 16, 'Beep', 0), I('EndIf'))
    m.line(I('Ld', 0, 'a'), I('If'), I('BoSImplicit'), I('ArgsCall', 16, 'Beep', 0), I('Else'), I('BoSImplicit'), I('ArgsCall', 16, 'Quit', 0), I('EndIf'))
    m.line(I('Ld', 0, 'o'), I('IfTypeBlock', 0, m.ot_entry('Range')))
    m.line(I('EndIfBlock'))
    m.line(I('Ld', 0, 'o'), I('TypeOf', 0, m.ot_entry('Chart')), I('St', 0, 't'))
    m.line(I('Ld', 0, 'i'), I('LitDI2', 0, 1), I('LitDI2', 0, 10), I('For'))
    m.line(I('ExitFor'))
    m.line(I('Next'))
    m.line(I('Ld', 0, 'i'), I('LitDI2', 0, 10), I('LitDI2', 0, 1), I('LitDI2', 0, 0xFFFF), I('ForStep'))
    m.line(I('Ld', 0, 'i'), I('NextVar'))
    m.line(I('Ld', 0, 'j'), I('LitDI2', 0, 1), I('LitDI2', 0, 3), I('For'))
    m.line(I('Ld', 0, 'k'), I('LitDI2', 0, 1), I('LitDI2', 0, 3), I('For'))
    m.line(I('Ld', 0, 'k'), I('NextVar'), I('Ld', 0, 'j'), I('NextVar'))
    m.line(I('Ld', 0, 'c'), I('Ld', 0, 'col'), I('ForEach'))
    m.line(I('Next'))
    m.line(I('Ld', 0, 'c'), I('Ld', 0, 'col'), I('ForEachAs', 0, m.ot_entry('Cell')))
    m.line(I('Next'))
    m.line(I('Do'))
    m.line(I('ExitDo'))
    m.line(I('Loop'))
    m.line(I('Ld', 0, 'a'), I('DoWhile'))
    m.line(I('Ld', 0, 'a'), I('LoopUntil'))
    m.line(I('Ld', 0, 'a'), I('DoUnitil'))
    m.line(I('Ld', 0, 'a'), I('LoopWhile'))
    m.line(I('Ld', 0, 'a'), I('While'))
    m.line(I('Wend'))
    m.line(I('Loop'))
    m.line(I('Wend'))
    m.line(I('Ld', 0, 'v'), I('SelectCase'))
    m.line(I('LitDI2', 0, 1), I('Case'), I('LitDI2', 0, 2), I('Case'), I('CaseDone'))
    m.line(I('LitDI2', 0, 3), I('LitDI2', 0, 5), I('CaseTo'), I('LitDI2', 0, 9), I('CaseGt'), I('CaseDone'))
    for op in ('CaseLt', 'CaseGe', 'CaseLe', 'CaseNe', 'CaseEq'):
        m.line(I('LitDI2', 0, 7), I(op), I('CaseDone'))
    m.line(I('CaseElse'))
    m.line(I('EndSelect'))
    m.line(I('GoTo', 0, 'lbl'))
    m.line(I('GoSub', 0, 'lbl'))
    m.line(I('Label', 0, 'lbl'))
    m.line(I('Label', 0, 'lbl2'), I('LitDI2', 0, 1), I('St', 0, 'x'))
    m.line(I('LineNum', 0, 'x'), I('Return'))
    m.line(I('OnError', 1, 'x'))
    m.line(I('OnError', 2, 'x'))
    m.line(I('OnError', 0, 'handler'))
    m.line(I('Resume', 0, 'lbl'))
    m.line(I('Resume', 1, 'x'))
    m.line(I('Resume', 2, 'x'))
    m.line(I('Ld', 0, 'n'), I('OnGosub', 0, ['a', 'b', 'c']))
    m.line(I('Ld', 0, 'n'), I('OnGoto', 0, ['a']))
    m.line(I('Stop'))
    m.line(I('End'))
    m.line(I('ExitFunc'))
    m.line(I('LitDI2', 0, 1), I('St', 0, 'a'), I('BoS', 0, 0), I('LitDI2', 0, 2), I('St', 0, 'b'), I('BoS', 0, 0), I('ArgsCall', 16, 'Beep', 0))
    m.line(I('BoS', 0, 0), I('Label', 0, 'L1'), I('BoS', 0, 1), I('Ld', 0, 'x'), I('SelectCase'), I('BoS', 0, 0), I('EndSelect'))
    m.line(I('Ld', 0, 'a'), I('IfBlock'), I('BoS', 0, 0), I('ArgsCall', 16, 'Beep', 0), I('BoS', 0, 0), I('EndIfBlock'))
    m.line(I('EndSub'))
    m.line(I('EndSub'))
    m.line(I('EndFunc'))


def prog_io(m: B.Module):
    I = m.ins
    for mode in (0x01, 0x02, 0x04, 0x08, 0x20, 0x0121, 0x0202, 0x0322, 0x1001, 0x2002, 0x3004, 0x4008, 0x5020, 0x0410, 0xF000):
        m.line(I('LitStr', 0, 'f.txt'), I('LitDI2', 0, 1), I('Sharp'), I('LitDefault'), I('Open', 0, mode))
    m.line(I('LitStr', 0, 'f.txt'), I('LitDI2', 0, 1), I('Sharp'), I('LitDI2', 0, 128), I('Open', 0, 0x04))
    m.line(I('LitDI2', 0, 1), I('Sharp'), I('LitDI2', 0, 2), I('Sharp'), I('Close', 0, 2))
    m.line(I('CloseAll'))
    m.line(I('LitDI2', 0, 1), I('Sharp'), I('PrintChan'), I('Ld', 0, 'x'), I('PrintItemNL'))
    m.line(I('LitDI2', 0, 1), I('Sharp'), I('PrintChan'), I('Ld', 0, 'x'), I('PrintItemSemi'), I('Ld', 0, 'y'), I('PrintItemComma'), I('PrintNL'))
    m.line(I('Ld', 0, 'Debug'), I('PrintObj'), I('LitStr', 0, 'hi'), I('PrintItemNL'))
    m.line(I('Debug'), I('PrintObj'), I('LitStr', 0, 'a'), I('PrintItemSemi'), I('LitStr', 0, 'b'), I('PrintItemNL'))
    m.line(I('MeImplicit'), I('PrintObj'), I('PrintComma'), I('PrintSemi'), I('LitDI2', 0, 3), I('PrintSpc'), I('LitDI2', 0, 4), I('PrintTab'), I('PrintTabComma'), I('PrintEoS'))
    m.line(I('Debug'), I('PrintObj'), I('PrintNL'))
    m.line(I('PrintObj'))
    m.line(I('PrintEoS'))
    m.line(I('LitDI2', 0, 1), I('Sharp'), I('WriteChan'), I('Ld', 0, 'x'), I('PrintItemNL'))
    m.line(I('LitDI2', 0, 1), I('Sharp'), I('Input'), I('Ld', 0, 'a'), I('InputItem'), I('Ld', 0, 'b'), I('InputItem'), I('InputDone'))
    m.line(I('InputDone'))
    m.line(I('LitDI2', 0, 1), I('Sharp'), I('Ld', 0, 's'), I('LineInput'))
    m.line(I('LitDI2', 0, 1), I('Sharp'), I('LitDI2', 0, 5), I('Ld', 0, 'rec'), I('GetRec'))
    m.line(I('LitDefault'), I('LitDI2', 0, 5), I('Ld', 0, 'rec'), I('GetRec'))
    m.line(I('LitDI2', 0, 1), I('Sharp'), I('LitDI2', 0, 5), I('Ld', 0, 'rec'), I('PutRec'))
    m.line(I('LitDI2', 0, 1), I('Sharp'), I('LitDI2', 0, 100), I('Seek'))
    m.line(I('LitDI2', 0, 1), I('Sharp'), I('Lock'))
    m.line(I('LitDI2', 0, 1), I('Sharp'), I('LitDI2', 0, 2), I('Lock'))
    m.line(I('LitDI2', 0, 1), I('Sharp'), I('LitDI2', 0, 2), I('LitDI2', 0, 3), I('Unlock'))
    m.line(I('LitDI2', 0, 1), I('LitDI2', 0, 2), I('LitDI2', 0, 3), I('LitDI2', 0, 4), I('Unlock'))
    m.line(I('LitStr', 0, 'a'), I('LitStr', 0, 'b'), I('Name'))
    m.line(I('Ld', 0, 'a'), I('Ld', 0, 'b'), I('Erase', 0, 2))
    m.line(I('LitDI2', 0, 5), I('Error'))
    m.line(I('LitDI2', 0, 1), I('LitDI2', 0, 2), I('RaiseEvent', 0, 'Changed', 2))
    m.line(I('RaiseEvent', 0, 'Changed', 0))
    m.line(I('LitDI2', 0, 1), I('Ld', 0, 'obj'), I('ArgsMemRaiseEvent', 0, 'Changed', 1))
    m.line(I('Ld', 0, 'obj'), I('ArgsMemRaiseEvent', 0, 'Changed', 0))
    m.line(I('LitDI2', 0, 1), I('ArgsMemRaiseEventWith', 0, 'Changed', 1))
    m.line(I('ArgsMemRaiseEventWith', 0, 'Changed', 0))
    # graphics
    m.line(*[I('LitDI2', 0, k) for k in (1, 2, 3, 0, 0, 0, 0)], I('Ld', 0, 'pic'), I('Circle', 0, 7))
    m.line(*[I('LitDI2', 0, k) for k in (1, 2, 3, 4, 0, 5, 6)], I('Ld', 0, 'pic'), I('Circle', 0, 7))
    m.line(*[I('LitDI2', 0, k) for k in (0, 1, 10, 20, 30, 40, 5, 0)], I('Ld', 0, 'pic'), I('Line', 0, 8))
    m.line(*[I('LitDI2', 0, k) for k in (1, 0, 10, 20)], I('Ld', 0, 'pic'), I('Line', 0, 4))
    m.line(I('LitDI2', 0, 1), I('Ld', 0, 'pic'), I('Line', 0, 1))
    m.line(I('LitDI2', 0, 10), I('LitDI2', 0, 20), I('LitDI2', 0, 0), I('Ld', 0, 'pic'), I('PSet', 0, 2))
    m.line(I('LitDI2', 0, 10), I('LitDI2', 0, 20), I('LitDI2', 0, 1), I('Ld', 0, 'pic'), I('PSet', 0, 2))
    m.line(*[I('LitDI2', 0, k) for k in (0, 0, 100, 100)], I('Ld', 0, 'pic'), I('Scale', 0, 4))
    m.line(I('Ld', 0, 'pic'), I('Scale', 0, 0))


def prog_functions(m: B.Module):
    I = m.ins
    m.line(I('Ld', 0, 's'), I('LitDI2', 0, 2), I('LitDI2', 0, 3), I('FnMid'), I('St', 0, 'r'))
    m.line(I('Ld', 0, 's'), I('LitDI2', 0, 2), I('FnMid', 8), I('St', 0, 'r'))
    m.line(I('Ld', 0, 's'), I('LitDI2', 0, 2), I('FnMidB'), I('FnMidB', 8), I('St', 0, 'r'))
    m.line(I('LitStr', 0, 'x'), I('Ld', 0, 's'), I('LitDI2', 0, 2), I('LitDI2', 0, 1), I('Mid'))
    m.line(I('LitStr', 0, 'x'), I('Ld', 0, 's'), I('LitDI2', 0, 2), I('Mid', 8))
    m.line(I('LitStr', 0, 'x'), I('Ld', 0, 's'), I('LitDI2', 0, 2), I('LitDI2', 0, 1), I('MidB', 8))
    m.line(I('LitStr', 0, 'x'), I('Ld', 0, 's'), I('LitDI2', 0, 2), I('MidB'))
    for fn, n in (('FnInStr', 2), ('FnInStr3', 3), ('FnInStr4', 4), ('FnInStrB', 2), ('FnInStrB3', 3), ('FnInStrB4', 4), ('FnStrComp', 2), ('FnStrComp3', 3)):
        m.line(*[I('Ld', 0, F'p{k}') for k in range(n)], I(fn), I('St', 0, 'r'))
    m.line(I('Ld', 0, 'a'), I('FnLBound', 0, 0), I('Ld', 0, 'a'), I('LitDI2', 0, 2), I('FnUBound', 0, 1), I('Add'), I('St', 0, 'r'))
    m.line(I('FnDir', 0), I('St', 0, 'r'))
    m.line(I('LitStr', 0, '*.*'), I('FnDir', 1), I('St', 0, 'r'))
    m.line(I('Ld', 0, 'd'), I('LitStr', 0, 'yyyy'), I('FnFormat', 2), I('FnFormat', 0), I('St', 0, 'r'))
    m.line(I('LitDI2', 0, 3), I('LitStr', 0, '-'), I('FnStringVar', 2), I('LitDI2', 0, 3), I('LitDI2', 0, 65), I('FnStringStr', 2), I('St', 0, 'r'))
    m.line(I('FnCurDir'), I('FnCurDir', 8), I('FnError'), I('FnError', 8), I('FnFreeFile'), I('DoEvents'), I('Empty0'), I('Empty1'), I('ArgsCall', 16, 'Many', 8))
    for t in range(0, 20):
        m.line(I('Ld', 0, 'v'), I('Coerce', t), I('St', 0, 'r'))
    for t in (0, 10, 11):
        m.line(I('Ld', 0, 'v'), I('CoerceVar', t), I('St', 0, 'r'))
    m.line(I('New', 0, m.ot_entry('Collection')), I('Set', 0, 'c'))
    m.line(I('New', 0, m.ot_entry(None)), I('Set', 0, 'c'))
    m.line(I('New', 0, 0xFFF0), I('Set', 0, 'c'))
    m.line(I('New', 0, m.ot_entry('@Boolean')), I('Set', 0, 'c'))
    m.line(I('New', 0, m.ot_entry('@Integer')), I('Set', 0, 'c'))
    m.line(I('LitVarSpecial', 0), I('LitVarSpecial', 1), I('LitVarSpecial', 2), I('LitVarSpecial', 3), I('ArgsCall', 16, 'F', 4))
    m.line(I('ArgsCall', 16, '@Abs', 0), I('ArgsCall', 16, '@PtrSafe' if m.vba_ver >= 7 else '@Abs', 0))
    m.line(I('Ld', 0, 0x1FE), I('Ld', 0, 0x1D2), I('Ld', 0, 0x186), I('Ld', 0, 0x188), I('Ld', 0, 0xFFFE), I('Ld', 0, 0x200), I('ArgsCall', 16, 'Ids', 6))
    for t in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 13, 14, 32, 33):
        m.line(I('Ld', t, 'v'), I('St', t, 'w'))


def prog_literals(m: B.Module):
    I = m.ins
    vals = []
    for v in (0, 1, 0x7FFF, 0x8000, 0xFFFF):
        vals.append(I('LitDI2', 0, v))
        vals.append(I('LitHI2', 0, v))
        vals.append(I('LitOI2', 0, v))
    for v in (0, 5, 0x7FFF, 0x8000, 0xFFFF7FFF, 0xFFFF8000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x12345678):
        lo, hi = v & 0xFFFF, v >> 16
        vals.append(I('LitDI4', 0, lo, hi))
        vals.append(I('LitHI4', 0, lo, hi))
        vals.append(I('LitOI4', 0, lo, hi))
    for v in (0, 1, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF, 0x0000000100000000):
        vals.append(I('LitDI8', 0, *q_words(v)))
        vals.append(I('LitHI8', 0, *q_words(v)))
        vals.append(I('LitOI8', 0, *q_words(v)))
    for v in (0, 10000, 15000, -15000, 1, 12345678901234, 0x7FFFFFFFFFFFFFFF, -0x8000000000000000, 90071992547409930, 90071992547409931, 2**53 + 1, -(2**62) - 7):
        vals.append(I('LitCy', 0, *q_words(v)))
    for v in (0.0, 1.0, -1.0, 1.5, 0.1, 1e-7, 3.0e38, 1e10, 16777216.0, 1e15, 123.456, -2.75, 1e-45, 6e-39, 2.5e-5):
        vals.append(I('LitR4', 0, *f32_words(v)))
    for bits in (0x7F800000, 0xFF800000, 0x7FC00000, 0x80000000):
        vals.append(I('LitR4', 0, *bits_f32(bits)))
    for v in (0.0, 1.0, -1.0, 0.1, 1e15, 1e16, 999999999999999.0, 1e-5, 1.5e-10, 123.456, 2.5, 1e300, -1e-300, 5e-324, 1.7976931348623157e308, 0.3333333333333333, 1234567.5, 1e22, 1e-4):
        vals.append(I('LitR8', 0, *f64_words(v)))
    for v in (0.0, 1.0, 1.5, 0.25, 45000.75, 45000.0, -1.0, -1.5, 2958465.0, 2958466.0, -657434.0, -657435.0, 1e10, 0.5 + 1 / 86400, 1 / 86400 / 2, 43831.999999, 0.000005787037, 36526.0416666667, 1e300):
        vals.append(I('LitDate', 0, *f64_words(v)))
    for bits in (0x7FF0000000000000, 0x7FF8000000000000, 0xFFF0000000000000):
        vals.append(I('LitDate', 0, *q_words(bits)))
        vals.append(I('LitR8', 0, *q_words(bits)))
    for k in range(0, len(vals), 6):
        chunk = vals[k:k + 6]
        m.line(*chunk, I('ArgsCall', 16, 'Lits', len(chunk)))
    for k in (0, 1, 5, 63):
        m.line(I('LitSmallI2', k), I('St', 0, 'x'))
    for s in ('', 'a', 'say "hi"', 'tab\there', 'x\r\ny\nz\r', '\0\b\f\v', '\xe4\xf6\xfc\x80\x81\xa0', 'q'):
        m.line(I('LitStr', 0, s.encode('latin-1')), I('St', 0, 's'))
    m.line(I('LitNothing'), I('LitDefault'), I('ArgsCall', 16, 'N', 2))


def prog_comments(m: B.Module):
    I = m.ins
    m.line(I('QuoteRem', 0, 0, 'a comment'))
    m.line(I('LitDI2', 0, 1), I('St', 0, 'x'), I('QuoteRem', 0, 4, ' trailing'))
    m.line(I('QuoteRem', 0, 0, ''))
    m.line(I('Rem', 0, ' old style'))
    m.line(I('Reparse', 0, 'Public Sub Broken()'))
    m.line(I('Reparse', 0, 'x = 1'))
    m.line(I('Reparse', 0, '  End Sub'))
    m.line(I('Reparse', 0, 'private static function f'))
    m.line(I('Reparse', 0, 'Property  Let x'))
    m.line(I('Reparse', 0, 'Friend Sub'))
    m.line(I('Reparse', 0, 'Subway = 1'))
    m.line(I('Reparse', 0, 'End Subway'))
    m.line(I('Reparse', 0, '\x1c Sub x'))
    m.line(I('Reparse', 0, ''))
    m.line(I('LitDI2', 0, 1), I('LbConst', 0, 'DEBUG'))
    m.line(I('Ld', 0, 'VBA7'), I('LbIf'))
    m.line(I('Ld', 0, 'Win64'), I('LbElseIf'))
    m.line(I('LbElse'))
    m.line(I('LbEndIf'))
    m.line(I('LbElse'))
    m.line(I('LbElseIf'))
    m.line(I('LbEndIf'))
    m.line(I('LbMark'), I('EndForVariable'), I('StartForVariable'), I('ConstFuncExpr'), I('SetStmt'), I('CaseDone'), I('Context', 0, 0, 0), I('EndContext'), I('LineCont', 0, b'\x00'))
    m.line(I('LdLHS', 0, 'x'))
    m.line(I('BoL'))
    m.line(I('EndImmediate'))
    m.line(I('SelectIs', 0, 1))
    m.line(I('SelectType'))
    m.line(I('Stack', 0, 1, 2))
    m.line(I('NewRedim'))
    m.line(I('Illegal'))
    m.line(I('EventDecl', 0, 0xFFFFFF))
    m.line(I('FuncDefn', 0, 0xFFFFFF))
    m.line(I('DimImplicit', 0x08), I('VarDefn', 0, 0xFFFFFF))
    m.line(I('Type', 0x10, 0xFFFFF0))
    m.line(I('Type', 0x08, m.rec('R2')))
    m.line(I('St', 0, 'x'))
    m.line(I('LitDI2', 0, 1), I('St', 0, 0x0000))
    m.line(I('Resume', 3, 'x'), I('St', 0, 'y'))
    m.line(I('Ld', 0, 'o'), I('TypeOf', 0, m.ot_entry(None)), I('St', 0, 't'))
    m.line(I('Ld', 0, 'a'), I('Implements', 0, 1, 2, 3, 4))
    m.line(I('DefType', 30, 0, 1))
    m.line(I('ImplicitStuff' if False else 'Coerce', 18))


def prog_lines_overlap(m: B.Module):
    I = m.ins
    m.line(I('Ld', 0, 'a'), I('St', 0, 'b'))
    m.line(I('LitStr', 0, 'z'), I('ArgsCall', 16, 'MsgBox', 1))
    m.line_entries = [(8, 0), (8, 0), (0, 0), (4, 2), (100, 0)]


PROGRAMS = {
    'procedures': prog_procedures,
    'declarations': prog_declarations,
    'statements': prog_statements,
    'control': prog_control,
    'io': prog_io,
    'functions': prog_functions,
    'literals': prog_literals,
    'comments': prog_comments,
    'overlap': prog_lines_overlap,
}


def fuzz(m: B.Module, rng: random.Random, lines=12):
    mnems = [op.mnem for op in P.OPCODES.values()]
    names = ['a', 'b', 'c', 'obj', 'Foo', 'x']
    f = m.func(rng.choice(names), flags=rng.choice([0x1000, 0x1020, 0x2000, 0x0000]), new_flags=rng.randrange(256),
               args=[m.arg(rng.choice(names), flags=rng.choice([0, 0x20]), arg_type=rng.choice([0xFFFF0003, 0xFFFF0008, 3, 8, 0]), opts=rng.randrange(0x400))])
    v = m.var(rng.choice(names), flag1=rng.randrange(256), flag2=rng.randrange(256), type_id=rng.randrange(0x30))
    r = m.rec(rng.choice(names), public=rng.random() < 0.5)
    t = m.type_entry(rng.randrange(0x40))
    ot = m.ot_entry(rng.choice(names + [None]))
    for _ in range(lines):
        ins = []
        for _ in range(rng.randrange(1, 7)):
            mn = rng.choice(mnems)
            op = P.OPCODES[B.OPIDX[mn]]
            op_type = rng.choice([0, 0, 0, 1, 2, 4, 8, 16, 32, rng.randrange(64)])
            if mn == 'LitVarSpecial':
                op_type = rng.randrange(4) if rng.random() < 0.9 else op_type
            vals = []
            for a in op.args:
                if a == 'name':
                    vals.append(rng.choice(names) if rng.random() < 0.8 else rng.randrange(0x10000))
                elif a == '0x':
                    vals.append(rng.choice([0, 1, 2, 3, rng.randrange(0x10000)]))
                elif a == 'imp_':
                    vals.append(rng.choice([ot, rng.randrange(0x100)]))
                elif a == 'func_':
                    vals.append(rng.choice([f, rng.randrange(0x1000)]))
                elif a == 'var_':
                    vals.append(rng.choice([v, rng.randrange(0x1000)]))
                    vals.append(rng.randrange(0x10000))
                elif a == 'rec_':
                    vals.append(rng.choice([r, rng.randrange(0x1000)]))
                elif a == 'type_':
                    vals.append(rng.choice([t, rng.randrange(0x1000)]))
                else:
                    vals.append(rng.randrange(0x10000))
                    vals.append(rng.randrange(0x10000))
            if op.varg:
                if mn in ('OnGosub', 'OnGoto'):
                    vals.append([rng.choice(names) for _ in range(rng.randrange(3))])
                else:
                    vals.append(bytes(rng.choice([0x41, 0x22, 0x0D, 0x0A, 0x20, 0xE9, 0x00]) for _ in range(rng.randrange(8))))
            try:
                ins.append(m.ins(mn, op_type, *vals))
            except KeyError:
                pass
        m.line(*ins)


def mutate(data: bytes, rng: random.Random) -> bytes:
    b = bytearray(data)
    for _ in range(rng.randrange(1, 6)):
        if not b:
            break
        k = rng.randrange(len(b))
        b[k] = rng.randrange(256)
    return bytes(b)


def dump_record(name, module: bytes, project: bytes, is64: bool, codec: str):
    ids = P._get_identifiers(project, codec)
    rec = {'kind': 'dump', 'name': name, 'module': module.hex(), 'project': project.hex(), 'is64': is64,
           'codec': codec, 'ids': ids}
    try:
        lines = P._pcode_dump(memoryview(module), project, ids, is64, codec)
    except Exception:
        rec.update(error=True, raw='', code='')
        return rec
    rec['error'] = False
    rec['raw'] = P.format_pcode_text('Module', len(module), lines)
    rec['code'] = PCodeParser().decompile_module(P.PCodeModule('Module', lines))
    return rec


def build(cfg, program, codec='cp1252', rng=None, fuzz_lines=0):
    ver, is64, version, be = cfg
    m = B.Module(vba_ver=ver, is64=is64, version=version, be=be, codec=codec)
    if program is not None:
        PROGRAMS[program](m)
    if fuzz_lines:
        fuzz(m, rng, fuzz_lines)
    module = m.build()
    project = B.project_stream(version, m.ids, codec=codec, be=False)
    return module, project


def dump_vectors():
    rng = random.Random(0x5C0DE)
    records = []
    for cfg in CONFIGS:
        tag = F'v{cfg[0]}{"x64" if cfg[1] else "x86"}_{cfg[2]:02X}{"_be" if cfg[3] else ""}'
        for program in PROGRAMS:
            module, project = build(cfg, program)
            records.append(dump_record(F'{tag}/{program}', module, project, cfg[1], 'cp1252'))
            # truncations and mutations
            for k in range(3):
                cut = rng.randrange(len(module) + 1)
                records.append(dump_record(F'{tag}/{program}/cut{cut}', module[:cut], project, cfg[1], 'cp1252'))
            for k in range(2):
                records.append(dump_record(F'{tag}/{program}/mut{k}', mutate(module, rng), project, cfg[1], 'cp1252'))
        for k in range(12):
            module, project = build(cfg, None, rng=rng, fuzz_lines=10)
            records.append(dump_record(F'{tag}/fuzz{k}', module, project, cfg[1], 'cp1252'))
    # code pages
    for codec in ('cp1251', 'utf-8', 'cp437', 'cp1253', 'latin-1'):
        for program in ('literals', 'procedures', 'comments'):
            cfg = CONFIGS[0]
            m = B.Module(vba_ver=7, codec=codec)
            m.ids.extend(['ärger', 'naïve'] if codec != 'cp1253' else ['αβ'])
            PROGRAMS[program](m)
            m.line(m.ins('Ld', 0, m.ids[0]), m.ins('LitStr', 0, b'\xc0\xe9\xff\x81'), m.ins('St', 0, m.ids[1]))
            module = m.build()
            project = B.project_stream(m.version, m.ids, codec=codec)
            records.append(dump_record(F'{codec}/{program}', module, project, False, codec))
    # identifier tables that do not match the module: stripped and short lists
    module, project = build(CONFIGS[0], 'statements')
    records.append(dump_record('stripped', module, B.project_stream(0xB2, []), False, 'cp1252'))
    records.append(dump_record('short-ids', module, B.project_stream(0xB2, ['a', 'b']), False, 'cp1252'))
    records.append(dump_record('no-project', module, b'', False, 'cp1252'))
    module, project = build(CONFIGS[1], 'statements')
    records.append(dump_record('short-ids-64', module, B.project_stream(0xB2, ['only']), True, 'cp1252'))
    # tiny streams
    for data in (b'', b'\x00', b'\x00\x00\x01', b'\x00\x00\x01\x00', bytes(0x50), bytes(0x200)):
        records.append(dump_record(F'tiny{len(data)}', data, B.project_stream(0xB2, []), False, 'cp1252'))
    # bad magic and line tables beyond the stream
    m = B.Module()
    prog_statements(m)
    m.magic = 0xBEEF
    records.append(dump_record('badmagic', m.build(), B.project_stream(0xB2, m.ids), False, 'cp1252'))
    m = B.Module()
    prog_statements(m)
    m.line_entries = [(0xFFFF, 0)] * 3
    records.append(dump_record('toolong', m.build(), B.project_stream(0xB2, m.ids), False, 'cp1252'))
    m = B.Module()
    prog_statements(m)
    m.line_entries = [(6, 0xFFFFF0)]
    records.append(dump_record('offset-beyond', m.build(), B.project_stream(0xB2, m.ids), False, 'cp1252'))
    # 64-bit defaults patch: optional args without default and a p-code block of LitStr defaults
    for funcname in ('Opt', 'Other'):
        m = B.Module(vba_ver=7, is64=True)
        args = [m.arg('a', flags=0x20, arg_type=0xFFFF0008, opts=0x200), m.arg('b', flags=0x20, arg_type=0xFFFF0008, opts=0x200)]
        f = m.func('Opt', flags=0x1000, args=args, new_flags=0x02)
        m.line(m.ins('FuncDefn', 4, f))
        m.line(m.ins('ConstFuncExpr'), m.ins('LitStr', 0, 'one'), m.ins('LitStr', 0, 'two'))
        m.line(m.ins('EndSub'))
        m.line(m.ins('ConstFuncExpr'), m.ins('LitStr', 0, 'three'))
        if funcname == 'Other':
            m.ids[m.ids.index('Opt')] = 'Zzz'
        records.append(dump_record(F'defaults64/{funcname}', m.build(), B.project_stream(0xB2, m.ids), True, 'cp1252'))
    # 64-bit declares with binary fallbacks
    for version in (0x97, 0xB2):
        for variant in range(4):
            m = B.Module(vba_ver=7, is64=True, version=version)
            lib = m.ident('advapi32')
            if variant == 0:
                m.decl.extend(bytes(0x40))
                struct.pack_into('<H', m.decl, 2, lib)
                d = 0
            elif variant == 1:
                m.decl.extend(bytes(4))
                struct.pack_into('<H', m.decl, 2, lib)
                d = 4
                m.decl.extend(bytes(0x40))
            elif variant == 2:
                d = 0
                m.decl.extend(bytes(0x1C) + b'RegOpenKeyA\0' + bytes(0x10))
                m.decl.extend(bytes(0x20) + b'RegOpenKeyA\0' + bytes(0x10))
                null = m.decl.index(b'\0', 0x1C)
                pos = ((null + 1 + 3) & ~3) + 2
                struct.pack_into('<H', m.decl, pos, lib)
                null = m.decl.index(b'\0', 0x20 + 0x1C + 12)
            else:
                m.decl.extend(b'Declare Sub RegClose Lib "adv\xffapi" Alias  "RegCloseKey" ()\0\0\0\0')
                d = 0
            f = m.func('RegClose' if variant == 3 else 'RegOpenKey', flags=0x1000, decl_offset=d, c_options=0, new_flags=0x22)
            m.line(m.ins('FuncDefn', 4, f))
            records.append(dump_record(F'declare64/{version:X}/{variant}', m.build(), B.project_stream(version, m.ids), True, 'cp1252'))
    return records


def ids_vectors():
    rng = random.Random(0x1D5)
    records = []
    names = ['Module1', 'x', 'Foo', 'MsgBox', 'über', 'a' * 40]
    for version in (0x4E, 0x51, 0x59, 0x5B, 0x5E, 0x60, 0x62, 0x63, 0x65, 0x6B, 0x80, 0x97, 0xB2):
        for be in (False, True):
            refs = []
            for k in range(rng.randrange(4)):
                kind = rng.choice([0, 1, 'C', 'D', 'R'])
                if kind == 0:
                    ref = struct.pack('<H', 0) + bytes(6)
                elif kind == 1:
                    ref = struct.pack('<H', 2) + b'ab'
                else:
                    body = (b'\0\0' + kind.encode() + b'\0' + b'xyzw') if version >= 0x5B else (kind.encode() + b'\0' + b'xyzw')
                    ref = struct.pack('<H', len(body)) + body
                    if kind in ('C', 'D'):
                        ref += struct.pack('<H', 3) + b'abc'
                ref += bytes(10)
                if rng.random() < 0.5:
                    ref += struct.pack('<H', 1) + struct.pack('<H', 2) + b'zz' + struct.pack('<H', 4) + bytes(2) + bytes(4 + 30)
                else:
                    ref += struct.pack('<H', 0)
                if be:
                    ref = bytes(ref)  # words stay little-endian: the parser reads garbage, as Python does
                refs.append(ref)
            stream = B.project_stream(version, names, be=be, refs=refs, projects=rng.randrange(3),
                                      keywords=['Kw'] if rng.random() < 0.5 else [], junk=rng.randrange(3), rng=rng,
                                      kinds={'x': 0x80, 'Foo': 0x81})
            for cut in (None, rng.randrange(len(stream)), rng.randrange(len(stream))):
                data = stream if cut is None else stream[:cut]
                for codec in ('cp1252', 'cp1251'):
                    records.append({'kind': 'ids', 'name': F'{version:X}/{be}/{cut}', 'project': data.hex(), 'codec': codec,
                                    'ids': P._get_identifiers(data, codec)})
    for data in (b'', b'\xcc\x61', b'\xcc\x61\xb2\x00', b'\x00\x00' + bytes(40)):
        records.append({'kind': 'ids', 'name': 'tiny', 'project': data.hex(), 'codec': 'cp1252', 'ids': P._get_identifiers(data, 'cp1252')})
    return records


def literal_vectors():
    rng = random.Random(7)
    alphabet = ['a', 'B', ' ', '"', '\r', '\n', '\t', '\0', '\b', '\f', '\v', 'ä', '€', '\r\n', "'", '&']
    inputs = ['', 'hello', 'say "hi"', '\n', '\r', '\r\n', '\t', '\0', 'hello\nworld', '\n\r', '\r\r\n', '""']
    for _ in range(200):
        inputs.append(''.join(rng.choice(alphabet) for _ in range(rng.randrange(12))))
    return [{'kind': 'literal', 'input': s, 'output': vba_string_literal(s)} for s in inputs]


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    groups = {
        'office_pcode.jsonl': dump_vectors(),
        'office_pcode_ids.jsonl': ids_vectors() + literal_vectors(),
    }
    for name, records in groups.items():
        with open(OUT / name, 'w', encoding='utf8', newline='\n') as f:
            for r in records:
                f.write(json.dumps(r, sort_keys=True))
                f.write('\n')
        print(F'{name}: {len(records)} records')


if __name__ == '__main__':
    main()
