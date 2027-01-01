"""
Dumps what refinery.lib.excel.common and refinery.lib.excel.formula compute into
conformance/core/office_formula_{common,parse,rpn}.jsonl; tests/office/formula.rs compares.

usage: oracle/.venv/Scripts/python.exe -I conformance/tools/office_vectors_formula.py

Strings are stored as `json.dumps(...)` text (ASCII, lone surrogates as \\udcXX escapes) inside
the JSON records, so that the Rust side can read text that holds lone surrogates.

The parse and synth calls are made exactly PARSE_DEPTH / SYNTH_DEPTH interpreter frames deep
(see `framed_parse` / `framed_synth`), because the reference runs both under an absolute
recursion limit and the nesting depth at which a formula fails depends on the depth of the
caller; the Rust side uses the same numbers (PARSE_BASE_FRAMES, SYNTH_BASE_FRAMES).
"""
from __future__ import annotations

import datetime
import json
import random
import struct
import sys

from pathlib import Path

from refinery.lib.excel import common
from refinery.lib.excel.common import BiffVersion
from refinery.lib.excel.formula import parse_formula, synthesize_formula
from refinery.lib.excel.formula.biff import BiffRpnDecoder
from refinery.lib.excel.formula.model import (
    XlA1Reference,
    XlArrayConstant,
    XlBinaryExpression,
    XlBoolean,
    XlDefinedName,
    XlError,
    XlFunctionCall,
    XlMissingArgument,
    XlNumber,
    XlParenExpression,
    XlR1C1Reference,
    XlString,
    XlUnaryExpression,
    XlUnparsedFormula,
)
from refinery.lib.excel.formula.parse import International
from refinery.lib.excel.formula.ptg import BUILTIN_FUNCTIONS, RpnError
from refinery.lib.excel.formula.xlsb import XlsbRpnDecoder

ROOT = Path(__file__).parent.parent
OUT = ROOT / 'core'

J = json.dumps


# ---------------------------------------------------------------------------------------------
# model dump (mirrored by rustfinery::excel::formula::model::dump)
# ---------------------------------------------------------------------------------------------

def dump(node) -> str:
    if isinstance(node, XlNumber):
        if isinstance(node.value, float):
            v = F'float:{node.value!r}'
        else:
            v = F'int:{node.value}'
        return F'Number({v},{J(node.raw)})'
    if isinstance(node, XlString):
        return F'String({J(node.value)})'
    if isinstance(node, XlBoolean):
        return F'Boolean({node.value})'
    if isinstance(node, XlError):
        return F'Error({J(node.value)})'
    if isinstance(node, XlBinaryExpression):
        return F'Binary({opt(node.left)},{node.operator.name},{opt(node.right)})'
    if isinstance(node, XlUnaryExpression):
        return F'Unary({node.operator.name},{opt(node.operand)})'
    if isinstance(node, XlParenExpression):
        return F'Paren({opt(node.operand)})'
    if isinstance(node, (XlA1Reference, XlR1C1Reference)):
        tag = 'A1' if isinstance(node, XlA1Reference) else 'R1C1'
        if node.sheets is None:
            sheets = 'None'
        else:
            sheets = '(' + ','.join(J(s) for s in node.sheets) + ')'
        return F'{tag}({sheets},{node.row},{node.col},{node.relative_row},{node.relative_col})'
    if isinstance(node, XlDefinedName):
        sheet = 'None' if node.sheet is None else J(node.sheet)
        return F'Name({J(node.name)},{sheet})'
    if isinstance(node, XlFunctionCall):
        callee = J(node.callee) if isinstance(node.callee, str) else dump(node.callee)
        return F'Call({callee},[{",".join(dump(a) for a in node.arguments)}])'
    if isinstance(node, XlMissingArgument):
        return 'Missing'
    if isinstance(node, XlArrayConstant):
        rows = ','.join('(' + ','.join(dump(x) for x in row) + ')' for row in node.rows)
        return F'Array([{rows}])'
    if isinstance(node, XlUnparsedFormula):
        return F'Unparsed({J(node.text)})'
    return type(node).__name__


def deep_dump(node) -> str:
    # the dump recurses once per node; only it runs under a raised limit, so that the limit the
    # parser and the synthesizer see stays the one of the reference
    from refinery.lib.tools import RecursionDepth
    with RecursionDepth(200000):
        return dump(node)


def opt(node) -> str:
    return 'None' if node is None else dump(node)


# ---------------------------------------------------------------------------------------------
# framed calls: the depth at which parse_formula / synthesize_formula are called is fixed
# ---------------------------------------------------------------------------------------------

def _frame3(f, *a):
    return f(*a)


def _frame2(f, *a):
    return _frame3(f, *a)


def framed(f, *a):
    # <module>, main, the generator function, framed, _frame2, _frame3 -> f is 7 deep; the
    # Rust side counts the frames below the call (PARSE_BASE_FRAMES / SYNTH_BASE_FRAMES)
    return _frame2(f, *a)


def synth_record(expr, intl) -> dict:
    try:
        text = framed(synthesize_formula, expr, intl)
    except RecursionError:
        return {'synth_error': 'RecursionError'}
    except Exception as e:  # noqa
        return {'synth_error': type(e).__name__}
    return {'synth': J(text)}


# ---------------------------------------------------------------------------------------------
# common.py
# ---------------------------------------------------------------------------------------------

def call(f, *a):
    try:
        return {'out': f(*a)}
    except Exception as e:  # noqa
        return {'error': type(e).__name__}


def gen_common(rng: random.Random) -> list[dict]:
    out = []
    refs = [
        'A1', 'B12', 'a1', 'Z99', 'AA1', 'az10', 'ZZ1', 'AAA1', 'XFD1048576', 'A0', 'A', '1', '',
        'A1B', '$A$1', 'A-1', 'A 1', 'A1\n', 'A1\n\n', ' A1', 'A01', 'A00', 'B\u0661\u0662',
        'B\u00b2', 'ABCDEFGHIJ1', 'A1.5', 'Ä1', 'A\uff11',
    ]
    for _ in range(150):
        letters = ''.join(rng.choice('ABCXYZabcxyz') for _ in range(rng.randint(1, 4)))
        digits = str(rng.randint(0, 10 ** rng.randint(1, 8)))
        refs.append(letters + digits)
    for r in refs:
        rec = call(common.ref2rc, r)
        if 'out' in rec:
            rec['out'] = list(rec['out'])
        out.append({'fn': 'ref2rc', 'in': J(r), **rec})
    cols = list(range(0, 800)) + [16383, 16384, 16385, 18278, 18279, 475254, 475255, 10 ** 9]
    for c in cols:
        out.append({'fn': 'column_letters', 'in': c, 'out': common.column_letters(c)})
    for r, c in [(1, 1), (0, 1), (1, 0), (-1, 5), (5, -1), (12, 2), (1048576, 16384), (7, 27)]:
        out.append({'fn': 'rc2ref', 'in': [r, c], **call(common.rc2ref, r, c)})
    serials: list = [
        0, 1, 2, 59, 60, 61, 0.5, 0.25, 0.999999, 0.9999999999, 1.5, 59.999, 60.5, -1, -0.5,
        -693593, -693594, 2958465, 2958466, 1e10, -1e10, 1e300, float('nan'), float('inf'),
        float('-inf'), 0.0, -0.0, 43831, 43831.75, 36526.000011574, 1e-9, 0.99999999999999,
        2958465.9999999, 1462, 1461.5, 1000000000, 999999999,
    ]
    for _ in range(300):
        serials.append(round(rng.uniform(-800000, 3000000), rng.randint(0, 9)))
    for _ in range(50):
        serials.append(rng.randint(-800000, 3000000))
    for s in serials:
        for mode in (False, True):
            try:
                v = common.serial_to_datetime(s, mode)
                rec = {'out': str(v)}
            except Exception as e:  # noqa
                rec = {'error': type(e).__name__}
            key = {'float': repr(float(s))} if isinstance(s, float) else {'int': s}
            out.append({'fn': 'serial_to_datetime', 'in': key, 'mode': mode, **rec})
            cell = common.date_cell(3, 4, s, mode)
            out.append({'fn': 'date_cell', 'in': key, 'mode': mode, 'kind': cell.kind.name,
                        'value': repr(cell.value)})
            if 'out' in rec:
                v = common.serial_to_datetime(s, mode)
                back = common.datetime_to_serial(v, mode)
                out.append({'fn': 'datetime_to_serial', 'in': str(v), 'time': isinstance(v, datetime.time),
                            'mode': mode, 'out': repr(back)})
    for _ in range(300):
        y = rng.randint(1, 9999)
        dt = datetime.datetime(y, rng.randint(1, 12), rng.randint(1, 28), rng.randint(0, 23),
                               rng.randint(0, 59), rng.randint(0, 59), rng.choice([0, 0, rng.randint(0, 999999)]))
        for mode in (False, True):
            out.append({'fn': 'datetime_to_serial', 'in': str(dt), 'time': False, 'mode': mode,
                        'out': repr(common.datetime_to_serial(dt, mode))})
    for t in ['00:00:00', '12:00:00', '23:59:59.999999', '06:30:15.123456', '00:00:00.000999']:
        v = datetime.time.fromisoformat(t)
        out.append({'fn': 'datetime_to_serial', 'in': str(v), 'time': True, 'mode': False,
                    'out': repr(common.datetime_to_serial(v, False))})
    rks = [bytes(4), b'\x01\x00\x00\x00', b'\x02\x00\x00\x00', b'\x03\x00\x00\x00', b'\xfe\xff\xff\xff',
           b'\xff\xff\xff\xff', b'\x00\x00\xf0\x3f', b'\x01\x00\xf0\x3f', b'\x06\x00\x00\x00',
           b'\x07\x01\x00\x80', b'\x00\x00\xf0\x7f', b'\x00\x00\xf8\x7f']
    for _ in range(400):
        rks.append(bytes(rng.randrange(256) for _ in range(4)))
    for rk in rks:
        out.append({'fn': 'decode_rk', 'in': rk.hex(), 'out': repr(common.decode_rk(rk))})
    fmts = [
        'General', 'GENERAL', 'general', '@', '0.00E+00', '##0.0E+0', 'yyyy-mm-dd', 'd/m/yy',
        'h:mm:ss', '[h]:mm', '0.00', '#,##0', '"y"0', '\\d0', '_d0', '*d0', 'dd0', 'd00', 'dd00',
        '[Red]0', '[$-409]mmmm d, yyyy', 'mm:ss.0', '"date" yyyy', '[a[b]0', '[unclosed yyyy',
        'yyyy"unterminated', '', ' ', 'MMM', 'ss??', '0;[Red]-0', 'm/d/yyyy h:mm AM/PM', 'e',
        '[[d]]', ']d[', 'General;', 'd\\', '"',
    ]
    for _ in range(300):
        fmts.append(''.join(rng.choice('ymdhsYMDHS0#?"\\_*[]$-+/(): @Ge.,;') for _ in range(rng.randint(0, 12))))
    for f in fmts:
        out.append({'fn': 'is_date_format_string', 'in': J(f), 'out': common.is_date_format_string(f)})
    for i in range(-2, 200):
        out.append({'fn': 'is_builtin_date_format', 'in': i, 'out': common.is_builtin_date_format(i)})
    xs = ['plain', '_x000D_', '_x005F_x000F_', '_x00410_', '_xD83D_', '_x0041', 'a_x0042_c_x0043_',
          '_X0041_', '_xg041_', '__x0041__', '_x_x0041_', '_xFFFF_', '_xDC80_x', '']
    for x in xs:
        out.append({'fn': 'decode_xstring', 'in': J(x), 'out': J(common.decode_xstring(x))})
    for tag in ['{ns}tag', 'tag', '{a}{b}c', '}x', '{x}', '']:
        out.append({'fn': 'local_name', 'in': J(tag), 'out': J(common.local_name(tag))})
    return out


# ---------------------------------------------------------------------------------------------
# parse + synth
# ---------------------------------------------------------------------------------------------

FIXED_FORMULAS = [
    '', ' ', '=', '==', '== broken', '(', ')', ';', '<', '>', '.5', '.5+.5', '1', '1.50', '1e3',
    '1E3', '1e+3', '1e-3', '1.', '1.e5', '1e', '1e+', '00', '007', '0.0', '1e400', '-1e400',
    '123456789012345678901234567890', '1.0e20', '1e22', '1e23', '9007199254740993',
    '=$A$1+$B1+C$1', '=(1+2)*3', '=(1+2)+3', '=(A1 B1)', '=(A1,B1)', '=(A1:B2,C1:D2)',
    '=-(2%)', '=-(2^2)', '=-2%', '=-2^2%', '=-2^2', '=.5', '=1+(2+3)', '=1+2*3', '=1+2*3^4%*5',
    '=1,', '=1.50', '=1.5e3', '=1e3', '=2^(3^2)', '=2^-2', '=2^3^2', '=2^4%', '=A1 - B1',
    '=A1 -B1', '=A1 B1', '=A1&"x"&B1', '=A1,', '=A1-B1', '=A1:B2 C1:D2', '=A1<>B1', '=A1<B1',
    '=A1=EXEC(4)', '=A1>=B1', '=FALSE', '=IF(,A1,)', '=IF(A1,,B1)', '=IF(a,,b)', '=NOT(A1=1)',
    '=R1C1()', '=R1C2', '=R<1>C<-1>', '=RC', '=R[1]C[-1]', '=SUM($A:$C)', '=SUM(1:3)',
    '=SUM(A1,B1', '=SUM(A1,B1)', '=SUM(A1,B1,C1)', '=SUM(A1;B1)', '=SUM(A:A)', '=SUM(A:C)',
    '=SUM(Sheet1!A:C)', '=SUMXMY2', '=Sheet1!A1', '=Sheet1:Sheet2!A1', '=TRUE', '=_xlfn.SUM(A1)',
    '=x.y!foo', '={-1,"x";TRUE,#REF!}', '={1,2;3,4}', '={1}', '={name}', 'CHAR(', 'Doc1',
    'IF(a,,b)', 'R1C1X', 'R1C2', 'R<1>C<-1>', 'RC', 'R[1]C[-1]', 'SUM', 'SUM(A1,B1)',
    'SUM(A1;B1)', 'SUMXMY2', 'Sheet1!A1', 'Sheet1:Sheet2!A1', 'TRUE5', '_xlfn.SUM',
    '_xlnm.Print_Area', "'My Sheet'!A1", "'My''Sheet'!A1", "='Doc1'!AJ102()", "='My Sheet'!A1",
    "='My Sheet':'Your Sheet'!A1", "='My''Sheet'!A1", "='unterminated", '="#REF!"', '="a""b"',
    '=#N/A', '=#n/a', '=#DIV/0!', '=#div/0!', '=#VALUE!', '=#REF!', '=#NAME?', '=#NUM!',
    '=#NULL!', '=#GETTING_DATA', '=#getting_data', '=#BOGUS', '=#', '="unterminated',
    '="a""', '="a""b', '="a""b""c', '=""', '=""""', '="x"&"y', '=!A1', '=!foo', '=!TRUE', '=!',
    "=''!A1", "=''''!A1", '=Sheet1!', '=Sheet1:!A1', '=Sheet1:Sheet2', '=A1:B2:C3', '=1:3',
    '=A:C', '=A1:1', '=1:A1', '=foo:bar', '=ABCD:EF', '=A:B1', '=R1C1:R2C2', '=r1c1', '=rc',
    '=R', '=C', '=RC1', '=R1C', '=R[1]C', '=RC[1]', '=R[x]C', '=R[1C', '=R[]C', '=R[ 1 ]C',
    '=R[+1]C', '=R[1_0]C', '=R[-0]C', '=R0C0', '=R00C00', '=R1C1A', '=R1C1.', '=R1C1?',
    '=R\u00b2C', '=R\u0661C1', '=A\u0661', '=\u0661\u0662', '=\u0661.\u0662', '=\u00b2',
    '=R1C1 R2C2', '=SUM (A1)', '=SUM( A1 , B1 )', '= 1 + 2 ', '=\t1\n+\r2', '=1  2', '=A1  B1',
    '=A1 (B1)', '=A1 "x"', '=A1 #REF!', '=A1 {1}', '=A1 $A$1', "=A1 'S'!A1", '=A1 .5',
    '=A1 -1', '=A1 +1', '=-A1 B1', '=A1 B1 C1', '=(A1 B1,C1)', '=((A1,B1),C1)', '=(A1,(B1,C1))',
    '=SUM((A1,B1))', '=(1,2,3)', '=(,)', '=(1,)', '=()', '=F()', '=F(,)', '=F(,,)', '=F( )',
    '=F(1,)', '=F(,1)', '=F((1))', '=F(G(H(1)))', '=F(1)(2)', '=A1()', '=$A$1()', '=Sheet1!x()',
    '=Sheet1!x', '=Sheet1!x(1,2)', '=1%%', '=1 %', '=--1', '=+-1', '=-+-1', '=- 1', '=1--1',
    '=1-+1', '=1^-2^3', '=1^2^3^4', '=1-2-3', '=1-(2-3)', '=(1-2)-3', '=1/2/3', '=1/(2/3)',
    '=1&2&3', '=1&(2&3)', '=1=2=3', '=1=(2=3)', '=1<2<>3', '=1<=2>=3', '=a<=b', '=a>=b',
    '=a<>b', '=a=<b', '=a=>b', '=a><b', '={1,2', '={1;}', '={;1}', '={1,,2}', '={-"x"}',
    '={- 1}', '={+1}', '={+.5}', '={-.5e3}', '={true}', '={True,fAlSe}', '={TRUEx}', '={TRUE.}',
    '={TRUE1}', '={FALSE?}', '={FAL\u017fE}', '={TRUE }', '={ 1 }', '={1 ,2 ;3}', '={#N/A}',
    '={#n/a,#ref!}', '={"a""b"}', '={1}{2}', '={A1}', '={1+1}', '={{1}}', '=TRUE()', '=true',
    '=True(1)', '=FALSE.X', '=TRUEX', '=_', '=\\', '=\\a', '=_a.b', '=a?b', '=?', '=.', '=..',
    '=.a', '=a.', '=A1.', '=A1?', '=A1_', '=$A1$', '=$$A1', '=A$$1', '=$A', '=A$', '=ABCD1',
    '=ABC1', '=XFD1048576', '=XFE1', '=$XFD$1', '=AAAA1', '=A0', '=A99999999999999999999999',
    '=R99999999999999999999999C', '=R[99999999999999999999]C', '=1E3', '=1e3e3', '=1.2.3',
    '=1..2', '=.1.2', '=a b', '=a  b', '=a\tb', '=a\nb', '=a\u3000b', '=\u3000a', '=a\u3000',
    '\u3000=1\u3000', '= =1', '=1=', '=1+', '=+', '=-', '=%', '=1 +', '=(1', '=1)', '=((1)',
    '=F(1', '=F(1,', '=F(1,2', "='a'", "='a'!", "='a'!1", "='a'!A1:'b'!B2", "='a':b!A1",
    "=a:'b'!A1", "=a:'b!A1", "='a''", "=''", "='''", '=Sheet1!A1:Sheet2!B2', '=Sheet1!A1:B2',
    '=Sheet1!$A$1:$B$2', '=Sheet1!R1C1', '=Sheet1!RC[1]', '=[1]Sheet1!A1', '=A1:B2!C3',
    '=A1!B2', '=1!A1', '="s"!A1', '=SUM(A1:A10)/COUNT(A1:A10)', '=IF(A1>0,"pos",IF(A1<0,"neg","zero"))',
    '=VLOOKUP(A1,Sheet2!$A$1:$C$100,3,FALSE)', '=CHAR(65)&CHAR(66)', '=EXEC("calc.exe")',
    '=FORMULA("=1",R1C1)', '=GOTO(R[1]C)', '=HALT()', '=RETURN(A1)', '=CALL("kernel32","WinExec","JCJ","cmd",0)',
    '=REGISTER("a","b","c","d",,1,9)', '=SET.NAME("x",1)', '=x=1', '=_xlfn.CONCAT(A1,B1)',
    '=_xlnm._FilterDatabase', '=a1', '=b2:c3', '=$a$1', '=F(a,b;c)', '=1;2', '={1;2}',
    '=AND(TRUE,FALSE)', '=ROUND(1.2345,2)', '=-(-(-1))', '=(((((1)))))', '=1%^2', '=-1%',
    '=(-1)%', '=-(1%)', '=1^2%', '=(1^2)%', '=2^(-1)', '=-2^-2', '=A1:B1:C1', '=A1 B1:C1',
    '=(A1 B1):C1', '=A1:(B1 C1)', '=(A1:B1) C1', '=A1&B1=C1', '=A1=(B1&C1)', '=(A1=B1)&C1',
]


INTERNATIONALS = [
    None,
    International(';', '[', ']'),
    International(',', '<', '>'),
    International(';', '(', ')'),
    International(';', '{', '}'),
    # an empty list separator makes the reference loop forever on an unclosed call
    # (temp/bugs/office-formula.md), so it is not part of the vectors
    International('::', '[', ']'),
    International(',', '[', '['),
    International(',', '', ''),
]


def random_formula(rng: random.Random, depth: int = 0) -> str:
    atoms = [
        lambda: str(rng.randint(0, 1000)),
        lambda: F'{rng.random() * 100:.{rng.randint(0, 4)}f}',
        lambda: rng.choice(['1e3', '.5', '2.', '1E-2', '0', '00', '1e', '1.2.3']),
        lambda: '"' + ''.join(rng.choice('ab "x,;()') for _ in range(rng.randint(0, 4))) + '"',
        lambda: rng.choice(['TRUE', 'FALSE', 'true', 'False', 'TRUEx']),
        lambda: rng.choice(['#N/A', '#REF!', '#DIV/0!', '#VALUE!', '#NAME?', '#NUM!', '#NULL!', '#x']),
        lambda: rng.choice(['', '$']) + rng.choice(['A', 'B', 'Z', 'AA', 'XFD', 'abc', 'ABCD']) + rng.choice(['', '$']) + str(rng.randint(0, 99999)),
        lambda: rng.choice(['R', 'r']) + rng.choice(['', str(rng.randint(0, 99)), F'[{rng.randint(-9, 9)}]']) + rng.choice(['C', 'c']) + rng.choice(['', str(rng.randint(0, 99)), F'[{rng.randint(-9, 9)}]']),
        lambda: rng.choice(['foo', 'x', '_xlfn.X', 'a.b', 'name?', '\\n', 'Sheet1']),
        lambda: rng.choice(['Sheet1!', "'My Sheet'!", 'A:B!', "'it''s'!", '!', 'S1:S2!']) + rng.choice(['A1', 'RC', 'nm', '$B$2']),
        lambda: '{' + ';'.join(','.join(rng.choice(['1', '-2', '"s"', 'TRUE', '#N/A', '+3', '.5']) for _ in range(rng.randint(1, 3))) for _ in range(rng.randint(1, 3))) + '}',
    ]
    if depth > 4 or rng.random() < 0.35:
        return rng.choice(atoms)()
    choice = rng.randrange(6)
    sp = lambda: rng.choice(['', '', '', ' ', '  ', '\t'])  # noqa
    if choice == 0:
        op = rng.choice(['+', '-', '*', '/', '^', '&', '=', '<>', '<', '<=', '>', '>=', ':', ' ', ','])
        return random_formula(rng, depth + 1) + sp() + op + sp() + random_formula(rng, depth + 1)
    if choice == 1:
        return rng.choice(['-', '+']) + sp() + random_formula(rng, depth + 1)
    if choice == 2:
        return random_formula(rng, depth + 1) + '%'
    if choice == 3:
        return '(' + sp() + random_formula(rng, depth + 1) + sp() + ')'
    if choice == 4:
        name = rng.choice(['SUM', 'IF', 'CHAR', 'F', 'A1', 'R1C1', 'Sheet1!f', 'x.y'])
        args = [rng.choice(['', random_formula(rng, depth + 1)]) for _ in range(rng.randint(0, 3))]
        return name + '(' + rng.choice([',', ';']).join(args) + ')'
    return random_formula(rng, depth + 1) + rng.choice([',', ';', ' ']) + random_formula(rng, depth + 1)


def mutate(rng: random.Random, text: str) -> str:
    if not text:
        return text
    chars = list(text)
    for _ in range(rng.randint(1, 3)):
        k = rng.randrange(len(chars) + 1)
        op = rng.randrange(3)
        if op == 0 and chars:
            del chars[min(k, len(chars) - 1)]
        elif op == 1:
            chars.insert(k, rng.choice('()",;:!$#{}[]\' =+-%&^*/.e0123456789RCAZ_\\?\t\u0661\u00b2\u017f\u0131'))
        else:
            chars = chars[:k]
    return ''.join(chars)


def nested(shape: str, n: int) -> str:
    if shape == 'paren':
        return '=' + '(' * n + '1' + ')' * n
    if shape == 'paren_ref':
        return '=' + '(' * n + "'S h'!A1" + ')' * n
    if shape == 'paren_call':
        return '=' + '(' * n + 'F()' + ')' * n
    if shape == 'paren_str':
        return '=' + '(' * n + '"x"' + ')' * n
    if shape == 'paren_r1c1':
        return '=' + '(' * n + 'R[1]C[1]' + ')' * n
    if shape == 'paren_array':
        return '=' + '(' * n + '{1,-2}' + ')' * n
    if shape == 'unary':
        return '=' + '-' * n + '1'
    if shape == 'unary_ref':
        return '=' + '-' * n + 'A1'
    if shape == 'call':
        return '=' + 'F(' * n + '1' + ')' * n
    if shape == 'call_name':
        return '=' + 'F(' * n + 'x' + ')' * n
    if shape == 'mixed':
        return '=' + '(-F(' * n + '1' + '))' * n
    if shape == 'concat':
        return '=' + '&'.join(['1'] * n)
    if shape == 'pow':
        return '=' + '^'.join(['2'] * n)
    if shape == 'percent':
        return '=1' + '%' * n
    if shape == 'isect':
        return '=' + ' '.join(['A1'] * n)
    if shape == 'range':
        return '=' + ':'.join(['A1'] * n)
    if shape == 'union':
        return '=(' + ','.join(['A1'] * n) + ')'
    if shape == 'paren_sub':
        return '=' + '(1-' * n + '1' + ')' * n
    raise ValueError(shape)


def parse_outcome(text, intl):
    expr = framed(parse_formula, text, intl)
    return expr


def threshold(shape: str) -> int:
    lo, hi = 1, 4000
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if isinstance(parse_outcome(nested(shape, mid), None), XlUnparsedFormula):
            hi = mid - 1
        else:
            lo = mid
    return lo


def synth_threshold(shape: str, start: int) -> int:
    lo, hi = 1, start
    while lo < hi:
        mid = (lo + hi + 1) // 2
        expr = parse_outcome(nested(shape, mid), None)
        if isinstance(expr, XlUnparsedFormula):
            hi = mid - 1
            continue
        if 'synth_error' in synth_record(expr, None):
            hi = mid - 1
        else:
            lo = mid
    return lo


def parse_record(text: str, intl) -> dict:
    expr = parse_outcome(text, intl)
    rec = {'text': J(text), 'intl': None if intl is None else list(intl), 'dump': deep_dump(expr)}
    rec.update(synth_record(expr, intl))
    if not isinstance(expr, XlUnparsedFormula) and 'synth' in rec:
        # the round trip: the printed text read back
        again = parse_outcome(json.loads(rec['synth']), intl)
        rec['again'] = deep_dump(again)
    return rec


def gen_parse(rng: random.Random) -> list[dict]:
    out = []
    texts = list(FIXED_FORMULAS)
    for _ in range(2500):
        texts.append(random_formula(rng))
    for _ in range(1500):
        texts.append(mutate(rng, rng.choice(texts)))
    for _ in range(300):
        texts.append('=' + random_formula(rng))
    seen = set()
    for text in texts:
        if text in seen:
            continue
        seen.add(text)
        out.append(parse_record(text, None))
    for intl in INTERNATIONALS[1:]:
        for text in FIXED_FORMULAS[:400:2] + texts[600:900]:
            out.append(parse_record(text, intl))
    shapes = ['paren', 'paren_ref', 'paren_call', 'paren_str', 'paren_r1c1', 'paren_array', 'unary',
              'unary_ref', 'call', 'call_name', 'mixed', 'paren_sub']
    for shape in shapes:
        t = threshold(shape)
        print(F'parse threshold {shape}: {t}', file=sys.stderr)
        for n in (t - 1, t, t + 1, t + 2):
            out.append(parse_record(nested(shape, n), None))
    for shape in ['concat', 'pow', 'percent', 'isect', 'range', 'union', 'unary']:
        t = synth_threshold(shape, 4000)
        print(F'synth threshold {shape}: {t}', file=sys.stderr)
        for n in (t - 1, t, t + 1):
            out.append(parse_record(nested(shape, n), None))
    return out


# ---------------------------------------------------------------------------------------------
# RPN
# ---------------------------------------------------------------------------------------------

class Context:
    """
    A workbook stand-in with the resolution rules of the real readers.
    """

    def __init__(self, names, extern, sheets):
        self.names = names
        self.extern = extern
        self.sheets = sheets

    def record(self):
        return {'names': self.names, 'extern': self.extern, 'sheets': self.sheets}

    def defined_name(self, index):
        if not 1 <= index <= len(self.names):
            raise RpnError(F'the name index {index} does not exist')
        name, sheet = self.names[index - 1]
        return XlDefinedName(name=name, sheet=sheet)

    def extern_sheets(self, ixti):
        if not 0 <= ixti < len(self.extern):
            raise RpnError(F'the extern-sheet index {ixti} does not exist')
        return tuple(self.extern[ixti])

    def sheet_span(self, first, last):
        if not 0 <= first <= last < len(self.sheets):
            raise RpnError(F'the sheet span {first}..{last} does not exist')
        if first == last:
            return (self.sheets[first],)
        return (self.sheets[first], self.sheets[last])


CONTEXT = Context(
    [['Auto_Open', None], ['local', 'Sheet2'], ['_xlfn.F', None], ['x y', 'My Sheet']],
    [['Sheet1'], ['Sheet1', 'Sheet3'], ["it's"], ['My Sheet']],
    ['Sheet1', 'Sheet2', 'My Sheet'],
)

VERSIONS = [21, 30, 40, 45, 50, 80]


def u8(x):
    return struct.pack('<B', x & 0xFF)


def u16(x):
    return struct.pack('<H', x & 0xFFFF)


def u32(x):
    return struct.pack('<I', x & 0xFFFFFFFF)


def f64(x):
    return struct.pack('<d', x)


class Builder:
    """
    Writes token operands in the layout of one family: `version` is a BIFF version or None for
    XLSB.
    """

    def __init__(self, version, rng):
        self.v = version
        self.rng = rng

    @property
    def xlsb(self):
        return self.v is None

    def cls(self, base):
        # operand tokens get a random value class
        if base >= 0x20:
            return base + self.rng.choice([0, 0x20, 0x40])
        return base

    def string(self, text, wide=None):
        if self.xlsb:
            return u8(0x17) + u16(len(text)) + text.encode('utf-16le')
        if self.v >= 80:
            if wide is None:
                wide = any(ord(c) > 255 for c in text)
            if wide:
                return u8(0x17) + u8(len(text)) + b'\x01' + text.encode('utf-16le')
            return u8(0x17) + u8(len(text)) + b'\x00' + text.encode('latin-1')
        data = text.encode('cp1252', errors='replace')
        return u8(0x17) + u8(len(data)) + data

    def integer(self, n):
        return u8(0x1E) + u16(n)

    def number(self, x):
        return u8(0x1F) + f64(x)

    def boolean(self, b):
        return u8(0x1D) + u8(b)

    def error(self, code):
        return u8(0x1C) + u8(code)

    def func(self, fid):
        if self.v is not None and self.v < 40:
            return u8(self.cls(0x21)) + u8(fid)
        return u8(self.cls(0x21)) + u16(fid)

    def funcvar(self, fid, argc, prompt=False):
        a = (argc & 0x7F) | (0x80 if prompt else 0)
        if self.v is not None and self.v < 40:
            return u8(self.cls(0x22)) + u8(a) + u8(fid)
        return u8(self.cls(0x22)) + u8(a) + u16(fid)

    def name(self, index):
        if self.xlsb:
            return u8(self.cls(0x23)) + u16(index) + b'\0\0'
        if self.v >= 80:
            return u8(self.cls(0x23)) + u32(index)
        pad = 5 if self.v < 30 else 8 if self.v < 50 else 12
        return u8(self.cls(0x23)) + u16(index) + bytes(pad)

    def ref_payload(self, row, col, rr, rc):
        if self.xlsb:
            return u32(row) + u16((col & 0x3FFF) | (0x8000 if rr else 0) | (0x4000 if rc else 0))
        if self.v >= 80:
            return u16(row) + u16((col & 0xFF) | (0x8000 if rr else 0) | (0x4000 if rc else 0))
        return u16((row & 0x3FFF) | (0x8000 if rr else 0) | (0x4000 if rc else 0)) + u8(col)

    def area_payload(self, r1, r2, c1, c2, f1, f2):
        if self.xlsb:
            return u32(r1) + u32(r2) + u16((c1 & 0x3FFF) | f1) + u16((c2 & 0x3FFF) | f2)
        if self.v >= 80:
            return u16(r1) + u16(r2) + u16((c1 & 0xFF) | f1) + u16((c2 & 0xFF) | f2)
        return u16((r1 & 0x3FFF) | f1) + u16((r2 & 0x3FFF) | f2) + u8(c1) + u8(c2)

    def ref(self, row, col, rr=False, rc=False, n=False):
        return u8(self.cls(0x2C if n else 0x24)) + self.ref_payload(row, col, rr, rc)

    def area(self, r1, r2, c1, c2, f1=0, f2=0, n=False):
        return u8(self.cls(0x2D if n else 0x25)) + self.area_payload(r1, r2, c1, c2, f1, f2)

    def sheets3d(self, ixti=0, ext=-1, first=0, last=0):
        if self.xlsb or self.v >= 80:
            return u16(ixti)
        return struct.pack('<h', ext) + bytes(8) + u16(first) + u16(last)

    def ref3d(self, row, col, rr=False, rc=False, **kw):
        return u8(self.cls(0x3A)) + self.sheets3d(**kw) + self.ref_payload(row, col, rr, rc)

    def area3d(self, r1, r2, c1, c2, f1=0, f2=0, **kw):
        return u8(self.cls(0x3B)) + self.sheets3d(**kw) + self.area_payload(r1, r2, c1, c2, f1, f2)

    def referr(self, token):
        base = {0x2A: 'r', 0x2B: 'a', 0x3C: 'r3', 0x3D: 'a3'}[token]
        if self.xlsb:
            size = {'r': 6, 'a': 12, 'r3': 8, 'a3': 14}[base]
        elif self.v >= 80:
            size = {'r': 4, 'a': 8, 'r3': 6, 'a3': 10}[base]
        else:
            size = {'r': 3, 'a': 6, 'r3': 17, 'a3': 20}[base]
        return u8(self.cls(token)) + bytes(self.rng.randrange(256) for _ in range(size))

    def attr(self, grbit, data=0, table=()):
        w = u8 if (self.v is not None and self.v < 30) else u16
        return u8(0x19) + u8(grbit) + w(data) + b''.join(w(t) for t in table)

    def mem(self, token, inner=b''):
        if self.xlsb:
            if token == 0x26:
                return u8(self.cls(token)) + bytes(4) + u16(len(inner)) + (u16(0) if inner else b'')
            if token in (0x27, 0x28):
                return u8(self.cls(token)) + bytes(4) + u16(len(inner)) + inner
            return u8(self.cls(token)) + u16(len(inner)) + inner
        old = self.v < 30
        if token == 0x26:
            return u8(self.cls(token)) + (bytes(3) + u8(len(inner)) if old else bytes(4) + u16(len(inner)))
        if token in (0x27, 0x28):
            return u8(self.cls(token)) + bytes(4 if old else 6)
        return u8(self.cls(token)) + (u8(len(inner)) if old else u16(len(inner)))

    def memfunc(self, size=0):
        if self.xlsb:
            return u8(self.cls(0x29)) + u16(size) + bytes(size)
        if self.v < 30:
            return u8(self.cls(0x29)) + u8(size)
        return u8(self.cls(0x29)) + u16(size)

    def array(self, rows):
        # XLSB only: the constants inside the token stream
        cols = len(rows[0])
        out = u8(self.cls(0x20)) + u8(cols & 0xFF) + u16(len(rows))
        for row in rows:
            for item in row:
                if isinstance(item, str):
                    out += u8(2) + u16(len(item)) + item.encode('utf-16le')
                else:
                    out += u8(1) + f64(item)
        return out


FUNC_FIXED = sorted(k for k, (n, lo, hi) in BUILTIN_FUNCTIONS.items() if lo == hi and lo >= 0)
FUNC_VAR = sorted(k for k, (n, lo, hi) in BUILTIN_FUNCTIONS.items() if lo != hi)


def structured_streams(b: Builder, rng: random.Random) -> list[bytes]:
    v = b.v
    s = []
    # literals
    s += [b.integer(0), b.integer(1), b.integer(65535), b.number(1.0), b.number(1.5), b.number(-0.0),
          b.number(1e300), b.number(1e16), b.number(1e-7), b.number(float('inf')), b.number(float('-inf')),
          b.number(float('nan')), b.number(123456789.125), b.number(2.0 ** 70), b.boolean(0), b.boolean(1),
          b.boolean(7)]
    s += [b.error(c) for c in (0, 7, 15, 23, 29, 36, 42, 43, 1, 255)]
    s += [b.string(''), b.string('abc'), b.string('a"b'), b.string('\xe9t\xe9'), b.string('\u20ac\u4e2d')]
    if b.xlsb or v >= 80:
        s.append(u8(0x17) + u8(1) + b'\x01' + b'\x00\xd8')  # lone surrogate: does not decode
        s.append(u8(0x17) + u8(2) + b'\x01' + b'\x3d\xd8\x00\xde')
    if b.xlsb:
        s.append(u8(0x17) + u16(1) + b'\x00\xdc')
    if v is not None and v < 80:
        s.append(u8(0x17) + u8(3) + b'\x81\x8d\x41')  # undefined in cp1252
    # operators
    for op in range(0x03, 0x12):
        s.append(b.integer(1) + b.integer(2) + u8(op))
        s.append(b.ref(0, 0) + b.ref(1, 1) + u8(op))
    for op in (0x12, 0x13, 0x14, 0x15):
        s.append(b.integer(3) + u8(op))
        s.append(b.integer(3) + b.integer(4) + u8(0x03) + u8(op))
    s.append(u8(0x16))
    # precedence shapes the synthesizer has to parenthesize
    for a, c in [(0x03, 0x05), (0x05, 0x03), (0x04, 0x04), (0x07, 0x07), (0x08, 0x0B), (0x0B, 0x08), (0x10, 0x11)]:
        s.append(b.integer(1) + b.integer(2) + u8(a) + b.integer(3) + u8(c))
        s.append(b.integer(1) + b.integer(2) + b.integer(3) + u8(a) + u8(c))
    s.append(b.integer(1) + u8(0x13) + b.integer(2) + u8(0x07))
    s.append(b.integer(1) + b.integer(2) + u8(0x07) + u8(0x13))
    s.append(b.integer(1) + u8(0x14) + u8(0x13))
    s.append(b.integer(1) + u8(0x13) + u8(0x14))
    s.append(b.integer(1) + b.integer(2) + u8(0x10) + b.integer(3) + u8(0x10))
    s.append(b.integer(1) + b.integer(2) + u8(0x10) + u8(0x15))
    s.append(b.integer(1) + b.integer(2) + u8(0x10) + u8(0x13))
    # references
    for row, col, rr, rc in [(0, 0, False, False), (0, 0, True, True), (5, 3, True, False), (65535, 255, False, True),
                             (16383, 255, True, True), (0x2000, 0x80, True, True), (0x3FFF, 0xFF, True, False)]:
        s.append(b.ref(row, col, rr, rc))
        s.append(b.ref(row, col, rr, rc, n=True))
        s.append(b.area(row, row + 1, col, col, 0xC000 if rr else 0, 0x4000 if rc else 0))
        s.append(b.area(row, row, col, col, 0xC000, 0xC000, n=True))
    if b.xlsb:
        s.append(b.ref(1048575, 16383, True, True))
        s.append(b.ref(0xFFFFFFFF, 0x3FFF))
        s.append(b.area(0, 1048575, 0, 16383, 0x8000, 0x4000))
    # 3-D references
    if b.xlsb or v >= 80:
        for ixti in range(5):
            s.append(b.ref3d(2, 2, ixti=ixti))
            s.append(b.area3d(0, 9, 0, 3, 0xC000, 0, ixti=ixti))
    else:
        for ext, first, last in [(-1, 0, 0), (-1, 0, 2), (-1, 1, 1), (-1, 2, 0), (-1, 0, 5), (1, 0, 0), (0, 0, 0),
                                 (-1, 0xFFFF, 0xFFFF), (-1, 0xFFFE, 0xFFFE), (-1, 0xFFFF, 0xFFFE)]:
            s.append(b.ref3d(2, 2, ext=ext, first=first, last=last))
            s.append(b.area3d(0, 9, 0, 3, 0xC000, 0x4000, ext=ext, first=first, last=last))
    for token in (0x2A, 0x2B, 0x3C, 0x3D):
        s.append(b.referr(token))
    # names
    for index in (0, 1, 2, 3, 4, 5, 70000):
        s.append(b.name(index))
    # calls
    for fid in FUNC_FIXED[:: max(1, len(FUNC_FIXED) // 60)] + [0x22, 0x23, 0x13, 0x01, 0x8060, 0x57, 0x7A, 0xC9, 0xCA, 0xFFFF]:
        entry = BUILTIN_FUNCTIONS.get(fid)
        lo = entry[1] if entry else 1
        args = b''.join(b.integer(k) for k in range(max(lo, 0)))
        s.append(args + b.func(fid))
    for fid in FUNC_VAR[:: max(1, len(FUNC_VAR) // 60)] + [0x00, 0x04, 0x01, 0x8000, 0x57, 0x7A, 0xC9, 0xFFFE]:
        entry = BUILTIN_FUNCTIONS.get(fid)
        lo, hi = (entry[1], entry[2]) if entry else (0, 3)
        for argc in {max(lo, 0), max(hi, 0), max(lo - 1, 0), hi + 1, 3}:
            args = b''.join(b.integer(k) for k in range(argc))
            s.append(args + b.funcvar(fid, argc))
            s.append(args + b.funcvar(fid, argc, prompt=True))
    for fid in (0xFF, 0x80FF):
        s.append(b.string('MyMacro') + b.integer(1) + b.funcvar(fid, 2))
        s.append(b.ref(3, 4) + b.funcvar(fid, 1))
        s.append(b.ref(3, 4, True, True, n=True) + b.integer(9) + b.funcvar(fid, 2))
        s.append(b.name(1) + u8(0x16) + b.integer(9) + b.funcvar(fid, 3))
        s.append(b.integer(1) + b.funcvar(fid, 1))
        s.append(b.funcvar(fid, 0))
        s.append(b.integer(1) + b.integer(2) + u8(3) + b.funcvar(fid, 1))
    s.append(u8(0x16) + b.integer(1) + u8(0x16) + b.funcvar(0x01, 3))
    # attr
    s.append(b.integer(1) + b.attr(0x10))
    s.append(b.attr(0x10))
    s.append(b.integer(1) + b.attr(0x01))
    s.append(b.integer(1) + b.attr(0x40, 0x0102))
    s.append(b.integer(1) + b.attr(0x20))
    s.append(b.integer(1) + b.attr(0x02, 7) + b.integer(2) + b.attr(0x08, 3) + b.funcvar(0x01, 2))
    s.append(b.integer(1) + b.attr(0x04, 2, (1, 2, 3)) + b.integer(2) + b.integer(3) + b.funcvar(0x64, 3))
    s.append(b.integer(1) + b.attr(0x14, 0, (5,)))
    s.append(b.integer(1) + b.attr(0x04, 5, (1, 2)))
    # memory tokens
    for token in (0x26, 0x27, 0x28, 0x2E, 0x2F):
        inner = b.ref(0, 0) + b.ref(1, 1) + u8(0x11)
        s.append(b.mem(token, inner) + inner)
    s.append(b.memfunc(0) + b.integer(1))
    s.append(b.memfunc(3) + b.integer(1))
    if b.xlsb:
        s.append(u8(0x26) + bytes(4) + u16(4) + u16(2) + bytes(24) + b.integer(1))
    # arrays
    if b.xlsb:
        s.append(b.array([[1.0, 2.5], ['a', 'b"c']]))
        s.append(b.array([[1.0]]))
        s.append(u8(0x20) + u8(0) + u16(0))
        s.append(u8(0x20) + u8(2) + u16(1) + u8(1) + f64(1.0) + u8(3))
        s.append(u8(0x20) + u8(1) + u16(1) + u8(2) + u16(1) + b'\x00\xd8')
    else:
        s.append(u8(0x20) + bytes(7))
    # tokens without decoder and bytes that name no token
    for t in (0x00, 0x01, 0x02, 0x18, 0x1A, 0x1B, 0x30, 0x37, 0x38, 0x39, 0x58, 0x79, 0x7F, 0x80, 0xFF):
        s.append(u8(t) + bytes(8))
    # stack errors
    s += [b'', u8(0x03), b.integer(1) + u8(0x03), b.integer(1) + b.integer(2), b.integer(1) + u8(0x15) + u8(0x15),
          u8(0x13), u8(0x15)]
    # composite formulas
    s.append(b.string('calc') + b.integer(1) + b.funcvar(0x6E, 2))
    s.append(b.ref(0, 0) + b.integer(1) + u8(0x0B) + b.string('a') + b.string('b') + b.funcvar(0x01, 3))
    s.append(b.ref3d(0, 0, ixti=0) if (b.xlsb or v >= 80) else b.ref3d(0, 0))
    s.append(b.name(2) + b.integer(1) + u8(0x05) + b.number(0.5) + u8(0x03) + u8(0x15) + u8(0x14))
    return s


def random_stream(b: Builder, rng: random.Random) -> bytes:
    parts = []
    depth = 0
    for _ in range(rng.randint(1, 12)):
        r = rng.random()
        if depth >= 2 and r < 0.3:
            parts.append(u8(rng.randint(0x03, 0x11)))
            depth -= 1
        elif depth >= 1 and r < 0.4:
            parts.append(u8(rng.randint(0x12, 0x15)))
        else:
            choice = rng.randrange(8)
            if choice == 0:
                parts.append(b.integer(rng.randrange(65536)))
            elif choice == 1:
                parts.append(b.number(rng.choice([0.5, 2.0, -3.25, 1e20])))
            elif choice == 2:
                parts.append(b.string(rng.choice(['', 'x', 'hello', '\u00e9'])))
            elif choice == 3:
                parts.append(b.ref(rng.randrange(100), rng.randrange(50), rng.random() < .5, rng.random() < .5, rng.random() < .3))
            elif choice == 4:
                parts.append(b.area(1, 5, 1, 3, rng.choice([0, 0x4000, 0x8000, 0xC000]), 0, rng.random() < .3))
            elif choice == 5:
                parts.append(b.name(rng.randint(1, 4)))
            elif choice == 6:
                parts.append(b.boolean(rng.randrange(2)))
            else:
                parts.append(b.error(rng.choice([0, 7, 15, 23, 29, 36, 42])))
            depth += 1
        if depth >= 1 and rng.random() < 0.15:
            argc = rng.randint(0, depth)
            parts.append(b.funcvar(rng.choice([0x04, 0x00, 0x24, 0x64, 0x8000]), argc))
            depth = depth - argc + 1
    return b''.join(parts)


def rpn_record(family, version, codepage, data: bytes, context) -> dict:
    rec = {'family': family, 'version': version, 'codepage': codepage, 'hex': data.hex(),
           'context': context is not None}
    try:
        if family == 'biff':
            decoder = BiffRpnDecoder(memoryview(data), BiffVersion(version), context, codepage)
        else:
            decoder = XlsbRpnDecoder(memoryview(data), context)
        expr = decoder.decode()
    except RpnError as e:
        rec['error'] = str(e)
        return rec
    except Exception as e:  # noqa
        rec['exception'] = type(e).__name__
        return rec
    rec['dump'] = deep_dump(expr)
    rec.update(synth_record(expr, None))
    return rec


def gen_rpn(rng: random.Random) -> list[dict]:
    out = []
    families = [('biff', v) for v in VERSIONS] + [('xlsb', None)]
    for family, version in families:
        b = Builder(version, rng)
        streams = structured_streams(b, rng)
        for _ in range(250):
            streams.append(random_stream(b, rng))
        for _ in range(80):
            streams.append(bytes(rng.randrange(256) for _ in range(rng.randint(1, 12))))
        valid = []
        for data in streams:
            rec = rpn_record(family, version, 'cp1252', data, CONTEXT)
            out.append(rec)
            if 'dump' in rec:
                valid.append(data)
        # without a context
        for data in streams[:150]:
            out.append(rpn_record(family, version, 'cp1252', data, None))
        # truncations of every decodable stream
        for data in valid:
            cuts = range(len(data)) if len(data) <= 16 else sorted(rng.sample(range(len(data)), 16))
            for k in cuts:
                out.append(rpn_record(family, version, 'cp1252', data[:k], CONTEXT))
    # codepages of the earlier versions
    for cp in ('cp1252', 'iso-8859-1', 'latin_1', 'cp1251', 'cp1250', 'utf_16_le', 'cp932', 'cp936', 'cp949', 'cp950', 'cp874'):
        for raw in (b'abc', b'\x80\x81\xe9', b'\x82\xa0', b'\xa4\xa1', b'\xff\xfe', b'\x41\x00'):
            data = u8(0x17) + u8(len(raw)) + raw
            out.append(rpn_record('biff', 50, cp, data, CONTEXT))
    # long chains: the synthesizer runs out of frames
    for n in (100, 2000, 2490, 2495, 2500, 2505, 2510, 3000):
        b = Builder(80, rng)
        data = b.integer(1) + (b.integer(1) + u8(0x03)) * n
        out.append(rpn_record('biff', 80, 'cp1252', data, CONTEXT))
        data = b.integer(1) + u8(0x15) * n
        out.append(rpn_record('biff', 80, 'cp1252', data, CONTEXT))
        data = b.integer(1) + (b.integer(1) + u8(0x03)) * n
        out.append(rpn_record('xlsb', None, 'cp1252', Builder(None, rng).integer(1) + (Builder(None, rng).integer(1) + u8(0x03)) * n, CONTEXT))
    # a long right-nested chain
    for n in (1000, 1660, 1670, 1680, 2000):
        b = Builder(80, rng)
        data = b.integer(1) * (n + 1) + u8(0x04) * n
        out.append(rpn_record('biff', 80, 'cp1252', data, CONTEXT))
    return out


def write(name: str, records: list[dict]):
    path = OUT / F'office_formula_{name}.jsonl'
    with path.open('w', encoding='utf8', newline='\n') as fd:
        for r in records:
            fd.write(json.dumps(r, ensure_ascii=True) + '\n')
    print(F'{len(records)} records -> {path.name}', file=sys.stderr)


def main():
    rng = random.Random(0x5EED)
    write('common', gen_common(rng))
    write('parse', gen_parse(rng))
    write('rpn', gen_rpn(rng))


if __name__ == '__main__':
    main()
