"""
Dumps what refinery.lib.scripts.xlm computes for synthetic macro programs into
conformance/core/office_xlm_{run,call,values}.jsonl; tests/office/xlm.rs compares.

usage: oracle/.venv/Scripts/python.exe -I conformance/tools/office_vectors_xlm.py

A program is a set of sheets with cells (formula text and/or a stored value) and defined names;
the generator builds an `XlmView` for it without a workbook file (the attributes the view reads
are filled in directly), runs `XlmEngine` and records the trace and the final state. The Rust
side builds the same view with `XlmView::add_sheet` and compares.

Values are spelled with a type tag: n: (None), b:True, i:123, f:<repr>, s:<text>, r:<sheet>|<row>|<col>.
"""
from __future__ import annotations

import json
import random
import sys

from pathlib import Path

from refinery.lib.excel import parse_formula
from refinery.lib.excel.common import CellKind, SheetKind, ref2rc
from refinery.lib.scripts.xlm import XlmCursor, XlmEngine, XlmView
from refinery.lib.scripts.xlm.evaluate import evaluate_expression
from refinery.lib.scripts.xlm.model import XlmCell, XlmMacrosheet
from refinery.lib.scripts.xlm.names import XlmNameEntry, XlmNameTable
from refinery.lib.scripts.xlm.values import (
    XlmReference,
    XlmValue,
    apply_binary,
    condition,
    is_number,
    unwrap_literal,
    wrap_literal,
)
from refinery.lib.excel.formula.model import XlBinaryOperator
from refinery.lib.excel import synthesize_formula

sys.setrecursionlimit(10000)

ROOT = Path(__file__).parent.parent
OUT = ROOT / 'core'


def tag(value) -> str:
    if value is None:
        return 'n:'
    if isinstance(value, bool):
        return F'b:{value}'
    if isinstance(value, int):
        return F'i:{value}'
    if isinstance(value, float):
        return F'f:{value!r}'
    if isinstance(value, str):
        return F's:{value}'
    if isinstance(value, XlmReference):
        return F'r:{value.sheet}|{value.row}|{value.col}'
    return F'?:{type(value).__name__}'


class _FakeSheet:
    def __init__(self, name):
        self.name = name


class _FakeWorkbook:
    def __init__(self, names):
        self._names = names

    def sheet_index(self, name):
        key = name.lower()
        for k, n in enumerate(self._names):
            if n.lower() == key:
                return k
        return None


def build_view(spec) -> XlmView:
    view = object.__new__(XlmView)
    view._macrosheets = {}
    view._worksheet_sources = {}
    view._worksheets = {}
    for name, kind, cells in spec['sheets']:
        model = []
        for row, col, formula, value, ckind in cells:
            model.append(XlmCell(
                row=row,
                col=col,
                kind=CellKind[ckind],
                formula=None if formula is None else parse_formula(formula),
                value=value,
            ))
        if kind == 'M':
            view._macrosheets.setdefault(name.lower(), XlmMacrosheet(name=name, kind=SheetKind.MACROSHEET, body=model))
        elif kind == 'W':
            view._worksheets.setdefault(name.lower(), {(c.row, c.col): c for c in model})
    view._workbook = _FakeWorkbook([s[0] for s in spec['sheets']])
    table = object.__new__(XlmNameTable)
    table._entries = [
        XlmNameEntry(name=n, sheet=s, formula=None if f is None else parse_formula(f))
        for n, s, f in spec['names']
    ]
    view.names = table
    view.workbook_name = spec.get('workbook', 'workbook.xls')
    from refinery.lib.excel import International
    view.international = International()
    return view


def cellspec(cells: dict):
    """
    `{'A1': 'FORMULA', 'B2': ('v', 5), 'C3': ('d', 45000.5), 'D4': ('FORMULA', 'cached')}`
    """
    out = []
    for ref, content in cells.items():
        row, col = ref2rc(ref)
        if isinstance(content, str):
            out.append([row, col, content, None, 'FORMULA'])
        elif content[0] == 'v':
            value = content[1]
            kind = 'TEXT' if isinstance(value, str) else 'BOOLEAN' if isinstance(value, bool) else 'NUMBER'
            if value is None:
                kind = 'BLANK'
            out.append([row, col, None, value, kind])
        elif content[0] == 'd':
            out.append([row, col, None, content[1], 'DATE'])
        else:
            out.append([row, col, content[0], content[1], 'FORMULA'])
    return out


def program(macro: dict, names=None, sheets=None, name='Macro1', start='', day=-1, max_steps=1_000_000, workbook='workbook.xls'):
    all_sheets = [[name, 'M', cellspec(macro)]]
    for sheet in sheets or []:
        all_sheets.append([sheet[0], sheet[1], cellspec(sheet[2])])
    if names is None:
        names = [['auto_open', None, F"'{name}'!$A$1"]]
    return {
        'sheets': all_sheets,
        'names': names,
        'start': start,
        'day': day,
        'max_steps': max_steps,
        'workbook': workbook,
    }


def value_record(v: XlmValue):
    return {
        'value': tag(v.value),
        'text': v.text,
        'partial': v.partial,
        'date': v.date,
        'error': v.error,
        'reference': None if v.reference is None else tag(v.reference),
        'cells': None if v.cells is None else [value_record(c) for c in v.cells],
    }


def final_state(engine: XlmEngine):
    view = engine.view
    cells = []
    for macrosheet in view.macrosheets():
        for cell in macrosheet.body:
            held = engine._index.held.get(id(cell))
            cells.append([
                macrosheet.name, cell.row, cell.col, tag(cell.value),
                None if cell.formula is None else synthesize_formula(cell.formula),
                None if held is None else value_record(held),
            ])
    names = []
    for entry in view.names.entries():
        names.append([entry.name, entry.sheet, None if entry.formula is None else synthesize_formula(entry.formula)])
    files = [[n, c] for n, c in engine.files.snapshot()]
    memory = [[base, len(data), data[:1 << 20].hex()] for base, data in engine.memory.snapshot()]
    return {
        'cells': cells,
        'names': names,
        'files': files,
        'memory': memory,
        'aliases': sorted([k, v] for k, v in engine.aliases.items()),
        'failed': sorted(r.a1() for r in engine.failed_writes),
        'active': None if engine.active_cell is None else tag(engine.active_cell),
        'char_errors': engine.char_errors,
        'day': engine.day,
    }


def run_record(spec):
    view = build_view(spec)
    engine = XlmEngine(view, spec['day'], 0, spec['max_steps'])
    steps = []
    try:
        for step in engine.run(spec['start']):
            steps.append([step.sheet, step.row, step.col, step.status.name, step.text, step.indent, step.severity.value])
    except Exception as e:
        steps.append(['!raise', F'{type(e).__name__}: {e}'])
    record = dict(spec)
    record['steps'] = steps
    record['state'] = final_state(engine)
    return record


def call_record(spec, formula, cursor, mode):
    view = build_view(spec)
    engine = XlmEngine(view, spec['day'], 0, spec['max_steps'])
    node = parse_formula(formula)
    cur = XlmCursor(*cursor)
    record = dict(spec)
    record.update(formula=formula, cursor=list(cursor), mode=mode)
    try:
        if mode == 'call':
            if not hasattr(node, 'callee') or node.__class__.__name__ != 'XlFunctionCall':
                return None
            outcome = engine.call(node, cur)
            record['outcome'] = {
                'value': value_record(outcome.value),
                'jump': None if outcome.jump is None else list(outcome.jump),
                'status': None if outcome.status is None else outcome.status.name,
                'halts': outcome.halts,
                'arrival': None if outcome.arrival is None else outcome.arrival.name,
            }
        else:
            record['outcome'] = {'value': value_record(evaluate_expression(engine, node, cur))}
    except Exception as e:
        record['raise'] = F'{type(e).__name__}: {e}'
    record['state'] = final_state(engine)
    return record


# -------------------------------------------------------------------------------------------- programs

PROGRAMS = []


def P(*args, **kwargs):
    PROGRAMS.append(program(*args, **kwargs))


# control flow
P({'A1': 'GOTO(A3)', 'A2': 'HALT()', 'A3': 'RETURN()'})
P({'A1': 'GOTO(B1)', 'B1': 'CHAR(65)', 'B2': 'HALT()'})
P({'A1': 'RUN(B1)', 'B1': 'HALT()'})
P({'A1': 'RUN(B1,TRUE)', 'B1': 'RETURN(5)'})
P({'A1': 'RUN()', 'A2': 'HALT()'})
P({'A1': 'GOTO(Nowhere!A1)', 'A2': 'HALT()'})
P({'A1': 'GOTO(A10)', 'A5': 'HALT()'})
P({'A1': 'IF(TRUE,GOTO(A3),GOTO(A4))', 'A3': 'HALT()', 'A4': 'CLOSE(FALSE)'})
P({'A1': 'IF(FALSE,GOTO(A3),GOTO(A4))', 'A3': 'HALT()', 'A4': 'CLOSE(FALSE)'})
P({'A1': 'IF(FALSE,GOTO(A3))', 'A2': 'HALT()', 'A3': 'CLOSE()'})
P({'A1': 'IF(1,,GOTO(A4))', 'A2': 'HALT()', 'A4': 'CLOSE()'})
P({'A1': 'IF("abc",GOTO(A3))', 'A2': 'HALT()'})
P({'A1': 'IF(B9,GOTO(A3),GOTO(A4))', 'A3': 'HALT()', 'A4': 'CLOSE()', 'B9': 'GET.CELL(1)'})
P({'A1': 'IF(GET.CELL(5),SET.VALUE(C1,1),SET.VALUE(C1,2))', 'A2': 'FORMULA(C1+1,C2)', 'A3': 'HALT()'})
P({'A1': 'IF(TRUE)', 'A2': 'CHAR(66)', 'A3': 'ELSE()', 'A4': 'CHAR(67)', 'A5': 'END.IF()', 'A6': 'HALT()'})
P({'A1': 'IF(FALSE)', 'A2': 'CHAR(66)', 'A3': 'ELSE()', 'A4': 'CHAR(67)', 'A5': 'END.IF()', 'A6': 'HALT()'})
P({'A1': 'IF(FALSE)', 'A2': 'CHAR(66)', 'A3': 'ELSE.IF(TRUE)', 'A4': 'CHAR(67)', 'A5': 'ELSE()', 'A6': 'CHAR(68)', 'A7': 'END.IF()', 'A8': 'HALT()'})
P({'A1': 'IF(FALSE)', 'A2': 'CHAR(66)', 'A3': 'ELSE.IF(FALSE)', 'A4': 'CHAR(67)', 'A5': 'ELSE()', 'A6': 'CHAR(68)', 'A7': 'END.IF()', 'A8': 'HALT()'})
P({'A1': 'IF(GET.CELL(1))', 'A2': 'SET.VALUE(C1,"t")', 'A3': 'ELSE()', 'A4': 'SET.VALUE(C1,"f")', 'A5': 'END.IF()', 'A6': 'FORMULA(C1,C2)', 'A7': 'HALT()'})
P({'A1': 'IF(FALSE)', 'A2': 'CHAR(66)', 'A3': 'END.IF()', 'A4': 'HALT()'})
P({'A1': 'IF(TRUE)', 'A2': 'IF(FALSE)', 'A3': 'CHAR(1)', 'A4': 'END.IF()', 'A5': 'END.IF()', 'A6': 'HALT()'})
P({'A1': 'IF("x")', 'A2': 'HALT()'})
P({'A1': 'ELSE()', 'A2': 'END.IF()', 'A3': 'ELSE.IF(TRUE)', 'A4': 'HALT()'})
P({'A1': 'SET.VALUE(B1,0)', 'A2': 'WHILE(B1<3)', 'A3': 'SET.VALUE(B1,B1+1)', 'A4': 'NEXT()', 'A5': 'HALT()'})
P({'A1': 'WHILE(FALSE)', 'A2': 'CHAR(65)', 'A3': 'WHILE(TRUE)', 'A4': 'NEXT()', 'A5': 'NEXT()', 'A6': 'HALT()'})
P({'A1': 'WHILE(GET.CELL(3))', 'A2': 'HALT()', 'A3': 'NEXT()'})
P({'A1': 'WHILE("bad")', 'A2': 'HALT()'})
P({'A1': 'WHILE()', 'A2': 'HALT()'})
P({'A1': 'NEXT()', 'A2': 'HALT()'})
P({'A1': 'FOR.CELL("c",B1:B3)', 'A2': 'FORMULA(c&"!",C1)', 'A3': 'NEXT()', 'A4': 'HALT()', 'B1': ('v', 'x'), 'B2': ('v', 'y'), 'B3': ('v', 'z')})
P({'A1': 'FOR.CELL("c",B1:B3,TRUE)', 'A2': 'SET.NAME("acc",c)', 'A3': 'NEXT()', 'A4': 'HALT()', 'B1': ('v', 1), 'B3': ('v', 3)})
P({'A1': 'FOR.CELL("c",ZZ1:ZZ3)', 'A2': 'CHAR(65)', 'A3': 'NEXT()', 'A4': 'HALT()'})
P({'A1': 'FOR.CELL()', 'A2': 'HALT()'})
P({'A1': 'B1()', 'A2': 'HALT()', 'B1': 'CHAR(65)', 'B2': 'RETURN(7)'})
P({'A1': 'SET.VALUE(C1,B1()+1)', 'A2': 'HALT()', 'B1': 'CHAR(65)', 'B2': 'RETURN(7)'})
P({'A1': 'SET.VALUE(C1,B1())', 'A2': 'HALT()', 'B1': 'HALT()'})
P({'A1': 'SET.VALUE(C1,B1())', 'A2': 'HALT()', 'B1': 'SET.VALUE(C2,B1())', 'B2': 'RETURN(1)'})
P({'A1': 'sub()', 'A2': 'HALT()', 'B1': 'RETURN("r")'}, names=[['auto_open', None, "'Macro1'!$A$1"], ['sub', None, "'Macro1'!$B$1"]])
P({'A1': 'FORMULA(sub(),C1)', 'A2': 'HALT()', 'B1': 'RETURN("r")'}, names=[['auto_open', None, "'Macro1'!$A$1"], ['sub', None, "'Macro1'!$B$1"]])
P({'A1': 'Data!A1()', 'A2': 'HALT()'}, sheets=[['Data', 'W', {'A1': ('v', 1)}]])
P({'A1': 'RETURN(3)', 'A2': 'HALT()'})
P({'A1': 'HALT()', 'A2': 'CHAR(65)'})
P({'A1': 'CLOSE(TRUE)'})
P({'A1': 'OFFSET(A1,2,0)', 'A2': 'HALT()', 'A3': 'CHAR(70)', 'A4': 'HALT()'})
P({'A1': 'OFFSET(A1,"x",0)', 'A2': 'HALT()'})
P({'A1': 'OFFSET(A1,GET.CELL(1),0)', 'A2': 'HALT()'})
P({'A1': 'ON.TIME(NOW(),"B1")', 'A2': 'HALT()', 'B1': 'HALT()'})
P({'A1': 'ON.TIME(1,B1)', 'A2': 'HALT()', 'B1': 'CHAR(72)', 'B2': 'HALT()'})
P({'A1': 'ON.TIME(1)', 'A2': 'HALT()'})
P({'A1': 'GOTO(A1)'}, max_steps=500)
P({'A1': 'CHAR(65)', 'A2': 'GOTO(A1)'})
P({'A1': 'SET.VALUE(B1,B1+1)', 'A2': 'GOTO(A1)'}, max_steps=3000)
P({'A1': 'IF(GET.CELL(1),GOTO(A1),GOTO(A1))'}, max_steps=300)
P({'A1': 'CHAR(65)'}, names=[['Auto_Open_x', None, "'Macro1'!$A$1"]])
P({'A1': 'CHAR(65)', 'B1': 'CHAR(66)'}, names=[['aXuXtXoX_open', None, "'Macro1'!$A$1"], ['auto_close', None, "'Macro1'!$B$1"]])
P({'A1': 'CHAR(65)'}, names=[['unrelated', None, "'Macro1'!$A$1"]], start='Macro1!A1')
P({'A1': 'CHAR(65)', 'A3': 'CHAR(66)'}, names=[['unrelated', None, "'Macro1'!$A$1"]], start="'Macro1'!R3C1")
P({'A1': 'CHAR(65)'}, names=[['auto_open', None, '1+1']])
P({'A1': 'CHAR(65)'}, names=[['auto_open', None, '$A$1']])
P({'A5': 'CHAR(65)', 'A6': 'HALT()'})

# functions
P({'A1': 'SET.VALUE(B1,ABS(-3)&"|"&INT(4.7)&"|"&INT(-4.7)&"|"&SQRT(16)&"|"&SQRT(-1)&"|"&TRUNC(-4.7))', 'A2': 'HALT()'})
P({'A1': 'FORMULA(ROUND(2.15,1)&"|"&ROUND(-1.475,2)&"|"&ROUND(21.5,-1)&"|"&ROUND(626.3,-3)&"|"&ROUND(1.98,-1)&"|"&ROUND(-50.55,-2),B1)', 'A2': 'HALT()'})
P({'A1': 'FORMULA(ROUNDUP(3.2,0)&"|"&ROUNDUP(76.9,0)&"|"&ROUNDUP(3.14159,3)&"|"&ROUNDUP(-3.14159,1)&"|"&ROUNDUP(31415.92654,-2)&"|"&ROUNDUP(3.1),B1)', 'A2': 'HALT()'})
P({'A1': 'FORMULA(TRUNC(8.9)&"|"&TRUNC(-8.9)&"|"&TRUNC(0.45)&"|"&TRUNC(3.14159,2)&"|"&ROUND(1E+20,10)&"|"&ROUND(1,"x"),B1)', 'A2': 'HALT()'})
P({'A1': 'FORMULA(MOD(7,2)&"|"&MOD(-7,2)&"|"&MOD(7,-2)&"|"&MOD(7,0)&"|"&MOD(6,3)&"|"&MOD(6,-3)&"|"&MOD(5.5,2),B1)', 'A2': 'HALT()'})
P({'A1': 'FORMULA(SUM(1,2,3)&"|"&SUM()&"|"&SUM(1,"a")&"|"&PRODUCT(2,3)&"|"&SUMPRODUCT(2,4)&"|"&SUM("2",TRUE),B1)', 'A2': 'HALT()'})
P({'A1': 'FORMULA(MAX(0,5,2)&"|"&MIN(4,-1)&"|"&MAX()&"|"&MAX(1,"x")&"|"&QUOTIENT(7,2)&"|"&QUOTIENT(-10,3)&"|"&QUOTIENT(1,0),B1)', 'A2': 'HALT()'})
P({'A1': 'FORMULA(FACT(5)&"|"&FACT(0)&"|"&FACT(-1)&"|"&FACT(171)&"|"&FACT(3.7)&"|"&SUMXMY2(5,2),B1)', 'A2': 'HALT()'})
P({'A1': 'FORMULA(VALUE("42")&"|"&VALUE("4.5")&"|"&VALUE(" 7 ")&"|"&_xlfn.ARABIC("XIV")&"|"&_xlfn.ARABIC("mcmxc")&"|"&_xlfn.ARABIC("IIII"),B1)', 'A2': 'HALT()'})
P({'A1': 'VALUE("abc")', 'A2': 'HALT()'})
P({'A1': 'FORMULA(AND(TRUE,1)&"|"&AND(TRUE,0)&"|"&OR(FALSE,0)&"|"&OR(FALSE,"true")&"|"&NOT(FALSE)&"|"&NOT(1)&"|"&AND("x",TRUE),B1)', 'A2': 'HALT()'})
P({'A1': 'FORMULA(AND(GET.CELL(1))&"|"&OR(GET.CELL(1))&"|"&NOT(GET.CELL(1)),B1)', 'A2': 'HALT()'})
P({'A1': 'FORMULA(ISNUMBER(1)&"|"&ISNUMBER("1")&"|"&ISNUMBER(TRUE)&"|"&ISNUMBER(C9)&"|"&ISNUMBER(D9),B1)', 'A2': 'HALT()', 'C9': ('v', 5), 'D9': ('d', 45000.25)})
P({'A1': 'ISNUMBER(GET.CELL(1))', 'A2': 'ISERROR(1/0)', 'A3': 'ISERROR(5)', 'A4': 'ISERROR(GET.WORKSPACE(99))', 'A5': 'HALT()'})
P({'A1': 'SET.VALUE(B1,B1+1)', 'A2': 'IF(ISERROR(1/0),GOTO(A1),GOTO(A3))', 'A3': 'HALT()'})
P({'A1': 'FORMULA(COUNT(1,"2","x",TRUE,B5:B9,B5)&"|"&COUNT(),C1)', 'A2': 'HALT()', 'B5': ('v', 1), 'B6': ('v', 'x'), 'B7': ('v', True), 'B8': ('v', 2.5)})
P({'A1': 'FORMULA(RAND()&"|"&RAND()&"|"&RANDBETWEEN(1,6)&"|"&RANDBETWEEN(1,1000000)&"|"&RANDBETWEEN(5,1)&"|"&RANDBETWEEN(-3,3),B1)', 'A2': 'HALT()'})
P({'A1': 'FORMULA(RANDBETWEEN(0,1E+20)&"|"&RANDBETWEEN(1,2^40),B1)', 'A2': 'HALT()'})
P({'A1': 'DAY(B9)', 'A2': 'DAY(5)', 'A3': 'DAY("x")', 'A4': 'HALT()', 'B9': ('d', 45000.5)})
P({'A1': 'DAY(B9)', 'A2': 'HALT()', 'B9': ('d', 45000.5)}, day=17)
P({'A1': 'IF(DAY(B9)=3,GOTO(A5),GOTO(A6))', 'A5': 'FORMULA(CHAR(72)&CHAR(105),C1)', 'A6': 'FORMULA(CHAR(DAY(B9)+60),C1)', 'A7': 'HALT()', 'B9': ('d', 45000.5)})
P({'A1': 'FORMULA(CHAR(DAY(B9)*20),C1)', 'A2': 'HALT()', 'B9': ('d', 45000.5)})

# strings
P({'A1': 'FORMULA(CHAR(61)&CHAR(72)&CHAR(65)&CHAR(76)&CHAR(84)&"()",B1)', 'A2': 'B1()', 'A3': 'CHAR(0)', 'A4': 'CHAR(256)', 'A5': 'CHAR("x")', 'A6': 'HALT()'})
P({'A1': 'FORMULA(CODE("A")&"|"&CODE("")&"|"&CODE("\u20ac")&"|"&CODE("\u4e00")&"|"&LEN("hello")&"|"&LEN(""),B1)', 'A2': 'HALT()'})
P({'A1': 'FORMULA(MID("abcdef",2,3)&"|"&MID("abc",5,2)&"|"&MID("abc",0,1)&"|"&MID("abc",1,-1)&"|"&MID("abc","x",1),B1)', 'A2': 'HALT()'})
P({'A1': 'FORMULA(MID(GET.CELL(1),1,2),B1)', 'A2': 'HALT()'})
P({'A1': 'FORMULA(SEARCH("b","abc")&"|"&SEARCH("B","abc")&"|"&SEARCH("?c","abc")&"|"&SEARCH("a*c","xxabc")&"|"&SEARCH("z","abc")&"|"&SEARCH("~*","a*b")&"|"&SEARCH("a","banana",3),B1)', 'A2': 'HALT()'})
P({'A1': 'FORMULA(SEARCH("a","abc",0)&"|"&SEARCH("a","abc",9)&"|"&SEARCH("","abc")&"|"&SEARCH("a",""),B1)', 'A2': 'HALT()'})
P({'A1': 'FORMULA(T("x")&"|"&T(5)&"|"&T(TRUE)&"|"&TEXT(5.7,0)&"|"&TEXT(5,"0")&"|"&TEXT(5,"x"),B1)', 'A2': 'HALT()'})
P({'A1': 'FORMULA(CONCATENATE("a",1,TRUE,2.5,"b"),B1)', 'A2': 'HALT()'})
P({'A1': 'SET.VALUE(B1,"x"&GET.CELL(1)&"y")', 'A2': 'FORMULA(B1,B2)', 'A3': 'B2()', 'A4': 'HALT()'})
P({'A1': 'FORMULA("=CHAR(65)",B1)', 'A2': 'FORMULA("plain",B2)', 'A3': 'B1()', 'A4': 'HALT()'})

# lookups
P({'A1': 'FORMULA(ADDRESS(1,2)&"|"&ADDRESS(3,4,2)&"|"&ADDRESS(3,4,3)&"|"&ADDRESS(3,4,4)&"|"&ADDRESS(3,4,1,FALSE)&"|"&ADDRESS(3,4,2,FALSE,"S"),B1)', 'A2': 'HALT()'})
P({'A1': 'FORMULA(ADDRESS("x",1)&"|"&ADDRESS(1,1,"y")&"|"&ADDRESS(1,1,1,"z"),B1)', 'A2': 'HALT()'})
P({'A1': 'FORMULA(ABSREF("R[1]C[1]",B2)&"|"&ABSREF("R1C1",A1)&"|"&ABSREF("x",A1),B1)', 'A2': 'HALT()'})
P({'A1': 'FORMULA(INDEX(C1:C5,2)&"|"&INDEX({1,2,3},3)&"|"&INDEX({1,2},5)&"|"&INDEX(C1:C5,"x"),B1)', 'A2': 'HALT()', 'C1': ('v', 'a'), 'C2': ('v', 'b')})
P({'A1': 'FORMULA(INDIRECT("C1")&"|"&INDIRECT("R2C3")&"|"&INDIRECT(5)&"|"&INDIRECT("nope"),B1)', 'A2': 'HALT()', 'C1': ('v', 'a'), 'C2': ('v', 'b')})
P({'A1': 'FORMULA(ROWS(C1:C5)&"|"&ROWS({1,2,3})&"|"&ROWS(rng)&"|"&COUNTA(C1:C9)&"|"&COUNTA(5),B1)', 'A2': 'HALT()', 'C1': ('v', 'a'), 'C2': ('v', 'b')},
  names=[['auto_open', None, "'Macro1'!$A$1"], ['rng', None, "'Macro1'!$C$1:$C$3"]])
P({'A1': 'FORMULA(HLOOKUP("b",C1:E2,2,FALSE)&"|"&HLOOKUP("*",C1:E2,2,FALSE)&"|"&HLOOKUP("z",C1:E2,2,FALSE)&"|"&HLOOKUP("b",C1:E2,3,FALSE)&"|"&HLOOKUP("(",C1:E2,2,FALSE)&"|"&HLOOKUP("b",C1:E2,2,TRUE),B1)', 'A2': 'HALT()',
   'C1': ('v', 'a'), 'D1': ('v', 'b'), 'E1': ('v', 'c'), 'C2': ('v', 1), 'D2': ('v', 2), 'E2': ('v', 3)})
P({'A1': 'FORMULA(Data!A1&Data!B2&COUNTA(Data!A1:C3),B1)', 'A2': 'HALT()'}, sheets=[['Data', 'W', {'A1': ('v', 'x'), 'B2': ('v', 5), 'C3': 'Data!A1&"!"'}]])

# mutation
P({'A1': 'FORMULA("=1+1",B1)', 'A2': 'FORMULA(B1*2,B2)', 'A3': 'SET.VALUE(B3,"v")', 'A4': 'FORMULA.FILL("x",C1:C3)', 'A5': 'FORMULA.ARRAY(9,D1)', 'A6': 'HALT()'})
P({'A1': 'FORMULA()', 'A2': 'FORMULA(,B1)', 'A3': 'SET.VALUE(B1)', 'A4': 'FORMULA(1)', 'A5': 'HALT()'})
P({'A1': 'SELECT(B2)', 'A2': 'FORMULA("sel")', 'A3': 'ACTIVE.CELL()', 'A4': 'SELECT(R[1]C)', 'A5': 'FORMULA("=CHAR(66)")', 'A6': 'SELECT(B2:B3,C4)', 'A7': 'HALT()'})
P({'A1': 'ACTIVE.CELL()', 'A2': 'SELECT(1)', 'A3': 'SELECT(A1:B2)', 'A4': 'HALT()'})
P({'A1': 'SET.NAME("x",5)', 'A2': 'SET.NAME("y",A1)', 'A3': 'SET.NAME("z","t"&x)', 'A4': 'FORMULA(x&y&z,B1)', 'A5': 'SET.NAME("x")', 'A6': 'FORMULA(x,B2)', 'A7': 'HALT()'})
P({'A1': 'SET.NAME("r",C1:C2)', 'A2': 'SET.NAME("a",{1,2})', 'A3': 'SET.NAME("b",TRUE)', 'A4': 'SET.NAME("c",GET.CELL(1))', 'A5': 'SET.NAME("d",OFFSET(A1,1,1))', 'A6': 'HALT()'})
P({'A1': 'DEFINE.NAME("n1",5)', 'A2': 'DEFINE.NAME("n2","text",,,,,TRUE)', 'A3': 'DEFINE.NAME("n3",C1:C2)', 'A4': 'FORMULA(n1&n2,B1)', 'A5': 'DEFINE.NAME(GET.CELL(1),1)', 'A6': 'DEFINE.NAME("n4",1,,,,,"bad")', 'A7': 'HALT()'})
P({'A1': 'FORMULA(GET.CELL(1),B1:B2)', 'A2': 'FORMULA(B1&"x",C1)', 'A3': 'FORMULA("ok",B1)', 'A4': 'FORMULA(B1,C2)', 'A5': 'HALT()'})
P({'A1': 'FORMULA("=GOTO(A5)",A2)', 'A3': 'HALT()', 'A5': 'CHAR(69)', 'A6': 'HALT()'})
P({'A1': 'FORMULA("=HALT()",A3)', 'A2': 'CHAR(65)'})
P({'A1': 'FORMULA(1,Nowhere!A1)', 'A2': 'FORMULA(1,Data!A1)', 'A3': 'HALT()'}, sheets=[['Data', 'W', {}]])
P({'A1': 'FORMULA(1,"B5")', 'A2': 'FORMULA(2,"Macro1!B6")', 'A3': 'FORMULA(3,"junk")', 'A4': 'HALT()'})

# system
P({'A1': 'CALL("Kernel32","VirtualAlloc","JJJJJ",0,1000,4096,64)', 'A2': 'REGISTER("Kernel32","VirtualAlloc","JJJJJ","VA",,1,9)', 'A3': 'SET.VALUE(B1,VA(0,4096,4096,64))', 'A4': 'HALT()'})
P({'A1': 'REGISTER("Kernel32","VirtualAlloc","JJJJJ","VA",,1,9)', 'A2': 'REGISTER("Kernel32","WriteProcessMemory","JJJCJJ","WPM",,1,9)', 'A3': 'REGISTER("Kernel32","RtlCopyMemory","JJCJ","RCM",,1,9)',
   'A4': 'SET.VALUE(B1,VA(0,100,4096,64))', 'A5': 'WPM(-1,B1,"AB",2,0)', 'A6': 'RCM(B1+10,"xyz",3)', 'A7': 'WPM(-1,B1+99,"ABCD",4,0)', 'A8': 'SET.VALUE(B2,VA(B1,10,4096,64))', 'A9': 'HALT()'})
P({'A1': 'REGISTER("a","b")', 'A2': 'REGISTER.ID("Kernel32","GetTickCount")', 'A3': 'REGISTER.ID("a")', 'A4': 'HALT()'})
P({'A1': 'FOPEN("c:\\x.txt",3)', 'A2': 'FWRITE("c:\\x.txt","hello")', 'A3': 'FWRITELN("c:\\x.txt","line")', 'A4': 'FSIZE("c:\\x.txt")', 'A5': 'FSIZE("other")', 'A6': 'FWRITE(5,"y")', 'A7': 'FWRITE("nope","z")', 'A8': 'HALT()'})
P({'A1': 'FWRITE("","x")', 'A2': 'FOPEN(GET.CELL(1))', 'A3': 'FWRITE(1,"q")', 'A4': 'FILES("c:\\*")', 'A5': 'DIRECTORY()', 'A6': 'ERROR(FALSE)', 'A7': 'APP.MAXIMIZE()', 'A8': 'HALT()'})
P({'A1': 'FORMULA(GET.WORKSPACE(1)&"|"&GET.WORKSPACE(26)&"|"&GET.WORKSPACE(99),B1)', 'A2': 'GET.WORKSPACE(13)', 'A3': 'GET.WORKSPACE()', 'A4': 'GET.WORKSPACE("x")', 'A5': 'HALT()'})
P({'A1': 'GET.WINDOW(1)', 'A2': 'GET.WINDOW(2)', 'A3': 'GET.WINDOW(99)', 'A4': 'GET.WINDOW()', 'A5': 'GET.WINDOW(GET.CELL(1))', 'A6': 'FORMULA(GET.WINDOW(30),B1)', 'A7': 'HALT()'}, workbook='workbook.xlsm')
P({'A1': 'GET.DOCUMENT(76)', 'A2': 'GET.DOCUMENT(88)', 'A3': 'GET.DOCUMENT(1)', 'A4': 'GET.DOCUMENT("x")', 'A5': 'GET.CELL(17,B1)', 'A6': 'HALT()'})
P({'A1': 'EXEC("calc")', 'A2': 'WORKBOOK.HIDE("x",TRUE)', 'A3': 'UNKNOWN.CMD(1,,"a")', 'A4': 'FILE.DELETE("x")', 'A5': 'HALT()'})
P({'A1': 'Kernel32.VirtualAlloc(0,-5,1,1)', 'A2': 'HALT()'})
P({'A1': 'Kernel32.WriteProcessMemory(1,"x","a",1,1)', 'A2': 'HALT()'})

# obfuscation shapes
P({
    'A1': 'SET.VALUE(B1,CHAR(61)&CHAR(69)&CHAR(88)&CHAR(69)&CHAR(67)&CHAR(40)&CHAR(34)&"calc"&CHAR(34)&CHAR(41))',
    'A2': 'FORMULA(B1,A3)',
    'A4': 'HALT()',
})
P({
    'A1': 'SET.VALUE(C1,"")',
    'A2': 'FOR.CELL("k",D1:D5)',
    'A3': 'SET.VALUE(C1,C1&CHAR(k-1))',
    'A4': 'NEXT()',
    'A5': 'FORMULA(C1,A7)',
    'A6': 'GOTO(A7)',
    'A8': 'HALT()',
    'D1': ('v', 62), 'D2': ('v', 73), 'D3': ('v', 66), 'D4': ('v', 77), 'D5': ('v', 85),
})
P({
    'A1': 'FORMULA(MID("xx=EXEC(1)yy",3,8),A2)',
    'A3': 'HALT()',
})
P({'A1': 'GOTO(B1)', 'B1': 'GOTO(C1)', 'C1': 'RUN(D1)', 'D1': 'FORMULA("=HALT()",D3)', 'D2': 'CHAR(68)'})
P({'A1': 'SET.VALUE(B1,1)', 'A2': 'SET.VALUE(B1,B1*2)', 'A3': 'IF(B1<100,GOTO(A2),GOTO(A4))', 'A4': 'HALT()'})
P({'A1': '1+1', 'A2': '"text"', 'A3': 'B5', 'A4': 'B5&"x"', 'A5': 'GET.CELL(1)&"y"', 'A6': 'HALT()', 'B5': ('v', 3)})
P({'A1': 'CHAR(65)', 'A2': 'FORMULA(A1,B1)', 'A3': 'FORMULA(A1&A1,B2)', 'A4': 'HALT()'})
P({'A1': 'SET.VALUE(B1,1/0)', 'A2': 'SET.VALUE(B2,"a"+1)', 'A3': 'SET.VALUE(B3,2^0.5)', 'A4': 'SET.VALUE(B4,0^0)', 'A5': 'SET.VALUE(B5,(-8)^0.5)', 'A6': 'SET.VALUE(B6,10^400)', 'A7': 'HALT()'})
P({'A1': 'SET.VALUE(B1,"abc"="ABC")', 'A2': 'SET.VALUE(B2,1<"a")', 'A3': 'SET.VALUE(B3,"a"<TRUE)', 'A4': 'SET.VALUE(B4,C9=0)', 'A5': 'SET.VALUE(B5,C9="")', 'A6': 'SET.VALUE(B6,"2020-01-02 03:04:05.6"<"2020-01-03 00:00:00.0")', 'A7': 'SET.VALUE(B7,"10:00:00">"9:00:00")', 'A8': 'HALT()'})
P({'A1': 'SET.VALUE(B1,-C9)', 'A2': 'SET.VALUE(B2,50%)', 'A3': 'SET.VALUE(B3,-GET.CELL(1))', 'A4': 'SET.VALUE(B4,+"x")', 'A5': 'SET.VALUE(B5,C1:C1)', 'A6': 'SET.VALUE(B6,C1 C2)', 'A7': 'SET.VALUE(B7,(C1,C2))', 'A8': 'HALT()', 'C1': ('v', 4)})
P({'A1': 'SET.VALUE(B1,TRUE+1)', 'A2': 'SET.VALUE(B2,"3"*"4")', 'A3': 'SET.VALUE(B3,"1e3"+0)', 'A4': 'SET.VALUE(B4,"1_0"+0)', 'A5': 'SET.VALUE(B5,#N/A&"x")', 'A6': 'SET.VALUE(B6,1&#DIV/0!)', 'A7': 'HALT()'})
P({'A1': 'nm', 'A2': 'loop', 'A3': 'undefined_name', 'A4': 'HALT()'}, names=[['auto_open', None, "'Macro1'!$A$1"], ['nm', None, '"named"&"!"'], ['loop', None, 'loop&1']])
P({'A1': 'FORMULA(local,B1)', 'A2': 'HALT()'}, names=[['auto_open', None, "'Macro1'!$A$1"], ['local', 0, '"scoped"'], ['local', None, '"global"'], ['other', 1, '1']])

# sheets with odd names and multiple macrosheets
P({'A1': "GOTO('Macro 2'!A1)"}, sheets=[['Macro 2', 'M', {'A1': 'CHAR(77)', 'A2': 'HALT()'}]])
P({'A1': 'RUN(Second!B2)', 'A2': 'HALT()'}, sheets=[['Second', 'M', {'B2': 'SET.VALUE(Macro1!C1,"from second")', 'B3': 'GOTO(Macro1!A2)'}]])
P({'A1': 'FORMULA(Second!B2,C1)', 'A2': 'HALT()'}, sheets=[['Second', 'M', {'B2': 'CHAR(83)&"x"'}], ['Chart1', 'C', {}]])

PROGRAM_CALLS = [
    'CHAR(65)', 'CHAR(B1)', 'CHAR(B2)', 'CODE("a")', 'LEN(B2)', 'MID(B2,1,2)', 'SUM(B1,B1)', 'IF(B1>0,"pos","neg")',
    'IF(GET.CELL(1),1,2)', 'IF()', 'IF(TRUE)', 'IF(FALSE,1)', 'IF(TRUE,,2)', 'IF("q",1,2)', 'GOTO(B1)', 'RUN(B1)',
    'ABS("x")', 'ABS(TRUE)', 'ABS(-2.5)', 'INT("7.9")', 'ROUND(B1,1)', 'SEARCH("x",B2)', 'T(B9)', 'ISERROR(B9)',
    'INDEX(B1:B2,1)', 'ROWS(B1:B9)', 'ADDRESS(B1,B1)', 'OFFSET(B1,1,1)', 'COUNT(B1:B2)', 'COUNTA(B1:B2)',
    'SELECT(B1)', 'FORMULA("=1",C5)', 'SET.NAME("q",1)', 'DEFINE.NAME("q",2)', 'HALT()', 'RETURN(1)', 'NEXT()',
    'WHILE(TRUE)', 'END.IF()', 'ELSE()', 'ELSE.IF(TRUE)', 'FOPEN("f")', 'FSIZE("f")', 'REGISTER.ID("a","b")',
    'GET.WORKSPACE(2)', 'GET.WINDOW(7)', 'GET.DOCUMENT(88)', 'CALL("a","b","c")', 'NOW()&""', 'B1()', 'xyz(1,2)',
    'CHAR()', 'MID("a")', 'LEN()', 'NOT()', 'VALUE()', 'ISNUMBER()', 'ISERROR()', 'DAY()', 'ABSREF("R1C1")',
    'ADDRESS(1)', 'HLOOKUP(1,2,3)', 'INDEX({1})', 'INDIRECT()', 'ROWS()', 'COUNTA()', 'T()', 'TEXT(1)', 'CODE()',
    'SEARCH("a")', 'FOPEN()', 'FSIZE()', 'FWRITE("a")', 'FILES()', 'GET.DOCUMENT()', 'Kernel32.VirtualAlloc(1)',
    'Kernel32.RtlCopyMemory(1,2)', 'SET.NAME()', 'DEFINE.NAME("a")', 'SELECT()', 'FOR.CELL("x")', '_xlfn.ARABIC()',
]
PROGRAM_EVALS = [
    '1+2*3', '"a"&"b"', 'B1', 'B2', 'B1:B2', 'B1:B1', '-B2', '{1,2;3,4}', 'nm', 'TRUE', '#REF!', '1/0', '2^10',
    'B1=1', '"x"<>"X"', 'B9', 'B9&""', 'B9+1', 'Macro1!B1', "'Macro1'!R1C2", 'R[1]C[1]', 'B1 B2', 'B1,B2',
    'GET.CELL(1)+1', 'IF(B1,B2,B3)', 'CHAR(B1+64)', 'unknown_thing',
]


def program_for_calls():
    return program(
        {'A1': 'HALT()', 'B1': ('v', 1), 'B2': ('v', 'hello'), 'B3': 'B1*10'},
        names=[['auto_open', None, "'Macro1'!$A$1"], ['nm', None, '"named"']],
    )


# stress shapes: deep nesting below the recursion limit, long reference chains, frozen loops
P({'A1': 'SET.VALUE(B1,' + '(' * 300 + '1' + ')' * 300 + ')', 'A2': 'HALT()'})
P({'A1': 'SET.VALUE(B1,' + 'ABS(' * 150 + '-2' + ')' * 150 + ')', 'A2': 'HALT()'})
P({'A1': 'SET.VALUE(B1,' + '&'.join(F'CHAR({65 + k % 26})' for k in range(400)) + ')', 'A2': 'HALT()'})
P(dict([('A1', 'FORMULA(C1,B1)'), ('A2', 'HALT()')] + [(F'C{k}', F'C{k + 1}+1') for k in range(1, 120)] + [('C120', ('v', 0))]))
P({'A1': 'SET.VALUE(B1,MIN(B1+1,50))', 'A2': 'GOTO(A1)'}, max_steps=3000)
P({'A1': 'SET.VALUE(B1,MIN(B1+1,30))', 'A2': 'IF(B1<30,GOTO(A1),GOTO(A3))', 'A3': 'GOTO(A3)'})
P({'A1': 'RAND()', 'A2': 'GOTO(A1)'}, max_steps=5000)
P({'A1': 'FORMULA.FILL(GET.CELL(1),C1:E40)', 'A2': 'FORMULA(C5&"x",B1)', 'A3': 'COUNTA(C1:E40)', 'A4': 'HALT()'})
P({'A1': 'FORMULA.FILL("v",C1:E40)', 'A2': 'COUNTA(C1:E40)', 'A3': 'FOR.CELL("q",C1:C5)', 'A4': 'SET.NAME("z",q)', 'A5': 'NEXT()', 'A6': 'HALT()'})


# ------------------------------------------------------------------------------------------- random

FUNCS = ['CHAR', 'MID', 'LEN', 'CODE', 'SUM', 'ABS', 'INT', 'MOD', 'ROUND', 'IF', 'AND', 'OR', 'NOT', 'VALUE',
         'CONCATENATE', 'T', 'SEARCH', 'ISNUMBER', 'ISERROR', 'MAX', 'MIN', 'TRUNC', 'QUOTIENT', 'PRODUCT', 'FACT',
         'INDEX', 'ROWS', 'ADDRESS', 'INDIRECT', 'COUNT', 'COUNTA', 'TEXT', 'GET.WORKSPACE', 'GET.WINDOW']
ATOMS = ['1', '2', '0', '-1', '65', '97', '2.5', '"a"', '"abc"', '"7"', 'TRUE', 'FALSE', 'B1', 'B2', 'B3', 'C1',
         'B1:B3', '{1,2,3}', '""', '#VALUE!', 'GET.CELL(1)', 'nm']


def random_formula(rng: random.Random, depth=0):
    if depth > 3 or rng.random() < 0.3:
        return rng.choice(ATOMS)
    roll = rng.random()
    if roll < 0.55:
        name = rng.choice(FUNCS)
        n = rng.choice([1, 1, 2, 2, 3])
        return F'{name}({",".join(random_formula(rng, depth + 1) for _ in range(n))})'
    if roll < 0.9:
        op = rng.choice(['+', '-', '*', '/', '&', '=', '<', '>', '<>', '^'])
        return F'{random_formula(rng, depth + 1)}{op}{random_formula(rng, depth + 1)}'
    return F'({random_formula(rng, depth + 1)})'


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    count = 0
    with open(OUT / 'office_xlm_run.jsonl', 'w', encoding='utf-8') as fd:
        for spec in PROGRAMS:
            fd.write(json.dumps(run_record(spec), ensure_ascii=True) + '\n')
            count += 1
        rng = random.Random(1)
        for k in range(150):
            cells = {}
            for row in range(1, rng.randint(2, 6)):
                f = random_formula(rng)
                cells[F'A{row}'] = rng.choice([F'SET.VALUE(D{row},{f})', F'FORMULA({f},D{row})', f])
            cells['B1'] = ('v', rng.choice([1, 2.5, 'xyz', True, 0]))
            cells['B2'] = ('v', 'hello')
            cells['B3'] = 'B1&"!"'
            spec = program(cells, names=[['auto_open', None, "'Macro1'!$A$1"], ['nm', None, '"named"']])
            fd.write(json.dumps(run_record(spec), ensure_ascii=True) + '\n')
            count += 1
    calls = 0
    with open(OUT / 'office_xlm_call.jsonl', 'w', encoding='utf-8') as fd:
        base = program_for_calls()
        cursor = ('Macro1', 1, 1)
        for formula in PROGRAM_CALLS:
            r = call_record(base, formula, cursor, 'call')
            if r is not None:
                fd.write(json.dumps(r, ensure_ascii=True) + '\n')
                calls += 1
        for formula in PROGRAM_EVALS:
            fd.write(json.dumps(call_record(base, formula, cursor, 'eval'), ensure_ascii=True) + '\n')
            calls += 1
        rng = random.Random(2)
        for k in range(400):
            formula = random_formula(rng)
            fd.write(json.dumps(call_record(base, formula, cursor, 'eval'), ensure_ascii=True) + '\n')
            calls += 1
    values = 0
    samples = [None, True, False, 0, 1, -3, 2.5, 1e300, 10**30, '', 'abc', 'ABC', '12', ' 4.5 ', '1_0', 'inf', 'nan',
               'true', 'FALSE', '"q"', '"', 'a"b', '2020-01-02 03:04:05.6', '23:59:59', '25:00:00', '1e5', '-0.0', 0.0,
               -0.0, 3.0, 1e16, 1.5e-7, XlmReference(None, 1, 2), XlmReference('S', 3, 4)]
    ops = ['+', '-', '*', '/', '^', '&', ':', ' ', ',', '=', '<>', '<', '<=', '>', '>=']
    with open(OUT / 'office_xlm_values.jsonl', 'w', encoding='utf-8') as fd:
        for a in samples:
            v = XlmValue(value=a)
            truth = condition(v)
            fd.write(json.dumps({
                'kind': 'single', 'value': tag(a),
                'value_record': value_record(v),
                'wrap': wrap_literal(a), 'wrap_must': wrap_literal(a, must_wrap=True),
                'is_number': is_number(a), 'unwrap': v.unwrap(),
                'condition': value_record(truth) if isinstance(truth, XlmValue) else truth,
                'unwrap_literal': unwrap_literal(a) if isinstance(a, str) else None,
                'texted': value_record(XlmValue(value=a, text='1.50')),
                'partial': value_record(XlmValue(value=a, partial=True)),
            }, ensure_ascii=True) + '\n')
            values += 1
        for a in samples:
            for b in samples:
                for op in ops:
                    result = apply_binary(XlBinaryOperator(op), XlmValue(value=a), XlmValue(value=b))
                    fd.write(json.dumps({'kind': 'binary', 'op': op, 'a': tag(a), 'b': tag(b), 'result': value_record(result)}, ensure_ascii=True) + '\n')
                    values += 1
    deob = 0
    from refinery.lib.scripts.xlm import deobfuscate
    with open(OUT / 'office_xlm_deob.jsonl', 'w', encoding='utf-8') as fd:
        for spec in PROGRAMS:
            view = build_view(spec)
            record = dict(spec)
            try:
                deobfuscate(view, spec['start'])
                sheets = []
                for macrosheet in view.macrosheets():
                    sheets.append([macrosheet.name, [
                        [cell.row, cell.col, None if cell.formula is None else synthesize_formula(cell.formula)]
                        for cell in macrosheet.body
                    ]])
                record['deob'] = sheets
            except Exception as e:
                record['raise'] = F'{type(e).__name__}: {e}'
            fd.write(json.dumps(record, ensure_ascii=True) + '\n')
            deob += 1
    print(F'{count} runs, {calls} calls, {values} values, {deob} deobfuscations')


if __name__ == '__main__':
    main()
