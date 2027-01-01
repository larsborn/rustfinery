"""
Dumps what `refinery.lib.excel` (workbook, biff, ooxml, xlsb) computes for the corpus of the
office_xls area (temp/office/xls/corpus, built by temp/office/xls/make_corpus.py) into
conformance/core/office_xls.jsonl; tests/office/xls.rs compares the Rust port with it.

    oracle/.venv/Scripts/python.exe -I conformance/tools/office_vectors_xls.py
"""
from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CORPUS = os.path.join(ROOT, 'temp', 'office', 'xls', 'corpus')
OUT = os.path.join(ROOT, 'conformance', 'core', 'office_xls.jsonl')

from refinery.lib.excel import detect_format, open_workbook  # noqa: E402
from refinery.lib.excel.formula import synthesize_formula  # noqa: E402


def has_surrogate(s: str) -> bool:
    return any(0xD800 <= ord(c) <= 0xDFFF for c in s)


def text(s: str):
    if has_surrogate(s):
        return ['sur', s.encode('utf-16-le', 'surrogatepass').hex()]
    return ['s', s]


def value(v):
    if v is None:
        return None
    if isinstance(v, bool):
        return ['b', v]
    if isinstance(v, int):
        return ['i', str(v)]
    if isinstance(v, float):
        return ['f', repr(v)]
    if isinstance(v, str):
        return text(v)
    raise TypeError(type(v))


def source(f):
    if f is None:
        return None
    if isinstance(f, str):
        return text(f)
    return ['h', bytes(f).hex()]


def error(e: BaseException):
    return {'type': type(e).__name__, 'message': str(e)}


def formula_text(workbook, f):
    try:
        node = workbook.formula(f)
        if node is None:
            return None
        return ['ok', synthesize_formula(node)]
    except BaseException as e:
        return ['error', type(e).__name__]


def dump(name: str, data: bytes) -> dict:
    record = {'file': name, 'input': data.hex()}
    try:
        fmt = detect_format(data)
        record['detect'] = None if fmt is None else fmt.name
    except BaseException as e:
        record['detect'] = {'error': error(e)}
    try:
        workbook = open_workbook(data)
    except BaseException as e:
        record['open'] = error(e)
        return record
    result = {'format': workbook.format.name, 'date1904': workbook.date_mode_1904}
    sheets = []
    for sheet in workbook.sheets():
        entry = {'name': text(sheet.name), 'kind': sheet.kind.name, 'cells': [], 'defect': None}
        formulas = []
        try:
            for cell in sheet.cells():
                entry['cells'].append([cell.row, cell.col, cell.kind.name, value(cell.value), source(cell.formula), cell.assignment])
                if cell.formula is not None:
                    formulas.append(formula_text(workbook, cell.formula))
        except BaseException as e:
            entry['defect'] = error(e)
        entry['formulas'] = formulas
        sheets.append(entry)
    result['sheets'] = sheets
    result['date1904_after'] = workbook.date_mode_1904
    try:
        names = workbook.defined_names()
        result['names'] = [[text(n.name), source(n.formula), n.sheet] for n in names]
        result['name_formulas'] = [formula_text(workbook, n.formula) for n in names]
    except BaseException as e:
        result['names'] = {'error': error(e)}
    index = {}
    for sheet in workbook.sheets():
        for probe in (sheet.name, sheet.name.upper(), sheet.name.lower()):
            if not has_surrogate(probe):
                index[probe] = workbook.sheet_index(probe)
    index['no such sheet'] = workbook.sheet_index('no such sheet')
    result['sheet_index'] = index
    record['open'] = result
    return record


def main():
    names = sorted(os.listdir(CORPUS))
    count = 0
    with open(OUT, 'w', encoding='utf8', newline='\n') as stream:
        for name in names:
            with open(os.path.join(CORPUS, name), 'rb') as f:
                data = f.read()
            stream.write(json.dumps(dump(name, data), sort_keys=True))
            stream.write('\n')
            count += 1
    print(F'{count} records written to {OUT}')


if __name__ == '__main__':
    main()
