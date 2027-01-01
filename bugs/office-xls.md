# Defects in the reference found while porting the Excel readers (office_xls)

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`. The corpus files are made
by `temp/office/xls/make_corpus.py` (into `temp/office/xls/corpus/`).

## 1. `xlxtr` crashes with IndexError on a reference with an empty sheet part

What happens: a reference like `!A1` (separator, but nothing before it) raises.

    $ $PY xlxtr '!A1' < temp/office/xls/corpus/small8.bin
    IndexError: string index out of range

What should happen: the empty sheet part names no sheet (or the reference is taken as a sheet
name, as for every other reference that does not parse); no exception.

Where: `refinery/units/formats/office/xlxtr.py:57`: after `int(sheet, 0)` fails, the code
indexes `sheet[0]` without checking that `sheet` is not empty.

Suggested fix: `if len(sheet) > 2 and sheet[0] in ('"', "'") and sheet[~0] == sheet[0]:`.

Rust: matches the reference (an `IndexError`), `src/units/formats/office/xlxtr.rs`.

## 2. `xlxtr` crashes with UnicodeEncodeError on an OOXML string escape of a surrogate

What happens: the `ST_Xstring` escape `_xD800_` in a cell value decodes to a lone surrogate
(`decode_xstring` in `refinery/lib/excel/common.py`), which `value.encode(self.codec)` in
`xlxtr.process` cannot encode; the unit stops after the cells before it.

    $ $PY xlxtr < temp/office/xls/corpus/ooxml_surrogate.xlsx
    ok
    UnicodeEncodeError: 'utf-8' codec can't encode character '\ud800' in position 0: surrogates not allowed

What should happen: the cell is extracted (for example with `surrogatepass` or with the escape
left as it is, which is what Excel shows for an unpaired surrogate).

Where: `refinery/lib/excel/common.py`, `decode_xstring` (`chr(int(hex, 16))` for any code), and
`refinery/units/formats/office/xlxtr.py:167`.

Suggested fix: leave `_xD800_`..`_xDFFF_` undecoded in `decode_xstring`, or encode with
`surrogatepass` in `xlxtr`.

Rust: matches the reference (the cells before it, then an error).

## 3. An OOXML row number with more than 4300 digits escapes as ValueError

What happens: the `r` attribute of a `row` element passes `isdigit()` and goes through `int()`,
which raises `ValueError` beyond 4300 digits. The exception is not an `ExcelFormatError`, so it
escapes `OoxmlSheet.cells` and `xlxtr` fails instead of logging a defective sheet.

    oracle/.venv/Scripts/python.exe -I -c "import sys; sys.path.insert(0,'temp/office/xls'); \
      import ooxmlw as O; from refinery.lib.excel import open_workbook; \
      d=O.xlsx([O.sheet('S',[O.row([O.cell(None,1)],'9'*5000)])]); \
      print(list(open_workbook(d).sheets()[0].cells()))"
    ValueError: Exceeds the limit (4300 digits) for integer string conversion ...

What should happen: an `ExcelFormatError` (or the row counted on as for a malformed `r`).

Where: `refinery/lib/excel/ooxml.py:113-119`.

Suggested fix: catch `ValueError` around `int(reference)` like the cell references do.

Rust: deviates. Row numbers are 64-bit (`Cell.row` is an `i64`); a larger number is clamped to
`i64::MAX` and no error is raised (this also makes the vector `x32de6147cf7` of `xlxtr`, a row
number of 21 digits, fail: the reference prints the exact number).

## 4. `xlxtr` documentation: without references the unit does not list sheet names

What happens: the docstring says "If no sheet references are given, the unit lists all sheet
names", but without references the unit uses the reference `*` and extracts every cell of every
worksheet and macrosheet.

    $ $PY xlxtr < temp/office/xls/corpus/small8.bin
    1
    a
    ...

Where: `refinery/units/formats/office/xlxtr.py:135-140`.

Suggested fix: correct the help text ("extracts all cells of all sheets").

Rust: the behaviour matches; the help text is generated from the reference.

## 5. `iterparse` loop clears elements that the parser has already built further

What happens: `OoxmlSheet.cells` (and `_load_shared_strings`) call `element.clear()` and
`root.clear()` after every `row` (`si`). `iterparse` hands out the events of a 16 KiB feed only
after parsing the whole feed, so `root.clear()` removes children of the root that come after the
row being processed. When the root element is itself a `row` (or `si`), its cells vanish:

    corpus file ooxml_root_row.xlsx, sheet part `<row r="3"><c><v>1</v></c><row/><c><v>2</v></c></row>`
    -> no cells at all; the result depends on where the 16 KiB boundaries fall.

What should happen: the cells `A3=1` and (counting on) `A4=2`, independent of the read size.

Where: `refinery/lib/excel/ooxml.py:136-137` and `:381-382`.

Suggested fix: clear only elements whose end event has been processed and do not clear the root
while it is still open (or use `events=('end',)` and clear the parent of the row).

Rust: matches the reference, including the dependency on the 16 KiB feed boundaries
(`replay` in `src/excel/ooxml.rs`).

## 6. XLSB: a style part that fails to load leaves a partial table behind

What happens: `XlsbWorkbook._load_styles` sets `self._style_formats = []` first and fills it
record by record; when a record is defective, the `ExcelFormatError` (or a `UnicodeDecodeError`,
which the sheet wraps) propagates out of the first sheet, but the next sheet sees the partial
table as if it were complete and classifies dates by it.

    corpus file xlsb_styles_trunc.xlsb: sheet `S` fails with "the record body ends inside a
    value", sheet `T` then reads with two of the cell formats.

What should happen: the same error for every sheet, or a table that is only kept when it was
read in full.

Where: `refinery/lib/excel/xlsb.py:490-510`.

Rust: matches the reference.
