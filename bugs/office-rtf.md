# Defects in the reference found while porting the office_rtf area

All reproductions use the oracle interpreter from `the repository root`:
`PY=oracle/.venv/Scripts/python.exe -I`; the script `temp/office/rtf/scripts/bugcheck.py`
runs the library cases below.

## 1. `RtfInfoParser` crashes with `OverflowError` on a large date part

What happens: a date part of `\creatim`, `\revtim`, `\printim` or `\buptim` whose value does not
fit a C long makes the whole parser raise, so `docmeta` loses all metadata of the document.

    $PY -c "from refinery.lib.ole.rtf import RtfInfoParser; RtfInfoParser(rb'{\rtf1{\info{\creatim\yr2020\mo99999999999}}}')"
    OverflowError: Python int too large to convert to C long

What should happen: the date is invalid and is dropped, as for `\mo13`.

Where: `refinery/lib/ole/rtf.py:709-722`, `_assemble_date` catches `ValueError` only, while
`datetime()` raises `OverflowError` for arguments beyond a C long.

Suggested fix: `except (ValueError, OverflowError): return None`.

Rust: deviates; `RtfInfoParser` drops the date (`src/ole/rtf.rs`, `assemble_date`). The library
vector of this input records the Python crash and is skipped by `tests/office/rtf.rs`.

## 2. Control word parameters with more than 4300 digits crash both RTF parsers

What happens: `int(param)` refuses strings of more than 4300 digits (`sys.int_info.str_digits_check_threshold`),
so `\bin` with such a parameter crashes `RtfObjParser` (and `xtrtf`) and `RtfInfoParser`, and a
count control word inside `\info` crashes `RtfInfoParser`.

    $PY temp/office/rtf/scripts/bugcheck.py
    bin5000 RtfObjParser ValueError Exceeds the limit (4300 digits) for integer string conversion ...
    info5000 RtfInfoParser ValueError Exceeds the limit (4300 digits) for integer string conversion ...

What should happen: MS Word reads such a parameter as some (clamped) number; the parser should not
fail on malformed input, which is what it was designed for ("handles malformed RTF as MS Word
does").

Where: `refinery/lib/ole/rtf.py:549` (`_bin`), `:773` and `:776` (`RtfInfoParser.control_word`).

Suggested fix: clamp the parameter text before converting, e.g. `int(param[:20])`, or catch
`ValueError`.

Rust: deviates; parameters are saturated to the range of `i64` (`src/ole/rtf.rs`,
`parse_param`), so `\bin` reads to the end of the data and no error is raised. No conformance
vector is recorded for this input.
