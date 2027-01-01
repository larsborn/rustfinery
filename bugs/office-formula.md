# Defects in the reference found while porting `refinery.lib.excel.common` and `refinery.lib.excel.formula`

All reproductions use the oracle interpreter from `the repository root`:
`oracle/.venv/Scripts/python.exe -I -c "..."`.

## 1. `column_letters` loops forever on a negative column, and so does the synthesizer

What happens: `column_letters(-1)` never returns. `divmod(col - 1, 26)` floors toward negative
infinity, so `col` stays at `-1` and `while col:` never ends. The synthesizer calls it for every
`XlA1Reference`, so printing a reference whose column a transformation (or a caller) made
negative hangs as well.

    $ timeout 5 python -I -c "from refinery.lib.excel.common import column_letters; column_letters(-1)"
    (exit 124: killed after 5 seconds)
    $ timeout 5 python -I -c "from refinery.lib.excel.formula import synthesize_formula
    from refinery.lib.excel.formula.model import XlA1Reference
    synthesize_formula(XlA1Reference(row=1, col=-3))"
    (hangs)

What should happen: return `''` (or raise `ValueError`) for `col <= 0`.

Where: `refinery/lib/excel/common.py:128-136` (`while col:`).

Suggested fix: `while col > 0:`.

Rust: deviates; `column_letters` returns the empty string for every `col <= 0`
(`src/excel/common.rs`, `column_letters`), so the synthesizer prints only the row.

## 2. `ref2rc` accepts a reference followed by a newline

What happens: the pattern `^([A-Za-z]+)(\d+)$` is matched with `re.match`, and `$` also matches in
front of a final newline, so `ref2rc('A1\n')` returns `(1, 1)` while `ref2rc('A1 ')` and
`ref2rc('A1\n\n')` raise `ValueError`. `\d` also admits digits of every script
(`ref2rc('B\u0661\u0662') == (12, 2)`).

    $ python -I -c "from refinery.lib.excel.common import ref2rc; print(ref2rc('A1\n'), ref2rc('B\u0661\u0662'))"
    (1, 1) (12, 2)

What should happen: only ASCII digits and no trailing newline (`re.fullmatch(R'([A-Za-z]+)([0-9]+)', ref)`).

Where: `refinery/lib/excel/common.py:114`.

Rust: matches the reference (`src/excel/common.rs`, `ref2rc`).

## 3. `parse_formula` loops forever (and eats memory) with an empty list separator

What happens: with `International(list_separator='')`, `self._peek() == self._sep` is true at the
end of the text, where `_peek` returns `''`. An unclosed call then appends `XlMissingArgument`
nodes and advances the cursor past the end forever; memory grows without bound.

    $ timeout 10 python -I -c "from refinery.lib.excel.formula import parse_formula, International
    parse_formula('=F(1', International('', '[', ']'))"
    (exit 124: killed after 10 seconds; the process grew past 800 MB in a longer run)

What should happen: the separator never matches the end of the text (compare
`self._src.startswith(self._sep, self._pos)` with a non-empty separator, or reject an empty one).

Where: `refinery/lib/excel/formula/parse.py:535-543` (`_maybe_call`).

Rust: deviates; the call is refused and the text becomes `XlUnparsedFormula`
(`src/excel/formula/parse.rs`, `maybe_call`).
