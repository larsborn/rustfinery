# Defects in the reference found while porting `refinery.lib.inno.delphi`

All reproductions use the oracle interpreter from `the repository root`:
`oracle/.venv/Scripts/python.exe -I -c "..."`.

## 1. A Variant string with an exponent of only zeros crashes every numeric conversion

What happens: `ole_number` raises `ValueError` for a number whose exponent digits are all zeros,
so converting the Variant strings `'1e0'`, `'5E+0'`, `'2.5e00'` to a number (`to_real`,
`to_currency`, `to_integer` after `Val` fails, `to_boolean`, every operator and comparison with
such a string) crashes the emulator with a Python exception instead of giving the number.

    >>> from refinery.lib.inno.delphi.numbers import ole_number, FormatSettings
    >>> ole_number('1e0', FormatSettings())
    ValueError: invalid literal for int() with base 10: ''
    >>> ole_number('1e5', FormatSettings())
    OleNumber(value=Fraction(100000, 1), exponent=True)

What should happen: `'1e0'` reads as `OleNumber(Fraction(1), True)`.

Where: `refinery/lib/inno/delphi/numbers.py:589-590`, `_bounded_exponent`: after
`digits = digits.lstrip('0')` the text is empty and `int(digits)` raises.

Suggested fix: `exponent = int(digits or '0') if len(digits) <= len(str(limit)) else limit`.

Rust: deviates (reads the exponent as 0); `src/inno/delphi/numbers.rs`, `bounded_exponent`. The
15 vectors where Python raises are skipped by `tests/inno_delphi.rs` and counted in its output.

## 2. `shortest` raises `ValueError` for an exact value that is not an Extended

What happens: `numbers.shortest` searches for at most 21 digits whose nearest Extended equals the
value; for a value that `x87.real` made exactly but that has more than 64 mantissa bits, or lies
below the smallest denormal Extended, no such digits exist and the function raises
`ValueError(value)`. Such values come out of `FPU.load` for integers of more than 64 bits and out
of `real()` directly.

    >>> from refinery.lib.inno.delphi.numbers import shortest
    >>> from refinery.lib.inno.delphi.x87 import real, FPU
    >>> shortest(real(2**64 + 1, -64))
    ValueError: Extended(18446744073709551617, -64)
    >>> shortest(FPU().load(2**64 + 3))
    ValueError: Extended(18446744073709551619, 0)

What should happen: a text for every value (for example the digits of the exact value, or of
the value rounded to an Extended), since the function is used to show values.

Where: `refinery/lib/inno/delphi/numbers.py:755-768` (the `for ... else: raise ValueError`).

Suggested fix: round the target to the Extended format first (`_NEAREST.round(value,
Format.Extended)` does nothing for an `Extended`; use `_NEAREST._round(m, e, Format.Extended,
Format.Extended)`), or fall back to the exact decimal digits.

Rust: deviates in the crash case only: `shortest` returns the repr `Extended(m, e)` instead of
panicking (`src/inno/delphi/numbers.rs`, `shortest`). 6 vectors skipped.

## 3. `ole_number` reads non-ASCII digits after `&H` and `&O`

What happens: the hexadecimal and octal branch checks the digits with `str.isalnum` and converts
them with `int(digits, base)`, which both accept every Unicode decimal digit; so `'&H١٢'`
(Arabic-Indic digits) reads as 0x12 = 18, while the decimal branch only accepts `[0-9]`. Windows'
`VarR8FromStr` most likely does not read such digits (not verified).

    >>> ole_number('&H١٢', FormatSettings())
    OleNumber(value=Fraction(18, 1), exponent=False)
    >>> ole_number('١٢', FormatSettings()) is None
    True

What should happen: `None` for any character outside `[0-9A-Fa-f]` (hexadecimal) or `[0-7]`
(octal).

Where: `refinery/lib/inno/delphi/numbers.py:661-669`.

Suggested fix: test the digits against `re.fullmatch('[0-9A-Fa-f]+')` / `'[0-7]+'` before
`int`.

Rust: matches the reference (a table of the Unicode Nd digit ranges in
`src/inno/delphi/numbers.rs`, `python_digit`; the length check for more than 800 digits uses
Rust's `char::is_alphanumeric`, which can differ from `str.isalnum` for rare characters).
