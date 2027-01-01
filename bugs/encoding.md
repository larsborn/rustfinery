# Defects in the reference implementation: group `encoding`

Found while porting the units in `refinery/units/encoding` (checkout `refinery` at `8a6dca615`).
All reproductions are in one script and are run in `the repository root` with the oracle:

    oracle\.venv\Scripts\python.exe -I temp\encoding\repro.py            (everything that returns)
    oracle\.venv\Scripts\python.exe -I temp\encoding\repro.py hang1      (defect 2)
    oracle\.venv\Scripts\python.exe -I temp\encoding\repro.py hang2      (defect 3)
    oracle\.venv\Scripts\python.exe -I temp\encoding\repro.py nonumpy    (defect 5)

Each line of its output is `<unit> <arguments> <- <input>` followed by the outputs or the exception;
the lines quoted below are copied from it. The script runs a unit like the conformance recorder does
(`unit.act(Chunk(data))` on a detached unit).

## 1. `b58 -F` and `b62 -F` always fail: the patterns `base58` and `base62` do not compile

- Reproduction:

      b58 -F <- b'JxF12TrwUP45BMd'
          PatternError: missing ), unterminated subpattern at position 0
      b62 -F <- b'JxF12TrwUP45BMd0'
          PatternError: missing ), unterminated subpattern at position 0

- Expected: the data is decoded (it is Base58 / Base62), or passed on if it is not.
- Cause: `refinery/lib/patterns/__init__.py:596` and `:598` define the letter classes as
  `R'(?:[1-9A-HJ-NP-Za-km-z]'` and `R'(?:[0-9A-Za-z]'` with a stray `(?:`. `alphabet` wraps the
  class in `(?:...)` itself, so the pattern has an unbalanced bracket; it fails as soon as
  `formats.b58.value.bin` is compiled, which `b58.handles` / `b62.handles` do. Any other use of
  these two formats has to fail in the same way (not tried).
- Fix: drop the `(?:` from both classes.
- Rust: deviates, `handles` implements the intended patterns (`src/units/encoding/bigint.rs`).

## 2. `bigint` never returns for a negative number with `-d` and a base

- Reproduction: `repro.py hang1` runs `bigint 10 -d` on `b'-5'` and does not terminate (killed
  after 20 seconds; exit status 124 of `timeout`).
- Expected: an error; a negative number has no unsigned byte representation
  (`bigint -d` on `b'-5'` with the default base fails with `OverflowError` as it should).
- Cause: `refinery/units/encoding/bigint.py:134`, `while test > result: log2n -= 1; test >>= 1`.
  With `-d` the sign is not stripped, `int(b'-5', 10)` is negative, and `test` stays at zero,
  which is greater than the result forever.
- Fix: reject `result < 0` before computing the size (or let `-d` reject the sign, see 4).
- Rust: deviates, fails with an error (`src/units/encoding/bigint.rs`, `decode`).

## 3. `base` never returns for an alphabet with a single letter

- Reproduction: `repro.py hang2` runs `base a -R` on `b'x'` and does not terminate. The same
  holds for decoding (`base a` on any non-empty input).
- Expected: an error such as "the alphabet needs at least two letters". (`bigint a` fails with
  `ZeroDivisionError` or `ValueError`, which is at least an error.)
- Cause: `refinery/units/encoding/base.py:22`, `while base ** n < capacity: n += 1` in
  `_block_params` cannot end for `base == 1`. `_args` accepts any alphabet without duplicates.
- Fix: reject alphabets with fewer than two letters in `_args` of both `base` and `bigint`.
- Rust: deviates, fails with an error (`src/units/encoding/base.rs`).

## 4. `base 64 -d` cannot decode anything, and `-d` of `bigint` is not strict

- Reproduction:

      base 64 -d <- b'QUJD'
          Error: Excess padding not allowed
      base 64 <- b'QUJD'
          [b'ABC']

  `QQ` and `QUJ` fail in the same way with "Excess data after padding". For `bigint`, the
  recorded vectors `bigint ab -d` on `b'0101'` (output `05`), `bigint 10 -d` on `b' 5 '` and on
  `b'1_2'` (outputs `05` and `0c`) show digits that are not in the alphabet being accepted.
- Expected: `base 64 -d` decodes input that consists of Base64 letters only; `-d` rejects every
  character that is not a letter of the alphabet.
- Cause: `refinery/units/encoding/base.py:125` passes `data + b'==='` to `b64decode` with
  `validate=True`; the three padding characters that make the lenient mode tolerant are exactly
  what the strict mode rejects. In `refinery/units/encoding/bigint.py:107` to `:116`, the strict
  mode only skips the stripping; the digits then go through `bytes.translate` and `int()`, which
  leave the digits of the default alphabet as they are and accept whitespace, underscores and a
  sign.
- Fix: pad to a multiple of four in strict mode (`b'=' * (-len(data) % 4)`); in `bigint`, check
  `re.search(check, data)` in strict mode and raise if it matches.
- Rust: matches the reference in both cases.

## 5. `b64 -F` fails without numpy; its fallback is never reached and would decide differently

- Reproduction: `repro.py nonumpy` (numpy made unavailable with `sys.modules['numpy'] = None`):

      b64 -F <- b'SGVsbG8gV29ybGQ='
          RefineryImportMissing: numpy

  With numpy the same call gives `[b'Hello World']`.
- Expected: the variant in pure Python is used when numpy is missing, with the same verdict.
- Cause: `refinery/units/encoding/b64.py:43` to `:45`: `np = cls._numpy` does not import
  anything, the accessor is lazy, so that `except ImportError` never triggers and the failure
  happens at `np.histogram` in the `else` branch. The unreachable variant also returns `True` as
  soon as it has seen more than 60 different characters (`:54`), before the tests that the numpy
  variant applies to every input, so the two would disagree (suspected, read from the code).
- Fix: force the import inside the `try` (for example `np = cls._numpy; np.histogram`), and
  remove the early `return True` or apply it in both variants.
- Rust: implements the numpy variant (`src/units/encoding/b64.rs`, `handles`).

## 6. `url -R` leaves most punctuation unescaped

- Reproduction:

      url -R <- b'a<b>c{d}|e^f`g[h]i:j;k=l?m@n'
          [b'a<b>c{d}|e^f`g[h]i:j;k=l?m@n']

- Expected: by the documentation of the unit, only alphanumeric characters, backslash, slash,
  underscore, dot, dash and tilde are kept: `a%3Cb%3Ec%7Bd%7D%7Ce%5Ef%60g%5Bh%5Di%3Aj%3Bk%3Dl%3Fm%40n`.
- Cause: `refinery/units/encoding/url.py:55`, the class `[^a-zA-Z0-9_.-~\\/]` contains the
  range `.-~` (0x2E to 0x7E) instead of the three characters.
- Fix: `B'[^a-zA-Z0-9_.~\\\\/-]'`.
- Rust: matches the reference (`src/units/encoding/url.rs`).

## 7. `esc` decodes a single octal digit to the digit itself

- Reproduction:

      esc  <- b'\\7\\1\\0\\10'
          [b'71\x00\x08']

- Expected: `b'\x07\x01\x00\x08'`; the pattern matches octal escapes of one to three digits.
- Cause: `refinery/units/encoding/esc.py:91`: only matches longer than one character are parsed
  as numbers. A single digit falls through to `_UNESCAPE.get(c, c)` at `:108`, which only knows
  `0`.
- Fix: handle `c.isdigit()` before the lookup, or test `c[0] in b'01234567'` instead of the length.
- Rust: matches the reference (`src/units/encoding/esc.rs`).

## 8. `esc -u` fails on surrogate pairs, and `esc` without `-u` truncates `\uXXXX`

- Reproduction:

      esc -u <- b'\\ud83d\\ude00'
          UnicodeDecodeError: 'utf-16-le' codec can't decode bytes in position 0-1: unexpected end of data
      esc  <- b'\\u00e9\\u20ac'
          [b'\xe9\xac']

- Expected: `-u` decodes the pair to U+1F600, as every producer of such escapes (JSON, Java,
  JavaScript, `esc -uR` aside) writes characters beyond the BMP. Without `-u`, dropping the
  high byte of `\u20ac` silently is at least worth a warning.
- Cause: `refinery/units/encoding/esc.py:98` decodes each escape on its own as UTF-16.
- Fix: match runs of `\uXXXX` in the pattern and decode the run as a whole.
- Rust: matches the reference.

## 9. `escvb -R` writes the exclamation mark as `Chr(33)`

- Reproduction:

      escvb -R <- b'Hi!'
          [b'"Hi" & Chr(33)']

- Expected: `"Hi!"`.
- Cause: `refinery/units/encoding/escvb.py:94`, `if 0x22 <= b <= 0x7E or b == 0x20` leaves out
  0x21. The quote 0x22, which the range starts with, is the character that needs the special
  treatment, and it gets it two lines later.
- Fix: `if 0x20 <= b <= 0x7E`.
- Rust: matches the reference (`src/units/encoding/escvb.rs`).

## 10. `uuenc` takes every line but the first for data and fails with internal errors

- Reproduction:

      uuenc  <- b'junk\nbegin 644 a\n#86)C\n`\nend\n'
          ValueError: Invalid length encoding 0x62 in line 0.
      uuenc  <- b'begin 644 a'
          UnboundLocalError: cannot access local variable 'k' where it is not associated with a value
      uuenc  <- b'begin 644 a\n`\n'
          IndexError: index out of bounds on dimension 1

- Expected: the header is searched for with `re.search`, so text before it is evidently meant
  to be allowed, and decoding should start at the line after the header. Truncated input should
  give the `RefineryPartialResult` that the last line of `process` raises, so that `-L` works.
- Cause: `refinery/units/encoding/uuenc.py:27` iterates over all line breaks of the input from
  the second line on, whatever `header.end()` is. With no line break, the loop body never runs
  and `k` at `:53` is unbound; with a trailing line break, `view[br]` at `:33` is out of range.
- Fix: start at the first break after `header.end()`, initialize `k`, and leave the loop when
  `br >= len(view)`.
- Rust: matches the reference, except that the errors have a message
  (`src/units/encoding/uuenc.rs`).

## 11. `escps` (and every `@unicoded` unit) treats the parts around an undecodable byte separately

- Reproduction: recorded vector `escps` on `b'"a\xffb"'`: `ValueError: No quotes found at
  beginning of input.` The literal has its quotes.
- Expected: `b'a\xffb'`.
- Cause: `refinery/lib/decorators.py:57` to `:59` splits the text at bytes that are not UTF-8 and
  calls the method once for each part; `escps.process` needs the whole literal to find its
  quotes. For `htmlesc` the same split hides an entity that spans such a byte, which is harmless.
- Fix: for `escps`, decode with `surrogateescape` and process the text as a whole.
- Rust: matches the reference (`common::unicoded`).
