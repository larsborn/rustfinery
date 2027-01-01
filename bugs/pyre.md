# Defects found while building the regular expression engine (`crate::pyre`)

Found while comparing the engine against Python's `re` on the patterns of
`refinery/lib/patterns/__init__.py` (checkout `refinery` at `8a6dca615`, CPython 3.13.2).
Entries 1 to 10 are defects in refinery's patterns; entries 11 to 13 are behaviour of CPython's
`re` that looks like a bug and that the engine reproduces.

All reproductions are in one script, run in `the repository root` with the oracle:

    oracle\.venv\Scripts\python.exe -I temp\pyre\repro.py

The lines quoted below are copied from its output. Operations that may not return run in a
separate process there and are abandoned after ten seconds.

The engine itself has no deviation from Python in any of these: it rejects the patterns that
Python rejects, and it backtracks like Python on the ones that are slow.

## 1. `formats.numarray` cannot be compiled

- Reproduction:

      formats.numarray.value.bin: PatternError redefinition of group name '__fp1__' as group 5; was group 2 at position 335

- Expected: a pattern for numbers that are separated by commas or semicolons, like `intarray`.
- Cause: `refinery/lib/patterns/__init__.py:584` builds the pattern with `tokenize(_pattern_number,
  ...)`, and `tokenize` (line 214) inserts the token three times. `_pattern_number` (lines 344 to
  347) contains the named groups `__fp1__` and `__fp2__` for its conditionals, and a group name
  can be defined only once. Everything that compiles the pattern fails.
  (The assignment to `_pattern_number` in line 343 is dead; line 344 replaces it.)
- Fix (not tested): write `_pattern_number` without named groups, as an alternation of the two
  float forms (each with its optional exponent) and the integer form with its lookahead.

## 2. `formats.base58` and `formats.base62` cannot be compiled

- Reproduction:

      formats.base58.value.bin: PatternError missing ), unterminated subpattern at position 0
      formats.base62.value.bin: PatternError missing ), unterminated subpattern at position 0

- Expected: patterns for Base58 and Base62 strings.
- Cause: lines 596 and 598 pass `R'(?:[1-9A-HJ-NP-Za-km-z]'` and `R'(?:[0-9A-Za-z]'` to `alphabet`,
  which wraps its argument in `(?:...)` itself; the stray `(?:` is never closed. `b58.handles` and
  `b62.handles` compile the pattern and raise for every input.
- Fix: drop the `(?:` from both.
- This is the defect `encoding-1` in `temp/bugs/encoding.md`, found there through the units.

## 3. `formats.base16s` backtracks exponentially when `fullmatch` fails

- Reproduction:

      pattern: (?:[0-9a-fA-F]+\s*)+(?:[0-9a-fA-F]+)
      fullmatch(b'a' * 20 + b'!'): False after 0.03s
      fullmatch(b'a' * 24 + b'!'): False after 0.41s
      fullmatch(b'a' * 28 + b'!'): False after 6.93s
      fullmatch(b'a' * 32 + b'!'): no result after 10s

- Expected: the answer `False` in linear time. `hex.handles` (`refinery/units/encoding/hex.py:29`)
  calls `formats.b16s.value.bin.fullmatch(data)` on the input, so 32 hexadecimal digits that are
  followed by anything else stall it.
- Cause: line 616 is `tokenize(R'[0-9a-fA-F]+', R'\s*', bound='')`, which gives a repeated group
  that contains a repeat and a separator that may be empty (line 220). A run of n digits can be
  split into tokens in 2^(n-1) ways, and all of them are tried before the match fails.
- Fix: `[0-9a-fA-F](?:\s*[0-9a-fA-F])+` accepts the same strings (checked for all strings of up to
  six characters over `a`, space, line feed and `!`) and has only one way to match:

      rewritten: [0-9a-fA-F](?:\s*[0-9a-fA-F])+
      fullmatch(b'a' * 5000 + b'!'): False after 0.00s

## 4. `formats.hexdump` never matches a dump that ends with a line break, and takes exponential time to find out

- Reproduction, on six lines of ordinary `xxd` output (`00000000: 00 0d 1a ...  ................`):

      fullmatch(2 lines): False after 0.00s
      fullmatch(3 lines): False after 0.01s
      fullmatch(4 lines): False after 0.08s
      fullmatch(5 lines): False after 1.32s
      fullmatch(6 lines): no result after 10s
      fullmatch(6 lines, no line break at the end): True after 0.00s
      search(6 lines): True after 0.00s

- Expected: a hexdump is recognized with or without a line break at its end, in linear time.
- Cause: line 628 is `tokenize(_pattern_hexline, bound='', sep=R'\s*\n')`, that is
  `(?:line\s*\n)+(?:line)`: the last line must not be followed by a line break, so `fullmatch`
  fails for the usual output of a dump tool. Before it fails, every line is tried in many ways,
  because the pieces of a line overlap: the optional text column `(?:[ \t]+(.+?))?` can take any
  suffix of the hex bytes, and `\s*` occurs both in front of the bytes and behind the text. The
  time grows by a factor of about 16 per line. `search` and `finditer` (which `carve` uses) are
  not affected, because they find a match on the first attempt.
- Fix (not tested): permit `(?:\r?\n)?` at the end, and make a line unambiguous, for example by
  not letting the text column start with something that continues the hex bytes and by using
  `[ \t]*` instead of `\s*` inside a line. An atomic group around the line is fast, but it changes
  what the text column captures.

## 5. `checks.json` backtracks exponentially on input without a closing bracket

- Reproduction:

      match(b'[' * 18): False after 0.01s
      match(b'[' * 22): False after 0.11s
      match(b'[' * 26): False after 1.85s
      match(b'[' * 30): no result after 10s
      search(b'[1,' * 6): False after 0.01s
      search(b'[1,' * 8): False after 0.19s
      search(b'[1,' * 10): False after 7.09s
      search(b'[1,' * 12): no result after 10s

- Expected: no match, quickly.
- Cause: lines 457 to 460. The pattern is `[\[\{](?:string|token|[,\]\}\[\{\s]+)*[\]\}]`; the
  last alternative is a repeat inside a repeat, and `]`, `}` and `,` are also matched by the
  token alternative, so a run of brackets and commas can be split in exponentially many ways.
- Fix (not tested): remove the `+` from `[,\]\}\[\{\s]+` and remove `\]|\}` and `(?:\s*,)?` from
  the token alternative, so that every character of the input can be consumed by exactly one
  alternative.

## 6. `checks.json` accepts `none` and rejects `null`

- Reproduction:

      checks.json fullmatch b'[null]': False
      checks.json fullmatch b'{"a": null}': False
      checks.json fullmatch b'[none]': True
      checks.json fullmatch b'[true, false, 1]': True

- Expected: the JSON literal `null` is a JSON token; `none` is not.
- Cause: line 459, `(?:none|true|false|...)`.
- Fix: `null` instead of `none`.

## 7. `formats.base64`, `base64u` and `base64s` match the empty string

- Reproduction:

      formats.base64: lower=-2 pattern=(?:(?:[0-9a-zA-Z\+/]{4}))*(?:(?:[0-9a-zA-Z\+/]{2,3})={0,2})?
          finditer(b'!!TWFu!!') spans: [(0, 0), (1, 1), (2, 6), (6, 6), (7, 7), (8, 8)]
      formats.base64u: lower=-5 pattern=(?:[-\w]{4})*(?:[-\w]{2,3}={0,3})?
          finditer(b'!!TWFu!!') spans: [(0, 0), (1, 1), (2, 6), (6, 6), (7, 7), (8, 8)]
      formats.base64s: lower=-2 pattern=(?:[-\s\w\+/])*(?:={0,3})?
          finditer(b'!!TWFu!!') spans: [(0, 0), (1, 1), (2, 6), (6, 6), (7, 7), (8, 8)]

- Expected: at least one character, like the other alphabets (`lower` defaults to 1). As it is,
  `finditer` reports an empty match at every offset that is not Base64, `fullmatch(b'')` succeeds,
  and on the 277 kB text of the benchmark `formats.base64` yields 116321 matches, of which 84041
  are empty.
- Cause: `alphabet.__init__` (line 179) subtracts `suffix_max` from `lower`, which becomes
  negative, and `_sized_suffix` then emits `*`. The suffix is optional, so nothing is required.
  (`base64u` also lacks `token_size=4`, so its bounds are counted in letters, not in groups.)
- Fix: when the bound drops below one, still require one character, for example by putting
  `(?=[letters])` in front of the pattern, or do not let `lower` fall below 1 token.

## 8. `formats.base92` accepts the double quote, which is not a Base92 letter

- Reproduction:

      formats.base92 fullmatch b'ab"cd': True
      b92.handles(b'ab"cd'): True
      b92().process(b'ab"cd'): KeyError 34

- Expected: `handles` is false for data that the decoder cannot decode.
- Cause: line 291, `[!-_a-}]`. The alphabet in `refinery/units/encoding/b92.py:6` is `!`, then `#`
  to `_`, then `a` to `}`; the range `!-_` includes `"`.
- Fix: `[!#-_a-}]` in both places.

## 9. `formats.ascii85` and `a85s` reject the letter `z`

- Reproduction:

      base64.a85encode(four zero bytes + abcd) = b'z@:E_W', decodes to b'\x00\x00\x00\x00abcd'
      formats.ascii85 fullmatch b'z@:E_W': False
      a85.handles(b'z@:E_W'): False

- Expected: Ascii85 abbreviates a group of four zero bytes to `z`; the `a85` unit encodes with
  `base64.a85encode` and decodes with `base64.a85decode`, which produce and accept it, so
  `a85.handles` (`refinery/units/encoding/a85.py:24`) should accept it as well. A match of the
  pattern also ends at every `z`.
- Cause: lines 604 and 622, `[!-u]` and `[!-u\s]`.
- Fix: `[!-uz]` and `[!-uz\s]`.

## 10. The wallet patterns `TRON`, `DOT` and `XRP` use all letters and digits instead of Base58

- Reproduction:

      wallets.TRON fullmatch b'TOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOO': True
      wallets.DOT fullmatch b'100000000000000000000000000000000000000000000000': True
      wallets.XRP fullmatch b'r0000000000000000000000000': True

- Expected: these addresses are Base58 strings, which never contain `0`, `O`, `I` and `l`; the
  other wallet patterns use `[1-9A-HJ-NP-Za-km-z]`.
- Cause: lines 672, 685 and 691: `1[0-9a-zA-Z]{47}`, `T[A-Za-z1-9]{33}`, `r[0-9a-zA-Z]{24,34}`.
- Fix: use the Base58 class in all three (the alphabet of XRP has a different order, but the same
  letters).

## 11. CPython: `match` with `pos > endpos` finds an empty match behind `endpos`, depending on the pattern

- Reproduction:

      re.compile(b'').match(b'abcdef', 5, 3):     <re.Match object; span=(5, 5), match=b''>
      re.compile(b'').search(b'abcdef', 5, 3):    None
      re.compile(b'').fullmatch(b'abcdef', 5, 3): None
      re.compile(b'a*').match(b'abcdef', 5, 3):   None

- Expected: no match in all four cases, or an empty match in all of them; the documentation says
  that nothing is found if `endpos` is less than `pos`.
- Cause: `state_init` in `Modules/_sre/sre.c` clamps `pos` and `endpos` to the length of the
  string separately, so the matcher starts with `ptr > end`. `SRE(search)` checks for that,
  `SRE(match)` does not, and its operators only test `ptr >= end`. The empty pattern and
  `(?:ab)*` therefore match at `pos`; `a*` does not, because `REPEAT_ONE` compares its minimum
  of zero with the negative `end - ptr`.
- The engine reproduces this (`State::new` and `match_here` in `src/pyre/vm.rs`).

## 12. CPython: `$` in MULTILINE mode looks at the byte at `pos` when `pos > endpos`

- Reproduction:

      re.compile(b'$', re.M).match(b'ab\ncd', 2, 1): <re.Match object; span=(2, 2), match=b''>
      re.compile(b'$', re.M).match(b'ab\ncd', 3, 1): None
      re.compile(b'$', re.M).match(b'ab\ncd', 1, 1): <re.Match object; span=(1, 1), match=b''>

- Expected: the subject ends at `endpos`; whether there is a line feed at offset 2 should not
  matter for a match that is limited to the first byte.
- Cause: `SRE_AT_END_LINE` in `SRE(at)` is `ptr == state->end || SRE_IS_LINEBREAK(ptr[0])` and
  reads `ptr[0]` without checking that `ptr` is in front of the end. With `pos > endpos` this
  reads behind `endpos` (and at `pos == len(string)` the terminating zero of the bytes object).
- The engine reproduces this (`State::at` in `src/pyre/vm.rs`).

## 13. CPython: `\B` does not match in an empty subject

- Reproduction:

      re.search(rb'\B', b''): None
      re.search(rb'\b', b''): None
      re.search(rb'\B', b' '): <re.Match object; span=(0, 0), match=b''>
      re.compile(rb'\B').search(b' ', 0, 0) with endpos 0: None

- Expected: `\B` is the negation of `\b`, so it matches where `\b` does not. CPython 3.14 changed
  this for the empty string.
- Cause: `SRE_AT_NON_BOUNDARY` returns 0 if `state->beginning == state->end`, which is also the
  case for any string when `endpos` is 0 (last line above).
- The engine reproduces the behaviour of 3.13 (`State::at` in `src/pyre/vm.rs`).
