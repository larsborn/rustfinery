# Defects in the reference implementation: group `pattern`, `refinery.lib.patterns` and regular expression arguments

Found while porting `refinery/lib/patterns`, the regular expression handlers of
`refinery/lib/argformats.py` and the units in `refinery/units/pattern` (checkout `refinery` at
`8a6dca615`). The reproductions of defects 1 to 10 are in one script, run in `the repository root` with
the oracle:

    oracle\.venv\Scripts\python.exe -I temp\pattern\repro.py

Each case prints `<unit> <arguments> <- <input>` (or the expression that is evaluated) followed by
the outputs or the exception; the lines quoted below are copied from its output. The script runs a
unit like the conformance recorder does (`unit.act(Chunk(data))` on a detached unit).

## 1. The format `numarray` does not compile: `carve [num]` always fails

- Reproduction:

      formats.numarray.value.bin
          PatternError: redefinition of group name '__fp1__' as group 5; was group 2 at position 335
      carve [num] <- b'data = 10, 0x0b, 12; x = 1;2'
          PatternError: redefinition of group name '__fp1__' as group 4; was group 1 at position 334
      carve [int] <- b'data = 10, 0x0b, 12; x = 1;2'
          [b'10, 0x0b, 12', b'1;2']

- Expected: `[b'10, 0x0b, 12', b'1;2']`, as for `[int]`.
- Cause: `refinery/lib/patterns/__init__.py:584` builds the array with `tokenize(_pattern_number, ...)`,
  which inserts the token four times; `_pattern_number` (`:344`) defines the named groups `__fp1__`
  and `__fp2__` for its conditionals, so the result defines each name several times.
- Fix: write `_pattern_number` without named groups (the conditionals only choose between an
  optional exponent and the lookahead; an alternation of the float and the integer form does the
  same), or give `tokenize` a way to rename the groups of each copy of the token.
- Rust: matches; the pattern has the same bytes and is reported as not compiling
  (`src/patterns/mod.rs`, `tests/patterns.rs`).

## 2. `(??num)` cannot be used in any regular expression argument

- Reproduction:

      rex (??num) <- b'foo 12 bar 1.5'
          PatternError: unknown group name '__fp1__' at position 122
      resub (??num) N <- b'foo 12 bar 1.5'
          PatternError: unknown group name '__fp1__' at position 122

  The expanded pattern ends in
  `(?P<__fp1_1__>\.[0-9]*)?|(?P<__fp2_1__>\.[0-9]+))(?(__fp1__)(?:[eE][-+]?[0-9]+)?|(?(__fp2__)...`.
- Expected: the numbers `12` and `1.5` are found. The help of every regular expression argument
  lists `number` among the names that `(??name)` accepts.
- Cause: `refinery/lib/argformats.py:1631`: the groups of an inserted pattern are renamed with
  `re.sub(R'(?<=\(\?P[<=])__(\w+)__', ...)`, which finds the definition `(?P<__name__>` and the
  back-reference `(?P=__name__)`, but not the conditional `(?(__name__)...)`. The definitions of
  `number` are renamed and its conditionals are not.
- Fix: also rename after `(?(`, i.e. use the lookbehind `(?<=\(\?P[<=]|\(\?\()`; or fix defect 1 by
  removing the named groups from `_pattern_number`, which fixes this as well.
- Rust: matches (`src/regex.rs`, `extend_pattern`); the vector `(??num)` in
  `conformance/core/multibin.jsonl` has the same bytes.

## 3. `base58` and `base62` fail everywhere, not only in `b58 -F` and `b62 -F`

- Reproduction:

      carve b58 <- b'data = 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy'
          PatternError: missing ), unterminated subpattern at position 0
      carve base62 <- b'data = 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy'
          PatternError: missing ), unterminated subpattern at position 0
      rex (??b58) <- b'data = 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy'
          PatternError: missing ), unterminated subpattern at position 0
      rex f:b62 <- b'data = 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy'
          PatternError: missing ), unterminated subpattern at position 0

- Expected: the Base58 string is carved.
- Cause: the stray `(?:` in `refinery/lib/patterns/__init__.py:596` and `:598`; this is defect 1 of
  `temp/bugs/encoding.md`, which only tried `b58 -F` and `b62 -F`. Every user of the two formats is
  affected: `carve`, `csd`, `csb`, `(??b58)`, `(??b62)`, `f:b58`, `f:b62`.
- Fix: drop the `(?:` from both letter classes.
- Rust: matches; both patterns have the bytes of the reference and do not compile
  (`tests/patterns.rs` checks that).

## 4. A group that did not take part in a match is written as its own number

- Reproduction:

      rex a(b)?c x{1} <- b'ac and abc'
          [b'x1', b'xb']
      rex (a)|(b) [{1}{2}] <- b'ab'
          [b'[a2]', b'[1b]']
      resub a(b)?c [{1}] <- b'ac and abc'
          [b'[1] and [b]']

- Expected: an empty string for the group, as `re.sub` and `Match.expand` produce it:
  `[b'x', b'xb']`, `[b'[a]', b'[b]']`, `[b'[] and [b]']`. The plain transformation `{1}` of `rex`
  is handled separately and skips the match (`rex a(b)?c {1}` gives `[b'b']`).
- Cause: `refinery/lib/meta.py:913`: `value = args[index]` is `None` for such a group, which the
  code that follows takes for "not found yet". The field `1` is then looked up as a variable and
  finally evaluated as a Python expression, whose value is the integer 1.
  `refinery/units/pattern/rex.py:70` and `resub.py` pass the group list with its `None` entries.
- Fix: replace `None` by `B''` in the group list in `rex` and `resub` (`rex` already does that for
  the named groups).
- Rust: matches (`src/units/pattern/rex.rs`, `format_match`); covered by vectors in
  `conformance/vectors/extra/rex.jsonl` and `resub.jsonl`.

## 5. `dnsdomain` does not find names that contain an upper case letter

- Reproduction:

      dnsdomain  <- b'\x03www\x07example\x03com\x00'
          [b'www.example.com']
      dnsdomain  <- b'\x03WWW\x07EXAMPLE\x03COM\x00'
          []
      dnsdomain  <- b'\x03www\x07Example\x03com\x00'
          []

- Expected: `WWW.EXAMPLE.COM` and `www.Example.com`. DNS names are case-insensitive, resolvers that
  use 0x20 encoding send mixed case on purpose, and the unit itself allows upper case letters in
  `_DOMAIN_CHARACTERS`.
- Cause: `refinery/units/pattern/dnsdomain.py:10`: the pattern for a label is `[a-z0-9\-\_]{n}`,
  lower case only, and it is compiled without `re.IGNORECASE`. The check against
  `_DOMAIN_CHARACTERS` in `:39` can therefore never fail; it also looks at one character less than
  the label has (`match[pos + 1 : pos + length]` instead of `pos + 1 + length`).
- Fix: use `[a-zA-Z0-9\-\_]` in `_lps` and remove the redundant check.
- Rust: matches (`src/units/pattern/dnsdomain.rs`).

## 6. Size limits of `carve b64u` are four times too large

- Reproduction (the input contains a string of 20 letters in the URL-safe alphabet):

      carve b64u -n 11 <- b'the data is SGVsbG8tV29ybGQ_SGVs and more'
          [b'SGVsbG8tV29ybGQ_SGVs']
      carve b64u -n 13 <- b'the data is SGVsbG8tV29ybGQ_SGVs and more'
          []
      carve b64 -n 13 <- b'the data is SGVsbG8tV29ybGQ/SGVs and more'
          [b'SGVsbG8tV29ybGQ/SGVs']
          (?:[-\w]{4}){7,}(?:[-\w]{2,3}={0,3})?
          (?:(?:[0-9a-zA-Z\+/]{4}))+(?:(?:[0-9a-zA-Z\+/]{2,3})={0,2})?

- Expected: `carve b64u -n 13` finds the string, which has 20 letters. With `-n N`, the pattern for
  `b64u` requires `4 * (N - 6)` letters: 28 for `-n 13`, 376 for `-n 100`.
- Cause: `refinery/lib/patterns/__init__.py:610`: the letter class of `base64u` is `[-\w]{4}`, a
  token of four letters, but unlike `base64` (`:600`) the pattern is defined without `token_size=4`,
  so `alphabet` takes the size limits for numbers of tokens of length one. An upper limit is too
  large by the same factor, which is harmless because the matches are filtered by length afterwards.
- Fix: add `token_size=4` to `base64u`.
- Rust: matches; `pattern_with_size_limits` is checked against the reference for 32 pairs of limits
  per format (`conformance/core/patterns.jsonl`).

## 7. In defanged host names, any character in parentheses counts as a dot

- Reproduction (`defanged.host.value.bin.fullmatch`):

      b'www(.)example(.)com' True
      b'www(x)example(y)com' True
      b'func(a)name(b)info' True

- Expected: only `(.)` is a defanged dot; the last two are not host names.
- Cause: `refinery/lib/patterns/__init__.py:286` and `:287`: the separator is
  `(?:\[\.\]|\(.\)|\.)` with an unescaped dot between the parentheses. `defang` splits its input
  at `defanged.url`, which contains this pattern, so text like `//func(a)name(b)info/` is treated
  as a URL.
- Fix: `\(\.\)`.
- Rust: matches; the pattern has the bytes of the reference.

## 8. The handler `pos` of a number argument takes its regular expression for a Python expression

- Reproduction (`number(expression)` evaluated for a chunk, the data is `b'Binary Refinery!'`
  unless stated):

      number('pos:e') on b'Binary Refinery!' with {}
          8
      number('pos:[a-z]+') on b'Binary Refinery!' with {}
          ParserError: The provided expression could not be parsed: [a-z]+; invalid syntax
      number('pos:.$') on b'Binary Refinery!' with {}
          ParserError: The provided expression could not be parsed: .$; invalid syntax
      number('pos:x') on b'ab\x00\x00\x00\x00\x00cd' with {'x': 5}
          2
      number('pos:1+1') on b'a1+1b2c' with {}
          -1

- Expected: `pos[k]:regex` "returns the position of the k-th occurrence of the regular expression";
  positions are numbers, so number arguments are where the handler is needed. `pos:[a-z]+` should
  be 1, `pos:.$` should be 15, `pos:x` should be -1 (there is no `x` in the data) and `pos:1+1`
  should be 1 or, read as a regular expression, 1 as well.
- Cause: the innermost part of a handler chain is evaluated by the default handler of the argument
  type. For numbers that is a Python expression (`refinery/lib/argformats.py`,
  `DelayedNumberArgument`), so the regular expression has to be valid Python: `[a-z]+` is a syntax
  error, the name of a meta variable is replaced by its value, and an integer value `n` then
  becomes the pattern `bytes(n)`, which is `n` zero bytes (`pos`, `:998`: `re.finditer(bytes(regex), ...)`).
  Only a name that is no variable, like `e`, is passed on as text.
- Fix: `pos` should take its argument as text: declare it like the handlers that do
  (`@handler.register('pos', final=True)` or a string-typed parameter) and encode the text
  as latin-1, like the default handler of regular expression arguments.
- Rust: matches where the reference returns a value (`src/args/multibin.rs`, `pos`); the vectors
  are in `conformance/core/multibin.jsonl`.

## 9. A regular expression argument can evaluate to an integer, which is then used as a number of zero bytes

- Reproduction:

      regexp('e:x') on b'Binary Refinery!' with {'x': 5}
          5
      rex e:x <- b'ab\x00\x00\x00\x00\x00cd'
          [b'\x00\x00\x00\x00\x00']
      resplit e:2 <- b'ab\x00\x00cd'
          [b'ab', b'cd']

- Expected: an error that says that the argument is not a byte string, like a multibin argument
  gives for `e:x`: "The expression e:x returned a value of type int, which could not be converted
  to a byte string."
- Cause: `DelayedRegexpArgument` (`refinery/lib/argformats.py:1603`) inherits `__call__` from
  `DelayedArgument` and does not check the type of the final value like `DelayedBinaryArgument`
  does; `Arg.AsRegExp` (`refinery/units/__init__.py:445`) then calls `bytes(regex)`.
- Fix: check for a buffer in `DelayedRegexpArgument.__call__`.
- Rust: deviates; the argument is rejected with the message of a multibin argument
  (`src/args/mod.rs`, `finish`).

## 10. `rex` fails with an internal error for a group named like a derived variable

- Reproduction:

      rex (?P<size>x) <- b'xyxy'
          ValueError: A unit attempted to set the meta variable "size", but that name is reserved for a property that is derived from the chunk.
      rex (?P<size>x) {size} <- b'xyxy'
          [b'x', b'x']
      rex (?P<size>x) <{0}> <- b'xyxy'
          ValueError: invalid literal for int() with base 10: b'x'

- Expected: the same in all three cases; either the clean error of the first case, or no error and
  no variable.
- Cause: `refinery/units/pattern/rex.py:81`: `Chunk(item, meta=symb)` stores the named groups that
  the transformation did not use as meta variables without the check that `Unit.labelled` makes,
  and the meta dictionary tries to convert the value for `size` to an integer.
- Fix: call `check_variable_names_of_unit(symb)` before the chunk is created.
- Rust: deviates in the third case only by the message: it fails with the error of the first case
  (`src/units/pattern/rex.rs`).

## 11. The format `hexdump` takes cubic time on a long line of hex bytes

- Reproduction: `oracle\.venv\Scripts\python.exe -I temp\pattern\repro_slow.py hexdump` runs
  `formats.hexdump.value.bin.finditer` on a single line `00000000: 41 42 43 44 41 42 ...` without
  a line break (no match is possible, since the pattern wants two lines). Stopped after 100 seconds:

      formats.hexdump, one line of 128 bytes: 394 bytes, 0 matches, 0.07s
      formats.hexdump, one line of 256 bytes: 778 bytes, 0 matches, 0.53s
      formats.hexdump, one line of 384 bytes: 1162 bytes, 0 matches, 2.20s
      formats.hexdump, one line of 512 bytes: 1546 bytes, 0 matches, 8.85s
      formats.hexdump, one line of 1024 bytes: 3082 bytes, 0 matches, 67.70s

  Doubling the input multiplies the time by eight. A line of 2000 bytes (6 kB of text) was stopped
  after 60 seconds; `carve hexdump`, `csd hexdump` and `(??hexdump)` use this pattern.
- Expected: linear time; there is nothing to find.
- Cause: `refinery/lib/patterns/__init__.py:523` (`make_hexline_pattern`): a line is
  `(?:{s}+\s+)?\s*({h})(?:[ \t]+(.+?))?`, where the address prefix `{s}+` and the hex tokens of
  `{h}` (separated by `[- \t\/:;,\\]{1,3}`, with word boundaries) can share the text in many ways,
  and the search is restarted at every position; `:628` then asks for at least two such lines.
- Fix: anchor the line (`^` with `re.MULTILINE`, or a lookbehind for a line break or the start),
  and make the address prefix and the token list possessive or atomic (`(?>...)`, Python 3.11).
- Rust: matches; the pattern has the bytes of the reference, and the engine backtracks like `re`.

## 12. The pattern `checks.json` takes exponential time

- Reproduction: `oracle\.venv\Scripts\python.exe -I temp\pattern\repro_slow.py json` (stopped after
  60 seconds, in the third case):

      checks.json, open bracket and 8 commas: 17 bytes, 0 matches, 0.01s
      checks.json, open bracket and 12 commas: 25 bytes, 0 matches, 2.83s

  One line of ordinary text that contains a brace (`... or "a string" at {12345678-1234-...}`,
  97 bytes) did not finish within five minutes.
- Expected: linear time.
- Cause: `refinery/lib/patterns/__init__.py:457`: the body is
  `(?:"..."(?:\s*[:,])?|(?:none|true|...)(?:\s*,)?|[,\]\}\[\{\s]+)*[\]\}]`. The last alternative is a
  repeated class inside a repeated group, `(?:[...]+)*`, and commas can also be taken by the two
  alternatives before it, so a run of n separators can be split in exponentially many ways before
  the closing bracket is found to be missing.
- Fix: remove the inner `+` (the outer `*` repeats already) and the optional trailing separators
  of the other alternatives. No unit in the checkout uses `checks.json`, so nothing hangs at the
  moment.
- Rust: matches; the pattern has the bytes of the reference.

<!-- unit `xtp`: reproductions and scripts are in temp/pattern/c/ -->

## 13. xtp: the order of the pattern alternatives is random, so the same command gives different results from run to run

(Notes of the sub-task on unit `xtp`: All reproductions were run with the oracle (`oracle/.venv/Scripts/python.exe -I`, CPython 3.13.2 on
Windows); `temp/pattern/c/repro.py` runs most of them in one go, its output is `repro.log`.)

What happens: `xtp.__init__` collects the selected indicators in a *set* of enum members. An enum
member hashes by its name, string hashes are randomized per process, so the order of the
alternatives in `(?P<a>...)|(?P<b>...)` changes between runs. When two patterns match at the
same position, another one wins each time; label and even the extracted bytes differ. This hits
the default arguments (`host`, `url`, `email`):

    $ printf 'john.name@evil-site.com' | python -I conformance/tools/pyunit.py xtp     # 6 fresh runs
    john.name@evil-site.com
    john.name evil-site.com
    john.name@evil-site.com
    john.name evil-site.com
    ...
    $ printf 'see www.evil.example.org:8080 now' | python -I conformance/tools/pyunit.py xtp domain subdomain host socket
    www.evil.example.org:8080   (pattern=socket)   /  www.evil.example.org (pattern=subdomain)  /
    www.evil.example.org (pattern=domain)  /  www.evil.example.org:8080 (pattern=host)   -- varies per run

`xtp md5 sha1` on a SHA-256 string, `xtp domain subdomain`, `xtp host socket`, `xtp ipv4 host`,
`xtp email domain` are unstable in the same way (`temp/pattern/c/gen.py` tests all orders).

What should happen: a fixed order, e.g. the order of definition, or better most specific first
(url, email, socket, host, subdomain, domain, sha256, sha1, md5 ...).

Where: `refinery/units/pattern/xtp.py:100-104`.
Suggested fix: `patterns = [p for p in indicators if any(fnmatch(...) for ...)]` (a list in
definition order, or a dict keyed by member to keep it unique).
Rust: deviates. The alternatives are in the order in which `indicators` defines them (date, domain,
email, guid, ipv4, ipv6, host, socket, url, md5, sha1, sha256, subdomain, pem, path, nixpath,
winpath, tpath, nixtpath, wintpath, evar). Extra vectors with several patterns were only
recorded where every order gives the same answer.

## 14. xtp: `xtp *` and every other selection of two path patterns fails with a regex compile error

What happens: the help text says "Use an asterix character to select all available patterns", but

    >>> xtp('*')
    PatternError: redefinition of group name '__pathsep__' as group 9; was group 2 at position 33004
    >>> xtp('path', 'winpath')      # also '*path', 'tpath wintpath', 'path tpath', ...
    PatternError: redefinition of group name '__pathsep__' as group 4; was group 2 at position 894

`path`, `winpath`, `tpath` and `wintpath` all contain the named group `(?P<__pathsep__>...)`, so
no two of them can be joined into one expression. On the command line the unit prints nothing
and exits with status 0.

What should happen: all patterns are searched.
Where: `refinery/units/pattern/xtp.py:104-108`; the group is defined in
`refinery/lib/patterns/__init__.py:486`.
Suggested fix: rename the internal group per alternative when joining (or use a numbered
back-reference free formulation of the path separator).
Rust: deviates, it works: the internal group is renamed per alternative (`__pathsepN__`), which
`RefinedMatch` still hides. No vectors were recorded for these command lines.

## 15. xtp: at position 0, the bracket check reads the last byte of the data (`data[pos - 1]` is `data[-1]`)

What happens: an indicator at the very start of the data is treated as if it were preceded by
the last byte of the data:

    xtp url        'http://evil-site.com/a)b'      -> http://evil-site.com/a)b
    xtp url        'http://evil-site.com/a)b ('    -> http://evil-site.com/a        (cut at ')', because the data ends in '(')
    xtp domain -ff 'evil-site.com is at the start'                              -> evil-site.com
    xtp domain -ff 'evil-site.com is at the start and a slash at the end /'     -> nothing

What should happen: no preceding byte at position 0.
Where: `refinery/units/pattern/xtp.py:234` (and `:311`).
Suggested fix: `term = self._BRACKETING.get(data[pos - 1]) if pos > 0 else None`.
Rust: matches the reference (commented).

## 16. xtp: the bracket search overwrites `pos`, so all later context checks look at the wrong place

What happens: `pos = value.find(term)` replaces the position of the match by the position of the
closing bracket inside the value, usually -1. The version check and the slash check then read
unrelated bytes (`data[-21:19]`, `data[-2]`):

    xtp ipv4 -f   'x'*100 + ' version 4.22.33.44 ' + 'y'*100     -> nothing (excluded as a version)
    xtp ipv4 -f   'x'*100 + ' version (4.22.33.44) ' + 'y'*100   -> 4.22.33.44
    xtp domain -ff '"evil-site.com" a/bc'   -> evil-site.com
    xtp domain -ff '"evil-site.com" a/b'    -> nothing   (data[-2] is '/')

What should happen: the context checks use the position of the match.
Where: `refinery/units/pattern/xtp.py:237`, used at `:259-261` and `:311`; `:302` reuses the name again.
Suggested fix: use another variable (`cut = value.find(term)`).
Rust: matches the reference (commented).

## 17. xtp: the "UTF-16" areas of the version check read the data at twice the offset of the match

What happens: `data[pos * 2 - 40 : pos * 2 + 40 : 2]` assumes that `pos` is an offset in decoded
text and `data` the raw buffer. But `data` is `match.string`: for UTF-16 hits it is already
decoded, for plain hits `pos` is a plain offset. The two areas therefore never look at the
neighbourhood of the match, and can exclude an address because of unrelated bytes elsewhere:

    xtp ipv4 -f  b'x'*30 + b'4.22.33.44 ' + b'y'*9 + b'z'*30                        -> 4.22.33.44
    xtp ipv4 -f  b'x'*30 + b'4.22.33.44 ' + b'y'*9 + 'version'.encode('utf-16le') + b'z'*16   -> nothing

What should happen: only the surroundings of the match are checked (the first area suffices,
since UTF-16 matches are checked against decoded text anyway).
Where: `refinery/units/pattern/xtp.py:258-262`.
Suggested fix: drop the second and third area.
Rust: matches the reference.

## 18. xtp: the whitelist check takes the user name of a URL for its host

What happens: `host, _, _ = parts.netloc.partition(':')` does not remove credentials. A malicious
URL with a whitelisted name as user name is dropped, and the whitelisted host behind
credentials is reported:

    xtp url -f 'http://microsoft.com:x@evil-site.com/payload.exe'   -> nothing
    xtp url -f 'http://evil-site.com:x@microsoft.com/payload.exe'   -> reported

What should happen: the host is `parts.hostname`.
Where: `refinery/units/pattern/xtp.py:295`.
Suggested fix: `host = parts.hostname or ''`.
Rust: matches the reference (commented).

## 19. xtp -f: an unparsable URL aborts the whole chunk with ValueError

What happens: `urlparse` raises for unbalanced brackets in the network location, which the url
pattern allows in the credentials. One such string loses all other results of the chunk:

    xtp url    'http://good-site.com/a http://[a@evil-site.com/ http://other-site.com/b'  -> 3 urls
    xtp url -f (same input)                                                             -> ValueError: Invalid IPv6 URL

What should happen: the one indicator is skipped (or kept), the others are reported.
Where: `refinery/units/pattern/xtp.py:294`.
Suggested fix: `try: parts = urlparse(ioc)` / `except ValueError: return None`.
Rust: matches the reference (the unit fails with the same error).

## 20. xtp -f: UNC share roots and other paths with at most one part are excluded as "date format"

What happens: `date_likeness >= all_parts - 1` is `0 >= 0` when the path has a single part:

    xtp path    '\\server\share'   -> \\server\share
    xtp path -f '\\server\share'   -> nothing ("excluding path that looks like a date format")

What should happen: a path without any date token is not a date format.
Where: `refinery/units/pattern/xtp.py:396-401`.
Suggested fix: require `date_likeness > 0`.
Rust: matches the reference.

## 21. xtp -f: path heuristics use `pathlib.Path`, so results depend on the operating system

What happens: `Path(path_string)` is a `WindowsPath` on Windows and a `PosixPath` elsewhere, where
a Windows path is a single part. With `PurePosixPath` patched in to simulate Linux:

    xtp path -f 'C:\Users\a.exe'   -> C:\Users\a.exe   (Windows)
    xtp path -f 'C:\Users\a.exe'   -> nothing          (PurePosixPath; one part, "date format")

The bad-part ratios at `-ff` and above differ in the same way.
What should happen: the same result everywhere, e.g. `PureWindowsPath` for anything with a
backslash or drive and `PurePosixPath` otherwise.
Where: `refinery/units/pattern/xtp.py:379`.
Rust: implements the Windows behaviour (that of the reference machine) on every platform.

## 22. xtp: pattern masks are case-insensitive on Windows only

What happens: `fnmatch.fnmatch` applies `os.path.normcase`; `xtp URL` works on Windows and raises
"The given mask does not match any known indicator pattern" on POSIX
(`fnmatch.fnmatchcase('url', 'URL')` is False).
What should happen: one behaviour; `fnmatchcase` on lowered strings.
Where: `refinery/units/pattern/xtp.py:102`.
Rust: ignores case on every platform, like the reference on Windows.

## 23. xtp -f: dead code, the "no characteristic parts" path check can never trigger

What happens: `if 2 + path_likeness < min(self.args.filter, 2)` compares a number that is at least
2 with one that is at most 2. `path_likeness`, and with it `path.suffix`, has no effect.
What should happen: presumably `path_likeness < min(filter, 2)`.
Where: `refinery/units/pattern/xtp.py:383-392`.
Rust: matches (the check is omitted since it has no effect).

## 24. xtp -f: the "seen before" pattern is built from the host name without escaping

What happens: `fR'{prefix}(?:\.\w+)+'` uses the dots of the host as wildcards, so unrelated
strings count as earlier sightings:

    xtp domain -f 'my.site.email and other.one other.two'        -> my.site.email, other.one
    xtp domain -f 'my.site.email and myxsite.one myxsite.two'    -> myxsite.one    (my.site.email excluded)

What should happen: `re.escape(prefix)`.
Where: `refinery/units/pattern/xtp.py:344-345`.
Rust: matches the reference (commented).

## 25. xtp -f: a host with a port is never checked as an IPv4 address

What happens: for `host`, the value is an IPv4 address only if all dot-separated parts are
digits; with a port the last part is `1:8080`, so the value is treated as a domain and all
address checks (private ranges, version context, small octets) are skipped:

    xtp host -fff '192.168.1.1 and 192.168.1.1:8080 and version 4.3.2.1:80 and version 4.3.2.1'
    -> 192.168.1.1:8080, 4.3.2.1:80

What should happen: the port is split off before the test; the same for `socket`.
Where: `refinery/units/pattern/xtp.py:242-248`.
Rust: matches the reference.

## 26. xtp -f: the email filter removes leading digits from the address

What happens: the loop that skips leading non-letters also skips digits, which are valid:

    xtp email    '2pac@evil-site.com 007bond@evil-site.com'  -> 2pac@evil-site.com, 007bond@evil-site.com
    xtp email -f (same)                                      -> pac@evil-site.com, bond@evil-site.com

The reported `start`/`end` still describe the longer match. A local part without any letter
before the `@` and fewer than three characters (`ab@evil-site.com`) is dropped silently.
What should happen: digits are kept (`_ALPHABETIC` should include them).
Where: `refinery/units/pattern/xtp.py:354-358`.
Rust: matches the reference.

## 27. xtp -r -f: an indicator that was excluded once is excluded at every later position

What happens: `whitelist` (really a blacklist) stores every value for which `_check_match`
returned None, although the verdict depends on the position:

    xtp domain -r -ff 'evil-site.com /evil-site.com evil-site.com'   -> evil-site.com   (once: the third is suppressed)
    xtp domain -r -ff '/evil-site.com evil-site.com evil-site.com'   -> nothing

What should happen: only position independent verdicts are remembered.
Where: `refinery/units/pattern/xtp.py:434-439`.
Rust: matches the reference.

## 28. indicators.md5 / sha1 / sha256 have no boundaries and match inside longer hex strings

What happens:

    xtp md5  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    -> e3b0c44298fc1c149afbf4c8996fb924, 27ae41e4649b934ca495991b7852b855
    xtp sha1 (same) -> e3b0c44298fc1c149afbf4c8996fb92427ae41e4

What should happen: `(?<![0-9A-Fa-f])...(?![0-9A-Fa-f])`, so that a SHA-256 is not two MD5.
Where: `refinery/lib/patterns/__init__.py:718-723`.
Rust: matches the reference.

## 29. indicators.ipv6 matches C++ scope operators and other short colon strings

What happens:

    xtp ipv6 'std::string s = a::b; at 12:34:56 ab::cd'  -> 'd::', 'a::b', 'ab::cd'

The alternatives `([0-9a-fA-F]{1,4}:){1,7}:` and `:((:[0-9a-fA-F]{1,4}){1,7}|:)` have no
boundaries, so any hex letter before `::` is an address; `xtp -f` has no check for ipv6 at all.
What should happen: at least `(?<![0-9A-Za-z:])` in front and a matching lookahead behind.
Where: `refinery/lib/patterns/__init__.py:303`.
Rust: matches the reference.

**Performance of the indicator patterns (no defect):**

No catastrophic backtracking was found: every indicator pattern, at filter level 0 and 2, on ten
ordinary inputs of 8-13 kB (prose, code, words, dotted names, slashes, hex, UTF-16 ...) takes at
most 0.2 s in Python (`timing.log`); the Rust engine ran the same 420 inputs in about 9 s in a
debug build, with no outlier.

<!-- unit `struct`: reproductions and scripts are in temp/pattern/b/ -->

## 30. struct: a field format that is the name of a Python builtin crashes with an internal TypeError

`emit abcdefghijklmnopqrstuvwxyz | struct "{x:id}" "{x}"` (also `{x:hex}`, `{x:len}`, `{x:bin}`) fails with
`TypeError: 'builtin_function_or_method' object is not subscriptable`. The format `id` should read an
`int` and a `double`, `hex` a short, a half float and a pad byte. `_evaluate_spec` evaluates the format
as a Python expression first, and `PythonExpression` never treats names of builtins as missing variables,
so the result is the builtin function, which is then passed to `_fixorder`. The same path gives internal
TypeErrors instead of a clean message for every expression that is neither an integer nor a string:
`struct "{x:1.5}"` ('float' object is not subscriptable), `struct "{x:None}"`, `struct "{k:2}{y:k}"`
('in <string>' requires string as left operand, not int).
Where: refinery/units/pattern/struct_parser.py:115-122 (`_evaluate_spec`), :58-61 (`_fixorder`), :124-138.
Fix: in `_evaluate_spec`, return the evaluated value only if it is an `int`; fall back to the format string
if it is callable/a type, and raise a ValueError naming the field for any other type.
Rust: DEVIATES for builtin names (reads the format, e.g. `{x:id}` yields `[1684234849, ...]`); the two
recorded vectors were moved to temp/pattern/b/removed.jsonl (ids x50024aaa0b6, x4afead4eb7c). Rust matches
(returns a TypeError) for float/None/bytes results.

## 31. struct: evaluating an expression in an output format writes all symbols back into the chunk's variables

`struct "{a:B}{b:B}" "{a}" "{b+1}"` on bytes 01 02 emits `1` and `3`, both with the variables
`a=1, b=2, index=0`. Expected: `a` is discarded because the first output uses it, and `index` never
becomes a stored variable. With one output, `struct "{a:B}{b:2}" "{3}"` (an index that is out of range
and therefore an expression) also stores `index=0`. In multi mode the stored `index` is the one of the
record. `LazyMetaOracle.format` calls `expression(self, **symb)`, and `PythonExpression.__call__` does
`values.update(tmp)` on the mapping it was given, which is the meta dictionary itself: every symbol,
including `index` and the rest marker `#`, is assigned as a variable.
Where: refinery/lib/meta.py:930-931, refinery/lib/argformats.py:240-244.
Fix: in `PythonExpression.__call__`, build `variables = dict(mapping); variables.update(values)` instead of
updating the caller's mapping.
Rust: matches (restores discarded variables and stores `index`); the rest marker in the temporary
variables is not reproduced, it is not observable.

## 32. struct: the leftover chunk of -M carries variables of records, including those of the aborted record

`emit ABCDE | struct -mM "{a:1}{b:1}" "{a}" [| pf "{}:{a}:{b}" | sep , ]` prints `A:{a}:B,C:{a}:D,E:E:D`:
the leftover chunk `E` has `a=E` from the record that ran out of data and `b=D` from the record before.
`struct -M "{a:1}{b:9}" "{a}" [| pf "{}:{a}" ]` on ABCDE prints `ABCDE:A`. Expected: the leftover chunk has
the variables of the input only. The unit parses into `metavars(data)`, which is the meta dictionary of
the input chunk itself, and the leftover is yielded as plain data that inherits from that chunk. For the
same reason variables persist from one record to the next in multi mode.
Where: refinery/units/pattern/struct_parser.py:269 (`meta = metavars(data)`), :299-311.
Fix: parse each record into a copy of the input's meta dictionary.
Rust: matches (the unit writes to the variables of the input chunk).

## 33. struct: a field pipeline can leave a generator object as the value of a field

`emit h:0102030405 | struct "{x:4:inc}" "{x}"` prints
`<refinery.lib.types.InfiniteIterable object at 0x000001E69BF52900>` (the address varies); without an
output format the object is stored as the variable `x`. Expected: an error, or the materialized sequence.
`DelayedNumSeqArgument.Apply` can return lazy iterables and the unit stores whatever comes back.
Where: refinery/units/pattern/struct_parser.py:93-96.
Fix: reject (or materialize, if finite) values that are not buffers, integers, strings or lists.
Rust: DEVIATES, returns NotImplemented for this path; the vector was moved to temp/pattern/b/removed.jsonl.

## 34. struct: documentation names format character E for 7-bit encoded integers, the code implements k

`struct E` fails with `struct.error: bad char in struct format`; `struct k` reads the integer.
Where: refinery/units/pattern/struct_parser.py:177 (docstring), refinery/lib/structures.py:622,639.
Fix: correct the docstring to `k` (or accept `E`).
Rust: matches the code (`k`).

## 35. struct: help of -u/--until says the opposite of what it does, and it is not limited to multi mode

Help: "An expression evaluated on each chunk in multi mode. New chunks will be parsed only if the result
is nonzero." Actually parsing stops as soon as the expression is nonzero, the record for which it became
nonzero is not emitted, and this also happens without -m: `struct -u 1 "{x:<H}" "{x}"` emits nothing.
Where: refinery/units/pattern/struct_parser.py:224-226 (help), :278-280.
Fix: reword the help ("parsing stops when the result is nonzero; that record is discarded").
Rust: matches the code.

## 36. struct: a nested format field with a colon cannot be used in a field format

`struct "{n:B}{d:{n:02d}}"` fails with `ValueError: expected '}' before end of string`, and
`struct "{x:{nope:le}}"` likewise: the field format is split at the first colon into format and pipeline
before it is formatted, so `{n:02d}` is cut into `{n` and `02d}`.
Where: refinery/units/pattern/struct_parser.py:81.
Fix: split at the first colon that is not inside braces.
Rust: matches.

## 37. struct: readers disagree about the bit buffer after a bit field

After `{x!0:3}` the reader is not byte-aligned. Byte counts and struct runs continue at the current bit
(`{x!0:3}{z:2}`), `a`/`u`/`w` raise `Unaligned: The bit buffer is not empty.` (`struct "{x!0:3}{y:a}"`),
but a rest read `{y}` and `k` silently read from the next whole byte and leave the buffered bits in place:
`struct "{x!0:3}{y}" "{x} {y}"` on a5 c3 f1 gives `5 ` followed by c3 f1, and a later bit field would
continue with the stale bits. A peek marker before a struct run or custom letter also drops the buffered
bits (`{x!0:3}:B{y!0:3}` reads y from the next byte), while a peeked byte count or bit field keeps them
(`{x!0:3}:{z:2}{y!0:3}`), because `seekset` goes through `StructReaderBits.seek`, which resets the buffer.
Where: refinery/lib/structures.py:284 (`read` not overridden), :706 (`u8 = read_byte` bound to the base
class), :642/648/656 with :901-904.
Fix: make `StructReaderBits.read`/`u8` respect or reject a non-empty bit buffer, and save/restore the bit
buffer when peeking in `read_struct`.
Rust: matches.

## 38. struct: unreachable check for the rest marker and misleading message for one-character names

`struct "{#:B}"` fails with `The variable name "#" is invalid; it is a capitalized single letter, which
are reserved for state machines.` The dedicated check in `_assign` ("Extracting a field with name # is
forbidden.") can never be reached because `check_variable_name` runs first, and that function calls any
single character that equals its own uppercase form (digits, punctuation) a capitalized letter.
Where: refinery/units/pattern/struct_parser.py:148-149, refinery/lib/meta.py:434-435.
Fix: test `name.isalpha() and name.isupper()` in `check_variable_name`; drop or move the check in `_assign`.
Rust: matches (same message).

<!-- units `xtw`, `urlguards`, `mimewords`: reproductions and scripts are in temp/pattern/a/ -->

## 39. xtw: Polkadot addresses of 47 characters are never found

`refinery/lib/patterns/__init__.py:672` defines `DOT = pattern("1[0-9a-zA-Z]{47}")`, exactly 48
characters. An SS58 address with network prefix 0 is 35 bytes, whose Base58 form has 47 or 48
characters (47 for roughly one address in six). The 47 character form matches no pattern.

    $ printf '%s' 'pay to 1bBbz78AeV1nheSvd3RssaTopgdUTUibPhCFWqGBXt5fcdd now' | python -I conformance/tools/pyunit.py xtw
    (no output)
    $ printf '%s' 'pay to 14WUwoFcqZ6eyqKkB4Q5mEJvootrfhiGPYoooKAJxNztDWZ8 now' | python -I conformance/tools/pyunit.py xtw
    14WUwoFcqZ6eyqKkB4Q5mEJvootrfhiGPYoooKAJxNztDWZ8

`refinery.lib.wallets.validate('DOT', b'1bBbz78AeV1nheSvd3RssaTopgdUTUibPhCFWqGBXt5fcdd')` is
`True`, so only the pattern is in the way. Expected: both are reported as `DOT`.
Suggested fix: `1[1-9A-HJ-NP-Za-km-z]{46,47}` (which also drops the characters `0OIl` that Base58
does not have). Rust matches the reference (vector `extra/xtw.jsonl`, input with `1bBbz78A...`).

## 40. xtw: a TON address that ends with a hyphen is not found

`refinery/lib/patterns/__init__.py:684` (`TON = pattern("[UE][Qf][0-9a-zA-Z_-]{46}")`) together
with `refinery/units/pattern/xtw.py:22-23`, which wraps every pattern in `\b...\b`. The last
character of a URL-safe Base64 address is `-` for one address in 64; `\b` after a hyphen only
holds if a word character follows, so such an address is dropped unless it is glued to a letter.

    $ printf '%s' 'pay to EQAQz6KQJwfxLnzeYxj7WWwEhdAuNYfXU0aLHwZoZj900JF- now' | python -I conformance/tools/pyunit.py xtw
    (no output)
    $ printf '%s' 'pay to EQAQz6KQJwfxLnzeYxj7WWwEhdAuNYfXU0aLHwZoZj900JF-x now' | python -I conformance/tools/pyunit.py xtw
    EQAQz6KQJwfxLnzeYxj7WWwEhdAuNYfXU0aLHwZoZj900JF-

The address has a valid CRC16 (`validate('TON', ...)` is `True`). Expected: the first command
prints the address, the second prints nothing or the same address.
Suggested fix: use `(?<![\w-])` and `(?![\w-])` around the TON pattern instead of `\b`.
Rust matches the reference (vectors in `extra/xtw.jsonl`).

## 41. xtw: the ATOM pattern admits `cosmosvaloper1...` and similar, the validator rejects all of them

`refinery/lib/patterns/__init__.py:666` (`ATOM = pattern("cosmos[-\\w\\.]{10,}")`) matches any
human readable part that starts with `cosmos`; `refinery/lib/wallets.py:326-327` checks with the
fixed part `cosmos`, so every valid `cosmosvaloper1...`, `cosmospub1...` and so on fails.

    $ printf '%s' 'pay to cosmosvaloper1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnxz90a2 now' | python -I conformance/tools/pyunit.py xtw
    (no output)

The string is a valid Bech32 encoding of 20 bytes with the part `cosmosvaloper`. Expected: either
it is reported, or the pattern is narrowed to `cosmos1[02-9ac-hj-np-z]{38}`.
Suggested fix: take the part before the last `1` as the human readable part in the validator, or
narrow the pattern. Rust matches the reference (vector in `extra/xtw.jsonl`).

## 42. xtw: XRP X-addresses are not validated at all, any 47 characters after `X` are a wallet

`refinery/lib/wallets.py:276-277`: `if body[:1] == B'X': return True`.

    $ printf '%s' 'X1111111111111111111111111111111111111111111111 XzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzZ' | python -I conformance/tools/pyunit.py xtw
    X1111111111111111111111111111111111111111111111
    XzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzZ

Expected: no output; an X-address is Base58Check with the Ripple alphabet, like the classic
address that is checked one line below.
Suggested fix: require `base58check(body, _RIPPLE) is not None` for X-addresses, too (and, if the
format is to be checked more strictly, the two byte prefix and the payload length of the
X-address specification). Rust matches the reference (vector in `extra/xtw.jsonl`).

## 43. xtw: Bech32 addresses in mixed case pass the check

`refinery/lib/wallets.py:132` lowers the address before the checksum is computed; BIP-173 says
that a decoder must reject mixed case. The patterns for `bc1`, `ltc1` and others are lower case
only, but `cosmos[-\w\.]{10,}` is not.

    $ printf '%s' 'pay to cosmos1SK0HL964FL53MPWKHSVMYPQNVKWXRU7XKJ3NU3 now' | python -I conformance/tools/pyunit.py xtw
    cosmos1SK0HL964FL53MPWKHSVMYPQNVKWXRU7XKJ3NU3

Expected: no output (the prefix is lower case, the data part upper case). Low severity.
Suggested fix: `if address != bytes(data) and bytes(data).upper() != bytes(data): return False`.
Rust matches the reference (vector in `extra/xtw.jsonl`).

## 44. urlguards: run lengths in Proofpoint v3 URLs are decoded wrongly

`refinery/units/pattern/urlguards.py:61-72`. A token `**X` stands for a run of N replaced
characters (N from the table `_PP3RLENC`), and the position in the list of replaced characters
has to advance by N. The code takes `cmap[k:end]` with `end` being N itself rather than `k + N`,
and `k` is the loop counter, which advances by one for every token.

    $ printf '%s' 'https://urldefense.com/v3/__https://example.com/a*b**Ac*d__;Iz8hKw!!sig$' | python -I conformance/tools/pyunit.py urlguards
    https://example.com/a#b?c!d

The replaced characters are `#?!+` (`Iz8hKw`), the tokens are `*`, `**A` (a run of 2) and `*`.
Expected: `https://example.com/a#b?!c+d`. Every URL with a run after the first replaced
character, or with any token after a run, comes out wrong.
Suggested fix: keep an own index: `n = self._PP3RLENC[data[ast + 2]]; result += cmap[pos:pos + n];
pos += n`, and `result += cmap[pos]; pos += 1` in the other branch, looping `while pos < len(cmap)`.
Rust matches the reference (vectors in `extra/urlguards.jsonl`); marked in
`src/units/pattern/urlguards.rs`.

## 45. urlguards: a Proofpoint v3 URL whose original URL ends with a replaced character crashes the unit

`refinery/units/pattern/urlguards.py:66`: `data[ast + 1]` is read without a bounds check, so an
asterisk at the end of the embedded URL raises `IndexError`, and the whole chunk is lost, not just
this URL. The same holds for `**` at the end (line 67), for a run length character outside the
table (`KeyError`, line 67), and for a character list that is not valid Base64 or UTF-8 (line 58).

    $ printf '%s' 'https://urldefense.com/v3/__https://example.com/search?q=a*__;Iw!!sig$' | python -I conformance/tools/pyunit.py urlguards
    (01:17:21) failure in urlguards: exception of type IndexError; string index out of range
    $ printf '%s' 'https://urldefense.com/v3/__https://example.com/a*b__;I!!sig$' | python -I conformance/tools/pyunit.py urlguards
    (01:17:21) failure in urlguards: exception of type Error; Invalid base64-encoded string: number of data characters (1) cannot be 1 more than a multiple of 4

Expected: `https://example.com/search?q=a#` for the first, and the URL left unchanged for the
second, as `_proofpointV2` does for a URL that it cannot translate.
Suggested fix: `if data[ast + 1:ast + 2] == '*'`, and wrap the body of `_proofpointV3` in
`try/except (ValueError, LookupError): return match[0]`.
Rust matches the reference: it fails for the same inputs (vectors in `extra/urlguards.jsonl`).

## 46. urlguards: unescaped dots in the host patterns let a bracket through, which crashes the unit

`refinery/units/pattern/urlguards.py:77`, `:89`, `:93`: `\w+.safelinks`, `outlook.office.com`
and `trendmicro.com` have dots that match any character. With `[` or `]` in that place,
`urlparse` (lines 81 and 97, outside of the `try`) raises `ValueError: Invalid IPv6 URL`, and the
whole chunk is lost.

    $ printf '%s' 'see https://eur01[safelinks.protection.outlook.com/?url=x.example and more' | python -I conformance/tools/pyunit.py urlguards
    (01:17:21) failure in urlguards: exception of type ValueError; Invalid IPv6 URL

Expected: the text unchanged. Suggested fix: escape the dots, and move `urlparse` into the `try`.
Rust matches the reference: it fails for the same inputs (vectors in `extra/urlguards.jsonl`).

## 47. mimewords: a word without text is removed even if its charset is unknown

`refinery/units/pattern/mimewords.py:38`: `data.decode(codec, 'surrogateescape')` is meant to
fail for a codec that does not exist, but CPython does not look up the codec when the bytes are
empty, so `=?anything?Q??=` counts as decodable and is replaced by nothing. The documentation of
the unit says that words with an unknown charset are left unchanged.

    $ printf '%s' 'a =?unknown?Q??= b' | python -I conformance/tools/pyunit.py mimewords
    a  b

Expected: `a =?unknown?Q??= b`. Suggested fix: `codecs.lookup(codec)` before the decoding.
Rust matches the reference (vectors in `extra/mimewords.jsonl`); marked in
`src/units/pattern/mimewords.rs`.

## 48. mimewords: characters beyond ASCII inside a Q-encoded word turn into `\uXXXX` text or raw bytes

`refinery/units/pattern/mimewords.py:33` relies on `email.header.decode_header`, which converts
the decoded string with `bytes(word, 'raw-unicode-escape')`. A character above U+00FF that is
written literally in the word therefore becomes the six ASCII characters `\uXXXX`, and one up to
U+00FF becomes a single Latin-1 byte, which is then not valid in the charset of the word.

    $ printf '=?utf-8?Q?caf\xc3\xa9_5\xe2\x82\xac?=' | python -I conformance/tools/pyunit.py mimewords | od -c
    0000000   c   a   f 351       5   \   u   2   0   a   c

Expected: the word left unchanged (it is not a valid encoded word), or `café 5€`. The output is
not valid UTF-8. Suggested fix: reject a word that is not ASCII in `_DecodableWord.parse`.
Rust matches the reference (vectors in `extra/mimewords.jsonl`).

## 49. mimewords: a word in the charset `unicode-escape` with a surrogate crashes the unit

`refinery/units/pattern/mimewords.py:38` accepts the word, since the codec decodes `\ud800` to a
lone surrogate; the final encoding in `refinery/lib/decorators.py:67` then fails for the chunk.

    $ printf '%s' '=?utf-8?Q?fine?= =?unicode-escape?Q?=5Cud800?=' | python -I conformance/tools/pyunit.py mimewords
    (01:18:39) failure in mimewords: exception of type UnicodeEncodeError; utf-8

Expected: `fine =?unicode-escape?Q?=5Cud800?=`. Low severity. Suggested fix: try
`text.encode('utf8', 'surrogateescape')` in `_DecodableWord.parse` and treat a failure as
undecodable. Rust matches the reference: it fails for the same inputs (vectors in
`extra/mimewords.jsonl`).

<!-- units `carve_*` and `subfiles`: reproductions and scripts are in temp/pattern/d/ -->

## 50. carve_zip takes time exponential in the number of archives in the input

(Notes of the sub-task on units `carve_*` and `subfiles`: Every entry can be reproduced with
`oracle/.venv/Scripts/python.exe -I temp/pattern/d/repro.py <case>`;
the script builds the synthetic input that is described and prints `(start, end, size)` of each
output chunk. `repro.py list` shows all cases.)

`repro.py zip_exponential` concatenates `n` small archives:

```
carve_zip n=8 (884 bytes): 0.01s, 29 outputs
carve_zip n=10 (1115 bytes): 0.03s, 46 outputs
carve_zip n=12 (1354 bytes): 0.14s, 67 outputs
carve_zip n=14 (1597 bytes): 0.53s, 92 outputs
```

The time doubles with each archive; thirty archives (3.5 kB) would take about ten hours. The same
happens for one archive that stores other archives uncompressed, like a JAR with nested JARs
(`python.exe -I temp/pattern/d/probe_nested.py`):

```
one archive that stores 8 archives (1642 bytes): 0.02s [(0, 1642)]
one archive that stores 10 archives (2057 bytes): 0.07s [(0, 2057)]
one archive that stores 12 archives (2484 bytes): 0.27s [(0, 2484)]
one archive that stores 14 archives (2915 bytes): 1.11s [(0, 2915)]
```

This is in the constructor of `Zip`, so every user of `refinery.lib.zip` is affected, not only
the carver.
Should happen: time linear in the number of archives.
Where: `refinery/lib/zip/__init__.py:1296-1313`. `Zip.__init__` looks for earlier archives with
`Zip(view[:end], read_unreferenced_records=False)` (line 1301) in a loop; each of these calls
runs the same loop for the same prefixes again, so the archive before position `end` is built
`2^k` times.
Fix: build the archive for each prefix once (a cache keyed by `end`, or pass
`read_records`/a flag that keeps the nested constructor from looking for earlier archives and
collect them iteratively).
Rust: deviates in time only. It builds each prefix once (`carve_zip.rs`, `zip`), the outputs
are the same. It gives up with an error above 100000 outputs.

## 51. carve_zip reports every earlier archive several times, and as merged blobs

`repro.py zip_duplicates`: three archives at 4..107, 111..215 and 219..324:

```
carve_zip  on 324 bytes: (start, end, size) = [(4, 107, 103), (4, 215, 211), (4, 107, 103), (219, 324, 105)]
```

Should happen: three chunks, one per archive. With `k` archives there are `k(k+1)/2 + 1`
chunks, and only the last archive is reported with its own bounds: the second one never is
(it only appears merged with the first one and the bytes between them).
Where: `refinery/units/pattern/carve_zip.py:7-11` together with
`refinery/lib/zip/__init__.py:1301` (the sub archives are built with the default
`sub_archives_covered=True`, so each one covers all archives before it, and each one carries
its own list of sub archives which `_sub_archive_boundaries` walks again).
Fix: build the sub archives with `sub_archives_covered=False` and do not recurse in
`_sub_archive_boundaries`, or deduplicate the boundaries.
Rust: matches the reference.

## 52. carve_zip finds nothing when a signature of an end record follows the archive

`repro.py zip_bogus_eocd`:

```
carve_zip  on 111 bytes: (start, end, size) = [(4, 107, 103)]
carve_zip  on 121 bytes: (start, end, size) = []
```

The second input is the first one with `PK\x05\x06` in the data behind the archive. `Zip` takes
the last occurrence of the signature for the end of central directory record, fails to parse it
(`EOFError`, or a directory that is not there), and the unit swallows the exception.
Should happen: the archive is carved; a candidate that does not parse is skipped and the
previous occurrence of the signature is tried.
Where: `refinery/lib/zip/__init__.py:1178-1191`, `refinery/units/pattern/carve_zip.py:21-24`.
Rust: matches the reference.

## 53. An empty zip archive cannot be parsed

`repro.py zip_empty`: an archive without entries (22 bytes, as `zipfile` writes it) is not
carved: `carve_zip  on 30 bytes: (start, end, size) = []`. `Zip(data)` raises for it, because
the central directory has no entry signature and is therefore taken for an encrypted directory;
the end record is then parsed as a `ZipEncryptionHeader`.
Should happen: an archive with zero entries is valid.
Where: `refinery/lib/zip/__init__.py:1221` (`if reader.peek(4) != ZipDirEntry.Signature`):
the test has to be skipped when `eocd.entries_in_directory == 0` (or be made on the flag
`EncryptedCD`).
Rust: matches the reference.

## 54. IntIntervalUnion.addi shrinks an interval that swallows a shorter one

`repro.py intervals`: `u.addi(10, 5); u.addi(0, 100); list(u)` gives `[(0, 15)]` instead of
`[(0, 100)]`. When the new interval contains intervals that start behind it, the fused interval
gets the end of the last one that it swallows, even if its own end is greater.
Where: `refinery/lib/intervals.py:248-250` (`IntIntervalUnion.extend`: `value + new_value -
new_delta`), called from `addi` at line 168.
Fix: `self._values[start] = value = max(value, value + new_value - new_delta)`.
Effect: `Zip.coverage` (and with it the bounds that carve_zip reports) and the bookkeeping of
`subfiles`, which forgets that a large file was already reported when a smaller one inside of it
was reported before.
Rust: matches the reference (`subfiles.rs`, `IntIntervalUnion::addi`).

## 55. carve_tar reports archives that are up to 10240 bytes too long

`repro.py tar_overlong`: an archive of 2048 bytes (one member, two zero blocks) at offset 33,
followed by other data:

```
carve_tar  on 16081 bytes: (start, end, size) = [(33, 10785, 10752)]
```

Should happen: `(33, 2081, 2048)`. The unit takes `stream.tell()` of the file object that it
handed to `tarfile.open(mode='r|*')` for the end of the archive, but the stream reader of
`tarfile` reads that file in blocks of 10240 bytes (after a first one of 512), so the position
is the end of the last buffer that was filled, not the end of the archive.
Where: `refinery/units/pattern/carve_tar.py:27`.
Fix: use the position of the tar reader, `t.fileobj.tell()` inside the `with` block, or
`t.offset` after the last member.
Rust: matches the reference (`carve_tar.rs`, `Stream` models the buffering).

## 56. carve_tar hangs on a header with a huge size

`repro.py tar_hang`: one header whose size field is a base-256 number, followed by zero blocks.

```
size 2**24: 0.00s []
size 2**28: 0.00s []
size 2**32: 0.85s []
```

The time is proportional to the size that the header claims, not to the input: `2**48` takes
15 hours, and the field can hold `2**88`. A pax header with a `size` record does the same.
Should happen: the candidate is refused at once ("unexpected end of data").
Where: `tarfile._Stream.seek` of the standard library (`for i in range(blocks):
self.read(self.bufsize)` goes on after the data ended); reached from
`refinery/units/pattern/carve_tar.py:22`. The unit could check the size of a member against
the remaining input, or read the headers itself.
Rust: deviates, it refuses the candidate at once (`carve_tar.rs`, `Stream::seek`).

## 57. carve_tar takes quadratic time for an archive that is cut off

`repro.py tar_quadratic`: `n` members of 100 bytes, the last one cut:

```
carve_tar n=500 (511833 bytes): 1.12s, 0 outputs
carve_tar n=1000 (1023833 bytes): 5.62s, 0 outputs
carve_tar n=2000 (2047833 bytes): 30.14s, 0 outputs
```

After the walk fails at the end, the unit continues at the next `ustar`, which is the second
member, and walks all members again. A cut archive also yields nothing at all, although all
but its last member are intact.
Where: `refinery/units/pattern/carve_tar.py:18-31`.
Fix: on failure, continue the search behind the last member that was read, and carve what was
read up to there.
Rust: matches the reference in what it does and in the outputs; the same input takes
milliseconds.

## 58. carve_xml takes quadratic time for tags that are not closed

`repro.py xml_quadratic`: the input is `<a>` repeated `n` times.

```
carve_xml n=1000 (3000 bytes): 1.01s, 0 outputs
carve_xml n=2000 (6000 bytes): 5.26s, 0 outputs
carve_xml n=4000 (12000 bytes): 20.67s, 0 outputs
```

For every `<`, the carver reads all tags up to the end of the input to find the end tag.
A megabyte of HTML with `<br>` or `<li>` tags is enough to stall the unit (and `subfiles`).
Where: `refinery/units/pattern/carve_xml.py:89-100` (`_find_xml_end`) and `:102-127`.
Fix: limit the search, or remember for a tag name that no end tag follows.
Rust: matches the reference (the same algorithm, about a thousand times faster).

## 59. carve_xml reports an end behind the input for UTF-16 text

`repro.py xml_end`: the input is `<a>b</a>` in UTF-16LE without the last zero byte (15 bytes):
`carve_xml  on 15 bytes: (start, end, size) = [(0, 16, 8)]`. The carver pads the region to an
even size and reports the padded size.
Where: `refinery/units/pattern/carve_xml.py:49-55`.
Fix: `return decoded, min(size, len(data))` or refuse a region that is cut off.
Rust: matches the reference.

## 60. carve_pe never ends for a file whose computed size is zero

`repro.py pe_loop`: a PE header without sections and data directories at offset 16. The size
that `get_pe_size` computes is zero; the unit then sets `cursor = offset + 2 + pesize - 2`,
which is the offset of the same header, and finds it again:
`carve_pe finds the same file of size zero again and again: stopped after 100000 results`.
`carve-pe` on such an input fills the memory. A header whose section table is cut off at the
end of the input does the same (LIEF then reads no sections).
Where: `refinery/units/pattern/carve_pe.py:92-95`.
Fix: `cursor = max(cursor, offset + pesize)`, and do not report a file of size zero.
Rust: deviates, it reports the empty file once and continues behind its signature
(`carve_pe.rs`).

## 61. carve_pe -f has no effect

`repro.py pe_fileinfo`: a DLL with an export directory that names it `mylib.dll`:

```
export name with the full parser: mylib.dll
carve_pe [carve-0x00000010.dll]
carve_pe -f [carve-0x00000010.dll]
```

Should happen: with `-f`, the name is `mylib.dll` (or the `OriginalFilename` of the version
resource). The unit reads the file with `lief.load_pe_fast`, which parses neither resources nor
exports, so `parse_version` returns `None` and `parse_header` finds no exports.
Where: `refinery/units/pattern/carve_pe.py:56` (and 62-71).
Fix: load the candidate with `lief.load_pe(pedata, parse_imports=False, parse_reloc=False,
parse_signature=False)` when `fileinfo` is set.
Rust: matches the reference (`-f` changes nothing); `subfiles` passes `-f`.

## 62. carve_pe fails with IndexError when the computed size ends inside the file header

`repro.py pe_indexerror`: a PE without sections whose export directory makes the computed size
0x90, which is inside the COFF header at 0x84:
`failure in carve-pe: exception of type IndexError; index out of range`, no output.
The carved data is given to `FileMagicInfo`, whose check `get_structured_data_type` (via
`get_pe_type`) reads the headers without a length check. Sizes 0x86 to 0x97 fail, 0x84 and
0x85 give the extension `bin`, others `exe`.
Where: `refinery/units/pattern/carve_pe.py:80`, `refinery/lib/id.py` (`get_pe_type`).
Fix: make `get_pe_type` return `None` for a header that is cut off; in the unit, take the
extension from the parsed file instead of from the carved bytes.
Rust: matches the reference (the error is reproduced through `crate::id`).

## 63. carve_pe reports sizes and ends far behind the input

`repro.py pe_size`: a header that announces three sections, two of which are read from
padding bytes: `carve_pe -r on 1552 bytes: (start, end, size) = [(16, 6871947688, 1536)]`.
The size is the maximum of what section headers and data directories claim and is not
compared with the size of the input; a data directory whose address LIEF maps to a negative
offset gives sizes near `2**64`.
Where: `refinery/units/formats/pe/__init__.py:16-72` (`get_pe_size`),
`refinery/units/pattern/carve_pe.py:61,84-87`.
Fix: clamp `pesize` to `len(data) - offset` before it is reported.
Rust: matches the reference.

## 64. carve_png does not carve an image at offset zero and stops there

`repro.py png_at_zero`:

```
carve_png  on 138 bytes: (start, end, size) = []
carve_png  on 139 bytes: (start, end, size) = [(1, 68, 67), (72, 139, 67)]
```

The first input is two images, the second one is the same behind one more byte.
Where: `refinery/units/pattern/carve_png.py:18` (`while (p := data.find(...)) > 0`).
Fix: `>= 0`.
Rust: matches the reference.

## 65. carve_json -a fails on empty input

`repro.py json_empty`: `failure in carve-json: exception of type ZeroDivisionError; integer
modulo by zero`. Should happen: no output.
Where: `refinery/units/pattern/carve_json.py:36` (`start_dict = start % len(data)`).
Fix: `start_dict = len(data) if start < 0 else start`.
Rust: matches the reference (the unit fails).

## 66. carve_json fails on a number with more than 4300 digits

`repro.py json_digits`: the input is `{"a": 1} {"n": 999...9} {"b": 2}` with 5000 digits.
The unit emits the first document and then fails with `ValueError: Exceeds the limit (4300
digits) for integer string conversion`; `{"b": 2}` is lost.
Should happen: the candidate is skipped (or carved) and the search goes on.
Where: `refinery/units/pattern/carve_json.py:45-50`: `ValueError` is not caught, only its
subclasses `JSONDecodeError` and `UnicodeDecodeError`.
Rust: matches the reference (the unit fails after the first output).

## 67. carve_elf ignores a 32-bit file in the last 63 bytes of the input

`repro.py elf32_short`: a 32-bit header (52 bytes) followed by 11 bytes is not carved, followed
by 12 bytes it is:

```
carve_elf  on 67 bytes: (start, end, size) = []
carve_elf  on 68 bytes: (start, end, size) = [(4, 56, 52)]
```

Where: `refinery/units/pattern/carve_elf.py:37` (`if len(data) < 64`), before the class of the
file is known.
Fix: test for 52 bytes, and for 64 only when `ei_class == 2`.
Rust: matches the reference.

## 68. carve_lnk accepts a header that is cut off and reports an end behind the input

`repro.py lnk_truncated`: 9 bytes and the first 66 bytes of a 76 byte header:
`carve_lnk  on 75 bytes: (start, end, size) = [(9, 85, 66)]`.
The ten reserved bytes at the end of the header are skipped with `reader.skip(10)`, which does
not check the length.
Where: `refinery/lib/lnk/header.py:48`.
Fix: `reader.read_exactly(10)`.
Rust: matches the reference.

## 69. carve_lnk takes the data behind a shortcut for extra data blocks

`repro.py lnk_overlong`:

```
carve_lnk  on 133 bytes: (start, end, size) = [(9, 89, 80)]
carve_lnk  on 129 bytes: (start, end, size) = [(9, 129, 120)]
```

The first input ends the shortcut with the terminal block, the second one does not: the text
behind the header is read as a block size, and the shortcut then extends to the end of the
input. `ExtraData.parse` accepts any block size of at least 8 and any signature, and
`seekset` clamps the position to the end of the data.
Where: `refinery/lib/lnk/extradata.py:195-236`.
Fix: stop at a block whose signature is not `0xA000000x` or whose size exceeds the remaining
data, and do not count it.
Rust: matches the reference.

## 70. carve_rtf gives up at the first document that is not closed, and counts escaped braces

`repro.py rtf_unclosed`:

```
carve_rtf  on 35 bytes: (start, end, size) = []
carve_rtf  on 35 bytes: (start, end, size) = [(0, 17, 17)]
```

First input: `{\rtf1 cut off ... {\rtf1 complete}`; the complete document behind the one that
is cut off is not found, because the search ends (`break`) when a document has no end.
Second input: `{\rtf1 a brace \} in the text} tail`; the document is cut at the escaped brace.
Where: `refinery/units/pattern/carve_rtf.py:24-32`.
Fix: skip `\{`, `\}` and `\\` while counting; on a document without an end, continue the
search behind its signature.
Rust: matches the reference.

## 71. carve_pdf scans the rest of the input again for every header without a trailer

`repro.py pdf_quadratic`: `%PDF-1.4 ` repeated `n` times, no `%%EOF`:

```
carve_pdf n=20000 (180000 bytes): 0.29s, 0 outputs
carve_pdf n=40000 (360000 bytes): 1.20s, 0 outputs
carve_pdf n=80000 (720000 bytes): 4.86s, 0 outputs
```

Where: `refinery/units/pattern/carve_pdf.py:23-37`.
Fix: when no `%%EOF` follows a header, none follows a later header: `break`.
Rust: deviates in time only, it stops the search (`carve_pdf.rs`); the outputs are the same.

## 72. The depth of nested tar headers that carve_tar accepts depends on the call stack

A GNU long name header (`L`) is processed by reading the next header recursively. 329 of them
in a row are accepted, 330 raise `RecursionError`, which the unit takes for a broken archive;
it then carves the archive from the first header that leaves 329. The number depends on how
deep the stack of the caller is (it was measured with `conformance/tools/ask.py`; vector
`xe36d6a87b69` in `conformance/vectors/extra/carve_tar.jsonl`).
Where: `tarfile.TarInfo._proc_gnulong` and `_proc_pax` of the standard library.
Rust: matches the measured depth (`carve_tar.rs`, `MAX_NESTING`).
