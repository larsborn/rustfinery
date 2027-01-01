# Defects in the reference found while porting the groups `strings` and `misc`

All reproductions were run from `the repository root` with the oracle interpreter:

    PY="oracle/.venv/Scripts/python.exe -I"
    U="conformance/tools/pyunit.py"

Unless an entry says otherwise, the Rust unit reproduces the behaviour of the reference.

## 1. `trim` without arguments does not trim form feeds

`refinery/units/strings/trim.py:68`

    $ printf '\014A\014' | $PY $U trim | od -c
    0000000  \f   A  \f

The default junk is built with `[space[k - 1:k] for k in range(1, len(space))]`, which leaves out
the last character of `string.whitespace`, the form feed. Expected output: `A`.
Fix: `range(1, len(space) + 1)`, or `[bytes((b,)) for b in space]`.
Rust (`src/units/strings/trim.rs`) leaves the form feed out as well.

## 2. `trim` never returns for an empty junk string

`refinery/units/strings/trim.py:41-46`

    $ printf 'abc' | timeout 10 $PY $U trim ""; echo "exit=$?"
    exit=124

With `size == 0`, `view[pos:pos + size] == temp` holds, and the doubling loop
`while True: mm = m << 1; if view[pos + m:pos + mm] != temp: break; temp += temp; m = mm`
compares empty with empty forever. Expected: an empty junk string trims nothing (or is rejected).
Fix: skip empty junk strings in `process`.
Rust deviates: an empty junk string is ignored.

## 3. `xkey`: the two GIF signatures form one crib that can never match a GIF

`refinery/units/misc/xkey.py:106`

    $ $PY -c "
    from refinery.units.misc.xkey import xkey, _generate_cribs
    print(list(_generate_cribs(xkey._CRIBS[range(0, 64, 4)]['GIF'])))"
    [b'GIF87aGIF89a']

`'GIF': (B'GIF87a', B'GIF89a')` is a tuple of two byte strings. `_generate_cribs` reads the items
of a tuple as consecutive parts, and only a nested tuple as alternatives.
Expected: two cribs, `GIF87a` and `GIF89a`. Fix: `'GIF': ((B'GIF87a', B'GIF89a'),)` or
`(B'GIF8', _S(B'79'), B'a')`.
Rust (`src/units/misc/xkey.rs`) uses the concatenated crib as well.

## 4. `xkey` fails with an `IndexError` when the range of key lengths reaches the data length

`refinery/units/misc/xkey.py:362`

    $ $PY -c "import sys; sys.stdout.buffer.write(bytes(range(256))*2)" | $PY $U xkey :
    failure in xkey: exception of type IndexError; list index out of range

For 256 bytes or more, the last four bytes are cut off the view, but `stop` is still limited by
the full length. A key length above the length of the view yields empty patches, and
`h.most_common(1)[0]` fails for them. Every range without an upper bound runs into this, e.g.
also `xkey 40:` on 444 bytes. Expected: such key lengths are skipped. Fix: `stop = min(bounds.stop or length, len(view))`, or
`continue` when a patch is empty.
Rust deviates: key lengths with an empty patch are skipped in the frequency analysis.

## 5. `xkey`: the method label is a number, and keys found by a crib get no label

`refinery/units/misc/xkey.py:215`

    $ $PY -c "
    from refinery.units.misc.xkey import xkey
    from refinery.lib.frame import Chunk
    data = bytes(b ^ 1 for b in b'This program cannot be run in DOS mode. ' * 4)
    for argv in (['-f'], ['-p', 'This program']):
        print(argv, [(bytes(c), dict(c.meta)) for c in xkey.assemble(*argv).act(Chunk(data))])"
    ['-f'] [(b'oihr!', {'index': None, <MV.METHOD: 'method'>: 2})]
    ['-p', 'This program'] [(b'\x01', {'index': None})]

`if how := result.how: out = self.labelled(out, method=how)`: `how` is an `IntEnum` whose member
`crib` is 0 and therefore false, and the label is the enum value, which is serialized as the
integer 1 or 2. Expected: `method` is `crib`, `alph` or `freq` for every result.
Fix: `self.labelled(out, method=result.how.name)` without the condition.
Rust reproduces the integers and the missing label.

## 6. `drp` returns a different pattern from one run to the next when patterns tie

`refinery/units/misc/drp.py:162` and `:173`

    $ $PY -c "import sys; sys.stdout.buffer.write(bytes(b ^ k for b, k in zip(bytes(600), b'secret-key'*60)))" > temp/strings/drp2.bin
    $ for i in 1 2 3; do $PY $U drp -b 64 < temp/strings/drp2.bin 2>/dev/null | cut -c1-20; echo; done
    cret-keysecret-keyse
    -keysecret-keysecret
    et-keysecret-keysecr

The patterns live in a `set` of `bytes`, whose iteration order depends on the hash seed of the
process. `best_patterns[0]` and the stable `sorted(..., reverse=True)` for `--all` therefore
choose among equally good patterns at random; the unit itself warns "could not determine unique
best repeating pattern, returning the first of these". Expected: the same output for the same
input. Fix: keep the patterns in a `dict` (insertion order), or break ties by `data.find(p)`.
Rust deviates: patterns are kept in the order in which they are found, so the first one found
wins a tie. Two vectors that I had asked for were dropped from `extra/drp.jsonl` for this reason.

## 7. `datefix` mangles ISO dates without a time, and dates with two spaces

`refinery/units/misc/datefix.py:36-45`

    $ printf '2025-08-20' | $PY $U datefix
    2025-08
    $ printf '2025-01-02  03:04:05' | $PY $U datefix
    2025-01 03:04:05

The time zone pattern accepts `-20` at the end of the text, and `-02` before two spaces, as a
UTC offset; the lookahead `(?![-T]|\s\d)` only protects a day that is followed by `-`, `T` or by
one whitespace character and a digit. The offset is removed, nothing matches any more, and the
shortened text is returned. Expected: `2025-08-20 00:00:00` and `2025-01-02 03:04:05`, or at
least the input unchanged.
Fix: require whitespace, a letter or the start of the text before the sign unless a time
precedes it (`(?<=\d\d:\d\d)|(?<![\d-])`), add `%Y-%m-%d` to the patterns, and return the
original text when no pattern matches.
Rust reproduces this.

## 8. `datefix` fails for timestamps after 3001-01-19 on Windows

`refinery/lib/dt.py:56`

    $ printf '32536850400' | $PY $U datefix
    failure in datefix: exception of type OSError; [Errno 22] Invalid argument
    $ printf '32536850399' | $PY $U datefix
    3001-01-19 21:59:59

`datetime.fromtimestamp(ts, timezone.utc)` asks the C runtime, whose limit on Windows is the
year 3001; on other systems the limit is the year 9999. Expected: the same result everywhere.
Fix: `datetime(1970, 1, 1) + timedelta(seconds=ts)`.
Rust reproduces the limit of Windows on every system.

## 9. `datefix` fails for digits that are not decimal digits

`refinery/units/misc/datefix.py:118-119`

    $ printf '\302\262' | $PY $U datefix
    failure in datefix: exception of type ValueError; invalid literal for int() with base 10: '²'

`str.isdigit` is true for characters like `²`, but `int` does not accept them.
Expected: the text is returned unchanged. Fix: use `isdecimal`. Rust reproduces the error.

## 10. `urlfix` emits an empty chunk for input that is no URL

`refinery/units/misc/urlfix.py:36`

    $ $PY -c "
    from refinery.units.misc.urlfix import urlfix
    print(list(b'not a url' | urlfix()))"
    [<chunk:b''>]

The documentation of the unit says that "chunks that do not look like a URL will be swallowed
and not return any output". `process` is no generator, and a `return None` from it produces an
empty chunk. Expected: no output. Fix: make `process` a generator (`return` / `yield url`).
Rust reproduces the empty chunk.

## 11. `urlfix` decodes the values of query parameters twice

`refinery/units/misc/urlfix.py:37`

    $ printf 'http://host/a?x=%%2525' | $PY $U urlfix -k
    http://host/a?x=%25

`parse_qsl` already decodes percent escapes, and `unquote(value)` decodes the result again: the
value `%25` (an encoded `%2525`) becomes `%`, which changes the meaning of the URL. The names
of the parameters are not encoded again at all. Expected: `http://host/a?x=%2525`.
Fix: `query_dict = dict(parse_qsl(parsed.query))` and `urlencode(query_dict)`.
Rust reproduces this.

## 12. Format strings resolve the names of Python builtins

`refinery/lib/argformats.py:228`, used by `refinery/lib/meta.py:930`

    $ printf 'x' | $PY $U pf "{len} {max}"
    <built-in function len> <built-in function max>

`PythonExpression` removes every name in `dir(builtins)` from the names that have to be known
variables, so a field like `{len}`, `{max}`, `{id}` or `{type}` is not treated as an unknown
variable but evaluated. Expected with `pf`: `{len} {max}` stays as it is, like any other unknown
field. Fix: in `LazyMetaOracle.format`, treat a result that is callable (or a module/type) as
unresolved.
Rust deviates: such a field is unresolved (`src/units/strings/format.rs`).

## 13. `ByteStringWrapper.__repr__` raises `KeyError` after falling back to latin1

`refinery/lib/meta.py:331-338` and `:369`

    $ $PY -c "
    from refinery.lib.meta import ByteStringWrapper
    print(repr(ByteStringWrapper(b'\xff', codec='utf8')))"
    KeyError: 'latin1'

The constructor normalizes the codec name (`utf-8`), but the fallback list in `string` is
`[_codec, 'latin1']`, and `self.codec = codec` stores the name `latin1`, which is no key of
`_CODECS` (the key is `iso8859-1`). Expected: `a:ÿ`. Fix: iterate over normalized names, e.g.
`[_codec, codecs.lookup('latin1').name]`.
Not reachable through `pf`, where wrapped variables have no codec; the Rust port of the
representation returns `a:...`.

## 14. Text units read a single zero byte (and similar input) as UTF-16 and fail

`refinery/lib/decorators.py:56`

    $ printf '\000' | $PY $U termfit 20
    failure in termfit: exception of type UnicodeDecodeError; utf-16-le

`input_codec = self.codec if any(data[::2]) else 'UTF-16LE'`: data whose bytes at even positions
are all zero is decoded as UTF-16LE. Such data looks like UTF-16BE (`00 61 00 62`, which this
turns into the two characters U+6100 U+6200), while ASCII text in UTF-16LE has its zero bytes at
odd positions and is not recognized at all. It also makes every unit that uses `unicoded` fail
for `00`, `00 00 00` and the like. Expected: the byte is passed through, and UTF-16LE text is
recognized. Fix: test `data[1::2]`, require an even length, and fall back to the default codec
when decoding fails.
Rust reproduces this (`src/units/strings/text.rs`).

## 15. `run` always sends the chunk to the process, also when `{}` is used (not executed)

`refinery/units/misc/run.py:57-65`

Read from the code only; I did not run it, because that starts a process. The documentation
says that with `{}` or `{0}` among the arguments "the data will not be sent to the standard
input device of the new process". `process` collects the used fields in `used = set()`, but never
looks at the set; only `--noinput` keeps the data from the process.
Fix: `if self.args.noinput or 0 in used: data = None`. The unit `run` is not ported.

## Already listed in `PYTHON_BUGS.md`

- `SizeInt.__repr__` never uses the unit `BYTES` (#3 there); `pf {size!r}` on `hello` prints
  `00.005 kB`. The Rust port of the representation in `src/units/strings/format.rs` does the same.
