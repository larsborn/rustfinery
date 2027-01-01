# Codecs (cp932, shift_jis, iso2022_jp, gb2312, utf-7, `\N{...}`, chardet)

No defect of the reference implementation (`refinery`) was found in this area. The entries
below are defects of this port that were fixed, and behaviour of CPython that looks odd but is
reproduced on purpose, because the reference inherits it.

## Port: a dot in an encoding name matched the underscore of a module name (fixed)

`src/units/encoding/codecs.rs` (`lookup`) and `src/ole/text.rs` (`canonical`) retried a name
with its dots replaced by underscores against every known name. `encodings.search_function`
does that only for the keys of `encodings.aliases`; a module name with a dot is skipped.

Reproduction:

    oracle/.venv/Scripts/python.exe -I -c "import codecs; codecs.lookup('utf.8')"
    LookupError: unknown encoding: utf.8

The port accepted `utf.8`, `latin.1`, `koi8.r`, `cp.1252` and the like. Both places now consult
`crate::pycodecs::dotted_alias`, which reads the generated list of module names
(`src/pycodecs/aliases.rs`). Covered by `tests/codecs_cjk.rs::lookup` (2238 names).

## Port: xtmail asked for chardet where the reference does not (fixed)

`src/units/formats/office/xtmail/mod.rs` raised `NotImplemented (chardet)` for every message
that is neither ASCII nor UTF-8. The reference (`refinery/units/formats/email.py`,
`_normalize_encoding` and `_detect_header_codec`, lines 207-266) only asks chardet when the
first line is not a header line and the message is not UTF-16/32, or when the header values are
not ASCII. The four pending vectors (`xdcf1be7253b`, `xfacb94736e6`, `xf6e59f36e8f`,
`x1809dccd6f0`) start with a header line and have ASCII header values; a spy on
`chardet.detect` confirms the reference never calls it for them (`temp/codecs/nochardet.py`).
The port now follows both functions and raises `NotImplemented` exactly where chardet would be
asked.

## CPython: UTF-7 drops a pending high surrogate before a byte above 0x7F (reproduced)

`Objects/unicodeobject.c`, `PyUnicode_DecodeUTF7Stateful`: when a base-64 run ends, a pending
high surrogate is written only if the terminating byte is a direct character (`<= 127` and not
`+`). Before a byte above 0x7F it is discarded without an error:

    >>> codecs.decode(b'+2D0-', 'utf-7')          # '-' terminates: the surrogate is kept
    '\ud83d'
    >>> codecs.decode(b'+2D0\x80', 'utf-7', 'ignore')
    ''

The port does the same (`src/pycodecs/utf7.rs`).

## CPython: `\N{...}` is case-insensitive except for computed names (reproduced)

`Modules/unicodedata.c`, `_getcode`: names in the DAWG are compared after `Py_TOUPPER`, but the
prefixes `HANGUL SYLLABLE ` and `CJK UNIFIED IDEOGRAPH-` and the hexadecimal digits of the
latter are compared exactly; a lowercase variant of such a name is not found at all, because the
name database holds no entry for it:

    >>> codecs.decode(rb'\N{latin small letter a}', 'unicode_escape')
    'a'
    >>> codecs.decode(rb'\N{hangul syllable ga}', 'unicode_escape')
    UnicodeDecodeError: ... unknown Unicode character name

The port does the same (`src/pycodecs/names.rs`).
