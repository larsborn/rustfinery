# Defects in the reference found while porting the extractor foundation

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`.

## 1. Path patterns with one level of fuzziness (`-z`) are case-sensitive

What happens: a path pattern ignores case with exact matching and with `-zz`, but not with `-z`.

    $ printf '{"Key": 1}' | $PY xtjson key        ->  1
    $ printf '{"Key": 1}' | $PY xtjson -zz key    ->  1
    $ printf '{"Key": 1}' | $PY xtjson -z key     ->  (no output)

The same holds for every path extractor (`xtzip -z readme.md` does not find `README.md`), and for
the automatic retry with increasing fuzziness: a pattern that needs the leading wildcard and
differs in case is only found at level 2, as a substring match.

What should happen: `-z` adds a leading wildcard and otherwise matches like the exact level.

Where: `refinery/units/formats/__init__.py:109-112`. `PathPattern.compile` builds
`p2 = re.compile(F'.*?{query}')` without `re.IGNORECASE` and uses it in both lists:
`self.matchers_ignoring_case = [p3.fullmatch, p2.fullmatch, p3.search]`.

Suggested fix: compile `p4 = re.compile(F'.*?{query}', re.IGNORECASE)` and use `p4.fullmatch` in
`matchers_ignoring_case`.

Rust: matches the reference (`src/extract/mod.rs`, `PathPattern::check`).

## 2. `-d/--digest` of every `JSONEncoderUnit` always fails

What happens: the option that shows a hash in place of each byte string raises for every input
that contains a byte string.

    $ printf '\x41\xff' | $PY cbor -d sha256
    failure in cbor: exception of type UnicodeDecodeError; utf-8

What should happen: the output `"a8100ae6aa1940d0b663bb31cd466142ebbdbd5187131b92d93818987832eb89"`.

Where: `refinery/units/formats/__init__.py:711`, `unit = load(u, test=True)`. Hash units have the
argument `text`, not `test`; the unknown keyword is swallowed, the unit returns the raw digest,
and `o | unit | str` fails to decode it as UTF-8 (it only succeeds if the digest happens to be
valid UTF-8, and then prints garbage).

Suggested fix: `load(u, text=True)`.

Rust: deviates, the digest is shown in hexadecimal (`src/extract/encoder.rs`). Affects `cbor`,
`plist` and every later `JSONEncoderUnit`.

## 3. `msgpack` reports a partial result for every input with more than one item

What happens: a buffer with exactly one item is converted without complaint; with two or more
items, all items are emitted and then the unit fails.

    $ printf '\x01\x02' | $PY msgpack
    1
    2(…) warning in msgpack: A partial result was returned, use the -L switch to retrieve it: No more data to unpack.

What should happen: the end of the buffer after any number of complete items is not an error.

Where: `refinery/units/formats/msgpack.py:33`, `if isinstance(E, mp.OutOfData) and k == 1: break`.
The loop index `k` is 1 only when exactly one item was read; an empty input (`k == 0`) is reported
as a partial result as well, which is arguably right, so the condition was probably meant to be
`k >= 1` (or the remaining buffer should be checked for being empty).

Suggested fix: `if isinstance(E, mp.OutOfData) and last >= len(data): break`.

Rust: matches the reference (`src/units/formats/general/msgpack.rs`).

## 4. `xtxml` emits random UUIDs in place of references to undeclared entities

What happens: the forgiving parser resolves an unknown entity like `&nbsp;` to a new random
UUID. `ppxml` maps these back to the reference after formatting, but `xtxml` does not, so its
output contains a different random identifier on every run:

    $ printf '<a>x&nbsp;y</a>' | $PY xtxml    ->  x3aff183a-3188-424f-91ea-893708dfbe59y
    $ printf '<a>x&nbsp;y</a>' | $PY xtxml    ->  x16936d52-9c73-4c41-9661-f3da68c359d2y

The same happens inside the XML of extracted subtrees. In attribute values the reference is
silently dropped by expat (`k="1&nbsp;2"` gives the meta variable `k=12`).

What should happen: `x&nbsp;y`.

Where: `refinery/units/formats/xml.py:16` (`xml.parse(data.strip())` has no way to pass an entity
map) and `refinery/lib/xml.py:238-250` (`parse` calls `ForgivingParse(data)` without `entities`
and never restores them).

Suggested fix: let `lib.xml.parse` pass a map to `ForgivingParse` and replace the identifiers in
`XMLNode.content` and in what `XMLNode.write` writes, as `ppxml.process` does.

Rust: deviates, the reference is kept as `&nbsp;` (`src/xml.rs` keeps undeclared entities between
two marker characters; `src/units/formats/general/xtxml.rs`).

## 5. `xtxml` returns unformatted XML with foreign text for an element that is followed by text

What happens: an element with children is serialized with `ElementTree(element).write`, which
also writes the element's `tail`, and the result is piped through `ppxml`. If the tail is not
blank, the serialization is not a well-formed document, `ppxml` fails to parse it and returns it
unchanged: the output is not pretty-printed, is ASCII with character references instead of UTF-8,
and ends with text that belongs to the parent element.

    $ printf '<a><b><c>1</c></b>tail</a>' | $PY xtxml a/b    ->  <b><c>1</c></b>tail
    $ printf '<a><b><c>1</c></b></a>'     | $PY xtxml a/b    ->  <b>\n    <c>1</c>\n</b>

What should happen: the first command should print the same as the second.

Where: `refinery/units/formats/xml.py:26-28` (`node.write(stream)`), `refinery/lib/xml.py:221-225`.

Suggested fix: serialize a copy of the element without its tail (`copy.copy(source); .tail = None`).

Rust: matches the reference (`src/units/formats/general/xtxml.rs`, `extract`).

## 6. A format expression that names a missing variable evaluates to a Python builtin

What happens: `xtxml -f '{id}'` uses the attribute `id` where a node has one; for a node without
it, the name is looked up as a Python expression and resolves to the builtin function:

    $ printf '<r><i id="ab">1</i></r>' | $PY xtxml -l -f '{id}'
    <built-in function id>
    <built-in function id>/ab

What should happen: the documented fallback of `XMLToPathExtractorUnit` — the node gets its
default name (`r`, `r/ab`), as it does for any other missing name (`-f '{nope}'` gives `r`, `r/i`).

Where: `refinery/lib/meta.py`, `LazyMetaOracle.format`: a field that is no variable is evaluated
with `PythonExpression`, whose namespace exposes builtins such as `id`, `len`, `type`, `hash`, so
no `KeyError` reaches `_make_path_builder` (`refinery/units/formats/__init__.py:612-617`).

Suggested fix: evaluate format fields without builtins, or raise for a result that is callable.

Rust: deviates, the node gets its default name. The vectors with this output were not recorded.

## 7. `cbor` uses the address of an internal object as a JSON key

What happens: the stop code `0xFF` is represented by the sentinel `CBORReader.BREAK = object()`.
In a map of definite length it is accepted as a key and written with its `repr`; as a value, in
an array of definite length or at the top level, it reaches the JSON writer and raises a
`TypeError`.

    $ printf '\xa1\xff\x01' | $PY cbor
    {
      "<object object at 0x000001B887500EB0>": 1
    }
    $ printf '\x81\xff' | $PY cbor
    failure in cbor: exception of type TypeError

What should happen: a `ValueError` like the ones for other malformed input ("unexpected break").

Where: `refinery/lib/cbor.py:107-133` (`read_item` for the major types 4 and 5 with a definite
count) and `:138-139`.

Suggested fix: raise in `read_item` when a nested item of a definite-length container, a tag
content or the top-level item is `BREAK`.

Rust: both cases are an error (`src/units/formats/general/cbor.rs`); the vector with the address
was not recorded.

## 8. `_normalize_val` of `XMLToPathExtractorUnit` does not replace backslashes

What happens: the character class of special characters is written as `'[/\\$&%#:.]'` in a
normal string literal, so the regular expression is `[/\$&%#:.]`: the backslash only escapes the
dollar sign and is not part of the class. Slashes are replaced by dots, backslashes are kept,
and a value with a backslash cannot name a node (it fails the `fullmatch` in
`_map_path_attributes`):

    $ printf '<r><a k="p/q"/><a k="p\\r"/></r>' | $PY xtxml -l    ->  r, r/1.a, r/2.a
    $ printf '<r><a k="p/q"/><a k="p/r"/></r>'  | $PY xtxml -l    ->  r, r/p.q, r/p.r

What should happen: both separators are treated alike (the variable is named `_bad` and lists
both).

Where: `refinery/units/formats/__init__.py:542`.

Suggested fix: `_bad = R'[/\\$&%#:.]'`.

Rust: matches the reference (`src/extract/xmlpath.rs`, `is_bad`).

## 9. `xtcpio` extracts nothing from an archive without trailer

What happens: the entries of a truncated archive, or of one that simply lacks the `TRAILER!!!`
entry, are parsed correctly, but when the data ends the unit fails and emits nothing.

    $ tar.exe --format=newc -cf x.cpio a.txt b.txt      (bsdtar; 364 bytes)
    $ head -c 300 x.cpio | $PY xtcpio -l
    failure in xtcpio: exception of type ValueError; invalid literal for int() with base 16: b''

(the first 300 bytes contain both files completely). With the data cut between two entries the
error is "invalid CPIO header signature".

What should happen: `a.txt` and `b.txt` are listed. The code intends this: `cpio()` wraps the
parser in `suppress(EOF)`.

Where: `refinery/units/formats/archive/xtcpio.py:12-31,41-44`. `CPIOEntry` only uses
`reader.read`, which never raises `EOF`, so the `suppress(EOF)` is dead code; a short read ends in
`int(b'', 16)` or in the signature check.

Suggested fix: use `reader.read_exactly` in `CPIOEntry` (signature, the header fields and the name).

Rust: matches the reference (`src/units/formats/archive/xtcpio.rs`).

## 10. `read_terminated_array` reports a negative size

What happens: `StructReader.read_terminated_array` raises `EOF(len(buf) - pos + n)` when the
terminator is missing. After `skip` has moved the cursor behind the end of the data, that size is
negative: "Unexpected end of buffer; attempted to read -1 bytes, but got only 0."

    >>> r = StructReader(b'ab'); r.skip(4); r.read_c_string()
    refinery.lib.structures.EOF: Unexpected end of buffer; attempted to read -1 bytes, but got only 0.

What should happen: the size of the failed read is not negative.

Where: `refinery/lib/structures.py:748`.

Suggested fix: `raise EOF(max(0, len(buf) - pos) + n)`.

Rust: the size is zero in this case (`src/structures.rs`); the differential test accepts that.

## 11. A regular expression path pattern with inline global flags is rejected

What happens: with `-r`, a pattern that starts with global flags such as `(?i)` or `(?s)` makes
every path extractor fail, because the pattern is also compiled with a prefix in front of it:

    $ printf '{"readme": 1}' | $PY xtjson -r '(?i)README'
    failure in xtjson: exception of type PatternError; global flags not at the start of the expression at position 3

What should happen: the pattern is valid and selects `readme`.

Where: `refinery/units/formats/__init__.py:109`, `p2 = re.compile(F'.*?{query}')`.

Suggested fix: `p2 = re.compile(F'(?s:.*?)(?:{query})')` does not help either, since global flags
must be at the very start; split leading global flags off the query first
(`re.match(r'\(\?[aiLmsux]+\)', query)`) and put them in front of the prefix, or pass them as
`flags` to `re.compile`.

Rust: matches the reference (the pattern is refused).

<!-- Format checks of the handlers of `xt` -->

Found while porting the checks to `src/units/formats/archive/xt_handles.rs`. The vectors are in
`conformance/core/xt_handles.jsonl` (generator: `conformance/tools/xt_handles_vectors.py`).
## 12. xtsim: `.` without `re.DOTALL` on binary data misses installers whose footer or stub contains the byte 0x0A

Reproduction (oracle interpreter, `-I`):

```python
import struct
from refinery.units.formats.archive.xtsim import xtsim
def image(length):
    inner = bytearray(b'MZ' + b'A'*78 + b'This program must be run under Win32\r\n$')
    inner += b'B'*(0x1000-len(inner)) + b'Smart Install Maker v.5.04\0' + b'C'*0x100
    inner += struct.pack('<QQQQ?BBB', 0x1000, length, 0x1040, 0x1080, False, 1, 100, 0xF1)
    return bytearray(b'P'*0x300 + inner + b'T'*0x80)
for n in (9, 10, 11): print(n, xtsim.handles(image(n)))
```

Output:

```
9 True
10 False
11 True
```

Expected: `True` for all three; the images differ only in the runtime length field of the footer
(9, 10, 11), and 10 is the byte of a line feed.

Where: `refinery/units/formats/archive/xtsim.py:296` (`rb'MZ.{78}This program must be run under Win'`)
and `:301` (`re.escape(...) + B'.{27}\\xF1'`). Both patterns run over binary data, and `.` does not
match `\n` without `re.DOTALL`. Any footer whose runtime length, runtime offset, content offset or
counters contain the byte 0x0A, and any DOS header with that byte in its first 80 bytes, is not found
by the search for embedded installers. (The first branch, which reads the footer from the last 0x24
bytes of the input, is not affected.)

Suggested fix: compile both patterns with `re.DOTALL` (or use `[\s\S]` / `(?s)`).

## 13. xt7z, xtrar, xtmsi, xtnuitka: `handles` raises for a truncated PE file instead of answering

Reproduction:

```python
from refinery.units.formats.archive.xtrar import xtrar
from refinery.units.formats.archive.xt7z import xt7z
from refinery.units.formats.archive.xtsf import xtsf
pe = bytearray(b'MZ' + bytes(0x3A) + b'\x40\0\0\0PE\0\0\x4c\x01' + bytes(0x58)); pe[0x40+0x5c:] = b'\x03'
for u in (xtsf, xt7z, xtrar):
    try: print(u.name, u.handles(pe + b'Rar!\x1a\x07\x00'))
    except Exception as e: print(u.name, 'raises', type(e).__name__, e)
```

Output:

```
xtsf False
xt7z raises ValueError
xtrar raises ValueError
```

Expected: `xtrar.handles` returns `True` (the input contains a RAR signature, which the search over
the whole buffer at the end of `_find_rar_file` would find), `xt7z.handles` returns `None` or `False`.
`is_likely_pe` accepts the header, and `get_pe_size` then raises because LIEF cannot parse it. Only
`xtsf.handles` guards the call with `try`/`except`. `xt` catches the exception and treats the handler
as not applicable, so `xtrar` is never tried on such an input, not even as a fallback.

A second way to the same failure: for a header that ends before the characteristics field,
`refinery.lib.id.get_pe_type` itself raises an `IndexError` (`data[nt + 0x17]`, `lib/id.py:457`), which
`is_likely_pe` passes on to `xtmsi`, `xt7z`, `xtiex`, `xtnuitka` and `xtrar` (vectors labelled
`pe header, cut after the machine`, `pe header, cut before the characteristics`).

Where: `refinery/units/formats/archive/xt7z.py:141`, `refinery/units/formats/archive/xtrar.py:34`,
`refinery/units/formats/msi.py:646`, `refinery/units/formats/archive/xtnuitka.py:65` (via `peoverlay`),
`refinery/lib/id.py:457`.

Suggested fix: guard `get_pe_size` in these checks like `xtsf.handles` does (treat a failure as "no
overlay"), and make `get_pe_type` return `None` when the header is too short.

<!-- `xtzip` and `refinery.lib.zip` -->

All reproductions run from `the repository root` with the oracle interpreter:
`oracle/.venv/Scripts/python.exe -I -X utf8 <script>`. Line numbers refer to the checkout in
`refinery`. The inputs of defects 2 to 5 and 7 are also among the vectors in
`conformance/vectors/extra/xtzip.jsonl` (built by `conformance/tools/extract_vectors_zip.py`).
## 14. `IntIntervalUnion.addi` shrinks the union when a new interval swallows an existing one

```python
from refinery.lib.intervals import IntIntervalUnion
u = IntIntervalUnion()
u.addi(10, 10)      # [10, 20)
u.addi(0, 100)      # [0, 100) contains the first interval
print(list(u))      # [(0, 20)]
```

Output: `[(0, 20)]`. Expected: `[(0, 100)]`.

`refinery/lib/intervals.py:155-173`: when the added interval reaches intervals that start behind
it, only the *last* of them is used to compute the new length (`extend` is called with
`insert_delta = end - insert_start`, and `IntIntervalUnion.extend` returns
`value + new_value - new_delta`), which is `last_start + last_length - cursor_start`. If that
last interval ends before the added one, the result is cut back to its end. In `Zip`, the union
is the coverage of the archive, so a record that overlaps smaller, already covered regions
(overlapping records, coverage of sub-archives) makes covered bytes appear as "data caves".

Suggested fix: in `IntIntervalUnion.extend`, `value = max(value, value + new_value - new_delta)`
(and the analogous guard in `MemoryIntervalUnion.extend`: `view[new_delta:]` is already empty
there for a contained interval, so only the integer variant is wrong).

Rust: matches the reference (`src/units/formats/archive/zip/intervals.rs`, marked).

## 15. An empty ZIP archive cannot be read

```python
import io, zipfile
from refinery.units.formats.archive.xtzip import xtzip
buf = io.BytesIO()
zipfile.ZipFile(buf, 'w').close()           # 22 bytes: only the end of central directory record
print(buf.getvalue() | xtzip(list=True) | [])
```

Output: `EOF: Unexpected end of buffer; attempted to read 19280 bytes, but got only 20.`
Expected: no items and no error (`-l` lists nothing).

`refinery/lib/zip/__init__.py:1221`: whenever the bytes at the start of the central directory
are not the signature of a directory entry, they are parsed as a `ZipEncryptionHeader` (an
encrypted central directory). With zero entries, these bytes are the EOCD record itself; its
`PK` is read as the length of an IV (0x4B50 = 19280).

Suggested fix: only take that branch when `eocd.entries_in_directory > 0` (or, better, when the
EOCD/flags actually announce an encrypted directory), and treat `directory_size == 0` as an
empty directory.

Rust: matches (fails as well).

## 16. Empty stored entries swallow everything up to the next `PK\x07\x08` in the file

```python
import io, zipfile
from refinery.units.formats.archive.xtzip import xtzip

class Unseekable(io.RawIOBase):          # zipfile writes data descriptors for such a stream
    def __init__(self): self.buffer = bytearray()
    def writable(self): return True
    def write(self, data): self.buffer += data; return len(data)

inner = Unseekable()
with zipfile.ZipFile(inner, 'w', zipfile.ZIP_DEFLATED) as z:
    with z.open(zipfile.ZipInfo('data.txt'), 'w') as o: o.write(b'some data')
outer = io.BytesIO()
with zipfile.ZipFile(outer, 'w', zipfile.ZIP_STORED) as z:
    z.writestr(zipfile.ZipInfo('pkg/__init__.py'), b'')            # an empty file
    z.writestr(zipfile.ZipInfo('pkg/inner.zip'), bytes(inner.buffer))
for chunk in outer.getvalue() | xtzip:
    print(chunk.meta['path'], len(chunk), bytes(chunk[:12]))
```

Output: `pkg/__init__.py 90 b'PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00'` (the empty file is
extracted as 90 bytes: the following local header and the start of the next member).
Expected: `pkg/__init__.py 0 b''`. The same happens when any later member merely *contains* the
four bytes `PK\x07\x08` (vector with `mentions.txt` in the generator).

`refinery/lib/zip/__init__.py:587-609`: the search for a data descriptor runs for every record
whose compressed size is zero, whether or not the record has the data descriptor flag, and takes
the next `PK\x07\x08` anywhere in the file as a candidate. The candidate is rejected by its size
field, but then `self.unpack()` is tried, and for an empty stored file that "succeeds": the
method is STORE and `crc_matches` (line 677) accepts any data when both checksums are zero, which
they are for an empty file.

Suggested fix: only search for descriptors when `self.flags.DataDescriptor` is set (or when the
directory entry reports a non-zero size), and do not let a zero checksum validate a candidate.

Rust: matches (`zip/mod.rs`, `Record::parse`).

## 17. `PK\x05\x06` behind the real end of central directory breaks the archive

```python
import io, zipfile
from refinery.units.formats.archive.xtzip import xtzip
buf = io.BytesIO()
with zipfile.ZipFile(buf, 'w') as z:
    z.writestr('a.txt', b'alpha')
    z.comment = b'PK\x05\x06 looks like a record'
print(buf.getvalue() | xtzip(list=True) | [])
```

Output: `ValueError: Invalid end of central directory size`. Expected: `[b'a.txt']` (zipfile,
7-Zip and bsdtar read this archive). Appending the four bytes `PK\x05\x06` to any archive gives
`EOF: Unexpected end of buffer; attempted to read 2 bytes, but got only 0.`

`refinery/lib/zip/__init__.py:1178-1191`: the last occurrence of the signature is taken as the
EOCD without any check, and there is no fallback to an earlier occurrence when it does not parse
or is not consistent (comment length must end at the end of the data, the directory must start
with `PK\x01\x02` or be empty). The same applies to `PK\x06\x06`, which is searched first: a
stored member that contains a ZIP64 archive would hijack the parse of the outer archive.

Suggested fix: iterate over the candidates from the back and accept the first one that parses
and whose `comment_length`/directory offset are plausible.

Rust: matches.

## 18. The "64-bit or not" retry always keeps the second attempt

Reading `refinery/lib/zip/__init__.py:1280-1294`:

```python
backup_records = self.records
self.records.clear()
...
if len(self.records) < len(backup_records):
    self.records = backup_records
```

`backup_records` is the same dictionary as `self.records`, so `clear()` empties the "backup" as
well and the comparison is always false:

```python
records = {1: 'a'}; backup = records; records.clear(); print(len(backup))   # 0
```

The comment above the code says that whatever attempt "produces more correctly parsed records"
should be used. As written, as soon as one record disagrees with the archive about the width of
data descriptor fields, all records are parsed with the opposite assumption and that result is
kept, even if fewer records could be read (the others are then read again on demand with the
original assumption, after the data caves were already computed). Reproduction with a real
archive: any archive written by `zipfile` with `force_zip64=True` to an unseekable stream goes
through this branch (`pyzip(stream=True, zip64=True)` in the generator); the visible result is
the same there because the records carry ZIP64 extra fields.

Suggested fix: `backup_records = dict(self.records); self.records.clear()` (and restore the
coverage that the discarded attempt added).

Rust: matches (`Zip::build`, marked).

## 19. Data descriptor search re-reads from the wrong offset for encrypted records

Reading `refinery/lib/zip/__init__.py:588-609` (not reproduced with a real archive): the first
candidate is read from behind the encryption header (`reader.read_exactly(csize - skipped)` with
the reader at `data_offset + skipped`), but after a rejected candidate the reader is reset with
`reader.seekset(self.data_offset)`, so every further attempt reads `csize - skipped` bytes from
the *start of the encryption header*: the data is shifted by the size of the header (12 bytes for
ZipCrypto), and the descriptor is then looked for `skipped` bytes in front of the candidate, where
`ZipDataDescriptor` raises `ValueError` for the missing signature. An encrypted, streamed entry
whose ciphertext contains `PK\x07\x08` can therefore not be read. `start += 4` in line 609 has no
effect (the variable is not used again).

Suggested fix: `reader.seekset(self.data_offset + skipped)`.

Rust: matches (marked in `Record::parse`).

## 20. Strong encryption with RC4: `NameError` when a derived key is reused

Reproduction: the vector `x157b82f0dbc` of `conformance/vectors/extra/xtzip.jsonl` (built in
`crafted()` of the generator exactly as `ZipEncryptionHeader.derive_key` expects it, algorithm
0x6801, password `secret`), saved to a file:

```
oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py xtzip -vv -p secret < strong_rc4.zip
...
  File "refinery/lib/zip/__init__.py", line 325, in _cipher
    return ARC4.new(key)
NameError: cannot access free variable 'ARC4' where it is not associated with a value in enclosing scope
```

Expected: the entry is decrypted (the password is accepted by `checkpwd` a moment earlier).

`refinery/lib/zip/__init__.py:322-404`: `derive_key` imports the cipher modules only in the
`except KeyError` branch, i.e. on the first derivation for a password. `xtzip` first calls
`is_password_ok` (first derivation, result cached) and then `decrypt` (second call, cached): the
nested function `_cipher` then refers to `ARC4`, which was never bound in this invocation. Block
ciphers are unaffected because their module is stored in the cache.

Suggested fix: import at the top of the method (or module), outside the `try`.

Rust: reproduces the failure (the entry is not extracted; `StrongHeader::derive_key`, marked),
since the vectors record it. Drop the special case once the reference is fixed.

## 21. WinZip AES with a version above 3 decrypts with a random nonce

Reading `refinery/lib/zip/__init__.py:910-915` and `:955-961` (not reproduced; needs a crafted
AES extra field): `AExCrypto` only reads a nonce for `ae.version == 3`, but `decrypt` uses GCM
for every version that is not below 3. For version 4 and above, `self.nonce` is `None`, and
`AES.new(dk, AES.MODE_GCM, nonce=None)` silently generates a random nonce, so the result is a
`DataIntegrityError` after decrypting to random bytes. An unknown version should be rejected
when the extra field is parsed (`ZipExtAES`, line 968).

Rust: fails deterministically with the same class of error.

<!-- `xttar` -->

The unit is `refinery/units/formats/archive/xttar.py` (35 lines); everything else happens in the
module `tarfile` of CPython 3.13.2, which is the interpreter of the oracle. Some of the items
below are therefore defects of `tarfile`, `bz2` or of the way the unit uses them; each item says
which.
All reproductions are in one script, which builds its inputs with `tarfile` and runs the unit
through the function of `conformance/tools/ask.py`. From `the repository root`:
    oracle/.venv/Scripts/python.exe -I temp/extract-tar/repro.py [number of the item]
The lines under "Output" are the output of that script. An output is shown as
`(path variable, data)`; with `-l` the data is the path.
## 22. A member with a negative size makes the unit run forever

`tarfile.py:1355` (`_proc_builtin`), `tarfile.py:1420` (`_proc_sparse`), `tarfile.py:1618`
(`_block`); the unit calls it in `xttar.py:24`.

The size field of a header is octal text, or a binary number behind a byte 0x80 or 0xFF. Both
forms can be negative (`-1000`, or the form with 0xFF). `_block` rounds the size to blocks with
`divmod`, which gives -512 for a size of -512: the offset of the next header is then the offset
of this header, and `getmembers` reads the same header again, without end, and appends a member
each time until the memory is used up.

Input: an archive of two members, where the size field of the second is `-1000` (octal, -512)
and the checksum is correct.

Output:

    1. a member with a negative size makes the unit run forever
        no result after 10 seconds; the process was killed

Expected: an error for a header that is not valid. Later releases of CPython reject a negative
offset with an `InvalidHeaderError` (CVE-2025-8194); the unit depends on the interpreter.

Suggested fix in the unit: none needed with a current interpreter; for older ones, iterate with
`archive.next()` and stop when `archive.offset` does not grow.

Rust: **deviates.** The unit fails with "the size of a member is negative" as soon as the offset
of the next header is not behind the header that was read. The case that Python survives is
kept: in the first header of an archive, a size of -512 leads to the offset 0, which `tarfile`
takes for "nothing more to read" (`tarfile.py:2666`), and the member is listed.

## 23. Damaged data behind a stray `ustar` is an empty archive, not an error

`xttar.py:19-23`, with `tarfile.py:2687-2694`.

When `tarfile.open` fails, the unit looks for the first `ustar` in the data, seeks the stream to
257 bytes in front of it, and opens again. `tarfile` decides by `self.offset == 0` whether a
header is the first one of the archive; only for the first one, a header that is not valid, cut
off or missing is a `ReadError`. Behind the seek the offset is not 0, so the same archive that
was just rejected is now accepted as an archive without members. The unit then returns nothing
and reports no error.

Input: an archive with one member whose first byte is changed (so the checksum is wrong); the
same with 400 bytes in front of it; and 400 bytes of text that contain the word `ustar`, followed
by zeros.

Output:

    2. damaged data behind a stray "ustar" is an empty archive, not an error
        xttar -l: 0 outputs [], then ReadError: file could not be opened successfully:
        xttar -l: 0 outputs []
        xttar -l: 0 outputs []

Expected: the error of the first attempt in all three cases.

Suggested fix: open the second time on a stream that starts at the header,
`tarfile.open(fileobj=MemoryFile(memoryview(data)[ustar - 257:]))`. This also repairs the
compressed case, where `GzipFile` and its siblings rewind to offset 0 of the file object instead
of the offset they were opened at.

Rust: matches (the port keeps the offset of the stream).

## 24. Only the first `ustar` in the input is tried

`xttar.py:19`.

The fallback uses `data.find(B'ustar')`. If the word occurs in the data in front of the archive,
the archive is not found: for an occurrence in the first 257 bytes the unit gives up with the
first error, for a later one it opens at the wrong place and returns nothing (item 2).

Input: an archive behind 400 bytes of junk; the same with the text `the ustar format` at the
start; the same with that text directly in front of the archive.

Output:

    3. only the first "ustar" in the input is tried
        xttar -l: 1 outputs [('', 't:a.txt')]
        xttar -l: 0 outputs [], then ReadError: file could not be opened successfully:
        xttar -l: 0 outputs []

Expected: `a.txt` in all three cases.

Suggested fix: try every occurrence of `ustar` at an offset of at least 257 until one opens
with at least one member, and prefer the magic with its terminator (`ustar\0` or `ustar  \0`).

Rust: matches.

## 25. A name that is not UTF-8 ends the unit when its item is emitted

`xttar.py:17` (the archive is opened with the default `errors='surrogateescape'`);
the exception comes from `refinery/units/formats/__init__.py:461` (`path.encode(self.codec)`)
with `-l` and from `refinery/lib/meta.py:298` (`string.encode(codec)`) without.

`tarfile` decodes names with `surrogateescape`, so a name that is not UTF-8 (archives from
Windows tools with a legacy code page, or from Latin-1 systems) becomes a string with lone
surrogates. That string cannot be encoded: neither as the output of `-l` nor as the value of the
path variable. The items in front of this one have already been emitted; the items behind it
are lost. With a pattern that does
not select the item, or with `-d`, everything works.

Input: an archive with the members `first.txt`, `caf\xe9.txt` (Latin-1) and `last.txt`.

Output:

    4. a name that is not UTF-8 ends the unit when its item is emitted
        xttar -l: 1 outputs [('', 't:first.txt')], then UnicodeEncodeError: 'utf-8' codec can't encode character '\udce9' in position 3: surrogates not allowed
        xttar : 1 outputs [('t:first.txt', 't:1')], then UnicodeEncodeError: 'utf-8' codec can't encode character '\udce9' in position 3: surrogates not allowed
        xttar last.txt: 1 outputs [('t:last.txt', 't:3')]

Expected: three items; the name with a replacement for the byte.

Suggested fix: `tarfile.open(fileobj=stream, errors='backslashreplace')`, or decode the name
again: `info.name.encode('utf8', 'surrogateescape')` and then with `codecs.decode(..., 'cp437')`
or `latin1` if it is not UTF-8.

Rust: matches. A Rust string cannot hold a lone surrogate; the byte `0xNN` is kept as the
private use character `U+10DCNN` so that patterns, `-j` and the numbering of repeated names
work as in Python, and the unit fails at the same item. (A `.` in a regular expression does not
match that character, because the shared code matches patterns against UTF-8.)

## 26. One member with a time that the platform cannot convert makes the unit fail

`xttar.py:30`.

`datetime.datetime.fromtimestamp(info.mtime)` raises for a time before 1970 on Windows
(`OSError: [Errno 22]`), for a time behind the year 3000 on Windows or 9999 elsewhere, for a
value that does not fit `time_t` (`OverflowError`) and for `nan` in a pax header (`ValueError`).
The exception leaves the generator, so nothing is extracted from the archive, not even with
`-l`. A negative or absurd time is what a damaged header or an archive from another system
has; the data of the members is fine.

The date is also the local time of the machine that runs the unit, so the same archive gives
different meta variables on different machines; `xtcpio` uses UTC for the same field.

Input: three members, the second with an mtime of -100 (GNU format, binary field); and two
members, the second with an mtime of 99999999999.

Output:

    5. one member with a time that the platform cannot convert makes the unit fail
        xttar -l: 0 outputs [], then OSError: [Errno 22] Invalid argument
        xttar -l: 0 outputs [], then OSError: [Errno 22] Invalid argument

Expected: all members, without a date for the member whose time cannot be shown.

Suggested fix: `refinery.lib.dt.date_from_timestamp` inside `try`, with `date = None` on
failure.

Rust: matches (same C runtime function for the local time, same failures).

## 27. Nothing is extracted from an archive whose last member is cut off

`xttar.py:24` (`archive.getmembers()`), `tarfile.py:2668-2670`.

`getmembers` reads all headers before the unit sees any. When the data of a member is cut off,
`tarfile` notices while it looks for the next header and raises `ReadError("unexpected end of
data")`. The members that are complete are never returned, so an archive from a download that
was interrupted gives nothing at all, although every member but the last can be read. (If the
cut is exactly behind the data of a member, the archive is read without an error.)

Input: an archive of three members, cut off in the data of the third.

Output:

    6. nothing is extracted from an archive whose last member is cut off
        xttar -l: 0 outputs [], then ReadError: unexpected end of data
        xttar -l: 0 outputs [], then ReadError: unexpected end of data

Expected: `first.txt` and `second.txt`, then the error (or `third.txt` as a partial result).

Suggested fix: iterate over the archive (`for info in archive:`), which yields each member as it
is read, and catch `tarfile.ReadError` at the end.

Rust: matches.

## 28. Hard links are not extracted although `tarfile` can read them

`xttar.py:25`.

`info.isfile()` is false for a hard link (type `1`). `tar` stores every further name of a file
with several links as such a member without data, so these names are missing from the output of
the unit. `extractfile` returns the data of the link target for them, and the unit already
handles `None` from `extractfile`, which is what directories return - but it never gets there.

Input: `data.bin` and a hard link `copy.bin` to it.

Output:

    7. hard links are not extracted although tarfile can read them
        xttar : 1 outputs [('t:data.bin', 't:the content')]
        tarfile: isfile False islnk True extractfile b'the content'

Expected: two items with the same content.

Suggested fix: `if not (info.isfile() or info.islnk()): continue`, with `try` around
`extractfile` for a link whose target is not in the archive (`KeyError`).

Rust: matches.

## 29. Zeros with one other byte are an empty archive

`tarfile.py:1853` (compressed formats are tried first), `lzma.LZMAFile` with `FORMAT_AUTO`.

`tarfile.open` tries gzip, bzip2 and xz before the plain format, and `LZMAFile` also accepts the
legacy `.lzma` format, whose header has no magic: thirteen zero bytes are a valid header for a
stream of no bytes. A block of zeros is therefore a row of empty lzma streams, and a single
other byte in it can be the size of a stream; the decoder then makes a few thousand zero bytes
of the rest. `tarfile` reads a block of zeros from that and takes the input for an empty
archive. The same data is rejected when the byte is somewhere else.

Input: 512 zeros; 512 zeros with 0x40 at offset 420; 512 zeros with 0x40 at offset 5.

Output:

    8. zeros with one other byte are an empty archive, because the lzma decoder accepts them
        xttar -l: 0 outputs []
        xttar -l: 0 outputs []
        LZMAFile reads 2000 bytes from it
        xttar -l: 0 outputs [], then ReadError: file could not be opened successfully:

Expected: the second input is not an archive; an error like for the third.

Suggested fix: open with `mode='r:'` first and try the compressed modes only when the data
starts with the magic of gzip, bzip2 or xz (or of `.lzma` with a plausible header).

Rust: matches.

## 30. A bzip2 archive that is cut off behind a block loses the data of that block

`_compression.py` (`DecompressReader.read`: `if self._decompressor.needs_input:` ... `raise
EOFError`) with `_bz2module.c` (`needs_input`); the unit gets there through `tarfile.open`.

`BZ2Decompressor.needs_input` is true whenever the decompressor has used up its input, also
while it still holds output that did not fit into `max_length`. `DecompressReader` then reads
from the file, gets nothing at the end of the file and raises `EOFError`, although the output
of the last block is complete. So of a file that ends exactly with a block (the ten bytes of the
stream trailer are missing), only the first 8192 bytes of the last block can be read; if one
more byte is present, the whole block can.

Input: an archive of 20 KiB as bzip2, cut off 12 to 8 bytes in front of its end. The last block
ends 10 bytes in front of the end.

Output:

    9. a bzip2 archive that is cut off behind a block loses the data of that block
        12 bytes cut off:    xttar -l: 0 outputs [], then ReadError: file could not be opened successfully:
        11 bytes cut off:    xttar -l: 0 outputs [], then ReadError: file could not be opened successfully:
        10 bytes cut off:    xttar -l: 0 outputs [], then EOFError: Compressed file ended before the end-of-stream marker was reached
        9 bytes cut off:    xttar -l: 2 outputs [('', 't:a.bin'), ('', 't:b.txt')]
        8 bytes cut off:    xttar -l: 2 outputs [('', 't:a.bin'), ('', 't:b.txt')]

Expected: with 10 bytes cut off the same two members as with 9 (the block is complete in both).
This is a defect of CPython (`LZMADecompressor` has the fix: `needs_input` stays false while
the output buffer is full); it shows in the unit as an archive that cannot be read.

Rust: matches.

## Not defects, but worth knowing

- `handles` (`xttar.py:34`) is true only for an archive with the magic `ustar` at offset 257.
  The unit also reads v7 archives, which have no magic, and compressed archives; for these,
  `handles` is false.
- The first header that is not valid ends the archive without a message (`tarfile.py:2682-2688`),
  so the members behind a damaged header are lost silently, and of two archives that are
  concatenated only the first is read (`ignore_zeros=True` would read both).
- A pax header `GNU.sparse.size` or `GNU.sparse.realsize` that is not a number raises a plain
  `ValueError` from `tarfile.py:1595-1597`, which the unit reports as its failure.

<!-- `xthtml` -->

All reproductions use the oracle interpreter (CPython 3.13.2) from `the repository root`:
    P=oracle/.venv/Scripts/python.exe
    printf '<p>x</p>' | $P -I conformance/tools/pyunit.py xthtml <args>
Line numbers refer to the checkout in `refinery`; the unit is `refinery/units/formats/html.py`.
## 31. Text at the end of the input is lost, including the whole content of an unterminated script

- Reproduction:
  - `printf '<html><script>alert(1)' | $P -I conformance/tools/pyunit.py xthtml script` prints an
    empty chunk.
  - `printf '<p>AT&T' | $P -I conformance/tools/pyunit.py xthtml p` prints `AT`.
  - `printf '<p>a &# b; c</p><p>second</p>' | $P -I conformance/tools/pyunit.py xthtml -l` lists
    `html` and `html/p` only, and `xthtml p` prints `a &#`: the rest of the document is gone.
  - `printf '<p>Tom &amp; Jerry <' | $P -I conformance/tools/pyunit.py xthtml p` prints
    `Tom &amp; Jerry ` without the `<`; an incomplete tag like `<b class="x` at the end of a
    truncated document is dropped in the same way.
- Expected: everything up to the end of the input is part of the tree; the unterminated script is
  extracted as `alert(1)`. The stated purpose of the unit is to extract scripts, and truncated
  documents are common input.
- Cause: `xthtml.unpack` (`html.py:168-169`) calls `html.feed(text)` and never `html.close()`.
  `HTMLParser.goahead(0)` holds back whatever could be the beginning of a longer construct (an
  `&` followed by a letter or `#`, a `<` that begins an incomplete tag, all text of a `script`,
  `style`, `macro=` or `func=…exec…` element whose end tag was not seen, and everything behind a
  `&#` that is not a character reference) and waits for more input, which never comes.
- Suggested fix: call `html.close()` after `html.feed(text)`.
- Rustfinery: matches the reference (the port of the parser implements `feed` without `close`).

## 32. Only the elements below the last open element are numbered

- Reproduction:
  - `printf '<p>a</p><p>b</p><hr>' | $P -I conformance/tools/pyunit.py xthtml -l` lists
    `html`, `html/p/1`, `html/p/2`, `html/hr`.
  - `printf '<p>a</p><p>b</p><hr>\n' | $P -I conformance/tools/pyunit.py xthtml -l` lists
    `html`, `html/1.p`, `html/2.p`, `html/hr`.
  - `printf '<html><body><p>a</p><p>b</p><div>unclosed' | $P -I conformance/tools/pyunit.py xthtml -l`
    lists `html/body/p/1` and `html/body/p/2`.
- Expected: `html/1.p` and `html/2.p` in all cases; the paths of the paragraphs should not depend
  on whether a line break follows the last tag or whether some later tag is unclosed.
- Cause: `unpack` (`html.py:170-171`) calls `root.reindex()` on `html.tos`, the element that is
  open at the end of the input, and walks up to the real root only afterwards (`html.py:176-178`).
  `reindex` (`refinery/lib/xml.py:168-181`) numbers the subtree of the node it is called on, so
  the siblings outside of it keep `index = None`, all get the same path, and the generic
  deduplication of `PathExtractorUnit` appends `/1`, `/2`. A void element like `<hr>`, `<br>` or
  `<img>` as the last tag is enough, because `_cleanup_self_closing_tags` only runs when the next
  tag or text arrives.
- Suggested fix: walk up to the root first and call `root.reindex()` there (also build the path
  builder from that root).
- Rustfinery: matches the reference (`src/units/formats/general/xthtml.rs`, `unpack`).

## 33. The option `-f` has no effect, and the forced format `{tag}` never formats the tag

- Reproduction:
  - `printf '<p>x</p><a tag=q id=7>y</a>' | $P -I conformance/tools/pyunit.py xthtml -l -f '{id}'`
    lists `html`, `html/p`, `html/q`: the format `{id}` is ignored, and the anchor is named by
    its *attribute* `tag`.
  - A chunk with a meta variable `tag` renames every element, e.g. with `ask.py` and
    `{"unit": "xthtml", "argv": ["-l"], "input": "t:<html><head><title>x</title></head><body><p>y</p></body></html>", "meta": {"tag": {"s": "T"}}}`
    the listing is `T`, `T/T/1`, `T/T/T/1`, `T/T/2`, `T/T/T/2`.
- Expected: `-f` either works as documented in the help of the unit (`A format expression to be
  applied for computing the path of an item … The current tag can be accessed as {tag}`) or is
  not offered; a meta variable of the input must not rename the elements.
- Cause: `xthtml.__init__` (`html.py:159`) overwrites the argument with
  `keywords.update(format='{tag}')`. In `_make_path_builder`
  (`refinery/units/formats/__init__.py:612-617`) the tag is only passed as the positional argument
  `[node.tag]`, not as the symbol `tag`, so `{tag}` is looked up among the attributes of the node
  and the meta variables of the chunk; normally this raises `KeyError` and the builder falls back
  to `index.tag`. Because the format is never `None`, the attribute-based naming of
  `_map_path_attributes` is also never used for HTML.
- Suggested fix: add `symbols['tag'] = node.tag` in `path_builder` (the documented behaviour) and
  let `xthtml` only supply `{tag}`-like naming as a default when no `-f` was given, e.g. by using
  the fallback branch directly.
- Rustfinery: matches the reference (`setup` in `xthtml.rs` forces the format).

## 34. The paths depend on whitespace in front of `<html>`

- Reproduction:
  - `printf '<!DOCTYPE html><html><head></head><body></body></html>' | $P -I conformance/tools/pyunit.py xthtml -l`
    lists `html`, `html/head`, `html/body`.
  - `printf '<!DOCTYPE html>\n<html><head></head><body></body></html>' | $P -I conformance/tools/pyunit.py xthtml -l`
    lists `html`, `html/html`, `html/html/head`, `html/html/body`. The same happens for
    `'\n<html>…'` and `'  <html>…'`.
- Expected: the same paths for both documents. Nearly every real document has a line break
  between the doctype and `<html>`, so `html/head/title` only works for the unusual ones.
- Cause: the synthetic root is only merged with the `html` element of the document when that
  element is its only child (`html.py:180-184`); a text node in front of it, even an empty one
  that `handle_starttag` leaves behind after it moved the whitespace into the tag
  (`html.py:97-100`), prevents this.
- Suggested fix: ignore text nodes that are empty or whitespace when looking for the single child.
- Rustfinery: matches the reference.

## 35. Text in front of the first tag on the first line becomes part of that tag with `-o`

- Reproduction: `printf 'hello <b>x</b>' | $P -I conformance/tools/pyunit.py xthtml -o b` prints
  `hello <b>x</b>`; with a line break in front (`'\nhello <b>x</b>'`) it prints `<b>x</b>`.
- Expected: `<b>x</b>`. Only indentation should be moved into the tag.
- Cause: `handle_starttag` (`html.py:97-100`) moves the entire previous text node into the content
  of the new node when `self.getpos() == (1, len(previous.content))`, without the check for
  whitespace that the general case below it has (`html.py:104-106`). The condition is also true by
  coincidence for text that is not at the beginning of the document whenever the offset in the
  first line equals the length of that text.
- Suggested fix: require `previous.content.isspace()` in this branch as well.
- Rustfinery: matches the reference.

## 36. Void elements are given an end tag, and `wbr` is not known as one

- Reproduction:
  - `printf '<p>a<br>b</p>' | $P -I conformance/tools/pyunit.py xthtml p` prints `a<br></br>b`.
    A browser reads `</br>` as a second line break, so the extracted HTML renders differently.
  - `printf 'a<wbr>b<i>c</i>' | $P -I conformance/tools/pyunit.py xthtml -l` lists `html`,
    `html/wbr`, `html/wbr/i`: everything behind `<wbr>` becomes its content.
- Expected: `a<br>b`, and the listing `html`, `html/wbr`, `html/i`.
- Cause: `HTMLNode.recover` (`html.py:34-35`) writes `</tag>` for every element that was not
  written as `<tag/>`; it does not know about `_SELF_CLOSING_TAGS`. The set (`html.py:41-56`)
  contains `'wb'` instead of `'wbr'`.
- Suggested fix: mark a node as `empty` when its tag is in `_SELF_CLOSING_TAGS`; rename `'wb'` to
  `'wbr'`.
- Rustfinery: matches the reference.

## 37. Comments, the doctype, processing instructions and marked sections vanish from the output

- Reproduction: `printf '<p>a<!-- c -->b</p>' | $P -I conformance/tools/pyunit.py xthtml -o p`
  prints `<p>ab</p>`. Conditional comments (`<!--[if IE]>…<![endif]-->`) and `<![CDATA[…]]>`
  disappear with everything inside of them.
- Expected: the extracted HTML contains the comment, as it contains all other text between the
  tags. Other parts of the source are also not preserved (`&amp` becomes `&amp;`, `</p >` becomes
  `</p>`, missing end tags are added), which may be intended; dropping content is not.
- Cause: `HTMLTreeParser` does not override `handle_comment`, `handle_decl`, `handle_pi` and
  `unknown_decl`, so the parser discards these parts.
- Suggested fix: implement these handlers and add a text node with the source of the construct.
- Rustfinery: matches the reference.

## 38. A document with elements nested deeper than 494 levels makes the unit fail

- Reproduction:
  `$P -I -c "import sys; sys.stdout.write('<ul>' + '<li>item' * 500 + '</ul>')" | $P -I conformance/tools/pyunit.py xthtml -l`
  fails with `RecursionError; maximum recursion depth exceeded` and gives no output. The parser has
  no implied end tags, so every `<li>`, `<p>`, `<td>` or `<option>` without an end tag is nested
  into the previous one, and a long list is enough.
- Expected: the listing of the 501 elements.
- Cause: `xthtml._tree` (`html.py:188-212`) is a recursive generator with two Python frames for
  each level; `HTMLNode.recover` (`html.py:27-36`) and `XMLNodeBase.reindex`/`path`
  (`refinery/lib/xml.py:149-181`) are recursive as well. The exact limit depends on the depth of
  the call stack below the unit; it is 494 levels below the listed root when the unit is run by
  `ask.py`.
- Suggested fix: walk the tree with an explicit stack.
- Rustfinery: matches the reference with a fixed limit: an element at level 495 or deeper is an
  error (`MAX_DEPTH` in `xthtml.rs`).

## 39. `<![` that does not begin a known marked section makes the unit fail

- Reproduction: `printf '<p>x</p><![x]><p>y</p>' | $P -I conformance/tools/pyunit.py xthtml -l`
  fails with `AssertionError; unknown status keyword 'x' in marked section`;
  `printf '<![ CDATA[x]]>' | …` fails with `AssertionError; expected name token at '<![ CDATA[x]]>'`.
- Expected: the construct is skipped like a bogus comment (what later versions of CPython do), or
  kept as text; a unit for documents from untrusted sources should not fail for three characters.
- Cause: `html.parser.HTMLParser.parse_html_declaration` of CPython 3.13.2 passes `<![` to
  `_markupbase.ParserBase.parse_marked_section`, which raises for a keyword other than `temp`,
  `cdata`, `ignore`, `include`, `rcdata`, `if`, `else`, `endif`. The unit does not catch this
  (`html.py:169`). The behaviour therefore depends on the patch level of the interpreter.
- Suggested fix: override `parse_marked_section`/`parse_html_declaration` in `HTMLTreeParser`, or
  catch `AssertionError` around `feed` and continue behind the `<![`.
- Rustfinery: matches the reference (the parser returns an error).

## 40. `-a` fails for attributes that are named like a parameter of an internal function

- Reproduction:
  - `printf '<a self=1>x</a>' | $P -I conformance/tools/pyunit.py xthtml -a -l` fails with
    `TypeError; UnpackResult.__init__() got multiple values for argument 'self'`; the same happens
    for the attributes `_br__path` and `_br__data`.
  - `printf '<p>x</p><a cls=1>y</a>' | $P -I conformance/tools/pyunit.py xthtml -a -l` prints
    `html` and `html/p` and then fails with
    `TypeError; Unit.labelled() got multiple values for argument 'cls'`.
- Expected: the attribute becomes a meta variable like every other attribute.
- Cause: the attributes are passed as keyword arguments: `UnpackResult(tagpath, inner, **meta)`
  (`html.py:203-207`, signature at `refinery/units/formats/__init__.py:79`) and
  `self.labelled(path.encode(self.codec), **result.meta)` (`refinery/units/formats/__init__.py:461`,
  signature at `refinery/units/__init__.py:2411`).
- Suggested fix: make the parameters positional-only in both signatures (`def __init__(self,
  _br__path, _br__data, /, **_br__meta)`, `def labelled(cls, ___br___data, /, **meta)`).
- Rustfinery: deviates; the attributes are set as variables (comment in `Walk::tree`,
  `xthtml.rs`). There is no vector for these names.

## 41. Smaller oddities

- `-o` prints the inner HTML for every element with the tag `html`, not only for the synthetic
  root (`root.root` is `self.tag == 'html'`, `html.py:23-25` and `202`):
  `printf '<html><body><html>inner<b>x</b></html></body></html>' | $P -I conformance/tools/pyunit.py xthtml -o html/body/html`
  prints `inner<b>x</b>` although `-o` was given. Rustfinery matches.
- The extension for `macro=`/`func=…exec…` tags (`html.py:65-75`) also switches to raw content for
  a tag that closes itself: `printf '<macro=a/>x<b>y</b>' | $P -I conformance/tools/pyunit.py xthtml -l`
  lists `html` and `html/macro` only; with defect 1, the rest of the document is lost unless a
  `</macro>` follows. Rustfinery matches.
- A reserved attribute name fails the whole unit with `-a`
  (`printf '<b size=3>y</b>' | $P -I conformance/tools/pyunit.py xthtml -a` gives `ValueError; A
  unit attempted to set the meta variable "size" …`). `size`, `index`, `ext`, `magic` and the
  names of hashes are plausible attribute names (`<font size=3>`, `<input size=20>`), so `-a` is
  unusable for such documents; skipping or prefixing these attributes would be more useful.
  Rustfinery matches.

<!-- `csv`, `plist` and `hexload` -->

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`.
## 42. `csv` fails on a cell that consists of digits which `int` does not accept

What happens: a cell is converted with `int` when `str.isdigit` holds for it. That is also true for
superscripts, circled digits and the like (`²`, `①`, `₁`), which `int` refuses, so one such cell
ends the unit with an error and all later rows are lost.

    $ printf 'n\n\xc2\xb2\n' | $PY csv
    failure in csv: exception of type ValueError; invalid literal for int() with base 10: '²'

The same line fails for a cell of more than 4300 digits (`ValueError: Exceeds the limit (4300
digits) for integer string conversion`).

What should happen: the cell stays a string, `{"n":"²"}`.

Where: `refinery/units/formats/csv.py:91`, `if field.isdigit() and not field.startswith('0')`.

Suggested fix: test `field.isascii() and field.isdigit()` (or `isdecimal`) and keep the string when
`int` raises a `ValueError`.

Rust: matches the reference, the unit fails (`src/units/formats/general/csv.rs`, `convert`).

## 43. `csv` reports "generator raised StopIteration" for an empty input

What happens: the header is read with `next(rows)` inside of the generator `process`; for an input
without any line this raises `StopIteration`, which Python turns into a `RuntimeError`.

    $ printf '' | $PY csv
    failure in csv: exception of type RuntimeError; generator raised StopIteration

What should happen: no output and no error, as for an input that only has a header.

Where: `refinery/units/formats/csv.py:100`, `keys = next(rows)`.

Suggested fix: `keys = next(rows, None)` and return if it is `None`.

Rust: matches the reference, the unit fails with an error (`Csv::process`).

## 44. `csv` changes line ends inside of quoted fields

What happens: the input is wrapped in `io.TextIOWrapper(MemoryFile(data), self.codec)` without
`newline=''`. The wrapper then translates every `\r\n` and every `\r` to `\n` before the reader
sees them, also inside of quoted fields, which the documentation of the `csv` module warns about.

    $ printf 'k\n"1\r\n2"\n' | $PY csv
    {"k":"1\n2"}

What should happen: `{"k":"1\r\n2"}`; the content of a quoted field is data.

Where: `refinery/units/formats/csv.py:98`. The reverse operation in the same file (lines 29 and
54) does pass `newline=''`.

Suggested fix: `io.TextIOWrapper(MemoryFile(data), self.codec, newline='')`.

Rust: matches the reference (`Lines::new` translates the line ends).

## 45. `csv` keeps a byte order mark as part of the first column name

What happens: the input is decoded with the codec `utf8`, which does not remove a byte order mark.
CSV files that Excel writes as "CSV UTF-8" start with one.

    $ printf '\xef\xbb\xbfa,b\r\n1,2\r\n' | $PY csv | od -c
    0000000   {   " 357 273 277   a   "   :   1   ,   "   b   "   :   2   }

What should happen: the first key is `a`.

Where: `refinery/units/formats/csv.py:98` (`self.codec` is `utf8`).

Suggested fix: decode with `utf-8-sig`.

Rust: matches the reference.

## 46. `csv` (`isodate`) truncates cells that only start like a date

What happens: `isodate` accepts every string of 16 to 24 characters whose first 19 characters are
an ISO date, and the unit replaces the whole cell by that date. Everything behind the nineteenth
character is dropped without notice: a time zone, fractions of a second, or text that has nothing
to do with the date. `datetime.fromisoformat` of Python 3.11 and later also accepts any separator
and a trailing `:5`, so the set of affected cells is large.

    $ printf 'd\n2024-01-02 10:11:12 UTC\n2024-01-02 10:11:12.75\n2024-01-02 10:11:12 12\n20240102T101112345678\n2024-01-02T10:11:12:5\n' | $PY csv
    {"d":"2024-01-02 10:11:12"}
    {"d":"2024-01-02 10:11:12"}
    {"d":"2024-01-02 10:11:12"}
    {"d":"2024-01-02 10:11:12"}
    {"d":"2024-01-02 10:11:12"}

On the other hand `2024-01-02T10:11:12+02:00` has 25 characters and is not recognized at all,
while `2024-01-02T10+02:00` (19 characters) keeps its offset: `2024-01-02 10:00:00+02:00`.

What should happen: a cell is rewritten only if all of it is a date, and a time zone is kept.

Where: `refinery/lib/dt.py:14-19`, `if len(iso) not in range(16, 25)` and `iso = iso[:19]`.

Suggested fix: parse the whole string with `datetime.fromisoformat` and return `None` if that
fails; drop the length window.

Rust: matches the reference (`isodate` and `fromisoformat` in `csv.rs`, a port of the parser of
CPython 3.13).

## 47. `csv -R` accepts rows that are no objects and then fails or writes empty lines

What happens: `json_to_csv` collects the column names with `for key in row`, which also iterates
over lists (their string items become columns) and strings (their characters become columns), and
then calls `row.get`. A list of lists that are not all strings therefore gives an
`AttributeError`, or, if no column name is found, a document of empty lines:

    $ printf '[[1, 2]]' | $PY csv -R | od -c
    0000000  \r  \n  \r  \n
    $ printf '[["a", 1]]' | $PY csv -R
    failure in csv: exception of type AttributeError; 'list' object has no attribute 'get'
    $ printf '["ab"]' | $PY csv -R
    failure in csv: exception of type AttributeError; 'str' object has no attribute 'get'

What should happen: rows of mixed lists are written cell by cell with `str`, and a row that is
neither a list nor an object is refused with a clear `ValueError`.

Where: `refinery/units/formats/csv.py:32-36` (only lists of strings are rows) and `45-58`.

Suggested fix: in the first loop write `[str(item) for item in row]` for every list; in the second
part raise `ValueError('Input must be a list of lists or a list of objects.')` unless every row is
a dictionary.

Rust: matches the reference (`json_to_csv` in `csv.rs`).

## 48. `plist` cannot convert property lists with UIDs (all keyed archives)

What happens: binary property lists written by `NSKeyedArchiver` consist of `CF$UID` references,
which `plistlib` returns as `plistlib.UID` objects. `JSONEncoderUnit.to_json` has no conversion for
them, so the unit fails for every such file with an empty `TypeError`.

    $ oracle/.venv/Scripts/python.exe -I -c "import plistlib,sys; sys.stdout.buffer.write(plistlib.dumps({'uid': plistlib.UID(5)}, fmt=plistlib.FMT_BINARY))" | $PY plist
    failure in plist: exception of type TypeError

What should happen: a UID is shown, for example as `{"CF$UID": 5}`, which is how the XML form of
such a property list spells it, or as the integer.

Where: `refinery/units/formats/plist.py:23-24`; the `TypeError` is raised in
`refinery/lib/json.py:78` (`standard_conversions`).

Suggested fix: convert the result before `to_json`, or add `plistlib.UID` to the conversions:
`if isinstance(o, plistlib.UID): return {'CF$UID': o.data}`.

Rust: matches the reference, the unit fails (`node_to_json` in `plist.rs`).

## 49. `plist` expands shared objects of a binary property list without bound

What happens: objects of a binary property list are referenced by number, and `plistlib` returns
the same Python object for every reference. Writing JSON repeats the object for each reference, so
a file of about a hundred bytes in which every array holds the next one twice grows by a factor of
two per level: 106 bytes give 6.4 MB of JSON, 114 bytes give 28.8 MB, and 162 bytes would give
more than 100 GB.

    $ oracle/.venv/Scripts/python.exe -I temp/extract-misc/laughs.py
    8 74 12802 0.0
    12 90 303106 0.0
    16 106 6422530 0.01
    18 114 28835842 0.03

(columns: levels, bytes of input, bytes of output, seconds; `laughs.py` builds `levels` arrays
`a2 <k+1> <k+1>` and one `true`.)

What should happen: the unit refuses a document whose expansion exceeds a limit.

Where: `refinery/units/formats/plist.py:23-24`.

Suggested fix: count the values while converting and raise an error above a limit.

Rust: deviates for very large expansions only: `plist.rs` stops with an error after 20 million
values (`MAX_VALUES`); below that the output is the same.

## 50. `hexload` chooses between columns of equal width by the iteration order of a set

What happens: the offsets at which every line has encoded bytes are kept in a `set`, and the column
is chosen with `max` over that set by the median width. If two columns have the same width, the
winner is the one that comes first in the iteration order of the set, which depends on the hash
table and not on the dump. A dump with two columns of equal width behind a label is decoded from
its second column:

    $ printf 'row 00   01   02' | $PY hexload | od -c
    0000000 001

(the offsets are 4, 9 and 14; `{4, 9, 14}` iterates as 9, 4, 14.) Without the label the offsets
are 0, 5 and 10 and the first column wins.

What should happen: a defined choice, for example the leftmost of the widest columns.

Where: `refinery/units/formats/hexload.py:78-92`.

Suggested fix: `max(sorted(lengths), key=lambda offset: lengths[offset][midpoint])`, or
`key=lambda t: (t[1], -t[0])` on the pairs.

Rust: matches the reference; `set_order` in `hexload.rs` reproduces the iteration order of a
CPython set of small integers.

## 51. `hexload` shows the wrong line and the whole output in its preview warning

What happens: the warning about a text preview that does not match the decoded bytes numbers the
lines by their position among the lines that were decoded, but prints `lines[k - 1]` from the list
of all lines. After an ignored line the warning shows a line that has no mismatch. The decoded
result of the whole dump is passed as a second argument to `log_warn` and is appended to the
message.

    $ printf '41 42 43  ABC\n44 45 zz  DE.\n47 48 49  XXX' | $PY hexload
    warning in hexload: ignoring line with mismatching hex data length: 44 45 zz  DE.
    warning in hexload: preview mismatch in line 2: 44 45 zz  DE. ABCGHI
    ABCGHI

The mismatch is in the third line, `47 48 49  XXX`.

Where: `refinery/units/formats/hexload.py:126-128`.

Suggested fix: store the line number and the line in `HexLineCheck` and log these; drop the second
argument.

Rust: prints the same line number and the same (wrong) line, but does not append the decoded data
(`hexload.rs`, end of `process`).

## 52. `hexload` fails on white space that its own pattern accepts

What happens: the patterns of the unit are text patterns, in which `\s` matches every Unicode
space, for example a no-break space or the separators U+001C to U+001F. Such a dump passes all
checks and is then given to `bytes.fromhex`, which only skips ASCII white space.

    $ printf '41\xc2\xa042' | $PY hexload
    failure in hexload: exception of type ValueError; non-hexadecimal number found in fromhex() arg at position 2

What should happen: `AB`; hex dumps copied from web pages and documents contain no-break spaces.

Where: `refinery/units/formats/hexload.py:100-110`.

Suggested fix: `decoded = bytes.fromhex(''.join(encoded.split()))`.

Rust: matches the reference, the unit fails (`fromhex` in `hexload.rs`).
