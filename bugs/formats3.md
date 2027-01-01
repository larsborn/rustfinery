# Defects in the reference found while porting a3x, a3xs, png, jpeg, xj0, xjl, dsjava

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`. Input files under
`temp/fmt3/repro/` are written by `oracle/.venv/Scripts/python.exe -I temp/fmt3/repro_a3x.py`.

## 1. `a3x` emits the records of truncated scripts in an order that depends on the hash seed

What happens: records that only occur in truncated scripts are collected in a `set` and emitted in
its iteration order. `A3xRecord.__hash__` hashes `(path, type)`, both strings, so the order
changes with `PYTHONHASHSEED` from one run to the next.

    $ oracle/.venv/Scripts/python.exe -I temp/fmt3/repro_a3x_order.py > temp/fmt3/a3x_order.bin
    $ PYTHONHASHSEED=1 $PY a3x -l < temp/fmt3/a3x_order.bin   ->  BRAVO CHARLIE ALPHA DELTA
    $ PYTHONHASHSEED=2 $PY a3x -l < temp/fmt3/a3x_order.bin   ->  BRAVO DELTA ALPHA CHARLIE
    $ PYTHONHASHSEED=3 $PY a3x -l < temp/fmt3/a3x_order.bin   ->  CHARLIE DELTA ALPHA BRAVO

What should happen: the records come out in the order of the input.

Where: `refinery/units/formats/a3x.py:873-874` (`truncated: set[A3xRecord]`), `:922` and
`:941-944` (`remaining = truncated - intact`). Because the path is derived from the type, the
sets identify a record by its type alone.

Suggested fix: keep `truncated` as a list (or a `dict` used as an ordered set keyed by
`record.type`) and filter it against the types of the intact records.

Rust: deviates on purpose; keeps the order of the input, de-duplicated by type with the first
record winning, as the set does (`src/units/formats/general/a3x/mod.rs`, `A3x::unpack`). The
corpus avoids inputs with more than one such record.

## 2. `a3x` / `a3xs`: an empty token in front of `(` or `[` crashes the decompiler

What happens: the spacing rule reads the last character of the previous token,
`tokens[k - 1][~0]`, which raises `IndexError` when that token is empty: keyword index 0 of
`A3X_KEYWORDS` is the empty string, and a string operand can be empty.

    $ $PY a3x -v < temp/fmt3/repro/a3x_paren.bin
    warning in a3x: extraction failure for script.au3: string index out of range
    $ $PY a3xs < temp/fmt3/repro/a3x_paren.bin
    $ok    failure in a3xs: exception of type IndexError; string index out of range

What should happen: the empty token is printed as nothing and the line is decompiled.

Where: `refinery/units/formats/a3x.py:657`.

Suggested fix: `tokens[k - 1][~0:].isalnum()`.

Rust: matches the reference (fails the record / the unit at the same line).

## 3. `a3x`: a script without lines gives no file at all

What happens: `A3xRecord.extract` calls `next(it)` on the line generator; for bytecode that
declares zero lines (or a Unicode script that is empty) this raises `StopIteration`, and the
record is skipped with a warning instead of being extracted as an empty file.

    $ $PY a3x -v < temp/fmt3/repro/a3x_empty.bin
    warning in a3x: extraction failure for script.au3: StopIteration

What should happen: an empty `script.au3` is extracted.

Where: `refinery/units/formats/a3x.py:762-769`.

Suggested fix: `return b'\n'.join(self.extract_linewise())` (or use `next(it, b'')`).

Rust: matches the reference (the item fails and is skipped).

## 4. `a3x_decompress` (Cython) reads the size field without bounds checks

What happens: `a3x.pyx` is compiled with `boundscheck=False` and reads `view[4]..view[7]` before
it knows that the buffer has eight bytes. A compressed record whose plain data is shorter than
eight bytes makes it read beyond the buffer; the size it then uses is whatever lies there. In the
runs I made the result was an `EOFError` every time, but the behaviour is undefined.

    $ $PY a3x -v < temp/fmt3/repro/a3x_short.bin
    warning in a3x: extraction failure for FILE: EOFError

What should happen: a `ValueError`/`EOFError` for a header of less than eight bytes.

Where: `refinery/lib/fast/a3x.pyx:38-43` (the pure Python fallback `a3x.py:6` reads a short size
and is safe).

Suggested fix: `if len(view) < 8: raise EOFError` before reading the size.

Rust: fails with an error for such data (`src/units/formats/general/a3x/crypto.rs`,
`decompress`). The corpus does not contain such inputs because the reference is not
deterministic for them.

## 5. `png`: a `zTXt` chunk that ends right after the keyword crashes the unit

What happens: `text_data[sep + 1]` is read without checking the length, so a `zTXt` chunk whose
data is `keyword\0` raises `IndexError` and no chunk of the image is extracted.

    $ oracle/.venv/Scripts/python.exe -I -c "import zlib,struct,sys; c=lambda t,d: struct.pack('>I',len(d))+t+d+struct.pack('>I',zlib.crc32(t+d)); sys.stdout.buffer.write(b'\x89PNG\r\n\x1a\n'+c(b'IHDR',struct.pack('>IIBBBBB',1,1,8,2,0,0,0))+c(b'zTXt',b'key\0')+c(b'IEND',b''))" | $PY png -l
    failure in png: exception of type IndexError; index out of range

What should happen: the chunk is extracted like a `zTXt` chunk without compression byte (or
skipped), and the other chunks are listed.

Where: `refinery/units/formats/png.py:31`.

Suggested fix: `if sep >= 0 and sep + 1 < len(text_data):`.

Rust: matches the reference (`src/units/formats/general/png.rs`).

## 6. `dsjava`: integer and boolean arrays with small values become strings

What happens: `_is_byte_array` accepts every non-empty list of Python integers in the range of a
byte, and `bool` is an integer. So `int[] {1, 2, 3}`, `long[] {-1, 255}` and
`boolean[] {true, false}` are written as Latin-1 strings, while `int[] {1, -1, 70000}` stays a
list. The output type of a field depends on its values.

    $ (Gen.java, field `ints = {1, 2, 3}` of temp/fmt3/java/out/holder.ser)
    $PY dsjava < temp/fmt3/java/out/holder.ser   ->  "ints": "\u0001\u0002\u0003", "flags": "\u0001\u0000"
    $PY dsjava < temp/fmt3/java/out/ints.ser     ->  [1, -1, 70000]

What should happen: only `byte[]` (`JavaArray` with class `[B`) is converted to a string.

Where: `refinery/units/formats/java/deserialize.py:7-16` and `:32-33`; the check of the class
name in `_tojson` (`:47`) is dead code for arrays because `jsonable` treats a `JavaArray` as a
list and never calls `_tojson` for it.

Suggested fix: decide by `obj.classdesc.name == '[B'` (or the field type) in `_preprocess`.

Rust: matches the reference.

## 7. `dsjava`: maps with keys that are not strings, sets of collections and `java.time` values crash

What happens:
- `_convert_key` raises `TypeError` for every key that is not a `JavaString`, so a
  `HashMap<Integer, String>` cannot be converted:
  `$PY dsjava < temp/fmt3/java/out/intmap.ser` -> `TypeError`.
- javaobj puts the members of a `HashSet` into a Python `set`; a member that is a list or a map
  raises `TypeError: unhashable type: 'JavaList'` while the stream is parsed:
  `$PY dsjava < temp/fmt3/java/out/hashset_of_lists.ser`.
- `java.time` values are serialized through the externalizable `java.time.Ser`; `_tojson` looks
  up `obj.field_data[cd]`, which an externalizable class does not have:
  `$PY dsjava < temp/fmt3/java/out/time.ser` -> `KeyError`.
- The contents of a `HashSet` never reach the output: the object is written as
  `{"class": "java.util.HashSet", "fields": {}}`.

What should happen: keys are converted with `str()`, sets are written as lists, and objects
without field data are written with their annotations or an empty field list.

Where: `refinery/units/formats/java/deserialize.py:19-28`, `:40-41`; `javaobj/v2/transformers.py`
(`JavaSet.load_from_instance`).

Rust: matches the reference in all four points.

## 8. `dsjava` (javaobj-py3): modified UTF-8 rejects valid three-byte sequences that begin with 0xED

What happens: the decoder of javaobj reads every sequence that starts with `0xED` as an encoded
surrogate pair of six bytes, so the valid encodings of U+D000..U+D7FF (`ED 80 80` .. `ED 9F BF`)
fail.

    $ printf '\xac\xed\x00\x05\x74\x00\x03\xed\x9f\xbf' | $PY dsjava
    failure in dsjava: exception of type UnicodeDecodeError; mutf8

What should happen: `"\ud7ff"` is decoded (Java writes U+D7FF exactly like this).

Where: `javaobj/modifiedutf8.py` (`decoder`, branch `if d == 0xED`), third-party package used by
`refinery/units/formats/java/deserialize.py`.

Suggested fix (upstream): treat `0xED` as a surrogate lead only when the second byte is in
`0xA0..0xBF`.

Rust: matches the reference (`src/units/formats/exe/dsjava.rs`, `decode_modified_utf8`).
