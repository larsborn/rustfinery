# Defects in the reference found while porting `idb` (and python-idb 0.8.0)

All reproductions run in `the repository root` and build their input with the corpus writer
`conformance/tools/idb_writer.py` (a database writer that follows python-idb's reader):

    PY="oracle/.venv/Scripts/python.exe -I"
    W="import sys; sys.path.insert(0,'conformance/tools'); import idb_writer as W"

Note for every reproduction: the Python unit prints nothing at all on failure, see 1.

## 1. The unit silences its own logger, including its failure reports

What happens: `idb` never logs anything, neither `log_info('failed to parse: ...')` with `-v` nor
the framework's `failure in idb: ...` message when it crashes. Instead, with `-v`, the debug
comments of python-idb (`comment in idb.netnode: resolved string netnode Root Node to ff000002`)
are printed under the unit's name.

    $ $PY -c "$W; sys.stdout.buffer.write(W.database(drop=('til',)))" | $PY conformance/tools/pyunit.py idb
    (no output, no error message; the unit raised AttributeError)

What should happen: `failure in idb: exception of type AttributeError; ...`.

Where: `refinery/units/formats/idbmeta.py:61-62` disables the loggers `idb`, `idb.analysis` and
`idb.fileformat`. The logger of a unit is `logging.getLogger(cls.name)`
(`refinery/units/__init__.py:1224`, `refinery/lib/environment.py:97`), and the unit is called
`idb`: it is the same logger object as python-idb's package logger. Records of `idb.netnode`
propagate to it and are printed by its handler, because `disabled` is checked only by the logger
that creates a record.

Suggested fix: set the level of the python-idb loggers (`logging.getLogger('idb.netnode')`, ...)
instead of disabling `idb`, or disable the children only.

Rust: deviates on standard error only. The port logs `failed to parse: <tag>` with `-v` and the
framework reports failures; python-idb's own comments are not reproduced.

## 2. `as_int` / `as_uint` return a `RuntimeError` instead of raising it

What happens: a root value of an unexpected size (not 1, 2, 4 or 8 bytes) becomes the exception
object `RuntimeError('unexpected buf size')`, which is truthy and lands in the result. JSON output
then fails, tabular output shows the message as the value.

    $ $PY -c "$W; r=W.root_values(4); r[('A',-6)]=b'\1\2\3'; sys.stdout.buffer.write(W.database(items=W.netnodes(4, root=r, structs=[b'\1'])))" > x.idb
    $ $PY conformance/tools/pyunit.py idb < x.idb       ->  TypeError (silent, see 1)
    $ $PY conformance/tools/pyunit.py idb -t < x.idb    ->  imagebase  : unexpected buf size

The same object is used as a node id when the value of a name key (`N$ structs`, `NRoot Node`,
`N$ user1`) has an odd size; `make_key` then raises `ValueError`, or `TypeError` in `ida_struct`
(`as_uint(entry.value) - 1`).

What should happen: the field is skipped (or the unit reports a damaged value).

Where: python-idb `idb/netnode.py:140` and `:153` (`return RuntimeError(...)`).

Rust: matches (`src/idb/netnode.rs`, `as_int`/`as_uint`; the unit fails with `TypeError` in JSON
mode and writes `unexpected buf size` with `-t`).

## 3. The unit requires a TIL section and a `$ structs` netnode

What happens: databases without a TIL section, or without the netnode `$ structs`, or whose
`$ structs` alt values have an odd size, fail although the unit reads neither.

    $ $PY -c "$W; sys.stdout.buffer.write(W.database(drop=('til',)))" | $PY conformance/tools/pyunit.py idb
        -> AttributeError: 'NoneType' object has no attribute 'types'
    $ $PY -c "$W; sys.stdout.buffer.write(W.database(items=W.netnodes(4, root=W.root_values(4), structs_name=False)))" | $PY conformance/tools/pyunit.py idb
        -> KeyError

Where: `refinery/units/formats/idbmeta.py:72` builds the whole `IDAPython(idb)` facade only to
use `api.ida_netnode.netnode(tag)`; the constructors of `ida_struct` (python-idb
`idb/idapython.py:2687-2690`) and `ida_typeinf` (`:2784`) read the database.

Suggested fix: use `idb.netnode.Netnode(db, tag)` directly.

Rust: matches (`Idb::idapython` in `src/idb/mod.rs`).

## 4. A damaged root value crashes the unit instead of being skipped

What happens: the loop over the root fields catches only `AttributeError` and `KeyError`. A
creation time of fewer than 4 bytes (`struct.error` in `as_unix_timestamp`) or a version string
or input path that is not UTF-8 (`UnicodeDecodeError` in `as_string`) aborts the unit, so the
user data that was already parsed is lost.

    $ $PY -c "$W; r=W.root_values(4); r[('A',-2)]=b'\1\2'; sys.stdout.buffer.write(W.database(items=W.netnodes(4, root=r, structs=[b'\1'])))" | $PY conformance/tools/pyunit.py idb
        -> struct.error (no output)

Where: `refinery/units/formats/idbmeta.py:106-109`.

Suggested fix: `except Exception: continue`, like the loop over the user tags.

Rust: matches.

## 5. Two different values are written to the key `version`

What happens: the version of the user record (an integer such as 700) and the version string of
the database (`version_string`, renamed to `version`) share one key; the second overwrites the
first, and its position in the dictionary stays where the first was inserted.

    $ $PY -c "$W; sys.stdout.buffer.write(W.database())" | $PY conformance/tools/pyunit.py idb -m
        {"name":"analyst","version":"6.95",...}     (the user record said 700)

Where: `refinery/units/formats/idbmeta.py:90` and `:103`.

Suggested fix: rename one of them, for example `user_version`.

Rust: matches.

## 6. Compressed TIL buckets always fail

What happens: every TIL bucket with the flag `TIL_ZIP` fails with `Exception('v_bytes field set to
wrong length!')`, unless the decompressed size happens to equal the compressed size. The whole
database fails to open.

    $ $PY -c "$W; d=W.til_def(b'x',1,b'\x0a\x07'); sys.stdout.buffer.write(W.database(til_section=W.til(W.til_bucket([d],zip=True,pad_to_csize=False),W.til_bucket([],zip=True),W.til_bucket([],zip=True),flags=1)))" | $PY conformance/tools/pyunit.py idb
        -> Exception (no output)

Where: python-idb `idb/typeinf.py:1336-1338`: `self.vsSetField("buf", buf)` assigns the
decompressed data to a `v_bytes` field whose length is `csize`.

Suggested fix: keep the decompressed data in a plain attribute.

Rust: matches (`bucket` in `src/idb/sections.rs`).

## 7. Type deserialisation errors that are not `OverflowError` abort the database

What happens: `TILTypeInfo.deserialize` turns only `OverflowError` into an `ErrorTInfo`. Several
other failures of the deserialisers are programming errors, and each one makes the whole
database unreadable:

- a function type with 1 to 14 spoiled registers calls the missing method `ts.read_db()`
  (`idb/typeinf.py:963`, `AttributeError`);
- an argument location of type `ALOC_REG1` computes `ts.dt() | (ts.dt << 0x100)`
  (`idb/typeinf.py:1024`, `TypeError`; `ts.dt` is not called);
- a type string that ends where `peek_u8` reads raises `struct.error` instead of `OverflowError`
  (`idb/typeinf.py:42-43`), so the type `b'\x0a'` (pointer to nothing) aborts while `b'\x1b'`
  (array without size) is caught;
- nesting deeper than about 328 pointer levels exhausts the recursion limit, because every seek
  is propagated recursively through all parent type strings (`idb/typeinf.py:21-24`).

      $ $PY -c "$W; d=W.til_def(b'x',1,b'\x0c\xa1\x30\x07\x01'); sys.stdout.buffer.write(W.database(til_section=W.til(W.til_bucket([d]),W.til_bucket([]),W.til_bucket([]))))" | $PY conformance/tools/pyunit.py idb
          -> AttributeError (no output)
      $ $PY -c "$W; d=W.til_def(b'x',1,b'\x0c\xf0\x07\xff\x04\x02\x01'); sys.stdout.buffer.write(W.database(til_section=W.til(W.til_bucket([d]),W.til_bucket([]),W.til_bucket([]))))" | $PY conformance/tools/pyunit.py idb
          -> TypeError (no output)

Suggested fix: implement `read_db` as `u8`, call `ts.dt()`, raise `OverflowError` in `peek_u8`,
and catch `Exception` in `deserialize` (the unit never needs the types).

Rust: matches, including an approximation of the recursion limit (`FRAME_BASE` in
`src/idb/typeinf.rs`, calibrated with pure pointer chains: 328 levels pass, 329 fail).

## 8. Hangs on damaged B-trees and typedef cycles

What happens: python-idb loops forever

- in `Netnode.get_tag_entries` when `Cursor.next` cycles through a damaged tree (the loop in
  `idb/netnode.py:253-259` never sees a key without the prefix). The constructor of `ida_struct`
  iterates `$ structs`, so the unit hangs on such files;
- in `TInfo.get_final_tinfo` (`idb/typeinf.py:245-251`) when typedefs refer to each other and a
  function type with a special calling convention has such a typedef as its return type;
- by code reading also in `Cursor.next` (`idb/fileformat.py:691-693`) when a branch page is its
  own left-most child.

      $ $PY -c "import sys; sys.path.insert(0,'conformance/tools'); import idb_vectors as V; sys.stdout.buffer.write(dict((n,d) for n,d,_ in V.corpus())['r-id0-15-flip0'])" | $PY conformance/tools/pyunit.py idb
          -> does not terminate
      $ $PY -c "$W; p=lambda b: bytes([len(b)+1])+b; t=[W.til_def(b'A',1,b'\x3d'+p(b'B')), W.til_def(b'B',2,b'\x3d'+p(b'A')), W.til_def(b'F',3,b'\x0c\xf0\x3d'+p(b'A')+b'\x05\x01')]; sys.stdout.buffer.write(W.database(til_section=W.til(W.til_bucket([]),W.til_bucket(t),W.til_bucket([]))))" | $PY conformance/tools/pyunit.py idb
          -> does not terminate

What should happen: an error.

Suggested fix: remember visited `(page, entry)` positions in the iteration and visited types in
`get_final_tinfo`.

Rust: deviates, fails with an error (`Kind::Hang`): after 2^20 entries of one tag
(`YIELD_LIMIT` in `src/idb/btree.rs`), after 2^20 descents along left-most pointers
(`LOOP_LIMIT`), and when a typedef chain is longer than the number of types. The candidates that
hang are not recorded as vectors (`idb_vectors.py` lists them on stderr).
