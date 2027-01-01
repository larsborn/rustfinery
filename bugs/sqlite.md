# Defects in the reference found while porting the SQL engine of `sqlite`

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`. `misc.db` is the database
`misc` of `conformance/core/sqlite_misc.jsonl` (written by `conformance/tools/sqlite_vectors.py`).
The unit is `refinery/units/formats/sqlite.py`; the Python module `sqlite3` uses SQLite 3.45.3.

## 1. Empty input crashes with MemoryError

What happens: every query on an empty chunk fails with an exception that is not the unit's
`ValueError`, before the query is even looked at.

    $ printf '' | $PY sqlite "SELECT 1"
    failure in sqlite: exception of type MemoryError

What should happen: an empty input is an empty database (`SELECT 1` gives `{"1":1}`), or the unit
rejects it with its usual `ValueError("Failed to process SQLite database: ...")`.

Where: `refinery/units/formats/sqlite.py:34`, `database.deserialize(data)`. For zero bytes
`sqlite3_deserialize` gets a NULL buffer from `sqlite3_malloc64(0)` and CPython raises
`MemoryError`.

Suggested fix: `if not data: raise ValueError('Failed to process SQLite database: empty input')`
(or skip the deserialization).

Rust: deviates; raises `ValueError("Failed to process SQLite database: the input is empty")`
(`src/units/formats/general/sqlite/mod.rs`, `execute`). The vectors only record that it fails.

## 2. Blob columns are keyed by their index instead of their name

What happens: a column whose value is a blob appears under the key `"0"`, `"1"`, ... (its position),
every other column under its name. The same column switches its key from row to row when its type
changes, and a blob can overwrite a column that happens to be named like an index.

    $ $PY sqlite "SELECT data FROM blobs WHERE id = 1" < misc.db
    {"0":"hello"}

What should happen: `{"data":"hello"}`.

Where: `refinery/units/formats/sqlite.py:46`, `cleaned_row[i] = row[i].decode(self.codec)`.

Suggested fix: `cleaned_row[fields[i]] = row[i].decode(self.codec)`.

Rust: matches the reference (`Sink::emit`).

## 3. Any blob that is not valid text aborts the unit

What happens: blobs are decoded with the codec in strict mode, so the first binary blob (a hash, a
thumbnail, a serialized object: the usual content of blob columns) raises and ends the output.

    $ $PY sqlite "SELECT data FROM blobs WHERE id = 3" < misc.db
    failure in sqlite: exception of type UnicodeDecodeError; utf-8

What should happen: binary data survives, for example as a hex string or with `errors='replace'`
or `surrogateescape`, the way refinery's own JSON encoder handles bytes.

Where: `refinery/units/formats/sqlite.py:46`.

Suggested fix: fall back to `row[i].hex()` (or `refinery.lib.json` byte handling) when decoding
fails.

Rust: matches the reference, including the text of the `UnicodeDecodeError` message.

## 4. Result columns with the same name overwrite each other

What happens: the row is built as a dict keyed by the column name, so of two result columns with
the same name only the last value survives; a join of two tables with an `id` column loses one of
them without notice.

    $ $PY sqlite "SELECT 1 AS a, 2 AS a" < misc.db
    {"a":2}

What should happen: both values are kept (for example as `a` and `a:1`, the way SQLite names
duplicate columns of a subquery), or the row is emitted as a list.

Where: `refinery/units/formats/sqlite.py:42-48`.

Suggested fix: make the keys unique before building the dict.

Rust: matches the reference.

## 5. `PRAGMA page_size` always reports 4096

What happens: the page size of the database is never reported, because the pragma runs before the
deserialized database was read for the first time.

    $ $PY sqlite "PRAGMA page_size" < misc.db
    {"page_size":4096}

`misc.db` has pages of 1024 bytes (`PRAGMA page_count` and the file header agree).

What should happen: `{"page_size":1024}`.

Where: `refinery/units/formats/sqlite.py:34-36`; after `deserialize` the pager still has the
default page size until a read transaction starts.

Suggested fix: run a read (for example `SELECT 1 FROM sqlite_master LIMIT 1`) after deserializing.

Rust: matches the reference (always 4096).

## 6. The query can write files anywhere (VACUUM INTO, ATTACH)

What happens: the unit executes arbitrary SQL on a database that SQLite may connect to files on
disk. `VACUUM INTO` writes a copy of the input to any path, `ATTACH` creates an empty database
file at any path.

    $ $PY sqlite "VACUUM INTO 'temp/sqlite/vac/out.db'" < misc.db
    (no output; the file temp/sqlite/vac/out.db now exists, 11264 bytes)

What should happen: a unit that extracts data from its input does not touch the file system.

Where: `refinery/units/formats/sqlite.py:33-36`.

Suggested fix: open the connection with `sqlite3.connect('file::memory:?mode=memory', uri=True)`
and install an authorizer (`database.set_authorizer`) that denies `SQLITE_ATTACH` and the
`VACUUM INTO` / pragma writes, or set `SQLITE_DBCONFIG_DEFENSIVE` and
`SQLITE_LIMIT_ATTACHED = 0` (`database.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)`).

Rust: deviates on purpose; these statements raise NotImplementedError.
