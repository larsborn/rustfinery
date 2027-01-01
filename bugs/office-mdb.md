# Defects in the reference found while porting `refinery.lib.access` and `xtmdb`

Reproductions use the oracle interpreter from `the repository root`
(`oracle/.venv/Scripts/python.exe -I`). The corpus files are written by
`temp/office/one/mdbcorpus.py` and `temp/office/one/bugrepro.py`.

## 1. A short fixed-length value in MSysObjects makes the whole database unreadable

What happens: `_parse_row` only checks that the offset of a fixed-length column lies inside the
row (`if column.fixed_offset >= len(row_data)`), not that the value fits. A fixed column whose
value would end behind the row makes `_parse_type` call `struct.unpack_from` on too few bytes;
the `struct.error` is not caught in `_do_parse_table`, and since the catalog is parsed in the
constructor, `AccessDatabase(data)` raises and `xtmdb` fails for the whole file (for any other
table, `xtmdb` silently drops the entire table).

    PY=oracle/.venv/Scripts/python.exe
    $PY -I -c "from refinery.lib.access import AccessDatabase as A; A(open('temp/office/one/corpus/mdb/bug_fixed_offset.mdb','rb').read())"
    struct.error: unpack_from requires a buffer of at least 4 bytes for unpacking 4 bytes at offset 0 (actual buffer size is 3)

(The file is a Jet4 database whose catalog column `Flags` has the fixed offset 45; recorded as
conformance vector `x0c9f2727a6e` of `xtmdb`.)

What should happen: the value is `None` (or the row is skipped), and the other tables are read.

Where: `refinery/lib/access.py:986-991` (`_parse_row`), called without a guard from
`_do_parse_table` (`access.py:899`, `910`); the same for variable-length values of numeric types
at `access.py:1075`, and for a GUID shorter than 16 bytes (`ValueError` from `UUID`).

Suggested fix: `if column.fixed_offset + FIXED_SIZE[column.type] > len(row_data): append(None)`,
or catch `struct.error`/`ValueError` per value.

Rust: matches the reference (the error propagates; `src/ole/access.rs`, `parse_row`).

## 2. `_get_overflow_record` does not mask the flags of the previous offset when its low byte is zero

What happens: the end of an overflow record is the offset of the previous record. Its flag bits
are only removed `if end & 0x8000 and (end & 0xFF != 0)`. A deleted previous record whose offset
has a low byte of zero (e.g. `0x8F00`) keeps the flag, the slice `page[start:0x8F00]` runs to the
end of the page and the record swallows the bytes of the following records. A previous offset
with the overflow flag `0x4000` is never masked.

    PY=oracle/.venv/Scripts/python.exe
    $PY -I -c "
    import struct
    from refinery.lib.access import AccessDatabase
    d=bytearray(open('temp/office/one/corpus/mdb/people_jet4.mdb','rb').read()); n=len(d)//4096
    page=bytearray(4096); page[0:2]=b'\x01\x01'; struct.pack_into('<HIIH',page,2,0,0,0,2)
    struct.pack_into('<HH',page,14,0x8F00,0x0E00); page[0xE00:0xF00]=b'R'*256; page[0xF00:]=b'D'*256
    r=AccessDatabase(bytes(d+page))._get_overflow_record((n<<8)|1); print(len(r), bytes(r[-4:]))"
    512 b'DDDD'

What should happen: the record ends at `0x0F00` and has 256 bytes `R`.

Where: `refinery/lib/access.py:1136-1139`.

Suggested fix: `end = offsets[record_offset - 1] & 0x1FFF` (and the same mask for `start`,
which also keeps a `0x4000` flag).

Rust: matches the reference (`src/ole/access.rs`, `get_overflow_record`).
