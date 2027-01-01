# Defects in the reference found while porting `refinery/lib/ole/file.py`

All reproductions use the oracle interpreter from `the repository root` and the CFB writer
`temp/office/tools/cfb.py`:

    PY="oracle/.venv/Scripts/python.exe -X utf8 -I"
    $PY -c "import sys; sys.path.insert(0, 'temp/office/tools'); import cfb; from refinery.lib.ole.file import *; ..."

## 1. VT_LPWSTR strings lose their last character when it is below U+0100

What happens: `_parse_basic_property` strips trailing zero BYTES of the UTF-16 data before it
decodes it. The NUL terminator goes, but so does the high byte of a final Latin-1 character; the
remaining odd byte decodes to U+FFFD.

    ps = cfb.property_set([(cfb.FMTID_SUMMARY, [(2, cfb.VT_LPWSTR, 'endsA'), (4, cfb.VT_LPWSTR, 'ab')])])
    _parse_property_set(memoryview(ps), False, [])   ->  {2: 'ends\ufffd', 4: 'a\ufffd'}

What should happen: `{2: 'endsA', 4: 'ab'}`. This hits almost every real LPWSTR property, e.g.
`content_type`, `language` and `doc_version` of `OleMetadata` and every LPWSTR vector element.

Where: `refinery/lib/ole/file.py:1228-1229` (`raw = _remove_trailing_nullbytes(data[so:end])`
followed by `codecs.decode(raw, 'utf-16-le', errors='replace').rstrip('\x00')`).

Suggested fix: decode `data[so:end]` without stripping bytes; the `.rstrip('\x00')` that follows
already removes the terminator.

Rust: matches the reference (`src/ole/file.rs`, `parse_basic_property`, comment names this file).

## 2. A compound file whose directory chain is empty raises IndexError

What happens: when the directory chain yields no complete 128-byte entry (first directory
sector `ENDOFCHAIN`/`FREESECT`, a sector shift so large that no sector fits, or a directory
sector past the end), `_load_directory` indexes an empty list.

    cf = cfb.CompoundFile(); cf.add_stream('a', b'x' * 600)
    OleFile(cf.build(header={'first_dir_sector': 0xFFFFFFFE}))   ->  IndexError: list index out of range

What should happen: `OleFileError('Root directory entry not found.')`, which callers catch.

Where: `refinery/lib/ole/file.py:571` (`if entries[0] is None:` with `entries == []`).

Suggested fix: `if not entries or entries[0] is None:`.

Rust: matches (`OleError::Index`); 32 of the vectors take this path (mostly header mutations).

## 3. FAT/DIFAT sectors outside of the file raise EOFError, not OleFileError

What happens: `_getsect` raises `EOFError`, which is not a subclass of `OleFileError` (an
`OSError`); every caller that guards `OleFile(...)` with `except OleFileError` crashes instead.

    cf = cfb.CompoundFile(); cf.add_stream('a', b'x' * 600)
    OleFile(cf.build(header={'difat0': 0x10000}))   ->  EOFError: Attempting to read sector at 0x2000200, which is out of bound.

What should happen: an `OleFileError` (or a subclass of it).

Where: `refinery/lib/ole/file.py:469`.

Suggested fix: raise `OleFileError(...)` there, or make the units catch `EOFError` as well.

Rust: matches (`OleError::Eof`, `is_ole_file_error()` is false for it).

## 4. A sector shift below 2 crashes with struct.error

What happens: with `sector_shift` 0 or 1 the sector holds less than one 32-bit integer, so
`entries_per_difat = sector_size // 4 - 1` is -1 and the format string `'<-1I'` is invalid.

    OleFile(cf.build(header={'sector_shift': 1}, difat_in_header=0))   ->  struct.error: bad char in struct format

What should happen: `OleFileError` for an invalid sector size (MS-CFB allows only 9 and 12;
anything below 7 cannot hold a directory entry).

Where: `refinery/lib/ole/file.py:481-489` (and `_parse_header`, which accepts any shift).

Suggested fix: reject `sector_shift` outside 7..16 and `mini_sector_shift > sector_shift` in
`_parse_header` with `_raise_defect(DEFECT_FATAL, ...)`.

Rust: matches (`OleError::Struct("bad char in struct format")`).

## 5. write_stream leaves a half-written file when a chain leaves the buffer

What happens: `_write_regular_stream` and `_flush_ministream` assign sector by sector to a
`memoryview`; a sector that reaches past the end of the buffer (truncated file, or a FAT entry
pointing past the end) raises `ValueError: memoryview assignment: lvalue and rvalue have
different structures` after the earlier sectors were already overwritten. The mini stream copy
(`bytearray`) is silently extended instead.

What should happen: validate the whole chain before writing anything, and raise `OleFileError`.

Where: `refinery/lib/ole/file.py:778-788`, `823-834`.

Rust: matches (`OleError::Value`, earlier sectors written).

## 6. `_clean_property` never cleans blobs

What happens: `VT_BLOB`/`VT_CF` values are `memoryview` objects, but `_clean_property` only
handles `bytes`/`bytearray`; its byte branch is dead and `OleMetadata.dump()` returns raw
memoryviews (e.g. `thumbnail`, `hlinks`, `dig_sig`) instead of the stripped Latin-1 string the
branch intends.

Where: `refinery/lib/ole/file.py:328-330` with `1251-1257`.

Suggested fix: test for `(bytes, bytearray, memoryview)` (or return `bytes` from the parser).

Rust: matches (blobs pass through `clean_property` unchanged).

## 7. Mini sector size from a huge shift: chain length by float division

What happens: `_read_chain` computes `math.ceil(declared_size / sector_size)` as a float
division. With a `mini_sector_shift` above about 1085 the quotient underflows to 0.0 and a small
stream reads as empty, while shifts between 62 and ~1085 read one "sector" (the whole mini
stream from offset 0). Both are garbage from an invalid header that should have been rejected
(see 4).

Where: `refinery/lib/ole/file.py:243`.

Rust: matches (`chain_length` in `src/ole/file.rs` reproduces the underflow).

## 8. A string property of only zero bytes becomes "\x00" instead of ""

What happens: `_remove_trailing_nullbytes` loops `for end in range(len(m), 0, -1)` and breaks on
a non-zero byte; when every byte is zero the loop ends with `end == 1`, so one zero byte stays
and VT_LPSTR/VT_BSTR values like `b'\x00'` (an empty string with its terminator, the usual
encoding of an empty title) decode to `'\x00'`.

    ps = cfb.property_set([(cfb.FMTID_SUMMARY, [(2, cfb.VT_LPSTR, b'\x00')])])
    _parse_property_set(memoryview(ps), False, [])   ->  {2: '\x00'}

What should happen: `{2: ''}`. (`OleMetadata.dump` hides it because `_clean_property` strips
NULs, but `getproperties` and list elements such as `titles_of_parts` carry the NUL.)

Where: `refinery/lib/ole/file.py:1142-1147`.

Suggested fix: `return bytes(m).rstrip(b'\0')`.

Rust: matches (`remove_trailing_nullbytes` in `src/ole/file.rs`).
