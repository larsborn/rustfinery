# Defects in the reference found while porting xtiso, xtvhd, xtdmg, xtwim, xtchm, xtdmp, xtsql, xtrpa and xtsim

All reproductions use the oracle interpreter from `the repository root`; the corpus files are written by
`conformance/tools/arc2_vectors.py` (or the per-unit `temp/arc2/<unit>/gen.py`), e.g.
`oracle/.venv/Scripts/emit.exe temp/arc2/xtsim/corpus/inline.exe | oracle/.venv/Scripts/xtsim.exe -l`.

## 1. xtsim: every installer with runtime files outside a cabinet fails

What happens: when the trailer says that the runtime files are stored inline (`runtime_is_cab` is
false and `nr_of_runtime > 0`), the unit fails after `setup.json`:

    $ emit temp/arc2/xtsim/corpus/inline.exe | xtsim -l
    failure in xtsim: exception of type AttributeError; 'memoryview' object has no attribute 'decode'

Where: `refinery/units/formats/archive/xtsim.py:225`, `name = decode(runtime.read_c_string(), codec)`.
`runtime` is a `StructReader` over a memoryview, so `read_c_string` returns a memoryview, and
`decode` calls `_cell.decode(codec)`. The next line, `int(runtime.read_c_string())`, has the same
problem (`int(memoryview)` raises `TypeError`).

Suggested fix: `decode(bytes(runtime.read_c_string()), codec)` and `int(bytes(runtime.read_c_string()))`.

Rust: matches the reference (fails the same way), `src/units/formats/archive/xtsim.rs`,
`REFERENCE_MEMORYVIEW_BUG`; setting that constant to `false` gives the fixed behaviour.

## 2. xtsim: offsets found through the stub are rebased to the stub, not to the strings

What happens: when the trailer is not at the end of the file, `_get_offsets` searches for the PE
stub and the trailer behind it and then calls `offsets.rebase(pos_zero)`. `rebase` takes the new
position of the string table, but `pos_zero` is the position of the `MZ` stub; the string table
then starts at the stub, the header strings are garbage and the unit fails or reads nonsense
(`temp/arc2/xtsim/corpus/stub-scan.exe`, `stub-prefix.exe`).

Where: `refinery/units/formats/archive/xtsim.py:306`.

Suggested fix: `offsets.rebase(pos_data)` (the position of the `Smart Install Maker` name), and
take `archive_end` relative to the file: `end = pos_zero + match.start()`.

Rust: matches the reference (`src/units/formats/archive/sim/mod.rs`, `offsets`).

## 3. xtdmg: a looping chain of B-tree leaves runs forever and exhausts the memory

What happens: `HFSVolume._parse_catalog`, `_parse_extents_overflow` and `_parse_attributes` follow
the forward links of leaf nodes with `while current != 0` and never remember a node. A leaf whose
forward link points to itself (`temp/arc2/xtdmg/corpus/hfs-leaf-loop.img`) parses the same records
forever; the catalog variant appends them to `_items` until the memory is exhausted. The same
holds for `_read_fork` (line 233): an extents-overflow record whose extents all have a block count
of zero never advances `block_cursor`, and `while remaining > 0` repeats the same lookup forever.

Where: `refinery/lib/dmg/hfs.py:276`, `:327`, `:499` and `:233`.

Suggested fix: keep a set of visited node numbers and stop at a repeated one; in `_read_fork`,
stop when an overflow record adds no blocks.

Rust: deviates, stops at a repeated node and at a record that adds no blocks
(`src/units/formats/archive/dmg/hfs.rs`). Not recorded as a vector.

## 4. xtdmg: file dates before 1970 are lost on Windows only

What happens: `_mac_to_datetime` calls `datetime.fromtimestamp(ts - 2082844800, timezone.utc)`.
On Windows, this raises `OSError` for negative values, which the function turns into `None`; on
Linux it returns the date. A file with the HFS+ modification time 1 (1904-01-01) has no date on
the oracle machine (`hfs-bare.img`, `old.txt`).

Where: `refinery/lib/dmg/hfs.py:49`.

Suggested fix: compute `datetime(1904, 1, 1) + timedelta(seconds=ts)`, which works everywhere.

Rust: matches the oracle machine (no date before 1970), `src/units/formats/archive/dmg/hfs.rs`.

## 5. xtdmp: an unknown stream type below 0x10000 fails the whole dump

What happens: `MINIDUMP_DIRECTORY.parse` returns `None` only for unknown types above
`LastReservedStream` (0xFFFF); for an unknown type below it (23, or 38 to 0xFFFE), the call
`MINIDUMP_STREAM_TYPE(raw_stream_type_value)` raises `ValueError` and nothing is extracted
(`temp/arc2/xtdmp/corpus/unknown-stream.dmp`, type 23).

Where: `minidump/directory.py:33` (package `minidump` 0.0.24, used by
`refinery/units/formats/archive/xtdmp.py`).

Suggested fix (in refinery, around the parse): catch the error, or skip directory entries of
unknown type like user streams.

Rust: matches the reference (`src/units/formats/archive/dmp/mod.rs`).

## 6. xtdmp: huge counts in the header or the module list never finish

What happens: `MinidumpFile.__parse_header` loops `range(NumberOfStreams)` and appends one
directory entry per step, also behind the end of the file, where every entry reads as an unused
stream; with `NumberOfStreams = 0xFFFFFFFF` this runs for hours and fills the memory. The same
holds for `NumberOfModules` and `NumberOfMemoryRanges` of the module and memory lists, whose
entries behind the end of their stream read as zeros.

Where: `minidump/minidumpfile.py:92`, `minidump/streams/ModuleListStream.py:215`,
`minidump/streams/MemoryListStream.py` (`MINIDUMP_MEMORY_LIST.parse`).

Suggested fix: stop at the end of the stream (`Memory64ListStream` already does).

Rust: deviates: directory entries behind the end of the file are not visited (they are ignored by
the reference anyway, so the output is the same), and a module or memory list that claims more
than 65536 entries beyond its stream fails with an error. Not recorded as a vector.

## 7. xtdmp: the time stamp is read from the field `Reserved`

The package reads the header with a `Version` of two 16-bit halves, so the field that it calls
`Reserved` holds the time stamp of the dump and the field `TimeDateStamp` holds the low half of
the flags. refinery knows this (comment in `xtdmp.py`) and uses `Reserved` as the date. This is a
defect of `minidump` 0.0.24 (upstream PR 48) that refinery works around; once fixed upstream,
`xtdmp.py` has to read `TimeDateStamp`.

Rust: reads the same 32 bits (offset 20) as the date.

## 8. xtiso: a Rock Ridge continuation loop runs forever and exhausts the memory

What happens: `_get_rr_name` (the loop around `refinery/lib/iso/iso9660.py:202`) remembers
continuation areas in `visited_ce`, but the offset into the system use area that it continues
with is computed with `buffer_offset(su, nm, su_off)`, which can move it back to an `NM` entry it
has already read. The loop then never ends and keeps appending to the name
(`temp/arc2/xtiso/corpus/rr-at-zero.iso`, `rr-hang.iso`).

Also, `buffer_offset` of two views returns the distance from the start of the search, not the
position in the area, so the next offset is wrong whenever the area does not start at offset 0 of
the image (the port reproduces the reference for both cases).

Suggested fix: advance with `su_off_next = pos + length` of the entry that was just read, and
stop when an `(area, offset)` pair repeats.

Rust: deviates for the loop only (stops at a repeated state), `src/units/formats/archive/iso/iso9660.rs`.
The two images are kept out of the recorded vectors.

## 9. xtiso: `-s` forgets the El Torito boot images

What happens: selecting another file system with `-s` rebuilds the list of entries without the
boot images that `ISOArchive` adds when it opens the image, so `xtiso -s iso` lists fewer files
than `xtiso` for an image with a boot catalog (`eltorito.iso`).

Where: `refinery/lib/iso/__init__.py`, `ISOArchive.select_filesystem`.

Rust: matches the reference (`src/units/formats/archive/iso/iso9660.rs`, comment near the end of
`select`).

## 10. xtvhd: GPT entry tables and NTFS compression units are expanded eagerly

`refinery/lib/vhd/disk.py:108` loops over `entry_count` (a 32-bit field of the GPT header) even
behind the end of the table that was read, and `refinery/lib/vhd/ntfs.py:419` builds a dictionary
with one item per cluster of every compression unit (`1 << compression_unit` clusters, where the
unit is a byte from the file). Both make small damaged images take very long or exhaust the
memory. The port skips the entries behind the table (same output) and refuses compression units
above 2^20 clusters (`MAX_COMPRESSION_UNIT`).

## 11. xtrpa: the memo of the unpickler depends on the machine

`pickle.loads` of the C unpickler keeps the memo in an array that it grows to the largest index
of a `PUT`; `LONG_BINPUT` with the index 0xFFFFFFFF allocates tens of gigabytes. On the oracle
machine this succeeds (`temp/arc2/xtrpa/corpus/pk_memo_put_huge.rpa`); elsewhere it raises
`MemoryError`. The opcode is in `_SAFE_PICKLE_OPCODES` of `xtrpa.py`, so a 60-byte archive can
make the unit allocate that much. Suggested fix: reject memo indices above a small bound before
unpickling. Rust: keeps the memo in a map and never fails here.

The port also cannot represent a lone surrogate in a key decoded with `surrogatepass`
(`src/units/formats/archive/xtrpa/pickle.rs`); such keys fail in the port, while the reference
creates a path that later fails to encode.
