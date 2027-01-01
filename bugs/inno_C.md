# Defects in the reference found while building the Inno Setup corpus (agent C)

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`; the installers are in
`temp/inno/corpus/synthetic/` (written by `conformance/tools/inno_vectors.py xtinno`). Defects
already in `temp/bugs/inno.md` (no `_CompiledCode` before 4.0.0, legacy bit width, 4.2.5
compression conversion, 4.1.5 LZMA DLL test, `FindInBinary` reading errors, 1.2.x info lengths)
are confirmed by the corpus and not repeated here.

## 1. Chunks of installers before 4.2.5 are never decompressed

What happens: `InnoFile.compression` returns `CompressionMethod.Store` unless the data entry has
the flag `ChunkCompressed`, but `SetupDataEntry` only reads that flag from 4.2.5 on. Before 4.2.5
every chunk was compressed (per-file `nocompression` came with 4.2.5), so the oracle hands out
the raw zlib/bzip2/LZMA bytes of every file of such an installer, which then fail their checksum.

    $ $PY xtinno "data/*" < temp/inno/corpus/synthetic/oldcomp/oldcomp-4.2.4a-zlib.exe
    warning in xtinno: extraction failure for data/{app}/readme.txt: checksum error; computed:A6A6... expected:4A26... (use -L to extract it anyway)

What should happen: the file content (`text(300)` of `corpus.py`).

Where: `refinery/lib/inno/archive.py:787-791` (`InnoFile.compression`) together with
`archive.py:2786-2787`.

Suggested fix: `if self.version < (4, 2, 5) or self.meta.Flags & SetupDataEntryFlags.ChunkCompressed:
return self.compression_method`.

Rust: matches the reference (all `oldcomp-*` vectors pass). The corpus writes the chunks of the
other installers before 4.2.5 uncompressed (`raw_chunks`) so that their files can be compared.

## 2. Data entries before 4.0.1 have no `Offset`; `xtinno` fails for 4.0.0 and every ISX installer

What happens: `SetupDataEntry` only reads `Offset` from 4.0.1 on and never sets it otherwise, but
`InnoArchive.extractor` reads `file.offset` (`self.meta.Offset`). `xtinno` creates the extractor
for every file while it lists them, so even `-l` fails, after the archive parsed fine:

    $ $PY xtinno -l < temp/inno/corpus/synthetic/versions/ver-4.0.0a.exe
    failure in xtinno: exception of type AttributeError; 'SetupDataEntry' object has no attribute 'Offset'

The same for all ISX versions from 1.3.24 to 3.0.6.1, the only versions below 4.0.0 that parse.

What should happen: before 4.0.1 a chunk holds one file, so `self.Offset = 0`.

Where: `refinery/lib/inno/archive.py:2728-2729`; used at `archive.py:3467`.

Rust: deviates without a note: `InnoFile::offset` (`src/inno/archive/mod.rs:173`) reads a missing
`Offset` as 0 and lists and extracts the files. 24 vectors fail because of this (`ver-1.3.24x` ...
`ver-4.0.0a`, `hid3-*x`, `img-2.0.6x`, `records-2.0.6x`, `records-3.0.6.1x`, mutations of
`ver-2.0.6x`). Either mark them as divergences or reproduce the `AttributeError`.

## 3. Legacy headers make the parser start 32 bytes before the setup data

What happens: for a legacy identifier (`i1.2.10--32\x1A`, 16 bytes) `InnoArchive.__init__` reads
16 bytes, and `_try_parse_as` then does `inno.seekrel(-48)` for every legacy version, so the
streams are read from 32 bytes before the identifier. For any other identifier (64 bytes) the same
seek applies when the loop tries a legacy version, which then reads from offset 16 of the
identifier.

    $ $PY xtinno -l < temp/inno/corpus/synthetic/versions/ver-1.2.10a-32.exe
    failure in xtinno: exception of type EOF; Unexpected end of buffer; attempted to read 4 bytes, but got only 0.

(The parse fails anyway because of `_CompiledCode`, defect 1 of `inno.md`.)

What should happen: no seek; the legacy identifier is 16 bytes long and the streams follow it.

Where: `refinery/lib/inno/archive.py:3024-3025`.

Rust: matches the reference (the vectors pass).

## 4. The call filter before 5.2.0 subtracts a constant instead of the position

What happens: `InnoArchive._filter_old` sets `addr = ~addr_offset + 1` for every E8/E9 opcode but
never advances `addr_offset`, which stays 5. The decoder of innoextract (`inno_exe_decoder_4108`)
increments it for every byte, like Inno Setup's `TransformCallInstructions`, which adds the
position of the address (plus 4) when it encodes. So the oracle only restores a call at offset 0
of a file; every other relative address of an executable of a 4.1.8 to 5.1.x installer that used
the filter comes out wrong (its checksum then fails).

Reproduction: the corpus has to write the inverse of the oracle's decoder to get matching
checksums (`innowriter.filter_encode_old`: stored value = value + 5); a file encoded the way Inno
Setup encodes it (`value + position + 5`) fails its checksum:

    $PY -c "from refinery.lib.inno.archive import InnoArchive as I; print(I._filter_old(bytearray(b'\x90\xe8\x0a\x00\x00\x00')).hex())"
    90e805000000      (innoextract: 90e804000000)

What should happen: `addr_offset += 1` for every byte of the loop.

Where: `refinery/lib/inno/archive.py:3631-3649`.

Rust: matches the reference (`filter-4.1.8a`, `filter-4.2.5a`, `filter-5.1.13a` pass).

## 5. The emulator cannot index a string (`S[I]`)

What happens: an operand that indexes a string variable resolves to a Python `str` character
instead of a `Variable`, and the next use fails, which ends the emulation:

    $ $PY innopwd < temp/inno/corpus/synthetic/scripts/xor-index-u.bin
    EmulatorException: In InitializeWizard at 0x98 (cycle 19), emulation of Assign(LocalVar6 := LocalVar1[LocalVar3]) failed: 'str' object has no attribute 'deref'

Pascal Script supports this access (1-based) for AnsiString/UnicodeString variables. Note that
`getvar` also checks the index 0-based (`0 <= k < len(var)`), which would be off by one for strings.

Where: `refinery/lib/inno/emulator.py:1276-1291` (`getvar`, `Variable.at`).

Rust: not ported yet (innopwd).

## 6. A script function without a declaration crashes the emulator

What happens: calling an internal function that is not exported (no name, no declaration) fails
with `'NoneType' object has no attribute 'void'` in `resolve` (`function.decl.void`):

    $ $PY innopwd < temp/inno/corpus/synthetic/scripts/helper-noname-u.bin
    EmulatorException: In F1 at 0x0 (cycle 4), emulation of Assign(ReturnValue := 'Hidden') failed: 'NoneType' object has no attribute 'void'

The compiler of Inno Setup exports every function, so this only happens for crafted scripts; the
disassembler handles such functions (`symbol F1`).

Where: `refinery/lib/inno/emulator.py:1267-1269`.

Rust: not ported yet (innopwd).

## Notes (not defects)

- `TSetupLdrOffsetTable.FindInBinary`, second search: the deltas (0x38, 0x28, 0x24, 0x28, 0x2C)
  are the end offsets of the tables, not the offset of `data_abs_offset`. It still works because
  `Try` parses at the default version 1.2.10: a modern table read in the legacy layout from 4 bytes
  before its magic puts `info_abs_offset` and `data_abs_offset` at the right places (the legacy
  layout has `exe_compressed_size` and `messages` where the modern one has the magic tail and the
  revision). The CRC of the table is then not checked (`iv < 4.0.10`) and `base` is the revision
  (1). Consequence: a table whose CRC is broken is rejected by the magic search and accepted by the
  second search (`container/cont-*-badcrc-overlay.exe`, `cont-*-nomagic.exe`). The Rust port
  reproduces this.
- A password typed in `InitializeSetup` is not reported: `WizardForm` is `nil` there, as in Setup
  (`scripts/lit-setup-u.bin`).
