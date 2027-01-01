# Defects in the reference found while porting the Inno Setup units

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I"`. Entries of the sub-agents are in
`temp/bugs/inno_<letter>.md` and summarized at the end.

## 1. Installers before 4.0.0 (except ISX ones) can never be parsed

What happens: `SetupHeader.__init__` only assigns `self._CompiledCode` for `(4, 0, 0) <= version <
(5, 2, 5)`, for ISX versions from 1.3.24 and from 5.2.5 on, but then reads it unconditionally:
`if self._CompiledCode and self._CompiledCode[:4] != B'IFPS'`. For every other version this
raises `AttributeError`, so every trial parse as a version below 4.0.0 fails, and an installer of
such a version is either misparsed as a later version or rejected.

What should happen: initialize `self._CompiledCode = None` before the version-dependent reads.

Where: `refinery/lib/inno/archive.py:924-967`.

Reproduction: a synthetic installer of version 2.0.8 or 3.0.5 (see
`conformance/tools/inno_vectors.py`, section `xtinno`) fails with
`'SetupHeader' object has no attribute '_CompiledCode'` for its own version.

Rust: matches the reference (`src/inno/archive/records.rs`, end of `SetupHeader::parse`).

## 2. The legacy version identifier ignores the bit width

What happens: `InnoVersion.ParseLegacy` matches `i(\d+)\.(\d+)\.(\d+)--(16|32)` and then tests
`m[3] == B'16'`, the third version number, instead of `m[4]`, the bit width. Every 16-bit
installer is treated as a 32-bit one, and a 32-bit installer with build number 16 as a 16-bit one.

What should happen: `flags = IVF.Legacy16 if m[4] == B'16' else IVF.Legacy32`.

Where: `refinery/lib/inno/archive.py:128-133`.

Rust: matches the reference (`src/inno/archive/version.rs`, `parse_legacy`).

## 3. The compression method of 4.2.5 is converted like that of older versions

What happens: in `SetupHeader.__init__`, `version < (4, 2, 6)` calls
`legacy_conversion_pre_4_2_5` instead of `legacy_conversion_pre_4_2_6`, which exists for exactly
this case and is never called. A 4.2.5 installer with stored files is read as Flate, and one with
LZMA (3) fails with `Compression method 3 cannot be represented before version 4.2.5.`

What should happen: call `method.legacy_conversion_pre_4_2_6()` in that branch.

Where: `refinery/lib/inno/archive.py:1146-1147`.

Rust: matches the reference (`src/inno/archive/records.rs`).

## 4. `method == CompressionMethod.LZMA1 and version == (4, 1, 5)` is never true

What happens: `InnoVersion` is a named tuple of five fields; comparing it with a 3-tuple for
equality is always false, so installers of 4.1.5 with LZMA never read their decompressor DLL, and
the rest of the setup data is read from the wrong offset.

What should happen: `version.semver[:3] == (4, 1, 5)`.

Where: `refinery/lib/inno/archive.py:2678`.

Rust: matches the reference (`src/inno/archive/records.rs`, `load_wizard_and_decompressor`).

## 5. `CaseInsensitiveDict.__delitem__` always raises and `__setitem__` keeps old spellings

What happens: `__delitem__` deletes `self._dict[key]` twice, so deleting an existing key raises
`KeyError` after removing it. Setting a key that exists with a different case adds the new
spelling to the inner dictionary without removing the old one, so iteration yields both and
`len` counts both.

Reproduction:

    $PY -c "from refinery.lib.inno import CaseInsensitiveDict as C; d=C(); d['A']=1; d['a']=2; print(list(d), len(d)); del d['a']"
    ['A', 'a'] 2
    KeyError: 'a'

What should happen: delete once; in `__setitem__`, remove the previous spelling from `_dict`.

Where: `refinery/lib/inno/__init__.py:18-31`.

Rust: `src/inno/mod.rs` keeps both spellings like the reference; `remove` deletes once instead
of raising.

## 6. `TSetupLdrOffsetTable.FindInBinary` lets reading errors escape

What happens: `Try` catches only `ValueError`, but a magic near the end of the data makes
`Parse` raise `EOF` (an `EOFError`), and an `Inno Setup Setup Data` text that `InnoVersion.Parse`
rejects raises from `FindInBinary` directly; both abort `InnoArchive` instead of trying the next
candidate or the PE resource.

What should happen: catch `(ValueError, EOFError)` in `Try` and around `InnoVersion.Parse`.

Where: `refinery/lib/inno/archive.py:722-742`.

Rust: matches the reference (`src/inno/archive/loader.rs`).

## 7. `_read_ascii` reads the length of the license for all three texts (1.2.x)

What happens: for versions before 1.3.0, `InfoHead` and `InfoTail` are read with
`reader.read(_license_len)` instead of their own lengths.

Where: `refinery/lib/inno/archive.py:1331-1335`.

Rust: matches the reference.

## Entries of the sub-agents

- `inno_D.md` (delphi runtime): 3 entries (`_bounded_exponent` crash on exponent 0, `shortest`
  ValueError off the Extended grid, Unicode digits in `&H`/`&O`).
- `inno_I.md` (ifps/symbols): 5 entries (AttributeError for DownloadTemporaryFileSize/Date and
  Low/High imports, hash-seed-dependent order of added types, empty function body KeyError,
  negative ParseE indices, get_basic_blocks caching before checks).
- `inno_C.md` (corpus): 6 entries (chunks before 4.2.5 never decompressed, no `Offset` before
  4.0.1 breaks xtinno, legacy `seekrel(-48)`, `_filter_old` never advances, emulator cannot index
  strings, undeclared internal function crashes the emulator) plus notes.
- `inno_E1.md` (host layer): CheckList negative index UnboundLocalError; nondeterminism notes.
- `inno_E2A.md` (emulator): 5 entries (Delete/Insert/Copy index < 1, Push, string operand
  indexing, recursion-limit depth, process_time budget).
- `inno_E2C.md` (installation): 2 weak spots, no plain defect.
