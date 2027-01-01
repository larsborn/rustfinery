# Defects in the reference found while porting the executable library and units

All reproductions run from `P:
ustfinery` with the oracle interpreter. Inputs under `temp/exe/` are
files from the benign corpus or synthetic files written by the scripts named in each entry.

# Library and units owned by the coordinator (executable.py, pecdb, pedebloat)

## 1. Synthesized sections take their virtual address from the file start, not from the section below

What happens: `Executable.sections()` gives every gap that no section covers (overlay, gaps between
sections) a virtual address as if the gap were mapped right after the header at the image base.

    $ oracle/.venv/Scripts/python.exe -I -c "from refinery.lib.executable import Executable; \
      e = Executable.Load(open('temp/exe/corpus/pe/git-chattr.exe','rb').read()); \
      [print(s.name, hex(s.physical.lower), hex(s.virtual.lower)) for s in e.sections()]"
    ...
    .reloc 0x3800 0x10040b000
    synthesized/.header 0x0 0x100400000
    synthesized/.overlay 0x3a00 0x100403a00

What should happen: the overlay continues the addresses of the closest section below it
(`0x10040b200`). `vsect -s -m` reports the wrong `vaddr`, and `vaddr`/`vsnip` translate addresses in
gaps with it.

Where: `refinery/lib/executable.py:667`,
`p_floor = min((k for k in offsets if k <= gap.lower), key=lambda p: p - gap.lower)`: the key is
smallest for the lowest offset, which is always 0 (`offsets.setdefault(0, ib)`).

Suggested fix: `p_floor = max(k for k in offsets if k <= gap.lower)`.

Rust: matches the reference (`src/executable/mod.rs`, `Executable::sections`).

## 2. Rebasing relocations reads the size in bits as a number of bytes

What happens: for PE and Mach-O files loaded at a different base, `Executable.relocations()` reads
`size` bytes where `size` is 32 or 64 bits, and the generator fails for any relocation in the last
31 (or 63) bytes of its section.

    $ oracle/.venv/Scripts/python.exe -I -c "from refinery.lib.executable import Executable; \
      e = Executable.Load(open('temp/exe/corpus/pe/wow64-subst.exe','rb').read(), 0x10000); \
      print(sum(1 for _ in e.relocations()))"
    LookupError: The end address 0x12A2C is beyond the section end 0x12A14.   (after 302 items)

What should happen: all relocations are yielded; each reads 4 (or 8) bytes.

Where: `refinery/lib/executable.py:868`, `rval = self.read_integer(addr, size) + delta & mask` in
`relocation(addr, size)`, where `size` is in bits (`read_integer` takes bytes).

Suggested fix: `self.read_integer(addr, size // 8)`.

Rust: matches the reference (`src/executable/mod.rs`, `Executable::relocations`).

## 3. `pecdb` clears every DLL characteristic except FORCE_INTEGRITY

What happens: the unit is meant to clear DYNAMIC_BASE and set FORCE_INTEGRITY, but it computes
`dc & +0x80`, which keeps only the FORCE_INTEGRITY bit if it was set and clears all others (NX,
high entropy VA, terminal server aware, ...).

    $ PY=oracle/.venv/Scripts/python.exe
    $ $PY -I conformance/tools/pyunit.py pecdb < temp/exe/corpus/pe/wow64-subst.exe > out.exe
    $ $PY -I -c "import pefile; print(hex(pefile.PE('out.exe', fast_load=True).OPTIONAL_HEADER.DllCharacteristics))"
    0x0          (input: 0xc140; expected 0xc180)

Where: `refinery/units/formats/pe/pecdb.py:26`, `dc = dc & +0x80`.

Suggested fix: `dc = dc | 0x80`.

Rust: matches the reference (`src/units/formats/pe/pecdb.rs`).

## 4. `pedebloat` moves structures to the wrong file offset after trimming

What happens: after removing `gap_size` bytes at `gap_offset`, every pefile structure behind the
gap is moved to `old_offset - gap_offset` instead of `old_offset - gap_size`, so `pe.write()` packs
section headers, data directory entries and resource structures far from where they belong (usually
into the headers), corrupting the output whenever a structure lies behind a trimmed region.

    $ oracle/.venv/Scripts/python.exe -I temp/exe/coord/mk_debloat_bug.py
    $ oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py pedebloat -r -l 0x100 -t 1         < temp/exe/coord/deb-in.exe > out.exe
    warning in pedebloat: output contains 58 trailing bytes

The input has 0x800 bytes of resource data at file offset 0x2A0, followed by a VS_VERSIONINFO at
0xAA0. After trimming, the version structure belongs at 0x2A0, but it is written to
0xAA0 - 0x2A0 = 0x800, beyond the end of the 1024 byte result, which appends 58 garbage bytes.

Where: `refinery/units/formats/pe/pedebloat.py:180`, `new_offset = old_offset - gap_offset`.

Suggested fix: `new_offset = old_offset - gap_size`.

Rust: matches the reference (`src/units/formats/pe/pedebloat.rs`, `adjust_offsets`).

# LIEF-PE based units (peoverlay, pesig, pestrip, imphash)


All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`. The inputs under
`temp/exe/pe/corpus/` are built by `temp/exe/pe/scripts/mkcorpus.py`.

## 5. `peoverlay` returns the digital signature by default, and `--cert` alone does nothing

What happens: the documentation of `peoverlay` says that the overlay "does not include digital
signatures", and `-c/--cert` is documented as "Include digital signatures for the size
computation". But the certificate table is only taken into account when `-d/--dirs` is given as
well; by default and with `-c` alone, the overlay that `peoverlay` returns is exactly the
certificate table.

    $ F=temp/exe/corpus/pe/net-ServiceModelEvents.dll     # 12832 bytes, certificate table 2560+10272
    $ $PY peoverlay       < $F | wc -c    ->  10272
    $ $PY peoverlay -c    < $F | wc -c    ->  10272
    $ $PY peoverlay -d    < $F | wc -c    ->  10272
    $ $PY peoverlay -c -d < $F | wc -c    ->  0

What should happen: `-c` should count the certificate table on its own (and, given the docstring,
probably be the default for `peoverlay`).

Where: `refinery/units/formats/pe/__init__.py:53-66`: `cert_value` is only used inside
`if directories:` (`directories_value = max(directories_value, cert_value)`); it does not enter
the final `max(...)` otherwise.

Suggested fix: return `max(overlay_value, sections_value, directories_value, memdump_value,
cert_value)`; decide whether `OverlayUnit` should default to `certificate=True`.

Rust: matches the reference (`src/units/formats/pe/overlay.rs`, `get_pe_size_of`).

## 6. `pesig` fails with `AttributeError` when LIEF never read the data directories

What happens: for a PE32+ file whose optional header is truncated (LIEF parses the file, but
stops before the data directories), `data_directory()` returns `None` and `pesig` crashes.

    $ $PY pesig < temp/exe/pe/corpus/syn64-trunc-0107.exe
    failure in pesig: exception of type AttributeError; 'NoneType' object has no attribute 'rva'

What should happen: a clean `ValueError` such as `IMAGE_DIRECTORY_ENTRY_SECURITY is corrupt.`

Where: `refinery/units/formats/pe/pesig.py:23-26`.

Suggested fix: `if security is None or security.rva == 0 or security.size == 0: raise ValueError(...)`.

Rust: fails as well (an error, as in Python), `src/units/formats/pe/pesig.rs`.

## 7. `pesig` fails with `struct.error` when the certificate table lies beyond the end of the file

What happens: when the certificate directory points past the end of the data (truncated file or
corrupt directory), the 8-byte header slice is short and `struct.unpack` raises.

    $ $PY pesig < temp/exe/pe/corpus/mut-eModelEvents-cert-rvaend
    failure in pesig: exception of type error; unpack requires a buffer of 8 bytes

What should happen: a `ValueError` saying that the certificate table is truncated (or a
`RefineryPartialResult` with what is there).

Where: `refinery/units/formats/pe/pesig.py:30`.

Suggested fix: check `len(view) >= sgnoff` before unpacking and raise a `ValueError` otherwise.

Rust: fails as well (an error), `src/units/formats/pe/pesig.rs`.

## 8. `pestrip` has a fall-through that returns nothing

What happens: if the slice deletion fails, `pestrip.process` assigns the stripped data to the
local variable and then falls off the end of the function, so the unit would emit an empty chunk
instead of the stripped file. The branch is unreachable today because `process` always receives a
`bytearray`, so this is dead code with a latent defect, not an observable failure.

Where: `refinery/units/formats/pe/pestrip.py:14-19` (`except Exception: data = data[:size]`
without `return`; compare `peoverlay.py`, which returns in the `except` branch).

Suggested fix: `return data[:size]` in the `except` branch.

Rust: implements the reachable branch only (`src/units/formats/pe/pestrip.rs`).

## 9. `imphash` returns an empty digest for files without imports

What happens: `lief.PE.get_imphash(..., IMPHASH_MODE.PEFILE)` returns the empty string when the
file has no (valid) imports; `bytes.fromhex('')` makes this an empty output, with and without
`-t`, so a hash unit silently emits a zero-length "hash".

    $ $PY imphash -t < temp/exe/corpus/pe/wow64-KBDA2.DLL | wc -c    ->  0

What should happen: either an error ("the file has no imports") or a documented empty result.
(`pefile.get_imphash` also returns `''`, so the value itself agrees with pefile; the defect is
that the unit emits it as a digest without a warning.)

Where: `refinery/units/crypto/hash/imphash.py:17-20`.

Suggested fix: raise a `ValueError` or log a warning when `th` is empty.

Rust: matches the reference (`src/units/crypto/hash/imphash.rs`).

# pemeta


All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`. The synthetic inputs are
written by `temp/exe/pemeta/scripts/mksyn.py` and `mkimpts.py` into `temp/exe/pemeta/corpus/`.

## 10. Import and delay import time stamps are keyed by the file extension only

What happens: with `-PP` (or when the time stamps of the imports differ by two hours or more),
the import and delay import time stamps are listed per DLL, but every DLL name that ends in
`.dll` is shortened to its last four characters, so all entries collapse into one key per
spelling of the extension.

    $ $PY pemeta -c -PP -I < temp/exe/pemeta/corpus/mut-mdm-impts-spread
    "Import": { ".dll": "2017-11-28 06:24:00", ".DLL": "2017-11-26 06:24:00" },
    "Symbol": { ".dll": "2021-01-14 08:25:36" }

What should happen: one entry per DLL without its extension (`"msvcrt": ...`), as `-I` names them.

Where: `refinery/units/formats/pe/pemeta.py:39-40`, `_STRING(value, dll=True)` does
`value = value[~3:]` (the last four characters) instead of `value[:~3]`.

Suggested fix: `value = value[:~3]`.

Rust: matches the reference (`src/units/formats/pe/pemeta.rs`, `parse_time_stamps`).

## 11. `FileSubType` of the version resource is never shown

What happens: `parse_version` converts `file_subtype` with
`lief.PE.ResourceVersion.fixed_file_info_t.FILE_TYPE_DETAILS(val)`, but the members of that
enumeration carry a type tag above bit 32 (`DRV_SYSTEM = 7 | 1 << 33`), so every non-zero
32-bit subtype raises `ValueError`, which is swallowed.

    $ $PY pemeta -c -V < temp/exe/pemeta/corpus/syn-v14-enums03     (VFT_DRV, VFT2_DRV_SYSTEM)
    "FileType": "DRV", "OSName": "NT", ...                          (no FileSubType)

What should happen: `"FileSubType": "DRV_SYSTEM"`.

Where: `refinery/units/formats/pe/pemeta.py:491-501`.

Suggested fix: add the tag of the file type before the lookup (`DRV_K = 1 << 33` for `DRV`,
`FONT_K = 1 << 34` for `FONT`), or keep a table of the subtype names in refinery.

Rust: matches the reference (`file_subtype_name`).

## 12. The `Header` category is lost when the data directories could not be read

What happens: for a file whose optional header is cut short, LIEF has no data directories and
`pe.data_directory(CERTIFICATE_TABLE)` returns `None`. `get_pe_size` handles `None`, but
`pemeta` passes the binary wrapped in a `NoLoggingProxy`, which also wraps the `None` into a
proxy that is true and has no attribute `rva`; the whole `Header` category disappears.

    $ $PY pemeta -v -c -B < temp/exe/pe/corpus/trunc-000178-drv-bcmfn2.sys
    comment in pemeta: failed to obtain Header: 'NoneType' object has no attribute 'rva'

What should happen: the header fields with `ComputedSize` computed without the certificate.

Where: `refinery/units/formats/pe/pemeta.py:603` with `refinery/units/formats/pe/__init__.py:45-54`
and `NoLoggingProxy.__new__` in `refinery/lib/tools.py:442-445` (it does not pass `None` through).

Suggested fix: return `None` unwrapped from `NoLoggingProxy.__new__`, or call
`get_pe_size(unwrap(pe))`.

Rust: matches the reference (`parse_header`).

## 13. With `-t`, the `Header` category is lost for an empty or an unknown Rich header

What happens: in tabular mode, `parse_header` computes the width of the counters with `max()`
over the entries, which raises for a Rich header without entries, and `get_rich_short_pid`
raises `LookupError` for a product that `rich.json` does not know (`Unknown Type`) although the
entry itself is shown in JSON mode. Either way the whole `Header` category disappears, only with
`-t`.

    $ $PY pemeta -v -c -B -t < temp/exe/pemeta/corpus/syn-r02-rich-empty
    comment in pemeta: failed to obtain Header: max() iterable argument is empty
    $ $PY pemeta -v -c -B -t < temp/exe/pemeta/corpus/syn-r03-rich-unknown-pid
    comment in pemeta: failed to obtain Header: UNKNOWN TYPE

What should happen: the header table, with an empty `RICH` list and a placeholder short name.

Where: `refinery/units/formats/pe/pemeta.py:571` (`max(...)` without `default`) and
`pemeta.py:580` with `get_rich_short_pid`, `pemeta.py:103-135`.

Suggested fix: `max(..., default=0)`; let `get_rich_short_pid` return a placeholder instead of
raising.

Rust: matches the reference.

## 14. The `Version` category is lost when the icon group names no existing icon

What happens: `parse_version` takes `next(iter(rsrc.icons))` whenever `has_icons` is true, but
LIEF's icon list is empty when the group icon entries refer to icons that do not exist (or the
group is malformed); the `StopIteration` is caught as a failure of the whole category.

    $ $PY pemeta -v -c -V < temp/exe/pemeta/corpus/syn-i03-missing-icon
    comment in pemeta: failed to obtain Version:

What should happen: the version information without the language fields.

Where: `refinery/units/formats/pe/pemeta.py:462-468`.

Suggested fix: `if icon := next(iter(rsrc.icons), None):`.

Rust: matches the reference (`parse_version`).

## 15. `Language` and `Charset` look up the wrong numbers

What happens: `Language=LCID.get(icon.lang, ...)` uses LIEF's primary language id (the low ten
bits, e.g. 9 for English), but the keys of `LCID` are full locale ids (0x409); `Charset` looks up
the sub-language (`id >> 10`) in a table of code pages. Practically every file shows
`Language Neutral` and `Unknown Charset`, and `LangID` is `lang << 16 | sublang`.

    $ $PY pemeta -c -V < temp/exe/pemeta/corpus/syn-i01-lang0     (icon group language 0x409)
    "LangID": 589825, "Language": "Language Neutral", "Charset": "Unknown Charset",

What should happen: `"Language": "English (United States)"` (`LCID[0x409]`); the character set
belongs to the translation in `VarFileInfo` (e.g. `0x04B0` = Unicode), not to the icon.

Where: `refinery/units/formats/pe/pemeta.py:462-468`.

Suggested fix: `LCID.get(icon.sublang << 10 | icon.lang)`, and take the code page for `Charset`
from the `VarFileInfo` translation.

Rust: matches the reference.

## 16. One string with a lone surrogate drops the whole version information

What happens: LIEF's Python bindings decode the UTF-16 keys and values of the string tables
strictly; a lone surrogate in any of them raises `UnicodeDecodeError` in the dictionary
comprehension, and all of `Version` is lost.

    $ $PY pemeta -v -c -V < temp/exe/pemeta/corpus/syn-v04-lone-surrogate
    comment in pemeta: failed to obtain Version: 'utf-16-le' codec can't decode bytes ...

What should happen: the other fields, with the broken string decoded with replacement
characters.

Where: `refinery/units/formats/pe/pemeta.py:455-460`.

Suggested fix: catch the error per entry, or read the raw UTF-16 data.

Rust: matches the reference.

## 17. (LIEF) The header of a second string table becomes a version string

Not a refinery defect, but visible in `pemeta`: LIEF's `ResourceStringTable::parse` ignores the
length of a table and reads strings up to the end of the `StringFileInfo`, so the header of a
second `StringTable` is read as a string whose key is the language and code page and whose value
is garbage.

    $ $PY pemeta -c -V < temp/exe/pemeta/corpus/syn-v02-two-tables
    "040704E4": "\"\u0005\u0001Comments",

Where: LIEF 0.17.6 `src/PE/resources/ResourceStringTable.cpp`, `ResourceStringTable::parse`.

Rust: matches the reference (`version.rs`, `parse_string_table`).

# Mach-O (executable.py, lief.py, machometa)


All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`. The input files are written
by `temp/exe/macho/scripts/gen.py` into `temp/exe/macho/corpus/syn/`.

## 18. Fat Mach-O files can never be loaded as executables

What happens: `refinery.lib.lief.load` chooses the Mach-O parser only if every one of the first
four bytes is one of `FE ED FA CE CF`. The magic of a fat file is `CA FE BA BE` (or `BE BA FE CA`),
so `Executable.Load` raises `ValueError('LIEF was unable to parse the input.')` for every fat file,
although `executable.py` handles `lief.MachO.FatBinary` (`_first_header` takes `head.at(0)`,
`is_macho` checks for `FatBinary`), which is dead code.

    $ oracle/.venv/Scripts/python.exe -I -c "from refinery.lib.executable import Executable; Executable.Load(open('temp/exe/corpus/macho/go-fat-gcc-386-amd64-darwin-exec','rb').read())"
    ValueError: LIEF was unable to parse the input.

What should happen: the first slice is loaded (`vsect`, `vaddr` etc. work on universal binaries).

Where: `refinery/lib/lief.py:178` (`if set(data[:4]) <= {0xFE, 0xED, 0xFA, 0xCE, 0xCF}`).

Suggested fix: also accept `data[:4] in (B'\xCA\xFE\xBA\xBE', B'\xBE\xBA\xFE\xCA')`, and exclude
Java class files as LIEF's `is_macho` does.

Rust: matches the reference (`load_image` in `src/executable/mod.rs` has the same check;
`macho::image` itself parses fat files and returns the first slice).

## 19. `machometa` fails on entitlements with `<data>` (or a binary plist with a UID)

What happens: the entitlements are put into the result as `plistlib` returns them; a `<data>`
value is `bytes` (a `UID` stays a `UID`), which the JSON encoder refuses, so the whole unit fails
instead of leaving the value or the entitlements out.

    $ $PY machometa < temp/exe/macho/corpus/syn/sigx-ent-data
    failure in machometa: exception of type TypeError
    $ $PY machometa < temp/exe/macho/corpus/syn/sigx-ent-binary-uid
    failure in machometa: exception of type TypeError

With `-t` the same inputs work (the table shows `b'\x00\x01\x02\xff'`).

What should happen: the metadata is shown; byte strings as hex, like other values of this unit.

Where: `refinery/units/formats/macho/machometa.py:264` (`info['Entitlements'] = entitlements`),
together with `JSONTableUnit.process` (`refinery/units/formats/__init__.py:651`).

Suggested fix: convert the parsed property list with a `tojson` handler such as
`libjson.bytes_as_string` or hex-encode `bytes` before storing it.

Rust: matches the reference (error in JSON mode, `str` of the bytes in table mode;
`src/units/formats/exe/machometa.rs`, `has_bytes`).

## 20. `machometa` fails when an undefined symbol has a name that is not UTF-8

What happens: `compute_symhash` runs outside of the `try` that protects the other parts and calls
`lief.string` on every undefined symbol; LIEF hands out such names as `bytes`, and decoding them
raises `UnicodeDecodeError`, so the unit produces no output at all.

    $ oracle/.venv/Scripts/python.exe -I -c "d=bytearray(open('temp/exe/macho/corpus/syn/x64-symtab-odd','rb').read()); i=d.find(b'_undef\0'); d[i+1]=0xff; open('temp/exe/macho/undef-bad','wb').write(d)"
    $ $PY machometa < temp/exe/macho/undef-bad
    failure in machometa: exception of type UnicodeDecodeError; utf-8

What should happen: the name is decoded leniently (`errors='surrogateescape'` or Latin-1), or the
symbol hash is left out.

Where: `refinery/units/formats/macho/machometa.py:171-178` (`compute_symhash`), called at line 359.

Rust: matches the reference (the unit fails; `compute_symhash` in `machometa.rs`).

## 21. `machometa` drops a whole section for one value that LIEF cannot name

What happens: for a CPU type, file type or build platform that is not a member of LIEF's
enumeration, LIEF returns a plain `int`, and `header.cpu_type.__name__` (or `file_type.__name__`,
`cmd.platform.__name__`) raises `AttributeError`. The resolver catches it and the entire `Header`
(or `Version`) section disappears, including the fields that were read fine. The same happens
when the header could not be read (`header.magic` is `0`, not a member of `MACHO_TYPES`).

    $ $PY machometa -v < temp/exe/macho/corpus/syn/unk19-32
    failed to obtain Header: 'int' object has no attribute '__name__'
    (output without "Header")

What should happen: the unknown value is shown as a number, the other fields are kept.

Where: `refinery/units/formats/macho/machometa.py:183-193` and `:283`.

Rust: matches the reference (`parse_macho_header`, `parse_version`).

## 22. `machometa`: the key `FilesetName` is dead code

What happens: `image.fileset_name` is only set by LIEF for the binaries nested in a fileset
(`Binary.filesets`), never for the slices that `FatBinary.at(k)` returns, so the key never
appears, also for a file of type `MH_FILESET`.

    $ $PY machometa < temp/exe/macho/corpus/syn/x64-fileset      (no "FilesetName")

What should happen: either iterate `image.filesets` and report their names, or remove the code.

Where: `refinery/units/formats/macho/machometa.py:360-361`.

Rust: matches the reference (no such key).
