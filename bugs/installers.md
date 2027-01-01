# Defects in the reference found while porting installer extractors

All reproductions use the oracle interpreter from `the repository root`. Other agents append their own
sections below.

## xtpyi / xtnuitka

Synthetic inputs come from `temp/installers/pyi/gen.py` (functions `carchive`, `std_entries`,
`std_pyz`, `pyz`, `make_pe`); load it in the oracle with

    import importlib.util
    spec = importlib.util.spec_from_file_location('g', 'temp/installers/pyi/gen.py')
    g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
    from refinery.lib.loader import load_pipeline

### 1. xtpyi: the Python version of the cookie is parsed wrongly for Python 3.10 and later

What happens: `py_version = '.'.join(str(reader.u32()))` joins every decimal digit with a dot, so
the cookie value 310 becomes `"3.1.0"` instead of `"3.10"`, and `version2tuple` gives (3, 1, 0).
When the magic of the PYZ archive is not known to xdis, the header that is put in front of the
`.pyc` files is 8 bytes long (magic + 4 zero bytes, the pre-3.3 layout) instead of 16.

    for pv in (38, 310):
        d = g.carchive(g.std_entries(pyz_data=g.std_pyz(magic=g.UNKNOWN_MAGIC)), pyver=pv)
        print(pv, bytes(next(iter(d | load_pipeline('xtpyi hello.pyc'))))[:20].hex())
    38  abcd0d0a00000000000000000000000063000000
    310 abcd0d0a00000000630000000000000000000000

Expected: a 16 byte header for 310 as for 38. A cookie value below 10 (one digit) makes
`version2tuple` raise and the whole unit fails, although the version only matters for the padding.

Where: `refinery/units/formats/archive/xtpyi.py:255` (and `PYZ.__init__`, lines 103-111).

Suggested fix: `v = reader.u32(); self.py_version = F'{v // 100}.{v % 100}' if v >= 100 else F'{v // 10}.{v % 10}'`.

Rust: matches the reference (`src/units/formats/archive/xtpyi.rs`, `version_padding`).

### 2. xtpyi: decompilation depends on the iteration order of a set of bytes

What happens: `magics = list({pyz.magic for _, pyz in pyz_entries})` (line 293). With two PYZ
archives of different Python versions, `make_decompiled_item(name, data, *magics)` tries the magics
in the order of the set, which depends on the hash seed of the process (`PYTHONHASHSEED`), so the
decompiled output of a `.pyc` without a header can differ between runs.

Expected: a deterministic order, e.g. the order of the PYZ archives in the TOC.

Where: `refinery/units/formats/archive/xtpyi.py:293`.

Suggested fix: `magics = list(dict.fromkeys(pyz.magic for _, pyz in pyz_entries))`.

Rust: decompilation is not ported; the list of magics keeps the TOC order. Without `-c`/`-yy`
only the number of distinct magics matters, which is deterministic.

### 3. Fallback marshal reader: `TYPE_LONG` digits in the wrong order, size unsigned, complex parts swapped

What happens: when `marshal.loads` fails on a PYZ table of contents, `refinery.lib.py.Marshal`
reads it. For `TYPE_LONG` it reads the digit count as unsigned and accumulates the 15-bit digits
most significant first (`rv <<= 15; rv |= digit`), but marshal stores the count signed (negative
numbers) and the digits least significant first. For `TYPE_COMPLEX` / `TYPE_BINARY_COMPLEX` it
reads the imaginary part first; marshal writes the real part first.

    pyz_data = b'PYZ\0' + g.MAGIC310 + ...   # see 'pyz toc unnormalized long' in gen.py
    # marshal.loads(b'l\x02\x00\x00\x00\x00\x00\x10\x00') fails (unnormalized), the fallback
    # returns 0x10 << 15 instead of 0x10.
    from refinery.lib.py import Marshal
    Marshal(memoryview(b'l\x02\x00\x00\x00\x05\x00\x01\x00')).object()   # 163841, CPython: 32773
    Marshal(memoryview(b'l\xff\xff\xff\xff\x05\x00')).object()           # EOF, CPython: -5

Where: `refinery/lib/py.py`, `Marshal._load_object`, branches `_MC.LONG`, `_MC.COMPLEX`,
`_MC.BINARY_COMPLEX`.

Suggested fix: `n = self.i32(); digits = [self.u16() for _ in range(abs(n))]`, accumulate in
reverse, negate for `n < 0`; read the real part first.

Rust: matches the reference (`src/units/formats/archive/xtpyi/marshal.rs`, non-strict mode).

### 4. xtpyi: `-u` does not imply `-c` as its help says

What happens: the help of `-u/--user-code` says "This implies the --decompile option", but
`unpack` only filters: without `-c` it yields the `.pyc` entries of type `SOURCE`, with `-c` the
decompiled `USERCODE` items.

    d = g.carchive(g.std_entries())
    [str(c.meta['path']) for c in d | load_pipeline('xtpyi -u')]   # ['hello.pyc']

Expected: either the decompiled `hello.py` (as documented) or a help text that describes the
filter.

Where: `refinery/units/formats/archive/xtpyi.py:360-362` and `433-434`.

Rust: matches the reference.

### 5. xtnuitka: one resource that starts with `KA` but is not an archive breaks the unit

What happens: every overlay and resource that starts with the two bytes `KA` is parsed as an
archive, and an `EOF` from any of them fails the whole unit, also when the overlay or another
resource is a valid archive.

    pe = g.make_pe(resources=[(10, 1, b'other'), (10, 2, plain_archive), (3, 1, b'KA icon?')])
    pe | load_pipeline('xtnuitka')   # EOF; the archive in resource 2 is not extracted

Expected: a candidate that cannot be parsed is skipped with a warning.

Where: `refinery/units/formats/archive/xtnuitka.py:53-60`.

Rust: matches the reference (`src/units/formats/archive/xtnuitka.rs`).

## xtsf / xtnode / xtmacho / xtiex

The inputs are written by `oracle/.venv/Scripts/python.exe -I temp/installers/bugs_repro.py`
into `temp/installers/bugs/` (it uses the corpus generator `temp/installers/gen.py`).
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`.

### 1. xtsf: the fallback to the version resource of Setup Factory 9 is dead code

What happens: `_get_sf_version` sets `check_bogus_manifest` when a manifest contains
`<description>Setup</description>`, tested with `b'...' in manifest`. `rlang.content` is a
`memoryview`, and `bytes in memoryview` compares the bytes object with each integer element, so
it is always `False`. The fallback that reads `ProductName == 'Setup Factory Runtime'` and the
file version from the version resource never runs; such an SF 9.x installer is parsed with the
8.0 layout and fails.

    $ $PY xtsf -l < temp/installers/bugs/sf93_bogus_manifest.exe
    failure in xtsf: exception of type EOF; Unexpected end of buffer; attempted to read 4352 bytes, but got only 17.

LIEF itself reads the version resource of that file correctly (`file_version_ms == 0x90003`,
`ProductName == 'Setup Factory Runtime'`).

Expected: `irsetup.exe`, `irsetup.lng`, `irsetup.dat`, `%AppFolder%/app.txt` (version 9.3).

Where: `refinery/units/formats/archive/xtsf.py:116`.

Suggested fix: `if buffer_contains(manifest, b'<description>Setup</description>'):`.

Rust: matches the reference; the dead fallback is not ported (`src/units/formats/archive/xtsf.rs`,
`sf_version`).

### 2. xtnode: escaped quotes in the entry point string of a pkg prelude end the string

What happens: `JSONReader.read_string` compares `char == B'\\'`, an `int` from `self.u8()` with
a `bytes` object, which is never true; `escaped` never becomes `True`. A backslash-escaped quote
ends the string early: the entry point `'/snapshot/app/it\'s.js'` is read as
`/snapshot/app/it\` (then unescaped by `esc`), so `-u` selects nothing.

    $ $PY xtnode -l < temp/installers/bugs/pkg_escaped_entry.bin
    it's.js
    other.js
    $ $PY xtnode -u -l < temp/installers/bugs/pkg_escaped_entry.bin
    (no output)

Expected: `-u` lists `it's.js`.

Where: `refinery/units/formats/archive/xtnode.py:28`.

Suggested fix: `elif char == 0x5C:` (and keep the escape character in `value` so that `esc`
decodes it, which the code already does).

Rust: matches the reference (`src/units/formats/archive/xtnode.rs`, `JsonReader::read_string`).

### 3. xtnode: a nexe resource table with a single entry and no wrapper object fails

What happens: `if len(rsrc) == 1: _, rsrc = rsrc.popitem()` unwraps the object around the
resource table (`{"resources": {...}}`), but it also unwraps a table that has exactly one
resource, which leaves its `[offset, length]` list, and `.items()` fails.

    $ $PY xtnode -l < temp/installers/bugs/nexe_single_unwrapped.bin
    failure in xtnode: exception of type AttributeError; 'list' object has no attribute 'items'

Expected: `only.js`.

Where: `refinery/units/formats/archive/xtnode.py:118`.

Suggested fix: unwrap only if the single value is itself a `dict`.

Rust: matches the reference (an error).

### 4. xtmacho: architectures without a name are extracted as `None`

What happens: `fa.cputype.name` is `None` for a CPU type that contains no member of the
`IntFlag` (e.g. 2 or 0x20), and `_pack(None, ...)` names the item with the string `None`; several
such items become `None.1`, `None.2`. Composite values get names like `vax|2` or
`vax|mc680x0|x32|33554432`, because `CPUType` is an `IntFlag` although CPU types are not flags.

    $ $PY xtmacho -l < temp/installers/bugs/macho_unknown_cpu.bin
    None.1
    None.2

Expected: a name derived from the number, e.g. `cpu-0x00000002`, and CPU types compared as
plain integers (an `IntEnum`).

Where: `refinery/units/formats/archive/xtmacho.py:9` (`class CPUType(IntFlag)`) and line 66.

Rust: matches the reference, including the naming of composite `IntFlag` values of Python 3.13
(`src/units/formats/archive/xtmacho.rs`, `cpu_type_name`).

## xtnsis

Inputs are in `temp/installers/nsis/corpus/` (`gen_*` built with the portable makensis 3.10 by
`temp/installers/nsis/gen.py`, `syn_*` derived from them by `temp/installers/nsis/mk.py`). With
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"` and
`C=temp/installers/nsis/corpus`:

### 1. xtnsis: opcodes from SectionSet on are decompiled as the wrong commands

What happens: for every NSIS 2/3 installer without the logging build option, the opcodes 63 and
higher are shifted down by one: `LockWindow on` becomes `GetFunctionAddress`, every
`SectionGetText`/`SectionSetFlags`/... becomes `WriteUninstaller`, `InstTypeSetText` becomes
`SectionSet...`. The script of a clean makensis 3.10 installer is also flagged `BadCmd=62`.

    $ $PY xtnsis setup.nsis < $C/gen_full_lzma_u.nsis | grep -n -m3 "GetFunctionAddress\|WriteUninstaller 2"
    297:  GetFunctionAddress
    298:  GetFunctionAddress
    483:  WriteUninstaller 2

Expected: `LockWindow on`, `LockWindow off`, `SectionGetText ...` (the script source is
`build/full_lzma_u.nsi`).

Where: `refinery/lib/nsis/archive.py:800-807`. `if code is Op.SectionSet` compares an `int` with
an enum member by identity and is never true; the remaining branches treat a build without the
log command as if it had one (`return Op.FromInt(code - 1)`). The enumeration `Op` already has
the layout of a build without `EW_LOG` (Log is moved to the end).

Suggested fix: for `self.type < NSType.Park1`, return `Op.FromInt(code)` when the log command is
not enabled, and translate only when it is (`code == Op.SectionSet` gives `Op.Log`, larger codes
`code - 1`).

Rust: matches the reference (`src/nsis/archive.rs`, `NsHeader::opcode`).

### 2. xtnsis: `SetCompressorDictSize` shows a value read from the wrong offset

What happens: the dictionary size of an LZMA archive is read three bytes after the property byte
instead of directly after it, so it mixes the high bytes of the size with the start of the
compressed data.

    $ $PY xtnsis setup.nsis < $C/gen_min_lzma_a.nsis | sed -n 5p
    SetCompressorDictSize 1024
    $ od -A d -t x1 -j 28 -N 9 $C/gen_min_lzma_a.nsis
    0000028 54 02 00 80 5d 00 00 80 00

Expected: `SetCompressorDictSize 8` (properties `5d`, dictionary size `00 00 80 00` = 8 MiB).

Where: `refinery/lib/nsis/archive.py:1111`, `reader.seekrel(3 + int(filter_flag))`.

Suggested fix: `reader.seekrel(1 + int(filter_flag))` (the check `B'\x5D\0\0' in preview[:4]`
should then also look for the property byte at index `int(filter_flag)`).

Rust: matches the reference (`src/nsis/archive.rs`, `lzmacheck` in `NsArchive::parse`).

### 3. xtnsis: the registers `$0`-`$9` are written as `$V0`-`$V9`

What happens: `_string_code_variable` renders the variable indices 0 to 9 as `$V0` to `$V9`, which
is not NSIS syntax (the indices 10 to 19 correctly become `$R0` to `$R9`).

    $ $PY xtnsis setup.nsis < $C/gen_min_lzma_a.nsis | grep -m1 -o '\$V0'
    $V0

Expected: `$0`.

Where: `refinery/lib/nsis/archive.py:546`, `return F'$V{index}'`.

Suggested fix: `return F'${index}'`.

Rust: matches the reference (`src/nsis/archive.rs`, `string_code_variable`).

### 4. xtnsis: Unicode installers with characters outside the BMP cannot be extracted at all

What happens: strings of Unicode installers are decoded one UTF-16 code unit at a time with
`chr`, so a surrogate pair becomes two lone surrogates. Encoding the script then fails and the
unit produces nothing, not even the files.

    $ $PY xtnsis -l < $C/gen_emoji_zlib_u.nsis
    failure in xtnsis: exception of type UnicodeEncodeError; utf-8

Expected: the listing of `$INSTDIR\readme.txt`, `setup.bin`, `setup.nsis`, and a script that
contains the emoji of the source (`build/emoji_zlib_u.nsi`).

Where: `refinery/lib/nsis/archive.py:673` and `705` (`string.write(chr(letter))`), failing in
`refinery/units/formats/archive/xtnsis.py:92` (`arc.script.encode(self.codec)`).

Suggested fix: combine surrogate pairs when reading Unicode strings (or collect the code units and
decode them with `utf-16le` and `surrogatepass`), and encode the script with
`errors='surrogatepass'` or `'replace'`.

Rust: matches the reference: the unit fails (`src/nsis/archive.rs`, `pychr` and `encode_utf8`).

### 5. xtnsis: LZMA archives with a dictionary size that is not 2^n or 3*2^(n-1) fail

What happens: LZMA streams are opened with `lzma.LZMAFile` in the automatic format detection, in
which liblzma only accepts LZMA-alone headers whose dictionary size is 2^n or 2^n + 2^(n-1). A
valid installer built with `SetCompressorDictSize 5` cannot be opened.

    $ $PY xtnsis -l < $C/gen_min_lzmas5_u.nsis
    failure in xtnsis: exception of type LZMAError; Input format not supported by decoder

Expected: `$INSTDIR\readme.txt`, `setup.bin`, `setup.nsis` (as for `gen_min_lzmas3_u.nsis`).

Where: `refinery/lib/nsis/archive.py:1335`, `lzma.LZMAFile(_stream, filters=None, format=None)`
on the stream that `LZMAFix` presents.

Suggested fix: `format=lzma.FORMAT_ALONE` for the stream without filter, which uses the
non-picky decoder.

Rust: matches the reference (`src/nsis/lzma.rs`, `alone`).

### 6. xtnsis: non-solid LZMA archives with the BCJ filter flag always fail

What happens: `PartsReader` gives each block to the decompressor as a `MemoryFile`, but
`NSISLZMAFile` reads the filter flag with `d.u8()`, which only `StructReader` has. The header
cannot be decompressed, and the error is reported as an unimplemented deflate variant.

    $ $PY xtnsis -l < $C/syn_pbcj1_many_lzma_u.nsis
    failure in xtnsis: exception of type NotImplementedError; This archive seems to use an
    NSIS-specific deflate algorithm which has not been implemented yet. Original error:
    'MemoryFile' object has no attribute 'u8'

The input is `gen_many_lzma_u.nsis` with every block recompressed as filter flag 1 + raw
LZMA1/x86 (`mk.py`, `parts_bcj`); the solid variant `syn_bcj1_many_lzmas_a.nsis` is extracted
correctly.

Expected: the nine files of `gen_many_lzma_u.nsis`.

Where: `refinery/lib/nsis/archive.py:1289` (`self._dc(MemoryFile(item.data))`) and `1322`
(`d.u8()`); the message comes from line 1176.

Suggested fix: `self._dc(StructReader(item.data))`, and a neutral message for header errors.

Rust: matches the reference (`src/nsis/archive.rs`, `decompress_part`).

### 7. xtnsis: nested shell-folder strings recurse without bound

What happens: a string table entry with a shell code whose index has bit 7 set is read from the
byte offset `index & 0x3F` of the table; when that string refers to itself, the decompiler
recurses until Python gives up.

    $ $PY xtnsis setup.nsis < $C/syn_shell_recursion.nsis
    failure in xtnsis: exception of type RecursionError; maximum recursion depth exceeded

The input is `gen_min_copy_a.nsis` with the string at table offset 32 replaced by `02 A0 01`
(shell code, index 0xA0 = offset 32) and the name string starting with the same bytes.

Expected: a placeholder such as `<ERROR>` for the recursive reference, and the rest of the
script.

Where: `refinery/lib/nsis/archive.py:519-523` (`_string_code_shell` calls
`_read_current_string` without a depth limit).

Suggested fix: pass a depth (or a set of visited offsets) and return `'<ERROR>'` on a cycle.

Rust: matches the reference: the unit fails after 100 nested levels (no legitimate nesting is
deeper than 64) (`src/nsis/archive.rs`, `MAX_STRING_DEPTH`).
