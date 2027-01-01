# Defects in the reference found while porting xt7z, xtrar, xtcab, xtace and xtzpaq

Reproductions use the oracle from `the repository root`: `oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py <unit>`.

<!-- from temp/arc1/7z/bugs.md -->

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`.

### 1. A next header beyond the data with a zero CRC raises a raw `EOF` and stops the search

What happens: when the signature header points to a next header that lies entirely outside the
data, the header view is empty, and its CRC is the CRC of no bytes, which is zero. If the archive
stores zero as the header CRC and a nonzero header size, the check passes and `reader.u8()` on
the empty view raises `refinery.lib.structures.EOF`. That is not an `SzCorruptArchive`, so
`xt7z.unpack` does not treat it as a damaged archive: the unit fails and never tries the valid
archive that follows in the input.

    $ python -c "import struct,zlib; h=bytearray(b'7z\xbc\xaf\x27\x1c\x00\x04'+bytes(4)+struct.pack('<QQI',0x1000,5,0)); struct.pack_into('<I',h,8,zlib.crc32(h[12:32])); open('eof.7z','wb').write(bytes(h)+open('temp/arc1/7z/corpus/single.7z','rb').read())"
    $ $PY xt7z < eof.7z
    failure in xt7z: exception of type EOF; Unexpected end of buffer; attempted to read 1 bytes, but got only 0.

What should happen: `SzCorruptArchive` for the first signature, then the archive at the second
signature is extracted (`only one file`).

Where: `refinery/lib/un7z/__init__.py:199-211` (`SzArchive._read_header`): the slice
`self._view[header_offset:header_end]` is shorter than `next_header_size` and nothing checks it.

Suggested fix: after slicing, `if len(header_view) != sh.next_header_size: raise
SzCorruptArchive('The next header lies outside the archive.')`, or wrap the `reader.u8()` call
like `parse_header` wraps `EOF`.

Rust: matches the reference (`src/units/formats/archive/seven/mod.rs`, `read_header`; the
`SzError::Eof` is not caught by the loop in `xt7z.rs`). Vectors with this input are in
`conformance/vectors/extra/xt7z.jsonl`.

### 2. A damaged first encrypted file makes xt7z discard the correct common password

What happens: without `-p`, `xt7z` tries the common passwords and accepts one only if the first
encrypted file decodes and passes its CRC (`first_decodable_encrypted_file`). When that one file
is damaged, the correct password fails with `SzChecksumMismatch` or a decoding error, every other
password fails as well, and the unit falls back to the unencrypted files: all encrypted files
are skipped with "Password required", even those that are intact.

    $ python -c "d=bytearray(open('temp/arc1/7z/corpus/pw_infected_many.7z','rb').read()); d[40]^=0xFF; open('dmg.7z','wb').write(d)"
    $ $PY xt7z -v < dmg.7z
    comment in xt7z: none of the default passwords worked; extracting the files that are not encrypted
    warning in xt7z: extraction failure for d0/f000.txt: Password required for encrypted archive.
    ... (no output)
    $ $PY xt7z -p infected < dmg.7z | wc -c
    6450

What should happen: the archive (made with `7z a -pinfected -ms=off`) is opened with `infected`;
only the damaged file fails, and with `-L` its partial data is extracted.

Where: `refinery/units/formats/archive/xt7z.py:67-75` and `:101-104`: a `SzCorruptArchive`
(including `SzChecksumMismatch`) from the probe counts as a wrong password.

Suggested fix: probe further encrypted files (from other folders) when the first one fails with
`SzChecksumMismatch`, or accept the password when the probe fails with a checksum mismatch, since
a wrong password almost never yields data that decodes but fails its checksum only.

Rust: matches the reference (`src/units/formats/archive/xt7z.rs`, `first_decodable_encrypted_file`).

<!-- from temp/arc1/rar/bugs.md -->

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`. The archives are in
`temp/arc1/rar/corpus/` (written by `temp/arc1/rar/rarwriter.py` through
`conformance/tools/arc1_rar_vectors.py`) or are printed by the reproduction scripts named below.

### 1. RAR 5 headers: extra fields are parsed past the end of the header

What happens: `_parse_extra50` reads extra records until the data runs out instead of until the
end of the extra area of the header. The header parser is handed the rest of the volume, so the
records are read from the packed data that follows the header. A stored member whose content
happens to look like an encryption record is taken as encrypted (likewise a hash record replaces
the checksum, a time record replaces the date):

    $ oracle/.venv/Scripts/python.exe -I temp/arc1/rar/repro_extra.py
    526172211a070100c51a33320301000012cf5b08220203072c062c20263ec15e7e022dcc0000...
    is_encrypted True crypt_method 5
    RarMissingPassword Password required for extraction.

    $ $PY xtrar < temp/arc1/rar/corpus/bug_extra_past_header.rar
    (14:30:34) warning in xtrar: missing password: plain.txt

What should happen: the member is not encrypted, and `xtrar` extracts its 44 stored bytes.

Where: `refinery/lib/unrar/headers.py:905` (`while raw.remaining() >= 2:` in `_parse_extra50`);
the reader covers the whole remaining volume (`parse_header50(remaining)`, line 1125, and the
decrypted remainder at line 1055).

Suggested fix: stop at the end of the header: `while raw.get_pos() + 2 <= header_size:` and reject
`field_size > header_size - raw.get_pos()`; or pass `data[:header_size]` to `RawHeaderReader`.

Rust: matches the reference (`src/units/formats/archive/rar/headers.rs`, `parse_extra50`).

### 2. Archives with encrypted headers: no common passwords, and RAR 5 ones fail silently

What happens: the common passwords are only tried for members, after the headers have been read
without a password. Headers encrypted with a common password are therefore never opened; a RAR 4
archive fails with `RarMissingPassword`, and a RAR 5 archive yields nothing and reports nothing,
because its main header (which carries the flag that `is_encrypted` reads) is itself encrypted:

    $ $PY xtrar < temp/arc1/rar/corpus/r4_encrypted_headers_infected.rar
    failure in xtrar: exception of type RarMissingPassword; Password required for extraction.
    $ $PY xtrar < temp/arc1/rar/corpus/r5_encrypted_headers_infected.rar
    (no output, no message)
    $ $PY xtrar -p infected < temp/arc1/rar/corpus/r5_encrypted_headers_infected.rar
    hidden in rar5
    second

What should happen: both archives are opened with the common password `infected`, as archives
whose members are encrypted with it are; at the least the RAR 5 archive should raise
`RarMissingPassword` like the RAR 4 one.

Where: `refinery/units/formats/archive/xtrar.py:52-55` (`RarFile(view, password=password)` and the
check `rar.is_encrypted and not password and not rar.entries`); `refinery/lib/unrar/__init__.py`
`is_encrypted` only looks at `RarMainHeader.is_encrypted`, which `parse_header50` always sets to
`False`, and for RAR 5 a `RarCryptHeader` is the sign of encrypted headers.

Suggested fix: treat `rar._crypt_header is not None` as encrypted headers, and when the headers are
encrypted and no password was given, retry `RarFile(view, password=pwd)` for each common password
until one yields entries without `RarInvalidPassword`.

Rust: matches the reference (`src/units/formats/archive/xtrar.rs`).

### 3. Recorded vectors depend on a patched list of common passwords (not a defect of the unit)

The recorded vectors `329ffc517b39`, `457c33bf6ef0` and `6934c010c695` in
`conformance/vectors/act/xtrar.jsonl` come from `TestJohnTheRipperRAR._run_jtr_test`, which sets
`unit.CommonPasswords = []` before running the unit. The unpatched unit finds the password
`password` and extracts one more member; the extra vectors `x7ada0b4aa08`, `x2ff2d64d2a4` and
`x33e908b55c3` hold the same inputs with the answers of the unpatched unit, and the Rust port
passes those. The three recorded vectors belong in `conformance/divergences.json`.

<!-- from temp/arc1/zpaq/bugs.md -->

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`. The archives are in
`temp/arc1/zpaq/corpus/` and are written by `conformance/tools/arc1_zpaq_vectors.py`, whose
arithmetic coder uses the predictor and ZPAQL machine of the reference itself. The vector IDs
refer to `conformance/vectors/extra/xtzpaq.jsonl`. File and line numbers are in
`refinery/units/formats/archive/xtzpaq.py`.

### B1. The post-processor (PCOMP) never sees the end of a segment

What happens: at the end of a segment, ZPAQ runs the PCOMP program once more with
A = 2^32-1 so that it can flush buffered output (the BWT and E8E9 post-processors of zpaq need
this). `PostProcessor.write` handles `c is None` with `if s == 5: c = -1` and then skips the
whole `elif` chain, so `z.run` is never called for the end of the segment. Any output that the
program writes at that point is lost.

    $ $PY xtzpaq < temp/arc1/zpaq/corpus/div_pcomp_eos_flush.zpaq
    failure in xtzpaq: exception of type RuntimeError; SHA1 mismatch
    $ $PY xtzpaq < temp/arc1/zpaq/corpus/div_pcomp_eos_flush_nosha.zpaq
    abc

What should happen: `abc!` for both (the program writes `!` when A > 255; the checksum of the
first archive is that of `abc!`).

Where: `xtzpaq.py:1057-1061` (`PostProcessor.write`).

Suggested fix: `if c is None: if s == 5: z.run(0xFFFFFFFF); elif s != 1: raise ...` and return.

Rust: deviates, runs PCOMP with A = 2^32-1 (`zpaq/mod.rs`, `PostProcessor::write`). Vectors
`x912989af791` (eos_flush), `x0a57fdccc74` (eos_noguard), `x8ca37b5301f` (eos_flush_nosha).

### B2. Compiled ZPAQL code is cached across blocks with different programs

What happens: `ZPAQL.execute_loop` compiles basic blocks and caches them in `_cpu_spec` keyed by
the address only. The cache lives as long as the `ZPAQL` object, and `clear()`/`read()` do not
reset it; the `Decompressor` keeps one machine for HCOMP and one for PCOMP for the whole
archive. When a later block has a different program at the same address, the old code runs.

    $ $PY xtzpaq < temp/arc1/zpaq/corpus/div_pcomp_cache.zpaq
    failure in xtzpaq: exception of type RuntimeError; SHA1 mismatch

The archive has two stored blocks, the first with PCOMP `a^= 1`, the second with `a^= 2`; the
second block is decoded with the first program. The same happens in a journaling archive whose
d blocks use another post-processor than its c/h/i blocks (`j_pcomp_keys.zpaq`, vector
`xaf3f8229d98`), which is the normal case for zpaq archives with methods 1 and 2, where the
LZ77 post-processor differs from block to block.

What should happen: two files `x` and `y`, both `abc`.

Where: `xtzpaq.py:450-475` (`execute_loop`), `xtzpaq.py:392-405` (`clear`).

Suggested fix: clear `self._cpu_spec` in `clear()` and in `read()`, or key the cache by
`(id of header, pc)`.

Rust: deviates, interprets the current program (`Zpaql::run`). Vectors `x1fb451fa0ba`,
`xaf3f8229d98`.

### B3. HCOMP memory (M, H, R) is not cleared at the start of a block

What happens: `ZPAQL.init` resizes `m`, `h` and `r` with `del a[n:]` and `extend(zeros)`, so
existing contents survive when a new block is started; libzpaq allocates fresh zeroed arrays and
the specification requires zeroed memory. The second modeled block of an archive therefore
starts with the context state of the first one and is decoded wrongly.

    $ $PY xtzpaq < temp/arc1/zpaq/corpus/div_hcomp_memory.zpaq
    failure in xtzpaq: exception of type RuntimeError; archive corrupted

The archive has two blocks with an order-1 CM model whose context byte is kept in M[0].

What should happen: two files, `one.txt` (`banana...a`) and `two.txt` (`xaxaxbxbxaxa...`).

Where: `xtzpaq.py:421-430` (`ZPAQL.init`).

Suggested fix: `self.m = bytearray(mlen)`, `self.h = array('I', bytes(4 * hlen))`,
`self.r = array('I', bytes(1024))`.

Rust: deviates, clears the memory (`Zpaql::init`). Vector `x801401e0031`.

### B4. ZPAQL instructions that wrap around raise instead

What happens: `m` is a `bytearray` and `h` an `array('I')`, and the instructions write Python
integers into them without wrapping:
- `++*B`, `--*B`, `++*C`, `--*C` (0x21, 0x22, 0x29, 0x2A) raise `ValueError` for 255+1 and 0-1;
- `++*D`, `--*D` (0x31, 0x32) raise `OverflowError` at 2^32-1 and 0;
- `!*D` (0x33, `h[d] = ~h[d]`) raises `OverflowError` for every value;
- `*B<>A`, `*C<>A` (0x20, 0x28) raise `ValueError` when A > 255; libzpaq swaps the low byte of A.

        $ $PY xtzpaq < temp/arc1/zpaq/corpus/div_vm_h_not.zpaq
        failure in xtzpaq: exception of type OverflowError; can't convert negative value to unsigned int
        $ $PY xtzpaq < temp/arc1/zpaq/corpus/div_vm_byte_underflow.zpaq
        failure in xtzpaq: exception of type ValueError; byte must be in range(0, 256)

What should happen: the PCOMP programs in these archives (`!*D` / `--*B`, then add the cell to A
and output it) produce three bytes each; for `div_vm_byte_overflow.zpaq` the output is `abc`.

Where: `xtzpaq.py:129-145` (`_cpu_defs` entries 0x20-0x33).

Suggested fix: `m[...] = m[...] + 1 & 255`, `h[...] = h[...] + 1 & 0xFFFFFFFF`,
`h[...] = ~h[...] & 0xFFFFFFFF`, and for the swap `m[b], a = a & 255, (a & ~255) | m[b]`.

Rust: deviates, wraps like libzpaq (`Zpaql::run`). Vectors `xb7a909e948a` (byte_underflow),
`xc1daa9faab1` (byte_overflow), `xc7a954035b1` (h_not), `x71f21963b5c` (h_underflow),
`x778efac79c5` (swap_wide); these archives have no checksums.

### B5. CM and SSE index their tables without the mask

What happens: CM uses `cr.cm[cr.cxt]` with `cxt = h[i] ^ hmap4`, and SSE uses
`cr.cm[cr.cxt]` with `cxt = (h[i] + c8) * 32 + ...`, both without reducing the index to the
table size. Contexts computed by HCOMP are usually 32-bit hashes, so a CM or SSE component with
a hashed context raises `IndexError` on the first byte (libzpaq masks the index; the training
code in `train` does reduce `cxt % len(cr.cm)`).

Reproduction: any archive whose HCOMP stores a value of 2^size or more into the context of a CM
component, for example the zpaq `-m4`/`-m5` configurations with hashed CM contexts. No vector:
the encoder of the generator uses the reference predictor and cannot produce such an archive.

Where: `xtzpaq.py:741-742` (CM), `xtzpaq.py:789-797` (SSE).

Suggested fix: `cr.cm[cr.cxt & (len(cr.cm) - 1)]`, and the same for `cxt + 1` in SSE.

Rust: deviates, masks (`Predictor::predict`). Untested against the reference.

### B6. MATCH indexes its history buffer without the mask

What happens: `cr.ht[cr.limit - cr.b]` and the comparisons in `update` use Python indices;
negative values happen to wrap like the mask as long as they are not below `-len`, but once the
buffer has wrapped around (more data than `2^cp[2]` bytes in a block), `limit - b` can exceed
the buffer and raise `IndexError`.

Reproduction: a block with a MATCH component and more data than its buffer size. No vector, for
the same reason as B5.

Where: `xtzpaq.py:759`, `xtzpaq.py:846-848`.

Suggested fix: mask every index into `cr.ht` with `len(cr.ht) - 1`.

Rust: deviates, masks. Untested against the reference.

### B7. Contexts are copied with a slice assignment that shrinks the array

What happens: after each byte, `self.h[:n] = self.z.h[:n]` copies the contexts. When H has
fewer than n entries (`hh` small), the right side is shorter and the assignment removes entries
from `self.h`; the contexts of later components are shifted and the next block raises
`IndexError` in `Predictor.init`. libzpaq reads `z.H(i)`, which masks the index.

Reproduction: a block with `hh = 0` and two components. No vector (B5).

Where: `xtzpaq.py:891`.

Suggested fix: `for i in range(n): self.h[i] = self.z.h[i & (len(self.z.h) - 1)]`.

Rust: deviates, masks.

### B8. ICM and ISSE contexts are not reduced to 32 bits

What happens: `self.find(cr.ht, cp[1] + 2, h[i] + 16 * self.c8)` adds without wrapping. For
tables with `cp[1] >= 23` the checksum byte `cxt >> sizebits & 255` then includes bit 32, and
the component looks up another slot than the encoder did whenever `h[i] + 16 * c8 >= 2^32`.
For hashed contexts that happens about once in 2^20 bits, so large archives with big ICM/ISSE
tables decode wrongly.

Where: `xtzpaq.py:746`, `xtzpaq.py:783`.

Suggested fix: `(h[i] + 16 * self.c8) & 0xFFFFFFFF`.

Rust: deviates, wraps. Untested against the reference (it needs tables of 2^29 bytes).

### B9. A large fragment ID fills a list with billions of entries

What happens: the fragment table is a list that is grown with `frag.append(B'')` up to the
fragment ID of a d block (or h block with `-i`); IDs go up to 2^32-1. A d block named
`jDC20231120132342d4000000000` makes the reference append four billion items (hang, then
`MemoryError`).

Where: `xtzpaq.py:1413-1414`, `xtzpaq.py:1440-1441`.

Suggested fix: use a dict for the fragments.

Rust: deviates, keeps a sparse map and the virtual length of the list. No vector (the oracle
would hang).

<!-- from temp/arc1/bugs_cab_ace.md -->
### ACE: an LZ77_DELTA block of length zero makes the reference hang

What happens: `acefile.ACE.decompress_blocked` never terminates for a member of an ACE 2.0
archive whose stream switches into the DELTA mode with `delta_dist > 0` and `delta_len == 0`.
The block loop produces an empty chunk, `producedsize` never grows, and the loop repeats forever;
`xtace` hangs on a 105-byte input.

    oracle/.venv/Scripts/python.exe -I temp/arc1/ace/hang.py      # writes temp/arc1/ace/delta_hang.ace
    timeout 20 oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py xtace < temp/arc1/ace/delta_hang.ace
    -> exit status 124 (killed by the timeout)

(`temp/arc1/ace/hang.py` uses `conformance/tools/arc1_acewriter.py`; the file is a valid
archive with one member `hang.bin` whose first symbol is the type code with mode 1, distance 4,
length 0.)

What should happen: a `CorruptedArchiveError` for the member, which `xtace` reports as an
extraction failure.

Where: `refinery/lib/thirdparty/acefile.py:2218-2253` (`if mode.mode == ACE.MODE_LZ77_DELTA:`).

Suggested fix: `if mode.delta_len == 0: raise CorruptedArchiveError("empty DELTA block")` right
after the mode is taken over, or generally raise when a block produced no output and no next mode.

Rust: deviates; the member fails with "the DELTA mode of the ACE compression has no data"
(`src/units/formats/archive/ace/mod.rs`, `AceError::Hang`).

### ACE: a SOUND block that has to produce fewer than four more bytes makes the reference hang

What happens: `Sound.read` produces `want_size & 0xFFFFFFFC` samples. When the stated size of a
member leaves fewer than four bytes for a SOUND block (the size is not a multiple of four after
the start of the SOUND data), every further call returns an empty chunk without a mode change,
and `decompress_blocked` loops forever.

    oracle/.venv/Scripts/python.exe -I temp/arc1/ace/hang.py      # writes temp/arc1/ace/sound_hang.ace
    timeout 20 oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py xtace < temp/arc1/ace/sound_hang.ace
    -> exit status 124

(the member decodes 64 bytes in SOUND_8 mode; its header states 66.)

What should happen: a `CorruptedArchiveError` for the member.

Where: `refinery/lib/thirdparty/acefile.py:1792-1813` (`Sound.read`) together with the block loop
at `acefile.py:2203-2331`.

Suggested fix: in `Sound.read`, raise `CorruptedArchiveError` if `want_size < 4`, or let the block
loop raise when a block produced nothing and no next mode was read.

Rust: deviates; the member fails with "the SOUND mode of the ACE compression cannot produce the
end of the file".

### CAB: a file entry whose folder index is out of range crashes the unit with IndexError

What happens: `Cabinet.process` indexes the folder list of the disk with the folder index of the
file entry without a check; an entry that names a folder that does not exist raises a bare
`IndexError`, so `xtcab` fails for the whole cabinet instead of reporting that one entry.

    oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py xtcab < temp/arc1/cab/badindex.cab
    (13:58:38) failure in xtcab: exception of type IndexError; list index out of range

(`badindex.cab` is a `makecab` cabinet with one MSZIP folder and one file whose `iFolder` field
was set to 5.)

What should happen: a `CabVolumeCorrupt` (or the entry is listed and fails when it is read, as
`CabFile._missing_folder` already provides for).

Where: `refinery/lib/cab.py:432`, `file.folder = folders[file.index]`.

Suggested fix: `if not 0 <= idx < len(folders): file.folder = None; continue`-style handling
(keep `folder = None` so that `extractor()` returns `_missing_folder`), with the has-prev /
has-next special indices resolved as now.

Rust: matches the reference (`Error::Index`, `src/units/formats/archive/cab/mod.rs`,
`Cabinet::process`).

### CAB: the log message of xtcab chooses the plural by the number of cabinet sets

What happens: `processing CAB with 1 disks` for one disk of one set is avoided, but a set of four
disks is logged as `processing CAB with 4 disk`, and two single-disk sets as `... 2 disks`
only by accident: the plural suffix is `"s" * (1 - one)`, where `one` says whether there is one
cabinet *set*, not one disk.

    (any cabinet set of several disks in one frame, e.g. the stream vectors of xtcab with -v)

Where: `refinery/units/formats/archive/xtcab.py:26`.

Suggested fix: `disk{"s" * (len(arc) != 1)}`.

Rust: matches the reference (`src/units/formats/archive/xtcab.rs`).
