# Python defects found while porting the compression group

Sections come from the parallel work packages; helper repro scripts referenced below live in temp/compression/.

# Python defects found by fork A (aplib, blz, jcalg, lzjb, lzw, pkw, szdd, nrv2*, qlz)

All commands are run from `the repository root` with
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`.
The oracle imports the compiled Cython modules (`refinery/lib/fast/*.pyd`), so for `aplib`,
`blz`, `lzjb`, `lzw` and `pkw` the `.pyx` file is what runs, not the `.py` file next to it.

Round trips `decompress(compress(x)) == x` were checked with the oracle for `aplib`, `blz`
and `lzjb` on 15 fixed inputs (empty, 1 byte, text, zeros, incompressible, few KB) and on
about 150 random structured inputs per unit: no failure, apart from item 3.

## 1. qlz: the short header reads the decompressed size from the wrong byte

`refinery/units/compression/qlz.py:28`

A QuickLZ packet with the short (3 byte) header is: flags, compressed size, decompressed
size. The unit takes `size = source[3]`, which is the first byte of the payload (the low
byte of the first control word), instead of `source[2]`. Every compressed short-header
packet is decoded to the wrong length.

    printf '4d120b0000008048656c6c6f20576f726c64' | xxd -r -p | $PY qlz | xxd
    (no output: an empty chunk)

The packet is level 3, short header, decompressed size 0x0b, one control word `80000000`
and the eleven literals `Hello World`. The same packet with the long header works:

    printf '4f180000000b0000000000008048656c6c6f20576f726c64' | xxd -r -p | $PY qlz
    Hello World

Expected: `Hello World` for both. Suggested fix: `size = source[2]`.
The Rust port reproduces the reference.

## 2. blz: out-of-bounds read of the verbatim byte

`refinery/lib/fast/blz.pyx:87` (`out_buf[0] = src[verbatim_offset]`, bounds checks are off);
reached from `refinery/units/compression/blz.py` `_decompress_chunk`.

When the data ends right after the header (or right after a chunk of the modified format),
the first byte of the chunk is read one position past the end of the buffer. The unit passes
a `bytes` object, so in practice this reads its terminating NUL and "decompresses" a byte
that is not in the input; with another buffer type it is an uncontrolled read.

    printf '626c7a1a0000000100000000000000000000000100000000' | xxd -r -p | $PY blz | xxd
    00000000: 00                                       .

The input is a 24 byte header that announces one byte of output, and nothing else.
The pure Python version (`refinery/lib/fast/blz.py:40`) raises `IndexError` here.
Expected: an error (unexpected end of input). Suggested fix: check
`verbatim_offset < end` before the read and raise `EOFError`.
The Rust port returns the zero byte like the reference.

## 3. blz: cannot compress empty input; a declared size of zero still yields one byte

`refinery/units/compression/blz.py:111`, `refinery/lib/fast/blz.pyx:87-90`

    printf '' | $PY blz -R
    failure in blz: exception of type EOF; Unexpected end of buffer; attempted to read 1 bytes, but got only 0.

`aplib -R` and `lzjb -R` return an empty chunk for empty input. In the other direction the
first byte is always copied before the size is looked at, so a header with `dst_count = 0`
gives one byte:

    printf '626c7a1a00000001000000000000000000000000000000004142' | xxd -r -p | $PY blz
    A

Expected: empty input compresses to a header with zero counts, and such a stream
decompresses to nothing. Suggested fix: return early when the size is zero, in both
directions. The Rust port reproduces the reference.

## 4. blz: sizes of the modified header above 32 bits escape as OverflowError

`refinery/units/compression/blz.py:78-80` passes the 64 bit sizes of the modified header to
`blz_decompress_chunk(..., uint32_t size, ...)` (`refinery/lib/fast/blz.pyx:43`).

    printf '0000000000000000000000000200000000000000010000004800' | xxd -r -p | $PY blz
    failure in blz: exception of type OverflowError; Python int too large to convert to C unsigned long

Expected: the sizes are 64 bit by the header layout, so either support them (`uint64_t` /
`Py_ssize_t`) or reject them with a `ValueError`. Minor.

## 5. Pure Python fallbacks behave differently from the compiled modules

`refinery/lib/fast/aplib.py:180`, `refinery/lib/fast/pkware.py:13,31,76`,
`refinery/lib/fast/blz.py:40`

Called directly (the `.py` files loaded with importlib next to the compiled modules):

    aplib_compress(b'')                      compiled: bytearray(b'')    python: IndexError
    pkware_decompress(b'\x00')               compiled: ValueError('PKWARE stream is too short...')   python: IndexError
    pkware_decompress(bytes.fromhex('0004820f'))        compiled: bytearray(b'\xc1')   python: PKWareError('')
    pkware_decompress(bytes.fromhex('000482ff0000'))    compiled: PKWareError('Back-reference offset 4 exceeds output position 1.')   python: PKWareError('')
    pkware_decompress(bytes.fromhex('00040100000000'))  compiled: ValueError('Back-reference offset 1009 exceeds output position 0.')  python: PKWareError('')
    blz_decompress_chunk(b'', 1, 0, 1)       compiled: (bytearray(b'\x00'), 1)   python: IndexError

The Python `pkware_decompress` treats a stream that ends without the end marker as an error
(`EOFError` with an empty message), the compiled one returns the output; and for a
back-reference before the start of the output the Python version does not raise at all in
some cases, because `output[start:cursor]` with a negative `start` silently slices from the
end. Whoever runs without the compiled extensions gets different results for the same
input. Suggested fix: make the `.py` versions follow the `.pyx` versions. The Rust port
follows the compiled modules.

## 6. jcalg: a literal before the literal size was set crashes with TypeError

`refinery/units/compression/jcalg.py:66,74`

`literal_bits` starts as `None` and is only set by the "literal size" command, so a stream
that begins with a literal calls `flags.read(None)`:

    printf 'ffffffffffffffffffffffff' | xxd -r -p | $PY jcalg
    failure in jcalg: exception of type TypeError; unsupported operand type(s) for -=: 'int' and 'NoneType'

Expected: either the defaults of the format (8 literal bits, offset 0) or a clean
`ValueError`. As a side effect `BitBufferedReader.read(None)` first consumes a whole 32 bit
word (`collect(None)` falls back to `bits_per_read`) before it fails.
The Rust port fails at this point too (as an error, which is all the two have in common).

Cosmetic, same file, line 37: the warning "header size was {size}, but only {len(data)}
bytes were decompressed" prints the length of the compressed input, not of the output.

## 7. nrv2b / nrv2d / nrv2e: the `bits` argument is not validated, and every error is retried as "length prefixed"

`refinery/units/compression/nrv.py:14,28`, `refinery/lib/decompression.py:198`

`bits` is passed on unchecked: `0` raises `ZeroDivisionError` in `BitBufferedReader.collect`,
a value that is not a multiple of 8 raises `ValueError` from `StructReader.read_integer`, a
negative one trips an `assert`. Because `process` retries on any exception with the first
four bytes taken as a length prefix, the first of these is even swallowed:

    printf '00000000' | xxd -r -p | $PY nrv2b 0
    (no output: an empty chunk, no error)

Expected: an argument error when the unit is built. The same `except Exception` also means
that a truncated or corrupt stream is always reported with the error of the second attempt
(a stream that was misread from byte 4 on), never with the real one, and that partial output
is lost. The Rust port reproduces the behaviour (codec sizes above 64 bits are not
implemented there).

Note for both `nrv2*` and `jcalg`: match lengths and offsets are unbounded Python integers,
and nothing limits the output. A few dozen bytes of corrupt input can make the unit build
an output of hundreds of megabytes (seen with random mutations of short `nrv2b` streams:
about 220 mutated inputs of at most a few KB produced 300 MB of output in total). This is inherent to the formats, but a `--limit`-like guard
would help when the units are used by `decompress`. The Rust port refuses single copies
above 2 GiB.

# Python defects found by fork B (flz, huffman, lzf, lzg, lznt1, lzo, lz4, lzip)

All of them are reproduced by one script (run from `the repository root`):

    oracle/.venv/Scripts/python.exe -I temp/compression/bugs-b-repro.py

The output lines quoted below are from that run.

## 1. lzip: a member that ends on a dictionary boundary (or is empty) fails with UnboundLocalError

- Output: `lzip empty member -> UnboundLocalError cannot access local variable 'b' where it is not associated with a value`,
  `lzip 4096 bytes -> UnboundLocalError ...` (dictionary size 4096), while `lzip 4095 bytes -> 4095 bytes`.
- Expected: empty output / the 4096 bytes. Any valid member whose size is a multiple of the dictionary size is rejected.
- Where: `refinery/units/compression/lzip.py:199-204`, `MemberDecoder.flush_data`: `b` is only assigned when
  `self.pos > self.stream_pos`, but `self.output.write(b)` is executed unconditionally.
- Fix: move `self.output.write(b)` into the `if` block.
- Rust: deviates, decodes such members correctly (the reference crashes).

## 2. lzip: a wrong CRC in the trailer fails with AttributeError instead of a warning

- Output: `lzip wrong crc -> AttributeError 'MemberDecoder' object has no attribute 'crc'`.
- Expected: a warning and the decompressed data (`Hello World`), like for the two size checks next to it.
- Where: `refinery/units/compression/lzip.py:359`, the message formats `decoder.crc`; the attribute is `decoder.crc32`.
- Fix: `{decoder.crc32:08X}`.
- Rust: deviates, returns the data (the reference crashes).

## 3. lzo: a stream that starts with a single literal (first byte 0x12) is rejected

- Output: `lzo 0x12 A -> LZOError Distance 17488 > bufsize 0`, while `lzo 0x13 AB -> 2 bytes b'AB'`.
- Expected: `A`. In the LZO1X stream format (kernel `Documentation/staging/lzo.rst`), a first byte of 18..21 copies
  0..3 literals (`byte - 17`); only 17 is special. The unit therefore cannot decompress LZO output for 1-byte inputs and
  any stream that begins with exactly one literal.
- Where: `refinery/units/compression/lzo.py:200`, `elif first <= 0x12: src.seekrel(-1)`.
- Fix: `elif first <= 0x11:` (so that 0x12 takes the `first <= 0x15` branch with state 1).
- Rust: matches the reference.

## 4. lzo: the M1 match after a long literal run tests the wrong state

- Output: `lzo M1 after long literal run: tail b'\xff\xff' expected b'\xff\x00\x01'`.
- Expected: after a literal run of 4 or more bytes (state 4), an instruction below 0x10 copies 3 bytes from distance
  `(H << 2) + D + 2049`. The unit assigns `state = instruction & 3` first and then tests `if state >= 4`, which can never
  be true, so it always copies 2 bytes from distance `(H << 2) + D + 1`. This is very likely the reason for the failures
  with `lzop -9` output that the docstring of the unit mentions.
- Where: `refinery/units/compression/lzo.py:216-226` (test at line 222).
- Fix: remember the previous state (`long_literal = state >= 4`) before overwriting `state` and test that.
- Rust: matches the reference.

## 5. lzo: block headers of lzop files are parsed wrongly unless exactly F_ADLER32_D (or F_CRC32_D) is set

- Output: `lzop F_ADLER32_D -> 35 bytes` but `lzop no checksums -> EOF ...`, `lzop F_ADLER32_D|F_ADLER32_C -> EOF ...`,
  `lzop stored block -> EOF ...`.
- Expected (lzop.c): after `dst_len` and `src_len` follow `d_adler32` if F_ADLER32_D, `d_crc32` if F_CRC32_D, and, only
  if `src_len < dst_len`, `c_adler32` if F_ADLER32_C and `c_crc32` if F_CRC32_C. A block with `src_len == dst_len` is
  stored and must be copied, not decompressed. The unit always reads one checksum, reads another one for each *_C flag
  regardless of whether the block is compressed, and decompresses stored blocks.
- Where: `refinery/units/compression/lzo.py:41-57` (`LZOChunk.__init__`) and `lzo.py:274-276` (no stored-block case).
- Fix: read the checksums by the four flags as above; copy the data when `src_len >= dst_len`.
- Rust: matches the reference.

## 6. lzo: the checksum of the extra header field is computed over no data

- Output: `lzop extra field, checksum 1 -> 35 bytes` but `lzop extra field, adler32 of field -> EOF ...`.
- Expected: the checksum covers the extra field; a file with a correct checksum must be accepted. The unit only accepts
  the value 1 (Adler-32 of nothing) or 0 with F_H_CRC32, and otherwise falls back to raw stream decompression.
- Where: `refinery/units/compression/lzo.py:127-134`: `StreamDetour(reader, 0)` followed by
  `reader.read(detour.whence)`; `whence` is `io.SEEK_SET == 0`, so nothing is read.
- Fix: checksum the bytes of the extra field (length word and data), e.g. remember the offset before reading it.
- Rust: matches the reference.

## 7. lznt1: chunk sizes above 0x1000 are accepted with -R but produce streams the unit cannot read

- Output: `lznt1 ('-R', '-c', '0x2000') -> 5122 bytes`, then `lznt1 () -> 0 bytes`, `round trip equal: False`
  (5120 incompressible bytes).
- Expected: an error for `--chunk-size` above 0x1000 (the size field of a chunk header has 12 bits), or clamping. The
  header is built as `flags | (len - 1)`, so larger sizes spill into the flag bits; for compressible chunks the
  offset/length split also overflows.
- Where: `refinery/units/compression/lznt1.py:125-139` (`reverse`), argument at `lznt1.py:163-168`.
- Fix: `Arg.Number('-c', bound=(1, 0x1000))`; this also turns the `struct.error` for a chunk size of 0 into a clean
  command line error.
- Rust: matches the reference for sizes above 0x1000; a chunk size of 0 or less is an error.

## 8. lznt1: the truncation check compares against the whole input, not the remaining bytes

- Output: `truncated stream: lznt1 () -> 4120 bytes` for a two-chunk stream cut by 1000 bytes: no error, no warning.
- Expected: a partial result, as intended by the message "chunk header indicates size ..., but only ... bytes remain".
- Where: `refinery/units/compression/lznt1.py:151`, `if size + 1 >= len(data)`.
- Fix: `if offset + size > len(data)`.
- Rust: matches the reference.

# Python defects found while porting zl, bz2, lzma, zstd, brotli (fork C)

All reproductions run from `the repository root` with
`PY=oracle/.venv/Scripts/python.exe` and `P=conformance/tools/pyunit.py`.

## 1. lzma: the unit cannot decompress its own raw output (`-r`)

`lzma -r -R` writes a bare LZMA2 chunk stream (liblzma `FORMAT_RAW`, no properties byte).
`lzma.process` ignores the switches `-r`, `-a` and `-x` completely: it first tries the automatic
decoder (xz / lzma-alone) and then searches for a properties header (5 bytes LZMA1 or 1 byte
LZMA2) in the first bytes of the data. A raw LZMA2 stream starts with a chunk control byte, so
neither path can ever succeed, except for the empty input (`00`).

```
$ printf 'The quick brown fox' | $PY -I $P lzma -r -R | $PY -I $P lzma -r
failure in lzma: exception of type ValueError; unable to find an LZMA stream
```

For a 2000 byte input of zeros the result is even a wrong partial result:
`RefineryPartialResult: Compression failed at offset 13: Corrupt input data` with 18 bytes.

Expected: `lzma -r` decompresses what `lzma -r -R` produced (the invertibility that the unit
claims by implementing `reverse`). Location: `refinery/units/compression/lz.py:99` (`_process`
never looks at `self.args.raw`) and `:61` (`reverse`). Suggested fix: when `-r` is given, decode
with `LZMADecompressor(FORMAT_RAW, filters=[{'id': FILTER_LZMA2, 'preset': level}])` (plus the
delta filter if `-d` is given); or make `reverse` prepend the LZMA2 dictionary size byte so that
the header search finds the stream.

## 2. lzma: `filter=filter` passes the builtin to the argument table

`refinery/units/compression/lz.py:57`: `super().__init__(filter=filter, raw=raw, ...)`. There is
no parameter `filter`; the name resolves to the Python builtin `filter`, which is stored as a unit
argument. Harmless at run time, but clearly unintended. Suggested fix: drop `filter=filter`.

## 3. lzma: error message says "Compression failed" for a decompression error

`refinery/units/compression/lz.py:93`: `F'Compression failed at offset {offset}: {e!s}'` is raised
while decompressing. Suggested fix: "Decompression failed ...".

## 4. zl: empty input raises IndexError

```
$ printf '' | $PY -I $P zl
failure in zl: exception of type IndexError; bytearray index out of range
```

`refinery/units/compression/zl.py:69`: `data[0] == 0x78` is evaluated without checking that the
input is not empty. Expected: a regular error ("Could not detect any zlib stream.") or an empty
output, not an IndexError. Suggested fix: `data[:1] == B'\x78'`. (The Rust port matches the
reference and fails as well.)

## 5. zl: `-w 8` is offered but fails for raw and gzip output

The option is declared as `Arg.Number('-w', bound=(8, 0XF))`, but zlib does not support a
256 byte window for raw deflate or gzip:

```
$ printf 'AAAA...A' | $PY -I $P zl -R -w 8
failure in zl: exception of type ValueError; Invalid initialization option
$ ... zl -R -w 8 -g      -> same error
$ ... zl -R -w 8 -z      -> works, but the header announces a 512 byte window (18 d3 ...)
```

Location: `refinery/units/compression/zl.py:19` (bound) and `:104` (`zlib.compressobj`).
Suggested fix: bound `(9, 15)` for compression, or map 8 to 9 like zlib does for the zlib
wrapper. (The Rust port matches the reference: error for raw/gzip, window 9 for zlib.)

## 6. zl: a truncated stream is returned as a complete result

In the default (non-lenient) mode a truncated stream is silently accepted: `_decompress_data`
leaves its loop when the input is used up although `zl.eof` is false, and `process` emits the
output without any error or warning.

```
T = b'The quick brown fox jumps over the lazy dog. ' * 20          # 900 bytes
c = zl -z -R (T)                                                   # 61 bytes
zl (c[:30])  ->  one output of 27 bytes, no error, no partial result
```

Location: `refinery/units/compression/zl.py:31-45` (`while not zl.eof` ... `if not memory or
consumed == 0: break`). Expected: `RefineryPartialResult` when the decompressor did not reach the
end of the stream. Suggested fix: after the loop, `if not zl.eof: raise
RefineryPartialResult('incomplete stream', result)` (or at least a warning). The Rust port
matches the reference.

## 7. zstd: everything after the first frame is dropped without notice

`zstd.process` uses `pyzstd.ZstdDecompressor`, which stops at the end of the first frame. Further
frames (a valid multi-frame file) and any other trailing data are silently discarded; a leading
skippable frame gives an empty output and hides the real frame behind it.

```
$ (printf 'first' | $PY -I $P zstd -R; printf 'second' | $PY -I $P zstd -R) | $PY -I $P zstd
first
```

Recorded vectors: `502a4d1804000000deadbeef` + a valid frame gives the empty output.
Location: `refinery/units/compression/zstd.py:12-17`. Expected: `firstsecond` (the zstd format
defines the concatenation of frames, `pyzstd.decompress` handles it), and a partial result or
warning for trailing garbage (`zd.unused_data`). Suggested fix: use
`pyzstd.EndlessZstdDecompressor`, or loop over frames and report `unused_data`. The Rust port
matches the reference.

# Python defects found while porting `lzx` and `mscf` (fork D)

All reproductions use the oracle interpreter `oracle\.venv\Scripts\python.exe -I`.
The scripts that produced the inputs are in `temp\compression\wtd\scratch`
(`gen_lzx.py`, `gen_mscf.py`, `bugs*.py`).

## 1. `lzx`: a complete stream is reported as a failure

A stream that ends exactly where its last block ends cannot be decompressed without an error.
The unit calls `LzxDecoder.decompress` without an expected size; in that mode the decoder only
returns from inside a block (when an uncompressed block has no more input, or when the bit
reader ran past the end while a compressed block still expects output). When the last block is
complete, the loop reads another block header from the `0xFFFF` padding of the bit reader and
raises. The whole output is then only available as a partial result with `-L`.

Reproduction (one uncompressed block with the payload `ABCD`):

    python -I -c "from refinery.units.compression.lzx import lzx; lzx().process(bytearray.fromhex('0030400001000000010000000100000041424344'))"
    refinery.lib.exceptions.RefineryPartialResult: Unknown block type 7.      (partial=b'ABCD')

The same happens after a complete verbatim block (`While reading table: The symbol 4294967295
exceeded the maximum value 19.`) and after an odd-sized uncompressed block whose padding byte
is the last byte of the input (`Unknown block type 7.`).

Expected: `b'ABCD'` is returned.

Where: `refinery/lib/seven/lzx.py:368-373` (`_decompress`, the loop calls `read_tables` without
checking for the end of the input; same code in `lzx.pyx:638-644`), used by
`refinery/units/compression/lzx.py:22`.

Suggested fix: in the mode without an expected size, return when `_unpack_block_size == 0`
and the bit reader has no input left (`get_remaining_bytes() == 0` and only padding bits in the
buffer), before `read_tables` is called.

Rust matches the reference (the partial result is the same).

## 2. `lzx`: the compiled decoder loses the output of the current block in a partial result

`lzx.pyx` keeps the output position in a local variable and writes it back to `self._pos` only
before `read_tables` and on the regular exits. When an error is raised inside a block,
`get_output_data()` therefore returns the output up to the start of that block only. The pure
Python module `lzx.py` updates `self._pos` as it goes and returns everything that was decoded.
For a single block the compiled decoder has nothing, so the unit raises the plain error instead
of a `RefineryPartialResult`.

Reproduction (a verbatim block `Hello World` followed by a match with a distance that is too
large; the input is the line `B` printed by `scratch/bugs2.py`, the script `scratch/bugs3.py`
runs both modules on it):

    python -I scratch/bugs3.py
    B compiled OutOfBounds While reading compressed block: The replay data distance 254 exceeded the maximum value 11. | get_output_data: b''
    B pure OutOfBounds While reading compressed block: The replay data distance 254 exceeded the maximum value 11. | get_output_data: b'Hello World'

Expected: both return `b'Hello World'` as the partial output.

Where: `refinery/lib/seven/lzx.pyx:636-753` (`pos` is local; errors at lines 640, 654, 658, 669,
680, 695, 702, 720, 729, 731 are raised without `self._pos = pos`).

Suggested fix: wrap the loop in `try/finally` that stores `self._pos = pos` (and the repeat
offsets), or assign before each `raise`.

Rust matches the compiled reference; the place is marked in `lzx.rs` (`Decoder::pos`).

## 3. `lzx`: E8 translation sizes of 2^31 and above behave differently in the compiled decoder

`_x86_filter` is declared as `cpdef void _x86_filter(data, int size, int processed_size, int
translate_size)` and is called with the `uint32_t` field `_x86_translate_size`. A size of
0x80000000 or more becomes negative, so `v < translate_size` is never true and nothing is
translated. The pure Python module compares against the unsigned value and translates.

Reproduction (`scratch/bugs4.py`; translation size 0x80000000, payload `90*5 E8 10 00 00 00 90*20`
in an uncompressed block):

    python -I scratch/bugs4.py
    compiled 9090909090e8100000009090909090909090909090909090909090909090
    pure     9090909090e80b0000009090909090909090909090909090909090909090

Expected: the same result from both; 7-Zip uses an unsigned 32 bit size, so the pure module is
right.

Where: `refinery/lib/seven/lzx.pyx:75` (signature) and `:495` (call).

Suggested fix: declare `processed_size` and `translate_size` as `uint32_t` and compare as in
7-Zip (`if v >= pos and (v < 0 or <uint32_t>v < translate_size)` with the appropriate casts).

Rust matches the compiled reference.

## 4. `mscf lzms`: a raw LZMS stream can practically never be decompressed

Without a header the output size is unknown and `_decompress_lzms` guesses `len(src) * 16`.
`lzms_decompress` decodes until exactly that many bytes exist, so after the real end of the
data it keeps decoding from exhausted input and fails; the bytes that were decoded correctly
are discarded (no partial result). Only a stream whose output is exactly 16 times its size
would work.

Reproduction (raw LZMS stream of `Hello, World! ` x3 made by the Windows Compression API with
`COMPRESS_ALGORITHM_LZMS | COMPRESS_RAW`):

    python -I -c "from refinery.units.compression.mscf import mscf; mscf('lzms').process(bytearray.fromhex('6b0370c90000e0962021646c726f57202c6f6c6c6548'))"
    RuntimeError: LZMS: LZ offset 178 exceeds position 14

The same stream inside a container with a header (which states the size) is decompressed:
`0a51e5c01800850529000000000000002900000000000000160000006b0370c90000e0962021646c726f57202c6f6c6c6548`
gives `b'Hello, World! Hello, World! Hello, World!'`.

Expected: either an option for the output size of a raw stream, or at least a
`RefineryPartialResult` with what was decoded before the first impossible item.

Where: `refinery/units/compression/mscf.py:144-151`, `refinery/lib/lzms.py:697-776`.

Rust matches the reference.

## 5. `mscf`: the size error names the chunk size of the header instead of the expected size

    raise RuntimeError(F'decompressed output had unexpected size {written} instead of {chunk_size}')

The check is `written != target` with `target = min(chunk_size, final_size - len(writer))`, but
the message prints `chunk_size`.

Reproduction (MSZIP container whose header states 175 bytes, chunk size 32768, while the chunk
holds 180 bytes):

    python -I -c "from refinery.units.compression.mscf import mscf; mscf().process(bytearray.fromhex('0a51e5c018000002af00000000000000008000000000000033000000434b0bc94855282ccd4cce56482aca2fcf5348cbaf50c82acd2d2856c82f4b2d5228014ae72456552aa4e4a7eb29840c0ec500'))"
    RuntimeError: decompressed output had unexpected size 180 instead of 32768

Expected: `... unexpected size 180 instead of 175`.

Where: `refinery/units/compression/mscf.py:127`. Suggested fix: print `target`.

Rust prints the same text as the reference.

## Observations that are not reproducible defects

- `refinery/lib/fast/xpress.pyx:300`: `decode_table` is an uninitialised stack array of
  4096 entries and is indexed with `sym + bits` without a bounds check. With a complete code
  (the only kind that `_make_decode_table` accepts besides the empty one, which is rejected
  before) every entry that can be reached is written, so no garbage is read; a `memset` would
  make that independent of the proof.
- `refinery/lib/fast/xpress.pyx` `_replay`: a match length of up to 2^32 from the input is
  passed to `reserve` when the output size is unknown, so a short raw XPRESS stream may ask
  for gigabytes (not tried). The Rust port refuses replays above 2^31 bytes with an error.

# Defects in refinery/lib/id.py (found while porting get_structured_data_type for `decompress`)

Reproduction script for all of them: `temp\compression\wte\scratch\bugs.py`, run as

    oracle/.venv/Scripts/python.exe -I temp/compression/wte/scratch/bugs.py

Output:

    ELF64 little endian -> ELF/64/BE
    Mach-O 64 little endian -> MachO/64/BE
    truncated PE -> IndexError: bytearray index out of range
    truncated ICO -> ValueError: not enough values to unpack (expected 4, got 2)
    truncated JPG -> IndexError: index out of range
    truncated .NET -> IndexError: index out of range
    PK at 0x1000, no signature at 0 -> None
    same with a BZh prefix -> ZIP

## 1. 64-bit little endian ELF is reported as big endian

- `get_elf_type(b'\x7FELF\x02\x01\x01' + bytes(0x39))` returns `Fmt.ELF64BE`.
- Expected: `Fmt.ELF64LE` (EI_CLASS = 2, EI_DATA = 1).
- refinery/lib/id.py:484-485: the branch `abo == B'\x02\x01'` returns `Fmt.ELF64BE`.
- Fix: return `Fmt.ELF64LE` there.
- The Rust port only needs the truthiness, so it is not affected.

## 2. 64-bit little endian Mach-O is reported as big endian

- `get_macho_type(struct.pack('<II', 0xFEEDFACF, 0x01000007) + bytes(56))` returns `Fmt.MACHO64BE`.
- Expected: `Fmt.MACHO64LE`.
- refinery/lib/id.py:509-510: the branch `magic == 0xFEEDFACF` sets `mtype = Fmt.MACHO64BE`.
- Fix: `mtype = Fmt.MACHO64LE`.

## 3. Truncated headers raise instead of returning None

`get_structured_data_type` is documented to return a format or None, but four checks index past
the end of short buffers. In `decompress` the call sits in the `else` branch of the `try` around
the engine, so the exception escapes and aborts the whole unit for an output that merely starts
like one of these formats.

- refinery/lib/id.py:457 `data[nt + 0x17]`: a buffer with `MZ`, a valid `e_lfanew` and `PE\0\0` plus
  machine type that ends before offset `nt + 0x18` raises IndexError. (The subsystem lookup two
  lines below is guarded by `try/except IndexError`; this one is not.)
- refinery/lib/id.py:1310 `w, h, _, r = data[6:10]`: an ICO header shorter than 10 bytes raises
  ValueError (`b'\0\0\x01\0\x01\0\x10\x10'`).
- refinery/lib/id.py:1320 `data[3]`: the three bytes `FF D8 FF` alone raise IndexError.
- refinery/lib/id.py:1434 `data[17]`: the 17-byte .NET BinaryFormatter prefix alone raises IndexError.
- Expected: None in all four cases.
- Fix: check the length first (or use slices, `data[3:4]`), as the neighbouring checks do.
- The Rust port reproduces the exceptions as errors (marked with a PYTHON_BUGS.md comment in
  `structured.rs`, function `pe`), so `decompress` can stay compatible.

## 4. get_compression_type keeps a shortened view after a failed entropy check

- refinery/lib/id.py:1292 `view = view[start:]` rebinds the variable that the signature loop reads
  at line 1289 (`view[offset:offset + len(signature)] == signature`). After the first signature
  that matches but fails the entropy threshold, all remaining signatures are compared at
  `start + offset` of the original buffer (and again further in after every further failure)
  instead of at `offset`. The DMG entry (`size - 512`) is evaluated against the shortened view with
  the size of the full buffer.
- Reproduction: a low-entropy buffer of 0x3000 bytes with `PK\x03\x04` at offset 0x1000 is not a
  ZIP (`None`); put `BZh` at offset 0 and it is reported as `ZIP`.
- Expected: None in both cases; the entropy window must not move the signature offsets.
- Fix: use a separate variable for the entropy window (`window = view[start:]`,
  `entropy(window[:entropy_look_at])`).
- The Rust port reproduces the behaviour (PYTHON_BUGS.md comment in `structured.rs`, function
  `compression`).

## 5. Minor: the MPEG transport stream check reads the last byte of the buffer

- refinery/lib/id.py:1420 `any(data[i - 1] != 0x47 for i in range(0, stop, 188))`: for `i = 0` this
  is `data[-1]`, the last byte of the buffer, so whether a stream of sync bytes is accepted depends
  on its final byte. Intended is probably `range(188, stop, 188)`.
- The Rust port reproduces it.

# decompress

## decompress: `-d :0` does not disable the expanded limits, it enables them for every size

`refinery/units/compression/decompress.py:164-169` documents "Set this to :0 ... to disable this
setting", but `BoundsType.__init__` (`refinery/lib/types.py:509`) computes `self.max = _max or INF()`,
so an upper bound of 0 means "unbounded".

Reproduction:

    oracle/.venv/Scripts/python.exe -I -c "from refinery.lib.types import bounds; print(5 in bounds[slice(None,0)], 10**9 in bounds[slice(0,0)])"
    True True

Expected: `False False` (only size 0 lies in `:0`). Suggested fix: test `_max is None` instead of
the truthiness of `_max`, or document `-l` as the only way to disable the expansion. The Rust unit
matches the reference.

## decompress: an exception in the output format detection aborts the whole unit

`decompress.py:273` calls `get_structured_data_type(result)` in the `else` branch of the `try`, so
the IndexError/ValueError that `refinery/lib/id.py` raises for truncated PE, ICO, JPG or .NET
serialization headers (see the section on `id.py` above) is not caught: one engine that happens
to output e.g. `FF D8 FF` makes `decompress` fail although another engine would have succeeded.
Suggested fix: make the checks in `id.py` length-safe. The Rust unit matches the reference.

Reproduction (zlib stream of the three bytes FF D8 FF):

    echo '{"unit": "decompress", "argv": [], "input": "h:789cfb7fe33f0005af02d7"}' | oracle/.venv/Scripts/python.exe -I conformance/tools/ask.py
    xc8d373514c0 decompress : IndexError        (message: bytearray index out of range)

Expected: one output `FF D8 FF` with method `zl`.
