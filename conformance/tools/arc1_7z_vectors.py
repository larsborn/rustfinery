"""
Builds a benign corpus of 7z archives with the 7-Zip command line tool and writes questions for
`ask.py` that run the unit `xt7z` on them, on mutated copies of them, and on the archives that
the Python test suite of `refinery.lib.un7z` constructs.

usage: python -I arc1_7z_vectors.py <workdir> <questions.jsonl> [harvested.jsonl]

The work directory receives the source files (`src`), the archives (`corpus`) and nothing else.
Only the questions are written; run `ask.py` on them to get the answers of the reference.
"""
from __future__ import annotations

import json
import os
import random
import shutil
import struct
import subprocess
import sys
import zlib

from pathlib import Path

SEVENZIP = R'C:\Program Files\7-Zip\7z.exe'
SIGNATURE = B'7z\xBC\xAF\x27\x1C'
STAMP = 1577934245  # 2020-01-02 03:04:05 UTC
FORBIDDEN = [w.lower() for w in (os.environ.get('USERNAME', ''), os.environ.get('COMPUTERNAME', '')) if len(w) >= 3]


def personal(data: bytes) -> bool:
    low = data.lower()
    for word in FORBIDDEN:
        if word.encode() in low or word.encode('utf-16-le') in low:
            return True
    return False


def words(rng: random.Random, n: int) -> bytes:
    vocabulary = (
        'the quick brown fox jumps over lazy dog binary refinery archive seven zip method stream '
        'folder coder header packed unpacked solid block filter branch converter range decoder '
        'model context symbol frequency escape order memory dictionary literal match distance'
    ).split()
    out = []
    for k in range(n):
        out.append(rng.choice(vocabulary))
        if k % 13 == 12:
            out.append('.\n')
    return ' '.join(out).encode()


def x86ish(rng: random.Random, n: int) -> bytes:
    """
    Data with many x86 call and jump instructions, so that the branch converters have work.
    """
    out = bytearray()
    while len(out) < n:
        r = rng.random()
        if r < 0.15:
            out.append(rng.choice((0xE8, 0xE9)))
            out += struct.pack('<i', rng.randint(-0x8000, 0x8000))
        elif r < 0.20:
            out += bytes((0x0F, rng.randint(0x80, 0x8F)))
            out += struct.pack('<i', rng.randint(-0x800, 0x800))
        elif r < 0.25:
            out += struct.pack('<I', 0xEB000000 | rng.randint(0, 0xFFFFFF))
        elif r < 0.30:
            out += struct.pack('<I', 0x94000000 | rng.randint(0, 0x3FFFFFF))
        elif r < 0.33:
            out += struct.pack('<I', 0x90000000 | rng.randint(0, 0xFFFFFF))
        elif r < 0.36:
            out += bytes((0x48, rng.randint(0, 255), rng.randint(0, 255), 0x01))
        elif r < 0.39:
            out += bytes((0x40, rng.randint(0, 0x3F), rng.randint(0, 255), rng.randint(0, 255)))
        elif r < 0.42:
            out += bytes((rng.randint(0, 255), 0xF0 | rng.randint(0, 7), rng.randint(0, 255), 0xF8 | rng.randint(0, 7)))
        elif r < 0.45:
            out += bytes((0xEF, rng.randint(0, 255), rng.randint(0, 255), rng.randint(0, 255)))
        elif r < 0.48:
            out += bytes((0x97, rng.randint(0, 255), rng.randint(0, 255), rng.randint(0, 255)))
            out += bytes((0x67, rng.randint(0, 255), rng.randint(0, 255), rng.randint(0, 255)))
        elif r < 0.50:
            out += bytes((rng.choice((0x10, 0x11, 0x12, 0x16, 0x18, 0x1C)),)) + rng.randbytes(15)
        else:
            out += words(rng, 2)[:rng.randint(1, 12)]
    return bytes(out[:n])


def write(path: Path, data: bytes):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.utime(path, (STAMP, STAMP + 3600 * len(path.name)))


def build_sources(src: Path):
    rng = random.Random(0x7A)
    if src.exists():
        shutil.rmtree(src)
    basic = src / 'basic'
    write(basic / 'a.txt', b'Hello, this is a test file for 7zip archive testing.\n' * 3)
    write(basic / 'b.bin', rng.randbytes(2000))
    write(basic / 'empty.txt', b'')
    write(basic / 'sub' / 'c.txt', words(rng, 200))
    write(basic / 'sub' / 'deeper' / 'd.txt', b'refinery\n')
    (basic / 'emptydir').mkdir(parents=True)
    text = src / 'text'
    write(text / 'words.txt', words(rng, 700))
    write(text / 'lines.txt', b''.join(b'line %05d of the text\n' % k for k in range(150)))
    write(text / 'zeros.bin', bytes(3000))
    big = src / 'big'
    write(big / 'big.txt', words(rng, 12000))
    write(big / 'noise.bin', rng.randbytes(66000))
    exe = src / 'exe'
    write(exe / 'code.exe', x86ish(rng, 4000))
    write(exe / 'more.dll', x86ish(rng, 1500))
    write(exe / 'readme.txt', words(rng, 100))
    many = src / 'many'
    for k in range(60):
        write(many / F'd{k % 4}' / F'f{k:03d}.txt', words(rng, rng.randint(0, 30)))
    names = src / 'names'
    write(names / 'Grüße.txt', 'Grüße aus Köln\n'.encode())
    write(names / '日本語.txt', '日本語のテキスト\n'.encode())
    write(names / 'emoji 😀.txt', b'smile\n')
    write(names / 'dup' / 'a.txt', b'one\n')
    write(names / 'DUP' / 'a.txt', b'two\n')
    hexdata = src / 'hexdata'
    hexrng = random.Random(5)
    write(hexdata / 'hex2.txt', bytes(hexrng.choice(b'0123456789abcdef') for _ in range(140000)))
    single = src / 'single'
    write(single / 'only.txt', b'only one file\n')
    empties = src / 'empties'
    write(empties / 'e1', b'')
    write(empties / 'e2', b'')
    (empties / 'd1').mkdir(parents=True)


ARCHIVES: list[tuple[str, str, list[str], list[str]]] = []


def add(name: str, source: str, files: list[str], options: list[str]):
    ARCHIVES.append((name, source, files, options))


METHODS = ['Copy', 'LZMA', 'LZMA2', 'PPMd', 'BZip2', 'Deflate', 'Deflate64']
FILTERS = ['BCJ', 'ARM', 'ARMT', 'ARM64', 'PPC', 'IA64', 'SPARC', 'RISCV', 'Delta:1', 'Delta:4']


def plan():
    for m in METHODS:
        for solid in ('on', 'off'):
            for hc in ('on', 'off'):
                add(F'basic_{m}_s{solid}_h{hc}', 'basic', ['.'], [F'-m0={m}', F'-ms={solid}', F'-mhc={hc}'])
        add(F'text_{m}', 'text', ['.'], [F'-m0={m}'])
        add(F'exe_{m}', 'exe', ['.'], [F'-m0={m}'])
        add(F'many_{m}', 'many', ['.'], [F'-m0={m}', '-ms=on'])
    for level in ('0', '1', '5', '9'):
        add(F'basic_mx{level}', 'basic', ['.'], [F'-mx{level}'])
    for spec in ('PPMd:mem=64k:o=2', 'PPMd:mem=64k:o=4', 'PPMd:mem=1m:o=32', 'PPMd:mem=128k:o=32', 'PPMd:o=16'):
        add('text_' + spec.replace(':', '_').replace('=', ''), 'text', ['.'], [F'-m0={spec}'])
    for spec in ('PPMd:mem=64k:o=2', 'PPMd:mem=64k:o=8'):
        add('big_' + spec.replace(':', '_').replace('=', ''), 'big', ['big.txt'], [F'-m0={spec}'])
    for spec in ('LZMA:lc=0:lp=2:pb=0', 'LZMA:lc=4:lp=0:pb=4', 'LZMA:d=64k', 'LZMA:fb=273:mf=bt2', 'LZMA:eos',
                 'LZMA2:d=64k', 'LZMA2:lc=1:lp=3', 'LZMA2:c=64k'):
        add('text_' + spec.replace(':', '_').replace('=', ''), 'text', ['.'], [F'-m0={spec}'])
    add('big_LZMA2_noise', 'big', ['noise.bin'], ['-m0=LZMA2'])
    # more than 64 KiB of packed data: an LZMA2 stream with a second compressed chunk
    add('lzma2_multichunk', 'hexdata', ['.'], ['-m0=LZMA2'])
    for f in FILTERS:
        tag = f.replace(':', '')
        add(F'exe_{tag}_LZMA2', 'exe', ['.'], [F'-m0={f}', '-m1=LZMA2'])
        add(F'exe_{tag}_Copy', 'exe', ['code.exe'], [F'-m0={f}', '-m1=Copy'])
    add('exe_ARM64_offset', 'exe', ['code.exe'], ['-m0=ARM64:a=4096', '-m1=LZMA2'])
    add('exe_SPARC_Deflate', 'exe', ['.'], ['-m0=SPARC', '-m1=Deflate'])
    add('exe_BCJ_PPMd', 'exe', ['.'], ['-m0=BCJ', '-m1=PPMd'])
    add('exe_Delta2_BZip2', 'exe', ['.'], ['-m0=Delta:2', '-m1=BZip2'])
    bcj2 = ['-m0=BCJ2', '-m1=LZMA2', '-m2=LZMA', '-m3=LZMA', '-mb0s0:1', '-mb0s1:2', '-mb0s2:3']
    add('exe_BCJ2', 'exe', ['.'], bcj2)
    add('exe_BCJ2_nonsolid', 'exe', ['.'], bcj2 + ['-ms=off'])
    add('exe_BCJ2_lzma', 'exe', ['code.exe'], ['-m0=BCJ2', '-m1=LZMA:d25', '-m2=LZMA:d19', '-m3=LZMA:d19',
                                               '-mb0:1', '-mb0s1:2', '-mb0s2:3'])
    add('exe_BCJ2_copy', 'exe', ['code.exe'], ['-m0=BCJ2', '-m1=Copy', '-m2=Copy', '-m3=Copy',
                                               '-mb0s0:1', '-mb0s1:2', '-mb0s2:3'])
    add('exe_auto', 'exe', ['.'], [])
    add('exe_mf_BCJ2', 'exe', ['.'], ['-mf=BCJ2'])
    for pw in ('infected', 'virus', 'password', 'INFECTED', '1234', 'secret', 'Grüße'):
        tag = pw.encode('ascii', 'replace').decode().replace('?', 'x')
        add(F'pw_{tag}', 'basic', ['.'], [F'-p{pw}'])
        add(F'pw_{tag}_he', 'basic', ['.'], [F'-p{pw}', '-mhe=on'])
    for m in METHODS:
        add(F'pw_infected_{m}', 'basic', ['a.txt', 'sub'], [F'-m0={m}', '-pinfected', '-ms=off'])
    add('pw_secret_Copy_he', 'single', ['.'], ['-m0=Copy', '-psecret', '-mhe=on'])
    add('pw_infected_empty', 'empties', ['.'], ['-pinfected'])
    add('pw_infected_many', 'many', ['.'], ['-pinfected', '-ms=off'])
    add('pw_secret_bcj2', 'exe', ['.'], bcj2 + ['-psecret'])
    add('many_nonsolid', 'many', ['.'], ['-ms=off'])
    add('many_solid_e', 'many', ['.'], ['-ms=e'])
    add('many_solid_2f', 'many', ['.'], ['-ms=2f'])
    add('names', 'names', ['.'], [])
    add('names_nohc', 'names', ['.'], ['-mhc=off'])
    add('single', 'single', ['.'], [])
    add('empties', 'empties', ['.'], [])
    add('empties_only_dir', 'empties', ['d1'], [])
    add('empty_file_only', 'empties', ['e1'], [])
    add('times_all', 'basic', ['.'], ['-mtm=on', '-mtc=on', '-mta=on'])
    add('times_none', 'basic', ['.'], ['-mtm=off', '-mtc=off', '-mta=off'])
    add('times_ctime', 'single', ['.'], ['-mtm=off', '-mtc=on'])
    add('attributes_off', 'basic', ['.'], ['-mtr=off'])
    add('multi_folder_qs', 'basic', ['.'], ['-mqs=on', '-ms=off', '-m0=LZMA'])
    add('mixed_methods', 'exe', ['.'], ['-m0=BCJ', '-m1=LZMA', '-ms=off', '-mhc=off'])


def run_7z(cwd: Path, archive: Path, files: list[str], options: list[str]) -> bool:
    archive = archive.resolve()
    if archive.exists():
        archive.unlink()
    command = [SEVENZIP, 'a', str(archive), *files, *options, '-bso0', '-bsp0', '-bse1', '-y']
    result = subprocess.run(command, cwd=cwd, capture_output=True)
    if result.returncode != 0 or not archive.exists():
        print(F'7z failed for {archive.name}: {result.stdout.decode(errors="replace")[:300]}', file=sys.stderr)
        return False
    return True


def fix_signature_header(data: bytearray, files_end: int | None = None):
    struct.pack_into('<I', data, 8, zlib.crc32(data[12:32]))


def mutations(rng: random.Random, name: str, data: bytes) -> list[tuple[str, bytes]]:
    out = []
    n = len(data)
    for cut in sorted({12, 32, 40, n // 2, n - 10, n - 1}):
        if 0 < cut < n:
            out.append((F'{name}~cut{cut}', data[:cut]))
    positions = sorted({8, 28, n // 2, n - 20, n - 5}
                       | {rng.randrange(32, n) for _ in range(2)} if n > 32 else set())
    for p in positions:
        if 0 <= p < n:
            m = bytearray(data)
            m[p] ^= 0x5A
            out.append((F'{name}~flip{p}', bytes(m)))
    # damaged packed data with valid header checksums: the folder fails or its CRC mismatches
    for p in (32, 48):
        if p < n - 40:
            m = bytearray(data)
            m[p] ^= 0x01
            out.append((F'{name}~packed{p}', bytes(m)))
    out.append((F'{name}~prefix', b'JUNK' * 7 + data))
    out.append((F'{name}~fake_then_real', b'xx' + SIGNATURE + b'\0' * 30 + data))
    out.append((F'{name}~cut_then_real', data[:n // 2] + data))
    return out


def tiny_pe(extra_sections: int = 0) -> bytes:
    """
    A minimal PE32 file with one section of 0x200 bytes, written byte by byte; never executed.
    """
    nsec = 1 + extra_sections
    pe = bytearray(0x200 * (1 + nsec))
    pe[0:2] = b'MZ'
    struct.pack_into('<I', pe, 0x3C, 0x40)
    pe[0x40:0x44] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', pe, 0x44, 0x14C, nsec, 0, 0, 0, 0xE0, 0x0102)
    opt = 0x58
    struct.pack_into('<HBBIIIIII', pe, opt, 0x10B, 14, 0, 0x200 * nsec, 0, 0, 0x1000, 0x1000, 0x1000)
    struct.pack_into('<III', pe, opt + 28, 0x400000, 0x1000, 0x200)
    struct.pack_into('<HHHHHH', pe, opt + 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into('<IIII', pe, opt + 56, 0x1000 * (1 + nsec), 0x200, 0, 3)
    struct.pack_into('<IIIII', pe, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000, 0)
    struct.pack_into('<I', pe, opt + 92, 16)
    table = opt + 0xE0
    for k in range(nsec):
        at = table + 40 * k
        pe[at:at + 8] = F'.s{k}'.encode().ljust(8, b'\0')
        struct.pack_into('<IIII', pe, at + 8, 0x10, 0x1000 * (1 + k), 0x200, 0x200 * (1 + k))
        struct.pack_into('<I', pe, at + 36, 0x60000020)
        pe[0x200 * (1 + k)] = 0xC3
    return bytes(pe)


def sfx_inputs(corpus: Path) -> list[tuple[str, bytes]]:
    out = []
    archive = (corpus / 'single.7z').read_bytes()
    config = ';!@Install@!UTF-8!\r\nTitle="Test"\r\nRunProgram="only.txt"\r\n;!@InstallEnd@!\r\n'.encode()
    pe = tiny_pe()
    out.append(('sfx_tiny_config', pe + config + archive))
    out.append(('sfx_tiny_plain', pe + archive))
    out.append(('sfx_tiny_config_noarchive', pe + config + b'no archive here'))
    out.append(('sfx_tiny_alone', pe))
    out.append(('sfx_tiny_config_far', pe + config + b' ' * 0x1000 + archive))
    out.append(('sfx_tiny_config_at_0', pe + b';!@Install' + archive))
    out.append(('sfx_tiny2_config', tiny_pe(2) + config + archive))
    return out


def hexed(data: bytes) -> str:
    return 'h:' + data.hex()


def number(n: int) -> bytes:
    """
    The variable length integer of 7z headers.
    """
    for k in range(8):
        if n < (1 << (7 * (k + 1))):
            high = n >> (8 * k)
            mask = (0xFF00 >> k) & 0xFF
            return bytes([mask | high]) + (n & ((1 << (8 * k)) - 1)).to_bytes(k, 'little')
    return b'\xFF' + n.to_bytes(8, 'little')


def make_7z(
    packed: list[bytes],
    coders: list[tuple[bytes, bytes, int, int]],
    bind_pairs: list[tuple[int, int]],
    packed_indices: list[int],
    unpack_sizes: list[int],
    crc: int | None = None,
    name: str = 'file.bin',
) -> bytes:
    """
    Writes a 7z archive with one folder and one file byte by byte: the packed streams, then a
    plain header. Coders are given as (codec id, properties, inputs, outputs).
    """
    body = b''.join(packed)
    h = bytearray(b'\x01\x04\x06') + number(0) + number(len(packed)) + b'\x09'
    for p in packed:
        h += number(len(p))
    h += b'\x00\x07\x0B' + number(1) + b'\x00' + number(len(coders))
    for cid, props, ni, no in coders:
        flags = len(cid) | (0x20 if props else 0) | (0x10 if (ni, no) != (1, 1) else 0)
        h += bytes([flags]) + cid
        if (ni, no) != (1, 1):
            h += number(ni) + number(no)
        if props:
            h += number(len(props)) + props
    for i, o in bind_pairs:
        h += number(i) + number(o)
    if len(packed_indices) > 1:
        for i in packed_indices:
            h += number(i)
    h += b'\x0C'
    for size in unpack_sizes:
        h += number(size)
    if crc is not None:
        h += b'\x0A\x01' + struct.pack('<I', crc)
    h += b'\x00\x00\x05' + number(1)
    encoded = b'\x00' + name.encode('utf-16-le') + b'\x00\x00'
    h += b'\x11' + number(len(encoded)) + encoded + b'\x00\x00'
    header = bytes(h)
    sig = bytearray(SIGNATURE + b'\x00\x04' + bytes(4))
    sig += struct.pack('<QQI', len(body), len(header), zlib.crc32(header))
    struct.pack_into('<I', sig, 8, zlib.crc32(sig[12:32]))
    return bytes(sig) + body + header


def custom(corpus: Path, questions_path: Path):
    """
    Hand-built archives around packed streams that 7-Zip wrote: streams that are cut short and
    folders whose stored size is larger or smaller than what the stream holds, without a
    checksum, so that the output of each decoder is compared byte for byte.
    """
    sys.path.insert(0, R'refinery')
    from refinery.lib.un7z import SzArchive
    questions = []

    def ask(argv, data):
        questions.append({'unit': 'xt7z', 'argv': argv, 'input': hexed(data)})

    sources = ['text_Copy', 'text_LZMA', 'text_LZMA2', 'text_PPMd', 'text_BZip2', 'text_Deflate', 'text_Deflate64',
               'text_LZMA_lc0_lp2_pb0', 'text_LZMA2_c64k', 'big_PPMd_mem64k_o2', 'big_PPMd_mem64k_o4',
               'text_PPMd_mem1m_o32', 'exe_BCJ_LZMA2', 'exe_ARM64_LZMA2', 'exe_RISCV_LZMA2', 'exe_BCJ2',
               'exe_Delta4_LZMA2', 'text_LZMA_eos']
    for source in sources:
        path = corpus / F'{source}.7z'
        if not path.exists():
            continue
        data = path.read_bytes()
        archive = SzArchive(data)
        header = archive._header
        folder = header.folders[0]
        streams = [bytes(s) for s in header.packed_streams(memoryview(data))[0]]
        coders = [(c.codec_id, bytes(c.properties), c.num_in_streams, c.num_out_streams) for c in folder.coders]
        binds = [(b.in_index, b.out_index) for b in folder.bind_pairs]
        sizes = list(folder.unpack_sizes)
        main = folder.main_out_stream
        size = sizes[main]
        variants = []
        variants.append(('exact', streams, sizes))
        for extra in (100, 5000):
            s2 = list(sizes)
            s2[main] = size + extra
            variants.append((F'more{extra}', streams, s2))
        for less in (size // 2,):
            s2 = list(sizes)
            s2[main] = max(size - less, 0)
            variants.append((F'less{less}', streams, s2))
        largest = max(range(len(streams)), key=lambda k: len(streams[k]))
        for fraction in (0.1, 0.5, 0.9):
            cut = list(streams)
            cut[largest] = cut[largest][:int(len(cut[largest]) * fraction)]
            variants.append((F'cut{fraction}', cut, sizes))
        cut = list(streams)
        cut[largest] = cut[largest][:-1]
        variants.append(('cut-1', cut, sizes))
        cut = list(streams)
        cut[largest] = cut[largest] + b'\x00' * 7
        variants.append(('pad7', cut, sizes))
        rng = random.Random(len(data))
        for k in range(2):
            flipped = list(streams)
            stream = bytearray(flipped[largest])
            if len(stream) > 8:
                stream[rng.randrange(5, len(stream))] ^= 1 << rng.randrange(8)
            flipped[largest] = bytes(stream)
            variants.append((F'flip{k}', flipped, sizes))
        for tag, packed, unpack_sizes in variants:
            archive = make_7z(packed, coders, binds, list(folder.packed_indices), unpack_sizes)
            if size > 30000 and tag not in ('exact', 'more100', 'cut0.5', 'flip0'):
                continue
            ask([], archive)
        ask(['-L'], make_7z(streams, coders, binds, list(folder.packed_indices), sizes, crc=0x12345678))
    # crafted coder properties
    text = (corpus / 'text_LZMA.7z').read_bytes()
    archive = SzArchive(text)
    folder = archive._header.folders[0]
    stream = bytes(archive._header.packed_streams(memoryview(text))[0][0])
    size = folder.unpack_sizes[0]
    props = bytes(folder.coders[0].properties)
    for pv in (0, 3 * 9, 5, 9 * 5 * 4 + 8, 225, 4 * 9 + 1, 2 * 9 + 3):
        ask([], make_7z([stream], [(b'\x03\x01\x01', bytes([pv]) + props[1:], 1, 1)], [], [0], [size]))
    for p in (b'', b'\x5d', b'\x5d\x00\x00\x00\x00', b'\x5d\xff\xff\xff\xff'):
        ask([], make_7z([stream], [(b'\x03\x01\x01', p, 1, 1)], [], [0], [size]))
    for pv in (0, 16, 39, 40, 41):
        ask([], make_7z([b'\x01\x00\x03abcd\x00'], [(b'\x21', bytes([pv]), 1, 1)], [], [0], [4]))
    lz2 = (corpus / 'text_LZMA2.7z').read_bytes()
    archive = SzArchive(lz2)
    stream = bytearray(archive._header.packed_streams(memoryview(lz2))[0][0])
    size = archive._header.folders[0].unpack_sizes[0]
    for control in (0x00, 0x01, 0x02, 0x03, 0x80, 0xA0, 0xC0, 0xE0, 0x7F):
        mutated = bytes([control]) + bytes(stream[1:])
        ask([], make_7z([mutated], [(b'\x21', b'\x18', 1, 1)], [], [0], [size]))
    for props_byte in (0x5D, 0xE1, 0xFF, 9 * 5 + 1):
        mutated = bytearray(stream)
        mutated[5] = props_byte
        ask([], make_7z([bytes(mutated)], [(b'\x21', b'\x18', 1, 1)], [], [0], [size]))
    ask([], make_7z([b'\x01\x00\x03abcd\x01\x00\x01ef\x00'], [(b'\x21', b'\x10', 1, 1)], [], [0], [6]))
    ask([], make_7z([b'\x01\x00\x03abcd\x80\x00\x00\x00\x05\x00'], [(b'\x21', b'\x10', 1, 1)], [], [0], [6]))
    ask([], make_7z([b'\x02\x00\x03abcd'], [(b'\x21', b'\x10', 1, 1)], [], [0], [4]))
    ask([], make_7z([b'\x01\x00\x03ab'], [(b'\x21', b'\x10', 1, 1)], [], [0], [4]))
    # PPMd parameters and short streams
    pp = (corpus / 'text_PPMd.7z').read_bytes()
    archive = SzArchive(pp)
    stream = bytes(archive._header.packed_streams(memoryview(pp))[0][0])
    size = archive._header.folders[0].unpack_sizes[0]
    props = bytes(archive._header.folders[0].coders[0].properties)
    for p in (props[:4], b'\x01' + props[1:], b'\x41' + props[1:], b'\x06\x00\x04\x00\x00', b'\x06\xff\x07\x00\x00',
              b'\x06\xff\xff\xff\xff', b'\x40' + props[1:]):
        ask([], make_7z([stream], [(b'\x03\x04\x01', p, 1, 1)], [], [0], [size]))
    for s in (b'', b'\x00\x00\x00\x00', b'\x01\x00\x00\x00\x00', b'\x00\xff\xff\xff\xff', b'\x00\x00\x00\x00\x00'):
        ask([], make_7z([s], [(b'\x03\x04\x01', props, 1, 1)], [], [0], [10]))
        ask([], make_7z([s], [(b'\x03\x04\x01', props, 1, 1)], [], [0], [0]))
    # filters with properties, unknown codecs, many coders
    payload = b'abcdefgh' * 64
    for cid, p in ((b'\x03\x03\x01\x03', b'\x00'), (b'\x0a', b'\x00\x10\x00\x00'), (b'\x0a', b'\x02\x00\x00\x00'),
                   (b'\x0b', b'\x02\x00\x00\x00'), (b'\x0b', b'\x01\x00\x00\x00'), (b'\x0b', b'\x00\x00'),
                   (b'\x03', b''), (b'\x03', b'\x01\x02'), (b'\x03', b'\xff'), (b'\x04\xF7\x11\x01', b''),
                   (b'\x06\xF1\x07\x01', b'')):
        ask([], make_7z([payload], [(cid, p, 1, 1)], [], [0], [len(payload)]))
        ask(['-p', 'pw'], make_7z([payload], [(cid, p, 1, 1)], [], [0], [len(payload)]))
    # AES properties: cycle powers and salt/IV sizes, with data that is not a multiple of 16
    for p in (b'\x3f', b'\x13', b'\x19', b'\xd3\x0f' + bytes(17), b'\x53\x0f' + bytes(15), b'\x93\xf0' + bytes(16),
              b'\xc0', b'\x00'):
        ask(['-p', 'pw'], make_7z([payload], [(b'\x06\xF1\x07\x01', p, 1, 1)], [], [0], [len(payload)]))
        ask([], make_7z([payload], [(b'\x06\xF1\x07\x01', p, 1, 1)], [], [0], [len(payload)]))
    ask(['-p', 'pw'], make_7z([payload[:100]], [(b'\x06\xF1\x07\x01', b'\x3f', 1, 1)], [], [0], [100]))
    # chains of coders
    chain = [(b'\x00', b'', 1, 1)] * 5
    ask([], make_7z([payload], chain, [(0, 1), (1, 2), (2, 3), (3, 4)], [4], [len(payload)] * 5))
    ask([], make_7z([payload], chain[:2], [(0, 0)], [1], [len(payload)] * 2))
    ask([], make_7z([payload], chain[:2], [(0, 5)], [1], [len(payload)] * 2))
    ask([], make_7z([payload, payload], [(b'\x00', b'', 2, 1)], [], [0, 1], [len(payload)]))
    ask([], make_7z([payload], [(b'\x00', b'', 1, 2)], [], [0], [len(payload)] * 2))
    with questions_path.open('w', encoding='utf8', newline='\n') as stream:
        for q in questions:
            stream.write(json.dumps(q) + '\n')
    print(F'{len(questions)} custom questions')


def main():
    work = Path(sys.argv[1])
    questions_path = Path(sys.argv[2])
    harvested = Path(sys.argv[3]) if len(sys.argv) > 3 else None
    src = work / 'src'
    corpus = work / 'corpus'
    build_sources(src)
    corpus.mkdir(parents=True, exist_ok=True)
    for old in corpus.glob('*.7z'):
        old.unlink()
    plan()
    inputs: dict[str, bytes] = {}
    for name, source, files, options in ARCHIVES:
        archive = corpus / F'{name}.7z'
        if run_7z(src / source, archive, files, options):
            data = archive.read_bytes()
            if personal(data):
                print(F'skipping {name}: personal data', file=sys.stderr)
                continue
            inputs[name] = data
    rng = random.Random(1)
    questions = []

    def ask(argv: list[str], data: bytes, name: str):
        questions.append({'unit': 'xt7z', 'argv': argv, 'input': hexed(data), '_name': name})

    for name, data in inputs.items():
        ask([], data, name)
        if len(data) <= 3000:
            ask(['-l'], data, name)
        if name.startswith('pw_'):
            pw = name.split('_')[1]
            real = {'Grxxe': 'Grüße'}.get(pw, pw)
            ask(['-p', real], data, name)
            ask(['-p', 'wrong'], data, name)
            ask(['-l', '-p', 'wrong'], data, name)
            if real != 'infected':
                ask(['-p', 'infected'], data, name)
        if name in ('basic_LZMA2_son_hon', 'basic_Copy_soff_hoff', 'basic_PPMd_soff_hoff', 'names', 'many_LZMA2',
                    'times_all', 'times_ctime'):
            ask(['*.txt'], data, name)
            ask(['-j', 'sub/*'], data, name)
            ask(['-d'], data, name)
            ask(['-D', 'mtime', '-P', 'name'], data, name)
            ask(['-x', '*.bin'], data, name)
            ask(['-r', r'.*[cd]\.txt'], data, name)
            ask(['-e', 'a.txt'], data, name)
            ask(['-F'], data, name)
            ask(['-z', 'C.TXT'], data, name)
    bases = ['basic_LZMA2_son_hon', 'basic_LZMA_soff_hoff', 'basic_PPMd_son_hon', 'basic_Copy_soff_hoff',
             'basic_BZip2_son_hon', 'basic_Deflate_son_hon', 'basic_Deflate64_son_hon', 'exe_BCJ2',
             'pw_infected', 'pw_infected_he', 'pw_secret', 'pw_secret_he',
             'empties', 'names',
             'basic_LZMA2_soff_hoff']
    for base in bases:
        if base not in inputs:
            continue
        for mname, mdata in mutations(rng, base, inputs[base]):
            ask([], mdata, mname)
            if '~packed' in mname:
                ask(['-L'], mdata, mname)
            if base.startswith('pw_secret') and '~' in mname:
                ask(['-p', 'secret'], mdata, mname)
    for big in ('big_LZMA2_noise',):
        if big in inputs:
            data = inputs[big]
            for cut in (len(data) // 2,):
                ask([], data[:cut], F'{big}~cut{cut}')
    for name, data in sfx_inputs(corpus):
        if len(data) < 20000:
            ask([], data, name)
        ask(['-F'], data, name)
        if len(data) < 20000:
            ask(['-l'], data, name)
    # inputs that are not archives at all
    ask([], b'', 'empty')
    ask([], b'not a 7z archive', 'text')
    ask([], SIGNATURE, 'signature')
    ask(['-F'], b'MZ' + bytes(100), 'mz')
    ask(['-F'], b'not a 7z archive', 'text')
    if harvested is not None and harvested.exists():
        with harvested.open(encoding='utf8') as stream:
            seen = set()
            for line in stream:
                record = json.loads(line)
                data = bytes.fromhex(record['data'])
                if data in seen or len(data) > 12_000 or personal(data):
                    continue
                seen.add(data)
                name = 'harvest:' + record['test']
                ask([], data, name)
                if len(data) <= 4000:
                    ask(['-l'], data, name)
                if len(data) <= 2000:
                    ask(['-L'], data, name)
                    ask(['-p', 'boom'], data, name)
    with questions_path.open('w', encoding='utf8', newline='\n') as stream:
        for q in questions:
            q = dict(q)
            q.pop('_name')
            stream.write(json.dumps(q) + '\n')
    print(F'{len(inputs)} archives, {len(questions)} questions')


if __name__ == '__main__':
    if sys.argv[1] == '--custom':
        custom(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        main()
