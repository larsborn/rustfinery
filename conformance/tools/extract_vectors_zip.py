"""
Builds the inputs for the conformance vectors of the unit xtzip and writes them as a question
file for `ask.py`. The inputs are authentic: they are produced by the module zipfile of Python,
by the bsdtar that ships with Windows, by 7-Zip, by Info-ZIP zip and by the Compress-Archive
command of PowerShell, where these are installed; nothing is taken from the Python test data
store. Only the inputs are chosen here, the expected outputs always come from the reference
implementation:

    oracle/.venv/Scripts/python.exe -I conformance/tools/extract_vectors_zip.py temp/extract-zip/questions
    oracle/.venv/Scripts/python.exe -I conformance/tools/ask.py temp/extract-zip/questions/xtzip.jsonl

usage: extract_vectors_zip.py <output directory>
"""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

from pathlib import Path

MTIME = 1700000000
LIMIT = 0x10000
DATE = (2023, 11, 14, 22, 13, 20)


class Questions:
    def __init__(self, unit: str):
        self.unit = unit
        self.rows: list[dict] = []

    def ask(self, data: bytes, *argv: str, meta: dict | None = None):
        if len(data) > LIMIT:
            print(F'skipped an input of {len(data)} bytes for {self.unit}, which is too large')
            return
        row = {'unit': self.unit, 'argv': list(argv), 'input': 'h:' + data.hex()}
        if meta:
            row['meta'] = meta
        self.rows.append(row)

    def variants(self, data: bytes, *argvs: str):
        """
        Asks for the data with each of the given command lines; a command line is one string that
        is split at spaces.
        """
        for argv in argvs:
            self.ask(data, *argv.split())

    def damaged(self, data: bytes, *argv: str):
        """
        Asks for truncated and corrupted variants of the data.
        """
        n = len(data)
        for cut in sorted({0, 1, 2, 3, 4, 7, 8, n // 4, n // 2, n - n // 4, n - 9, n - 4, n - 1}):
            if 0 <= cut < n:
                self.ask(data[:cut], *argv)
        for position in sorted({0, 1, 3, n // 3, n // 2, n - n // 3, n - 5, n - 2}):
            if 0 <= position < n:
                flipped = bytearray(data)
                flipped[position] ^= 0x5A
                self.ask(bytes(flipped), *argv)
        self.ask(data + b'trailing garbage', *argv)
        self.ask(data + bytes(7), *argv)

    def flips(self, data: bytes, positions, *argv: str):
        """
        Asks for copies of the data with one byte changed at each of the given positions.
        """
        for position in positions:
            if 0 <= position < len(data):
                flipped = bytearray(data)
                flipped[position] ^= 0x5A
                self.ask(bytes(flipped), *argv)

    def save(self, folder: Path):
        with open(folder / F'{self.unit}.jsonl', 'w', encoding='utf8', newline='\n') as out:
            for row in self.rows:
                out.write(json.dumps(row, sort_keys=True))
                out.write('\n')
        print(F'{self.unit}: {len(self.rows)} questions')


FILES = {
    'readme.txt': b'The quick brown fox jumps over the lazy dog.\n',
    'empty.bin': b'',
    'folder/zeros.bin': bytes(300),
    'folder/sub/Data.JSON': b'{"key": [1, 2, 3]}',
    'folder/sub/data.txt': b'second file\r\n' * 20,
}

TEXT = b''.join(b'%d: The quick brown fox jumps over the lazy dog.\n' % k for k in range(60))

BSDTAR = 'C:/Windows/System32/tar.exe'
SEVENZIP = shutil.which('7z') or 'C:/Program Files/7-Zip/7z.exe'
INFOZIP = shutil.which('zip')
POWERSHELL = shutil.which('powershell')


def tree(root: Path, files: dict[str, bytes]) -> Path:
    base = root / 'in'
    for name, content in files.items():
        path = base / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        os.utime(path, (MTIME, MTIME))
    return base


def run(command: list[str], cwd: Path | None = None) -> bool:
    try:
        done = subprocess.run(command, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as error:
        print(F'not available: {command[0]}: {error}')
        return False
    if done.returncode != 0:
        print(F'failed: {" ".join(command)}: {done.stderr.decode("latin1").strip()[:200]}')
        return False
    return True


def bsdtar(*arguments: str, files: dict[str, bytes] = FILES) -> bytes | None:
    with tempfile.TemporaryDirectory() as root:
        base = tree(Path(root), files)
        out = Path(root) / 'archive.zip'
        names = sorted({name.split('/')[0] for name in files})
        if not run([BSDTAR, '--format=zip', *arguments, '-cf', str(out), '-C', str(base), *names]):
            return None
        return out.read_bytes()


def sevenzip(*arguments: str, files: dict[str, bytes] = FILES) -> bytes | None:
    with tempfile.TemporaryDirectory() as root:
        base = tree(Path(root), files)
        out = Path(root) / 'archive.zip'
        names = sorted({name.split('/')[0] for name in files})
        if not run([SEVENZIP, 'a', '-tzip', *arguments, str(out), *names], cwd=base):
            return None
        return out.read_bytes()


def infozip(*arguments: str, files: dict[str, bytes] = FILES) -> bytes | None:
    if not INFOZIP:
        return None
    with tempfile.TemporaryDirectory() as root:
        base = tree(Path(root), files)
        out = Path(root) / 'archive.zip'
        names = sorted({name.split('/')[0] for name in files})
        if not run([INFOZIP, '-r', '-X', *arguments, str(out), *names], cwd=base):
            return None
        return out.read_bytes()


def powershell(files: dict[str, bytes] = FILES) -> bytes | None:
    if not POWERSHELL:
        return None
    with tempfile.TemporaryDirectory() as root:
        base = tree(Path(root), files)
        out = Path(root) / 'archive.zip'
        command = F"Compress-Archive -Path '{base}\\*' -DestinationPath '{out}'"
        if not run([POWERSHELL, '-NoProfile', '-NonInteractive', '-Command', command]):
            return None
        return out.read_bytes()


class Unseekable(io.RawIOBase):
    """
    A stream that cannot seek, for which zipfile writes data descriptors.
    """
    def __init__(self):
        self.buffer = bytearray()

    def writable(self):
        return True

    def write(self, data):
        self.buffer += data
        return len(data)


def pyzip(
    files: dict[str, bytes] | list[tuple[str, bytes]] = FILES,
    method: int = zipfile.ZIP_DEFLATED,
    comment: bytes = b'',
    zip64: bool = False,
    stream: bool = False,
    file_comment: bytes = b'',
) -> bytes:
    target = Unseekable() if stream else io.BytesIO()
    items = files.items() if isinstance(files, dict) else files
    with zipfile.ZipFile(target, 'w', method) as archive:
        archive.comment = comment
        for name, content in items:
            info = zipfile.ZipInfo(name, DATE)
            info.compress_type = zipfile.ZIP_STORED if name.endswith('/') else method
            info.comment = file_comment
            if name.endswith('/'):
                info.external_attr = 0x10
            with archive.open(info, 'w', force_zip64=zip64) as out:
                out.write(content)
    return bytes(target.buffer) if stream else target.getvalue()


class Bits:
    """
    Writes bits from the low end of each byte.
    """
    def __init__(self):
        self.acc = 0
        self.count = 0
        self.out = bytearray()

    def put(self, value: int, width: int):
        self.acc |= value << self.count
        self.count += width
        while self.count >= 8:
            self.out.append(self.acc & 0xFF)
            self.acc >>= 8
            self.count -= 8

    def done(self) -> bytes:
        if self.count:
            self.put(0, 8 - self.count)
        return bytes(self.out)


def shrink(data: bytes, clear_at: int | None = None) -> bytes:
    """
    Compresses with the Shrink method of PKZIP 1: LZW with codes of 9 to 13 bits, where the code
    256 is followed by 1 to widen the codes. With `clear_at`, the rest of the data from that
    offset is written as plain codes behind a partial clear.
    """
    bits = Bits()
    width = 9
    table: dict[tuple[int, int], int] = {}
    free = 257

    def emit(code: int):
        nonlocal width
        while code >> width:
            bits.put(256, width)
            bits.put(1, width)
            width += 1
        bits.put(code, width)

    head = data if clear_at is None else data[:clear_at]
    prefix = None
    for byte in head:
        if prefix is None:
            prefix = byte
            continue
        if (code := table.get((prefix, byte))) is not None:
            prefix = code
            continue
        emit(prefix)
        if free < 0x2000:
            table[prefix, byte] = free
            free += 1
        prefix = byte
    if prefix is not None:
        emit(prefix)
    if clear_at is not None:
        bits.put(256, width)
        bits.put(2, width)
        for byte in data[clear_at:]:
            bits.put(byte, width)
    return bits.done()


def craft(payload: bytes, method: int, size: int, flags: int = 0, crc: int | None = None, name: str = 'file.bin') -> bytes:
    """
    An archive with one stored entry whose header is changed to the given method, flags, size of the
    uncompressed data and checksum.
    """
    archive = bytearray(pyzip({name: payload}, zipfile.ZIP_STORED))
    local = archive.index(b'PK\x03\x04')
    central = archive.rindex(b'PK\x01\x02')
    for at, f, m, c, u in ((local, 6, 8, 14, 22), (central, 8, 10, 16, 24)):
        archive[at + f:at + f + 2] = flags.to_bytes(2, 'little')
        archive[at + m:at + m + 2] = method.to_bytes(2, 'little')
        archive[at + u:at + u + 4] = size.to_bytes(4, 'little')
        if crc is not None:
            archive[at + c:at + c + 4] = crc.to_bytes(4, 'little')
    return bytes(archive)


def entry(name: bytes, data: bytes, method: int, flags: int, crc: int, size: int, extra: bytes = b'') -> bytes:
    """
    An archive with one entry that is built field by field.
    """
    import struct
    head = struct.pack('<HHHHHIIIHH', 51, flags, method, 0xB1AA, 0x576E, crc, len(data), size, len(name), len(extra))
    local = b'PK\x03\x04' + head + name + extra + data
    central = b'PK\x01\x02' + struct.pack('<H', 51) + head + struct.pack('<HHHII', 0, 0, 0, 0, 0) + name + extra
    eocd = b'PK\x05\x06' + struct.pack('<HHHHIIH', 0, 0, 1, 1, len(central), len(local), 0)
    return local + central + eocd


def crafted(q: Questions, small: bytes):
    """
    Inputs that no program at hand writes: the compression methods of PKZIP 1, signing blocks, and
    the encryption formats that the reference implements beyond WinZip AES. The streams are built
    here; what they decode to is asked from the reference like everything else.
    """
    import random
    import struct
    import zlib
    rng = random.Random(0x5A49)

    # Shrink.
    for data in (TEXT, TEXT * 3 + rng.randbytes(500), rng.randbytes(14000), b'a' * 5000, b'', b'x', b'abababababababab'):
        crc = zlib.crc32(data)
        q.variants(craft(shrink(data), 1, len(data), crc=crc), '', '-L')
        q.ask(craft(shrink(data), 1, len(data) + 5, crc=crc), '-L')
        q.ask(craft(shrink(data), 1, len(data) // 2, crc=crc), '-L')
        if len(data) > 600:
            q.variants(craft(shrink(data, 500), 1, len(data), crc=crc), '', '-L')
            q.ask(craft(shrink(data)[:len(data) // 5], 1, len(data), crc=crc), '-L')
    for seed in range(6):
        q.ask(craft(random.Random(seed).randbytes(300), 1, 400), '-L')

    # Reduce: with the given follower sets, any sequence of bits is a valid stream.
    for sets in ('empty', 'random', 'full'):
        bits = Bits()
        for _ in range(256):
            count = {'empty': 0, 'random': rng.choice([0, 0, 2, 4, 8, 16, 32]), 'full': 32}[sets]
            bits.put(count, 6)
            for _ in range(count):
                bits.put(rng.choice([0x90, 0x90, 0, 1, 2, 0x41, 0x42, rng.randrange(256)]), 8)
        header = bits.done()
        for factor in (1, 2, 3, 4):
            body = rng.randbytes(2500)
            q.ask(craft(header + body, factor + 1, 700), '-L')
            q.ask(craft(header + body, factor + 1, 70000), '-L')
            q.ask(craft(header + bytes(rng.choice([0x90, 0x48, 3, 0xFF, 0]) for _ in range(2500)), factor + 1, 900), '-L')
    q.ask(craft(bytes(192) + b'reduce_not_deflate', 2, 18, crc=zlib.crc32(b'reduce_not_deflate')))
    q.ask(craft(bytes(100), 2, 18), '-L')

    # Implode: with complete trees, any sequence of bits is a valid stream.
    flat = {True: b'\x0f' + b'\xf7' * 16, False: b''}
    mixed = {True: b'\x0f' + b'\xf6' * 4 + b'\xf7' * 4 + b'\xf8' * 8, False: b''}
    for trees in (flat, mixed):
        for flags in (0, 2, 4, 6):
            literal = trees[bool(flags & 4)]
            small_tree = b'\x03' + b'\xf5' * 4 if trees is flat else b'\x04\xf5\xf5\xf6\x74\x75'
            body = rng.randbytes(3000)
            q.ask(craft(literal + small_tree + small_tree + body, 6, 1500, flags), '-L')
            q.ask(craft(literal + small_tree + small_tree + body, 6, 150000, flags), '-L')
            q.ask(craft(literal + small_tree + small_tree + bytes(rng.choice([0, 0xFF, 0x55, 1]) for _ in range(3000)), 6, 2000, flags), '-L')
    q.ask(craft(b'\x03' + b'\xf5' * 3 + b'\xf4' + rng.randbytes(500), 6, 300), '-L')
    q.ask(craft(b'\x02' + b'\xf5' * 3 + rng.randbytes(500), 6, 300), '-L')
    q.ask(craft(b'\x03' + b'\xf5' * 4, 6, 300), '-L')

    # Deflate64 and the other methods on data that is not such a stream.
    for method in (9, 8, 12, 14, 93, 95):
        for seed in range(4):
            q.ask(craft(random.Random(seed).randbytes(600), method, 5000), '-L')
    stream = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflated = stream.compress(TEXT * 30) + stream.flush()
    q.variants(craft(deflated, 9, len(TEXT) * 30, crc=zlib.crc32(TEXT * 30)), '', '-L')
    stream = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflated = stream.compress(TEXT * 2) + stream.flush()
    q.damaged(craft(deflated, 9, len(TEXT) * 2, crc=zlib.crc32(TEXT * 2)), '-L')
    stream = zlib.compressobj(0, zlib.DEFLATED, -15)
    deflated = stream.compress(TEXT) + stream.flush()
    q.variants(craft(deflated, 9, len(TEXT), crc=zlib.crc32(TEXT)), '', '-L')
    q.ask(craft(deflated[:-40], 9, len(TEXT), crc=zlib.crc32(TEXT)), '-L')
    stream = zlib.compressobj(1, zlib.DEFLATED, -15, strategy=zlib.Z_FIXED)
    deflated = stream.compress(TEXT) + stream.flush()
    q.variants(craft(deflated, 9, len(TEXT), crc=zlib.crc32(TEXT)), '', '-L')

    # Signing blocks in front of the central directory.
    central = small.index(b'PK\x01\x02')
    eocd = small.rindex(b'PK\x05\x06')

    def insert(block: bytes) -> bytes:
        moved = bytearray(small[:central] + block + small[central:])
        struct.pack_into('<I', moved, eocd + len(block) + 16, central + len(block))
        return bytes(moved)

    def apk(pairs: bytes, magic: bytes = b'APK Sig Block 42') -> bytes:
        size = struct.pack('<Q', len(pairs) + 24)
        return size + pairs + size + magic

    pair = struct.pack('<QI', 12, 0x7109871A) + b'v2scheme'
    for block in (
        apk(pair), apk(pair + pair), apk(b''), apk(b'garbage'), apk(pair, b'RPK Sig Block 42'), apk(pair, b'@PK Sig Block 42'),
        apk(pair, b'XPK Sig Block 42'), bytes(32) + apk(pair), b'\x01' + bytes(31) + apk(pair), b'PKxx' + apk(pair),
        apk(pair)[:-17] + b'\0' + b'APK Sig Block 42', struct.pack('<Q', 9999) + pair + struct.pack('<Q', 9999) + b'APK Sig Block 42',
        struct.pack('<I', 7) + b'signature bytes!' + struct.pack('<Q', 20) + b'PK\x05\x07',
        struct.pack('<I', 7) + b'signature bytes!' + struct.pack('<Q', 21) + b'PK\x05\x07',
        struct.pack('<I', 7) + struct.pack('<Q', 2) + b'PK\x05\x07',
        b'PK\x06\x08' + struct.pack('<I', 8) + b'\x01\x00\x04\x00data', b'PK\x06\x08' + struct.pack('<I', 800),
    ):
        q.variants(insert(block), '', '-l')
    digital = small[:eocd] + b'PK\x05\x05' + struct.pack('<H', 5) + b'signs' + small[eocd:]
    q.variants(digital, '', '-l')
    # Records and directory entries that the central directory does not mention.
    one = pyzip({'hidden.txt': b'not in the directory'})
    record = one[:one.index(b'PK\x01\x02')]
    dirent = one[one.index(b'PK\x01\x02'):one.rindex(b'PK\x05\x06')]
    for prefix in (record, record + record, dirent, record + dirent, record + b'x' + record, b'x' + record, record[:20],
                   record[:-3], dirent + b'PKzz', record + bytes(10)):
        q.variants(prefix + small, '', '-l', '-L')
        q.variants(insert(prefix), '', '-l')

    # WinZip AES with the hypothetical version 3 (GCM), and the strong encryption header.
    try:
        from Cryptodome.Cipher import AES
        from Cryptodome.Hash import HMAC, SHA1
        from Cryptodome.Protocol.KDF import PBKDF2
    except ImportError:
        print('not available: Cryptodome')
        return
    plain = TEXT[:700]
    for password in ('secret', 'infected'):
        for strength, bad in ((3, 0), (1, 0), (2, 0), (3, 1), (3, 2)):
            size = 8 * (strength + 1)
            salt = rng.randbytes(size // 2)
            material = PBKDF2(password, salt, dkLen=size + 2, count=1000, hmac_hash_module=SHA1)
            nonce = rng.randbytes(12)
            body, tag = AES.new(material[:size], AES.MODE_GCM, nonce=nonce).encrypt_and_digest(plain)
            if bad == 1:
                tag = bytes(16)
            if bad == 2:
                body = body[:-1] + bytes([body[-1] ^ 1])
            extra = struct.pack('<HHHHBH', 0x9901, 7, 3, 0x4541, strength, 0)
            archive = entry(b'gcm.txt', salt + material[size:] + nonce + body + tag, 99, 1, zlib.crc32(plain), len(plain), extra)
            q.variants(archive, '', '-l', '-p secret', '-p wrong', '-L', '-L -p secret')
    for version in (1, 2, 4):
        salt = rng.randbytes(16)
        material = PBKDF2('secret', salt, dkLen=66, count=1000, hmac_hash_module=SHA1)
        from Cryptodome.Util import Counter
        body = AES.new(material[:32], AES.MODE_CTR, counter=Counter.new(128, initial_value=1, little_endian=True)).encrypt(plain)
        code = HMAC.new(material[32:64], body, SHA1).digest()[:10]
        extra = struct.pack('<HHHHBH', 0x9901, 7, version, 0x4541, 3, 0)
        crc = zlib.crc32(plain) if version == 1 else 0
        archive = entry(b'ctr.txt', salt + material[64:] + body + code, 99, 1, crc, len(plain), extra)
        q.variants(archive, '-p secret', '-L -p secret', '')
        archive = entry(b'ctr.txt', salt + material[64:] + body + code, 8, 1, crc, len(plain), extra)
        q.variants(archive, '-p secret', '-L -p secret')
    padded = plain + bytes(-len(plain) % 16)
    for algorithm, size in ((0x660E, 16), (0x660F, 24), (0x6610, 32), (0x6801, 16), (0x6601, 8), (0x6603, 24), (0x6721, 32), (0x1234, 16)):
        for password in ('secret', 'infected'):
            def derive(seed: bytes) -> bytes:
                return PBKDF2(seed.decode('latin1'), seed, dkLen=size * 2 + 2, count=1000, hmac_hash_module=SHA1)
            iv = rng.randbytes(16)
            rd = rng.randbytes(32)
            master = derive(SHA1.new(password.encode('utf8')).digest())[:size]
            if algorithm == 0x6801:
                from Cryptodome.Cipher import ARC4
                erd = ARC4.new(master).encrypt(rd)
            elif size in (16, 24, 32) and algorithm in (0x660E, 0x660F, 0x6610):
                erd = AES.new(master, AES.MODE_CBC, iv=iv).encrypt(rd)
            else:
                erd = rd
            material = derive(SHA1.new(iv + rd).digest())
            if algorithm == 0x6801:
                body = ARC4.new(material[:size]).encrypt(padded)
            elif algorithm in (0x660E, 0x660F, 0x6610):
                body = AES.new(material[:size], AES.MODE_CBC, iv=iv).encrypt(padded)
            else:
                body = padded
            validation = material[size * 2:] + HMAC.new(material[size:size * 2], body, SHA1).digest()[:10]
            header = struct.pack('<H', len(iv)) + iv + struct.pack('<IHHHH', 0, 3, algorithm, size * 8, 1)
            header += struct.pack('<H', len(erd)) + erd + struct.pack('<IH', 0, len(validation) + 4) + validation + bytes(4)
            archive = entry(b'strong.txt', header + body, 0, 0x41, zlib.crc32(padded), len(padded))
            q.variants(archive, '', '-p secret', '-p wrong', '-L')
            if algorithm == 0x6610 and password == 'secret':
                q.damaged(archive, '-p', 'secret')
                q.flips(archive, range(40, 40 + len(header), 3), '-p', 'secret')


def xtzip(q: Questions):
    plain = pyzip()
    q.variants(
        plain, '', '-l', '-d', '-j', '-r', '-e', '-z', '-zz', '-P name', '-P name -l', '*.txt', 'folder/*', 'zeros.bin',
        '-D when', '-D when -l', 'DATA.json', 'data.json', '-l *sub*', '-x *.bin', '-p pw', '-p infected', '-L', '-L -l',
        'nomatch', '-r \\.txt$',
    )
    q.ask(plain, '-j', meta={'path': {'s': 'dir/archive.zip'}})
    for method in (zipfile.ZIP_STORED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
        q.variants(pyzip(method=method), '', '-l')
        q.variants(pyzip(method=method, stream=True), '', '-l')
        q.ask(pyzip(method=method, zip64=True))
    q.variants(pyzip(zip64=True), '', '-l', '-L')
    q.variants(pyzip(stream=True), '', '-l', '-L')
    q.variants(pyzip(stream=True, zip64=True), '', '-l')
    q.ask(pyzip({'big.txt': TEXT}))
    q.ask(pyzip({'big.txt': TEXT}, zipfile.ZIP_LZMA))
    q.ask(pyzip({'big.txt': TEXT}, zipfile.ZIP_BZIP2))
    q.ask(pyzip({'zeros': bytes(0x20000)}))
    q.ask(pyzip({'zeros': bytes(0x20000)}, zipfile.ZIP_LZMA))

    names = {
        'gr\u00fc\u00dfe.txt': b'latin', '\u4e16\u754c/\u6587\u4ef6.txt': b'cjk', 'emoji \U0001f600.bin': b'astral',
        'back\\slash.txt': b'backslash', 'UPPER.TXT': b'upper', 'upper.txt': b'lower', ' space .txt': b'space',
        'a/b/c/d/e/f.txt': b'deep', './dot/../dots.txt': b'dots', '/absolute.txt': b'absolute',
    }
    unicode = pyzip(names)
    q.variants(unicode, '', '-l', 'upper.txt', 'UPPER.TXT', '*.TXT', '-e upper.txt', '*\u6587\u4ef6*', 'gr*')
    duplicates = pyzip([
        ('same.txt', b'first'), ('same.txt', b'second'), ('other.txt', b'other'), ('same.txt', b'third'),
        ('same.txt/1', b'numbered'), ('b', b'b'), ('a', b'a'), ('B', b'B'),
    ])
    q.variants(duplicates, '', '-l', 'same.txt', 'same.txt/2', 'same.txt/1', 'same*')
    directories = pyzip([
        ('dir/', b''), ('dir/file.txt', b'in dir'), ('empty/', b''), ('dir\\', b''), ('notdir', b''),
        ('dir/with/data/', b'directory with data'), ('', b'empty name'), ('.', b'dot'), ('..', b'dots'),
    ])
    q.variants(directories, '', '-l')
    q.variants(pyzip(comment=b'This is the comment of the archive.', file_comment=b'file comment'), '', '-l')
    q.variants(pyzip(comment=b'PK\x05\x06 looks like a record'), '', '-l')
    q.variants(pyzip(comment=b'PK\x03\x04' + bytes(40)), '', '-l')
    q.variants(pyzip({}), '', '-l')
    q.variants(pyzip({}, comment=b'only a comment'), '', '-l')
    q.variants(pyzip({'only.txt': b''}), '', '-l')
    q.variants(pyzip({'only.txt': b''}, zipfile.ZIP_STORED), '', '-l')
    q.variants(pyzip({'e1': b'', 'e2': b'', 'full': b'content'}, zipfile.ZIP_STORED), '', '-l')

    # Empty files in front of an entry with a data descriptor.
    target = Unseekable()
    with zipfile.ZipFile(target, 'w', zipfile.ZIP_STORED) as archive:
        archive.writestr(zipfile.ZipInfo('empty.txt', DATE), b'')
        with archive.open(zipfile.ZipInfo('streamed.txt', DATE), 'w') as out:
            out.write(b'streamed content')
    q.variants(bytes(target.buffer), '', '-l', '-L')
    target = io.BytesIO()
    with zipfile.ZipFile(target, 'w', zipfile.ZIP_STORED) as archive:
        archive.writestr(zipfile.ZipInfo('empty.txt', DATE), b'')
        archive.writestr(zipfile.ZipInfo('mentions.txt', DATE), b'a data descriptor starts with PK\x07\x08, they say')
        archive.writestr(zipfile.ZipInfo('last.txt', DATE), b'last')
    q.variants(target.getvalue(), '', '-l', '-L')

    # Data in front of and behind the archive, and several archives.
    small = pyzip({'a.txt': b'alpha', 'b/c.txt': b'gamma' * 30})
    other = pyzip({'x.txt': b'chi', 'a.txt': b'another alpha'}, zipfile.ZIP_STORED)
    third = pyzip({'third.bin': bytes(range(256))}, zipfile.ZIP_BZIP2)
    for prefix in (b'MZ' + bytes(98), b'#!/bin/sh\nexit 0\n', b'\0', b'PK', b'PK\x03\x04', b'PK\x01\x02' + bytes(60), bytes(4096)):
        q.variants(prefix + small, '', '-l')
    for suffix in (b'\0', b'appended data', bytes(100), b'PK\x03\x04appended', b'PK\x05\x06'):
        q.variants(small + suffix, '', '-l')
    q.variants(b'stub' + small + b'tail', '', '-l', '-L')
    q.variants(small + other, '', '-l', '-L', '-L -l', '-L a.txt', '-L x.txt')
    q.variants(other + small, '', '-L', '-L -l')
    q.variants(small + other + third, '', '-L', '-L -l')
    q.variants(small + b'between the archives' + other, '', '-L', '-L -l')
    q.variants(b'in front' + small + other, '', '-L', '-L -l')
    q.variants(small + small, '', '-L', '-L -l')
    q.variants(small + pyzip({}), '', '-L')
    q.variants(pyzip({}) + small, '', '-L')
    q.variants(pyzip({'inner.zip': small, 'note.txt': b'outer'}, zipfile.ZIP_STORED), '', '-l', '-L', '-L -l')
    q.variants(pyzip({'inner.zip': small, 'note.txt': b'outer'}), '', '-l')
    q.variants(pyzip({'note.txt': b'outer', 'inner.zip': small}, zipfile.ZIP_STORED), '', '-l', '-L')
    q.variants(pyzip({'inner.zip': pyzip(zip64=True), 'note.txt': b'outer'}, zipfile.ZIP_STORED), '', '-l', '-L')
    q.variants(pyzip({'inner.zip': other, 'note.txt': b'outer'}, zipfile.ZIP_STORED, zip64=True), '', '-l', '-L')
    q.variants(pyzip({'AndroidManifest.xml': b'\x03\x00\x08\x00' + bytes(60), 'classes.dex': b'dex\n035'}), '', '-l')
    q.variants(pyzip({'AndroidManifest.xml': b'<manifest/>', 'classes.dex': b'dex\n035'}), '', '-l')
    q.variants(b'PK00' + small, '', '-l')
    q.variants(b'Cr24' + bytes.fromhex('03000000' '04000000') + b'head' + small, '', '-l')
    q.variants(b'Cr24' + bytes.fromhex('02000000' '02000000' '03000000') + b'kksss' + small, '', '-l')
    q.variants(b'Cr24' + bytes.fromhex('07000000') + small, '', '-l')
    q.variants(b'Cr24' + bytes.fromhex('03000000'), '')

    # Changes to single fields of a small archive.
    single = pyzip({'file.txt': b'The content of the file.' * 4})
    local = single.index(b'PK\x03\x04')
    central = single.index(b'PK\x01\x02')
    eocd = single.index(b'PK\x05\x06')
    for at in (4, 6, 7, 8, 9, 10, 12, 14, 18, 22, 26, 28, 30, 40):
        q.flips(single, [local + at], '')
        q.flips(single, [local + at], '-L')
    for at in (4, 6, 8, 9, 10, 11, 12, 14, 16, 20, 24, 28, 30, 32, 34, 36, 38, 42, 46, 50):
        q.flips(single, [central + at], '')
        q.flips(single, [central + at], '-L')
    for at in range(4, 22):
        q.flips(single, [eocd + at], '')
    for method in (1, 2, 5, 6, 7, 9, 10, 12, 14, 20, 93, 95, 98, 99, 0x4242):
        patched = bytearray(single)
        patched[local + 8:local + 10] = method.to_bytes(2, 'little')
        patched[central + 10:central + 12] = method.to_bytes(2, 'little')
        q.variants(bytes(patched), '', '-L')
    stored = pyzip({'file.txt': b'The content of the file.' * 4}, zipfile.ZIP_STORED)
    for method in (1, 2, 3, 4, 5, 6, 8, 9, 12, 14, 93, 95, 98):
        patched = bytearray(stored)
        at = stored.index(b'PK\x03\x04')
        patched[at + 8:at + 10] = method.to_bytes(2, 'little')
        at = stored.index(b'PK\x01\x02')
        patched[at + 10:at + 12] = method.to_bytes(2, 'little')
        q.variants(bytes(patched), '', '-L')
    q.damaged(plain)
    q.damaged(plain, '-l')
    q.damaged(small, '-L')
    q.damaged(pyzip(stream=True))
    q.damaged(pyzip(zip64=True), '-l')
    q.damaged(pyzip({'t.txt': TEXT}, zipfile.ZIP_LZMA), '-L')
    q.damaged(pyzip({'t.txt': TEXT}, zipfile.ZIP_BZIP2), '-L')
    q.damaged(small + other, '-L')
    for junk in (b'', b'PK', b'PK\x05\x06', b'PK\x05\x06' + bytes(18), b'PK\x06\x06' + bytes(60), b'not a zip archive at all',
                 b'PK\x03\x04' + bytes(26), b'PK\x05\x06' + bytes(17), bytes(22) + b'PK\x05\x06' + bytes(18)):
        q.ask(junk)

    # Archives of other programs.
    for arguments in ([], ['--options', 'zip:compression=store'], ['--options', 'zip:compression=deflate'],
                      ['--options', 'zip:compression=bzip2'], ['--options', 'zip:compression=lzma'],
                      ['--options', 'zip:compression=xz'], ['--options', 'zip:compression=zstd'],
                      ['--options', 'zip:zip64'], ['--options', 'zip:hdrcharset=CP437']):
        if archive := bsdtar(*arguments):
            q.variants(archive, '', '-l')
    for encryption in ('zipcrypt', 'aes128', 'aes256'):
        for passphrase in ('infected', 'secret', 'password'):
            archive = bsdtar('--options', F'zip:encryption={encryption}', '--passphrase', passphrase)
            if not archive:
                continue
            q.variants(archive, '', '-l', '-p secret', '-p wrong', '-p infected', '-L', '-L -p wrong')
        if archive := bsdtar('--options', F'zip:encryption={encryption},compression=store', '--passphrase', 'secret'):
            q.variants(archive, '', '-p secret', '-L', '-L -p wrong')
            q.damaged(archive, '-p', 'secret')
    for arguments in (
        [], ['-mm=Copy'], ['-mm=Deflate64'], ['-mm=BZip2'], ['-mm=LZMA'], ['-mm=PPMd'], ['-mm=xz'], ['-mm=ZSTD'],
        ['-mcu=on'], ['-mx=9'], ['-mm=Deflate', '-mx=1'],
    ):
        if archive := sevenzip(*arguments):
            q.variants(archive, '', '-l')
        # More than a megabyte of output for Deflate64, which the reference decodes in pieces of that size.
        size = 0x120000 if 'Deflate64' in arguments[-1:] else 0x8000
        if archive := sevenzip(*arguments, files={'text.txt': TEXT, 'zeros.bin': bytes(size)}):
            q.variants(archive, '')
    for arguments in (
        ['-pinfected'], ['-psecret'], ['-pinfected', '-mem=AES128'], ['-psecret', '-mem=AES192'], ['-psecret', '-mem=AES256'],
        ['-pvirus', '-mem=AES256', '-mm=Deflate64'], ['-psecret', '-mem=ZipCrypto', '-mm=Copy'],
        ['-psecret', '-mem=AES256', '-mm=Copy'], ['-ppass\u00e4', '-mem=AES256'], ['-ppass\u00e4'],
        ['-psecret', '-mem=AES256', '-mm=LZMA'], ['-pflare', '-mm=BZip2'],
    ):
        if archive := sevenzip(*arguments):
            q.variants(archive, '', '-l', '-p secret', '-p wrong', '-L', '-L -p wrong', '-p pass\u00e4', '-p \u03c0')
    for arguments in (['-psecret', '-mem=AES256'], ['-psecret']):
        if archive := sevenzip(*arguments, files={'one.txt': TEXT}):
            q.damaged(archive, '-p', 'secret')
            q.damaged(archive, '-L')
    if archive := sevenzip('-mm=Deflate64', files={'text.txt': TEXT * 4, 'data.bin': bytes(range(256)) * 64}):
        q.damaged(archive, '-L')
    if archive := sevenzip('-mm=LZMA', files={'text.txt': TEXT * 4}):
        q.damaged(archive, '-L')
    if archive := sevenzip('-mm=xz', files={'text.txt': TEXT * 4}):
        q.damaged(archive, '-L')
    # PPMd: text that is long enough to exhaust the memory of the model, which restarts it then.
    import random
    rng = random.Random(0x50504D)
    words = [bytes(rng.choice(b'abcdefghijklmnopqrstuvwxyz') for _ in range(rng.randrange(2, 9))) for _ in range(40)]
    for lines, arguments in (
        (300, ['-mmem=1m']), (5000, ['-mmem=1m']), (5000, ['-mmem=1m', '-mo=2']), (5000, ['-mmem=1m', '-mo=16']),
        (7000, ['-mmem=2m', '-mo=8']), (1500, ['-mmem=64m', '-mo=12']),
    ):
        text = b''.join(
            b'%d %s\n' % (k, b' '.join(words[(k * j + rng.randrange(3)) % 40] for j in range(1, 6))) for k in range(lines))
        archive = sevenzip('-mm=PPMd', *arguments, files={'text.txt': text, 'short.txt': TEXT})
        if not archive:
            continue
        q.ask(archive)
        if len(archive) > LIMIT:
            continue
        # The other way to continue when the memory is exhausted: the data decodes differently from there.
        at = archive.index(b'text.txt') + 8
        other = bytearray(archive)
        other[at + 1] |= 0x10
        q.ask(bytes(other), '-L')
        if lines == 300:
            q.damaged(archive, '-L')
    for header in (b'\x05\x00', b'\x05\x10', b'\x01\x00', b'\x0f\x00', b'\x00\x00', b'\x05\x20', b'\x35\x00'):
        for seed in range(5):
            q.ask(craft(header + random.Random(seed).randbytes(700), 98, 5000), '-L')
    q.ask(craft(b'\x05\x00', 98, 50), '-L')
    q.ask(craft(b'\x05', 98, 50), '-L')
    q.ask(craft(b'\x05\x00\x00\x00', 98, 50), '-L')

    for arguments in ([], ['-0'], ['-9'], ['-e', '-P', 'infected'], ['-e', '-P', 'secret'], ['-fd'], ['-fz'], ['-Z', 'bzip2']):
        if archive := infozip(*arguments):
            q.variants(archive, '', '-l', '-p secret')
    if archive := powershell():
        q.variants(archive, '', '-l')

    crafted(q, small)

    # A wheel of pip, if there is a small one.
    for wheel in sorted(Path(sys.prefix).rglob('*.whl')):
        if wheel.stat().st_size <= LIMIT:
            q.variants(wheel.read_bytes(), '-l', '*.py')
            break


def main():
    folder = Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)
    q = Questions('xtzip')
    xtzip(q)
    q.save(folder)


if __name__ == '__main__':
    main()
