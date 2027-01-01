"""
Builds the inputs for the conformance vectors of the unit `xttar` and writes them as a question
file for `ask.py`. The inputs are authentic: they are produced by the module `tarfile` of the
Python standard library, by the bsdtar that ships with Windows, by the GNU tar that ships with
Git for Windows, and by `git archive`; nothing is taken from the Python test data store. Header
blocks with unusual fields are made by `tarfile` and then patched. Only the inputs are chosen
here, the expected outputs always come from the reference implementation:

    oracle/.venv/Scripts/python.exe -I conformance/tools/extract_vectors_tar.py temp/extract-tar/questions
    oracle/.venv/Scripts/python.exe -I conformance/tools/ask.py temp/extract-tar/questions/xttar.jsonl

No input may make the reference run forever: a member with a size below -511 that is not the
first one does that, see temp/bugs/extract_tar.md.

usage: extract_vectors_tar.py <output directory>
"""
from __future__ import annotations

import bz2
import gzip
import io
import json
import lzma
import os
import random
import subprocess
import sys
import tarfile
import tempfile

from pathlib import Path

MTIME = 1700000000
LIMIT = 0x10000

BSDTAR = 'C:/Windows/System32/tar.exe'
GNUTAR = 'C:/Program Files/Git/usr/bin/tar.exe'


class Questions:
    def __init__(self, unit: str):
        self.unit = unit
        self.rows: list[dict] = []
        self.seen: set[str] = set()

    def ask(self, data: bytes, *argv: str, meta: dict | None = None):
        if len(data) > LIMIT:
            raise ValueError(F'input of {len(data)} bytes for {self.unit} is too large')
        row = {'unit': self.unit, 'argv': list(argv), 'input': 'h:' + data.hex()}
        if meta:
            row['meta'] = meta
        key = json.dumps(row, sort_keys=True)
        if key not in self.seen:
            self.seen.add(key)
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

    def dented(self, data: bytes, *argv: str):
        """
        A few of the damaged variants, for inputs that are large.
        """
        n = len(data)
        for cut in (n // 4, n // 2, n - n // 4, n - 1):
            self.ask(data[:cut], *argv)
        for position in (n // 3, n // 2, n - 2):
            flipped = bytearray(data)
            flipped[position] ^= 0x5A
            self.ask(bytes(flipped), *argv)
        self.ask(data + b'trailing garbage', *argv)

    def save(self, folder: Path):
        with open(folder / F'{self.unit}.jsonl', 'w', encoding='utf8', newline='\n') as out:
            for row in self.rows:
                out.write(json.dumps(row, sort_keys=True))
                out.write('\n')
        size = sum(len(row['input']) for row in self.rows)
        print(F'{self.unit}: {len(self.rows)} questions, {size >> 10} KiB')


PATH_OPTIONS = [
    '', '-l', '-d', '-j', '-r', '-e', '-z', '-zz', '-P name', '-P name -l', '-P name -d', '-P size',
]

FILES = {
    'readme.txt': b'The quick brown fox jumps over the lazy dog.\n',
    'empty.bin': b'',
    'folder/zeros.bin': bytes(300),
    'folder/sub/Data.JSON': b'{"key": [1, 2, 3]}',
    'folder/sub/data.txt': b'second file\r\n' * 20,
}


def populate(base: Path, files: dict[str, bytes]):
    for name, content in files.items():
        path = base / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    for root, folders, names in os.walk(base, topdown=False):
        for name in [*names, *folders]:
            os.utime(Path(root) / name, (MTIME, MTIME))
    os.utime(base, (MTIME, MTIME))


def trim(archive: bytes) -> bytes:
    """
    Removes the blocks of zeros that pad an archive to the size of a record, except for the two
    that end it.
    """
    size = len(archive)
    while size >= 512 and not any(archive[size - 512:size]):
        size -= 512
    return archive[:size + 1024]


def bsdtar(*arguments: str, files: dict[str, bytes]) -> bytes:
    """
    Creates an archive from the given files with the tar program of Windows, which is bsdtar.
    """
    with tempfile.TemporaryDirectory() as root:
        base = Path(root) / 'in'
        populate(base, files)
        out = Path(root) / 'archive'
        names = sorted({name.split('/')[0] for name in files})
        subprocess.run(
            [BSDTAR, '--uid', '0', '--gid', '0', '--uname', '', '--gname', '', *arguments,
                '-cf', str(out), '-C', str(base), *names], check=True, stderr=subprocess.DEVNULL)
        return out.read_bytes()


def gnutar(*arguments: str, files: dict[str, bytes]) -> bytes:
    """
    Creates an archive from the given files with GNU tar.
    """
    with tempfile.TemporaryDirectory() as root:
        base = Path(root) / 'in'
        populate(base, files)
        names = sorted({name.split('/')[0] for name in files})
        done = subprocess.run(
            [GNUTAR, '--owner=0', '--group=0', '--numeric-owner', F'--mtime=@{MTIME}', '--sort=name',
                *arguments, '-cf', '-', *names], check=True, cwd=base, stdout=subprocess.PIPE)
        return done.stdout


def git_archive(*arguments: str, files: dict[str, bytes]) -> bytes:
    """
    Creates an archive of a commit in a temporary repository with `git archive`.
    """
    with tempfile.TemporaryDirectory() as root:
        populate(Path(root), files)
        env = dict(os.environ)
        date = F'{MTIME} +0000'
        env.update(GIT_AUTHOR_DATE=date, GIT_COMMITTER_DATE=date, GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull)
        git = [
            'git', '-C', root, '-c', 'user.name=Nobody', '-c', 'user.email=nobody@example.com', '-c',
            'core.autocrlf=false', '-c', 'commit.gpgsign=false', '-c', 'init.defaultBranch=main', '-c', 'core.fileMode=false',
        ]
        quiet = dict(check=True, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        subprocess.run([*git, 'init', '-q'], **quiet)
        subprocess.run([*git, 'add', '-A'], **quiet)
        subprocess.run([*git, 'commit', '-q', '-m', 'the only commit'], **quiet)
        return subprocess.run([*git, 'archive', *arguments, 'HEAD'], **quiet).stdout


def member(name: str, data: bytes = b'', mtime: float = MTIME, type: bytes = tarfile.REGTYPE, **more) -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mtime = mtime
    info.type = type
    info.mode = 0o755 if type == tarfile.DIRTYPE else 0o644
    for key, value in more.items():
        setattr(info, key, value)
    return info, data


def pytar(members, format=tarfile.PAX_FORMAT, end=True, **options) -> bytes:
    """
    Creates an archive with the module tarfile. Without `end`, the blocks of zeros that end the
    archive are left out; otherwise there are two of them.
    """
    buffer = io.BytesIO()
    archive = tarfile.open(fileobj=buffer, mode='w:', format=format, **options)
    for info, data in members:
        archive.addfile(info, io.BytesIO(data) if info.isreg() or info.type not in tarfile.SUPPORTED_TYPES else None)
    size = buffer.tell()
    archive.close()
    data = buffer.getvalue()[:size]
    return data + bytes(1024) if end else data


def standard_members(long_names: bool = True):
    members = [
        member('folder', type=tarfile.DIRTYPE),
        member('readme.txt', b'The quick brown fox jumps over the lazy dog.\n'),
        member('empty.bin', b''),
        member('folder/zeros.bin', bytes(300), mtime=MTIME + 86400 * 200),
        member('folder/sub/', type=tarfile.DIRTYPE),
        member('folder/sub/Data.JSON', b'{"key": [1, 2, 3]}'),
        member('folder/sub/data.txt', b'second file\r\n' * 20),
        member('folder/link', type=tarfile.SYMTYPE, linkname='zeros.bin'),
        member('folder/hard', type=tarfile.LNKTYPE, linkname='readme.txt'),
        member('grüße/世界.txt', 'unicode name ä'.encode('utf8')),
        member('epoch.txt', b'mtime zero', mtime=0),
        member('readme.txt', b'the second readme'),
        member('readme.txt', b'the third readme', mtime=MTIME + 1),
        member('pipe', type=tarfile.FIFOTYPE),
        member('device', type=tarfile.CHRTYPE, devmajor=1, devminor=3),
        member('exactly.bin', bytes(range(256)) * 2),
        member('contiguous.bin', b'contiguous file', type=tarfile.CONTTYPE),
        member('deep/' + 'd' * 60 + '/' + 'e' * 50 + '/file.txt', b'needs the prefix field'),
    ]
    if long_names:
        members += [
            member('long/' + 'n' * 120 + '.txt', b'name longer than one hundred'),
            member('long/' + '/'.join(['p' * 40] * 8) + '.txt', b'name longer than two hundred and fifty-five'),
            member('long/link', type=tarfile.SYMTYPE, linkname='t' * 150),
            member('fraction.txt', b'mtime with a fraction', mtime=MTIME + 0.75),
        ]
    return members


def middle_members(long_names: bool = True):
    members = [
        member('readme.txt', b'The quick brown fox jumps over the lazy dog.\n'),
        member('folder', type=tarfile.DIRTYPE),
        member('folder/zeros.bin', bytes(300), mtime=MTIME + 86400 * 200),
        member('folder/sub/Data.JSON', b'{"key": [1, 2, 3]}'),
        member('folder/link', type=tarfile.SYMTYPE, linkname='zeros.bin'),
        member('folder/sub/data.txt', b'second file\r\n' * 50),
    ]
    if long_names:
        members.insert(3, member('long/' + 'n' * 120 + '.txt', b'name longer than one hundred'))
    return members


def blocks(data: bytes):
    for k in range(0, len(data) + 1, 512):
        yield data[:k]


def checksum(header: bytearray, signed: bool = False) -> bytearray:
    header[148:156] = b' ' * 8
    total = sum(b - 256 if signed and b > 127 else b for b in header)
    header[148:156] = b'%06o\0 ' % (total & 0o777777)
    return header


def raw_header(name: bytes, data: bytes = b'', signed: bool = False, **fields: bytes) -> bytes:
    """
    A header block that is made by tarfile for an ASCII name and then patched: fields are given
    as `o<offset>=bytes`, and the checksum is computed again. The data follows the header.
    """
    info, _ = member('x', data)
    header = bytearray(info.tobuf(tarfile.USTAR_FORMAT))
    header[0:100] = name.ljust(100, b'\0')
    for key, value in fields.items():
        offset = int(key[1:])
        header[offset:offset + len(value)] = value
    body = data + bytes(-len(data) % 512)
    return bytes(checksum(header, signed)) + body


def pax_record(key: bytes, value: bytes) -> bytes:
    size = len(key) + len(value) + 3
    while True:
        record = b'%d %s=%s\n' % (size, key, value)
        if len(record) == size:
            return record
        size = len(record)


def pax_block(records: bytes, type: bytes = b'x') -> bytes:
    return raw_header(b'PaxHeader/x', records, o156=type)


def xttar(q: Questions):
    rng = random.Random(0x7A12)
    end = bytes(512)
    last = raw_header(b'last.txt', b'the last file')

    # Most archives that are assembled here from single blocks end without a block of zeros.
    def solo(*parts: bytes) -> bytes:
        return b''.join(parts)

    def one_file(*parts: bytes) -> bytes:
        return b''.join(parts) + last

    # tarfile, the three formats
    pax = pytar(standard_members())
    gnu = pytar(standard_members(), tarfile.GNU_FORMAT)
    ustar = pytar(standard_members(False), tarfile.USTAR_FORMAT)
    q.variants(pax, '', '-l', '-D when -l', 'epoch.txt', '-l -r n{100}', 'fraction.txt')
    q.variants(gnu, '', '-l', '-D when *.bin')
    q.variants(ustar, '', '-l', '-D stamp readme.txt')
    q.ask(pytar(middle_members()) + bytes(10240 - len(pytar(middle_members())) % 10240), '-l')
    mid = pytar(middle_members())
    mid_gnu = pytar(middle_members(), tarfile.GNU_FORMAT)
    mid_ustar = pytar(middle_members(False), tarfile.USTAR_FORMAT)
    q.variants(
        mid, *PATH_OPTIONS, '*.txt', 'folder/*', 'zeros.bin', '-D when', 'DATA.json', 'data.json', '-l *sub*', 'link',
        'folder', 'nomatch', '-j *.bin', 'folder/sub', '*/*/*', '-x folder/* -x long/*', '-l -x *.txt',
    )
    q.ask(mid, '-j', meta={'path': {'s': 'backup.tar'}})
    q.ask(mid, '-j', '*.bin', meta={'path': {'s': 'some/dir/backup.tar'}})
    q.ask(mid_gnu, '-j', '-P', 'name', meta={'name': {'s': 'custom'}, 'path': {'s': 'unused'}})
    q.ask(mid_ustar, '-d', 'readme.txt', meta={'path': {'s': 'kept'}})
    q.damaged(mid, '-l')
    q.dented(mid)
    q.dented(mid_gnu, '-l')
    q.dented(mid_ustar, '-l')
    for part in blocks(mid[:-1024]):
        q.ask(part, '-l')
    for part in blocks(mid_gnu[:-1024]):
        q.ask(part, '-l')

    # compressed archives
    small = pytar([
        member('a.txt', b'first'), member('dir', type=tarfile.DIRTYPE), member('dir/b.bin', bytes(range(256)) * 3),
        member('c.txt', b'third' * 300, mtime=MTIME + 5),
    ])
    large = pytar([
        member('a.txt', b'the first file'), member('noise.bin', rng.randbytes(700)), member('text.txt', b'some text\n' * 900),
        member('lines.txt', b''.join(b'line %d of the text\n' % k for k in range(300))), member('other.bin', rng.randbytes(200)),
        member('more.txt', b'more text\n' * 900), member('tail.txt', b'the last file'),
    ]) + bytes(8192)
    noisy = pytar([member(F'n{k}.bin', rng.randbytes(1200 + 400 * k)) for k in range(5)] + [member('end.txt', b'the end')])
    one = pytar([member('one.txt', b'first archive')], end=False)
    two = pytar([member('two.txt', b'second archive')])
    packers = {
        'gz': lambda data: gzip.compress(data, mtime=0),
        'bz2': bz2.compress,
        'xz': lzma.compress,
        'lzma': lambda data: lzma.compress(data, format=lzma.FORMAT_ALONE),
        'xz-crc32': lambda data: lzma.compress(data, check=lzma.CHECK_CRC32),
        'xz-none': lambda data: lzma.compress(data, check=lzma.CHECK_NONE),
        'xz-sha256': lambda data: lzma.compress(data, check=lzma.CHECK_SHA256),
    }
    for name, pack in packers.items():
        q.variants(pack(mid), '', '-l', '*.txt', '-D when -l')
        packed = pack(small)
        q.damaged(packed, '-l')
        if name.startswith('xz-'):
            continue
        q.damaged(packed)
        q.ask(pack(small[:-1024]), '-l')
        q.ask(pack(small[:2048]), '-l')
        q.ask(pack(small[:2048 + 100]), '-l')
        q.ask(pack(small[:1500]), '-l')
        q.ask(pack(small[:1500]))
        q.ask(pack(small[:300]), '-l')
        q.ask(pack(b''), '-l')
        q.ask(pack(bytes(512)), '-l')
        q.ask(pack(bytes(100)), '-l')
        q.ask(pack(b'this is not a tar archive at all' * 40), '-l')
        q.ask(bytes(300) + packed, '-l')
        q.ask(b'junk' * 100 + packed, '-l')
        packed = pack(large)
        q.variants(packed, '', '-l')
        q.damaged(packed, '-l')
        n = len(packed)
        for position in range(n // 16, n, n // 16):
            flipped = bytearray(packed)
            flipped[position] ^= 0x10
            q.ask(bytes(flipped), '-l')
            q.ask(bytes(flipped))
            q.ask(packed[:position], '-l')
            q.ask(packed[:position])
        for size in (1024, 8192, 8193, 8704, 16384, len(large) - 8192, len(large) - 8192 - 1024):
            q.ask(pack(large[:size]), '-l')
            q.ask(pack(large[:size]) + b'garbage behind the stream', '-l')
            q.ask(pack(large[:size])[:-1], '-l')
            q.ask(pack(large[:size])[:-1])
        # several streams in one file
        for tail in (
            pack(two), bytes(5) + pack(two), pack(two)[:-6], pack(two)[:20], pack(two)[:1], pack(two)[:5], pack(two)[:14],
            b'\x1f', b'\x1f\x8b', b'B', b'BZh9', b'BZh91AY&SY', b'\xfd7zXZ', b'\xfd7zXZ\0\0\0\0\0\0\0\0\0\0', b'\xfd7zXZ\0\0\x04\xe6\xd6\xb4\x46',
            b'\xfd7zXZ\0\0\x04\xe6\xd6\xb4\x46\x02', bytes(1), bytes(3), bytes(4), bytes(5), bytes(12), bytes(13), bytes(17), bytes(18),
            bytes(19), bytes(64), b']\0\0\x80\0', b']\0\0\x80\0' + b'\xff' * 8, b']\0\0\x80\0' + b'\xff' * 8 + bytes(5), b']\0\0\x80\0' + b'\xff' * 8 + bytes(40),
            b']\0\0\x80\0' + bytes(8) + bytes(40), b']\0\0\x81\0' + bytes(40), b'\xe0' + bytes(40), b'garbage behind the stream', b'\x00garbage',
            pack(one), pack(b'x' * 512), pack(b''), pack(b'') + pack(two), bytes(8) + b'x', b'\0\0\0\0' + pack(two), b'\0\0\0' + pack(two),
        ):
            q.ask(pack(one) + tail, '-l')
        q.ask(pack(one + two[:512]) + b'garbage behind the stream', '-l')
        q.ask(pack(two) + pack(one), '-l')
        q.ask(pack(two) + b'garbage behind the stream', '-l')
        q.ask(pack(two) + b'garbage behind the stream')
        q.ask(pack(pack(two)), '-l')
        # a second stream that is damaged or cut off
        packed = pack(mid)
        n = len(packed)
        for position in (n // 3, n // 2, n - 30, n - 7, n - 2):
            flipped = bytearray(packed)
            flipped[position] ^= 0x10
            q.ask(pack(one) + bytes(flipped), '-l')
            q.ask(pack(one) + bytes(flipped))
            q.ask(bytes(flipped))
            q.ask(pack(one) + packed[:position], '-l')
            q.ask(pack(one) + packed[:position])
            q.ask(packed[:position] + packed[position + 2:], '-l')
            q.ask(packed[:position] + packed[position + 2:])
        # every place where the end of a stream can be cut off
        for packed in (pack(small), pack(mid)):
            for cut in range(1, 16):
                q.ask(packed[:-cut], '-l')
        # more compressed data than Python reads at once, which are 8 KiB for bzip2 and xz
        packed = pack(noisy)
        q.variants(packed, '', '-l')
        n = len(packed)
        for position in (n // 2, 8100, 8300, n - 40, n - 3):
            flipped = bytearray(packed)
            flipped[position] ^= 0x10
            q.ask(bytes(flipped), '-l')
            q.ask(bytes(flipped))
            q.ask(packed[:position], '-l')
            q.ask(packed[:position])
            q.ask(packed[:position] + packed[position + 1:], '-l')
    q.ask(gzip.compress(bz2.compress(small), mtime=0), '-l')
    q.ask(gzip.compress(small, mtime=0) + bz2.compress(small), '-l')
    q.ask(bz2.compress(small) + lzma.compress(small), '-l')
    q.ask(lzma.compress(small) + gzip.compress(small, mtime=0), '-l')
    q.ask(lzma.compress(small, format=lzma.FORMAT_RAW, filters=[{'id': lzma.FILTER_LZMA2}]), '-l')
    q.ask(lzma.compress(small, filters=[{'id': lzma.FILTER_DELTA, 'dist': 4}, {'id': lzma.FILTER_LZMA2, 'preset': 6}]), '-l')
    q.ask(lzma.compress(small, filters=[{'id': lzma.FILTER_X86}, {'id': lzma.FILTER_LZMA2, 'preset': 6}]), '-l')
    q.ask(lzma.compress(small, format=lzma.FORMAT_ALONE, filters=[{'id': lzma.FILTER_LZMA1, 'dict_size': 1 << 16, 'lc': 0, 'lp': 2, 'pb': 0}]), '-l')
    q.ask(lzma.compress(small, format=lzma.FORMAT_ALONE, filters=[{'id': lzma.FILTER_LZMA1, 'dict_size': 5000}]), '-l')
    q.ask(lzma.compress(small, format=lzma.FORMAT_ALONE, filters=[{'id': lzma.FILTER_LZMA1, 'dict_size': 3 << 15}]), '-l')
    q.ask(gzip.compress(mid, mtime=MTIME, compresslevel=1), '-l')
    q.ask(gzip.compress(mid, mtime=MTIME, compresslevel=0), '-l')
    q.ask(bz2.compress(mid, 1), '-l')
    q.ask(lzma.compress(mid, preset=0), '-l')
    with io.BytesIO() as buffer:
        with gzip.GzipFile('archive.tar', 'wb', 9, buffer, mtime=MTIME) as stream:
            stream.write(small)
        named = buffer.getvalue()
    q.variants(named, '', '-l')
    q.ask(named[:10] + b'unterminated name', '-l')
    for flags in (2, 4, 16, 2 | 4 | 8 | 16, 0xE0):
        patched = bytearray(gzip.compress(small, mtime=0))
        patched[3] = flags
        extra = (b'\x04\0abcd' if flags & 4 else b'') + (b'name\0' if flags & 8 else b'') + (b'comment\0' if flags & 16 else b'') + (b'\x12\x34' if flags & 2 else b'')
        q.ask(bytes(patched[:10]) + extra + bytes(patched[10:]), '-l')
        q.ask(bytes(patched[:10]) + extra[:-1], '-l')
    zeros = pytar([member('zeros.bin', bytes(250000)), member('after.txt', b'behind many zeros')])
    multi = bz2.compress(zeros, 1)
    q.variants(multi, '-l', 'after.txt')
    q.damaged(multi, '-l')
    n = len(multi)
    for position in range(n // 16, n, n // 16):
        flipped = bytearray(multi)
        flipped[position] ^= 0x10
        q.ask(bytes(flipped), '-l')
        q.ask(bytes(flipped), 'after.txt')
        q.ask(multi[:position], '-l')
    for cut in range(1, 16):
        q.ask(multi[:-cut], '-l')
        q.ask(multi[:-cut], 'after.txt')
    for name in ('gz', 'xz', 'lzma'):
        q.variants(packers[name](zeros), '-l', 'after.txt')
        q.damaged(packers[name](zeros), '-l')
    # Zeros are streams of no bytes in the legacy format of lzma; another byte among them can be
    # the size of a stream.
    for position in (0, 1, 4, 5, 12, 13, 14, 17, 18, 23, 100, 414, 415, 419, 420, 421, 427, 428, 431, 432, 500, 511):
        for value in (0x01, 0x40):
            data = bytearray(512)
            data[position] = value
            q.ask(bytes(data), '-l')
    for size in (17, 18, 19, 36, 100, 1000, 1024, 1026):
        q.ask(bytes(size), '-l')
    # many extended headers in a row: the reference reads them recursively
    empty_pax = raw_header(b'PaxHeader/x', b'', o156=b'x')
    empty_long = raw_header(b'././@LongLink', b'', o156=b'L')
    target = raw_header(b'target.txt', b'behind many headers')
    for count in (1, 20):
        q.ask(empty_pax * count + target + end, '-l')
        q.ask(empty_long * count + target + end, '-l')
        q.ask(target + empty_pax * count + target + end, '-l')
    for count in (200, 1500, 5000):
        q.ask(gzip.compress(empty_pax * count + target + end, mtime=0), '-l')
        q.ask(gzip.compress(empty_long * count + target + end, mtime=0), '-l')
        q.ask(gzip.compress(target + empty_pax * count + target + end, mtime=0), '-l')

    # bsdtar
    tree = dict(FILES)
    tree['long/' + 'n' * 120 + '.txt'] = b'long name'
    tree['deep/' + 'd' * 60 + '/' + 'e' * 50 + '/file.txt'] = b'prefix'
    # The bsdtar of Windows crashes for names that the code page of the console cannot encode.
    western = dict(tree)
    western['grüße/über.txt'] = b'unicode'
    tree['grüße/世界.txt'] = b'unicode'
    for format in ('ustar', 'pax', 'gnutar', 'v7'):
        files = dict(FILES) if format == 'v7' else western
        archive = bsdtar(F'--format={format}', files=files)
        if format == 'ustar':
            q.ask(archive, '-l')
        archive = trim(archive)
        q.variants(archive, '', '-l', '-D when -l')
        archive = trim(bsdtar(F'--format={format}', files=FILES))
        q.dented(archive, '-l')
        q.ask(bytes(700) + archive, '-l')
        q.ask(b'prefix' * 100 + archive)
    for option in ('-z', '-j', '-J', '--lzma'):
        archive = bsdtar(option, files=western)
        q.variants(archive, '', '-l')
    q.ask(trim(bsdtar('--format=pax', '--options', 'pax:hdrcharset=BINARY', files=western)), '-l')
    q.ask(bsdtar('--format=ustar', files={'single.txt': b'x'}))
    for format in ('ustar', 'pax', 'v7'):
        q.damaged(trim(bsdtar(F'--format={format}', files={'single.txt': b'x', 'd/other.txt': b'y' * 600})), '-l')

    # GNU tar
    for format in ('gnu', 'pax', 'ustar', 'v7'):
        files = dict(FILES) if format in ('v7', 'ustar') else tree
        archive = gnutar(F'--format={format}', files=files)
        if format == 'gnu':
            q.ask(archive, '-l')
        archive = trim(archive)
        q.variants(archive, '', '-l')
        q.dented(trim(gnutar(F'--format={format}', files=FILES)), '-l')
    islands = bytearray(30000)
    for k in range(6):
        islands[k * 4096:k * 4096 + 100] = bytes([65 + k]) * 100
    sparse = {
        'plain.txt': b'before the sparse file', 'sparse.bin': bytes(islands), 'hole.bin': bytes(20000) + b'data behind a hole',
        'void.bin': bytes(30000), 'zz.txt': b'behind the sparse files',
    }
    for arguments in (
        ['--format=oldgnu'], ['--format=pax', '--sparse-version=0.0'],
        ['--format=pax', '--sparse-version=0.1'], ['--format=pax', '--sparse-version=1.0'],
    ):
        archive = trim(gnutar('--sparse', '--hole-detection=raw', *arguments, files=sparse))
        q.variants(archive, '', '-l', 'sparse.bin')
        q.dented(archive, '-l')
        n = len(archive)
        q.ask(archive[:n // 2])
        q.ask(archive[:n - n // 4], 'sparse.bin')
        if arguments[-1] in ('--format=oldgnu', '--sparse-version=1.0'):
            for part in blocks(archive[:-1024]):
                q.ask(part, '-l')
        packed = gzip.compress(archive, mtime=0)
        q.ask(packed)
        q.ask(packed[:len(packed) * 2 // 3])
    q.ask(trim(gnutar('--format=gnu', '--label=VOLUME', files=FILES)), '-l')
    q.ask(trim(gnutar('--format=pax', '--pax-option=comment=hello,mtime=123456789.5', files=FILES)), '-l')
    q.ask(trim(gnutar('--format=pax', '--pax-option=globexthdr.name=g,path=same.txt', files=FILES)), '-l')
    q.ask(trim(gnutar('--format=pax', '--pax-option=exthdr.name=%d/X/%f,delete=atime,delete=ctime', files=tree)), '-l')
    q.ask(gnutar('--format=gnu', '--blocking-factor=1', files=FILES), '-l')
    q.ask(trim(gnutar('--format=gnu', '--transform=s,^,./,', files=FILES)), '-l')
    q.ask(gnutar('--format=gnu', '-z', files=FILES), '-l')
    q.ask(gnutar('--format=gnu', '-j', files=FILES), '-l')
    q.ask(gnutar('--format=gnu', '-J', files=FILES), '-l')

    # git archive
    archive = git_archive('--format=tar', files=FILES)
    q.ask(archive, '-l')
    archive = trim(archive)
    q.variants(archive, '', '-l', '*.txt', '-D when -l', '-j')
    q.damaged(archive, '-l')
    q.variants(trim(git_archive('--format=tar', '--prefix=project-1.0/', files=FILES)), '', '-l')
    q.variants(git_archive('--format=tar.gz', files=FILES), '', '-l')

    # data in front of the archive, several archives
    tiny = pytar([member('a.txt', b'first'), member('b.txt', b'second')])
    tiny_gnu = pytar([member('a.txt', b'first'), member('b.txt', b'second')], tarfile.GNU_FORMAT)
    tiny_v7 = trim(bsdtar('--format=v7', files={'a.txt': b'first'}))
    for junk in (
        b'j', b'junk' * 64, b'junk' * 65, b'junk' * 128 + b'j', bytes(512), bytes(1024), bytes(257), bytes(256),
        b'junk with ustar inside', b'x' * 300 + b'ustar' + b'y' * 300, b'x' * 257 + b'ustar', b'x' * 256 + b'ustar',
        b'x' * 258 + b'ustar', b'x' * 300 + b'ustar', b'\x1f\x8b\x08' + bytes(600), b'BZh9' + bytes(600),
    ):
        q.ask(junk + tiny, '-l')
        q.ask(junk + tiny)
        q.ask(junk + tiny_gnu, '-l')
    q.ask(b'junk' * 100 + tiny_v7, '-l')
    q.ask(b'junk' * 100 + gzip.compress(tiny, mtime=0), '-l')
    for cut in (300, 512, 700, 1023, 1024):
        q.ask(b'junk' * 100 + tiny[:cut], '-l')
    for more in (511, 512, 513):
        q.ask(b'junk' * 100 + tiny[:1024] + bytes(more), '-l')
    broken = bytearray(tiny)
    broken[0] ^= 1
    q.ask(bytes(broken), '-l')
    q.ask(b'junk' * 100 + bytes(broken), '-l')
    q.ask(b'junk' * 100 + bytes(broken))
    broken = bytearray(tiny)
    broken[1024] ^= 1
    q.ask(bytes(broken), '-l')
    q.ask(b'junk' * 100 + bytes(broken), '-l')
    broken = bytearray(tiny)
    broken[100:108] = b'12345z\0 '
    q.ask(bytes(checksum(broken[:512]) + broken[512:]), '-l')
    q.ask(b'junk' * 100 + bytes(checksum(broken[:512]) + broken[512:]), '-l')
    q.ask(b'ustar' * 400, '-l')
    q.ask(b'u' * 257 + b'ustar' + bytes(250), '-l')
    q.ask(b'u' * 357 + b'ustar' + bytes(250), '-l')
    q.ask(b'u' * 357 + b'ustar', '-l')
    q.ask(bytes(100) + b'u' * 257 + b'ustar' + bytes(250), '-l')
    q.ask(bytes(100) + bytes(257) + b'ustar' + bytes(250), '-l')
    q.ask(bytes(100) + bytes(257) + b'ustar' + bytes(249), '-l')
    q.ask(bytes(100) + bytes(257) + b'ustar', '-l')
    one = pytar([member('one.txt', b'first archive'), member('same.txt', b'1')])
    two = pytar([member('two.txt', b'second archive'), member('same.txt', b'2')])
    bare = pytar([member('one.txt', b'first archive'), member('same.txt', b'1')], end=False)
    q.variants(one + two, '', '-l')
    q.variants(bare + two, '', '-l')
    q.variants(bare + bytes(512) + two, '', '-l')
    q.variants(bare + bare + bare, '', '-l')
    for more in (b'', bytes(511), bytes(1), b'x', b'x' * 511, b'x' * 512, b'x' * 600):
        q.ask(bare + more, '-l')
    for cut in (1, 512, 513, 1024, 1025):
        q.ask(bare[:-cut], '-l')
        q.ask(bare[:-cut])
    for k in range(0, 2048, 97):
        q.ask(tiny[:k], '-l')
        q.ask(tiny[:k])

    # garbage
    for data in (
        b'', b'x', bytes(1), bytes(511), bytes(512), bytes(513), bytes(1024), bytes(2048), b'no archive', b'x' * 512,
        b'x' * 2000, rng.randbytes(512), rng.randbytes(3000), b'\x1f\x8b', b'\x1f\x8b\x08\x00', b'BZh', b'BZh91AY&SY',
        b'\xfd7zXZ\x00', b'\xfd7zXZ\x00\x00\x04', b']\x00\x00\x80\x00', b']\x00\x00\x80\x00' + b'\xff' * 8,
        b']\x00\x00\x80\x00' + b'\xff' * 8 + bytes(20), b']\x00\x00\x80\x00' + bytes(8) + bytes(20), bytes(13),
        bytes(18), bytes(19), b'\x00' + b'\x01' * 30, b'\x1f\x8b\x08\x08' + bytes(6) + b'name', b'\x1f\x8b\x08\x00' + bytes(6),
        b'\x1f\x8b\x08\x00' + bytes(6) + b'\x03\x00', b'\x1f\x8b\x08\x00' + bytes(6) + b'\x03\x00' + bytes(8),
        b'\x1f\x8b\x08\x00' + bytes(6) + b'\x03\x00' + bytes(7), b'\x1f\x8b\x09\x00' + bytes(20),
        bytes(512) + tiny, bytes(511) + b'x' + tiny,
    ):
        q.ask(data)
        q.ask(data, '-l')

    # names
    high = 'café/über.txt'.encode('latin1')
    q.variants(one_file(raw_header(high, b'latin1 name')), '', '-l')
    q.variants(one_file(raw_header(high, b'signed checksum', signed=True)), '', '-l')
    q.variants(one_file(raw_header(b'\xff\xfe\x80name', b'bad bytes')), '', '-l', '-j', '*name')
    q.variants(one_file(raw_header(b'ok', b'x', o345=b'pre\xe9fix')), '', '-l')
    q.ask(solo(raw_header(b'e\xcc\x81.txt', b'combining')), '-l')
    q.ask(solo(raw_header(b'\xed\xa0\x80.txt', b'encoded surrogate')), '-l')
    q.ask(solo(raw_header(b'\xed\xb3\xa9.txt', b'encoded low surrogate')), '-l')
    q.ask(solo(raw_header(b'\xf4\x90\x80\x80.txt', b'beyond unicode')), '-l')
    q.ask(solo(raw_header(b'\xf0\x9f\x98\x80.txt', b'astral')), '-l')
    q.ask(solo(raw_header(b'\xc0\xaf.txt', b'overlong')), '-l')
    q.ask(solo(raw_header(b'trunc\xe4\xb8', b'truncated sequence')), '-l')
    q.ask(solo(raw_header(b'a\xe9.txt', b'1'), raw_header(b'a\xe8.txt', b'2'), raw_header(b'a\xe9.txt', b'3')), '-l')
    q.ask(pytar([member('café.txt', b'latin1')], tarfile.USTAR_FORMAT, encoding='latin1'), '-l')
    q.ask(pytar([member('café.txt', b'latin1')], tarfile.GNU_FORMAT, encoding='latin1'), '-l')
    q.ask(pytar([member('caf\udce9/' + 'x' * 120, b'binary name')], tarfile.PAX_FORMAT), '-l')
    q.ask(pytar([member('caf\udce9/' + 'x' * 120, b'binary name')], tarfile.GNU_FORMAT), '-l')
    binary = pytar([member('caf\udce9.txt', b'binary name')], tarfile.USTAR_FORMAT)
    q.variants(binary, '', '-l', '*.txt', 'caf*', '-r caf.+txt', '-P name', '-d', '-z', '-e *.TXT', '-l -d')
    several = pytar([
        member('first.txt', b'1'), member('caf\udce9.txt', b'2'), member('last.txt', b'3'), member('caf\udce8.txt', b'4'),
        member('caf\udce9.txt', b'5'),
    ], tarfile.USTAR_FORMAT)
    q.variants(several, '', '-l', 'last.txt', '-l last.txt', 'first.txt last.txt', '-l *.txt', '-d', '-l -x caf*', '-x caf*', 'last.txt caf*')
    q.ask(binary, '-j', meta={'path': {'s': 'a.tar'}})
    for name in (
        b'file/', b'file//', b'/abs.txt', b'//abs.txt', b'./rel.txt', b'../up.txt', b'a/../b.txt', b'a//b.txt', b'a\\b.txt',
        b'C:\\x.txt', b' spaced ', b'.', b'..', b'/', b'', b'a/./b', b'tab\there', b'new\nline', b'q?*[x].txt', b'UPPER.TXT',
    ):
        for kind in (b'0', b'\0', b'5'):
            q.ask(solo(raw_header(name, b'content', o156=kind)), '-l')
        q.ask(solo(raw_header(name, b'content')))
        q.ask(solo(raw_header(b'x', b'content', o345=name)), '-l')
        q.ask(solo(pax_block(pax_record(b'path', name)), raw_header(b'x', b'content')), '-l')
        q.ask(solo(pax_block(pax_record(b'path', name)), raw_header(b'x', b'', o156=b'5')), '-l')
        q.ask(solo(raw_header(b'././@LongLink', name + b'\0', o156=b'L'), raw_header(b'x', b'content')), '-l')
        q.ask(solo(raw_header(b'././@LongLink', name + b'\0', o156=b'L'), raw_header(b'x', b'', o156=b'5')), '-l')
    # types
    for kind in b'0123456789ABCDKLMNSVXZgx\0 \xff':
        kind = bytes([kind])
        q.ask(one_file(raw_header(b'typed', b'data of the typed member', o156=kind)), '-l')
        q.ask(one_file(raw_header(b'typed', b'data of the typed member', o156=kind)))
        q.ask(one_file(raw_header(b'typed/', b'data of the typed member', o156=kind)), '-l')
        q.ask(one_file(raw_header(b'typed', b'', o156=kind, o345=b'prefix')), '-l')
    # number fields
    for field in (
        b'0000644\0', b'644\0\0\0\0\0', b'     12 ', b'\0\0\0\0\0\0\0\0', b'        ', b' 12 34 \0', b'0000008\0', b'12abc\0\0\0',
        b'+12\0\0\0\0\0', b'-12\0\0\0\0\0', b'0o17\0\0\0\0', b'0O17\0\0\0\0', b'0x17\0\0\0\0', b'1_7\0\0\0\0\0', b'_17\0\0\0\0\0',
        b'17_\0\0\0\0\0', b'1__7\0\0\0\0', b'\t12\n\0\0\0\0', b'\x1c12\x1f\0\0\0\0', b'\x0b12\x0c\0\0\0\0', b'12\xa0\0\0\0\0\0',
        b'\x80\0\0\0\0\0\0\x05', b'\xff\xff\xff\xff\xff\xff\xff\xfb', b'\x81\0\0\0\0\0\0\x05', b'12\0junk\0', b'\x8012345\0', b'\xff12345\0',
        b'0b11\0\0\0\0', b'- 12\0\0\0\0', b'0o\0\0\0\0\0\0', b'0o_7\0\0\0\0', b'00_7\0\0\0\0', b'-0\0\0\0\0\0\0', b'12345678',
        b'\x1e\0\0\0\0\0\0\0', b'\x85\0\0\0\0\0\0\0', b'1\x852\0\0\0\0\0', b'+\0\0\0\0\0\0\0', b'0O_1_7\0\0', b'08\0\0\0\0\0\0', b'+0o7\0\0\0\0',
    ):
        q.ask(solo(raw_header(b'number.txt', b'number field', o100=field)), '-l')
        q.ask(solo(raw_header(b'first.txt', b'x'), raw_header(b'number.txt', b'number field', o100=field)), '-l')
    for field in (b'0000008\0', b'-12\0\0\0\0\0', b'\xff\xff\xff\xff\xff\xff\xff\xfb', b'        '):
        for offset in (108, 116, 329, 337):
            q.ask(solo(raw_header(b'first.txt', b'x'), raw_header(b'number.txt', b'number field', **{F'o{offset}': field})), '-l')
    # sizes; the field is octal, so -1000 is a size of -512
    for field in (
        b'00000000014\0', b'14\0\0\0\0\0\0\0\0\0\0', b'          14', b'\x80\0\0\0\0\0\0\0\0\0\0\x0c', b'00000001000\0',
        b'00000001001\0', b'00000000777\0', b'77777777777\0', b'\x80\0\0\0\0\0\0\x01\0\0\0\0', b'\x80\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff',
        b'\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff', b'\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01',
        b'\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe\x01', b'-1\0\0\0\0\0\0\0\0\0\0', b'-777\0\0\0\0\0\0\0\0', b'x\0\0\0\0\0\0\0\0\0\0\0',
        b'\0\0\0\0\0\0\0\0\0\0\0\0', b'00000000000\0', b'00000000001\0', b'00000000030\0', b'00000002000\0',
        b'-1000\0\0\0\0\0\0\0', b'-1001\0\0\0\0\0\0\0', b'-2000\0\0\0\0\0\0\0', b'\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe\x00',
    ):
        for kind in (b'0', b'5', b'L', b'x', b'S'):
            archive = one_file(raw_header(b'sized.txt', b'twelve bytes', o124=field, o156=kind))
            q.ask(archive, '-l')
            if kind in b'0S':
                q.ask(archive)
            # A size below -511 is only safe in the first header: behind it, the reference reads
            # the same header forever.
            if kind in b'0' and not field.startswith((b'-1000', b'-1001', b'-2000', b'\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe\x00')):
                q.ask(raw_header(b'first.txt', b'x') + archive, '-l')
    for field in (
        b'00000000000\0', b'00000000001\0', b'14524722400\0', b'77777777777\0', b'\x80\0\0\0\0\0\0\0\x65\x53\xf1\0',
        b'\x80\0\0\0\0\0\0\x07\x93\x3f\xff\x7f', b'\x80\0\0\0\0\0\0\x07\x93\x3f\xff\x80', b'\x80\0\0\0\0\0\0\x07\x93\x40\xc4\xdf',
        b'\x80\0\0\0\0\0\0\x07\x93\x40\xc4\xe0', b'\x80\0\0\0\0\0\0\x3a\xff\xf4\x41\x7f', b'\x80\0\0\0\0\0\0\x3a\xff\xf4\x41\x80',
        b'\x80\0\0\0\x7f\xff\xff\xff\xff\xff\xff\xff', b'\x80\0\0\x01\0\0\0\0\0\0\0\0', b'\x80\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff',
        b'\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff', b'\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x5c\x70', b'-1\0\0\0\0\0\0\0\0\0\0',
        b'\0\0\0\0\0\0\0\0\0\0\0\0', b'            ', b'bad\0\0\0\0\0\0\0\0\0', b'00000250600\0', b'00000124300\0', b'00000124277\0',
        b'07340000000\0', b'11064400000\0', b'11064377777\0', b'11064406777\0', b'11064407000\0',
    ):
        archive = solo(raw_header(b'dated.txt', b'modification time', o136=field))
        q.ask(archive, '-l')
        q.ask(archive)
    for field in (b'77777777777\0', b'\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff', b'bad\0\0\0\0\0\0\0\0\0'):
        q.ask(solo(raw_header(b'dated', b'', o136=field, o156=b'5')), '-l')
        q.ask(solo(raw_header(b'first.txt', b'x'), raw_header(b'dated.txt', b'modification time', o136=field)), '-l')
        q.ask(solo(raw_header(b'dated.txt', b'modification time', o136=field), raw_header(b'second.txt', b'x')), 'second.txt')
    # checksums
    plain = bytearray(raw_header(b'sum.txt', b'checksum'))
    for field in (
        b'0\0\0\0\0\0\0\0', b'        ', b'\0\0\0\0\0\0\0\0', b'bad\0\0\0\0\0', bytes(plain[148:154]) + b'  ', bytes(plain[148:154]) + b'\0\0',
        b' ' + bytes(plain[149:154]) + b'\0 ', bytes(plain[149:154]) + b'\0\0\0', b'0' + bytes(plain[148:154]) + b'\0',
        b'\x80\0\0\0\0\0' + int(plain[148:154], 8).to_bytes(2, 'big'), b'0o' + bytes(plain[149:154]) + b'\0', b'+' + bytes(plain[149:154]) + b'\0 ',
    ):
        patched = bytearray(plain)
        patched[148:156] = field
        q.ask(bytes(patched) + end, '-l')
        q.ask(raw_header(b'first.txt', b'x') + bytes(patched) + end, '-l')
    # the magic is not checked
    for magic in (b'ustar\x0000', b'ustar  \0', b'\0\0\0\0\0\0\0\0', b'USTAR\x0000', b'ustar\x0099', b'garbage!'):
        q.ask(solo(raw_header(b'magic.txt', b'magic', o257=magic)), '-l')
        q.ask(solo(raw_header(b'magic.txt', b'magic', o257=magic, o345=b'prefix')), '-l')
        q.ask(b'junk' * 100 + solo(raw_header(b'magic.txt', b'magic', o257=magic)), '-l')
    # names that fill their fields
    q.ask(solo(raw_header(b'n' * 100, b'full name')), '-l')
    q.ask(solo(raw_header(b'n' * 100, b'full name', o345=b'p' * 155)), '-l')
    q.ask(solo(raw_header(b'n' * 100, b'full name', o345=b'p' * 155 + b'tail')), '-l')
    q.ask(solo(raw_header(b'name\0hidden', b'hidden', o345=b'pre\0hidden')), '-l')
    q.ask(solo(raw_header(b'name', b'x', o345=b'prefix/')), '-l')
    q.ask(solo(raw_header(b'dir/', b'', o156=b'5', o345=b'prefix/')), '-l')
    q.ask(solo(raw_header(b'name', b'x', o345=b'prefix', o156=b'L')), '-l')

    # extended headers
    second = raw_header(b'second.txt', b'the second file')

    def pax_file(records: bytes, type: bytes = b'x', name: bytes = b'x.txt', data: bytes = b'content of x', **fields) -> bytes:
        return solo(pax_block(records, type), raw_header(name, data, **fields), second)

    def pax_only(records: bytes, type: bytes = b'x', name: bytes = b'x.txt', data: bytes = b'content of x', **fields) -> bytes:
        return solo(pax_block(records, type), raw_header(name, data, **fields))

    R = pax_record
    S = lambda key, value: R(b'GNU.sparse.' + key, value)  # noqa
    plain_records = (
        R(b'path', b'renamed.txt'), R(b'path', 'grüße.txt'.encode('utf8')), R(b'path', b'caf\xe9.txt'),
        R(b'path', b'caf\xe9.txt') + R(b'hdrcharset', b'BINARY'), R(b'hdrcharset', b'BINARY') + R(b'path', b'caf\xe9.txt'),
        R(b'hdrcharset', b'ISO-IR 10646 2000 UTF-8') + R(b'path', b'caf\xe9.txt'), R(b'hdrcharset', b'BINARY') + R(b'path', 'grüße.txt'.encode('utf8')),
        R(b'path', b'a') + R(b'path', b'b'), R(b'path', b''), R(b'path', b'dir/'), R(b'path', b'///'), R(b'path', b'with=equals'),
        R(b'path', b'with\nnewline'), R(b'path', b'with\0zero'), R(b'linkpath', b'target'),
        R(b'mtime', b'1700000000'), R(b'mtime', b'1700000000.5'),
        R(b'mtime', b'1700000000.9999999'), R(b'mtime', b'1700000000.99999949'), R(b'mtime', b'1700000000.9999995'),
        R(b'mtime', b'0'), R(b'mtime', b'0.5'), R(b'mtime', b'-0.0'), R(b'mtime', b'-0.5'), R(b'mtime', b'-1'), R(b'mtime', b'1e9'),
        R(b'mtime', b'1E9'), R(b'mtime', b'1_000_000_000'), R(b'mtime', b' 12 '), R(b'mtime', b'.5'), R(b'mtime', b'5.'), R(b'mtime', b'nan'),
        R(b'mtime', b'inf'), R(b'mtime', b'-inf'), R(b'mtime', b'Infinity'), R(b'mtime', b'1e400'), R(b'mtime', b'1e18'), R(b'mtime', b'1e11'),
        R(b'mtime', b'32536799999'), R(b'mtime', b'32536850399'), R(b'mtime', b'32536850400'), R(b'mtime', b'253402300800'),
        R(b'mtime', b''), R(b'mtime', b'abc'), R(b'mtime', b'0x10'), R(b'mtime', b'1700000000,5'), R(b'mtime', b'1_'), R(b'mtime', b'1__0'),
        R(b'mtime', b'1e'), R(b'mtime', b'+5'), R(b'mtime', b'1e-5'), R(b'mtime', b'86400.25'), R(b'mtime', b'1.5e9'), R(b'mtime', b'1_0.5_0e1_0'),
        R(b'mtime', b'1700000000.5') + R(b'mtime', b'1600000000'), R(b'atime', b'1.5') + R(b'ctime', b'2.5'), R(b'uid', b'abc') + R(b'gid', b'5'),
        R(b'mtime', b'1700000000.0000005'), R(b'mtime', b'1700000000.0000015'), R(b'mtime', b'9.999999e-7'), R(b'mtime', b'4.9e-7'),
        R(b'mtime', '١٢٣'.encode('utf8')), R(b'mtime', b'\xff'), R(b'mtime', b'nan(1)'), R(b'mtime', b'-nan'), R(b'mtime', b'+inf'), R(b'mtime', b'infinit'),
        R(b'uname', b'user') + R(b'gname', b'group'), R(b'comment', b'no effect'), R(b'SCHILY.xattr.user.x', b'\0\xff'),
        R(b'caf\xe9', b'value'), R(b'path', b'renamed.txt') + R(b'size', b'4') + R(b'mtime', b'1234567890.25'),
    )
    sized_records = (
        R(b'size', b'5'), R(b'size', b'0'),
        R(b'size', b'12'), R(b'size', b'13'), R(b'size', b'512'), R(b'size', b'513'), R(b'size', b'1000000'), R(b'size', b' 5 '),
        R(b'size', b'+5'), R(b'size', b'5_0'), R(b'size', b'0x5'), R(b'size', b'5.0'), R(b'size', b''), R(b'size', b'abc'),
        R(b'size', b'-1'), R(b'size', b'-5'), R(b'size', b'-511'), R(b'size', '٥'.encode('utf8')), R(b'size', b'5\n'),
        R(b'size', b'99999999999999999999999999999999'), R(b'size', b'\xff'), R(b'size', b'05'), R(b'size', b'0_5'), R(b'size', b'5_'),
        S(b'name', b'sparse-name.txt'), S(b'name', b'sparse/') + R(b'path', b'path.txt'),
        R(b'path', b'path.txt') + S(b'name', b'sparse-name.txt'), S(b'realsize', b'20'), S(b'realsize', b'x'), S(b'realsize', b'3'),
        S(b'size', b'20'), S(b'size', b'x'), S(b'size', b'20') + S(b'numblocks', b'1') + S(b'offset', b'3') + S(b'numbytes', b'4'),
        S(b'size', b'20') + S(b'offset', b'x') + S(b'numbytes', b'4'),
        S(b'size', b'20') + S(b'offset', b'\xff') + S(b'numbytes', b'4'),
        S(b'size', b'20') + S(b'offset', b'3') + S(b'offset', b'10') + S(b'numbytes', b'4'),
        S(b'size', b'6') + S(b'offset', b'3') + S(b'numbytes', b'4') + S(b'offset', b'10') + S(b'numbytes', b'5'),
        S(b'size', b'30') + S(b'offset', b'10') + S(b'numbytes', b'4') + S(b'offset', b'2') + S(b'numbytes', b'5'),
        S(b'size', b'30') + S(b'offset', b'-3') + S(b'numbytes', b'4'),
        S(b'size', b'30') + S(b'offset', b'3') + S(b'numbytes', b'-4'),
        S(b'size', b'30') + S(b'offset', b'3') + S(b'numbytes', b'400'),
        S(b'size', b'30') + S(b'offset', b'3') + S(b'numbytes', b'4000'),
        S(b'size', b'3000') + S(b'offset', b'1000') + S(b'numbytes', b'12'),
        S(b'size', b'30') + S(b'offset', b' 3 ') + S(b'numbytes', b'+4'),
        S(b'size', b'30') + S(b'offset', b'3') + S(b'numbytes', b'4') + S(b'offset', b'3') + S(b'numbytes', b'4'),
        S(b'size', b'30') + S(b'offset', b'0') + S(b'numbytes', b'0') + S(b'offset', b'5') + S(b'numbytes', b'0'),
        S(b'map', b'3,4'), S(b'map', b'3,4,10,5') + S(b'size', b'20'), S(b'map', b'3,4,10'),
        S(b'map', b''), S(b'map', b'3,x'), S(b'map', b' 3 , 4 ') + S(b'realsize', b'9'),
        S(b'map', b'0,0') + S(b'size', b'0'), S(b'map', b'5,2,0,3') + S(b'size', b'9'), S(b'map', b'3,4,') + S(b'size', b'9'),
        S(b'map', b'3,4') + S(b'size', b'9') + R(b'size', b'2'), R(b'size', b'2') + S(b'map', b'3,4') + S(b'size', b'9'),
        S(b'major', b'1') + S(b'minor', b'0'), S(b'major', b'1') + S(b'minor', b'1'),
        S(b'major', b'1'), S(b'major', b'1') + S(b'minor', b'0') + S(b'realsize', b'40') + S(b'name', b'real.txt'),
    )
    for records in plain_records:
        q.ask(pax_only(records), '-l')
    for records in plain_records[:20]:
        q.ask(pax_file(records, b'g'), '-l')
    for records in plain_records[:15]:
        q.ask(pax_only(records, b'X'), '-l')
        q.ask(pax_only(records, data=b'', o156=b'5'), '-l')
        q.ask(pax_only(records, data=b'', o156=b'2'), '-l')
        q.ask(pax_only(records, o156=b'S', o483=b'00000000005\0'), '-l')
        q.ask(raw_header(b'first.txt', b'the first file') + pax_only(records), '-l')
    for index, records in enumerate(sized_records):
        q.ask(pax_file(records), '-l')
        q.ask(pax_file(records))
        q.ask(pax_file(records, b'g'), '-l')
        if index % 3 == 0:
            q.ask(pax_file(records, b'g'))
            q.ask(pax_file(records, data=b'', o156=b'5'), '-l')
            q.ask(raw_header(b'first.txt', b'the first file') + pax_file(records), '-l')
    # sparse maps of version 1.0 are in front of the data
    sparse_10 = S(b'major', b'1') + S(b'minor', b'0') + S(b'realsize', b'40') + S(b'name', b'real.txt')
    for body in (
        b'1\n3\n4\n'.ljust(512, b'\0') + b'data', b'2\n3\n4\n20\n5\n'.ljust(512, b'\0') + b'data and more', b'0\n'.ljust(512, b'\0') + b'data',
        b'1\n3\n4\n' + b'data', b'1\n3\n', b'1\n', b'', b'x\n1\n2\n'.ljust(512, b'\0'), b'1\nx\n2\n'.ljust(512, b'\0'), b'1\n3\n4'.ljust(512, b'\0') + b'data',
        b' 1 \n+3\n4_0\n'.ljust(512, b'\0') + b'd' * 600, b'-1\n3\n4\n'.ljust(512, b'\0') + b'data', b'1\n' + b'0' * 600 + b'3\n4\n' + bytes(416) + b'data',
        b'1\n3\n4\n'.ljust(512, b'\n') + b'data', b'3\n3\n4\n'.ljust(512, b'\0') + b'data', b'1\n3\n4\n'.ljust(600, b'\0'),
    ):
        archive = pax_file(sparse_10, data=body)
        q.ask(archive, '-l')
        q.ask(archive)
        q.ask(archive[:-1024], '-l')
        q.ask(archive[:-1024])
        q.ask(gzip.compress(archive, mtime=0))
        q.ask(pax_file(sparse_10 + R(b'size', b'%d' % len(body)), data=body))
    # records that are not well-formed
    for records in (
        b'', b'\0', b'12 path=abc\n', b'11 path=abc\n', b'13 path=abc\n', b'4 a=\n', b'5 a=\n', b'6 a=b\n', b'0 a=b\n', b'-6 a=b\n', b'6 =ab\n',
        b'6 abc\n', b'6 a=bc', b'6 a=b\r', b' 6 a=b\n', b'06 a=b\n', b'6  a=b\n', b'x a=b\n', b'6a=b\n', b'000000000000000000006 a=b\n',
        b'0000000000000000000006 a=b\n', b'99999999999999999999 a=b\n', b'600 a=b\n', b'12 path=abc\n\0\0garbage', b'12 path=abc\ngarbage',
        b'12 path=abc\n6 a=b', b'12 path=abc\n12 path=xyz\n', b'12 path=abc\n' * 100, b'9 a=b=c=\n', b'8 a==b=\n', b'6 a=\n\n', b'7 a=\n\n\n',
        b'30 path=abc\n12 path=xyz\nabcdef\n', '8 ä=b\n'.encode('utf8'), b'7 \xff=b\n', b'20 comment=\xff\xfe\xfd\xfc\n', b'13 path=abc\n\n', b'5 =\n\n',
        b'12 path=abc\n' + bytes(500), b'12 path=abc\n'.ljust(512, b' '), b'512 path=' + b'p' * 502 + b'\n', b'513 path=' + b'p' * 503 + b'\n',
    ):
        archive = solo(raw_header(b'PaxHeader/x', records, o156=b'x'), raw_header(b'x.txt', b'content of x'))
        q.ask(archive, '-l')
        q.ask(raw_header(b'first.txt', b'the first file') + archive, '-l')
        archive = solo(raw_header(b'PaxHeader/x', records, o156=b'g'), raw_header(b'x.txt', b'content of x'), second)
        q.ask(archive, '-l')
    # extended headers in unusual places
    px = pax_block(R(b'path', b'renamed.txt'))
    pg = pax_block(R(b'path', b'global.txt'), b'g')
    pm = pax_block(R(b'mtime', b'1234567890.5'), b'g')
    ps = pax_block(R(b'size', b'3'), b'g')
    lg = raw_header(b'././@LongLink', b'long-name.txt\0', o156=b'L')
    lk = raw_header(b'././@LongLink', b'long-link.txt\0', o156=b'K')
    f1 = raw_header(b'f1.txt', b'file one')
    f2 = raw_header(b'f2.txt', b'file two')
    d1 = raw_header(b'd1/', b'', o156=b'5')
    for parts in (
        [px], [pg], [lg], [lk], [px, px, f1], [px, pg, f1, f2], [pg, px, f1, f2], [pg, f1, f2], [pg, f1, pg[:512] + bytes(512), f2],
        [pm, f1, f2], [ps, f1, f2], [ps, f1[:512] + b'abc'.ljust(512, b'\0'), f2[:512] + b'xyz'.ljust(512, b'\0')], [lg, f1, f2], [lk, f1, f2],
        [lg, lk, f1, f2], [lk, lg, f1, f2], [lg, lg, f1, f2], [lg, px, f1, f2], [px, lg, f1, f2], [pg, lg, f1, f2], [lg, d1, f2], [px, d1, f2],
        [lg, pg, f1, f2], [f1, px], [f1, lg], [f1, pg], [f1, px[:512]], [f1, lg[:512]], [f1, px, bytes(512)], [f1, lg, bytes(512)],
        [f1, px, b'x' * 512], [f1, lg, b'x' * 512], [px, bytes(512), f1], [lg, bytes(512), f1], [px * 5, f1, f2], [lg * 5, f1, f2],
        [(px + f1) * 4], [pg, ps, pm, f1, f2, d1, f1], [px, raw_header(b'sp', b'abcdefgh', o156=b'S', o483=b'00000000005\0'), f2],
        [pg, raw_header(b'sp', b'abcdefgh', o156=b'S', o483=b'00000000005\0'), f2], [lg, raw_header(b'sp', b'abcdefgh', o156=b'S', o483=b'00000000005\0'), f2],
        [raw_header(b'././@LongLink', b'no-terminator', o156=b'L'), f1], [raw_header(b'././@LongLink', b'', o156=b'L'), f1],
        [raw_header(b'././@LongLink', b'a\0b\0', o156=b'L'), f1], [raw_header(b'././@LongLink', b'n' * 600 + b'\0', o156=b'L'), f1],
        [raw_header(b'././@LongLink', b'dir//\0', o156=b'L'), d1], [raw_header(b'././@LongLink', b'caf\xe9\0', o156=b'L'), f1],
        [raw_header(b'././@LongLink', b'long\0', o156=b'L', o345=b'prefix'), raw_header(b'f', b'x', o345=b'other')],
        [raw_header(b'././@LongLink', b'long/\0', o156=b'L'), raw_header(b'f', b'x', o156=b'\0')],
    ):
        archive = b''.join(parts) + end
        q.ask(archive, '-l')
        q.ask(archive)
        q.ask(b''.join(parts), '-l')
        q.ask(gzip.compress(b''.join(parts), mtime=0), '-l')

    # old sparse headers that are damaged
    def old_sparse(entries: bytes, extended: int, realsize: bytes, data: bytes, more: bytes = b'') -> bytes:
        header = raw_header(b'old-sparse.bin', more + data, o156=b'S', o257=b'ustar  \0', o345=bytes(155))
        header = bytearray(header)
        header[386:386 + len(entries)] = entries
        header[482] = extended
        header[483:495] = realsize
        return bytes(checksum(header[:512]) + header[512:]) + raw_header(b'behind.txt', b'behind the sparse file')

    def pair(offset: int, size: int) -> bytes:
        return b'%011o\0%011o\0' % (offset, size)

    for index, archive in enumerate((
        old_sparse(pair(0, 4) + pair(10, 4), 0, b'00000000024\0', b'abcdefgh'),
        old_sparse(pair(2, 4), 0, b'00000000004\0', b'abcdefgh'),
        old_sparse(pair(2, 4), 0, b'00000000000\0', b'abcdefgh'),
        old_sparse(pair(2, 4), 0, b'\0' * 12, b'abcdefgh'),
        old_sparse(pair(2, 4), 0, b'bad\0\0\0\0\0\0\0\0\0', b'abcdefgh'),
        old_sparse(pair(2, 4), 0, b'\xff' * 12, b'abcdefgh'),
        old_sparse(b'bad\0\0\0\0\0\0\0\0\0' + b'00000000004\0', 0, b'00000000024\0', b'abcdefgh'),
        old_sparse(pair(2, 4) + b'\xff' * 12 + pair(0, 3)[:12], 0, b'00000000024\0', b'abcdefgh'),
        old_sparse(pair(2, 4) + pair(0, 3)[:12] + b'\xff' * 11 + b'\xfd', 0, b'00000000024\0', b'abcdefgh'),
        old_sparse(pair(2, 400), 0, b'00000000024\0', b'abcdefgh'),
        old_sparse(pair(2, 4000), 0, b'00000000024\0', b'abcdefgh'),
        old_sparse(pair(2000, 4), 0, b'00000000024\0', b'abcdefgh'),
        old_sparse(pair(8, 4) + pair(2, 4), 0, b'00000000024\0', b'abcdefgh'),
        old_sparse(pair(2, 4) + pair(4, 4), 0, b'00000000024\0', b'abcdefgh'),
        old_sparse(pair(2, 4), 1, b'00000000024\0', b'abcdefgh', (pair(10, 2) + pair(0, 5) + pair(14, 0) + pair(16, 2)).ljust(512, b'\0')),
        old_sparse(pair(2, 4), 1, b'00000000024\0', b'abcdefgh', (pair(10, 2)).ljust(504, b'\0') + b'\1' + bytes(7) + pair(16, 2).ljust(512, b'\0')),
        old_sparse(pair(2, 4), 1, b'00000000024\0', b'abcdefgh', b'bad'.ljust(512, b'\0')),
        old_sparse(pair(2, 4), 1, b'00000000024\0', b'abcdefgh', b'\xff' * 512),
        old_sparse(pair(2, 4), 7, b'00000000024\0', b'abcdefgh', bytes(512)),
        old_sparse(pair(2, 4), 1, b'00000000024\0', b'', bytes(504) + b'\1' + bytes(7)),
    )):
        q.ask(archive, '-l')
        q.ask(archive)
        q.ask(raw_header(b'first.txt', b'the first file') + archive, '-l')
        if index in (0, 14, 15, 16, 18, 19):
            for cut in (512, 600, 1016, 1017, 1024, 1100, 1536):
                q.ask(archive[:cut], '-l')
                if index == 14:
                    q.ask(gzip.compress(archive[:cut], mtime=0), '-l')


def main():
    folder = Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)
    q = Questions('xttar')
    xttar(q)
    q.save(folder)


if __name__ == '__main__':
    main()
