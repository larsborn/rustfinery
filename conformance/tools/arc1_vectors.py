"""
Builds the inputs for the conformance vectors of the units xtcab and xtace and writes them as
question files for `ask.py`. Multi-volume cabinets need several chunks in one frame; for them,
stream vectors are recorded directly with the reference and appended to
`conformance/vectors/extra/xtcab.jsonl`.

The CAB inputs are produced by `makecab` (MSZIP, LZX, no compression, reserved fields, several
folders, cabinet sets) and taken from the inline samples of the Python tests (Quantum, a
cabinet set in four parts); the ACE inputs are written by `arc1_acewriter.py`. Nothing is taken
from the Python test data store. Only the inputs are chosen here, the expected outputs always
come from the reference implementation:

    oracle/.venv/Scripts/python.exe -I conformance/tools/arc1_vectors.py temp/arc1/questions
    oracle/.venv/Scripts/python.exe -I conformance/tools/ask.py temp/arc1/questions/xtcab.jsonl
    oracle/.venv/Scripts/python.exe -I conformance/tools/ask.py temp/arc1/questions/xtace.jsonl

usage: arc1_vectors.py <output directory> [cab|ace]
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import struct
import subprocess
import sys
import tempfile
import warnings

from pathlib import Path

warnings.simplefilter('ignore')
sys.path.insert(0, str(Path(__file__).parent))

from rf_recorder import enc  # noqa: E402

MTIME = 1700000000
LIMIT = 0x30000
HERE = Path(__file__).parent
EXTRA = HERE.parent / 'vectors' / 'extra'
REFINERY = Path('refinery')


class Questions:
    def __init__(self, unit: str):
        self.unit = unit
        self.rows: list[dict] = []
        self.seen: set[str] = set()

    def ask(self, data: bytes, *argv: str, meta: dict | None = None):
        if len(data) > LIMIT:
            print(F'skipped an input of {len(data)} bytes for {self.unit}, which is too large')
            return
        row = {'unit': self.unit, 'argv': list(argv), 'input': 'h:' + data.hex()}
        if meta:
            row['meta'] = meta
        key = json.dumps(row, sort_keys=True)
        if key in self.seen:
            return
        self.seen.add(key)
        self.rows.append(row)

    def variants(self, data: bytes, *argvs: str):
        for argv in argvs:
            self.ask(data, *argv.split())

    def damaged(self, data: bytes, *argv: str):
        n = len(data)
        for cut in sorted({0, 1, 2, 3, 4, 7, 8, 20, 35, 36, 40, n // 4, n // 2, n - n // 4, n - 9, n - 4, n - 1}):
            if 0 <= cut < n:
                self.ask(data[:cut], *argv)
        for position in sorted({0, 1, 3, n // 3, n // 2, n - n // 3, n - 5, n - 2}):
            if 0 <= position < n:
                flipped = bytearray(data)
                flipped[position] ^= 0x5A
                self.ask(bytes(flipped), *argv)
        self.ask(data + b'trailing garbage', *argv)
        self.ask(data + bytes(7), *argv)

    def flips(self, data: bytes, positions, *argv: str, mask: int = 0x5A):
        for position in positions:
            if 0 <= position < len(data):
                flipped = bytearray(data)
                flipped[position] ^= mask
                self.ask(bytes(flipped), *argv)

    def save(self, folder: Path):
        with open(folder / F'{self.unit}.jsonl', 'w', encoding='utf8', newline='\n') as out:
            for row in self.rows:
                out.write(json.dumps(row, sort_keys=True))
                out.write('\n')
        print(F'{self.unit}: {len(self.rows)} questions')


def stream_vector(unit: str, stages: list[list[str]], data: bytes) -> dict:
    """
    Records what the reference produces for a pipeline, like `pipeline_fuzz.run`.
    """
    from refinery.lib.loader import resolve as load
    from refinery.units import LogLevel
    record = {'kind': 'stream', 'pipeline': stages, 'input': enc(data)}
    try:
        pipeline = None
        for name, *argv in stages:
            stage = load(name).assemble(*argv)
            stage.log_level = LogLevel.DETACHED
            pipeline = stage if pipeline is None else pipeline | stage
        output = data | pipeline | bytes
    except BaseException as error:
        record['error'] = type(error).__name__
        record['message'] = str(error)[:200]
    else:
        record['output'] = enc(output)
    key = json.dumps([stages, enc(data)])
    record['id'] = 's' + hashlib.sha256(key.encode()).hexdigest()[:11]
    record['tests'] = ['extra arc1']
    return record


def write_stream_vectors(unit: str, records: list[dict]):
    path = EXTRA / F'{unit}.jsonl'
    known = set()
    lines = []
    if path.exists():
        with open(path, encoding='utf8') as stream:
            lines = [line for line in stream if line.strip()]
        known = {json.loads(line)['id'] for line in lines}
    added = 0
    with open(path, 'a', encoding='utf8', newline='\n') as stream:
        for record in records:
            if record['id'] in known:
                continue
            known.add(record['id'])
            stream.write(json.dumps(record, sort_keys=True))
            stream.write('\n')
            added += 1
            print(F'{record["id"]} stream: {record.get("error") or len(record["output"])}')
    print(F'{unit}: {added} stream vectors added')


# ---------------------------------------------------------------------------------------------
# CAB


def text(lines: int, seed: int = 0) -> bytes:
    rng = random.Random(seed)
    words = ['alpha', 'beta', 'gamma', 'delta', 'cabinet', 'folder', 'block', 'LZX', 'MSZIP', 'refinery']
    return b''.join(
        (' '.join(rng.choice(words) for _ in range(rng.randrange(3, 12))) + '\r\n').encode() for _ in range(lines))


def noise(size: int, seed: int = 1) -> bytes:
    rng = random.Random(seed)
    return bytes(rng.randrange(256) for _ in range(size))


FILES = {
    'readme.txt': b'The quick brown fox jumps over the lazy dog.\r\n',
    'empty.dat': b'',
    'data/zeros.bin': bytes(300),
    'data/words.txt': text(12, 2),
    'data/sub/noise.bin': noise(160, 3),
}

BIG = {
    'big.txt': text(700, 4),
    'tail.txt': b'after the big file\r\n',
}


def makecab(files: dict[str, bytes], settings: dict[str, str], groups: list[list[str]] | None = None) -> list[bytes]:
    """
    Runs makecab on the given files; returns the cabinets of the set in order.
    """
    with tempfile.TemporaryDirectory() as root:
        base = Path(root)
        src = base / 'src'
        out = base / 'out'
        out.mkdir()
        for k, (name, content) in enumerate(files.items()):
            path = src / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            os.utime(path, (MTIME + 7200 * k, MTIME + 7200 * k))
        lines = [
            '.Set CabinetNameTemplate=disk*.cab',
            F'.Set DiskDirectoryTemplate={out}',
            '.Set Cabinet=on',
            '.Set Compress=on',
            '.Set RptFileName=NUL',
            '.Set InfFileName=NUL',
            '.Set MaxDiskSize=0',
        ]
        lines.extend(F'.Set {key}={value}' for key, value in settings.items())
        if groups is None:
            groups = [list(files)]
        for g, group in enumerate(groups):
            if g > 0:
                lines.append('.New Folder')
            for name in group:
                folder, _, leaf = name.rpartition('/')
                lines.append(F'.Set DestinationDir={folder.replace("/", chr(92))}')
                lines.append(F'"{src / name}" "{leaf}"')
        ddf = base / 'list.ddf'
        ddf.write_text('\r\n'.join(lines) + '\r\n', encoding='cp1252')
        done = subprocess.run(['makecab', '/F', str(ddf)], cwd=base, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if done.returncode != 0:
            raise RuntimeError(done.stdout.decode('latin1')[-500:])
        cabs = sorted(out.glob('disk*.cab'), key=lambda p: int(p.stem[4:]))
        return [p.read_bytes() for p in cabs]


def test_samples() -> dict:
    """
    The inline samples of `test_xtcab.py`.
    """
    source = (REFINERY / 'test/units/formats/archive/test_xtcab.py').read_text(encoding='utf8')
    head = source[:source.index('\n@pytest')]
    head = head.replace('from ... import TestUnitBase', '')
    scope = {}
    exec(compile(head, 'test_xtcab', 'exec'), scope)
    return {
        'multi': scope['_MSZIP_LZX_QTM_CAB'],
        'quantum': scope['_QUANTUM_CAB'],
        'kadath': scope['_KADATH_CAB_PARTS'],
    }


def cab_layout(data: bytes):
    """
    Offsets of the structures of a single cabinet: folders, files, and data blocks.
    """
    flags, = struct.unpack_from('<H', data, 30)
    nfolders, nfiles = struct.unpack_from('<HH', data, 26)
    coff_files, = struct.unpack_from('<I', data, 16)
    pos = 36
    skip_disk = skip_folder = skip_data = 0
    if flags & 4:
        skip_disk, skip_folder, skip_data = struct.unpack_from('<HBB', data, 36)
        pos += 4 + skip_disk
    for bit in (1, 2):
        if flags & bit:
            for _ in range(2):
                pos = data.index(0, pos) + 1
    folders = []
    for _ in range(nfolders):
        start, count = struct.unpack_from('<IH', data, pos)
        blocks = []
        bp = start
        for _ in range(count):
            if bp + 8 > len(data):
                break
            blocks.append(bp)
            cb, = struct.unpack_from('<H', data, bp + 4)
            bp += 8 + skip_data + cb
        folders.append((pos, blocks))
        pos += 8 + skip_folder
    files = []
    fp = coff_files
    for _ in range(nfiles):
        files.append(fp)
        fp = data.index(0, fp + 16) + 1
    return folders, files, skip_data


def patched(data: bytes, offset: int, fmt: str, value) -> bytes:
    buffer = bytearray(data)
    struct.pack_into(fmt, buffer, offset, value)
    return bytes(buffer)


def fix_checksum(data: bytes, block: int, skip_data: int) -> bytes:
    """
    Recomputes the checksum of a data block after its data was changed.
    """
    from refinery.lib.fast.cab import cab_data_checksum
    cb, = struct.unpack_from('<H', data, block + 4)
    body = data[block + 8 + skip_data:block + 8 + skip_data + cb]
    seed, = struct.unpack_from('<I', data, block + 4)
    return patched(data, block, '<I', cab_data_checksum(body, seed))


def cab_mutations(q: Questions, data: bytes):
    folders, files, skip_data = cab_layout(data)
    # header fields
    for offset, fmt, values in [
        (4, '<I', [1]),
        (8, '<I', [0, 35, 0xFFFFFFFF]),
        (12, '<I', [5]),
        (16, '<I', [0, 36, len(data), len(data) + 100]),
        (20, '<I', [9]),
        (24, '<B', [1, 9]),
        (26, '<H', [0, 2, 0xFFFF]),
        (28, '<H', [0, 1, 50]),
        (30, '<H', [1, 2, 3, 4, 8, 0xFFFF]),
        (34, '<H', [1, 5]),
    ]:
        for value in values:
            q.ask(patched(data, offset, fmt, value))
    q.ask(b'MSCE' + data[4:])
    for k, (fpos, blocks) in enumerate(folders):
        for value in (0, 1, 2, 3, 4, 15, 0x0E03, 0x1603, 0x1503, 0x0F03, 0x0C03, 0x0002, 0x1F02, 0x0702):
            q.ask(patched(data, fpos + 6, '<H', value))
        q.ask(patched(data, fpos, '<I', len(data)))
        q.ask(patched(data, fpos, '<I', 0))
        count, = struct.unpack_from('<H', data, fpos + 4)
        for value in (0, count + 1, 0xFFFF):
            q.ask(patched(data, fpos + 4, '<H', value))
        for b, block in enumerate(blocks[:3]):
            q.ask(patched(data, block, '<I', 0))
            q.ask(patched(data, block, '<I', 0x12345678))
            q.ask(patched(data, block, '<I', 0x12345678), '-L')
            q.ask(patched(data, block, '<I', 0x12345678), '-vv')
            cb, ucb = struct.unpack_from('<HH', data, block + 4)
            for value in (0, ucb - 1, ucb + 1, 0x8000, 0xFFFF):
                q.ask(fix_checksum(patched(data, block + 6, '<H', value & 0xFFFF), block, skip_data))
            for value in (0, cb - 1, cb + 1, 0xFFFF):
                q.ask(patched(data, block + 4, '<H', value & 0xFFFF))
            body = block + 8 + skip_data
            for where in (0, 1, 2, cb // 2, cb - 1):
                broken = bytearray(data)
                broken[body + where] ^= 0x55
                fixed = fix_checksum(bytes(broken), block, skip_data)
                q.ask(fixed)
                q.ask(fixed, '-L')
    for k, fp in enumerate(files):
        size, offset, index = struct.unpack_from('<IIH', data, fp)
        for value in (0, size + 1, size + 100000, 0xFFFFFFFF):
            q.ask(patched(data, fp, '<I', value))
            q.ask(patched(data, fp, '<I', value), '-L')
        for value in (1, offset + 1, 0x7FFFFFFF):
            q.ask(patched(data, fp + 4, '<I', value))
        for value in (1, 5, 0xFFFD, 0xFFFE, 0xFFFF):
            q.ask(patched(data, fp + 8, '<H', value))
        for value in (0, 0x0021, 0x01A1, 0xFFFF, 0x3A00 | 0x1F, 0x5BF7):
            q.ask(patched(data, fp + 10, '<H', value))
        for value in (0, 0xBF7D, 0xC000, 0x07A0 | 0x1E, 0xFFFF):
            q.ask(patched(data, fp + 12, '<H', value))
        for value in (0x80, 0xA0, 0x01):
            q.ask(patched(data, fp + 14, '<H', value))
        name = bytearray(data)
        name[fp + 16] = 0xE9
        q.ask(bytes(name))
        q.ask(patched(bytes(name), fp + 14, '<H', 0x80))


def cab_questions(folder: Path):
    q = Questions('xtcab')
    samples = test_samples()
    options = [
        '', '-l', '-j', '-d', '-v', '-vv', '-L', '*.txt', 'readme.txt', 'data/*', 'zeros', '-e zeros',
        '-r .*bin$', '-x *.txt', '-x data/* -x readme.txt', '-D when', '-P name', '-l -j', '-z noise',
        '-e data/sub/noise.bin', 'DATA/WORDS.TXT', '-p secret', 'nothing.here',
    ]
    methods = ['NONE', 'MSZIP', 'LZX:15', 'LZX:16', 'LZX:17', 'LZX:18', 'LZX:19', 'LZX:20', 'LZX:21']
    standard = {}
    for method in methods:
        kind, _, window = method.partition(':')
        settings = {'CompressionType': kind}
        if kind == 'NONE':
            settings = {'Compress': 'off'}
        if window:
            settings['CompressionMemory'] = window
        cabs = makecab(FILES, settings)
        assert len(cabs) == 1
        standard[method] = cabs[0]
        q.variants(cabs[0], *(options if method in ('MSZIP', 'LZX:21', 'NONE') else ['', '-l', 'readme.txt']))
    for method in ('MSZIP', 'LZX:15', 'LZX:21', 'NONE'):
        data = standard[method]
        q.damaged(data)
        q.damaged(data, '-L')
    for method in ('MSZIP', 'LZX:21'):
        data = standard[method]
        header_end = struct.unpack_from('<I', data, 16)[0] + 64
        q.flips(data, range(0, min(header_end, len(data)), 2))
    for method in ('MSZIP', 'LZX:16', 'NONE'):
        cab_mutations(q, standard[method])
    # several folders, reserved fields, large data
    for method in ('MSZIP', 'LZX:16', 'NONE'):
        kind, _, window = method.partition(':')
        settings = {'CompressionType': kind} if kind != 'NONE' else {'Compress': 'off'}
        if window:
            settings['CompressionMemory'] = window
        groups = [['readme.txt', 'empty.dat'], ['data/zeros.bin', 'data/words.txt'], ['data/sub/noise.bin']]
        multi = makecab(FILES, settings, groups)[0]
        q.variants(multi, '', '-l', 'data/*', '-L')
        q.damaged(multi)
        reserve = makecab(FILES, dict(settings, ReservePerCabinetSize='8', ReservePerFolderSize='4',
                                      ReservePerDataBlockSize='2'))[0]
        q.variants(reserve, '', '-l', 'words', '-L')
        q.damaged(reserve)
        big = makecab(BIG, settings)[0]
        q.variants(big, '', '-l', 'tail.txt')
        for cut in (len(big) // 3, len(big) // 2, len(big) - 10):
            q.ask(big[:cut], 'tail.txt')
            q.ask(big[:cut], '-l')
        blocks_ = cab_layout(big)[0][0][1]
        for b in (1, len(blocks_) // 2, len(blocks_) - 1):
            if 0 < b < len(blocks_):
                q.ask(patched(big, blocks_[b], '<I', 0x0BADF00D), 'tail.txt')
                q.ask(patched(big, blocks_[b], '<I', 0x0BADF00D), '-L', 'tail.txt')
    # cabinet sets: every disk on its own
    sets = {}
    for method in ('MSZIP', 'LZX:15', 'NONE'):
        kind, _, window = method.partition(':')
        settings = {'CompressionType': kind} if kind != 'NONE' else {'Compress': 'off'}
        if window:
            settings['CompressionMemory'] = window
        settings['MaxDiskSize'] = '1024'
        settings['ClusterSize'] = '512'
        files = dict(FILES)
        files['more.txt'] = text(60, 7)
        disks = makecab(files, settings)
        sets[method] = disks
        for disk in disks:
            q.variants(disk, '', '-l', '-L')
    # the inline samples of the Python tests
    data = samples['multi']
    q.variants(data, '', '-l', '-L', 'qtm.txt', '-v')
    q.damaged(data)
    q.damaged(data, '-L')
    q.flips(data, range(0, min(len(data), 120), 3))
    cab_mutations(q, data)
    # the Quantum sample decodes to 32 KiB; only a few of its variants are kept.
    data = samples['quantum']
    q.variants(data, '', '-l')
    for cut in (len(data) // 2, len(data) - 1):
        q.ask(data[:cut])
        q.ask(data[:cut], '-L')
    _, blocks_, _ = cab_layout(data)[0][0][0], cab_layout(data)[0][0][1], 0
    q.flips(data, [blocks_[0] + 8 + 2, blocks_[0] + 8 + 100, len(data) - 5])
    q.flips(data, [blocks_[0] + 8 + 2, len(data) - 5], '-L')
    for part in samples['kadath']:
        q.variants(part, '', '-l', '-L')
    q.save(folder)
    # stream vectors for frames with several cabinets
    records = []

    def frame(chunks: list[bytes], *argv: str, close: bool = True):
        data = b''.join(chunks)
        bounds = []
        pos = 0
        for chunk in chunks:
            bounds.append(F'{pos}:{pos + len(chunk)}')
            pos += len(chunk)
        stages = [['snip', *bounds, '['], ['xtcab', *argv, ']']]
        records.append(stream_vector('xtcab', stages, data))

    junk = b'this is not a cabinet\n'
    for method, disks in sets.items():
        frame(disks)
        frame(disks, '-l')
        frame(list(reversed(disks)))
        frame([disks[1], disks[0], *disks[2:]])
        frame(disks[:-1])
        frame(disks[1:])
        frame([disks[0], *disks[2:]])
        frame([junk, *disks, junk])
        frame([*disks, *disks])
        frame([*disks, standard['MSZIP']])
        frame([standard['MSZIP'], *disks])
        frame(disks, 'more.txt')
        frame(disks, '-F')
        frame(disks, '-F', '-F')
    kadath = samples['kadath']
    frame(kadath)
    frame([junk, *kadath[:2], junk, *kadath[2:]])
    frame(kadath[:1] + kadath[2:])
    frame([kadath[0], sets['MSZIP'][0], *kadath[1:]])
    frame([kadath[0], *sets['MSZIP'], *kadath[1:]])
    frame([samples['quantum'], samples['multi'], samples['quantum']])
    frame([samples['quantum'], samples['multi'], samples['quantum']], '-l')
    frame([standard['MSZIP'], standard['LZX:21']])
    frame([standard['MSZIP'], b'MSCF' + bytes(10)])
    frame([standard['MSZIP'], b'MSCF' + bytes(10), standard['NONE']])
    frame([b'MSCF' + bytes(10), standard['NONE']])
    frame([standard['MSZIP'], kadath[1], standard['NONE']])
    write_stream_vectors('xtcab', records)


def main():
    folder = Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)
    which = sys.argv[2] if len(sys.argv) > 2 else 'all'
    if which in ('cab', 'all'):
        cab_questions(folder)
    if which in ('ace', 'all'):
        import arc1_acewriter
        arc1_acewriter.ace_questions(folder, Questions)


if __name__ == '__main__':
    main()
