"""
Builds the benign corpus of xtrar and writes the questions for the reference to
temp/arc1/rar/questions.jsonl; run ask.py on it afterwards:

    oracle/.venv/Scripts/python.exe -I conformance/tools/arc1_rar_vectors.py
    oracle/.venv/Scripts/python.exe -I conformance/tools/ask.py temp/arc1/rar/questions.jsonl

The corpus: the inline samples of the Python tests (extracted by temp/arc1/rar/extract_samples.py
into temp/arc1/rar/samples), archives written by temp/arc1/rar/rarwriter.py (stored, compressed
with simple RAR 2.0, 3.0 and 5.0 encoders, filters, encryption of every version), and
truncations and mutations of both.
"""
from __future__ import annotations

import json
import struct
import sys
import zlib

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RAR = ROOT / 'temp' / 'arc1' / 'rar'
sys.path.insert(0, str(RAR))

import rarwriter as w  # noqa: E402

from refinery.lib.unrar import RarFile, RarInvalidChecksum  # noqa: E402

QUESTIONS: list[dict] = []
CORPUS = RAR / 'corpus'
CORPUS.mkdir(exist_ok=True)


def ask(data: bytes, *argv: str):
    QUESTIONS.append({'unit': 'xtrar', 'argv': list(argv), 'input': 'h:' + data.hex()})


def keep(name: str, data: bytes) -> bytes:
    (CORPUS / name).write_bytes(data)
    return data


def decoded(archive: bytes, password: str | None = None) -> list:
    """
    What the reference decodes for every member, also with a wrong checksum.
    """
    rar = RarFile(archive, password=password)
    out = []
    for e in rar.entries:
        if e.is_dir:
            out.append(None)
            continue
        try:
            out.append(bytes(rar.read(e)))
        except RarInvalidChecksum as c:
            out.append(bytes(c.data))
        except Exception as x:
            out.append(x)
    return out


TEXT = (
    b'It was a dark and stormy night; the rain fell in torrents, except at occasional intervals, '
    b'when it was checked by a violent gust of wind which swept up the streets. ' * 6
)
TEXT2 = b''.join(F'line {k:04d}: the quick brown fox jumps over the lazy dog\n'.encode() for k in range(40))
BINARY = bytes((k * 37 + (k >> 3)) & 0xFF for k in range(700))
CODE = b''.join(bytes([0x55, 0x8B, 0xEC, 0xE8]) + struct.pack('<i', k * 0x40 - 0x300) + b'\x90\xE9' + struct.pack('<i', 0x1000 - k) for k in range(60))
ARM = b''.join(struct.pack('<I', 0xEB000000 | (k * 0x111)) + b'\x00\x00\xa0\xe1' for k in range(60))
WAVE = bytes(int(128 + 100 * ((k % 50) - 25) / 25) & 0xFF for k in range(600))


# --------------------------------------------------------------------------------------------
# RAR 4 archives

def rar4(blocks: list[bytes], main_flags: int = 0, end=True) -> bytes:
    return w.SIG4 + w.main4(main_flags) + b''.join(blocks) + (w.end4() if end else b'')


def stored4(name, data, **kw):
    return w.file4(name, data, len(data), w.crc32(data), **kw)


def compressed4(name: bytes, size: int, packed: bytes, crc: int, unp_ver=29, solid=False, method=0x33, dict_flag=0x40, **kw):
    flags = dict_flag | (0x10 if solid else 0)
    return w.file4(name, packed, size, crc, method=method, unp_ver=unp_ver, flags=flags, **kw)


def fixed4(build) -> bytes:
    """
    Builds an archive with zero checksums, decodes it with the reference and builds it again
    with the checksums of the decoded data.
    """
    first = build(None)
    outs = decoded(first)
    crcs = [zlib.crc32(o) & 0xFFFFFFFF if isinstance(o, bytes) else 0 for o in outs if o is not None]
    return build(crcs)


archives: dict[str, tuple[bytes, list[str]]] = {}


def add(name: str, data: bytes, *passwords: str):
    archives[name] = (keep(name, data), list(passwords))


add('r4_stored_single.rar', rar4([stored4(b'hello.txt', TEXT)]))
add('r4_stored_multi.rar', rar4([
    stored4(b'readme.txt', TEXT2),
    w.file4(b'docs', b'', 0, 0, flags=0xE0, attr=0x10),
    stored4(b'docs\\inner.bin', BINARY),
    stored4(b'docs\\empty.dat', b''),
    stored4(b'hello.txt', TEXT),
    stored4(b'readme.txt', b'a second file of the same name\n'),
]))
add('r4_unicode.rar', rar4([
    stored4(w.rar4_unicode_name('müller€.txt', 2), b'two byte encoding\n', flags=0x0200),
    stored4(w.rar4_unicode_name('Ĉĉĉĉ.txt', 1), b'high byte encoding\n', flags=0x0200),
    stored4(w.rar4_unicode_name('runname.txt', 3), b'run encoding\n', flags=0x0200),
    stored4('latin1_ä.txt'.encode('latin1'), b'latin-1 name\n'),
    stored4(b'plainname.txt\0', b'unicode flag without encoding\n', flags=0x0200),
]))
add('r4_comment.rar', rar4([
    w.head4(0x75, 0, struct.pack('<HBBH', 13, 29, 0x30, 0) + b'hello comment'),
    w.file4(b'CMT', b'archive comment text', 20, w.crc32(b'archive comment text'), kind=0x7A),
    stored4(b'file.txt', b'with comments\n'),
], main_flags=0x0002))
add('r4_exttime.rar', rar4([
    stored4(b'times.txt', b'extended time\n', ext_time=struct.pack('<H', 0xF000 | 0x0C00) + b'\x12\x34\x56' + struct.pack('<I', w.dostime(2001, 2, 3, 4, 5, 6))),
    stored4(b'times2.txt', b'fraction overflow\n', ext_time=struct.pack('<H', 0xC000) + b'\xff\xff\xff', ftime=w.dostime(2019, 12, 31, 23, 59, 58)),
    stored4(b'baddate.txt', b'invalid dos date\n', ftime=w.dostime(2020, 2, 30, 25, 61, 62)),
    stored4(b'zerodate.txt', b'zero dos date\n', ftime=0),
]))
add('r4_large.rar', rar4([
    stored4(b'large.txt', b'large flag\n', large=True),
    w.file4(b'unknown.txt', b'unknown size data\n', 0xFFFFFFFF, w.crc32(b'unknown size data\n')),
    w.file4(b'unknown_large.txt', b'unknown large\n', 0xFFFFFFFF, w.crc32(b'unknown large\n'), large=True, high_unp=0xFFFFFFFF),
]))
add('r4_service.rar', rar4([
    w.file4(b'STM', b'stream data', 11, w.crc32(b'stream data'), kind=0x7A),
    w.head4(0x7C, 0x8000, struct.pack('<I', 5)) + b'xxxxx',
    stored4(b'after.txt', b'after unknown blocks\n'),
    w.head4(0x76, 0, b'av'),
    w.head4(0x77, 0, b''),
]))
add('r4_solid_stored.rar', rar4([
    stored4(b'a.txt', b'first\n', flags=0x10),
    stored4(b'b.txt', b'second\n', flags=0x10),
    stored4(b'c.txt', b'', flags=0x10),
    stored4(b'd.txt', b'fourth\n', flags=0x10),
], main_flags=0x0008))
add('r4_badcrc.rar', rar4([
    w.file4(b'good.txt', b'good data\n', 10, w.crc32(b'good data\n')),
    w.file4(b'bad.txt', b'bad data!\n', 10, 0x12345678),
    w.file4(b'short.txt', b'short', 9, w.crc32(b'short')),
]))


def enc4(name: bytes, data: bytes, password: str, scheme: int, salt=b'SALTsalt') -> bytes:
    crc = w.crc32(data)
    if scheme == 29:
        return w.file4(name, w.rar3_encrypt(password, salt, data), len(data), crc, unp_ver=29, flags=0x04, salt=salt)
    if scheme == 15:
        return w.file4(name, w.rar15_encrypt(password, data), len(data), crc, unp_ver=15, flags=0x04)
    if scheme == 13:
        return w.file4(name, w.rar13_encrypt(password, data), len(data), crc, unp_ver=13, flags=0x04)
    if scheme == 20:
        return w.file4(name, w.rar20_encrypt(password, data), len(data), crc, unp_ver=20, flags=0x04)
    if scheme == 26:
        return w.file4(name, w.rar20_encrypt(password, data), len(data), crc, unp_ver=26, flags=0x04)
    raise ValueError


add('r4_aes_secret.rar', rar4([enc4(b'secret.txt', TEXT2, 'secret', 29), stored4(b'plain.txt', b'plain\n')]), 'secret', 'wrong')
add('r4_aes_infected.rar', rar4([stored4(b'plain.txt', b'plain\n'), enc4(b'secret.txt', TEXT, 'infected', 29)]), 'infected')
add('r4_aes_empty_first.rar', rar4([enc4(b'empty.txt', b'', 'password', 29), enc4(b'x.txt', b'xyz', 'password', 29)]), 'password')
add('r4_rar15_crypt.rar', rar4([enc4(b'v15.txt', TEXT2, 'p€ss', 15)]), 'p€ss', 'pass')
add('r4_rar13_crypt.rar', rar4([enc4(b'v13.txt', BINARY, 'refinery', 13)]), 'refinery')
add('r4_rar20_crypt.rar', rar4([enc4(b'v20.txt', TEXT2 + b'tail', 'refinery', 20), enc4(b'v26.txt', TEXT, 'refinery', 26)]), 'refinery', 'x')
add('r4_rar20_long_password.rar', rar4([enc4(b'long.txt', TEXT2, 'p' * 140, 20)]), 'p' * 140)


def enc_headers4(password: str) -> bytes:
    files = [stored4(b'hidden.txt', b'hidden content\n'), stored4(b'second.txt', b'two\n')]
    out = bytearray(w.SIG4 + w.main4(0x0080))
    salts = [b'saltAAAA', b'saltBBBB', b'saltCCCC']
    for blob, salt in zip(files, salts):
        # split header and data
        size = struct.unpack_from('<H', blob, 5)[0]
        header, data = blob[:size], blob[size:]
        out += salt + w.rar3_encrypt(password, salt, header) + data
    end = w.end4()
    out += salts[2] + w.rar3_encrypt(password, salts[2], end)
    return bytes(out)


add('r4_encrypted_headers.rar', enc_headers4('secret'), 'secret', 'wrong')
add('r4_encrypted_headers_infected.rar', enc_headers4('infected'), 'infected')

# RAR 3 compression


def comp30(name: bytes, data: bytes, **kw):
    def build(crcs):
        packed = w.rar3_compress(data, **kw)
        return rar4([compressed4(name, len(data), packed, crcs[0] if crcs else 0)])
    return fixed4(build)


add('r4_lz_text.rar', comp30(b'text.txt', TEXT))
add('r4_lz_lines.rar', comp30(b'lines.txt', TEXT2))
add('r4_lz_binary.rar', comp30(b'binary.bin', BINARY + BINARY[::-1] + BINARY))
add('r4_lz_noreps.rar', comp30(b'noreps.txt', TEXT2, use_reps=False))
for kind, init in (
    ('e8', {}),
    ('e8e9', {}),
    ('itanium', {}),
    ('delta', {0: 3}),
    ('rgb', {0: 15, 1: 1}),
    ('audio', {0: 2}),
    ('custom', {}),
):
    payload = CODE if kind.startswith('e8') else WAVE if kind in ('delta', 'audio', 'rgb') else BINARY
    add(F'r4_filter_{kind}.rar', comp30(F'{kind}.bin'.encode(), payload, filters=[
        {'kind': kind, 'index': 0, 'start': 0, 'length': len(payload), 'init': init}]))
add('r4_filter_two.rar', comp30(b'two.bin', CODE + WAVE, filters=[
    {'kind': 'e8', 'index': 0, 'start': 0, 'length': len(CODE)},
    {'kind': 'delta', 'index': 1, 'start': len(CODE), 'length': len(WAVE), 'init': {0: 2}}]))
add('r4_filter_chain.rar', comp30(b'chain.bin', WAVE, filters=[
    {'kind': 'delta', 'index': 0, 'start': 0, 'length': len(WAVE), 'init': {0: 1}},
    {'kind': 'audio', 'index': 1, 'start': 0, 'length': len(WAVE), 'init': {0: 1}}]))
add('r4_filter_overflow.rar', comp30(b'over.bin', WAVE, filters=[
    {'kind': 'delta', 'index': 0, 'start': 0, 'length': len(WAVE), 'init': {0: 0x90000000}}]))
add('r4_filter_beyond.rar', comp30(b'beyond.bin', TEXT2, filters=[
    {'kind': 'e8', 'index': 0, 'start': 100, 'length': 0x8000}]))


def solid30() -> bytes:
    def build(crcs):
        a = w.rar3_compress(TEXT, end_new_table=True)
        b = w.rar3_compress(TEXT2)
        c0, c1 = (crcs or [0, 0])
        return rar4([compressed4(b'first.txt', len(TEXT), a, c0), compressed4(b'second.txt', len(TEXT2), b, c1, solid=True)], main_flags=0x0008)
    return fixed4(build)


add('r4_lz_solid.rar', solid30())


def comp20(name: bytes, packed: bytes, size: int, unp_ver=20):
    def build(crcs):
        return rar4([compressed4(name, size, packed, crcs[0] if crcs else 0, unp_ver=unp_ver)])
    return fixed4(build)


add('r4_v20_lz.rar', comp20(b'v20.txt', w.rar20_compress(TEXT2), len(TEXT2)))
add('r4_v26_lz.rar', comp20(b'v26.txt', w.rar20_compress(TEXT), len(TEXT), 26))
add('r4_v20_audio1.rar', comp20(b'audio1.wav', w.rar20_audio_compress(WAVE, 1), len(WAVE)))
add('r4_v20_audio2.rar', comp20(b'audio2.wav', w.rar20_audio_compress(WAVE, 2), len(WAVE)))
add('r4_v20_audio4.rar', comp20(b'audio4.wav', w.rar20_audio_compress(BINARY[:400], 4), 400))
add('r4_unsupported.rar', rar4([compressed4(b'old.bin', 10, b'0123456789', 0, unp_ver=10)]))


# --------------------------------------------------------------------------------------------
# RAR 5 archives

def rar5(blocks: list[bytes], main_flags=0, end=True, crypt: bytes = b'') -> bytes:
    return w.SIG5 + crypt + w.main5(main_flags) + b''.join(blocks) + (w.end5() if end else b'')


def stored5(name, data, **kw):
    kw.setdefault('crc', w.crc32(data))
    return w.file5(name, data, len(data), **kw)


add('r5_stored_single.rar', rar5([stored5('hello.txt', TEXT)]))
add('r5_stored_multi.rar', rar5([
    stored5('readme.txt', TEXT2),
    w.file5('docs', b'', 0, None, is_dir=True),
    stored5('docs/inner.bin', BINARY, host=1),
    stored5('docs/empty.dat', b''),
    stored5('über/ñame€.txt', 'unicode name\n'.encode()),
    stored5('nocrc.txt', b'no checksum\n', crc=None) if False else w.file5('nocrc.txt', b'no checksum\n', 12, None),
    stored5('notime.txt', b'no time\n', mtime=None),
]))
add('r5_extras.rar', rar5([
    stored5('htime.txt', b'high precision times\n', mtime=None, extra=w.extra_htime(0x5E000000, 0x5E000001, 0x5E000002)),
    stored5('ftime.txt', b'filetime\n', mtime=None, extra=w.extra_htime(132000000000000000, 132000000000000001, unix=False)),
    stored5('ftime0.txt', b'filetime zero\n', extra=w.extra_htime(0, unix=False)),
    stored5('blake.txt', b'blake2 hash\n', crc=None, extra=w.extra_hash(w.blake2sp(b'blake2 hash\n'))),
    stored5('blakebad.txt', b'blake2 wrong\n', crc=None, extra=w.extra_hash(bytes(32))),
    stored5('link', b'', extra=w.extra_redir(1, 'target.txt')),
    stored5('both.txt', b'crc and blake\n', extra=w.extra_hash(w.blake2sp(b'crc and blake\n')) + w.extra_htime(1000)),
]))
add('r5_service_comment.rar', rar5([
    w.file5('CMT', b'archive comment', 15, w.crc32(b'archive comment'), kind=3),
    stored5('file.txt', b'after comment\n'),
    w.file5('QO', b'quick open', 10, None, kind=3),
]))
add('r5_unknown_size.rar', rar5([w.file5('unknown.txt', b'size unknown\n', 0, w.crc32(b'size unknown\n'), unknown_size=True)]))
add('r5_badcrc.rar', rar5([
    w.file5('good.txt', b'good\n', 5, w.crc32(b'good\n')),
    w.file5('bad.txt', b'bad!\n', 5, 1),
    w.file5('short.txt', b'abc', 7, w.crc32(b'abc')),
    w.file5('long.txt', b'abcdefgh', 3, w.crc32(b'abc')),
]))
add('r5_split.rar', rar5([
    w.file5('part.txt', b'first part ', 22, w.crc32(b'first part second part'), block_flags=0x10),
    w.file5('part.txt', b'second part', 22, w.crc32(b'first part second part'), block_flags=0x08),
    w.file5('cont.txt', b'only the start', 30, 0, block_flags=0x10),
    w.file5('orphan.txt', b'continued from before', 21, 0, block_flags=0x08),
]))


def enc5(name, data, password, lg2=4, check=True, hashmac=False, blake=False, salt=b'S' * 16, iv=b'I' * 16):
    packed, hash_key, psw = w.rar5_encrypt(password, salt, iv, lg2, data)
    crc = w.crc32(data)
    extra = w.rar5_crypt_extra(salt, iv, lg2, psw if check else None, hashmac)
    if blake:
        digest = w.blake2sp(data)
        if hashmac:
            import hashlib
            import hmac
            digest = hmac.new(hash_key, digest, hashlib.sha256).digest()
        return w.file5(name, packed, len(data), None, extra=extra + w.extra_hash(digest))
    if hashmac:
        crc = w.crc_mac(hash_key, crc)
    return w.file5(name, packed, len(data), crc, extra=extra)


add('r5_aes_secret.rar', rar5([enc5('secret.txt', TEXT2, 'secret'), stored5('plain.txt', b'plain\n')]), 'secret', 'wrong')
add('r5_aes_nocheck.rar', rar5([enc5('nocheck.txt', TEXT, 'secret', check=False)]), 'secret', 'wrong')
add('r5_aes_hashmac.rar', rar5([enc5('mac.txt', TEXT2, 'secret', hashmac=True), enc5('blakemac.txt', TEXT, 'secret', hashmac=True, blake=True)]), 'secret')
add('r5_aes_infected.rar', rar5([stored5('plain.txt', b'plain\n'), enc5('secret.txt', TEXT, 'infected', lg2=15)]), 'infected')
add('r5_aes_common_last.rar', rar5([enc5('x.txt', b'the last common password\n', 'password', lg2=1)]))
add('r5_aes_unicode_pw.rar', rar5([enc5('u.txt', b'unicode password\n', 'pässwörd', lg2=2)]), 'pässwörd')


def enc_headers5(password: str, lg2=3, check=True) -> bytes:
    salt = b'H' * 16
    _, _, check_value = w.rar5_pbkdf2(password, salt, lg2)
    psw = w.rar5_psw_check(check_value)
    crypt = w.crypt_head5(salt, lg2, psw if check else None)
    out = bytearray(w.SIG5 + crypt)
    blocks = [w.main5(0)]
    for k, (name, data) in enumerate([('hidden.txt', b'hidden in rar5\n'), ('two.txt', b'second\n')]):
        file_salt = bytes([0x30 + k]) * 16
        file_iv = bytes([0x40 + k]) * 16
        packed, _, fpsw = w.rar5_encrypt(password, file_salt, file_iv, lg2, data)
        extra = w.rar5_crypt_extra(file_salt, file_iv, lg2, fpsw)
        header = w.file5(name, b'', len(data), w.crc32(data), extra=extra, data_size=len(packed))
        blocks.append((header, packed))
    blocks.append(w.end5())
    for k, block in enumerate(blocks):
        header, data = block if isinstance(block, tuple) else (block, b'')
        out += w.rar5_encrypt_header(password, salt, lg2, header, bytes([0x50 + k]) * 16) + data
    return bytes(out)


add('r5_encrypted_headers.rar', enc_headers5('secret'), 'secret', 'wrong')
add('r5_encrypted_headers_nocheck.rar', enc_headers5('secret', check=False), 'secret', 'wrong')
add('r5_encrypted_headers_infected.rar', enc_headers5('infected'), 'infected')


def fixed5(build) -> bytes:
    first = build(None)
    outs = decoded(first)
    crcs = [zlib.crc32(o) & 0xFFFFFFFF if isinstance(o, bytes) else 0 for o in outs if o is not None]
    return build(crcs)


def comp50(name: str, data: bytes, algo=0, compat=False, dict_bits=2, **kw):
    def build(crcs):
        packed = w.rar5_compress(data, dist_codes=80 if algo == 1 and not compat else 64, **kw)
        return rar5([w.file5(name, packed, len(data), crcs[0] if crcs else 0, method=3, algo=algo, compat=compat, dict_bits=dict_bits)])
    return fixed5(build)


add('r5_lz_text.rar', comp50('text.txt', TEXT))
add('r5_lz_lines.rar', comp50('lines.txt', TEXT2))
add('r5_lz_binary.rar', comp50('binary.bin', BINARY + BINARY[::-1] + BINARY))
add('r5_lz_noreps.rar', comp50('noreps.txt', TEXT2, use_reps=False))
add('r5_lz_blocks.rar', comp50('blocks.txt', TEXT2 + TEXT, blocks=3))
add('r5_lz_blocks_onetable.rar', comp50('onetable.txt', TEXT2 + TEXT, blocks=3, tables_once=True))
add('r5_lz_v7.rar', comp50('v7.txt', TEXT2, algo=1))
add('r5_lz_v7_compat.rar', comp50('compat.txt', TEXT2, algo=1, compat=True))
add('r5_lz_dict_big.rar', comp50('dict.txt', TEXT, dict_bits=5))
for kind, payload, channels in ((1, CODE, 0), (2, CODE, 0), (3, ARM, 0), (0, WAVE, 3), (0, WAVE, 1), (4, BINARY, 0), (5, BINARY, 0), (6, BINARY, 0), (7, BINARY, 0)):
    add(F'r5_filter_{kind}_{channels}.rar', comp50(F'f{kind}.bin', payload, filters=[(kind, 0, len(payload), channels)]))
add('r5_filter_partial.rar', comp50('partial.bin', CODE + TEXT, filters=[(1, 16, len(CODE) - 32, 0)]))
add('r5_filter_toolong.rar', comp50('toolong.bin', CODE, filters=[(1, 0, 0x500000, 0)]))
add('r5_filter_zero.rar', comp50('zero.bin', CODE, filters=[(1, 0, 0, 0), (2, 8, 64, 0)]))


def solid50() -> bytes:
    def build(crcs):
        a = w.rar5_compress(TEXT)
        b = w.rar5_compress(TEXT2)
        c0, c1 = (crcs or [0, 0])
        return rar5([
            w.file5('first.txt', a, len(TEXT), c0, method=3, dict_bits=2),
            w.file5('second.txt', b, len(TEXT2), c1, method=3, dict_bits=2, solid=True),
        ], main_flags=0x4)
    return fixed5(build)


add('r5_lz_solid.rar', solid50())


def solid50_stored_between() -> bytes:
    def build(crcs):
        a = w.rar5_compress(TEXT)
        b = w.rar5_compress(TEXT2)
        c0, c1, c2 = (crcs or [0, 0, 0])
        return rar5([
            w.file5('first.txt', a, len(TEXT), c0, method=3, dict_bits=2),
            w.file5('stored.txt', b'stored in between', 17, c1, solid=True),
            w.file5('third.txt', b, len(TEXT2), c2, method=3, dict_bits=2, solid=True),
        ], main_flags=0x4)
    return fixed5(build)


add('r5_lz_solid_stored.rar', solid50_stored_between())


# --------------------------------------------------------------------------------------------
# RAR 1.4

def rar14(blocks, flags=0):
    return w.main14(flags) + b''.join(blocks)


add('r14_stored.rar', rar14([
    w.file14(b'HELLO.TXT', TEXT2, len(TEXT2), w.checksum14(TEXT2)),
    w.file14(b'DIR', b'', 0, 0, attr=0x10),
    w.file14(b'BAD.TXT', b'bad checksum', 12, 0x1234),
]))
add('r14_crypt.rar', rar14([w.file14(b'SECRET.TXT', w.rar13_encrypt('refinery', TEXT2), len(TEXT2), w.checksum14(TEXT2), flags=4)]), 'refinery')


# --------------------------------------------------------------------------------------------
# PE overlays

def pe_stub(section_payload: bytes = b'') -> bytes:
    data = bytearray(0x400)
    data[0:2] = b'MZ'
    struct.pack_into('<I', data, 0x3C, 0x40)
    data[0x40:0x44] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', data, 0x44, 0x14C, 1, 0, 0, 0, 0xE0, 0x0102)
    opt = 0x58
    struct.pack_into('<H', data, opt, 0x10B)
    struct.pack_into('<I', data, opt + 16, 0x1000)  # entry point
    struct.pack_into('<I', data, opt + 28, 0x400000)  # image base
    struct.pack_into('<II', data, opt + 32, 0x1000, 0x200)  # alignments
    struct.pack_into('<H', data, opt + 40, 4)  # os version
    struct.pack_into('<H', data, opt + 48, 4)  # subsystem version
    struct.pack_into('<I', data, opt + 56, 0x2000)  # size of image
    struct.pack_into('<I', data, opt + 60, 0x200)  # size of headers
    struct.pack_into('<H', data, opt + 68, 2)  # subsystem
    struct.pack_into('<I', data, opt + 92, 16)
    sec = opt + 0xE0
    data[sec:sec + 8] = b'.text\0\0\0'
    struct.pack_into('<IIII', data, sec + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into('<I', data, sec + 36, 0x60000020)
    data[0x200:0x200 + len(section_payload)] = section_payload
    return bytes(data)


# --------------------------------------------------------------------------------------------
# Questions

samples = {p.name: p.read_bytes() for p in sorted((RAR / 'samples').iterdir())}
sample_passwords = {
    'test_xtrar.unicode.rar': ['müller'],
    'test_xtrar.p0.rar': ['password'],
    'test_xtrar.p1-comment.rar': ['password'],
    'test_xtrar.p2-comment.rar': ['password'],
    'test_xtrar.pm0.rar': ['12345'],
    'test_xtrar.dosrar.rar': ['test', 'wrong'],
    'test_xtrar.first-file-plain.rar': ['password'],
    'test_xtrar.hp0.rar': ['password', 'wrong'],
    'test_xtrar.rar5-hp0-password.rar': ['password', 'wrong'],
    'test_xtrar.rar5-fp0-password.rar': ['password', 'wrong'],
    'test_xtrar.test_rar_1_3_password_and_store.bin': ['refinery'],
    'test_xtrar.test_rar_1_3_password_and_compress.bin': ['refinery'],
}

everything = {**samples, **{k: v[0] for k, v in archives.items()}}
passwords = {**sample_passwords, **{k: v[1] for k, v in archives.items()}}

for name, data in everything.items():
    ask(data)
    ask(data, '-l')
    ask(data, '-L')
    for pwd in passwords.get(name, []):
        ask(data, '-p', pwd)
        ask(data, '-L', '-p', pwd)
    if name.startswith('r') and not name.startswith('r14'):
        ask(data, '-d', '-D', 'when', '*.txt')

# options on a few archives
for name in ('r4_stored_multi.rar', 'r5_stored_multi.rar', 'test_xtrar.testfile.rar3.rr.cbr', 'test_xtrar.testfile.rar5.solid.cbr'):
    data = everything[name]
    for argv in (
        ['-x', '*.txt'],
        ['-r', r'.*\.(bin|png)'],
        ['-z', 'inner'],
        ['-zz', 'nn'],
        ['-e', 'readme.txt'],
        ['-P', 'name', 'docs/*'],
        ['-j'],
        ['-l', '-x', 'docs*'],
        ['README.TXT'],
        ['testfile.jpg', 'testfile.png'],
        ['-T', 'nothing'],
    ):
        ask(data, *argv)

# truncations and mutations
mutable = [
    'r4_stored_multi.rar', 'r4_lz_text.rar', 'r4_lz_solid.rar', 'r4_filter_e8.rar', 'r4_v20_lz.rar', 'r4_v20_audio2.rar',
    'r4_aes_secret.rar', 'r4_encrypted_headers.rar', 'r5_stored_multi.rar', 'r5_lz_text.rar', 'r5_lz_solid.rar',
    'r5_filter_1_0.rar', 'r5_aes_secret.rar', 'r5_encrypted_headers.rar', 'r14_stored.rar',
    'test_xtrar.testfile.rar3.cbr', 'test_xtrar.testfile.rar3.solid.cbr', 'test_xtrar.testfile.rar5.cbr',
    'test_xtrar.testfile.rar5.solid.cbr', 'test_xtrar.dosrar.rar', 'test_xtrar.test_rar_1_3_password_and_compress.bin',
    'test_xtrar.testfile.rar3.av.cbr', 'test_unrar.arches.part01.rar', 'test_unrar.arches.part02.rar',
]
for name in mutable:
    data = everything[name]
    pw = (passwords.get(name) or [None])[0]
    extra = ['-p', pw] if pw else []
    n = len(data)
    for cut in sorted({7, 8, 12, 20, 30, n // 4, n // 2, 3 * n // 4, n - 30, n - 8, n - 1}):
        if 0 < cut < n:
            ask(data[:cut], *extra)
            ask(data[:cut], '-L', *extra)
    for at in sorted({n // 3, n // 2, 2 * n // 3, n - 20}):
        if 0 < at < n:
            mutated = bytearray(data)
            mutated[at] ^= 0xFF
            ask(bytes(mutated), *extra)
            ask(bytes(mutated), '-L', *extra)
    ask(b'junk before the archive ' + data, *extra)
    ask(data + b'\0' * 33 + b'trailing junk', *extra)

# headers with a wrong checksum: the reference does not check them
for name in ('r4_stored_single.rar', 'r5_stored_single.rar'):
    data = bytearray(everything[name])
    data[len(w.SIG4 if name.startswith('r4') else w.SIG5)] ^= 0x55
    ask(bytes(data))

# PE overlays and signatures at an offset
for name in ('r4_stored_multi.rar', 'r5_lz_text.rar', 'r14_stored.rar'):
    data = everything[name]
    ask(pe_stub() + data)
    ask(pe_stub(b'decoy Rar!\x1a\x07\x00 and Rar!\x1a\x07\x01\x00 signatures') + data)
    ask(pe_stub()[:0x300] + data)
    ask(b'\x00' * 100 + data)
ask(pe_stub())
ask(pe_stub(b'RE~^') + b'no archive')
ask(pe_stub()[:0x44])
ask(b'MZ' + b'\0' * 58 + b'\x40\0\0\0' + b'PE\0\0\x4c\x01')

# inputs that are no archives
for data in (b'', b'Rar!', b'Rar!\x1a\x07\x00', b'Rar!\x1a\x07\x01\x00', b'RE~^', b'RE~^\x07\x00\x00', b'hello world',
             w.SIG4 + w.main4(0), w.SIG5 + w.main5(0), w.SIG4 + b'\0' * 7, w.SIG5 + b'\x00\x00\x00\x00\x00',
             w.SIG5 + b'\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f'):
    ask(data)
    ask(data, '-l')

def survives(archive: bytes, password: str | None = None, timeout: int = 30) -> bool:
    """
    Whether the reference reads every member of the archive in time, in a separate process.
    """
    import subprocess
    script = (
        'import sys\n'
        'sys.path.insert(0, %r)\n'
        'from fuzz_check import check\n'
        'check(sys.stdin.buffer.read(), %r)\n' % (str(RAR), password)
    )
    try:
        subprocess.run([sys.executable, '-I', '-c', script], input=archive, timeout=timeout, capture_output=True)
    except subprocess.TimeoutExpired:
        return False
    return True


if 'fuzz' in sys.argv:
    import random
    QUESTIONS.clear()
    hangs = []

    def fuzz(name: str, archive: bytes):
        if not survives(archive):
            hangs.append(name)
            (RAR / 'hangs').mkdir(exist_ok=True)
            (RAR / 'hangs' / name).write_bytes(archive)
            return
        keep(name, archive)
        ask(archive)
        ask(archive, '-L')

    for seed in range(14):
        rng = random.Random(seed)
        payload = bytes(rng.randrange(256) for _ in range(rng.randrange(40, 1400)))
        for unp_ver in (15, 20, 29):
            size = 0xFFFFFFFF if unp_ver == 29 and seed % 3 == 0 else rng.randrange(1, 3000)
            fuzz(F'fz_v{unp_ver}_{seed}.rar', rar4([w.file4(b'fuzz.bin', payload, size, 0, method=0x33, unp_ver=unp_ver, flags=0x40)]))
        order = rng.randrange(32)
        head = bytes([0x80 | 0x20 | order | (0x40 if seed % 2 else 0), rng.randrange(3)])
        if seed % 2:
            head += bytes([rng.randrange(256)])
        fuzz(F'fz_ppm_{seed}.rar', rar4([w.file4(b'ppm.bin', head + payload, rng.randrange(200, 4000), 0, method=0x35, unp_ver=29, flags=0x40)]))
        size = len(payload)
        nbytes = 1 if size < 0x100 else 2
        flags = 7 | ((nbytes - 1) << 3) | 0xC0
        check = (0x5A ^ flags ^ (size & 0xFF) ^ ((size >> 8) & 0xFF)) & 0xFF
        stream = bytes([flags, check]) + size.to_bytes(nbytes, 'little') + payload
        unknown = seed % 4 == 0
        fuzz(F'fz_v50_{seed}.rar', rar5([w.file5('fuzz5.bin', stream, rng.randrange(1, 3000), 0, method=3, dict_bits=1, unknown_size=unknown, algo=seed % 2)]))
        fuzz(F'fz_v14_{seed}.rar', rar14([w.file14(b'FUZZ.BIN', payload, rng.randrange(1, 3000), 0, method=1)]))
    # solid chains of random members
    for seed in range(14, 20):
        rng = random.Random(seed)
        blocks = []
        for k in range(3):
            payload = bytes(rng.randrange(256) for _ in range(rng.randrange(40, 600)))
            blocks.append(w.file4(F'm{k}.bin'.encode(), payload, rng.randrange(0, 900), 0, method=0x33, unp_ver=29, flags=0x40 | (0x10 if k else 0)))
        fuzz(F'fz_solid_{seed}.rar', rar4(blocks, main_flags=8))
    # compressed archives of the corpus with random bit flips in their data
    for name in ('r4_lz_text.rar', 'r4_filter_e8.rar', 'r4_v20_audio2.rar', 'r5_lz_text.rar', 'r5_filter_1_0.rar',
                 'test_xtrar.testfile.rar3.cbr', 'test_xtrar.testfile.rar5.cbr', 'test_xtrar.test_rar_1_3_password_and_compress.bin'):
        data = everything[name]
        for seed in range(4):
            rng = random.Random(seed * 1000 + len(name))
            mutated = bytearray(data)
            for _ in range(3):
                at = rng.randrange(len(data) // 3, len(data) - 8)
                mutated[at] ^= 1 << rng.randrange(8)
            fuzz(F'fz_flip_{seed}_{name}', bytes(mutated))
    out = RAR / 'questions_fuzz.jsonl'
    with open(out, 'w', encoding='utf8', newline='\n') as f:
        for q in QUESTIONS:
            f.write(json.dumps(q) + '\n')
    print(len(QUESTIONS), 'fuzz questions; hangs:', hangs)
    sys.exit(0)


if 'ppm' in sys.argv:
    from ppmenc import ppm_stream
    QUESTIONS.clear()
    U = len(TEXT) // 6

    def ppm4(name: str, stream: bytes, size: int, **kw):
        def build(crcs):
            return rar4([compressed4(name.encode(), size, stream, crcs[0] if crcs else 0, method=0x35, **kw)])
        return fixed4(build)

    ppm_archives = {}

    def addp(name, data):
        ppm_archives[name] = keep(name, data)

    for order in (2, 3, 6, 10, 16):
        stream, _ = ppm_stream(TEXT2, order=order)
        addp(F'p4_ppm_order{order}.rar', ppm4('ppm.txt', stream, len(TEXT2)))
    stream, _ = ppm_stream(BINARY + bytes(range(256)) * 2, order=8, mb=1)
    addp('p4_ppm_binary.rar', ppm4('ppm.bin', stream, len(BINARY) + 512))
    stream, _ = ppm_stream(b'\x02\x02esc\x02' * 30, order=4)
    addp('p4_ppm_escapes.rar', ppm4('esc.bin', stream, 210))
    stream, _ = ppm_stream(TEXT, order=5, esc=0x65)
    addp('p4_ppm_escchar.rar', ppm4('escchar.txt', stream, len(TEXT)))
    stream, _ = ppm_stream(b'abcdefgh' * 10 + b'x' * 300, order=6, runs=[(81, 259)])
    addp('p4_ppm_run.rar', ppm4('run.txt', stream, 380))
    stream, _ = ppm_stream(TEXT, order=6, matches=[(U + 2, 40, U), (3 * U, 200, 2 * U)])
    addp('p4_ppm_match.rar', ppm4('match.txt', stream, len(TEXT)))
    stream, _ = ppm_stream(CODE + TEXT, vm=[(0, w.vm_filter_record({'kind': 'e8', 'index': 0, 'start': 0, 'length': len(CODE)}))])
    addp('p4_ppm_vm_e8.rar', ppm4('vm.bin', stream, len(CODE + TEXT)))
    stream, _ = ppm_stream(WAVE, vm=[(0, w.vm_filter_record({'kind': 'delta', 'index': 0, 'start': 0, 'length': len(WAVE), 'init': {0: 2}}))])
    addp('p4_ppm_vm_delta.rar', ppm4('vmdelta.bin', stream, len(WAVE)))
    first, _ = ppm_stream(TEXT, switch=True)
    lz_part = b'LZ part after PPM ' * 10
    addp('p4_ppm_then_lz.rar', ppm4('ppmlz.txt', first + w.rar3_compress(lz_part), len(TEXT) + len(lz_part)))
    lz_part = b'LZ part before PPM ' * 10
    second, _ = ppm_stream(TEXT2)
    addp('p4_lz_then_ppm.rar', ppm4('lzppm.txt', w.rar3_compress(lz_part, then_table=True) + second, len(lz_part) + len(TEXT2)))
    # the model is restarted when the memory runs out: a long text in the smallest model
    long_text = b''.join(bytes([(k * k + k // 7) & 0xFF]) + TEXT2[k % 1000:k % 1000 + 3] for k in range(9000))
    stream, _ = ppm_stream(long_text, order=16, mb=0)
    addp('p4_ppm_restart.rar', ppm4('restart.bin', stream, len(long_text)))
    import random as _random
    _rng = _random.Random(5)
    noise = bytes(_rng.randrange(256) for _ in range(60000))
    stream, _ = ppm_stream(noise, order=16, mb=0)
    addp('p4_ppm_restart2.rar', ppm4('restart2.bin', stream, len(noise)))
    stream, _ = ppm_stream(TEXT2, order=4, end=False)
    addp('p4_ppm_noend.rar', ppm4('noend.txt', stream, len(TEXT2)))
    # a solid chain whose second member continues the model of the first
    def solid_ppm(crcs):
        a, enc = ppm_stream(TEXT, order=6)
        b, _ = ppm_stream(TEXT2, order=6, encoder=enc, reset=False)
        c0, c1 = crcs or (0, 0)
        return rar4([
            compressed4(b'first.txt', len(TEXT), a, c0, method=0x35),
            compressed4(b'second.txt', len(TEXT2), b, c1, method=0x35, solid=True),
        ], main_flags=8)
    addp('p4_ppm_solid.rar', fixed4(solid_ppm))
    # encrypted PPM
    stream, _ = ppm_stream(TEXT2, order=6)
    def enc_ppm(crcs):
        packed = w.rar3_encrypt('secret', b'PPMsalt!', stream)
        return rar4([w.file4(b'secret_ppm.txt', packed, len(TEXT2), crcs[0] if crcs else 0, method=0x35, unp_ver=29, flags=0x40 | 0x04, salt=b'PPMsalt!')])
    first = enc_ppm(None)
    outs = decoded(first, 'secret')
    addp('p4_ppm_encrypted.rar', enc_ppm([zlib.crc32(outs[0]) & 0xFFFFFFFF]))

    for name, data in ppm_archives.items():
        pw = ['-p', 'secret'] if 'encrypted' in name else []
        ask(data, *pw)
        ask(data, '-L', *pw)
        n = len(data)
        for cut in (n // 3, n // 2, n - 30):
            ask(data[:cut], *pw)
            ask(data[:cut], '-L', *pw)
        for at in (n // 3, n // 2):
            mutated = bytearray(data)
            mutated[at] ^= 0x10
            if survives(bytes(mutated), 'secret' if pw else None):
                ask(bytes(mutated), *pw)
                ask(bytes(mutated), '-L', *pw)
            else:
                print('hang', name, at)
    out = RAR / 'questions_ppm.jsonl'
    with open(out, 'w', encoding='utf8', newline='\n') as f:
        for q in QUESTIONS:
            f.write(json.dumps(q) + '\n')
    print(len(QUESTIONS), 'ppm questions')
    for name, data in ppm_archives.items():
        outs = decoded(data, 'secret')
        print(F'{name:40} {len(data):6} ', ' '.join(F'{len(o)}' if isinstance(o, bytes) else type(o).__name__ for o in outs))
    sys.exit(0)


out = RAR / 'questions.jsonl'
with open(out, 'w', encoding='utf8', newline='\n') as f:
    for q in QUESTIONS:
        f.write(json.dumps(q) + '\n')
print(len(QUESTIONS), 'questions')
for name, (data, _) in archives.items():
    try:
        outs = decoded(data, (archives[name][1] or [None])[0])
    except Exception as e:
        outs = [e]
    print(F'{name:40} {len(data):6} ', ' '.join(
        'dir' if o is None else F'{len(o)}' if isinstance(o, bytes) else type(o).__name__ for o in outs))
