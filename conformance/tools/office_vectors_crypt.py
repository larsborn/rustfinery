"""
Dumps what refinery.lib.ole.crypto computes into conformance/core/office_crypt*.jsonl for the
library test tests/office/crypt.rs.

- office_crypt_primitives.jsonl: key derivations (RC4, RC4 CryptoAPI, Standard, Agile), the XOR
  obfuscation of Excel, and zipfile.is_zipfile on MemoryFile and BytesIO.
- office_crypt_files.jsonl: for every document of the corpus that is not a mutation, the handler
  class, is_encrypted, the parsed EncryptionInfo, and load_key / decrypt per password.

The corpus is built by temp/office/crypt/mkcorpus.py.

    oracle/.venv/Scripts/python.exe -I -X utf8 conformance/tools/office_vectors_crypt.py
"""
from __future__ import annotations

import hashlib
import io
import json
import random
import struct
import zipfile

from pathlib import Path

from refinery.lib.ole import crypto as C
from refinery.lib.structures import MemoryFile

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT.parent / 'temp' / 'office' / 'crypt' / 'corpus'
CORE = ROOT / 'core'


def err(e: BaseException):
    return {'error': type(e).__name__, 'message': str(e)[:200]}


def primitives():
    rows = []
    rnd = random.Random(99)
    pws = ['a', 'test123', 'VelvetSweatshop', 'pässwörd', '😀x', 'x' * 40, 'Ab1']
    salts = [b'', bytes(16), bytes(range(16)), b'\xff' * 7, bytes(rnd.getrandbits(8) for _ in range(33))]
    for pw in pws:
        for salt in salts:
            for block in (0, 1, 7, 0xFFFFFFFF):
                rows.append({'kind': 'rc4_makekey', 'password': pw, 'salt': salt.hex(), 'block': block,
                             'result': C._rc4_makekey(pw, salt, block).hex()})
            for bits in (0, 7, 8, 40, 56, 128, 160, 200, 2**32 - 1):
                rows.append({'kind': 'rc4api_makekey', 'password': pw, 'salt': salt.hex(), 'bits': bits, 'block': 3,
                             'result': C._rc4api_makekey(pw, salt, bits, 3).hex()})
    for n in range(0, 20):
        for pw in ('abcdefghijklmnopqrst'[:n], 'ÄÖÜäöüßéèêëîïôœ'[:n], '€😀'[:n] if n <= 2 else None):
            if pw is None:
                continue
            row = {'kind': 'xor', 'password': pw}
            for name, fn in (('key', C.DocumentXOR._create_xor_key), ('array', C.DocumentXOR._create_xor_array)):
                try:
                    row[name] = fn(pw)
                except Exception as e:
                    row[name] = err(e)
            vb = rnd.getrandbits(16)
            row['verify_random'] = [vb, C.DocumentXOR.verifypw(pw, vb)]
            # the verification bytes that match
            verifier = 0
            arr = [len(pw)] + [ord(c) for c in pw]
            arr.reverse()
            for b in arr:
                verifier = ((1 if verifier & 0x4000 else 0) ^ ((verifier * 2) & 0x7FFF)) ^ b
            row['verify_match'] = [verifier ^ 0xCE4B, C.DocumentXOR.verifypw(pw, verifier ^ 0xCE4B)]
            rows.append(row)
    for pw in ('test123', 'VelvetSweatshop', 'ü'):
        for bits in (0, 40, 128, 192, 256, 320):
            salt = bytes(rnd.getrandbits(8) for _ in range(16))
            rows.append({'kind': 'standard_makekey', 'password': pw, 'salt': salt.hex(), 'bits': bits,
                         'result': C.ECMA376Standard.makekey_from_password(pw, 0x660E, 0x8004, 0x18, bits, 16, salt).hex()})
    for alg in ('SHA1', 'SHA256', 'SHA384', 'SHA512', 'MD5', ''):
        for spin in (-3, 0, 1, 17, 1000, 10_000_001):
            salt = bytes(rnd.getrandbits(8) for _ in range(16))
            row = {'kind': 'agile_hash', 'password': 'pw', 'salt': salt.hex(), 'alg': alg, 'spin': spin}
            try:
                row['result'] = C.ECMA376Agile._derive_iterated_hash('pw', salt, alg, spin).digest().hex()
            except Exception as e:
                row['result'] = err(e)
            rows.append(row)
    # zip detection
    z = io.BytesIO()
    with zipfile.ZipFile(z, 'w') as zf:
        zf.writestr('a', b'b')
    z = z.getvalue()
    eocd = z.rfind(b'PK\x05\x06')
    loc_bad = struct.pack('<4sIQI', b'PK\x06\x07', 1, 0, 2)
    loc_ok = struct.pack('<4sIQI', b'PK\x06\x07', 0, 0, 1)
    buffers = [
        b'', b'PK', b'PK\x05\x06', b'PK\x05\x06' + bytes(18), b'PK\x05\x06' + bytes(17), b'x' * 30,
        b'PK\x05\x06' + bytes(16) + b'\x01\x00', b'PK\x05\x06' + bytes(16) + b'\x01\x00a',
        z, z + b'junk', z[:-1], z[:eocd] + loc_bad + z[eocd:], z[:eocd] + loc_ok + z[eocd:],
        loc_bad + b'PK\x05\x06' + bytes(18), loc_bad[:-1] + b'PK\x05\x06' + bytes(18),
        b'abc' + loc_bad + b'PK\x05\x06' + bytes(18), loc_bad + b'PK\x05\x06' + bytes(16) + b'\x05\x00abc',
        b'PK\x05\x06' + bytes(18) + bytes(70000), bytes(70000) + b'PK\x05\x06' + bytes(18) + bytes(100),
        b'PK\x05\x06' + bytes(18) + b'PK\x05\x06' + bytes(3),
    ]
    for buf in buffers:
        row = {'kind': 'is_zipfile', 'data': buf.hex()}
        for name, f in (('memoryfile', MemoryFile(buf)), ('bytesio', io.BytesIO(buf))):
            try:
                row[name] = zipfile.is_zipfile(f)
            except Exception as e:
                row[name] = err(e)
        rows.append(row)
    return rows


def info_dict(info):
    if info is None:
        return None
    out = {}
    for k, v in info._asdict().items():
        if hasattr(v, '_asdict'):
            for k2, v2 in v._asdict().items():
                out[F'{k}.{k2}'] = v2.hex() if isinstance(v2, (bytes, bytearray)) else v2
        else:
            out[k] = v.hex() if isinstance(v, (bytes, bytearray)) else v
    return out


def files():
    manifest = json.loads((CORPUS / 'manifest.json').read_text(encoding='utf8'))
    rows = []
    for name, passwords in manifest.items():
        if any(t in name for t in ('_cut', '_flip', '_hdrflip')):
            continue
        data = (CORPUS / F'{name}.bin').read_bytes()
        row = {'kind': 'file', 'name': name, 'data': data.hex(), 'attempts': []}
        try:
            doc = C.OfficeFile(MemoryFile(data))
        except Exception as e:
            row['open'] = err(e)
            rows.append(row)
            continue
        row['open'] = type(doc).__name__
        if isinstance(doc, C.OOXMLFile):
            row['type'] = doc._type.value
            row['info'] = info_dict(doc._info)
        try:
            row['encrypted'] = doc.is_encrypted()
        except Exception as e:
            row['encrypted'] = err(e)
        for pw in passwords:
            pw = 'VelvetSweatshop' if pw is None else pw
            if pw.startswith('h:'):
                continue
            attempt = {'password': pw}
            doc = C.OfficeFile(MemoryFile(data))
            try:
                doc.load_key(pw)
                attempt['load_key'] = None
                t = getattr(doc, '_type', None)
                attempt['type'] = t.value if t is not None else None
                if isinstance(doc, C.OOXMLFile) and doc._key is not None:
                    attempt['key'] = bytes(doc._key).hex()
            except Exception as e:
                attempt['load_key'] = err(e)
            out = MemoryFile(bytearray())
            try:
                doc.decrypt(out)
                result = bytes(out.getvalue())
                attempt['decrypt'] = {'sha256': hashlib.sha256(result).hexdigest(), 'size': len(result)}
            except Exception as e:
                attempt['decrypt'] = err(e)
                partial = bytes(out.getvalue())
                if partial:
                    attempt['partial'] = {'sha256': hashlib.sha256(partial).hexdigest(), 'size': len(partial)}
            row['attempts'].append(attempt)
        rows.append(row)
    return rows


def write(name, rows):
    path = CORE / name
    with open(path, 'w', encoding='utf8', newline='\n') as f:
        for r in rows:
            f.write(json.dumps(r, sort_keys=True, ensure_ascii=False) + '\n')
    print(F'{path.name}: {len(rows)} rows')


if __name__ == '__main__':
    write('office_crypt_primitives.jsonl', primitives())
    write('office_crypt_files.jsonl', files())
