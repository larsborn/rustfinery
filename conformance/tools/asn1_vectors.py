"""
Dumps what `refinery.lib.asn1` computes for the files of an ASN.1 corpus into
`conformance/core/asn1_*.jsonl`, for `tests/asn1.rs` to compare with the Rust port.

Each line describes one input. Values are written in a canonical text form that both sides can
produce without a JSON library (see `canon`); long forms are replaced by their SHA-256.

- `tree`: the nodes that `tree.parse` reads, depth first.
- `raw`, `rawp`: the tolerant decoding without a schema and its problems.
- `strict`: for each root schema, whether the input fits it strictly ('1') or not ('0').
- `pick`: the value that the unit `asn1` shows by default.
- `tol`: tolerant decodings by every root schema (small inputs only).
- `cms`, `cmss`: `cms.parse_content_info(data, signed)` for signed=False and True.
- `sig`: `pemeta.parse_signature(data)`.
- `ver`: the verdict of `SignedMessage.check(i)` for every signer.

Lines with `kind` = `value` hold `values.decode(number, contents)`; `kind` = `time` hold the
moment of a time.

usage: python -I asn1_vectors.py corpus_dir
"""
from __future__ import annotations

import hashlib
import json
import random
import struct
import sys

from datetime import datetime, timedelta, timezone
from pathlib import Path

from refinery.lib.asn1.cms import parse_content_info
from refinery.lib.asn1.defs import ROOT_SCHEMAS
from refinery.lib.asn1.reader import decode_element, plain
from refinery.lib.asn1.schema import ANY, ASN1SchemaMismatch
from refinery.lib.asn1.signatures import SignedMessage
from refinery.lib.asn1.tree import Budget, parse
from refinery.lib.asn1.values import Invalid, Time, problem_of
from refinery.lib.asn1.values import decode as decode_value
from refinery.units.formats.pe.pemeta import pemeta

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
ROOT = Path(__file__).parent.parent / 'core'
LIMIT = 3000


def canon(x) -> str:
    if x is None:
        return 'N'
    if x is True:
        return 'T'
    if x is False:
        return 'F'
    if isinstance(x, int):
        return F'i{x:x}'
    if isinstance(x, float):
        return 'f%016x' % struct.unpack('<Q', struct.pack('<d', x))[0]
    if isinstance(x, str):
        return 's' + x.encode('utf8', 'surrogatepass').hex()
    if isinstance(x, (bytes, bytearray, memoryview)):
        return 'b' + bytes(x).hex()
    if isinstance(x, (list, tuple)):
        return '[' + ','.join(canon(e) for e in x) + ']'
    if isinstance(x, dict):
        return '{' + ','.join(canon(k) + ':' + canon(v) for k, v in x.items()) + '}'
    raise TypeError(type(x))


def short(text: str) -> str:
    if len(text) <= LIMIT:
        return text
    return 'sha256:' + hashlib.sha256(text.encode()).hexdigest()


def tree_dump(node) -> list:
    out = []
    stack = [node]
    while stack:
        n = stack.pop()
        out.append([n.tag, n.start, n.head, n.size, n.tail, n.problem.value if n.problem else None, n.conflict,
                    -1 if n.children is None else len(n.children)])
        if n.children:
            stack.extend(reversed(n.children))
    return out


def problems(decoding) -> list:
    return [[i.offset, i.problem.value, i.detail] for i in decoding.problems()]


def error(e: BaseException) -> str:
    return 'E:' + type(e).__name__


def vsum(v):
    if v is None:
        return None
    cert = None
    if v.certificate is not None:
        n = v.certificate.node
        cert = hashlib.sha1(v.certificate.view[n.start:n.end]).hexdigest()
    return {
        'role': v.role.name,
        'out': [[c.name, f.name if f else None] for c, f in v.outcomes.items()],
        'time': plain(v.time),
        'cert': cert,
        'ts': tsum(v.timestamp),
    }


def tsum(t):
    if t is None:
        return None
    return {'role': t.role.name, 'bound': t.bound, 'v': vsum(t.verdict)}


def describe(name: str, data: bytes, signed: bool) -> dict:
    view = memoryview(data)
    rec: dict = {'name': name, 'data': data.hex()}
    budget = Budget()
    node = parse(view, budget=budget)
    if node is None:
        rec['tree'] = None
    else:
        rec['tree'] = short(canon(tree_dump(node)))
        d = decode_element(view, node, ANY, budget=budget)
        rec['raw'] = short(canon(plain(d.value)))
        rec['rawp'] = short(canon(problems(d)))
        bits = []
        pick = None
        size = node.end - node.start
        for rname, schema, floor in ROOT_SCHEMAS:
            try:
                s = decode_element(view, node, schema, strict=True, budget=budget)
            except ASN1SchemaMismatch:
                bits.append('0')
                continue
            bits.append('1')
            if pick is None and size >= floor:
                pick = [rname, short(canon(plain(s.value))), short(canon(problems(s)))]
        rec['strict'] = ''.join(bits)
        rec['pick'] = pick
        if len(data) <= 600:
            tol = {}
            for rname, schema, _ in ROOT_SCHEMAS:
                t = decode_element(view, node, schema, budget=budget)
                tol[rname] = [short(canon(plain(t.value))), short(canon(problems(t)))]
            rec['tol'] = tol
    if signed:
        for key, flag in (('cms', False), ('cmss', True)):
            try:
                rec[key] = short(canon(parse_content_info(data, flag)))
            except Exception as e:
                rec[key] = error(e)
        try:
            rec['sig'] = short(canon(pemeta.parse_signature(data)))
        except Exception as e:
            rec['sig'] = error(e)
        try:
            message = SignedMessage.read(data)
            rec['ver'] = short(canon([vsum(message.check(k)) for k in range(len(message.signers))]))
        except Exception as e:
            rec['ver'] = error(e)
    return rec


def mutations(name: str, data: bytes, rng: random.Random, count: int):
    n = len(data)
    if n < 4:
        return
    cuts = sorted({max(1, n * k // 7) for k in range(1, 7)} | {n - 1})
    for c in cuts[:count]:
        yield F'{name}@cut{c}', data[:c]
    for k in range(count):
        pos = rng.randrange(n)
        b = bytearray(data)
        mode = rng.randrange(4)
        if mode == 0:
            b[pos] ^= 1 << rng.randrange(8)
        elif mode == 1:
            b[pos] = rng.choice((0x00, 0x80, 0xFF, 0x30, 0x31, 0xA0, 0x24, 0x84))
        elif mode == 2:
            del b[pos:pos + rng.randrange(1, 4)]
        else:
            b[pos:pos] = bytes(rng.choice((0x00, 0x80, 0xFF)) for _ in range(rng.randrange(1, 3)))
        yield F'{name}@mut{k}', bytes(b)


def values_lines():
    rng = random.Random(1234)
    out = []
    for number in range(0, 37):
        samples = [b'', b'\x00', b'\xff', b'\x80', b'\x7f', b'\x01\x00', b'\x00\xff\xfe', b'\xc3\xa9', b'\xd8\x00\x00\x41',
                   b'\x00\x00\x00\x41', b'210101120000Z', b'20210101120000.5+0100', b'\x2a\x86\x48\x86\xf7\x0d', b'\x80\x01']
        samples += [bytes(rng.getrandbits(8) for _ in range(rng.randrange(1, 12))) for _ in range(12)]
        for contents in samples:
            v = decode_value(number, memoryview(contents))
            p = problem_of(v)
            out.append({'kind': 'value', 'number': number, 'contents': contents.hex(),
                        'value': canon(plain(v)), 'problem': p.value if p else None,
                        'invalid': isinstance(v, Invalid)})
    for number in (9,):
        for _ in range(400):
            first = rng.choice([0x80, 0x81, 0x82, 0x83, 0x90, 0xA0, 0xB3, 0xC0, 0xC7, 0xCB, 0x8F, 0xBF, rng.getrandbits(8)])
            contents = bytes([first]) + bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 14)))
            v = decode_value(number, memoryview(contents))
            out.append({'kind': 'value', 'number': number, 'contents': contents.hex(), 'value': canon(plain(v)), 'problem': None, 'invalid': False})
    texts = []
    for _ in range(600):
        tag = rng.choice((23, 24))
        parts = []
        if tag == 23:
            parts.append(''.join(rng.choice('0123456789') for _ in range(rng.choice((10, 12, 11, 13)))))
        else:
            parts.append(''.join(rng.choice('0123456789') for _ in range(rng.choice((8, 10, 12, 14, 9)))))
            if rng.random() < 0.5:
                parts.append(rng.choice('.,') + ''.join(rng.choice('0123456789') for _ in range(rng.randrange(0, 15))))
        parts.append(rng.choice(['Z', '', '+0100', '-0530', '+05', '+2359', '-2400', '+0099', 'z', '+1', '+abcd']))
        texts.append((tag, ''.join(parts)))
    texts += [(24, '20210228235959.9999999Z'), (24, '99991231235959.9999999Z'), (24, '00010101000000Z'), (23, '000229000000Z'),
              (24, '2021123123.99999999Z'), (24, '202112312359.9999999999Z'), (23, '991231235959-1200')]
    for tag, text in texts:
        t = Time(text, tag)
        m = t.moment
        utc_micros = None
        if m is not None and m.tzinfo is not None:
            utc_micros = (m - EPOCH) // timedelta(microseconds=1)
        out.append({'kind': 'time', 'tag': tag, 'text': text, 'iso': t.isoformat() if m is not None else None,
                    'aware': m is not None and m.tzinfo is not None, 'utc': utc_micros})
    return out


def main():
    global LIMIT
    corpus = Path(sys.argv[1])
    files = sorted(p for p in corpus.iterdir() if p.is_file())
    groups: dict[str, list] = {'asn1_synth': [], 'asn1_schema': [], 'asn1_sig': [], 'asn1_real': [], 'asn1_mut': []}
    rng = random.Random(42)
    for path in files:
        data = path.read_bytes()
        name = path.name
        signed = name.endswith(('.p7', '.cat'))
        if name.startswith('real_'):
            group = 'asn1_real'
        elif name.startswith(('sig_', 'ci_', 'sd_')):
            group = 'asn1_sig'
        elif name.startswith(('tag', 'cls', 'len_', 'seq_', 'eoc', 'indef', 'cons', 'prim', 'deep', 'trailing', 'empty', 'one_',
                              'int_', 'enum', 'bool', 'null', 'bits', 'oid', 'reloid', 'real_', 'time', 'str_', 'raw', 'set_of')):
            group = 'asn1_synth'
        else:
            group = 'asn1_schema'
        groups[group].append(describe(name, data, signed))
        if len(data) <= 2500 and not name.startswith('real_') or name.startswith(('real_ca_0', 'real_authenticode_00', 'real_cat_00')):
            count = 2 if group == 'asn1_synth' else 4
            for mname, mdata in mutations(name, data, rng, count):
                LIMIT = 200
                groups['asn1_mut'].append(describe(mname, mdata, signed or group == 'asn1_schema'))
                LIMIT = 3000
    groups['asn1_values'] = values_lines()
    LIMIT = 200
    groups['asn1_budget'] = [
        describe('budget_flat', b'\x30\x80' + b'\x05\x00' * 1_000_000 + b'\x00\x00', False),
        describe('budget_nested', b'\x30\x84\x00\x1e\x84\x84' + b'\x30\x80' + b'\x05\x00' * 999_000 + b'\x00\x00', False),
    ]
    LIMIT = 3000
    mut = groups.pop('asn1_mut')
    third = (len(mut) + 2) // 3
    for k in range(3):
        groups[F'asn1_mut{k + 1}'] = mut[k * third:(k + 1) * third]
    for gname, lines in groups.items():
        with open(ROOT / F'{gname}.jsonl', 'w', encoding='utf8') as f:
            for line in lines:
                f.write(json.dumps(line, ensure_ascii=True) + '\n')
        print(gname, len(lines), (ROOT / F'{gname}.jsonl').stat().st_size)


if __name__ == '__main__':
    main()
