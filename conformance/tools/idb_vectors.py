"""
Builds a benign corpus of IDA databases with `idb_writer` (there is no IDA on this machine) and
writes

- questions for `ask.py` that exercise the unit `idb` (temp/idb/questions.jsonl), and
- library vectors that record what python-idb 0.8.0 computes (conformance/core/idb.jsonl):
  whether a database parses, exact B-tree lookups, and netnode tag iterations.

Every candidate is first run under a guard that stops Python loops after a few seconds and
refuses requests for huge buffers: python-idb hangs on some damaged trees and allocates the
length fields of damaged sections. Such candidates are listed on stderr and not recorded.

usage: idb_vectors.py [questions.jsonl] [core.jsonl]
"""
from __future__ import annotations

import json
import random
import struct
import sys
import time
import zlib

from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import idb_writer as W  # noqa: E402

import idb as pyidb  # noqa: E402
import idb.analysis  # noqa: E402,F401
import idb.fileformat  # noqa: E402
import idb.netnode  # noqa: E402
import vstruct  # noqa: E402
import vstruct.primitives  # noqa: E402

from refinery.lib.frame import Chunk  # noqa: E402
from refinery.lib.loader import resolve  # noqa: E402
from refinery.units import LogLevel  # noqa: E402

ROOT = Path(__file__).parent.parent.parent

MODULUS = int(
    '93AF7A8E3A6EB93D1B4D1FB7EC29299D2BC8F3CE5F84BFE88E47DDBDD5550C3C'
    'E3D2B16A2E2FBD0FBD919E8038BB05752EC92DD1498CB283AA087A93184F1DD9'
    'DD5D5DF7857322DFCD70890F814B58448071BBABB0FC8A7868B62EB29CC2664C'
    '8FE61DFBC5DB0EE8BF6ECF0B65250514576C4384582211896E5478F95C42FDED', 16)


# --- guard ---------------------------------------------------------------------------------------

class Guarded(Exception):
    pass


class Hang(Guarded):
    pass


class Huge(Guarded):
    pass


_set_length = vstruct.primitives.v_bytes.vsSetLength
_add_elements = vstruct.VArray.vsAddElements
_guard_on = False


def _guarded_set_length(self, size):
    if _guard_on and 64 << 20 < int(size) < 1 << 40:
        raise Huge(size)
    return _set_length(self, size)


def _guarded_add_elements(self, count, eclass):
    if _guard_on and count > 100000:
        raise Huge(count)
    return _add_elements(self, count, eclass)


vstruct.primitives.v_bytes.vsSetLength = _guarded_set_length
vstruct.VArray.vsAddElements = _guarded_add_elements


def guarded(fn, *args, timeout=8.0):
    global _guard_on
    deadline = time.monotonic() + timeout

    def tracer(frame, event, arg):
        if time.monotonic() > deadline:
            raise Hang()
        return tracer
    _guard_on = True
    sys.settrace(tracer)
    try:
        return fn(*args)
    finally:
        sys.settrace(None)
        _guard_on = False


UNIT = resolve('idb')


def run_unit(data: bytes, argv=()):
    unit = UNIT.assemble(*argv)
    unit.log_level = LogLevel.DETACHED
    return [bytes(c) for c in unit.act(Chunk(data))]


def admissible(data: bytes) -> str | None:
    """
    Returns None if the candidate can be recorded, otherwise the reason why not.
    """
    try:
        guarded(run_unit, data)
    except Hang:
        return 'hang'
    except Huge as h:
        return F'huge allocation {h.args[0]}'
    except RecursionError:
        return None
    except BaseException as e:
        if isinstance(e.__context__, Guarded) or isinstance(e.__cause__, Guarded):
            return 'guard'
        return None
    return None


# --- library vectors -----------------------------------------------------------------------------

def name(e: BaseException) -> str:
    return type(e).__name__


def lib_record(data: bytes, keys: list[bytes], nodes: list[tuple[str, str]]) -> dict:
    rec = {'input': data.hex()}
    try:
        db = pyidb.from_buffer(data)
    except BaseException as e:
        rec['parse'] = name(e)
        return rec
    rec['parse'] = 'ok'
    rec['wordsize'] = db.wordsize
    ops = []
    for key in keys:
        try:
            c = db.id0.find(key)
            ops.append(['find', key.hex(), 'ok', bytes(c.value).hex()])
        except BaseException as e:
            ops.append(['find', key.hex(), name(e)])
    for node, tag in nodes:
        items = []
        try:
            nn = idb.netnode.Netnode(db, node)
            for entry in nn.get_tag_entries(tag):
                items.append([bytes(entry.key).hex(), bytes(entry.value).hex()])
            outcome = 'ok'
        except BaseException as e:
            outcome = name(e)
        ops.append(['entries', node, tag, outcome, items])
    rec['ops'] = ops
    return rec


# --- corpus --------------------------------------------------------------------------------------

def dt(n: int) -> bytes:
    lo = n + 1
    out = b''
    hi = lo
    if lo > 127:
        out += bytes([lo & 0x7F | 0x80])
        hi = (lo >> 7) & 0xFF
    return out + bytes([hi])


def pstr(b: bytes) -> bytes:
    return dt(len(b)) + b


def find_encrypted(rng: random.Random, want_ok: bool, tries: int = 200000) -> bytes | None:
    for _ in range(tries):
        blob = bytes(b or 1 for b in rng.randbytes(127)) + b'\0\0\0\0' + bytes(b or 1 for b in rng.randbytes(9))
        dec = pow(int.from_bytes(blob[:128], 'little'), 0x13, MODULUS).to_bytes(128, 'big')[1:]
        version = int.from_bytes(dec[2:4], 'little')
        ok = False
        if 0 < version <= 750:
            end = dec.find(b'\0', 0x22)
            if end >= 0:
                try:
                    dec[0x22:end].decode('utf8')
                    ok = True
                except UnicodeDecodeError:
                    pass
        if ok == want_ok:
            return blob
    return None


TYPES_OK = [
    b'\x07', b'\x01', b'\x0f', b'\x0a\x07', b'\x3a\xff\x07\x07', b'\x3a\x01\x04\x07', b'\x0a\xfe\x01\x07',
    b'\x0a\xfe\x10' + dt(1) + pstr(b'ab') + dt(0) + b'\x07', b'\x0a\xfe\x81\x01\x07', b'\x0a\xf1\x01\x07',
    b'\x1b' + dt(4) + b'\x07', b'\x0b\x85\x07', b'\x0b\x81\x82\x83\x84\x15\x07', b'\x0b\x81\x82\x83\x84\x95\x96\x97\x98\x07',
    b'\x0c\x30\x07\x03\x07\x07', b'\x0c\x20\x01', b'\x0c\xaf\x05\x30\x07\x01', b'\x0c\xa0\x30\x07\x01',
    b'\x0c\xf0\x01\x02\x07\x81\x02', b'\x0c\xf0\x07\x05\x01', b'\x0c\xf0\x07\xff\x02\x05\x01',
    b'\x0c\xf0\x07\xff\x23\x02\x02\x02\x01', b'\x0c\xf0\x07\xff\x06\x02\x05\x01', b'\x0c\xf0\x07\xff\x05\x02\x01',
    b'\x0c\xe0\x07\x7f\x01', b'\x0c\xd0\x07\x81\x01\x01', b'\x0c\x30\x07\x02\xff\x05\x07',
    b'\x0c\xf0\x3d' + pstr(b'missing') + b'\x05\x01',
    b'\x3d' + pstr(b'target'), b'\x3d' + pstr(b'#\x05'), b'\x3d' + pstr(b'#\x85\x05'),
    b'\x0d' + dt(0x11) + b'\x07\x07', b'\x0d' + dt(0x12) + b'\xc1\x07\x07', b'\x0d' + dt(0x11) + b'\x07\xd1\x20\x07',
    b'\x1d' + dt(0x11) + b'\x07\x07', b'\x0d\x01' + pstr(b'abc'), b'\x0d\x01' + pstr(b'#\x03'), b'\x0d\x01' + pstr(b'=\x04abc'),
    b'\x2d' + dt(2) + b'\x81\x01\x02', b'\x2d' + dt(2) + b'\xfe\x20\x81\x01\x01\x02\x02', b'\x2d' + dt(1) + b'\x91\x01\x02',
    b'\x2d\x01' + pstr(b'E'), b'\x0e\x05', b'\x0e\x05\xfe\x01', b'\x4a\x87', b'\x8d' + dt(0x09) + b'\x07',
    b'\x0d' + dt(0x7FFE) + b'\x0b\x07', b'\x0a' * 40 + b'\x07',
]

TYPES_OVERFLOW = [
    b'\x1b', b'\x0c\x30', b'\x0c', b'\x3d' + dt(10) + b'abc', b'\x0b\x81\x82\x83\x84', b'\x2d' + dt(3) + b'\x81\x01',
    b'\x0d' + dt(0x11) + b'\x07', b'\x0a\xfe', b'\x0a\xfe\x81', b'\x3d' + pstr(b'#'), b'\x0c\xf0\x07\xff',
]

TYPES_FATAL = [
    b'', b'\x0a', b'\x0c\xa1\x30\x07\x01', b'\x0c\xf0\x07\xff\x04\x02\x01', b'\x0c\xf0\x07\xff\x08\x01',
    b'\x2d' + dt(3) + b'\x81\x01\x02\x03', b'\x3d' + pstr(b'n\xe4me'), b'\x0a\xfe\x10' + dt(1) + pstr(b'\xe4') + dt(0) + b'\x07',
    b'\x3a\xff\x0d' + dt(0x09) + b'\x07\x07', b'\x0b\x81', b'\x0d\x01' + pstr(b'\xff\xfe'),
    b'\x0a' * 400 + b'\x07',
]


def til_one(type_info: bytes, fields: list[str] = ('A', 'B', 'C'), fieldcmts: bytes = b'xyzxyzxyzxyzxyzxyzxyzxyz',
            where: str = 'syms', **kw) -> bytes:
    d = W.til_def(b'thing', 1, type_info, fields=W.fields_buf(list(fields)), fieldcmts=fieldcmts)
    buckets = {'syms': [], 'types': [], 'macros': []}
    buckets[where].append(d)
    return W.til(W.til_bucket(buckets['syms']), W.til_bucket(buckets['types']), W.til_bucket(buckets['macros']), **kw)


def til_types(defs: list[bytes], syms: list[bytes] = (), **kw) -> bytes:
    return W.til(W.til_bucket(list(syms)), W.til_bucket(defs), W.til_bucket([]), **kw)


def corpus() -> list[tuple[str, bytes, bool]]:
    """
    Returns (name, data, full) triples; `full` candidates get all three command lines.
    """
    rng = random.Random(0x1DB)
    out: list[tuple[str, bytes, bool]] = []

    def add(name, data, full=False):
        out.append((name, data, full))

    # layouts: word size, header version, B-tree version, compression, fan-out
    for ws in (4, 8):
        for ver in (1, 4, 5, 6):
            for bt in ('1.5', '1.6', '2.0'):
                for comp in ((), ('id0',), ('id0', 'id1', 'nam', 'til')):
                    if ver in (1, 5) and comp:
                        continue
                    fanout = rng.choice((3, 4, 8, 20))
                    add(F'layout-{ws}-{ver}-{bt}-{"".join(comp)}-{fanout}',
                        W.database(ws=ws, version=ver, btree=bt, compress=comp, fanout=fanout), comp == ('id0',))

    def items(ws=4, root=None, users=None, structs=None, extra=None, **kw):
        if root is None:
            root = W.root_values(ws)
        if users is None:
            users = {'$ original user': W.user_blob()}
        if structs is None:
            structs = [W.uint(1, ws)]
        return W.netnodes(ws, root=root, users=users, structs=structs, extra=extra, **kw)

    def db(ws=4, version=6, btree='2.0', compress=('id0',), fanout=8, **kw):
        return W.database(ws=ws, version=version, btree=btree, compress=compress, fanout=fanout, **kw)

    # root values
    for ws in (4, 8):
        variants = {
            'plain': {},
            'no-imagebase': dict(imagebase=None),
            'zero-values': dict(imagebase=0, crc=0, open_count=0),
            'negative': dict(imagebase=-0x1000, crc=-5),
            'no-md5': dict(md5=None),
            'empty-md5': dict(md5=b''),
            'sha256': dict(sha256=bytes(range(32))),
            'no-version': dict(version_string=None),
            'empty-version': dict(version_string=b'\0\0'),
            'no-path': dict(path=None),
            'path-unicode': dict(path='C:\\\u00dcn\u00efcode\\\u0444\u0430\u0439\u043b.exe'.encode('utf8')),
            'path-control': dict(path=b'\x01\x02abc\x7f'),
            'path-long': dict(path=b'/very/long/path/' * 12 + b'name.bin'),
            'path-bad-utf8': dict(path=b'C:\\\xff\xfe.exe'),
            'version-bad-utf8': dict(version_string=b'7.\xc3'),
            'created-short': dict(created=None),
            'no-created': dict(created=None),
            'created-zero': dict(created=0),
            'created-max': dict(created=0xFFFFFFFF),
            'ida7': dict(version=700, version_string=b'7.0'),
            'ida75': dict(version=750, version_string=b'7.5'),
        }
        for vname, kw in variants.items():
            root = W.root_values(ws, **kw)
            if vname == 'created-short':
                root[('A', -2)] = b'\x01\x02'
            add(F'root-{ws}-{vname}', db(ws, items=items(ws, root=root)), True)
        for field, index, tag in (('imagebase', -6, 'A'), ('crc', -5, 'A'), ('open_count', -4, 'A')):
            for size in (0, 1, 2, 3, 5, 8):
                root = W.root_values(ws)
                root[(tag, index)] = bytes(range(1, size + 1))
                add(F'root-{ws}-{field}-size{size}', db(ws, items=items(ws, root=root)), True)
        root = W.root_values(ws)
        root[('A', -1)] = b'\x01\x02\x03'
        add(F'root-{ws}-odd-version', db(ws, items=items(ws, root=root)), True)
        for label, info in (
            ('ida7', W.idainfo_v7(ws)), ('ida7-packed', W.idainfo_v7_packed()), ('ida6-short', W.idainfo_v6(ws, length=0xC8)),
            ('ida6-193', W.idainfo_v6(ws, length=200)), ('ida6-tiny', b'IDA\xb7\x02metapc\0\0'), ('badtag', b'XYZ' + bytes(0x100)),
            ('badutf8', b'\xff\xfe\xfd' + bytes(0x100)), ('procname-utf8', W.idainfo_v6(ws, procname=b'\xc3(')),
            ('ida7-packed-ff', b'IDA\xbc\x02\x06metapc\xff\x01\x02' + b'\xc1\x01\x02\x03' * 60),
            ('ida7-short', W.idainfo_v7(ws, length=0x40)), ('empty', b''),
        ):
            add(F'idainfo-{ws}-{label}', db(ws, items=items(ws, root=W.root_values(ws, idainfo=info))))
        root = W.root_values(ws)
        del root[('S', 0x41B994)]
        add(F'idainfo-{ws}-missing', db(ws, items=items(ws, root=root)))

    # user data
    enc_ok = find_encrypted(rng, True)
    enc_bad = find_encrypted(rng, False)
    users = {
        'none': {},
        'v0': {'$ original user': W.user_blob(version=0, name=b'zero')},
        'v0-10000': {'$ original user': W.user_blob(version=0, ts0=0x10000)},
        'v750': {'$ original user': W.user_blob(version=750)},
        'v751': {'$ original user': W.user_blob(version=751)},
        'both': {'$ original user': W.user_blob(name=b'first'), '$ user1': W.user_blob(version=0, name=b'second')},
        'both-rev': {'$ original user': W.user_blob(version=0, name=b'first'), '$ user1': W.user_blob(name=b'second', ts1=7)},
        'user1': {'$ user1': W.user_blob(name='J\u00fcrgen'.encode('utf8'))},
        'badutf8': {'$ original user': W.user_blob(name=b'\xff\xfe')},
        'nonul': {'$ original user': W.user_blob(name=b'x' * 0x5D)},
        'short': {'$ original user': W.user_blob()[:0x7E]},
        'long': {'$ original user': W.user_blob(length=0x200)},
        'empty': {'$ original user': b''},
        'zeros-late': {'$ original user': b'\x01' * 200},
        'ts': {'$ original user': W.user_blob(ts1=0, ts2=0xFFFFFFFF)},
        'emptyname': {'$ original user': W.user_blob(name=b'')},
    }
    if enc_ok:
        users['enc-ok'] = {'$ original user': enc_ok}
        users['enc-ok-user1'] = {'$ original user': W.user_blob(), '$ user1': enc_ok}
    if enc_bad:
        users['enc-bad'] = {'$ original user': enc_bad}
    for ws in (4, 8):
        for uname, u in users.items():
            add(F'user-{ws}-{uname}', db(ws, items=items(ws, users=u)), True)
        # user node with a name value of odd length, or a node id beyond 32 bits
        extra = {W.name_key('$ original user'): b'\x01\x02\x03'}
        add(F'user-{ws}-badnode', db(ws, items=items(ws, users={}, extra=extra)))
        extra = {W.name_key('$ user1'): struct.pack('<Q', 0x1FF000020)}
        add(F'user-{ws}-widenode', db(ws, items=items(ws, users={}, extra=extra)))
    add('user-nothing', db(4, items=items(4, users={}, root=W.root_values(
        4, imagebase=0, crc=0, open_count=0, created=None, md5=None, version_string=None, path=None))), True)

    # structs
    for ws in (4, 8):
        for label, s in (('none', []), ('many', [W.uint(k, ws) for k in range(30)]), ('odd', [b'\x01\x02\x03']),
                         ('sizes', [b'\x01', b'\x01\x02', b'\x01\x02\x03\x04', bytes(8)])):
            add(F'structs-{ws}-{label}', db(ws, items=items(ws, structs=s), fanout=4))
        add(F'structs-{ws}-missing', db(ws, items=items(ws, structs_name=False)))
        add(F'root-{ws}-missing', db(ws, items=items(ws, root_name=False)))
        extra = {W.name_key('$ structs'): b'\x01\x02\x03'}
        add(F'structs-{ws}-badnode', db(ws, items=items(ws, structs_name=False, extra=extra)))
        extra = {W.name_key('Root Node'): b'\x01\x02\x03'}
        add(F'root-{ws}-badnode', db(ws, items=items(ws, root_name=False, extra=extra)))
    for fanout in (2, 3, 5):
        for bt in ('1.5', '1.6', '2.0'):
            many = items(4, structs=[W.uint(k, 4) for k in range(40)], extra={
                W.node_key(0xFF000010, 'B', k): b'\x01' for k in range(10)})
            add(F'structs-deep-{bt}-{fanout}', db(4, btree=bt, items=many, fanout=fanout))

    # sections
    for ws in (4, 8):
        add(F'sec-{ws}-no-id0', db(ws, drop=('id0',)))
        add(F'sec-{ws}-no-id1', db(ws, drop=('id1',)), True)
        add(F'sec-{ws}-no-nam', db(ws, drop=('nam',)))
        add(F'sec-{ws}-no-til', db(ws, drop=('til',)))
        add(F'sec-{ws}-seg-id2', db(ws, seg=b'segment data', id2=b'id2 data'))
        add(F'sec-{ws}-seg-id2-zlib', db(ws, seg=b'segment data', id2=b'id2 data', compress=('id0', 'seg', 'id2')))
        add(F'sec-{ws}-id1-v6', db(ws, id1_section=W.id1(ws, [(0x401000, 0x402000), (0x500000, 0x500010)], v6=True)))
        add(F'sec-{ws}-id1-segs', db(ws, id1_section=W.id1(ws, [(0x401000, 0x402000)] * 5, page_count=2)))
        add(F'sec-{ws}-id1-pad', db(ws, id1_section=W.id1(ws, [(1, 2)], pad=True), compress=('id0', 'id1')))
        add(F'sec-{ws}-id1-badsig', db(ws, id1_section=b'VB*\0' + bytes(16)))
        add(F'sec-{ws}-id1-short', db(ws, id1_section=W.id1(ws)[:12]))
        add(F'sec-{ws}-id1-segs-short', db(ws, id1_section=W.id1(ws, [(1, 2)] * 3)[:-1]))
        add(F'sec-{ws}-id1-v6-short', db(ws, id1_section=W.id1(ws, [(1, 2)], v6=True)[:-1]))
        add(F'sec-{ws}-id1-huge', db(ws, id1_section=b'VA*\0' + struct.pack('<IIII', 3, 0, 0x800, 0x7FFFFFFF)))
        add(F'sec-{ws}-id1-reversed', db(ws, id1_section=W.id1(ws, [(0x500000, 0x400000)])))
        add(F'sec-{ws}-nam', db(ws, nam_section=W.nam(ws, [1, 2, 3], page_count=1)))
        add(F'sec-{ws}-nam-short', db(ws, nam_section=W.nam(ws)[:-1]))
        add(F'sec-{ws}-nam-huge', db(ws, nam_section=b'VA*\0' + struct.pack('<IIII', 3, 1, 0x800, 0xFFFFFFFF) + bytes(12)))
        add(F'sec-{ws}-nam-badsig', db(ws, nam_section=b'XXXX' + W.nam(ws)[4:]))

    # the container
    base = db(4)
    add('hdr-empty', b'')
    add('hdr-short', base[:0x1F])
    add('hdr-version-only', base[:0x20])
    add('hdr-truncated', base[:60])
    add('hdr-ida0', b'IDA0' + base[4:])
    add('hdr-xxxx', b'XXXX' + base[4:])
    add('hdr-v6-truncated', W.database(version=6)[:80])
    add('hdr-v4-truncated', W.database(version=4)[:63])
    for k in range(6):
        add(F'hdr-offset{k}-beyond', W.container([W.section(b'x')] * 6, offsets=[0] * k + [10 ** 6] + [0] * (5 - k)))
    sec = [W.section(W.id0(items(4))), W.section(W.id1(4)), W.section(W.nam(4)), None, W.section(W.empty_til()), None]
    add('sec-method1', W.container([W.section(W.id0(items(4)), compress=True, method=1)] + sec[1:]))
    add('sec-method0-zlib', W.container([W.section(zlib.compress(W.id0(items(4))), method=0)] + sec[1:]))
    add('sec-zlib-bad', W.container([W.section(b'not zlib at all', method=2)] + sec[1:]))
    add('sec-zlib-truncated', W.container([W.section(zlib.compress(W.id0(items(4)))[:-5], method=2)] + sec[1:]))
    add('sec-zlib-trailing', W.container([W.section(zlib.compress(W.id0(items(4))) + b'garbage', method=2)] + sec[1:]))
    add('sec-length-long', W.container(sec[:4] + [W.section(W.empty_til(), length=10 ** 6)] + sec[5:]))
    add('sec-length-zero', W.container(sec[:1] + [W.section(b'', length=0)] + sec[2:]))
    add('sec-length-huge', W.container(sec[:4] + [W.section(W.empty_til(), length=1 << 62)] + sec[5:]))
    add('sec-id2-badzlib', W.container(sec[:5] + [W.section(b'garbage', method=2)]))
    add('sec-header-short', W.container(sec[:5] + [b'\x00\x01']))

    # B-tree
    tree_items = items(4)
    for bt in ('1.5', '1.6', '2.0'):
        for sig in (b'B-tree v2', b'B-tree v2.0', b'B-tree v 2', b'B-tree v1.60', b'B-tree v3', b'B-tree v1.7',
                    b'B-tree', b'b-tree v2', b'B-tree v_2', b'B-tree v.1.6', b'B-tree v1.', b'B-tree v01.5'):
            t = W.BTree(bt, 0x200, 6)
            r = t.build(list(tree_items.items()))
            id0 = t.emit(r, signature=sig.ljust(25, b'\0'))
            add(F'bt-{bt}-sig-{sig.decode()}', W.container([W.section(id0)] + sec[1:]))
    for bt in ('1.5', '1.6', '2.0'):
        t = W.BTree(bt, 0x200, 6)
        r = t.build(list(tree_items.items()))
        good = t.emit(r)
        add(F'bt-{bt}-root0', W.container([W.section(t.emit(0))] + sec[1:]))
        add(F'bt-{bt}-root-beyond', W.container([W.section(t.emit(999))] + sec[1:]))
        add(F'bt-{bt}-pagesize0', W.container([W.section(good[:4] + b'\0\0' + good[6:])] + sec[1:]))
        add(F'bt-{bt}-header-short', W.container([W.section(good[:30])] + sec[1:]))
        add(F'bt-{bt}-sig-short', W.container([W.section(good[:22])] + sec[1:]))
        # without prefix compression
        t2 = W.BTree(bt, 0x400, 100)
        r2 = t2.leaf(sorted(tree_items.items()), prefix=False)
        add(F'bt-{bt}-noprefix', W.container([W.section(t2.emit(r2))] + sec[1:]), True)
        # a branch child that is an empty leaf
        t3 = W.BTree(bt, 0x400, 100)
        pairs = sorted(tree_items.items())
        empty = t3.leaf([])
        left = t3.leaf(pairs[:3])
        right = t3.leaf(pairs[4:])
        r3 = t3.branch(left, [(pairs[3][0], pairs[3][1], right)])
        add(F'bt-{bt}-branch', W.container([W.section(t3.emit(r3))] + sec[1:]), True)
        r4 = t3.branch(empty, [(pairs[3][0], pairs[3][1], right)])
        add(F'bt-{bt}-empty-left', W.container([W.section(t3.emit(r4))] + sec[1:]))
        r5 = t3.branch(left, [(pairs[3][0], pairs[3][1], empty)])
        add(F'bt-{bt}-empty-right', W.container([W.section(t3.emit(r5))] + sec[1:]))
        # a cycle: the root is its own left child
        t4 = W.BTree(bt, 0x400, 100)
        own = len(t4.pages)
        r6 = t4.branch(own, [(pairs[-1][0], pairs[-1][1], t4.leaf(pairs[:-1]))])
        add(F'bt-{bt}-cycle', W.container([W.section(t4.emit(r6))] + sec[1:]))
        # entries whose offsets point before the page start or beyond its end
        bad = bytearray(good)
        ps = 0x200
        p = ps * r + (6 if bt == '1.5' else 10)
        bad[p:p + 2] = b'\0\0'
        add(F'bt-{bt}-offset0', W.container([W.section(bytes(bad))] + sec[1:]))
        bad = bytearray(good)
        struct.pack_into('<H', bad, ps * r + (4 if bt == '1.5' else 6) - 2, 200)
        add(F'bt-{bt}-count-large', W.container([W.section(bytes(bad))] + sec[1:]))
        add(F'bt-{bt}-truncated-pages', W.container([W.section(good[:ps + 40])] + sec[1:]))
        # unsorted keys in a leaf
        t5 = W.BTree(bt, 0x400, 100)
        rev = list(reversed(sorted(tree_items.items())))
        add(F'bt-{bt}-unsorted', W.container([W.section(t5.emit(t5.leaf(rev, prefix=False)))] + sec[1:]))
        # a layout written for another version
        other = {'1.5': '2.0', '1.6': '1.5', '2.0': '1.6'}[bt]
        t6 = W.BTree(other, 0x200, 6)
        r6 = t6.build(list(tree_items.items()))
        add(F'bt-{bt}-as-{other}', W.container([W.section(t6.emit(r6, signature={
            '1.5': W.SIG_V15, '1.6': W.SIG_V16, '2.0': W.SIG_V20}[bt]))] + sec[1:]))

    # TIL
    for k, ti in enumerate(TYPES_OK + TYPES_OVERFLOW + TYPES_FATAL):
        assert 0 not in ti, ti
        for where in ('syms', 'types'):
            add(F'til-{k}-{where}', db(til_section=til_one(ti, where=where)))
    add('til-fields-none', db(til_section=til_one(b'\x2d' + dt(2) + b'\x81\x01\x02', fields=())))
    add('til-fields-nonascii', db(til_section=W.til(W.til_bucket([W.til_def(b'n', 1, b'\x07', fields=b'\x03\xe4\xe4')]),
                                                    W.til_bucket([]), W.til_bucket([]))))
    add('til-fields-empty-entries', db(til_section=til_one(b'\x07', fields=('', 'a', ''))))
    add('til-cmts-short', db(til_section=til_one(b'\x0d' + dt(0x11) + b'\x07\x07', fieldcmts=b'x')))
    for fmt in (0x0B, 0x11, 0x12, 0x13):
        for flags in (0x7FFFFFFF, 0xFFFFFFFF, 0x12345678):
            d = W.til_def(b'x', 0x1234, b'\x07', flags=flags, ord64=(flags == 0xFFFFFFFF and fmt >= 0x12))
            add(F'til-fmt{fmt:x}-flags{flags:x}', db(til_section=W.til(W.til_bucket([d]), W.til_bucket([]), W.til_bucket([]), format=fmt)))
    for flags in (0x4, 0x10, 0x100, 0x114, 0x1, 0x5, 0x1FF):
        d = W.til_def(b'x', 1, b'\x0a\x07')
        zip = bool(flags & 1)
        add(F'til-flags{flags:x}', db(til_section=W.til(W.til_bucket([d], zip=zip), W.til_bucket([d, d], zip=zip),
                                                         W.til_bucket([], zip=zip), flags=flags, ordinals=3)))
    d = W.til_def(b'x', 1, b'\x0a\x07')
    add('til-zip-mismatch', db(til_section=W.til(W.til_bucket([d], zip=True, pad_to_csize=False), W.til_bucket([], zip=True),
                                                 W.til_bucket([], zip=True), flags=1)))
    add('til-zip-bad', db(til_section=W.til(struct.pack('<III', 1, 5, 5) + b'abcde', W.til_bucket([], zip=True),
                                            W.til_bucket([], zip=True), flags=1)))
    add('til-zip-empty', db(til_section=W.til(W.til_bucket([], zip=True), W.til_bucket([], zip=True), W.til_bucket([], zip=True), flags=1)))
    many = [W.til_def(b'x', 1, b'\x0a\x07')] * 20
    for flags in (0x1, 0x15, 0x105):
        add(F'til-zip-ok-{flags:x}', db(til_section=W.til(W.til_bucket(many, zip=True), W.til_bucket(many, zip=True),
                                                          W.til_bucket(many, zip=True), flags=flags)), True)
    add('til-zip-ok-mac-bad', db(til_section=W.til(W.til_bucket(many, zip=True), W.til_bucket(many, zip=True),
                                                   W.til_bucket([b'\x01' * 300], zip=True), flags=1)))
    add('til-ndefs-large', db(til_section=W.til(W.til_bucket([d], ndefs=5), W.til_bucket([]), W.til_bucket([]))))
    add('til-size-short', db(til_section=W.til(W.til_bucket([d], size=4), W.til_bucket([]), W.til_bucket([]))))
    add('til-size-long', db(til_section=W.til(W.til_bucket([d], size=1000), W.til_bucket([]), W.til_bucket([]))))
    add('til-nonul', db(til_section=W.til(W.til_bucket([b'\xff\xff\xff\x7fname-without-nul'], size=None), W.til_bucket([]), W.til_bucket([]))))
    add('til-macros', db(til_section=W.til(W.til_bucket([]), W.til_bucket([]), W.til_bucket([W.til_def(b'M', 1, b'macro')]))))
    add('til-macros-bad', db(til_section=W.til(W.til_bucket([]), W.til_bucket([]), W.til_bucket([b'\x01\x02\x03\x04'], size=4))))
    til_full = W.empty_til()
    for cut in (0, 5, 6, 10, 14, 15, 20, 22, 26, 30, len(til_full) - 4, len(til_full) - 1):
        add(F'til-cut{cut}', db(til_section=til_full[:cut]))
    # typedef resolution through the return type of a function with a special calling convention
    func = lambda target: b'\x0c\xf0\x3d' + pstr(target) + b'\x05\x01'  # noqa: E731
    void = W.til_def(b'V', 1, b'\x01')
    intd = W.til_def(b'I', 2, b'\x07')
    tdv = W.til_def(b'TV', 3, b'\x3d' + pstr(b'V'))
    tdi = W.til_def(b'TI', 4, b'\x3d' + pstr(b'#\x02'))
    err = W.til_def(b'E', 5, b'\x1b')
    f_void = W.til_def(b'F', 9, func(b'V'))
    f_tdv = W.til_def(b'F', 9, func(b'TV'))
    f_tdi = W.til_def(b'F', 9, func(b'TI'))
    f_err = W.til_def(b'F', 9, func(b'E'))
    f_late = W.til_def(b'F', 0, func(b'V'))
    f_ord = W.til_def(b'F', 9, b'\x0c\xf0\x3d' + pstr(b'#\x01') + b'\x05\x01')
    f_ord_missing = W.til_def(b'F', 9, b'\x0c\xf0\x3d' + pstr(b'#\x30') + b'\x05\x01')
    for label, defs, syms in (
        ('void', [void, f_void], []), ('typedef-void', [void, tdv, f_tdv], []), ('typedef-int', [intd, tdi, f_tdi], []),
        ('error', [err, f_err], []), ('late', [void, f_late], []), ('sym', [void], [f_void]), ('ordinal', [void, f_ord], []),
        ('ordinal-missing', [void, f_ord_missing], []), ('dup-ordinal', [void, W.til_def(b'V2', 1, b'\x07'), f_ord], []),
        ('dup-name', [void, W.til_def(b'V', 7, b'\x07'), f_void], []), ('empty-types', [], [f_void]),
    ):
        add(F'til-resolve-{label}', db(til_section=til_types(defs, syms)))
    for n in (100, 300, 327, 328, 329, 330, 331, 500):
        add(F'til-chain-{n}', db(til_section=til_one(b'\x0a' * n + b'\x07')))

    # mutations of a few small databases
    bases = [
        ('m-a', db(4, compress=(), fanout=4)),
        ('m-b', db(8, version=4, btree='1.6', compress=(), fanout=3)),
        ('m-c', db(4, btree='1.5', compress=('id0', 'til'))),
        ('m-d', db(8, til_section=til_types([void, intd, tdv, f_tdv], [W.til_def(b's', 1, b'\x0c\x30\x07\x03\x07\x07')]),
                   compress=())),
    ]
    for bname, data in bases:
        n = len(data)
        cuts = sorted(set(list(range(0, min(n, 120), 3)) + [rng.randrange(n) for _ in range(40)]))
        for cut in cuts:
            add(F'{bname}-cut{cut}', data[:cut])
        for k in range(120):
            b = bytearray(data)
            for _ in range(rng.choice((1, 1, 2, 4))):
                p = rng.randrange(n)
                b[p] = rng.choice((0, 0xFF, b[p] ^ (1 << rng.randrange(8)), rng.randrange(256)))
            add(F'{bname}-flip{k}', bytes(b))

    # flips inside one section of uncompressed databases (header version 6)
    def region(data: bytes, index: int) -> tuple[int, int]:
        offset = struct.unpack_from('<Q', data, (6, 14, 32, 40, 48, 76)[index])[0]
        length = struct.unpack_from('<Q', data, offset + 1)[0]
        return offset + 9, offset + 9 + length

    small_root = W.root_values(4, idainfo=W.idainfo_v6(4, length=0xC0))
    deep = items(4, root=small_root, structs=[W.uint(k, 4) for k in range(24)], users={})
    rich = til_types([W.til_def(b'T%d' % k, k + 1, ti, fields=W.fields_buf(['a', 'b', 'c']), fieldcmts=b'x' * 30)
                      for k, ti in enumerate(TYPES_OK[:30])])
    targets = [
        ('r-id0-15', W.database(4, 6, '1.5', (), deep, page_size=0x100, fanout=3), 0),
        ('r-id0-20', W.database(8, 6, '2.0', (), items(8, structs=[W.uint(k, 8) for k in range(12)], users={},
                                root=W.root_values(8, idainfo=W.idainfo_v6(8, length=0x150))), fanout=3), 0),
        ('r-til', W.database(4, 6, '2.0', ('id0',), items(4, root=small_root), til_section=rich), 4),
    ]
    for bname, data, index in targets:
        start, end = region(data, index)
        for k in range(110):
            b = bytearray(data)
            for _ in range(rng.choice((1, 1, 2, 3))):
                p = rng.randrange(start, end)
                b[p] = rng.choice((0, 0xFF, b[p] ^ (1 << rng.randrange(8)), rng.randrange(256), b[p] + 1 & 0xFF))
            add(F'{bname}-flip{k}', bytes(b))
    return out


def main():
    qpath = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'temp' / 'idb' / 'questions.jsonl'
    cpath = Path(sys.argv[2]) if len(sys.argv) > 2 else ROOT / 'conformance' / 'core' / 'idb.jsonl'
    qpath.parent.mkdir(parents=True, exist_ok=True)
    items = corpus()
    skipped = []
    keys = [W.name_key('Root Node'), W.name_key('$ structs'), W.name_key('$ original user'), W.name_key('nothing'),
            W.node_key(0xFF000002, 'A', -1, 4), W.node_key(0xFF000002, 'S', 0x41B994, 4),
            W.node_key(0xFF00000000000002, 'A', -1, 8), W.node_key(0xFF000002, 'V', None, 4), b'', b'.', b'\xff']
    nodes = [('Root Node', 'A'), ('Root Node', 'S'), ('$ structs', 'A'), ('$ original user', 'S'), ('Root Node', 'Z')]
    seen = set()
    with open(qpath, 'w', encoding='utf8', newline='\n') as q, open(cpath, 'w', encoding='utf8', newline='\n') as c:
        for name, data, full in items:
            if data in seen:
                continue
            seen.add(data)
            why = admissible(data)
            if why is not None:
                skipped.append((name, why))
                continue
            for argv in ([], ['-m'], ['-t']) if full else ([],):
                q.write(json.dumps({'unit': 'idb', 'argv': argv, 'input': 'h:' + data.hex()}) + '\n')
            try:
                rec = guarded(lib_record, data, keys, nodes)
            except Guarded:
                continue
            if 'Hang' in json.dumps(rec) or 'Huge' in json.dumps(rec):
                continue
            rec['name'] = name
            c.write(json.dumps(rec, sort_keys=True) + '\n')
    for name, why in skipped:
        print(F'skipped {name}: {why}', file=sys.stderr)
    print(F'{len(seen) - len(skipped)} candidates, {len(skipped)} skipped', file=sys.stderr)


if __name__ == '__main__':
    main()
