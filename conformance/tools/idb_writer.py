"""
A writer for IDA database files (IDB, I64) that follows the reader of python-idb 0.8.0
(`idb.fileformat`, `idb.netnode`, `idb.analysis`, `idb.typeinf`). It exists to build a benign
corpus for the `idb` unit: there is no IDA on this machine. Every layout that the reader knows is
supported: file header versions <= 4 (32-bit offsets) and > 4 (64-bit offsets), compressed and
uncompressed sections, B-tree versions 1.5, 1.6 and 2.0, 32 and 64 bit databases.
"""
from __future__ import annotations

import struct
import zlib

SIG_V15 = b'B-tree v 1.5 (C) Pol 1990'
SIG_V16 = b'B-tree v 1.6 (C) Pol 1990'
SIG_V20 = b'B-tree v2'.ljust(25, b'\0')

NODEBASE = {4: 0xFF000000, 8: 0xFF00000000000000}


def word(ws: int) -> str:
    return 'I' if ws == 4 else 'Q'


# --- netnode keys --------------------------------------------------------------------------------

def name_key(name: str) -> bytes:
    return b'N' + name.encode('utf8')


def node_key(nodeid: int, tag: str, index: int | None = None, ws: int = 4) -> bytes:
    w = word(ws)
    t = tag.encode('ascii')
    if index is None:
        return b'.' + struct.pack('>' + w + 'c', nodeid, t)
    if index < 0:
        return b'.' + struct.pack('>' + w + 'c' + w.lower(), nodeid, t, index)
    return b'.' + struct.pack('>' + w + 'c' + w, nodeid, t, index)


def uint(value: int, ws: int) -> bytes:
    return struct.pack('<' + word(ws), value)


# --- B-tree (ID0) --------------------------------------------------------------------------------

def _common(a: bytes, b: bytes, cap: int) -> int:
    n = 0
    while n < min(len(a), len(b), cap) and a[n] == b[n]:
        n += 1
    return n


class BTree:
    """
    Builds the pages of an ID0 B-tree. Records live in leaf and branch pages: a branch page has
    a left-most child pointer (`ppointer`) and one child pointer per entry for the keys between
    that entry and the next one.
    """
    def __init__(self, version: str = '2.0', page_size: int = 0x200, fanout: int = 6):
        self.version = version
        self.page_size = page_size
        self.fanout = fanout
        self.pages: list[bytes] = [b'']  # page 0 is the header

    @property
    def sizeof_entry(self):
        return 4 if self.version == '1.5' else 6

    @property
    def header_size(self):
        return 4 if self.version == '1.5' else 6

    def _offset_field(self, page_offset: int) -> int:
        return page_offset if self.version == '2.0' else page_offset - 1

    def _page(self, ppointer: int, pointers: list[bytes], blobs: list[bytes]) -> bytes:
        head = struct.pack('<HH' if self.version == '1.5' else '<IH', ppointer, len(pointers))
        return head + b''.join(pointers) + b''.join(blobs)

    def leaf(self, items: list[tuple[bytes, bytes]], prefix: bool = True) -> int:
        n = len(items)
        se = self.sizeof_entry
        cursor = self.header_size + n * se
        pointers, blobs = [], []
        prev = b''
        cap = 0xFFFF if self.version == '2.0' else 0xFF
        for key, value in items:
            cp = _common(prev, key, cap) if prefix else 0
            blob = struct.pack('<H', len(key) - cp) + key[cp:] + struct.pack('<H', len(value)) + value
            off = self._offset_field(cursor)
            if self.version == '2.0':
                pointers.append(struct.pack('<HHH', cp, 0, off))
            elif self.version == '1.6':
                pointers.append(struct.pack('<BBHH', cp, 0, 0, off))
            else:
                pointers.append(struct.pack('<BBH', cp, 0, off))
            blobs.append(blob)
            cursor += len(blob)
            prev = key
        return self._add(self._page(0, pointers, blobs))

    def branch(self, ppointer: int, items: list[tuple[bytes, bytes, int]]) -> int:
        n = len(items)
        se = self.sizeof_entry
        cursor = self.header_size + n * se
        pointers, blobs = [], []
        for key, value, page in items:
            blob = struct.pack('<H', len(key)) + key + struct.pack('<H', len(value)) + value
            off = self._offset_field(cursor)
            if self.version == '1.5':
                pointers.append(struct.pack('<HH', page, off))
            else:
                pointers.append(struct.pack('<IH', page, off))
            blobs.append(blob)
            cursor += len(blob)
        return self._add(self._page(ppointer, pointers, blobs))

    def _add(self, page: bytes) -> int:
        self.pages.append(page)
        return len(self.pages) - 1

    def build(self, items: list[tuple[bytes, bytes]]) -> int:
        items = sorted(items)
        if len(items) <= self.fanout:
            return self.leaf(items)
        k = self.fanout
        n = len(items)
        # pick k separators, evenly spaced, so that every child gets at least one record
        step = (n + 1) / (k + 1)
        seps = sorted({min(n - 1, max(0, int(step * (j + 1)) - 1)) for j in range(k)})
        groups = []
        last = 0
        for s in seps:
            groups.append(items[last:s])
            last = s + 1
        groups.append(items[last:])
        if any(not g for g in groups):
            # fall back to a simple split with one separator
            mid = n // 2
            seps = [mid]
            groups = [items[:mid], items[mid + 1:]]
        children = [self.build(g) if g else self.leaf([]) for g in groups]
        entries = [(items[s][0], items[s][1], children[j + 1]) for j, s in enumerate(seps)]
        return self.branch(children[0], entries)

    def emit(self, root: int, record_count: int = 0, signature: bytes | None = None,
             page_size: int | None = None) -> bytes:
        ps = self.page_size if page_size is None else page_size
        if signature is None:
            signature = {'1.5': SIG_V15, '1.6': SIG_V16, '2.0': SIG_V20}[self.version]
        head = struct.pack('<IHIIIB', 0, ps & 0xFFFF, root, record_count, len(self.pages), 0) + signature
        out = bytearray(head.ljust(ps, b'\0')[:max(ps, len(head))])
        for page in self.pages[1:]:
            if len(page) > ps:
                raise ValueError(F'page too large: {len(page)} > {ps}')
            out += page.ljust(ps, b'\0')
        return bytes(out)


def id0(items: dict[bytes, bytes] | list[tuple[bytes, bytes]], version: str = '2.0', page_size: int = 0x200,
        fanout: int = 6) -> bytes:
    pairs = list(items.items()) if isinstance(items, dict) else list(items)
    while True:
        tree = BTree(version, page_size, fanout)
        try:
            root = tree.build(pairs)
            return tree.emit(root, len(pairs))
        except ValueError:
            page_size *= 2
            if page_size > 0xFFFF:
                raise


# --- other sections ------------------------------------------------------------------------------

def id1(ws: int, segments: list[tuple[int, int]] = (), v6: bool = False, page_count: int = 0,
        pad: bool = False) -> bytes:
    w = '<' + word(ws)
    if v6:
        out = b'Va4\0' + struct.pack('<HH', len(segments), page_count)
        for start, end in segments:
            out += struct.pack(w, start) + struct.pack(w, end) + struct.pack(w, 0)
    else:
        out = b'VA*\0' + struct.pack('<IIII', 3, len(segments), 0x800, page_count)
        for start, end in segments:
            out += struct.pack(w, start) + struct.pack(w, end)
    if pad:
        out = out.ljust(0x2000, b'\0')
    return out


def nam(ws: int, names: list[int] = (), page_count: int = 0) -> bytes:
    count = len(names) * (2 if ws == 8 else 1)
    out = b'VA*\0' + struct.pack('<IIII', 3, 1 if names else 0, 0x800, page_count)
    out += struct.pack('<' + word(ws), 0) + struct.pack('<I', count)
    return out


def fields_buf(names: list[str]) -> bytes:
    out = b''
    for n in names:
        b = n.encode('ascii')
        out += bytes([len(b) + 1]) + b
    return out


def til_def(name: bytes, ordinal: int, type_info: bytes, cmt: bytes = b'', fields: bytes = b'',
            fieldcmts: bytes = b'', sclass: int = 0, flags: int = 0x7FFFFFFF, ord64: bool = False) -> bytes:
    out = struct.pack('<I', flags) + name + b'\0'
    out += struct.pack('<Q' if ord64 else '<I', ordinal)
    out += type_info + b'\0' + cmt + b'\0' + fields + b'\0' + fieldcmts + b'\0' + bytes([sclass])
    return out


def til_bucket(defs: list[bytes], zip: bool = False, csize: int | None = None, pad_to_csize: bool = True,
               size: int | None = None, ndefs: int | None = None) -> bytes:
    raw = b''.join(defs)
    n = len(defs) if ndefs is None else ndefs
    if not zip:
        s = len(raw) if size is None else size
        return struct.pack('<II', n, s) + raw
    comp = zlib.compress(raw)
    if pad_to_csize:
        # python-idb insists that the decompressed size equals csize; trailing data after the
        # zlib stream is ignored by zlib.decompress, so pad the stream up to the raw size.
        if len(comp) <= len(raw):
            comp = comp + b'\xAA' * (len(raw) - len(comp))
    c = len(comp) if csize is None else csize
    s = len(raw) if size is None else size
    return struct.pack('<III', n, s, c) + comp


def til(syms: bytes, types: bytes, macros: bytes, format: int = 0x12, flags: int = 0, title: bytes = b'title',
        base: bytes = b'', size_e: int = 4, ordinals: int | None = None) -> bytes:
    out = b'IDATIL' + struct.pack('<II', format, flags)
    out += bytes([len(title)]) + title + bytes([len(base)]) + base
    out += bytes([0, 0, 4, 1, size_e, 0])
    if flags & 0x4:
        out += bytes([2, 4, 8])
    if flags & 0x100:
        out += bytes([8])
    out += syms
    if flags & 0x10:
        out += struct.pack('<I', ordinals or 0)
    out += types + macros
    return out


def empty_til(**kw) -> bytes:
    return til(til_bucket([]), til_bucket([]), til_bucket([]), **kw)


def idainfo_v6(ws: int = 4, version: int = 695, procname: bytes = b'metapc', length: int | None = None) -> bytes:
    length = length or (0x100 if ws == 4 else 0x180)
    out = b'IDA' + struct.pack('<H', version) + procname.ljust(8, b'\0')[:8]
    return out.ljust(length, b'\0')


def idainfo_v7(ws: int = 4, version: int = 700, procname: bytes = b'metapc', length: int | None = None) -> bytes:
    length = length or (0x100 if ws == 4 else 0x180)
    out = b'ida\0' + struct.pack('<H', version) + procname.ljust(16, b'\0')[:16]
    return out.ljust(length, b'\0')


def idainfo_v7_packed(version: int = 700, procname: bytes = b'metapc', length: int = 0x80) -> bytes:
    out = b'IDA' + struct.pack('<H', version) + bytes([len(procname)]) + procname
    return out.ljust(length, b'\0')


# --- container -----------------------------------------------------------------------------------

def section(contents: bytes, compress: bool = False, version: int = 6, method: int | None = None,
            length: int | None = None) -> bytes:
    body = zlib.compress(contents) if compress else contents
    m = (2 if compress else 0) if method is None else method
    n = len(body) if length is None else length
    return bytes([m]) + struct.pack('<I' if version <= 4 else '<Q', n) + body


def container(sections: list[bytes | None], ws: int = 4, version: int = 6, signature: bytes | None = None,
              sig2: int = 0xAABBCCDD, offsets: list[int] | None = None) -> bytes:
    """
    `sections` are encoded sections (see `section`) in the order id0, id1, nam, seg, til, id2;
    `None` leaves the offset at zero.
    """
    sig = signature or (b'IDA1' if ws == 4 else b'IDA2')
    hsize = 64 if version <= 4 else 88
    body = b''
    offs = []
    for s in sections:
        if s is None:
            offs.append(0)
            continue
        offs.append(hsize + len(body))
        body += s
    offs += [0] * (6 - len(offs))
    if offsets is not None:
        offs = offsets
    if version <= 4:
        head = sig + struct.pack('<H', 0)
        head += struct.pack('<IIIII', *offs[:5]) + struct.pack('<I', sig2) + struct.pack('<H', version)
        head += struct.pack('<I', 0) + struct.pack('<IIIII', 0, 0, 0, 0, 0)
        head += struct.pack('<II', offs[5], 0)
    else:
        head = sig + struct.pack('<H', 0)
        head += struct.pack('<QQ', offs[0], offs[1]) + struct.pack('<II', 0, sig2) + struct.pack('<H', version)
        head += struct.pack('<QQQ', offs[2], offs[3], offs[4]) + struct.pack('<IIIII', 0, 0, 0, 0, 0)
        head += struct.pack('<QI', offs[5], 0)
    assert len(head) == hsize, (len(head), hsize)
    return head + body


# --- a typical database --------------------------------------------------------------------------

def user_blob(version: int = 0x2BC, ts1: int = 1500000000, ts2: int = 1600000000, name: bytes = b'analyst',
              uid: bytes = b'\x12\x34\x56\x78\x9a\xbc', ts0: int = 0, length: int = 0x7F) -> bytes:
    b = bytearray(length)
    struct.pack_into('<HI', b, 2, version, ts0)
    if version == 0:
        b[0x27:0x27 + len(name)] = name
    else:
        struct.pack_into('<I', b, 0x10, ts1)
        struct.pack_into('<I', b, 0x18, ts2)
        b[0x1C:0x22] = uid
        b[0x22:0x22 + len(name)] = name
    return bytes(b)


def netnodes(ws: int = 4, root: dict | None = None, users: dict[str, bytes] | None = None,
             structs: list[bytes] | None = None, extra: dict[bytes, bytes] | None = None,
             root_name: bool = True, structs_name: bool = True) -> dict[bytes, bytes]:
    base = NODEBASE[ws]
    items: dict[bytes, bytes] = {}
    rid = base + 2
    if root_name:
        items[name_key('Root Node')] = uint(rid, ws)
    for (tag, index), value in (root or {}).items():
        items[node_key(rid, tag, index, ws)] = value
    sid = base + 0x10
    if structs_name:
        items[name_key('$ structs')] = uint(sid, ws)
        for k, v in enumerate(structs or []):
            items[node_key(sid, 'A', k, ws)] = v
    nid = base + 0x20
    for name, blob in (users or {}).items():
        items[name_key(name)] = uint(nid, ws)
        items[node_key(nid, 'S', 0, ws)] = blob
        nid += 1
    items.update(extra or {})
    return items


def root_values(ws: int = 4, idainfo: bytes | None = None, version: int = 695, imagebase: int = 0x400000,
                crc: int = 0x1234ABCD, open_count: int = 3, created: int = 1500000000,
                md5: bytes | None = bytes(range(16)), sha256: bytes | None = None,
                version_string: bytes | None = b'6.95', path: bytes | None = b'C:\\samples\\test.exe\0'):
    s = '<i' if ws == 4 else '<q'
    v = {}
    v[('A', -1)] = struct.pack(s, version)
    if imagebase is not None:
        v[('A', -6)] = struct.pack(s, imagebase)
    if crc is not None:
        v[('A', -5)] = struct.pack(s, crc)
    if open_count is not None:
        v[('A', -4)] = struct.pack(s, open_count)
    if created is not None:
        v[('A', -2)] = struct.pack('<I', created) + (b'' if ws == 4 else b'\0\0\0\0')
    if md5 is not None:
        v[('S', 1302)] = md5
    if version_string is not None:
        v[('S', 1303)] = version_string
    if sha256 is not None:
        v[('S', 1349)] = sha256
    v[('S', 0x41B994)] = idainfo if idainfo is not None else (idainfo_v6(ws) if version < 700 else idainfo_v7(ws))
    if path is not None:
        v[('V', None)] = path
    return v


def database(ws: int = 4, version: int = 6, btree: str = '2.0', compress: tuple = (), items=None,
             til_section: bytes | None = None, id1_section: bytes | None = None,
             nam_section: bytes | None = None, page_size: int = 0x200, fanout: int = 6,
             seg: bytes | None = None, id2: bytes | None = None, drop: tuple = ()) -> bytes:
    if items is None:
        items = netnodes(ws, root=root_values(ws), users={'$ original user': user_blob()}, structs=[uint(1, ws)])
    parts = {
        'id0': id0(items, btree, page_size, fanout),
        'id1': id1(ws) if id1_section is None else id1_section,
        'nam': nam(ws) if nam_section is None else nam_section,
        'seg': seg,
        'til': empty_til() if til_section is None else til_section,
        'id2': id2,
    }
    out = []
    for name in ('id0', 'id1', 'nam', 'seg', 'til', 'id2'):
        data = parts[name]
        if data is None or name in drop:
            out.append(None)
        else:
            out.append(section(data, name in compress, version))
    return container(out, ws, version)
