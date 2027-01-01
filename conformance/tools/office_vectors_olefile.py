"""
Generates differential test vectors for `refinery.lib.ole.file` (the OLE2 compound file reader and
the property set parser), compared by `tests/office/olefile.rs`.

Corpus (only buffers are chosen here; every expected value is computed by the reference):
- the authentic samples embedded in the reference's own tests (`test/lib/ole/test_file.py`,
  created with the Windows structured storage API);
- compound files written by `temp/office/tools/cfb.py`: versions 3 and 4, mini stream boundaries,
  nested storages, odd names, same-name siblings, entry types, CLSIDs, timestamps, property sets
  with every value type and code page, forced DIFAT chains;
- benign compound files that exist on this machine (small, passing the privacy check: no user or
  machine name as bytes, case-insensitive, also UTF-16);
- broken variants: header field knobs, FAT/mini FAT cycles and bad references, directory cycles,
  truncations, seeded random byte mutations.

Output (JSON lines, `conformance/core/office_olefile.jsonl`):
- `{"kind": "file", "src": label, "data": hex, "r": result}` where result is
  `{"error": [class, message]}` if the constructor raises, otherwise a dict with the parsed header,
  FAT digest, directory entries, walks, per-path queries, stream contents, property sets,
  metadata and write_stream results; see `analyze`.
- `{"kind": "props", "src": label, "data": hex, "r": [...]}`: `_parse_property_set` on raw
  property set bytes for (convert_time, no_conversion) in CONVERSIONS.
- `{"kind": "virtual", "entries": [...], "r": {...}}`: VirtualOleFile.

Values: `["int", n]`, `["float", hex of the IEEE double]`, `["bool", b]`, `["str", s]`,
`["time", isoformat]`, `["blob", hex]`, `["list", [value or null, ...]]`.
Stream data: hex if at most 512 bytes, else `["sha256", digest, length]`.

usage: office_vectors_olefile.py [output.jsonl]
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import random
import struct
import sys
import uuid
import datetime as dt

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'temp' / 'office' / 'tools'))

import cfb  # noqa: E402
from cfb import CompoundFile, property_set, summary_information, document_summary_information  # noqa: E402

from refinery.lib.ole import file as olefile  # noqa: E402
from refinery.lib.ole.file import OleFile, VirtualOleFile  # noqa: E402

RNG = random.Random(0x01E)
CONVERSIONS = [(False, []), (True, []), (True, [10])]
MAX_HEX = 512

USER = os.environ.get('USERNAME', '') or os.environ.get('USER', '')
HOST = os.environ.get('COMPUTERNAME', '')


def private(data: bytes) -> bool:
    low = data.lower()
    for word in (USER, HOST):
        if not word or len(word) < 3:
            continue
        w = word.lower()
        if w.encode('latin1', 'ignore') in low or w.encode('utf-16le') in low:
            return True
        if word.encode('utf-16le') in data or word.upper().encode('utf-16le') in data:
            return True
    return False


def blob(data) -> object:
    data = bytes(data)
    if len(data) <= MAX_HEX:
        return data.hex()
    return ['sha256', hashlib.sha256(data).hexdigest(), len(data)]


def err(e: BaseException):
    return [type(e).__name__, str(e)]


def value(v):
    if v is None:
        return None
    if isinstance(v, bool):
        return ['bool', v]
    if isinstance(v, int):
        return ['int', v]
    if isinstance(v, float):
        return ['float', struct.pack('<d', v).hex()]
    if isinstance(v, str):
        return ['str', v]
    if isinstance(v, dt.datetime):
        return ['time', v.isoformat(' ')]
    if isinstance(v, (bytes, bytearray, memoryview)):
        return ['blob', bytes(v).hex()]
    if isinstance(v, list):
        return ['list', [value(x) for x in v]]
    raise TypeError(type(v))


def props(d: dict):
    return [[k, value(v)] for k, v in d.items()]


def call(fn, *a, **k):
    try:
        return {'ok': fn(*a, **k)}
    except Exception as e:
        return {'error': err(e)}


def iso(t):
    return None if t is None else t.isoformat(' ')


def size_repr(n: int):
    return n if n < (1 << 62) else 'huge'


def queries_for(paths: list[list[str]]) -> list[str]:
    qs = []
    for p in paths:
        j = '/'.join(p)
        qs.append(j)
        qs.append('\\'.join(p))
        qs.append(j.upper())
        qs.append(j.lower())
    if paths:
        p = paths[0]
        qs.append('//'.join(p))
        qs.append('/' + '/'.join(p))
        qs.append('/'.join(p) + '/')
        qs.append('/'.join(p) + '/x')
    qs += ['', '/', 'nonexistent', 'Root Entry', '\x05SummaryInformation', 'a/b/c', '\\\\']
    seen = set()
    out = []
    for q in qs:
        if q not in seen:
            seen.add(q)
            out.append(q)
    return out[:60]


def analyze(data: bytes) -> dict:
    try:
        ole = OleFile(bytearray(data))
    except Exception as e:
        return {'error': err(e)}
    r = {}
    r['header'] = {
        'minor_version': ole._minor_version,
        'dll_version': ole._dll_version,
        'sector_size': size_repr(ole._sector_size),
        'mini_sector_size': size_repr(ole._mini_sector_size),
        'num_dir_sectors': ole._num_dir_sectors,
        'num_fat_sectors': ole._num_fat_sectors,
        'first_dir_sector': ole._first_dir_sector,
        'mini_stream_cutoff': ole._mini_stream_cutoff,
        'first_mini_fat_sector': ole._first_mini_fat_sector,
        'num_mini_fat_sectors': ole._num_mini_fat_sectors,
        'first_difat_sector': ole._first_difat_sector,
        'num_difat_sectors': ole._num_difat_sectors,
        'header_clsid': olefile._clsid(ole._header_clsid),
    }
    fat = ole._fat
    r['fat'] = [len(fat), hashlib.sha256(struct.pack(F'<{len(fat)}I', *fat)).hexdigest()]
    entries = []
    for e in ole._entries:
        if e is None:
            entries.append(None)
            continue
        entries.append([
            e.sid, e.name, e.entry_type, e.color, e.sid_left, e.sid_right, e.sid_child,
            e.clsid_str, e.user_flags, e.create_time, e.modify_time, e.start, e.size,
            e.is_minifat, [k.sid for k in e.kids], e.used, None if e.parent is None else e.parent.sid,
        ])
    r['entries'] = entries
    r['root_name'] = ole.get_rootentry_name()
    walks = {}
    for streams, storages in ((True, False), (True, True), (False, True), (False, False)):
        walks[F'{int(streams)}{int(storages)}'] = [[p, e.sid] for p, e in ole.walk(streams, storages)]
    r['walk'] = walks
    stream_list = ole.walk(True, False)
    opened = []
    for path, e in stream_list[:80]:
        try:
            opened.append(blob(ole.openentry(e).read()))
        except Exception as x:
            opened.append({'error': err(x)})
    r['openentry'] = opened
    q = {}
    all_paths = [p for p, _ in ole.walk(True, True)]
    for name in queries_for(all_paths):
        res = {}
        found = ole.find(name)
        res['find'] = None if found is None else found.sid
        res['exists'] = ole.exists(name)
        res['type'] = int(ole.get_type(name))
        res['size'] = call(ole.get_size, name)
        res['clsid'] = call(ole.getclsid, name)
        res['mtime'] = call(lambda n: iso(ole.getmtime(n)), name)
        res['ctime'] = call(lambda n: iso(ole.getctime(n)), name)
        try:
            res['open'] = blob(ole.openstream(name).read())
        except Exception as x:
            res['open'] = {'error': err(x)}
        if found is not None and found.entry_type == 2 and found.size < 100000:
            pr = []
            for ct, nc in CONVERSIONS:
                try:
                    pr.append(props(ole.getproperties(name, convert_time=ct, no_conversion=nc)))
                except Exception as x:
                    pr.append({'error': err(x)})
            res['props'] = pr
        q[name] = res
    r['queries'] = q
    try:
        md = ole.get_metadata()
        attrs = {}
        for a in (*olefile.SUMMARY_ATTRIBS[1:], *olefile.DOCSUM_ATTRIBS[1:]):
            v = getattr(md, a)
            if v is not None:
                attrs[a] = value(v)
        r['metadata'] = attrs
        r['dump'] = {k: value(v) for k, v in md.dump().items()}
    except Exception as x:
        r['metadata'] = {'error': err(x)}
    # write_stream on a fresh copy: the first stream (and the first mini stream) with its bytes
    # reversed, and one call with a wrong length
    writes = []
    targets = []
    for path, e in stream_list:
        if e.size > 0 and e.size < 300000:
            if e.is_minifat and not any(t[1] for t in targets):
                targets.append(('/'.join(path), True))
            elif not e.is_minifat and not any(not t[1] for t in targets):
                targets.append(('/'.join(path), False))
    for name, _ in targets[:2]:
        buf = bytearray(data)
        try:
            w = OleFile(buf)
            old = bytes(w.openstream(name).read())
            if len(old) != w.find(name).size:
                raise RuntimeError('skip')
            res = call(w.write_stream, name, old[::-1])
            res.pop('ok', None)
            res['data'] = blob(buf)
            res['reread'] = call(lambda: blob(w.openstream(name).read()))
            res['wrong'] = call(w.write_stream, name, old + b'x')
            writes.append([name, res])
        except RuntimeError:
            continue
        except Exception as x:
            writes.append([name, {'error': err(x)}])
    r['writes'] = writes
    return r


# ---------------------------------------------------------------------------------------- corpus

def reference_samples():
    path = Path(r'test\lib\ole\test_file.py')
    spec = importlib.util.spec_from_file_location('_ole_test_file', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    out = []
    for name, v in vars(mod.TestOleSamples).items():
        if isinstance(v, (bytes, bytearray)):
            out.append((F'ref:{name}', bytes(v)))
    return out


T1 = dt.datetime(2020, 2, 29, 12, 34, 56, 789012)
T2 = dt.datetime(1999, 12, 31, 23, 59, 59)
CLSIDS = ['00020906-0000-0000-c000-000000000046', '00020820-0000-0000-c000-000000000046',
          '000c1084-0000-0000-c000-000000000046', uuid.UUID(int=0x0123456789ABCDEF0123456789ABCDEF)]


def rand_bytes(n):
    return bytes(RNG.getrandbits(8) for _ in range(n))


def doc_like(version=3, **kw):
    cf = CompoundFile(version=version, root_clsid=CLSIDS[0], root_mtime=T1, **kw)
    cf.add_stream('WordDocument', rand_bytes(5000))
    cf.add_stream('1Table', rand_bytes(700))
    cf.add_stream('Data', b'')
    cf.add_storage('Macros', clsid=CLSIDS[1], ctime=T2, mtime=T1, state_bits=7)
    cf.add_stream('Macros/PROJECT', b'ID="{00000000}"\r\nName="Project"\r\n')
    cf.add_stream('Macros/PROJECTwm', b'Module1\x00M\x00o\x00\x00\x00\x00\x00')
    cf.add_stream('Macros/VBA/dir', rand_bytes(300))
    cf.add_stream('Macros/VBA/_VBA_PROJECT', b'\xcc\x61\xff\xff\x00\x00\x00')
    cf.add_stream('Macros/VBA/Module1', rand_bytes(4100))
    cf.add_stream('\x05SummaryInformation', summary_information(
        title='A title', subject='Subject', author='Author', keywords='k1 k2', comments='  padded  ',
        template='Normal.dotm', last_saved_by='Editor', revision_number='3',
        total_edit_time=12345678, last_printed=T2, create_time=T1, last_saved_time=T1,
        num_pages=2, num_words=300, num_chars=1800, creating_application='Microsoft Office Word',
        security=0))
    cf.add_stream('\x05DocumentSummaryInformation', document_summary_information(
        category='Cat', company='ACME', manager='Boss', bytes=1234, lines=10, paragraphs=3,
        scale_crop=False, links_dirty=True, chars_with_spaces=2000, version=0x000F0000,
        heading_pairs=[(cfb.VT_LPSTR, 'Title'), (cfb.VT_I4, 1)], titles_of_parts=['', 'Part'],
        content_type='application/msword', language='en-US'))
    return cf


def built_files():
    out = []

    def add(label, cf, **kw):
        data = cf.build(**kw)
        out.append((label, data))
        return data

    for v in (3, 4):
        add(F'cfb:doc-v{v}', doc_like(v))
        add(F'cfb:doc-v{v}-difat0', doc_like(v), difat_in_header=0)
        add(F'cfb:doc-v{v}-difat1-extra', doc_like(v), difat_in_header=1, extra_fat_sectors=2)
        add(F'cfb:doc-v{v}-rev', doc_like(v), dir_order='reverse', sector_order='reverse', free_sectors=2)
        add(F'cfb:doc-v{v}-append', doc_like(v), append=b'trailing garbage' * 40)

    # mini stream boundaries
    for v in (3, 4):
        cf = CompoundFile(version=v)
        for n in (0, 1, 63, 64, 65, 127, 128, 511, 512, 513, 4095, 4096, 4097, 8191, 8192):
            cf.add_stream(F'size{n:05d}', rand_bytes(n))
        add(F'cfb:sizes-v{v}', cf)
    cf = CompoundFile(version=3, mini_cutoff=100)
    for n in (50, 99, 100, 101, 300):
        cf.add_stream(F's{n}', rand_bytes(n))
    add('cfb:cutoff100', cf)
    cf = CompoundFile(version=3)
    cf.add_stream('forced_regular', rand_bytes(100)).force_regular = True
    cf.add_stream('forced_mini', rand_bytes(5000)).force_mini = True
    add('cfb:forced-placement', cf)

    # names
    cf = CompoundFile(version=3)
    names = ['a', 'B', 'aa', 'AB', 'Ab', 'abc', 'ABD', 'Zeta', 'zz', '\x01CompObj', '\x05Summary',
             '\x03ObjInfo', 'Ünïcödé', 'ß', 'straße', 'ǅ', 'ﬀ', 'Ω', 'ω', 'İ', 'ı', '日本語', '😀x',
             'with space', 'dot.ted', 'x' * 31, 'MiXeD CaSe', '0', '1', '10', '9']
    cf.allow_duplicates = True
    for k, n in enumerate(names):
        cf.add_stream(n, F'{k}:{n}'.encode('utf8'))
    add('cfb:names', cf)

    # duplicate and case-differing siblings
    cf = CompoundFile(version=3)
    cf.allow_duplicates = True
    cf.add_stream('Dup', b'first')
    cf.add_stream('Dup', b'second')
    cf.add_stream('dup', b'third')
    cf.add_stream('DUP', b'fourth' * 1000)
    cf.add_storage('S')
    cf.add_stream('S/x', b'1')
    add('cfb:duplicates', cf)

    # deep nesting and many siblings
    cf = CompoundFile(version=3)
    path = []
    for depth in range(12):
        path.append(F'L{depth}')
        cf.add_stream('/'.join(path + ['leaf']), F'depth {depth}'.encode())
    for k in range(70):
        cf.add_stream(F'flat/item{k:03d}', rand_bytes(k * 3))
    add('cfb:deep', cf)

    # entry types and attributes
    cf = CompoundFile(version=3, header_clsid=CLSIDS[2], root_clsid=CLSIDS[3])
    cf.add_entry('lockbytes', 3, b'lockbytes data')
    cf.add_entry('property', 4, b'property data' * 400)
    cf.add_entry('weird', 9, b'weird')
    cf.add_entry('weirdstorage', 7)
    cf.add_storage('stor', clsid=CLSIDS[2], state_bits=0xFFFFFFFF, ctime=1, mtime=0xFFFFFFFFFFFFFFFF)
    cf.add_stream('stor/s', b'abc', ctime=0x7FFFFFFFFFFFFFFF, mtime=2650467743999999990)
    cf.add_stream('stor/t', b'abc', ctime=2650467744000000000, mtime=116444736000000000)
    add('cfb:types', cf)

    # raw directory oddities
    def odd(label, mutate, **kw):
        cf = CompoundFile(version=3)
        cf.add_stream('Alpha', rand_bytes(200))
        cf.add_stream('Beta', rand_bytes(5000))
        cf.add_storage('Gamma')
        cf.add_stream('Gamma/Delta', rand_bytes(10))
        cf.add_stream('Gamma/Epsilon', rand_bytes(10))
        cf.build()
        mutate(cf)
        add(label, cf, **kw)

    def m_cycle_child(cf):
        cf.get('Gamma').raw_child = 0
    odd('cfb:child-root', m_cycle_child)

    def m_left_self(cf):
        e = cf.get('Beta')
        e.raw_left = e.sid
    odd('cfb:left-self', m_left_self)

    def m_right_parent(cf):
        cf.get('Gamma/Delta').raw_right = cf.get('Gamma').sid
    odd('cfb:right-parent', m_right_parent)

    def m_out_of_range(cf):
        cf.get('Alpha').raw_left = 1000
        cf.get('Gamma').raw_child = 77
    odd('cfb:sid-out-of-range', m_out_of_range)

    def m_name_len(cf):
        cf.get('Alpha').raw_name_length = 200
        cf.get('Beta').raw_name_length = 3
        cf.get('Gamma').raw_name_length = 0
    odd('cfb:name-length', m_name_len)

    def m_raw_name(cf):
        cf.get('Alpha').raw_name = '\ud800x'.encode('utf-16le', 'surrogatepass') + b'\x00'
        cf.get('Beta').raw_name = 'A' .encode('utf-16le') * 32
    odd('cfb:raw-names', m_raw_name)

    def m_start(cf):
        cf.get('Alpha').raw_start = 0xFFFFFFFE
        cf.get('Beta').raw_start = 5000
        cf.get('Gamma/Delta').raw_start = 999
    odd('cfb:bad-start', m_start)

    def m_size(cf):
        cf.get('Alpha').raw_size = 0x100000000 + 200
        cf.get('Beta').raw_size = 100000
        cf.get('Gamma/Delta').raw_size = 4096
    odd('cfb:bad-size', m_size)

    def m_type(cf):
        cf.get('Gamma').raw_type = 2
        cf.get('Alpha').raw_type = 1
    odd('cfb:retyped', m_type)

    def m_root_type(cf):
        cf.root.raw_type = 1
    odd('cfb:root-type-storage', m_root_type)

    def m_orphan(cf):
        orphan = cfb.Entry('Orphan', 2, b'')
        orphan.sid = 99
        raw = 'Orphan'.encode('utf-16le') + b'\0\0'
        cf.extra_entries.append((raw + bytes(64))[:64] + struct.pack(
            '<HBBIII16sIQQIQ', len(raw), 2, 1, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, bytes(16), 0, 0, 0, 0, 3))
    odd('cfb:orphan', m_orphan)

    # FAT / mini FAT damage
    def fat_case(label, v=3, **kw):
        cf = doc_like(v)
        cf.build()
        lay = cf.layout
        stream_secs = list(lay['streams'].values())
        mini_first = list(lay['mini_streams'].values())
        knobs = {}
        for k, val in kw.items():
            knobs[k] = val(lay, stream_secs, mini_first) if callable(val) else val
        add(label, cf, **knobs)

    fat_case('fat:cycle', fat=lambda lay, s, m: {s[0][2]: s[0][0]})
    fat_case('fat:selfloop', fat=lambda lay, s, m: {s[0][0]: s[0][0]})
    fat_case('fat:past-end', fat=lambda lay, s, m: {s[0][1]: 0x7FFF})
    fat_case('fat:freesect', fat=lambda lay, s, m: {s[0][1]: cfb.FREESECT})
    fat_case('fat:dir-chain-loop', fat=lambda lay, s, m: {lay['directory'][-1]: lay['directory'][0]})
    fat_case('fat:dir-chain-into-data', fat=lambda lay, s, m: {lay['directory'][-1]: s[0][0]})
    fat_case('fat:ministream-cut', fat=lambda lay, s, m: {lay['ministream'][0]: cfb.ENDOFCHAIN})
    fat_case('minifat:cycle', minifat=lambda lay, s, m: {m[0]: m[0]})
    fat_case('minifat:past-end', minifat=lambda lay, s, m: {m[0]: 5000})
    fat_case('minifat:free', minifat=lambda lay, s, m: {m[1]: cfb.FREESECT})
    fat_case('fat:v4-cycle', v=4, fat=lambda lay, s, m: {s[0][0]: s[0][0]})

    # header knobs
    def compact(v):
        cf = CompoundFile(version=v, root_clsid=CLSIDS[0])
        cf.add_stream('Big', rand_bytes(4100))
        cf.add_stream('small1', rand_bytes(70))
        cf.add_stream('S/small2', rand_bytes(130))
        cf.add_stream('\x05SummaryInformation', summary_information(title='T', create_time=T1))
        return cf

    def hdr(label, v=3, difat_in_header=109, **h):
        add(label, compact(v), header=h, difat_in_header=difat_in_header)

    for shift in (0, 1, 2, 3, 4, 5, 7, 8, 10, 11, 12, 13, 16, 31, 32, 61, 62, 63, 64, 100, 1000, 1100, 1200, 0xFFFF):
        hdr(F'hdr:sector_shift={shift}', sector_shift=shift)
    for shift in (0, 1, 2, 3, 5, 7, 9, 12, 20, 62, 64, 1000, 1090, 1100, 1139, 1200, 0xFFFF):
        hdr(F'hdr:mini_shift={shift}', mini_sector_shift=shift)
    hdr('hdr:v4-shift9', v=4, sector_shift=9)
    hdr('hdr:v3-shift12', v=3, sector_shift=12)
    hdr('hdr:dll5', major_version=5)
    hdr('hdr:dll4-on-v3', major_version=4)
    hdr('hdr:byteorder', byte_order=0xFEFF)
    for c in (0, 1, 64, 100, 4095, 4097, 0xFFFFFFFF):
        hdr(F'hdr:cutoff={c}', mini_cutoff=c)
    for s in (0, 1, 2, 50, 0xFFFFFFFA, 0xFFFFFFFE, 0xFFFFFFFF):
        hdr(F'hdr:first_dir={s:#x}', first_dir_sector=s)
    for s in (0, 1, 7, 0xFFFFFFFE):
        hdr(F'hdr:first_minifat={s:#x}', first_minifat_sector=s)
    for n in (0, 1, 100, 0xFFFFFFFF):
        hdr(F'hdr:num_minifat={n}', num_minifat_sectors=n)
    hdr('hdr:difat0-free', difat0=cfb.FREESECT)
    hdr('hdr:difat0-end', difat0=cfb.ENDOFCHAIN)
    hdr('hdr:difat0-fatsect', difat0=cfb.FATSECT)
    hdr('hdr:difat0-past-end', difat0=0x10000)
    hdr('hdr:difat0-dir', difat0=3)
    hdr('hdr:difat1-dup', difat1=0)
    hdr('hdr:difat-loop', difat_in_header=0, first_difat_sector=1, num_difat_sectors=50)
    hdr('hdr:difat-past-end', difat_in_header=0, first_difat_sector=0x1000, num_difat_sectors=1)
    hdr('hdr:difat-count0', difat_in_header=0, num_difat_sectors=0)
    hdr('hdr:difat-first-end', difat_in_header=0, first_difat_sector=cfb.ENDOFCHAIN)
    hdr('hdr:difat-first-free', difat_in_header=0, first_difat_sector=cfb.FREESECT)
    hdr('hdr:difat-small-shift', difat_in_header=0, sector_shift=1)
    hdr('hdr:difat-shift2', difat_in_header=0, sector_shift=2)
    hdr('hdr:difat-shift3', difat_in_header=0, sector_shift=3)
    hdr('hdr:num_fat-wrong', num_fat_sectors=77)

    # property set streams in a file, many value kinds
    for label, stream in PROPERTY_STREAMS[:25]:
        cf = CompoundFile(version=3)
        cf.add_stream('\x05SummaryInformation', stream)
        cf.add_stream('\x05DocumentSummaryInformation', stream)
        cf.add_stream('Other', stream)
        add(F'props-file:{label}', cf)
    return out


def property_streams():
    V = cfb
    out = []
    allkinds = [
        (1, V.VT_I2, 1252),
        (2, V.VT_LPSTR, 'Wïth lätin1 €'),
        (3, V.VT_BSTR, 'bstr'),
        (4, V.VT_LPWSTR, 'wide ünicode 日本'),
        (5, V.VT_I4, -5),
        (6, V.VT_UI4, 0xFFFFFFFF),
        (7, V.VT_I2, -2),
        (8, V.VT_UI2, 65535),
        (9, V.VT_INT, -7),
        (10, V.VT_FILETIME, 123456789),
        (11, V.VT_FILETIME, T1),
        (12, V.VT_FILETIME, 0),
        (13, V.VT_FILETIME, 0xFFFFFFFFFFFFFFFF),
        (14, V.VT_BOOL, True),
        (15, V.VT_BOOL, 0),
        (16, V.VT_R4, 1.5),
        (17, V.VT_R8, -2.25),
        (18, V.VT_I8, -(1 << 62)),
        (19, V.VT_UI8, (1 << 64) - 1),
        (20, V.VT_UI1, 200),
        (21, V.VT_CLSID, CLSIDS[0]),
        (22, V.VT_CLSID, bytes(16)),
        (23, V.VT_BLOB, b'\x00blob\x00\x00'),
        (24, V.VT_CF, b'\xff\xff\xff\xff\x03\x00\x00\x00metafile'),
        (25, V.VT_ERROR, 0x80004005),
        (26, V.VT_UINT, 42),
        (27, V.VT_EMPTY, None),
        (28, V.VT_NULL, None),
        (29, V.VT_DATE, 1.0),
        (30, V.VT_CY, 5),
        (31, V.VT_I1, -1),
        (32, V.VT_VECTOR | V.VT_LPSTR, ['one', '', 'three\x00\x00']),
        (33, V.VT_VECTOR | V.VT_VARIANT, [(V.VT_LPSTR, 'x'), (V.VT_I4, 3), (V.VT_BOOL, True),
                                          (V.VT_LPWSTR, 'w'), (V.VT_FILETIME, T2), (99, b'')]),
        (34, V.VT_VECTOR | V.VT_I4, [1, -2, 3]),
        (35, V.VT_VECTOR | V.VT_I2, [1, 2, 3]),
        (36, V.VT_VECTOR | V.VT_LPWSTR, ['a', 'bc']),
        (37, V.VT_VECTOR | V.VT_BLOB, [b'ab', b'']),
        (38, V.VT_VECTOR | V.VT_CLSID, [CLSIDS[1]]),
        (39, V.VT_VECTOR | V.VT_EMPTY, [b'', b'']),
        (40, V.VT_VECTOR | V.VT_UI1, [1, 2]),
        (41, V.VT_VECTOR | V.VT_FILETIME, [T1, 0]),
        (42, V.VT_R4, float('nan')),
        (43, V.VT_R8, float('inf')),
        (44, V.VT_LPWSTR, 'Ā'),
        (45, V.VT_LPWSTR, 'endsA'),
        (46, V.VT_LPSTR, b'raw\xff\x00'),
        (47, 0x0555, b'\x01\x02\x03\x04'),
    ]
    summary_ids = {i: k for i, k in enumerate(allkinds)}
    out.append(('allkinds-1252', property_set([(cfb.FMTID_SUMMARY, allkinds)])))
    for cp in (None, 1200, 65001, 437, 850, 1251, 1253, 10000, 932, 936, 20127, 28591, 65535, 0, -1, -1252):
        ps = [(2, V.VT_LPSTR, b'Text \xe4\xf6\xfc \x80\x81 \xc3\xa4'), (3, V.VT_LPSTR, b'\x00\x00'),
              (4, V.VT_BSTR, 'a\x00b'.encode('latin1')), (5, V.VT_LPSTR, b'a\x00\x00\x00'),
              (6, V.VT_VECTOR | V.VT_LPSTR, [b'\x82\xa0\x00', b'x\x00'])]
        if cp is not None:
            ps.insert(0, (1, V.VT_I2 if -32768 <= cp < 32768 else V.VT_I4, cp))
        out.append((F'codepage={cp}', property_set([(cfb.FMTID_SUMMARY, ps)])))
    out.append(('codepage-bool', property_set([(cfb.FMTID_SUMMARY, [(1, V.VT_BOOL, True), (2, V.VT_LPSTR, b'\xe4x\x00')])])))
    out.append(('codepage-after', property_set([(cfb.FMTID_SUMMARY, [(2, V.VT_LPSTR, b'\xe4x\x00'), (1, V.VT_I2, 1200), (3, V.VT_LPSTR, 'a\x00'.encode('utf-16le'))])])))
    out.append(('codepage-utf16', property_set([(cfb.FMTID_SUMMARY, [(1, V.VT_I2, 1200), (2, V.VT_LPSTR, 'wide'), (3, V.VT_LPSTR, b'odd\x00\x00')])])))
    out.append(('duplicate-ids', property_set([(cfb.FMTID_SUMMARY, [(2, V.VT_LPSTR, 'first'), (3, V.VT_I4, 1), (2, V.VT_LPSTR, 'second'), (2, V.VT_EMPTY, None)])])))
    out.append(('two-sections', document_summary_information(company='X', user_defined=[(2, V.VT_LPSTR, 'user')])))
    out.append(('summary-std', summary_information(title='T', author='  ', comments='\x00\x00', keywords=' k ', total_edit_time=600000000, create_time=T2, thumbnail=b'\x00\x00')))
    out.append(('summary-types', summary_information(title=(V.VT_I4, 5), author=(V.VT_LPWSTR, 'wide author'), create_time=(V.VT_I4, 3), num_pages=(V.VT_LPSTR, 'x'))))
    out.append(('docsum-lists', document_summary_information(heading_pairs=[(V.VT_LPSTR, '  '), (V.VT_I4, 0), (V.VT_LPSTR, '\x00')], titles_of_parts=['', '  ', 'x'], hlinks=b'\x00\x01', dig_sig=b'')))
    out.append(('no-codepage', summary_information(codepage=None, title=b'\xe4\x00')))
    # structural damage
    good = property_set([(cfb.FMTID_SUMMARY, allkinds[:12])])
    out.append(('num-sections-0', property_set([(cfb.FMTID_SUMMARY, allkinds[:3])], num_sections=0)))
    out.append(('section-offset-past', property_set([(cfb.FMTID_SUMMARY, allkinds[:3])], raw_offsets=[100000])))
    out.append(('section-offset-near-end', property_set([(cfb.FMTID_SUMMARY, allkinds[:3])], raw_offsets=[len(good) - 4])))
    out.append(('prop-offset-past', property_set([(cfb.FMTID_SUMMARY, [(2, V.VT_LPSTR, 'a', 5000), (3, V.VT_I4, 7)])])))
    out.append(('prop-offset-unaligned', property_set([(cfb.FMTID_SUMMARY, [(2, V.VT_LPSTR, 'abc', 25), (3, V.VT_I4, 7)])])))
    sec = bytearray(property_set([(cfb.FMTID_SUMMARY, [(2, V.VT_LPSTR, 'abc'), (3, V.VT_I4, 7)])]))
    struct.pack_into('<I', sec, 48 + 4, 1000)
    out.append(('num-props-huge', bytes(sec)))
    for n in (0, 27, 28, 40, 47, 48, 52, 56, 60, 64, 70, 80, 100):
        out.append((F'truncated-{n}', good[:n]))
    # strings and vectors with lengths past the end
    def tail(vt, payload):
        return property_set([(cfb.FMTID_SUMMARY, [(2, 0, None)])])[:-4] + struct.pack('<I', vt) + payload
    out.append(('lpstr-long', tail(V.VT_LPSTR, struct.pack('<I', 1000) + b'short')))
    out.append(('lpwstr-long', tail(V.VT_LPWSTR, struct.pack('<I', 1000) + 'short'.encode('utf-16le'))))
    out.append(('lpwstr-odd', tail(V.VT_LPWSTR, struct.pack('<I', 3) + b'a\x00b')))
    out.append(('blob-long', tail(V.VT_BLOB, struct.pack('<I', 1000) + b'short')))
    out.append(('vector-long', tail(V.VT_VECTOR | V.VT_I4, struct.pack('<II', 1000, 5))))
    out.append(('vector-count-only', tail(V.VT_VECTOR | V.VT_LPSTR, b'')))
    out.append(('vector-variant-trunc', tail(V.VT_VECTOR | V.VT_VARIANT, struct.pack('<II', 3, V.VT_I4) + b'\x01')))
    out.append(('vector-zero-size', tail(V.VT_VECTOR | V.VT_EMPTY, struct.pack('<I', 5) + bytes(8))))
    out.append(('vector-variant-zero-size', tail(V.VT_VECTOR | V.VT_VARIANT, struct.pack('<IIII', 3, 0, 1, 0x48))))
    out.append(('vector-lpstr-huge', tail(V.VT_VECTOR | V.VT_LPSTR, struct.pack('<III', 2, 0xFFFFFFF0, 0) + b'abcd')))
    out.append(('i2-trunc', tail(V.VT_I2, b'\x01')))
    out.append(('filetime-trunc', tail(V.VT_FILETIME, b'\x01\x02\x03')))
    out.append(('clsid-trunc', tail(V.VT_CLSID, bytes(10))))
    out.append(('ui1-empty', tail(V.VT_UI1, b'')))
    out.append(('type-upper-bits', tail(0xABCD0003, struct.pack('<i', -9))))
    # random mutations of the full stream
    base = property_set([(cfb.FMTID_SUMMARY, allkinds)])
    for k in range(40):
        m = bytearray(base)
        for _ in range(RNG.randint(1, 6)):
            pos = RNG.randrange(len(m))
            m[pos] = RNG.getrandbits(8)
        out.append((F'mutated-{k}', bytes(m)))
    for k in range(10):
        cut = RNG.randrange(48, len(base))
        out.append((F'cut-{cut}', base[:cut]))
    return out


def local_files():
    found = []
    roots = [r'C:\Windows\System32', r'C:\Windows\SysWOW64', r'C:\Program Files',
             r'C:\Program Files (x86)', r'C:\Windows\INF', r'C:\Windows\Help', r'C:\Windows\Web']
    listing = ROOT / 'temp' / 'office' / 'olefile' / 'local_files.txt'
    if listing.exists():
        candidates = [line.strip() for line in listing.read_text().splitlines() if line.strip()]
    else:
        candidates = []
        for r in roots:
            for dp, dn, fn in os.walk(r):
                for f in fn:
                    p = os.path.join(dp, f)
                    try:
                        if 1536 <= os.path.getsize(p) <= 200000:
                            with open(p, 'rb') as h:
                                if h.read(8) == cfb.MAGIC:
                                    candidates.append(p)
                    except OSError:
                        pass
        listing.write_text('\n'.join(candidates))
    for p in candidates:
        try:
            data = Path(p).read_bytes()
        except OSError:
            continue
        if private(data) or not (1536 <= len(data) <= 200000):
            continue
        found.append((F'local:{Path(p).name}', data))
    # keep the vector file small: at most 12 local files, smallest first, distinct content
    seen = set()
    names = set()
    sizes: dict[int, int] = {}
    out = []
    for label, data in sorted(found, key=lambda x: len(x[1])):
        h = hashlib.sha256(data).digest()
        if h in seen or label in names or sizes.get(len(data), 0) >= 2:
            continue
        seen.add(h)
        names.add(label)
        sizes[len(data)] = sizes.get(len(data), 0) + 1
        out.append((label, data))
        if len(out) >= 12:
            break
    return out


def damaged(files):
    out = []
    for label, data in files:
        n = len(data)
        cuts = sorted(set([1535, 1536, 1537, 2048, n // 2, n - 1, n - 511, n - 513] + [RNG.randrange(1536, n) for _ in range(2)]))
        for c in cuts:
            if 0 < c < n:
                out.append((F'{label}|cut{c}', data[:c]))
        for k in range(6):
            m = bytearray(data)
            region = RNG.choice(['header', 'any', 'any'])
            for _ in range(RNG.randint(1, 8)):
                if region == 'header':
                    pos = RNG.randrange(24, 512)
                else:
                    pos = RNG.randrange(512, n)
                m[pos] = RNG.getrandbits(8)
            out.append((F'{label}|mut{k}', bytes(m)))
    return out


def virtual_cases():
    cases = [
        [('Root/A', 2, b'a'), ('Root/B', 2, None), ('S', 1, None), ('s/x', 2, b'x'), ('S/X', 2, b'X2')],
        [('a\\b\\c', 2, b'c'), ('A/B', 2, b'not a stream'), ('a/B/d', 2, b'd'), ('', 2, b'none'), ('//', 1, None)],
        [('VBA/dir', 2, b'dir'), ('VBA/Module1', 2, b'm1'), ('PROJECT', 2, b'p'), ('VBA', 1, None), ('VBA/dir', 1, None)],
        [('x', 1, None), ('x', 2, b'now stream'), ('y', 2, b'y'), ('y', 1, None), ('Ü/ä', 2, b'u')],
        [],
    ]
    out = []
    for entries in cases:
        v = VirtualOleFile(entries)
        r = {}
        for s, t in ((True, False), (True, True), (False, True), (False, False)):
            r[F'listdir{int(s)}{int(t)}'] = v.listdir(s, t)
        q = {}
        names = ['/'.join(p) for p in v.listdir(True, True)]
        names += [n.upper() for n in names] + ['', '/', 'missing', 'a//b', '\\VBA\\DIR', 'root']
        for n in dict.fromkeys(names):
            res = {'exists': v.exists(n), 'type': int(v.get_type(n))}
            try:
                res['open'] = bytes(v.openstream(n).read()).hex()
            except Exception as e:
                res['open'] = {'error': err(e)}
            q[n] = res
        r['queries'] = q
        r['walk'] = [[p, bytes(v.openentry(e).read()).hex() if e.entry_type == 2 else None] for p, e in v.walk(True, True)]
        out.append({'kind': 'virtual', 'entries': [[p, t, None if d is None else d.hex()] for p, t, d in entries], 'r': r})
    return out


PROPERTY_STREAMS = property_streams()


def main():
    base = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'conformance' / 'core'
    files = reference_samples()
    built = built_files()
    local = local_files()
    keep = ('cfb:doc-v3', 'cfb:doc-v4', 'cfb:names', 'cfb:sizes-v3', 'cfb:types')
    broken = damaged(files + [b for b in built if b[0] in keep] + local[:3])
    groups = {
        'office_olefile.jsonl': files + [b for b in built if not b[0].startswith('hdr:')] + local,
        'office_olefile_hdr.jsonl': [b for b in built if b[0].startswith('hdr:')],
        'office_olefile_broken.jsonl': broken,
    }
    count = {'file': 0, 'props': 0, 'virtual': 0, 'errors': 0}
    for name, items in groups.items():
        target = base / name
        with open(target, 'w', encoding='utf-8', newline='\n') as fd:
            for label, data in items:
                if private(data):
                    continue
                r = analyze(data)
                if 'error' in r:
                    count['errors'] += 1
                fd.write(json.dumps({'kind': 'file', 'src': label, 'data': data.hex(), 'r': r}) + '\n')
                count['file'] += 1
        print(name, target.stat().st_size)
    target = base / 'office_olefile_props.jsonl'
    with open(target, 'w', encoding='utf-8', newline='\n') as fd:
        for label, data in PROPERTY_STREAMS:
            rs = []
            for ct, nc in CONVERSIONS:
                try:
                    rs.append(props(olefile._parse_property_set(memoryview(data), ct, nc)) if len(data) >= 28 else [])
                except Exception as e:
                    rs.append({'error': err(e)})
            fd.write(json.dumps({'kind': 'props', 'src': label, 'data': data.hex(), 'r': rs}) + '\n')
            count['props'] += 1
        for v in virtual_cases():
            fd.write(json.dumps(v) + '\n')
            count['virtual'] += 1
    print(target.name, target.stat().st_size)
    print(count, 'local files:', len(local))


if __name__ == '__main__':
    main()
