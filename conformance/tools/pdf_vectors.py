"""
Builds a corpus of PDF documents for the units xtpdf and pdfcrypt and writes question files for
`ask.py`; for pdfcrypt, whose output contains random bytes (MuPDF replaces the second element
of the /ID array on every save, and encryption uses random keys), it records stream vectors of
pipelines that end in xtpdf, and dumps the bytes that MuPDF writes for the library test
`tests/pdf.rs`.

The documents are written by a small writer of our own (object by object, so that every
structure can be chosen: cross-reference tables and streams, object streams, incremental
updates, broken offsets, every stream filter), by pikepdf (encryption of all revisions, object
streams) and by Pillow (images); only the inputs are chosen here, the expected outputs always
come from the reference implementation:

    oracle/.venv/Scripts/python.exe -I conformance/tools/pdf_vectors.py corpus
    oracle/.venv/Scripts/python.exe -I conformance/tools/pdf_vectors.py questions
    oracle/.venv/Scripts/python.exe -I conformance/tools/ask.py temp/pdf/questions/xtpdf.jsonl
    oracle/.venv/Scripts/python.exe -I conformance/tools/ask.py temp/pdf/questions/pdfcrypt.jsonl
    oracle/.venv/Scripts/python.exe -I conformance/tools/pdf_vectors.py streams
    oracle/.venv/Scripts/python.exe -I conformance/tools/pdf_vectors.py core

usage: pdf_vectors.py corpus|questions|streams|core
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import struct
import sys
import warnings
import zlib

from pathlib import Path

warnings.simplefilter('ignore')
sys.path.insert(0, str(Path(__file__).parent))

HERE = Path(__file__).parent
ROOT = HERE.parent.parent
CORPUS = ROOT / 'temp' / 'pdf' / 'corpus'
QUESTIONS = ROOT / 'temp' / 'pdf' / 'questions'
EXTRA = HERE.parent / 'vectors' / 'extra'
CORE = HERE.parent / 'core'
LIMIT = 0x40000

# ---------------------------------------------------------------------------------------------
# encoders
# ---------------------------------------------------------------------------------------------


def lzw_encode(data: bytes, early: bool = True) -> bytes:
    """
    LZW as the LZWDecode filter expects it, MSB first, starting with a clear code.
    """
    table = {bytes([i]): i for i in range(256)}
    next_code = 258
    code_size = 9
    out = []

    def emit(code):
        out.append((code, code_size))

    emit(256)
    w = b''
    delta = 1 if early else 0
    for byte in data:
        c = bytes([byte])
        wc = w + c
        if wc in table:
            w = wc
            continue
        emit(table[w])
        table[wc] = next_code
        next_code += 1
        if next_code + delta - 1 in (511, 1023, 2047):
            code_size += 1
        if next_code >= 4094:
            emit(256)
            table = {bytes([i]): i for i in range(256)}
            next_code = 258
            code_size = 9
        w = c
    if w:
        emit(table[w])
    emit(257)
    bits = 0
    nbits = 0
    result = bytearray()
    for code, size in out:
        bits = (bits << size) | code
        nbits += size
        while nbits >= 8:
            nbits -= 8
            result.append((bits >> nbits) & 0xFF)
    if nbits:
        result.append((bits << (8 - nbits)) & 0xFF)
    return bytes(result)


def a85_encode(data: bytes) -> bytes:
    return base64.a85encode(data) + b'~>'


def ahx_encode(data: bytes) -> bytes:
    return data.hex().upper().encode() + b'>'


def rl_encode(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    while i < len(data):
        j = i
        while j < len(data) and j - i < 128 and data[j] == data[i]:
            j += 1
        if j - i >= 2:
            out.append(257 - (j - i))
            out.append(data[i])
            i = j
            continue
        j = i
        while j < len(data) and j - i < 128 and not (j + 1 < len(data) and data[j] == data[j + 1]):
            j += 1
        j = max(j, i + 1)
        out.append(j - i - 1)
        out += data[i:j]
        i = j
    out.append(128)
    return bytes(out)


def png_encode(data: bytes, columns: int, filters=(0, 1, 2, 3, 4), bpp: int = 1) -> bytes:
    rows = [data[k:k + columns] for k in range(0, len(data), columns)]
    prev = bytes(columns)
    out = bytearray()
    for n, row in enumerate(rows):
        row = row.ljust(columns, b'\0')
        f = filters[n % len(filters)]
        enc = bytearray()
        for i, x in enumerate(row):
            a = row[i - bpp] if i >= bpp else 0
            b = prev[i]
            c = prev[i - bpp] if i >= bpp else 0
            if f == 0:
                p = 0
            elif f == 1:
                p = a
            elif f == 2:
                p = b
            elif f == 3:
                p = (a + b) // 2
            else:
                pp = a + b - c
                pa, pb, pc = abs(pp - a), abs(pp - b), abs(pp - c)
                p = a if pa <= pb and pa <= pc else b if pb <= pc else c
            enc.append((x - p) & 0xFF)
        out.append(f)
        out += enc
        prev = row
    return bytes(out)


def tiff_encode(data: bytes, columns: int, colors: int = 1) -> bytes:
    out = bytearray()
    width = columns * colors
    for k in range(0, len(data), width):
        row = data[k:k + width]
        prev = [0] * colors
        for i, x in enumerate(row):
            out.append((x - prev[i % colors]) & 0xFF)
            prev[i % colors] = x
    return bytes(out)


# ---------------------------------------------------------------------------------------------
# a writer of our own
# ---------------------------------------------------------------------------------------------

HEADER = b'%PDF-1.7\n%\xe2\xe3\xcf\xd3\n'


def stream(dict_body: bytes, data: bytes, length: int | None = None) -> bytes:
    n = len(data) if length is None else length
    return b'<< ' + dict_body + b' /Length %d >>\nstream\n' % n + data + b'\nendstream'


def build(objs, trailer=b'', header=HEADER, size=None, gen=None, xref=True, eol=b'\n',
          offsets_fix=None, tail=b''):
    """
    Writes objects (number, body) with a classic cross-reference table.
    """
    out = bytearray(header)
    offsets = {}
    gen = gen or {}
    for num, body in objs:
        offsets[num] = len(out)
        out += b'%d %d obj' % (num, gen.get(num, 0)) + eol + body + eol + b'endobj' + eol
    if offsets_fix:
        offsets = offsets_fix(offsets)
    n = max(offsets) + 1 if offsets else 1
    sx = len(out)
    if xref:
        out += b'xref\n0 %d\n' % n
        out += b'0000000000 65535 f \n'
        for i in range(1, n):
            if i in offsets:
                out += b'%010d %05d n \n' % (offsets[i], gen.get(i, 0))
            else:
                out += b'0000000000 00001 f \n'
    out += b'trailer\n<< /Size %d %s >>\nstartxref\n%d\n%%%%EOF\n' % (size or n, trailer, sx)
    out += tail
    return bytes(out)


def append_update(base: bytes, objs, trailer=b'', size=None, free=()):
    """
    An incremental update with its own cross-reference table and /Prev.
    """
    prev = int(base.rsplit(b'startxref', 1)[1].split()[0])
    out = bytearray(base)
    offsets = {}
    for num, body in objs:
        offsets[num] = len(out)
        out += b'%d 0 obj\n' % num + body + b'\nendobj\n'
    sx = len(out)
    out += b'xref\n0 1\n0000000000 65535 f \n'
    entries = sorted(list(offsets.items()) + [(f, None) for f in free])
    for num, off in entries:
        if off is None:
            out += b'%d 1\n0000000000 00001 f \n' % num
        else:
            out += b'%d 1\n%010d 00000 n \n' % (num, off)
    n = size or (max([n for n, _ in entries] + [0]) + 1)
    out += b'trailer\n<< /Size %d /Prev %d %s >>\nstartxref\n%d\n%%%%EOF\n' % (n, prev, trailer, sx)
    return bytes(out)


def build_xref_stream(objs, compressed=(), trailer=b'', header=HEADER, w=(1, 4, 2), index=None,
                      filter_xref=True, objstm_filter=True, extra_xref_dict=b''):
    """
    Writes objects with a cross-reference stream; the objects whose numbers are in
    `compressed` go into one object stream.
    """
    out = bytearray(header)
    offsets = {}
    plain = [(n, b) for n, b in objs if n not in compressed]
    packed = [(n, b) for n, b in objs if n in compressed]
    for num, body in plain:
        offsets[num] = (1, len(out), 0)
        out += b'%d 0 obj\n' % num + body + b'\nendobj\n'
    numbers = [n for n, _ in objs]
    top = max(numbers) if numbers else 0
    if packed:
        stm_num = top + 1
        top = stm_num
        head = bytearray()
        body = bytearray()
        for k, (num, b) in enumerate(packed):
            head += b'%d %d ' % (num, len(body))
            body += b + b'\n'
            offsets[num] = (2, stm_num, k)
        content = bytes(head) + bytes(body)
        first = len(head)
        if objstm_filter:
            data = zlib.compress(content)
            d = b'/Type /ObjStm /N %d /First %d /Filter /FlateDecode' % (len(packed), first)
        else:
            data = content
            d = b'/Type /ObjStm /N %d /First %d' % (len(packed), first)
        offsets[stm_num] = (1, len(out), 0)
        out += b'%d 0 obj\n' % stm_num + stream(d, data) + b'\nendobj\n'
    xref_num = top + 1
    offsets[xref_num] = (1, len(out), 0)
    size = xref_num + 1
    rows = bytearray()
    for i in range(size):
        t, a, b = offsets.get(i, (0, 0, 65535 if i == 0 else 0))
        for value, width in zip((t, a, b), w):
            if width:
                rows += (value & ((1 << (8 * width)) - 1)).to_bytes(width, 'big')
    d = b'/Type /XRef /Size %d /W [%d %d %d] ' % (size, *w) + trailer + extra_xref_dict
    if index is not None:
        d += b' /Index [' + b' '.join(b'%d' % i for i in index) + b']'
    if filter_xref:
        data = zlib.compress(bytes(rows))
        d += b' /Filter /FlateDecode'
    else:
        data = bytes(rows)
    sx = len(out)
    out += b'%d 0 obj\n' % xref_num + stream(d, data) + b'\nendobj\n'
    out += b'startxref\n%d\n%%%%EOF\n' % sx
    return bytes(out)


def page_objs(content: bytes = b'BT /F1 12 Tf 72 700 Td (Hello World) Tj ET', extra_page=b'', extra_root=b''):
    return [
        (1, b'<< /Type /Catalog /Pages 2 0 R ' + extra_root + b' >>'),
        (2, b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>'),
        (3, b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R '
            b'/Resources << /Font << /F1 5 0 R >> >> ' + extra_page + b' >>'),
        (4, stream(b'', content)),
        (5, b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>'),
    ]


TEXT = b'The quick brown fox jumps over the lazy dog. ' * 7
BINARY = bytes(range(256)) * 2


def synthetic() -> dict[str, bytes]:
    docs: dict[str, bytes] = {}
    info = (b'<< /Title (A Title) /Author <FEFF00C4006E006E0061> /Subject (\\200\\201\\237 PDFDoc) '
            b'/Keywords (one, two) /Creator (rustfinery) /Producer (pdf_vectors) '
            b'/CreationDate (D:20240102030405+01\'00\') /ModDate (D:20240102030405Z) /Trapped /False >>')
    docs['basic'] = build(page_objs() + [(6, info)], b'/Root 1 0 R /Info 6 0 R')
    docs['values'] = build(page_objs(extra_root=(
        b'/Reals [1.5 -.5 .25 +3 -0 7 0.0 3.14159 -100.25 0.000001 1e5] /Names [/A /B#41 /#c3#a4 /C#ff#fe /D#00E /Q#2 /Sp#20ace] '
        b'/Bools [true false] /Nulls [null 99 0 R] /DictNull << /A null /B 98 0 R /C 1 >> '
        b'/Strings [(lit\\n\\r\\t\\b\\f\\(\\)\\\\) (oct\\101\\1\\12a) (a\\\nb) (cr\rcrlf\r\nlf\n) <414> <4 1 42> '
        b'<FEFF00480069> <FFFE4800> <EFBBBF48C3A4> (\\033esc) (\\177x) (mostly\\200\\201\\202bin) '
        b'(\\020) <> ()] '
        b'/Nested << /Deep [[[<< /X [1 [2 (s)]] >>]]] >> /Word abc /Neg -12 /Big 9223372036854775807 '
        b'/Key#20With#2FSlash (x) /#e2#82#ac (euro) /N#c3 (bad utf8)'
    )), b'/Root 1 0 R')
    # stream filters
    filt = []
    num = 10
    refs = []

    def add(d, data):
        nonlocal num
        filt.append((num, stream(d, data)))
        refs.append(b'%d 0 R' % num)
        num += 1

    add(b'/Filter /FlateDecode', zlib.compress(TEXT))
    add(b'/Filter /Fl', zlib.compress(BINARY))
    add(b'/Filter [/FlateDecode]', zlib.compress(TEXT, 9))
    add(b'/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 16 >>', zlib.compress(png_encode(BINARY, 16, (2,))))
    add(b'/Filter /FlateDecode /DecodeParms << /Predictor 15 /Columns 9 >>', zlib.compress(png_encode(TEXT, 9)))
    add(b'/Filter /FlateDecode /DecodeParms << /Predictor 13 /Columns 4 /Colors 3 >>',
        zlib.compress(png_encode(BINARY[:240], 12, (0, 1, 2, 3, 4), bpp=3)))
    add(b'/Filter /FlateDecode /DecodeParms << /Predictor 2 /Columns 10 /Colors 2 >>', zlib.compress(tiff_encode(BINARY, 10, 2)))
    add(b'/Filter /FlateDecode /DecodeParms << /Predictor 2 /Columns 7 /BitsPerComponent 4 >>', zlib.compress(BINARY[:70]))
    add(b'/Filter /FlateDecode /DecodeParms << /Predictor 2 /Columns 3 /BitsPerComponent 16 /Colors 2 >>', zlib.compress(BINARY[:96]))
    add(b'/Filter /FlateDecode /DecodeParms << /Predictor 2 /Columns 9 /BitsPerComponent 1 >>', zlib.compress(BINARY[:60]))
    add(b'/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 0 >>', zlib.compress(TEXT))
    add(b'/Filter /FlateDecode /DecodeParms << /Predictor 7 /Columns 4 >>', zlib.compress(TEXT))
    add(b'/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 4 /BitsPerComponent 3 >>', zlib.compress(TEXT))
    add(b'/Filter /FlateDecode /DecodeParms << /Predictor /X >>', zlib.compress(TEXT))
    add(b'/Filter /FlateDecode /DecodeParms << /Unknown 5 /Columns 4 >>', zlib.compress(TEXT))
    add(b'/Filter /LZWDecode', lzw_encode(TEXT))
    add(b'/Filter /LZW /DecodeParms << /EarlyChange 0 >>', lzw_encode(TEXT * 3 + BINARY, early=False))
    add(b'/Filter /LZWDecode', lzw_encode(BINARY * 9))
    add(b'/Filter /LZWDecode /DecodeParms << /EarlyChange 2 >>', lzw_encode(TEXT))
    add(b'/Filter /LZWDecode /DecodeParms << /Predictor 12 /Columns 8 >>', lzw_encode(png_encode(TEXT, 8)))
    add(b'/Filter /ASCII85Decode', a85_encode(BINARY))
    add(b'/Filter /A85', a85_encode(TEXT)[:-2])
    add(b'/Filter /ASCII85Decode', b'zz87cURD]i,"Ebo80~>')
    add(b'/Filter /ASCII85Decode', b'87cU z ~>')
    add(b'/Filter /ASCII85Decode', b'87cUR\x80~>')
    add(b'/Filter /ASCII85Decode', b'87cURD~x')
    add(b'/Filter /ASCIIHexDecode', ahx_encode(BINARY))
    add(b'/Filter /AHx', b'48 65 6c 6C 6f\n2>')
    add(b'/Filter /AHx', b'48 65 xx')
    add(b'/Filter [/ASCII85Decode /FlateDecode]', a85_encode(zlib.compress(TEXT)))
    add(b'/Filter [/AHx /Fl] /DecodeParms [null << /Predictor 12 /Columns 5 >>]', ahx_encode(zlib.compress(png_encode(TEXT, 5))))
    add(b'/Filter [/AHx /Fl] /DecodeParms [<< >> null]', ahx_encode(zlib.compress(TEXT)))
    add(b'/Filter [/AHx /Fl] /DecodeParms [null]', ahx_encode(zlib.compress(TEXT)))
    add(b'/Filter [/AHx /Fl] /DecodeParms []', ahx_encode(zlib.compress(TEXT)))
    add(b'/Filter /RunLengthDecode', rl_encode(b'aaaaaaaaaabcdefggggggg' * 5))
    add(b'/Filter [/FlateDecode /RunLengthDecode]', zlib.compress(rl_encode(b'xxxxxxyz' * 9)))
    add(b'/Filter /DCTDecode', b'\xff\xd8\xff\xe0 not really a jpeg \xff\xd9')
    add(b'/Filter /JPXDecode', b'jpx data')
    add(b'/Filter /CCITTFaxDecode', b'fax data')
    add(b'/Filter /Bogus', b'whatever')
    add(b'/Filter (string)', b'whatever')
    add(b'/Filter [/FlateDecode 5]', zlib.compress(TEXT))
    add(b'/Filter /FlateDecode', b'not compressed at all')
    add(b'/Filter /FlateDecode', zlib.compress(TEXT * 4)[:-20])
    add(b'/Filter /FlateDecode', zlib.compress(TEXT)[:-4] + b'\0\0\0\0')
    add(b'/Filter /FlateDecode', zlib.compress(TEXT) + b'trailing garbage')
    add(b'/Filter /FlateDecode', zlib.compress(TEXT)[2:])
    add(b'/Filter /FlateDecode', b'')
    add(b'/Filter /Crypt', TEXT[:40])
    add(b'/Filter [/Crypt /FlateDecode] /DecodeParms [<< /Name /Identity >> null]', zlib.compress(TEXT))
    add(b'/Filter /FlateDecode /Type /Metadata', zlib.compress(b'<x:xmpmeta/>'))
    add(b'/Filter 5 0 R', zlib.compress(TEXT))
    filt.append((num, b'/FlateDecode'))
    refs.append(b'%d 0 R' % (num + 1))
    filt.append((num + 1, stream(b'/Filter %d 0 R' % num, zlib.compress(TEXT))))
    num += 2
    objs = page_objs(extra_root=b'/Streams [' + b' '.join(refs) + b']') + filt
    docs['filters'] = build(objs, b'/Root 1 0 R')

    # streams with odd framing
    odd = page_objs(extra_root=b'/S [10 0 R 11 0 R 12 0 R 13 0 R 14 0 R 15 0 R 16 0 R]') + [
        (10, b'<< /Length 5 >>\nstream\r\nhello\nendstream'),
        (11, b'<< /Length 5 >>\nstream\rhello\nendstream'),
        (12, b'<< /Length 5 >>\nstream  \nhello\nendstream'),
        (13, b'<< /Length 50 >>\nstream\nshort data\nendstream'),
        (14, b'<< /Length 17 0 R >>\nstream\nindirect length\nendstream'),
        (15, b'<< >>\nstream\nno length at all\nendobj'),
        (16, b'<< /Length -5 >>\nstream\nnegative\nendstream'),
        (17, b'15'),
    ]
    docs['streams'] = build(odd, b'/Root 1 0 R')

    # embedded files
    emb = page_objs(extra_root=b'/Names << /EmbeddedFiles 10 0 R >> /AF [11 0 R 13 0 R 15 0 R] /Spec2 16 0 R /Loop 18 0 R') + [
        (10, b'<< /Names [(a.txt) 11 0 R (b.bin) 13 0 R (c#41.dat) 15 0 R (dup) 16 0 R (u16) 17 0 R] >>'),
        (11, b'<< /Type /Filespec /F (hello.txt) /UF (hello.txt) /EF << /F 12 0 R >> /Desc (a file) >>'),
        (12, stream(b'/Type /EmbeddedFile /Filter /FlateDecode', zlib.compress(b'Hello embedded world\n'))),
        (13, b'<< /Type /Filespec /F <62696e2e62696e> /EF << /F 14 0 R /UF 14 0 R >> >>'),
        (14, stream(b'/Type /EmbeddedFile', BINARY[:64])),
        (15, b'<< /Type /Filespec /F (c#41#2f..#2fx.dat) /EF << /F 12 0 R >> >>'),
        (16, b'<< /Type /Filespec /F (again.txt) /EF << /F 12 0 R >> >>'),
        (17, b'<< /Type /Filespec /F <FEFF00FC0062006500720020002F0020002E002E> /EF << /F 19 0 R >> >>'),
        (18, b'<< /F (loop.bin) /EF << /F 18 0 R >> >>'),
        (19, stream(b'', b'utf16 named')),
    ]
    docs['embedded'] = build(emb, b'/Root 1 0 R')
    docs['embedded_name'] = build(page_objs(extra_root=b'/X << /F /name#20file /EF << /F 6 0 R >> >> /Y << /F 42 /EF << /F 6 0 R >> >> /Z << /F 1.50 /EF << /F 6 0 R >> >> /W << /F true /EF << /F 6 0 R >> >> /V << /F (n) /EF << /F (direct string) >> >> /U << /F (dict) /EF << /F << /A (b) >> >> >>')
                                  + [(6, stream(b'', b'named'))], b'/Root 1 0 R')

    # page tree repairs that pikepdf applies on open
    docs['pagetree'] = build([
        (1, b'<< /Type /Catalog /Pages 2 0 R >>'),
        (2, b'<< /Type /Pages /Kids [3 0 R 4 0 R 3 0 R << /Type /Page /Foo 1 >> 7 0 R] /Count 4 /MediaBox [0 0 200 200] '
            b'/Resources << /Font << >> >> /Rotate 90 /CropBox 8 0 R /Other (kept) >>'),
        (3, b'<< /Type /Page /Parent 2 0 R >>'),
        (4, b'<< /Parent 2 0 R /Kids [5 0 R 6 0 R] /Resources << /ProcSet [/PDF] >> >>'),
        (5, b'<< /Parent 4 0 R /MediaBox [0 0 10 10] /Resources << /XObject << >> >> >>'),
        (6, b'<< /Type /Template /Parent 4 0 R >>'),
        (7, b'<< /Type /Page /Parent 2 0 R /Rotate 180 >>'),
        (8, b'[0 0 100 100]'),
    ], b'/Root 1 0 R')
    docs['pagetree_nomediabox'] = build([
        (1, b'<< /Type /Catalog /Pages 2 0 R >>'),
        (2, b'<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>'),
        (3, b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] >>'),
        (4, b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 1] >>'),
    ], b'/Root 1 0 R')
    docs['pagetree_rootpage'] = build([
        (1, b'<< /Type /Catalog /Pages 3 0 R >>'),
        (2, b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>'),
        (3, b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 5 5] >>'),
    ], b'/Root 1 0 R')
    docs['pagetree_loop'] = build([
        (1, b'<< /Type /Catalog /Pages 2 0 R >>'),
        (2, b'<< /Type /Pages /Kids [3 0 R 3 0 R] /Count 2 >>'),
        (3, b'<< /Type /Pages /Parent 2 0 R /Kids [4 0 R] /Count 1 >>'),
        (4, b'<< /Type /Page /Parent 3 0 R /MediaBox [0 0 5 5] >>'),
    ], b'/Root 1 0 R')
    docs['pagetree_none'] = build([
        (1, b'<< /Type /Catalog >>'),
    ], b'/Root 1 0 R')
    docs['noroot'] = build([
        (1, b'<< /Type /Catalog /Pages 2 0 R >>'),
        (2, b'<< /Type /Pages /Kids [] /Count 0 >>'),
    ], b'')
    docs['pages_direct'] = build([
        (1, b'<< /Type /Catalog /Pages << /Type /Pages /Kids [2 0 R << /Type /Page >>] /Count 2 /Resources << /A 1 >> >> >>'),
        (2, b'<< /Type /Page /MediaBox [0 0 3 3] >>'),
    ], b'/Root 1 0 R')
    docs['pages_dangling'] = build(page_objs(extra_root=b'/Dangling [50 0 R 60 2 R] /Self 1 0 R') , b'/Root 1 0 R /Extra 70 0 R')

    # cross-reference streams and object streams
    base = page_objs(extra_root=b'/Meta (in object stream) /Arr [1 2 3]') + [(6, info)]
    docs['xrefstream'] = build_xref_stream(base, (), b'/Root 1 0 R /Info 6 0 R /ID [<00112233445566778899aabbccddeeff> <00112233445566778899aabbccddeeff>]')
    docs['objstm'] = build_xref_stream(base, (1, 2, 3, 5, 6), b'/Root 1 0 R /Info 6 0 R')
    docs['objstm_plain'] = build_xref_stream(base, (2, 5), b'/Root 1 0 R', w=(1, 2, 1), filter_xref=False, objstm_filter=False)
    docs['xrefstream_w0'] = build_xref_stream(base, (), b'/Root 1 0 R', w=(0, 3, 1))
    docs['xrefstream_index'] = build_xref_stream(base, (5,), b'/Root 1 0 R', index=[0, 9])
    docs['xrefstream_badw'] = build_xref_stream(base, (), b'/Root 1 0 R', extra_xref_dict=b' /W [1 9 2]')
    docs['xrefstream_parms'] = build_xref_stream(base, (), b'/Root 1 0 R', extra_xref_dict=b' /DecodeParms << /Columns 7 >>')

    # incremental updates
    v1 = build(page_objs() + [(6, info)], b'/Root 1 0 R /Info 6 0 R')
    v2 = append_update(v1, [(6, b'<< /Title (Updated) /Author (Someone) >>'), (7, b'(new object)'),
                            (1, b'<< /Type /Catalog /Pages 2 0 R /New 7 0 R /Old 5 0 R >>')],
                       b'/Root 1 0 R /Info 6 0 R')
    docs['incremental'] = v2
    docs['incremental_free'] = append_update(v2, [(1, b'<< /Type /Catalog /Pages 2 0 R /Gone 7 0 R >>')],
                                             b'/Root 1 0 R /Info 6 0 R', free=(7,))
    hybrid = build(page_objs() + [(6, info)], b'/Root 1 0 R /Info 6 0 R')
    docs['incremental_loop'] = hybrid.replace(b'/Info 6 0 R >>', b'/Info 6 0 R /Prev %d >>' % int(hybrid.rsplit(b'startxref', 1)[1].split()[0]))

    # damaged files
    good = build(page_objs() + [(6, info)], b'/Root 1 0 R /Info 6 0 R')
    docs['damaged_offsets'] = build(page_objs() + [(6, info)], b'/Root 1 0 R /Info 6 0 R',
                                    offsets_fix=lambda o: {k: v + 3 for k, v in o.items()})
    docs['damaged_noxref'] = build(page_objs() + [(6, info)], b'/Root 1 0 R /Info 6 0 R', xref=False)
    docs['damaged_nostartxref'] = good.replace(b'startxref', b'startxrfe')
    docs['damaged_prefix'] = b'garbage before the header\n' + good
    docs['damaged_truncated'] = good[:len(good) * 2 // 3]
    docs['damaged_badentry'] = good.replace(b'00000 n \n', b'0000 n  \n', 1)
    docs['damaged_wrongobjnum'] = good.replace(b'3 0 obj', b'9 0 obj')
    docs['damaged_eofafterendobj'] = build(page_objs() + [(6, b'(last)')], b'/Root 1 0 R')[:0] or (
        good.split(b'xref\n')[0].rstrip(b'\n'))
    docs['damaged_header'] = good.replace(b'%PDF-1.7', b'%PDF-x.y')
    docs['damaged_nopdf'] = b'%!PS-Adobe-3.0\nthis is not a pdf at all\n'
    docs['damaged_trailer_stream'] = build_xref_stream(base, (5,), b'/Root 1 0 R').replace(b'startxref', b'startxrfe')
    docs['damaged_size'] = build(page_objs(), b'/Root 1 0 R', size=3)
    docs['damaged_gen'] = build(page_objs(), b'/Root 1 0 R', gen={5: 1})
    docs['damaged_dupkeys'] = build(page_objs(extra_root=b'/A 1 /A (two) /B /C 5 >> << /D 1') + [], b'/Root 1 0 R')
    docs['damaged_missingkey'] = build([
        (1, b'<< /Type /Catalog /Pages 2 0 R 42 (orphan) /QPDFFake1 (taken) /K /QPDFFake2 [1] >>'),
        (2, b'<< /Type /Pages /Kids [] /Count 0 >>'),
    ], b'/Root 1 0 R')
    docs['damaged_tokens'] = build([
        (1, b'<< /Type /Catalog /Pages 2 0 R /Bad [1 ) 2 } { > ] /Hex <12zz> /Num 1.2.3 /Plus +.5 /Dot . /Minus - >>'),
        (2, b'<< /Type /Pages /Kids [] /Count 0 >>'),
    ], b'/Root 1 0 R')
    docs['damaged_realjson'] = build([
        (1, b'<< /Type /Catalog /Pages 2 0 R /R 5. >>'),
        (2, b'<< /Type /Pages /Kids [] /Count 0 >>'),
    ], b'/Root 1 0 R')
    docs['damaged_empty_obj'] = build([
        (1, b'<< /Type /Catalog /Pages 2 0 R /E 3 0 R /F 4 0 R >>'),
        (2, b'<< /Type /Pages /Kids [] /Count 0 >>'),
        (3, b''),
        (4, b'(no endobj follows) junk'),
    ], b'/Root 1 0 R')
    docs['comment_eof'] = good.rstrip(b'\n')
    docs['xref_spaces'] = good.replace(b'xref\n0 ', b'  \nxref \n 0 ')
    return docs


def pikepdf_docs() -> dict[str, bytes]:
    import pikepdf
    docs: dict[str, bytes] = {}
    src = synthetic()['basic']

    def save(pdf, **kw):
        out = io.BytesIO()
        pdf.save(out, static_id=True, **kw)
        return out.getvalue()

    def fresh():
        pdf = pikepdf.open(io.BytesIO(src))
        pdf.Root.Extra = pikepdf.Dictionary(S=pikepdf.String('secret string'), N=pikepdf.Name('/Name'))
        att = pdf.make_stream(b'attached file content')
        pdf.Root.Names = pikepdf.Dictionary(EmbeddedFiles=pikepdf.Dictionary(Names=pikepdf.Array([
            pikepdf.String('att.txt'),
            pikepdf.Dictionary(Type=pikepdf.Name.Filespec, F=pikepdf.String('att.txt'), EF=pikepdf.Dictionary(F=att)),
        ])))
        return pdf

    E = pikepdf.Encryption
    variants = {
        'enc_r2': dict(owner='owner', user='user', R=2, metadata=False, aes=False),
        'enc_r3': dict(owner='owner', user='user', R=3, metadata=False, aes=False),
        'enc_r3_nouser': dict(owner='owner', user='', R=3, metadata=False, aes=False),
        'enc_r4_rc4': dict(owner='owner', user='user', R=4, aes=False, metadata=False),
        'enc_r4_aes': dict(owner='owner', user='user', R=4, aes=True),
        'enc_r4_aes_nometa': dict(owner='owner', user='user', R=4, aes=True, metadata=False),
        'enc_r6': dict(owner='owner', user='user', R=6),
        'enc_r6_nouser': dict(owner='owner', user='', R=6),
        'enc_r6_same': dict(owner='same', user='same', R=6),
        'enc_r6_unicode': dict(owner='Öwner', user='üser€', R=6),
        'enc_r4_long': dict(owner='o' * 40, user='u' * 40, R=4, aes=True),
    }
    for name, kw in variants.items():
        pdf = fresh()
        docs[name] = save(pdf, encryption=E(**kw))
    pdf = fresh()
    docs['enc_r6_objstm'] = save(pdf, encryption=E(owner='owner', user='user', R=6),
                                 object_stream_mode=pikepdf.ObjectStreamMode.generate)
    pdf = fresh()
    meta = pdf.make_stream(b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/">'
                           b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"></rdf:RDF></x:xmpmeta>'
                           b'<?xpacket end="w"?>')
    meta.Type = pikepdf.Name.Metadata
    meta.Subtype = pikepdf.Name.XML
    pdf.Root.Metadata = meta
    docs['enc_r4_aes_nometa_xmp'] = save(pdf, encryption=E(owner='owner', user='user', R=4, aes=True, metadata=False))
    pdf = fresh()
    docs['pike_objstm'] = save(pdf, object_stream_mode=pikepdf.ObjectStreamMode.generate)
    pdf = fresh()
    docs['pike_qdf'] = save(pdf, qdf=True)
    pdf = fresh()
    docs['pike_linear'] = save(pdf, linearize=True)
    pdf = fresh()
    docs['pike_uncompressed'] = save(pdf, compress_streams=False)
    return docs


def image_docs() -> dict[str, bytes]:
    """
    Pages with image XObjects whose filters, colour spaces and masks select the different
    paths of `_image_extension` and of `extract_image` in pymupdf.
    """
    from PIL import Image
    docs = {}

    def jpeg(mode):
        out = io.BytesIO()
        img = Image.new(mode, (8, 6))
        for x in range(8):
            for y in range(6):
                img.putpixel((x, y), (x * 30 % 256) if mode == 'L' else tuple((x * 30, y * 40, 99, 7)[:len(mode)]))
        img.save(out, 'JPEG', quality=80)
        return out.getvalue()

    rgb, gray, cmyk = jpeg('RGB'), jpeg('L'), jpeg('CMYK')
    common = b'/Type /XObject /Subtype /Image /Width 8 /Height 6 /BitsPerComponent 8'
    objs = [
        (1, b'<< /Type /Catalog /Pages 2 0 R >>'),
        (2, b'<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>'),
        (3, b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 5 0 R /Resources << /XObject << '
            b'/Im1 10 0 R /Im2 11 0 R /Im3 12 0 R /Im4 13 0 R /Im5 14 0 R /Im6 15 0 R /Im7 16 0 R /Fm1 20 0 R /Im1b 10 0 R '
            b'/NotImage 22 0 R /Junk 5 /Im8 17 0 R /Im9 18 0 R >> >> >>'),
        (4, b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Resources << /XObject << /D << /Subtype /Image /Width 1 /Height 1 >> >> >> >>'),
        (5, stream(b'', b'q 10 0 0 10 0 0 cm /Im1 Do Q')),
        (10, stream(common + b' /ColorSpace /DeviceRGB /Filter /DCTDecode', rgb)),
        (11, stream(common + b' /ColorSpace /DeviceGray /Filter [/FlateDecode /DCTDecode]', zlib.compress(gray))),
        (12, stream(common + b' /ColorSpace /DeviceRGB /Filter 21 0 R', rgb)),
        (13, stream(common + b' /ColorSpace /DeviceRGB /Filter [/JPXDecode]', b'\x00\x00\x00\x0cjP  not really jpx')),
        (14, stream(common + b' /ColorSpace /DeviceCMYK /Filter /DCTDecode', cmyk)),
        (15, stream(common + b' /ColorSpace /DeviceCMYK /Filter /DCT /SMask 16 0 R', cmyk)),
        (16, stream(common + b' /ColorSpace /DeviceGray /Filter /FlateDecode', zlib.compress(bytes(48)))),
        (17, stream(common + b' /ColorSpace [/ICCBased 23 0 R] /F [/AHx /DCT]', ahx_encode(rgb))),
        (18, stream(common + b' /ColorSpace [/Indexed /DeviceRGB 1 <000000FFFFFF>] /Filter [/DCTDecode /FlateDecode]', zlib.compress(gray))),
        (20, stream(b'/Type /XObject /Subtype /Form /BBox [0 0 1 1] /Resources << /XObject << /Inner 14 0 R /Self 20 0 R >> >>', b'/Inner Do')),
        (21, b'/DCTDecode'),
        (22, stream(b'/Type /XObject /Subtype /PS', b'%!')),
        (23, stream(b'/N 3', b'icc profile')),
    ]
    docs['images'] = build(objs, b'/Root 1 0 R')
    return docs


def pillow_docs() -> dict[str, bytes]:
    from PIL import Image
    docs = {}
    for mode in ('RGB', 'L', '1', 'CMYK', 'P'):
        out = io.BytesIO()
        img = Image.new(mode, (16, 12))
        for x in range(16):
            for y in range(12):
                img.putpixel((x, y), (x * 16 + y) % 256 if mode in ('L', 'P') else (x * 15 % 2) if mode == '1'
                             else tuple((x * 16, y * 20, (x + y) * 8, 9)[:len(mode)]))
        img.save(out, 'PDF')
        docs[F'pillow_{mode}'] = out.getvalue()
    return docs


def machine_pdfs() -> dict[str, bytes]:
    """
    Small PDF documents that exist on this machine, skipping those that contain the user or
    machine name.
    """
    names = [os.environ.get('USERNAME', ''), os.environ.get('COMPUTERNAME', '')]
    names = [n.lower() for n in names if n]
    roots = [Path(r'C:\Program Files'), Path(r'C:\Program Files (x86)'), Path(r'C:\Windows'),
             Path(os.path.expanduser('~')) / '.cargo', Path(os.path.expanduser('~')) / '.rustup']
    found = {}
    for root in roots:
        if not root.exists():
            continue
        for path in root.rglob('*.pdf'):
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if not 0 < size <= 0x10000:
                continue
            try:
                data = path.read_bytes()
            except OSError:
                continue
            low = data.lower()
            if any(n.encode() in low or n.encode('utf-16le') in low for n in names):
                continue
            key = 'machine_' + hashlib.sha256(data).hexdigest()[:8]
            found[key] = data
            if len(found) >= 12:
                return found
    return found


def corpus():
    CORPUS.mkdir(parents=True, exist_ok=True)
    docs = {}
    docs.update(synthetic())
    docs.update(pikepdf_docs())
    docs.update(pillow_docs())
    docs.update(image_docs())
    docs.update(machine_pdfs())
    # Encryption with pikepdf uses random salts; existing documents are kept so that the
    # vectors that were asked for them stay the questions of this corpus.
    force = '--force' in sys.argv
    for name, data in docs.items():
        path = CORPUS / F'{name}.pdf'
        if force or not path.exists():
            path.write_bytes(data)
    print(F'{len(docs)} documents in {CORPUS}')


# ---------------------------------------------------------------------------------------------
# questions
# ---------------------------------------------------------------------------------------------

PASSWORDS = {
    'enc_r2': ['user', 'owner'],
    'enc_r3': ['user', 'owner', 'wrong'],
    'enc_r3_nouser': ['owner'],
    'enc_r4_rc4': ['user', 'owner'],
    'enc_r4_aes': ['user', 'owner', 'wrong'],
    'enc_r4_aes_nometa': ['user', 'owner'],
    'enc_r6': ['user', 'owner', 'wrong'],
    'enc_r6_nouser': ['owner'],
    'enc_r6_same': ['same'],
    'enc_r6_unicode': ['üser€', 'Öwner', 'user'],
    'enc_r4_long': ['u' * 40, 'o' * 40, 'u' * 32],
    'enc_r6_objstm': ['user', 'owner'],
    'enc_r4_aes_nometa_xmp': ['user', 'owner'],
}


class Questions:
    def __init__(self, unit: str):
        self.unit = unit
        self.rows: list[dict] = []
        self.seen: set[str] = set()

    def ask(self, data: bytes, *argv: str):
        if len(data) > LIMIT:
            return
        row = {'unit': self.unit, 'argv': list(argv), 'input': 'h:' + data.hex()}
        key = json.dumps(row, sort_keys=True)
        if key in self.seen:
            return
        self.seen.add(key)
        self.rows.append(row)

    def save(self):
        QUESTIONS.mkdir(parents=True, exist_ok=True)
        with open(QUESTIONS / F'{self.unit}.jsonl', 'w', encoding='utf8', newline='\n') as out:
            for row in self.rows:
                out.write(json.dumps(row, sort_keys=True))
                out.write('\n')
        print(F'{self.unit}: {len(self.rows)} questions')


def documents():
    for path in sorted(CORPUS.glob('*.pdf')):
        yield path.stem, path.read_bytes()


def mutations(data: bytes):
    n = len(data)
    for cut in sorted({0, 5, 9, 40, n // 4, n // 2, n - n // 4, n - 30, n - 6, n - 1}):
        if 0 <= cut < n:
            yield data[:cut]
    for position in sorted({n // 3, n // 2, n - n // 3, n - 40}):
        if 0 <= position < n:
            flipped = bytearray(data)
            flipped[position] ^= 0x5A
            yield bytes(flipped)


def questions():
    q = Questions('xtpdf')
    for name, data in documents():
        pw = PASSWORDS.get(name)
        if pw is None:
            q.ask(data, '-l')
            q.ask(data, 'raw/*')
            q.ask(data, 'parsed/meta.json')
            q.ask(data, '-p', 'pw', 'raw/Info/*')
        else:
            q.ask(data, '-l')
            for p in pw:
                q.ask(data, '-p', p, 'raw/*')
                q.ask(data, '-p', p, '-l')
                q.ask(data, '-p', p, 'parsed/meta.json')
        if name.startswith(('pillow', 'images', 'machine')):
            q.ask(data, 'parsed/page0/img*')
            q.ask(data, 'parsed/page1/*')
        if name == 'images':
            for k in range(1, 13):
                q.ask(data, F'parsed/page0/img{k}.*')
        if name in ('basic', 'images'):
            q.ask(data, 'parsed/page0.txt')
            q.ask(data, '-r', 'raw/Root/.*')
            q.ask(data, '-d', 'raw/Info/*')
            q.ask(data, '-P', 'name', 'raw/Info/Title')
            q.ask(data, '-x', 'raw/Root/*', 'raw/*')
            q.ask(data, '-j', 'raw/Info/T*')
            q.ask(data, '-z', 'Title')
            q.ask(data, 'Pages/*Contents')
        if name in ('basic', 'filters', 'embedded', 'objstm', 'incremental', 'enc_r4_aes', 'pillow_RGB', 'images'):
            for m in mutations(data):
                q.ask(m, '-l')
                q.ask(m, 'raw/*')
    for data in (b'', b'%PDF-', b'%PDF-1.4\n', b'hello', b'%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n'):
        q.ask(data, '-l')
        q.ask(data, 'raw/*')
    q.save()
    # The output of pdfcrypt is random; only questions whose answer is an error are kept as
    # act vectors, the rest is covered by stream vectors that end in xtpdf.
    from refinery.units.formats.pdfcrypt import pdfcrypt
    c = Questions('pdfcrypt')

    def fails(data: bytes, *argv: str) -> bool:
        from refinery.lib.frame import Chunk
        from refinery.units import LogLevel
        try:
            unit = pdfcrypt.assemble(*argv)
            unit.log_level = LogLevel.DETACHED
            for _ in unit.act(Chunk(data)):
                pass
        except BaseException:
            return True
        return False

    candidates = []
    for name, data in documents():
        pw = PASSWORDS.get(name)
        candidates.append((data, ()))
        candidates.append((data, ('-R',)))
        candidates.append((data, ('-R', 'x' * 41)))
        candidates.append((data, ('-R', '-u', 'p' * 41)))
        candidates.append((data, ('h:ff',)))
        candidates.append((data, ('-R', 'h:ff')))
        if pw is not None:
            candidates.append((data, ('wrong',)))
            candidates.append((data, ('-R', 'wrong')))
    for data in (b'', b'not a pdf', b'%PDF-1.4\n', b'%PDF-1.4\ntrailer\n<< /Root 1 0 R >>\n'):
        candidates.append((data, ()))
        candidates.append((data, ('-R',)))
    for data, argv in candidates:
        if len(data) <= LIMIT and fails(data, *argv):
            c.ask(data, *argv)
    c.save()


def stream_vector(stages, data: bytes) -> dict:
    from rf_recorder import enc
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
    record['tests'] = ['extra pdf']
    return record


def write_stream_vectors(unit: str, records: list[dict]):
    path = EXTRA / F'{unit}.jsonl'
    known = set()
    if path.exists():
        with open(path, encoding='utf8') as stream_:
            known = {json.loads(line)['id'] for line in stream_ if line.strip()}
    added = 0
    with open(path, 'a', encoding='utf8', newline='\n') as out:
        for record in records:
            if record['id'] in known:
                continue
            known.add(record['id'])
            out.write(json.dumps(record, sort_keys=True))
            out.write('\n')
            added += 1
    print(F'{unit}: {added} stream vectors added')


def streams():
    records = []
    for name, data in documents():
        if len(data) > LIMIT:
            continue
        pw = PASSWORDS.get(name)
        if pw is None:
            if name.startswith(('basic', 'values', 'embedded', 'objstm', 'xrefstream', 'incremental', 'pillow', 'pike', 'filters', 'pagetree', 'images')):
                records.append(stream_vector([['pdfcrypt'], ['xtpdf', 'raw/Root/*']], data))
                if name == 'filters':
                    # MuPDF encrypts the streams with a /Crypt filter, which qpdf then reads with
                    # the Identity filter: the output would be random.
                    continue
                records.append(stream_vector([['pdfcrypt', '-R', 'pass'], ['xtpdf', '-p', 'pass', 'raw/Root/*']], data))
                records.append(stream_vector([['pdfcrypt', '-R', '-u', 'pass'], ['pdfcrypt', 'pass'], ['xtpdf', 'raw/Root/*']], data))
                records.append(stream_vector([['pdfcrypt', '-R', 'pass'], ['xtpdf', '-l']], data))
        else:
            for p in pw:
                records.append(stream_vector([['pdfcrypt', p], ['xtpdf', 'raw/Root/*']], data))
                records.append(stream_vector([['pdfcrypt', p], ['xtpdf', '-l']], data))
                records.append(stream_vector([['pdfcrypt', p], ['xtpdf', 'parsed/meta.json']], data))
    write_stream_vectors('pdfcrypt', records)


def core():
    """
    Dumps what pymupdf computes for every document of the corpus into conformance/core/
    pdf_mupdf.jsonl: whether it opens, needs a password, authenticates, its metadata, its page
    count, its page images, and the bytes that `pdfcrypt` writes without encryption. The second
    element of the /ID array in that output is random; tests/pdf.rs masks it.
    """
    import pymupdf
    from refinery.lib.frame import Chunk
    from refinery.units import LogLevel
    from refinery.units.formats.pdf import _image_extension
    from refinery.units.formats.pdfcrypt import pdfcrypt
    CORE.mkdir(parents=True, exist_ok=True)
    rows = []

    def err(e):
        return {'error': type(e).__name__, 'message': str(e)[:200]}

    for name, data in documents():
        if len(data) > LIMIT:
            continue
        passwords = [None] + list(PASSWORDS.get(name, []))
        for pw in passwords:
            row = {'name': name, 'input': data.hex(), 'password': pw}
            try:
                doc = pymupdf.open(stream=data, filetype='pdf')
            except Exception as e:
                row['open'] = err(e)
                rows.append(row)
                continue
            row['needs_password'] = bool(doc.is_encrypted)
            if pw is not None and doc.is_encrypted:
                row['authenticated'] = bool(doc.authenticate(pw))
            if not doc.is_encrypted:
                row['metadata'] = [[k, v] for k, v in doc.metadata.items()]
                try:
                    count = len(doc)
                    row['pages'] = count
                    images = []
                    for k in range(count):
                        try:
                            images.append([[x, _image_extension(doc, x)] for x, *_ in doc.get_page_images(k)])
                        except Exception as e:
                            images.append(err(e))
                    row['images'] = images
                except Exception as e:
                    row['pages'] = err(e)
            try:
                unit = pdfcrypt.assemble(*([pw] if pw else []))
                unit.log_level = LogLevel.DETACHED
                outputs = list(unit.act(Chunk(data)))
                row['decrypted'] = bytes(outputs[0]).hex()
            except BaseException as e:
                row['decrypted'] = err(e)
            rows.append(row)
    with open(CORE / 'pdf_mupdf.jsonl', 'w', encoding='utf8', newline='\n') as out:
        for row in rows:
            out.write(json.dumps(row, sort_keys=True))
            out.write('\n')
    print(F'{len(rows)} rows in pdf_mupdf.jsonl')


def main():
    command = sys.argv[1] if len(sys.argv) > 1 else 'corpus'
    if command == 'corpus':
        corpus()
    elif command == 'questions':
        questions()
    elif command == 'streams':
        streams()
    elif command == 'core':
        core()
    else:
        raise SystemExit(__doc__)


if __name__ == '__main__':
    main()
