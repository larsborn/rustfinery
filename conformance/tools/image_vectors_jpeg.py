"""
Differential vectors for `rustfinery::image::jpeg`, computed with Pillow (oracle venv).

    oracle/.venv/Scripts/python.exe -I conformance/tools/image_vectors_jpeg.py

Writes
- conformance/core/image_jpeg.jsonl: `Image.open(BytesIO(data)); load()` results
  {name, input (hex), format, mode, size, pixels (hex of tobytes) or crc/len, info} or
  {name, input, phase, error};
- conformance/core/image_jpeg_save.jsonl: `image.save(out, fmt, **params)` results
  {name, mode, size, pixels (hex of tobytes), comment?, params, expected (hex) or error}.

The corpus consists of images written by Pillow (all modes, sizes, qualities, subsamplings,
progressive, optimized, restart intervals, custom and 16-bit quantization tables, Adobe RGB,
CMYK, EXIF/ICC/XMP/comments, MPO), handcrafted variants (removed progressive scans, arithmetic
coding written by the encoder in this file, odd markers), truncations and mutations, and a few
small JPEG files found on this machine (skipping files that contain the user or machine name).
"""
from __future__ import annotations

import io
import json
import os
import random
import struct
import sys
import warnings
import zlib

from PIL import Image, features

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CORE = os.path.join(ROOT, 'conformance', 'core')
SCRATCH = os.path.join(ROOT, 'temp', 'image', 'jpeg')

assert features.version('libjpeg_turbo') == '3.2.0', features.version('libjpeg_turbo')

INFO_KEYS = (
    'jfif', 'jfif_version', 'dpi', 'jfif_unit', 'jfif_density', 'exif', 'xmp', 'flashpix',
    'icc_profile', 'adobe', 'adobe_transform', 'mp', 'mpoffset', 'comment', 'progressive',
    'progression',
)

MAX_PIXELS_HEX = 6000


def info_list(info: dict) -> list:
    out = []
    for k, v in info.items():
        if k not in INFO_KEYS or v is None:
            continue
        if isinstance(v, bytes):
            out.append([k, {'hex': v.hex()}])
        elif isinstance(v, tuple):
            out.append([k, [float(x) for x in v]])
        elif isinstance(v, int):
            out.append([k, v])
        else:
            raise TypeError(k, v)
    return out


def err_text(e: BaseException) -> str:
    name = type(e).__name__
    if name == 'UnidentifiedImageError':
        return 'UnidentifiedImageError: cannot identify image file'
    return f'{name}: {e}'


def decode_record(name: str, data: bytes) -> dict:
    rec = {'name': name, 'input': data.hex()}
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        try:
            im = Image.open(io.BytesIO(data))
        except Exception as e:
            rec['phase'] = 'open'
            rec['error'] = err_text(e)
            return rec
        rec['format'] = im.format
        rec['mode'] = im.mode
        rec['size'] = list(im.size)
        try:
            im.load()
        except Exception as e:
            rec['phase'] = 'load'
            rec['error'] = err_text(e)
            return rec
    px = im.tobytes()
    if len(px) * 2 > MAX_PIXELS_HEX:
        rec['crc'] = zlib.crc32(px)
        rec['len'] = len(px)
    else:
        rec['pixels'] = px.hex()
    rec['info'] = info_list(im.info)
    return rec


def save_bytes(im: Image.Image, fmt: str = 'JPEG', **params) -> bytes:
    out = io.BytesIO()
    im.save(out, fmt, **params)
    return out.getvalue()


# ----------------------------------------------------------------------------------------------
# test images

def make_image(mode: str, w: int, h: int, kind: int, rng: random.Random) -> Image.Image:
    bands = {'L': 1, '1': 1, 'RGB': 3, 'RGBX': 4, 'CMYK': 4, 'YCbCr': 3, 'RGBA': 4, 'LA': 2,
             'P': 1, 'I': 1, 'F': 1}[mode]
    if mode in ('I', 'F'):
        return Image.new(mode, (w, h), 7)
    data = bytearray()
    for y in range(h):
        for x in range(w):
            for b in range(bands):
                if kind == 0:
                    v = rng.randrange(256)
                elif kind == 1:
                    v = (x * 255 // max(w - 1, 1) + b * 40 + y * 7) & 255
                elif kind == 2:
                    v = 255 if ((x // 2 + y // 3 + b) % 2) else 0
                else:
                    v = (rng.randrange(64) + (x * 9 + y * 5 + b * 70)) & 255
                data.append(v)
    if mode == '1':
        return Image.frombytes('L', (w, h), bytes(data)).convert('1')
    if mode == 'P':
        return Image.frombytes('L', (w, h), bytes(data)).convert('P')
    return Image.frombytes(mode, (w, h), bytes(data))


SIZES = [(1, 1), (2, 3), (3, 2), (7, 5), (8, 8), (9, 9), (17, 9), (16, 16), (15, 17), (33, 31),
         (31, 33), (40, 7), (5, 40)]


# ----------------------------------------------------------------------------------------------
# JPEG surgery helpers

def segments(data: bytes):
    """Split a JPEG into (marker, start, end) segments up to and including the first SOS header;
    the entropy-coded data and later markers follow as one tail."""
    out = []
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            break
        m = data[pos + 1]
        if m in (0xD8, 0xD9) or 0xD0 <= m <= 0xD7:
            out.append((m, pos, pos + 2))
            pos += 2
            continue
        ln = struct.unpack('>H', data[pos + 2:pos + 4])[0]
        out.append((m, pos, pos + 2 + ln))
        pos += 2 + ln
        if m == 0xDA:
            break
    return out, pos


def scans(data: bytes):
    """All (start, end) byte ranges of SOS segments including their entropy-coded data in a
    progressive file, plus the header end."""
    res = []
    pos = 2
    n = len(data)
    while pos < n - 1:
        if data[pos] != 0xFF:
            pos += 1
            continue
        m = data[pos + 1]
        if m == 0xD9:
            break
        if m in (0xD8,) or 0xD0 <= m <= 0xD7 or m in (0x00, 0xFF):
            pos += 2 if m != 0xFF else 1
            continue
        ln = struct.unpack('>H', data[pos + 2:pos + 4])[0]
        start = pos
        pos += 2 + ln
        if m == 0xDA:
            # skip entropy-coded data
            while pos < n - 1:
                if data[pos] == 0xFF and data[pos + 1] != 0 and not (0xD0 <= data[pos + 1] <= 0xD7):
                    break
                pos += 1
            res.append((start, pos))
        else:
            res.append((start, pos))
    return res


def mpf_app2(entries, endian='<', number=None, version=b'0100'):
    """An APP2 MPF segment with an IFD containing MPFVersion, NumberOfImages, MPEntry."""
    if number is None:
        number = len(entries)
    mpentries = b''.join(struct.pack(endian + 'LLLHH', *e) for e in entries)
    tags = [(0xB000, 7, 4, version), (0xB001, 4, 1, struct.pack(endian + 'L', number)),
            (0xB002, 7, len(mpentries), None)]
    head = (b'II\x2a\x00' if endian == '<' else b'MM\x00\x2a') + struct.pack(endian + 'L', 8)
    ifd_len = 2 + 12 * len(tags) + 4
    data_off = 8 + ifd_len
    ifd = struct.pack(endian + 'H', len(tags))
    extra = b''
    for tag, typ, count, val in tags:
        if val is None:
            ifd += struct.pack(endian + 'HHLL', tag, typ, count, data_off + len(extra))
            extra += mpentries
        else:
            ifd += struct.pack(endian + 'HHL', tag, typ, count) + val.ljust(4, b'\0')
    ifd += struct.pack(endian + 'L', 0)
    body = b'MPF\0' + head + ifd + extra
    return b'\xff\xe2' + struct.pack('>H', len(body) + 2) + body


def insert_after_soi(data: bytes, seg: bytes) -> bytes:
    return data[:2] + seg + data[2:]


# ----------------------------------------------------------------------------------------------
# arithmetic encoder (port of libjpeg-turbo's jcarith.c) to produce SOF9/SOF10 test files

ARITAB = None


def load_aritab():
    global ARITAB
    import re
    src = open(os.path.join(ROOT, 'temp', 'image', 'src', 'libjpeg-turbo-3.2.0', 'src',
                            'jaricom.c')).read()
    rows = re.findall(r'V\(\s*(\d+),\s*(0x[0-9a-f]+),\s*(\d+),\s*(\d+),\s*(\d+)\s*\)', src)
    ARITAB = [(int(a, 16) << 16) | (int(c) << 8) | (int(d) << 7) | int(b) for _, a, b, c, d in rows]


class ArithEncoder:
    def __init__(self):
        self.out = bytearray()
        self.c = 0
        self.a = 0x10000
        self.sc = 0
        self.zc = 0
        self.ct = 11
        self.buffer = -1

    def emit(self, b):
        self.out.append(b)

    def flush(self):
        temp = (self.a - 1 + self.c) & 0xFFFF0000
        if temp < self.c:
            self.c = temp + 0x8000
        else:
            self.c = temp
        self.c <<= self.ct
        if self.c & 0xF8000000:
            if self.buffer >= 0:
                if self.zc:
                    for _ in range(self.zc):
                        self.emit(0)
                    self.zc = 0
                self.emit(self.buffer + 1)
                if self.buffer + 1 == 0xFF:
                    self.emit(0)
            self.zc += self.sc
            self.sc = 0
        else:
            if self.buffer == 0:
                self.zc += 1
            elif self.buffer >= 0:
                if self.zc:
                    for _ in range(self.zc):
                        self.emit(0)
                    self.zc = 0
                self.emit(self.buffer)
            if self.sc:
                if self.zc:
                    for _ in range(self.zc):
                        self.emit(0)
                    self.zc = 0
                for _ in range(self.sc):
                    self.emit(0xFF)
                    self.emit(0)
                self.sc = 0
        if self.c & 0x7FFF800:
            if self.zc:
                for _ in range(self.zc):
                    self.emit(0)
                self.zc = 0
            self.emit((self.c >> 19) & 0xFF)
            if ((self.c >> 19) & 0xFF) == 0xFF:
                self.emit(0)
            if self.c & 0x7F800:
                self.emit((self.c >> 11) & 0xFF)
                if ((self.c >> 11) & 0xFF) == 0xFF:
                    self.emit(0)

    def encode(self, st, idx, val):
        sv = st[idx]
        qe = ARITAB[sv & 0x7F]
        nl = qe & 0xFF
        qe >>= 8
        nm = qe & 0xFF
        qe >>= 8
        self.a -= qe
        if val != (sv >> 7):
            if self.a >= qe:
                self.c += self.a
                self.a = qe
            st[idx] = (sv & 0x80) ^ nl
        else:
            if self.a >= 0x8000:
                return
            if self.a < qe:
                self.c += self.a
                self.a = qe
            st[idx] = (sv & 0x80) ^ nm
        while True:
            self.a <<= 1
            self.c = (self.c << 1) & 0xFFFFFFFF
            self.ct -= 1
            if self.ct == 0:
                temp = self.c >> 19
                if temp > 0xFF:
                    if self.buffer >= 0:
                        if self.zc:
                            for _ in range(self.zc):
                                self.emit(0)
                            self.zc = 0
                        self.emit(self.buffer + 1)
                        if self.buffer + 1 == 0xFF:
                            self.emit(0)
                    self.zc += self.sc
                    self.sc = 0
                    self.buffer = temp & 0xFF
                elif temp == 0xFF:
                    self.sc += 1
                else:
                    if self.buffer == 0:
                        self.zc += 1
                    elif self.buffer >= 0:
                        if self.zc:
                            for _ in range(self.zc):
                                self.emit(0)
                            self.zc = 0
                        self.emit(self.buffer)
                    if self.sc:
                        if self.zc:
                            for _ in range(self.zc):
                                self.emit(0)
                            self.zc = 0
                        for _ in range(self.sc):
                            self.emit(0xFF)
                            self.emit(0)
                        self.sc = 0
                    self.buffer = temp
                self.c &= 0x7FFFF
                self.ct += 8
            if self.a >= 0x8000:
                break


ZIGZAG = [0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34,
          27, 20, 13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44,
          51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63]


class ArithScanWriter:
    """Encodes blocks of one scan like jcarith.c (sequential or progressive first scans)."""

    def __init__(self, ncomp, L=0, U=1, K=5):
        self.e = ArithEncoder()
        self.dc_stats = [[0] * 64 for _ in range(4)]
        self.ac_stats = [[0] * 256 for _ in range(4)]
        self.last_dc = [0] * 4
        self.dc_context = [0] * 4
        self.fixed = [113]
        self.L, self.U, self.K = L, U, K

    def dc(self, ci, tbl, value):
        e = self.e
        st = self.dc_stats[tbl]
        v = value - self.last_dc[ci]
        base = self.dc_context[ci]
        if v == 0:
            e.encode(st, base, 0)
            self.dc_context[ci] = 0
        else:
            self.last_dc[ci] = value
            e.encode(st, base, 1)
            if v > 0:
                e.encode(st, base + 1, 0)
                sidx = base + 2
                self.dc_context[ci] = 4
            else:
                v = -v
                e.encode(st, base + 1, 1)
                sidx = base + 3
                self.dc_context[ci] = 8
            m = 0
            v -= 1
            if v:
                e.encode(st, sidx, 1)
                m = 1
                v2 = v
                sidx = 20
                while v2 >> 1:
                    v2 >>= 1
                    e.encode(st, sidx, 1)
                    m <<= 1
                    sidx += 1
            e.encode(st, sidx, 0)
            if m < ((1 << self.L) >> 1):
                self.dc_context[ci] = 0
            elif m > ((1 << self.U) >> 1):
                self.dc_context[ci] += 8
            sidx += 14
            m >>= 1
            while m:
                e.encode(st, sidx, 1 if (m & v) else 0)
                m >>= 1

    def ac(self, tbl, block, ss=1, se=63, al=0):
        e = self.e
        st = self.ac_stats[tbl]
        vals = {}
        ke = 0
        for k in range(se, ss - 1, -1):
            v = block[ZIGZAG[k]]
            if v >= 0:
                v >>= al
            else:
                v = -((-v) >> al)
            vals[k] = v
            if v and not ke:
                ke = k
        if ke == 0 and not any(vals.values()):
            ke = ss - 1
        k = ss
        while k <= ke:
            sidx = 3 * (k - 1)
            e.encode(st, sidx, 0)
            while True:
                v = vals[k]
                if v:
                    break
                e.encode(st, sidx + 1, 0)
                sidx += 3
                k += 1
            e.encode(st, sidx + 1, 1)
            if v > 0:
                e.encode(self.fixed, 0, 0)
            else:
                v = -v
                e.encode(self.fixed, 0, 1)
            sidx += 2
            m = 0
            v -= 1
            if v:
                e.encode(st, sidx, 1)
                m = 1
                v2 = v
                if v2 >> 1:
                    v2 >>= 1
                    e.encode(st, sidx, 1)
                    m <<= 1
                    sidx = 189 if k <= self.K else 217
                    while v2 >> 1:
                        v2 >>= 1
                        e.encode(st, sidx, 1)
                        m <<= 1
                        sidx += 1
            e.encode(st, sidx, 0)
            sidx += 14
            m >>= 1
            while m:
                e.encode(st, sidx, 1 if (m & v) else 0)
                m >>= 1
            k += 1
        if k <= se:
            e.encode(st, 3 * (k - 1), 1)

    def finish(self):
        self.e.flush()
        return bytes(self.e.out)


def arith_jpeg(width, height, ncomp, blocks_fn, progressive=False, samp=None, restart=0,
               dac=None, adobe=None, qtable=None):
    """Build an arithmetic-coded JPEG from synthetic quantized coefficients.
    blocks_fn(ci, by, bx) -> 64 coefficients in natural order."""
    if samp is None:
        samp = [(1, 1)] * ncomp
    maxh = max(s[0] for s in samp)
    maxv = max(s[1] for s in samp)
    out = bytearray(b'\xff\xd8')
    if adobe is not None:
        out += b'\xff\xee\x00\x0eAdobe\x00\x64\x00\x00\x00\x00' + bytes([adobe])
    q = qtable or [max(1, 4 + (i % 7)) for i in range(64)]
    out += b'\xff\xdb' + struct.pack('>H', 67) + b'\x00' + bytes(q[ZIGZAG[i]] for i in range(64))
    sof = 0xCA if progressive else 0xC9
    out += bytes([0xFF, sof]) + struct.pack('>HBHHB', 8 + 3 * ncomp, 8, height, width, ncomp)
    for ci in range(ncomp):
        out += bytes([ci + 1, (samp[ci][0] << 4) | samp[ci][1], 0])
    if dac:
        body = b''.join(bytes(p) for p in dac)
        out += b'\xff\xcc' + struct.pack('>H', len(body) + 2) + body
    if restart:
        out += b'\xff\xdd\x00\x04' + struct.pack('>H', restart)
    wib = [-(-width * s[0] // (maxh * 8)) for s in samp]
    hib = [-(-height * s[1] // (maxv * 8)) for s in samp]
    mcux = -(-width // (maxh * 8))
    mcuy = -(-height // (maxv * 8))
    L = U = K = None
    Ls, Us, Ks = 0, 1, 5
    if dac:
        for idx, val in dac:
            if idx < 16 and idx == 0:
                Ls, Us = val & 15, val >> 4
            if idx == 16:
                Ks = val

    def interleaved_mcus():
        for my in range(mcuy):
            for mx in range(mcux):
                yield my, mx

    def write_scan(comps, ss, se, ah, al, dc_only):
        nonlocal out
        out += b'\xff\xda' + struct.pack('>HB', 6 + 2 * len(comps), len(comps))
        for ci in comps:
            out += bytes([ci + 1, 0x00])
        out += bytes([ss, se, (ah << 4) | al])
        w = ArithScanWriter(ncomp, Ls, Us, Ks)
        count = 0
        rstn = 0
        data = bytearray()

        def maybe_restart():
            nonlocal count, rstn, w, data
            if restart and count and count % restart == 0:
                data += w.finish()
                data += bytes([0xFF, 0xD0 + rstn])
                rstn = (rstn + 1) & 7
                w = ArithScanWriter(ncomp, Ls, Us, Ks)

        if len(comps) > 1:
            for my, mx in interleaved_mcus():
                maybe_restart()
                for si, ci in enumerate(comps):
                    h, v = samp[ci]
                    for yy in range(v):
                        for xx in range(h):
                            b = blocks_fn(ci, my * v + yy, mx * h + xx)
                            if dc_only:
                                w.dc(si, 0, b[0] >> al if b[0] >= 0 else -((-b[0]) >> al))
                            else:
                                w.dc(si, 0, b[0])
                                w.ac(0, b)
                count += 1
        else:
            ci = comps[0]
            for by in range(hib[ci]):
                for bx in range(wib[ci]):
                    maybe_restart()
                    b = blocks_fn(ci, by, bx)
                    if ss == 0:
                        if dc_only:
                            w.dc(0, 0, b[0] >> al if b[0] >= 0 else -((-b[0]) >> al))
                        else:
                            w.dc(0, 0, b[0])
                            w.ac(0, b)
                    else:
                        w.ac(0, b, ss, se, al)
                    count += 1
        data += w.finish()
        out += data

    comps = list(range(ncomp))
    if not progressive:
        write_scan(comps, 0, 63, 0, 0, False)
    else:
        write_scan(comps, 0, 0, 0, 0, True)
        for ci in comps:
            write_scan([ci], 1, 5, 0, 0, False)
            write_scan([ci], 6, 63, 0, 0, False)
    out += b'\xff\xd9'
    return bytes(out)


# ----------------------------------------------------------------------------------------------
# lossless JPEG (SOF3) writer: 8-bit samples, predictors 1..7, point transform, restarts

class BitOut:
    def __init__(self):
        self.out = bytearray()
        self.acc = 0
        self.n = 0

    def put(self, code, size):
        for i in range(size - 1, -1, -1):
            self.acc = (self.acc << 1) | ((code >> i) & 1)
            self.n += 1
            if self.n == 8:
                self.out.append(self.acc)
                if self.acc == 0xFF:
                    self.out.append(0)
                self.acc = 0
                self.n = 0

    def flush(self):
        while self.n:
            self.put(1, 1)
        return bytes(self.out)


def lossless_jpeg(w, h, ncomp, pred, al=0, samp=None, restart=0, interleaved=True, seed=0,
                  jfif=False, adobe=None, ids=None):
    r = random.Random(seed)
    if samp is None:
        samp = [(1, 1)] * ncomp
    maxh = max(s[0] for s in samp)
    maxv = max(s[1] for s in samp)
    wib = [-(-w * s[0] // maxh) for s in samp]
    hib = [-(-h * s[1] // maxv) for s in samp]
    planes = []
    for ci in range(ncomp):
        pw = -(-wib[ci] // samp[ci][0]) * samp[ci][0]
        ph = -(-hib[ci] // samp[ci][1]) * samp[ci][1]
        planes.append([[((x * 13 + y * 7 + ci * 50 + r.randrange(24)) & 255) >> al for x in range(pw)]
                       for y in range(ph)])
    # Huffman table: 17 symbols of length 5
    bits = [0] * 17
    bits[5] = 17
    codes = {s: s for s in range(17)}
    out = bytearray(b'\xff\xd8')
    if jfif:
        out += b'\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00'
    if adobe is not None:
        out += b'\xff\xee\x00\x0eAdobe\x00\x64\x00\x00\x00\x00' + bytes([adobe])
    out += bytes([0xFF, 0xC3]) + struct.pack('>HBHHB', 8 + 3 * ncomp, 8, h, w, ncomp)
    ids = ids or list(range(1, ncomp + 1))
    for ci in range(ncomp):
        out += bytes([ids[ci], (samp[ci][0] << 4) | samp[ci][1], 0])
    out += b'\xff\xc4' + struct.pack('>H', 2 + 1 + 16 + 17) + b'\x00' + bytes(bits[1:]) + bytes(range(17))
    if restart:
        out += b'\xff\xdd\x00\x04' + struct.pack('>H', restart)

    def predict(ci, y, x, first_row_mode):
        p = planes[ci]
        if first_row_mode:
            return ((1 << (7 - al)) if al < 8 else 0) if x == 0 else p[y][x - 1]
        if x == 0:
            return p[y - 1][0]
        ra, rb, rc = p[y][x - 1], p[y - 1][x], p[y - 1][x - 1]
        return [0, ra, rb, rc, ra + rb - rc, ra + ((rb - rc) >> 1), rb + ((ra - rc) >> 1),
                (ra + rb) >> 1, 0][pred]

    def emit_diff(bw, d):
        d = ((d + 32768) & 0xFFFF) - 32768
        if d == -32768:
            bw.put(codes[16], 5)
            return
        a = abs(d)
        nb = a.bit_length()
        bw.put(codes[nb], 5)
        if nb:
            bw.put(d if d > 0 else d - 1 + (1 << nb), nb)

    def write_scan(comps):
        nonlocal out
        out += b'\xff\xda' + struct.pack('>HB', 6 + 2 * len(comps), len(comps))
        for ci in comps:
            out += bytes([ids[ci], 0x00])
        out += bytes([pred, 0, al])
        if len(comps) > 1:
            mcux = -(-w // maxh)
            mcuy = -(-h // maxv)
        else:
            mcux = wib[comps[0]]
            mcuy = hib[comps[0]]
        bw = BitOut()
        first = {ci: True for ci in range(ncomp)}
        rows_done = 0
        rstn = 0
        data = bytearray()
        for my in range(mcuy):
            if restart and my and (my * mcux) % restart == 0:
                data += bw.flush()
                data += bytes([0xFF, 0xD0 + rstn])
                rstn = (rstn + 1) & 7
                bw = BitOut()
                first = {ci: True for ci in range(ncomp)}
            row_first = dict(first)
            for mx in range(mcux):
                for ci in comps:
                    hh, vv = samp[ci] if len(comps) > 1 else (1, 1)
                    for yy in range(vv):
                        for xx in range(hh):
                            y, x = my * vv + yy, mx * hh + xx
                            fr = row_first[ci] and yy == 0 or (row_first[ci] and y == 0)
                            emit_diff(bw, planes[ci][y][x] - predict(ci, y, x, fr if yy == 0 else False))
            for ci in comps:
                first[ci] = False
        data += bw.flush()
        out += data

    if interleaved:
        write_scan(list(range(ncomp)))
    else:
        for ci in range(ncomp):
            write_scan([ci])
    out += b'\xff\xd9'
    return bytes(out)


# ----------------------------------------------------------------------------------------------

def machine_jpegs(limit_bytes=60000, count=8):
    """Small JPEG files from Windows, Python and Git installations."""
    roots = [r'C:\Windows\Web', r'C:\Windows\SystemApps', r'C:\Windows\ImmersiveControlPanel',
             r'C:\Program Files\Git', os.path.dirname(sys.executable), sys.base_prefix,
             r'C:\Windows\System32\oobe', r'C:\Windows\IdentityCRL', r'C:\Program Files\WindowsApps']
    user = os.environ.get('USERNAME', '').lower().encode()
    machine = os.environ.get('COMPUTERNAME', '').lower().encode()
    needles = [n for n in (user, machine) if n]
    needles16 = [n.decode().encode('utf-16-le') for n in needles]
    found = []
    seen = set()
    for root in roots:
        if not os.path.isdir(root):
            continue
        for dp, dn, fn in os.walk(root):
            for f in fn:
                if not f.lower().endswith(('.jpg', '.jpeg', '.jfif')):
                    continue
                p = os.path.join(dp, f)
                try:
                    if os.path.getsize(p) > limit_bytes:
                        continue
                    data = open(p, 'rb').read()
                except OSError:
                    continue
                low = data.lower()
                if any(n in low for n in needles if n) or any(n in low for n in needles16 if n):
                    continue
                if data in seen or not data.startswith(b'\xff\xd8\xff'):
                    continue
                seen.add(data)
                found.append(data)
                if len(found) >= count:
                    return found
    return found


def main():
    load_aritab()
    rng = random.Random(1234)
    dec = []
    save = []

    def add(name, data):
        dec.append(decode_record(name, data))

    # ---- images written by Pillow
    base_files = {}
    for mode in ('L', 'RGB', 'CMYK'):
        for (w, h) in SIZES:
            kind = (w * 3 + h) % 4
            im = make_image(mode, w, h, kind, rng)
            data = save_bytes(im)
            base_files[(mode, w, h)] = data
            add(f'{mode}-{w}x{h}', data)
    for mode in ('L', 'RGB', 'CMYK'):
        for q in (1, 50, 95, 100):
            im = make_image(mode, 17, 9, 0, rng)
            add(f'{mode}-q{q}', save_bytes(im, quality=q))
    for ss in (0, 1, 2, '4:4:4', '4:2:2', '4:2:0', '4:1:1'):
        for (w, h) in ((7, 5), (17, 9), (33, 31), (2, 3)):
            im = make_image('RGB', w, h, 3, rng)
            add(f'RGB-ss{ss}-{w}x{h}', save_bytes(im, subsampling=ss))
    for mode in ('L', 'RGB', 'CMYK'):
        for (w, h) in ((1, 1), (7, 5), (17, 9), (33, 31)):
            im = make_image(mode, w, h, 1, rng)
            add(f'{mode}-prog-{w}x{h}', save_bytes(im, progressive=True))
            add(f'{mode}-opt-{w}x{h}', save_bytes(im, optimize=True))
            add(f'{mode}-prog-opt-{w}x{h}', save_bytes(im, progressive=True, optimize=True))
    for rb in (1, 2, 5):
        im = make_image('RGB', 33, 31, 0, rng)
        add(f'RGB-rst-blocks{rb}', save_bytes(im, restart_marker_blocks=rb))
        add(f'RGB-rst-rows{rb}', save_bytes(im, restart_marker_rows=rb))
        add(f'RGB-rst-prog{rb}', save_bytes(im, restart_marker_blocks=rb, progressive=True))
    im = make_image('RGB', 17, 9, 0, rng)
    add('RGB-keep_rgb', save_bytes(im, keep_rgb=True))
    add('RGB-keep_rgb-prog', save_bytes(im, keep_rgb=True, progressive=True))
    add('YCbCr-save', save_bytes(make_image('YCbCr', 17, 9, 0, rng)))
    add('RGBX-save', save_bytes(make_image('RGBX', 9, 9, 0, rng)))
    add('1-save', save_bytes(make_image('1', 9, 9, 2, rng)))
    # custom and 16-bit quantization tables (SOF1)
    qt16 = [[300 + i for i in range(64)], [1000 - 10 * i for i in range(64)]]
    add('RGB-qt16', save_bytes(make_image('RGB', 17, 9, 0, rng), qtables=qt16))
    add('RGB-qt1', save_bytes(make_image('RGB', 17, 9, 0, rng), qtables=[[1] * 64]))
    add('L-qtmax', save_bytes(make_image('L', 17, 9, 0, rng), qtables=[[65535] * 64]))
    add('RGB-qtmax', save_bytes(make_image('RGB', 9, 9, 0, rng), qtables=[[32767 + i * 500 for i in range(64)]] * 3))
    for preset in ('web_low', 'web_high', 'maximum', 'low'):
        add(f'RGB-preset-{preset}', save_bytes(make_image('RGB', 17, 9, 0, rng), quality=preset))
    # metadata
    im = make_image('RGB', 9, 9, 1, rng)
    add('meta-comment', save_bytes(im, comment=b'hello comment'))
    add('meta-dpi', save_bytes(im, dpi=(300, 150)))
    add('meta-dpi-float', save_bytes(im, dpi=(72.4, 96.6)))
    exif = Image.Exif()
    exif[0x011A] = 200.0
    exif[0x0128] = 2
    add('meta-exif-dpi', save_bytes(im, exif=exif))
    exif[0x0128] = 3
    add('meta-exif-dpi-cm', save_bytes(im, exif=exif))
    exif2 = Image.Exif()
    exif2[0x010F] = 'maker'
    add('meta-exif-nodpi', save_bytes(im, exif=exif2))
    exif3 = Image.Exif()
    exif3[0x011A] = 96
    exif3[0x0128] = 2
    add('meta-exif-dpi-int', save_bytes(im, exif=exif3))
    add('meta-exif-raw', save_bytes(im, exif=b'Exif\x00\x00MM\x00\x2a\x00\x00\x00\x08\x00\x02'
                                              b'\x01\x1a\x00\x05\x00\x00\x00\x01\x00\x00\x00\x26'
                                              b'\x01\x28\x00\x03\x00\x00\x00\x01\x00\x02\x00\x00'
                                              b'\x00\x00\x00\x00\x00\x00\x01\x2c\x00\x00\x00\x00'))
    def exif_ifd(entries, endian='<', head=None):
        """Exif payload with one IFD; entries are (tag, type, count, value bytes)."""
        hdr = head if head is not None else ((b'II\x2a\x00' if endian == '<' else b'MM\x00\x2a') + struct.pack(endian + 'L', 8))
        n = len(entries)
        data_off = 8 + 2 + 12 * n + 4
        ifd = struct.pack(endian + 'H', n)
        extra = b''
        for tag, typ, count, val in entries:
            if len(val) > 4:
                ifd += struct.pack(endian + 'HHLL', tag, typ, count, data_off + len(extra))
                extra += val
            else:
                ifd += struct.pack(endian + 'HHL', tag, typ, count) + val.ljust(4, b'\0')
        return b'Exif\x00\x00' + hdr + ifd + struct.pack(endian + 'L', 0) + extra

    unit2 = (0x0128, 3, 1, struct.pack('<H', 2))
    for nm, entries in (
        ('rat', [(0x011A, 5, 1, struct.pack('<LL', 300, 2)), unit2]),
        ('rat0', [(0x011A, 5, 1, struct.pack('<LL', 300, 0)), unit2]),
        ('srat', [(0x011A, 10, 1, struct.pack('<ll', -300, 7)), unit2]),
        ('rat2', [(0x011A, 5, 2, struct.pack('<LLLL', 300, 2, 1, 1)), unit2]),
        ('short', [(0x011A, 3, 1, struct.pack('<H', 99)), unit2]),
        ('long-cm', [(0x011A, 4, 1, struct.pack('<L', 99)), (0x0128, 3, 1, struct.pack('<H', 3))]),
        ('byte1', [(0x011A, 1, 1, b'\x48'), unit2]),
        ('byte2', [(0x011A, 1, 2, b'\x48\x02'), unit2]),
        ('byte2zero', [(0x011A, 1, 2, b'\x48\x00'), unit2]),
        ('undef2', [(0x011A, 7, 2, b'\x30\x03'), unit2]),
        ('ascii-digit1', [(0x011A, 2, 2, b'7\x00'), unit2]),
        ('ascii-empty', [(0x011A, 2, 1, b'\x00'), unit2]),
        ('ascii-ab', [(0x011A, 2, 3, b'ab\x00'), unit2]),
        ('ascii-72', [(0x011A, 2, 3, b'72\x00'), unit2]),
        ('float', [(0x011A, 11, 1, struct.pack('<f', 150.5)), unit2]),
        ('double', [(0x011A, 12, 1, struct.pack('<d', 33.25)), unit2]),
        ('double-nan', [(0x011A, 12, 1, struct.pack('<d', float('nan'))), unit2]),
        ('unit-rat3', [(0x011A, 3, 1, struct.pack('<H', 100)), (0x0128, 5, 1, struct.pack('<LL', 6, 2))]),
        ('unit-missing', [(0x011A, 3, 1, struct.pack('<H', 100))]),
        ('unknown-type', [(0x011A, 99, 1, b'abcd'), unit2]),
        ('offset-past-end', [(0x011A, 5, 1, struct.pack('<L', 5000)), unit2]),
        ('dup', [(0x011A, 3, 1, struct.pack('<H', 50)), (0x011A, 3, 1, struct.pack('<H', 60)), unit2]),
    ):
        payload = exif_ifd(entries)
        if nm == 'offset-past-end':
            payload = payload[:6 + 8] + payload[6 + 8:6 + 8 + 2] + struct.pack('<HHLL', 0x011A, 5, 1, 5000) + payload[6 + 8 + 2 + 12:]
        add(f'exif-dpi-{nm}', save_bytes(im, exif=payload))
    add('exif-dpi-be', save_bytes(im, exif=exif_ifd([(0x011A, 5, 1, struct.pack('>LL', 600, 2)),
                                                      (0x0128, 3, 1, struct.pack('>H', 2))], '>')))
    add('exif-dpi-bigtiff', save_bytes(im, exif=b'Exif\x00\x00II\x2b\x00\x08\x00\x00\x00'))
    add('exif-dpi-badnext', save_bytes(im, exif=b'Exif\x00\x00II\x2a\x00\xff\x00\x00\x00'))
    add('exif-dpi-short', save_bytes(im, exif=b'Exif\x00\x00II\x2a\x00\x08\x00'))
    add('exif-dpi-exif-twice', save_bytes(im, exif=b'Exif\x00\x00' + exif_ifd([(0x011A, 3, 1, struct.pack('<H', 42)), unit2])))
    add('meta-exif-garbage', save_bytes(im, exif=b'Exif\x00\x00garbage!'))
    add('meta-exif-empty', save_bytes(im, exif=b'Exif\x00\x00'))
    add('meta-icc', save_bytes(im, icc_profile=bytes(range(256)) * 3))
    add('meta-icc-big', save_bytes(make_image('L', 2, 2, 0, rng), icc_profile=bytes(rng.randrange(256) for _ in range(70000))))
    add('meta-xmp', save_bytes(im, xmp=b'<x:xmpmeta>tiff:Orientation="3"</x:xmpmeta>'))
    add('meta-all', save_bytes(im, comment='text', dpi=(10, 20), exif=exif, icc_profile=b'abc' * 9))
    # MPO
    im2 = make_image('RGB', 9, 9, 0, rng)
    add('mpo-2', save_bytes(im, 'MPO', save_all=True, append_images=[im2]))
    add('mpo-3-L', save_bytes(make_image('L', 7, 5, 0, rng), 'MPO', save_all=True,
                              append_images=[make_image('L', 7, 5, 1, rng)] * 2))
    add('mpo-1', save_bytes(im, 'MPO', save_all=True))
    j = base_files[('RGB', 7, 5)]
    add('mpf-one', insert_after_soi(j, mpf_app2([(0x030000, len(j), 0, 0, 0)])))
    add('mpf-two', insert_after_soi(j, mpf_app2([(0x030000, len(j), 0, 0, 0), (0, 10, 50, 0, 0)])))
    add('mpf-two-be', insert_after_soi(j, mpf_app2([(0x030000, len(j), 0, 0, 0), (0, 10, 50, 0, 0)], '>')))
    add('mpf-badformat', insert_after_soi(j, mpf_app2([(0x030000, len(j), 0, 0, 0), (0x01000000, 10, 50, 0, 0)])))
    add('mpf-shortentries', insert_after_soi(j, mpf_app2([(0x030000, len(j), 0, 0, 0)], number=3)))
    add('mpf-zero', insert_after_soi(j, mpf_app2([], number=0)))
    add('mpf-garbage', insert_after_soi(j, b'\xff\xe2\x00\x0aMPF\x00abcd'))
    add('mpf-hdr', insert_after_soi(insert_after_soi(j, mpf_app2([(0x030000, len(j), 0, 0, 0), (0, 10, 50, 0, 0)])),
                                    b'\xff\xe1\x00\x20 hdrgm:Version="1.0" xxxxxxxxx'))

    # ---- handcrafted structure variants
    for key in (('RGB', 33, 31), ('L', 17, 9), ('CMYK', 7, 5)):
        im = make_image(key[0], key[1], key[2], 1, rng)
        prog = save_bytes(im, progressive=True)
        units = scans(prog)
        is_sos = [prog[a + 1] == 0xDA for a, b in units]
        nsos = sum(is_sos)
        name = '-'.join(map(str, key))

        def build(keep_sos, prog=prog, units=units, is_sos=is_sos):
            body = prog[:2]
            k = 0
            for (a, b), flag in zip(units, is_sos):
                if flag:
                    if k in keep_sos:
                        body += prog[a:b]
                    k += 1
                else:
                    body += prog[a:b]
            return body + b'\xff\xd9'
        # only the first scans (DC first, then some AC bands)
        for keep in (1, 2, 3, 4, nsos - 1):
            add(f'prog-keep{keep}-{name}', build(set(range(keep))))
        # drop single scans
        for drop in range(1, min(nsos, 9)):
            add(f'prog-drop{drop}-{name}', build(set(range(nsos)) - {drop}))
        add(f'prog-dc-and-last-{name}', build({0, nsos - 1}))
        # truncated scans with EOI appended
        for frac in (0.3, 0.6, 0.9):
            cut = int(len(prog) * frac)
            add(f'prog-trunc-eoi{frac}-{name}', prog[:cut] + b'\xff\xd9')
    # baseline with appended EOI after truncation
    for key in (('RGB', 33, 31), ('L', 33, 31), ('CMYK', 17, 9)):
        j = base_files[key]
        name = '-'.join(map(str, key))
        for frac in (0.5, 0.8, 0.95):
            cut = int(len(j) * frac)
            add(f'base-trunc-eoi{frac}-{name}', j[:cut] + b'\xff\xd9')
    # truncations without EOI
    j = base_files[('RGB', 33, 31)]
    for cut in (0, 1, 2, 3, 4, 10, 20, 100, 200, 300, 400, len(j) - 200, len(j) - 20, len(j) - 9,
                len(j) - 4, len(j) - 3, len(j) - 2, len(j) - 1):
        if 0 <= cut <= len(j):
            add(f'trunc-{cut}', j[:cut])
    p = save_bytes(make_image('RGB', 33, 31, 0, rng), progressive=True)
    for frac in (0.2, 0.5, 0.99):
        add(f'trunc-prog-{frac}', p[:int(len(p) * frac)])
    add('trunc-prog-noeoi', p[:-2])
    # odd but valid structures
    j = base_files[('RGB', 17, 9)]
    segs, sos_end = segments(j)
    add('fill-ff', j[:2] + b'\xff\xff\xff' + j[2:])
    add('junk-between', j[:20] + b'\x00\x01junk' + j[20:])
    add('trailing-data', j + b'trailing garbage')
    add('double-eoi', j + b'\xff\xd9')
    add('tables-only-prefix', b'\xff\xd8' + b''.join(j[a:b] for m, a, b in segs if m in (0xDB, 0xC4)) + b'\xff\xd9' + j)
    add('com-before-sof', insert_after_soi(j, b'\xff\xfe\x00\x05abc'))
    add('app15', insert_after_soi(j, b'\xff\xef\x00\x06abcd'))
    add('rst-marker-in-header', insert_after_soi(j, b'\xff\xd0'))
    add('tem-marker', insert_after_soi(j, b'\xff\x01'))
    add('dnl-marker', insert_after_soi(j, b'\xff\xdc\x00\x04\x00\x09'))
    add('jfif-short', insert_after_soi(j[:2] + j[20:], b'\xff\xe0\x00\x08JFIF\x00\x01'))
    add('jfif-v2', j[:2] + b'\xff\xe0\x00\x10JFIF\x00\x02\x01\x02\x00\x48\x00\x48\x00\x00' + j[20:])
    add('jfif-cm', j[:2] + b'\xff\xe0\x00\x10JFIF\x00\x01\x02\x02\x00\x48\x00\x30\x00\x00' + j[20:])
    add('jfif-thumb', j[:2] + b'\xff\xe0\x00\x13JFIF\x00\x01\x02\x01\x00\x48\x00\x48\x01\x01abc' + j[20:])
    add('adobe-short', insert_after_soi(j, b'\xff\xee\x00\x05Ad'))
    add('adobe-noxform', insert_after_soi(j, b'\xff\xee\x00\x0dAdobe\x00\x64\x00\x00\x00\x00'))
    add('photoshop', insert_after_soi(j, b'\xff\xed\x00\x2aPhotoshop 3.0\x008BIM\x03\xed\x00\x00\x00\x00\x00\x10'
                                         b'\x00\x48\x00\x00\x00\x01\x00\x01\x00\x48\x00\x00\x00\x01\x00\x01'))
    add('photoshop-trunc', insert_after_soi(j, b'\xff\xed\x00\x16Photoshop 3.0\x008BIM\x03\xed'))
    add('photoshop-trunc2', insert_after_soi(j, b'\xff\xed\x00\x18Photoshop 3.0\x008BIM\x03\xed\x05'))
    add('icc-wrongcount', insert_after_soi(j, b'\xff\xe2\x00\x14ICC_PROFILE\x00\x01\x02abcd'))
    add('icc-short', insert_after_soi(j, b'\xff\xe2\x00\x0fICC_PROFILE\x00\x01'))
    add('icc-two-unsorted', insert_after_soi(j, b'\xff\xe2\x00\x13ICC_PROFILE\x00\x02\x02def'
                                                b'\xff\xe2\x00\x13ICC_PROFILE\x00\x01\x02abc'))
    add('exif-twice', insert_after_soi(j, b'\xff\xe1\x00\x0cExif\x00\x00II*\x00' + b'\xff\xe1\x00\x0cExif\x00\x00\x08\x00\x00\x00'))
    add('flashpix', insert_after_soi(j, b'\xff\xe2\x00\x09FPXR\x00ab'))
    # Adobe transform variants on 3- and 4-component images
    for t in (0, 1, 2, 7):
        add(f'adobe{t}-rgb', insert_after_soi(j[:2] + j[20:], b'\xff\xee\x00\x0eAdobe\x00\x64\x00\x00\x00\x00' + bytes([t])))
    jc = base_files[('CMYK', 17, 9)]
    sc_, _ = segments(jc)
    adobe = [s for s in sc_ if s[0] == 0xEE][0]
    for t in (0, 1, 2, 9):
        add(f'adobe{t}-cmyk', jc[:adobe[1]] + b'\xff\xee\x00\x0eAdobe\x00\x64\x00\x00\x00\x00' + bytes([t]) + jc[adobe[2]:])
    add('cmyk-noadobe', jc[:adobe[1]] + jc[adobe[2]:])
    # component ids
    sof = [s for s in segs if s[0] == 0xC0][0]
    nojfif = j[:2] + j[20:]
    d = bytearray(nojfif)
    sofp = sof[1] - 18
    for ids, nm in (((82, 71, 66), 'rgbids'), ((5, 6, 7), 'oddids')):
        d2 = bytearray(d)
        for k, cid in enumerate(ids):
            d2[sofp + 10 + 3 * k] = cid
        # scan header component ids
        sos = [s for s in segments(bytes(d2))[0] if s[0] == 0xDA][0]
        for k, cid in enumerate(ids):
            d2[sos[1] + 5 + 2 * k] = cid
        add(f'ids-{nm}', bytes(d2))
    # SOF variants: SOF1, SOF2 header on baseline data, SOF3 (lossless), 12-bit, unsupported
    for m in (0xC1, 0xC2, 0xC3, 0xC5, 0xC9, 0xCA, 0xCB, 0xCD, 0xDE):
        d2 = bytearray(j)
        d2[sof[1] + 1] = m
        add(f'sof-{m:02x}', bytes(d2))
    d2 = bytearray(j)
    d2[sof[1] + 4] = 12
    add('sof-12bit', bytes(d2))
    d2 = bytearray(j)
    d2[sof[1] + 9] = 2
    add('sof-2layers', bytes(d2))
    for hv in (0x11, 0x12, 0x21, 0x22, 0x31, 0x13, 0x41, 0x44, 0x05, 0x50):
        d2 = bytearray(j)
        d2[sof[1] + 11] = hv
        add(f'samp-y{hv:02x}', bytes(d2))
        d2 = bytearray(j)
        d2[sof[1] + 14] = hv
        add(f'samp-cb{hv:02x}', bytes(d2))
    for wh in ((0, 9), (17, 0), (16, 9), (18, 9), (17, 8), (17, 10), (65535, 9)):
        d2 = bytearray(j)
        d2[sof[1] + 5:sof[1] + 9] = struct.pack('>HH', wh[1], wh[0])
        add(f'size-{wh[0]}x{wh[1]}', bytes(d2))
    # DQT / DHT errors
    dqt = [s for s in segs if s[0] == 0xDB][0]
    d2 = bytearray(j)
    d2[dqt[1] + 4] = 0x04
    add('dqt-badindex', bytes(d2))
    d2 = bytearray(j)
    d2[dqt[1] + 4] = 0x10
    add('dqt-prec16', bytes(d2))
    d2 = bytearray(j)
    d2[dqt[1] + 3] -= 1
    add('dqt-badlen', bytes(d2))
    dht = [s for s in segs if s[0] == 0xC4]
    d2 = bytearray(j)
    d2[dht[0][1] + 4] = 0x05
    add('dht-badindex', bytes(d2))
    d2 = bytearray(j)
    d2[dht[0][1] + 5] = 0x03
    add('dht-overfull', bytes(d2))
    nodht = b''.join(j[a:b] for m, a, b in segs if m != 0xC4)
    add('dht-missing-std', j[:2] + nodht + j[sos_end:])
    # restart markers
    jr = save_bytes(make_image('RGB', 33, 31, 0, rng), restart_marker_blocks=1)
    rsts = [i for i in range(len(jr) - 1) if jr[i] == 0xFF and 0xD0 <= jr[i + 1] <= 0xD7]
    for k, i in enumerate(rsts[:4]):
        d2 = bytearray(jr)
        d2[i + 1] = 0xD0 + ((d2[i + 1] - 0xD0 + 1 + k) & 7)
        add(f'rst-wrong{k}', bytes(d2))
    d2 = bytearray(jr)
    del d2[rsts[2]:rsts[2] + 2]
    add('rst-missing', bytes(d2))
    d2 = bytearray(jr)
    d2[rsts[1] + 1] = 0xC4
    add('rst-other-marker', bytes(d2))
    d2 = bytearray(jr)
    d2[rsts[1]:rsts[1]] = b'\x12\x34'
    add('rst-garbage-before', bytes(d2))
    # second scan in a baseline file; EOI before SOS; SOS before SOF
    add('two-sos', j[:-2] + j[sos[1]:])
    add('eoi-in-header', j[:sof[1]] + b'\xff\xd9' + j[sof[1]:])
    add('sos-first', j[:2] + j[sos[1]:sos[2]] + j[2:])
    add('no-sos', j[:sos[1]] + b'\xff\xd9')
    add('no-sof', j[:sof[1]] + j[sof[2]:])
    add('unknown-marker', insert_after_soi(j, b'\xff\x02\x00\x04ab'))
    add('jpg-marker', insert_after_soi(j, b'\xff\xc8'))
    add('dhp-marker', insert_after_soi(j, b'\xff\xde\x00\x06abcd'))
    add('exp-marker', insert_after_soi(j, b'\xff\xdf\x00\x03a'))
    add('jpg13', insert_after_soi(j, b'\xff\xfd'))
    add('ff00-in-header', insert_after_soi(j, b'\xff\x00'))
    add('not-soi-after', b'\xff\xd8\xff' + j[3:])
    add('only-soi', b'\xff\xd8\xff')
    add('soi-twice', insert_after_soi(j, b'\xff\xd8'))
    add('dri-badlen', insert_after_soi(j, b'\xff\xdd\x00\x05\x00\x01\x00'))
    add('app-len-short', insert_after_soi(j, b'\xff\xe3\x00\x01'))
    add('app-len-past-end', j[:2] + b'\xff\xe3\x7f\xff' + j[2:100])

    # ---- mutations of entropy-coded data
    for key in (('RGB', 33, 31), ('L', 33, 31), ('CMYK', 17, 9)):
        j = base_files[key]
        segs, sos_end = segments(j)
        name = '-'.join(map(str, key))
        for k in range(12):
            d2 = bytearray(j)
            pos = rng.randrange(sos_end, len(j) - 2)
            d2[pos] ^= 1 << rng.randrange(8)
            add(f'flip-{name}-{k}', bytes(d2))
        for k in range(4):
            d2 = bytearray(j)
            pos = rng.randrange(sos_end, len(j) - 2)
            d2[pos:pos + 3] = b'\xff\xff\xff'
            add(f'ffff-{name}-{k}', bytes(d2))
    for key in (('RGB', 33, 31), ('L', 17, 9)):
        p = save_bytes(make_image(key[0], key[1], key[2], 0, rng), progressive=True)
        segs, sos_end = segments(p)
        name = '-'.join(map(str, key))
        for k in range(10):
            d2 = bytearray(p)
            pos = rng.randrange(sos_end, len(p) - 2)
            d2[pos] ^= 1 << rng.randrange(8)
            add(f'pflip-{name}-{k}', bytes(d2))
    # huge DC differences (16-bit wrap in the IDCT)
    for q in (1, 100):
        im = make_image('L', 33, 31, 2, rng)
        add(f'L-extreme-q{q}', save_bytes(im, qtables=[[q * 3 + 200] + [255] * 63]))

    # ---- arithmetic coding
    def blocks_random(seed, amp, ac_count):
        r = random.Random(seed)
        cache = {}

        def f(ci, by, bx):
            key = (ci, by, bx)
            if key not in cache:
                b = [0] * 64
                b[0] = r.randrange(-amp, amp + 1)
                for _ in range(ac_count):
                    b[ZIGZAG[r.randrange(1, 64)]] = r.randrange(-amp // 2, amp // 2 + 1)
                cache[key] = b
            return cache[key]
        return f

    for (w, h, nc, samp, prog, rst, amp) in (
        (8, 8, 1, None, False, 0, 20),
        (17, 9, 1, None, False, 0, 60),
        (17, 9, 3, None, False, 0, 30),
        (33, 31, 3, [(2, 2), (1, 1), (1, 1)], False, 0, 30),
        (33, 31, 3, [(2, 1), (1, 1), (1, 1)], False, 2, 30),
        (17, 9, 1, None, True, 0, 40),
        (33, 31, 3, [(2, 2), (1, 1), (1, 1)], True, 0, 30),
        (17, 9, 3, None, False, 3, 300),
        (16, 16, 4, None, False, 0, 30),
        (9, 9, 1, None, False, 0, 1000),
    ):
        data = arith_jpeg(w, h, nc, blocks_random(w * h + nc, amp, 6), progressive=prog, samp=samp,
                          restart=rst, adobe=(0 if nc == 4 else None))
        name = f'arith-{w}x{h}-{nc}-{"p" if prog else "s"}-r{rst}-a{amp}'
        add(name, data)
        add(name + '-trunc', data[:len(data) * 2 // 3])
        add(name + '-trunc-eoi', data[:len(data) * 2 // 3] + b'\xff\xd9')
    add('arith-dac', arith_jpeg(17, 9, 1, blocks_random(5, 40, 8), dac=[(0, 0x52), (16, 9)]))
    add('arith-dac-bad', arith_jpeg(17, 9, 1, blocks_random(5, 40, 8), dac=[(0, 0x25)]))
    # arithmetic data larger than one block of Pillow's reader (64 KiB)
    big = arith_jpeg(256, 256, 1, blocks_random(9, 400, 40))
    add('arith-big', big)
    bigp = arith_jpeg(256, 256, 1, blocks_random(9, 400, 40), progressive=True)
    add('arith-big-prog', bigp)
    # baseline data read with the arithmetic decoder
    j = base_files[('RGB', 33, 31)]
    segs, sos_end = segments(j)
    sof = [s for s in segs if s[0] == 0xC0][0]
    d2 = bytearray(j)
    d2[sof[1] + 1] = 0xC9
    add('huff-as-arith', bytes(d2))

    # arithmetic data that crosses the end of the first 64 KiB block (JERR_CANT_SUSPEND under
    # Pillow), and the same after a header that makes the decoder suspend first
    big2 = arith_jpeg(400, 400, 1, blocks_random(11, 400, 40))
    add('arith-big2', big2)
    small = arith_jpeg(64, 64, 1, blocks_random(12, 400, 40))
    for pad in (60000, 64000, 65400, 66000, 70000, 140000):
        seg = b''
        rest = pad
        while rest > 0:
            n = min(rest, 65533)
            seg += b'\xff\xef' + struct.pack('>H', n + 2) + bytes(n)
            rest -= n
        add(f'arith-pad{pad}', small[:2] + seg + small[2:])
    smallp = arith_jpeg(64, 64, 3, blocks_random(13, 300, 30), progressive=True)
    for pad in (63000, 64500, 65000):
        add(f'arith-prog-pad{pad}', smallp[:2] + b'\xff\xef' + struct.pack('>H', pad + 2) + bytes(pad) + smallp[2:])

    # ---- lossless JPEG
    for pred in range(1, 8):
        add(f'lossless-L-p{pred}', lossless_jpeg(13, 9, 1, pred, seed=pred))
        add(f'lossless-RGB-p{pred}', lossless_jpeg(9, 7, 3, pred, seed=pred + 10))
    for al in (1, 3, 7):
        add(f'lossless-L-al{al}', lossless_jpeg(13, 9, 1, 4, al=al, seed=al))
    add('lossless-L-al8', lossless_jpeg(5, 5, 1, 1, al=8))
    add('lossless-p0', lossless_jpeg(5, 5, 1, 0))
    add('lossless-p8', lossless_jpeg(5, 5, 1, 8))
    add('lossless-RGB-sep', lossless_jpeg(9, 7, 3, 2, interleaved=False, seed=3))
    add('lossless-RGB-jfif', lossless_jpeg(9, 7, 3, 1, jfif=True))
    add('lossless-RGB-adobe0', lossless_jpeg(9, 7, 3, 1, adobe=0))
    add('lossless-RGB-adobe1', lossless_jpeg(9, 7, 3, 1, adobe=1))
    add('lossless-CMYK', lossless_jpeg(6, 5, 4, 5, adobe=0))
    add('lossless-YCCK', lossless_jpeg(6, 5, 4, 5, adobe=2))
    add('lossless-RGB-samp', lossless_jpeg(9, 7, 3, 1, samp=[(2, 2), (1, 1), (1, 1)]))
    add('lossless-RGB-samp21', lossless_jpeg(9, 7, 3, 6, samp=[(2, 1), (1, 1), (1, 1)]))
    add('lossless-RGB-samp-sep', lossless_jpeg(9, 7, 3, 7, samp=[(2, 2), (1, 1), (1, 1)], interleaved=False))
    add('lossless-L-samp22', lossless_jpeg(9, 7, 1, 7, samp=[(2, 2)]))
    add('lossless-L-rst', lossless_jpeg(13, 9, 1, 4, restart=13))
    add('lossless-L-rst2', lossless_jpeg(13, 9, 1, 6, restart=26))
    add('lossless-L-rstbad', lossless_jpeg(13, 9, 1, 4, restart=5))
    add('lossless-RGB-rst', lossless_jpeg(9, 7, 3, 4, restart=9))
    add('lossless-L-big', lossless_jpeg(200, 150, 1, 1, seed=5))
    ll = lossless_jpeg(33, 31, 1, 4, seed=9)
    add('lossless-trunc', ll[:len(ll) // 2])
    add('lossless-trunc-eoi', ll[:len(ll) // 2] + b'\xff\xd9')
    for k in range(6):
        d2 = bytearray(ll)
        pos = rng.randrange(40, len(ll) - 2)
        d2[pos] ^= 1 << rng.randrange(8)
        add(f'lossless-flip{k}', bytes(d2))
    llr = lossless_jpeg(33, 31, 3, 4, seed=9, restart=33, samp=[(1, 2), (1, 1), (1, 1)])
    add('lossless-rst-samp12', llr)
    add('lossless-rst-trunc-eoi', llr[:len(llr) * 2 // 3] + b'\xff\xd9')

    # ---- big Huffman images crossing Pillow's 64 KiB read blocks
    imb = make_image('RGB', 192, 192, 0, rng)
    jb = save_bytes(imb, quality=100)
    add('big-baseline', jb)
    add('big-baseline-trunc', jb[:len(jb) * 2 // 3])
    add('big-baseline-trunc-eoi', jb[:len(jb) * 2 // 3] + b'\xff\xd9')
    jp = save_bytes(imb, quality=100, progressive=True)
    add('big-prog', jp)
    add('big-prog-trunc', jp[:len(jp) * 3 // 4])
    jr = save_bytes(make_image('L', 192, 192, 0, rng), quality=100, restart_marker_rows=1)
    add('big-rst', jr)
    add('big-rst-trunc', jr[:len(jr) - 3000])
    add('big-app-skip', jb[:2] + b'\xff\xe5\xff\xff' + bytes(65533) + b'\xff\xe5\xff\xff' + bytes(65533) + jb[2:])

    # ---- files from this machine
    for k, data in enumerate(machine_jpegs()):
        add(f'machine-{k}', data)

    # ---- save vectors
    def add_save(name, im, fmt='JPEG', **params):
        rec = {'name': name, 'mode': im.mode, 'size': list(im.size), 'pixels': im.tobytes().hex(),
               'format': fmt, 'params': {k: v for k, v in params.items()}}
        c = im.info.get('comment')
        if c is not None:
            rec['comment'] = {'hex': c.hex()} if isinstance(c, bytes) else {'text': c}
        try:
            rec['expected'] = save_bytes(im, fmt, **params).hex()
        except Exception as e:
            rec['error'] = err_text(e)
        save.append(rec)

    for mode in ('L', 'RGB', 'CMYK', 'RGBX', 'YCbCr', '1'):
        for (w, h) in SIZES:
            im = make_image(mode, w, h, (w + h) % 4, rng)
            add_save(f'{mode}-{w}x{h}', im)
    for mode in ('RGBA', 'LA', 'P', 'I', 'F'):
        add_save(f'{mode}-error', make_image(mode, 3, 3, 0, rng))
    for q in (1, 10, 50, 90, 95, 100):
        for mode in ('L', 'RGB', 'CMYK'):
            add_save(f'{mode}-q{q}', make_image(mode, 17, 9, 0, rng), quality=q)
    for ss in (0, 1, 2):
        for (w, h) in ((7, 5), (17, 9), (33, 31), (1, 1), (2, 3)):
            add_save(f'RGB-ss{ss}-{w}x{h}', make_image('RGB', w, h, 3, rng), subsampling=ss)
    for mode in ('L', 'CMYK', 'YCbCr', 'RGBX', '1'):
        for ss in (0, 1, 2):
            for (w, h) in ((7, 5), (17, 9), (33, 31)):
                add_save(f'{mode}-ss{ss}-{w}x{h}', make_image(mode, w, h, 0, rng), subsampling=ss)
    for q in (5, 33, 66, 99):
        add_save(f'RGB-q{q}-ss1', make_image('RGB', 33, 31, 0, rng), quality=q, subsampling=1)
    im = make_image('RGB', 9, 9, 1, rng)
    im.info['comment'] = b'a comment'
    add_save('comment-bytes', im)
    im = make_image('L', 9, 9, 1, rng)
    im.info['comment'] = 'text comment \u00e9'
    add_save('comment-text', im)
    im = make_image('RGB', 9, 9, 1, rng)
    im.info['comment'] = b''
    add_save('comment-empty', im)
    im = make_image('RGB', 9, 9, 1, rng)
    add_save('mpo-single', im, 'MPO')
    im = make_image('L', 64, 64, 0, rng)
    add_save('L-64', im)
    im = make_image('RGB', 48, 40, 3, rng)
    add_save('RGB-48x40', im)
    # round trip: decode a JPEG and save it again (info passes the comment through)
    src = Image.open(io.BytesIO(save_bytes(make_image('RGB', 17, 9, 0, rng), comment=b'kept')))
    src.load()
    add_save('roundtrip-comment', src)

    os.makedirs(CORE, exist_ok=True)
    for fname, recs in (('image_jpeg.jsonl', dec), ('image_jpeg_save.jsonl', save)):
        path = os.path.join(CORE, fname)
        with open(path, 'w', encoding='utf-8', newline='\n') as f:
            for r in recs:
                f.write(json.dumps(r, sort_keys=True) + '\n')
        print(fname, len(recs), os.path.getsize(path))


if __name__ == '__main__':
    main()
