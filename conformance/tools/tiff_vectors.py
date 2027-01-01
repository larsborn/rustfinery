"""
Differential vectors for the TIFF, SGI, SUN and XBM plugins of `rustfinery::image`.

Writes `conformance/core/tiff_open.jsonl` (decoding, with multi-page frames and the pixels that
Pillow keeps after a failed load), `conformance/core/tiff_save.jsonl` (an image opened from a file
and saved again, as `imgto` does) and `conformance/core/tiff_other.jsonl` (SGI, SUN, XBM).

Run with the oracle interpreter: oracle/.venv/Scripts/python.exe -I conformance/tools/tiff_vectors.py
"""
from __future__ import annotations

import hashlib
import io
import json
import random
import struct
import sys
import warnings
import zlib
from pathlib import Path

import PIL.Image as Image
from refinery.lib.structures import MemoryFile

warnings.simplefilter('ignore')

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / 'core'
rng = random.Random(0x71FF)


# ---------------------------------------------------------------------------------------------
# records


def pixdump(im: Image.Image) -> str:
    mode = im.mode
    flat = mode in ('1', 'L', 'P', 'I', 'F') or mode.startswith('I;16')
    data = list(im.get_flattened_data()) if flat else list(im.getdata())
    if mode in ('1', 'L', 'P'):
        return bytes(data).hex()
    if mode.startswith('I;16'):
        return b''.join(v.to_bytes(2, 'little') for v in data).hex()
    if mode == 'I':
        return b''.join(struct.pack('<i', v) for v in data).hex()
    if mode == 'F':
        return b''.join(struct.pack('<f', v) for v in data).hex()
    return bytes(b for px in data for b in px).hex()


def describe(im: Image.Image) -> dict:
    pixels = pixdump(im)
    if len(pixels) > 200000:
        pixels = 'sha256:' + hashlib.sha256(bytes.fromhex(pixels)).hexdigest()
    d = {'mode': im.mode, 'size': list(im.size), 'pixels': pixels}
    if im.mode in ('P', 'PA'):
        pal = im.im.getpalette('RGB', 'RGB') if im.im.getpalettemode() else b''
        d['palette'] = bytes(pal).hex()
    comp = im.info.get('compression')
    if isinstance(comp, str):
        d['compression'] = comp
    return d


def decode(data: bytes, frames: bool = True) -> dict:
    rec = {'input': data.hex()}
    try:
        im = Image.open(MemoryFile(data, output=bytes))
    except BaseException as e:
        rec['error'] = type(e).__name__
        return rec
    rec['format'] = im.format
    try:
        im.load()
    except BaseException as e:
        rec['error'] = type(e).__name__
        try:
            im.load()
            rec['partial'] = describe(im)
        except BaseException:
            rec['partial'] = None
        return rec
    rec.update(describe(im))
    if frames and im.format == 'TIFF':
        try:
            n = im.n_frames
        except BaseException as e:
            rec['n_frames_error'] = type(e).__name__
            return rec
        rec['n_frames'] = n
        if n > 1:
            out = []
            for k in range(1, min(n, 6)):
                try:
                    im.seek(k)
                    im.load()
                    out.append(describe(im))
                except BaseException as e:
                    out.append({'error': type(e).__name__})
                    break
            rec['frames'] = out
    return rec


def resave(data: bytes, fmt: str) -> dict | None:
    try:
        im = Image.open(MemoryFile(data, output=bytes))
        im.load()
    except BaseException:
        return None
    rec = {'source': data.hex(), 'format': fmt}
    out = io.BytesIO()
    try:
        im.save(out, fmt)
    except BaseException as e:
        rec['error'] = type(e).__name__
        return rec
    rec['output'] = out.getvalue().hex()
    return rec


# ---------------------------------------------------------------------------------------------
# synthetic images


def content(mode: str, size: tuple[int, int], kind: int) -> Image.Image:
    w, h = size
    bands = len(Image.new(mode, (1, 1)).getbands())
    if mode == '1':
        im = Image.new('L', size)
        im.putdata([255 if (rng.random() < 0.5 if kind == 0 else ((x // 3 + y // 2) % 2)) else 0
                    for y in range(h) for x in range(w)])
        return im.convert('1', dither=Image.Dither.NONE)
    if mode in ('I;16', 'I;16B', 'I;16L'):
        im = Image.new(mode, size)
        im.putdata([(rng.randrange(65536) if kind == 0 else (x * 900 + y * 37) % 65536) for y in range(h) for x in range(w)])
        return im
    if mode == 'I':
        im = Image.new('I', size)
        im.putdata([(rng.randrange(-2**31, 2**31) if kind == 0 else x * 100000 - y * 7) for y in range(h) for x in range(w)])
        return im
    if mode == 'F':
        im = Image.new('F', size)
        im.putdata([(rng.uniform(-1e6, 1e6) if kind == 0 else x * 0.5 - y * 1.25) for y in range(h) for x in range(w)])
        return im
    if mode in ('P', 'PA'):
        im = Image.new(mode, size)
        pal = [rng.randrange(256) for _ in range(768)]
        im.putpalette(pal)
        if mode == 'P':
            im.putdata([(rng.randrange(256) if kind == 0 else (x + y) % 16) for y in range(h) for x in range(w)])
        else:
            im.putdata([((rng.randrange(256), rng.randrange(256)) if kind == 0 else ((x + y) % 16, x * 20 % 256))
                        for y in range(h) for x in range(w)])
        return im
    im = Image.new(mode, size)
    if bands == 1:
        im.putdata([(rng.randrange(256) if kind == 0 else (x * 13 + y * 7) % 256) for y in range(h) for x in range(w)])
    else:
        im.putdata([tuple((rng.randrange(256) if kind == 0 else (x * (b + 3) + y * 11 * b) % 256) for b in range(bands))
                    for y in range(h) for x in range(w)])
    return im


MODES = ['1', 'L', 'P', 'PA', 'LA', 'RGB', 'RGBA', 'RGBX', 'CMYK', 'I;16', 'I;16B', 'I', 'F', 'YCbCr', 'LAB']
SIZES = [(1, 1), (3, 5), (17, 9), (40, 23)]


def pillow_tiffs():
    items = []
    for mode in MODES:
        for size in SIZES:
            for kind in (0, 1):
                if kind == 0 and size == (40, 23) and mode not in ('1', 'L', 'RGB'):
                    continue
                im = content(mode, size, kind)
                comps = [None, 'tiff_lzw', 'packbits', 'tiff_adobe_deflate']
                if mode == '1':
                    comps += ['group4', 'group3', 'tiff_ccitt']
                for comp in comps:
                    for extra in ({}, {'strip_size': 64}, {'tiffinfo': {317: 2}}, {'dpi': (72, 150)}):
                        if extra and (size == (1, 1) or kind == 0):
                            continue
                        if 'tiffinfo' in extra and comp not in ('tiff_lzw', 'tiff_adobe_deflate'):
                            continue
                        buf = io.BytesIO()
                        try:
                            im.save(buf, 'TIFF', compression=comp, **extra)
                        except BaseException:
                            continue
                        tag = '_'.join(str(x) for x in (mode.replace(';', ''), size[0], size[1], kind, comp, *extra.keys()))
                        items.append((F'pil_{tag}', buf.getvalue()))
    # multi-page
    for comp in (None, 'tiff_lzw', 'packbits'):
        frames = [content(m, s, 1) for m, s in (('RGB', (5, 4)), ('L', (3, 7)), ('P', (6, 2)), ('1', (9, 3)))]
        buf = io.BytesIO()
        frames[0].save(buf, 'TIFF', save_all=True, append_images=frames[1:], compression=comp)
        items.append((F'pil_multi_{comp}', buf.getvalue()))
    # orientation and other tags
    for o in range(1, 9):
        buf = io.BytesIO()
        content('RGB', (5, 3), 1).save(buf, 'TIFF', tiffinfo={274: o})
        items.append((F'pil_orient{o}', buf.getvalue()))
        buf = io.BytesIO()
        content('L', (4, 6), 1).save(buf, 'TIFF', tiffinfo={274: o}, compression='tiff_lzw')
        items.append((F'pil_orient{o}_lzw', buf.getvalue()))
    buf = io.BytesIO()
    content('L', (6, 4), 1).save(buf, 'TIFF', description='a description', software='rf', artist='me')
    items.append(('pil_strings', buf.getvalue()))
    buf = io.BytesIO()
    content('RGB', (6, 4), 1).save(buf, 'TIFF', icc_profile=b'ICC-profile-bytes' * 3)
    items.append(('pil_icc', buf.getvalue()))
    buf = io.BytesIO()
    content('RGB', (6, 4), 1).save(buf, 'TIFF', icc_profile=b'ICC-profile-bytes' * 3, compression='tiff_lzw')
    items.append(('pil_icc_lzw', buf.getvalue()))
    return items


# ---------------------------------------------------------------------------------------------
# hand-written TIFF files


def tiff_file(le: bool, tags: list[tuple[int, int, list | bytes]], blobs: bytes = b'', data_first: bool = True) -> bytes:
    """tags: (tag, type, values); values for types 1/2/7 are bytes. Offsets of strips are given as
    values relative to the data area through the special type -1 (LONG, data-relative)."""
    e = '<' if le else '>'
    fmt = {1: 'B', 3: 'H', 4: 'L', 5: 'L', 6: 'b', 8: 'h', 9: 'l', 11: 'f', 12: 'd', 16: 'Q'}
    head = (b'II' if le else b'MM') + struct.pack(e + 'HL', 42, 0)
    data_off = 8
    ifd_off = data_off + len(blobs)
    ifd_off += ifd_off & 1
    entries = []
    extra = b''
    n = len(tags)
    extra_off = ifd_off + 2 + 12 * n + 4
    for tag, typ, values in sorted(tags, key=lambda t: t[0]):
        rel = typ == -1
        if rel:
            typ = 4
            values = [v + data_off for v in values]
        if typ in (1, 2, 7) and isinstance(values, (bytes, bytearray)):
            raw = bytes(values)
            count = len(raw)
        elif typ in (5, 10):
            raw = b''.join(struct.pack(e + ('LL' if typ == 5 else 'll'), *v) for v in values)
            count = len(values)
        else:
            raw = b''.join(struct.pack(e + fmt[typ], v) for v in values)
            count = len(values)
        if len(raw) <= 4:
            entries.append(struct.pack(e + 'HHL', tag, typ, count) + raw.ljust(4, b'\0'))
        else:
            entries.append(struct.pack(e + 'HHLL', tag, typ, count, extra_off + len(extra)))
            extra += raw + (b'\0' if len(raw) & 1 else b'')
    body = head[:4] + struct.pack(e + 'L', ifd_off) + blobs + (b'\0' if (8 + len(blobs)) & 1 else b'')
    body += struct.pack(e + 'H', n) + b''.join(entries) + struct.pack(e + 'L', 0) + extra
    return body


def packbits(row: bytes) -> bytes:
    out = bytearray()
    i = 0
    while i < len(row):
        run = 1
        while i + run < len(row) and row[i + run] == row[i] and run < 128:
            run += 1
        if run > 1:
            out += bytes([257 - run, row[i]])
            i += run
        else:
            j = i
            while j < len(row) and j - i < 128 and (j + 1 >= len(row) or row[j + 1] != row[j]):
                j += 1
            j = max(j, i + 1)
            out += bytes([j - i - 1]) + row[i:j]
            i = j
    return bytes(out)


def hor_diff(row: bytes, stride: int, width: int = 1, le: bool = True) -> bytes:
    if width == 1:
        out = bytearray(row)
        for i in range(len(row) - 1, stride - 1, -1):
            out[i] = (row[i] - row[i - stride]) & 0xFF
        return bytes(out)
    e = '<' if le else '>'
    f = {2: 'H', 4: 'L'}[width]
    vals = list(struct.unpack(F'{e}{len(row) // width}{f}', row))
    mask = (1 << (8 * width)) - 1
    out = vals[:]
    for i in range(len(vals) - 1, stride - 1, -1):
        out[i] = (vals[i] - vals[i - stride]) & mask
    return struct.pack(F'{e}{len(out)}{f}', *out)


def handmade():
    items = []
    # uncompressed, deflate and packbits with tiles, planar configuration and predictors
    for le in (True, False):
        e = '<' if le else '>'
        for (w, h) in ((5, 3), (20, 17), (33, 16)):
            for spp, photo, extra in ((1, 1, None), (3, 2, None), (4, 2, 2), (2, 1, 2), (4, 5, None)):
                px = bytes(rng.randrange(256) for _ in range(w * h * spp))
                for comp in (1, 8, 32773, 32946):
                    for planar in (1, 2):
                        for tiled in (False, True):
                            if planar == 2 and spp == 1:
                                continue
                            for pred in ((1, 2) if comp in (8, 32946) else (1,)):
                                tags = [(256, 3, [w]), (257, 3, [h]), (258, 3, [8] * spp), (259, 3, [comp]),
                                        (262, 3, [photo]), (277, 3, [spp]), (284, 3, [planar])]
                                if extra is not None:
                                    tags.append((338, 3, [extra]))
                                if pred != 1:
                                    tags.append((317, 3, [pred]))
                                if tiled:
                                    tw, th = 16, 16
                                else:
                                    tw, th = w, rng.choice([1, 2, h])
                                chunks = []
                                planes = range(spp) if planar == 2 else [None]
                                for p in planes:
                                    for ty in range(0, h, th):
                                        for tx in range(0, w, tw):
                                            rows = []
                                            for y in range(ty, ty + th):
                                                if not tiled and y >= h:
                                                    break
                                                row = bytearray()
                                                for x in range(tx, tx + tw):
                                                    if y < h and x < w:
                                                        pix = px[(y * w + x) * spp:(y * w + x + 1) * spp]
                                                    else:
                                                        pix = bytes(spp)
                                                    row += pix if p is None else pix[p:p + 1]
                                                row = bytes(row)
                                                if pred == 2:
                                                    row = hor_diff(row, spp if p is None else 1)
                                                rows.append(row)
                                            raw = b''.join(rows)
                                            if comp in (8, 32946):
                                                raw = zlib.compress(raw)
                                            elif comp == 32773:
                                                raw = b''.join(packbits(r) for r in rows)
                                            chunks.append(raw)
                                offs, pos = [], 0
                                for c in chunks:
                                    offs.append(pos)
                                    pos += len(c)
                                counts = [len(c) for c in chunks]
                                if tiled:
                                    tags += [(322, 3, [tw]), (323, 3, [th]), (324, -1, offs), (325, 4, counts)]
                                else:
                                    tags += [(278, 3, [th]), (273, -1, offs), (279, 4, counts)]
                                f = tiff_file(le, tags, b''.join(chunks))
                                items.append((F'hand_{"le" if le else "be"}_{w}x{h}_s{spp}_c{comp}_p{planar}_t{int(tiled)}_pr{pred}', f))
        # 16-bit samples with and without predictor, deflate
        for spp in (1, 3):
            w, h = 7, 4
            vals = [rng.randrange(65536) for _ in range(w * h * spp)]
            for pred in (1, 2):
                rows = []
                for y in range(h):
                    row = struct.pack(F'{e}{w * spp}H', *vals[y * w * spp:(y + 1) * w * spp])
                    if pred == 2:
                        row = hor_diff(row, spp, 2, le)
                    rows.append(row)
                raw = zlib.compress(b''.join(rows))
                tags = [(256, 3, [w]), (257, 3, [h]), (258, 3, [16] * spp), (259, 3, [8]), (262, 3, [1 if spp == 1 else 2]),
                        (277, 3, [spp]), (278, 3, [h]), (273, -1, [0]), (279, 4, [len(raw)])]
                if pred == 2:
                    tags.append((317, 3, [2]))
                items.append((F'hand16_{"le" if le else "be"}_s{spp}_pr{pred}', tiff_file(le, tags, raw)))
        # float samples with the floating point predictor
        w, h = 6, 3
        fl = [rng.uniform(-100, 100) for _ in range(w * h)]
        rows = []
        for y in range(h):
            row = struct.pack(F'<{w}f', *fl[y * w:(y + 1) * w])
            b = 4
            split = bytearray(len(row))
            for c in range(w):
                for byte in range(b):
                    split[(b - byte - 1) * w + c] = row[b * c + byte]
            rows.append(hor_diff(bytes(split), 1))
        raw = zlib.compress(b''.join(rows))
        tags = [(256, 3, [w]), (257, 3, [h]), (258, 3, [32]), (259, 3, [8]), (262, 3, [1]), (339, 3, [3]),
                (317, 3, [3]), (278, 3, [h]), (273, -1, [0]), (279, 4, [len(raw)])]
        items.append((F'handfp_{"le" if le else "be"}', tiff_file(True, tags, raw)))
    # fill order 2: bit-reversed LZW and packbits strips taken from Pillow files
    for comp in ('tiff_lzw', 'packbits', 'tiff_adobe_deflate', 'group4', None):
        for mode in ('1', 'L'):
            if comp == 'group4' and mode != '1':
                continue
            im = content(mode, (19, 6), 1)
            buf = io.BytesIO()
            im.save(buf, 'TIFF', compression=comp)
            src = Image.open(io.BytesIO(buf.getvalue()))
            t = src.tag_v2
            data = buf.getvalue()
            strips = [data[o:o + n] for o, n in zip(t[273], t[279])]
            rev = [bytes(int(F'{b:08b}'[::-1], 2) for b in s) for s in strips]
            offs, pos = [], 0
            for s in rev:
                offs.append(pos)
                pos += len(s)
            tags = [(256, 3, [19]), (257, 3, [6]), (258, 3, [1 if mode == '1' else 8]), (259, 3, [t[259]]),
                    (262, 3, [t[262]]), (266, 3, [2]), (278, 3, [t[278]]), (273, -1, offs), (279, 4, [len(s) for s in rev])]
            items.append((F'fill2_{mode}_{comp}', tiff_file(True, tags, b''.join(rev))))
    # sample formats and unusual layouts through the raw decoder
    for (bps, fmt_, photo, mode_) in ((16, 2, 1, 'I'), (32, 1, 1, 'I'), (32, 3, 0, 'F'), (12, 1, 1, 'I;16'),
                                      (2, 1, 0, 'L'), (4, 1, 1, 'L'), (2, 1, 3, 'P'), (4, 1, 3, 'P'), (1, 1, 3, 'P'),
                                      (16, 1, 2, 'RGB'), (16, 1, 5, 'CMYK')):
        w, h = 9, 4
        spp = 3 if photo == 2 else 4 if photo == 5 else 1
        row_bytes = (w * bps * spp + 7) // 8
        raw = bytes(rng.randrange(256) for _ in range(row_bytes * h))
        for le in (True, False):
            tags = [(256, 3, [w]), (257, 3, [h]), (258, 3, [bps] * spp), (259, 3, [1]), (262, 3, [photo]), (339, 3, [fmt_] * spp),
                    (277, 3, [spp]), (278, 3, [h]), (273, -1, [0]), (279, 4, [len(raw)])]
            if photo == 3:
                tags.append((320, 3, [rng.randrange(65536) for _ in range(3 << bps)]))
            for fill in (1, 2):
                t2 = tags + ([(266, 3, [2])] if fill == 2 else [])
                items.append((F'raw_{bps}_{fmt_}_{photo}_{"le" if le else "be"}_f{fill}', tiff_file(le, t2, raw)))
    # broken directories for libtiff: missing byte counts, zero byte counts, bad predictor
    w, h = 8, 4
    raw = zlib.compress(bytes(range(32)))
    base = [(256, 3, [w]), (257, 3, [h]), (258, 3, [8]), (259, 3, [8]), (262, 3, [1]), (278, 3, [h]), (273, -1, [0])]
    items.append(('broken_nocounts', tiff_file(True, base, raw)))
    items.append(('broken_zerocount', tiff_file(True, base + [(279, 4, [0])], raw)))
    items.append(('broken_bigcount', tiff_file(True, base + [(279, 4, [len(raw) + 100])], raw)))
    items.append(('broken_pred5', tiff_file(True, base + [(279, 4, [len(raw)]), (317, 3, [5])], raw)))
    items.append(('broken_pred2_4bit', tiff_file(True, [(256, 3, [w]), (257, 3, [h]), (258, 3, [4]), (259, 3, [8]), (262, 3, [1]),
                                                       (278, 3, [h]), (273, -1, [0]), (279, 4, [len(raw)]), (317, 3, [2])], raw)))
    items.append(('broken_rps0', tiff_file(True, [t for t in base if t[0] != 278] + [(278, 3, [0]), (279, 4, [len(raw)])], raw)))
    items.append(('broken_planar3', tiff_file(True, base + [(279, 4, [len(raw)]), (284, 3, [3])], raw)))
    return items


def mutations(name: str, data: bytes):
    yield name, data
    n = len(data)
    if not name.startswith(('pil_', 'hand_', 'fill2', 'raw_')) or rng.random() > 0.3:
        return
    for cut in sorted({n // 2, n - 1, n - 7, 60, 100}):
        if 8 < cut < n:
            yield F'{name}#cut{cut}', data[:cut]
    for _ in range(3):
        pos = rng.randrange(8, n)
        m = bytearray(data)
        m[pos] ^= 1 << rng.randrange(8)
        yield F'{name}#flip{pos}', bytes(m)


# ---------------------------------------------------------------------------------------------
# SGI, SUN, XBM


def sgi_rle_row(vals: list[int], bpc: int) -> bytes:
    out = bytearray()
    i = 0
    put = (lambda v: out.append(v)) if bpc == 1 else (lambda v: out.extend(struct.pack('>H', v)))
    while i < len(vals):
        run = 1
        while i + run < len(vals) and vals[i + run] == vals[i] and run < 127:
            run += 1
        if run > 2:
            put(run)
            put(vals[i])
            i += run
        else:
            j = i
            while j < len(vals) and j - i < 127 and not (j + 2 < len(vals) and vals[j] == vals[j + 1] == vals[j + 2]):
                j += 1
            put(0x80 | (j - i))
            for v in vals[i:j]:
                put(v)
            i = j
    put(0)
    return bytes(out)


def sgi_file(w, h, z, bpc, rle, dim=None):
    dim = dim or (3 if z > 1 else 2)
    head = struct.pack('>hBBHHHHll4s79sxl404s', 474, int(rle), bpc, dim, w, h, z, 0, 255, b'', b'test', 0, b'')
    chans = [[[rng.randrange(256 if bpc == 1 else 65536) if rng.random() < 0.5 else 7 for _ in range(w)] for _ in range(h)] for _ in range(z)]
    if not rle:
        body = b''
        for c in chans:
            for row in c:
                body += bytes(row) if bpc == 1 else struct.pack(F'>{w}H', *row)
        return head + body
    rows = []
    for c in range(z):
        for y in range(h):
            rows.append(sgi_rle_row(chans[c][y], bpc))
    tab = 512 + 8 * len(rows)
    starts, lens, pos = [], [], tab
    for r in rows:
        starts.append(pos)
        lens.append(len(r))
        pos += len(r)
    return head + struct.pack(F'>{len(rows)}L', *starts) + struct.pack(F'>{len(rows)}L', *lens) + b''.join(rows)


def sun_rle(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    while i < len(data):
        run = 1
        while i + run < len(data) and data[i + run] == data[i] and run < 256:
            run += 1
        if run > 2 or data[i] == 0x80:
            if run == 1:
                out += b'\x80\x00'
            else:
                out += bytes([0x80, run - 1, data[i]])
            i += run
        else:
            out.append(data[i])
            i += 1
    return bytes(out)


def sun_file(w, h, depth, ftype, palette=False):
    stride = ((w * depth + 15) // 16) * 2
    data = bytes(rng.choice([0, 0, 0x80, rng.randrange(256)]) for _ in range(stride * h))
    pal = bytes(rng.randrange(256) for _ in range(3 * (1 << min(depth, 8)))) if palette else b''
    body = sun_rle(data) if ftype == 2 else data
    return struct.pack('>8L', 0x59A66A95, w, h, depth, len(body), ftype, 1 if pal else 0, len(pal)) + pal + body


def other_items():
    items = []
    for (w, h) in ((1, 1), (5, 3), (16, 16), (33, 7)):
        for z, bpc in ((1, 1), (3, 1), (4, 1), (1, 2), (3, 2), (4, 2)):
            for rle in (False, True):
                items.append((F'sgi_{w}x{h}_z{z}_b{bpc}_r{int(rle)}', sgi_file(w, h, z, bpc, rle)))
    items.append(('sgi_dim1', sgi_file(7, 1, 1, 1, False, dim=1)))
    items.append(('sgi_badmode', sgi_file(7, 2, 2, 1, False)))
    for mode in ('L', 'RGB', 'RGBA'):
        buf = io.BytesIO()
        content(mode, (9, 5), 1).save(buf, 'SGI')
        items.append((F'sgi_pil_{mode}', buf.getvalue()))
    for (w, h) in ((1, 1), (7, 3), (16, 5)):
        for depth in (1, 4, 8, 24, 32):
            for ftype in (1, 2, 3):
                for pal in ((False, True) if depth in (1, 4, 8) else (False,)):
                    items.append((F'sun_{w}x{h}_d{depth}_t{ftype}_p{int(pal)}', sun_file(w, h, depth, ftype, pal)))
    items.append(('sun_badtype', sun_file(4, 4, 8, 7)))
    items.append(('sun_baddepth', sun_file(4, 4, 16, 1)))
    for (w, h) in ((1, 1), (8, 2), (13, 5), (31, 3)):
        buf = io.BytesIO()
        content('1', (w, h), 0).save(buf, 'XBM')
        items.append((F'xbm_pil_{w}x{h}', buf.getvalue()))
        data = buf.getvalue()
        items.append((F'xbm_comment_{w}x{h}', b'/* a\n comment */\n' + data))
        items.append((F'xbm_hot_{w}x{h}', data.replace(b'static', b'#define im_x_hot 1\n#define im_y_hot 2\nstatic')))
        items.append((F'xbm_upper_{w}x{h}', data.upper().replace(b'#DEFINE', b'#define').replace(b'_WIDTH', b'_width')
                      .replace(b'_HEIGHT', b'_height').replace(b'STATIC CHAR IM_BITS[] = {', b'static char im_bits[] = {')))
    items.append(('xbm_neg', b'#define a_width -3\n#define a_height 2\nstatic char a_bits[] = {\n0x01, 0x02};\n'))
    items.append(('xbm_underscore', b'#define a_width 1_0\n#define a_height 2\nstatic char a_bits[] = {\n0x01,0x02,0x03,0x04};\n'))
    items.append(('xbm_badint', b'#define a_width x3\n#define a_height 2\nstatic char a_bits[] = {\n0x01, 0x02};\n'))
    items.append(('xbm_nobits', b'#define a_width 3\n#define a_height 2\n'))
    items.append(('xbm_short', b'#define a_width 9\n#define a_height 2\nstatic char a_bits[] = {\n0x01, 0x02, 0x0'))
    items.append(('xbm_eofline', b'#define a_width 3\n#define a_height 1\nstatic char a_bits[] = {'))
    return items


def main():
    CORE.mkdir(parents=True, exist_ok=True)
    corpus = pillow_tiffs() + handmade()
    open_records, save_records = [], []
    seen = set()
    for name, data in corpus:
        for vname, vdata in mutations(name, data):
            if vdata in seen:
                continue
            seen.add(vdata)
            rec = decode(vdata)
            rec['name'] = vname
            open_records.append(rec)
            if '#' not in vname and 'error' not in rec:
                for fmt in ('TIFF',):
                    s = resave(vdata, fmt)
                    if s is not None:
                        s['name'] = F'{vname}>{fmt}'
                        save_records.append(s)
    # sources from other formats: TGA with run-length encoding goes through libtiff
    for mode in ('L', 'LA', 'P', 'RGB', 'RGBA'):
        for size in ((1, 1), (4, 3), (30, 9)):
            im = content(mode, size, 1)
            buf = io.BytesIO()
            im.save(buf, 'TGA', compression='tga_rle')
            s = resave(buf.getvalue(), 'TIFF')
            if s is not None:
                s['name'] = F'tga_rle_{mode}_{size[0]}x{size[1]}>TIFF'
                save_records.append(s)
            buf = io.BytesIO()
            im.save(buf, 'PNG')
            for fmt in ('TIFF', 'SGI', 'XBM'):
                s = resave(buf.getvalue(), fmt)
                if s is not None:
                    s['name'] = F'png_{mode}_{size[0]}x{size[1]}>{fmt}'
                    save_records.append(s)
    for mode in ('1', 'I;16', 'I', 'F', 'CMYK', 'YCbCr', 'LAB', 'RGBX', 'PA', 'I;16B'):
        im = content(mode, (7, 5), 1)
        buf = io.BytesIO()
        im.save(buf, 'TIFF')
        for fmt in ('TIFF', 'SGI', 'XBM'):
            s = resave(buf.getvalue(), fmt)
            if s is not None:
                s['name'] = F'raw_{mode}>{fmt}'
                save_records.append(s)
    other = []
    for name, data in other_items():
        for vname, vdata in ([(name, data)] + [(F'{name}#cut{c}', data[:c]) for c in sorted({len(data) // 2, len(data) - 1, 40}) if 0 < c < len(data)]):
            rec = decode(vdata)
            rec['name'] = vname
            other.append(rec)
            if '#' not in vname and 'error' not in rec:
                for fmt in ('SGI', 'XBM', 'TIFF'):
                    s = resave(vdata, fmt)
                    if s is not None:
                        s['name'] = F'{vname}>{fmt}'
                        s['kind'] = 'save'
                        other.append(s)
    for stem, records in (('tiff_open', open_records), ('tiff_save', save_records), ('tiff_other', other)):
        lines = [json.dumps(rec, sort_keys=True) + '\n' for rec in records]
        parts, cur, size = [], [], 0
        for line in lines:
            if size + len(line) > 8_000_000 and cur:
                parts.append(cur)
                cur, size = [], 0
            cur.append(line)
            size += len(line)
        parts.append(cur)
        for old in CORE.glob(F'{stem}*.jsonl'):
            old.unlink()
        for k, part in enumerate(parts):
            fname = F'{stem}.jsonl' if len(parts) == 1 else F'{stem}_{k}.jsonl'
            with open(CORE / fname, 'w', encoding='utf8', newline='\n') as f:
                f.writelines(part)
            print(fname, len(part), (CORE / fname).stat().st_size, file=sys.stderr)


if __name__ == '__main__':
    main()
