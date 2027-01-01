"""
Builds a benign image corpus with Pillow and with a small PNG/BMP/GIF writer of our own, then

- dumps what Pillow decodes (mode, size, pixels, transparency, palette) to
  `conformance/core/image_decode.jsonl`,
- dumps `Image.convert` results to `conformance/core/image_convert.jsonl`,
- writes question files for `ask.py` (units imgdb, stego, imgto, imgtp) to `temp/image/q_*.jsonl`.

Run with the oracle interpreter:

    oracle/.venv/Scripts/python.exe -I conformance/tools/image_vectors.py
"""
from __future__ import annotations

import hashlib
import io
import json
import random
import struct
import sys
import zlib

from pathlib import Path

import PIL.Image as Image

from refinery.lib.structures import MemoryFile

sys.path.insert(0, str(Path(__file__).resolve().parent))

import image_vectors_formats  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent.parent
CORE = ROOT / 'conformance' / 'core'
TEMP = ROOT / 'temp' / 'image'
CORPUS = TEMP / 'corpus'

rng = random.Random(0x1A6E)


# ---------------------------------------------------------------------------------------------
# a PNG writer for every colour type, bit depth, interlace and filter


def chunk(cid: bytes, data: bytes, crc: int | None = None) -> bytes:
    if crc is None:
        crc = zlib.crc32(cid + data) & 0xFFFFFFFF
    return struct.pack('>I', len(data)) + cid + data + struct.pack('>I', crc)


CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
ADAM7 = [(0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2)]


def pack_row(samples: list[int], depth: int) -> bytes:
    if depth == 8:
        return bytes(samples)
    if depth == 16:
        return b''.join(struct.pack('>H', s) for s in samples)
    out = bytearray()
    per = 8 // depth
    for i in range(0, len(samples), per):
        byte = 0
        group = samples[i:i + per]
        for k, s in enumerate(group):
            byte |= s << (8 - depth * (k + 1))
        out.append(byte)
    return bytes(out)


def paeth(a, b, c):
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def filter_row(kind: int, row: bytes, prev: bytes, bpp: int) -> bytes:
    out = bytearray([kind])
    for i, x in enumerate(row):
        a = row[i - bpp] if i >= bpp else 0
        b = prev[i] if prev else 0
        c = prev[i - bpp] if prev and i >= bpp else 0
        if kind == 0:
            v = x
        elif kind == 1:
            v = x - a
        elif kind == 2:
            v = x - b
        elif kind == 3:
            v = x - (a + b) // 2
        else:
            v = x - paeth(a, b, c)
        out.append(v & 0xFF)
    return bytes(out)


def scanlines(pixels, width, height, depth, ctype, filters):
    """pixels[y][x] is a tuple of samples; returns the filtered stream for one (sub)image."""
    ch = CHANNELS[ctype]
    bpp = max(1, depth * ch // 8)
    data = bytearray()
    prev = b''
    for y in range(height):
        samples = [s for x in range(width) for s in pixels[y][x]]
        row = pack_row(samples, depth)
        kind = filters[y % len(filters)]
        data += filter_row(kind, row, prev, bpp)
        prev = row
    return bytes(data)


def png(pixels, width, height, depth, ctype, interlace=False, plte=None, trns=None, filters=(0, 1, 2, 3, 4),
        level=6, split=None, before=(), after_idat=(), iend=True, ihdr_extra=b'', zdata=None):
    raw = bytearray()
    if interlace:
        for x0, y0, dx, dy in ADAM7:
            sub = [[pixels[y][x] for x in range(x0, width, dx)] for y in range(y0, height, dy)]
            sw = len(range(x0, width, dx))
            sh = len(range(y0, height, dy))
            if sw and sh:
                raw += scanlines(sub, sw, sh, depth, ctype, filters)
    else:
        raw += scanlines(pixels, width, height, depth, ctype, filters)
    z = zlib.compress(bytes(raw), level) if zdata is None else zdata
    out = b'\x89PNG\r\n\x1a\n'
    out += chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, depth, ctype, 0, 0, int(interlace)) + ihdr_extra)
    for c in before:
        out += c
    if plte is not None:
        out += chunk(b'PLTE', plte)
    if trns is not None:
        out += chunk(b'tRNS', trns)
    if split:
        parts = [z[i:i + split] for i in range(0, len(z), split)] or [b'']
    else:
        parts = [z]
    for p in parts:
        out += chunk(b'IDAT', p)
    for c in after_idat:
        out += c
    if iend:
        out += chunk(b'IEND', b'')
    return out


def random_pixels(width, height, ch, maxval):
    return [[tuple(rng.randint(0, maxval) for _ in range(ch)) for _ in range(width)] for _ in range(height)]


def gradient_pixels(width, height, ch, maxval):
    return [[tuple(((x * 7 + y * 13 + k * 50) * maxval // 255) % (maxval + 1) for k in range(ch))
             for x in range(width)] for y in range(height)]


SIZES = [(1, 1), (2, 3), (3, 2), (5, 5), (7, 3), (9, 9), (13, 4), (17, 11), (33, 7)]


def own_pngs():
    items = []
    for ctype, depths in ((0, (1, 2, 4, 8, 16)), (2, (8, 16)), (3, (1, 2, 4, 8)), (4, (8, 16)), (6, (8, 16))):
        for depth in depths:
            for (w, h) in SIZES[::2] + [(16, 16)]:
                for interlace in (False, True):
                    ch = CHANNELS[ctype]
                    maxval = (1 << depth) - 1
                    gen = random_pixels if (w + h + depth) % 2 else gradient_pixels
                    px = gen(w, h, ch, maxval)
                    plte = None
                    if ctype == 3:
                        n = rng.randint(1, 1 << depth)
                        plte = bytes(rng.randrange(256) for _ in range(3 * n))
                    name = F'png_c{ctype}_d{depth}_{w}x{h}{"_i" if interlace else ""}'
                    items.append((name, png(px, w, h, depth, ctype, interlace, plte)))
    # transparency
    px = random_pixels(6, 5, 1, 3)
    items.append(('png_p_trns_index', png(px, 6, 5, 2, 3, plte=bytes(range(12)), trns=b'\xff\xff\x00')))
    items.append(('png_p_trns_bytes', png(px, 6, 5, 2, 3, plte=bytes(range(12)), trns=b'\x10\x80\xff')))
    items.append(('png_p_trns_short', png(px, 6, 5, 2, 3, plte=bytes(range(12)), trns=b'\x00')))
    items.append(('png_p_trns_newline', png(px, 6, 5, 2, 3, plte=bytes(range(12)), trns=b'\xff\x00\n')))
    items.append(('png_p_trns_long', png(px, 6, 5, 2, 3, plte=bytes(range(12)), trns=bytes(range(10)))))
    px = random_pixels(7, 4, 1, 255)
    px[0][0] = (17,)
    items.append(('png_l_trns', png(px, 7, 4, 8, 0, trns=b'\x00\x11')))
    items.append(('png_l_trns_big', png(px, 7, 4, 8, 0, trns=b'\x01\x11')))
    items.append(('png_l_trns_short', png(px, 7, 4, 8, 0, trns=b'\x11')))
    px1 = random_pixels(9, 3, 1, 1)
    items.append(('png_1_trns', png(px1, 9, 3, 1, 0, trns=b'\x00\x01')))
    items.append(('png_1_trns0', png(px1, 9, 3, 1, 0, trns=b'\x00\x00')))
    px16 = random_pixels(5, 3, 1, 65535)
    px16[1][1] = (0x1234,)
    items.append(('png_i16_trns', png(px16, 5, 3, 16, 0, trns=b'\x12\x34')))
    pxrgb = random_pixels(5, 4, 3, 255)
    pxrgb[2][3] = (1, 2, 3)
    items.append(('png_rgb_trns', png(pxrgb, 5, 4, 8, 2, trns=b'\x00\x01\x00\x02\x00\x03')))
    items.append(('png_rgb_trns_short', png(pxrgb, 5, 4, 8, 2, trns=b'\x00\x01\x00\x02')))
    items.append(('png_rgba_trns', png(random_pixels(3, 3, 4, 255), 3, 3, 8, 6, trns=b'\x00\x01')))
    items.append(('png_la_trns', png(random_pixels(3, 3, 2, 255), 3, 3, 8, 4, trns=b'\x00\x01')))
    items.append(('png_rgb_trns_after', png(pxrgb, 5, 4, 8, 2, after_idat=[chunk(b'tRNS', b'\x00\x01\x00\x02\x00\x03')])))
    # structure variants
    pxl = gradient_pixels(11, 6, 1, 255)
    items.append(('png_split1', png(pxl, 11, 6, 8, 0, split=1)))
    items.append(('png_split7', png(pxl, 11, 6, 8, 0, split=7)))
    items.append(('png_noiend', png(pxl, 11, 6, 8, 0, iend=False)))
    items.append(('png_level0', png(pxl, 11, 6, 8, 0, level=0)))
    items.append(('png_level9', png(pxl, 11, 6, 8, 0, level=9)))
    items.append(('png_text', png(pxl, 11, 6, 8, 0, before=[chunk(b'tEXt', b'Comment\0hello'), chunk(b'zTXt', b'k\0\0' + zlib.compress(b'v')),
                                                         chunk(b'iTXt', b'k\0\0\0en\0k\0text'), chunk(b'gAMA', struct.pack('>I', 45455)),
                                                         chunk(b'pHYs', struct.pack('>IIB', 2835, 2835, 1)), chunk(b'sRGB', b'\0'),
                                                         chunk(b'prVt', b'private')])))
    items.append(('png_private_after', png(pxl, 11, 6, 8, 0, after_idat=[chunk(b'abCd', b'x' * 5), chunk(b'tEXt', b'a\0b')])))
    items.append(('png_badcrc_anc', png(pxl, 11, 6, 8, 0, before=[chunk(b'tEXt', b'a\0b', crc=0)])))
    items.append(('png_badcrc_after', png(pxl, 11, 6, 8, 0, after_idat=[chunk(b'tEXt', b'a\0b', crc=0)])))
    items.append(('png_gama_short', png(pxl, 11, 6, 8, 0, before=[chunk(b'gAMA', b'\0\0')])))
    items.append(('png_gama_short_after', png(pxl, 11, 6, 8, 0, after_idat=[chunk(b'gAMA', b'\0\0')])))
    items.append(('png_iccp', png(pxl, 11, 6, 8, 0, before=[chunk(b'iCCP', b'name\0\0' + zlib.compress(b'profile' * 10))])))
    items.append(('png_iccp_badmethod', png(pxl, 11, 6, 8, 0, before=[chunk(b'iCCP', b'name\0\1xx')])))
    items.append(('png_iccp_badzlib', png(pxl, 11, 6, 8, 0, before=[chunk(b'iCCP', b'name\0\0xx')])))
    items.append(('png_iccp_nonull', png(pxl, 11, 6, 8, 0, before=[chunk(b'iCCP', b'')])))
    items.append(('png_ztxt_badmethod', png(pxl, 11, 6, 8, 0, before=[chunk(b'zTXt', b'k\0\1')])))
    items.append(('png_exif', png(pxl, 11, 6, 8, 0, before=[chunk(b'eXIf', b'MM\0*\0\0\0\x08\0\0')])))
    items.append(('png_badfilter', png(pxl, 11, 6, 8, 0, filters=(5,))))
    items.append(('png_badfilter_cat', png_variant_ihdr(pxl, 11, 6, filt=1)))
    items.append(('png_unknown_mode', png_variant_ihdr(pxl, 11, 6, depth=3)))
    items.append(('png_zero_width', png_variant_ihdr(pxl, 11, 6, width=0)))
    items.append(('png_short_ihdr', b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', b'\0\0\0\1\0\0\0\1\x08')))
    raw_ok = scanlines(pxl, 11, 6, 8, 0, (0,))
    items.append(('png_stream_short', png(pxl, 11, 6, 8, 0, zdata=zlib.compress(raw_ok)[:-9])))
    items.append(('png_stream_early_end', png(pxl, 11, 6, 8, 0, zdata=zlib.compress(raw_ok[:36]))))
    items.append(('png_stream_early_end_mid', png(pxl, 11, 6, 8, 0, zdata=zlib.compress(raw_ok[:30]))))
    items.append(('png_stream_trailing', png(pxl, 11, 6, 8, 0, zdata=zlib.compress(raw_ok) + b'junk')))
    items.append(('png_stream_long', png(pxl, 11, 6, 8, 0, zdata=zlib.compress(raw_ok + b'\0' * 50))))
    z = bytearray(zlib.compress(raw_ok))
    z[-1] ^= 1
    items.append(('png_stream_badadler', png(pxl, 11, 6, 8, 0, zdata=bytes(z))))
    z = bytearray(zlib.compress(raw_ok))
    z[0] = 0x79
    items.append(('png_stream_badheader', png(pxl, 11, 6, 8, 0, zdata=bytes(z))))
    z = bytearray(zlib.compress(raw_ok, 0))
    z[5] ^= 0xFF
    items.append(('png_stream_badstored', png(pxl, 11, 6, 8, 0, zdata=bytes(z))))
    items.append(('png_no_idat', b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', 2, 2, 8, 0, 0, 0, 0)) + chunk(b'IEND', b'')))
    items.append(('png_p_noplte', png(random_pixels(4, 4, 1, 255), 4, 4, 8, 3)))
    items.append(('png_p_bigplte', png(random_pixels(4, 4, 1, 255), 4, 4, 8, 3, plte=bytes(800))))
    items.append(('png_p_plte_odd', png(random_pixels(4, 4, 1, 3), 4, 4, 8, 3, plte=bytes(range(10)))))
    items.append(('png_empty_idat', empty_idat_variant(pxl)))
    return items


def png_variant_ihdr(px, w, h, width=None, depth=8, filt=0):
    raw = scanlines(px, w, h, 8, 0, (0,))
    out = b'\x89PNG\r\n\x1a\n'
    out += chunk(b'IHDR', struct.pack('>IIBBBBB', w if width is None else width, h, depth, 0, 0, filt, 0))
    out += chunk(b'IDAT', zlib.compress(raw))
    out += chunk(b'IEND', b'')
    return out


def empty_idat_variant(px):
    raw = scanlines(px, 11, 6, 8, 0, (0,))
    z = zlib.compress(raw)
    out = b'\x89PNG\r\n\x1a\n'
    out += chunk(b'IHDR', struct.pack('>IIBBBBB', 11, 6, 8, 0, 0, 0, 0))
    out += chunk(b'IDAT', b'')
    out += chunk(b'IDAT', z[:5])
    out += chunk(b'IDAT', b'')
    out += chunk(b'IDAT', z[5:])
    out += chunk(b'IEND', b'')
    return out


# ---------------------------------------------------------------------------------------------
# images saved by Pillow


def pillow_images():
    items = []
    for mode in ('1', 'L', 'P', 'LA', 'RGB', 'RGBA', 'I;16', 'I', 'PA', 'CMYK'):
        for (w, h) in ((1, 1), (3, 5), (8, 2), (19, 7)):
            if mode in ('1', 'L', 'I;16', 'I'):
                im = Image.new(mode, (w, h))
                vals = [rng.randrange(0, 256 if mode != 'I;16' else 65536) for _ in range(w * h)]
                if mode == '1':
                    vals = [v & 1 and 255 for v in vals]
                if mode == 'I':
                    vals = [rng.randrange(-5, 70000) for _ in range(w * h)]
                im.putdata(vals)
            elif mode in ('P', 'PA'):
                im = Image.new(mode, (w, h))
                im.putpalette(bytes(rng.randrange(256) for _ in range(3 * rng.randint(2, 256))))
                im.putdata([rng.randrange(0, 256) for _ in range(w * h)] if mode == 'P' else
                           [(rng.randrange(256), rng.randrange(256)) for _ in range(w * h)])
            else:
                n = len(mode)
                im = Image.new(mode, (w, h))
                im.putdata([tuple(rng.randrange(256) for _ in range(n)) for _ in range(w * h)])
            for fmt in ('PNG', 'BMP', 'GIF', 'TIFF', 'PPM', 'TGA', 'ICO'):
                buf = io.BytesIO()
                try:
                    im.save(buf, fmt)
                except Exception:
                    continue
                items.append((F'pil_{mode.replace(";", "")}_{w}x{h}.{fmt.lower()}', buf.getvalue()))
    # palette with transparency saved by Pillow
    im = Image.new('P', (6, 4))
    im.putpalette(bytes(range(48)))
    im.putdata([i % 16 for i in range(24)])
    for t in (3, bytes([0, 128, 255, 7])):
        buf = io.BytesIO()
        im.save(buf, 'PNG', transparency=t)
        items.append((F'pil_p_trns_{type(t).__name__}.png', buf.getvalue()))
        buf = io.BytesIO()
        try:
            im.save(buf, 'GIF', transparency=t if isinstance(t, int) else 2)
            items.append((F'pil_p_trns_{type(t).__name__}.gif', buf.getvalue()))
        except Exception:
            pass
    return items


# ---------------------------------------------------------------------------------------------
# output


def pixdump(im: Image.Image) -> str:
    mode = im.mode
    data = list(im.get_flattened_data()) if im.mode in ('1', 'L', 'P', 'I', 'F') or im.mode.startswith('I;16') else list(im.getdata())
    if mode in ('1', 'L', 'P'):
        return bytes(data).hex()
    if mode.startswith('I;16'):
        return b''.join(v.to_bytes(2, 'little') for v in data).hex()
    if mode == 'I':
        return b''.join(struct.pack('<i', v) for v in data).hex()
    if mode == 'F':
        return b''.join(struct.pack('<f', v) for v in data).hex()
    return bytes(b for px in data for b in px).hex()


def trns_repr(t):
    if t is None:
        return None
    if isinstance(t, bytes):
        return {'b': t.hex()}
    if isinstance(t, tuple):
        return {'t': list(t)}
    return {'i': t}


def describe(im: Image.Image) -> dict:
    pixels = pixdump(im)
    if len(pixels) > 400000:
        pixels = 'sha256:' + hashlib.sha256(bytes.fromhex(pixels)).hexdigest()
    d = {
        'mode': im.mode,
        'size': list(im.size),
        'pixels': pixels,
        'transparency': trns_repr(im.info.get('transparency')),
    }
    if im.mode in ('P', 'PA'):
        pal = im.im.getpalette('RGB', 'RGB') if im.im.getpalettemode() else b''
        d['palette'] = bytes(pal).hex()
    return d


def decode(data: bytes) -> dict:
    record = {'input': data.hex()}
    try:
        im = Image.open(MemoryFile(data, output=bytes))
        im.load()
    except BaseException as e:
        record['error'] = type(e).__name__
        record['message'] = str(e)[:200]
        return record
    record['format'] = im.format
    record.update(describe(im))
    return record


def mutations(name: str, data: bytes):
    yield name, data
    n = len(data)
    for cut in sorted({n // 2, n - 1, n - 4, n - 12, 33, 40}):
        if 0 < cut < n:
            yield F'{name}#cut{cut}', data[:cut]
    if n > 50:
        for k in range(3):
            pos = rng.randrange(8, n)
            m = bytearray(data)
            m[pos] ^= 1 << rng.randrange(8)
            yield F'{name}#flip{pos}', bytes(m)


def main():
    CORE.mkdir(parents=True, exist_ok=True)
    TEMP.mkdir(parents=True, exist_ok=True)
    CORPUS.mkdir(parents=True, exist_ok=True)
    corpus = own_pngs() + pillow_images() + image_vectors_formats.all_items()
    extra = sorted(p for p in CORPUS.glob('found_*') if p.is_file())
    corpus += [(p.name, p.read_bytes()) for p in extra]
    decode_records = []
    seen = set()
    inputs = []
    for name, data in corpus:
        variants = list(mutations(name, data)) if name.startswith(('png_c', 'pil_', 'found_', 'bmp_', 'gif_', 'tga_', 'ico_')) and rng.random() < 0.35 else [(name, data)]
        for vname, vdata in variants:
            if vdata in seen:
                continue
            seen.add(vdata)
            rec = decode(vdata)
            rec['name'] = vname
            decode_records.append(rec)
            inputs.append((vname, vdata, rec))
    with open(CORE / 'image_decode.jsonl', 'w', encoding='utf8', newline='\n') as f:
        for rec in decode_records:
            f.write(json.dumps(rec, sort_keys=True) + '\n')
    # conversions of every decodable image
    convert_records = []
    targets = ['1', 'L', 'LA', 'P', 'RGB', 'RGBA', 'RGBX', 'CMYK', 'I', 'F', 'I;16', 'YCbCr']
    for k, (name, data, rec) in enumerate(inputs):
        if 'error' in rec or '#' in name or k % 3:
            continue
        for target in targets:
            im = Image.open(MemoryFile(data, output=bytes))
            im.load()
            r = {'name': name, 'input': data.hex(), 'target': target}
            try:
                r.update(describe(im.convert(target)))
            except BaseException as e:
                r['error'] = type(e).__name__
                r['message'] = str(e)[:200]
            convert_records.append(r)
    with open(CORE / 'image_convert.jsonl', 'w', encoding='utf8', newline='\n') as f:
        for rec in convert_records:
            f.write(json.dumps(rec, sort_keys=True) + '\n')
    # questions for the units
    q = {u: [] for u in ('imgdb', 'stego', 'imgto', 'imgtp')}
    for name, data, rec in inputs:
        if 'size' in rec and rec['size'][0] * rec['size'][1] > 20000:
            continue
        h = 'h:' + data.hex()
        q['imgdb'].append({'unit': 'imgdb', 'argv': [], 'input': h})
        q['stego'].append({'unit': 'stego', 'argv': [], 'input': h})
        if '#' not in name:
            q['stego'].append({'unit': 'stego', 'argv': ['-m', 'BGRA'], 'input': h})
            for fmt in ('png', 'bmp', 'gif', 'jpg', 'tiff', 'ppm', 'tga', 'ico', 'webp', 'xyz'):
                q['imgto'].append({'unit': 'imgto', 'argv': [fmt], 'input': h})
            for tf in ('R', 'H', 'V', 'RRH', 'hv'):
                q['imgtp'].append({'unit': 'imgtp', 'argv': [tf], 'input': h})
    for extra_input in ('t:', 't:hello', 'h:89504e47', 'h:00000100', 'h:ffd8ffe0'):
        for u in q:
            q[u].append({'unit': u, 'argv': [], 'input': extra_input})
    for parts in ('', 'a', 'RGBAX', 'rgba', 'x', 'R0'):
        q['stego'].append({'unit': 'stego', 'argv': [parts], 'input': 'h:' + inputs[0][1].hex()})
    for u, items in q.items():
        with open(TEMP / F'q_{u}.jsonl', 'w', encoding='utf8', newline='\n') as f:
            for item in items:
                f.write(json.dumps(item) + '\n')
    print(F'{len(decode_records)} decode records, {len(convert_records)} conversions', file=sys.stderr)


if __name__ == '__main__':
    main()
