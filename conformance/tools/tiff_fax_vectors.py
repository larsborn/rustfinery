"""Write conformance/core/tiff_fax.jsonl: CCITT fax codec vectors computed by libtiff 4.7.2
through Pillow 13.0.0 (the oracle venv). Run with the oracle interpreter:

    oracle/.venv/Scripts/python.exe -I conformance/tools/tiff_fax_vectors.py

Encode vectors: Pillow saves mode '1' images with compression tiff_ccitt (2), group3 (3, with
Group3Options via tiffinfo 292 and YResolution/ResolutionUnit for the 2D K factor), group4 (4)
and tiff_raw_16 (32771), FillOrder via tiffinfo 266, several strips via strip_size; every strip
of the written file together with the image rows it holds becomes one vector.

Decode vectors: a hand-built two-strip TIFF (PhotometricInterpretation 1, so Pillow's '1' bytes
equal libtiff's decoded buffer). Strip 0 is a valid strip written by libtiff; strip 1 is the
strip under test (valid, truncated, bit-flipped, spliced, foreign-codec data, random bytes).
Pillow decodes strip 0 into a zeroed buffer and then strip 1 into the same buffer; a failing
strip raises "decoder error -2" and is recorded as ok=false.
"""
import io
import json
import os
import random
import struct
import sys

from PIL import Image, features

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, '..', 'core', 'tiff_fax.jsonl')

NAMES = {2: 'tiff_ccitt', 3: 'group3', 4: 'group4', 32771: 'tiff_raw_16'}
# (compression, group3 options, yres, unit)
CONFIGS = [
    (2, 0, None, None),
    (32771, 0, None, None),
    (3, 0, None, None),
    (3, 4, None, None),
    (3, 1, None, None),
    (3, 5, None, None),
    (3, 1, 300.0, 2),
    (3, 5, 80.0, 3),
    (3, 1, 50.0, 3),
    (4, 0, None, None),
]


def rowbytes(w):
    return (w + 7) // 8


def make_rows(rng, w, h, kind):
    rb = rowbytes(w)
    pad_mask = (0xff << ((8 - w % 8) % 8)) & 0xff
    rows = []
    prev = None
    for y in range(h):
        if kind == 'random':
            p = rng.choice((0.05, 0.3, 0.5, 0.7, 0.95))
            bits = [1 if rng.random() < p else 0 for _ in range(w)]
        elif kind == 'white':
            bits = [1] * w  # Pillow 255 = bit 1 = black for the fax coder
        elif kind == 'black':
            bits = [0] * w
        elif kind == 'stripes':
            period = rng.randint(1, max(1, w // 2))
            off = rng.randint(0, period)
            bits = [((x + off) // period) & 1 for x in range(w)]
        elif kind == 'runs':
            bits = []
            c = rng.randint(0, 1)
            while len(bits) < w:
                n = rng.choice((1, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 63, 64, 65, 127, 128, 200))
                bits += [c] * n
                c ^= 1
            bits = bits[:w]
        elif kind == 'similar':
            # rows derived from the previous one: exercises 2D vertical/pass modes
            if prev is None:
                prev = [1 if rng.random() < 0.5 else 0 for _ in range(w)]
            bits = list(prev)
            for _ in range(rng.randint(0, 3)):
                x = rng.randrange(w)
                d = rng.randint(-3, 3)
                lo, hi = sorted((x, min(w, max(0, x + d))))
                for i in range(lo, hi):
                    bits[i] ^= 1
            prev = bits
        elif kind == 'dots':
            bits = [0] * w
            for _ in range(rng.randint(0, 3)):
                bits[rng.randrange(w)] = 1
        else:
            raise ValueError(kind)
        row = bytearray(rb)
        for x, b in enumerate(bits):
            if b:
                row[x >> 3] |= 0x80 >> (x & 7)
        row[-1] &= pad_mask
        rows.append(bytes(row))
    return b''.join(rows)


def pillow_encode(comp, g3, yres, unit, fill, w, h, data, strip_size=None):
    im = Image.frombytes('1', (w, h), data)
    info = {}
    if comp == 3 and g3:
        info[292] = g3
    if fill == 2:
        info[266] = 2
    if yres is not None:
        info[283] = yres
        info[296] = unit
    kw = {}
    if strip_size is not None:
        kw['strip_size'] = strip_size
    buf = io.BytesIO()
    im.save(buf, 'TIFF', compression=NAMES[comp], tiffinfo=info, **kw)
    raw = buf.getvalue()
    r = Image.open(io.BytesIO(raw))
    t = r.tag_v2
    assert t[259] == comp and t.get(266, 1) == fill, (t[259], t.get(266))
    assert t.get(292, 0) == (g3 if comp == 3 else 0)
    rps = t[278]
    strips = [raw[o:o + c] for o, c in zip(t[273], t[279])]
    assert im.tobytes() == data
    return rps, strips


def build_tiff(comp, g3, fill, w, r, pre, data, pad, single=False):
    """Two strips of r rows each; strip 0 at offset 8, strip 1 after `pad` filler bytes.
    With single=True only strip 0 (`pre`) exists and the image has r rows."""
    off0 = 8
    off1 = off0 + len(pre) + pad
    ifd_off = off1 + len(data)
    ifd_off += ifd_off & 1
    entries = [
        (256, 4, 1, w),
        (257, 4, 1, r if single else 2 * r),
        (258, 3, 1, 1),
        (259, 3, 1, comp),
        (262, 3, 1, 1),
    ]
    if fill != 1:
        entries.append((266, 3, 1, fill))
    extra = bytearray()
    extra_base = ifd_off + 2 + 12 * (len(entries) + 5 + (1 if comp == 3 else 0)) + 4
    if single:
        entries.append((273, 4, 1, off0))
        entries.append((279, 4, 1, len(pre)))
    else:
        entries.append((273, 4, 2, extra_base))
        extra += struct.pack('<II', off0, off1)
        entries.append((279, 4, 2, extra_base + 8))
        extra += struct.pack('<II', len(pre), len(data))
    entries.append((277, 3, 1, 1))
    entries.append((278, 4, 1, r))
    if comp == 3:
        entries.append((292, 4, 1, g3))
    entries.append((284, 3, 1, 1))
    entries.sort()
    ifd = bytearray(struct.pack('<H', len(entries)))
    for tag, typ, cnt, val in entries:
        if typ == 3 and cnt == 1:
            ifd += struct.pack('<HHIHH', tag, typ, cnt, val, 0)
        else:
            ifd += struct.pack('<HHII', tag, typ, cnt, val)
    ifd += b'\0\0\0\0'
    assert ifd_off + len(ifd) == extra_base
    out = bytearray(b'II*\0' + struct.pack('<I', ifd_off))
    out += pre + b'\0' * pad + data
    out += b'\0' * (ifd_off - len(out))
    out += ifd + extra
    return bytes(out), off1


def pillow_decode(tiff, w, r):
    im = Image.open(io.BytesIO(tiff))
    assert im.mode == '1' and im.size == (w, 2 * r), (im.mode, im.size)
    try:
        im.load()
    except OSError as e:
        if 'decoder error -2' not in str(e):
            raise
        return False, None
    return True, im.tobytes()


def pillow_decode_single(comp, g3, fill, w, r, strip):
    """Decode one strip alone (one-strip file, strip at offset 8, zeroed buffer)."""
    tiff, _ = build_tiff(comp, g3, fill, w, r, strip, b'', 0, single=True)
    im = Image.open(io.BytesIO(tiff))
    assert im.size == (w, r)
    try:
        im.load()
    except OSError as e:
        if 'decoder error -2' not in str(e):
            raise
        return False, None
    return True, im.tobytes()


def mutations(rng, data, foreign):
    yield 'valid', data
    n = len(data)
    cuts = set()
    for _ in range(3):
        if n > 1:
            cuts.add(rng.randrange(1, n))
    if n > 1:
        cuts.add(n - 1)
    for c in sorted(cuts):
        yield 'trunc%d' % c, data[:c]
    for k in range(4):
        d = bytearray(data)
        for _ in range(rng.randint(1, 3)):
            i = rng.randrange(n)
            d[i] ^= 1 << rng.randrange(8)
        yield 'flip', bytes(d)
    d = bytearray(data)
    i = rng.randrange(n)
    d[i] = rng.choice((0x00, 0xff, rng.randrange(256)))
    yield 'byte', bytes(d)
    if n > 2:
        i = rng.randrange(n)
        j = rng.randrange(i, n)
        yield 'cut', data[:i] + data[j:]
        yield 'dup', data[:j] + data[i:j] + data[j:]
    yield 'zeros', data + b'\0' * rng.randint(1, 4)
    yield 'eolx', data[: rng.randrange(n + 1)] + bytes([0x00, 0x10, 0x01])
    yield 'random', bytes(rng.randrange(256) for _ in range(rng.randint(1, 24)))
    yield 'ones', b'\xff' * rng.randint(1, 8)
    if foreign:
        yield 'foreign', foreign


def main():
    print('libtiff', features.version('libtiff'), file=sys.stderr)
    rng = random.Random(20270101)
    vectors = []
    strips_by_w = {}  # width -> list of (comp, strip) for foreign-codec decode inputs
    kinds = ['random', 'random', 'runs', 'stripes', 'similar', 'similar', 'dots', 'white', 'black']
    widths = list(range(1, 71)) + [71, 100, 127, 128, 129, 255, 256, 640, 1728, 2600, 2700, 5300]
    cases = []
    for w in widths:
        for cfg in CONFIGS:
            big = w > 300
            for rep in range(1 if big else 2):
                cases.append((w, cfg, rng.choice(kinds) if not big else rng.choice(['runs', 'white', 'black', 'similar', 'dots'])))
    for ci, (w, (comp, g3, yres, unit), kind) in enumerate(cases):
        fill = 2 if rng.random() < 0.25 else 1
        h = rng.randint(1, 4 if w > 300 else 12)
        data = make_rows(rng, w, h, kind)
        rb = rowbytes(w)
        strip_size = None
        if h > 2 and rng.random() < 0.4:
            strip_size = rb * rng.randint(1, h - 1)
        rps, strips = pillow_encode(comp, g3, yres, unit, fill, w, h, data, strip_size)
        for si, s in enumerate(strips):
            rows = data[si * rps * rb:(si + 1) * rps * rb]
            v = {'op': 'encode', 'compression': comp, 'g3opts': g3, 'fill': fill, 'width': w,
                 'rows': len(rows) // rb, 'rows_data': rows.hex(), 'out': s.hex(), 'note': kind}
            if yres is not None:
                v['yres'] = yres
                v['unit'] = unit
            vectors.append(v)
        strips_by_w.setdefault(w, []).append((comp, fill, strips[0]))
        if w > 300 and ci % 6:
            continue
        if yres is not None and unit == 3:
            continue  # decoding does not depend on K; (3, 1, 300.0, 2) keeps a K=4 sample
        # decode vectors: strip under test = first strip of this image (rps rows)
        r = rps
        test = strips[0]
        pre = pre_out = None
        for attempt in range(8):
            kind0 = rng.choice(kinds) if attempt < 6 else ('black', 'white')[attempt - 6]
            pre_rows = make_rows(rng, w, r, kind0)
            _, pre_strips = pillow_encode(comp, g3, None, None, fill, w, r, pre_rows)
            ok0, pix0 = pillow_decode_single(comp, g3, fill, w, r, pre_strips[0])
            if ok0:
                pre, pre_out = pre_strips[0], pix0
                break
        if pre is None:
            print('no decodable strip 0 for', comp, g3, fill, w, r, file=sys.stderr)
            continue
        others = [s for (c, f, s) in strips_by_w.get(w, []) if (c, f) != (comp, fill)]
        foreign = rng.choice(others) if others else None
        for note, mdata in mutations(rng, test, foreign):
            if not mdata:
                continue
            pad = rng.randint(0, 1) if comp == 32771 else 0
            tiff, off1 = build_tiff(comp, g3, fill, w, r, pre, mdata, pad)
            ok, pix = pillow_decode(tiff, w, r)
            # strip 0 alone (the same file with a valid strip 1) gives pre_out
            v = {'op': 'decode', 'compression': comp, 'g3opts': g3, 'fill': fill, 'width': w,
                 'rows': r, 'odd': off1 & 1, 'pre': pre.hex(), 'pre_out': pre_out.hex(),
                 'data': mdata.hex(), 'ok': ok, 'out': pix[r * rb:].hex() if ok else None,
                 'note': note}
            if ok:
                assert pix[:r * rb] == pre_out
            vectors.append(v)
    with open(OUT, 'w', encoding='ascii', newline='\n') as f:
        for v in vectors:
            f.write(json.dumps(v, separators=(',', ':')) + '\n')
    enc = sum(v['op'] == 'encode' for v in vectors)
    dec = len(vectors) - enc
    bad = sum(v['op'] == 'decode' and not v['ok'] for v in vectors)
    print('wrote %d vectors (%d encode, %d decode, %d failing decodes), %d bytes' % (
        len(vectors), enc, dec, bad, os.path.getsize(OUT)), file=sys.stderr)


if __name__ == '__main__':
    main()
