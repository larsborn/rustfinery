"""
Dumps what Pillow computes for the image operations that the QR reader (`refinery.lib.qr`) uses,
and what Python computes for the float helpers that the port has to reproduce, to
`conformance/core/image_ops.jsonl` (images) and `conformance/core/image_ops_math.jsonl`.

Run with the oracle interpreter:

    oracle/.venv/Scripts/python.exe -I conformance/tools/image_vectors_qr.py
"""
from __future__ import annotations

import json
import math
import random
import struct

from pathlib import Path

import PIL.Image as Image

from PIL import ImageChops, ImageFilter, ImageOps
from PIL.Image import Resampling, Transform

ROOT = Path(__file__).resolve().parent.parent.parent
CORE = ROOT / 'conformance' / 'core'

rng = random.Random(0x0C0DE)


def enc(im: Image.Image) -> dict:
    return {'mode': im.mode, 'w': im.width, 'h': im.height, 'hex': im.tobytes().hex()}


def random_l(w: int, h: int, kind: str = 'random') -> Image.Image:
    if kind == 'random':
        data = bytes(rng.randrange(256) for _ in range(w * h))
    elif kind == 'binary':
        data = bytes(rng.choice((0, 255)) for _ in range(w * h))
    elif kind == 'gradient':
        data = bytes((x * 7 + y * 13) % 256 for y in range(h) for x in range(w))
    elif kind == 'blocks':
        data = bytes(255 if ((x // 3) + (y // 3)) % 2 else 0 for y in range(h) for x in range(w))
    elif kind == 'extreme':
        data = bytes(rng.choice((0, 1, 254, 255)) for _ in range(w * h))
    else:
        raise ValueError(kind)
    return Image.frombytes('L', (w, h), data)


SIZES = [(1, 1), (1, 7), (7, 1), (2, 2), (3, 3), (4, 5), (5, 4), (6, 6), (9, 7), (13, 11), (21, 21), (32, 17), (40, 41), (47, 29)]
KINDS = ['random', 'binary', 'gradient', 'blocks', 'extreme']


def images(count: int = 0):
    out = []
    for w, h in SIZES:
        for kind in KINDS:
            out.append(random_l(w, h, kind))
    if count:
        small = [im for im in out if im.width * im.height <= 7]
        rest = [im for im in out if im.width * im.height > 7]
        rng.shuffle(rest)
        out = small + rest[:count - len(small)]
    return out


records: list[dict] = []


def exact(o):
    """
    Floats as text, because the JSON parser of the Rust tests is not exact in the last bit.
    """
    if isinstance(o, float):
        return 'f:' + repr(o)
    if isinstance(o, (list, tuple)):
        return [exact(v) for v in o]
    if isinstance(o, dict):
        return {k: exact(v) for k, v in o.items()}
    return o


def rec(op: str, params: dict, inputs: list[Image.Image], fn):
    params = exact(params)
    try:
        result = fn()
    except Exception as e:
        records.append({'op': op, 'params': params, 'in': [enc(i) for i in inputs], 'error': type(e).__name__})
        return
    if isinstance(result, Image.Image):
        result = enc(result)
    records.append({'op': op, 'params': params, 'in': [enc(i) for i in inputs], 'out': result})


def gen_filters():
    for im in images(45):
        for r in (1, 2, 3, 4, 5, 7, 16, 28, 50):
            if rng.random() < 0.5:
                rec('box_blur', {'radius': r}, [im], lambda: im.filter(ImageFilter.BoxBlur(r)))
        rec('kernel', {'size': 3, 'kernel': [1] * 9, 'scale': 9, 'offset': 0}, [im],
            lambda: im.filter(ImageFilter.Kernel((3, 3), [1] * 9, 9)))
        k = [-1, -3, -1, -3, 32, -3, -1, -3, -1]
        rec('kernel', {'size': 3, 'kernel': k, 'scale': 16, 'offset': 0}, [im],
            lambda: im.filter(ImageFilter.Kernel((3, 3), k, 16)))
        w5 = [1 if max(abs(r), abs(c)) != 1 else -2 for r in range(-2, 3) for c in range(-2, 3)]
        rec('kernel', {'size': 5, 'kernel': w5, 'scale': 34, 'offset': 128}, [im],
            lambda: im.filter(ImageFilter.Kernel((5, 5), w5, 34, 128)))
        for size in (3, 5):
            rec('min_filter', {'size': size}, [im], lambda: im.filter(ImageFilter.MinFilter(size)))
            rec('max_filter', {'size': size}, [im], lambda: im.filter(ImageFilter.MaxFilter(size)))


def gen_resample():
    for im in images(40):
        w, h = im.size
        for n in (2, 3, 4, 5, 6, 7, 8, 16):
            rec('reduce', {'n': n}, [im], lambda: im.reduce(n))
        for tw, th in ((w * 2, h * 2), (w + 1, h * 3), (max(1, w // 2), max(1, h // 2)), (w + 3, max(1, h - 1)),
                       (rng.randrange(1, 90), rng.randrange(1, 90))):
            rec('resize', {'w': tw, 'h': th, 'filter': 'bilinear', 'box': None}, [im],
                lambda: im.resize((tw, th), Resampling.BILINEAR))
            rec('resize', {'w': tw, 'h': th, 'filter': 'bicubic', 'box': None}, [im],
                lambda: im.resize((tw, th)))
        for side in ((1, 2, 3, 8) if w * h < 200 else (1, 2)):
            rec('resize', {'w': w * side, 'h': h * side, 'filter': 'nearest', 'box': None}, [im],
                lambda: im.resize((w * side, h * side), Resampling.NEAREST))
        for tw, th in ((21, 21), (max(1, w // 3), max(1, h // 3)), (w, h), (rng.randrange(1, 60), rng.randrange(1, 60))):
            rec('resize', {'w': tw, 'h': th, 'filter': 'nearest', 'box': None}, [im],
                lambda: im.resize((tw, th), Resampling.NEAREST))
        for _ in range(4):
            left, top = rng.uniform(0, w * 0.6), rng.uniform(0, h * 0.6)
            right, bottom = rng.uniform(left, w), rng.uniform(top, h)
            box = (left, top, right, bottom)
            rec('resize', {'w': 21, 'h': 21, 'filter': 'box', 'box': box}, [im],
                lambda: im.resize((21, 21), Resampling.BOX, box))
        if w >= 21 and h >= 21:
            box = (w - 21, h - 21, w, h)
            rec('resize', {'w': 21, 'h': 21, 'filter': 'box', 'box': box}, [im],
                lambda: im.resize((21, 21), Resampling.BOX, box))
            box = (0.5, 0.0, 21.5 if w >= 22 else 21.0, 21.0)
            rec('resize', {'w': 21, 'h': 21, 'filter': 'box', 'box': box}, [im],
                lambda: im.resize((21, 21), Resampling.BOX, box))
        # the edges of with_repeated_edges
        for count in (1, 64):
            for box in ((0, 0, 1, 1), (0, 0, 1, h), (0, 0, w, 1)):
                part = im.crop(box)
                tw = count if box[2] == 1 else w
                th = count if box[3] == 1 else h
                rec('resize', {'w': tw, 'h': th, 'filter': 'bicubic', 'box': None}, [part],
                    lambda: part.resize((tw, th)))


def random_affine(w, h):
    angle = rng.uniform(0, 2 * math.pi)
    scale = rng.choice((0.3, 0.9, 1.0, 1.7, 4.2))
    c, s = math.cos(angle) * scale, math.sin(angle) * scale
    if rng.random() < 0.3:
        s = 0.0
        c = rng.choice((1.0, 0.5, 2.0, -1.0, 1 / 3))
    return (c, -s, rng.uniform(-w, w), s, c * rng.choice((1, 1, -0.7)), rng.uniform(-h, h))


def gen_transform():
    for im in images(40):
        w, h = im.size
        for _ in range(3):
            data = random_affine(w, h)
            size = (rng.randrange(1, 50), rng.randrange(1, 50))
            for resample in (Resampling.NEAREST, Resampling.BILINEAR):
                for fill in (0, 255):
                    rec('transform', {'w': size[0], 'h': size[1], 'method': 'affine', 'data': data,
                                      'filter': resample.name.lower(), 'fill': fill}, [im],
                        lambda: im.transform(size, Transform.AFFINE, data, resample, fillcolor=fill))
        # the box of _look: a scaled window
        x, y, width = rng.uniform(-5, w + 5), rng.uniform(-5, h + 5), rng.uniform(2, 40)
        data = (width / 21, 0, x - width / 2, 0, width / 21, y - width / 2)
        rec('transform', {'w': 21, 'h': 21, 'method': 'affine', 'data': data, 'filter': 'bilinear', 'fill': 255}, [im],
            lambda: im.transform((21, 21), Transform.AFFINE, data, Resampling.BILINEAR, fillcolor=255))
        # a huge transform that leaves the fixed point range
        data = (1e5, 3.0, -2e5, 2.0, 1e5, 7.0)
        rec('transform', {'w': 5, 'h': 5, 'method': 'affine', 'data': data, 'filter': 'nearest', 'fill': 0}, [im],
            lambda: im.transform((5, 5), Transform.AFFINE, data, Resampling.NEAREST, fillcolor=0))
        for _ in range(3):
            a = random_affine(w, h)
            data = a + (rng.uniform(-0.02, 0.02), rng.uniform(-0.02, 0.02))
            size = (rng.randrange(1, 50), rng.randrange(1, 50))
            for resample in (Resampling.NEAREST, Resampling.BILINEAR):
                rec('transform', {'w': size[0], 'h': size[1], 'method': 'perspective', 'data': data,
                                  'filter': resample.name.lower(), 'fill': 0}, [im],
                    lambda: im.transform(size, Transform.PERSPECTIVE, data, resample, fillcolor=0))
        # a perspective whose denominator becomes zero and negative
        data = (1.0, 0.0, 0.0, 0.0, 1.0, 0.0, -0.25, 0.0)
        for resample in (Resampling.NEAREST, Resampling.BILINEAR):
            rec('transform', {'w': 9, 'h': 3, 'method': 'perspective', 'data': data,
                              'filter': resample.name.lower(), 'fill': 0}, [im],
                lambda: im.transform((9, 3), Transform.PERSPECTIVE, data, resample, fillcolor=0))
        # meshes as Warp._straightened builds them
        cells = rng.choice((1, 2, 3))
        step = rng.choice((5, 6, 10))
        side = cells * step
        mesh = []
        jitter = lambda: rng.uniform(-1.5, 1.5)  # noqa: E731
        sx, sy = w / side, h / side
        nodes = {(u, v): (u * sx + jitter(), v * sy + jitter()) for u in range(0, side + 1, step) for v in range(0, side + 1, step)}
        for left in range(0, side, step):
            for top in range(0, side, step):
                right, bottom = left + step, top + step
                mesh.append(((left, top, right, bottom), (*nodes[left, top], *nodes[left, bottom], *nodes[right, bottom], *nodes[right, top])))
        for resample in (Resampling.NEAREST, Resampling.BILINEAR):
            rec('transform', {'w': side, 'h': side, 'method': 'mesh', 'data': mesh, 'filter': resample.name.lower(), 'fill': 0}, [im],
                lambda: im.transform((side, side), Transform.MESH, mesh, resample, fillcolor=0))


def gen_chops():
    for im in images(40):
        other = random_l(im.width, im.height, rng.choice(KINDS))
        mask = random_l(im.width, im.height, rng.choice(('binary', 'random')))
        rec('darker', {}, [im, other], lambda: ImageChops.darker(im, other))
        rec('lighter', {}, [im, other], lambda: ImageChops.lighter(im, other))
        rec('add', {'scale': 2.0, 'offset': 0}, [im, other], lambda: ImageChops.add(im, other, scale=2.0))
        rec('subtract', {'scale': 1.0, 'offset': 0}, [im, other], lambda: ImageChops.subtract(im, other))
        rec('blend', {'alpha': 0.25}, [im, other], lambda: ImageChops.blend(im, other, 0.25))
        rec('composite', {}, [im, other, mask], lambda: Image.composite(im, other, mask))
        rec('invert', {}, [im], lambda: ImageOps.invert(im))
        rec('expand', {'border': 4, 'fill': 255}, [im], lambda: ImageOps.expand(im, 4, 255))
        rec('expand', {'border': 1, 'fill': 0}, [im], lambda: ImageOps.expand(im, 1, 0))
        lut = [rng.randrange(256) for _ in range(256)]
        rec('point', {'lut': lut}, [im], lambda: im.point(lut))
        w, h = im.size
        box = (rng.randrange(-3, w), rng.randrange(-3, h), 0, 0)
        box = (box[0], box[1], box[0] + rng.randrange(0, w + 4), box[1] + rng.randrange(0, h + 4))
        rec('crop', {'box': box}, [im], lambda: im.crop(box))
        rec('getcolors2', {}, [im], lambda: None if im.getcolors(2) is None else len(im.getcolors(2)))
        rec('histogram_mask', {}, [im, mask], lambda: im.histogram(mask))
        rec('getextrema', {}, [im], lambda: list(im.getextrema()))
        target = random_l(w + 5, h + 3, 'random')
        pos = (rng.randrange(-2, 6), rng.randrange(-2, 4))

        def pasted():
            t = target.copy()
            t.paste(im, pos)
            return t
        rec('paste', {'pos': pos}, [target, im], pasted)
    # images of mode F and RGBA
    for w, h in SIZES:
        values = [rng.choice((rng.uniform(-1000, 70000), float(rng.randrange(65536)), 0.0, 255.0)) for _ in range(w * h)]
        f = Image.frombytes('F', (w, h), struct.pack(F'<{w * h}f', *values))
        low, high = f.getextrema()
        scale = 255 / ((high - low) or 1)
        rec('point_f', {'scale': scale, 'offset': 0.0 + -(low * scale)}, [f],
            lambda: f.point(lambda value: value * scale - low * scale))
        rec('getextrema_f', {}, [f], lambda: [struct.pack('<d', v).hex() for v in f.getextrema()])
        rec('convert_l', {}, [f], lambda: f.convert('L'))
        a = Image.frombytes('RGBA', (w, h), bytes(rng.choice((0, 255, rng.randrange(256))) for _ in range(4 * w * h)))
        for shade in (255, 0):
            def composed():
                background = Image.new('RGBA', a.size, (shade, shade, shade, 255))
                background.alpha_composite(a)
                return background
            rec('alpha_composite', {'shade': shade}, [a], composed)


def gen_math():
    out = []
    values = [0.0, -0.0, 1.0, 3.0, 4.0, 1e-310, 5e-324, 1e300, -2.5, 0.1, 0.25, 0.35, 0.05, -0.05, 2.675, 1e16]
    values += [rng.uniform(-100, 100) for _ in range(300)] + [rng.uniform(-1e-3, 1e-3) for _ in range(50)]
    values += [rng.randrange(-50, 50) + rng.choice((0.25, 0.75, 0.05, 0.15, 0.45)) for _ in range(100)]
    for k in range(400):
        x, y = rng.choice(values), rng.choice(values)
        out.append({'fn': 'hypot', 'args': [struct.pack('<d', x).hex(), struct.pack('<d', y).hex()],
                    'out': struct.pack('<d', math.hypot(x, y)).hex()})
    for v in values:
        out.append({'fn': 'round1', 'args': [struct.pack('<d', v).hex()], 'out': struct.pack('<d', round(v, 1)).hex()})
        out.append({'fn': 'hash', 'args': [struct.pack('<d', v).hex()], 'out': str(hash(v) & 0xFFFFFFFFFFFFFFFF)})
    for k in range(200):
        n = rng.randrange(1, 12)
        xs = [rng.choice(values) * rng.choice((1, 1e10, 1e-10)) for _ in range(n)]
        out.append({'fn': 'sum', 'args': [struct.pack('<d', x).hex() for x in xs], 'out': struct.pack('<d', sum(xs)).hex()})
        t = tuple(round(x, 1) for x in xs[:9])
        out.append({'fn': 'hash_tuple', 'args': [struct.pack('<d', x).hex() for x in t], 'out': str(hash(t) & 0xFFFFFFFFFFFFFFFF)})
    out.append({'fn': 'sum', 'args': [struct.pack('<d', x).hex() for x in (1e16, 1.0, -1e16)], 'out': struct.pack('<d', sum((1e16, 1.0, -1e16))).hex()})
    for k in range(100):
        x = rng.uniform(1e-3, 1e3)
        for e in (1 / 3, -2 / 3):
            out.append({'fn': 'pow', 'args': [struct.pack('<d', x).hex(), struct.pack('<d', e).hex()], 'out': struct.pack('<d', x ** e).hex()})
        out.append({'fn': 'log', 'args': [struct.pack('<d', x).hex()], 'out': struct.pack('<d', math.log(x)).hex()})
    # the rings of finders._SHAPES
    from refinery.lib.qr import finders
    rings = [list(r.pick(list(range(441)))) for s in finders._SHAPES for r in (s.dark, s.light, s.core)]
    out.append({'fn': 'rings', 'args': [], 'out': rings})
    return out


# ---------------------------------------------------------------------------------------------
# A QR encoder of our own, to make pictures of codes for the `qr` unit: all versions, levels and
# masks, every kind of text, ECI, FNC1, structured append, and malformed bit streams.

GF_EXP = [0] * 512
GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    GF_EXP[_i] = _x
    GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    GF_EXP[_i] = GF_EXP[_i - 255]


def gf_mul(a, b):
    return 0 if a == 0 or b == 0 else GF_EXP[GF_LOG[a] + GF_LOG[b]]


def rs_generator(n):
    g = [1]
    for i in range(n):
        g2 = [0] * (len(g) + 1)
        for j, c in enumerate(g):
            g2[j] ^= c
            g2[j + 1] ^= gf_mul(c, GF_EXP[i])
        g = g2
    return g


def rs_encode(data, n):
    gen = rs_generator(n)
    msg = list(data) + [0] * n
    for i in range(len(data)):
        c = msg[i]
        if c:
            for j in range(1, len(gen)):
                msg[i + j] ^= gf_mul(gen[j], c)
    return msg[len(data):]


def qr_tables():
    from refinery.lib.qr import tables
    return tables


class Bits:
    def __init__(self):
        self.bits = []

    def add(self, value, count):
        for k in range(count - 1, -1, -1):
            self.bits.append((value >> k) & 1)


ALNUM = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:'


def segment(bits: Bits, kind: str, payload, version: int, count: int | None = None):
    t = qr_tables()
    if kind == 'numeric':
        bits.add(1, 4)
        bits.add(len(payload) if count is None else count, t.char_count_bits(1, version))
        for k in range(0, len(payload), 3):
            group = payload[k:k + 3]
            bits.add(int(group), (4, 7, 10)[len(group) - 1])
    elif kind == 'alnum':
        bits.add(2, 4)
        bits.add(len(payload) if count is None else count, t.char_count_bits(2, version))
        for k in range(0, len(payload), 2):
            group = payload[k:k + 2]
            if len(group) == 2:
                bits.add(ALNUM.index(group[0]) * 45 + ALNUM.index(group[1]), 11)
            else:
                bits.add(ALNUM.index(group), 6)
    elif kind == 'byte':
        bits.add(4, 4)
        bits.add(len(payload) if count is None else count, t.char_count_bits(4, version))
        for b in payload:
            bits.add(b, 8)
    elif kind == 'kanji':
        data = payload.encode('shift_jis')
        bits.add(8, 4)
        bits.add(len(data) // 2 if count is None else count, t.char_count_bits(8, version))
        for k in range(0, len(data), 2):
            v = data[k] << 8 | data[k + 1]
            v -= 0x8140 if v <= 0x9FFC else 0xC140
            bits.add((v >> 8) * 0xC0 + (v & 0xFF), 13)
    elif kind == 'hanzi':
        data = payload.encode('gb2312')
        bits.add(13, 4)
        bits.add(1, 4)
        bits.add(len(data) // 2 if count is None else count, t.char_count_bits(13, version))
        for k in range(0, len(data), 2):
            v = data[k] << 8 | data[k + 1]
            v -= 0xA1A1 if v <= 0xAAFE else 0xA6A1
            bits.add((v >> 8) * 0x60 + (v & 0xFF), 13)
    elif kind == 'eci':
        bits.add(7, 4)
        if payload < 128:
            bits.add(payload, 8)
        elif payload < 16384:
            bits.add(0x8000 | payload, 16)
        else:
            bits.add(0xC00000 | payload, 24)
    elif kind == 'fnc1':
        bits.add(5, 4)
    elif kind == 'industry':
        bits.add(9, 4)
        bits.add(payload, 8)
    elif kind == 'series':
        part, parts, parity = payload
        bits.add(3, 4)
        bits.add(part - 1, 4)
        bits.add(parts - 1, 4)
        bits.add(parity, 8)
    elif kind == 'raw':
        value, width = payload
        bits.add(value, width)
    else:
        raise ValueError(kind)


def data_capacity(version: int, level: int) -> tuple[int, int]:
    t = qr_tables()
    size = t.version_size(version)
    reserved = t.function_modules(size)
    modules = size * size - len(reserved)
    total = modules // 8
    count, extra = t.EC_BLOCKS[version][level]
    return total, total - count * extra


def encode(segments, version: int, level: int, mask: int, terminate: bool = True, pad: bool = True) -> list[list[int]]:
    t = qr_tables()
    total, capacity = data_capacity(version, level)
    bits = Bits()
    for kind, payload, *rest in segments:
        segment(bits, kind, payload, version, *rest)
    if len(bits.bits) > capacity * 8:
        raise OverflowError('too much data')
    if terminate:
        bits.add(0, min(4, capacity * 8 - len(bits.bits)))
    while len(bits.bits) % 8:
        bits.bits.append(0)
    data = [int(''.join(map(str, bits.bits[k:k + 8])), 2) for k in range(0, len(bits.bits), 8)]
    filler = 0
    while len(data) < capacity:
        data.append((0xEC, 0x11)[filler % 2] if pad else 0)
        filler += 1
    count, extra = t.EC_BLOCKS[version][level]
    longer = capacity % count
    short = capacity // count
    blocks, k = [], 0
    for b in range(count):
        n = short + (1 if b >= count - longer else 0)
        blocks.append(data[k:k + n])
        k += n
    ecc = [rs_encode(block, extra) for block in blocks]
    codewords = []
    for i in range(short + 1):
        for block in blocks:
            if i < len(block):
                codewords.append(block[i])
    for i in range(extra):
        for e in ecc:
            codewords.append(e[i])
    size = t.version_size(version)
    reserved = t.function_modules(size)
    grid = [[0] * size for _ in range(size)]
    for (r, c), dark in reserved.items():
        grid[r][c] = 1 if dark else 0
    stream = [(byte >> (7 - k)) & 1 for byte in codewords for k in range(8)]
    order = []
    for right in range(size - 1, 0, -2):
        going_up = ((size - 1 - right) // 2) % 2 == 0
        if right <= t.TIMING_LINE:
            right -= 1
        for row in (range(size - 1, -1, -1) if going_up else range(size)):
            for column in (right, right - 1):
                if (row, column) not in reserved:
                    order.append((row, column))
    for k, (r, c) in enumerate(order):
        bit = stream[k] if k < len(stream) else 0
        grid[r][c] = bit ^ (1 if t.MASK_FUNCTIONS[mask](r, c) else 0)
    fmt = t.FORMAT_INFO_STRINGS[level * 8 + mask]
    for places in t.format_places(size):
        for k, (r, c) in enumerate(places):
            grid[r][c] = (fmt >> (14 - k)) & 1
    if version >= 7:
        value = version << 12
        rem = value
        for k in range(17, 11, -1):
            if rem >> k & 1:
                rem ^= 0x1F25 << (k - 12)
        info = value | rem
        for k in range(18):
            bit = info >> k & 1
            grid[k // 3][size - 11 + k % 3] = bit
            grid[size - 11 + k % 3][k // 3] = bit
    return grid


def render(grid, scale: int = 4, margin: int = 4, dark: int = 0, light: int = 255) -> Image.Image:
    size = len(grid)
    im = Image.new('L', (size + 2 * margin, size + 2 * margin), light)
    im.putdata([dark if (0 <= y - margin < size and 0 <= x - margin < size and grid[y - margin][x - margin]) else light
                for y in range(size + 2 * margin) for x in range(size + 2 * margin)])
    return im.resize((im.width * scale, im.height * scale), Resampling.NEAREST)


def png(im: Image.Image, **kw) -> bytes:
    import io
    stream = io.BytesIO()
    im.save(stream, 'PNG', **kw)
    return stream.getvalue()


def saved(im: Image.Image, fmt: str, **kw) -> bytes:
    import io
    stream = io.BytesIO()
    im.save(stream, fmt, **kw)
    return stream.getvalue()


def questions():
    """
    Writes `temp/image/qr/candidates.jsonl`: questions for `ask.py` with a name each.
    """
    import sys
    sys.path.insert(0, str(Path('refinery')))
    from test.lib.qr import pictures as P

    qrng = random.Random(0x51)
    out: list[tuple[str, bytes]] = []

    def add(name, data):
        out.append((name, data))

    def text(n):
        return bytes(qrng.choice(b'abcdefghijklmnopqrstuvwxyz0123456789 /:.-') for _ in range(n))

    levels = {'M': 0, 'L': 1, 'H': 2, 'Q': 3}
    # every version with each level once, masks in turn, byte mode
    for version in range(1, 41):
        for name, level in levels.items():
            if version > 12 and qrng.random() < 0.6:
                continue
            mask = (version + level) % 8
            _, capacity = data_capacity(version, level)
            n = max(1, min(capacity - 3, qrng.randrange(1, capacity)))
            payload = text(n)
            try:
                grid = encode([('byte', payload)], version, level, mask)
            except OverflowError:
                continue
            scale = 1 if version > 25 else 2 if version > 10 else 3
            add(F'v{version}-{name}-m{mask}-byte{n}', png(render(grid, scale)))
    # all masks
    for mask in range(8):
        grid = encode([('alnum', 'HELLO WORLD $%*+-./:')], 2, 0, mask)
        add(F'mask{mask}', png(render(grid, 3)))
    # kinds of text
    kinds = [
        [('numeric', '0123456789012345678901234567890')],
        [('numeric', '1')], [('numeric', '12')], [('numeric', '1234')],
        [('alnum', 'A')], [('alnum', 'AB:C')],
        [('kanji', '漢字テスト日本語')],
        [('hanzi', '中文测试')],
        [('eci', 26), ('byte', 'grüße'.encode('utf8'))],
        [('eci', 1000), ('byte', b'wide eci')],
        [('eci', 20000), ('byte', b'wider eci')],
        [('byte', b'mixed '), ('numeric', '123456'), ('alnum', 'ABC'), ('kanji', '点')],
        [('fnc1', None), ('alnum', '01234%ABC%%D')],
        [('fnc1', None), ('numeric', '0104912345123459')],
        [('industry', 37), ('alnum', 'AB%CD')],
        [('industry', 165), ('byte', b'letter A')],
        [('industry', 5), ('byte', b'%%x')],
        [('series', (1, 3, 0x5A)), ('byte', b'part one')],
        [('series', (3, 3, 0x5A)), ('byte', b'part three')],
        [('series', (16, 16, 255)), ('alnum', 'LAST')],
        [('byte', b'before unknown'), ('raw', (0b0110, 4)), ('raw', (0xFFFF, 16))],
        [('raw', (0b1010, 4)), ('raw', (0x1234, 16))],
        [('raw', (0b1111, 4))],
        [('numeric', '999', 2), ('raw', (0b1111111111, 10))],
        [('raw', (0b0001, 4)), ('raw', (5, 10)), ('raw', (1023, 10)), ('raw', (127, 7))],
        [('raw', (0b0010, 4)), ('raw', (3, 9)), ('raw', (2047, 11)), ('raw', (63, 6))],
        [('raw', (0b0010, 4)), ('raw', (4, 9)), ('raw', (2024, 11)), ('raw', (2026, 11))],
        [('raw', (0b1101, 4)), ('raw', (1, 4)), ('raw', (2, 8)), ('raw', (95, 13)), ('raw', (0x60 * 3 + 5, 13))],
        [('byte', b'count beyond the end', 255)],
        [('numeric', '12345678', 200)],
        [('raw', (0, 4))],
        [('eci', 3)],
        [('series', (2, 2, 7))],
    ]
    for k, segs in enumerate(kinds):
        for version, level in ((1, 1), (3, 3), (10, 0)):
            try:
                grid = encode(segs, version, level, k % 8)
            except (OverflowError, ValueError):
                continue
            add(F'kind{k}-v{version}', png(render(grid, 3)))
    # no terminator and no padding
    grid = encode([('byte', b'x' * 17)], 1, 1, 3, terminate=False, pad=False)
    add('full-no-terminator', png(render(grid, 3)))
    grid = encode([('numeric', '1')], 1, 1, 4, terminate=False, pad=False)
    add('zero-padding', png(render(grid, 3)))
    # damaged codewords: flip modules within and beyond the capacity
    for version, level in ((2, 1), (5, 2), (7, 3), (12, 0)):
        grid = encode([('byte', text(20))], version, level, 2)
        size = len(grid)
        for flips in (3, 10, 25, 60):
            g = [row[:] for row in grid]
            for _ in range(flips):
                r, c = qrng.randrange(9, size - 9), qrng.randrange(9, size - 9)
                g[r][c] ^= 1
            add(F'damaged-v{version}-{flips}', png(render(g, 3)))
    # damaged format information
    grid = encode([('byte', b'format')], 2, 1, 5)
    g = [row[:] for row in grid]
    for r, c in qr_tables().format_places(len(g))[0][:4]:
        g[r][c] ^= 1
    add('format-first-copy-damaged', png(render(g, 3)))
    for r, c in qr_tables().format_places(len(g))[1][:4]:
        g[r][c] ^= 1
    add('format-both-damaged', png(render(g, 3)))
    # transposed and mirrored
    grid = encode([('byte', b'transposed')], 3, 1, 1)
    add('transposed', png(render([list(col) for col in zip(*grid)], 3)))
    add('mirrored', png(ImageOps.mirror(render(grid, 3))))
    add('flipped', png(ImageOps.flip(render(grid, 3))))
    for angle in (90, 180, 270):
        add(F'rot{angle}', png(render(grid, 3).rotate(angle)))
    # scales and margins
    grid = encode([('byte', b'https://ex.test/scale')], 2, 0, 6)
    for scale in (1, 2, 3, 5, 8):
        for margin in (0, 1, 4):
            add(F'scale{scale}-margin{margin}', png(render(grid, scale, margin)))
    # shades, inverted, low contrast
    for dark, light in ((0, 255), (255, 0), (60, 200), (120, 124), (200, 60), (0, 40), (220, 255)):
        add(F'shades{dark}-{light}', png(render(grid, 3, 4, dark, light)))
    # rotations, perspective, blur, noise
    base = render(encode([('byte', b'distorted picture of a code')], 3, 3, 0), 5)
    for angle in (3, 7, 15, 30, 45, 60, 143, 200):
        add(F'rotate{angle}', png(base.rotate(angle, Resampling.BICUBIC, expand=True, fillcolor=255)))
    for radius in (0.6, 1.0, 1.5, 2.2, 3.0):
        add(F'blur{radius}', png(base.filter(ImageFilter.GaussianBlur(radius))))
    for deviation in (10, 30, 60):
        noise = Image.frombytes('L', base.size, bytes(min(255, max(0, round(qrng.gauss(128, deviation)))) for _ in range(base.width * base.height)))
        add(F'noise{deviation}', png(ImageChops.add(base, noise, 1, -128)))
    for k in range(10):
        w, h = base.size
        g = qrng.uniform(-0.0015, 0.0015)
        hh = qrng.uniform(-0.0015, 0.0015)
        a = 1 + qrng.uniform(-0.15, 0.15)
        b = qrng.uniform(-0.3, 0.3)
        d = qrng.uniform(-0.3, 0.3)
        e = 1 + qrng.uniform(-0.15, 0.15)
        data = (a, b, -w * 0.05, d, e, -h * 0.05, g, hh)
        im = base.transform(base.size, Transform.PERSPECTIVE, data, Resampling.BILINEAR, fillcolor=255)
        add(F'perspective{k}', png(im))
    for factor in (0.43, 0.61, 0.77, 1.3, 1.74):
        im = render(encode([('byte', b'resized code')], 2, 1, 7), 4)
        side = round(im.width * factor)
        for resample in (Resampling.NEAREST, Resampling.BILINEAR, Resampling.BICUBIC, Resampling.LANCZOS):
            add(F'resized{factor}-{resample.name}', png(im.resize((side, side), resample)))
    # many codes in one picture
    codes = [render(encode([('byte', F'code number {k}'.encode())], 1 + k % 4, k % 4, k % 8), 3) for k in range(6)]
    sheet = Image.new('L', (3 * 130, 2 * 130), 255)
    for k, im in enumerate(codes):
        sheet.paste(im, (k % 3 * 130, k // 3 * 130))
    add('sheet-of-six', png(sheet))
    series = [render(encode([('series', (k + 1, 3, 0x33)), ('byte', F'piece {k}'.encode())], 1, 1, k), 3) for k in range(3)]
    sheet = Image.new('L', (3 * 90, 90), 255)
    for k, im in enumerate(series):
        sheet.paste(im, (k * 90, 0))
    add('series-of-three', png(sheet))
    nested = render(encode([('byte', b'outer code with an inner one')], 6, 2, 3), 6)
    inner = render(encode([('byte', b'inner')], 1, 1, 0), 1, 1)
    nested.paste(inner, (nested.width // 2 - 5, nested.height // 2 - 5))
    add('nested', png(nested))
    # colour modes and file formats
    im = render(encode([('byte', b'colour modes')], 2, 3, 4), 3)
    add('mode-1', png(im.convert('1')))
    add('mode-P', png(im.convert('P')))
    add('mode-RGB', png(im.convert('RGB')))
    add('mode-RGBA', png(im.convert('RGBA')))
    add('mode-LA', png(im.convert('LA')))
    rgba = im.convert('RGBA')
    rgba.putalpha(ImageOps.invert(im))
    add('alpha-from-code', png(rgba))
    la = im.convert('LA')
    la.putalpha(128)
    add('alpha-half', png(la))
    la.putalpha(0)
    add('alpha-zero', png(la))
    rgb = im.convert('RGB')
    add('rgb-trns-white', png(rgb, transparency=(255, 255, 255)))
    add('rgb-trns-black', png(rgb, transparency=(0, 0, 0)))
    add('l-trns-white', png(im, transparency=255))
    add('l-trns-black', png(im, transparency=0))
    pal = im.convert('P')
    add('p-trns', png(pal, transparency=0))
    i16 = im.convert('I').point(lambda v: v * 200 + 300).convert('I;16')
    add('mode-I16', png(i16))
    i16 = im.convert('I').point(lambda v: v * 255 + 5).convert('I;16')
    add('mode-I16-wide', png(i16))
    i16 = im.convert('I').point(lambda v: v / 255).convert('I;16')
    add('mode-I16-0-1', png(i16))
    add('gif', saved(im, 'GIF'))
    add('gif-rgb', saved(im.convert('RGB'), 'GIF'))
    add('bmp', saved(im, 'BMP'))
    add('bmp-rgb', saved(im.convert('RGB'), 'BMP'))
    add('bmp-1', saved(im.convert('1'), 'BMP'))
    add('ppm', saved(im, 'PPM'))
    add('ppm-rgb', saved(im.convert('RGB'), 'PPM'))
    add('tga', saved(im, 'TGA'))
    add('ico', saved(im.resize((64, 64), Resampling.NEAREST), 'ICO'))
    colour = Image.merge('RGB', (im, ImageOps.invert(im), im.point(lambda v: v // 2)))
    add('colour-channels', png(colour))
    # not a code
    add('white', png(Image.new('L', (50, 50), 255)))
    add('black', png(Image.new('L', (50, 50), 0)))
    add('one-pixel', png(Image.new('L', (1, 1), 0)))
    add('one-row', png(Image.new('L', (40, 1), 128)))
    add('one-column', png(Image.new('L', (1, 40), 128)))
    add('gradient', png(Image.linear_gradient('L').resize((80, 80))))
    add('noise', png(Image.frombytes('L', (90, 90), bytes(qrng.randrange(256) for _ in range(8100)))))
    add('finder-only', png(render(encode([('byte', b'x')], 1, 1, 0), 3).crop((0, 0, 45, 45))))
    add('three-finders', png(render([[1 if (r < 7 and c < 7) or (r < 7 and c > 13) or (r > 13 and c < 7) else 0 for c in range(21)] for r in range(21)], 3)))
    add('garbage', b'garbage that is not an image')
    add('empty', b'')
    add('truncated-png', png(im)[:60])
    add('png-header-only', png(im)[:33])
    # pictures of the reference tests
    small, medium, large = P.SMALL, P.MEDIUM, P.LARGE
    for code_name, code in (('small', small), ('medium', medium), ('large', large)):
        for fn in (P.plain, P.resized, P.enlarged_unevenly, P.blurred_and_cut_by_half_a_module, P.cut_by_four_fifths_of_a_module,
                   P.turned_a_little, P.turned_by_any_angle, P.inverted, P.inverted_without_a_margin, P.mirrored,
                   P.transparent, P.with_a_clear_margin, P.with_an_alpha_channel_that_was_never_set, P.hidden_in_the_clear_part,
                   P.on_dark_grey_paper_turned_by_45_degrees_on_white, P.with_small_dots_for_modules, P.printed_with_dots,
                   P.with_covered_timing_patterns, P.seen_from_a_short_distance, P.seen_from_the_side, P.with_streaks,
                   P.with_smudged_finders, P.with_speckles, P.slanted, P.slanted_the_other_way, P.slanted_along_one_axis,
                   P.slanted_so_that_two_sides_meet_at_138_degrees, P.photographed, P.blurred, P.crossed_out,
                   P.with_gaps_between_the_rows):
            if code_name == 'large' and qrng.random() < 0.5:
                continue
            add(F'pictures-{fn.__name__}-{code_name}', png(fn(code)))
        for alpha in (1, 25):
            add(F'pictures-almost-clear{alpha}-{code_name}', png(P.almost_clear(code, alpha)))
        for scale in (8, 12, 5):
            add(F'pictures-black-page{scale}-{code_name}', png(P.without_a_margin_on_a_black_page(code, scale)))
        add(F'pictures-red-squares-{code_name}', png(P.with_coloured_squares_in_the_finders(code, (230, 60, 50))))
    for name in ('RARE_KANJI', 'DIGITS', 'FOUR_DIGITS', 'LETTERS', 'PERCENT_SIGNS', 'DAMAGED_LETTERS', 'PAIR_OF_LETTERS_OUT_OF_RANGE',
                 'LAST_LETTER_OUT_OF_RANGE', 'THREE_DIGITS_OUT_OF_RANGE', 'LAST_TWO_DIGITS_OUT_OF_RANGE', 'LAST_DIGIT_OUT_OF_RANGE',
                 'COUNT_BEYOND_THE_END', 'END_WITHIN_A_GROUP_OF_DIGITS', 'BYTES', 'WORD', 'LONG', 'PRODUCT', 'PRODUCT_BYTES',
                 'INDUSTRY_A', 'UNKNOWN', 'UNKNOWN_AFTER_TEXT', 'OTHER', 'INNER'):
        add(F'pictures-code-{name}', P.png(getattr(P, name)))
    add('pictures-in-coarse-noise', png(P.in_coarse_noise(medium)))
    add('pictures-soft-light', png(P.with_a_soft_light_on_one_half_of_a_finder(small, 2.5)))
    add('pictures-bent-paper', png(P.on_bent_paper(large)))
    add('pictures-shades-4', png(P.with_shades(P.drawn(medium, 4), 120, 124)))
    add('pictures-bright-light', png(P.in_shade_two_modules_away_from_a_bright_light(small)))
    add('pictures-damaged-codewords', png(P.with_damaged_codewords(medium, 3)))
    add('pictures-corner-pulled', png(P.with_its_bottom_right_corner_pulled(P.with_boxes(P.LONG, 5, P.BLACK, (0, 201, 235, 203)), 6)))
    for scale, side in ((3, 1), (6, 2), (10, 3)):
        for column, row in ((4, 4), (18, 4)):
            left, top = column * scale + (scale - side) // 2, row * scale + (scale - side) // 2
            add(F'pictures-hole{scale}-{side}-{column}', png(P.with_boxes(P.DIGITS, scale, P.WHITE, (left, top, left + side, top + side))))
    for k, damaged in enumerate((P.with_smudged_finders, P.with_streaks, P.photographed, P.inverted)):
        add(F'pictures-beside-{k}', png(P.side_by_side(damaged(small), P.plain(P.OTHER))))
    add('pictures-copies', png(P.side_by_side(P.plain(medium), P.plain(medium))))
    add('pictures-copies-turned', png(P.side_by_side(P.turned_a_little(medium), P.turned_a_little(medium))))
    for scale in (6, 7, 12):
        add(F'pictures-gaps{scale}', png(P.side_by_side(P.plain(small), P.with_gaps_between_the_modules(P.OTHER, scale))))
    black = P.transparent(small)
    white = P.clear_except(ImageOps.invert(P.drawn(P.OTHER, 4)), P.WHITE)
    joined = Image.new('RGBA', (black.width + white.width, max(black.height, white.height)))
    joined.paste(black, (0, 0))
    joined.paste(white, (black.width, 0))
    add('pictures-black-and-white-transparent', png(joined))
    add('pictures-rgba-opaque', png(P.plain(small).convert('RGBA')))
    add('pictures-fax', png(P.squeezed_as_by_a_fax(P.sheet([P.drawn(c, 5) for c in (small, P.OTHER, P.INNER)] * 2, 3))))
    add('pictures-among', png(P.among(P.slanted(small), P.crossed_out(medium), 3, 2, 4)))
    add('pictures-wall-of-finders', png(P.wall_of_finders(small, 5, 5)))
    add('pictures-dotted', png(P.dotted(120)))
    add('pictures-busy-scene', png(P.busy_scene(200, 150)))
    add('pictures-noise', png(P.noise(120)))
    for dark, light in ((300, 4095), (1000, 60000), (0, 1)):
        image = P.drawn(medium, 4).convert('I')
        narrow = image.point(lambda shade: shade * ((light - dark) / 255) + dark)
        add(F'pictures-i16-{dark}-{light}', png(narrow.convert('I;16')))
    image = P.drawn(medium, 4).convert('I;16')
    image.putpixel((0, 0), 65535)
    add('pictures-i16-outlier', png(image))
    with open(ROOT / 'temp' / 'image' / 'qr' / 'candidates.jsonl', 'w', newline='\n') as f:
        for name, data in out:
            f.write(json.dumps({'unit': 'qr', 'argv': [], 'input': 'h:' + data.hex(), 'name': name}) + '\n')
    print(len(out), 'questions', sum(len(d) for _, d in out), 'bytes')


def hard_questions(seed: int, count: int, target: str, warps: bool = False):
    """
    Pictures of codes with random distortions of random strength, so that many of them are on the
    edge of being readable and the costly kinds of guesses are made: tilted, untimed, shaded,
    warped and fitted placements, slanted and weak finders.
    """
    import math as m
    hrng = random.Random(seed)
    out = []
    versions = (7, 8, 9, 10, 11, 12, 13, 14) if warps else (1, 2, 3, 4, 5, 6, 7, 7, 8, 9, 10, 12, 14, 17, 21)
    kinds = ['bend', 'perspective', 'bend', 'stretch', 'blur', 'damage'] if warps else [
        'rotate', 'perspective', 'bend', 'blur', 'noise', 'contrast', 'shrink', 'damage', 'crop', 'light', 'stretch', 'invert']

    def bent(image, depth, step=12):
        side_w, side_h = image.size

        def at(x, y):
            return x + depth * m.sin(m.pi * y / side_h) ** 2, y + depth * m.sin(m.pi * x / side_w) ** 2
        xs = [*range(0, side_w, step), side_w]
        ys = [*range(0, side_h, step), side_h]
        mesh = [((l, t, r, b), (*at(l, t), *at(l, b), *at(r, b), *at(r, t))) for l, r in zip(xs, xs[1:]) for t, b in zip(ys, ys[1:])]
        return image.transform(image.size, Transform.MESH, mesh, Resampling.BICUBIC, fillcolor=255)

    for k in range(count):
        version = hrng.choice(versions)
        level = hrng.randrange(4)
        mask = hrng.randrange(8)
        _, capacity = data_capacity(version, level)
        n = hrng.randrange(1, max(2, capacity - 3))
        payload = bytes(hrng.randrange(32, 127) for _ in range(n))
        grid = encode([('byte', payload)], version, level, mask)
        size = len(grid)
        scale = max(1, min(8, 260 // (size + 8)))
        scale = hrng.randrange(max(1, scale - 2), scale + 1)
        im = render(grid, scale, hrng.choice((0, 1, 2, 4, 4, 6)))
        steps = []
        for step in hrng.sample(kinds, hrng.randrange(1, 4)):
            w, h = im.size
            if step == 'rotate':
                angle = hrng.uniform(0, 360)
                im = im.rotate(angle, hrng.choice((Resampling.BICUBIC, Resampling.NEAREST, Resampling.BILINEAR)), expand=True, fillcolor=255)
                steps.append(F'rotate{angle:.0f}')
            elif step == 'perspective':
                g, hh = hrng.uniform(-1.5, 1.5) / w, hrng.uniform(-1.5, 1.5) / h
                a, b, d, e = 1 + hrng.uniform(-0.2, 0.2), hrng.uniform(-0.4, 0.4), hrng.uniform(-0.4, 0.4), 1 + hrng.uniform(-0.2, 0.2)
                data = (a, b, -w * (a + b - 1) / 2, d, e, -h * (d + e - 1) / 2, g, hh)
                im = im.transform(im.size, Transform.PERSPECTIVE, data, Resampling.BILINEAR, fillcolor=255)
                steps.append('perspective')
            elif step == 'bend':
                depth = hrng.uniform(2, 14)
                im = bent(im, depth)
                steps.append(F'bend{depth:.0f}')
            elif step == 'blur':
                radius = hrng.uniform(0.4, 0.9) * scale
                im = im.filter(ImageFilter.GaussianBlur(radius))
                steps.append(F'blur{radius:.1f}')
            elif step == 'noise':
                deviation = hrng.uniform(5, 90)
                noise = Image.frombytes('L', im.size, bytes(min(255, max(0, round(hrng.gauss(128, deviation)))) for _ in range(w * h)))
                im = ImageChops.add(im, noise, 1, -128)
                steps.append(F'noise{deviation:.0f}')
            elif step == 'contrast':
                dark, light = sorted(hrng.sample(range(256), 2))
                if hrng.random() < 0.3:
                    dark, light = light, dark
                im = im.point([dark + v * (light - dark) // 255 for v in range(256)])
                steps.append(F'contrast{dark}-{light}')
            elif step == 'shrink':
                factor = hrng.uniform(0.35, 0.95)
                im = im.resize((max(1, round(w * factor)), max(1, round(h * factor))), hrng.choice((Resampling.BILINEAR, Resampling.BICUBIC, Resampling.BOX, Resampling.LANCZOS)))
                steps.append(F'shrink{factor:.2f}')
            elif step == 'damage':
                from PIL import ImageDraw
                pen = ImageDraw.Draw(im)
                for _ in range(hrng.randrange(1, 6)):
                    x, y = hrng.randrange(w), hrng.randrange(h)
                    r = hrng.randrange(1, max(2, w // 10))
                    fill = hrng.choice((0, 255))
                    if hrng.random() < 0.5:
                        pen.ellipse((x - r, y - r, x + r, y + r), fill=fill)
                    else:
                        pen.line((x, y, hrng.randrange(w), hrng.randrange(h)), fill=fill, width=hrng.randrange(1, 4))
                steps.append('damage')
            elif step == 'crop':
                l, t = hrng.randrange(0, max(1, w // 8)), hrng.randrange(0, max(1, h // 8))
                im = im.crop((l, t, w - hrng.randrange(0, max(1, w // 8)), h - hrng.randrange(0, max(1, h // 8))))
                steps.append('crop')
            elif step == 'light':
                light = Image.linear_gradient('L').rotate(hrng.uniform(0, 360)).resize(im.size)
                low = hrng.randrange(0, 200)
                light = light.point([low + v * (255 - low) // 255 for v in range(256)])
                im = ImageChops.multiply(im, light)
                steps.append(F'light{low}')
            elif step == 'stretch':
                fx, fy = hrng.uniform(0.6, 1.4), hrng.uniform(0.6, 1.4)
                im = im.resize((max(1, round(w * fx)), max(1, round(h * fy))), Resampling.BICUBIC)
                steps.append(F'stretch{fx:.2f}x{fy:.2f}')
            elif step == 'invert':
                im = ImageOps.invert(im)
                steps.append('invert')
        data = png(im)
        if max(im.size) > 600 or len(data) > 9000:
            continue
        out.append((F'hard{seed}-{k}-v{version}-s{scale}-' + '-'.join(steps), data))
    with open(ROOT / 'temp' / 'image' / 'qr' / target, 'w', newline='\n') as f:
        for name, data in out:
            f.write(json.dumps({'unit': 'qr', 'argv': [], 'input': 'h:' + data.hex(), 'name': name}) + '\n')
    print(len(out), 'questions', sum(len(d) for _, d in out), 'bytes')


def main():
    import sys
    if sys.argv[1:] == ['questions']:
        return questions()
    if sys.argv[1:2] == ['hard']:
        return hard_questions(int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5:] == ['warps'])
    gen_filters()
    gen_resample()
    gen_transform()
    gen_chops()
    with open(CORE / 'image_ops.jsonl', 'w', newline='\n') as f:
        for r in records:
            f.write(json.dumps(r) + '\n')
    with open(CORE / 'image_ops_math.jsonl', 'w', newline='\n') as f:
        for r in gen_math():
            f.write(json.dumps(r) + '\n')
    print(len(records), 'image records')


if __name__ == '__main__':
    main()
