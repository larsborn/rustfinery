"""
Dumps what Pillow computes for colour quantization (`Image.quantize`, `Image.convert('P',
palette=ADAPTIVE)`) and for GIF files written from RGB-based images to
`conformance/core/quantize.jsonl` (small images) and `conformance/core/quantize_large.jsonl`
(images with more than 65536 colours, which make the median cut coarsen its hash).
`tests/quantize.rs` compares `rustfinery::image::quant` against them.

Run with the oracle interpreter:

    oracle/.venv/Scripts/python.exe -I conformance/tools/quant_vectors.py
"""
from __future__ import annotations

import io
import json
import os
import random
import warnings

from pathlib import Path

import PIL.Image as Image

ROOT = Path(__file__).resolve().parent.parent.parent
CORE = ROOT / 'conformance' / 'core'

rng = random.Random(0x9A4B7)
warnings.simplefilter('ignore')

PRIVATE = [s.lower().encode() for s in (os.environ.get('USERNAME', ''), os.environ.get('COMPUTERNAME', '')) if s]


def private(data: bytes) -> bool:
    low = data.lower()
    for p in PRIVATE:
        if p in low or p.decode().encode('utf-16le') in low:
            return True
    return False


def packed(im: Image.Image) -> bytes:
    if im.mode == '1':
        return im.tobytes('raw', 'L')
    return im.tobytes()


def enc(im: Image.Image) -> dict:
    d = {'mode': im.mode, 'w': im.width, 'h': im.height, 'hex': packed(im).hex()}
    if im.mode in ('P', 'PA'):
        pm = im.im.getpalettemode()
        d['pmode'] = pm
        d['palette'] = bytes(im.im.getpalette(pm, pm)).hex()
    t = im.info.get('transparency')
    if isinstance(t, int):
        d['trns'] = t
    elif isinstance(t, tuple):
        d['trns'] = list(t)
    elif isinstance(t, bytes):
        d['trns'] = 'h:' + t.hex()
    if isinstance(im.info.get('background'), int):
        d['bg'] = im.info['background']
    return d


def err(e: Exception) -> dict:
    return {'error': type(e).__name__, 'message': str(e)}


def rgb_image(w: int, h: int, kind: str, mode: str = 'RGB') -> Image.Image:
    n = w * h
    if kind == 'noise':
        data = bytes(rng.randrange(256) for _ in range(3 * n))
    elif kind == 'few':
        k = rng.randrange(1, 12)
        cols = [bytes(rng.randrange(256) for _ in range(3)) for _ in range(k)]
        data = b''.join(rng.choice(cols) for _ in range(n))
    elif kind == 'many':
        k = rng.randrange(200, 400)
        cols = [bytes(rng.randrange(256) for _ in range(3)) for _ in range(k)]
        data = b''.join(rng.choice(cols) for _ in range(n))
    elif kind == 'gradient':
        data = b''.join(bytes(((x * 255) // max(w - 1, 1), (y * 255) // max(h - 1, 1), (x * y) % 256)) for y in range(h) for x in range(w))
    elif kind == 'clusters':
        centers = [tuple(rng.randrange(256) for _ in range(3)) for _ in range(rng.randrange(2, 7))]
        out = bytearray()
        for _ in range(n):
            c = rng.choice(centers)
            out += bytes(max(0, min(255, v + rng.randrange(-12, 13))) for v in c)
        data = bytes(out)
    elif kind == 'gray':
        data = b''.join(bytes((v, v, v)) for v in (rng.randrange(256) for _ in range(n)))
    elif kind == 'lowbits':
        data = bytes(rng.randrange(4) * 85 for _ in range(3 * n))
    elif kind == 'single':
        c = bytes(rng.randrange(256) for _ in range(3))
        data = c * n
    else:
        raise ValueError(kind)
    im = Image.frombytes('RGB', (w, h), data)
    if mode == 'RGBA':
        alpha = Image.frombytes('L', (w, h), bytes(rng.choice((0, 0, 255, 255, 128, rng.randrange(256))) for _ in range(n)))
        im.putalpha(alpha)
    return im


KINDS = ['noise', 'few', 'many', 'gradient', 'clusters', 'gray', 'lowbits', 'single']
SIZES = [(1, 1), (2, 1), (1, 5), (3, 3), (8, 8), (16, 9), (17, 31), (40, 40), (64, 48)]


def photos() -> list[Image.Image]:
    out = []
    for folder in (Path(r'C:\Windows\Web\Screen'), Path(r'C:\Windows\Web\Wallpaper\ThemeA')):
        if not folder.is_dir():
            continue
        for p in sorted(folder.glob('*.jpg'))[:3]:
            data = p.read_bytes()
            if private(data):
                continue
            im = Image.open(io.BytesIO(data)).convert('RGB')
            for k in range(2):
                w, h = rng.choice([(48, 32), (64, 64), (90, 60)])
                x = rng.randrange(0, im.width - w)
                y = rng.randrange(0, im.height - h)
                out.append(im.crop((x, y, x + w, y + h)))
    return out


def quantize_case(im: Image.Image, colors: int, method, kmeans: int) -> dict:
    v = {'op': 'quantize', 'in': im, 'colors': colors, 'method': method, 'kmeans': kmeans}
    try:
        out = im.quantize(colors, method, kmeans)
        v['out'] = enc(out)
        v['py_palette'] = [out.palette.mode, bytes(out.palette.palette).hex()]
    except Exception as e:
        v.update(err(e))
    return v


def adaptive_case(im: Image.Image, colors: int) -> dict:
    v = {'op': 'adaptive', 'in': im, 'colors': colors}
    try:
        out = im.convert('P', palette=Image.Palette.ADAPTIVE, colors=colors)
        out.load()
        v['out'] = enc(out)
    except Exception as e:
        v.update(err(e))
    return v


def gif_case(im: Image.Image) -> dict:
    v = {'op': 'gif', 'in': im}
    try:
        b = io.BytesIO()
        im.save(b, 'GIF')
        v['bytes'] = b.getvalue().hex()
    except Exception as e:
        v.update(err(e))
    return v


def small_vectors() -> list[dict]:
    vs = []
    inputs = []
    for w, h in SIZES:
        for kind in KINDS:
            inputs.append(rgb_image(w, h, kind))
    inputs += photos()
    for im in inputs:
        for method in (None, 0, 1, 2):
            kmeans = rng.choice((0, 0, 1, 3))
            colors = rng.choice((256, 256, 16, 2, 1, 7, 64))
            vs.append(quantize_case(im, colors, method, kmeans))
        vs.append(quantize_case(im, 256, 1, 0))
        vs.append(adaptive_case(im, 256))
        vs.append(gif_case(im))
    # other source modes of quantize
    for w, h in SIZES[3:]:
        for kind in ('noise', 'few', 'gradient', 'clusters'):
            rgb = rgb_image(w, h, kind)
            for mode in ('L', 'P'):
                im = rgb.convert(mode)
                for method in (0, 1, 2):
                    vs.append(quantize_case(im, rng.choice((256, 8, 3)), method, rng.choice((0, 2))))
            rgba = rgb_image(w, h, kind, 'RGBA')
            vs.append(quantize_case(rgba, 256, None, 0))
            vs.append(quantize_case(rgba, rng.choice((256, 100, 64, 10, 1)), 2, 0))
            vs.append(quantize_case(rgba, 256, 0, 0))
            vs.append(quantize_case(rgba, 256, 3, 0))
            vs.append(adaptive_case(rgba, 256))
            vs.append(gif_case(rgba))
            # P with an RGBA palette
            p = rgba.quantize(64)
            vs.append(quantize_case(p, 16, 0, 0))
            vs.append(quantize_case(p, 16, 2, 0))
    # transparency that convert('P', palette=ADAPTIVE) has to carry over
    for w, h in SIZES[2:]:
        for kind in ('few', 'many', 'noise', 'lowbits'):
            im = rgb_image(w, h, kind)
            px = im.getpixel((rng.randrange(w), rng.randrange(h)))
            for t in (px, (1, 2, 3), (255, 255, 255), (300, 0, 7)):
                im2 = im.copy()
                im2.info['transparency'] = t
                vs.append(adaptive_case(im2, 256))
                vs.append(adaptive_case(im2, rng.choice((8, 2, 255))))
                vs.append(gif_case(im2))
            im2 = im.copy()
            im2.info['transparency'] = 0x030201
            vs.append(adaptive_case(im2, 256))
            im2 = im.copy()
            im2.info['transparency'] = px
            im2.info['background'] = rng.randrange(0, 3)
            vs.append(adaptive_case(im2, rng.choice((2, 3, 256))))
        lm = rgb_image(w, h, 'few').convert('L')
        lm.info['transparency'] = lm.getpixel((0, 0))
        vs.append(adaptive_case(lm, 256))
    # modes that cannot be quantized, and bad arguments
    base = rgb_image(8, 8, 'noise')
    for mode in ('CMYK', 'YCbCr', 'RGBX', 'LAB', 'HSV', 'I', 'F', '1', 'LA'):
        im = base.convert(mode) if mode not in ('LAB', 'HSV') else Image.frombytes(mode, base.size, base.tobytes())
        vs.append(quantize_case(im, 256, None, 0))
        vs.append(adaptive_case(im, 256))
        vs.append(gif_case(im))
    for colors in (0, 257, -1):
        vs.append(quantize_case(base, colors, None, 0))
    vs.append(quantize_case(base, 256, 0, -1))
    vs.append(quantize_case(base, 256, 7, 0))
    vs.append(quantize_case(Image.new('RGB', (0, 4)), 256, 0, 0))
    vs.append(quantize_case(Image.new('RGB', (0, 4)), 256, 2, 0))
    # empty images are returned before the arguments are checked
    for size in ((5, 0), (0, 0)):
        for mode in ('RGB', 'CMYK', 'RGBA'):
            empty = Image.new(mode, size)
            vs.append(quantize_case(empty, 0, None, 0))
            vs.append(adaptive_case(empty, 256))
    return vs


def large_vectors() -> list[dict]:
    vs = []
    for w, h, kind in ((260, 260, 'noise'), (300, 300, 'noise'), (300, 240, 'gradient'), (330, 300, 'clusters')):
        im = rgb_image(w, h, kind)
        vs.append(quantize_case(im, 256, 0, 0))
        vs.append(quantize_case(im, 37, 0, 2))
        vs.append(quantize_case(im, 256, 2, 0))
        vs.append(gif_case(im))
    return vs


def write(name: str, vs: list[dict]):
    # one line per input image with all cases computed from it
    groups: dict[int, tuple[Image.Image, list[dict]]] = {}
    for v in vs:
        im = v.pop('in')
        groups.setdefault(id(im), (im, []))[1].append(v)
    path = CORE / name
    with path.open('w', encoding='utf-8', newline='\n') as f:
        for im, cases in groups.values():
            f.write(json.dumps({'in': enc(im), 'cases': cases}, separators=(',', ':')) + '\n')
    print(f'{path.name}: {len(vs)} vectors, {path.stat().st_size} bytes')


if __name__ == '__main__':
    write('quantize.jsonl', small_vectors())
    write('quantize_large.jsonl', large_vectors())
