"""
Builds a benign image corpus with Pillow and dumps what `Image.save(fp, 'WEBP', **options)` of
Pillow writes (libwebp 1.6.0) for every image and a grid of options to
`conformance/core/webp_save_*.jsonl`. The inputs are stored as PNG files (decoded by the PNG
port on the Rust side), so that every mode that reaches the WebP encoder is covered.

Run with the oracle interpreter:

    oracle/.venv/Scripts/python.exe -I conformance/tools/webp_vectors.py
"""
from __future__ import annotations

import io
import json
import random
import sys

from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

ROOT = Path(__file__).resolve().parent.parent.parent
CORE = ROOT / 'conformance' / 'core'
LIMIT = 9 * 1024 * 1024

rng = random.Random(0x3EB9)


def gradient(w, h, alpha=None):
    im = Image.new('RGBA', (w, h))
    px = im.load()
    for y in range(h):
        for x in range(w):
            a = 255
            if alpha == 'smooth':
                a = (x * 255) // max(1, w - 1)
            elif alpha == 'binary':
                a = 255 if (x // 4 + y // 4) % 2 else 0
            elif alpha == 'levels':
                a = ((x * 7 + y * 3) % 5) * 63
            elif alpha == 'noise':
                a = rng.randrange(256)
            elif alpha == 'holes':
                a = 0 if (x - w // 2) ** 2 + (y - h // 2) ** 2 < (min(w, h) // 3) ** 2 else 255
            px[x, y] = ((x * 255) // max(1, w - 1), (y * 255) // max(1, h - 1), ((x ^ y) * 5) & 255, a)
    return im


def noise(w, h, mode):
    bands = len(mode)
    return Image.frombytes(mode, (w, h), bytes(rng.randrange(256) for _ in range(w * h * bands)))


def shapes(w, h, alpha):
    im = Image.new('RGBA', (w, h), (rng.randrange(256), rng.randrange(256), rng.randrange(256), 0 if alpha else 255))
    d = ImageDraw.Draw(im)
    for _ in range(8):
        x0, y0 = rng.randrange(w), rng.randrange(h)
        box = [x0, y0, x0 + rng.randrange(1, w + 1), y0 + rng.randrange(1, h + 1)]
        fill = (rng.randrange(256), rng.randrange(256), rng.randrange(256), rng.choice([0, 96, 200, 255]) if alpha else 255)
        if rng.random() < 0.5:
            d.ellipse(box, fill=fill)
        else:
            d.rectangle(box, fill=fill)
    d.line([0, 0, w, h], fill=(255, 255, 255, 255), width=1)
    return im


def corpus():
    sizes = [(1, 1), (1, 7), (9, 1), (2, 2), (3, 5), (8, 8), (15, 17), (16, 16), (24, 40), (33, 31), (64, 64), (97, 45), (130, 70)]
    for (w, h) in sizes:
        yield 'grad_%dx%d' % (w, h), gradient(w, h).convert('RGB')
        for a in ['smooth', 'binary', 'levels', 'noise', 'holes']:
            yield 'grad_%s_%dx%d' % (a, w, h), gradient(w, h, a)
        yield 'noise_rgb_%dx%d' % (w, h), noise(w, h, 'RGB')
        yield 'noise_rgba_%dx%d' % (w, h), noise(w, h, 'RGBA')
        s = shapes(w, h, False)
        yield 'shapes_%dx%d' % (w, h), s.convert('RGB')
        yield 'shapes_blur_%dx%d' % (w, h), s.filter(ImageFilter.GaussianBlur(1.5)).convert('RGB')
        yield 'shapes_alpha_%dx%d' % (w, h), shapes(w, h, True)
        yield 'L_%dx%d' % (w, h), gradient(w, h).convert('L')
        yield 'LA_%dx%d' % (w, h), gradient(w, h, 'binary').convert('LA')
        yield '1_%dx%d' % (w, h), noise(w, h, 'L').convert('1')
        p = s.convert('RGB').convert('P', palette=Image.Palette.ADAPTIVE, colors=16)
        yield 'P_%dx%d' % (w, h), p
        pt = p.copy()
        pt.info['transparency'] = 0
        yield 'Ptrns_%dx%d' % (w, h), pt
        rt = gradient(w, h).convert('RGB')
        rt.info['transparency'] = rt.getpixel((0, 0))
        yield 'RGBtrns_%dx%d' % (w, h), rt
        yield 'flat_%dx%d' % (w, h), Image.new('RGB', (w, h), (rng.randrange(256), rng.randrange(256), rng.randrange(256)))
        yield 'flat_transparent_%dx%d' % (w, h), Image.new('RGBA', (w, h), (10, 20, 30, 0))
    # larger images (several analysis segments, many macroblocks)
    for (w, h) in [(256, 192), (320, 240)]:
        s = shapes(w, h, False).filter(ImageFilter.GaussianBlur(2))
        yield 'large_%dx%d' % (w, h), s.convert('RGB')
        g = gradient(w, h, 'holes')
        yield 'large_alpha_%dx%d' % (w, h), Image.alpha_composite(g, shapes(w, h, True))
    # small images that exist on this machine
    icons = Path(sys.base_prefix) / 'Lib' / 'idlelib' / 'Icons'
    for p in sorted(icons.glob('*.png')) + sorted(icons.glob('*.gif')):
        im = Image.open(p)
        im.load()
        yield 'idle_' + p.name, im


OPTION_SETS = [{}]
OPTION_SETS += [{'quality': q} for q in [0, 1, 5, 20, 50, 75, 90, 95, 99, 100]]
OPTION_SETS += [{'method': m} for m in [0, 1, 2, 3, 5, 6]]
OPTION_SETS += [{'quality': q, 'method': m} for q, m in [(30, 0), (60, 1), (97, 2), (10, 3), (85, 5), (70, 6)]]
OPTION_SETS += [{'alpha_quality': a} for a in [0, 10, 50, 70, 71, 90, 99]]
OPTION_SETS += [{'exact': True}, {'exact': True, 'method': 6}]
OPTION_SETS += [{'lossless': True}]
OPTION_SETS += [{'lossless': True, 'quality': q, 'method': m} for q, m in [(0, 0), (25, 1), (50, 2), (75, 3), (100, 4), (90, 5), (100, 6)]]
OPTION_SETS += [{'lossless': True, 'exact': True}]

SMALL = 40 * 40


def main():
    files = {}
    counts = {}
    for name, im in corpus():
        png = io.BytesIO()
        im.save(png, 'PNG')
        png = png.getvalue()
        src = Image.open(io.BytesIO(png))
        src.load()
        big = src.width * src.height > SMALL
        sets = OPTION_SETS if not big else [{}, {'quality': 50}, {'method': 6}, {'method': 0}, {'alpha_quality': 50}, {'lossless': True}]
        for opts in sets:
            rec = {'name': name, 'input': png.hex(), 'options': opts, 'output': None, 'error': None}
            try:
                out = io.BytesIO()
                src.save(out, 'WEBP', **opts)
                rec['output'] = out.getvalue().hex()
            except Exception as e:  # noqa: BLE001
                rec['error'] = '%s: %s' % (type(e).__name__, e)
            kind = 'lossless' if opts.get('lossless') else 'lossy'
            key = kind
            line = json.dumps(rec) + '\n'
            idx = 0
            while True:
                fn = 'webp_save_%s_%d.jsonl' % (key, idx)
                if files.get(fn, 0) + len(line) < LIMIT:
                    break
                idx += 1
            files[fn] = files.get(fn, 0) + len(line)
            counts[fn] = counts.get(fn, 0) + 1
            with open(CORE / fn, 'a', newline='\n') as f:
                f.write(line)
    for fn in sorted(files):
        print(fn, counts[fn], files[fn])


if __name__ == '__main__':
    for old in CORE.glob('webp_save_*.jsonl'):
        old.unlink()
    main()
