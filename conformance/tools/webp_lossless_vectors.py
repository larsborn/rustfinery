"""Writes conformance/core/webp_lossless*.jsonl: Pillow's lossless WEBP output for synthetic
benign images (gradients, noise, palette images, alpha variants, odd sizes) over methods,
qualities and the `exact` flag, plus `webp_lossless_alpha.jsonl`: alpha planes of lossy RGBA
saves whose ALPH chunk is VP8L-compressed without filtering (the payload is then exactly the
VP8L stream of the alpha plane at method 4 / quality 32).

Run with the oracle: oracle/.venv/Scripts/python.exe -I conformance/tools/webp_lossless_vectors.py
"""
import io
import json
import math
import os
import random
import struct

from PIL import Image, features

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, 'core')
MAX_FILE = 9 * 1024 * 1024


def images(rng):
    sizes = [(1, 1), (2, 3), (5, 1), (7, 7), (16, 16), (23, 11), (40, 40), (64, 33), (97, 61)]
    for (w, h) in sizes:
        for kind in ('grad', 'noise', 'pal2', 'pal4', 'pal16', 'pal100', 'smooth', 'alpha', 'transparent', 'gray', 'cross', 'flat'):
            mode = 'RGBA' if kind in ('alpha', 'transparent', 'pal16') else 'RGB'
            pal = [(rng.randrange(256), rng.randrange(256), rng.randrange(256), rng.randrange(256)) for _ in range(256)]
            px = bytearray()
            for y in range(h):
                for x in range(w):
                    if kind == 'grad':
                        p = (x * 4, y * 3, x + y, 255)
                    elif kind == 'noise':
                        p = (rng.randrange(256), rng.randrange(256), rng.randrange(256), 255)
                    elif kind == 'pal2':
                        p = pal[(x // 3 + y // 2) % 2]
                    elif kind == 'pal4':
                        p = pal[(x + 2 * y) % 4]
                    elif kind == 'pal16':
                        p = pal[rng.randrange(16)] if rng.random() < 0.3 else pal[(x + y) % 16]
                    elif kind == 'pal100':
                        p = pal[(x * 7 + y * 13) % 100]
                    elif kind == 'smooth':
                        p = (int(128 + 100 * math.sin(x / 7.0)), int(128 + 100 * math.cos(y / 5.0)), int(128 + 60 * math.sin((x + y) / 9.0)), 255)
                    elif kind == 'alpha':
                        p = (x * 2, y * 2, 100, (x * 9 + y) & 255)
                    elif kind == 'transparent':
                        p = (rng.randrange(256), rng.randrange(256), rng.randrange(256), 0 if (x + y) % 3 else 255)
                    elif kind == 'gray':
                        g = (x * 3 + y * 2 + rng.randrange(4)) & 255
                        p = (g, g, g, 255)
                    elif kind == 'cross':
                        g = (x * 5 + y) & 255
                        p = ((g + 20) & 255, g, (g * 2) & 255, 255)
                    else:
                        p = (12, 34, 56, 255)
                    px += bytes(c & 255 for c in (p if mode == 'RGBA' else p[:3]))
            yield '%s_%dx%d' % (kind, w, h), mode, (w, h), bytes(px)


OPTIONS = [
    (75, 4, False), (0, 0, False), (10, 1, False), (25, 2, True), (50, 3, False), (80, 4, True),
    (90, 5, False), (75, 5, False), (100, 5, False), (70, 6, False), (100, 6, False), (100, 6, True),
    (30, 4, False), (100, 4, False),
]


def lossless_vectors():
    rng = random.Random(20270101)
    rows = []
    for (name, mode, size, px) in images(rng):
        im = Image.frombytes(mode, size, px)
        # Big images only with a subset of the options to keep the files small.
        opts = OPTIONS if size[0] * size[1] <= 2000 else OPTIONS[::3]
        for (q, m, exact) in opts:
            buf = io.BytesIO()
            im.save(buf, 'WEBP', lossless=True, quality=q, method=m, exact=exact)
            rows.append({
                'name': name, 'mode': mode, 'size': list(size), 'pixels': px.hex(),
                'options': {'lossless': True, 'quality': q, 'method': m, 'exact': exact},
                'output': buf.getvalue().hex(),
            })
    return rows


def alpha_vectors():
    rng = random.Random(777)
    rows = []
    sizes = [(1, 1), (3, 2), (8, 8), (17, 5), (32, 32), (50, 21), (64, 64), (120, 80)]
    for (w, h) in sizes:
        for kind in ('grad', 'noise', 'two', 'five', 'circle', 'stripes', 'blocks', 'sparse', 'ramp'):
            alpha = bytearray()
            for y in range(h):
                for x in range(w):
                    if kind == 'grad':
                        v = (x * 255 // max(1, w - 1) + y) & 255
                    elif kind == 'noise':
                        v = rng.randrange(256)
                    elif kind == 'two':
                        v = 255 if rng.random() < 0.7 else 0
                    elif kind == 'five':
                        v = rng.randrange(5) * 63
                    elif kind == 'circle':
                        v = 255 if math.hypot(x - w / 2, y - h / 2) < min(w, h) / 3 else 0
                    elif kind == 'stripes':
                        v = 255 if (x // 3 + y // 5) % 2 else 17
                    elif kind == 'blocks':
                        v = ((x // 8) * 37 + (y // 8) * 91) & 255
                    elif kind == 'sparse':
                        v = 255 if rng.random() < 0.05 else 1
                    else:
                        v = (x + y * w) & 255
                    alpha.append(v)
            rgb = bytes((x * 7 + y) & 255 for y in range(h) for x in range(w) for _ in range(3))
            im = Image.frombytes('RGB', (w, h), rgb)
            im.putalpha(Image.frombytes('L', (w, h), bytes(alpha)))
            buf = io.BytesIO()
            im.save(buf, 'WEBP')
            data = buf.getvalue()
            pos = 12
            payload = None
            while pos + 8 <= len(data):
                tag = data[pos:pos + 4]
                n = struct.unpack('<I', data[pos + 4:pos + 8])[0]
                if tag == b'ALPH':
                    payload = data[pos + 8:pos + 8 + n]
                pos += 8 + n + (n & 1)
            if payload is None:
                continue
            header = payload[0]
            if header & 3 != 1 or (header >> 2) & 3 != 0 or (header >> 4) & 3 != 0:
                continue  # filtered or uncompressed: not a plain VP8L stream of the plane
            rows.append({
                'name': 'alpha_%s_%dx%d' % (kind, w, h), 'size': [w, h], 'alpha': bytes(alpha).hex(),
                'options': {'lossless': True, 'quality': 32, 'method': 4, 'exact': True},
                'output': payload[1:].hex(),
            })
    return rows


def write(prefix, rows):
    for fn in os.listdir(OUT):
        if fn.startswith(prefix) and fn.endswith('.jsonl') and (fn == prefix + '.jsonl' or fn[len(prefix)] == '_'):
            os.remove(os.path.join(OUT, fn))
    part, size, index = [], 0, 0
    files = []

    def flush():
        nonlocal part, size, index
        if not part:
            return
        fn = '%s_%d.jsonl' % (prefix, index)
        with open(os.path.join(OUT, fn), 'w', newline='\n') as f:
            f.writelines(part)
        files.append((fn, len(part)))
        part, size, index = [], 0, index + 1

    for r in rows:
        line = json.dumps(r, separators=(',', ':')) + '\n'
        if size + len(line) > MAX_FILE:
            flush()
        part.append(line)
        size += len(line)
    flush()
    return files


def main():
    print('libwebp', features.version('webp'))
    for fn, n in write('webp_lossless', lossless_vectors()):
        print(fn, n)
    for fn, n in write('webp_lossless_alpha', alpha_vectors()):
        print(fn, n)


main()
