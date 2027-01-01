"""
Dumps what Pillow computes for `Image.resize` (every filter, boxes, `reducing_gap`),
`Image.reduce`, `Image.thumbnail` and ICO files (frames scaled with LANCZOS) to
`conformance/core/resample.jsonl` and `conformance/core/resample_ico.jsonl`.
`tests/resample.rs` compares `rustfinery::image::resample` against them.

Run with the oracle interpreter:

    oracle/.venv/Scripts/python.exe -I conformance/tools/resample_vectors.py
"""
from __future__ import annotations

import io
import json
import os
import random
import struct
import warnings

from pathlib import Path

import PIL.Image as Image

from PIL.Image import Resampling

ROOT = Path(__file__).resolve().parent.parent.parent
CORE = ROOT / 'conformance' / 'core'

rng = random.Random(0x5E5A3)
warnings.simplefilter('ignore')

PRIVATE = [s.lower().encode() for s in (os.environ.get('USERNAME', ''), os.environ.get('COMPUTERNAME', '')) if s]

FILTERS = {
    'nearest': Resampling.NEAREST,
    'box': Resampling.BOX,
    'bilinear': Resampling.BILINEAR,
    'hamming': Resampling.HAMMING,
    'bicubic': Resampling.BICUBIC,
    'lanczos': Resampling.LANCZOS,
    'mks2013': Resampling.MKS2013,
    'mks2021': Resampling.MKS2021,
}


def private(data: bytes) -> bool:
    low = data.lower()
    return any(p in low or p.decode().encode('utf-16le') in low for p in PRIVATE)


def f(x: float):
    """Floats that JSON cannot carry exactly are written as strings."""
    if isinstance(x, float) and not x.is_integer():
        return 'f:' + repr(x)
    return x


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
    return d


def err(e: Exception) -> dict:
    return {'error': type(e).__name__, 'message': str(e)}


def noise8(n: int, kind: str) -> bytes:
    if kind == 'noise':
        return bytes(rng.randrange(256) for _ in range(n))
    if kind == 'extreme':
        return bytes(rng.choice((0, 255, 0, 255, 1, 254)) for _ in range(n))
    if kind == 'smooth':
        return bytes((i * 37 // 7) % 256 for i in range(n))
    raise ValueError(kind)


def make(mode: str, w: int, h: int, kind: str) -> Image.Image:
    n = w * h
    if mode in ('L', 'P'):
        im = Image.frombytes(mode, (w, h), noise8(n, kind))
        if mode == 'P':
            im.putpalette(bytes(rng.randrange(256) for _ in range(768)))
        return im
    if mode == '1':
        return Image.frombytes('L', (w, h), noise8(n, kind)).convert('1', dither=Image.Dither.NONE)
    if mode in ('LA', 'La', 'PA'):
        return Image.frombytes(mode, (w, h), noise8(2 * n, kind))
    if mode in ('RGB', 'YCbCr', 'LAB', 'HSV'):
        return Image.frombytes(mode, (w, h), noise8(3 * n, kind))
    if mode in ('RGBA', 'RGBa', 'RGBX', 'CMYK'):
        return Image.frombytes(mode, (w, h), noise8(4 * n, kind))
    if mode == 'I':
        if kind == 'extreme':
            vals = [rng.choice((0, -1, 2**31 - 1, -2**31, 65535, 1 << 20)) for _ in range(n)]
        elif kind == 'smooth':
            vals = [(i * 1009) % 70000 - 3000 for i in range(n)]
        else:
            vals = [rng.randrange(-100000, 100000) for _ in range(n)]
        return Image.frombytes('I', (w, h), struct.pack(f'<{n}i', *vals))
    if mode == 'F':
        if kind == 'extreme':
            vals = [rng.choice((0.0, -1.5, 3.4e38, -3.4e38, 1e-30, 0.1)) for _ in range(n)]
        else:
            vals = [rng.uniform(-1000, 1000) for _ in range(n)]
        return Image.frombytes('F', (w, h), struct.pack(f'<{n}f', *vals))
    if mode.startswith('I;16'):
        if kind == 'extreme':
            vals = [rng.choice((0, 65535, 1, 65534, 256, 255)) for _ in range(n)]
        else:
            vals = [rng.randrange(65536) for _ in range(n)]
        order = '>' if mode == 'I;16B' else '<'
        return Image.frombytes(mode, (w, h), struct.pack(f'{order}{n}H', *vals))
    raise ValueError(mode)


MODES = ['L', 'LA', 'La', 'PA', 'RGB', 'RGBA', 'RGBa', 'RGBX', 'CMYK', 'YCbCr', 'LAB', 'HSV', 'I', 'F',
         'I;16', 'I;16L', 'I;16B', 'I;16N', 'P', '1']


def resize_case(size, name, box=None, gap=None) -> dict:
    return {'op': 'resize', 'size': list(size), 'filter': name, 'box': None if box is None else [f(x) for x in box],
            'gap': f(gap) if gap is not None else None}


def run_case(im: Image.Image, case: dict) -> dict:
    try:
        if case['op'] == 'resize':
            box = case.pop('_box', None)
            out = im.resize(tuple(case['size']), FILTERS[case['filter']], box=box, reducing_gap=case.pop('_gap', None))
        elif case['op'] == 'reduce':
            out = im.reduce(tuple(case['factor']), box=tuple(case['box']) if case['box'] else None)
        elif case['op'] == 'thumbnail':
            out = im.copy()
            out.thumbnail(tuple(case['size']), FILTERS[case['filter']], reducing_gap=case['gap'])
        elif case['op'] == 'ico':
            b = io.BytesIO()
            im.save(b, 'ICO')
            case['bytes'] = b.getvalue().hex()
            return case
        else:
            raise ValueError(case['op'])
        case['out'] = enc(out)
    except Exception as e:
        case.update(err(e))
    for k in ('_box', '_gap'):
        case.pop(k, None)
    return case


def resize(size, name, box=None, gap=None) -> dict:
    c = resize_case(size, name, box, gap)
    c['_box'] = box
    c['_gap'] = gap
    return c


def random_box(w: int, h: int):
    x0 = rng.uniform(0, w * 0.6)
    y0 = rng.uniform(0, h * 0.6)
    x1 = rng.uniform(x0, w)
    y1 = rng.uniform(y0, h)
    if rng.random() < 0.3:
        x0, y0, x1, y1 = (round(v) for v in (x0, y0, x1, y1))
    return (x0, y0, x1, y1)


def resample_lines() -> list[dict]:
    lines = []
    sizes = [(1, 1), (3, 2), (7, 5), (16, 16), (23, 17), (40, 9), (6, 31)]
    for mode in MODES:
        for w, h in sizes:
            for kind in ('noise', 'extreme', 'smooth'):
                if kind == 'smooth' and (w, h) != (16, 16):
                    continue
                im = make(mode, w, h, kind)
                cases = []
                for name in FILTERS:
                    targets = {(max(1, w // 2), max(1, h // 3)), (w * 2 + 1, h + 3), (max(1, w - 1), h * 3), (1, 1), (w, h)}
                    for t in sorted(targets):
                        cases.append(resize(t, name))
                    cases.append(resize((rng.randrange(1, 30), rng.randrange(1, 30)), name, random_box(w, h)))
                    if w > 4:
                        cases.append(resize((max(1, w // 5), max(1, h // 4)), name, None, rng.choice((1.0, 1.5, 2.0, 3.0))))
                        cases.append(resize((max(1, w // 3), max(1, h // 2)), name, random_box(w, h), 1.0))
                for factor in ((2, 2), (1, 2), (2, 1), (3, 3), (1, 3), (3, 1), (4, 4), (5, 5), (2, 3), (6, 4), (1, 5), (7, 1), (1, 1)):
                    cases.append({'op': 'reduce', 'factor': list(factor), 'box': None})
                if w > 3 and h > 3:
                    bx = [1, 1, w - 1, h - 1]
                    cases.append({'op': 'reduce', 'factor': [2, 3], 'box': bx})
                    cases.append({'op': 'reduce', 'factor': [3, 2], 'box': [0, 2, w, h]})
                for name in ('lanczos', 'bicubic', 'nearest'):
                    cases.append({'op': 'thumbnail', 'size': [max(1, w // 2), max(1, h // 2 + 1)], 'filter': name, 'gap': None})
                    cases.append({'op': 'thumbnail', 'size': [max(1, w // 3), h], 'filter': name, 'gap': 2.0})
                cases = [run_case(im, c) for c in cases]
                lines.append({'in': enc(im), 'cases': cases})
    # errors of the core and of Image.resize
    im = make('RGB', 10, 8, 'noise')
    cases = [
        resize((0, 5), 'lanczos'),
        resize((5, -1), 'bilinear'),
        resize((4, 4), 'bicubic', (-1, 0, 5, 5)),
        resize((4, 4), 'bicubic', (0, 0, 11, 5)),
        resize((4, 4), 'bicubic', (5, 0, 4, 5)),
        resize((4, 4), 'box', (2, 2, 2, 7)),
        resize((4, 4), 'box', None, 0.5),
        {'op': 'reduce', 'factor': [0, 2], 'box': None},
        {'op': 'reduce', 'factor': [2, 2], 'box': [3, 3, 3, 5]},
        {'op': 'reduce', 'factor': [2, 2], 'box': [-1, 0, 5, 5]},
        {'op': 'reduce', 'factor': [2, 2], 'box': [0, 0, 11, 5]},
    ]
    lines.append({'in': enc(im), 'cases': [run_case(im, c) for c in cases]})
    return lines


def ico_lines() -> list[dict]:
    lines = []
    shapes = [(16, 16), (17, 15), (20, 33), (48, 48), (50, 20), (64, 63), (100, 7), (130, 129), (257, 40), (260, 300), (15, 300)]
    for w, h in shapes:
        for mode in ('RGB', 'RGBA', 'L', 'LA', 'P', '1', 'I', 'I;16', 'F', 'CMYK'):
            if w * h > 20000 and mode not in ('RGB', 'RGBA'):
                continue
            im = make(mode, w, h, rng.choice(('noise', 'smooth')))
            lines.append({'in': enc(im), 'cases': [run_case(im, {'op': 'ico'})]})
    for folder in (Path(r'C:\Windows\Web\Screen'),):
        if not folder.is_dir():
            continue
        for p in sorted(folder.glob('*.jpg'))[:2]:
            data = p.read_bytes()
            if private(data):
                continue
            src = Image.open(io.BytesIO(data)).convert('RGB')
            x = rng.randrange(0, src.width - 120)
            y = rng.randrange(0, src.height - 90)
            im = src.crop((x, y, x + 120, y + 90))
            lines.append({'in': enc(im), 'cases': [run_case(im, {'op': 'ico'})]})
    return lines


LIMIT = 8_000_000


def write(stem: str, lines: list[dict]):
    """Writes `<stem>_<k>.jsonl` files of at most LIMIT bytes each."""
    for old in CORE.glob(f'{stem}_*.jsonl'):
        old.unlink()
    chunks: list[list[str]] = [[]]
    size = 0
    for line in lines:
        text = json.dumps(line, separators=(',', ':')) + '\n'
        if size + len(text) > LIMIT and chunks[-1]:
            chunks.append([])
            size = 0
        chunks[-1].append(text)
        size += len(text)
    for k, chunk in enumerate(chunks):
        path = CORE / f'{stem}_{k}.jsonl'
        with path.open('w', encoding='utf-8', newline='\n') as fd:
            fd.writelines(chunk)
        n = sum(len(json.loads(t)['cases']) for t in chunk)
        print(f'{path.name}: {n} vectors, {path.stat().st_size} bytes')


if __name__ == '__main__':
    write('resample', resample_lines())
    write('resample_ico', ico_lines())
