"""Vectors for `rustfinery::image::zlibng`: Pillow 13's PNG compression (ZipEncode + zlib-ng).

Run with the oracle venv:

    oracle/.venv/Scripts/python.exe -I conformance/tools/image_vectors_zlibng.py

Writes `conformance/core/image_zlibng.jsonl`, one JSON object per line:

- kind "png": an image saved with `image.save(fp, 'PNG', **options)`; `idat` lists the IDAT
  payloads in order.
- kind "enc": Pillow's zip encoder for a `P` image (rawmode `P`, so unfiltered rows that each
  start with a 0 byte) driven by hand with `encoder.encode(bufsize)`; `out` lists the bytes of
  each call. This tests the deflate streaming with small output buffers and every strategy.
- kind "stock": Python's own `zlib.compress(data)` (stock zlib 1.3.1, level 6).

Pixels are either `pz` (hex of `zlib.compress(raw)`) or `prng` (see `prng_bytes`); `raw` is
`im.tobytes()`, except for mode `1`, where it holds one byte (0 or 255) per pixel. Expected
byte strings are hex, or `{"len": n, "sha256": hex}` when long.
"""

import hashlib
import io
import json
import os
import random
import struct
import sys
import zlib

from PIL import Image, ImageDraw

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "conformance", "core", "image_zlibng.jsonl")
HEX_LIMIT = 2048


def prng_bytes(seed, n, mask=0xFF, orv=0, mod=0):
    """LCG bytes: s = s * 1103515245 + 12345 (mod 2^31), byte = (s >> 16) & 0xff, then
    `& mask | orv`, then `% mod` if mod."""
    s = seed & 0x7FFFFFFF
    out = bytearray(n)
    for i in range(n):
        s = (s * 1103515245 + 12345) & 0x7FFFFFFF
        v = ((s >> 16) & 0xFF) & mask | orv
        if mod:
            v %= mod
        out[i] = v
    return bytes(out)


WORDS = [w.encode() for w in (
    "the quick brown fox jumps over a lazy dog while binary refinery units decode extract and "
    "compress data from files of every format known to man or machine").split()]


def text_bytes(seed, n):
    """Text-like bytes: words of WORDS chosen by the LCG of `prng_bytes`, each followed by a
    space, truncated to n bytes."""
    s = seed & 0x7FFFFFFF
    out = bytearray()
    while len(out) < n:
        s = (s * 1103515245 + 12345) & 0x7FFFFFFF
        out += WORDS[((s >> 16) & 0xFF) % len(WORDS)] + b" "
    return bytes(out[:n])


def text_digits(raw, k):
    """Every byte at i % k == 3 replaced by a digit: denser symbols, so that blocks fill up."""
    ba = bytearray(raw)
    for i in range(3, len(ba), k):
        ba[i] = b"0123456789"[(i * 31 % 97) % 10]
    return bytes(ba)


def apply_copy(raw, period, dist):
    """Make matches: raw[i] = raw[i - dist] wherever i >= dist and (i // period) % 3 == 0,
    in increasing order of i."""
    ba = bytearray(raw)
    for i in range(dist, len(ba)):
        if (i // period) % 3 == 0:
            ba[i] = ba[i - dist]
    return bytes(ba)


def data_spec(seed, n, mask, copy=None):
    """Bytes from `prng_bytes` (optionally passed through `apply_copy`) and their spec."""
    raw = prng_bytes(seed, n, mask)
    spec = {"prng": seed, "mask": mask, "mod": 0, "n": n}
    if copy:
        raw = apply_copy(raw, *copy)
        spec["copy"] = list(copy)
    return raw, spec


def enc_bytes(b):
    if len(b) <= HEX_LIMIT:
        return b.hex()
    return {"len": len(b), "sha256": hashlib.sha256(b).hexdigest()}


def idat_chunks(png):
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    pos = 8
    chunks = []
    while pos < len(png):
        (n,) = struct.unpack(">I", png[pos:pos + 4])
        cid = png[pos + 4:pos + 8]
        if cid == b"IDAT":
            chunks.append(png[pos + 8:pos + 8 + n])
        pos += 12 + n
    return chunks


def ihdr_rawmode(png, mode):
    depth, ctype = png[24], png[25]
    table = {
        (1, 0): "1" if mode == "1" else "L;1",
        (2, 0): "L;2",
        (4, 0): "L;4",
        (8, 0): "L",
        (16, 0): "I;16B",
        (8, 4): "LA",
        (1, 3): "P;1",
        (2, 3): "P;2",
        (4, 3): "P;4",
        (8, 3): "P",
        (8, 2): "RGB",
        (8, 6): "RGBA",
    }
    return table[(depth, ctype)]


BPP = {"1": 1, "L": 1, "P": 1, "LA": 2, "RGB": 3, "RGBA": 4, "I;16": 2, "I;16B": 2}


def make_image(mode, w, h, raw, palette_colors=0):
    """An image of `mode` from bytes in the vector layout."""
    if mode == "1":
        im = Image.frombytes("L", (w, h), raw).convert("1", dither=Image.Dither.NONE)
    else:
        im = Image.frombytes(mode, (w, h), raw)
    if mode == "P":
        n = palette_colors or 256
        pal = prng_bytes(n * 7 + 1, n * 3)
        im.putpalette(pal, "RGB")
    return im


def vector_raw(im):
    if im.mode == "1":
        return im.convert("L").tobytes()
    return im.tobytes()


class Writer:
    def __init__(self):
        self.lines = []
        self.counts = {}

    def add(self, obj, n=1):
        self.counts[obj["kind"]] = self.counts.get(obj["kind"], 0) + n
        self.lines.append(json.dumps(obj, separators=(",", ":")))


def enc_chunks(chunks):
    """A list of byte strings: hex strings if short, else their lengths and the SHA-256 of
    their concatenation."""
    if sum(len(c) for c in chunks) <= HEX_LIMIT:
        return [c.hex() for c in chunks]
    return {"lens": [len(c) for c in chunks], "sha256": hashlib.sha256(b"".join(chunks)).hexdigest()}


def png_vector(wr, name, im, pixels, options_list):
    """One record per image with the IDAT payloads of every `options` in `options_list`."""
    saves = []
    for options in options_list:
        fp = io.BytesIO()
        im.save(fp, "PNG", **options)
        png = fp.getvalue()
        saves.append({
            "rawmode": ihdr_rawmode(png, im.mode),
            "level": options.get("compress_level", -1),
            "optimize": bool(options.get("optimize", False)),
            "ctype": options.get("compress_type", -1),
            "idat": enc_chunks(idat_chunks(png)),
        })
    obj = {"kind": "png", "name": name, "mode": im.mode, "w": im.size[0], "h": im.size[1], "saves": saves}
    obj.update(pixels)
    wr.add(obj, len(saves))


def pixels_z(raw):
    return {"pz": zlib.compress(raw, 9).hex()}


# ---------------------------------------------------------------------- content generators


def gen_pattern(kind, mode, w, h, seed, colors=0):
    """Raw bytes (vector layout) of a synthetic image."""
    rnd = random.Random(seed)
    bpp = BPP[mode]
    n = w * h * bpp
    if kind == "solid":
        px = bytes(rnd.randrange(256) for _ in range(bpp))
        raw = px * (w * h)
    elif kind == "gradient":
        out = bytearray(n)
        k = [rnd.randrange(1, 7) for _ in range(bpp)]
        j = [rnd.randrange(0, 5) for _ in range(bpp)]
        i = 0
        for y in range(h):
            for x in range(w):
                for b in range(bpp):
                    out[i] = (x * k[b] + y * j[b]) & 0xFF
                    i += 1
        raw = bytes(out)
    elif kind == "blocks":
        out = bytearray(n)
        bs = rnd.choice([2, 4, 8, 16])
        cache = {}
        i = 0
        for y in range(h):
            for x in range(w):
                key = (x // bs, y // bs)
                if key not in cache:
                    cache[key] = bytes(rnd.randrange(256) for _ in range(bpp))
                out[i:i + bpp] = cache[key]
                i += bpp
        raw = bytes(out)
    elif kind == "stripes":
        out = bytearray(n)
        period = rnd.randrange(2, 40)
        vals = [bytes(rnd.randrange(256) for _ in range(bpp)) for _ in range(period)]
        i = 0
        for y in range(h):
            for x in range(w):
                out[i:i + bpp] = vals[(x + 3 * y) % period]
                i += bpp
        raw = bytes(out)
    elif kind == "drawing":
        base = "RGBA" if mode in ("RGBA", "LA") else "RGB"
        im = Image.new(base, (w, h), tuple(rnd.randrange(256) for _ in range(len(base))))
        d = ImageDraw.Draw(im)
        for _ in range(rnd.randrange(3, 25)):
            box = sorted([rnd.randrange(-10, w + 10) for _ in range(2)]), sorted([rnd.randrange(-10, h + 10) for _ in range(2)])
            xy = [box[0][0], box[1][0], box[0][1], box[1][1]]
            fill = tuple(rnd.randrange(256) for _ in range(len(base)))
            shape = rnd.randrange(4)
            if shape == 0:
                d.rectangle(xy, fill=fill)
            elif shape == 1:
                d.ellipse(xy, fill=fill, outline=tuple(rnd.randrange(256) for _ in range(len(base))))
            elif shape == 2:
                d.line(xy, fill=fill, width=rnd.randrange(1, 6))
            else:
                d.text((xy[0], xy[1]), "Refinery %d" % rnd.randrange(1000), fill=fill)
        if mode == "P":
            im = im.convert("RGB").quantize(colors or 256)
            raw = im.tobytes()
        elif mode == "1":
            raw = im.convert("L").convert("1").convert("L").tobytes()
        elif mode == "I;16":
            g = im.convert("L").tobytes()
            raw = b"".join(bytes([v, (v * 7) & 0xFF]) for v in g)
        else:
            raw = im.convert(mode).tobytes()
    else:
        raise ValueError(kind)
    if mode == "1":
        raw = bytes(255 if v >= 128 else 0 for v in raw)
    if mode == "P" and colors and kind != "drawing":
        raw = bytes(v % colors for v in raw)
    return raw


LEVELS_ALL = [(-1, False), (0, False), (1, False), (2, False), (3, False), (4, False), (5, False), (6, False),
              (7, False), (8, False), (9, False), (-1, True)]


def options_for(level, optimize):
    opts = {}
    if level != -1:
        opts["compress_level"] = level
    if optimize:
        opts["optimize"] = True
    return opts


def png_vectors(wr):
    rnd = random.Random(1234)
    sizes_small = [(1, 1), (2, 3), (3, 2), (7, 5), (17, 13), (31, 1), (1, 40), (64, 64), (100, 37), (129, 77)]
    modes = [("1", 0), ("L", 0), ("P", 2), ("P", 4), ("P", 16), ("P", 256), ("LA", 0), ("RGB", 0), ("RGBA", 0),
             ("I;16", 0)]
    kinds = ["solid", "gradient", "blocks", "stripes", "drawing"]
    seed = 0
    # small and medium images: every level for a rotating subset
    for (w, h) in sizes_small:
        for (mode, colors) in modes:
            for kind in kinds:
                seed += 1
                raw = gen_pattern(kind, mode, w, h, seed, colors)
                im = make_image(mode, w, h, raw, colors)
                pixels = pixels_z(vector_raw(im))
                levels = LEVELS_ALL if (seed % 3 == 0 or w * h <= 64) else rnd.sample(LEVELS_ALL, 3)
                png_vector(wr, "%s-%s%d-%dx%d-%d" % (kind, mode, colors, w, h, seed), im, pixels,
                           [options_for(level, optimize) for level, optimize in levels])
    # noise (pseudo-random) images, some with reduced entropy
    for (w, h) in [(1, 1), (5, 3), (33, 17), (64, 64), (150, 99), (255, 255)]:
        for (mode, colors) in modes:
            for mask in (0xFF, 0x0F, 0xE0):
                seed += 1
                n = w * h * BPP[mode]
                raw = prng_bytes(seed, n, mask, 0, colors if mode == "P" else 0)
                if mode == "1":
                    raw = bytes(255 if v >= 128 else 0 for v in raw)
                im = make_image(mode, w, h, raw, colors)
                spec = {"prng": seed, "mask": mask, "mod": colors if mode == "P" else 0}
                if w * h > 5000:
                    levels = rnd.sample(LEVELS_ALL, 2)
                else:
                    levels = rnd.sample(LEVELS_ALL, 5)
                png_vector(wr, "noise%02x-%s%d-%dx%d-%d" % (mask, mode, colors, w, h, seed), im, spec,
                           [options_for(level, optimize) for level, optimize in levels])
    # large images: several IDAT chunks, all levels
    for (mode, colors, w, h, mask) in [("RGBA", 0, 300, 300, 0xFF), ("RGB", 0, 299, 301, 0x3F), ("L", 0, 300, 300, 0xFF),
                                       ("RGB", 0, 300, 300, 0xFF), ("LA", 0, 280, 280, 0x7F), ("I;16", 0, 257, 300, 0xFF)]:
        seed += 1
        n = w * h * BPP[mode]
        raw = prng_bytes(seed, n, mask)
        im = make_image(mode, w, h, raw, colors)
        spec = {"prng": seed, "mask": mask, "mod": 0}
        png_vector(wr, "big-%s-%dx%d-%d" % (mode, w, h, seed), im, spec,
                   [options_for(level, optimize) for level, optimize in LEVELS_ALL])
    # large drawings and gradients (compressible, many blocks)
    for (mode, colors, w, h, kind) in [("RGB", 0, 300, 300, "drawing"), ("RGBA", 0, 297, 300, "drawing"),
                                       ("P", 256, 300, 300, "drawing"), ("P", 16, 301, 299, "drawing"),
                                       ("L", 0, 300, 300, "gradient"), ("RGB", 0, 300, 300, "blocks"),
                                       ("1", 0, 300, 300, "drawing"), ("LA", 0, 300, 300, "stripes"),
                                       ("I;16", 0, 300, 300, "drawing")]:
        seed += 1
        raw = gen_pattern(kind, mode, w, h, seed, colors)
        im = make_image(mode, w, h, raw, colors)
        pixels = pixels_z(vector_raw(im))
        png_vector(wr, "%s-%s%d-%dx%d-%d" % (kind, mode, colors, w, h, seed), im, pixels,
                   [options_for(level, optimize) for level, optimize in LEVELS_ALL])
    # text bytes as L (filtered) and P (unfiltered) pixels
    for (mode, colors, w, h) in [("L", 0, 400, 500), ("P", 256, 500, 400), ("L", 0, 1000, 150), ("RGB", 0, 200, 300)]:
        seed += 1
        raw = text_bytes(seed, w * h * BPP[mode])
        im = make_image(mode, w, h, raw, colors)
        png_vector(wr, "text-%s-%dx%d" % (mode, w, h), im, {"text": seed, "n": w * h * BPP[mode]},
                   [options_for(level, optimize) for level, optimize in LEVELS_ALL])
    for (mode, colors, w, h, digits) in [("L", 0, 1000, 600, 7), ("P", 256, 800, 700, 5), ("RGB", 0, 400, 500, 4)]:
        seed += 1
        raw = text_digits(text_bytes(seed, w * h * BPP[mode]), digits)
        im = make_image(mode, w, h, raw, colors)
        png_vector(wr, "textdigits-%s-%dx%d" % (mode, w, h), im, {"text": seed, "n": w * h * BPP[mode], "digits": digits},
                   [options_for(level, optimize) for level, optimize in LEVELS_ALL])
    # big-endian 16-bit storage
    for (w, h, mask) in [(1, 1, 0xFF), (13, 7, 0x0F), (100, 80, 0xFF), (64, 64, 0x03)]:
        seed += 1
        raw, spec = data_spec(seed, w * h * 2, mask)
        im = Image.frombytes("I;16B", (w, h), raw)
        png_vector(wr, "i16b-%dx%d" % (w, h), im, spec,
                   [options_for(level, optimize) for level, optimize in LEVELS_ALL])
    # very wide image: bufsize = width * 4
    for (mode, w, h) in [("L", 20000, 3), ("RGB", 17000, 2)]:
        seed += 1
        raw = prng_bytes(seed, w * h * BPP[mode], 0x1F)
        im = make_image(mode, w, h, raw)
        spec = {"prng": seed, "mask": 0x1F, "mod": 0}
        png_vector(wr, "wide-%s-%dx%d" % (mode, w, h), im, spec,
                   [options_for(level, optimize) for level, optimize in [(-1, False), (0, False), (1, False), (9, False)]])
    # L with bits=1/2/4 and explicit compress_type
    for bits in (1, 2, 4):
        for (w, h) in [(1, 1), (7, 3), (33, 9), (100, 50)]:
            seed += 1
            raw = gen_pattern("drawing", "L", w, h, seed)
            im = make_image("L", w, h, raw)
            pixels = pixels_z(vector_raw(im))
            png_vector(wr, "bits%d-%dx%d" % (bits, w, h), im, pixels,
                       [dict(options_for(level, optimize), bits=bits)
                        for level, optimize in [(-1, False), (0, False), (1, False), (9, False), (-1, True)]])
    for ctype in (0, 1, 2, 3, 4):
        for (mode, colors, w, h) in [("RGB", 0, 64, 48), ("P", 256, 50, 50), ("L", 0, 120, 7)]:
            seed += 1
            raw = gen_pattern("drawing", mode, w, h, seed, colors)
            im = make_image(mode, w, h, raw, colors)
            pixels = pixels_z(vector_raw(im))
            png_vector(wr, "ctype%d-%s-%dx%d" % (ctype, mode, w, h), im, pixels,
                       [dict(options_for(level, optimize), compress_type=ctype)
                        for level, optimize in [(-1, False), (1, False), (4, False), (8, False), (-1, True)]])


def enc_vectors(wr):
    """Drive the zip encoder of a P image with small output buffers."""
    seed = 5000
    cases = []
    for level in range(10):
        for ctype in range(5):
            for (w, h, mask, bufsize) in [(100, 40, 0xFF, 1000), (257, 129, 0x07, 3000), (999, 70, 0x3F, 777),
                                          (64, 1, 0xFF, 50), (5000, 30, 0x01, 20000), (40000, 3, 0x0F, 65536)]:
                cases.append((level, ctype, w, h, mask, bufsize))
    for level, ctype, w, h, mask, bufsize in cases:
        seed += 1
        # every other case gets repeated segments so that long matches occur
        copy = (17 + seed % 50, 1 + (seed * 7919) % 9000) if seed % 2 else None
        raw, spec = data_spec(seed, w * h, mask, copy)
        enc_case(wr, raw, spec, w, h, level, ctype, bufsize)
    # text: many short matches, so blocks fill with symbols and block flushes meet a full
    # output buffer while deflate_medium holds a look-ahead match
    for level in range(10):
        for ctype in range(5):
            for (w, h, bufsize) in [(1000, 200, 1000), (333, 600, 4096)]:
                seed += 1
                raw = text_bytes(seed, w * h)
                enc_case(wr, raw, {"text": seed, "n": w * h}, w, h, level, ctype, bufsize)
    for level in range(10):
        for (w, h, bufsize, digits) in [(1000, 600, 1000, 7), (777, 800, 65536, 5), (1500, 400, 4000, 3)]:
            seed += 1
            raw = text_digits(text_bytes(seed, w * h), digits)
            enc_case(wr, raw, {"text": seed, "n": w * h, "digits": digits}, w, h, level, 0, bufsize)


def enc_case(wr, raw, spec, w, h, level, ctype, bufsize):
    """Pillow's zip encoder for a P image (rawmode P: unfiltered rows) with `encode(bufsize)`."""
    im = Image.frombytes("P", (w, h), raw)
    enc = Image._getencoder("P", "zip", ("P", False, level, ctype, b""))
    enc.setimage(im.im, (0, 0, w, h))
    outs = []
    while True:
        n, err, data = enc.encode(bufsize)
        outs.append(data)
        if err:
            assert err == 1, err
            break
    enc.cleanup()
    obj = {"kind": "enc", "w": w, "h": h, "level": level, "ctype": ctype, "bufsize": bufsize,
           "out": enc_chunks(outs)}
    obj.update(spec)
    wr.add(obj)


def stock_vectors(wr):
    rnd = random.Random(77)
    datas = [b"", b"a", b"abc", b"abcabcabcabc", b"\x00" * 1000, bytes(range(256)) * 50]
    specs = []
    for seed in range(40):
        n = rnd.choice([10, 100, 1000, 5000, 40000, 70000, 200000])
        mask = rnd.choice([0xFF, 0x0F, 0x03, 0x7F])
        copy = (rnd.randrange(5, 300), rnd.randrange(1, 40000)) if seed % 2 else None
        specs.append(data_spec(seed + 9000, n, mask, copy))
    for raw, spec in specs:
        wr.add(dict(spec, kind="stock", out=enc_bytes(zlib.compress(raw))))
    # text-like data
    words = [w.encode() for w in "the quick brown fox jumps over lazy dog refinery binary unit".split()]
    for seed in range(10):
        r = random.Random(seed)
        datas.append(b" ".join(r.choice(words) for _ in range(r.randrange(10, 20000))))
    for d in datas:
        obj = {"kind": "stock", "out": enc_bytes(zlib.compress(d))}
        obj.update(pixels_z(d))
        wr.add(obj)


def tiff_strip(data):
    """The strip of a 1-row `L` TIFF saved with libtiff's deflate codec: libtiff calls
    `deflateInit(level 6)` (memLevel 8, default strategy) of the zlib-ng that Pillow links,
    feeds the row with Z_NO_FLUSH and then finishes, which yields the same stream as
    `compress2(level 6)`."""
    im = Image.frombytes("L", (len(data), 1), data)
    fp = io.BytesIO()
    im.save(fp, "TIFF", compression="tiff_adobe_deflate")
    fp.seek(0)
    with Image.open(fp) as t:
        off, cnt = t.tag_v2[273], t.tag_v2[279]
    b = fp.getvalue()
    return b"".join(b[o:o + c] for o, c in zip(off, cnt))


def compress6_vectors(wr):
    rnd = random.Random(99)
    datas = [b"a", b"abc", b"abcabcabcabc", b"\x00" * 1000, bytes(range(256)) * 50]
    specs = []
    for seed in range(30):
        n = rnd.choice([10, 100, 1000, 5000, 40000, 70000])
        mask = rnd.choice([0xFF, 0x0F, 0x03, 0x7F])
        copy = (rnd.randrange(5, 300), rnd.randrange(1, 40000)) if seed % 2 else None
        specs.append(data_spec(seed + 7000, n, mask, copy))
    for raw, spec in specs:
        strip = tiff_strip(raw)
        assert zlib.decompress(strip) == raw
        wr.add(dict(spec, kind="compress6", out=enc_bytes(strip)))
    words = [w.encode() for w in "the quick brown fox jumps over lazy dog refinery binary unit".split()]
    for seed in range(6):
        r = random.Random(seed + 50)
        datas.append(b" ".join(r.choice(words) for _ in range(r.randrange(10, 12000))))
    for d in datas:
        strip = tiff_strip(d)
        assert zlib.decompress(strip) == d
        obj = {"kind": "compress6", "out": enc_bytes(strip)}
        obj.update(pixels_z(d))
        wr.add(obj)


def main():
    wr = Writer()
    png_vectors(wr)
    enc_vectors(wr)
    stock_vectors(wr)
    compress6_vectors(wr)
    with open(OUT, "w", newline="\n") as f:
        for line in wr.lines:
            f.write(line + "\n")
    print(OUT, os.path.getsize(OUT), wr.counts, file=sys.stderr)


if __name__ == "__main__":
    main()
