"""Larger benign images (meta Huffman codes, colour cache, many macroblocks): probe with Pillow
into <outdir>/webp_decode_large.jsonl; also copies the files into <corpus> with prefix L_."""
import importlib.util, io, json, os, random, sys
from PIL import Image, ImageDraw, ImageFilter
spec = os.path.join(os.path.dirname(__file__), 'webp_decode_vectors.py')
src = open(spec).read().replace('\nmain()\n', '\n'); ns = {'__file__': spec}; exec(compile(src, spec, 'exec'), ns)
corpus, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
rng = random.Random(5)
def img(w, h, seed):
    r = random.Random(seed)
    im = Image.new('RGBA', (w, h), (30, 60, 90, 255)); d = ImageDraw.Draw(im)
    for _ in range(60):
        x, y = r.randrange(w), r.randrange(h)
        d.ellipse([x, y, x + r.randrange(5, 80), y + r.randrange(5, 80)], fill=tuple(r.randrange(256) for _ in range(3)) + (r.choice([0, 90, 255]),))
    noise = Image.frombytes('RGBA', (w, h), bytes(r.randrange(256) for _ in range(w * h * 4)))
    return Image.blend(im, noise, 0.15 if seed % 2 else 0.0).filter(ImageFilter.SMOOTH if seed % 3 else ImageFilter.DETAIL)
recs = []
for k, (w, h) in enumerate([(257, 190), (640, 48), (48, 700), (300, 300)]):
    base = img(w, h, k)
    for j, (mode, opts) in enumerate([('RGB', {}), ('RGBA', {}), ('RGBA', dict(lossless=True)), ('RGB', dict(lossless=True, method=6, quality=100)),
                                      ('RGBA', dict(quality=100, method=6)), ('RGB', dict(quality=3, method=1))]):
        b = io.BytesIO(); base.convert(mode).save(b, 'WEBP', **opts); data = b.getvalue()
        name = 'L_%d_%d.webp' % (k, j)
        open(os.path.join(corpus, name), 'wb').write(data)
        r = {'name': name}; r.update(ns['probe'](data)); recs.append(r)
with open(os.path.join(out, 'webp_decode_large.jsonl'), 'w', newline='\n') as h:
    for r in recs: h.write(json.dumps(r) + '\n')
print(len(recs))
