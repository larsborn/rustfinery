"""Benign WebP corpus for the decoder port: files written by Pillow (libwebp 1.6.0) in the
oracle venv from synthetic images, plus hand-built container variants and mutations.
Usage: python -I make_corpus.py <outdir> [--mutations N]"""
import io, os, random, struct, sys, zlib
from PIL import Image, ImageDraw

OUT = sys.argv[1]
NMUT = int(sys.argv[sys.argv.index('--mutations') + 1]) if '--mutations' in sys.argv else 0
os.makedirs(OUT, exist_ok=True)
rng = random.Random(1234)
files = {}


def synth(mode, w, h, kind, seed):
    r = random.Random(seed)
    if kind == 'noise':
        n = len(mode) if mode not in ('L', 'P', '1') else 1
        im = Image.frombytes(mode if mode != 'P' else 'L', (w, h), bytes(r.randrange(256) for _ in range(w * h * n)))
        return im
    if kind == 'flat':
        col = tuple(r.randrange(256) for _ in range(len(mode)))
        return Image.new(mode, (w, h), col if len(col) > 1 else col[0])
    if kind == 'grad':
        im = Image.new('RGBA', (w, h))
        px = im.load()
        for y in range(h):
            for x in range(w):
                px[x, y] = ((x * 255) // max(1, w - 1), (y * 255) // max(1, h - 1), ((x + y) * 7) & 255,
                            (255 - (x * 3 + y * 5)) & 255)
        return im.convert(mode)
    if kind == 'shapes':
        im = Image.new('RGBA', (w, h), (r.randrange(256), r.randrange(256), r.randrange(256), r.choice([0, 128, 255])))
        d = ImageDraw.Draw(im)
        for _ in range(8):
            x0, y0 = r.randrange(w), r.randrange(h)
            x1, y1 = x0 + r.randrange(1, w + 1), y0 + r.randrange(1, h + 1)
            col = (r.randrange(256), r.randrange(256), r.randrange(256), r.choice([0, 60, 200, 255]))
            if r.random() < 0.5:
                d.rectangle([x0, y0, x1, y1], fill=col)
            else:
                d.ellipse([x0, y0, x1, y1], fill=col)
        return im.convert(mode)
    if kind == 'palette':
        cols = [tuple(r.randrange(256) for _ in range(4)) for _ in range(r.choice([2, 3, 4, 5, 16, 17, 40]))]
        im = Image.new('RGBA', (w, h))
        px = im.load()
        for y in range(h):
            for x in range(w):
                px[x, y] = cols[(x // 3 + y // 2 * 5 + r.randrange(2)) % len(cols)]
        return im.convert(mode)
    raise ValueError(kind)


def save(im, **kw):
    b = io.BytesIO()
    im.save(b, 'WEBP', **kw)
    return b.getvalue()


def add(name, data):
    files[name] = data


sizes = [(1, 1), (2, 1), (1, 2), (3, 3), (5, 7), (16, 16), (17, 15), (31, 33), (48, 20), (64, 64), (100, 37)]
kinds = ['noise', 'flat', 'grad', 'shapes', 'palette']
n = 0
for (w, h) in sizes:
    for kind in kinds:
        for mode in ('RGB', 'RGBA'):
            seed = rng.randrange(1 << 30)
            im = synth(mode, w, h, kind, seed)
            opts = [dict(), dict(quality=rng.choice([0, 5, 30, 50, 95, 100]), method=rng.choice([0, 2, 4, 6])),
                    dict(lossless=True), dict(lossless=True, quality=rng.choice([0, 50, 100]), method=rng.choice([0, 3, 6])),
                    dict(lossless=True, exact=True)]
            if mode == 'RGBA':
                opts.append(dict(alpha_quality=rng.choice([0, 20, 60, 99])))
                opts.append(dict(alpha_quality=100, method=6, quality=90))
            for k, o in enumerate(opts):
                if w * h > 1000 and k in (1, 3) and kind == 'noise':
                    continue
                add('s_%d_%d_%s_%s_%d.webp' % (w, h, kind, mode, k), save(im, **o))

# metadata
base = synth('RGB', 20, 10, 'shapes', 7)
add('m_icc.webp', save(base, icc_profile=b'ICCDATA' * 3))
add('m_exif.webp', save(base, exif=b'Exif\x00\x00II*\x00\x08\x00\x00\x00\x00\x00'))
add('m_xmp.webp', save(base, xmp=b'<x:xmpmeta/>'))
add('m_all.webp', save(synth('RGBA', 20, 10, 'shapes', 8), icc_profile=b'abc', exif=b'EXIFDATA', xmp=b'XMPDATA!'))
add('m_all_ll.webp', save(synth('RGBA', 20, 10, 'shapes', 9), lossless=True, icc_profile=b'abcd', exif=b'E', xmp=b'X'))

# animations
def frames(mode, w, h, count, seed):
    return [synth(mode, w, h, rng.choice(kinds), seed + i) for i in range(count)]


for idx, (mode, w, h, cnt, kw) in enumerate([
        ('RGB', 16, 16, 3, dict()),
        ('RGBA', 16, 16, 3, dict()),
        ('RGBA', 33, 17, 4, dict(lossless=True)),
        ('RGBA', 33, 17, 4, dict(minimize_size=True)),
        ('RGBA', 40, 30, 5, dict(kmin=1, kmax=2)),
        ('RGBA', 40, 30, 5, dict(allow_mixed=True)),
        ('RGB', 24, 24, 3, dict(duration=[10, 20, 30], loop=3)),
        ('RGBA', 24, 24, 3, dict(duration=100, loop=0, background=(1, 2, 3, 4))),
        ('RGBA', 9, 9, 6, dict(lossless=True, minimize_size=True, kmin=2, kmax=3)),
        ('RGBA', 50, 20, 3, dict(quality=10, method=0)),
]):
    fr = frames(mode, w, h, cnt, 1000 + idx * 10)
    if idx in (3, 8):
        # frames that differ only in a sub rectangle, so that the encoder emits sub-frames
        fr = [fr[0]]
        for i in range(1, cnt):
            f = fr[-1].copy()
            ImageDraw.Draw(f).rectangle([i, i, i + 4, i + 3], fill=(i * 40, 0, 255 - i * 30, 255 if i % 2 else 0)[:len(mode)])
            fr.append(f)
    b = io.BytesIO()
    fr[0].save(b, 'WEBP', save_all=True, append_images=fr[1:], **kw)
    add('a_%d.webp' % idx, b.getvalue())

# hand-built container variants
def chunk(tag, payload):
    return tag + struct.pack('<I', len(payload)) + payload + (b'\0' if len(payload) & 1 else b'')


def riff(body):
    return b'RIFF' + struct.pack('<I', 4 + len(body)) + b'WEBP' + body


def split_chunks(data):
    out = []
    p = 12
    while p + 8 <= len(data):
        tag = data[p:p + 4]
        sz = struct.unpack('<I', data[p + 4:p + 8])[0]
        out.append((tag, data[p + 8:p + 8 + sz]))
        p += 8 + sz + (sz & 1)
    return out


lossy = save(synth('RGB', 13, 11, 'shapes', 5))
lossy_a = save(synth('RGBA', 13, 11, 'shapes', 6))
ll = save(synth('RGBA', 13, 11, 'shapes', 6), lossless=True)
vp8 = dict(split_chunks(lossy))[b'VP8 ']
ch_a = split_chunks(lossy_a)
alph = dict(ch_a)[b'ALPH']
vp8a = dict(ch_a)[b'VP8 ']
vp8l = dict(split_chunks(ll))[b'VP8L']


def vp8x(flags, w, h):
    return chunk(b'VP8X', struct.pack('<I', flags) + struct.pack('<I', w - 1)[:3] + struct.pack('<I', h - 1)[:3])


add('h_vp8x_noalpha_flag.webp', riff(vp8x(0, 13, 11) + chunk(b'ALPH', alph) + chunk(b'VP8 ', vp8a)))
add('h_vp8x_alpha_noalph.webp', riff(vp8x(0x10, 13, 11) + chunk(b'VP8 ', vp8)))
add('h_vp8x_unknown_chunk.webp', riff(vp8x(0x10, 13, 11) + chunk(b'ZZZZ', b'hello') + chunk(b'ALPH', alph) + chunk(b'VP8 ', vp8a)))
add('h_vp8x_trailing.webp', riff(vp8x(0x10, 13, 11) + chunk(b'ALPH', alph) + chunk(b'VP8 ', vp8a) + chunk(b'JUNK', b'x' * 5)))
add('h_vp8x_size_mismatch.webp', riff(vp8x(0x10, 14, 11) + chunk(b'ALPH', alph) + chunk(b'VP8 ', vp8a)))
add('h_vp8x_ll.webp', riff(vp8x(0x10, 13, 11) + chunk(b'VP8L', vp8l)))
add('h_vp8x_ll_alph.webp', riff(vp8x(0x10, 13, 11) + chunk(b'ALPH', alph) + chunk(b'VP8L', vp8l)))
add('h_vp8x_two_alph.webp', riff(vp8x(0x10, 13, 11) + chunk(b'ALPH', alph) + chunk(b'ALPH', b'\x00' * 3) + chunk(b'VP8 ', vp8a)))
add('h_vp8x_empty_alph.webp', riff(vp8x(0x10, 13, 11) + chunk(b'ALPH', b'') + chunk(b'VP8 ', vp8a)))
add('h_vp8x_raw_alpha.webp', riff(vp8x(0x10, 13, 11) + chunk(b'ALPH', b'\x00' + bytes(range(143))) + chunk(b'VP8 ', vp8a)))
for f in range(4):
    add('h_vp8x_raw_alpha_f%d.webp' % f, riff(vp8x(0x10, 13, 11) + chunk(b'ALPH', bytes([f << 2]) + bytes((i * 37) & 255 for i in range(143))) + chunk(b'VP8 ', vp8a)))
add('h_vp8x_raw_alpha_short.webp', riff(vp8x(0x10, 13, 11) + chunk(b'ALPH', b'\x00' + bytes(100)) + chunk(b'VP8 ', vp8a)))
add('h_vp8x_alpha_badhdr.webp', riff(vp8x(0x10, 13, 11) + chunk(b'ALPH', b'\xc1' + alph[1:]) + chunk(b'VP8 ', vp8a)))
add('h_vp8x_alpha_method2.webp', riff(vp8x(0x10, 13, 11) + chunk(b'ALPH', b'\x02' + alph[1:]) + chunk(b'VP8 ', vp8a)))
add('h_vp8x_alpha_preproc.webp', riff(vp8x(0x10, 13, 11) + chunk(b'ALPH', bytes([alph[0] | 0x10]) + alph[1:]) + chunk(b'VP8 ', vp8a)))
add('h_vp8x_iccp_noflag.webp', riff(vp8x(0x00, 13, 11) + chunk(b'ICCP', b'icc') + chunk(b'VP8 ', vp8)))
add('h_vp8x_iccp_flag.webp', riff(vp8x(0x20, 13, 11) + chunk(b'ICCP', b'icc') + chunk(b'VP8 ', vp8)))
add('h_vp8x_exif_xmp_flag.webp', riff(vp8x(0x0c, 13, 11) + chunk(b'VP8 ', vp8) + chunk(b'EXIF', b'ex') + chunk(b'XMP ', b'xmp')))
add('h_vp8x_two_iccp.webp', riff(vp8x(0x20, 13, 11) + chunk(b'ICCP', b'first') + chunk(b'ICCP', b'second') + chunk(b'VP8 ', vp8)))
add('h_vp8x_badflags.webp', riff(vp8x(0x01, 13, 11) + chunk(b'VP8 ', vp8)))
add('h_vp8x_size12.webp', riff(chunk(b'VP8X', struct.pack('<I', 0) + struct.pack('<I', 12)[:3] + struct.pack('<I', 10)[:3] + b'\0\0') + chunk(b'VP8 ', vp8)))
add('h_riff_trailing_data.webp', lossy + b'TRAILINGDATA')
add('h_riff_size_big.webp', b'RIFF' + struct.pack('<I', len(lossy) + 100) + lossy[8:])
add('h_riff_size_small.webp', b'RIFF' + struct.pack('<I', len(lossy) - 20) + lossy[8:])
add('h_riff_size_odd.webp', b'RIFF' + struct.pack('<I', len(lossy) - 7) + lossy[8:])
add('h_vp8_chunk_big.webp', riff(b'VP8 ' + struct.pack('<I', len(vp8) + 10) + vp8))
add('h_vp8_then_junk.webp', riff(chunk(b'VP8 ', vp8) + chunk(b'JUNK', b'abc')))
add('h_vp8l_then_junk.webp', riff(chunk(b'VP8L', vp8l) + chunk(b'ALPH', b'abc')))
add('h_vp8_odd_pad.webp', riff(chunk(b'VP8 ', vp8 + b'\x00')))
# animation built by hand
anim = chunk(b'ANIM', struct.pack('<IH', 0x80402010, 7))
def anmf(x, y, w, h, dur, flags, payload):
    return chunk(b'ANMF', struct.pack('<I', x // 2)[:3] + struct.pack('<I', y // 2)[:3] + struct.pack('<I', w - 1)[:3] + struct.pack('<I', h - 1)[:3] + struct.pack('<I', dur)[:3] + bytes([flags]) + payload)
small = save(synth('RGBA', 6, 4, 'shapes', 11))
small_ll = save(synth('RGBA', 6, 4, 'shapes', 12), lossless=True)
sm = split_chunks(small)
sml = split_chunks(small_ll)
sm_payload = b''.join(chunk(t, p) for t, p in sm if t in (b'ALPH', b'VP8 '))
sml_payload = b''.join(chunk(t, p) for t, p in sml if t == b'VP8L')
full = save(synth('RGBA', 13, 11, 'grad', 13), lossless=True)
full_payload = chunk(b'VP8L', dict(split_chunks(full))[b'VP8L'])
for flags in range(4):
    body = vp8x(0x12, 13, 11) + anim + anmf(0, 0, 13, 11, 50, 0, full_payload) + anmf(2, 4, 6, 4, 60, flags, sm_payload) + anmf(6, 6, 6, 4, 70, flags ^ 1, sml_payload) + anmf(0, 0, 6, 4, 80, flags ^ 2, sm_payload)
    add('h_anim_flags%d.webp' % flags, riff(body))
add('h_anim_noanimflag.webp', riff(vp8x(0x10, 13, 11) + anim + anmf(0, 0, 13, 11, 50, 0, full_payload)))
add('h_anim_noanim_chunk.webp', riff(vp8x(0x12, 13, 11) + anmf(0, 0, 13, 11, 50, 0, full_payload)))
add('h_anim_out_of_bounds.webp', riff(vp8x(0x12, 13, 11) + anim + anmf(10, 0, 6, 4, 50, 0, sm_payload)))
add('h_anim_zero_frames.webp', riff(vp8x(0x12, 13, 11) + anim))
add('h_anim_wrong_dims.webp', riff(vp8x(0x12, 13, 11) + anim + anmf(0, 0, 5, 5, 50, 0, sm_payload)))
add('h_anim_empty_anmf.webp', riff(vp8x(0x12, 13, 11) + anim + anmf(0, 0, 13, 11, 50, 0, b'')))
add('h_anim_two_anim.webp', riff(vp8x(0x12, 13, 11) + anim + chunk(b'ANIM', struct.pack('<IH', 5, 9)) + anmf(0, 0, 13, 11, 50, 0, full_payload)))
add('h_anim_image_chunk.webp', riff(vp8x(0x12, 13, 11) + anim + full_payload))
add('h_anim_big_duration.webp', riff(vp8x(0x12, 13, 11) + anim + anmf(0, 0, 13, 11, 0xffffff, 0, full_payload) + anmf(0, 0, 13, 11, 0xffffff, 0, full_payload)))
add('h_anim_anmf_extra.webp', riff(vp8x(0x12, 13, 11) + anim + anmf(0, 0, 13, 11, 50, 0, full_payload + chunk(b'UNKN', b'1234'))))

for name, data in sorted(files.items()):
    with open(os.path.join(OUT, name), 'wb') as h:
        h.write(data)

# mutations / truncations
if NMUT:
    names = sorted(files)
    for i in range(NMUT):
        src = files[rng.choice(names)]
        kind = rng.randrange(4)
        d = bytearray(src)
        if kind == 0:
            d = d[:rng.randrange(1, len(d))]
        elif kind == 1:
            for _ in range(rng.randrange(1, 4)):
                p = rng.randrange(12, len(d))
                d[p] ^= 1 << rng.randrange(8)
        elif kind == 2:
            p = rng.randrange(20, len(d)) if len(d) > 21 else len(d) - 1
            d[p] = rng.randrange(256)
        else:
            p = rng.randrange(12, len(d))
            d = d[:p] + bytes(rng.randrange(256) for _ in range(rng.randrange(1, 8))) + d[p:]
        with open(os.path.join(OUT, 'x_%05d.webp' % i), 'wb') as h:
            h.write(bytes(d))
print(len(files), 'files +', NMUT, 'mutations')
