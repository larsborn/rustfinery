"""
BMP, GIF, TGA, PPM and ICO variants written byte by byte for `image_vectors.py`.
"""
from __future__ import annotations

import io
import random
import struct

import PIL.Image as Image

rng = random.Random(0xB17)


def pack_row(samples: list[int], depth: int) -> bytes:
    if depth == 8:
        return bytes(samples)
    out = bytearray()
    per = 8 // depth
    for i in range(0, len(samples), per):
        byte = 0
        for k, s in enumerate(samples[i:i + per]):
            byte |= s << (8 - depth * (k + 1))
        out.append(byte)
    return bytes(out)


# ---------------------------------------------------------------------------------------------
# BMP


def bmp(width, height, bits, rows, palette=None, compression=0, header=40, topdown=False, masks=None,
        file_header=True, colors=None, data=None, offset=None):
    """rows: list of packed row bytes in file order."""
    if data is None:
        stride = ((width * bits + 31) >> 3) & ~3
        data = b''.join(r.ljust(stride, b'\0') for r in rows)
    pal = palette or b''
    if header == 12:
        info = struct.pack('<IHHHH', 12, width, height, 1, bits)
    else:
        h = -height if topdown else height
        ncolors = colors if colors is not None else (len(pal) // 4 if pal else 0)
        info = struct.pack('<IiiHHIIiiII', header, width, h, 1, bits, compression, len(data), 2835, 2835, ncolors, 0)
        if header > 40:
            m = list(masks or (0, 0, 0, 0)) + [0] * 4
            extra = struct.pack('<IIII', *m[:4])
            info += (extra + b'\0' * 200)[:header - 40]
        elif masks is not None:
            pal = struct.pack('<III', *masks[:3]) + pal
    body = info + pal
    if not file_header:
        return body + data
    off = 14 + len(body) if offset is None else offset
    return b'BM' + struct.pack('<IHHI', 14 + len(body) + len(data), 0, 0, off) + body + data


def rle8(rows_values):
    out = bytearray()
    for row in rows_values:
        i = 0
        while i < len(row):
            run = 1
            while i + run < len(row) and row[i + run] == row[i] and run < 255:
                run += 1
            if run > 1:
                out += bytes([run, row[i]])
                i += run
            elif len(row) - i >= 3:
                lit = row[i:i + 3]
                out += bytes([0, 3]) + bytes(lit) + b'\0'
                i += 3
            else:
                out += bytes([1, row[i]])
                i += 1
        out += b'\0\0'
    out += b'\0\1'
    return bytes(out)


def rle4(rows_values):
    out = bytearray()
    for row in rows_values:
        i = 0
        while i < len(row):
            n = min(len(row) - i, 6)
            if n >= 3 and rng.random() < 0.5:
                vals = row[i:i + n]
                packed = bytearray()
                for k in range(0, n, 2):
                    lo = vals[k + 1] if k + 1 < n else 0
                    packed.append(vals[k] << 4 | lo)
                out += bytes([0, n]) + packed + (b'\0' if len(packed) % 2 else b'')
                i += n
            else:
                out += bytes([2, row[i] << 4 | row[i]])
                i += min(2, len(row) - i)
        out += b'\0\0'
    out += b'\0\1'
    return bytes(out)


def own_bmps():
    items = []
    for (w, h) in ((1, 1), (3, 2), (7, 5), (16, 3), (33, 4)):
        for bits in (1, 4, 8):
            n = 1 << bits
            pal = b''.join(bytes([rng.randrange(256), rng.randrange(256), rng.randrange(256), 0]) for _ in range(n))
            vals = [[rng.randrange(n) for _ in range(w)] for _ in range(h)]
            rows = [pack_row(v, bits) for v in vals]
            items.append((F'bmp_p{bits}_{w}x{h}', bmp(w, h, bits, rows, pal)))
            pal3 = b''.join(pal[i:i + 3] for i in range(0, len(pal), 4))
            items.append((F'bmp_p{bits}_{w}x{h}_os2', bmp(w, h, bits, rows, pal3, header=12)))
            items.append((F'bmp_p{bits}_{w}x{h}_top', bmp(w, h, bits, rows[::-1], pal, topdown=True)))
            if n == 2:
                gray = b'\0\0\0\0\xff\xff\xff\0'
            else:
                gray = b''.join(bytes([i, i, i, 0]) for i in range(n))
            items.append((F'bmp_g{bits}_{w}x{h}', bmp(w, h, bits, rows, gray)))
            items.append((F'bmp_p{bits}_{w}x{h}_dib', bmp(w, h, bits, rows, pal, file_header=False)))
            if bits == 8:
                items.append((F'bmp_rle8_{w}x{h}', bmp(w, h, 8, None, pal, compression=1, data=rle8(vals))))
                items.append((F'bmp_rle8g_{w}x{h}', bmp(w, h, 8, None, gray, compression=1, data=rle8(vals))))
            if bits == 4:
                items.append((F'bmp_rle4_{w}x{h}', bmp(w, h, 4, None, pal, compression=2, data=rle4(vals))))
        for bits in (16, 24, 32):
            bpp = bits // 8
            rows = [bytes(rng.randrange(256) for _ in range(w * bpp)) for _ in range(h)]
            items.append((F'bmp_rgb{bits}_{w}x{h}', bmp(w, h, bits, rows)))
            items.append((F'bmp_rgb{bits}_{w}x{h}_dib', bmp(w, h, bits, rows, file_header=False)))
        rows = [bytes(rng.randrange(256) for _ in range(w * 2)) for _ in range(h)]
        items.append((F'bmp_bf565_{w}x{h}', bmp(w, h, 16, rows, compression=3, masks=(0xF800, 0x7E0, 0x1F))))
        items.append((F'bmp_bf555_{w}x{h}', bmp(w, h, 16, rows, compression=3, masks=(0x7C00, 0x3E0, 0x1F))))
        items.append((F'bmp_bfbad_{w}x{h}', bmp(w, h, 16, rows, compression=3, masks=(0xF00, 0xF0, 0xF))))
        rows = [bytes(rng.randrange(256) for _ in range(w * 4)) for _ in range(h)]
        for masks in ((0xFF0000, 0xFF00, 0xFF, 0xFF000000), (0xFF, 0xFF00, 0xFF0000, 0xFF000000),
                      (0xFF000000, 0xFF0000, 0xFF00, 0xFF), (0, 0, 0, 0)):
            items.append((F'bmp_bf32_{masks[3]:x}_{w}x{h}', bmp(w, h, 32, rows, compression=3, masks=masks, header=56)))
        items.append((F'bmp_bf32v3_{w}x{h}', bmp(w, h, 32, rows, compression=3, masks=(0xFF0000, 0xFF00, 0xFF))))
        rows = [bytes(rng.randrange(256) for _ in range(w * 3)) for _ in range(h)]
        items.append((F'bmp_v5_{w}x{h}', bmp(w, h, 24, rows, header=124)))
    items.append(('bmp_badcomp', bmp(2, 2, 24, [b'\0' * 6] * 2, compression=4)))
    items.append(('bmp_badbits', bmp(2, 2, 7, [b'\0' * 2] * 2)))
    items.append(('bmp_badheader', b'BM' + b'\0' * 12 + struct.pack('<I', 20) + b'\0' * 16))
    items.append(('bmp_bigpal', bmp(2, 2, 8, [b'\0\0'] * 2, b'\x10\x20\x30\0' * 300, colors=300)))
    items.append(('bmp_offset', bmp(2, 2, 24, [b'\x01' * 6] * 2, offset=60)))
    return items


# ---------------------------------------------------------------------------------------------
# GIF


def gif_lzw_encode(indices, bits):
    clear = 1 << bits
    end = clear + 1
    codes = [(clear, bits + 1)]
    table = {}
    nxt = end + 1
    width = bits + 1
    head = (indices[0],)
    for v in indices[1:]:
        cand = head + (v,)
        if len(head) == 1 and False:
            pass
        if cand in table:
            head = cand
            continue
        codes.append((table[head] if len(head) > 1 else head[0], width))
        if nxt < 4096:
            table[cand] = nxt
            nxt += 1
            if nxt > (1 << width) and width < 12:
                width += 1
        else:
            codes.append((clear, width))
            table = {}
            nxt = end + 1
            width = bits + 1
        head = (v,)
    codes.append((table[head] if len(head) > 1 else head[0], width))
    codes.append((end, width))
    acc = 0
    n = 0
    data = bytearray()
    for code, wd in codes:
        acc |= code << n
        n += wd
        while n >= 8:
            data.append(acc & 255)
            acc >>= 8
            n -= 8
    if n:
        data.append(acc & 255)
    return bytes(data)


def sub_blocks(data, size=255):
    out = bytearray()
    for i in range(0, len(data), size):
        out += bytes([len(data[i:i + size])]) + data[i:i + size]
    return bytes(out) + b'\0'


def color_table(pal):
    k = max(0, (len(pal) // 3 - 1).bit_length() - 1)
    return k, pal.ljust(3 << (k + 1), b'\0')[:3 << (k + 1)]


def gif(w, h, indices, bits=2, gpal=None, lpal=None, interlace=False, trans=None, frame=None, ext=b'',
        lzw=None, minsize=None, version=b'89a', trailer=True):
    out = b'GIF' + version + struct.pack('<HH', w, h)
    if gpal is not None:
        k, table = color_table(gpal)
        out += bytes([0x80 | k, 0, 0]) + table
    else:
        out += b'\0\0\0'
    out += ext
    if trans is not None:
        out += b'!\xf9\x04\x01\x0a\x00' + bytes([trans]) + b'\0'
    x0, y0, fw, fh = frame or (0, 0, w, h)
    flags = 0x40 if interlace else 0
    lp = b''
    if lpal is not None:
        k, lp = color_table(lpal)
        flags |= 0x80 | k
    out += b',' + struct.pack('<HHHHB', x0, y0, fw, fh, flags) + lp
    ms = minsize if minsize is not None else max(2, bits)
    data = lzw if lzw is not None else gif_lzw_encode(indices, ms)
    out += bytes([ms]) + sub_blocks(data)
    if trailer:
        out += b';'
    return out


def interlace_order(rows):
    order = []
    for start, step in ((0, 8), (4, 8), (2, 4), (1, 2)):
        order += rows[start::step]
    return order


def own_gifs():
    items = []
    for (w, h) in ((1, 1), (3, 2), (5, 9), (16, 16), (21, 17)):
        for bits in (1, 2, 4, 8):
            n = 1 << bits
            rows = [[rng.randrange(n) for _ in range(w)] for _ in range(h)]
            flat = [v for r in rows for v in r]
            pal = bytes(rng.randrange(256) for _ in range(3 * n))
            items.append((F'gif_g{bits}_{w}x{h}', gif(w, h, flat, bits, gpal=pal)))
            items.append((F'gif_l{bits}_{w}x{h}', gif(w, h, flat, bits, lpal=pal)))
            ilv = [v for r in interlace_order(rows) for v in r]
            items.append((F'gif_i{bits}_{w}x{h}', gif(w, h, ilv, bits, gpal=pal, interlace=True)))
            items.append((F'gif_t{bits}_{w}x{h}', gif(w, h, flat, bits, gpal=pal, trans=min(1, n - 1))))
            items.append((F'gif_nopal{bits}_{w}x{h}', gif(w, h, flat, bits)))
            gray = b''.join(bytes([i, i, i]) for i in range(n))
            items.append((F'gif_gray{bits}_{w}x{h}', gif(w, h, flat, bits, gpal=gray)))
    flat = [rng.randrange(4) for _ in range(30)]
    pal = bytes(range(12))
    items.append(('gif_frame_inside', gif(10, 10, flat, 2, gpal=pal, frame=(2, 3, 6, 5))))
    items.append(('gif_frame_outside', gif(4, 4, flat, 2, gpal=pal, frame=(1, 1, 6, 5))))
    items.append(('gif_frame_outside_t', gif(4, 4, flat, 2, gpal=pal, frame=(1, 1, 6, 5), trans=2)))
    items.append(('gif_comment', gif(6, 5, flat, 2, gpal=pal, ext=b'!\xfe\x05hello\x03abc\x00!\xfe\x02xy\x00')))
    items.append(('gif_loop', gif(6, 5, flat, 2, gpal=pal, ext=b'!\xff\x0bNETSCAPE2.0\x03\x01\x05\x00\x00')))
    items.append(('gif_app', gif(6, 5, flat, 2, gpal=pal, ext=b'!\xff\x0bXMP DataXMP\x02ab\x00')))
    items.append(('gif_87a', gif(6, 5, flat, 2, gpal=pal, version=b'87a')))
    items.append(('gif_short_lzw', gif(6, 5, flat[:10], 2, gpal=pal)))
    items.append(('gif_no_trailer', gif(6, 5, flat, 2, gpal=pal, trailer=False)))
    items.append(('gif_bad_minsize', gif(6, 5, flat, 2, gpal=pal, minsize=13, lzw=b'\0\0')))
    items.append(('gif_garbage_lzw', gif(6, 5, flat, 2, gpal=pal, lzw=bytes(rng.randrange(256) for _ in range(40)))))
    items.append(('gif_no_image', b'GIF89a\x02\x00\x02\x00\x00\x00\x00;'))
    items.append(('gif_ext_only', b'GIF89a\x02\x00\x02\x00\x00\x00\x00!\xfe\x01a\x00;'))
    items.append(('gif_odd_pal', b'GIF89a\x02\x00\x02\x00\x80\x00\x00\x01\x02'))
    items.append(('gif_gce_short', gif(6, 5, flat, 2, gpal=pal, ext=b'!\xf9\x02\x01\x00\x00')))
    big = [rng.randrange(256) for _ in range(64 * 64)]
    items.append(('gif_big_8bit', gif(64, 64, big, 8, gpal=bytes(rng.randrange(256) for _ in range(768)))))
    return items


# ---------------------------------------------------------------------------------------------
# TGA


def tga(w, h, imagetype, depth, data, cmap=None, cmapdepth=24, cmapstart=0, flags=0, idsec=b'', footer=False):
    cmt = 1 if cmap is not None else 0
    n = len(cmap) // max(1, cmapdepth // 8) if cmap is not None else 0
    head = struct.pack('<BBBHHBHHHHBB', len(idsec), cmt, imagetype, cmapstart, n, cmapdepth if cmt else 0,
                       0, 0, w, h, depth, flags)
    out = head + idsec + (cmap or b'') + data
    if footer:
        out += struct.pack('<II', 0, 0) + b'TRUEVISION-XFILE.\0'
    return out


def tga_rle(pixels):
    out = bytearray()
    i = 0
    while i < len(pixels):
        run = 1
        while i + run < len(pixels) and pixels[i + run] == pixels[i] and run < 128:
            run += 1
        if run > 1:
            out += bytes([0x80 | (run - 1)]) + pixels[i]
            i += run
        else:
            j = i + 1
            while j < len(pixels) and j - i < 128 and (j + 1 >= len(pixels) or pixels[j + 1] != pixels[j]):
                j += 1
            out += bytes([j - i - 1]) + b''.join(pixels[i:j])
            i = j
    return bytes(out)


def own_tgas():
    items = []
    for (w, h) in ((1, 1), (3, 2), (7, 4), (20, 3)):
        for imagetype, depth in ((3, 8), (3, 16), (2, 16), (2, 24), (2, 32), (3, 1), (1, 8), (2, 8)):
            bpp = max(1, depth // 8)
            cmap = None
            if depth == 1:
                data = bytes(rng.randrange(256) for _ in range(((w + 7) // 8) * h))
            elif imagetype == 1:
                cmap = bytes(rng.randrange(256) for _ in range(3 * 8))
                data = bytes(rng.randrange(8) for _ in range(w * h))
            else:
                data = b''.join(bytes(rng.choice((0, 7, 200)) for _ in range(bpp)) for _ in range(w * h))
            for flags in (0, 0x20, 0x10, 0x30):
                items.append((F'tga_t{imagetype}_d{depth}_{w}x{h}_f{flags:x}', tga(w, h, imagetype, depth, data, cmap, flags=flags)))
            if depth >= 8:
                px = [data[k:k + bpp] for k in range(0, len(data), bpp)]
                items.append((F'tga_rle_t{imagetype}_d{depth}_{w}x{h}', tga(w, h, imagetype | 8, depth, tga_rle(px), cmap)))
        for cd in (16, 32):
            cmap = bytes(rng.randrange(256) for _ in range(cd // 8 * 6))
            data = bytes(rng.randrange(8) for _ in range(w * h))
            items.append((F'tga_cmap{cd}_{w}x{h}', tga(w, h, 1, 8, data, cmap, cmapdepth=cd, cmapstart=2)))
        items.append((F'tga_footer_{w}x{h}', tga(w, h, 2, 32, bytes(rng.randrange(256) for _ in range(4 * w * h)), footer=True)))
    items.append(('tga_id', tga(2, 2, 3, 8, b'\1\2\3\4', idsec=b'identification')))
    items.append(('tga_rle1', tga(8, 2, 11, 1, b'\x81\xff\x81\x00')))
    items.append(('tga_badtype', tga(2, 2, 5, 8, b'\0' * 4)))
    items.append(('tga_badmap', tga(2, 2, 1, 8, b'\0' * 4, cmap=b'\0' * 8, cmapdepth=8)))
    return items


# ---------------------------------------------------------------------------------------------
# PPM


def own_ppms():
    items = []
    for (w, h) in ((1, 1), (3, 2), (5, 4)):
        bits = [rng.randrange(2) for _ in range(w * h)]
        items.append((F'ppm_p1_{w}x{h}', F'P1\n# comment\n{w} {h}\n'.encode() + ' '.join(map(str, bits)).encode() + b'\n'))
        items.append((F'ppm_p1_tight_{w}x{h}', F'P1 {w} {h} '.encode() + ''.join(map(str, bits)).encode()))
        for maxval in (1, 15, 255, 256, 1000, 65535):
            vals = [rng.randint(0, maxval) for _ in range(w * h)]
            items.append((F'ppm_p2_{maxval}_{w}x{h}', F'P2\n{w} {h}\n{maxval}\n'.encode() + ' '.join(map(str, vals)).encode()))
            vals3 = [rng.randint(0, maxval) for _ in range(3 * w * h)]
            items.append((F'ppm_p3_{maxval}_{w}x{h}', F'P3 {w} {h} {maxval}\n'.encode() + '\n'.join(map(str, vals3)).encode() + b'\n'))
            if maxval < 256:
                items.append((F'ppm_p5_{maxval}_{w}x{h}', F'P5 {w} {h} {maxval}\n'.encode() + bytes(vals)))
                items.append((F'ppm_p6_{maxval}_{w}x{h}', F'P6\t{w}\r{h}\n{maxval} '.encode() + bytes(vals3)))
            else:
                items.append((F'ppm_p5_{maxval}_{w}x{h}', F'P5 {w} {h} {maxval}\n'.encode() + b''.join(struct.pack('>H', v) for v in vals)))
                items.append((F'ppm_p6_{maxval}_{w}x{h}', F'P6 {w} {h} {maxval}\n'.encode() + b''.join(struct.pack('>H', v) for v in vals3)))
        packed = b''.join(pack_row(bits[r * w:(r + 1) * w], 1) for r in range(h))
        items.append((F'ppm_p4_{w}x{h}', F'P4 {w} {h}\n'.encode() + packed))
        items.append((F'ppm_pf_{w}x{h}', F'Pf {w} {h} -1.0\n'.encode() + b''.join(struct.pack('<f', rng.random() * 100) for _ in range(w * h))))
        items.append((F'ppm_pfbe_{w}x{h}', F'Pf {w} {h} 2.5\n'.encode() + b''.join(struct.pack('>f', rng.random()) for _ in range(w * h))))
        items.append((F'ppm_pyp_{w}x{h}', F'PyP {w} {h} 255\n'.encode() + bytes(rng.randrange(256) for _ in range(w * h))))
        items.append((F'ppm_pyrgba_{w}x{h}', F'PyRGBA {w} {h} 255\n'.encode() + bytes(rng.randrange(256) for _ in range(4 * w * h))))
        items.append((F'ppm_pycmyk_{w}x{h}', F'PyCMYK {w} {h} 255\n'.encode() + bytes(rng.randrange(256) for _ in range(4 * w * h))))
    for bad in (b'P5 2 2 0\n\0\0\0\0', b'P5 2 2 70000\n', b'P5 -2 2 255\n', b'P5 2\n', b'P5 2 2 255',
                b'P2 2 2 10 1 2 3 99', b'P2 2 2 10 1 2 3', b'P2 2 2 10 1 2 3 -4', b'P1 2 2 0 1 2 1',
                b'P3 1 1 255 1 2 #c\n3', b'P2 1 2 9 1#x\n2', b'P5 1_0 1 255\n' + b'\0' * 10, b'P5 +2 1 255\n\0\0',
                b'P5 12345678901 1 255\n', b'Pf 1 1 0\n\0\0\0\0', b'Pf 1 1 nan\n\0\0\0\0', b'P7 1 1 255\n\0',
                b'P2 1 1 255 12345678901', b'P6 1 1 255\n\1\2'):
        items.append(('ppm_bad_' + bad[:12].hex(), bad))
    return items


# ---------------------------------------------------------------------------------------------
# ICO


def ico(entries):
    """entries: list of (w, h, bpp, payload)"""
    head = struct.pack('<HHH', 0, 1, len(entries))
    offset = 6 + 16 * len(entries)
    dirs = b''
    blobs = b''
    for w, h, bpp, payload in entries:
        dirs += struct.pack('<BBBBHHII', w % 256, h % 256, 0, 0, 1, bpp, len(payload), offset + len(blobs))
        blobs += payload
    return head + dirs + blobs


def ico_dib(w, h, bits):
    n = 1 << bits if bits <= 8 else 0
    pal = b''.join(bytes([rng.randrange(256), rng.randrange(256), rng.randrange(256), 0]) for _ in range(n))
    if bits <= 8:
        rows = [pack_row([rng.randrange(n) for _ in range(w)], bits) for _ in range(h)]
    else:
        rows = [bytes(rng.randrange(256) for _ in range(w * bits // 8)) for _ in range(h)]
    stride = ((w * bits + 31) >> 3) & ~3
    xor = b''.join(r.ljust(stride, b'\0') for r in rows)
    mstride = ((w + 31) >> 5) * 4
    andm = bytes(rng.randrange(256) for _ in range(mstride * h))
    info = struct.pack('<IiiHHIIiiII', 40, w, 2 * h, 1, bits, 0, len(xor) + len(andm), 0, 0, 0, 0)
    return info + pal + xor + andm


def png_bytes(mode, w, h, color):
    im = Image.new(mode, (w, h), color)
    buf = io.BytesIO()
    im.save(buf, 'PNG')
    return buf.getvalue()


def own_icos():
    items = []
    for (w, h) in ((1, 1), (5, 3), (16, 16), (32, 7)):
        for bits in (1, 4, 8, 24, 32):
            items.append((F'ico_dib{bits}_{w}x{h}', ico([(w, h, bits, ico_dib(w, h, bits))])))
        im = Image.new('RGBA', (w, h))
        im.putdata([tuple(rng.randrange(256) for _ in range(4)) for _ in range(w * h)])
        buf = io.BytesIO()
        im.save(buf, 'PNG')
        items.append((F'ico_png_{w}x{h}', ico([(w, h, 32, buf.getvalue())])))
        items.append((F'ico_multi_{w}x{h}', ico([(w, h, 8, ico_dib(w, h, 8)), (2, 2, 32, ico_dib(2, 2, 32)),
                                                (w, h, 32, ico_dib(w, h, 32))])))
    items.append(('ico_empty', struct.pack('<HHH', 0, 1, 0)))
    items.append(('ico_short_entry', struct.pack('<HHH', 0, 1, 1) + b'\x10\x10'))
    items.append(('ico_png_wrong_size', ico([(9, 9, 32, png_bytes('L', 3, 2, 77))])))
    items.append(('ico_png_p', ico([(4, 4, 8, png_bytes('P', 4, 4, 3))])))
    return items


def all_items():
    return own_bmps() + own_gifs() + own_tgas() + own_ppms() + own_icos()
