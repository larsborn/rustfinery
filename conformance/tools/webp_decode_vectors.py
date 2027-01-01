"""Dump what Pillow (and libwebp 1.6.0 inside it) gives for WebP files into
conformance/core/webp_decode_*.jsonl.

Run with the oracle venv:
    oracle/.venv/Scripts/python.exe -I conformance/tools/webp_decode_vectors.py <corpus_dir>

The corpus is produced by conformance/tools/webp_decode_corpus.py <corpus_dir> --mutations 1500
(benign synthetic images written by Pillow, hand-built containers, truncations and bit flips)
and conformance/tools/webp_decode_corpus_large.py <corpus_dir> <outdir> (files L_*). Each line:
    {"name", "input": hex, "mode", "size", "n_frames", "info", "frames": [hex...],
     "frame_info": [[timestamp, duration], ...], "error": null | "<stage>: <Type>: <message>"}
`info` is `im.info` after loading frame 0 (bytes as "h:<hex>", tuples as lists); `frames` are
`tobytes()` of at most MAX_FRAMES frames in order; the error is the first exception raised by
`Image.open` ("open"), `load()` of frame 0 ("load") or `seek(k)`/`load()` of frame k
("frame<k>").
"""
import io, json, os, re, sys, warnings

from PIL import Image, WebPImagePlugin  # noqa: F401

warnings.simplefilter('ignore')
HERE = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.path.join(HERE, '..', 'core')
MAX_FRAMES = 4
LIMIT = 9 * 1024 * 1024


def conv(v):
    if isinstance(v, bytes):
        return 'h:' + v.hex()
    if isinstance(v, tuple):
        return [conv(x) for x in v]
    return v


def probe(data):
    rec = {'input': data.hex(), 'mode': None, 'size': None, 'n_frames': None, 'info': None,
           'frames': [], 'frame_info': [], 'error': None}
    try:
        im = Image.open(io.BytesIO(data))
    except Exception as e:
        # the message of UnidentifiedImageError names the address of the BytesIO object
        rec['error'] = 'open: %s: %s' % (type(e).__name__, re.sub(r' <_io\.BytesIO object at 0x[0-9A-Fa-f]+>', '', str(e)))
        return rec
    if im.format != 'WEBP':
        rec['error'] = 'open: not WEBP but %s' % im.format
        return rec
    rec['mode'] = im.mode
    rec['size'] = list(im.size)
    rec['n_frames'] = im.n_frames
    try:
        im.load()
    except Exception as e:
        rec['error'] = 'load: %s: %s' % (type(e).__name__, e)
        rec['info'] = {k: conv(v) for k, v in im.info.items()}
        return rec
    rec['info'] = {k: conv(v) for k, v in im.info.items()}
    rec['frames'].append(im.tobytes().hex())
    rec['frame_info'].append([im.info.get('timestamp'), im.info.get('duration')])
    for k in range(1, min(im.n_frames, MAX_FRAMES)):
        try:
            im.seek(k)
            im.load()
        except Exception as e:
            rec['error'] = 'frame%d: %s: %s' % (k, type(e).__name__, e)
            break
        rec['frames'].append(im.tobytes().hex())
        rec['frame_info'].append([im.info.get('timestamp'), im.info.get('duration')])
    return rec


def main():
    corpus = sys.argv[1]
    names = sorted(os.listdir(corpus))
    # keep the vectors small: all synthetic/hand-built files, and the first 700 mutations
    muts = [n for n in names if n.startswith('x_')][:700]
    names = [n for n in names if not n.startswith('x_')] + muts
    for f in os.listdir(OUT_DIR):
        if f.startswith('webp_decode') and f.endswith('.jsonl'):
            os.remove(os.path.join(OUT_DIR, f))
    part, size, count = 0, 0, 0
    out = open(os.path.join(OUT_DIR, 'webp_decode_%d.jsonl' % part), 'w', newline='\n')
    for n in names:
        with open(os.path.join(corpus, n), 'rb') as h:
            data = h.read()
        rec = {'name': n}
        rec.update(probe(data))
        line = json.dumps(rec) + '\n'
        if size + len(line) > LIMIT:
            out.close()
            part += 1
            size = 0
            out = open(os.path.join(OUT_DIR, 'webp_decode_%d.jsonl' % part), 'w', newline='\n')
        out.write(line)
        size += len(line)
        count += 1
    out.close()
    print(count, 'vectors in', part + 1, 'files')


main()
