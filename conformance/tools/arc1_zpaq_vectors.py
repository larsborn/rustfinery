"""
Writes ZPAQ archives for the conformance vectors of `xtzpaq` and the questions for `ask.py`.

The archives are built byte by byte: streaming and journaling formats, stored blocks and blocks
that are compressed with context mixing models. The arithmetic coder is the mirror image of the
decoder, and it uses the predictor and the ZPAQL machine of the reference implementation, so
that any model with any HCOMP program can be encoded. Post-processors (PCOMP) are small ZPAQL
programs written with the assembler below, each with the inverse transform for the encoder.

usage: python -I conformance/tools/arc1_zpaq_vectors.py [outdir]
    writes outdir/questions.jsonl (default temp/arc1/zpaq) and outdir/corpus/*.zpaq;
    then run: python -I conformance/tools/ask.py outdir/questions.jsonl
"""
from __future__ import annotations

import hashlib
import json
import random
import struct
import sys

from pathlib import Path

from refinery.lib.structures import MemoryFile, StructReader
from refinery.units.formats.archive.xtzpaq import ZPAQL, PostProcessor, Predictor

MAGIC = B'7kSt\xA01\x83\xD3\x8C\xB2\x28\xB0\xD3zPQ'

# ---------------------------------------------------------------------------------------------
# ZPAQL assembler

ONE = {
    'a++': 0x01, 'a--': 0x02, 'a!': 0x03, 'a=0': 0x04,
    'b<>a': 0x08, 'b++': 0x09, 'b--': 0x0A, 'b!': 0x0B, 'b=0': 0x0C,
    'c<>a': 0x10, 'c++': 0x11, 'c--': 0x12, 'c!': 0x13, 'c=0': 0x14,
    'd<>a': 0x18, 'd++': 0x19, 'd--': 0x1A, 'd!': 0x1B, 'd=0': 0x1C,
    '*b<>a': 0x20, '*b++': 0x21, '*b--': 0x22, '*b!': 0x23, '*b=0': 0x24,
    '*c<>a': 0x28, '*c++': 0x29, '*c--': 0x2A, '*c!': 0x2B, '*c=0': 0x2C,
    '*d<>a': 0x30, '*d++': 0x31, '*d--': 0x32, '*d!': 0x33, '*d=0': 0x34,
    'halt': 0x38, 'out': 0x39, 'hash': 0x3B, 'hashd': 0x3C,
}
WITHN = {'a=r': 0x07, 'b=r': 0x0F, 'c=r': 0x17, 'd=r': 0x1F, 'r=a': 0x37}
JUMPS = {'jt': 0x27, 'jf': 0x2F, 'jmp': 0x3F}
REG = {'a': 0, 'b': 1, 'c': 2, 'd': 3, '*b': 4, '*c': 5, '*d': 6}
ALU = ['a+=', 'a-=', 'a*=', 'a/=', 'a%=', 'a&=', 'a&~', 'a|=', 'a^=', 'a<<=', 'a>>=', 'a==', 'a<', 'a>']


def asm(source: str | list[str]) -> bytes:
    if isinstance(source, str):
        source = source.replace(';', '\n').splitlines()
    items = []
    for line in source:
        line = line.split('#')[0].strip()
        if not line:
            continue
        parts = line.split()
        tok = parts[0]
        arg = parts[1] if len(parts) > 1 else None
        if tok.endswith(':'):
            items.append(('label', tok[:-1]))
        elif tok in ONE:
            items.append(('code', bytes((ONE[tok],))))
        elif tok in WITHN:
            items.append(('code', bytes((WITHN[tok], int(arg, 0)))))
        elif tok in JUMPS:
            items.append(('rel', JUMPS[tok], arg))
        elif tok == 'lj':
            items.append(('abs', arg))
        elif tok in ALU:
            k = ALU.index(tok)
            if arg in REG:
                items.append(('code', bytes((0x80 + 8 * k + REG[arg],))))
            else:
                items.append(('code', bytes((0x80 + 8 * k + 7, int(arg, 0) & 255))))
        elif tok.endswith('=') and tok[:-1] in REG:
            dst = REG[tok[:-1]]
            if arg in REG:
                items.append(('code', bytes((0x40 + 8 * dst + REG[arg],))))
            else:
                items.append(('code', bytes((0x40 + 8 * dst + 7, int(arg, 0) & 255))))
        elif tok == 'raw':
            items.append(('code', bytes(int(x, 0) for x in parts[1:])))
        else:
            raise ValueError(F'unknown instruction: {line}')
    size = {'label': 0, 'rel': 2, 'abs': 3}
    labels = {}
    pos = 0
    for it in items:
        if it[0] == 'label':
            labels[it[1]] = pos
        pos += len(it[1]) if it[0] == 'code' else size[it[0]]
    out = bytearray()
    for it in items:
        if it[0] == 'code':
            out += it[1]
        elif it[0] == 'rel':
            n = labels[it[2]] - (len(out) + 2)
            assert -128 <= n <= 127, F'jump out of range: {it}'
            out += bytes((it[1], n & 255))
        elif it[0] == 'abs':
            out += b'\xFF' + struct.pack('<H', labels[it[1]])
    return bytes(out)


# A long sequence that uses every instruction of the machine and changes its state without
# reading the input. It avoids what the reference implementation cannot do: a byte that over-
# or underflows, an H entry that over- or underflows, `*d!`, and a byte swap with A > 255.
TORTURE = '''
a=r 2 ; a++ ; r=a 2
b= a ; b++ ; b-- ; b! ; b! ; c= a ; c++ ; c-- ; c! ; c! ; d= a ; d++ ; d-- ; d! ; d!
b<>a ; b<>a ; c<>a ; c<>a ; d<>a ; d<>a
a-- ; a++ ; a! ; a! ; b= 3 ; c= 5 ; d= 7
a*= 40503 ; b=r 2 ; c=r 3 ; d=r 4
*b= 7 ; *b++ ; *b-- ; *b! ; *b! ; *c= 9 ; *c++ ; *c-- ; *c! ; *c!
*b= a ; *c= b ; *b= c ; *b= d ; *b= *c ; *c= *b ; *c= a ; *c= c ; *c= d
*b= *d ; *c= *d ; *b= 33 ; *c= 44
*d= a ; *d= b ; *d= c ; *d= d ; *d= *b ; *d= *c ; *d= 77
*d= 5 ; *d++ ; *d-- ; *d=0 ; *d= a ; *b=0 ; *c=0
a&= 255 ; *b<>a ; *b<>a ; *c<>a ; *c<>a ; *d<>a ; *d<>a
a= b ; a= c ; a= d ; a= *b ; a= *c ; a= *d ; a= 123
b= a ; b= c ; b= d ; b= *b ; b= *c ; b= *d ; b= 45
c= a ; c= b ; c= d ; c= *b ; c= *c ; c= *d ; c= 67
d= a ; d= b ; d= c ; d= *b ; d= *c ; d= *d ; d= 89
a=r 2 ; b=r 2 ; c=r 3 ; d=r 2
a+= a ; a+= b ; a+= c ; a+= d ; a+= *b ; a+= *c ; a+= *d ; a+= 17
a-= b ; a-= c ; a-= d ; a-= *b ; a-= *c ; a-= *d ; a-= 3
a*= b ; a*= c ; a*= d ; a*= *b ; a*= *c ; a*= *d ; a*= 251 ; a*= a
a/= b ; a/= c ; a/= d ; a/= *b ; a/= *c ; a/= *d ; a/= 7 ; a/= 0
a+= 1000 ; a%= b ; a+= 999 ; a%= c ; a%= d ; a%= *b ; a%= *c ; a%= *d ; a%= 0 ; a+= 77 ; a%= 13
a|= 0x5A ; a&= b ; a|= c ; a&= d ; a|= *b ; a&= *c ; a|= *d ; a&= 0xF3 ; a|= a
a&~ b ; a&~ c ; a&~ d ; a&~ *b ; a&~ *c ; a&~ *d ; a&~ 0x11
a^= b ; a^= c ; a^= d ; a^= *b ; a^= *c ; a^= *d ; a^= 0xA5
a<<= b ; a<<= c ; a<<= d ; a<<= *b ; a<<= *c ; a<<= *d ; a<<= 3
a>>= b ; a>>= c ; a>>= d ; a>>= *b ; a>>= *c ; a>>= *d ; a>>= 2
r=a 5
a/= a ; a=r 5 ; a%= a ; a=r 5 ; a&~ a ; a=r 5 ; a^= a ; a=r 5 ; a<<= a ; a=r 5 ; a>>= a ; a=r 5 ; a&= a ; a-= a ; a=r 5
a== a ; jf bad
a< a ; jt bad
a> a ; jt bad
a== b ; a== c ; a== d ; a== *b ; a== *c ; a== *d ; a== 9
a< b ; a< c ; a< d ; a< *b ; a< *c ; a< *d ; a< 200
jf skip1
a+= 11
skip1:
a> b ; a> c ; a> d ; a> *b ; a> *c ; a> *d ; a> 100
jt skip2
a^= 0x33
skip2:
hash ; *d= 0 ; hashd ; hashd ; a= *d ; hash
r=a 3 ; b<>a ; r=a 4 ; b<>a
c=r 3 ; d=r 4
jmp tail
bad:
a= 0 ; a! ; r=a 6
tail:
'''


def torture_with_loop() -> str:
    # a counted loop with a long jump back, some *b and *c indexing inside
    return TORTURE + '''
c= 5
loop:
b= c ; *b= c ; a= *b ; a+= c ; r=a 7
c--
a= c ; a> 0
jf loopend
lj loop
loopend:
'''


# ---------------------------------------------------------------------------------------------
# Post-processors: (program, inverse transform factory). The inverse transform is a callable
# that is fed the segments of a block one after the other.

EOS_GUARD = 'a> 255 ; jt eos'


def pcomp_xor(k: int):
    prog = asm(F'{EOS_GUARD} ; a^= {k} ; out ; halt ; eos: ; halt')

    def make():
        return lambda data: bytes(b ^ k for b in data)
    return prog + b'\0', make


def pcomp_delta():
    prog = asm(F'{EOS_GUARD} ; a+= c ; a&= 255 ; c= a ; out ; halt ; eos: ; halt')

    def make():
        state = [0]

        def pre(data):
            out = bytearray()
            for b in data:
                out.append((b - state[0]) & 255)
                state[0] = b
            return bytes(out)
        return pre
    return prog + b'\0', make


def pcomp_rle(longjump=False):
    back = 'lj loop' if longjump else 'jmp loop'
    prog = asm(F'''
{EOS_GUARD}
d= a ; a=r 0 ; a== 0 ; jf emit
a= d ; a++ ; r=a 0 ; halt
emit:
c= a
loop:
c-- ; a= c ; a== 0 ; jt done
a= d ; out
{back}
done:
a= 0 ; r=a 0 ; halt
eos:
halt
''')

    def make():
        def pre(data):
            out = bytearray()
            i = 0
            while i < len(data):
                j = i
                while j < len(data) and data[j] == data[i] and j - i < 255:
                    j += 1
                out += bytes((j - i, data[i]))
                i = j
            return bytes(out)
        return pre
    return prog + b'\0', make


def pcomp_keystream(loop=False):
    body = torture_with_loop() if loop else TORTURE
    prog = asm(F'a> 255 ; jf go ; lj eos ; go: ; r=a 1\n{body}\na&= 255 ; r=a 8 ; a=r 1 ; c=r 8 ; a^= c ; out ; halt ; eos: ; halt')

    def make(ph=0, pm=0):
        pp = PostProcessor()
        pp.init(ph, pm)
        sink = MemoryFile()
        pp.set_output(sink)
        pp.set_hasher(hashlib.sha1())
        for b in b'\1' + struct.pack('<H', len(prog) + 1) + prog + b'\0':
            pp.write(b)

        def pre(data):
            out = bytearray()
            for b in data:
                n = len(sink.getvalue())
                pp.write(0)
                k = sink.getvalue()[n]
                out.append(b ^ k)
            return bytes(out)
        return pre
    return prog + b'\0', make


def pcomp_flush_at_end():
    # outputs one more byte at the end of the segment: the reference never runs PCOMP there
    prog = asm('a> 255 ; jt eos ; out ; halt ; eos: ; a= 33 ; out ; halt')
    return prog + b'\0', (lambda: (lambda data: data))


def pcomp_noguard():
    # XOR without a check for the end of the segment
    prog = asm('a^= 0x5A ; out ; halt')
    return prog + b'\0', (lambda: (lambda data: bytes(b ^ 0x5A for b in data)))


# ---------------------------------------------------------------------------------------------
# Models

class Model:
    def __init__(self, comps=(), hcomp: bytes = b'', hh=0, hm=0, ph=0, pm=0, pcomp=None):
        self.comps = [bytes(c) for c in comps]
        self.hcomp = hcomp
        self.hh, self.hm, self.ph, self.pm = hh, hm, ph, pm
        self.pcomp = pcomp

    def header(self) -> bytes:
        body = bytes((self.hh, self.hm, self.ph, self.pm, len(self.comps)))
        body += b''.join(self.comps) + b'\0' + self.hcomp + b'\0'
        return struct.pack('<H', len(body)) + body

    def prefix(self) -> bytes:
        if self.pcomp is None:
            return b'\0'
        prog = self.pcomp[0]
        return b'\1' + struct.pack('<H', len(prog)) + prog


STORED = Model()


class StoredCoder:
    def __init__(self, chunk=None):
        self.chunk = chunk

    def segment(self, payload: bytes) -> bytes:
        out = bytearray()
        size = self.chunk or max(len(payload), 1)
        for k in range(0, len(payload), size):
            part = payload[k:k + size]
            out += struct.pack('>I', len(part)) + part
        return bytes(out) + b'\0\0\0\0'


class ArithCoder:
    def __init__(self, header: bytes):
        z = ZPAQL()
        z.read(StructReader(bytearray(header)))
        self.pr = Predictor(z)
        self.pr.init()
        self.low = 1
        self.high = 0xFFFFFFFF

    def encode(self, y: int, p: int, out: bytearray):
        mid = self.low + (((self.high - self.low) * p) >> 16) & 0xFFFFFFFF
        if y:
            self.high = mid
        else:
            self.low = mid + 1 & 0xFFFFFFFF
        while (self.high ^ self.low) < 0x1000000:
            out.append(self.high >> 24)
            self.high = (self.high << 8 | 255) & 0xFFFFFFFF
            self.low = (self.low << 8) & 0xFFFFFFFF
            if self.low == 0:
                self.low = 1

    def segment(self, payload: bytes) -> bytes:
        out = bytearray()
        for c in payload:
            self.encode(0, 0, out)
            for i in range(7, -1, -1):
                p = self.pr.predict() * 2 + 1
                y = c >> i & 1
                self.encode(y, p, out)
                self.pr.update(y)
        self.encode(1, 0, out)
        return bytes(out) + b'\0\0\0\0'


class Seg:
    def __init__(self, name: str | bytes, data: bytes, comment: str | bytes = '', sha=True, sha_of=None):
        self.sha_of = data if sha_of is None else sha_of
        self.name = name.encode('utf8') if isinstance(name, str) else name
        self.comment = comment.encode('utf8') if isinstance(comment, str) else comment
        self.data = data
        self.sha = sha


def block(segs: list[Seg], model: Model = STORED, level=2, chunk=None, bad_sha=False) -> bytes:
    out = bytearray(MAGIC + bytes((level, 1)) + model.header())
    coder = ArithCoder(model.header()) if model.comps else StoredCoder(chunk)
    pre = model.pcomp[1]() if model.pcomp else (lambda d: d)
    for k, seg in enumerate(segs):
        out += b'\1' + seg.name + b'\0' + seg.comment + b'\0\0'
        payload = (model.prefix() if k == 0 else b'') + pre(seg.data)
        out += coder.segment(payload)
        if seg.sha:
            digest = hashlib.sha1(seg.sha_of).digest()
            if bad_sha:
                digest = bytes((digest[0] ^ 1,)) + digest[1:]
            out += b'\xFD' + digest
        else:
            out += b'\xFE'
    out += b'\xFF'
    return bytes(out)


# ---------------------------------------------------------------------------------------------
# Context models with HCOMP programs

def hcomp_for(kinds: list[str], torture=False, loop=False) -> bytes:
    """
    One context per component. Kinds: zero, o1cm (input << 9), o1 (input), hash (anything),
    o2 (hash of the last two bytes).
    """
    lines = ['r=a 1']
    if torture:
        lines.append(torture_with_loop() if loop else TORTURE)
    lines += ['a=r 1 ; c=r 9 ; c++ ; *c= a ; a= c ; r=a 9']
    for i, kind in enumerate(kinds):
        lines.append(F'd= {i}')
        if kind == 'zero':
            lines.append('*d=0')
        elif kind == 'o1cm':
            lines.append('a=r 1 ; a<<= 9 ; *d= a')
        elif kind == 'o1':
            lines.append('a=r 1 ; *d= a')
        elif kind == 'hash':
            lines.append(F'a=r 1 ; a+= {i * 37 + 1} ; *d= a ; a=r 3 ; hashd ; a=r 2 ; hashd')
        elif kind == 'o2':
            lines.append('c=r 9 ; b= c ; a= 0 ; hash ; b-- ; hash ; *d= a')
        else:
            raise ValueError(kind)
    lines.append('halt')
    return asm(lines)


def text(n: int, seed: int) -> bytes:
    rng = random.Random(seed)
    words = [b'refinery', b'binary', b'the', b'finest', b'zpaq', b'context', b'mixing', b'a', b'of', b'and']
    out = bytearray()
    while len(out) < n:
        out += rng.choice(words) + rng.choice([b' ', b' ', b', ', b'.\n'])
    return bytes(out[:n])


def noise(n: int, seed: int) -> bytes:
    rng = random.Random(seed)
    return bytes(rng.randrange(256) for _ in range(n))


MODELS: dict[str, tuple[Model, str]] = {}


def define_models():
    def add(name, comps, kinds, hh=None, hm=4, torture=False, loop=False, pcomp=None, ph=0, pm=0):
        if hh is None:
            hh = max(1, (len(comps) - 1).bit_length())
        MODELS[name] = Model(comps, hcomp_for(kinds, torture, loop), hh=hh, hm=hm, ph=ph, pm=pm, pcomp=pcomp)

    add('cons', [(1, 160)], ['zero'])
    add('cons2', [(1, 100), (1, 200), (5, 0, 1, 100)], ['zero', 'zero', 'zero'])
    add('cm0', [(2, 9, 255)], ['zero'])
    add('cm1', [(2, 17, 30)], ['o1cm'])
    add('cm_lim', [(2, 17, 2)], ['o1cm'])
    add('icm', [(3, 4)], ['hash'])
    add('icm_o2', [(3, 6)], ['o2'])
    add('icm_isse', [(3, 5), (8, 6, 0)], ['o1', 'o2'])
    add('isse_chain', [(3, 4), (8, 5, 0), (8, 5, 1), (8, 6, 2)], ['o1', 'o2', 'hash', 'zero'])
    add('match', [(4, 8, 12), (3, 4), (6, 8, 0, 1, 16, 255)], ['o2', 'o1', 'o1'], hm=6)
    add('match_mix', [(4, 6, 12), (2, 17, 60), (7, 4, 0, 2, 20, 0)], ['o2', 'o1cm', 'hash'])
    add('avg', [(2, 17, 60), (3, 5), (5, 0, 1, 64)], ['o1cm', 'o2', 'zero'])
    add('mix2', [(2, 9, 255), (3, 5), (6, 6, 0, 1, 24, 255)], ['zero', 'o1', 'hash'])
    add('mix', [(2, 17, 255), (3, 6), (8, 6, 1), (7, 8, 0, 3, 24, 255)], ['o1cm', 'o2', 'hash', 'o1'])
    add('sse', [(3, 6), (9, 9, 0, 32, 255)], ['o2', 'o1'])
    add('sse_mix', [(2, 17, 255), (3, 6), (7, 4, 0, 2, 16, 0), (9, 9, 2, 32, 127), (6, 0, 2, 3, 24, 0)],
        ['o1cm', 'o2', 'zero', 'o1', 'zero'])
    add('big', [
        (3, 6), (8, 6, 0), (2, 9, 255), (3, 5), (8, 6, 3), (4, 8, 12), (3, 6), (8, 6, 6),
        (7, 6, 0, 8, 24, 255), (7, 8, 0, 9, 20, 255), (6, 6, 8, 9, 24, 255), (9, 9, 10, 32, 255),
        (6, 0, 11, 10, 24, 255), (1, 140), (5, 12, 13, 200)],
        ['o1', 'o2', 'zero', 'hash', 'o2', 'o2', 'hash', 'o1', 'o1', 'hash', 'o1', 'o1', 'zero', 'zero', 'zero'],
        hm=8)
    add('torture_icm', [(3, 5), (8, 6, 0)], ['hash', 'o2'], torture=True, hm=6)
    add('torture_loop', [(3, 5), (2, 17, 255), (7, 4, 0, 2, 24, 255)], ['hash', 'o1cm', 'hash'],
        torture=True, loop=True, hm=3)
    add('torture_m0', [(3, 5)], ['hash'], torture=True, hm=0, hh=0)
    add('cm_pcomp', [(2, 17, 255)], ['o1cm'], pcomp=pcomp_delta())
    add('icm_rle', [(3, 6)], ['o2'], pcomp=pcomp_rle(), pm=2)


define_models()


# ---------------------------------------------------------------------------------------------
# Journaling archives

class Version:
    def __init__(self, date: int, files: dict[str, bytes | None], dirs=(), attrs=None):
        self.date = date
        self.files = files          # name -> data, None to delete
        self.dirs = list(dirs)
        self.attrs = attrs or {}


def jname(date: int, kind: str, num: int) -> str:
    return F'jDC{date:014d}{kind}{num:010d}'


def jcomment(size: int) -> str:
    return F'{size} jDC\x01'


def journal(versions: list[Version], *, fragsize=7, per_block=3, d_model: Model = STORED,
            chi_model: Model = STORED, dedup=True, index=False, mutate=None, sha=True,
            csize_override=None, level=2) -> bytes:
    """
    A journaling archive. Every file is cut into fragments of `fragsize` bytes, at most
    `per_block` fragments go into one d block. `mutate` is a dict of hooks to break things.
    """
    mutate = mutate or {}
    out = bytearray()
    frag_ids: dict[bytes, int] = {}
    next_id = 1
    for v in versions:
        first_id = next_id
        new_frags: list[bytes] = []
        ptrs: dict[str, list[int]] = {}
        for name, data in v.files.items():
            if data is None:
                continue
            ids = []
            pieces = [data[k:k + fragsize] for k in range(0, len(data), fragsize)]
            for piece in pieces:
                if dedup and piece in frag_ids:
                    ids.append(frag_ids[piece])
                    continue
                fid = next_id + len(new_frags)
                new_frags.append(piece)
                if dedup:
                    frag_ids[piece] = fid
                ids.append(fid)
            ptrs[name] = ids
        next_id += len(new_frags)
        # d blocks
        dblocks = []
        hblocks = []
        for k in range(0, max(len(new_frags), 0), per_block):
            group = new_frags[k:k + per_block]
            fid = first_id + k
            body = b''.join(group) + b''.join(struct.pack('<I', len(g)) for g in group)
            body += struct.pack('<II', 0 if mutate.get('fid_zero') else fid, len(group))
            body = mutate.get('dbody', lambda b: b)(body)
            dname = mutate.get('dname', lambda n: n)(jname(v.date, 'd', fid))
            dblk = block([Seg(dname, body, jcomment(len(body)), sha=sha)], d_model, level=level)
            dblocks.append(dblk)
            hbody = struct.pack('<I', len(dblk)) + b''.join(
                hashlib.sha1(g).digest() + struct.pack('<I', len(g)) for g in group)
            hbody = mutate.get('hbody', lambda b: b)(hbody)
            hblocks.append(block([Seg(jname(v.date, 'h', fid), hbody, jcomment(len(hbody)), sha=sha)],
                                 chi_model, level=level))
        if index:
            dblocks = []
        dsize = sum(len(d) for d in dblocks)
        if csize_override is not None:
            dsize = csize_override(dsize)
        cbody = mutate.get('cbody', lambda b: b)(struct.pack('<Q', dsize))
        out += block([Seg(jname(v.date, 'c', first_id), cbody, jcomment(len(cbody)), sha=sha)],
                     chi_model, level=level)
        for d in dblocks:
            out += d
        for h in hblocks:
            out += h
        ibody = bytearray()
        for name in v.dirs:
            ibody += struct.pack('<Q', v.date) + name.encode('utf8') + b'\0'
            ibody += struct.pack('<I', 0) + struct.pack('<I', 0)
        for name, data in v.files.items():
            if data is None:
                ibody += struct.pack('<Q', 0) + name.encode('utf8') + b'\0'
                continue
            attr = v.attrs.get(name, b'')
            ibody += struct.pack('<Q', v.date) + name.encode('utf8') + b'\0'
            ibody += struct.pack('<I', len(attr)) + attr
            ibody += struct.pack('<I', len(ptrs[name])) + b''.join(struct.pack('<I', p) for p in ptrs[name])
        ibody = mutate.get('ibody', lambda b: bytes(b))(bytes(ibody))
        out += block([Seg(jname(v.date, 'i', first_id), ibody, jcomment(len(ibody)), sha=sha)],
                     chi_model, level=level)
    return bytes(out)


# ---------------------------------------------------------------------------------------------
# Questions

class Questions:
    def __init__(self, outdir: Path):
        self.outdir = outdir
        self.corpus = outdir / 'corpus'
        self.corpus.mkdir(parents=True, exist_ok=True)
        self.rows = []
        self.seen = set()

    def add(self, name: str, data: bytes, argvs=([],)):
        if len(data) > 400_000:
            raise ValueError(F'{name} is too large')
        (self.corpus / F'{name}.zpaq').write_bytes(data)
        for argv in argvs:
            key = (data, tuple(argv))
            if key in self.seen:
                continue
            self.seen.add(key)
            self.rows.append({'unit': 'xtzpaq', 'argv': list(argv), 'input': 'h:' + data.hex()})

    def write(self):
        with open(self.outdir / 'questions.jsonl', 'w', encoding='utf8', newline='\n') as f:
            for row in self.rows:
                f.write(json.dumps(row) + '\n')
        print(F'{len(self.rows)} questions')


OPTIONS = [
    [], ['-l'], ['-d'], ['-j'], ['*.txt'], ['-x', '*.txt'], ['-r', '.*\\.bin'], ['-z', 'TXT'],
    ['-e', 'a.txt'], ['-D', 'when'], ['-P', 'name'], ['-p', 'secret'], ['dir/*'], ['-zz', 'b'],
]


def truncations(data: bytes, count: int, seed: int):
    rng = random.Random(seed)
    cuts = sorted({rng.randrange(1, len(data)) for _ in range(count)} | {16, 17, 18, len(data) - 1})
    return [data[:k] for k in cuts if 0 < k < len(data)]


def flips(data: bytes, count: int, seed: int, protect=()):
    rng = random.Random(seed)
    out = []
    while len(out) < count:
        k = rng.randrange(len(data))
        if any(a <= k < b for a, b in protect):
            continue
        bit = 1 << rng.randrange(8)
        out.append(data[:k] + bytes((data[k] ^ bit,)) + data[k + 1:])
    return out


def name_regions(data: bytes):
    """
    Byte ranges that must not be mutated at random: journaling file names (a fragment ID near
    2^32 makes the reference fill a list with billions of entries), the model sizes of every
    block header (the reference allocates 2^hh words), and the start of the first segment of
    every block (a post-processor read from random data can loop forever).
    """
    regions = []
    pos = 0
    while (p := data.find(MAGIC, pos)) >= 0:
        regions.append((p + 20, p + 25))
        try:
            hsize = data[p + 18] | data[p + 19] << 8
            k = p + 20 + hsize
            if data[k] == 1:
                k = data.index(b'\0', k) + 1
                k = data.index(b'\0', k) + 2
                regions.append((k, k + 8))
        except (IndexError, ValueError):
            pass
        pos = p + 1
    pos = 0
    while True:
        k = data.find(b'jDC', pos)
        if k < 0:
            break
        regions.append((k - 1, k + 29))
        pos = k + 3
    return regions


def main():
    outdir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path('temp/arc1/zpaq')
    q = Questions(outdir)

    files = {
        'a.txt': b'The binary refinery refines the finest binaries!',
        'dir/b.bin': bytes(range(40)),
        'dir/sub/c.txt': b'',
        'readme.TXT': b'refined',
    }

    # --- streaming archives -------------------------------------------------------------
    def streaming(model=STORED, level=2, sha=True, chunk=None, comments=True, bad_sha=False, data=None):
        segs = [Seg(n, d, F'{len(d)} 20231120142644 w32' if comments else '', sha=sha)
                for n, d in (data or files).items()]
        return block(segs, model, level, chunk, bad_sha)

    s_basic = streaming()
    q.add('s_basic', s_basic, OPTIONS)
    q.add('s_nosha', streaming(sha=False), [[], ['-l']])
    q.add('s_nocomment', streaming(comments=False))
    q.add('s_chunked', streaming(chunk=5))
    q.add('s_chunk1', streaming(chunk=1))
    q.add('s_badsha', streaming(bad_sha=True))
    q.add('s_level1_stored', streaming(level=1))
    q.add('s_level3', MAGIC + b'\x03' + s_basic[17:])
    q.add('s_type2', MAGIC + b'\x02\x02' + s_basic[18:])
    q.add('s_index', s_basic, [['-i']])
    one_per_block = b''.join(block([Seg(n, d)]) for n, d in files.items())
    q.add('s_multiblock', one_per_block, [[], ['-l'], ['c.txt']])
    q.add('s_junk', b'junk before the archive ' + one_per_block + b' and junk after it', [[], ['-l']])
    q.add('s_magic_at_end', one_per_block + MAGIC)
    q.add('s_magic_only', MAGIC)
    q.add('s_empty', b'')
    q.add('s_no_magic', b'nothing to see here' * 3)
    q.add('s_partial_magic', MAGIC[:10] + one_per_block)
    q.add('s_dupnames', block([Seg('x.txt', b'one'), Seg('x.txt', b'two'), Seg('x.txt', b'three')]),
          [[], ['-l'], ['x.txt']])
    q.add('s_emptyname', block([Seg('', b'MZ\x90\x00 data without a name'), Seg('', b'%PDF-1.4 hello')]),
          [[], ['-l']])
    q.add('s_unicode', block([Seg('déjà/日本.txt', b'unicode'), Seg('back\\slash.txt', b'bs'),
                              Seg('../up.txt', b'up'), Seg('./dot/./x', b'dot')],), [[], ['-l']])
    q.add('s_badutf8name', block([Seg(b'bad\xffname', b'data')]))
    q.add('s_badutf8comment', block([Seg('ok', b'data', b'bad\xc3')]))
    q.add('s_bigfile', block([Seg('big.bin', noise(20000, 1)), Seg('text.txt', text(30000, 2))], chunk=4096))
    q.add('s_empty_segment', block([Seg('empty', b'')]))
    q.add('s_no_segments', MAGIC + b'\x02\x01' + STORED.header() + b'\xFF')
    q.add('s_hcomp_unused', block([Seg('x', b'stored with an unused HCOMP')],
                                  Model(hcomp=asm('a= 1 ; halt'), hh=3, hm=3)))
    # comment ending in jDC\x01 in a stream with a different name: journaling checks
    q.add('s_fake_journal', block([Seg('plain.txt', b'12345678', '8 jDC\x01')]))
    q.add('s_journal_then_stream', block([Seg(jname(20240101000000, 'c', 1), struct.pack('<Q', 0), '8 jDC\x01'),
                                          Seg('plain.txt', b'abc', '3')]))
    q.add('s_stream_then_journal', block([Seg('plain.txt', b'abc', '3'),
                                          Seg(jname(20240101000000, 'c', 1), struct.pack('<Q', 0), '8 jDC\x01')]))

    # segment structure errors
    seg_ok = block([Seg('a', b'abc')])
    k = seg_ok.index(b'\x01a\x00')
    q.add('e_missing_segment', seg_ok[:k] + b'\x02' + seg_ok[k + 1:])
    q.add('e_reserved', seg_ok[:k + 4] + b'\x07' + seg_ok[k + 5:])
    j = seg_ok.rindex(b'\xFD')
    q.add('e_segend_marker', seg_ok[:j] + b'\xFC' + seg_ok[j + 1:])
    q.add('e_short_sha', seg_ok[:j + 10])
    q.add('e_no_end_of_block', seg_ok[:-1])
    q.add('e_comp_end', MAGIC + b'\x02\x01' + bytes.fromhex('0700000000000100') + seg_ok[26:])
    q.add('e_hcomp_end', MAGIC + b'\x02\x01' + bytes.fromhex('080000000000000038') + b'\x05' + seg_ok[27:])
    q.add('e_missing_hcomp', MAGIC + b'\x02\x01' + bytes.fromhex('0300000000000000') + seg_ok[26:])
    q.add('e_unknown_comp', MAGIC + b'\x02\x01' + bytes.fromhex('0a000000000001') + b'\x0c\x00\x38\x00'
          + seg_ok[26:])
    q.add('e_comp_overflow', MAGIC + b'\x02\x01' + b'\x05\x00\x00\x00\x00\x00\xff' + b'\x06' * 1600)
    q.add('e_level1_nocomp', MAGIC + b'\x01' + seg_ok[17:])
    q.add('e_unknown_pp', MAGIC + b'\x02\x01' + STORED.header() + b'\x01a\x00\x00\x00' + b'\x00\x00\x00\x02\x05a'
          + b'\x00\x00\x00\x00\xfe\xff')
    q.add('e_empty_pcomp', MAGIC + b'\x02\x01' + STORED.header() + b'\x01a\x00\x00\x00' + b'\x00\x00\x00\x03\x01\x00\x00'
          + b'\x00\x00\x00\x00\xfe\xff')
    q.add('e_eos_in_pcomp', MAGIC + b'\x02\x01' + STORED.header() + b'\x01a\x00\x00\x00' + b'\x00\x00\x00\x03\x01\x05\x00'
          + b'\x00\x00\x00\x00\xfe\xff')
    q.add('e_eos_in_pp', MAGIC + b'\x02\x01' + STORED.header() + b'\x01a\x00\x00\x00' + b'\x00\x00\x00\x00\xfe\xff')

    for i, t in enumerate(truncations(s_basic, 40, 1)):
        q.add(F's_basic_trunc{i}', t)
    for i, t in enumerate(truncations(one_per_block, 20, 2)):
        q.add(F's_multi_trunc{i}', t)
    for i, t in enumerate(flips(s_basic, 50, 3, protect=name_regions(s_basic))):
        q.add(F's_basic_flip{i}', t)

    # --- post-processors on stored data -----------------------------------------------------
    pc_data = {'p.txt': text(300, 5), 'q.bin': bytes(50) + b'\xff' * 30 + bytes(range(256)), 'r': b''}
    for name, pc, ph, pm in [
        ('xor', pcomp_xor(0x5A), 0, 0),
        ('delta', pcomp_delta(), 0, 0),
        ('rle', pcomp_rle(), 0, 0),
        ('rle_lj', pcomp_rle(True), 0, 0),
        ('keys', pcomp_keystream(), 4, 6),
        ('keys_loop', pcomp_keystream(True), 2, 3),
        ('keys_m0', pcomp_keystream(), 0, 0),
    ]:
        if name.startswith('keys'):
            prog, make = pc
            pc = (prog, (lambda make=make, ph=ph, pm=pm: make(ph, pm)))
        model = Model(ph=ph, pm=pm, pcomp=pc)
        segs = [Seg(n, d) for n, d in pc_data.items()]
        arc = block(segs, model)
        q.add(F'p_{name}', arc, [[], ['-l']])
        q.add(F'p_{name}_2blocks', arc + block([Seg('again.txt', text(100, 6))], model))
        q.add(F'p_{name}_nosha', block([Seg(n, d, sha=False) for n, d in pc_data.items()], model))
        if name in ('rle', 'keys'):
            for i, t in enumerate(truncations(arc, 12, 7)):
                q.add(F'p_{name}_trunc{i}', t)
    # bad programs
    for name, prog in [
        ('invalid_opcode', asm('a> 255 ; jt eos ; out ; raw 0x05 ; halt ; eos: ; halt') + b'\0'),
        ('opcode_zero', asm('a> 255 ; jt eos ; out ; eos: ; halt')[:-1] + b'\0'),
        ('lj_range', asm('a> 255 ; jt eos ; raw 0xFF 0xF0 0x00 ; eos: ; halt') + b'\0'),
        ('run_off_end', asm('a> 255 ; jt eos ; out ; eos: ; halt')[:-1]),
        ('jump_into_padding', asm('a> 255 ; jt eos ; raw 0x3F 0x90 ; eos: ; halt') + b'\0'),
    ]:
        model = Model(pcomp=(prog, lambda: (lambda d: d)))
        q.add(F'p_bad_{name}', block([Seg('x', b'abc')], model))
    # divergences: the reference does not run PCOMP at the end of a segment
    # the checksums are those of the output with the byte that PCOMP writes at the end
    q.add('div_pcomp_eos_flush', block([Seg('x', b'abc', sha_of=b'abc!')], Model(pcomp=pcomp_flush_at_end())))
    q.add('div_pcomp_eos_noguard', block([Seg('x', b'abc', sha_of=b'abc\xa5')], Model(pcomp=pcomp_noguard())))
    q.add('div_pcomp_eos_flush_nosha', block([Seg('x', b'abc', sha=False)], Model(pcomp=pcomp_flush_at_end())))

    # --- context mixing models ----------------------------------------------------------------
    small = {'m.txt': text(400, 11), 'n.bin': noise(64, 12) + bytes(100), 'o.txt': b''}
    for name, model in MODELS.items():
        segs = [Seg(n, d) for n, d in small.items()]
        arc = block(segs, model, level=1)
        q.add(F'm_{name}', arc, [[], ['-l']])
        if name in ('cm1', 'icm_isse', 'big', 'torture_loop', 'match', 'sse_mix'):
            for i, t in enumerate(truncations(arc, 6, 13)):
                q.add(F'm_{name}_trunc{i}', t)
    # two modeled blocks: the reference keeps the memory of HCOMP between blocks, so the second
    # block uses a model whose contexts do not depend on that memory
    m = MODELS['cm1']
    q.add('m_cm1_2blocks', block([Seg('one.txt', text(200, 21))], m) + block([Seg('two.txt', text(200, 22))], m))
    m = MODELS['icm']
    q.add('m_icm_level2_nosha', block([Seg('x.txt', text(300, 23), sha=False)], m, level=2))
    q.add('m_badsha', block([Seg('x.txt', text(100, 24))], MODELS['cm1'], bad_sha=True))
    arc = block([Seg('x.txt', text(300, 25))], MODELS['icm_isse'])
    payload = arc.index(b'x.txt\x00') + 8
    for i in range(6):
        k = payload + 5 + i * 17
        q.add(F'm_payload_flip{i}', arc[:k] + bytes((arc[k] ^ 0x10,)) + arc[k + 1:])
    # model validation errors in the reference
    for name, comps in [
        ('cm_size', [(2, 33, 1)]), ('icm_size', [(3, 27)]), ('match_size', [(4, 33, 2)]),
        ('avg_j', [(1, 1), (5, 1, 0, 3)]), ('avg_k', [(1, 1), (5, 0, 1, 3)]),
        ('mix2_size', [(1, 1), (6, 33, 0, 0, 1, 1)]), ('mix2_k', [(1, 1), (6, 2, 0, 1, 1, 1)]),
        ('mix2_j', [(1, 1), (6, 2, 1, 0, 1, 1)]), ('mix_size', [(1, 1), (7, 33, 0, 1, 1, 1)]),
        ('mix_j', [(1, 1), (7, 2, 1, 1, 1, 1)]), ('mix_m0', [(1, 1), (7, 2, 0, 0, 1, 1)]),
        ('mix_m', [(1, 1), (7, 2, 0, 2, 1, 1)]), ('isse_size', [(1, 1), (8, 33, 0)]),
        ('isse_j', [(1, 1), (8, 2, 1)]), ('sse_size', [(1, 1), (9, 33, 0, 1, 1)]),
        ('sse_j', [(1, 1), (9, 2, 1, 1, 1)]), ('sse_start', [(1, 1), (9, 2, 0, 9, 2)]),
        ('none_type', [(0,), (1, 1)]),
    ]:
        model = Model(comps, asm('halt'), hh=2, hm=2)
        hdr = MAGIC + b'\x02\x01' + model.header()
        q.add(F'e_model_{name}', hdr + b'\x01x\x00\x00\x00' + b'\x00' * 8 + b'\xfe\xff')
    q.add('e_hcomp_invalid', MAGIC + b'\x02\x01' + Model([(1, 1)], b'\x05', hh=1).header()
          + b'\x01x\x00\x00\x00' + b'\x01\x02\x03\x04' * 4 + b'\xfe\xff')
    q.add('e_hcomp_empty', MAGIC + b'\x02\x01' + Model([(1, 1)], b'', hh=1).header()
          + b'\x01x\x00\x00\x00' + b'\x80\x00\x00\x00' * 4 + b'\xfe\xff')

    # --- journaling archives ----------------------------------------------------------------
    v1 = Version(20231120132342, {
        'a.txt': b'The binary refinery refines the finest binaries!',
        'dir/b.bin': bytes(range(40)),
        'dir/empty.txt': b'',
        'readme.TXT': b'The binary refinery is refined.',
    }, dirs=['dir/', 'dir/sub/'], attrs={'a.txt': b'w\x20\x00\x00\x00', 'dir/b.bin': b'u\xa4\x81'})
    v2 = Version(20240229235959, {
        'a.txt': b'The binary refinery refines the finest binaries! Version two.',
        'dir/b.bin': None,
        'new.txt': b'The binary refinery refines the finest binaries!',
    })
    v3 = Version(20240301000000, {'dir/b.bin': bytes(range(40, 0, -1)), 'readme.TXT': None})
    j_basic = journal([v1])
    q.add('j_basic', j_basic, OPTIONS)
    j_versions = journal([v1, v2, v3])
    q.add('j_versions', j_versions, OPTIONS)
    q.add('j_v12', journal([v1, v2]), [[], ['-l']])
    q.add('j_nodedup', journal([v1, v2], dedup=False))
    q.add('j_fragsize1', journal([v1], fragsize=1, per_block=50))
    q.add('j_fragbig', journal([v1, v2], fragsize=1000, per_block=1))
    q.add('j_nosha', journal([v1, v2], sha=False))
    q.add('j_level1', journal([v1], d_model=MODELS['cm1'], chi_model=MODELS['icm'], level=1))
    q.add('j_cm_d', journal([v1, v2], d_model=MODELS['icm_isse']))
    q.add('j_pcomp_d', journal([v1], d_model=Model(pcomp=pcomp_rle())))
    q.add('j_pcomp_keys', journal([v1, v2], d_model=Model(pcomp=pcomp_xor(0x33)), chi_model=Model(pcomp=pcomp_delta())))
    q.add('j_empty_version', journal([Version(20200101000000, {})]))
    q.add('j_only_deletes', journal([v1, Version(20250101000000, {n: None for n in v1.files})]))
    q.add('j_index', journal([v1, v2], index=True), [['-i'], ['-i', '-l'], []])
    q.add('j_not_index', j_versions, [['-i']])
    q.add('j_index_junk', b'XX' + journal([v1], index=True), [['-i']])
    q.add('j_incomplete', journal([v1, v2], csize_override=lambda s: s | (1 << 63)), [[], ['-l']])
    q.add('j_incomplete_index', journal([v1], index=True, csize_override=lambda s: 1 << 63), [['-i']])
    q.add('j_bad_csize', journal([v1], csize_override=lambda s: s + 1))
    q.add('j_index_csize', journal([v1], index=True, csize_override=lambda s: 5), [['-i']])
    q.add('j_streaming_after', j_basic + s_basic)
    q.add('j_streaming_before', s_basic + j_basic)
    big = Version(20220202020202, {F'f{i:03d}.bin': noise(200 + i, 100 + i) for i in range(30)})
    q.add('j_many', journal([big], fragsize=64, per_block=16))
    q.add('j_unicode', journal([Version(20230303030303, {'über/ä.txt': b'umlaut', '日.txt': b'kanji'})]))

    # mutations of the journal
    def jm(name, **mut):
        q.add(F'j_mut_{name}', journal([v1, v2], mutate=mut))

    jm('dname_len', dname=lambda n: n + 'x')
    jm('dname_prefix', dname=lambda n: 'jDX' + n[3:])
    jm('dname_type', dname=lambda n: n[:17] + 'x' + n[18:])
    jm('dname_date', dname=lambda n: n[:3] + '20231340132342' + n[17:])
    jm('dname_date_text', dname=lambda n: n[:3] + '2023112013234x' + n[17:])
    jm('dname_date_space', dname=lambda n: n[:3] + ' 2023112013234' + n[17:])
    jm('dname_date_feb29', dname=lambda n: n[:3] + '20230229120000' + n[17:])
    jm('dname_date_year0', dname=lambda n: n[:3] + '00001120132342' + n[17:])
    jm('dname_id0', dname=lambda n: n[:18] + '0000000000')
    jm('dname_id_big', dname=lambda n: n[:18] + '9999999999')
    jm('dname_id_text', dname=lambda n: n[:18] + '00000000x1')
    jm('dname_id_plus', dname=lambda n: n[:18] + '+000000001')
    jm('dname_id_minus', dname=lambda n: n[:18] + '-000000001')
    jm('dname_id_under', dname=lambda n: n[:18] + '0_00000001')
    jm('dname_id_space', dname=lambda n: n[:18] + ' 000000001')
    jm('dname_id_shift', dname=lambda n: n[:18] + '%010d' % (int(n[18:]) + 1))
    jm('fid_zero', fid_zero=True)
    jm('dbody_short', dbody=lambda b: b[-5:])
    jm('dbody_fid', dbody=lambda b: b[:-8] + struct.pack('<I', 77) + b[-4:])
    jm('dbody_n', dbody=lambda b: b[:-4] + struct.pack('<I', 10000))
    jm('dbody_n_more', dbody=lambda b: b[:-4] + struct.pack('<I', struct.unpack('<I', b[-4:])[0] + 1))
    jm('dbody_sizes', dbody=lambda b: b[:-12] + struct.pack('<I', struct.unpack('<I', b[-12:-8])[0] + 1) + b[-8:])
    jm('dbody_extra', dbody=lambda b: b'!' + b)
    jm('hbody_size', hbody=lambda b: b + b'\0')
    jm('hbody_hash', hbody=lambda b: b[:4] + bytes((b[4] ^ 1,)) + b[5:])
    jm('hbody_len', hbody=lambda b: b[:24] + struct.pack('<I', struct.unpack('<I', b[24:28])[0] + 1) + b[28:])
    jm('hbody_more', hbody=lambda b: b + bytes(24))
    jm('hbody_bsize', hbody=lambda b: struct.pack('<I', 12345) + b[4:])
    jm('cbody_short', cbody=lambda b: b[:7])
    jm('cbody_long', cbody=lambda b: b + b'extra')
    jm('ibody_trunc', ibody=lambda b: b[:-3])
    jm('ibody_trunc_name', ibody=lambda b: b[:12])
    jm('ibody_attr', ibody=lambda b: b[:b.index(b'\0', 8) + 1] + struct.pack('<I', 70000) + b[b.index(b'\0', 8) + 5:])
    jm('ibody_attr_big', ibody=lambda b: b[:b.index(b'\0', 8) + 1] + struct.pack('<I', 5000) + b[b.index(b'\0', 8) + 5:])
    jm('ibody_ptr0', ibody=lambda b: b[:-4] + struct.pack('<I', 0))
    jm('ibody_ptr_big', ibody=lambda b: b[:-4] + struct.pack('<I', 99999))
    jm('ibody_ni_big', ibody=lambda b: b[:-8] + struct.pack('<I', 0xFFFFFFF0) + b[-4:])
    jm('ibody_baddate', ibody=lambda b: struct.pack('<Q', 20231399000000) + b[8:])
    jm('ibody_date_small', ibody=lambda b: struct.pack('<Q', 5) + b[8:])
    jm('ibody_badutf8', ibody=lambda b: b[:9] + b'\xff' + b[10:])
    jm('ibody_extra', ibody=lambda b: b + b'\x01')
    jm('ibody_dup', ibody=lambda b: b + b)
    jm('ibody_empty', ibody=lambda b: b'')

    def comment_mut(name, old, new):
        arc = journal([v1])
        q.add(F'j_cmt_{name}', arc.replace(old, new, 1))

    comment_mut('nosize', b'8 jDC\x01', b'x jDC\x01')
    comment_mut('bigger', b'8 jDC\x01', b'9 jDC\x01')
    comment_mut('smaller', b'8 jDC\x01', b'7 jDC\x01')
    comment_mut('zero', b'8 jDC\x01', b'0 jDC\x01')
    comment_mut('huge', b'8 jDC\x01', b'99999999999999999999999999999999999999999999 jDC\x01')
    comment_mut('stream', b'8 jDC\x01', b'8 jDC\x02')
    comment_mut('leading0', b'8 jDC\x01', b'008jDC\x01')

    for i, t in enumerate(truncations(j_versions, 60, 31)):
        q.add(F'j_trunc{i}', t)
    for i, t in enumerate(flips(j_versions, 80, 32, protect=name_regions(j_versions))):
        q.add(F'j_flip{i}', t)
    jc = journal([v1, v2], d_model=MODELS['icm_isse'], chi_model=MODELS['cm1'])
    for i, t in enumerate(truncations(jc, 16, 33)):
        q.add(F'j_model_trunc{i}', t)

    # --- divergences from the reference (see temp/arc1/zpaq/bugs.md) ----------------------------
    m = MODELS['torture_icm']
    q.add('hcomp_memory_insensitive', block([Seg('one.txt', text(150, 41))], m) + block([Seg('two.txt', text(150, 42))], m))
    # order-1 context from M: the reference starts the second block with the last byte of the first
    m = Model([(2, 17, 255)], asm('r=a 1 ; a= *b ; a<<= 9 ; *d= a ; a=r 1 ; *b= a ; halt'), hh=0, hm=0)
    q.add('div_hcomp_memory', block([Seg('one.txt', b'banana' * 10 + b'a')], m)
          + block([Seg('two.txt', b'xaxaxbxbxaxa' * 5)], m))
    for name, code in [
        ('byte_underflow', '*b-- ; a+= *b'), ('byte_overflow', '*b= 255 ; *b++ ; a+= *b'),
        ('h_not', '*d! ; a+= *d'), ('h_underflow', '*d-- ; a+= *d'), ('swap_wide', 'a+= 1000 ; *b<>a'),
    ]:
        prog = asm(F'a> 255 ; jt eos ; {code} ; out ; halt ; eos: ; halt') + b'\0'
        q.add(F'div_vm_{name}', block([Seg('x', b'abc', sha=False)], Model(pcomp=(prog, lambda: (lambda d: d)))))
    q.add('div_pcomp_cache',block([Seg('x', b'abc')], Model(pcomp=pcomp_xor(1)))
          + block([Seg('y', b'abc')], Model(pcomp=pcomp_xor(2))))

    q.write()


if __name__ == '__main__':
    main()
