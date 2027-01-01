"""
Differential vectors for `rustfinery::disasm` (a port of the capstone disassembler, which the
units `opc` and `asm` use). Every expected value is computed by capstone 5.0.9 through its
Python binding (the same calls refinery makes: `Cs(arch, mode).disasm(code, offset, count)`,
detail off, default syntax).

    oracle/.venv/Scripts/python.exe -I conformance/tools/disasm_vectors.py [--out DIR] [--scale N]
        [--arch x16,x32,x64,...] [--seed S]

Output: `DIR/disasm_<arch>_<category>_<k>.jsonl` (default DIR is conformance/core), each file
below 10 MB. Two kinds of lines:

    {"arch": "x64", "off": 0, "n": 0, "code": "<hex>", "insns": [[address, size, mnemonic, op_str], ...]}
        disasm(code, off, n) yields exactly these instructions (n = 0: no limit; the list ends
        where capstone stops at the first invalid instruction or the end of the input; the
        instruction bytes are code[address - off:][:size]).
    {"arch": "x64", "fail": ["<hex>", ...]}
        disasm(code, 0, 1) yields nothing for each of these byte strings.

Categories: `rand` (random bytes), `op1`/`op2`/`op38`/`op3a`/`3dnow` (every opcode of the
legacy maps under many prefix combinations and ModRM values, with random SIB, displacement and
immediate bytes), `vex2`/`vex3`/`evex`/`xop` (every opcode of every VEX/EVEX/XOP map under
varied R/X/B/W/vvvv/L/pp/z/b/aaa bits), `trunc` (every truncation of valid instructions),
`pe` (code sections of small benign system binaries), `special` (count limits, offsets, empty
input, long prefix chains). With `--scale 1` the output fits the repository; larger scales are
meant for temporary directories (see tests/disasm.rs, RF_DISASM_DIR).
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys

import capstone as cs

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
LIMIT = 9_500_000

ARCHES = {
    'x16': (cs.CS_ARCH_X86, cs.CS_MODE_16),
    'x32': (cs.CS_ARCH_X86, cs.CS_MODE_32),
    'x64': (cs.CS_ARCH_X86, cs.CS_MODE_64),
    'arm': (cs.CS_ARCH_ARM, cs.CS_MODE_ARM),
    'mips32': (cs.CS_ARCH_MIPS, cs.CS_MODE_MIPS32),
    'mips64': (cs.CS_ARCH_MIPS, cs.CS_MODE_MIPS64),
    'ppc32': (cs.CS_ARCH_PPC, cs.CS_MODE_32),
    'ppc64': (cs.CS_ARCH_PPC, cs.CS_MODE_64),
}


class Writer:
    def __init__(self, out: str, arch: str, category: str):
        self.out = out
        self.arch = arch
        self.category = category
        self.k = 0
        self.f = None
        self.size = 0
        self.insns = 0
        self.lines = 0

    def _open(self):
        if self.f:
            self.f.close()
        path = os.path.join(self.out, f'disasm_{self.arch}_{self.category}_{self.k}.jsonl')
        self.k += 1
        self.f = open(path, 'w', encoding='utf8', newline='\n')
        self.size = 0

    def write(self, obj: dict, insns: int = 0):
        line = json.dumps(obj, separators=(',', ':'), ensure_ascii=True) + '\n'
        if self.f is None or self.size + len(line) > LIMIT:
            self._open()
        self.f.write(line)
        self.size += len(line)
        self.insns += insns
        self.lines += 1

    def close(self):
        if self.f:
            self.f.close()
        print(f'{self.arch:>6} {self.category:<8} files={self.k:<3} lines={self.lines:<8} insns={self.insns}',
              file=sys.stderr)
        return self.insns


class Gen:
    def __init__(self, arch: str, out: str, scale: int, rng: random.Random):
        self.arch = arch
        self.md = cs.Cs(*ARCHES[arch])
        self.out = out
        self.scale = scale
        self.rng = rng
        self.total = 0

    def rb(self, n: int) -> bytes:
        return self.rng.randbytes(n)

    def run(self, code: bytes, off: int = 0, n: int = 0):
        return [list(t) for t in self.md.disasm_lite(code, off, n)]

    def segment(self, w: Writer, buf: bytes, off: int = 0, tail: int = 15, chunk: int = 4096):
        """Record capstone's output on buf, restarting after each byte where it stops."""
        p = 0
        while p < len(buf):
            insns = self.run(buf[p:p + chunk], off + p)
            used = sum(i[1] for i in insns)
            end = min(len(buf), p + used + tail)
            if used == 0 and not insns:
                end = min(len(buf), p + tail)
            code = buf[p:end]
            # the truth for exactly the stored bytes
            insns = self.run(code, off + p)
            used = sum(i[1] for i in insns)
            w.write({'arch': self.arch, 'off': off + p, 'n': 0, 'code': code.hex(), 'insns': insns}, len(insns))
            p += used + 1 if used < len(code) else used
            if used == len(code) and end == len(buf):
                break

    def candidates(self, w: Writer, cands, fail_cap: int):
        """Decode candidates one by one; concatenate the valid instructions and record the
        concatenation, and record a sample of the invalid ones as fail lines."""
        good = bytearray()
        fails = []
        nfail = 0
        for c in cands:
            r = self.run(c, 0, 1)
            if r:
                good += c[:r[0][1]]
            else:
                nfail += 1
                if len(fails) < fail_cap or self.rng.random() < fail_cap / max(nfail, 1):
                    fails.append(c.hex())
            if len(good) > 1_000_000:
                self.segment(w, bytes(good))
                good.clear()
        if good:
            self.segment(w, bytes(good))
        for k in range(0, len(fails), 200):
            w.write({'arch': self.arch, 'fail': fails[k:k + 200]})

    def writer(self, category: str) -> Writer:
        return Writer(self.out, self.arch, category)

    def finish(self, w: Writer):
        self.total += w.close()


X86_LEGACY = [0x66, 0x67, 0xf2, 0xf3, 0xf0, 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65]


def x86_prefix_sets(arch: str, rng: random.Random, extra: int) -> list[bytes]:
    sets = [b''] + [bytes([p]) for p in X86_LEGACY]
    pairs = [(0x66, 0x67), (0xf3, 0x66), (0xf2, 0x66), (0x66, 0xf2), (0x66, 0xf3), (0xf0, 0x66),
             (0xf2, 0xf0), (0xf3, 0xf0), (0xf0, 0xf2), (0xf0, 0xf3), (0xf2, 0xf3), (0xf3, 0xf2),
             (0x3e, 0xf2), (0x2e, 0x66), (0x67, 0xf3), (0x64, 0x67)]
    sets += [bytes(p) for p in pairs]
    if arch == 'x64':
        sets += [bytes([r]) for r in range(0x40, 0x50)]
        sets += [bytes([p, r]) for p in (0x66, 0xf2, 0xf3, 0xf0, 0x67) for r in (0x40, 0x41, 0x44, 0x48, 0x4c, 0x4f)]
        sets += [bytes([0x48, 0x66]), bytes([0x41, 0x41]), bytes([0x40, 0x48]), bytes([0x48, 0xf3])]
    for _ in range(extra):
        k = rng.randint(2, 4)
        pool = X86_LEGACY + (list(range(0x40, 0x50)) if arch == 'x64' else [])
        sets.append(bytes(rng.choice(pool) for _ in range(k)))
    return sets


def modrm_sample(rng: random.Random, full: bool, small: int = 0) -> list[int]:
    if full:
        return list(range(256))
    if small:
        return sorted(set(rng.randrange(256) for _ in range(small)))
    out = set()
    for mod in range(4):
        for reg in range(8):
            out.add((mod << 6) | (reg << 3) | rng.randrange(8))
        out.add((mod << 6) | 4)
        out.add((mod << 6) | 5)
    return sorted(out)


def gen_x86(g: Gen):
    rng = g.rng
    s = g.scale
    arch = g.arch

    w = g.writer('rand')
    for _ in range(60 * s):
        g.segment(w, g.rb(4096), 0)
    for _ in range(10 * s):
        off = rng.choice([0x1000, 0x401000, 0x7fff0000, 0xfffffff0, 0x140001000, 0xfffffffffffff000])
        g.segment(w, g.rb(1024), off)
    g.finish(w)

    psets = x86_prefix_sets(arch, rng, 8 * (s - 1))
    tail = 12
    for cat, esc in (('op1', b''), ('op2', b'\x0f'), ('op38', b'\x0f\x38'), ('op3a', b'\x0f\x3a')):
        w = g.writer(cat)

        def cands():
            for k, ps in enumerate(psets):
                full = k < (1 if esc == b'' else 4) or s > 2
                for op in range(256):
                    for m in modrm_sample(rng, full, 0 if s > 1 else 6):
                        yield ps + esc + bytes([op, m]) + g.rb(tail)
        g.candidates(w, cands(), 400 * s)
        g.finish(w)

    w = g.writer('3dnow')

    def cands3():
        for ps in (b'', b'\x66', b'\xf3', b'\x67'):
            for op in range(256):
                for m in modrm_sample(rng, ps == b''):
                    disp = g.rb(4)
                    yield ps + b'\x0f\x0f' + bytes([m]) + disp + bytes([op]) + g.rb(4)
    g.candidates(w, cands3(), 400 * s)
    g.finish(w)

    def vex_tail():
        return bytes([rng.choice([rng.randrange(256), 0xc0 | rng.randrange(64), rng.randrange(0xc0)])]) + g.rb(tail)

    w = g.writer('vex2')

    def cv2():
        for b1 in range(256):
            for op in range(256):
                for _ in range(2 * s):
                    yield bytes([0xc5, b1, op]) + vex_tail()
    g.candidates(w, cv2(), 400 * s)
    g.finish(w)

    w = g.writer('vex3')

    def cv3():
        for mm in (1, 2, 3, 0, rng.randrange(4, 32)):
            for op in range(256):
                for _ in range(24 * s):
                    rxb = rng.randrange(8)
                    if arch != 'x64' and rng.random() < 0.8:
                        rxb |= 6  # R and X set (inverted 0) so that 32-bit mode sees VEX
                    b1 = (rxb << 5) | mm
                    vvvv = 0xf if rng.random() < 0.75 else rng.randrange(16)
                    b2 = (rng.randrange(2) << 7) | (vvvv << 3) | (rng.randrange(2) << 2) | rng.randrange(4)
                    yield bytes([0xc4, b1, b2, op]) + vex_tail()
    g.candidates(w, cv3(), 400 * s)
    g.finish(w)

    w = g.writer('evex')

    def cev():
        for mm in (1, 2, 3, 0):
            for op in range(256):
                for pp in range(4):
                    for _ in range(8 * s):
                        rxb = rng.randrange(16)
                        if arch != 'x64' and rng.random() < 0.8:
                            rxb |= 0xc
                        p0 = (rxb << 4) | mm
                        if rng.random() < 0.05:
                            p0 |= rng.randrange(4) << 2
                        vvvv = 0xf if rng.random() < 0.75 else rng.randrange(16)
                        p1 = (rng.randrange(2) << 7) | (vvvv << 3) | 4 | pp
                        if rng.random() < 0.05:
                            p1 &= ~4
                        aaa = 0 if rng.random() < 0.5 else rng.randrange(8)
                        p2 = (rng.randrange(2) << 7) | (rng.randrange(4) << 5) | (rng.randrange(2) << 4) | \
                            ((1 if rng.random() < 0.8 else 0) << 3) | aaa
                        yield bytes([0x62, p0, p1, p2, op]) + vex_tail()
    g.candidates(w, cev(), 400 * s)
    g.finish(w)

    w = g.writer('xop')

    def cxop():
        for mm in (8, 9, 10, rng.randrange(32)):
            for op in range(256):
                for _ in range(30 * s):
                    rxb = rng.randrange(8)
                    b1 = (rxb << 5) | mm
                    vvvv = 0xf if rng.random() < 0.75 else rng.randrange(16)
                    b2 = (rng.randrange(2) << 7) | (vvvv << 3) | (rng.randrange(2) << 2) | rng.randrange(4)
                    yield bytes([0x8f, b1, b2, op]) + vex_tail()
    g.candidates(w, cxop(), 400 * s)
    g.finish(w)

    # every truncation of a sample of valid instructions, prefixed by a valid nop
    w = g.writer('trunc')
    seen = 0
    for _ in range(3000 * s):
        c = rng.choice([b'', bytes([rng.choice(X86_LEGACY)])]) + rng.choice(
            [b'', b'\x0f', b'\x0f\x38', b'\x0f\x3a', b'\xc5', b'\xc4', b'\x62', b'\x8f']) + g.rb(14)
        r = g.run(c, 0, 1)
        if not r:
            continue
        ins = c[:r[0][1]]
        for k in range(len(ins) + 1):
            code = b'\x90' + ins[:k]
            insns = g.run(code)
            w.write({'arch': arch, 'off': 0, 'n': 0, 'code': code.hex(), 'insns': insns}, len(insns))
        seen += 1
    g.finish(w)

    w = g.writer('special')
    sample = bytes.fromhex('4831c948f7e1043b48bb0a2f62696e2f2f736852530a545f5257545e0f05') + g.rb(64)
    for n in (0, 1, 2, 3, 5, 100):
        for off in (0, 7, 0xfffffffffffffffe):
            insns = g.run(sample, off, n)
            w.write({'arch': arch, 'off': off, 'n': n, 'code': sample.hex(), 'insns': insns}, len(insns))
    w.write({'arch': arch, 'off': 0, 'n': 0, 'code': '', 'insns': []})
    for k in range(1, 20):
        for p in (0x66, 0xf2, 0xf3, 0x2e, 0x67, 0xf0, 0x48):
            for body in (b'\x90', b'\x01\xc0', b'\xa5', b'\x0f\x10\xc1', b'\xff\x00', b'\xe8\x00\x00\x00\x00'):
                code = bytes([p]) * k + body + b'\xcc'
                insns = g.run(code)
                w.write({'arch': arch, 'off': 0, 'n': 0, 'code': code.hex(), 'insns': insns}, len(insns))
    for _ in range(2000 * s):
        k = rng.randint(1, 8)
        pool = X86_LEGACY + (list(range(0x40, 0x50)) if arch == 'x64' else [])
        code = bytes(rng.choice(pool) for _ in range(k)) + g.rb(rng.randint(0, 12))
        insns = g.run(code)
        w.write({'arch': arch, 'off': 0, 'n': 0, 'code': code.hex(), 'insns': insns}, len(insns))
    g.finish(w)

    if arch in ('x32', 'x64'):
        gen_pe(g)


def private_markers() -> list[bytes]:
    names = set()
    for key in ('USERNAME', 'COMPUTERNAME', 'USERDOMAIN'):
        v = os.environ.get(key)
        if v and len(v) >= 3:
            names.add(v)
    out = []
    for n in names:
        out.append(n.lower().encode('latin1', 'ignore'))
        out.append(n.lower().encode('utf-16le'))
    return out


def pe_text(path: str, machine: int, markers) -> bytes | None:
    import pefile
    try:
        with open(path, 'rb') as f:
            data = f.read()
    except OSError:
        return None
    low = data.lower()
    if any(m in low for m in markers):
        return None
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception:
        return None
    if pe.FILE_HEADER.Machine != machine:
        return None
    for s in pe.sections:
        if s.Characteristics & 0x20000000:
            return s.get_data()[:s.Misc_VirtualSize or None]
    return None


def gen_pe(g: Gen):
    machine = 0x14c if g.arch == 'x32' else 0x8664
    base = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'SysWOW64' if g.arch == 'x32' else 'System32')
    markers = private_markers()
    files = []
    try:
        names = sorted(os.listdir(base))
    except OSError:
        names = []
    for name in names:
        if not name.lower().endswith(('.dll', '.exe')):
            continue
        p = os.path.join(base, name)
        try:
            size = os.path.getsize(p)
        except OSError:
            continue
        if 20_000 <= size <= 200_000:
            files.append(p)
    g.rng.shuffle(files)
    w = g.writer('pe')
    budget = 400_000 * g.scale
    used = 0
    taken = []
    for p in files:
        if used >= budget:
            break
        text = pe_text(p, machine, markers)
        if not text:
            continue
        text = text[:60_000]
        g.segment(w, text, 0x1000)
        used += len(text)
        taken.append(os.path.basename(p))
    g.finish(w)
    print(f'pe sources ({g.arch}): {", ".join(taken)}', file=sys.stderr)


def gen_risc(g: Gen):
    """Fixed-width architectures (little endian words): random words, every value of the top
    11 bits (major opcode and first register field) with every value of the low 6 bits, and for
    the opcodes with extended opcode fields every value of the low 11 bits."""
    rng = g.rng
    s = g.scale
    w = g.writer('rand')
    for _ in range(100 * s):
        g.segment(w, g.rb(4096), 0, tail=4)
    g.finish(w)

    def word(v):
        return v.to_bytes(4, 'little')

    w = g.writer('words')
    g.candidates(w, (word((top << 21) | (rng.randrange(1 << 15) << 6) | low)
                     for top in range(1 << 11) for low in range(64) for _ in range(s)), 2000 * s)
    g.finish(w)
    w = g.writer('xo')
    ops = (0, 1, 16, 17, 18, 28, 30, 31) if g.arch.startswith('mips') else (4, 19, 30, 31, 59, 60, 63)
    g.candidates(w, (word((op << 26) | (rng.randrange(1 << 15) << 11) | low)
                     for op in ops for low in range(1 << 11) for _ in range(4 * s)), 2000 * s)
    g.finish(w)
    w = g.writer('special')
    for n in (0, 1, 2, 3):
        for off in (0, 4, 0x400000, 0xfffffffc, 0xfffffffffffffff8):
            code = g.rb(4) + bytes.fromhex('00000000') + g.rb(24) + b'\x01\x02'
            insns = g.run(code, off, n)
            w.write({'arch': g.arch, 'off': off, 'n': n, 'code': code.hex(), 'insns': insns}, len(insns))
    w.write({'arch': g.arch, 'off': 0, 'n': 0, 'code': '', 'insns': []})
    for k in range(1, 8):
        code = g.rb(k)
        insns = g.run(code)
        w.write({'arch': g.arch, 'off': 0, 'n': 0, 'code': code.hex(), 'insns': insns}, len(insns))
    g.finish(w)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', default=os.path.join(ROOT, 'conformance', 'core'))
    ap.add_argument('--scale', type=int, default=1)
    ap.add_argument('--arch', default='x16,x32,x64')
    ap.add_argument('--seed', type=int, default=0x5EED)
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    total = 0
    for arch in args.arch.split(','):
        rng = random.Random(f'{args.seed}:{arch}')
        g = Gen(arch, args.out, args.scale, rng)
        if arch.startswith('x'):
            gen_x86(g)
        else:
            gen_risc(g)
        print(f'{arch}: {g.total} instructions', file=sys.stderr)
        total += g.total
    print(f'total: {total} instructions', file=sys.stderr)


if __name__ == '__main__':
    main()
