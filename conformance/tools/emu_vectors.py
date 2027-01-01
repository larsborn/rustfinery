"""
Differential vectors for the x86 emulator of rustfinery (`src/emulator`): runs unicorn on random
and constructed instruction sequences from random initial states and records the final
registers, flags, memory changes, the hook trace and the error into
`conformance/core/emu_*.jsonl`. The Rust test `tests/emu.rs` replays every case and compares.

Memory layout of every case:

    0x1000-0x2fff   code (two pages, the code starts at 0x1000 or near the page boundary)
    0x8000-0x9fff   low data, reachable with 16 bit addressing
    0x10000-0x11fff data; the stack pointer points into it

Data pages are filled from `seed` with splitmix64, so that only the seed is stored. Hooks: in
mode "all", code, memory read, memory write, invalid memory and invalid instruction hooks are
installed and traced; in mode "err" only the two error hooks; in mode "none" no hooks at all.
The invalid memory hook returns False.

Files: alu, mov, flow, sse, x87 (random instruction mixes), sweep32/sweep64a/sweep64b (every
opcode of the one, two and three byte maps), special (constructed cases), and, each with its
own random sequence: fpx87a/b (x87 arithmetic with special operands, ending with FNSAVE),
fpssea/b (SSE floating point with special operands and MXCSR modes), sse4 (SSSE3, SSE4, AES,
PCLMUL, MMX registers 8-15 through REX.R), bmi (VEX BMI1/BMI2), sys (control and debug
registers, descriptor tables, XSAVE/FXSAVE, RDRAND, MASKMOV, CR0.EM/TS/MP). `--only=a,b`
regenerates some files; the first group shares one random sequence and is always generated
in full, but only the wanted files are written.

usage: emu_vectors.py [--quick] [--only=name,name,...]
"""
from __future__ import annotations

import gc
import hashlib
import json
import random
import struct
import sys

from pathlib import Path

from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_32, UC_MODE_64
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_INVALID, UC_HOOK_INSN_INVALID
from unicorn import x86_const as X

ROOT = Path(__file__).parent.parent / 'core'

CODE = 0x1000
LOW = 0x8000
DATA = 0x10000

GPR32 = [X.UC_X86_REG_EAX, X.UC_X86_REG_ECX, X.UC_X86_REG_EDX, X.UC_X86_REG_EBX,
         X.UC_X86_REG_ESP, X.UC_X86_REG_EBP, X.UC_X86_REG_ESI, X.UC_X86_REG_EDI]
GPR64 = [X.UC_X86_REG_RAX, X.UC_X86_REG_RCX, X.UC_X86_REG_RDX, X.UC_X86_REG_RBX,
         X.UC_X86_REG_RSP, X.UC_X86_REG_RBP, X.UC_X86_REG_RSI, X.UC_X86_REG_RDI,
         X.UC_X86_REG_R8, X.UC_X86_REG_R9, X.UC_X86_REG_R10, X.UC_X86_REG_R11,
         X.UC_X86_REG_R12, X.UC_X86_REG_R13, X.UC_X86_REG_R14, X.UC_X86_REG_R15]
XMM = [getattr(X, F'UC_X86_REG_XMM{k}') for k in range(16)]
ST = [getattr(X, F'UC_X86_REG_ST{k}') for k in range(8)]

ERRNAMES = {
    'UC_ERR_READ_UNMAPPED': 'read',
    'UC_ERR_WRITE_UNMAPPED': 'write',
    'UC_ERR_FETCH_UNMAPPED': 'fetch',
    'UC_ERR_INSN_INVALID': 'insn',
    'UC_ERR_EXCEPTION': 'exception',
    'UC_ERR_MAP': 'map',
}


def splitmix(seed: int, n: int) -> bytes:
    out = bytearray()
    x = seed & 0xFFFFFFFFFFFFFFFF
    while len(out) < n:
        x = (x + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = x
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        z = z ^ (z >> 31)
        out += struct.pack('<Q', z)
    return bytes(out[:n])


def run_case(case: dict) -> dict:
    long = case['m'] == 64
    uc = Uc(UC_ARCH_X86, UC_MODE_64 if long else UC_MODE_32)
    uc.mem_map(CODE, 0x2000)
    uc.mem_map(LOW, 0x2000)
    uc.mem_map(DATA, 0x2000)
    low = splitmix(case['seed'] ^ 0x5555, 0x2000)
    data = splitmix(case['seed'], 0x2000)
    uc.mem_write(LOW, low)
    uc.mem_write(DATA, data)
    code = bytes.fromhex(case['code'])
    start = case.get('start', CODE)
    codepage = bytearray(0x2000)
    codepage[start - CODE:start - CODE + len(code)] = code
    uc.mem_write(CODE, bytes(codepage))
    regs = GPR64 if long else GPR32
    for r, v in zip(regs, case['regs']):
        uc.reg_write(r, int(v, 16))
    uc.reg_write(X.UC_X86_REG_EFLAGS, int(case['fl'], 16))
    if 'xmm' in case:
        for r, v in zip(XMM, case['xmm']):
            uc.reg_write(r, int(v, 16))
    trace: list[str] = []
    hooks = case.get('hooks', 'all')
    if hooks == 'all':
        uc.hook_add(UC_HOOK_CODE, lambda u, a, s, d: trace.append(F'C{a:x}:{s:x}'))
        uc.hook_add(UC_HOOK_MEM_READ, lambda u, k, a, s, v, d: trace.append(F'R{a:x}:{s}'))
        uc.hook_add(UC_HOOK_MEM_WRITE, lambda u, k, a, s, v, d: trace.append(F'W{a:x}:{s}:{v & ((1 << (8 * s)) - 1):x}'))
    if hooks in ('all', 'err'):
        def inv(u, k, a, s, v, d):
            trace.append(F'I{k}:{a:x}:{s}')
            return False
        uc.hook_add(UC_HOOK_MEM_INVALID, inv)

        def insn(u, d):
            trace.append('U')
            return False
        uc.hook_add(UC_HOOK_INSN_INVALID, insn)
    until = case.get('until', start + len(code))
    err = None
    try:
        uc.emu_start(start, until, count=case.get('count', 0))
    except UcError as e:
        text = str(e)
        err = next((v for k, v in ERRNAMES.items() if k in text), text)
    out = {}
    out['regs'] = [F'{uc.reg_read(r):x}' for r in regs]
    out['rip'] = F'{uc.reg_read(X.UC_X86_REG_RIP if long else X.UC_X86_REG_EIP):x}'
    out['fl'] = F'{uc.reg_read(X.UC_X86_REG_EFLAGS):x}'
    if 'xmm' in case:
        out['xmm'] = [F'{uc.reg_read(r):x}' for r in XMM[:16 if long else 8]]
    if case.get('sys'):
        out['sys'] = [F'{uc.reg_read(r):x}' for r in (
            X.UC_X86_REG_CR0, X.UC_X86_REG_CR2, X.UC_X86_REG_CR3, X.UC_X86_REG_CR4, X.UC_X86_REG_DR0,
            X.UC_X86_REG_DR1, X.UC_X86_REG_DR2, X.UC_X86_REG_DR3, X.UC_X86_REG_DR6, X.UC_X86_REG_DR7)
            + ((X.UC_X86_REG_FS_BASE, X.UC_X86_REG_GS_BASE) if long else ())]
    if case.get('fpu'):
        out['fpu'] = [F'{uc.reg_read(r):x}' for r in (
            X.UC_X86_REG_FPCW, X.UC_X86_REG_FPSW, X.UC_X86_REG_FPTAG, X.UC_X86_REG_FIP, X.UC_X86_REG_FDP, X.UC_X86_REG_MXCSR)]
        out['st'] = [F'{uc.reg_read(r):x}' for r in ST]
    mem = []
    for base, before in ((CODE, bytes(codepage)), (LOW, low), (DATA, data)):
        after = bytes(uc.mem_read(base, 0x2000))
        k = 0
        while k < 0x2000:
            if after[k] != before[k]:
                j = k
                while j < 0x2000 and after[j] != before[j]:
                    j += 1
                mem.append([base + k, after[k:j].hex()])
                k = j
            else:
                k += 1
    out['mem'] = mem
    if err:
        out['err'] = err
    if hooks != 'none':
        if len(trace) <= 48:
            out['trace'] = trace
        else:
            out['tn'] = len(trace)
            out['th'] = hashlib.sha1('\n'.join(trace).encode()).hexdigest()[:16]
    case = dict(case)
    case['out'] = out
    return case


# -------------------------------------------------------------------------------------------
# instruction generation

class St:
    """The register state that the generator plans with."""

    def __init__(self, rng: random.Random, long: bool):
        self.rng = rng
        self.long = long
        n = 16 if long else 8
        self.n = n
        self.regs = [0] * n
        ptrs = [r for r in range(n) if r != 4]
        rng.shuffle(ptrs)
        self.ptrs = ptrs[:rng.randint(2, 4)]
        others = [r for r in range(n) if r not in self.ptrs and r != 4]
        self.small = rng.choice(others) if others and rng.random() < 0.7 else None
        for r in range(n):
            if r == 4:
                self.regs[r] = DATA + 0x1000 + rng.randrange(-0x200, 0x200, 4)
            elif r in self.ptrs:
                if rng.random() < 0.15:
                    self.regs[r] = DATA + 0x1000 + rng.randint(-24, 8)
                else:
                    self.regs[r] = DATA + rng.randint(0x200, 0x1e00)
            elif r == self.small:
                self.regs[r] = rng.randint(0, 0x40)
            else:
                self.regs[r] = self.randval()

    def randval(self):
        rng = self.rng
        bits = 64 if self.long else 32
        k = rng.random()
        if k < 0.1:
            return rng.choice([0, 1, 2, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000,
                               0xFFFFFFFF, (1 << bits) - 1, 1 << (bits - 1), (1 << (bits - 1)) - 1])
        if k < 0.2:
            return rng.randint(0, 0x100)
        return rng.getrandbits(bits)


def rex(w=0, r=0, x=0, b=0, force=False):
    if w or r or x or b or force:
        return bytes([0x40 | (w << 3) | (r << 2) | (x << 1) | b])
    return b''


def modrm_reg(st: St, reg: int, rm: int):
    """ModRM for a register operand: returns (rex bits r, b, modrm bytes)."""
    return (reg >> 3), (rm >> 3), bytes([0xC0 | ((reg & 7) << 3) | (rm & 7)])


def modrm_mem(st: St, reg: int, rip_ok=True):
    """ModRM, SIB and displacement for a memory operand into the data area.
    Returns (r, x, b, bytes, riprel) where riprel is a target address for RIP-relative forms."""
    rng = st.rng
    if st.long and rip_ok and rng.random() < 0.08:
        return (reg >> 3), 0, 0, bytes([((reg & 7) << 3) | 5]), DATA + rng.randint(0x100, 0x1f00)
    base = rng.choice(st.ptrs)
    index = None
    scale = 0
    if st.small is not None and rng.random() < 0.3:
        index = st.small
        scale = rng.randint(0, 3)
    k = rng.random()
    if k < 0.3:
        disp = 0
    elif k < 0.85:
        disp = rng.randint(-0x80, 0x7F)
    else:
        disp = rng.randint(-0x180, 0x180)
    if disp == 0 and (base & 7) == 5:
        mod = 1
    elif disp == 0:
        mod = 0
    elif -0x80 <= disp <= 0x7F:
        mod = 1
    else:
        mod = 2
    dbytes = b'' if mod == 0 else struct.pack('<b', disp) if mod == 1 else struct.pack('<i', disp)
    if index is not None or (base & 7) == 4:
        idx = 4 if index is None else index
        sib = bytes([(scale << 6) | ((idx & 7) << 3) | (base & 7)])
        return (reg >> 3), (idx >> 3) if index is not None else 0, (base >> 3), \
            bytes([(mod << 6) | ((reg & 7) << 3) | 4]) + sib + dbytes, None
    return (reg >> 3), 0, (base >> 3), bytes([(mod << 6) | ((reg & 7) << 3) | (base & 7)]) + dbytes, None


class Asm:
    def __init__(self, st: St, start=CODE):
        self.st = st
        self.code = bytearray()
        self.start = start
        self.loopcc = False
        self.lazyflags = False

    @property
    def pc(self):
        return self.start + len(self.code)

    def emit(self, b: bytes):
        self.code += b

    def insn(self, prefix: bytes, opcode: bytes, reg: int, mem: bool, imm: bytes = b'', w=0, force_rex=False,
             rm: int | None = None, rip_ok=True):
        """Emit prefix, REX, opcode, ModRM (memory or register) and immediate."""
        st = self.st
        if mem:
            r, x, b, mb, rip = modrm_mem(st, reg, rip_ok)
        else:
            if rm is None:
                rm = st.rng.randrange(st.n)
            r, b, mb = modrm_reg(st, reg, rm)
            x = 0
            rip = None
        rx = rex(w, r, x, b, force_rex) if st.long else b''
        body = prefix + rx + opcode + mb
        if rip is not None:
            length = len(body) + 4 + len(imm)
            disp = rip - (self.pc + length)
            body += struct.pack('<i', disp)
        self.emit(body + imm)


def imm_for(rng, size):
    if size == 1:
        return bytes([rng.getrandbits(8)])
    if size == 2:
        return struct.pack('<H', rng.getrandbits(16))
    return struct.pack('<I', rng.getrandbits(32))


def size_prefix(st: St, rng, allow64=True, allow8=False):
    """Pick an operand size: returns (prefix, w, size in bytes)."""
    choices = [(b'', 0, 4), (b'\x66', 0, 2)]
    if st.long and allow64:
        choices += [(b'', 1, 8), (b'', 1, 8)]
    p, w, s = rng.choice(choices)
    return p, w, s


def gen_alu(a: Asm):
    st, rng = a.st, a.st.rng
    op = rng.randrange(8)
    form = rng.random()
    reg = rng.randrange(st.n)
    mem = rng.random() < 0.4
    force = st.long and rng.random() < 0.2
    lock = b'\xf0' if mem and op != 7 and rng.random() < 0.1 else b''
    if form < 0.5:
        byte = rng.random() < 0.3
        d = rng.randrange(2)
        p, w, s = size_prefix(st, rng)
        opc = bytes([(op << 3) | (d << 1) | (0 if byte else 1)])
        a.insn(lock + (b'' if byte else p), opc, reg, mem, w=0 if byte else w, force_rex=force)
    elif form < 0.65:
        byte = rng.random() < 0.3
        p, w, s = size_prefix(st, rng)
        if byte:
            a.emit(rex(0, 0, 0, 0, force) if st.long else b'')
            a.emit(bytes([(op << 3) | 4, rng.getrandbits(8)]))
        else:
            a.emit(p + (rex(w) if st.long else b''))
            a.emit(bytes([(op << 3) | 5]) + imm_for(rng, 2 if s == 2 else 4))
    else:
        kind = rng.choice([0x80, 0x81, 0x83, 0x83])
        if kind == 0x80:
            a.insn(lock, b'\x80', op, mem, imm_for(rng, 1), force_rex=force)
        else:
            p, w, s = size_prefix(st, rng)
            isz = 1 if kind == 0x83 else (2 if s == 2 else 4)
            a.insn(lock + p, bytes([kind]), op, mem, imm_for(rng, isz), w=w, force_rex=force)


def gen_unary(a: Asm):
    st, rng = a.st, a.st.rng
    mem = rng.random() < 0.35
    op = rng.choice([0, 1, 2, 3, 4, 5, 4, 5, 6, 7])
    byte = rng.random() < 0.3
    p, w, s = size_prefix(st, rng)
    force = st.long and rng.random() < 0.2
    if op in (6, 7):
        # keep the dividend small enough now and then
        if rng.random() < 0.5:
            a.emit(b'\x31\xd2')  # xor edx, edx
    if rng.random() < 0.3:
        # inc / dec through FE/FF
        a.insn(b'' if byte else p, b'\xfe' if byte else b'\xff', rng.randrange(2), mem, w=0 if byte else w, force_rex=force)
        return
    imm = b''
    if op in (0, 1):
        imm = imm_for(rng, 1 if byte else (2 if s == 2 else 4))
    a.insn(b'' if byte else p, b'\xf6' if byte else b'\xf7', op, mem, imm, w=0 if byte else w, force_rex=force)


def gen_shift(a: Asm):
    st, rng = a.st, a.st.rng
    mem = rng.random() < 0.3
    op = rng.randrange(8)
    byte = rng.random() < 0.3
    p, w, s = size_prefix(st, rng)
    force = st.long and rng.random() < 0.2
    form = rng.randrange(3)
    if rng.random() < 0.5:
        a.emit(bytes([0xB1, rng.choice([0, 1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 0xff, rng.getrandbits(8)])]))
    if form == 0:
        cnt = rng.choice([0, 1, 2, 3, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, rng.getrandbits(8)])
        a.insn(b'' if byte else p, b'\xc0' if byte else b'\xc1', op, mem, bytes([cnt]), w=0 if byte else w, force_rex=force)
    elif form == 1:
        a.insn(b'' if byte else p, b'\xd0' if byte else b'\xd1', op, mem, w=0 if byte else w, force_rex=force)
    else:
        a.insn(b'' if byte else p, b'\xd2' if byte else b'\xd3', op, mem, w=0 if byte else w, force_rex=force)


def gen_shiftd(a: Asm):
    st, rng = a.st, a.st.rng
    mem = rng.random() < 0.3
    p, w, s = size_prefix(st, rng)
    reg = rng.randrange(st.n)
    if rng.random() < 0.5:
        a.emit(bytes([0xB1, rng.choice([0, 1, 8, 15, 16, 17, 24, 31, 32, 33, 48, 63, rng.getrandbits(8)])]))
    opc = rng.choice([0xA4, 0xA5, 0xAC, 0xAD])
    imm = bytes([rng.choice([0, 1, 4, 8, 15, 16, 17, 31, 32, 33, 63, rng.getrandbits(8)])]) if opc in (0xA4, 0xAC) else b''
    a.insn(p, bytes([0x0F, opc]), reg, mem, imm, w=w)


def gen_bits(a: Asm):
    st, rng = a.st, a.st.rng
    mem = rng.random() < 0.35
    p, w, s = size_prefix(st, rng)
    reg = rng.randrange(st.n)
    k = rng.random()
    if k < 0.4:
        opc = rng.choice([0xA3, 0xAB, 0xB3, 0xBB])
        if mem and rng.random() < 0.5 and st.small is not None:
            reg = st.small
        lock = b'\xf0' if mem and opc != 0xA3 and rng.random() < 0.1 else b''
        a.insn(lock + p, bytes([0x0F, opc]), reg, mem, w=w)
    elif k < 0.6:
        a.insn(p, b'\x0f\xba', rng.choice([4, 5, 6, 7, 4, 5, 6, 7, 0]), mem, bytes([rng.getrandbits(8)]), w=w)
    elif k < 0.8:
        pre = rng.choice([b'', b'', b'\xf3'])
        a.insn(pre + p, bytes([0x0F, rng.choice([0xBC, 0xBD])]), reg, mem, w=w)
    else:
        a.insn(b'\xf3' + p, b'\x0f\xb8', reg, mem, w=w)


def gen_flagops(a: Asm):
    """A flag setting operation followed by flag consumers."""
    st, rng = a.st, a.st.rng
    rng.choice([gen_alu, gen_unary, gen_shift, gen_bits])(a)
    k = rng.random()
    if k < 0.3:
        a.emit(rng.choice([b'\x9f', b'\x9c\x58' if not st.long else b'\x9c\x58', b'\xf5', b'\xf8', b'\xf9']))
    elif k < 0.6:
        cc = rng.randrange(16)
        a.insn(b'', bytes([0x0F, 0x90 | cc]), 0, rng.random() < 0.3)
    elif k < 0.8:
        p, w, s = size_prefix(st, rng)
        a.insn(p, bytes([0x0F, 0x40 | rng.randrange(16)]), rng.randrange(st.n), rng.random() < 0.3, w=w)
    else:
        a.insn(b'', rng.choice([b'\x10', b'\x11', b'\x18', b'\x19', b'\x12', b'\x13', b'\x1a', b'\x1b']),
               rng.randrange(st.n), rng.random() < 0.3)


def gen_mov(a: Asm):
    st, rng = a.st, a.st.rng
    k = rng.random()
    reg = rng.randrange(st.n)
    p, w, s = size_prefix(st, rng)
    force = st.long and rng.random() < 0.2
    mem = rng.random() < 0.5
    if k < 0.25:
        opc = rng.choice([0x88, 0x89, 0x8A, 0x8B])
        a.insn(b'' if opc in (0x88, 0x8A) else p, bytes([opc]), reg, mem, w=0 if opc in (0x88, 0x8A) else w, force_rex=force)
    elif k < 0.35:
        a.insn(b'', b'\xc6', 0, mem, imm_for(rng, 1), force_rex=force)
    elif k < 0.45:
        a.insn(p, b'\xc7', 0, mem, imm_for(rng, 2 if s == 2 else 4), w=w)
    elif k < 0.55:
        r = rng.randrange(st.n)
        if rng.random() < 0.5:
            a.emit(p + (rex(w, 0, 0, r >> 3) if st.long else b'') + bytes([0xB8 | (r & 7)]) +
                   (struct.pack('<Q', st.randval()) if w else imm_for(rng, 2 if s == 2 else 4)))
        else:
            a.emit((rex(0, 0, 0, r >> 3, force) if st.long else b'') + bytes([0xB0 | (r & 7), rng.getrandbits(8)]))
    elif k < 0.65:
        opc = rng.choice([0xB6, 0xB7, 0xBE, 0xBF])
        a.insn(p, bytes([0x0F, opc]), reg, mem, w=w, force_rex=force)
    elif k < 0.7 and st.long:
        a.insn(b'', b'\x63', reg, mem, w=rng.randrange(2))
    elif k < 0.78:
        if mem:
            a.insn(p, b'\x8d', reg, True, w=w)
        else:
            a.insn(p, rng.choice([b'\x86', b'\x87']), reg, False, w=w)
    elif k < 0.85:
        target = DATA + rng.randint(0x100, 0x1f00)
        opc = rng.choice([0xA0, 0xA1, 0xA2, 0xA3])
        if st.long:
            a.emit((p if opc & 1 else b'') + rex(w if opc & 1 else 0) + bytes([opc]) + struct.pack('<Q', target))
        else:
            a.emit((p if opc & 1 else b'') + bytes([opc]) + struct.pack('<I', target))
    elif k < 0.9:
        a.emit(p + (rex(w) if st.long else b'') + rng.choice([b'\x98', b'\x99']))
    elif k < 0.95:
        opc = rng.choice([0x86, 0x87, 0xC0, 0xC1, 0xB0, 0xB1])
        lock = b'\xf0' if mem and rng.random() < 0.2 else b''
        if opc in (0x86, 0x87):
            a.insn(lock + (p if opc & 1 else b''), bytes([opc]), reg, True, w=w if opc & 1 else 0)
        else:
            a.insn(lock + (p if opc & 1 else b''), bytes([0x0F, opc]), reg, mem, w=w if opc & 1 else 0)
    else:
        r = rng.randrange(st.n)
        a.emit(p + (rex(w, 0, 0, r >> 3) if st.long else b'') + bytes([0x0F, 0xC8 | (r & 7)]))


def gen_imul(a: Asm):
    st, rng = a.st, a.st.rng
    p, w, s = size_prefix(st, rng)
    reg = rng.randrange(st.n)
    mem = rng.random() < 0.3
    k = rng.randrange(3)
    if k == 0:
        a.insn(p, b'\x0f\xaf', reg, mem, w=w)
    elif k == 1:
        a.insn(p, b'\x69', reg, mem, imm_for(rng, 2 if s == 2 else 4), w=w)
    else:
        a.insn(p, b'\x6b', reg, mem, imm_for(rng, 1), w=w)


def gen_stack(a: Asm):
    st, rng = a.st, a.st.rng
    k = rng.random()
    if k < 0.25:
        r = rng.randrange(st.n)
        p = b'\x66' if rng.random() < 0.15 else b''
        a.emit(p + (rex(0, 0, 0, r >> 3) if st.long else b'') + bytes([0x50 | (r & 7)]))
        if rng.random() < 0.7:
            r = rng.randrange(st.n)
            a.emit(p + (rex(0, 0, 0, r >> 3) if st.long else b'') + bytes([0x58 | (r & 7)]))
    elif k < 0.4:
        if rng.random() < 0.5:
            a.emit(b'\x6a' + bytes([rng.getrandbits(8)]))
        else:
            a.emit(b'\x68' + imm_for(rng, 4))
    elif k < 0.5:
        a.insn(b'', b'\xff', 6, True)
    elif k < 0.6:
        a.insn(b'', b'\x8f', 0, rng.random() < 0.7)
    elif k < 0.7:
        a.emit(b'\x9c')
        if rng.random() < 0.6:
            a.emit(b'\x9d')
    elif k < 0.8 and not st.long:
        a.emit(rng.choice([b'\x60', b'\x60\x61', b'\x66\x60', b'\x66\x60\x66\x61']))
    elif k < 0.9:
        a.emit(b'\xc8' + struct.pack('<H', rng.choice([0, 4, 8, 0x10, rng.getrandbits(8)])) + bytes([rng.choice([0, 0, 1, 2, 3, 5, 33])]))
        if rng.random() < 0.7:
            a.emit(b'\xc9')
    else:
        a.emit(b'\xc9')


def gen_string(a: Asm):
    st, rng = a.st, a.st.rng
    opc = rng.choice([0xA4, 0xA5, 0xA6, 0xA7, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF])
    rep = rng.choice([b'', b'\xf3', b'\xf2', b'\xf3'])
    p = b'\x66' if rng.random() < 0.15 else b''
    w = st.long and rng.random() < 0.2
    # point esi and edi into the data area, ecx small
    for r, v in ((6, DATA + rng.randint(0x400, 0x1c00)), (7, DATA + rng.randint(0x400, 0x1c00)), (1, rng.choice([0, 1, 2, 3, 5, 8, 17]))):
        a.emit((rex(1) if st.long else b'') + bytes([0xB8 | r]) + (struct.pack('<Q', v) if st.long else struct.pack('<I', v)))
    if rng.random() < 0.3:
        a.emit(b'\xfd')
    if rng.random() < 0.2:
        # make the comparison stop early now and then
        a.emit(b'\xb0' + bytes([rng.getrandbits(8)]))
    a.emit(rep + p + (rex(1) if w else b'') + bytes([opc]))
    a.emit(b'\xfc')


def gen_bcd(a: Asm):
    st, rng = a.st, a.st.rng
    if st.long:
        return gen_alu(a)
    if rng.random() < 0.5:
        gen_alu(a)
    opc = rng.choice([b'\x27', b'\x2f', b'\x37', b'\x3f', b'\xd4\x0a', b'\xd5\x0a', b'\xd4' + bytes([rng.randint(1, 255)]),
                      b'\xd5' + bytes([rng.getrandbits(8)]), b'\xd6'])
    a.emit(opc)


def gen_misc(a: Asm):
    st, rng = a.st, a.st.rng
    k = rng.random()
    if k < 0.15:
        a.emit(b'\xb8' + struct.pack('<I', rng.choice([0, 1, 2, 4, 7, 0xb, 0xd, 0x80000000, 0x80000001, 0x80000002, 0x80000008, 0x80000009, 0x40000000, 0x14])) +
               b'\xb9' + struct.pack('<I', rng.randint(0, 3)) + b'\x0f\xa2')
    elif k < 0.3:
        a.emit(rng.choice([b'\x90', b'\xf3\x90', b'\x0f\x1f\x00', b'\x0f\x1f\x40\x00', b'\x66\x0f\x1f\x44\x00\x00',
                           b'\x0f\x18\x00', b'\x0f\x0d\x08', b'\x0f\xae\xe8', b'\x0f\xae\xf0', b'\x0f\xae\xf8', b'\xfc', b'\xfd\xfc']))
    elif k < 0.45:
        if st.long:
            a.insn(b'', b'\xd7', 0, False, rm=0) if False else a.emit(b'\x48\x8d\x1d' + struct.pack('<i', DATA + 0x100 - (a.pc + 7)) + b'\xd7')
        else:
            a.emit(b'\xbb' + struct.pack('<I', DATA + rng.randint(0, 0x1e00)) + b'\xd7')
    elif k < 0.55:
        a.emit(rng.choice([b'\x9e', b'\x9f', b'\xf5', b'\xf8', b'\xf9']))
    elif k < 0.65 and not st.long:
        a.insn(b'', b'\x63', rng.randrange(8), rng.random() < 0.5)
    elif k < 0.75 and not st.long:
        a.insn(rng.choice([b'', b'\x66']), b'\x62', rng.randrange(8), True)
    elif k < 0.85:
        a.insn(b'', b'\x0f\xae', rng.choice([2, 3]), True)
    else:
        a.insn(rng.choice([b'', b'\x66']), b'\x0f\xc7', 1, True, w=st.long and rng.random() < 0.3, rip_ok=False)
        a.lazyflags = True


def gen_branch(a: Asm):
    """Forward branches over a few instructions, loops and calls."""
    st, rng = a.st, a.st.rng
    k = rng.random()
    if k < 0.4:
        inner = Asm(st, a.pc + 2)
        for _ in range(rng.randint(0, 3)):
            rng.choice([gen_alu, gen_mov, gen_unary])(inner)
        body = bytes(inner.code)
        if len(body) > 127:
            body = b'\x90'
        rng.choice([gen_alu, gen_bits, gen_shift])(a)
        if rng.random() < 0.8:
            a.emit(bytes([0x70 | rng.randrange(16), len(body)]) + body)
        else:
            a.emit(b'\x0f' + bytes([0x80 | rng.randrange(16)]) + struct.pack('<i', len(body)) + body)
    elif k < 0.6:
        # loop: mov ecx, n; body; loop
        n = rng.choice([1, 2, 3, 7])
        a.emit(b'\xb9' + struct.pack('<I', n))
        start = len(a.code)
        rng.choice([gen_alu, gen_mov])(a)
        body = len(a.code) - start
        opc = rng.choice([0xE2, 0xE2, 0xE1, 0xE0])
        if opc != 0xE2:
            a.loopcc = True
        rel = -(body + 2)
        if rel < -128:
            a.code = a.code[:start]
            return
        a.emit(bytes([opc, rel & 0xFF]))
        if rng.random() < 0.3:
            a.emit(b'\xe3\x00')
    elif k < 0.8:
        # call over a block that returns
        inner = Asm(st, a.pc + 5)
        for _ in range(rng.randint(0, 2)):
            rng.choice([gen_alu, gen_mov])(inner)
        ret = rng.choice([b'\xc3', b'\xc2\x00\x00', b'\xc2\x04\x00'])
        body = bytes(inner.code) + ret
        # call next; jmp over; body
        a.emit(b'\xe8' + struct.pack('<i', 2) + b'\xeb' + bytes([len(body)]) + body)
    else:
        a.emit(b'\xeb\x00')
        if rng.random() < 0.5:
            a.emit(b'\xe9' + struct.pack('<i', 0))


def gen_sse(a: Asm):
    st, rng = a.st, a.st.rng
    k = rng.random()
    reg = rng.randrange(st.n if st.long else 8)
    mem = rng.random() < 0.4
    if k < 0.35:
        opc, pre = rng.choice([
            (b'\x0f\x10', b''), (b'\x0f\x10', b'\x66'), (b'\x0f\x10', b'\xf3'), (b'\x0f\x10', b'\xf2'),
            (b'\x0f\x11', b''), (b'\x0f\x11', b'\xf3'), (b'\x0f\x11', b'\xf2'), (b'\x0f\x28', b''), (b'\x0f\x29', b'\x66'),
            (b'\x0f\x12', b''), (b'\x0f\x12', b'\x66'), (b'\x0f\x12', b'\xf3'), (b'\x0f\x12', b'\xf2'), (b'\x0f\x16', b''),
            (b'\x0f\x16', b'\xf3'), (b'\x0f\x6f', b'\x66'), (b'\x0f\x6f', b'\xf3'), (b'\x0f\x7f', b'\x66'), (b'\x0f\x7f', b'\xf3'),
            (b'\x0f\x7e', b'\xf3'), (b'\x0f\xd6', b'\x66'), (b'\x0f\x6e', b'\x66'), (b'\x0f\x7e', b'\x66'),
            (b'\x0f\x6f', b''), (b'\x0f\x7f', b''), (b'\x0f\x6e', b''), (b'\x0f\x7e', b''),
        ])
        m = mem
        if opc in (b'\x0f\x6e', b'\x0f\x7e') and pre != b'\xf3':
            a.insn(pre, opc, reg, m, w=st.long and rng.random() < 0.3)
        else:
            a.insn(pre, opc, reg, m)
    elif k < 0.45:
        opc, pre = rng.choice([(b'\x0f\x13', b''), (b'\x0f\x17', b''), (b'\x0f\x13', b'\x66'), (b'\x0f\xe7', b''),
                               (b'\x0f\xe7', b'\x66'), (b'\x0f\x2b', b''), (b'\x0f\xf0', b'\xf2')])
        a.insn(pre, opc, reg, True)
    elif k < 0.8:
        b = rng.choice([0x54, 0x55, 0x56, 0x57, 0x14, 0x15, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
                        0x6a, 0x6b, 0x6c, 0x6d, 0x74, 0x75, 0x76, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd8, 0xd9, 0xda, 0xdb,
                        0xdc, 0xdd, 0xde, 0xdf, 0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed,
                        0xee, 0xef, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe])
        pre = rng.choice([b'', b'\x66', b'\x66'])
        a.insn(pre, bytes([0x0F, b]), reg, mem)
    elif k < 0.9:
        b, pre = rng.choice([(0x70, b''), (0x70, b'\x66'), (0x70, b'\xf3'), (0x70, b'\xf2'), (0xc6, b''), (0xc6, b'\x66'),
                             (0xc4, b''), (0xc4, b'\x66')])
        a.insn(pre, bytes([0x0F, b]), reg, mem, bytes([rng.getrandbits(8)]))
    else:
        k2 = rng.random()
        if k2 < 0.4:
            pre = rng.choice([b'', b'\x66'])
            sub = rng.choice([2, 4, 6] + ([3, 7] if pre else []))
            a.emit(pre + bytes([0x0F, rng.choice([0x71, 0x72, 0x73]), 0xC0 | (sub << 3) | rng.randrange(8), rng.choice([0, 1, 4, 7, 8, 15, 16, 31, 32, 33, 63, 64, 200])]))
        elif k2 < 0.6:
            pre = rng.choice([b'', b'\x66'])
            a.insn(pre, b'\x0f\xd7', reg & 7, False)
            a.insn(rng.choice([b'', b'\x66']), b'\x0f\x50', reg & 7, False)
        elif k2 < 0.8:
            pre = rng.choice([b'', b'\x66'])
            a.insn(pre, b'\x0f\x38\x00', reg, mem)
        else:
            pre = rng.choice([b'', b'\x66'])
            a.insn(pre, b'\x0f\x3a\x0f', reg, mem, bytes([rng.choice([0, 1, 4, 7, 8, 9, 15, 16, 17, 31, 32, rng.getrandbits(8)])]))


def gen_x87(a: Asm):
    st, rng = a.st, a.st.rng
    k = rng.random()
    if k < 0.25:
        a.emit(rng.choice([b'\xd9\xe8', b'\xd9\xe9', b'\xd9\xea', b'\xd9\xeb', b'\xd9\xec', b'\xd9\xed', b'\xd9\xee']))
    elif k < 0.45:
        opc, r = rng.choice([(b'\xd9', 0), (b'\xdd', 0), (b'\xdb', 5), (b'\xdb', 0), (b'\xdf', 0), (b'\xdf', 5),
                             (b'\xd9', 2), (b'\xd9', 3), (b'\xdd', 2), (b'\xdd', 3), (b'\xdb', 7)])
        a.insn(b'', opc, r, True)
    elif k < 0.6:
        i = rng.randrange(8)
        a.emit(rng.choice([b'\xd9' + bytes([0xc0 | i]), b'\xd9' + bytes([0xc8 | i]), b'\xdd' + bytes([0xd8 | i]),
                           b'\xdd' + bytes([0xd0 | i]), b'\xdd' + bytes([0xc0 | i]), b'\xd9\xe0', b'\xd9\xe1',
                           b'\xd9\xf6', b'\xd9\xf7', b'\xd9\xd0', b'\xdf\xe0', b'\xdb\xe2', b'\xdb\xe3', b'\x9b',
                           b'\xdf' + bytes([0xc0 | i]), b'\xdd' + bytes([0xc8 | i])]))
    elif k < 0.7:
        gen_flagops(a)
        a.emit(bytes([rng.choice([0xda, 0xdb]), 0xc0 | rng.randrange(32)]))
    elif k < 0.9:
        r = rng.choice([4, 5, 6, 7])
        pre = b'\x66' if rng.random() < 0.15 else b''
        a.insn(pre, b'\xd9', r, True)
        if rng.random() < 0.3:
            a.insn(pre, b'\xdd', rng.choice([4, 6, 7]), True)
    else:
        a.insn(b'', b'\x0f\x77' if False else b'\x0f\x6f', rng.randrange(8), False)
        if rng.random() < 0.5:
            a.emit(b'\x0f\x77')


GENERATORS = {
    'alu': [gen_alu, gen_unary, gen_shift, gen_shiftd, gen_bits, gen_flagops, gen_imul],
    'mov': [gen_mov, gen_stack, gen_string, gen_misc, gen_bcd],
    'flow': [gen_branch, gen_alu, gen_flagops, gen_mov],
    'sse': [gen_sse],
    'x87': [gen_x87],
}


def make_case(rng: random.Random, kind: str, long: bool, nins: int, hooks: str) -> dict:
    st = St(rng, long)
    a = Asm(st)
    gens = GENERATORS[kind]
    for _ in range(nins):
        rng.choice(gens)(a)
    case = {
        'm': 64 if long else 32,
        'seed': rng.getrandbits(63),
        'regs': [F'{v:x}' for v in st.regs],
        'fl': F'{(rng.getrandbits(12) & 0x8d5) | 2 | (0x400 if rng.random() < 0.05 else 0):x}',
        'code': a.code.hex(),
        'hooks': hooks,
    }
    if kind in ('sse', 'x87'):
        case['xmm'] = [F'{rng.getrandbits(128):x}' for _ in range(16 if long else 8)]
    if kind == 'x87':
        case['fpu'] = True
    if a.lazyflags:
        # the flags that CMPXCHG8B computes from stale lazy flag state; tests/emu.rs reports them separately
        case['lazyflags'] = True
    if a.loopcc:
        # unicorn computes inconsistent flags when LOOPZ/LOOPNZ end because the counter ran out
        # (with or without code hooks); tests/emu.rs reports differences of such cases separately
        case['loopcc'] = True
    if kind == 'flow':
        # loops may not end; the instruction count bounds them
        case['count'] = 20000
        if hooks == 'none':
            case['hooks'] = 'err'
    return case


def sweep_cases(rng: random.Random, modes=(False, True)):
    """Every opcode byte of the one and two byte maps with random operand bytes and prefixes."""
    for long in modes:
        for prefix in (b'', b'\x66', b'\xf3', b'\xf2', b'\xf0', b'\x48', b'\x67', b'\x26', b'\x64\x66'):
            if prefix == b'\x48' and not long:
                continue
            for esc in (b'', b'\x0f', b'\x0f\x38', b'\x0f\x3a'):
                for op in range(256):
                    if esc == b'' and op in (0x0f, 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3):
                        continue
                    if esc == b'' and long and 0x40 <= op <= 0x4f:
                        continue
                    if esc in (b'\x0f\x38', b'\x0f\x3a') and prefix not in (b'', b'\x66', b'\xf2'):
                        continue
                    if esc == b'\x0f' and op in (0x31, 0x01, 0x30):
                        # the time stamp counter follows the host clock, 0F 01 contains rdtscp
                        # (0F 01 is covered by the constructed cases), and wrmsr changes state
                        # that is not modelled
                        continue
                    st = St(rng, long)
                    # a memory operand through a pointer register or a register operand
                    if rng.random() < 0.5:
                        r, x, b, mb, rip = modrm_mem(st, rng.randrange(8), rip_ok=False)
                        tail = mb
                        if long and (x or b):
                            # the REX for the operand would have to come first; use a plain base
                            tail = bytes([0x40 | (rng.randrange(8) << 3) | 3])
                            st.regs[3] = DATA + 0x800
                    else:
                        tail = bytes([0xC0 | rng.getrandbits(6)])
                    tail += bytes(rng.getrandbits(8) for _ in range(6))
                    if 0xF0 in prefix and esc == bytes([0x0F]) and op in (0xA3, 0xAB, 0xB3, 0xBB, 0xBA) and tail[0] >= 0xC0:
                        # unicorn aborts the process on a locked bit test of a register
                        continue
                    code = prefix + esc + bytes([op]) + tail
                    yield {
                        'm': 64 if long else 32,
                        'seed': rng.getrandbits(63),
                        'regs': [F'{v:x}' for v in st.regs],
                        'fl': F'{(rng.getrandbits(12) & 0x8d5) | 2:x}',
                        'code': code.hex(),
                        'hooks': 'all',
                        'count': 1,
                        'xmm': [F'{rng.getrandbits(128):x}' for _ in range(16 if long else 8)],
                    }


def special_cases(rng: random.Random):
    """Constructed cases: page crossing, unmapped memory, self-modifying code, block limits,
    instruction counts."""
    out = []

    def base_regs(long, kw=None):
        st = St(rng, long)
        regs = list(st.regs)
        for k, v in (kw or {}).items():
            regs[k] = v
        return regs

    def case(long, code, regs, hooks='all', **extra):
        c = {'m': 64 if long else 32, 'seed': rng.getrandbits(63), 'regs': [F'{v:x}' for v in regs],
             'fl': F'{(rng.getrandbits(12) & 0x8d5) | 2:x}', 'code': code.hex(), 'hooks': hooks}
        c.update(extra)
        return c

    for long in (False, True):
        for hooks in ('all', 'err', 'none'):
            # accesses across the page boundary of the data area and into unmapped memory
            for size_op in (b'\x8a\x03', b'\x66\x8b\x03', b'\x8b\x03', b'\x88\x03', b'\x66\x89\x03', b'\x89\x03',
                            b'\x0f\x10\x03', b'\x0f\x11\x03', b'\xff\x33', b'\x8f\x03', b'\x01\x03', b'\x87\x03',
                            b'\xa5', b'\xab', b'\x0f\xc7\x0b', b'\xdb\x2b', b'\xdb\x3b', b'\xd9\x33', b'\x60'):
                for off in (-8, -7, -4, -3, -2, -1, 0, 0x1000 - 2, 0x1000 - 1, 0x1000):
                    regs = base_regs(long, {3: DATA + 0x1000 + off, 6: DATA + 0x1000 + off, 7: DATA + 0x1000 + off})
                    if size_op == b'\x60' or size_op == b'\xff\x33':
                        regs[4] = DATA + 0x1000 + off + 0x40 if size_op == b'\xff\x33' else DATA + 0x1000 + off + 0x10
                    if long and size_op == b'\x60':
                        continue
                    out.append(case(long, size_op + b'\x90', regs, hooks))
            # unmapped pointers
            for code in (b'\x8b\x03', b'\x89\x03', b'\x01\x03', b'\xff\xe3', b'\xff\xd3', b'\xe9\x00\x00\x01\x00',
                         b'\x50', b'\x58', b'\xc3', b'\xa4', b'\xf3\xa4'):
                regs = base_regs(long, {3: 0x30000 + rng.randint(0, 0x100), 6: 0x31000, 7: 0x32000, 1: 3})
                if code in (b'\x50', b'\x58', b'\xc3'):
                    regs[4] = 0x40000
                out.append(case(long, b'\x90' + code + b'\x90', regs, hooks))
            # self-modifying code: write into the running block, before and after
            for target in (0x100a, 0x100d, 0x1003, 0x1000, 0x1100):
                code = b'\xc6\x05' + struct.pack('<I', target) + b'\x40' + b'\x90' * 10
                if long:
                    code = b'\xc6\x05' + struct.pack('<i', target - 0x1007) + b'\x40' + b'\x90' * 10
                out.append(case(long, code, base_regs(long), hooks))
            # rep stos over the code that follows
            code = b'\xbf\x10\x10\x00\x00\xb9\x08\x00\x00\x00\xb0\x90\xf3\xaa' + b'\x40' * 10
            if long:
                code = b'\x48\xc7\xc7\x10\x10\x00\x00' + code[5:]
            out.append(case(long, code, base_regs(long), hooks))
            # long runs of NOPs: block limits, fetch from the unmapped page after the code
            for n, tail in ((600, b''), (0x1000 - 2, b'\x8b\x05'), (0x2000 - 3, b'\x8b\x05\x00'), (0x2000 - 1, b'\x90')):
                out.append(case(long, b'\x90' * n + tail, base_regs(long), hooks, until=0x4000))
            # bt after flag operations within a block and after a branch
            for pre in (b'\x01\xd8', b'\x29\xd8', b'\x21\xd8', b'\x0f\xaf\xc3', b'\xd1\xe0', b'\xd3\xe0', b'\x40' if not long else b'\xff\xc0',
                        b'\xf7\xd8', b'\x31\xc0', b'\x0f\xbc\xc3', b'\xf3\x0f\xbc\xc3', b'\x0f\xc1\xd8', b'\x0f\xb1\xd8'):
                for bt in (b'\x0f\xa3\xc8', b'\x0f\xba\xe0\x1f', b'\x0f\xab\xd8', b'\x0f\xba\xf8\x05'):
                    out.append(case(long, pre + bt, base_regs(long), hooks))
                    out.append(case(long, pre + b'\xeb\x00' + bt, base_regs(long), hooks))
            # instruction counts
            for count in (1, 2, 3, 5):
                code = b'\x40\x40\xb9\x05\x00\x00\x00\xf3\xa4\x90\x90' if not long else b'\xff\xc0\xff\xc0\xb9\x05\x00\x00\x00\xf3\xa4\x90\x90'
                out.append(case(long, code, base_regs(long, {6: DATA + 0x100, 7: DATA + 0x200}), hooks, count=count))
            # the start is the end
            out.append(case(long, b'\x90', base_regs(long), hooks, until=0x1000))
            # code at the end of the first code page
            out.append(case(long, b'\x8b\x03\x89\x0b\x90', base_regs(long), hooks, start=0x1ffd))
            # exceptions and stops
            for code in (b'\xcc', b'\xcd\x80', b'\xf4', b'\x0f\x0b', b'\x0f\x05', b'\x0f\x34', b'\xf1', b'\xce',
                         b'\x31\xc9\xf7\xf1', b'\x9c\x81\x0c\x24\x00\x01\x00\x00\x9d\x90\x90',
                         b'\x0f\x01\x0b', b'\x0f\x01\x03', b'\x0f\x00\xc0', b'\x0f\x01\xe0', b'\xe4\x10', b'\xec', b'\xe6\x10',
                         b'\x8e\xd8', b'\x8c\xd8', b'\x0f\xa0\x0f\xa1', b'\xca\x00\x00', b'\xcf', b'\xff\x1b', b'\xff\x2b'):
                out.append(case(long, b'\x90' + code + b'\x90', base_regs(long, {3: DATA + 0x800}), hooks))
    return out


# -------------------------------------------------------------------------------------------
# floating point, SSE4, BMI and system instructions with constructed operands
#
# These generators write their operands into a constant area at DATA+0x800 (pointed to by
# EBX/RBX) with MOV instructions, so that special values (zeros, denormals, infinities, NaNs,
# invalid x87 encodings, boundaries of the integer conversions) appear often. The x87 cases end
# with FNSAVE to DATA+0x1a00, which dumps the complete FPU state into memory; the SSE cases
# start from special xmm values and end with STMXCSR.

CONST = DATA + 0x800
DUMP = DATA + 0x1a00

F32S = [0, 0x80000000, 1, 0x80000001, 0x007fffff, 0x00800000, 0x80800000, 0x7f7fffff, 0xff7fffff, 0x7f800000,
        0xff800000, 0x7fc00000, 0xffc00000, 0x7f800001, 0xff800001, 0x7fa00000, 0x7fffffff, 0x3f800000,
        0xbf800000, 0x3f800001, 0x4b000000, 0x4b000001, 0x3effffff, 0x3f000000, 0xbf000000, 0x3fc00000,
        0x40200000, 0x4f000000, 0xcf000000, 0x4effffff, 0xcf000001, 0x5f000000, 0xdf000000, 0x5effffff,
        0x00400000, 0x40490fdb, 0x3eaaaaab, 0x7e800000, 0x01000000]
F64S = [0, 1 << 63, 1, (1 << 63) | 1, 0x000fffffffffffff, 0x0010000000000000, 0x7fefffffffffffff,
        0xffefffffffffffff, 0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000000, 0xfff8000000000000,
        0x7ff0000000000001, 0x7ff4000000000000, 0xfff0000000000001, 0x3ff0000000000000, 0xbff0000000000000,
        0x3ff0000000000001, 0x3fe0000000000000, 0x3fdfffffffffffff, 0x3ff8000000000000, 0x4004000000000000,
        0x41dfffffffc00000, 0x41e0000000000000, 0xc1e0000000000000, 0xc1e0000000200000, 0x43e0000000000000,
        0xc3e0000000000000, 0x43dfffffffffffff, 0x400921fb54442d18, 0x3fd5555555555555, 0x0008000000000000,
        0x36a0000000000000, 0x47efffffe0000000, 0x47effffff0000000, 0x3810000000000000, 0x380fffffffffffff]
F80S = [(0, 0), (0x8000, 0), (0x3fff, 1 << 63), (0xbfff, 1 << 63), (0, 1), (0x8000, 1), (0, (1 << 63) | 1),
        (0x3fff, 1 << 62), (0x4000, 0x4000000000000000), (0x7fff, 1 << 63), (0xffff, 1 << 63), (0x7fff, 0),
        (0x7fff, 0xc000000000000000), (0xffff, 0xc000000000000000), (0x7fff, 0xa000000000000000),
        (0x7fff, 0x8000000000000001), (0xffff, 0x8000000000000001), (0x7fff, 0x4000000000000000),
        (0x7ffe, (1 << 64) - 1), (0xfffe, (1 << 64) - 1), (1, 1 << 63), (0x8001, 1 << 63),
        (0x401d, 0xffffffff00000000), (0x401e, 1 << 63), (0xc01e, 1 << 63), (0xc01e, 0x8000000100000000),
        (0x401d, 0xfffffffe00000000), (0x403e, 1 << 63), (0xc03e, 1 << 63), (0x403d, (1 << 64) - 1),
        (0x400e, 0xfffe000000000000), (0x400d, 0xffff000000000000), (0xc00e, 1 << 63), (0x3ffe, 1 << 63),
        (0x3ffe, 0xc000000000000000), (0xbffe, 1 << 63), (0x4000, 0xc90fdaa22168c235), (0x3ffd, 0xaaaaaaaaaaaaaaab),
        (0x3c00, 0x8000000000000400), (0x3f80, 0x8000008000000000), (0x43fe, 0xffffffffffffffff),
        (0x3bcc, 1 << 63), (0x407f, 0xffffff0000000000), (0x4401, 0xdeadbeefcafef00d), (0x3c01, 0x8000000000000800),
        (0x4034, 0xde0b6b3a763fffff), (0x4037, 0x8ac7230489e7ffff)]
INTS32 = [0, 1, 0xffffffff, 0x80000000, 0x7fffffff, 2, 0xfffffffe, 0x7ffffffe, 0x1000001, 0xfeffffff]
INTS16 = [0, 1, 0xffff, 0x8000, 0x7fff, 0x7ffe, 0x8001, 12345]
FPUCS = [0x037f, 0x077f, 0x0b7f, 0x0f7f, 0x007f, 0x027f, 0x047f, 0x0c7f, 0x087f, 0x0e7f, 0x0372, 0x037e, 0x0360]
MXCSRS = [0x1f80, 0x3f80, 0x5f80, 0x7f80, 0x9f80, 0x1fc0, 0x9fc0, 0xbf80, 0xdfc0, 0xffc0, 0x0000, 0x1f9f]


# registers that the generated code may overwrite: not ESP, not the pointers EBX and ESI
SAFE_REGS = {False: [0, 1, 2, 5, 7], True: [0, 1, 2, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15]}


def rand_f32(rng):
    k = rng.random()
    if k < 0.5:
        return rng.choice(F32S)
    if k < 0.7:
        return rng.getrandbits(32)
    # moderate numbers with random rounding bits
    return (rng.getrandbits(1) << 31) | (rng.randint(0x60, 0x9f) << 23) | rng.getrandbits(23)


def rand_f64(rng):
    k = rng.random()
    if k < 0.5:
        return rng.choice(F64S)
    if k < 0.7:
        return rng.getrandbits(64)
    return (rng.getrandbits(1) << 63) | (rng.randint(0x3c0, 0x43f) << 52) | rng.getrandbits(52)


def rand_f80(rng):
    k = rng.random()
    if k < 0.45:
        return rng.choice(F80S)
    if k < 0.55:
        return rng.getrandbits(16), rng.getrandbits(64)
    if k < 0.7:
        # denormal and small
        return (rng.getrandbits(1) << 15) | rng.randint(0, 3), rng.getrandbits(64) >> rng.randint(0, 63)
    return (rng.getrandbits(1) << 15) | rng.randint(0x3f00, 0x4100), (1 << 63) | rng.getrandbits(63)


class Cw:
    """A writer of constants into the constant area and the instructions that use them."""

    def __init__(self, a: 'Asm'):
        self.a = a
        self.off = 0

    def alloc(self, n):
        o = self.off
        self.off += (n + 15) & ~15
        if self.off > 0x700:
            self.off = 0
            o = 0
        return o

    def put32(self, off, v):
        # mov dword [ebx+off], imm32
        self.a.emit(b'\xc7\x83' + struct.pack('<iI', off, v & 0xffffffff))

    def put16(self, off, v):
        self.a.emit(b'\x66\xc7\x83' + struct.pack('<iH', off, v & 0xffff))

    def const(self, data: bytes):
        o = self.alloc(len(data))
        k = 0
        while k + 4 <= len(data):
            self.put32(o + k, struct.unpack('<I', data[k:k + 4])[0])
            k += 4
        if k + 2 <= len(data):
            self.put16(o + k, struct.unpack('<H', data[k:k + 2])[0])
            k += 2
        if k < len(data):
            self.a.emit(b'\xc6\x83' + struct.pack('<iB', o + k, data[k]))
        return o

    def mem(self, opc: bytes, reg: int, off: int, prefix=b'', imm=b'', w=False):
        """An instruction with the memory operand [ebx+off]."""
        rx = rex(1 if w else 0, reg >> 3) if self.a.st.long else b''
        self.a.emit(prefix + rx + opc + bytes([0x80 | ((reg & 7) << 3) | 3]) + struct.pack('<i', off) + imm)


def fp_case(rng, long, code: Asm, hooks='all', xmm=None, fpu=True, extra=None):
    st = code.st
    regs = list(st.regs)
    regs[3] = CONST
    c = {
        'm': 64 if long else 32,
        'seed': rng.getrandbits(63),
        'regs': [F'{v:x}' for v in regs],
        'fl': F'{(rng.getrandbits(12) & 0x8d5) | 2:x}',
        'code': code.code.hex(),
        'hooks': hooks,
        'xmm': xmm if xmm is not None else [F'{rng.getrandbits(128):x}' for _ in range(16 if long else 8)],
    }
    if fpu:
        c['fpu'] = True
    if extra:
        c.update(extra)
    return c


def new_st(rng, long):
    st = St(rng, long)
    # EBX is the constant pointer, ESI the dump pointer; neither is a random pointer
    st.ptrs = [r for r in st.ptrs if r not in (3, 6)] or [7]
    for r in st.ptrs:
        st.regs[r] = DATA + rng.randint(0x200, 0x600)
    if st.small in (3, 6):
        st.small = None
    st.regs[3] = CONST
    return st


def x87_dump(a: Asm):
    if a.st.long:
        a.emit(b'\x48\xc7\xc6' + struct.pack('<I', DUMP))
    else:
        a.emit(b'\xbe' + struct.pack('<I', DUMP))
    a.emit(b'\xdd\x36')


X87_MEMOPS = [(0xd8, r) for r in range(8)] + [(0xdc, r) for r in range(8)] + [(0xda, r) for r in range(8)] + \
    [(0xde, r) for r in range(8)]


def gen_fp_x87(rng, long):
    st = new_st(rng, long)
    a = Asm(st)
    cw = Cw(a)
    if rng.random() < 0.6:
        a.emit(b'\xdb\xe3')  # fninit
    if rng.random() < 0.5:
        o = cw.const(struct.pack('<H', rng.choice(FPUCS) if rng.random() < 0.85 else rng.getrandbits(16)))
        cw.mem(b'\xd9', 5, o)  # fldcw
    if rng.random() < 0.2:
        o = cw.const(struct.pack('<I', rng.choice(MXCSRS)))
        cw.mem(b'\x0f\xae', 2, o)  # ldmxcsr: FZ reaches the x87 status
    depth = 0
    for _ in range(rng.randint(1, 3)):
        k = rng.random()
        if k < 0.4:
            se, m = rand_f80(rng)
            cw.mem(b'\xdb', 5, cw.const(struct.pack('<QH', m, se)))
        elif k < 0.6:
            cw.mem(b'\xdd', 0, cw.const(struct.pack('<Q', rand_f64(rng))))
        elif k < 0.75:
            cw.mem(b'\xd9', 0, cw.const(struct.pack('<I', rand_f32(rng))))
        elif k < 0.85:
            cw.mem(b'\xdb', 0, cw.const(struct.pack('<I', rng.choice(INTS32))))
        elif k < 0.9:
            cw.mem(b'\xdf', 0, cw.const(struct.pack('<H', rng.choice(INTS16))))
        elif k < 0.95:
            cw.mem(b'\xdf', 5, cw.const(struct.pack('<Q', rng.getrandbits(64))))
        else:
            a.emit(rng.choice([b'\xd9\xe8', b'\xd9\xeb', b'\xd9\xee', b'\xd9\xe9', b'\xd9\xec']))
        depth += 1
    for _ in range(rng.randint(1, 4)):
        k = rng.random()
        if k < 0.3:
            opc, r = rng.choice(X87_MEMOPS)
            if opc in (0xd8, 0xda):
                data = struct.pack('<I', rand_f32(rng) if opc == 0xd8 else rng.choice(INTS32))
            elif opc == 0xdc:
                data = struct.pack('<Q', rand_f64(rng))
            else:
                data = struct.pack('<H', rng.choice(INTS16))
            cw.mem(bytes([opc]), r, cw.const(data))
        elif k < 0.55:
            i = rng.randrange(8)
            opc = rng.choice([0xd8, 0xdc, 0xde, 0xd8, 0xdc])
            r = rng.randrange(8)
            a.emit(bytes([opc, 0xc0 | (r << 3) | i]))
        elif k < 0.7:
            i = rng.randrange(8)
            a.emit(rng.choice([b'\xda\xe9', b'\xde\xd9', b'\xd9\xe4', b'\xd9\xe5', bytes([0xdb, 0xe8 | i]),
                               bytes([0xdb, 0xf0 | i]), bytes([0xdf, 0xe8 | i]), bytes([0xdf, 0xf0 | i]),
                               bytes([0xdd, 0xe0 | i]), bytes([0xdd, 0xe8 | i]), bytes([0xd8, 0xd0 | i]),
                               bytes([0xd8, 0xd8 | i])]))
            if rng.random() < 0.5:
                a.emit(b'\x9c')  # pushf: the flags of fcomi
            if rng.random() < 0.5:
                a.emit(b'\xdf\xe0')  # fnstsw ax
        elif k < 0.85:
            a.emit(rng.choice([b'\xd9\xfa', b'\xd9\xfc', b'\xd9\xfd', b'\xd9\xf4', b'\xd9\xf8', b'\xd9\xf5',
                               b'\xd9\xe0', b'\xd9\xe1', b'\xd9\xf0', b'\xd9\xf1', b'\xd9\xf2', b'\xd9\xf3',
                               b'\xd9\xf9', b'\xd9\xfe', b'\xd9\xff', b'\xd9\xfb', b'\xd9\xc9', b'\xd9\xfa']))
        else:
            # stores and integer conversions
            o = cw.alloc(16)
            opc, r = rng.choice([(0xd9, 2), (0xd9, 3), (0xdd, 2), (0xdd, 3), (0xdb, 7), (0xdb, 2), (0xdb, 3),
                                 (0xdb, 1), (0xdf, 2), (0xdf, 3), (0xdf, 1), (0xdd, 1), (0xdf, 7), (0xdf, 6),
                                 (0xdf, 4)])
            cw.mem(bytes([opc]), r, o)
    x87_dump(a)
    return a


SSE_FP_OPS = [0x51, 0x52, 0x53, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0xc2, 0x2e, 0x2f, 0xe6, 0x7c,
              0x7d, 0xd0, 0x2a, 0x2c, 0x2d]


def sse_fp_xmm(rng, long):
    out = []
    for _ in range(16 if long else 8):
        k = rng.random()
        if k < 0.45:
            v = sum(rand_f32(rng) << (32 * j) for j in range(4))
        elif k < 0.9:
            v = rand_f64(rng) | (rand_f64(rng) << 64)
        else:
            v = rng.getrandbits(128)
        out.append(F'{v:x}')
    return out


def gen_fp_sse(rng, long):
    st = new_st(rng, long)
    a = Asm(st)
    cw = Cw(a)
    nx = 16 if long else 8
    if rng.random() < 0.6:
        o = cw.const(struct.pack('<I', rng.choice(MXCSRS)))
        cw.mem(b'\x0f\xae', 2, o)
    for _ in range(rng.randint(1, 5)):
        b = rng.choice(SSE_FP_OPS)
        pre = rng.choice([b'', b'\x66', b'\xf3', b'\xf2'])
        reg = rng.randrange(nx)
        imm = bytes([rng.choice([0, 1, 2, 3, 4, 5, 6, 7, 7, 8, rng.getrandbits(8)])]) if b == 0xc2 else b''
        w = long and rng.random() < 0.4
        if b in (0x2a, 0x2c, 0x2d) and pre in (b'\xf3', b'\xf2'):
            # conversions between xmm and general registers
            if b == 0x2a:
                if rng.random() < 0.5:
                    v = rng.choice(INTS32 + [rng.getrandbits(64), 1 << 63, (1 << 63) - 1, (1 << 53) + 1])
                    cw.mem(b'\x0f\x2a', reg, cw.const(struct.pack('<Q', v & ((1 << 64) - 1))), pre, w=w)
                else:
                    a.insn(pre, b'\x0f\x2a', reg & 7 if not long else reg, False, w=w)
            else:
                if rng.random() < 0.5:
                    data = struct.pack('<Q', rand_f64(rng)) if pre == b'\xf2' else struct.pack('<I', rand_f32(rng))
                    cw.mem(bytes([0x0f, b]), rng.choice(SAFE_REGS[long]), cw.const(data), pre, w=w)
                else:
                    a.insn(pre, bytes([0x0f, b]), rng.choice(SAFE_REGS[long]), False, w=w)
            continue
        if rng.random() < 0.35:
            sz = 16
            if b in (0x51, 0x52, 0x53, 0x58, 0x59, 0x5a, 0x5c, 0x5d, 0x5e, 0x5f, 0xc2):
                sz = 4 if pre == b'\xf3' else 8 if pre == b'\xf2' else 16
            if b in (0x2e, 0x2f):
                sz = 4 if pre == b'' else 8
            if sz == 4:
                data = struct.pack('<I', rand_f32(rng))
            elif sz == 8:
                data = struct.pack('<Q', rand_f64(rng))
            elif rng.random() < 0.5:
                data = b''.join(struct.pack('<I', rand_f32(rng)) for _ in range(4))
            else:
                data = struct.pack('<QQ', rand_f64(rng), rand_f64(rng))
            cw.mem(bytes([0x0f, b]), reg, cw.const(data), pre, imm)
        else:
            a.insn(pre, bytes([0x0f, b]), reg, False, imm, rm=rng.randrange(nx))
        if b in (0x2e, 0x2f) and rng.random() < 0.5:
            a.emit(b'\x9c')
    # MXCSR never receives exception flags in QEMU 5.0
    cw.mem(b'\x0f\xae', 3, cw.alloc(4))
    return a


SSE4_38 = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x1c, 0x1d, 0x1e]
SSE4_38X = [0x10, 0x14, 0x15, 0x17, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x28, 0x29, 0x2a, 0x2b, 0x30, 0x31,
            0x32, 0x33, 0x34, 0x35, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40, 0x41, 0xdb, 0xdc,
            0xdd, 0xde, 0xdf]
SSE4_3A = [0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x14, 0x15, 0x16, 0x17, 0x20, 0x21, 0x22, 0x40,
           0x41, 0x42, 0x44, 0x60, 0x61, 0x62, 0x63, 0xdf]


def gen_sse4(rng, long):
    st = new_st(rng, long)
    for r in (0, 2):
        # a length of 0x80000000 for pcmpestri/m makes unicorn crash
        if st.regs[r] & 0xffffffff == 0x80000000:
            st.regs[r] ^= 1
    a = Asm(st)
    cw = Cw(a)
    nx = 16 if long else 8
    for _ in range(rng.randint(1, 5)):
        k = rng.random()
        if k < 0.1:
            # lengths of pcmpestri/m
            # (a length of 0x80000000 makes unicorn crash, see temp/bugs/emulator2.md)
            a.emit(bytes([0xb8]) + struct.pack('<I', rng.choice([0, 1, 5, 8, 15, 16, 17, 0xffffffff, 0xfffffff8,
                                                               0x80000001, rng.getrandbits(31)])))
            a.emit(bytes([0xba]) + struct.pack('<I', rng.choice([0, 3, 7, 8, 16, 0xfffffff0, rng.getrandbits(5)])))
            continue
        if k < 0.3:
            op = rng.choice(SSE4_38)
            three = False
            pre = rng.choice([b'', b'\x66', b'\x66'])
        elif k < 0.6:
            op = rng.choice(SSE4_38X)
            three = False
            pre = b'\x66'
        else:
            op = rng.choice(SSE4_3A)
            three = True
            pre = b'\x66' if op != 0x0f or rng.random() < 0.7 else b''
        opc = b'\x0f' + (b'\x3a' if three else b'\x38') + bytes([op])
        imm = b''
        if three:
            imm = bytes([rng.choice([0, 1, 2, 3, 4, 5, 8, 0x0c, 0x10, 0x11, 0x18, 0x1a, 0x3a, 0x40, 0x44, 0x48,
                                     0x4c, 0x70, 0xf1, rng.getrandbits(8)])])
        is_mmx = pre == b''
        if is_mmx and long and rng.random() < 0.3:
            # QEMU's MMX registers 8 to 15 through REX.R
            reg = rng.randrange(8, 16)
        else:
            reg = rng.randrange(8 if is_mmx else nx)
        w = long and rng.random() < 0.3
        if rng.random() < 0.35 and not (three and op in (0x14, 0x15, 0x16, 0x17) and rng.random() < 0.5):
            data = bytes(rng.getrandbits(8) for _ in range(16))
            if rng.random() < 0.4:
                data = bytes(rng.choice([0, 0, 0x41, 0x61, 0x7f, 0x80, 0xff]) for _ in range(16))
            cw.mem(opc, reg, cw.const(data), pre, imm, w=w)
        else:
            rmv = rng.randrange(8 if is_mmx else nx)
            if three and op in (0x14, 0x15, 0x16, 0x17, 0x20, 0x22):
                rmv = rng.choice([1, 5, 7] + ([9, 12] if long else []))
            a.insn(pre, opc, reg, False, imm, w=w, rm=rmv)
        if (op == 0x17 and not three) or (three and op in (0x60, 0x61, 0x62, 0x63)):
            if rng.random() < 0.6:
                a.emit(b'\x9c')
    if long and rng.random() < 0.5:
        # observe the state behind MMX registers 8, 9 and 12
        x87_dump(a)
        cw.mem(b'\x0f\xae', 3, cw.alloc(4))
    return a


def vex(long, map_, pp, vvvv, rex_r=0, rex_b=0, w=0, l=0):
    if not long:
        rex_r = 0
    b1 = ((1 - rex_r) << 7) | (1 << 6) | ((1 - rex_b) << 5) | map_
    b2 = (w << 7) | ((~vvvv & 0xf) << 3) | (l << 2) | pp
    return bytes([0xc4, b1, b2])


BMI_OPS = [(2, 0, 0xf2), (2, 0, 0xf7), (2, 0, 0xf5), (2, 3, 0xf6), (2, 3, 0xf5), (2, 2, 0xf5), (2, 1, 0xf7),
           (2, 2, 0xf7), (2, 3, 0xf7), (2, 0, 0xf3), (2, 1, 0xf3), (3, 3, 0xf0), (2, 1, 0xf6), (2, 2, 0xf6),
           (2, 0, 0xf0), (2, 0, 0xf1), (2, 3, 0xf0), (2, 3, 0xf1), (1, 0, 0x58)]


def gen_bmi(rng, long):
    st = new_st(rng, long)
    a = Asm(st)
    cw = Cw(a)
    n = 16 if long else 8
    for _ in range(rng.randint(1, 5)):
        map_, pp, op = rng.choice(BMI_OPS)
        vvvv = rng.choice(SAFE_REGS[True]) if (long or rng.random() < 0.3) else rng.choice(SAFE_REGS[False])
        reg = rng.choice(SAFE_REGS[long])
        w = 1 if long and rng.random() < 0.5 else 0
        l = 1 if rng.random() < 0.05 else 0
        modreg = rng.choice([1, 1, 1, 2, 3]) if op == 0xf3 else reg
        if op == 0xf3 and rng.random() < 0.1:
            modreg = rng.randrange(8)
        imm = bytes([rng.getrandbits(8)]) if map_ == 3 else b''
        if rng.random() < 0.3:
            data = struct.pack('<Q', rng.choice([0, 1, 0xffffffffffffffff, 0x8000000000000000, rng.getrandbits(64),
                                                 rng.getrandbits(64) & 0xf0f0f0f0f0f0f0f0]))
            o = cw.const(data)
            a.emit(vex(long, map_, pp, vvvv, modreg >> 3, 0, w, l) + bytes([op, 0x80 | ((modreg & 7) << 3) | 3]) +
                   struct.pack('<i', o) + imm)
        else:
            rm = rng.randrange(n)
            a.emit(vex(long, map_, pp, vvvv, modreg >> 3, rm >> 3, w, l) +
                   bytes([op, 0xc0 | ((modreg & 7) << 3) | (rm & 7)]) + imm)
        if rng.random() < 0.3:
            # the control values of bextr and bzhi
            r = rng.randrange(n)
            a.emit((rex(0, 0, 0, r >> 3) if long else b'') + bytes([0xb8 | (r & 7)]) +
                   struct.pack('<I', rng.choice([0x0000, 0x0804, 0x1f00, 0x2000, 0x2010, 0x3f3f, 0x4000, 0x0020,
                                                 0x001f, 0x0040, 0xffff, rng.getrandbits(16)])))
    return a


def gen_sys(rng, long):
    st = new_st(rng, long)
    a = Asm(st)
    cw = Cw(a)
    n = 16 if long else 8
    k = rng.random()
    if k < 0.15:
        # control registers: reads, writes of CR2, CR3, CR4, CR8, CR0 with TS/EM/MP
        r = rng.choice(SAFE_REGS[long])
        a.emit((rex(1, 0, 0, r >> 3) if long else b'') + bytes([0xb8 | (r & 7)]) +
               (struct.pack('<Q', rng.getrandbits(64)) if long else struct.pack('<I', rng.getrandbits(32))))
        cr = rng.choice([0, 2, 3, 4, 8, 0, 4])
        if cr == 0 and rng.random() < 0.8:
            # keep protected mode without paging most of the time
            v = (rng.getrandbits(32) & 0x7fffffff) | 1
            a.emit((rex(0, 0, 0, r >> 3) if long else b'') + bytes([0xb8 | (r & 7)]) + struct.pack('<I', v))
        if long:
            a.emit(bytes([0x48 | (4 if cr == 8 else 0) | (r >> 3)]) + b'\x0f\x22' + bytes([0xc0 | ((cr & 7) << 3) | (r & 7)]))
        else:
            a.emit((b'\xf0' if cr == 8 else b'') + b'\x0f\x22' + bytes([0xc0 | ((cr & 7) << 3) | (r & 7)]))
        a.emit(b'\x0f\x20' + bytes([0xc0 | (rng.choice([0, 2, 3, 4]) << 3) | rng.choice(SAFE_REGS[False])]))
    elif k < 0.3:
        # debug registers
        r = rng.choice(SAFE_REGS[False])
        a.emit(bytes([0xb8 | r]) + struct.pack('<I', rng.getrandbits(32)))
        dr = rng.randrange(8)
        a.emit(b'\x0f\x23' + bytes([0xc0 | (dr << 3) | r]))
        a.emit(b'\x0f\x21' + bytes([0xc0 | (rng.randrange(8) << 3) | rng.choice(SAFE_REGS[False])]))
        if rng.random() < 0.5:
            # a breakpoint on one of the instructions that follow, enabled or not; watchpoints
            dr = rng.randrange(4)
            target = a.pc + 5 + 3 + 5 + 3 + rng.randint(0, 4)
            if rng.random() < 0.3:
                target = DATA + rng.choice([0x300, 0x800])
            a.emit(b'\xb8' + struct.pack('<I', target) + b'\x0f\x23' + bytes([0xc0 | (dr << 3)]))
            dr7 = rng.choice([1, 2, 3, 0xff, 0, 4, 0x55]) << (2 * dr) & 0xff
            dr7 |= rng.choice([0, 0, 1, 3, 2]) << (16 + 4 * dr) | rng.randrange(4) << (18 + 4 * dr)
            a.emit(b'\xb8' + struct.pack('<I', dr7) + b'\x0f\x23\xf8')
            a.emit(b'\x90\x40\x90\x41\x90\x89\x03\x8b\x03\x90')
    elif k < 0.45:
        # descriptor tables: sgdt/sidt, lgdt/lidt of a table with limit 0, selectors
        if rng.random() < 0.5:
            data = struct.pack('<HQ', rng.choice([0, 0, 0, 0, 7, 0xffff]), rng.getrandbits(32))
            cw.mem(b'\x0f\x01', rng.choice([2, 3]), cw.const(data[:10]), rng.choice([b'', b'\x66']))
        cw.mem(b'\x0f\x01', rng.choice([0, 1]), cw.alloc(16), rng.choice([b'', b'\x66']))
        r = rng.choice(SAFE_REGS[False])
        a.emit(b'\x66' + bytes([0xb8 | r]) + struct.pack('<H', rng.choice([0, 1, 2, 3, 4, 8, 0x13, rng.getrandbits(16)])))
        if rng.random() < 0.5:
            a.emit(b'\x0f\x00' + bytes([0xc0 | (rng.randrange(6) << 3) | r]))
        else:
            a.emit(rng.choice([b'\x0f\x02', b'\x0f\x03']) + bytes([0xc0 | (rng.choice(SAFE_REGS[False]) << 3) | r]))
        a.emit(b'\x0f\x00' + bytes([0xc0 | (rng.randrange(2) << 3) | rng.choice(SAFE_REGS[False])]))
        a.emit(b'\x9c')
    elif k < 0.55:
        # smsw, lmsw, xgetbv, xsetbv, swapgs, invlpg, rdrand, rdseed
        opts = [b'\x0f\x01\xe0', b'\x0f\x01\xf0', b'\x31\xc9\x0f\x01\xd0', b'\xb9\x01\x00\x00\x00\x0f\x01\xd0',
                b'\x31\xc9\xb8\x03\x00\x00\x00\x31\xd2\x0f\x01\xd1', b'\x31\xc9\xb8\x07\x00\x00\x00\x31\xd2\x0f\x01\xd1',
                b'\x31\xc9\xb8\x02\x00\x00\x00\x31\xd2\x0f\x01\xd1', b'\x0f\x01\x3b', b'\x0f\xc7\xf0', b'\x66\x0f\xc7\xf1',
                b'\x0f\xc7\xfa', b'\x0f\x01\xc8', b'\x0f\x01\xca', b'\x0f\x01\xee', b'\x0f\x01\xd8', b'\xf1']
        if long:
            opts += [b'\x48\x0f\xc7\xf3', b'\x0f\x01\xf8', b'\x49\x0f\xc7\xf1']
        for _ in range(rng.randint(1, 3)):
            a.emit(rng.choice(opts))
        a.emit(b'\x9c')
    elif k < 0.75:
        # xsave, xsaveopt, xrstor, fxsave, fxrstor with aligned and unaligned areas
        base = DATA + rng.choice([0x400, 0x440, 0x410, 0x404, 0x800])
        if long:
            a.emit(b'\x48\xc7\xc6' + struct.pack('<I', base))
        else:
            a.emit(b'\xbe' + struct.pack('<I', base))
        a.emit(b'\xb8' + struct.pack('<I', rng.choice([0, 1, 2, 3, 7, 0xffffffff])) + b'\x31\xd2')
        if rng.random() < 0.5:
            a.emit(b'\xd9\xeb\xd9\xe8')  # fldpi, fld1
        for _ in range(rng.randint(1, 3)):
            op = rng.choice([0, 1, 4, 5, 6, 4, 0])
            w = b'\x48' if long and rng.random() < 0.3 else b''
            if op in (1, 5) and rng.random() < 0.5:
                # a header that xrstor accepts
                a.emit(b'\xc7\x86' + struct.pack('<iI', 512, rng.choice([0, 1, 2, 3, 4])) +
                       b'\xc7\x86' + struct.pack('<iI', 516, 0) + b'\xc7\x86' + struct.pack('<iI', 520, 0))
            a.emit(w + b'\x0f\xae' + bytes([(op << 3) | 6]))
        x87_dump(a)
    elif k < 0.85:
        # maskmovq / maskmovdqu
        r = rng.randrange(8)
        a.emit((b'\x48' if long else b'') + b'\xc7\xc7' + struct.pack('<I', DATA + rng.choice([0x300, 0xffa, 0x1ff8])))
        pre = rng.choice([b'', b'\x66'])
        a.emit(rng.choice([b'', b'\x67']) + pre + b'\x0f\xf7' + bytes([0xc0 | (rng.randrange(8) << 3) | r]))
    else:
        # EM/TS/MP in CR0 and the x87, MMX and SSE instructions after them
        bits = rng.choice([0x2, 0x4, 0x8, 0xa, 0xc, 0x6, 0xe, 0x0])
        a.emit(b'\xb8' + struct.pack('<I', 0x11 | bits) + b'\x0f\x22\xc0')
        a.emit(rng.choice([b'\xd9\xe8', b'\x9b', b'\x0f\x77', b'\x0f\x58\xc1', b'\x0f\xfc\xc1', b'\x0f\xae\x1b',
                           b'\x0f\xae\x03', b'\x0f\x06', b'\xdb\xe3', b'\x66\x0f\x38\x00\xc1']))
        a.emit(b'\x90')
    return a


def ext_batch(kind, count, seed):
    rng = random.Random(seed)
    gens = {'fpx87': gen_fp_x87, 'fpsse': gen_fp_sse, 'sse4': gen_sse4, 'bmi': gen_bmi, 'sys': gen_sys}
    for k in range(count):
        long = k % 2 == 1
        hooks = 'all' if k % 5 else rng.choice(['err', 'none'])
        a = gens[kind](rng, long)
        xmm = sse_fp_xmm(rng, long) if kind == 'fpsse' else None
        extra = {'sys': True} if kind == 'sys' else None
        if kind == 'sys':
            extra['count'] = 64
        yield fp_case(rng, long, a, hooks, xmm=xmm, extra=extra)


def write(name: str, cases):
    ROOT.mkdir(parents=True, exist_ok=True)
    path = ROOT / F'emu_{name}.jsonl'
    n = 0
    with open(path, 'w', encoding='utf8', newline='\n') as stream:
        for c in cases:
            stream.write(json.dumps(run_case(c), separators=(',', ':')))
            stream.write('\n')
            n += 1
            if n % 100 == 0:
                # engines hold large code buffers and are freed by the cycle collector only
                gc.collect()
    print(F'{path.name}: {n} cases, {path.stat().st_size} bytes')


def main():
    quick = '--quick' in sys.argv
    only = None
    for arg in sys.argv[1:]:
        if arg.startswith('--only='):
            only = set(arg[7:].split(','))
    scale = 10 if quick else 1
    rng = random.Random(0x5EED)

    def want(name):
        return only is None or name in only

    def batch(kind, count, lo, hi, modes=(False, True)):
        for k in range(count // scale):
            long = modes[k % len(modes)]
            hooks = 'all' if k % 4 else rng.choice(['err', 'none'])
            yield make_case(rng, kind, long, rng.randint(lo, hi), hooks)

    if only is None or only & {'alu', 'mov', 'flow', 'sse', 'x87', 'sweep32', 'sweep64a', 'sweep64b', 'special'}:
        # these files share one random sequence: all of them are generated, the wanted ones written
        def out(name, cases):
            if want(name):
                write(name, cases)
            else:
                for _ in cases:
                    pass
        out('alu', batch('alu', 9000, 1, 10))
        out('mov', batch('mov', 9000, 1, 8))
        out('flow', batch('flow', 7000, 2, 8))
        out('sse', batch('sse', 7000, 1, 6))
        out('x87', batch('x87', 5000, 1, 8))
        out('sweep32', sweep_cases(rng, (False,)))
        cases = list(sweep_cases(rng, (True,)))
        out('sweep64a', cases[:len(cases) // 2])
        out('sweep64b', cases[len(cases) // 2:])
        out('special', special_cases(rng))
    # the extensions have a random sequence each
    for name, count, seed in (('fpx87a', 4000, 0xF8701), ('fpx87b', 4000, 0xF8702), ('fpssea', 4500, 0x55E01),
                              ('fpsseb', 4500, 0x55E02), ('sse4', 5000, 0x55E04), ('bmi', 5500, 0xB3101),
                              ('sys', 5000, 0x5A500)):
        if want(name):
            kind = name.rstrip('ab')
            write(name, ext_batch(kind, count // scale, seed))


if __name__ == '__main__':
    main()
