//! The three byte opcode maps 0F 38 and 0F 3A after `gen_sse` and `ops_sse.h` of QEMU 5.0:
//! SSSE3, SSE4.1, SSE4.2, AES-NI and PCLMULQDQ, the BMI1/BMI2 instructions under a VEX prefix,
//! and the MMX forms whose destination register comes with REX.R.
//!
//! QEMU indexes the MMX registers of these instructions with REX.R, so registers 8 to 15 lie
//! beyond the x87 registers in its CPU state: 8 holds `fpop`, `fpcs`, `fpds` and padding, 9 is
//! `fpdp`, 10 the significand of the temporary `ft0`, 11 the bytes of `mmx_status`, 12 MXCSR
//! with padding (a write does not update the SSE rounding mode), 13 the high half of xmm0, and
//! 14 and 15 parts of the AVX state of register 0 that no instruction of the CPU model can see.

use super::decode::*;
use super::exec::{not_implemented, Exc, Flow, X, R};
use super::flags::{CcOp, CC_C, CC_O, CC_S, CC_Z};
use super::softfloat as sf;
use super::sse_fp::{l, q, set_l, set_q, V};
use crate::emulator::uc::Host;

fn b(v: &V, i: usize) -> u8 {
    v[i]
}
fn w(v: &V, i: usize) -> u16 {
    u16::from_le_bytes([v[2 * i], v[2 * i + 1]])
}
fn set_w(v: &mut V, i: usize, x: u16) {
    v[2 * i..2 * i + 2].copy_from_slice(&x.to_le_bytes());
}
fn satsw(x: i32) -> u16 {
    x.clamp(-32768, 32767) as i16 as u16
}
fn satuw(x: i32) -> u16 {
    x.clamp(0, 65535) as u16
}

/// Whether QEMU's tables for the three byte opcodes (`sse_op_table6` for 0F 38 and
/// `sse_op_table7` for 0F 3A) have an entry for the opcode and prefix (0: none, 1: 66). The
/// features of the CPU model (SSSE3, SSE4.1, SSE4.2, PCLMUL, AES) are all present.
pub fn exists3(three: bool, op: u8, b1: u8) -> bool {
    if b1 >= 2 {
        return false;
    }
    if three {
        match op {
            0x0f => true,
            0x08..=0x0e | 0x14..=0x17 | 0x20..=0x22 | 0x40..=0x42 | 0x44 | 0x60..=0x63 | 0xdf => b1 == 1,
            _ => false,
        }
    } else {
        match op {
            0x00..=0x0b | 0x1c..=0x1e => true,
            0x10 | 0x14 | 0x15 | 0x17 | 0x20..=0x25 | 0x28..=0x2b | 0x30..=0x35 | 0x37..=0x41 | 0xdb..=0xdf => b1 == 1,
            _ => false,
        }
    }
}

/// Whether the integer instructions at 0F 38 F0-FF and 0F 3A F0-FF (reached with an F2 prefix)
/// pass the checks before their operand is read: MOVBE and CRC32, and BMI1/BMI2 with a VEX
/// prefix. ADX is not in the CPU model.
pub fn fx_valid(three: bool, op: u8, b1: u8, vex: bool) -> bool {
    let key = (b1 as u16) << 8 | op as u16;
    if three {
        return key == 0x3f0 && vex;
    }
    match key {
        0x0f0 | 0x0f1 | 0x1f0 | 0x1f1 | 0x3f0 | 0x3f1 => true,
        0x0f2 | 0x0f7 | 0x0f5 | 0x3f6 | 0x3f5 | 0x2f5 | 0x1f7 | 0x2f7 | 0x3f7 | 0x0f3 | 0x1f3 | 0x2f3 | 0x3f3 => vex,
        _ => false,
    }
}

// ------------------------------------------------------------------------------------------
// AES

struct Aes {
    sbox: [u8; 256],
    isbox: [u8; 256],
}

fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn aes() -> &'static Aes {
    static T: std::sync::OnceLock<Aes> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        let mut sbox = [0u8; 256];
        let mut isbox = [0u8; 256];
        for x in 0..256usize {
            // multiplicative inverse in GF(2^8), then the affine transformation
            let inv = if x == 0 { 0 } else { (1..=255u8).find(|&y| gmul(x as u8, y) == 1).unwrap() };
            let mut s = inv;
            let mut r = inv;
            for _ in 0..4 {
                r = r.rotate_left(1);
                s ^= r;
            }
            s ^= 0x63;
            sbox[x] = s;
            isbox[s as usize] = x as u8;
        }
        Aes { sbox, isbox }
    })
}

const SHIFTS: [usize; 16] = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11];
const ISHIFTS: [usize; 16] = [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3];

fn mix_column(c: [u8; 4]) -> [u8; 4] {
    [
        gmul(c[0], 2) ^ gmul(c[1], 3) ^ c[2] ^ c[3],
        c[0] ^ gmul(c[1], 2) ^ gmul(c[2], 3) ^ c[3],
        c[0] ^ c[1] ^ gmul(c[2], 2) ^ gmul(c[3], 3),
        gmul(c[0], 3) ^ c[1] ^ c[2] ^ gmul(c[3], 2),
    ]
}

fn inv_mix_column(c: [u8; 4]) -> [u8; 4] {
    [
        gmul(c[0], 14) ^ gmul(c[1], 11) ^ gmul(c[2], 13) ^ gmul(c[3], 9),
        gmul(c[0], 9) ^ gmul(c[1], 14) ^ gmul(c[2], 11) ^ gmul(c[3], 13),
        gmul(c[0], 13) ^ gmul(c[1], 9) ^ gmul(c[2], 14) ^ gmul(c[3], 11),
        gmul(c[0], 11) ^ gmul(c[1], 13) ^ gmul(c[2], 9) ^ gmul(c[3], 14),
    ]
}

fn aes_round(st: &V, rk: &V, enc: bool, last: bool) -> V {
    let t = aes();
    let mut x = [0u8; 16];
    for i in 0..16 {
        x[i] = if enc { t.sbox[st[SHIFTS[i]] as usize] } else { t.isbox[st[ISHIFTS[i]] as usize] };
    }
    if !last {
        for c in 0..4 {
            let col = [x[4 * c], x[4 * c + 1], x[4 * c + 2], x[4 * c + 3]];
            let m = if enc { mix_column(col) } else { inv_mix_column(col) };
            x[4 * c..4 * c + 4].copy_from_slice(&m);
        }
    }
    for i in 0..16 {
        x[i] ^= rk[i];
    }
    x
}

// ------------------------------------------------------------------------------------------
// PCMPxSTRx

fn pcmp_val(r: &V, ctrl: u8, i: usize) -> i32 {
    match ctrl & 3 {
        0 => b(r, i) as i32,
        1 => w(r, i) as i32,
        2 => b(r, i) as i8 as i32,
        _ => w(r, i) as i16 as i32,
    }
}

fn pcmp_ilen(r: &V, ctrl: u8) -> i32 {
    let mut val = 0;
    if ctrl & 1 != 0 {
        while val < 8 && w(r, val) != 0 {
            val += 1;
        }
    } else {
        while val < 16 && r[val] != 0 {
            val += 1;
        }
    }
    val as i32
}

fn pcmp_elen(regval: u64, ctrl: u8) -> i32 {
    // `abs1` takes an int, so the register is truncated to 32 bits even with REX.W
    let val = (regval as u32 as i32).wrapping_abs();
    if ctrl & 1 != 0 {
        if val > 8 {
            return 8;
        }
    } else if val > 16 {
        return 16;
    }
    val
}

fn shl32(x: u32, n: i32) -> u32 {
    x.wrapping_shl(n as u32)
}

/// `pcmpxstrx`: the result mask and the flags.
fn pcmpxstrx(d: &V, s: &V, ctrl: u8, valids: i32, validd: i32) -> (u32, u64) {
    let mut res: u32 = 0;
    let upper: i32 = if ctrl & 1 != 0 { 7 } else { 15 };
    let valids = valids - 1;
    let validd = validd - 1;
    let mut cc = (if valids < upper { CC_Z } else { 0 }) | (if validd < upper { CC_S } else { 0 });
    let val = |r: &V, i: i32| pcmp_val(r, ctrl, i as usize);
    match (ctrl >> 2) & 3 {
        0 => {
            let mut j = valids;
            while j >= 0 {
                res <<= 1;
                let v = val(s, j);
                let mut i = validd;
                while i >= 0 {
                    res |= (v == val(d, i)) as u32;
                    i -= 1;
                }
                j -= 1;
            }
        }
        1 => {
            let mut j = valids;
            while j >= 0 {
                res <<= 1;
                let v = val(s, j);
                let mut i = (validd - 1) | 1;
                while i >= 0 {
                    res |= (val(d, i) >= v && val(d, i - 1) <= v) as u32;
                    i -= 2;
                }
                j -= 1;
            }
        }
        2 => {
            let mx = valids.max(validd);
            let mn = valids.min(validd);
            res = shl32(1, upper - mx).wrapping_sub(1);
            res = shl32(res, mx - mn);
            let mut i = mn;
            while i >= 0 {
                res <<= 1;
                let v = val(s, i);
                res |= (v == val(d, i)) as u32;
                i -= 1;
            }
        }
        _ => {
            if validd == -1 {
                res = shl32(2, upper).wrapping_sub(1);
            } else {
                let mut j = valids - validd;
                while j >= 0 {
                    res <<= 1;
                    let mut v = 1u32;
                    let mut i = validd;
                    while i >= 0 {
                        v &= (val(s, i + j) == val(d, i)) as u32;
                        i -= 1;
                    }
                    res |= v;
                    j -= 1;
                }
            }
        }
    }
    match (ctrl >> 4) & 3 {
        1 => res ^= shl32(2, upper).wrapping_sub(1),
        3 => res ^= shl32(1, valids + 1).wrapping_sub(1),
        _ => {}
    }
    if res != 0 {
        cc |= CC_C;
    }
    if res & 1 != 0 {
        cc |= CC_O;
    }
    (res, cc)
}

fn pdep(src: u64, mut mask: u64) -> u64 {
    let mut dest = 0u64;
    let mut i = 0;
    while mask != 0 {
        let o = mask.trailing_zeros();
        mask &= mask - 1;
        dest |= ((src >> i) & 1) << o;
        i += 1;
    }
    dest
}

fn pext(src: u64, mut mask: u64) -> u64 {
    let mut dest = 0u64;
    let mut o = 0;
    while mask != 0 {
        let i = mask.trailing_zeros();
        mask &= mask - 1;
        dest |= ((src >> i) & 1) << o;
        o += 1;
    }
    dest
}

impl<'a, H: Host> X<'a, H> {
    fn xv(&mut self, r: u8) -> V {
        let x = self.c().xmm[r as usize];
        let mut v = [0u8; 16];
        set_q(&mut v, 0, x[0]);
        set_q(&mut v, 1, x[1]);
        v
    }
    fn set_xv(&mut self, r: u8, v: &V) {
        self.c().xmm[r as usize] = [q(v, 0), q(v, 1)];
    }

    /// An MMX register as QEMU indexes it with REX.R (see the module documentation).
    pub(crate) fn mmx_ext(&mut self, r: u8) -> u64 {
        let c = self.c();
        match r {
            0..=7 => c.fpu.regs[r as usize].mant,
            8 => c.fpu.fpop as u64 | (c.fpu.fpcs as u64) << 16 | (c.fpu.fpds as u64) << 32 | (c.fpu.pad as u64) << 48,
            9 => c.fpu.fpdp,
            10 => c.fpu.ft0.mant,
            11 => c.mmx_status,
            12 => c.mxcsr as u64 | (c.mxcsr_pad as u64) << 32,
            13 => c.xmm[0][1],
            _ => c.hidden[(r - 14) as usize & 1],
        }
    }

    pub(crate) fn set_mmx_ext(&mut self, r: u8, v: u64) {
        let c = self.c();
        match r {
            0..=7 => c.fpu.regs[r as usize].mant = v,
            8 => {
                c.fpu.fpop = v as u16;
                c.fpu.fpcs = (v >> 16) as u16;
                c.fpu.fpds = (v >> 32) as u16;
                c.fpu.pad = (v >> 48) as u16;
            }
            9 => c.fpu.fpdp = v,
            10 => c.fpu.ft0.mant = v,
            11 => c.mmx_status = v,
            12 => {
                c.mxcsr = v as u32;
                c.mxcsr_pad = (v >> 32) as u32;
            }
            13 => c.xmm[0][1] = v,
            _ => c.hidden[(r - 14) as usize & 1] = v,
        }
    }

    pub(crate) fn sse_38_3a(&mut self) -> R<Flow> {
        let i = self.i;
        let b1: u8 = if i.prefix & PREFIX_DATA != 0 {
            1
        } else if i.prefix & PREFIX_REPZ != 0 {
            2
        } else if i.prefix & PREFIX_REPNZ != 0 {
            3
        } else {
            0
        };
        let op = (i.b & 0xff) as u8;
        let three = i.b >= 0x300;
        if b1 == 0 {
            // gen_sse enters MMX mode for the 0F 38 and 0F 3A escapes without a prefix
            let f = &mut self.c().fpu;
            f.top = 0;
            f.empty = [false; 8];
        }
        if let Some(vex) = i.vex {
            if vex.l != 0 {
                return Err(Exc::IllegalKeep);
            }
        }
        if !three && op >= 0xf0 {
            return self.bmi(op, b1);
        }
        if three && b1 == 3 {
            return self.rorx(op);
        }
        if !exists3(three, op, b1) {
            return Err(Exc::IllegalKeep);
        }
        if three && b1 == 1 && matches!(op, 0x14..=0x17 | 0x20..=0x22) {
            return self.sse41_special(op);
        }
        let is_xmm = b1 == 1;
        let reg = i.reg;
        let mod3 = i.mod_ == 3;
        // the source operand
        let s: V = if is_xmm {
            if mod3 {
                self.xv(i.rm)
            } else {
                let a = self.ea();
                let mut v = [0u8; 16];
                let sz = if three {
                    16
                } else {
                    match op {
                        0x20 | 0x30 | 0x23 | 0x33 | 0x25 | 0x35 => 8,
                        0x21 | 0x31 | 0x24 | 0x34 => 4,
                        0x22 | 0x32 => 2,
                        _ => 16,
                    }
                };
                match sz {
                    8 => set_q(&mut v, 0, self.ld(MO_64, a)?),
                    4 => set_l(&mut v, 0, self.ld(MO_32, a)? as u32),
                    2 => set_w(&mut v, 0, self.ld(MO_16, a)? as u16),
                    _ => {
                        let lo = self.ld(MO_64, a)?;
                        let hi = self.ld(MO_64, a.wrapping_add(8))?;
                        set_q(&mut v, 0, lo);
                        set_q(&mut v, 1, hi);
                        if !three && op == 0x2a {
                            // movntdqa loads straight into the register
                            self.set_xv(reg, &v);
                            return Ok(Flow::Next);
                        }
                    }
                }
                v
            }
        } else {
            let mut v = [0u8; 16];
            if mod3 {
                set_q(&mut v, 0, self.c().fpu.regs[(i.modrm & 7) as usize].mant);
            } else {
                let a = self.ea();
                set_q(&mut v, 0, self.ld(MO_64, a)?);
            }
            v
        };
        if !three && op == 0x2a {
            // movntdqa with a register operand
            return Err(Exc::IllegalKeep);
        }
        let mut d: V = [0u8; 16];
        if is_xmm {
            d = self.xv(reg);
        } else {
            set_q(&mut d, 0, self.mmx_ext(reg));
        }
        // whether the source is the destination register: some helpers write the destination
        // before they read all of the source
        let alias = mod3 && if is_xmm { i.rm == reg } else { (i.modrm & 7) == reg };
        let n = if is_xmm { 16 } else { 8 };
        let imm = (i.imm & 0xff) as u32;
        if three && (op == 0x60 || op == 0x61) {
            let (rax, rdx) = (self.c().regs[0], self.c().regs[2]);
            if pcmp_elen(rax, imm as u8) < 0 || pcmp_elen(rdx, imm as u8) < 0 {
                // a length of 0x80000000 makes the helper read far outside the registers: unicorn
                // crashes (temp/bugs/emulator2.md)
                return not_implemented("pcmpestri/pcmpestrm with a length of 0x80000000");
            }
        }
        let mut flags: Option<u64> = None;
        if !three {
            self.op38(op, &mut d, &s, n, alias, &mut flags);
        } else {
            self.op3a(op, &mut d, &s, n, imm, &mut flags);
        }
        if is_xmm {
            self.set_xv(reg, &d);
        } else {
            self.set_mmx_ext(reg, q(&d, 0));
        }
        if let Some(f) = flags {
            self.set_eflags_cc(f);
        }
        Ok(Flow::Next)
    }

    fn op38(&mut self, op: u8, d: &mut V, s0: &V, n: usize, alias: bool, flags: &mut Option<u64>) {
        let nw = n / 2;
        let nl = n / 4;
        let sget = |d: &V| if alias { *d } else { *s0 };
        match op {
            0x00 => {
                let s = sget(d);
                let mut r = [0u8; 16];
                for k in 0..n {
                    r[k] = if s[k] & 0x80 != 0 { 0 } else { d[(s[k] as usize) & (n - 1)] };
                }
                d[..n].copy_from_slice(&r[..n]);
            }
            0x01 | 0x03 | 0x05 | 0x07 => {
                // phaddw, phaddsw, phsubw, phsubsw: in place, in QEMU's order
                let f = |a: u16, b: u16| -> u16 {
                    let (a, b) = (a as i16 as i32, b as i16 as i32);
                    match op {
                        0x01 => (a + b) as u16,
                        0x03 => satsw(a + b),
                        0x05 => (a - b) as u16,
                        _ => satsw(a - b),
                    }
                };
                let half = nw / 2;
                for k in 0..half {
                    let v = f(w(d, 2 * k), w(d, 2 * k + 1));
                    set_w(d, k, v);
                }
                for k in 0..half {
                    let s = sget(d);
                    let v = f(w(&s, 2 * k), w(&s, 2 * k + 1));
                    set_w(d, half + k, v);
                }
            }
            0x02 | 0x06 => {
                let f = |a: u32, b: u32| -> u32 {
                    if op == 0x02 {
                        a.wrapping_add(b)
                    } else {
                        a.wrapping_sub(b)
                    }
                };
                let half = nl / 2;
                for k in 0..half {
                    let v = f(l(d, 2 * k), l(d, 2 * k + 1));
                    set_l(d, k, v);
                }
                for k in 0..half {
                    let s = sget(d);
                    let v = f(l(&s, 2 * k), l(&s, 2 * k + 1));
                    set_l(d, half + k, v);
                }
            }
            0x04 => {
                for k in 0..nw {
                    let s = sget(d);
                    let v = satsw(
                        (s[2 * k] as i8 as i32) * (d[2 * k] as i32) + (s[2 * k + 1] as i8 as i32) * (d[2 * k + 1] as i32),
                    );
                    set_w(d, k, v);
                }
            }
            0x08 => {
                for k in 0..n {
                    let s = sget(d)[k];
                    d[k] = if s <= 127 {
                        if s != 0 {
                            d[k]
                        } else {
                            0
                        }
                    } else {
                        (d[k] as i8).wrapping_neg() as u8
                    };
                }
            }
            0x09 => {
                for k in 0..nw {
                    let s = w(&sget(d), k);
                    let dv = w(d, k);
                    let v = if s <= 0x7fff {
                        if s != 0 {
                            dv
                        } else {
                            0
                        }
                    } else {
                        (dv as i16).wrapping_neg() as u16
                    };
                    set_w(d, k, v);
                }
            }
            0x0a => {
                for k in 0..nl {
                    let s = l(&sget(d), k);
                    let dv = l(d, k);
                    let v = if s <= 0x7fff_ffff {
                        if s != 0 {
                            dv
                        } else {
                            0
                        }
                    } else {
                        (dv as i32).wrapping_neg() as u32
                    };
                    set_l(d, k, v);
                }
            }
            0x0b => {
                for k in 0..nw {
                    let s = w(&sget(d), k);
                    let v = (((w(d, k) as i16 as i32) * (s as i16 as i32) + 0x4000) >> 15) as u16;
                    set_w(d, k, v);
                }
            }
            0x1c => {
                for k in 0..n {
                    let x = sget(d)[k];
                    d[k] = if x > 127 { (x as i8).wrapping_neg() as u8 } else { x };
                }
            }
            0x1d => {
                for k in 0..nw {
                    let x = w(&sget(d), k);
                    set_w(d, k, if x > 0x7fff { (x as i16).wrapping_neg() as u16 } else { x });
                }
            }
            0x1e => {
                for k in 0..nl {
                    let x = l(&sget(d), k);
                    set_l(d, k, if x > 0x7fff_ffff { (x as i32).wrapping_neg() as u32 } else { x });
                }
            }
            // SSE4.1 and later, xmm only
            0x10 | 0x14 | 0x15 => {
                let m = self.xv(0);
                let s = *s0;
                match op {
                    0x10 => {
                        for k in 0..16 {
                            if m[k] & 0x80 != 0 {
                                d[k] = s[k];
                            }
                        }
                    }
                    0x14 => {
                        for k in 0..4 {
                            if l(&m, k) & 0x8000_0000 != 0 {
                                set_l(d, k, l(&s, k));
                            }
                        }
                    }
                    _ => {
                        for k in 0..2 {
                            if q(&m, k) >> 63 != 0 {
                                set_q(d, k, q(&s, k));
                            }
                        }
                    }
                }
            }
            0x17 => {
                let s = *s0;
                let zf = (q(&s, 0) & q(d, 0)) | (q(&s, 1) & q(d, 1));
                let cf = (q(&s, 0) & !q(d, 0)) | (q(&s, 1) & !q(d, 1));
                *flags = Some((if zf != 0 { 0 } else { CC_Z }) | (if cf != 0 { 0 } else { CC_C }));
            }
            0x20..=0x25 | 0x30..=0x35 => {
                let s = *s0;
                let signed = op < 0x30;
                let mut r = [0u8; 16];
                match op & 0xf {
                    0 => {
                        for k in 0..8 {
                            set_w(&mut r, k, if signed { s[k] as i8 as i16 as u16 } else { s[k] as u16 });
                        }
                    }
                    1 => {
                        for k in 0..4 {
                            set_l(&mut r, k, if signed { s[k] as i8 as i32 as u32 } else { s[k] as u32 });
                        }
                    }
                    2 => {
                        for k in 0..2 {
                            set_q(&mut r, k, if signed { s[k] as i8 as i64 as u64 } else { s[k] as u64 });
                        }
                    }
                    3 => {
                        for k in 0..4 {
                            let x = w(&s, k);
                            set_l(&mut r, k, if signed { x as i16 as i32 as u32 } else { x as u32 });
                        }
                    }
                    4 => {
                        for k in 0..2 {
                            let x = w(&s, k);
                            set_q(&mut r, k, if signed { x as i16 as i64 as u64 } else { x as u64 });
                        }
                    }
                    _ => {
                        for k in 0..2 {
                            let x = l(&s, k);
                            set_q(&mut r, k, if signed { x as i32 as i64 as u64 } else { x as u64 });
                        }
                    }
                }
                *d = r;
            }
            0x28 => {
                let s = *s0;
                let r0 = (l(d, 0) as i32 as i64).wrapping_mul(l(&s, 0) as i32 as i64) as u64;
                let r1 = (l(d, 2) as i32 as i64).wrapping_mul(l(&s, 2) as i32 as i64) as u64;
                set_q(d, 0, r0);
                set_q(d, 1, r1);
            }
            0x29 | 0x37 => {
                for k in 0..2 {
                    let s = q(&sget(d), k);
                    let dv = q(d, k);
                    let t = if op == 0x29 { dv == s } else { (dv as i64) > (s as i64) };
                    set_q(d, k, if t { u64::MAX } else { 0 });
                }
            }
            0x2b => {
                let s = *s0;
                let mut r = [0u8; 16];
                for k in 0..4 {
                    set_w(&mut r, k, satuw(l(d, k) as i32));
                    set_w(&mut r, 4 + k, satuw(l(&s, k) as i32));
                }
                *d = r;
            }
            0x38 | 0x3c => {
                for k in 0..16 {
                    let s = sget(d)[k] as i8;
                    let dv = d[k] as i8;
                    d[k] = if op == 0x38 { dv.min(s) } else { dv.max(s) } as u8;
                }
            }
            0x3a | 0x3e => {
                for k in 0..8 {
                    let s = w(&sget(d), k);
                    let dv = w(d, k);
                    set_w(d, k, if op == 0x3a { dv.min(s) } else { dv.max(s) });
                }
            }
            0x39 | 0x3d | 0x3b | 0x3f | 0x40 => {
                for k in 0..4 {
                    let s = l(&sget(d), k);
                    let dv = l(d, k);
                    let v = match op {
                        0x39 => (dv as i32).min(s as i32) as u32,
                        0x3d => (dv as i32).max(s as i32) as u32,
                        0x3b => dv.min(s),
                        0x3f => dv.max(s),
                        _ => (dv as i32).wrapping_mul(s as i32) as u32,
                    };
                    set_l(d, k, v);
                }
            }
            0x41 => {
                let s = *s0;
                let mut idx = 0;
                for k in 1..8 {
                    if w(&s, k) < w(&s, idx) {
                        idx = k;
                    }
                }
                let v = w(&s, idx);
                set_w(d, 0, v);
                set_w(d, 1, idx as u16);
                set_l(d, 1, 0);
                set_q(d, 1, 0);
            }
            0xdb => {
                let s = *s0;
                let mut r = [0u8; 16];
                for c in 0..4 {
                    let m = inv_mix_column([s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]]);
                    r[4 * c..4 * c + 4].copy_from_slice(&m);
                }
                *d = r;
            }
            0xdc..=0xdf => {
                let s = *s0;
                let st = *d;
                *d = aes_round(&st, &s, op <= 0xdd, op & 1 != 0);
            }
            _ => {}
        }
    }

    fn op3a(&mut self, op: u8, d: &mut V, s0: &V, n: usize, imm: u32, flags: &mut Option<u64>) {
        let s = *s0;
        match op {
            0x0f => {
                // palignr
                fn shr(v: u64, i: i32) -> u64 {
                    if i < 64 && i > -64 {
                        if i > 0 {
                            v >> i
                        } else {
                            v << (-i)
                        }
                    } else {
                        0
                    }
                }
                let shift = imm as i32;
                let mut r = [0u8; 16];
                if shift < 2 * n as i32 {
                    let sh = shift << 3;
                    if n == 16 {
                        set_q(&mut r, 0, shr(q(&s, 0), sh) | shr(q(&s, 1), sh - 64) | shr(q(d, 0), sh - 128) | shr(q(d, 1), sh - 192));
                        set_q(&mut r, 1, shr(q(&s, 0), sh + 64) | shr(q(&s, 1), sh) | shr(q(d, 0), sh - 64) | shr(q(d, 1), sh - 128));
                    } else {
                        set_q(&mut r, 0, shr(q(&s, 0), sh) | shr(q(d, 0), sh - 64));
                    }
                }
                d[..n].copy_from_slice(&r[..n]);
            }
            0x08..=0x0b => {
                let mut st = self.c().sse_status();
                if imm & 4 == 0 {
                    st.rm = (imm & 3) as u8;
                }
                let rm = st.rm;
                match op {
                    0x08 => {
                        for k in 0..4 {
                            let v = sf::f32_round_to_int(l(&s, k), rm, &mut st);
                            set_l(d, k, v);
                        }
                    }
                    0x09 => {
                        for k in 0..2 {
                            let v = sf::f64_round_to_int(q(&s, k), rm, &mut st);
                            set_q(d, k, v);
                        }
                    }
                    0x0a => {
                        let v = sf::f32_round_to_int(l(&s, 0), rm, &mut st);
                        set_l(d, 0, v);
                    }
                    _ => {
                        let v = sf::f64_round_to_int(q(&s, 0), rm, &mut st);
                        set_q(d, 0, v);
                    }
                }
            }
            0x0c => {
                for k in 0..4 {
                    if (imm >> k) & 1 != 0 {
                        set_l(d, k, l(&s, k));
                    }
                }
            }
            0x0d => {
                for k in 0..2 {
                    if (imm >> k) & 1 != 0 {
                        set_q(d, k, q(&s, k));
                    }
                }
            }
            0x0e => {
                for k in 0..8 {
                    if (imm >> k) & 1 != 0 {
                        set_w(d, k, w(&s, k));
                    }
                }
            }
            0x40 => {
                let mut st = self.c().sse_status();
                let mut acc = 0u32;
                for k in 0..4 {
                    if imm & (1 << (4 + k)) != 0 {
                        let m = sf::f32_mul(l(d, k), l(&s, k), &mut st);
                        acc = sf::f32_add(acc, m, &mut st);
                    }
                }
                for k in 0..4 {
                    set_l(d, k, if imm & (1 << k) != 0 { acc } else { 0 });
                }
            }
            0x41 => {
                let mut st = self.c().sse_status();
                let mut acc = 0u64;
                for k in 0..2 {
                    if imm & (1 << (4 + k)) != 0 {
                        let m = sf::f64_mul(q(d, k), q(&s, k), &mut st);
                        acc = sf::f64_add(acc, m, &mut st);
                    }
                }
                for k in 0..2 {
                    set_q(d, k, if imm & (1 << k) != 0 { acc } else { 0 });
                }
            }
            0x42 => {
                let s0i = ((imm & 3) << 2) as usize;
                let mut d0 = (imm & 4) as usize;
                let mut r = [0u8; 16];
                for k in 0..8 {
                    let mut v = 0u16;
                    for j in 0..4 {
                        v = v.wrapping_add((d[d0 + j] as i32 - s[s0i + j] as i32).unsigned_abs() as u16);
                    }
                    set_w(&mut r, k, v);
                    d0 += 1;
                }
                *d = r;
            }
            0x44 => {
                let al0 = q(d, (imm & 1) as usize);
                let mut bb = q(&s, ((imm & 16) != 0) as usize);
                let (mut ah, mut al) = (0u64, al0);
                let (mut resh, mut resl) = (0u64, 0u64);
                while bb != 0 {
                    if bb & 1 != 0 {
                        resl ^= al;
                        resh ^= ah;
                    }
                    ah = (ah << 1) | (al >> 63);
                    al <<= 1;
                    bb >>= 1;
                }
                set_q(d, 0, resl);
                set_q(d, 1, resh);
            }
            0x60..=0x63 => {
                let ctrl = imm as u8;
                let explicit = op <= 0x61;
                let (valids, validd) = if explicit {
                    let rdx = self.c().regs[2];
                    let rax = self.c().regs[0];
                    (pcmp_elen(rdx, ctrl), pcmp_elen(rax, ctrl))
                } else {
                    (pcmp_ilen(&s, ctrl), pcmp_ilen(d, ctrl))
                };
                let (mut res, cc) = pcmpxstrx(d, &s, ctrl, valids, validd);
                *flags = Some(cc);
                if op & 1 != 0 {
                    let v = if res != 0 {
                        if ctrl & 0x40 != 0 {
                            31 - res.leading_zeros()
                        } else {
                            res.trailing_zeros()
                        }
                    } else {
                        16 >> (ctrl & 1)
                    };
                    self.c().regs[1] = v as u64;
                } else {
                    let mut x = self.xv(0);
                    if (ctrl >> 6) & 1 != 0 {
                        if ctrl & 1 != 0 {
                            for k in 0..8 {
                                set_w(&mut x, k, if res & 1 != 0 { 0xffff } else { 0 });
                                res >>= 1;
                            }
                        } else {
                            for k in 0..16 {
                                x[k] = if res & 1 != 0 { 0xff } else { 0 };
                                res >>= 1;
                            }
                        }
                    } else {
                        set_q(&mut x, 1, 0);
                        set_q(&mut x, 0, res as u64);
                    }
                    self.set_xv(0, &x);
                    // the destination operand is xmm0 itself when reg is 0
                    if self.i.reg == 0 {
                        *d = x;
                    }
                }
            }
            0xdf => {
                let t = aes();
                let mut r = *d;
                for k in 0..4 {
                    r[k] = t.sbox[s[k + 4] as usize];
                    r[k + 8] = t.sbox[s[k + 12] as usize];
                }
                let l0 = l(&r, 0);
                let l2 = l(&r, 2);
                set_l(&mut r, 1, l0.rotate_right(8) ^ imm);
                set_l(&mut r, 3, l2.rotate_right(8) ^ imm);
                *d = r;
            }
            _ => {}
        }
    }

    /// PEXTRB, PEXTRW, PEXTRD/Q, EXTRACTPS, PINSRB, INSERTPS, PINSRD/Q.
    fn sse41_special(&mut self, op: u8) -> R<Flow> {
        let i = self.i;
        let ot = if i.dflag == MO_64 { MO_64 } else { MO_32 };
        let rm = i.rm;
        let reg = i.reg;
        let mod3 = i.mod_ == 3;
        let a = if mod3 { 0 } else { self.ea() };
        let val = (i.imm & 0xff) as usize;
        let mut x = self.xv(reg);
        match op {
            0x14 => {
                let v = x[val & 15] as u64;
                if mod3 {
                    self.setr(ot, rm, v);
                } else {
                    self.st(MO_8, a, v)?;
                }
            }
            0x15 => {
                let v = w(&x, val & 7) as u64;
                if mod3 {
                    self.setr(ot, rm, v);
                } else {
                    self.st(MO_16, a, v)?;
                }
            }
            0x16 => {
                if ot == MO_32 {
                    let v = l(&x, val & 3) as u64;
                    if mod3 {
                        self.c().regs[rm as usize] = v;
                    } else {
                        self.st(MO_32, a, v)?;
                    }
                } else {
                    let v = q(&x, val & 1);
                    if mod3 {
                        self.c().regs[rm as usize] = v;
                    } else {
                        self.st(MO_64, a, v)?;
                    }
                }
            }
            0x17 => {
                let v = l(&x, val & 3) as u64;
                if mod3 {
                    self.setr(ot, rm, v);
                } else {
                    self.st(MO_32, a, v)?;
                }
            }
            0x20 => {
                let v = if mod3 { self.getr(MO_32, rm) } else { self.ld(MO_8, a)? };
                x[val & 15] = v as u8;
                self.set_xv(reg, &x);
            }
            0x21 => {
                let v = if mod3 {
                    let sx = self.xv(rm);
                    l(&sx, (val >> 6) & 3)
                } else {
                    self.ld(MO_32, a)? as u32
                };
                set_l(&mut x, (val >> 4) & 3, v);
                for k in 0..4 {
                    if (val >> k) & 1 != 0 {
                        set_l(&mut x, k, 0);
                    }
                }
                self.set_xv(reg, &x);
            }
            _ => {
                if ot == MO_32 {
                    let v = if mod3 { self.c().regs[rm as usize] as u32 } else { self.ld(MO_32, a)? as u32 };
                    set_l(&mut x, val & 3, v);
                } else {
                    let v = if mod3 { self.c().regs[rm as usize] } else { self.ld(MO_64, a)? };
                    set_q(&mut x, val & 1, v);
                }
                self.set_xv(reg, &x);
            }
        }
        Ok(Flow::Next)
    }

    /// The integer instructions at 0F 38 F0-FF other than MOVBE and CRC32: BMI1, BMI2, ADX.
    fn bmi(&mut self, op: u8, b1: u8) -> R<Flow> {
        let i = self.i;
        let key = (b1 as u16) << 8 | op as u16;
        let vex = match i.vex {
            Some(v) => v,
            None => return Err(Exc::Illegal),
        };
        let vv = vex.v as usize;
        let ot = if i.dflag == MO_64 { MO_64 } else { MO_32 };
        let bits = if ot == MO_64 { 64 } else { 32 };
        let bound: u64 = if ot == MO_64 { 63 } else { 31 };
        let reg = i.reg;
        match key {
            0x0f2 | 0x0f7 | 0x0f5 | 0x3f6 | 0x3f5 | 0x2f5 | 0x1f7 | 0x2f7 | 0x3f7 | 0x0f3 | 0x1f3 | 0x2f3 | 0x3f3 => {}
            _ => return Err(Exc::Illegal),
        }
        // gen_ldst_modrm moves the whole register, whatever the operand size
        let t0 = if i.mod_ == 3 {
            self.c().regs[i.rm as usize]
        } else {
            let a = self.ea();
            self.ld(ot, a)?
        };
        let vval = self.c().regs[vv];
        match key {
            0x0f2 => {
                let r = t0 & !vval;
                self.setr(ot, reg, r);
                self.set_cc(CcOp::Logic(ot), r, 0);
            }
            0x0f7 => {
                let start = vval & 0xff;
                let mut r = if start <= bound { t0.wrapping_shr(start as u32) } else { 0 };
                let mut len = (vval >> 8) & 0xff;
                if len > bound {
                    len = bound;
                }
                r &= (1u64 << len).wrapping_sub(1);
                self.setr(ot, reg, r);
                self.set_cc(CcOp::Logic(ot), r, 0);
            }
            0x0f5 => {
                let mut idx = vval & 0xff;
                let src = (idx < bound) as u64;
                if idx > bound {
                    idx = bound;
                }
                let r = t0 & !(u64::MAX << idx);
                self.setr(ot, reg, r);
                self.set_cc(CcOp::Bmilg(ot), r, src);
            }
            0x3f6 => {
                if ot == MO_64 {
                    let p = (t0 as u128) * (self.c().regs[2] as u128);
                    self.c().regs[vv] = p as u64;
                    self.c().regs[reg as usize] = (p >> 64) as u64;
                } else {
                    let p = (t0 & 0xffff_ffff) * (self.c().regs[2] & 0xffff_ffff);
                    self.c().regs[vv] = p & 0xffff_ffff;
                    self.c().regs[reg as usize] = p >> 32;
                }
            }
            0x3f5 | 0x2f5 => {
                let src = if ot == MO_64 { vval } else { vval & 0xffff_ffff };
                let r = if key == 0x3f5 { pdep(src, t0) } else { pext(src, t0) };
                self.c().regs[reg as usize] = r;
            }
            0x1f7 | 0x2f7 | 0x3f7 => {
                let sh = (vval & bound) as u32;
                let r = match key {
                    0x1f7 => t0 << sh,
                    0x2f7 => {
                        let x = if ot == MO_64 { t0 } else { t0 as u32 as i32 as i64 as u64 };
                        ((x as i64) >> sh) as u64
                    }
                    _ => {
                        let x = if ot == MO_64 { t0 } else { t0 & 0xffff_ffff };
                        x >> sh
                    }
                };
                self.setr(ot, reg, r);
            }
            _ => {
                // group 17 writes CC_SRC before it looks at the reg field; with code hooks the
                // instruction starts with CC_OP_EFLAGS
                if self.h.uc().code_hooked {
                    self.c().cc.materialize();
                }
                self.c().cc.src = t0;
                let r = match reg & 7 {
                    1 => t0 & t0.wrapping_sub(1),
                    2 => t0 ^ t0.wrapping_sub(1),
                    3 => t0 & t0.wrapping_neg(),
                    _ => return Err(Exc::IllegalKeep),
                };
                self.setr(ot, vv as u8, r);
                self.set_cc(CcOp::Bmilg(ot), r, t0);
            }
        }
        let _ = bits;
        Ok(Flow::Next)
    }

    /// RORX (VEX F2 0F 3A F0).
    fn rorx(&mut self, op: u8) -> R<Flow> {
        let i = self.i;
        if op != 0xf0 || i.vex.is_none() {
            return Err(Exc::Illegal);
        }
        let ot = if i.dflag == MO_64 { MO_64 } else { MO_32 };
        let loc = self.rm_loc();
        let t0 = self.ld_loc(ot, loc)?;
        let bb = (i.imm & 0xff) as u32;
        let r = if ot == MO_64 { t0.rotate_right(bb & 63) } else { (t0 as u32).rotate_right(bb & 31) as u64 };
        self.setr(ot, i.reg, r);
        Ok(Flow::Next)
    }
}
