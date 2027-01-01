//! MMX and SSE/SSE2 moves, logic and integer operations after `gen_sse` and `ops_sse.h` of
//! QEMU 5.0; the floating point operations are in `sse_fp.rs`, the three byte maps in `sse4.rs`.

use super::decode::*;
use super::exec::{not_implemented, Exc, Flow, X, R};
use crate::emulator::uc::Host;

type V = [u8; 16];

fn to_v(v: [u64; 2]) -> V {
    let mut r = [0u8; 16];
    r[..8].copy_from_slice(&v[0].to_le_bytes());
    r[8..].copy_from_slice(&v[1].to_le_bytes());
    r
}

fn from_v(v: &V) -> [u64; 2] {
    [u64::from_le_bytes(v[..8].try_into().unwrap()), u64::from_le_bytes(v[8..].try_into().unwrap())]
}

fn w(v: &V, i: usize) -> u16 {
    u16::from_le_bytes([v[2 * i], v[2 * i + 1]])
}
fn set_w(v: &mut V, i: usize, x: u16) {
    v[2 * i..2 * i + 2].copy_from_slice(&x.to_le_bytes());
}
fn l(v: &V, i: usize) -> u32 {
    u32::from_le_bytes(v[4 * i..4 * i + 4].try_into().unwrap())
}
fn set_l(v: &mut V, i: usize, x: u32) {
    v[4 * i..4 * i + 4].copy_from_slice(&x.to_le_bytes());
}
fn q(v: &V, i: usize) -> u64 {
    u64::from_le_bytes(v[8 * i..8 * i + 8].try_into().unwrap())
}
fn set_q(v: &mut V, i: usize, x: u64) {
    v[8 * i..8 * i + 8].copy_from_slice(&x.to_le_bytes());
}

fn sat_sb(x: i32) -> u8 {
    x.clamp(-128, 127) as i8 as u8
}
fn sat_ub(x: i32) -> u8 {
    x.clamp(0, 255) as u8
}
fn sat_sw(x: i32) -> u16 {
    x.clamp(-32768, 32767) as i16 as u16
}

/// A binary lane operation `d = op(d, s)` of the generic table of `gen_sse`, for `n` bytes
/// (8 for MMX, 16 for SSE). Returns `None` for an operation that this port does not have.
fn lane_op(b: u8, b1: u8, d: &V, s: &V, n: usize) -> Option<V> {
    let mut r = *d;
    let nb = n;
    let nw = n / 2;
    let nl = n / 4;
    let nq = n / 8;
    macro_rules! bytes {
        ($f:expr) => {{
            for i in 0..nb {
                r[i] = $f(d[i], s[i]);
            }
        }};
    }
    macro_rules! words {
        ($f:expr) => {{
            for i in 0..nw {
                set_w(&mut r, i, $f(w(d, i), w(s, i)));
            }
        }};
    }
    macro_rules! longs {
        ($f:expr) => {{
            for i in 0..nl {
                set_l(&mut r, i, $f(l(d, i), l(s, i)));
            }
        }};
    }
    macro_rules! quads {
        ($f:expr) => {{
            for i in 0..nq {
                set_q(&mut r, i, $f(q(d, i), q(s, i)));
            }
        }};
    }
    match b {
        // unpack low / high
        0x60 | 0x61 | 0x62 | 0x6c | 0x68 | 0x69 | 0x6a | 0x6d | 0x14 | 0x15 => {
            let (size, high) = match b {
                0x60 => (1, false),
                0x61 => (2, false),
                0x62 => (4, false),
                0x6c => (8, false),
                0x68 => (1, true),
                0x69 => (2, true),
                0x6a => (4, true),
                0x6d => (8, true),
                0x14 => (if b1 == 1 { 8 } else { 4 }, false),
                _ => (if b1 == 1 { 8 } else { 4 }, true),
            };
            let half = n / 2;
            let base = if high { half } else { 0 };
            let mut k = 0;
            while k < half {
                for j in 0..size {
                    r[2 * k + j] = d[base + k + j];
                    r[2 * k + size + j] = s[base + k + j];
                }
                k += size;
            }
        }
        0x63 | 0x67 | 0x6b => {
            // packsswb, packuswb, packssdw
            let mut t = [0u8; 16];
            match b {
                0x63 | 0x67 => {
                    let f = if b == 0x63 { sat_sb } else { sat_ub };
                    for i in 0..nw {
                        t[i] = f(w(d, i) as i16 as i32);
                        t[nw + i] = f(w(s, i) as i16 as i32);
                    }
                }
                _ => {
                    for i in 0..nl {
                        set_w(&mut t, i, sat_sw(l(d, i) as i32));
                        set_w(&mut t, nl + i, sat_sw(l(s, i) as i32));
                    }
                }
            }
            r[..n].copy_from_slice(&t[..n]);
        }
        0x64 => bytes!(|a: u8, b: u8| if (a as i8) > (b as i8) { 0xff } else { 0 }),
        0x65 => words!(|a: u16, b: u16| if (a as i16) > (b as i16) { 0xffff } else { 0 }),
        0x66 => longs!(|a: u32, b: u32| if (a as i32) > (b as i32) { u32::MAX } else { 0 }),
        0x74 => bytes!(|a: u8, b: u8| if a == b { 0xff } else { 0 }),
        0x75 => words!(|a: u16, b: u16| if a == b { 0xffff } else { 0 }),
        0x76 => longs!(|a: u32, b: u32| if a == b { u32::MAX } else { 0 }),
        0x54 => quads!(|a: u64, b: u64| a & b),
        0x55 => quads!(|a: u64, b: u64| !a & b),
        0x56 => quads!(|a: u64, b: u64| a | b),
        0x57 => quads!(|a: u64, b: u64| a ^ b),
        0xdb => quads!(|a: u64, b: u64| a & b),
        0xdf => quads!(|a: u64, b: u64| !a & b),
        0xeb => quads!(|a: u64, b: u64| a | b),
        0xef => quads!(|a: u64, b: u64| a ^ b),
        0xd1 | 0xd2 | 0xd3 | 0xe1 | 0xe2 | 0xf1 | 0xf2 | 0xf3 => {
            let cnt = q(s, 0);
            let sh = s[0] as u32;
            match b {
                0xd1 => {
                    if cnt > 15 {
                        r[..n].fill(0)
                    } else {
                        for i in 0..nw {
                            set_w(&mut r, i, w(d, i) >> sh)
                        }
                    }
                }
                0xd2 => {
                    if cnt > 31 {
                        r[..n].fill(0)
                    } else {
                        for i in 0..nl {
                            set_l(&mut r, i, l(d, i) >> sh)
                        }
                    }
                }
                0xd3 => {
                    if cnt > 63 {
                        r[..n].fill(0)
                    } else {
                        for i in 0..nq {
                            set_q(&mut r, i, q(d, i) >> sh)
                        }
                    }
                }
                0xf1 => {
                    if cnt > 15 {
                        r[..n].fill(0)
                    } else {
                        for i in 0..nw {
                            set_w(&mut r, i, w(d, i) << sh)
                        }
                    }
                }
                0xf2 => {
                    if cnt > 31 {
                        r[..n].fill(0)
                    } else {
                        for i in 0..nl {
                            set_l(&mut r, i, l(d, i) << sh)
                        }
                    }
                }
                0xf3 => {
                    if cnt > 63 {
                        r[..n].fill(0)
                    } else {
                        for i in 0..nq {
                            set_q(&mut r, i, q(d, i) << sh)
                        }
                    }
                }
                0xe1 => {
                    let sh = if cnt > 15 { 15 } else { sh };
                    for i in 0..nw {
                        set_w(&mut r, i, ((w(d, i) as i16) >> sh) as u16)
                    }
                }
                _ => {
                    let sh = if cnt > 31 { 31 } else { sh };
                    for i in 0..nl {
                        set_l(&mut r, i, ((l(d, i) as i32) >> sh) as u32)
                    }
                }
            }
        }
        0xd4 => quads!(|a: u64, b: u64| a.wrapping_add(b)),
        0xd5 => words!(|a: u16, b: u16| a.wrapping_mul(b)),
        0xd8 => bytes!(|a: u8, b: u8| a.saturating_sub(b)),
        0xd9 => words!(|a: u16, b: u16| a.saturating_sub(b)),
        0xda => bytes!(|a: u8, b: u8| a.min(b)),
        0xdc => bytes!(|a: u8, b: u8| a.saturating_add(b)),
        0xdd => words!(|a: u16, b: u16| a.saturating_add(b)),
        0xde => bytes!(|a: u8, b: u8| a.max(b)),
        0xe0 => bytes!(|a: u8, b: u8| ((a as u16 + b as u16 + 1) >> 1) as u8),
        0xe3 => words!(|a: u16, b: u16| ((a as u32 + b as u32 + 1) >> 1) as u16),
        0xe4 => words!(|a: u16, b: u16| ((a as u32 * b as u32) >> 16) as u16),
        0xe5 => words!(|a: u16, b: u16| (((a as i16 as i32) * (b as i16 as i32)) >> 16) as u16),
        0xe8 => bytes!(|a: u8, b: u8| sat_sb(a as i8 as i32 - b as i8 as i32)),
        0xe9 => words!(|a: u16, b: u16| sat_sw(a as i16 as i32 - b as i16 as i32)),
        0xea => words!(|a: u16, b: u16| (a as i16).min(b as i16) as u16),
        0xec => bytes!(|a: u8, b: u8| sat_sb(a as i8 as i32 + b as i8 as i32)),
        0xed => words!(|a: u16, b: u16| sat_sw(a as i16 as i32 + b as i16 as i32)),
        0xee => words!(|a: u16, b: u16| (a as i16).max(b as i16) as u16),
        0xf4 => {
            for i in 0..nq {
                set_q(&mut r, i, (l(d, 2 * i) as u64) * (l(s, 2 * i) as u64));
            }
        }
        0xf5 => {
            for i in 0..nl {
                let a = (w(d, 2 * i) as i16 as i32) * (w(s, 2 * i) as i16 as i32);
                let c = (w(d, 2 * i + 1) as i16 as i32) * (w(s, 2 * i + 1) as i16 as i32);
                set_l(&mut r, i, a.wrapping_add(c) as u32);
            }
        }
        0xf6 => {
            for i in 0..nq {
                let mut sum = 0u64;
                for j in 0..8 {
                    sum += (d[8 * i + j] as i32 - s[8 * i + j] as i32).unsigned_abs() as u64;
                }
                set_q(&mut r, i, sum);
            }
        }
        0xf8 => bytes!(|a: u8, b: u8| a.wrapping_sub(b)),
        0xf9 => words!(|a: u16, b: u16| a.wrapping_sub(b)),
        0xfa => longs!(|a: u32, b: u32| a.wrapping_sub(b)),
        0xfb => quads!(|a: u64, b: u64| a.wrapping_sub(b)),
        0xfc => bytes!(|a: u8, b: u8| a.wrapping_add(b)),
        0xfd => words!(|a: u16, b: u16| a.wrapping_add(b)),
        0xfe => longs!(|a: u32, b: u32| a.wrapping_add(b)),
        _ => return None,
    }
    Some(r)
}

// Shifts by 64 or more are undefined in C; the x86 host uses the count modulo 64.
fn extrq(src: u64, shift: u32, len: u32) -> u64 {
    let mask = if len == 0 { u64::MAX } else { 1u64.wrapping_shl(len).wrapping_sub(1) };
    src.wrapping_shr(shift) & mask
}

fn insertq(src: u64, shift: u32, len: u32) -> u64 {
    let mask = if len == 0 { u64::MAX } else { 1u64.wrapping_shl(len).wrapping_sub(1) };
    (src & !(mask.wrapping_shl(shift))) | ((src & mask).wrapping_shl(shift))
}

/// Whether `sse_op_table1` has an entry for the opcode and prefix.
pub fn exists(b: u8, b1: u8) -> bool {
    match b {
            0x10 | 0x11 | 0x12 | 0x2a | 0x2b | 0x2c | 0x2d | 0x51 | 0x58 | 0x59 | 0x5a | 0x5c | 0x5d | 0x5e | 0x5f
            | 0xc2 => true,
            0x13 | 0x14 | 0x15 | 0x17 | 0x28 | 0x29 | 0x2e | 0x2f | 0x50 | 0x54 | 0x55 | 0x56 | 0x57 | 0xc6 => b1 < 2,
            0x16 => b1 < 3,
            0x52 | 0x53 => b1 == 0 || b1 == 2,
            0x5b => b1 < 3,
            0x60..=0x6b | 0x6e | 0x74..=0x76 | 0xc4 | 0xc5 | 0xd1..=0xd5 | 0xd7..=0xdf | 0xe0..=0xe5 | 0xe7
            | 0xe8..=0xef | 0xf1..=0xf7 | 0xf8..=0xfe => b1 < 2,
            0x6c | 0x6d => b1 == 1,
            0x6f | 0x7e | 0x7f => b1 < 3,
            0x70 => true,
            0x71..=0x73 => b1 < 2,
            0x7c | 0x7d | 0xd0 => b1 == 1 || b1 == 3,
            0xd6 => b1 >= 1,
            0xe6 => b1 >= 1,
            0xf0 => b1 == 3,
            0x78 | 0x79 => b1 == 1 || b1 == 3,
            0x77 => b1 == 0,
            _ => false,
        }
}

impl<'a, H: Host> X<'a, H> {
    fn xmm(&mut self, r: u8) -> V {
        to_v(self.c().xmm[r as usize])
    }
    fn set_xmm(&mut self, r: u8, v: &V) {
        self.c().xmm[r as usize] = from_v(v);
    }
    fn mm(&mut self, r: u8) -> u64 {
        self.c().fpu.regs[(r & 7) as usize].mant
    }
    fn set_mm(&mut self, r: u8, v: u64) {
        self.c().fpu.regs[(r & 7) as usize].mant = v;
    }
    fn enter_mmx(&mut self) {
        let f = &mut self.c().fpu;
        f.top = 0;
        f.empty = [false; 8];
    }
    fn ldo(&mut self, a: u64) -> R<V> {
        let lo = self.ld(MO_64, a)?;
        let hi = self.ld(MO_64, a.wrapping_add(8))?;
        Ok(to_v([lo, hi]))
    }
    fn sto(&mut self, a: u64, v: &V) -> R<()> {
        let [lo, hi] = from_v(v);
        self.st(MO_64, a, lo)?;
        self.st(MO_64, a.wrapping_add(8), hi)
    }

    pub(crate) fn sse(&mut self) -> R<Flow> {
        let i = self.i;
        let full = i.b;
        if full >= 0x200 {
            return self.sse_38_3a();
        }
        let b = (full & 0xff) as u8;
        let b1: u8 = if i.prefix & PREFIX_DATA != 0 {
            1
        } else if i.prefix & PREFIX_REPZ != 0 {
            2
        } else if i.prefix & PREFIX_REPNZ != 0 {
            3
        } else {
            0
        };
        let is_xmm = (0x10..=0x5f).contains(&b) || b == 0xc6 || b == 0xc2 || b1 != 0;
        let exists = exists(b, b1);
        if !exists {
            return Err(Exc::Illegal);
        }
        if i.vex.map_or(false, |v| v.l != 0) {
            if !is_xmm {
                self.enter_mmx();
            }
            return Err(Exc::IllegalKeep);
        }
        if b == 0x78 {
            // SSE4a is not in the CPU model, but QEMU does not check for it
            if b1 == 1 && (i.reg & 7) != 0 {
                return Err(Exc::Illegal);
            }
            let length = (i.imm & 0x3f) as u32;
            let index = ((i.imm >> 8) & 0x3f) as u32;
            let r = i.reg as usize;
            let v = self.c().xmm[r][0];
            self.c().xmm[r][0] = if b1 == 1 { extrq(v, index, length) } else { insertq(v, index, length) };
            return Ok(Flow::Next);
        }
        if !is_xmm {
            self.enter_mmx();
        }
        let reg = if is_xmm { i.reg } else { i.reg & 7 };
        let mod3 = i.mod_ == 3 || matches!(b, 0x50 | 0x71..=0x73);
        let rmx = i.rm; // with REX.B
        let rmm = i.rm & 7;
        let key = (b1 as u16) << 8 | b as u16;
        match key {
            0x0e7 => {
                if mod3 {
                    return Err(Exc::Illegal);
                }
                let a = self.ea();
                let v = self.mm(reg);
                self.st(MO_64, a, v)?;
            }
            0x1e7 | 0x02b | 0x12b => {
                if mod3 {
                    return Err(Exc::Illegal);
                }
                let a = self.ea();
                let v = self.xmm(reg);
                self.sto(a, &v)?;
            }
            0x3f0 => {
                if mod3 {
                    return Err(Exc::Illegal);
                }
                let a = self.ea();
                let v = self.ldo(a)?;
                self.set_xmm(reg, &v);
            }
            0x22b | 0x32b => {
                if mod3 {
                    return Err(Exc::Illegal);
                }
                let a = self.ea();
                let v = self.xmm(reg);
                if b1 & 1 != 0 {
                    self.st(MO_64, a, q(&v, 0))?;
                } else {
                    self.st(MO_32, a, l(&v, 0) as u64)?;
                }
            }
            0x06e => {
                let loc = self.rm_loc();
                if i.dflag == MO_64 {
                    let v = self.ld_loc(MO_64, loc)?;
                    self.set_mm(reg, v);
                } else {
                    let v = self.ld_loc(MO_32, loc)?;
                    self.set_mm(reg, v & 0xffff_ffff);
                }
            }
            0x16e => {
                let loc = self.rm_loc();
                let v = if i.dflag == MO_64 { self.ld_loc(MO_64, loc)? } else { self.ld_loc(MO_32, loc)? & 0xffff_ffff };
                self.c().xmm[reg as usize] = [v, 0];
            }
            0x06f => {
                let v = if !mod3 {
                    let a = self.ea();
                    self.ld(MO_64, a)?
                } else {
                    self.mm(rmm)
                };
                self.set_mm(reg, v);
            }
            0x010 | 0x110 | 0x028 | 0x128 | 0x16f | 0x26f => {
                let v = if !mod3 {
                    let a = self.ea();
                    self.ldo(a)?
                } else {
                    self.xmm(rmx)
                };
                self.set_xmm(reg, &v);
            }
            0x210 => {
                if !mod3 {
                    let a = self.ea();
                    let v = self.ld(MO_32, a)?;
                    self.c().xmm[reg as usize] = [v & 0xffff_ffff, 0];
                } else {
                    let s = self.xmm(rmx);
                    let mut d = self.xmm(reg);
                    set_l(&mut d, 0, l(&s, 0));
                    self.set_xmm(reg, &d);
                }
            }
            0x310 => {
                if !mod3 {
                    let a = self.ea();
                    let v = self.ld(MO_64, a)?;
                    self.c().xmm[reg as usize] = [v, 0];
                } else {
                    let v = self.c().xmm[rmx as usize][0];
                    self.c().xmm[reg as usize][0] = v;
                }
            }
            0x012 | 0x112 => {
                if !mod3 {
                    let a = self.ea();
                    let v = self.ld(MO_64, a)?;
                    self.c().xmm[reg as usize][0] = v;
                } else {
                    let v = self.c().xmm[rmx as usize][1];
                    self.c().xmm[reg as usize][0] = v;
                }
            }
            0x212 => {
                let mut d = if !mod3 {
                    let a = self.ea();
                    self.ldo(a)?
                } else {
                    let s = self.xmm(rmx);
                    let mut d = self.xmm(reg);
                    set_l(&mut d, 0, l(&s, 0));
                    set_l(&mut d, 2, l(&s, 2));
                    d
                };
                let (a0, a2) = (l(&d, 0), l(&d, 2));
                set_l(&mut d, 1, a0);
                set_l(&mut d, 3, a2);
                self.set_xmm(reg, &d);
            }
            0x312 => {
                let v = if !mod3 {
                    let a = self.ea();
                    self.ld(MO_64, a)?
                } else {
                    self.c().xmm[rmx as usize][0]
                };
                self.c().xmm[reg as usize] = [v, v];
            }
            0x016 | 0x116 => {
                let v = if !mod3 {
                    let a = self.ea();
                    self.ld(MO_64, a)?
                } else {
                    self.c().xmm[rmx as usize][0]
                };
                self.c().xmm[reg as usize][1] = v;
            }
            0x216 => {
                let mut d = if !mod3 {
                    let a = self.ea();
                    self.ldo(a)?
                } else {
                    let s = self.xmm(rmx);
                    let mut d = self.xmm(reg);
                    set_l(&mut d, 1, l(&s, 1));
                    set_l(&mut d, 3, l(&s, 3));
                    d
                };
                let (a1, a3) = (l(&d, 1), l(&d, 3));
                set_l(&mut d, 0, a1);
                set_l(&mut d, 2, a3);
                self.set_xmm(reg, &d);
            }
            0x07e => {
                let loc = self.rm_loc();
                if i.dflag == MO_64 {
                    let v = self.mm(reg);
                    self.st_loc(MO_64, loc, v)?;
                } else {
                    let v = self.mm(reg) & 0xffff_ffff;
                    self.st_loc(MO_32, loc, v)?;
                }
            }
            0x17e => {
                let loc = self.rm_loc();
                let v = self.c().xmm[reg as usize][0];
                if i.dflag == MO_64 {
                    self.st_loc(MO_64, loc, v)?;
                } else {
                    self.st_loc(MO_32, loc, v & 0xffff_ffff)?;
                }
            }
            0x27e => {
                let v = if !mod3 {
                    let a = self.ea();
                    self.ld(MO_64, a)?
                } else {
                    self.c().xmm[rmx as usize][0]
                };
                self.c().xmm[reg as usize] = [v, 0];
            }
            0x07f => {
                let v = self.mm(reg);
                if !mod3 {
                    let a = self.ea();
                    self.st(MO_64, a, v)?;
                } else {
                    self.set_mm(rmm, v);
                }
            }
            0x011 | 0x111 | 0x029 | 0x129 | 0x17f | 0x27f => {
                let v = self.xmm(reg);
                if !mod3 {
                    let a = self.ea();
                    self.sto(a, &v)?;
                } else {
                    self.set_xmm(rmx, &v);
                }
            }
            0x211 => {
                let v = self.xmm(reg);
                if !mod3 {
                    let a = self.ea();
                    self.st(MO_32, a, l(&v, 0) as u64)?;
                } else {
                    let mut d = self.xmm(rmx);
                    set_l(&mut d, 0, l(&v, 0));
                    self.set_xmm(rmx, &d);
                }
            }
            0x311 => {
                let v = self.c().xmm[reg as usize][0];
                if !mod3 {
                    let a = self.ea();
                    self.st(MO_64, a, v)?;
                } else {
                    self.c().xmm[rmx as usize][0] = v;
                }
            }
            0x013 | 0x113 | 0x017 | 0x117 => {
                if mod3 {
                    return Err(Exc::Illegal);
                }
                let v = self.c().xmm[reg as usize][if b == 0x13 { 0 } else { 1 }];
                let a = self.ea();
                self.st(MO_64, a, v)?;
            }
            0x071..=0x073 | 0x171..=0x173 => {
                let val = i.imm & 0xff;
                let op = (i.modrm >> 3) & 7;
                // sse_op_table2
                let opb: Option<u8> = match (b, op) {
                    (0x71, 2) => Some(0xd1),
                    (0x71, 4) => Some(0xe1),
                    (0x71, 6) => Some(0xf1),
                    (0x72, 2) => Some(0xd2),
                    (0x72, 4) => Some(0xe2),
                    (0x72, 6) => Some(0xf2),
                    (0x73, 2) => Some(0xd3),
                    (0x73, 6) => Some(0xf3),
                    (0x73, 3) if b1 == 1 => Some(0x01),
                    (0x73, 7) if b1 == 1 => Some(0x02),
                    _ => None,
                };
                let Some(opb) = opb else {
                    return Err(Exc::Illegal);
                };
                let mut s = [0u8; 16];
                set_l(&mut s, 0, val as u32);
                if is_xmm {
                    let d = self.xmm(rmx);
                    let r = match opb {
                        0x01 | 0x02 => {
                            let shift = (val as usize).min(16);
                            let mut r = [0u8; 16];
                            if opb == 0x01 {
                                for k in 0..16 - shift {
                                    r[k] = d[k + shift];
                                }
                            } else {
                                for k in shift..16 {
                                    r[k] = d[k - shift];
                                }
                            }
                            r
                        }
                        _ => lane_op(opb, 1, &d, &s, 16).unwrap(),
                    };
                    self.set_xmm(rmx, &r);
                } else {
                    let mut d = [0u8; 16];
                    set_q(&mut d, 0, self.mm(rmm));
                    let r = lane_op(opb, 0, &d, &s, 8).unwrap();
                    self.set_mm(rmm, q(&r, 0));
                }
            }
            0x050 | 0x150 => {
                let s = self.xmm(rmx);
                let m = if b1 == 0 {
                    (0..4).map(|k| ((l(&s, k) >> 31) as u64) << k).sum::<u64>()
                } else {
                    (0..2).map(|k| ((q(&s, k) >> 63) as u64) << k).sum::<u64>()
                };
                self.c().regs[i.reg as usize] = m;
            }
            0x0c4 | 0x1c4 => {
                let loc = self.rm_loc();
                let v = self.ld_loc(MO_16, loc)? as u16;
                let val = i.imm as usize;
                if b1 != 0 {
                    let mut d = self.xmm(reg);
                    set_w(&mut d, val & 7, v);
                    self.set_xmm(reg, &d);
                } else {
                    let mut d = [0u8; 16];
                    set_q(&mut d, 0, self.mm(reg));
                    set_w(&mut d, val & 3, v);
                    self.set_mm(reg, q(&d, 0));
                }
            }
            0x0c5 | 0x1c5 => {
                if !mod3 {
                    return Err(Exc::Illegal);
                }
                let ot = if i.dflag == MO_64 { MO_64 } else { MO_32 };
                let val = i.imm as usize;
                let v = if b1 != 0 {
                    let s = self.xmm(rmx);
                    w(&s, val & 7)
                } else {
                    let mut s = [0u8; 16];
                    set_q(&mut s, 0, self.mm(rmm));
                    w(&s, val & 3)
                };
                self.setr(ot, i.reg, v as u64);
            }
            0x1d6 => {
                let v = self.c().xmm[reg as usize][0];
                if !mod3 {
                    let a = self.ea();
                    self.st(MO_64, a, v)?;
                } else {
                    self.c().xmm[rmx as usize] = [v, 0];
                }
            }
            0x2d6 => {
                self.enter_mmx();
                let v = self.mm(rmm);
                self.c().xmm[reg as usize] = [v, 0];
            }
            0x3d6 => {
                self.enter_mmx();
                let v = self.c().xmm[rmx as usize][0];
                self.set_mm(reg & 7, v);
            }
            0x0d7 | 0x1d7 => {
                if !mod3 {
                    return Err(Exc::Illegal);
                }
                let m: u64 = if b1 != 0 {
                    let s = self.xmm(rmx);
                    (0..16).map(|k| ((s[k] >> 7) as u64) << k).sum()
                } else {
                    let s = self.mm(rmm).to_le_bytes();
                    (0..8).map(|k| ((s[k] >> 7) as u64) << k).sum()
                };
                self.c().regs[i.reg as usize] = m;
            }
            0x02a | 0x12a | 0x22a | 0x32a | 0x02c | 0x12c | 0x22c | 0x32c | 0x02d | 0x12d | 0x22d | 0x32d => {
                return self.sse_cvt(b, b1)
            }
            _ => return self.sse_generic(b, b1, is_xmm, reg),
        }
        Ok(Flow::Next)
    }

    /// The generic path of `gen_sse`: `op(reg, rm)` with the source loaded from memory.
    fn sse_generic(&mut self, b: u8, b1: u8, is_xmm: bool, reg: u8) -> R<Flow> {
        let i = self.i;
        let mod3 = i.mod_ == 3;
        let n = if is_xmm { 16 } else { 8 };
        // the floating point operations of the generic path
        if super::sse_fp::is_fp(b) {
            return self.sse_fp(b, b1, reg);
        }
        if b == 0xf7 {
            return self.maskmov(is_xmm, reg);
        }
        if b == 0x79 {
            let s: V = if mod3 {
                self.xmm(i.rm)
            } else {
                let a = self.ea();
                self.ldo(a)?
            };
            let r = reg as usize;
            if b1 == 1 {
                let v = self.c().xmm[r][0];
                self.c().xmm[r][0] = extrq(v, s[1] as u32, s[0] as u32);
            } else {
                self.c().xmm[r][0] = insertq(q(&s, 0), s[9] as u32, s[8] as u32);
            }
            return Ok(Flow::Next);
        }
        let s: V = if is_xmm {
            if mod3 {
                self.xmm(i.rm)
            } else {
                let a = self.ea();
                self.ldo(a)?
            }
        } else if mod3 {
            let mut s = [0u8; 16];
            set_q(&mut s, 0, self.mm(i.rm & 7));
            s
        } else {
            let a = self.ea();
            let v = self.ld(MO_64, a)?;
            let mut s = [0u8; 16];
            set_q(&mut s, 0, v);
            s
        };
        let d: V = if is_xmm {
            self.xmm(reg)
        } else {
            let mut d = [0u8; 16];
            set_q(&mut d, 0, self.mm(reg));
            d
        };
        let r = match b {
            0x70 => {
                let order = i.imm as usize;
                let mut r = d;
                match b1 {
                    0 => {
                        for k in 0..4 {
                            set_w(&mut r, k, w(&s, (order >> (2 * k)) & 3));
                        }
                    }
                    1 => {
                        for k in 0..4 {
                            set_l(&mut r, k, l(&s, (order >> (2 * k)) & 3));
                        }
                    }
                    2 => {
                        r = s;
                        for k in 0..4 {
                            set_w(&mut r, 4 + k, w(&s, 4 + ((order >> (2 * k)) & 3)));
                        }
                    }
                    _ => {
                        r = s;
                        for k in 0..4 {
                            set_w(&mut r, k, w(&s, (order >> (2 * k)) & 3));
                        }
                    }
                }
                r
            }
            0xc6 => {
                let order = i.imm as usize;
                let mut r = d;
                if b1 == 0 {
                    set_l(&mut r, 0, l(&d, order & 3));
                    set_l(&mut r, 1, l(&d, (order >> 2) & 3));
                    set_l(&mut r, 2, l(&s, (order >> 4) & 3));
                    set_l(&mut r, 3, l(&s, (order >> 6) & 3));
                } else {
                    set_q(&mut r, 0, q(&d, order & 1));
                    set_q(&mut r, 1, q(&s, (order >> 1) & 1));
                }
                r
            }
            _ => match lane_op(b, b1, &d, &s, n) {
                Some(r) => r,
                None => return not_implemented(format!("SSE opcode 0F {:02X} (prefix {})", b, b1)),
            },
        };
        if is_xmm {
            self.set_xmm(reg, &r);
        } else {
            self.set_mm(reg, q(&r, 0));
        }
        Ok(Flow::Next)
    }
}
