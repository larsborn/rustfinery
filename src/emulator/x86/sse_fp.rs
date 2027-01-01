//! SSE, SSE2 and SSE3 floating point instructions after `gen_sse` and `ops_sse.h` of QEMU 5.0:
//! arithmetic, comparisons, conversions, and MASKMOVQ/MASKMOVDQU.
//!
//! The arithmetic uses [`super::softfloat`] with the SSE status of QEMU 5.0: the rounding mode
//! and DAZ come from MXCSR, the flush to zero bit of MXCSR does not reach the SSE status, and
//! the exception flags are never copied back into MXCSR.

use super::decode::*;
use super::exec::{Exc, Flow, X, R};
use super::flags::{CC_C, CC_P, CC_Z};
use super::softfloat::{self as sf, Pred};
use crate::emulator::uc::Host;

pub(super) type V = [u8; 16];

pub(super) fn l(v: &V, i: usize) -> u32 {
    u32::from_le_bytes(v[4 * i..4 * i + 4].try_into().unwrap())
}
pub(super) fn set_l(v: &mut V, i: usize, x: u32) {
    v[4 * i..4 * i + 4].copy_from_slice(&x.to_le_bytes());
}
pub(super) fn q(v: &V, i: usize) -> u64 {
    u64::from_le_bytes(v[8 * i..8 * i + 8].try_into().unwrap())
}
pub(super) fn set_q(v: &mut V, i: usize, x: u64) {
    v[8 * i..8 * i + 8].copy_from_slice(&x.to_le_bytes());
}

const F32_ONE: u32 = 0x3f80_0000;
const COMIS: [u64; 4] = [CC_C, CC_Z, 0, CC_Z | CC_P | CC_C];

/// Whether the generic path of `gen_sse` treats the opcode as a floating point operation.
pub fn is_fp(b: u8) -> bool {
    matches!(b, 0x2e | 0x2f | 0x51..=0x53 | 0x58..=0x5f | 0xc2 | 0xe6 | 0x7c | 0x7d | 0xd0)
}

impl<'a, H: Host> X<'a, H> {
    fn xmmv(&mut self, r: u8) -> V {
        let x = self.c().xmm[r as usize];
        let mut v = [0u8; 16];
        set_q(&mut v, 0, x[0]);
        set_q(&mut v, 1, x[1]);
        v
    }
    fn set_xmmv(&mut self, r: u8, v: &V) {
        self.c().xmm[r as usize] = [q(v, 0), q(v, 1)];
    }

    /// The floating point operations of the generic path: `op(xmm[reg], source)`.
    pub(crate) fn sse_fp(&mut self, b: u8, b1: u8, reg: u8) -> R<Flow> {
        let i = self.i;
        // the size of the memory operand: most scalar operations load 32 or 64 bits
        let s: V = if i.mod_ == 3 {
            self.xmmv(i.rm)
        } else {
            let sz = match b {
                0x51..=0x5a | 0x5c..=0x5f | 0xc2 => match b1 {
                    2 => 2,
                    3 => 3,
                    _ => 4,
                },
                0x2e | 0x2f => {
                    if b1 == 0 {
                        2
                    } else {
                        3
                    }
                }
                _ => 4,
            };
            let a = self.ea();
            let mut v = [0u8; 16];
            match sz {
                2 => set_l(&mut v, 0, self.ld(MO_32, a)? as u32),
                3 => set_q(&mut v, 0, self.ld(MO_64, a)?),
                _ => {
                    let lo = self.ld(MO_64, a)?;
                    let hi = self.ld(MO_64, a.wrapping_add(8))?;
                    set_q(&mut v, 0, lo);
                    set_q(&mut v, 1, hi);
                }
            }
            v
        };
        let mut d = self.xmmv(reg);
        let mut st = self.c().sse_status();
        let st = &mut st;
        // lane counts: ps 4, pd 2, ss 1, sd 1
        macro_rules! f32_lanes {
            ($n:expr, $f:expr) => {{
                for k in 0..$n {
                    let r = $f(l(&d, k), l(&s, k), &mut *st);
                    set_l(&mut d, k, r);
                }
            }};
        }
        macro_rules! f64_lanes {
            ($n:expr, $f:expr) => {{
                for k in 0..$n {
                    let r = $f(q(&d, k), q(&s, k), &mut *st);
                    set_q(&mut d, k, r);
                }
            }};
        }
        macro_rules! fop {
            ($f32:expr, $f64:expr) => {{
                match b1 {
                    0 => f32_lanes!(4, $f32),
                    1 => f64_lanes!(2, $f64),
                    2 => f32_lanes!(1, $f32),
                    _ => f64_lanes!(1, $f64),
                }
            }};
        }
        match b {
            0x58 => fop!(sf::f32_add, sf::f64_add),
            0x59 => fop!(sf::f32_mul, sf::f64_mul),
            0x5c => fop!(sf::f32_sub, sf::f64_sub),
            0x5e => fop!(sf::f32_div, sf::f64_div),
            0x51 => fop!(|_a, b, s: &mut sf::Status| sf::f32_sqrt(b, s), |_a, b, s: &mut sf::Status| sf::f64_sqrt(b, s)),
            0x5d => fop!(
                |a, b, s: &mut sf::Status| if sf::f32_pred(a, b, Pred::Lt, false, s) { a } else { b },
                |a, b, s: &mut sf::Status| if sf::f64_pred(a, b, Pred::Lt, false, s) { a } else { b }
            ),
            0x5f => fop!(
                |a, b, s: &mut sf::Status| if sf::f32_pred(b, a, Pred::Lt, false, s) { a } else { b },
                |a, b, s: &mut sf::Status| if sf::f64_pred(b, a, Pred::Lt, false, s) { a } else { b }
            ),
            0x52 => {
                let n = if b1 == 0 { 4 } else { 1 };
                for k in 0..n {
                    let r = sf::f32_sqrt(l(&s, k), st);
                    let r = sf::f32_div(F32_ONE, r, st);
                    set_l(&mut d, k, r);
                }
            }
            0x53 => {
                let n = if b1 == 0 { 4 } else { 1 };
                for k in 0..n {
                    let r = sf::f32_div(F32_ONE, l(&s, k), st);
                    set_l(&mut d, k, r);
                }
            }
            0x5a => match b1 {
                0 => {
                    let (s0, s1) = (l(&s, 0), l(&s, 1));
                    set_q(&mut d, 0, sf::f32_to_f64(s0, st));
                    set_q(&mut d, 1, sf::f32_to_f64(s1, st));
                }
                1 => {
                    let (s0, s1) = (q(&s, 0), q(&s, 1));
                    set_l(&mut d, 0, sf::f64_to_f32(s0, st));
                    set_l(&mut d, 1, sf::f64_to_f32(s1, st));
                    set_q(&mut d, 1, 0);
                }
                2 => set_q(&mut d, 0, sf::f32_to_f64(l(&s, 0), st)),
                _ => set_l(&mut d, 0, sf::f64_to_f32(q(&s, 0), st)),
            },
            0x5b => match b1 {
                0 => {
                    for k in 0..4 {
                        let r = sf::i64_to_f32(l(&s, k) as i32 as i64, st);
                        set_l(&mut d, k, r);
                    }
                }
                1 => {
                    let rm = st.rm;
                    for k in 0..4 {
                        let r = sf::x86_f32_to_i32(l(&s, k), rm, st);
                        set_l(&mut d, k, r as u32);
                    }
                }
                _ => {
                    for k in 0..4 {
                        let r = sf::x86_f32_to_i32(l(&s, k), sf::RM_ZERO, st);
                        set_l(&mut d, k, r as u32);
                    }
                }
            },
            0xe6 => match b1 {
                1 | 3 => {
                    let rm = if b1 == 1 { sf::RM_ZERO } else { st.rm };
                    let (s0, s1) = (q(&s, 0), q(&s, 1));
                    let r0 = sf::x86_f64_to_i32(s0, rm, st);
                    let r1 = sf::x86_f64_to_i32(s1, rm, st);
                    set_l(&mut d, 0, r0 as u32);
                    set_l(&mut d, 1, r1 as u32);
                    set_q(&mut d, 1, 0);
                }
                _ => {
                    let (l0, l1) = (l(&s, 0) as i32, l(&s, 1) as i32);
                    set_q(&mut d, 0, sf::i64_to_f64(l0 as i64, st));
                    set_q(&mut d, 1, sf::i64_to_f64(l1 as i64, st));
                }
            },
            0x7c | 0x7d => {
                let sub = b == 0x7d;
                if b1 == 3 {
                    let f = if sub { sf::f32_sub } else { sf::f32_add };
                    let r0 = f(l(&d, 0), l(&d, 1), st);
                    let r1 = f(l(&d, 2), l(&d, 3), st);
                    let r2 = f(l(&s, 0), l(&s, 1), st);
                    let r3 = f(l(&s, 2), l(&s, 3), st);
                    set_l(&mut d, 0, r0);
                    set_l(&mut d, 1, r1);
                    set_l(&mut d, 2, r2);
                    set_l(&mut d, 3, r3);
                } else {
                    let f = if sub { sf::f64_sub } else { sf::f64_add };
                    let r0 = f(q(&d, 0), q(&d, 1), st);
                    let r1 = f(q(&s, 0), q(&s, 1), st);
                    set_q(&mut d, 0, r0);
                    set_q(&mut d, 1, r1);
                }
            }
            0xd0 => {
                if b1 == 3 {
                    for k in 0..4 {
                        let f = if k & 1 == 0 { sf::f32_sub } else { sf::f32_add };
                        let r = f(l(&d, k), l(&s, k), st);
                        set_l(&mut d, k, r);
                    }
                } else {
                    let r0 = sf::f64_sub(q(&d, 0), q(&s, 0), st);
                    let r1 = sf::f64_add(q(&d, 1), q(&s, 1), st);
                    set_q(&mut d, 0, r0);
                    set_q(&mut d, 1, r1);
                }
            }
            0xc2 => {
                let val = (i.imm & 0xff) as u8;
                if val >= 8 {
                    return Err(Exc::Illegal);
                }
                let (pred, neg) = match val & 3 {
                    0 => (Pred::Eq, false),
                    1 => (Pred::Lt, false),
                    2 => (Pred::Le, false),
                    _ => (Pred::Unordered, false),
                };
                let neg = neg ^ (val >= 4);
                let quiet = matches!(pred, Pred::Eq | Pred::Unordered);
                let n = match b1 {
                    0 => 4,
                    1 => 2,
                    _ => 1,
                };
                if b1 & 1 == 0 {
                    for k in 0..n {
                        let t = sf::f32_pred(l(&d, k), l(&s, k), pred, quiet, st) ^ neg;
                        set_l(&mut d, k, if t { u32::MAX } else { 0 });
                    }
                } else {
                    for k in 0..n {
                        let t = sf::f64_pred(q(&d, k), q(&s, k), pred, quiet, st) ^ neg;
                        set_q(&mut d, k, if t { u64::MAX } else { 0 });
                    }
                }
            }
            0x2e | 0x2f => {
                let quiet = b == 0x2e;
                let ret = if b1 == 0 {
                    sf::f32_compare(l(&d, 0), l(&s, 0), quiet, st)
                } else {
                    sf::f64_compare(q(&d, 0), q(&s, 0), quiet, st)
                };
                self.set_eflags_cc(COMIS[(ret + 1) as usize]);
                return Ok(Flow::Next);
            }
            _ => return Err(Exc::Illegal),
        }
        self.set_xmmv(reg, &d);
        Ok(Flow::Next)
    }

    /// CVTPI2PS, CVTPI2PD, CVTSI2SS, CVTSI2SD, CVTTPS2PI, CVTTPD2PI, CVTPS2PI, CVTPD2PI,
    /// CVTTSS2SI, CVTTSD2SI, CVTSS2SI, CVTSD2SI (the special cases of `gen_sse`).
    pub(crate) fn sse_cvt(&mut self, b: u8, b1: u8) -> R<Flow> {
        let i = self.i;
        let reg = i.reg;
        let mut st = self.c().sse_status();
        let st = &mut st;
        match (b, b1) {
            (0x2a, 0) | (0x2a, 1) => {
                self.enter_mmx_state();
                let v = if i.mod_ != 3 {
                    let a = self.ea();
                    self.ld(MO_64, a)?
                } else {
                    self.c().fpu.regs[(i.modrm & 7) as usize].mant
                };
                let mut d = self.xmmv(reg);
                let (l0, l1) = (v as u32 as i32 as i64, (v >> 32) as u32 as i32 as i64);
                if b1 == 0 {
                    set_l(&mut d, 0, sf::i64_to_f32(l0, st));
                    set_l(&mut d, 1, sf::i64_to_f32(l1, st));
                } else {
                    set_q(&mut d, 0, sf::i64_to_f64(l0, st));
                    set_q(&mut d, 1, sf::i64_to_f64(l1, st));
                }
                self.set_xmmv(reg, &d);
            }
            (0x2a, _) => {
                let ot = if i.dflag == MO_64 { MO_64 } else { MO_32 };
                let loc = self.rm_loc();
                let v = self.ld_loc(ot, loc)?;
                let x = if ot == MO_32 { v as u32 as i32 as i64 } else { v as i64 };
                let mut d = self.xmmv(reg);
                if b1 == 2 {
                    set_l(&mut d, 0, sf::i64_to_f32(x, st));
                } else {
                    set_q(&mut d, 0, sf::i64_to_f64(x, st));
                }
                self.set_xmmv(reg, &d);
            }
            (0x2c, 0) | (0x2c, 1) | (0x2d, 0) | (0x2d, 1) => {
                self.enter_mmx_state();
                let s = if i.mod_ != 3 {
                    let a = self.ea();
                    let lo = self.ld(MO_64, a)?;
                    let hi = self.ld(MO_64, a.wrapping_add(8))?;
                    let mut v = [0u8; 16];
                    set_q(&mut v, 0, lo);
                    set_q(&mut v, 1, hi);
                    v
                } else {
                    self.xmmv(i.rm)
                };
                let rm = if b == 0x2c { sf::RM_ZERO } else { st.rm };
                let (r0, r1) = if b1 == 0 {
                    (sf::x86_f32_to_i32(l(&s, 0), rm, st), sf::x86_f32_to_i32(l(&s, 1), rm, st))
                } else {
                    (sf::x86_f64_to_i32(q(&s, 0), rm, st), sf::x86_f64_to_i32(q(&s, 1), rm, st))
                };
                let v = (r0 as u32 as u64) | ((r1 as u32 as u64) << 32);
                self.c().fpu.regs[(reg & 7) as usize].mant = v;
            }
            (0x2c, _) | (0x2d, _) => {
                let ot = if i.dflag == MO_64 { MO_64 } else { MO_32 };
                let s = if i.mod_ != 3 {
                    let a = self.ea();
                    let mut v = [0u8; 16];
                    if b1 & 1 != 0 {
                        set_q(&mut v, 0, self.ld(MO_64, a)?);
                    } else {
                        set_l(&mut v, 0, self.ld(MO_32, a)? as u32);
                    }
                    v
                } else {
                    self.xmmv(i.rm)
                };
                let rm = if b == 0x2c { sf::RM_ZERO } else { st.rm };
                let r = if ot == MO_32 {
                    let r = if b1 == 2 {
                        sf::x86_f32_to_i32(l(&s, 0), rm, st)
                    } else {
                        sf::x86_f64_to_i32(q(&s, 0), rm, st)
                    };
                    r as u32 as u64
                } else if b1 == 2 {
                    sf::x86_f32_to_i64(l(&s, 0), rm, st) as u64
                } else {
                    sf::x86_f64_to_i64(q(&s, 0), rm, st) as u64
                };
                self.setr(ot, reg, r);
            }
            _ => return Err(Exc::Illegal),
        }
        Ok(Flow::Next)
    }

    fn enter_mmx_state(&mut self) {
        let f = &mut self.c().fpu;
        f.top = 0;
        f.empty = [false; 8];
    }

    /// MASKMOVQ and MASKMOVDQU: byte stores of the helper to DS:rDI.
    pub(crate) fn maskmov(&mut self, is_xmm: bool, reg: u8) -> R<Flow> {
        let i = self.i;
        if i.mod_ != 3 {
            // the generic path loads the memory operand before it checks the ModRM byte
            let a = self.ea();
            self.ld(MO_64, a)?;
            if is_xmm {
                self.ld(MO_64, a.wrapping_add(8))?;
            }
            return Err(Exc::Illegal);
        }
        let aflag = i.aflag;
        let rdi = self.c().regs[7];
        let a0 = match aflag {
            MO_16 => rdi & 0xffff,
            MO_32 => rdi & 0xffff_ffff,
            _ => rdi,
        };
        let a = self.lea_seg(aflag, a0, 3, i.ovr as i32);
        let (d, s, n) = if is_xmm {
            (self.xmmv(reg), self.xmmv(i.rm), 16)
        } else {
            let mut d = [0u8; 16];
            let mut s = [0u8; 16];
            set_q(&mut d, 0, self.c().fpu.regs[(reg & 7) as usize].mant);
            set_q(&mut s, 0, self.c().fpu.regs[(i.modrm & 7) as usize].mant);
            (d, s, 8)
        };
        for k in 0..n {
            if s[k] & 0x80 != 0 {
                self.st_helper(MO_8, a.wrapping_add(k as u64), d[k] as u64)?;
            }
        }
        Ok(Flow::Next)
    }
}
