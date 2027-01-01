//! The x87 FPU after `translate.c` and `fpu_helper.c` of QEMU 5.0: loads, stores, arithmetic,
//! comparisons, integer and BCD conversions, the environment instructions, and the
//! transcendental instructions.
//!
//! Arithmetic uses the 80 bit softfloat of [`super::softfloat`], with the rounding mode and
//! precision of the control word. As in QEMU 5.0, the exception flags of softfloat never reach
//! the status word (only a division by zero sets ZE), and the flush to zero flag of the x87
//! softfloat state follows MXCSR.FZ.
//!
//! The transcendental instructions (`f2xm1`, `fyl2x`, `fptan`, `fpatan`, `fprem`, `fprem1`,
//! `fyl2xp1`, `fsin`, `fcos`, `fsincos`) compute in double precision with the C library of the
//! host, exactly as QEMU 5.0 does. unicorn 2.1.4 for Windows uses the math functions of the
//! Universal CRT; this port calls the same functions of the platform's C library, so the results
//! agree with the reference on Windows and may differ in the last bits elsewhere.
//!
//! Like unicorn, the last instruction pointer (`fpip`) and data pointer (`fpdp`) are recorded for
//! every x87 instruction except the control instructions.

use super::decode::*;
use super::exec::{Exc, Flow, X, R};
use super::flags::{CC_C, CC_P, CC_Z};
use super::softfloat as sf;
use super::state::F80;
use crate::emulator::uc::Host;

const ONE: F80 = F80 { se: 0x3fff, mant: 0x8000_0000_0000_0000 };
const L2T: F80 = F80 { se: 0x4000, mant: 0xd49a_784b_cd1b_8afe };
const L2E: F80 = F80 { se: 0x3fff, mant: 0xb8aa_3b29_5c17_f0bc };
const PI: F80 = F80 { se: 0x4000, mant: 0xc90f_daa2_2168_c235 };
const LG2: F80 = F80 { se: 0x3ffd, mant: 0x9a20_9a84_fbcf_f799 };
const LN2: F80 = F80 { se: 0x3ffe, mant: 0xb172_17f7_d1cf_79ac };
const ZERO: F80 = F80 { se: 0, mant: 0 };

const MAXTAN: f64 = 9223372036854775808.0;

/// The rounding modes of softfloat in the order of the RC field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Round {
    Nearest,
    Down,
    Up,
    Zero,
}

pub fn round_of(fpuc: u16) -> Round {
    match (fpuc >> 10) & 3 {
        0 => Round::Nearest,
        1 => Round::Down,
        2 => Round::Up,
        _ => Round::Zero,
    }
}

/// The math functions of the C library, called directly so that the compiler cannot replace
/// them with other formulations.
mod libm {
    extern "C" {
        fn pow(x: f64, y: f64) -> f64;
        fn log(x: f64) -> f64;
        fn tan(x: f64) -> f64;
        fn atan2(y: f64, x: f64) -> f64;
        fn sin(x: f64) -> f64;
        fn cos(x: f64) -> f64;
    }
    pub fn c_pow(x: f64, y: f64) -> f64 {
        unsafe { pow(std::hint::black_box(x), std::hint::black_box(y)) }
    }
    pub fn c_log(x: f64) -> f64 {
        unsafe { log(std::hint::black_box(x)) }
    }
    pub fn c_tan(x: f64) -> f64 {
        unsafe { tan(std::hint::black_box(x)) }
    }
    pub fn c_atan2(y: f64, x: f64) -> f64 {
        unsafe { atan2(std::hint::black_box(y), std::hint::black_box(x)) }
    }
    pub fn c_sin(x: f64) -> f64 {
        unsafe { sin(std::hint::black_box(x)) }
    }
    pub fn c_cos(x: f64) -> f64 {
        unsafe { cos(std::hint::black_box(x)) }
    }
}
use libm::*;

fn chs(mut a: F80) -> F80 {
    a.se ^= 0x8000;
    a
}

/// The translation time #UD cases of the x87 escape.
pub fn static_illegal(i: &Insn) -> bool {
    let rm = i.modrm & 7;
    let op = (((i.b & 7) as u8) << 3) | ((i.modrm >> 3) & 7);
    if i.mod_ != 3 {
        return matches!(op, 0x09 | 0x1c | 0x1e | 0x2d);
    }
    match op {
        0x0a | 0x3c => rm != 0,
        0x0c => matches!(rm, 2 | 3 | 6 | 7),
        0x0d => rm == 7,
        0x1c => rm >= 5,
        0x15 | 0x33 => rm != 1,
        0x14 | 0x16 | 0x17 | 0x1f | 0x2e | 0x2f => true,
        _ => false,
    }
}

const FCOM_CC: [u16; 4] = [0x0100, 0x4000, 0x0000, 0x4500];
const FCOMI_CC: [u64; 4] = [CC_C, CC_Z, 0, CC_Z | CC_P | CC_C];

impl<'a, H: Host> X<'a, H> {
    fn st_index(&mut self, n: u8) -> usize {
        ((self.c().fpu.top + n) & 7) as usize
    }
    fn st_get(&mut self, n: u8) -> F80 {
        let k = self.st_index(n);
        self.c().fpu.regs[k]
    }
    fn st_set(&mut self, n: u8, v: F80) {
        let k = self.st_index(n);
        self.c().fpu.regs[k] = v;
    }
    fn fpush(&mut self) {
        let f = &mut self.c().fpu;
        f.top = (f.top + 7) & 7;
        f.empty[f.top as usize] = false;
    }
    fn fpop(&mut self) {
        let f = &mut self.c().fpu;
        f.empty[f.top as usize] = true;
        f.top = (f.top + 1) & 7;
    }
    fn push_value(&mut self, v: F80) {
        let f = &mut self.c().fpu;
        let t = (f.top + 7) & 7;
        f.regs[t as usize] = v;
        f.top = t;
        f.empty[t as usize] = false;
    }
    fn fpus_value(&mut self) -> u64 {
        let f = &self.c().fpu;
        ((f.fpus & !0x3800) | ((f.top as u16 & 7) << 11)) as u64
    }
    fn fptag_value(&mut self) -> u64 {
        self.c().fpu.tag_word() as u64
    }
    fn fst(&mut self) -> sf::Status {
        self.c().fp_status()
    }
    fn fninit(&mut self) {
        let c = self.c();
        let f = &mut c.fpu;
        f.fpus = 0;
        f.top = 0;
        f.fpcs = 0;
        f.fpds = 0;
        f.fpip = 0;
        f.fpdp = 0;
        f.empty = [true; 8];
        c.set_fpuc(0x37f);
    }

    /// `fpu_set_exception`
    fn fpu_set_exception(&mut self, mask: u16) {
        let f = &mut self.c().fpu;
        f.fpus |= mask;
        if f.fpus & (!f.fpuc & 0x3f) != 0 {
            f.fpus |= 0x8080;
        }
    }

    /// `helper_fdiv`
    fn fdiv(&mut self, a: F80, b: F80) -> F80 {
        if sf::fx_is_zero(b) {
            self.fpu_set_exception(4);
        }
        let mut s = self.fst();
        sf::fx_div(a, b, &mut s)
    }

    /// `gen_helper_fp_arith_ST0_FT0`
    fn arith_st0_ft0(&mut self, op: u8) {
        let st0 = self.st_get(0);
        let ft0 = self.c().fpu.ft0;
        let mut s = self.fst();
        let r = match op {
            0 => sf::fx_add(st0, ft0, &mut s),
            1 => sf::fx_mul(st0, ft0, &mut s),
            2 | 3 => {
                self.fcom(false);
                return;
            }
            4 => sf::fx_sub(st0, ft0, &mut s),
            5 => sf::fx_sub(ft0, st0, &mut s),
            6 => self.fdiv(st0, ft0),
            _ => self.fdiv(ft0, st0),
        };
        self.st_set(0, r);
    }

    /// `gen_helper_fp_arith_STN_ST0`
    fn arith_stn_st0(&mut self, op: u8, n: u8) {
        let st0 = self.st_get(0);
        let stn = self.st_get(n);
        let mut s = self.fst();
        let r = match op {
            0 => sf::fx_add(stn, st0, &mut s),
            1 => sf::fx_mul(stn, st0, &mut s),
            4 => sf::fx_sub(st0, stn, &mut s),
            5 => sf::fx_sub(stn, st0, &mut s),
            6 => self.fdiv(st0, stn),
            7 => self.fdiv(stn, st0),
            _ => return,
        };
        self.st_set(n, r);
    }

    /// `helper_fcom_ST0_FT0` and `helper_fucom_ST0_FT0`
    fn fcom(&mut self, quiet: bool) {
        let st0 = self.st_get(0);
        let ft0 = self.c().fpu.ft0;
        let mut s = self.fst();
        let ret = sf::fx_compare(st0, ft0, quiet, &mut s);
        let f = &mut self.c().fpu;
        f.fpus = (f.fpus & !0x4500) | FCOM_CC[(ret + 1) as usize];
    }

    /// `helper_fcomi_ST0_FT0` and `helper_fucomi_ST0_FT0`
    fn fcomi(&mut self, quiet: bool) {
        let st0 = self.st_get(0);
        let ft0 = self.c().fpu.ft0;
        let mut s = self.fst();
        let ret = sf::fx_compare(st0, ft0, quiet, &mut s);
        let f = self.flags();
        let f = (f & !(CC_Z | CC_P | CC_C)) | FCOMI_CC[(ret + 1) as usize];
        self.set_eflags_cc(f);
    }

    fn set_ft0_stn(&mut self, n: u8) {
        let v = self.st_get(n);
        self.c().fpu.ft0 = v;
    }

    fn to_double(&mut self, a: F80) -> f64 {
        let mut s = self.fst();
        f64::from_bits(sf::fx_to_f64(a, &mut s))
    }

    fn from_double(&mut self, a: f64) -> F80 {
        let mut s = self.fst();
        sf::f64_to_fx(a.to_bits(), &mut s)
    }

    fn fstenv(&mut self, a: u64, data32: bool) -> R<()> {
        let fpus = self.fpus_value();
        let tag = self.fptag_value();
        let (fpuc, fpip, fpcs, fpdp, fpds) = {
            let f = &self.c().fpu;
            (f.fpuc as u64, f.fpip, f.fpcs as u64, f.fpdp, f.fpds as u64)
        };
        let vals = [fpuc, fpus, tag, fpip, fpcs, fpdp, fpds];
        if data32 {
            for (k, v) in vals.iter().enumerate() {
                self.st_helper(MO_32, a.wrapping_add(4 * k as u64), *v)?;
            }
        } else {
            for (k, v) in vals.iter().enumerate() {
                self.st_helper(MO_16, a.wrapping_add(2 * k as u64), *v)?;
            }
        }
        Ok(())
    }

    /// `cpu_set_fpus`
    fn set_fpus(&mut self, fpus: u16) {
        let f = &mut self.c().fpu;
        f.top = ((fpus >> 11) & 7) as u8;
        let fpus = fpus & !0x3800 & !0x8000;
        f.fpus = fpus | if fpus & 0x80 != 0 { 0x8000 } else { 0 };
    }

    fn fldenv(&mut self, a: u64, data32: bool) -> R<()> {
        let step = if data32 { 4 } else { 2 };
        let fpuc = self.ld(MO_16, a)?;
        self.c().set_fpuc(fpuc as u16);
        let fpus = self.ld(MO_16, a.wrapping_add(step))?;
        let mut tag = self.ld(MO_16, a.wrapping_add(2 * step))?;
        self.set_fpus(fpus as u16);
        let f = &mut self.c().fpu;
        for k in 0..8 {
            f.empty[k] = tag & 3 == 3;
            tag >>= 2;
        }
        Ok(())
    }

    fn ld80(&mut self, a: u64) -> R<F80> {
        let mant = self.ld(MO_64, a)?;
        let se = self.ld(MO_16, a.wrapping_add(8))? as u16;
        Ok(F80 { mant, se })
    }

    fn st80(&mut self, a: u64, v: F80) -> R<()> {
        self.st_helper(MO_64, a, v.mant)?;
        self.st_helper(MO_16, a.wrapping_add(8), v.se as u64)
    }

    /// `helper_fbld_ST0`
    fn fbld(&mut self, a: u64) -> R<()> {
        let mut val = 0u64;
        for i in (0..9u64).rev() {
            let v = self.ld(MO_8, a.wrapping_add(i))?;
            val = val.wrapping_mul(100).wrapping_add((v >> 4) * 10).wrapping_add(v & 0xf);
        }
        let mut tmp = sf::i64_to_fx(val as i64);
        if self.ld(MO_8, a.wrapping_add(9))? & 0x80 != 0 {
            tmp = chs(tmp);
        }
        self.fpush();
        self.st_set(0, tmp);
        Ok(())
    }

    /// `helper_fbst_ST0`
    fn fbst(&mut self, a: u64) -> R<()> {
        let st0 = self.st_get(0);
        let mut s = self.fst();
        let mut val = sf::fx_to_i64(st0, &mut s);
        let mut p = a;
        let end = a.wrapping_add(9);
        if val < 0 {
            self.st_helper(MO_8, end, 0x80)?;
            if val != i64::MIN {
                val = -val;
            }
        } else {
            self.st_helper(MO_8, end, 0)?;
        }
        while p < end {
            if val == 0 {
                break;
            }
            let v = val % 100;
            val /= 100;
            let b = ((((v / 10) as u32) << 4) as i32 | (v % 10) as i32) as u64;
            self.st_helper(MO_8, p, b)?;
            p = p.wrapping_add(1);
        }
        while p < end {
            self.st_helper(MO_8, p, 0)?;
            p = p.wrapping_add(1);
        }
        Ok(())
    }

    pub(crate) fn fwait(&mut self) -> R<Flow> {
        Ok(Flow::Next)
    }

    fn transcendental(&mut self, op: u8, rm: u8) {
        let st0 = self.st_get(0);
        match (op, rm) {
            (0x0e, 0) => {
                // f2xm1
                let v = self.to_double(st0);
                let r = c_pow(2.0, v) - 1.0;
                let r = self.from_double(r);
                self.st_set(0, r);
            }
            (0x0e, 1) | (0x0f, 1) => {
                // fyl2x, fyl2xp1
                let mut t = self.to_double(st0);
                let ok = if rm == 1 && op == 0x0f { (t + 1.0) > 0.0 } else { t > 0.0 };
                if ok {
                    t = if op == 0x0f { c_log(t + 1.0) } else { c_log(t) } / std::f64::consts::LN_2;
                    let st1 = self.st_get(1);
                    t *= self.to_double(st1);
                    let r = self.from_double(t);
                    self.st_set(1, r);
                    self.fpop();
                } else {
                    let f = &mut self.c().fpu;
                    f.fpus &= !0x4700;
                    f.fpus |= 0x400;
                }
            }
            (0x0e, 2) => {
                // fptan
                let t = self.to_double(st0);
                if t > MAXTAN || t < -MAXTAN {
                    self.c().fpu.fpus |= 0x400;
                } else {
                    let r = self.from_double(c_tan(t));
                    self.st_set(0, r);
                    self.fpush();
                    self.st_set(0, ONE);
                    self.c().fpu.fpus &= !0x400;
                }
            }
            (0x0e, 3) => {
                // fpatan
                let st1 = self.st_get(1);
                let a = self.to_double(st1);
                let b = self.to_double(st0);
                let r = self.from_double(c_atan2(a, b));
                self.st_set(1, r);
                self.fpop();
            }
            (0x0e, 5) | (0x0f, 0) => self.fprem(op == 0x0e),
            (0x0f, 3) | (0x0f, 6) | (0x0f, 7) => {
                // fsincos, fsin, fcos
                let t = self.to_double(st0);
                if t > MAXTAN || t < -MAXTAN {
                    self.c().fpu.fpus |= 0x400;
                } else {
                    match rm {
                        3 => {
                            let r = self.from_double(c_sin(t));
                            self.st_set(0, r);
                            self.fpush();
                            let r = self.from_double(c_cos(t));
                            self.st_set(0, r);
                        }
                        6 => {
                            let r = self.from_double(c_sin(t));
                            self.st_set(0, r);
                        }
                        _ => {
                            let r = self.from_double(c_cos(t));
                            self.st_set(0, r);
                        }
                    }
                    self.c().fpu.fpus &= !0x400;
                }
            }
            _ => {}
        }
    }

    /// `helper_fprem1` (`round`) and `helper_fprem`
    fn fprem(&mut self, round: bool) {
        let a = self.st_get(0);
        let b = self.st_get(1);
        let mut st0 = self.to_double(a);
        let st1 = self.to_double(b);
        if st0.is_infinite() || st0.is_nan() || st1.is_nan() || st1 == 0.0 {
            let r = self.from_double(f64::NAN);
            self.st_set(0, r);
            self.c().fpu.fpus &= !0x4700;
            return;
        }
        let fpsrcop = st0;
        let fptemp = st1;
        let expdif = (a.se & 0x7fff) as i32 - (b.se & 0x7fff) as i32;
        if expdif < 0 {
            self.c().fpu.fpus &= !0x4700;
            return;
        }
        if expdif < 53 {
            let mut dblq = fpsrcop / fptemp;
            dblq = if round {
                // the MSVC build of unicorn defines `rint` as `floor(x < 0 ? x - 0.5 : x + 0.5)`
                // (qemu/include/qemu/compiler.h)
                (if dblq < 0.0 { dblq - 0.5 } else { dblq + 0.5 }).floor()
            } else if dblq < 0.0 {
                dblq.ceil()
            } else {
                dblq.floor()
            };
            st0 = fpsrcop - fptemp * dblq;
            let q = if dblq < 0.0 { (-dblq) as i64 } else { dblq as i64 };
            let f = &mut self.c().fpu;
            f.fpus &= !0x4700;
            f.fpus |= ((q & 4) << 6) as u16;
            f.fpus |= ((q & 2) << 13) as u16;
            f.fpus |= ((q & 1) << 9) as u16;
        } else {
            self.c().fpu.fpus |= 0x400;
            let n = if round { 50 } else { 32 + (expdif % 32) };
            let fptemp = c_pow(2.0, (expdif - n) as f64);
            let mut q = (st0 / st1) / fptemp;
            q = if q < 0.0 { -(q.abs().floor()) } else { q.floor() };
            st0 -= st1 * q * fptemp;
        }
        let r = self.from_double(st0);
        self.st_set(0, r);
    }

    pub(crate) fn x87(&mut self) -> R<Flow> {
        let i = self.i;
        let b = i.b;
        let modrm = i.modrm;
        let rm = modrm & 7;
        let op = (((b & 7) as u8) << 3) | ((modrm >> 3) & 7);
        let mut update_fip = true;
        if i.mod_ != 3 {
            let m = i.mem.unwrap();
            let last_addr = self.ea_raw(&m, 0);
            let a = self.lea_seg(i.aflag, last_addr, m.def_seg as i32, i.ovr as i32);
            let mut update_fdp = true;
            let data32 = i.dflag != MO_16;
            // `data32` is `dflag - 1` in QEMU: the register area of fnsave lies 56 bytes in with REX.W
            let shift: u64 = (i.dflag as u64).saturating_sub(1);
            match op {
                0x00..=0x07 | 0x10..=0x17 | 0x20..=0x27 | 0x30..=0x37 => {
                    let mut s = self.fst();
                    let ft0 = match op >> 4 {
                        0 => sf::f32_to_fx(self.ld(MO_32, a)? as u32, &mut s),
                        1 => sf::i32_to_fx(self.ld(MO_32, a)? as u32 as i32),
                        2 => sf::f64_to_fx(self.ld(MO_64, a)?, &mut s),
                        _ => sf::i32_to_fx(self.ld(MO_16, a)? as u16 as i16 as i32),
                    };
                    self.c().fpu.ft0 = ft0;
                    self.arith_st0_ft0(op & 7);
                    if op & 7 == 3 {
                        self.fpop();
                    }
                }
                0x08 | 0x0a | 0x0b | 0x18..=0x1b | 0x28..=0x2b | 0x38..=0x3b => match op & 7 {
                    0 => {
                        let mut s = self.fst();
                        let v = match op >> 4 {
                            0 => sf::f32_to_fx(self.ld(MO_32, a)? as u32, &mut s),
                            1 => sf::i32_to_fx(self.ld(MO_32, a)? as u32 as i32),
                            2 => sf::f64_to_fx(self.ld(MO_64, a)?, &mut s),
                            _ => sf::i32_to_fx(self.ld(MO_16, a)? as u16 as i16 as i32),
                        };
                        self.push_value(v);
                    }
                    1 => {
                        let st0 = self.st_get(0);
                        let mut s = self.fst();
                        match op >> 4 {
                            1 => {
                                let v = sf::fx_to_i32_rtz(st0, &mut s);
                                self.st(MO_32, a, v as u32 as u64)?;
                            }
                            2 => {
                                let v = sf::fx_to_i64_rtz(st0, &mut s);
                                self.st(MO_64, a, v as u64)?;
                            }
                            _ => {
                                let mut v = sf::fx_to_i32_rtz(st0, &mut s);
                                if v != v as i16 as i32 {
                                    v = -32768;
                                }
                                self.st(MO_16, a, v as u32 as u64)?;
                            }
                        }
                        self.fpop();
                    }
                    _ => {
                        let st0 = self.st_get(0);
                        let mut s = self.fst();
                        match op >> 4 {
                            0 => {
                                let v = sf::fx_to_f32(st0, &mut s);
                                self.st(MO_32, a, v as u64)?;
                            }
                            1 => {
                                let mut v = sf::fx_to_i32(st0, &mut s);
                                if s.flags & sf::FLAG_INVALID != 0 {
                                    v = i32::MIN;
                                }
                                self.st(MO_32, a, v as u32 as u64)?;
                            }
                            2 => {
                                let v = sf::fx_to_f64(st0, &mut s);
                                self.st(MO_64, a, v)?;
                            }
                            _ => {
                                let mut v = sf::fx_to_i32(st0, &mut s);
                                if v != v as i16 as i32 {
                                    v = -32768;
                                }
                                self.st(MO_16, a, v as u32 as u64)?;
                            }
                        }
                        if op & 7 == 3 {
                            self.fpop();
                        }
                    }
                },
                0x0c => {
                    self.fldenv(a, data32)?;
                    update_fip = false;
                    update_fdp = false;
                }
                0x0d => {
                    let v = self.ld(MO_16, a)?;
                    self.c().set_fpuc(v as u16);
                    update_fip = false;
                    update_fdp = false;
                }
                0x0e => {
                    self.fstenv(a, data32)?;
                    update_fip = false;
                    update_fdp = false;
                }
                0x0f => {
                    let v = self.c().fpu.fpuc as u64;
                    self.st(MO_16, a, v)?;
                    update_fip = false;
                    update_fdp = false;
                }
                0x1d => {
                    let v = self.ld80(a)?;
                    self.push_value(v);
                }
                0x1f => {
                    let v = self.st_get(0);
                    self.st80(a, v)?;
                    self.fpop();
                }
                0x2c => {
                    self.fldenv(a, data32)?;
                    let mut p = a.wrapping_add(14 << shift);
                    for k in 0..8u8 {
                        let v = self.ld80(p)?;
                        self.st_set(k, v);
                        p = p.wrapping_add(10);
                    }
                    update_fip = false;
                    update_fdp = false;
                }
                0x2e => {
                    self.fstenv(a, data32)?;
                    let mut p = a.wrapping_add(14 << shift);
                    for k in 0..8u8 {
                        let v = self.st_get(k);
                        self.st80(p, v)?;
                        p = p.wrapping_add(10);
                    }
                    self.fninit();
                    update_fip = false;
                    update_fdp = false;
                }
                0x2f => {
                    let v = self.fpus_value();
                    self.st(MO_16, a, v)?;
                    update_fip = false;
                    update_fdp = false;
                }
                0x3c => self.fbld(a)?,
                0x3d => {
                    let v = self.ld(MO_64, a)?;
                    self.push_value(sf::i64_to_fx(v as i64));
                }
                0x3e => {
                    self.fbst(a)?;
                    self.fpop();
                }
                0x3f => {
                    let st0 = self.st_get(0);
                    let mut s = self.fst();
                    let mut v = sf::fx_to_i64(st0, &mut s);
                    if s.flags & sf::FLAG_INVALID != 0 {
                        v = i64::MIN;
                    }
                    self.st(MO_64, a, v as u64)?;
                    self.fpop();
                }
                _ => return Err(Exc::Illegal),
            }
            if update_fdp {
                let seg = if i.ovr >= 0 { i.ovr as usize } else { m.def_seg as usize };
                let sel = self.c().segs[seg].selector;
                let f = &mut self.c().fpu;
                f.fpds = sel;
                f.fpdp = last_addr;
            }
        } else {
            let opreg = rm;
            match op {
                0x08 => {
                    self.fpush();
                    // fpush, then ST0 = ST(opreg + 1) relative to the new top
                    let v = self.st_get((opreg + 1) & 7);
                    self.st_set(0, v);
                }
                0x09 | 0x29 | 0x39 => {
                    let a = self.st_get(opreg);
                    let s0 = self.st_get(0);
                    self.st_set(opreg, s0);
                    self.st_set(0, a);
                }
                0x0a => {
                    if rm != 0 {
                        return Err(Exc::Illegal);
                    }
                    update_fip = false;
                }
                0x0c => match rm {
                    0 => {
                        let v = self.st_get(0);
                        self.st_set(0, chs(v));
                    }
                    1 => {
                        let mut v = self.st_get(0);
                        v.se &= 0x7fff;
                        self.st_set(0, v);
                    }
                    4 => {
                        self.c().fpu.ft0 = ZERO;
                        self.fcom(false);
                    }
                    5 => {
                        // fxam
                        let t = self.st_get(0);
                        let top = self.c().fpu.top as usize;
                        let empty = self.c().fpu.empty[top];
                        let f = &mut self.c().fpu;
                        f.fpus &= !0x4700;
                        if t.se & 0x8000 != 0 {
                            f.fpus |= 0x200;
                        }
                        if empty {
                            f.fpus |= 0x4100;
                        } else {
                            let e = t.se & 0x7fff;
                            if e == 0x7fff {
                                f.fpus |= if t.mant == 0x8000_0000_0000_0000 { 0x500 } else { 0x100 };
                            } else if e == 0 {
                                f.fpus |= if t.mant == 0 { 0x4000 } else { 0x4400 };
                            } else {
                                f.fpus |= 0x400;
                            }
                        }
                    }
                    _ => return Err(Exc::Illegal),
                },
                0x0d => {
                    let c = match rm {
                        0 => ONE,
                        1 => L2T,
                        2 => L2E,
                        3 => PI,
                        4 => LG2,
                        5 => LN2,
                        6 => ZERO,
                        _ => return Err(Exc::Illegal),
                    };
                    self.fpush();
                    self.st_set(0, c);
                }
                0x0e => match rm {
                    4 => {
                        // fxtract
                        let t = self.st_get(0);
                        if sf::fx_is_zero(t) {
                            let mut s = self.fst();
                            let r = sf::fx_div(chs(ONE), ZERO, &mut s);
                            self.st_set(0, r);
                            self.fpush();
                            self.st_set(0, t);
                        } else {
                            let expdif = (t.se & 0x7fff) as i32 - 16383;
                            self.st_set(0, sf::i32_to_fx(expdif));
                            self.fpush();
                            self.st_set(0, F80 { se: (t.se & !0x7fff) | 16383, mant: t.mant });
                        }
                    }
                    6 => {
                        let f = &mut self.c().fpu;
                        f.top = (f.top + 7) & 7;
                        f.fpus &= !0x4700;
                    }
                    7 => {
                        let f = &mut self.c().fpu;
                        f.top = (f.top + 1) & 7;
                        f.fpus &= !0x4700;
                    }
                    _ => self.transcendental(op, rm),
                },
                0x0f => match rm {
                    2 => {
                        // fsqrt
                        let v = self.st_get(0);
                        if sf::fx_is_neg(v) {
                            let f = &mut self.c().fpu;
                            f.fpus &= !0x4700;
                            f.fpus |= 0x400;
                        }
                        let mut s = self.fst();
                        let r = sf::fx_sqrt(v, &mut s);
                        self.st_set(0, r);
                    }
                    4 => {
                        let v = self.st_get(0);
                        let mut s = self.fst();
                        let r = sf::fx_round_to_int(v, &mut s);
                        self.st_set(0, r);
                    }
                    5 => {
                        // fscale
                        let st1 = self.st_get(1);
                        if sf::fx_is_any_nan(st1) {
                            self.st_set(0, st1);
                        } else {
                            let mut s = self.fst();
                            let n = sf::fx_to_i32_rtz(st1, &mut s);
                            let st0 = self.st_get(0);
                            let r = sf::fx_scalbn(st0, n, &mut s);
                            self.st_set(0, r);
                        }
                    }
                    _ => self.transcendental(op, rm),
                },
                0x00 | 0x01 | 0x04..=0x07 => {
                    self.set_ft0_stn(opreg);
                    self.arith_st0_ft0(op & 7);
                }
                0x20 | 0x21 | 0x24..=0x27 => self.arith_stn_st0(op & 7, opreg),
                0x30 | 0x31 | 0x34..=0x37 => {
                    self.arith_stn_st0(op & 7, opreg);
                    self.fpop();
                }
                0x02 | 0x22 => {
                    self.set_ft0_stn(opreg);
                    self.fcom(false);
                }
                0x03 | 0x23 | 0x32 => {
                    self.set_ft0_stn(opreg);
                    self.fcom(false);
                    self.fpop();
                }
                0x15 => {
                    if rm != 1 {
                        return Err(Exc::Illegal);
                    }
                    self.set_ft0_stn(1);
                    self.fcom(true);
                    self.fpop();
                    self.fpop();
                }
                0x1c => match rm {
                    0 | 1 | 4 => {}
                    2 => {
                        self.c().fpu.fpus &= 0x7f00;
                        update_fip = false;
                    }
                    3 => {
                        self.fninit();
                        update_fip = false;
                    }
                    _ => return Err(Exc::Illegal),
                },
                0x1d | 0x1e => {
                    self.set_ft0_stn(opreg);
                    self.fcomi(op == 0x1d);
                }
                0x28 => {
                    let k = self.st_index(opreg);
                    self.c().fpu.empty[k] = true;
                }
                0x2a => {
                    let v = self.st_get(0);
                    self.st_set(opreg, v);
                }
                0x2b | 0x0b | 0x3a | 0x3b => {
                    let v = self.st_get(0);
                    self.st_set(opreg, v);
                    self.fpop();
                }
                0x2c | 0x2d => {
                    self.set_ft0_stn(opreg);
                    self.fcom(true);
                    if op == 0x2d {
                        self.fpop();
                    }
                }
                0x33 => {
                    if rm != 1 {
                        return Err(Exc::Illegal);
                    }
                    self.set_ft0_stn(1);
                    self.fcom(false);
                    self.fpop();
                    self.fpop();
                }
                0x38 => {
                    let k = self.st_index(opreg);
                    self.c().fpu.empty[k] = true;
                    self.fpop();
                }
                0x3c => {
                    if rm != 0 {
                        return Err(Exc::Illegal);
                    }
                    let v = self.fpus_value();
                    self.setr(MO_16, 0, v);
                }
                0x3d | 0x3e => {
                    self.set_ft0_stn(opreg);
                    self.fcomi(op == 0x3d);
                    self.fpop();
                }
                0x10..=0x13 | 0x18..=0x1b => {
                    let cc = match op & 3 {
                        0 => 0x2, // B
                        1 => 0x4, // Z
                        2 => 0x6, // BE
                        _ => 0xa, // P
                    };
                    let mut t = self.cond(cc);
                    if op & 8 != 0 {
                        t = !t;
                    }
                    if t {
                        let v = self.st_get(opreg);
                        self.st_set(0, v);
                    }
                }
                _ => return Err(Exc::Illegal),
            }
        }
        if update_fip {
            let cs = self.c().segs[1].selector;
            let f = &mut self.c().fpu;
            f.fpcs = cs;
            f.fpip = i.addr;
        }
        Ok(Flow::Next)
    }
}
