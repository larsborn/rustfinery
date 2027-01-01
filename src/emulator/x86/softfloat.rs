//! A bit exact port of the parts of QEMU's softfloat (QEMU 5.0 as bundled in unicorn 2.1.4,
//! `fpu/softfloat.c` and `fpu/softfloat-specialize.inc.c` for an x86 target) that the x86
//! helpers use: single and double precision through the decomposed `FloatParts` code, the old
//! style comparisons, and the 80 bit extended precision arithmetic of SoftFloat 2.
//!
//! The hardfloat fast paths of QEMU compute the same results as the soft paths (they are used
//! for normal operands only and fall back for every case that could differ), so only the soft
//! paths are ported. NaN propagation follows the x87 rules of `pickNaN` for SSE as well, as QEMU
//! 5.0 does; the default NaN has the sign bit set.

use super::state::F80;

pub const FLAG_INVALID: u8 = 1;
pub const FLAG_DIVBYZERO: u8 = 4;
pub const FLAG_OVERFLOW: u8 = 8;
pub const FLAG_UNDERFLOW: u8 = 16;
pub const FLAG_INEXACT: u8 = 32;
pub const FLAG_INPUT_DENORMAL: u8 = 64;
pub const FLAG_OUTPUT_DENORMAL: u8 = 128;

/// Rounding modes with the numbers of softfloat, which are those of the x87 RC field.
pub const RM_NEAREST: u8 = 0;
pub const RM_DOWN: u8 = 1;
pub const RM_UP: u8 = 2;
pub const RM_ZERO: u8 = 3;

/// `float_status`: the fields that matter for x86.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub rm: u8,
    pub flags: u8,
    /// `floatx80_rounding_precision`: 32, 64, 80 (or 0, which acts as 80).
    pub prec: u8,
    pub ftz: bool,
    pub fiz: bool,
}

impl Status {
    fn raise(&mut self, f: u8) {
        self.flags |= f;
    }
}

// ------------------------------------------------------------------------------------------
// helpers of softfloat-macros.h

fn shift32_right_jamming(a: u32, count: i32) -> u32 {
    if count == 0 {
        a
    } else if count < 32 {
        (a >> count) | ((a << ((-count) & 31)) != 0) as u32
    } else {
        (a != 0) as u32
    }
}

fn shift64_right_jamming(a: u64, count: i32) -> u64 {
    if count == 0 {
        a
    } else if count < 64 {
        (a >> count) | ((a << ((-count) & 63)) != 0) as u64
    } else {
        (a != 0) as u64
    }
}

fn shift64_extra_right_jamming(a0: u64, a1: u64, count: i32) -> (u64, u64) {
    let neg = (-count) & 63;
    if count == 0 {
        (a0, a1)
    } else if count < 64 {
        (a0 >> count, (a0 << neg) | (a1 != 0) as u64)
    } else if count == 64 {
        (0, a0 | (a1 != 0) as u64)
    } else {
        (0, ((a0 | a1) != 0) as u64)
    }
}

fn shift128_right(a0: u64, a1: u64, count: i32) -> (u64, u64) {
    let neg = (-count) & 63;
    if count == 0 {
        (a0, a1)
    } else if count < 64 {
        (a0 >> count, (a0 << neg) | (a1 >> count))
    } else {
        (0, if count < 128 { a0 >> (count & 63) } else { 0 })
    }
}

fn shift128_right_jamming(a0: u64, a1: u64, count: i32) -> (u64, u64) {
    let neg = (-count) & 63;
    if count == 0 {
        (a0, a1)
    } else if count < 64 {
        (a0 >> count, (a0 << neg) | (a1 >> count) | ((a1 << neg) != 0) as u64)
    } else if count == 64 {
        (0, a0 | (a1 != 0) as u64)
    } else if count < 128 {
        (0, (a0 >> (count & 63)) | (((a0 << neg) | a1) != 0) as u64)
    } else {
        (0, ((a0 | a1) != 0) as u64)
    }
}

fn short_shift128_left(a0: u64, a1: u64, count: i32) -> (u64, u64) {
    if count == 0 {
        (a0, a1)
    } else {
        ((a0 << count) | (a1 >> ((-count) & 63)), a1 << count)
    }
}

fn add128(a0: u64, a1: u64, b0: u64, b1: u64) -> (u64, u64) {
    let z1 = a1.wrapping_add(b1);
    (a0.wrapping_add(b0).wrapping_add((z1 < a1) as u64), z1)
}

fn sub128(a0: u64, a1: u64, b0: u64, b1: u64) -> (u64, u64) {
    (a0.wrapping_sub(b0).wrapping_sub((a1 < b1) as u64), a1.wrapping_sub(b1))
}

fn add192(a0: u64, a1: u64, a2: u64, b0: u64, b1: u64, b2: u64) -> (u64, u64, u64) {
    let z2 = a2.wrapping_add(b2);
    let carry1 = (z2 < a2) as u64;
    let mut z1 = a1.wrapping_add(b1);
    let carry0 = (z1 < a1) as u64;
    let mut z0 = a0.wrapping_add(b0);
    z1 = z1.wrapping_add(carry1);
    z0 = z0.wrapping_add((z1 < carry1) as u64);
    z0 = z0.wrapping_add(carry0);
    (z0, z1, z2)
}

fn sub192(a0: u64, a1: u64, a2: u64, b0: u64, b1: u64, b2: u64) -> (u64, u64, u64) {
    let z2 = a2.wrapping_sub(b2);
    let borrow1 = (a2 < b2) as u64;
    let mut z1 = a1.wrapping_sub(b1);
    let borrow0 = (a1 < b1) as u64;
    let mut z0 = a0.wrapping_sub(b0);
    z0 = z0.wrapping_sub((z1 < borrow1) as u64);
    z1 = z1.wrapping_sub(borrow1);
    z0 = z0.wrapping_sub(borrow0);
    (z0, z1, z2)
}

fn mul64_to_128(a: u64, b: u64) -> (u64, u64) {
    let p = (a as u128) * (b as u128);
    ((p >> 64) as u64, p as u64)
}

fn lt128(a0: u64, a1: u64, b0: u64, b1: u64) -> bool {
    a0 < b0 || (a0 == b0 && a1 < b1)
}

fn estimate_div128_to64(a0: u64, a1: u64, b: u64) -> u64 {
    if b <= a0 {
        return u64::MAX;
    }
    let b0 = b >> 32;
    let mut z: u64 = if b0 << 32 <= a0 { 0xFFFF_FFFF_0000_0000 } else { (a0 / b0) << 32 };
    let (t0, t1) = mul64_to_128(b, z);
    let (mut rem0, mut rem1) = sub128(a0, a1, t0, t1);
    while (rem0 as i64) < 0 {
        z = z.wrapping_sub(0x1_0000_0000);
        let b1 = b << 32;
        let r = add128(rem0, rem1, b0, b1);
        rem0 = r.0;
        rem1 = r.1;
    }
    rem0 = (rem0 << 32) | (rem1 >> 32);
    z |= if b0 << 32 <= rem0 { 0xFFFF_FFFF } else { rem0 / b0 };
    z
}

fn estimate_sqrt32(a_exp: i32, a: u32) -> u32 {
    const ODD: [u16; 16] = [
        0x0004, 0x0022, 0x005D, 0x00B1, 0x011D, 0x019F, 0x0236, 0x02E0, 0x039C, 0x0468, 0x0545, 0x0631, 0x072B, 0x0832,
        0x0946, 0x0A67,
    ];
    const EVEN: [u16; 16] = [
        0x0A2D, 0x08AF, 0x075A, 0x0629, 0x051A, 0x0429, 0x0356, 0x029E, 0x0200, 0x0179, 0x0109, 0x00AF, 0x0068, 0x0034,
        0x0012, 0x0002,
    ];
    let mut a = a;
    let index = ((a >> 27) & 15) as usize;
    let mut z: u32;
    if a_exp & 1 != 0 {
        z = 0x4000u32.wrapping_add(a >> 17).wrapping_sub(ODD[index] as u32);
        z = ((a / z) << 14).wrapping_add(z << 15);
        a >>= 1;
    } else {
        z = 0x8000u32.wrapping_add(a >> 17).wrapping_sub(EVEN[index] as u32);
        z = (a / z).wrapping_add(z);
        z = if 0x20000 <= z { 0xFFFF_8000 } else { z << 15 };
        if z <= a {
            return ((a as i32) >> 1) as u32;
        }
    }
    ((((a as u64) << 31) / z as u64) as u32).wrapping_add(z >> 1)
}

// ------------------------------------------------------------------------------------------
// FloatParts

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Cls {
    Zero,
    Normal,
    Inf,
    QNan,
    SNan,
}

impl Cls {
    fn is_nan(self) -> bool {
        self >= Cls::QNan
    }
}

#[derive(Clone, Copy, Debug)]
struct Parts {
    frac: u64,
    exp: i32,
    cls: Cls,
    sign: bool,
}

const BINARY_POINT: i32 = 62;
const IMPLICIT_BIT: u64 = 1 << BINARY_POINT;
const OVERFLOW_BIT: u64 = IMPLICIT_BIT << 1;

struct Fmt {
    exp_size: i32,
    exp_bias: i32,
    exp_max: i32,
    frac_size: i32,
    frac_shift: i32,
    frac_lsbm1: u64,
    round_mask: u64,
    roundeven_mask: u64,
}

const fn fmt(e: i32, f: i32) -> Fmt {
    Fmt {
        exp_size: e,
        exp_bias: ((1 << e) - 1) >> 1,
        exp_max: (1 << e) - 1,
        frac_size: f,
        frac_shift: BINARY_POINT - f,
        frac_lsbm1: 1u64 << ((BINARY_POINT - f) - 1),
        round_mask: (1u64 << (BINARY_POINT - f)) - 1,
        roundeven_mask: (2u64 << (BINARY_POINT - f)) - 1,
    }
}

const F32: Fmt = fmt(8, 23);
const F64: Fmt = fmt(11, 52);

fn unpack_raw(p: &Fmt, raw: u64) -> Parts {
    Parts {
        cls: Cls::Zero,
        sign: (raw >> (p.frac_size + p.exp_size)) & 1 != 0,
        exp: ((raw >> p.frac_size) & ((1u64 << p.exp_size) - 1)) as i32,
        frac: raw & ((1u64 << p.frac_size) - 1),
    }
}

fn pack_raw(p: &Fmt, x: Parts) -> u64 {
    let frac = x.frac & ((1u64 << p.frac_size) - 1);
    let exp = ((x.exp as u64) & ((1u64 << p.exp_size) - 1)) << p.frac_size;
    frac | exp | ((x.sign as u64) << (p.frac_size + p.exp_size))
}

fn default_nan_parts() -> Parts {
    Parts { cls: Cls::QNan, sign: true, exp: i32::MAX, frac: 1 << (BINARY_POINT - 1) }
}

fn silence_nan(mut a: Parts) -> Parts {
    a.frac |= 1 << (BINARY_POINT - 1);
    a.cls = Cls::QNan;
    a
}

fn canonicalize(mut part: Parts, p: &Fmt, s: &mut Status) -> Parts {
    if part.exp == p.exp_max {
        if part.frac == 0 {
            part.cls = Cls::Inf;
        } else {
            part.frac <<= p.frac_shift;
            part.cls = if (part.frac >> (BINARY_POINT - 1)) & 1 == 0 { Cls::SNan } else { Cls::QNan };
        }
    } else if part.exp == 0 {
        if part.frac == 0 {
            part.cls = Cls::Zero;
        } else if s.fiz {
            s.raise(FLAG_INPUT_DENORMAL);
            part.cls = Cls::Zero;
            part.frac = 0;
        } else {
            let shift = part.frac.leading_zeros() as i32 - 1;
            part.cls = Cls::Normal;
            part.exp = p.frac_shift - p.exp_bias - shift + 1;
            part.frac <<= shift;
        }
    } else {
        part.cls = Cls::Normal;
        part.exp -= p.exp_bias;
        part.frac = IMPLICIT_BIT + (part.frac << p.frac_shift);
    }
    part
}

fn round_canonical(mut p: Parts, s: &mut Status, parm: &Fmt) -> Parts {
    let frac_lsbm1 = parm.frac_lsbm1;
    let round_mask = parm.round_mask;
    let roundeven_mask = parm.roundeven_mask;
    let exp_max = parm.exp_max;
    let frac_shift = parm.frac_shift;
    let mut frac = p.frac;
    let mut exp = p.exp;
    let mut flags = 0u8;
    let mut inc: u64;
    let overflow_norm: bool;
    match p.cls {
        Cls::Normal => {
            match s.rm {
                RM_NEAREST => {
                    overflow_norm = false;
                    inc = if (frac & roundeven_mask) != frac_lsbm1 { frac_lsbm1 } else { 0 };
                }
                RM_ZERO => {
                    overflow_norm = true;
                    inc = 0;
                }
                RM_UP => {
                    inc = if p.sign { 0 } else { round_mask };
                    overflow_norm = p.sign;
                }
                _ => {
                    inc = if p.sign { round_mask } else { 0 };
                    overflow_norm = !p.sign;
                }
            }
            exp += parm.exp_bias;
            if exp > 0 {
                if frac & round_mask != 0 {
                    flags |= FLAG_INEXACT;
                    frac = frac.wrapping_add(inc);
                    if frac & OVERFLOW_BIT != 0 {
                        frac >>= 1;
                        exp += 1;
                    }
                }
                frac >>= frac_shift;
                if exp >= exp_max {
                    flags |= FLAG_OVERFLOW | FLAG_INEXACT;
                    if overflow_norm {
                        exp = exp_max - 1;
                        frac = u64::MAX;
                    } else {
                        p.cls = Cls::Inf;
                        exp = exp_max;
                        frac = 0;
                    }
                }
            } else if s.ftz {
                flags |= FLAG_OUTPUT_DENORMAL;
                p.cls = Cls::Zero;
                exp = 0;
                frac = 0;
            } else {
                let is_tiny = exp < 0 || (frac.wrapping_add(inc) & OVERFLOW_BIT) == 0;
                frac = shift64_right_jamming(frac, 1 - exp);
                if frac & round_mask != 0 {
                    if s.rm == RM_NEAREST {
                        inc = if (frac & roundeven_mask) != frac_lsbm1 { frac_lsbm1 } else { 0 };
                    }
                    flags |= FLAG_INEXACT;
                    frac = frac.wrapping_add(inc);
                }
                exp = if frac & IMPLICIT_BIT != 0 { 1 } else { 0 };
                frac >>= frac_shift;
                if is_tiny && flags & FLAG_INEXACT != 0 {
                    flags |= FLAG_UNDERFLOW;
                }
                if exp == 0 && frac == 0 {
                    p.cls = Cls::Zero;
                }
            }
        }
        Cls::Zero => {
            exp = 0;
            frac = 0;
        }
        Cls::Inf => {
            exp = exp_max;
            frac = 0;
        }
        Cls::QNan | Cls::SNan => {
            exp = exp_max;
            frac >>= parm.frac_shift;
        }
    }
    s.raise(flags);
    p.exp = exp;
    p.frac = frac;
    p
}

fn return_nan(a: Parts, s: &mut Status) -> Parts {
    if a.cls == Cls::SNan {
        s.raise(FLAG_INVALID);
        return silence_nan(a);
    }
    a
}

/// `pickNaN` with the x87 rules: true selects b.
fn pick_nan_x87(a_cls: Cls, b_cls: Cls, a_larger: bool) -> bool {
    if a_cls == Cls::SNan {
        if b_cls == Cls::SNan {
            return !a_larger;
        }
        b_cls == Cls::QNan
    } else if a_cls == Cls::QNan {
        if b_cls == Cls::SNan || b_cls != Cls::QNan {
            false
        } else {
            !a_larger
        }
    } else {
        true
    }
}

fn pick_nan(a: Parts, b: Parts, s: &mut Status) -> Parts {
    if a.cls == Cls::SNan || b.cls == Cls::SNan {
        s.raise(FLAG_INVALID);
    }
    let mut r = a;
    if pick_nan_x87(a.cls, b.cls, a.frac > b.frac || (a.frac == b.frac && !a.sign & b.sign)) {
        r = b;
    }
    if r.cls == Cls::SNan {
        return silence_nan(r);
    }
    r
}

fn addsub(mut a: Parts, mut b: Parts, subtract: bool, s: &mut Status) -> Parts {
    let mut a_sign = a.sign;
    let b_sign = b.sign ^ subtract;
    if a_sign != b_sign {
        if a.cls == Cls::Normal && b.cls == Cls::Normal {
            if a.exp > b.exp || (a.exp == b.exp && a.frac >= b.frac) {
                b.frac = shift64_right_jamming(b.frac, a.exp - b.exp);
                a.frac -= b.frac;
            } else {
                a.frac = shift64_right_jamming(a.frac, b.exp - a.exp);
                a.frac = b.frac - a.frac;
                a.exp = b.exp;
                a_sign = !a_sign;
            }
            if a.frac == 0 {
                a.cls = Cls::Zero;
                a.sign = s.rm == RM_DOWN;
            } else {
                let shift = a.frac.leading_zeros() as i32 - 1;
                a.frac <<= shift;
                a.exp -= shift;
                a.sign = a_sign;
            }
            return a;
        }
        if a.cls.is_nan() || b.cls.is_nan() {
            return pick_nan(a, b, s);
        }
        if a.cls == Cls::Inf {
            if b.cls == Cls::Inf {
                s.raise(FLAG_INVALID);
                return default_nan_parts();
            }
            return a;
        }
        if a.cls == Cls::Zero && b.cls == Cls::Zero {
            a.sign = s.rm == RM_DOWN;
            return a;
        }
        if a.cls == Cls::Zero || b.cls == Cls::Inf {
            b.sign = !a_sign;
            return b;
        }
        // b is zero
        a
    } else {
        if a.cls == Cls::Normal && b.cls == Cls::Normal {
            if a.exp > b.exp {
                b.frac = shift64_right_jamming(b.frac, a.exp - b.exp);
            } else if a.exp < b.exp {
                a.frac = shift64_right_jamming(a.frac, b.exp - a.exp);
                a.exp = b.exp;
            }
            a.frac = a.frac.wrapping_add(b.frac);
            if a.frac & OVERFLOW_BIT != 0 {
                a.frac = shift64_right_jamming(a.frac, 1);
                a.exp += 1;
            }
            return a;
        }
        if a.cls.is_nan() || b.cls.is_nan() {
            return pick_nan(a, b, s);
        }
        if a.cls == Cls::Inf || b.cls == Cls::Zero {
            return a;
        }
        b.sign = b_sign;
        b
    }
}

fn mul_parts(mut a: Parts, mut b: Parts, s: &mut Status) -> Parts {
    let sign = a.sign ^ b.sign;
    if a.cls == Cls::Normal && b.cls == Cls::Normal {
        let mut exp = a.exp + b.exp;
        let (hi, lo) = mul64_to_128(a.frac, b.frac);
        let (_, mut lo) = shift128_right_jamming(hi, lo, BINARY_POINT);
        if lo & OVERFLOW_BIT != 0 {
            lo = shift64_right_jamming(lo, 1);
            exp += 1;
        }
        a.exp = exp;
        a.sign = sign;
        a.frac = lo;
        return a;
    }
    if a.cls.is_nan() || b.cls.is_nan() {
        return pick_nan(a, b, s);
    }
    if (a.cls == Cls::Inf && b.cls == Cls::Zero) || (a.cls == Cls::Zero && b.cls == Cls::Inf) {
        s.raise(FLAG_INVALID);
        return default_nan_parts();
    }
    if a.cls == Cls::Inf || a.cls == Cls::Zero {
        a.sign = sign;
        return a;
    }
    b.sign = sign;
    b
}

fn div_parts(mut a: Parts, b: Parts, s: &mut Status) -> Parts {
    let sign = a.sign ^ b.sign;
    if a.cls == Cls::Normal && b.cls == Cls::Normal {
        let mut exp = a.exp - b.exp;
        let n: u128 = if a.frac < b.frac {
            exp -= 1;
            (a.frac as u128) << (BINARY_POINT + 2)
        } else {
            (a.frac as u128) << (BINARY_POINT + 1)
        };
        let d = (b.frac << 1) as u128;
        let q = (n / d) as u64;
        let r = (n % d) as u64;
        a.frac = q | (r != 0) as u64;
        a.sign = sign;
        a.exp = exp;
        return a;
    }
    if a.cls.is_nan() || b.cls.is_nan() {
        return pick_nan(a, b, s);
    }
    if a.cls == b.cls && (a.cls == Cls::Inf || a.cls == Cls::Zero) {
        s.raise(FLAG_INVALID);
        return default_nan_parts();
    }
    if a.cls == Cls::Inf || a.cls == Cls::Zero {
        a.sign = sign;
        return a;
    }
    if b.cls == Cls::Zero {
        s.raise(FLAG_DIVBYZERO);
        a.cls = Cls::Inf;
        a.sign = sign;
        return a;
    }
    // division by infinity
    a.cls = Cls::Zero;
    a.sign = sign;
    a
}

fn sqrt_parts(mut a: Parts, s: &mut Status, p: &Fmt) -> Parts {
    if a.cls.is_nan() {
        return return_nan(a, s);
    }
    if a.cls == Cls::Zero {
        return a;
    }
    if a.sign {
        s.raise(FLAG_INVALID);
        return default_nan_parts();
    }
    if a.cls == Cls::Inf {
        return a;
    }
    let mut a_frac = a.frac;
    if a.exp & 1 == 0 {
        a_frac >>= 1;
    }
    a.exp >>= 1;
    let mut r_frac = 0u64;
    let mut s_frac = 0u64;
    let mut bit = BINARY_POINT - 1;
    let last_bit = (p.frac_shift - 4).max(0);
    loop {
        let q = 1u64 << bit;
        let t_frac = s_frac.wrapping_add(q);
        if t_frac <= a_frac {
            s_frac = t_frac.wrapping_add(q);
            a_frac -= t_frac;
            r_frac = r_frac.wrapping_add(q);
        }
        a_frac <<= 1;
        bit -= 1;
        if bit < last_bit {
            break;
        }
    }
    a.frac = (r_frac << 1) + (a_frac != 0) as u64;
    a
}

fn float_to_float(a: Parts, s: &mut Status) -> Parts {
    if a.cls.is_nan() && a.cls == Cls::SNan {
        s.raise(FLAG_INVALID);
        return silence_nan(a);
    }
    a
}

fn round_to_int_parts(mut a: Parts, rmode: u8, s: &mut Status) -> Parts {
    match a.cls {
        Cls::QNan | Cls::SNan => return return_nan(a, s),
        Cls::Zero | Cls::Inf => {}
        Cls::Normal => {
            if a.exp >= BINARY_POINT {
                return a;
            }
            if a.exp < 0 {
                s.raise(FLAG_INEXACT);
                let one = match rmode {
                    RM_NEAREST => a.exp == -1 && a.frac > IMPLICIT_BIT,
                    RM_ZERO => false,
                    RM_UP => !a.sign,
                    _ => a.sign,
                };
                if one {
                    a.frac = IMPLICIT_BIT;
                    a.exp = 0;
                } else {
                    a.cls = Cls::Zero;
                }
            } else {
                let frac_lsb = IMPLICIT_BIT >> a.exp;
                let frac_lsbm1 = frac_lsb >> 1;
                let rnd_even_mask = (frac_lsb - 1) | frac_lsb;
                let rnd_mask = rnd_even_mask >> 1;
                let inc = match rmode {
                    RM_NEAREST => {
                        if (a.frac & rnd_even_mask) != frac_lsbm1 {
                            frac_lsbm1
                        } else {
                            0
                        }
                    }
                    RM_ZERO => 0,
                    RM_UP => {
                        if a.sign {
                            0
                        } else {
                            rnd_mask
                        }
                    }
                    _ => {
                        if a.sign {
                            rnd_mask
                        } else {
                            0
                        }
                    }
                };
                if a.frac & rnd_mask != 0 {
                    s.raise(FLAG_INEXACT);
                    a.frac = a.frac.wrapping_add(inc);
                    a.frac &= !rnd_mask;
                    if a.frac & OVERFLOW_BIT != 0 {
                        a.frac >>= 1;
                        a.exp += 1;
                    }
                }
            }
        }
    }
    a
}

fn round_to_int_and_pack(input: Parts, rmode: u8, min: i64, max: i64, s: &mut Status) -> i64 {
    let orig = s.flags;
    let p = round_to_int_parts(input, rmode, s);
    match p.cls {
        Cls::SNan | Cls::QNan => {
            s.flags = orig | FLAG_INVALID;
            max
        }
        Cls::Inf => {
            s.flags = orig | FLAG_INVALID;
            if p.sign {
                min
            } else {
                max
            }
        }
        Cls::Zero => 0,
        Cls::Normal => {
            let r: u64 = if p.exp < BINARY_POINT {
                p.frac >> (BINARY_POINT - p.exp)
            } else if p.exp - BINARY_POINT < 2 {
                p.frac << (p.exp - BINARY_POINT)
            } else {
                u64::MAX
            };
            if p.sign {
                if r <= (min as u64).wrapping_neg() {
                    r.wrapping_neg() as i64
                } else {
                    s.flags = orig | FLAG_INVALID;
                    min
                }
            } else if r <= max as u64 {
                r as i64
            } else {
                s.flags = orig | FLAG_INVALID;
                max
            }
        }
    }
}

fn int_to_parts(a: i64) -> Parts {
    if a == 0 {
        return Parts { cls: Cls::Zero, sign: false, exp: 0, frac: 0 };
    }
    let mut f = a as u64;
    let mut sign = false;
    if a < 0 {
        f = f.wrapping_neg();
        sign = true;
    }
    let shift = f.leading_zeros() as i32 - 1;
    Parts {
        cls: Cls::Normal,
        sign,
        exp: BINARY_POINT - shift,
        frac: if shift < 0 { IMPLICIT_BIT } else { f << shift },
    }
}

fn compare_parts(a: Parts, b: Parts, quiet: bool, s: &mut Status) -> i32 {
    if a.cls.is_nan() || b.cls.is_nan() {
        if !quiet || a.cls == Cls::SNan || b.cls == Cls::SNan {
            s.raise(FLAG_INVALID);
        }
        return 2;
    }
    if a.cls == Cls::Zero {
        if b.cls == Cls::Zero {
            return 0;
        }
        return if b.sign { 1 } else { -1 };
    } else if b.cls == Cls::Zero {
        return if a.sign { -1 } else { 1 };
    }
    if a.cls == Cls::Inf {
        if b.cls == Cls::Inf && a.sign == b.sign {
            return 0;
        }
        return if a.sign { -1 } else { 1 };
    } else if b.cls == Cls::Inf {
        return if b.sign { 1 } else { -1 };
    }
    if a.sign != b.sign {
        return if a.sign { -1 } else { 1 };
    }
    if a.exp == b.exp {
        if a.frac == b.frac {
            return 0;
        }
        if a.sign {
            if a.frac > b.frac {
                -1
            } else {
                1
            }
        } else if a.frac > b.frac {
            1
        } else {
            -1
        }
    } else if a.sign {
        if a.exp > b.exp {
            -1
        } else {
            1
        }
    } else if a.exp > b.exp {
        1
    } else {
        -1
    }
}

macro_rules! ieee_ops {
    ($t:ty, $p:expr, $add:ident, $sub:ident, $mul:ident, $div:ident, $sqrt:ident, $cmp:ident, $rti:ident,
     $to_i32:ident, $to_i64:ident, $from_i64:ident, $unpack:ident, $pack:ident) => {
        fn $unpack(a: $t, s: &mut Status) -> Parts {
            canonicalize(unpack_raw(&$p, a as u64), &$p, s)
        }
        fn $pack(p: Parts, s: &mut Status) -> $t {
            pack_raw(&$p, round_canonical(p, s, &$p)) as $t
        }
        pub fn $add(a: $t, b: $t, s: &mut Status) -> $t {
            let pa = $unpack(a, s);
            let pb = $unpack(b, s);
            let r = addsub(pa, pb, false, s);
            $pack(r, s)
        }
        pub fn $sub(a: $t, b: $t, s: &mut Status) -> $t {
            let pa = $unpack(a, s);
            let pb = $unpack(b, s);
            let r = addsub(pa, pb, true, s);
            $pack(r, s)
        }
        pub fn $mul(a: $t, b: $t, s: &mut Status) -> $t {
            let pa = $unpack(a, s);
            let pb = $unpack(b, s);
            let r = mul_parts(pa, pb, s);
            $pack(r, s)
        }
        pub fn $div(a: $t, b: $t, s: &mut Status) -> $t {
            let pa = $unpack(a, s);
            let pb = $unpack(b, s);
            let r = div_parts(pa, pb, s);
            $pack(r, s)
        }
        pub fn $sqrt(a: $t, s: &mut Status) -> $t {
            let pa = $unpack(a, s);
            let r = sqrt_parts(pa, s, &$p);
            $pack(r, s)
        }
        /// `compare` / `compare_quiet`: -1, 0, 1, or 2 for unordered.
        pub fn $cmp(a: $t, b: $t, quiet: bool, s: &mut Status) -> i32 {
            let pa = $unpack(a, s);
            let pb = $unpack(b, s);
            compare_parts(pa, pb, quiet, s)
        }
        pub fn $rti(a: $t, rmode: u8, s: &mut Status) -> $t {
            let pa = $unpack(a, s);
            let r = round_to_int_parts(pa, rmode, s);
            $pack(r, s)
        }
        pub fn $to_i32(a: $t, rmode: u8, s: &mut Status) -> i32 {
            let pa = $unpack(a, s);
            round_to_int_and_pack(pa, rmode, i32::MIN as i64, i32::MAX as i64, s) as i32
        }
        pub fn $to_i64(a: $t, rmode: u8, s: &mut Status) -> i64 {
            let pa = $unpack(a, s);
            round_to_int_and_pack(pa, rmode, i64::MIN, i64::MAX, s)
        }
        pub fn $from_i64(a: i64, s: &mut Status) -> $t {
            let p = int_to_parts(a);
            $pack(p, s)
        }
    };
}

ieee_ops!(
    u32, F32, f32_add, f32_sub, f32_mul, f32_div, f32_sqrt, f32_compare, f32_round_to_int, f32_to_i32, f32_to_i64,
    i64_to_f32, f32_unpack, f32_pack
);
ieee_ops!(
    u64, F64, f64_add, f64_sub, f64_mul, f64_div, f64_sqrt, f64_compare, f64_round_to_int, f64_to_i32, f64_to_i64,
    i64_to_f64, f64_unpack, f64_pack
);

pub fn f32_to_f64(a: u32, s: &mut Status) -> u64 {
    let p = f32_unpack(a, s);
    let r = float_to_float(p, s);
    f64_pack(r, s)
}

pub fn f64_to_f32(a: u64, s: &mut Status) -> u32 {
    let p = f64_unpack(a, s);
    let r = float_to_float(p, s);
    f32_pack(r, s)
}

/// The x86 wrappers of the conversions to integers: the integer indefinite value on invalid.
pub fn x86_f32_to_i32(a: u32, rmode: u8, s: &mut Status) -> i32 {
    let old = s.flags;
    s.flags = 0;
    let mut r = f32_to_i32(a, rmode, s);
    if s.flags & FLAG_INVALID != 0 {
        r = i32::MIN;
    }
    s.flags |= old;
    r
}
pub fn x86_f64_to_i32(a: u64, rmode: u8, s: &mut Status) -> i32 {
    let old = s.flags;
    s.flags = 0;
    let mut r = f64_to_i32(a, rmode, s);
    if s.flags & FLAG_INVALID != 0 {
        r = i32::MIN;
    }
    s.flags |= old;
    r
}
pub fn x86_f32_to_i64(a: u32, rmode: u8, s: &mut Status) -> i64 {
    let old = s.flags;
    s.flags = 0;
    let mut r = f32_to_i64(a, rmode, s);
    if s.flags & FLAG_INVALID != 0 {
        r = i64::MIN;
    }
    s.flags |= old;
    r
}
pub fn x86_f64_to_i64(a: u64, rmode: u8, s: &mut Status) -> i64 {
    let old = s.flags;
    s.flags = 0;
    let mut r = f64_to_i64(a, rmode, s);
    if s.flags & FLAG_INVALID != 0 {
        r = i64::MIN;
    }
    s.flags |= old;
    r
}

// old style comparisons of single and double precision

fn f32_squash(a: u32, s: &mut Status) -> u32 {
    if s.fiz && (a >> 23) & 0xff == 0 && a & 0x7f_ffff != 0 {
        s.raise(FLAG_INPUT_DENORMAL);
        return a & 0x8000_0000;
    }
    a
}
fn f64_squash(a: u64, s: &mut Status) -> u64 {
    if s.fiz && (a >> 52) & 0x7ff == 0 && a & 0xf_ffff_ffff_ffff != 0 {
        s.raise(FLAG_INPUT_DENORMAL);
        return a & 0x8000_0000_0000_0000;
    }
    a
}
fn f32_is_nan(a: u32) -> bool {
    (a >> 23) & 0xff == 0xff && a & 0x7f_ffff != 0
}
fn f64_is_nan(a: u64) -> bool {
    (a >> 52) & 0x7ff == 0x7ff && a & 0xf_ffff_ffff_ffff != 0
}
fn f32_is_snan(a: u32) -> bool {
    (a >> 22) & 0x1ff == 0x1fe && a & 0x3f_ffff != 0
}
fn f64_is_snan(a: u64) -> bool {
    (a >> 51) & 0xfff == 0xffe && a & 0x7_ffff_ffff_ffff != 0
}

/// The kinds of the old style predicates.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Pred {
    Eq,
    Le,
    Lt,
    Unordered,
}

pub fn f32_pred(a: u32, b: u32, pred: Pred, quiet: bool, s: &mut Status) -> bool {
    let a = f32_squash(a, s);
    let b = f32_squash(b, s);
    if f32_is_nan(a) || f32_is_nan(b) {
        if !quiet || f32_is_snan(a) || f32_is_snan(b) {
            s.raise(FLAG_INVALID);
        }
        return pred == Pred::Unordered;
    }
    let (asign, bsign) = (a >> 31 != 0, b >> 31 != 0);
    let zero = ((a | b) << 1) == 0;
    match pred {
        Pred::Unordered => false,
        Pred::Eq => a == b || zero,
        Pred::Le => {
            if asign != bsign {
                asign || zero
            } else {
                a == b || (asign ^ (a < b))
            }
        }
        Pred::Lt => {
            if asign != bsign {
                asign && !zero
            } else {
                a != b && (asign ^ (a < b))
            }
        }
    }
}

pub fn f64_pred(a: u64, b: u64, pred: Pred, quiet: bool, s: &mut Status) -> bool {
    let a = f64_squash(a, s);
    let b = f64_squash(b, s);
    if f64_is_nan(a) || f64_is_nan(b) {
        if !quiet || f64_is_snan(a) || f64_is_snan(b) {
            s.raise(FLAG_INVALID);
        }
        return pred == Pred::Unordered;
    }
    let (asign, bsign) = (a >> 63 != 0, b >> 63 != 0);
    let zero = ((a | b) << 1) == 0;
    match pred {
        Pred::Unordered => false,
        Pred::Eq => a == b || zero,
        Pred::Le => {
            if asign != bsign {
                asign || zero
            } else {
                a == b || (asign ^ (a < b))
            }
        }
        Pred::Lt => {
            if asign != bsign {
                asign && !zero
            } else {
                a != b && (asign ^ (a < b))
            }
        }
    }
}

// ------------------------------------------------------------------------------------------
// old style single and double precision rounding, used by the conversions from floatx80

fn round_pack_f32(sign: bool, mut exp: i32, mut sig: u32, s: &mut Status) -> u32 {
    let rm = s.rm;
    let nearest = rm == RM_NEAREST;
    let inc: u32 = match rm {
        RM_NEAREST => 0x40,
        RM_ZERO => 0,
        RM_UP => {
            if sign {
                0
            } else {
                0x7f
            }
        }
        _ => {
            if sign {
                0x7f
            } else {
                0
            }
        }
    };
    let mut bits = sig & 0x7f;
    if 0xfd <= exp as u16 {
        if 0xfd < exp || (exp == 0xfd && (sig.wrapping_add(inc) as i32) < 0) {
            s.raise(FLAG_OVERFLOW | FLAG_INEXACT);
            let to_inf = inc != 0;
            return ((sign as u32) << 31).wrapping_add(0xff << 23).wrapping_add(if to_inf { 0 } else { u32::MAX });
        }
        if exp < 0 {
            if s.ftz {
                s.raise(FLAG_OUTPUT_DENORMAL);
                return (sign as u32) << 31;
            }
            let tiny = exp < -1 || sig.wrapping_add(inc) < 0x8000_0000;
            sig = shift32_right_jamming(sig, -exp);
            exp = 0;
            bits = sig & 0x7f;
            if tiny && bits != 0 {
                s.raise(FLAG_UNDERFLOW);
            }
        }
    }
    if bits != 0 {
        s.raise(FLAG_INEXACT);
    }
    sig = sig.wrapping_add(inc) >> 7;
    sig &= !(((bits ^ 0x40) == 0 && nearest) as u32);
    if sig == 0 {
        exp = 0;
    }
    ((sign as u32) << 31).wrapping_add((exp as u32) << 23).wrapping_add(sig)
}

fn round_pack_f64(sign: bool, mut exp: i32, mut sig: u64, s: &mut Status) -> u64 {
    let rm = s.rm;
    let nearest = rm == RM_NEAREST;
    let inc: u64 = match rm {
        RM_NEAREST => 0x200,
        RM_ZERO => 0,
        RM_UP => {
            if sign {
                0
            } else {
                0x3ff
            }
        }
        _ => {
            if sign {
                0x3ff
            } else {
                0
            }
        }
    };
    let mut bits = sig & 0x3ff;
    if 0x7fd <= exp as u16 {
        if 0x7fd < exp || (exp == 0x7fd && (sig.wrapping_add(inc) as i64) < 0) {
            s.raise(FLAG_OVERFLOW | FLAG_INEXACT);
            let to_inf = inc != 0;
            return ((sign as u64) << 63).wrapping_add(0x7ff << 52).wrapping_add(if to_inf { 0 } else { u64::MAX });
        }
        if exp < 0 {
            if s.ftz {
                s.raise(FLAG_OUTPUT_DENORMAL);
                return (sign as u64) << 63;
            }
            let tiny = exp < -1 || sig.wrapping_add(inc) < 0x8000_0000_0000_0000;
            sig = shift64_right_jamming(sig, -exp);
            exp = 0;
            bits = sig & 0x3ff;
            if tiny && bits != 0 {
                s.raise(FLAG_UNDERFLOW);
            }
        }
    }
    if bits != 0 {
        s.raise(FLAG_INEXACT);
    }
    sig = sig.wrapping_add(inc) >> 10;
    sig &= !(((bits ^ 0x200) == 0 && nearest) as u64);
    if sig == 0 {
        exp = 0;
    }
    ((sign as u64) << 63).wrapping_add((exp as u64) << 52).wrapping_add(sig)
}

// ------------------------------------------------------------------------------------------
// floatx80

pub const FX_DEFAULT_NAN: F80 = F80 { se: 0xffff, mant: 0xc000_0000_0000_0000 };

fn fx(sign: bool, exp: i32, sig: u64) -> F80 {
    F80 { se: ((sign as u16) << 15).wrapping_add(exp as u16), mant: sig }
}
fn fx_exp(a: F80) -> i32 {
    (a.se & 0x7fff) as i32
}
fn fx_sign(a: F80) -> bool {
    a.se >> 15 != 0
}
pub fn fx_invalid_encoding(a: F80) -> bool {
    a.mant & (1 << 63) == 0 && a.se & 0x7fff != 0
}
pub fn fx_is_any_nan(a: F80) -> bool {
    a.se & 0x7fff == 0x7fff && (a.mant << 1) != 0
}
pub fn fx_is_snan(a: F80) -> bool {
    let low = a.mant & !0x4000_0000_0000_0000;
    a.se & 0x7fff == 0x7fff && (low << 1) != 0 && a.mant == low
}
pub fn fx_is_zero(a: F80) -> bool {
    a.se & 0x7fff == 0 && a.mant == 0
}
pub fn fx_is_neg(a: F80) -> bool {
    a.se >> 15 != 0
}

fn fx_silence(mut a: F80) -> F80 {
    a.mant |= 0xc000_0000_0000_0000;
    a
}

fn fx_propagate_nan(a: F80, b: F80, s: &mut Status) -> F80 {
    let cls = |x: F80| {
        if !fx_is_any_nan(x) {
            Cls::Normal
        } else if fx_is_snan(x) {
            Cls::SNan
        } else {
            Cls::QNan
        }
    };
    let (ac, bc) = (cls(a), cls(b));
    if ac == Cls::SNan || bc == Cls::SNan {
        s.raise(FLAG_INVALID);
    }
    let a_larger = if a.mant < b.mant {
        false
    } else if b.mant < a.mant {
        true
    } else {
        a.se < b.se
    };
    if pick_nan_x87(ac, bc, a_larger) {
        if bc == Cls::SNan {
            return fx_silence(b);
        }
        b
    } else {
        if ac == Cls::SNan {
            return fx_silence(a);
        }
        a
    }
}

fn normalize_fx_subnormal(sig: u64) -> (i32, u64) {
    let shift = sig.leading_zeros() as i32;
    (1 - shift, sig << shift)
}

pub fn round_pack_fx(prec: u8, sign: bool, mut exp: i32, mut sig0: u64, mut sig1: u64, s: &mut Status) -> F80 {
    let rm = s.rm;
    let nearest = rm == RM_NEAREST;
    let (mut inc, mut mask): (u64, u64);
    if prec == 64 || prec == 32 {
        if prec == 64 {
            inc = 0x400;
            mask = 0x7ff;
        } else {
            inc = 0x80_0000_0000;
            mask = 0xff_ffff_ffff;
        }
        sig0 |= (sig1 != 0) as u64;
        match rm {
            RM_NEAREST => {}
            RM_ZERO => inc = 0,
            RM_UP => inc = if sign { 0 } else { mask },
            _ => inc = if sign { mask } else { 0 },
        }
        let mut bits = sig0 & mask;
        if 0x7ffd <= (exp.wrapping_sub(1)) as u32 {
            if 0x7ffe < exp || (exp == 0x7ffe && sig0.wrapping_add(inc) < sig0) {
                return fx_overflow(sign, rm, mask, s);
            }
            if exp <= 0 {
                if s.ftz {
                    s.raise(FLAG_OUTPUT_DENORMAL);
                    return fx(sign, 0, 0);
                }
                let tiny = exp < 0 || sig0 <= sig0.wrapping_add(inc);
                sig0 = shift64_right_jamming(sig0, 1 - exp);
                exp = 0;
                bits = sig0 & mask;
                if tiny && bits != 0 {
                    s.raise(FLAG_UNDERFLOW);
                }
                if bits != 0 {
                    s.raise(FLAG_INEXACT);
                }
                sig0 = sig0.wrapping_add(inc);
                if (sig0 as i64) < 0 {
                    exp = 1;
                }
                let inc2 = mask + 1;
                if nearest && (bits << 1) == inc2 {
                    mask |= inc2;
                }
                sig0 &= !mask;
                return fx(sign, exp, sig0);
            }
        }
        if bits != 0 {
            s.raise(FLAG_INEXACT);
        }
        sig0 = sig0.wrapping_add(inc);
        if sig0 < inc {
            exp += 1;
            sig0 = 0x8000_0000_0000_0000;
        }
        let inc2 = mask + 1;
        if nearest && (bits << 1) == inc2 {
            mask |= inc2;
        }
        sig0 &= !mask;
        if sig0 == 0 {
            exp = 0;
        }
        return fx(sign, exp, sig0);
    }
    // precision 80
    let increment = |sig1: u64| match rm {
        RM_NEAREST => (sig1 as i64) < 0,
        RM_ZERO => false,
        RM_UP => !sign && sig1 != 0,
        _ => sign && sig1 != 0,
    };
    let mut incr = increment(sig1);
    if 0x7ffd <= (exp.wrapping_sub(1)) as u32 {
        if 0x7ffe < exp || (exp == 0x7ffe && sig0 == u64::MAX && incr) {
            return fx_overflow(sign, rm, 0, s);
        }
        if exp <= 0 {
            let tiny = exp < 0 || !incr || sig0 < u64::MAX;
            let (a, b) = shift64_extra_right_jamming(sig0, sig1, 1 - exp);
            sig0 = a;
            sig1 = b;
            exp = 0;
            if tiny && sig1 != 0 {
                s.raise(FLAG_UNDERFLOW);
            }
            if sig1 != 0 {
                s.raise(FLAG_INEXACT);
            }
            incr = increment(sig1);
            if incr {
                sig0 = sig0.wrapping_add(1);
                sig0 &= !(((sig1 << 1) == 0 && nearest) as u64);
                if (sig0 as i64) < 0 {
                    exp = 1;
                }
            }
            return fx(sign, exp, sig0);
        }
    }
    if sig1 != 0 {
        s.raise(FLAG_INEXACT);
    }
    if incr {
        sig0 = sig0.wrapping_add(1);
        if sig0 == 0 {
            exp += 1;
            sig0 = 0x8000_0000_0000_0000;
        } else {
            sig0 &= !(((sig1 << 1) == 0 && nearest) as u64);
        }
    } else if sig0 == 0 {
        exp = 0;
    }
    fx(sign, exp, sig0)
}

fn fx_overflow(sign: bool, rm: u8, mask: u64, s: &mut Status) -> F80 {
    s.raise(FLAG_OVERFLOW | FLAG_INEXACT);
    if rm == RM_ZERO || (sign && rm == RM_UP) || (!sign && rm == RM_DOWN) {
        return fx(sign, 0x7ffe, !mask);
    }
    fx(sign, 0x7fff, 0x8000_0000_0000_0000)
}

fn normalize_round_pack_fx(prec: u8, sign: bool, mut exp: i32, mut sig0: u64, mut sig1: u64, s: &mut Status) -> F80 {
    if sig0 == 0 {
        sig0 = sig1;
        sig1 = 0;
        exp -= 64;
    }
    let shift = sig0.leading_zeros() as i32;
    let (a, b) = short_shift128_left(sig0, sig1, shift);
    exp -= shift;
    round_pack_fx(prec, sign, exp, a, b, s)
}

pub fn i32_to_fx(a: i32) -> F80 {
    if a == 0 {
        return fx(false, 0, 0);
    }
    let sign = a < 0;
    let abs = a.unsigned_abs();
    let shift = abs.leading_zeros() as i32 + 32;
    fx(sign, 0x403e - shift, (abs as u64) << shift)
}

pub fn i64_to_fx(a: i64) -> F80 {
    if a == 0 {
        return fx(false, 0, 0);
    }
    let sign = a < 0;
    let abs = a.unsigned_abs();
    let shift = abs.leading_zeros() as i32;
    fx(sign, 0x403e - shift, abs << shift)
}

pub fn f32_to_fx(a: u32, s: &mut Status) -> F80 {
    let a = f32_squash(a, s);
    let sign = a >> 31 != 0;
    let mut exp = ((a >> 23) & 0xff) as i32;
    let mut sig = a & 0x7f_ffff;
    if exp == 0xff {
        if sig != 0 {
            if f32_is_snan(a) {
                s.raise(FLAG_INVALID);
            }
            let high = (a as u64) << 41;
            return common_nan_to_fx(sign, high);
        }
        return fx(sign, 0x7fff, 0x8000_0000_0000_0000);
    }
    if exp == 0 {
        if sig == 0 {
            return fx(sign, 0, 0);
        }
        let shift = sig.leading_zeros() as i32 - 8;
        sig <<= shift;
        exp = 1 - shift;
    }
    sig |= 0x80_0000;
    fx(sign, exp + 0x3f80, (sig as u64) << 40)
}

pub fn f64_to_fx(a: u64, s: &mut Status) -> F80 {
    let a = f64_squash(a, s);
    let sign = a >> 63 != 0;
    let mut exp = ((a >> 52) & 0x7ff) as i32;
    let mut sig = a & 0xf_ffff_ffff_ffff;
    if exp == 0x7ff {
        if sig != 0 {
            if f64_is_snan(a) {
                s.raise(FLAG_INVALID);
            }
            return common_nan_to_fx(sign, a << 12);
        }
        return fx(sign, 0x7fff, 0x8000_0000_0000_0000);
    }
    if exp == 0 {
        if sig == 0 {
            return fx(sign, 0, 0);
        }
        let shift = sig.leading_zeros() as i32 - 11;
        sig <<= shift;
        exp = 1 - shift;
    }
    fx(sign, exp + 0x3c00, (sig | 0x10_0000_0000_0000) << 11)
}

fn common_nan_to_fx(sign: bool, high: u64) -> F80 {
    if high >> 1 != 0 {
        F80 { mant: 0x8000_0000_0000_0000 | (high >> 1), se: ((sign as u16) << 15) | 0x7fff }
    } else {
        FX_DEFAULT_NAN
    }
}

/// `floatx80ToCommonNaN`: the sign and the high word.
fn fx_to_common_nan(a: F80, s: &mut Status) -> (bool, u64) {
    if fx_is_snan(a) {
        s.raise(FLAG_INVALID);
    }
    if a.mant >> 63 != 0 {
        (fx_sign(a), a.mant << 1)
    } else {
        (true, FX_DEFAULT_NAN.mant << 1)
    }
}

pub fn fx_to_f32(a: F80, s: &mut Status) -> u32 {
    if fx_invalid_encoding(a) {
        s.raise(FLAG_INVALID);
        return 0xffc0_0000;
    }
    let sig = a.mant;
    let mut exp = fx_exp(a);
    let sign = fx_sign(a);
    if exp == 0x7fff {
        if sig << 1 != 0 {
            let (nsign, high) = fx_to_common_nan(a, s);
            let m = (high >> 41) as u32;
            if m != 0 {
                return ((nsign as u32) << 31) | 0x7f80_0000 | m;
            }
            return 0xffc0_0000;
        }
        return ((sign as u32) << 31) | 0x7f80_0000;
    }
    let sig = shift64_right_jamming(sig, 33);
    if exp != 0 || sig != 0 {
        exp -= 0x3f81;
    }
    round_pack_f32(sign, exp, sig as u32, s)
}

pub fn fx_to_f64(a: F80, s: &mut Status) -> u64 {
    if fx_invalid_encoding(a) {
        s.raise(FLAG_INVALID);
        return 0xfff8_0000_0000_0000;
    }
    let sig = a.mant;
    let mut exp = fx_exp(a);
    let sign = fx_sign(a);
    if exp == 0x7fff {
        if sig << 1 != 0 {
            let (nsign, high) = fx_to_common_nan(a, s);
            let m = high >> 12;
            if m != 0 {
                return ((nsign as u64) << 63) | 0x7ff0_0000_0000_0000 | m;
            }
            return 0xfff8_0000_0000_0000;
        }
        return ((sign as u64) << 63) | 0x7ff0_0000_0000_0000;
    }
    let z = shift64_right_jamming(sig, 1);
    if exp != 0 || sig != 0 {
        exp -= 0x3c01;
    }
    round_pack_f64(sign, exp, z, s)
}

fn round_pack_i32(sign: bool, abs: u64, s: &mut Status) -> i32 {
    let rm = s.rm;
    let nearest = rm == RM_NEAREST;
    let inc: u64 = match rm {
        RM_NEAREST => 0x40,
        RM_ZERO => 0,
        RM_UP => {
            if sign {
                0
            } else {
                0x7f
            }
        }
        _ => {
            if sign {
                0x7f
            } else {
                0
            }
        }
    };
    let bits = abs & 0x7f;
    let mut abs = abs.wrapping_add(inc) >> 7;
    abs &= !(((bits ^ 0x40) == 0 && nearest) as u64);
    let mut z = abs as i32;
    if sign {
        z = z.wrapping_neg();
    }
    if (abs >> 32) != 0 || (z != 0 && ((z < 0) ^ sign)) {
        s.raise(FLAG_INVALID);
        return if sign { i32::MIN } else { i32::MAX };
    }
    if bits != 0 {
        s.raise(FLAG_INEXACT);
    }
    z
}

fn round_pack_i64(sign: bool, mut abs0: u64, abs1: u64, s: &mut Status) -> i64 {
    let rm = s.rm;
    let nearest = rm == RM_NEAREST;
    let incr = match rm {
        RM_NEAREST => (abs1 as i64) < 0,
        RM_ZERO => false,
        RM_UP => !sign && abs1 != 0,
        _ => sign && abs1 != 0,
    };
    if incr {
        abs0 = abs0.wrapping_add(1);
        if abs0 == 0 {
            s.raise(FLAG_INVALID);
            return if sign { i64::MIN } else { i64::MAX };
        }
        abs0 &= !(((abs1 << 1) == 0 && nearest) as u64);
    }
    let mut z = abs0 as i64;
    if sign {
        z = z.wrapping_neg();
    }
    if z != 0 && ((z < 0) ^ sign) {
        s.raise(FLAG_INVALID);
        return if sign { i64::MIN } else { i64::MAX };
    }
    if abs1 != 0 {
        s.raise(FLAG_INEXACT);
    }
    z
}

pub fn fx_to_i32(a: F80, s: &mut Status) -> i32 {
    if fx_invalid_encoding(a) {
        s.raise(FLAG_INVALID);
        return i32::MIN;
    }
    let mut sig = a.mant;
    let exp = fx_exp(a);
    let mut sign = fx_sign(a);
    if exp == 0x7fff && (sig << 1) != 0 {
        sign = false;
    }
    let mut shift = 0x4037 - exp;
    if shift <= 0 {
        shift = 1;
    }
    sig = shift64_right_jamming(sig, shift);
    round_pack_i32(sign, sig, s)
}

pub fn fx_to_i32_rtz(a: F80, s: &mut Status) -> i32 {
    if fx_invalid_encoding(a) {
        s.raise(FLAG_INVALID);
        return i32::MIN;
    }
    let mut sig = a.mant;
    let exp = fx_exp(a);
    let mut sign = fx_sign(a);
    if 0x401e < exp {
        if exp == 0x7fff && (sig << 1) != 0 {
            sign = false;
        }
        s.raise(FLAG_INVALID);
        return if sign { i32::MIN } else { i32::MAX };
    } else if exp < 0x3fff {
        if exp != 0 || sig != 0 {
            s.raise(FLAG_INEXACT);
        }
        return 0;
    }
    let shift = 0x403e - exp;
    let saved = sig;
    sig >>= shift;
    let mut z = sig as i32;
    if sign {
        z = z.wrapping_neg();
    }
    if (z < 0) ^ sign {
        s.raise(FLAG_INVALID);
        return if sign { i32::MIN } else { i32::MAX };
    }
    if (sig << shift) != saved {
        s.raise(FLAG_INEXACT);
    }
    z
}

pub fn fx_to_i64(a: F80, s: &mut Status) -> i64 {
    if fx_invalid_encoding(a) {
        s.raise(FLAG_INVALID);
        return i64::MIN;
    }
    let sig = a.mant;
    let exp = fx_exp(a);
    let sign = fx_sign(a);
    let shift = 0x403e - exp;
    let (sig0, extra) = if shift <= 0 {
        if shift != 0 {
            s.raise(FLAG_INVALID);
            if !sign || fx_is_any_nan(a) {
                return i64::MAX;
            }
            return i64::MIN;
        }
        (sig, 0)
    } else {
        shift64_extra_right_jamming(sig, 0, shift)
    };
    round_pack_i64(sign, sig0, extra, s)
}

pub fn fx_to_i64_rtz(a: F80, s: &mut Status) -> i64 {
    if fx_invalid_encoding(a) {
        s.raise(FLAG_INVALID);
        return i64::MIN;
    }
    let mut sig = a.mant;
    let exp = fx_exp(a);
    let sign = fx_sign(a);
    let shift = exp - 0x403e;
    if 0 <= shift {
        sig &= 0x7fff_ffff_ffff_ffff;
        if a.se != 0xc03e || sig != 0 {
            s.raise(FLAG_INVALID);
            if !sign || (exp == 0x7fff && sig != 0) {
                return i64::MAX;
            }
        }
        return i64::MIN;
    } else if exp < 0x3fff {
        if exp != 0 || sig != 0 {
            s.raise(FLAG_INEXACT);
        }
        return 0;
    }
    let mut z = (sig >> (-shift)) as i64;
    if (sig << (shift & 63)) != 0 {
        s.raise(FLAG_INEXACT);
    }
    if sign {
        z = z.wrapping_neg();
    }
    z
}

pub fn fx_round_to_int(a: F80, s: &mut Status) -> F80 {
    if fx_invalid_encoding(a) {
        s.raise(FLAG_INVALID);
        return FX_DEFAULT_NAN;
    }
    let exp = fx_exp(a);
    if 0x403e <= exp {
        if exp == 0x7fff && (a.mant << 1) != 0 {
            return fx_propagate_nan(a, a, s);
        }
        return a;
    }
    if exp < 0x3fff {
        if exp == 0 && (a.mant << 1) == 0 {
            return a;
        }
        s.raise(FLAG_INEXACT);
        let sign = fx_sign(a);
        match s.rm {
            RM_NEAREST => {
                if exp == 0x3ffe && (a.mant << 1) != 0 {
                    return fx(sign, 0x3fff, 0x8000_0000_0000_0000);
                }
            }
            RM_DOWN => {
                return if sign { fx(true, 0x3fff, 0x8000_0000_0000_0000) } else { fx(false, 0, 0) };
            }
            RM_UP => {
                return if sign { fx(true, 0, 0) } else { fx(false, 0x3fff, 0x8000_0000_0000_0000) };
            }
            _ => {}
        }
        return fx(sign, 0, 0);
    }
    let last = 1u64 << (0x403e - exp);
    let round = last - 1;
    let mut z = a;
    match s.rm {
        RM_NEAREST => {
            z.mant = z.mant.wrapping_add(last >> 1);
            if z.mant & round == 0 {
                z.mant &= !last;
            }
        }
        RM_ZERO => {}
        RM_UP => {
            if !fx_sign(z) {
                z.mant = z.mant.wrapping_add(round);
            }
        }
        _ => {
            if fx_sign(z) {
                z.mant = z.mant.wrapping_add(round);
            }
        }
    }
    z.mant &= !round;
    if z.mant == 0 {
        z.se = z.se.wrapping_add(1);
        z.mant = 0x8000_0000_0000_0000;
    }
    if z.mant != a.mant {
        s.raise(FLAG_INEXACT);
    }
    z
}

fn add_fx_sigs(a: F80, b: F80, sign: bool, s: &mut Status) -> F80 {
    let mut a_sig = a.mant;
    let a_exp = fx_exp(a);
    let mut b_sig = b.mant;
    let b_exp = fx_exp(b);
    let mut exp_diff = a_exp - b_exp;
    let mut z_exp;
    let mut z_sig1;
    let mut z_sig0;
    if 0 < exp_diff {
        if a_exp == 0x7fff {
            if (a_sig << 1) != 0 {
                return fx_propagate_nan(a, b, s);
            }
            return a;
        }
        if b_exp == 0 {
            exp_diff -= 1;
        }
        let r = shift64_extra_right_jamming(b_sig, 0, exp_diff);
        b_sig = r.0;
        z_sig1 = r.1;
        z_exp = a_exp;
    } else if exp_diff < 0 {
        if b_exp == 0x7fff {
            if (b_sig << 1) != 0 {
                return fx_propagate_nan(a, b, s);
            }
            return fx(sign, 0x7fff, 0x8000_0000_0000_0000);
        }
        if a_exp == 0 {
            exp_diff += 1;
        }
        let r = shift64_extra_right_jamming(a_sig, 0, -exp_diff);
        a_sig = r.0;
        z_sig1 = r.1;
        z_exp = b_exp;
    } else {
        if a_exp == 0x7fff {
            if ((a_sig | b_sig) << 1) != 0 {
                return fx_propagate_nan(a, b, s);
            }
            return a;
        }
        z_sig0 = a_sig.wrapping_add(b_sig);
        if a_exp == 0 {
            if z_sig0 == 0 {
                return fx(sign, 0, 0);
            }
            let (e, sg) = normalize_fx_subnormal(z_sig0);
            return round_pack_fx(s.prec, sign, e, sg, 0, s);
        }
        z_exp = a_exp;
        let r = shift64_extra_right_jamming(z_sig0, 0, 1);
        z_sig0 = r.0 | 0x8000_0000_0000_0000;
        z_sig1 = r.1;
        z_exp += 1;
        return round_pack_fx(s.prec, sign, z_exp, z_sig0, z_sig1, s);
    }
    z_sig0 = a_sig.wrapping_add(b_sig);
    if (z_sig0 as i64) < 0 {
        return round_pack_fx(s.prec, sign, z_exp, z_sig0, z_sig1, s);
    }
    let r = shift64_extra_right_jamming(z_sig0, z_sig1, 1);
    z_sig0 = r.0 | 0x8000_0000_0000_0000;
    z_sig1 = r.1;
    z_exp += 1;
    round_pack_fx(s.prec, sign, z_exp, z_sig0, z_sig1, s)
}

fn sub_fx_sigs(a: F80, b: F80, mut sign: bool, s: &mut Status) -> F80 {
    let mut a_sig = a.mant;
    let mut a_exp = fx_exp(a);
    let mut b_sig = b.mant;
    let mut b_exp = fx_exp(b);
    let mut exp_diff = a_exp - b_exp;
    let z_sig0;
    let mut z_sig1;
    let z_exp;
    enum Go {
        ABigger,
        BBigger,
    }
    let go;
    if 0 < exp_diff {
        // aExpBigger
        if a_exp == 0x7fff {
            if (a_sig << 1) != 0 {
                return fx_propagate_nan(a, b, s);
            }
            return a;
        }
        if b_exp == 0 {
            exp_diff -= 1;
        }
        let r = shift128_right_jamming(b_sig, 0, exp_diff);
        b_sig = r.0;
        z_sig1 = r.1;
        go = Go::ABigger;
    } else if exp_diff < 0 {
        // bExpBigger
        if b_exp == 0x7fff {
            if (b_sig << 1) != 0 {
                return fx_propagate_nan(a, b, s);
            }
            return fx(!sign, 0x7fff, 0x8000_0000_0000_0000);
        }
        if a_exp == 0 {
            exp_diff += 1;
        }
        let r = shift128_right_jamming(a_sig, 0, -exp_diff);
        a_sig = r.0;
        z_sig1 = r.1;
        go = Go::BBigger;
    } else {
        if a_exp == 0x7fff {
            if ((a_sig | b_sig) << 1) != 0 {
                return fx_propagate_nan(a, b, s);
            }
            s.raise(FLAG_INVALID);
            return FX_DEFAULT_NAN;
        }
        if a_exp == 0 {
            a_exp = 1;
            b_exp = 1;
        }
        z_sig1 = 0;
        if b_sig < a_sig {
            go = Go::ABigger;
        } else if a_sig < b_sig {
            go = Go::BBigger;
        } else {
            return fx(s.rm == RM_DOWN, 0, 0);
        }
    }
    match go {
        Go::BBigger => {
            let r = sub128(b_sig, 0, a_sig, z_sig1);
            z_sig0 = r.0;
            z_sig1 = r.1;
            z_exp = b_exp;
            sign = !sign;
        }
        Go::ABigger => {
            let r = sub128(a_sig, 0, b_sig, z_sig1);
            z_sig0 = r.0;
            z_sig1 = r.1;
            z_exp = a_exp;
        }
    }
    normalize_round_pack_fx(s.prec, sign, z_exp, z_sig0, z_sig1, s)
}

pub fn fx_add(a: F80, b: F80, s: &mut Status) -> F80 {
    if fx_invalid_encoding(a) || fx_invalid_encoding(b) {
        s.raise(FLAG_INVALID);
        return FX_DEFAULT_NAN;
    }
    let (asign, bsign) = (fx_sign(a), fx_sign(b));
    if asign == bsign {
        add_fx_sigs(a, b, asign, s)
    } else {
        sub_fx_sigs(a, b, asign, s)
    }
}

pub fn fx_sub(a: F80, b: F80, s: &mut Status) -> F80 {
    if fx_invalid_encoding(a) || fx_invalid_encoding(b) {
        s.raise(FLAG_INVALID);
        return FX_DEFAULT_NAN;
    }
    let (asign, bsign) = (fx_sign(a), fx_sign(b));
    if asign == bsign {
        sub_fx_sigs(a, b, asign, s)
    } else {
        add_fx_sigs(a, b, asign, s)
    }
}

pub fn fx_mul(a: F80, b: F80, s: &mut Status) -> F80 {
    if fx_invalid_encoding(a) || fx_invalid_encoding(b) {
        s.raise(FLAG_INVALID);
        return FX_DEFAULT_NAN;
    }
    let mut a_sig = a.mant;
    let mut a_exp = fx_exp(a);
    let mut b_sig = b.mant;
    let mut b_exp = fx_exp(b);
    let sign = fx_sign(a) ^ fx_sign(b);
    if a_exp == 0x7fff {
        if (a_sig << 1) != 0 || (b_exp == 0x7fff && (b_sig << 1) != 0) {
            return fx_propagate_nan(a, b, s);
        }
        if (b_exp as u64 | b_sig) == 0 {
            s.raise(FLAG_INVALID);
            return FX_DEFAULT_NAN;
        }
        return fx(sign, 0x7fff, 0x8000_0000_0000_0000);
    }
    if b_exp == 0x7fff {
        if (b_sig << 1) != 0 {
            return fx_propagate_nan(a, b, s);
        }
        if (a_exp as u64 | a_sig) == 0 {
            s.raise(FLAG_INVALID);
            return FX_DEFAULT_NAN;
        }
        return fx(sign, 0x7fff, 0x8000_0000_0000_0000);
    }
    if a_exp == 0 {
        if a_sig == 0 {
            return fx(sign, 0, 0);
        }
        let r = normalize_fx_subnormal(a_sig);
        a_exp = r.0;
        a_sig = r.1;
    }
    if b_exp == 0 {
        if b_sig == 0 {
            return fx(sign, 0, 0);
        }
        let r = normalize_fx_subnormal(b_sig);
        b_exp = r.0;
        b_sig = r.1;
    }
    let mut z_exp = a_exp + b_exp - 0x3ffe;
    let (mut z0, mut z1) = mul64_to_128(a_sig, b_sig);
    if 0 < (z0 as i64) {
        let r = short_shift128_left(z0, z1, 1);
        z0 = r.0;
        z1 = r.1;
        z_exp -= 1;
    }
    round_pack_fx(s.prec, sign, z_exp, z0, z1, s)
}

pub fn fx_div(a: F80, b: F80, s: &mut Status) -> F80 {
    if fx_invalid_encoding(a) || fx_invalid_encoding(b) {
        s.raise(FLAG_INVALID);
        return FX_DEFAULT_NAN;
    }
    let mut a_sig = a.mant;
    let mut a_exp = fx_exp(a);
    let mut b_sig = b.mant;
    let mut b_exp = fx_exp(b);
    let sign = fx_sign(a) ^ fx_sign(b);
    if a_exp == 0x7fff {
        if (a_sig << 1) != 0 {
            return fx_propagate_nan(a, b, s);
        }
        if b_exp == 0x7fff {
            if (b_sig << 1) != 0 {
                return fx_propagate_nan(a, b, s);
            }
            s.raise(FLAG_INVALID);
            return FX_DEFAULT_NAN;
        }
        return fx(sign, 0x7fff, 0x8000_0000_0000_0000);
    }
    if b_exp == 0x7fff {
        if (b_sig << 1) != 0 {
            return fx_propagate_nan(a, b, s);
        }
        return fx(sign, 0, 0);
    }
    if b_exp == 0 {
        if b_sig == 0 {
            if (a_exp as u64 | a_sig) == 0 {
                s.raise(FLAG_INVALID);
                return FX_DEFAULT_NAN;
            }
            s.raise(FLAG_DIVBYZERO);
            return fx(sign, 0x7fff, 0x8000_0000_0000_0000);
        }
        let r = normalize_fx_subnormal(b_sig);
        b_exp = r.0;
        b_sig = r.1;
    }
    if a_exp == 0 {
        if a_sig == 0 {
            return fx(sign, 0, 0);
        }
        let r = normalize_fx_subnormal(a_sig);
        a_exp = r.0;
        a_sig = r.1;
    }
    let mut z_exp = a_exp - b_exp + 0x3ffe;
    let mut rem1 = 0u64;
    if b_sig <= a_sig {
        let r = shift128_right(a_sig, 0, 1);
        a_sig = r.0;
        rem1 = r.1;
        z_exp += 1;
    }
    let mut z0 = estimate_div128_to64(a_sig, rem1, b_sig);
    let (t0, t1) = mul64_to_128(b_sig, z0);
    let (mut rem0, mut rem1) = sub128(a_sig, rem1, t0, t1);
    while (rem0 as i64) < 0 {
        z0 = z0.wrapping_sub(1);
        let r = add128(rem0, rem1, 0, b_sig);
        rem0 = r.0;
        rem1 = r.1;
    }
    let mut z1 = estimate_div128_to64(rem1, 0, b_sig);
    if (z1 << 1) <= 8 {
        let (t1, t2) = mul64_to_128(b_sig, z1);
        let (mut r1, mut r2) = sub128(rem1, 0, t1, t2);
        while (r1 as i64) < 0 {
            z1 = z1.wrapping_sub(1);
            let r = add128(r1, r2, 0, b_sig);
            r1 = r.0;
            r2 = r.1;
        }
        z1 |= ((r1 | r2) != 0) as u64;
    }
    round_pack_fx(s.prec, sign, z_exp, z0, z1, s)
}

pub fn fx_sqrt(a: F80, s: &mut Status) -> F80 {
    if fx_invalid_encoding(a) {
        s.raise(FLAG_INVALID);
        return FX_DEFAULT_NAN;
    }
    let mut a_sig0 = a.mant;
    let mut a_exp = fx_exp(a);
    let sign = fx_sign(a);
    if a_exp == 0x7fff {
        if (a_sig0 << 1) != 0 {
            return fx_propagate_nan(a, a, s);
        }
        if !sign {
            return a;
        }
        s.raise(FLAG_INVALID);
        return FX_DEFAULT_NAN;
    }
    if sign {
        if (a_exp as u64 | a_sig0) == 0 {
            return a;
        }
        s.raise(FLAG_INVALID);
        return FX_DEFAULT_NAN;
    }
    if a_exp == 0 {
        if a_sig0 == 0 {
            return fx(false, 0, 0);
        }
        let r = normalize_fx_subnormal(a_sig0);
        a_exp = r.0;
        a_sig0 = r.1;
    }
    let z_exp = ((a_exp - 0x3fff) >> 1) + 0x3fff;
    let mut z0 = estimate_sqrt32(a_exp, (a_sig0 >> 32) as u32) as u64;
    let (s0, s1) = shift128_right(a_sig0, 0, 2 + (a_exp & 1));
    z0 = estimate_div128_to64(s0, s1, z0 << 32).wrapping_add(z0 << 30);
    let mut double_z0 = z0 << 1;
    let (t0, t1) = mul64_to_128(z0, z0);
    let (mut rem0, mut rem1) = sub128(s0, s1, t0, t1);
    while (rem0 as i64) < 0 {
        z0 = z0.wrapping_sub(1);
        double_z0 = double_z0.wrapping_sub(2);
        let r = add128(rem0, rem1, z0 >> 63, double_z0 | 1);
        rem0 = r.0;
        rem1 = r.1;
    }
    let mut z1 = estimate_div128_to64(rem1, 0, double_z0);
    if (z1 & 0x3fff_ffff_ffff_ffff) <= 5 {
        if z1 == 0 {
            z1 = 1;
        }
        let (t1, t2) = mul64_to_128(double_z0, z1);
        let (mut r1, mut r2) = sub128(rem1, 0, t1, t2);
        let (t2b, t3) = mul64_to_128(z1, z1);
        let (a1, a2, mut r3) = sub192(r1, r2, 0, 0, t2b, t3);
        r1 = a1;
        r2 = a2;
        while (r1 as i64) < 0 {
            z1 = z1.wrapping_sub(1);
            let (mut tt2, mut tt3) = short_shift128_left(0, z1, 1);
            tt3 |= 1;
            tt2 |= double_z0;
            let r = add192(r1, r2, r3, 0, tt2, tt3);
            r1 = r.0;
            r2 = r.1;
            r3 = r.2;
        }
        z1 |= ((r1 | r2 | r3) != 0) as u64;
    }
    let (mut z0b, z1b) = short_shift128_left(0, z1, 1);
    z0b |= double_z0;
    round_pack_fx(s.prec, false, z_exp, z0b, z1b, s)
}

/// `floatx80_compare(_quiet)`: -1, 0, 1, or 2 for unordered.
pub fn fx_compare(a: F80, b: F80, quiet: bool, s: &mut Status) -> i32 {
    if fx_invalid_encoding(a) || fx_invalid_encoding(b) {
        s.raise(FLAG_INVALID);
        return 2;
    }
    if (fx_exp(a) == 0x7fff && (a.mant << 1) != 0) || (fx_exp(b) == 0x7fff && (b.mant << 1) != 0) {
        if !quiet || fx_is_snan(a) || fx_is_snan(b) {
            s.raise(FLAG_INVALID);
        }
        return 2;
    }
    let (asign, bsign) = (fx_sign(a), fx_sign(b));
    if asign != bsign {
        if ((a.se | b.se) << 1) == 0 && (a.mant | b.mant) == 0 {
            0
        } else {
            1 - 2 * asign as i32
        }
    } else if a.mant == b.mant && a.se == b.se {
        0
    } else {
        1 - 2 * (asign ^ lt128(a.se as u64, a.mant, b.se as u64, b.mant)) as i32
    }
}

pub fn fx_scalbn(a: F80, n: i32, s: &mut Status) -> F80 {
    if fx_invalid_encoding(a) {
        s.raise(FLAG_INVALID);
        return FX_DEFAULT_NAN;
    }
    let sig = a.mant;
    let mut exp = fx_exp(a);
    let sign = fx_sign(a);
    if exp == 0x7fff {
        if (sig << 1) != 0 {
            return fx_propagate_nan(a, a, s);
        }
        return a;
    }
    if exp == 0 {
        if sig == 0 {
            return a;
        }
        exp += 1;
    }
    let n = n.clamp(-0x10000, 0x10000);
    exp += n;
    normalize_round_pack_fx(s.prec, sign, exp, sig, 0, s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basics() {
        let mut s = Status::default();
        assert_eq!(f32_add(0x3f80_0000, 0x3f80_0000, &mut s), 0x4000_0000);
        assert_eq!(f64_div(0x3ff0_0000_0000_0000, 0x4008_0000_0000_0000, &mut s), (1.0f64 / 3.0).to_bits());
        assert_eq!(f32_sqrt(0x4080_0000, &mut s), 0x4000_0000);
        let one = F80 { se: 0x3fff, mant: 1 << 63 };
        let three = F80 { se: 0x4000, mant: 0xc000_0000_0000_0000 };
        let q = fx_div(one, three, &mut s);
        assert_eq!(q, F80 { se: 0x3ffd, mant: 0xaaaa_aaaa_aaaa_aaab });
        assert_eq!(fx_sqrt(F80 { se: 0x4001, mant: 1 << 63 }, &mut s), F80 { se: 0x4000, mant: 1 << 63 });
    }
}
