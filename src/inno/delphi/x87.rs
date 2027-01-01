//! Port of `refinery.lib.inno.delphi.x87`: the x87 floating-point unit that Delphi's 32-bit code
//! computes with, and the SSE unit of its 64-bit code.
//!
//! A value is a [`Real`]: a `Float` when an `f64` holds it exactly, which includes zeros,
//! infinities and NaN, and an `Extended` otherwise. Only [`real`] makes an `Extended`, so every
//! value has exactly one encoding.
//!
//! The Python subclass `SSE` is the same type here: [`FPU::sse`] makes one, and the methods
//! branch on [`FPU::is_sse`]. Methods that can raise a Delphi exception return [`DResult`].

use std::fmt;

use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::{One, Signed, ToPrimitive, Zero};

use super::decimal::{self, Dec};
use super::errors::{DResult, DelphiError};
use super::fraction::Fraction;

/// A finite value that an `f64` cannot hold: `mantissa * 2 ** exponent` with an odd mantissa.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Extended {
    pub mantissa: BigInt,
    pub exponent: i64,
}

impl Extended {
    pub fn new(mantissa: BigInt, exponent: i64) -> Extended {
        Extended { mantissa, exponent }
    }
}

/// `Union[float, Extended]`. Equality is that of Python: floats compare as floats (so NaN differs
/// from itself and both zeros are equal), a float never equals an `Extended`.
#[derive(Clone, Debug, PartialEq)]
pub enum Real {
    Float(f64),
    Extended(Extended),
}

impl From<f64> for Real {
    fn from(value: f64) -> Real {
        Real::Float(value)
    }
}

impl Real {
    /// Whether the value is a float zero (an `Extended` is never zero).
    pub fn is_zero(&self) -> bool {
        matches!(self, Real::Float(f) if *f == 0.0)
    }

    pub fn is_nan(&self) -> bool {
        matches!(self, Real::Float(f) if f.is_nan())
    }

    pub fn as_float(&self) -> Option<f64> {
        match self {
            Real::Float(f) => Some(*f),
            Real::Extended(_) => None,
        }
    }

    /// Python's `repr`.
    pub fn repr(&self) -> String {
        match self {
            Real::Float(f) => crate::value::float_repr(*f),
            Real::Extended(e) => format!("Extended({}, {})", e.mantissa, e.exponent),
        }
    }
}

impl fmt::Display for Real {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.repr())
    }
}

fn bit_length(n: &BigInt) -> i64 {
    n.bits() as i64
}

/// `2 ** e` as a float for exponents from -1074 to 1023.
fn pow2(e: i64) -> f64 {
    if e >= -1022 {
        f64::from_bits(((e + 1023) as u64) << 52)
    } else {
        f64::from_bits(1u64 << (e + 1074))
    }
}

/// The value `mantissa * 2 ** exponent`, exactly.
pub fn real(mantissa: BigInt, exponent: i64) -> Real {
    if mantissa.is_zero() {
        return Real::Float(0.0);
    }
    let mut mantissa = mantissa;
    let mut exponent = exponent;
    if mantissa.is_even() {
        let zeros = mantissa.trailing_zeros().unwrap() as i64;
        mantissa >>= zeros as usize;
        exponent += zeros;
    }
    let size = bit_length(&mantissa);
    if size <= 53 && -1074 <= exponent && exponent + size <= 1024 {
        let m = mantissa.to_i64().unwrap() as f64;
        return Real::Float(m * pow2(exponent));
    }
    Real::Extended(Extended { mantissa, exponent })
}

/// The mantissa and exponent of a finite float as `float.as_integer_ratio` gives them: an odd
/// mantissa for a fraction, `(integer, 0)` for an integer.
fn float_parts(value: f64) -> (BigInt, i64) {
    assert!(value.is_finite(), "not a finite value of the x87: {value}");
    if value == 0.0 {
        return (BigInt::zero(), 0);
    }
    let bits = value.to_bits();
    let negative = bits >> 63 != 0;
    let exp = ((bits >> 52) & 0x7FF) as i64;
    let frac = bits & ((1u64 << 52) - 1);
    let (mut m, mut e) = if exp == 0 { (frac, -1074i64) } else { (frac | (1u64 << 52), exp - 1075) };
    let tz = m.trailing_zeros() as i64;
    m >>= tz;
    e += tz;
    let mut big = BigInt::from(m);
    if e > 0 {
        big <<= e as usize;
        e = 0;
    }
    (if negative { -big } else { big }, e)
}

/// The integer mantissa and the exponent of a finite value. Panics for an infinity or NaN, where
/// Python raises.
pub fn parts(value: &Real) -> (BigInt, i64) {
    match value {
        Real::Extended(e) => (e.mantissa.clone(), e.exponent),
        Real::Float(f) => float_parts(*f),
    }
}

/// The exact value of a finite value. Panics for an infinity or NaN, where Python raises.
pub fn exact(value: &Real) -> Fraction {
    match value {
        Real::Float(f) => Fraction::from_f64(*f).expect("exact value of an infinity or NaN"),
        Real::Extended(e) => Fraction::from_scaled(e.mantissa.clone(), e.exponent),
    }
}

/// Whether the value is an infinity or NaN.
pub fn is_special(value: &Real) -> bool {
    matches!(value, Real::Float(f) if !f.is_finite())
}

/// Whether the sign of the value is negative; true for negative zero.
pub fn is_negative(value: &Real) -> bool {
    match value {
        Real::Extended(e) => e.mantissa.is_negative(),
        Real::Float(f) => f.is_sign_negative(),
    }
}

/// The floating-point formats of Delphi: the number of mantissa bits and the range of exponents of
/// normal values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Format {
    Single,
    Double,
    Extended,
}

impl Format {
    pub fn bits(self) -> i64 {
        match self {
            Format::Single => 24,
            Format::Double => 53,
            Format::Extended => 64,
        }
    }

    pub fn emin(self) -> i64 {
        match self {
            Format::Single => -126,
            Format::Double => -1022,
            Format::Extended => -16382,
        }
    }

    pub fn emax(self) -> i64 {
        match self {
            Format::Single => 127,
            Format::Double => 1023,
            Format::Extended => 16383,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Format::Single => "Single",
            Format::Double => "Double",
            Format::Extended => "Extended",
        }
    }
}

/// The rounding modes of the x87, as the rounding control field of its control word holds them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Rounding {
    Nearest = 0,
    Down = 1,
    Up = 2,
    TowardZero = 3,
}

impl Rounding {
    pub fn from_bits(bits: u32) -> Rounding {
        match bits & 3 {
            0 => Rounding::Nearest,
            1 => Rounding::Down,
            2 => Rounding::Up,
            _ => Rounding::TowardZero,
        }
    }
}

/// The exceptions of the x87; each has a mask bit of the same value in the control word.
#[allow(non_snake_case, non_upper_case_globals)]
pub mod Fault {
    pub const Invalid: u32 = 0x01;
    pub const Denormal: u32 = 0x02;
    pub const ZeroDivide: u32 = 0x04;
    pub const Overflow: u32 = 0x08;
    pub const Underflow: u32 = 0x10;
    pub const Precision: u32 = 0x20;
}

/// The control word that Delphi sets before Delphi 12.
pub const DEFAULT_CONTROL_WORD: u32 = 0x1332;
/// The control word with every exception masked, which Delphi 12 sets.
pub const MASKED_CONTROL_WORD: u32 = 0x037F;
/// The control word that Delphi's 64-bit code sets: every exception masked, 53-bit mantissas.
pub const WIN64_CONTROL_WORD: u32 = 0x027F;
/// A bit of the control word that the x87 always reports as set.
pub const RESERVED_BIT: u32 = 0x0040;
/// The integer that the x87 stores for a value it cannot convert when invalid operations are
/// masked.
pub const INTEGER_INDEFINITE: i64 = i64::MIN;

fn precision_control(bits: u32) -> Format {
    match bits & 3 {
        0 | 1 => Format::Single,
        2 => Format::Double,
        _ => Format::Extended,
    }
}

/// The value itself if it is a zero, an infinity, or NaN; otherwise one with its sign.
fn proxy(value: &Real) -> f64 {
    if let Real::Float(f) = value {
        if *f == 0.0 || !f.is_finite() {
            return *f;
        }
    }
    if is_negative(value) {
        -1.0
    } else {
        1.0
    }
}

fn signum_order(a: f64, b: f64) -> i32 {
    (a > b) as i32 - (a < b) as i32
}

/// The state of an x87 (its control word), or of the SSE unit of 64-bit code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FPU {
    control: u32,
    pub rounding: Rounding,
    pub precision: Format,
    /// The exponent range of results: Extended for the x87, Double for SSE.
    pub range: Format,
    sse: bool,
    inexact_traps: u32,
}

impl Default for FPU {
    fn default() -> Self {
        FPU::new(DEFAULT_CONTROL_WORD)
    }
}

impl FPU {
    pub fn new(control: u32) -> FPU {
        let mut fpu = FPU {
            control: 0,
            rounding: Rounding::Nearest,
            precision: Format::Extended,
            range: Format::Extended,
            sse: false,
            inexact_traps: 0,
        };
        fpu.set_control(control);
        fpu
    }

    /// The SSE unit that Delphi's 64-bit code computes floats with: every result is a Double,
    /// rounded to the nearest value, and no exception raises.
    pub fn sse() -> FPU {
        let mut fpu = FPU::new(WIN64_CONTROL_WORD);
        fpu.sse = true;
        fpu.range = Format::Double;
        fpu
    }

    pub fn is_sse(&self) -> bool {
        self.sse
    }

    pub fn control(&self) -> u32 {
        self.control
    }

    pub fn set_control(&mut self, control: u32) {
        let control = control & 0xFFFF;
        self.control = control;
        self.rounding = Rounding::from_bits(control >> 10);
        self.precision = precision_control(control >> 8);
        self.inexact_traps = !control & (Fault::Underflow | Fault::Precision);
    }

    pub fn masks(&self, fault: u32) -> bool {
        self.sse || self.control & fault != 0
    }

    /// Signals the given exception: it is raised unless the control word masks it.
    pub fn fault(&self, fault: u32) -> DResult<()> {
        if self.masks(fault) {
            return Ok(());
        }
        Err(match fault {
            Fault::Invalid => DelphiError::EInvalidOp,
            Fault::ZeroDivide => DelphiError::EZeroDivide,
            Fault::Overflow => DelphiError::EOverflow,
            Fault::Underflow => DelphiError::EUnderflow,
            _ => DelphiError::EMathError,
        })
    }

    fn round_raw(
        &self,
        mantissa: BigInt,
        exponent: i64,
        fmt: Format,
        range: Format,
        sticky: bool,
        rounding: Option<Rounding>,
    ) -> DResult<Real> {
        let rounding = rounding.unwrap_or(self.rounding);
        let bits = fmt.bits();
        let negative = mantissa.is_negative();
        let magnitude = mantissa.abs();
        let top = exponent + bit_length(&magnitude) - 1;
        let tiny = top < range.emin();
        let mut quantum = top.max(range.emin()) - bits + 1;
        let shift = quantum - exponent;
        let mut q: BigInt;
        let inexact;
        if shift > 0 {
            let s = shift as usize;
            q = &magnitude >> s;
            let r: BigInt = &magnitude & ((BigInt::one() << s) - 1);
            inexact = !r.is_zero() || sticky;
            let up = if !inexact {
                false
            } else {
                match rounding {
                    Rounding::Nearest => {
                        let half = BigInt::one() << (s - 1);
                        r > half || (r == half && (sticky || q.is_odd()))
                    }
                    Rounding::Down => negative,
                    Rounding::Up => !negative,
                    Rounding::TowardZero => false,
                }
            };
            if up {
                q += 1;
            }
        } else {
            q = magnitude;
            quantum = exponent;
            inexact = false;
        }
        if tiny && self.inexact_traps & Fault::Underflow != 0 {
            self.fault(Fault::Underflow)?;
        }
        if inexact && self.inexact_traps != 0 {
            self.fault(Fault::Precision)?;
        }
        if !(&q >> (bits as usize)).is_zero() {
            q >>= 1;
            quantum += 1;
        }
        if q.is_zero() {
            return Ok(Real::Float(if negative { -0.0 } else { 0.0 }));
        }
        if bit_length(&q) - 1 + quantum > range.emax() {
            self.fault(Fault::Overflow)?;
            self.fault(Fault::Precision)?;
            if rounding == Rounding::TowardZero
                || (rounding == Rounding::Down && !negative)
                || (rounding == Rounding::Up && negative)
            {
                let largest: BigInt = (BigInt::one() << (bits as usize)) - 1;
                return Ok(real(if negative { -largest } else { largest }, range.emax() - bits + 1));
            }
            return Ok(Real::Float(if negative { f64::NEG_INFINITY } else { f64::INFINITY }));
        }
        Ok(real(if negative { -q } else { q }, quantum))
    }

    fn x87_round(&self, value: &Real, fmt: Format, rounding: Option<Rounding>) -> DResult<Real> {
        match value {
            Real::Float(f) => {
                if *f == 0.0 || !f.is_finite() || fmt != Format::Single {
                    return Ok(value.clone());
                }
            }
            Real::Extended(_) => {
                if fmt == Format::Extended {
                    return Ok(value.clone());
                }
            }
        }
        let (m, e) = parts(value);
        self.round_raw(m, e, fmt, fmt, false, rounding)
    }

    /// Rounds a value to the given format.
    pub fn round(&self, value: &Real, fmt: Format, rounding: Option<Rounding>) -> DResult<Real> {
        let fmt = if self.sse && fmt == Format::Extended { Format::Double } else { fmt };
        self.x87_round(value, fmt, rounding)
    }

    /// Rounds the exact value of a fraction to the given format, or as the result of an
    /// instruction.
    pub fn rational(&self, numerator: &BigInt, denominator: &BigInt, fmt: Option<Format>) -> DResult<Real> {
        let fmt = if self.sse {
            match fmt {
                None | Some(Format::Extended) => Some(Format::Double),
                other => other,
            }
        } else {
            fmt
        };
        if numerator.is_zero() {
            return Ok(Real::Float(0.0));
        }
        let precision = fmt.unwrap_or(self.precision);
        let negative = numerator.is_negative() != denominator.is_negative();
        let n = numerator.abs();
        let d = denominator.abs();
        let k = (precision.bits() + 2 + bit_length(&d) - bit_length(&n)).max(0);
        let (q, r) = (n << (k as usize)).div_rem(&d);
        self.round_raw(if negative { -q } else { q }, -k, precision, fmt.unwrap_or(self.range), !r.is_zero(), None)
    }

    /// `rational` for a fraction.
    pub fn fraction(&self, value: &Fraction, fmt: Option<Format>) -> DResult<Real> {
        self.rational(value.numerator(), value.denominator(), fmt)
    }

    /// Rounds an exact value as the x87 rounds the result of an instruction: to the precision of
    /// the control word, in the exponent range of the unit.
    pub fn result(&self, value: &Real) -> DResult<Real> {
        let precision = self.precision;
        match value {
            Real::Float(f) => {
                if *f == 0.0 || !f.is_finite() || precision != Format::Single {
                    return Ok(value.clone());
                }
            }
            Real::Extended(_) => {
                if precision == Format::Extended {
                    return Ok(value.clone());
                }
            }
        }
        let (m, e) = parts(value);
        self.round_raw(m, e, precision, self.range, false, None)
    }

    /// An integer loaded into the unit: the x87 holds every 64-bit integer exactly, SSE rounds it
    /// to a Double.
    pub fn load(&self, value: impl Into<BigInt>) -> Real {
        let r = real(value.into(), 0);
        if self.sse {
            self.x87_store(&r, Format::Double).expect("SSE never raises")
        } else {
            r
        }
    }

    fn x87_store(&self, value: &Real, fmt: Format) -> DResult<Real> {
        match value {
            Real::Float(f) => {
                if fmt != Format::Single || *f == 0.0 || !f.is_finite() {
                    return Ok(value.clone());
                }
            }
            Real::Extended(_) => {
                if fmt == Format::Extended {
                    return Ok(value.clone());
                }
            }
        }
        let (m, e) = parts(value);
        self.round_raw(m, e, fmt, fmt, false, None)
    }

    /// Rounds a value as storing it into a variable of the given format rounds it.
    pub fn store(&self, value: &Real, fmt: Format) -> DResult<Real> {
        let fmt = if self.sse && fmt == Format::Extended { Format::Double } else { fmt };
        self.x87_store(value, fmt)
    }

    fn special(&self, value: f64, operands: &[f64]) -> DResult<Real> {
        if value.is_nan() && !operands.iter().any(|x| x.is_nan()) {
            self.fault(Fault::Invalid)?;
        }
        Ok(Real::Float(value))
    }

    fn signed_zero(&self) -> Real {
        Real::Float(if self.rounding == Rounding::Down { -0.0 } else { 0.0 })
    }

    pub fn add(&self, a: &Real, b: &Real) -> DResult<Real> {
        if is_special(a) || is_special(b) {
            let (pa, pb) = (proxy(a), proxy(b));
            return self.special(pa + pb, &[pa, pb]);
        }
        if a.is_zero() {
            if b.is_zero() {
                if is_negative(a) != is_negative(b) {
                    return Ok(self.signed_zero());
                }
                return Ok(a.clone());
            }
            return self.result(b);
        }
        if b.is_zero() {
            return self.result(a);
        }
        let (mut m1, mut e1) = parts(a);
        let (mut m2, mut e2) = parts(b);
        if e1 < e2 {
            std::mem::swap(&mut m1, &mut m2);
            std::mem::swap(&mut e1, &mut e2);
        }
        let m = (m1 << ((e1 - e2) as usize)) + m2;
        if m.is_zero() {
            return Ok(self.signed_zero());
        }
        self.round_raw(m, e2, self.precision, self.range, false, None)
    }

    pub fn subtract(&self, a: &Real, b: &Real) -> DResult<Real> {
        self.add(a, &self.negate(b))
    }

    pub fn multiply(&self, a: &Real, b: &Real) -> DResult<Real> {
        if is_special(a) || is_special(b) || a.is_zero() || b.is_zero() {
            let (pa, pb) = (proxy(a), proxy(b));
            return self.special(pa * pb, &[pa, pb]);
        }
        let (m1, e1) = parts(a);
        let (m2, e2) = parts(b);
        self.round_raw(m1 * m2, e1 + e2, self.precision, self.range, false, None)
    }

    pub fn divide(&self, a: &Real, b: &Real) -> DResult<Real> {
        if b.is_zero() {
            if let Real::Float(fa) = a {
                if !fa.is_finite() {
                    if fa.is_nan() {
                        return Ok(a.clone());
                    }
                    return Ok(Real::Float(if is_negative(a) != is_negative(b) {
                        f64::NEG_INFINITY
                    } else {
                        f64::INFINITY
                    }));
                }
            }
            if a.is_zero() {
                self.fault(Fault::Invalid)?;
                return Ok(Real::Float(f64::NAN));
            }
            self.fault(Fault::ZeroDivide)?;
            return Ok(Real::Float(if is_negative(a) != is_negative(b) { f64::NEG_INFINITY } else { f64::INFINITY }));
        }
        if is_special(a) || is_special(b) || a.is_zero() {
            let (pa, pb) = (proxy(a), proxy(b));
            return self.special(pa / pb, &[pa, pb]);
        }
        let (m1, e1) = parts(a);
        let (m2, e2) = parts(b);
        let negative = m1.is_negative() != m2.is_negative();
        let (m1, m2) = (m1.abs(), m2.abs());
        let bits = self.precision.bits();
        let k = (bits + 2 + bit_length(&m2) - bit_length(&m1)).max(0);
        let (q, r) = (m1 << (k as usize)).div_rem(&m2);
        self.round_raw(if negative { -q } else { q }, e1 - e2 - k, self.precision, self.range, !r.is_zero(), None)
    }

    pub fn negate(&self, a: &Real) -> Real {
        match a {
            Real::Extended(e) => Real::Extended(Extended { mantissa: -&e.mantissa, exponent: e.exponent }),
            Real::Float(f) => Real::Float(-f),
        }
    }

    pub fn absolute(&self, a: &Real) -> Real {
        match a {
            Real::Extended(e) => Real::Extended(Extended { mantissa: e.mantissa.abs(), exponent: e.exponent }),
            Real::Float(f) => Real::Float(f.abs()),
        }
    }

    /// Compares two values: -1, 0, or 1, and `None` for NaN, which signals an invalid operation.
    pub fn compare(&self, a: &Real, b: &Real) -> DResult<Option<i32>> {
        if let (Real::Float(x), Real::Float(y)) = (a, b) {
            if x.is_nan() || y.is_nan() {
                self.fault(Fault::Invalid)?;
                return Ok(None);
            }
            return Ok(Some(signum_order(*x, *y)));
        }
        if a == b {
            return Ok(Some(0));
        }
        if is_special(a) || is_special(b) || a.is_zero() || b.is_zero() {
            let (pa, pb) = (proxy(a), proxy(b));
            if pa.is_nan() || pb.is_nan() {
                self.fault(Fault::Invalid)?;
                return Ok(None);
            }
            return Ok(Some(signum_order(pa, pb)));
        }
        let (mut m1, e1) = parts(a);
        let (mut m2, e2) = parts(b);
        if m1.is_negative() != m2.is_negative() {
            return Ok(Some(if m1.is_negative() { -1 } else { 1 }));
        }
        if e1 > e2 {
            m1 <<= (e1 - e2) as usize;
        } else {
            m2 <<= (e2 - e1) as usize;
        }
        Ok(Some(match m1.cmp(&m2) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Greater => 1,
        }))
    }

    /// Converts a value to a 64-bit integer as the x87 stores it: rounded as the control word
    /// says, or as the given rounding mode (SSE: to the nearest by default). A value out of range
    /// signals an invalid operation and gives the integer indefinite.
    pub fn integer(&self, value: &Real, rounding: Option<Rounding>) -> DResult<i64> {
        let rounding = if self.sse { Some(rounding.unwrap_or(Rounding::Nearest)) } else { rounding };
        if is_special(value) {
            self.fault(Fault::Invalid)?;
            return Ok(INTEGER_INDEFINITE);
        }
        if value.is_zero() {
            return Ok(0);
        }
        let rounding = rounding.unwrap_or(self.rounding);
        let (m, e) = parts(value);
        let integer: BigInt;
        let inexact;
        if e >= 0 {
            integer = m << (e as usize);
            inexact = false;
        } else {
            let shift = (-e) as usize;
            let floor: BigInt = &m >> shift;
            let remainder: BigInt = &m & ((BigInt::one() << shift) - 1);
            inexact = !remainder.is_zero();
            integer = if !inexact {
                floor
            } else {
                match rounding {
                    Rounding::Nearest => {
                        let half = BigInt::one() << (shift - 1);
                        let up = remainder > half || (remainder == half && floor.is_odd());
                        floor + up as i32
                    }
                    Rounding::Down => floor,
                    Rounding::Up => floor + 1,
                    Rounding::TowardZero => {
                        let up = m.is_negative();
                        floor + up as i32
                    }
                }
            };
        }
        let Some(result) = integer.to_i64() else {
            self.fault(Fault::Invalid)?;
            return Ok(INTEGER_INDEFINITE);
        };
        if inexact {
            self.fault(Fault::Precision)?;
        }
        Ok(result)
    }

    /// The square root, rounded as the result of an instruction; a negative operand is an
    /// invalid operation.
    pub fn square_root(&self, a: &Real) -> DResult<Real> {
        if let Real::Float(f) = a {
            if f.is_nan() || *f == 0.0 || *f == f64::INFINITY {
                return Ok(a.clone());
            }
        }
        if is_negative(a) {
            self.fault(Fault::Invalid)?;
            return Ok(Real::Float(f64::NAN));
        }
        let (m, e) = parts(a);
        let bits = self.precision.bits();
        let mut shift = (2 * (bits + 2) - bit_length(&m) + 1).max(0);
        if (e - shift) & 1 != 0 {
            shift += 1;
        }
        let scaled: BigInt = m << (shift as usize);
        let root = scaled.sqrt();
        let sticky = &root * &root != scaled;
        self.round_raw(root, (e - shift).div_euclid(2), self.precision, self.range, sticky, None)
    }

    /// Rounds a value to an integer as `FRNDINT` does; the result keeps the sign of the value.
    pub fn round_integral(&self, a: &Real, rounding: Option<Rounding>) -> DResult<Real> {
        if is_special(a) || a.is_zero() {
            return Ok(a.clone());
        }
        let (m, e) = parts(a);
        if e >= 0 {
            return Ok(a.clone());
        }
        let rounding = rounding.unwrap_or(self.rounding);
        let negative = m.is_negative();
        let magnitude = m.abs();
        let shift = (-e) as usize;
        let mut whole: BigInt = &magnitude >> shift;
        let remainder: BigInt = &magnitude & ((BigInt::one() << shift) - 1);
        if !remainder.is_zero() {
            let up = match rounding {
                Rounding::Nearest => {
                    let half = BigInt::one() << (shift - 1);
                    remainder > half || (remainder == half && whole.is_odd())
                }
                Rounding::Down => negative,
                Rounding::Up => !negative,
                Rounding::TowardZero => false,
            };
            if up {
                whole += 1;
            }
            if self.inexact_traps != 0 {
                self.fault(Fault::Precision)?;
            }
        }
        if whole.is_zero() {
            return Ok(Real::Float(if negative { -0.0 } else { 0.0 }));
        }
        Ok(real(if negative { -whole } else { whole }, 0))
    }

    /// The constant that `FLDPI` loads: pi, rounded to 64 bits as the control word says (SSE:
    /// `math.pi`).
    pub fn pi(&self) -> DResult<Real> {
        if self.sse {
            return Ok(Real::Float(std::f64::consts::PI));
        }
        let pi = pi_fraction();
        self.rational(pi.numerator(), pi.denominator(), Some(Format::Extended))
    }

    /// The sine, rounded as the result of an instruction.
    pub fn sine(&self, a: &Real) -> DResult<Real> {
        if a.is_zero() {
            return Ok(a.clone());
        }
        if self.sse {
            self.library(a, decimal::sine)
        } else {
            self.trigonometric(a, 0)
        }
    }

    /// The cosine, rounded as the result of an instruction.
    pub fn cosine(&self, a: &Real) -> DResult<Real> {
        if self.sse {
            self.library(a, decimal::cosine)
        } else {
            self.trigonometric(a, 1)
        }
    }

    fn trigonometric(&self, a: &Real, quadrant: i64) -> DResult<Real> {
        if let Real::Float(f) = a {
            if f.is_nan() {
                return Ok(a.clone());
            }
            if f.is_infinite() {
                self.fault(Fault::Invalid)?;
                return Ok(Real::Float(f64::NAN));
            }
        }
        if !a.is_zero() {
            let (m, e) = parts(a);
            if e + bit_length(&m) > 63 {
                return Ok(a.clone());
            }
        }
        let x = exact(a);
        let pi66 = Fraction::new(BigInt::parse_bytes(b"3243F6A8885A308D3", 16).unwrap(), BigInt::one() << 64);
        let turns = (&x / &pi66 * Fraction::from_int(2)).round();
        let reduced = &x - &(Fraction::from_int(turns.clone()) * &pi66 / Fraction::from_int(2));
        let value = Dec::from_int(reduced.numerator().clone()).div(&Dec::from_int(reduced.denominator().clone()));
        let quadrant = (BigInt::from(quadrant) + &turns).mod_floor(&BigInt::from(4)).to_i64().unwrap();
        let series = if quadrant % 2 == 1 { decimal::cosine(&value) } else { decimal::sine(&value) };
        let mut result = series.to_fraction();
        if quadrant >= 2 {
            result = -result;
        }
        self.rational(result.numerator(), result.denominator(), None)
    }

    fn library(&self, a: &Real, series: fn(&Dec) -> Dec) -> DResult<Real> {
        if is_special(a) {
            return Ok(Real::Float(f64::NAN));
        }
        let x = exact(a);
        if x.abs() >= Fraction::from_int(BigInt::one() << 53) {
            return Err(DelphiError::Undefined(
                "The sine and cosine of 64-bit Delphi reduce an operand of 2**53 or more in a way that is not modelled."
                    .into(),
            ));
        }
        let mut value = Dec::from_int(x.numerator().clone()).div(&Dec::from_int(x.denominator().clone()));
        let tau = Dec::from_int(2).mul(&Dec::from_digits(PI_DIGITS));
        value = value.sub(&tau.mul(&value.div(&tau).floor_integral()));
        let result = series(&value).to_fraction();
        self.rational(result.numerator(), result.denominator(), None)
    }
}

const PI_DIGITS: &str =
    "3.14159265358979323846264338327950288419716939937510582097494459230781640628620899862803482534211706798";

fn pi_fraction() -> Fraction {
    Dec::from_digits(PI_DIGITS).to_fraction()
}

/// The x87 with every exception masked (`FPU(MASKED_CONTROL_WORD)`), which several modules use
/// for exact conversions.
pub fn nearest() -> FPU {
    FPU::new(MASKED_CONTROL_WORD)
}
