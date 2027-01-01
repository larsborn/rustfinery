//! The part of Python's `decimal.Decimal` the PowerShell value domain uses, with the results of
//! CPython's `decimal` module (libmpdec; `_pydecimal` is the algorithm followed here, and the two
//! agree by the specification).
//!
//! Only finite numbers exist here: the reference never builds an infinity or a NaN `Decimal`
//! (its operands are always inside the range of `System.Decimal`, and every division is guarded
//! by a zero test). Context arithmetic (`add`, `sub`, `mul`, `div`, `rem`, `quantize`) takes a
//! [`Context`]: [`Context::default_context`] is Python's `getcontext()` at start-up (precision 28,
//! `ROUND_HALF_EVEN`) and [`Context::with_prec`] a `decimal.Context(prec=n)`. The exponent bounds
//! (`Emax = 999999`, `Emin = -999999`) are modelled, but no operand the reference feeds in comes
//! near them; an overflow (which Python raises) is reported as `None` by the functions that can
//! produce one.

use std::cmp::Ordering;
use std::fmt;

use num_bigint::{BigInt, BigUint, Sign};
use num_integer::Integer;
use num_traits::{One, Signed, ToPrimitive, Zero};

/// A rounding mode of the `decimal` module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rounding {
    Down,
    Up,
    HalfUp,
    HalfDown,
    HalfEven,
    Ceiling,
    Floor,
}

/// A `decimal.Context`, reduced to what the arithmetic here reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Context {
    pub prec: i64,
    pub rounding: Rounding,
    pub emax: i64,
    pub emin: i64,
}

impl Context {
    /// `decimal.DefaultContext`: what `getcontext()` is in a fresh thread.
    pub const fn default_context() -> Context {
        Context { prec: 28, rounding: Rounding::HalfEven, emax: 999_999, emin: -999_999 }
    }

    /// `decimal.Context(prec=prec)`.
    pub const fn with_prec(prec: i64) -> Context {
        Context { prec, rounding: Rounding::HalfEven, emax: 999_999, emin: -999_999 }
    }

    fn etiny(&self) -> i64 {
        self.emin - self.prec + 1
    }

    fn etop(&self) -> i64 {
        self.emax - self.prec + 1
    }
}

/// A finite `decimal.Decimal`: `(-1)**negative * coefficient * 10**exponent`. Like Python, it
/// keeps its exponent (`1.0` and `1.00` are one number at two scales) and the sign of a zero.
#[derive(Clone, Debug)]
pub struct Decimal {
    pub negative: bool,
    pub coefficient: BigUint,
    pub exponent: i64,
}

fn pow10(n: u64) -> BigUint {
    BigUint::from(10u32).pow(n as u32)
}

impl Decimal {
    /// `_dec_from_triple(sign, str(coefficient), exponent)`.
    pub fn new(negative: bool, coefficient: BigUint, exponent: i64) -> Decimal {
        Decimal { negative, coefficient, exponent }
    }

    /// `Decimal(int)`: exact, exponent zero.
    pub fn from_int(value: &BigInt) -> Decimal {
        Decimal { negative: value.sign() == Sign::Minus, coefficient: value.magnitude().clone(), exponent: 0 }
    }

    pub fn from_i64(value: i64) -> Decimal {
        Decimal::from_int(&BigInt::from(value))
    }

    /// `Decimal((sign, digits, exponent))`.
    pub fn from_tuple(negative: bool, digits: &[u8], exponent: i64) -> Decimal {
        let mut coefficient = BigUint::zero();
        for &d in digits {
            coefficient = coefficient * 10u32 + BigUint::from(d);
        }
        Decimal { negative, coefficient, exponent }
    }

    /// `Decimal(text)` for a finite numeral: an optional sign, digits with an optional point, and
    /// an optional exponent, surrounded by optional whitespace; `None` where Python raises
    /// `InvalidOperation` (or would build a special value, which nothing here asks for).
    pub fn from_str(text: &str) -> Option<Decimal> {
        let text = text.trim_matches(|c: char| c.is_whitespace());
        let text: String = text.chars().filter(|&c| c != '_').collect();
        let bytes = text.as_bytes();
        let mut i = 0;
        let mut negative = false;
        if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
            negative = bytes[i] == b'-';
            i += 1;
        }
        let mut int_part = String::new();
        let mut frac_part = String::new();
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            int_part.push(bytes[i] as char);
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                frac_part.push(bytes[i] as char);
                i += 1;
            }
        }
        if int_part.is_empty() && frac_part.is_empty() {
            return None;
        }
        let mut exponent: i64 = 0;
        if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
            i += 1;
            let mut exp_negative = false;
            if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
                exp_negative = bytes[i] == b'-';
                i += 1;
            }
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if start == i {
                return None;
            }
            let digits = &text[start..i];
            let value: i64 = digits.parse().ok()?;
            exponent = if exp_negative { -value } else { value };
        }
        if i != bytes.len() {
            return None;
        }
        let all = format!("{}{}", int_part, frac_part);
        let coefficient = BigUint::parse_bytes(all.as_bytes(), 10)?;
        Some(Decimal { negative, coefficient, exponent: exponent - frac_part.len() as i64 })
    }

    /// `Decimal.from_float(value)`: the exact value of a finite float.
    pub fn from_f64(value: f64) -> Option<Decimal> {
        if !value.is_finite() {
            return None;
        }
        let negative = value.is_sign_negative();
        let bits = value.abs().to_bits();
        let raw_exp = ((bits >> 52) & 0x7ff) as i64;
        let mut mantissa = bits & ((1u64 << 52) - 1);
        let exp2 = if raw_exp == 0 {
            -1074
        } else {
            mantissa |= 1u64 << 52;
            raw_exp - 1075
        };
        if mantissa == 0 {
            return Some(Decimal { negative, coefficient: BigUint::zero(), exponent: 0 });
        }
        let mut m = mantissa;
        let mut e = exp2;
        while m & 1 == 0 && e < 0 {
            m >>= 1;
            e += 1;
        }
        if e >= 0 {
            Some(Decimal { negative, coefficient: BigUint::from(m) << (e as usize), exponent: 0 })
        } else {
            let k = (-e) as u32;
            Some(Decimal { negative, coefficient: BigUint::from(m) * BigUint::from(5u32).pow(k), exponent: e })
        }
    }

    pub fn is_zero(&self) -> bool {
        self.coefficient.is_zero()
    }

    /// `is_finite()`: always, since nothing here builds a special value.
    pub fn is_finite(&self) -> bool {
        true
    }

    /// The coefficient as Python's `_int` string (`"0"` for zero).
    pub fn digits(&self) -> String {
        self.coefficient.to_str_radix(10)
    }

    /// `as_tuple()`: `(sign, digits, exponent)`.
    pub fn as_tuple(&self) -> (u8, Vec<u8>, i64) {
        let digits = self.digits().bytes().map(|b| b - b'0').collect();
        (self.negative as u8, digits, self.exponent)
    }

    /// `as_tuple() == other.as_tuple()`: the same number at the same scale with the same sign.
    pub fn identical(&self, other: &Decimal) -> bool {
        self.negative == other.negative && self.exponent == other.exponent && self.coefficient == other.coefficient
    }

    /// `adjusted()`: the exponent of the most significant digit.
    pub fn adjusted(&self) -> i64 {
        self.exponent + self.digits().len() as i64 - 1
    }

    /// `copy_negate()`.
    pub fn copy_negate(&self) -> Decimal {
        Decimal { negative: !self.negative, coefficient: self.coefficient.clone(), exponent: self.exponent }
    }

    /// The exact value as a signed integer coefficient.
    fn signed_coefficient(&self) -> BigInt {
        let magnitude = BigInt::from(self.coefficient.clone());
        if self.negative {
            -magnitude
        } else {
            magnitude
        }
    }

    /// Whether the value is negative (a negative zero is not).
    pub fn is_negative(&self) -> bool {
        self.negative && !self.is_zero()
    }

    /// The numeric comparison of Python (`1.0 == 1.00`, `-0 == 0`).
    pub fn cmp_value(&self, other: &Decimal) -> Ordering {
        let a_zero = self.is_zero();
        let b_zero = other.is_zero();
        if a_zero && b_zero {
            return Ordering::Equal;
        }
        let a_sign = if a_zero { 0 } else if self.negative { -1 } else { 1 };
        let b_sign = if b_zero { 0 } else if other.negative { -1 } else { 1 };
        if a_sign != b_sign {
            return a_sign.cmp(&b_sign);
        }
        // Same nonzero sign.
        let (aa, ba) = (self.adjusted(), other.adjusted());
        let magnitude = if aa != ba {
            aa.cmp(&ba)
        } else {
            let common = self.exponent.min(other.exponent);
            let a = &self.coefficient * pow10((self.exponent - common) as u64);
            let b = &other.coefficient * pow10((other.exponent - common) as u64);
            a.cmp(&b)
        };
        if a_sign < 0 {
            magnitude.reverse()
        } else {
            magnitude
        }
    }

    pub fn cmp_int(&self, other: &BigInt) -> Ordering {
        self.cmp_value(&Decimal::from_int(other))
    }

    /// `self == other` / `self < other` against a float, exact as Python compares them; `None` for
    /// a NaN.
    pub fn cmp_f64(&self, other: f64) -> Option<Ordering> {
        if other.is_nan() {
            return None;
        }
        if other.is_infinite() {
            return Some(if other > 0.0 { Ordering::Less } else { Ordering::Greater });
        }
        Some(self.cmp_value(&Decimal::from_f64(other)?))
    }

    /// `_rescale(exp, rounding)`.
    pub fn rescale(&self, exp: i64, rounding: Rounding) -> Decimal {
        if self.is_zero() {
            return Decimal { negative: self.negative, coefficient: BigUint::zero(), exponent: exp };
        }
        if self.exponent >= exp {
            return Decimal {
                negative: self.negative,
                coefficient: &self.coefficient * pow10((self.exponent - exp) as u64),
                exponent: exp,
            };
        }
        let mut this = self.clone();
        let mut digits = this.digits().len() as i64 + this.exponent - exp;
        if digits < 0 {
            this = Decimal { negative: self.negative, coefficient: BigUint::one(), exponent: exp - 1 };
            digits = 0;
        }
        let text = this.digits();
        let changed = round_digits(&text, digits as usize, rounding, this.negative);
        let mut coefficient = if digits == 0 {
            BigUint::zero()
        } else {
            BigUint::parse_bytes(text[..digits as usize].as_bytes(), 10).unwrap()
        };
        if changed == 1 {
            coefficient += 1u32;
        }
        Decimal { negative: self.negative, coefficient, exponent: exp }
    }

    /// `_fix(context)`; `None` where Python raises `Overflow`.
    pub fn fix(&self, context: &Context) -> Option<Decimal> {
        let etiny = context.etiny();
        let etop = context.etop();
        if self.is_zero() {
            let new_exp = self.exponent.max(etiny).min(context.emax);
            return Some(Decimal { negative: self.negative, coefficient: BigUint::zero(), exponent: new_exp });
        }
        let text = self.digits();
        let mut exp_min = text.len() as i64 + self.exponent - context.prec;
        if exp_min > etop {
            return None;
        }
        if exp_min < etiny {
            exp_min = etiny;
        }
        if self.exponent < exp_min {
            let mut digits = text.len() as i64 + self.exponent - exp_min;
            let mut work = text.clone();
            if digits < 0 {
                work = "1".to_string();
                digits = 0;
            }
            let changed = round_digits(&work, digits as usize, context.rounding, self.negative);
            let head = &work[..digits as usize];
            let mut coefficient =
                if head.is_empty() { BigUint::zero() } else { BigUint::parse_bytes(head.as_bytes(), 10).unwrap() };
            if changed > 0 {
                coefficient += 1u32;
                if coefficient.to_str_radix(10).len() as i64 > context.prec {
                    coefficient /= 10u32;
                    exp_min += 1;
                }
            }
            if exp_min > etop {
                return None;
            }
            return Some(Decimal { negative: self.negative, coefficient, exponent: exp_min });
        }
        Some(self.clone())
    }

    /// `self + other` under `context`.
    pub fn add(&self, other: &Decimal, context: &Context) -> Option<Decimal> {
        let mut exp = self.exponent.min(other.exponent);
        let negativezero = context.rounding == Rounding::Floor && self.negative != other.negative;
        if self.is_zero() && other.is_zero() {
            let sign = (self.negative && other.negative) || negativezero;
            return Decimal::new(sign, BigUint::zero(), exp).fix(context);
        }
        if self.is_zero() {
            exp = exp.max(other.exponent - context.prec - 1);
            return other.rescale(exp, context.rounding).fix(context);
        }
        if other.is_zero() {
            exp = exp.max(self.exponent - context.prec - 1);
            return self.rescale(exp, context.rounding).fix(context);
        }
        let mut op1 = WorkRep { negative: self.negative, int: self.coefficient.clone(), exp: self.exponent };
        let mut op2 = WorkRep { negative: other.negative, int: other.coefficient.clone(), exp: other.exponent };
        normalize(&mut op1, &mut op2, context.prec);
        let result_negative;
        if op1.negative != op2.negative {
            if op1.int == op2.int {
                return Decimal::new(negativezero, BigUint::zero(), exp).fix(context);
            }
            if op1.int < op2.int {
                std::mem::swap(&mut op1, &mut op2);
            }
            if op1.negative {
                result_negative = true;
                std::mem::swap(&mut op1.negative, &mut op2.negative);
            } else {
                result_negative = false;
            }
        } else if op1.negative {
            result_negative = true;
            op1.negative = false;
            op2.negative = false;
        } else {
            result_negative = false;
        }
        let int = if !op2.negative { &op1.int + &op2.int } else { &op1.int - &op2.int };
        Decimal::new(result_negative, int, op1.exp).fix(context)
    }

    /// `self - other` under `context`.
    pub fn sub(&self, other: &Decimal, context: &Context) -> Option<Decimal> {
        self.add(&other.copy_negate(), context)
    }

    /// `self * other` under `context`.
    pub fn mul(&self, other: &Decimal, context: &Context) -> Option<Decimal> {
        let negative = self.negative != other.negative;
        let exp = self.exponent + other.exponent;
        if self.is_zero() || other.is_zero() {
            return Decimal::new(negative, BigUint::zero(), exp).fix(context);
        }
        Decimal::new(negative, &self.coefficient * &other.coefficient, exp).fix(context)
    }

    /// `self / other` under `context`; `None` for a zero divisor (Python raises) or an overflow.
    pub fn div(&self, other: &Decimal, context: &Context) -> Option<Decimal> {
        if other.is_zero() {
            return None;
        }
        let negative = self.negative != other.negative;
        let (coeff, exp) = if self.is_zero() {
            (BigUint::zero(), self.exponent - other.exponent)
        } else {
            let shift = other.digits().len() as i64 - self.digits().len() as i64 + context.prec + 1;
            let mut exp = self.exponent - other.exponent - shift;
            let (mut coeff, remainder) = if shift >= 0 {
                (&self.coefficient * pow10(shift as u64)).div_rem(&other.coefficient)
            } else {
                self.coefficient.div_rem(&(&other.coefficient * pow10((-shift) as u64)))
            };
            if !remainder.is_zero() {
                if (&coeff % 5u32).is_zero() {
                    coeff += 1u32;
                }
            } else {
                let ideal_exp = self.exponent - other.exponent;
                while exp < ideal_exp && (&coeff % 10u32).is_zero() {
                    coeff /= 10u32;
                    exp += 1;
                }
            }
            (coeff, exp)
        };
        Decimal::new(negative, coeff, exp).fix(context)
    }

    /// `self % other` under `context`; `None` where Python raises (a zero divisor, or a quotient
    /// with more digits than the precision: `DivisionImpossible`).
    pub fn rem(&self, other: &Decimal, context: &Context) -> Option<Decimal> {
        if other.is_zero() {
            return None;
        }
        let ideal_exp = self.exponent.min(other.exponent);
        let expdiff = self.adjusted() - other.adjusted();
        if self.is_zero() || expdiff <= -2 {
            return self.rescale(ideal_exp, context.rounding).fix(context);
        }
        if expdiff <= context.prec {
            let (mut a, mut b) = (self.coefficient.clone(), other.coefficient.clone());
            if self.exponent >= other.exponent {
                a *= pow10((self.exponent - other.exponent) as u64);
            } else {
                b *= pow10((other.exponent - self.exponent) as u64);
            }
            let (q, r) = a.div_rem(&b);
            if q < pow10(context.prec as u64) {
                return Decimal::new(self.negative, r, ideal_exp).fix(context);
            }
        }
        None
    }

    /// `quantize(exp, rounding)` under `context`; `None` where Python raises `InvalidOperation`.
    pub fn quantize(&self, exp: &Decimal, rounding: Rounding, context: &Context) -> Option<Decimal> {
        let target = exp.exponent;
        if !(context.etiny() <= target && target <= context.emax) {
            return None;
        }
        if self.is_zero() {
            return Decimal::new(self.negative, BigUint::zero(), target).fix(context);
        }
        let adjusted = self.adjusted();
        if adjusted > context.emax || adjusted - target + 1 > context.prec {
            return None;
        }
        let ans = self.rescale(target, rounding);
        if ans.adjusted() > context.emax || ans.digits().len() as i64 > context.prec {
            return None;
        }
        ans.fix(context)
    }

    /// `to_integral_value(rounding)`.
    pub fn to_integral_value(&self, rounding: Rounding) -> Decimal {
        if self.exponent >= 0 {
            self.clone()
        } else {
            self.rescale(0, rounding)
        }
    }

    /// `scaleb(n)` under `context` (for a finite operand).
    pub fn scaleb(&self, n: i64, context: &Context) -> Option<Decimal> {
        Decimal::new(self.negative, self.coefficient.clone(), self.exponent + n).fix(context)
    }

    /// `round(self)`: the integer nearest, half to even.
    pub fn round(&self) -> BigInt {
        self.to_integral_value(Rounding::HalfEven).to_bigint_exact()
    }

    /// The integer value of a decimal whose exponent is not negative (or whose fraction is zero
    /// digits after rescaling); truncates otherwise (`int(self)`).
    pub fn to_bigint_exact(&self) -> BigInt {
        let magnitude = if self.exponent >= 0 {
            &self.coefficient * pow10(self.exponent as u64)
        } else {
            &self.coefficient / pow10((-self.exponent) as u64)
        };
        let value = BigInt::from(magnitude);
        if self.negative {
            -value
        } else {
            value
        }
    }

    /// `float(self)`: correctly rounded, through the text as CPython does.
    pub fn to_f64(&self) -> f64 {
        self.to_sci_string().parse::<f64>().unwrap_or(f64::NAN)
    }

    /// `str(self)`: the scientific string of the specification, with a capital `E`.
    pub fn to_sci_string(&self) -> String {
        let sign = if self.negative { "-" } else { "" };
        let int = self.digits();
        let leftdigits = self.exponent + int.len() as i64;
        let dotplace = if self.exponent <= 0 && leftdigits > -6 { leftdigits } else { 1 };
        let (intpart, fracpart) = if dotplace <= 0 {
            ("0".to_string(), format!(".{}{}", "0".repeat((-dotplace) as usize), int))
        } else if dotplace >= int.len() as i64 {
            (format!("{}{}", int, "0".repeat((dotplace - int.len() as i64) as usize)), String::new())
        } else {
            (int[..dotplace as usize].to_string(), format!(".{}", &int[dotplace as usize..]))
        };
        let exp = if leftdigits == dotplace { String::new() } else { format!("E{:+}", leftdigits - dotplace) };
        format!("{}{}{}{}", sign, intpart, fracpart, exp)
    }

    /// `format(self, 'f')`: plain notation, no rounding.
    pub fn format_f(&self) -> String {
        if self.is_zero() && self.exponent > 0 {
            // A zero with a positive exponent has no fixed-point form; Python rescales it first.
            return self.rescale(0, Rounding::HalfEven).format_f();
        }
        let sign = if self.negative { "-" } else { "" };
        let int = self.digits();
        let dotplace = self.exponent + int.len() as i64;
        let (intpart, fracpart) = if dotplace < 0 {
            ("0".to_string(), format!("{}{}", "0".repeat((-dotplace) as usize), int))
        } else if dotplace > int.len() as i64 {
            (format!("{}{}", int, "0".repeat((dotplace - int.len() as i64) as usize)), String::new())
        } else {
            let head = &int[..dotplace as usize];
            (if head.is_empty() { "0".to_string() } else { head.to_string() }, int[dotplace as usize..].to_string())
        };
        if fracpart.is_empty() {
            format!("{}{}", sign, intpart)
        } else {
            format!("{}{}.{}", sign, intpart, fracpart)
        }
    }

    /// `repr(self)`: `Decimal('...')`.
    pub fn repr(&self) -> String {
        format!("Decimal('{}')", self.to_sci_string())
    }

    /// The signed value scaled to exponent `exp` (which must not exceed the own exponent).
    pub fn scaled_to(&self, exp: i64) -> BigInt {
        debug_assert!(exp <= self.exponent);
        self.signed_coefficient() * BigInt::from(pow10((self.exponent - exp) as u64))
    }
}

impl fmt::Display for Decimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_sci_string())
    }
}

/// Numeric equality (Python's `==`), not identity: see [`Decimal::identical`].
impl PartialEq for Decimal {
    fn eq(&self, other: &Decimal) -> bool {
        self.cmp_value(other) == Ordering::Equal
    }
}

impl PartialOrd for Decimal {
    fn partial_cmp(&self, other: &Decimal) -> Option<Ordering> {
        Some(self.cmp_value(other))
    }
}

struct WorkRep {
    negative: bool,
    int: BigUint,
    exp: i64,
}

/// `_normalize(op1, op2, prec)`.
fn normalize(op1: &mut WorkRep, op2: &mut WorkRep, prec: i64) {
    let (tmp, other) = if op1.exp < op2.exp { (op2, op1) } else { (op1, op2) };
    let tmp_len = tmp.int.to_str_radix(10).len() as i64;
    let other_len = other.int.to_str_radix(10).len() as i64;
    let exp = tmp.exp + (-1i64).min(tmp_len - prec - 2);
    if other_len + other.exp - 1 < exp {
        other.int = BigUint::one();
        other.exp = exp;
    }
    tmp.int = &tmp.int * pow10((tmp.exp - other.exp) as u64);
    tmp.exp = other.exp;
}

fn all_zeros(text: &str, from: usize) -> bool {
    text.as_bytes()[from.min(text.len())..].iter().all(|&b| b == b'0')
}

fn exact_half(text: &str, from: usize) -> bool {
    let bytes = text.as_bytes();
    from < bytes.len() && bytes[from] == b'5' && bytes[from + 1..].iter().all(|&b| b == b'0')
}

/// The rounding functions of `_pydecimal`: 1 to round away from zero, 0 when the dropped digits
/// are all zeros, -1 to truncate nonzero digits.
fn round_digits(text: &str, prec: usize, rounding: Rounding, negative: bool) -> i32 {
    let round_down = || if all_zeros(text, prec) { 0 } else { -1 };
    let half_up = || {
        if prec < text.len() && b"56789".contains(&text.as_bytes()[prec]) {
            1
        } else if all_zeros(text, prec) {
            0
        } else {
            -1
        }
    };
    match rounding {
        Rounding::Down => round_down(),
        Rounding::Up => -round_down(),
        Rounding::HalfUp => half_up(),
        Rounding::HalfDown => {
            if exact_half(text, prec) {
                -1
            } else {
                half_up()
            }
        }
        Rounding::HalfEven => {
            if exact_half(text, prec) && (prec == 0 || b"02468".contains(&text.as_bytes()[prec - 1])) {
                -1
            } else {
                half_up()
            }
        }
        Rounding::Ceiling => {
            if negative {
                round_down()
            } else {
                -round_down()
            }
        }
        Rounding::Floor => {
            if !negative {
                round_down()
            } else {
                -round_down()
            }
        }
    }
}

/// A Python number as the value domain meets one: `int`, `float` or `decimal.Decimal`, with
/// Python's mixed-type comparison.
#[derive(Clone, Debug)]
pub enum Number {
    Int(BigInt),
    Float(f64),
    Decimal(Decimal),
}

impl Number {
    /// Python's ordering comparison of two numbers; `None` where one is a NaN.
    pub fn py_cmp(&self, other: &Number) -> Option<Ordering> {
        match (self, other) {
            (Number::Int(a), Number::Int(b)) => Some(a.cmp(b)),
            (Number::Float(a), Number::Float(b)) => a.partial_cmp(b),
            (Number::Decimal(a), Number::Decimal(b)) => Some(a.cmp_value(b)),
            (Number::Int(a), Number::Float(b)) => int_cmp_f64(a, *b),
            (Number::Float(a), Number::Int(b)) => int_cmp_f64(b, *a).map(Ordering::reverse),
            (Number::Decimal(a), Number::Int(b)) => Some(a.cmp_int(b)),
            (Number::Int(a), Number::Decimal(b)) => Some(b.cmp_int(a).reverse()),
            (Number::Decimal(a), Number::Float(b)) => a.cmp_f64(*b),
            (Number::Float(a), Number::Decimal(b)) => b.cmp_f64(*a).map(Ordering::reverse),
        }
    }

    /// Python's `==`.
    pub fn py_eq(&self, other: &Number) -> bool {
        self.py_cmp(other) == Some(Ordering::Equal)
    }

    pub fn is_zero(&self) -> bool {
        match self {
            Number::Int(i) => i.is_zero(),
            Number::Float(f) => *f == 0.0,
            Number::Decimal(d) => d.is_zero(),
        }
    }

    /// `number < 0`.
    pub fn is_negative(&self) -> bool {
        match self {
            Number::Int(i) => i.is_negative(),
            Number::Float(f) => *f < 0.0,
            Number::Decimal(d) => d.is_negative(),
        }
    }

    /// `number != number`.
    pub fn is_nan(&self) -> bool {
        matches!(self, Number::Float(f) if f.is_nan())
    }

    /// `float(number)`; `None` where Python raises `OverflowError`.
    pub fn to_f64(&self) -> Option<f64> {
        match self {
            Number::Int(i) => {
                let f = i.to_f64()?;
                f.is_finite().then_some(f)
            }
            Number::Float(f) => Some(*f),
            Number::Decimal(d) => Some(d.to_f64()),
        }
    }

    /// `repr(number)`.
    pub fn repr(&self) -> String {
        match self {
            Number::Int(i) => i.to_string(),
            Number::Float(f) => crate::value::float_repr(*f),
            Number::Decimal(d) => d.repr(),
        }
    }
}

/// Python's exact comparison of an `int` and a `float`.
pub fn int_cmp_f64(a: &BigInt, b: f64) -> Option<Ordering> {
    if b.is_nan() {
        return None;
    }
    if b.is_infinite() {
        return Some(if b > 0.0 { Ordering::Less } else { Ordering::Greater });
    }
    let d = Decimal::from_f64(b)?;
    Some(Decimal::from_int(a).cmp_value(&d))
}

/// Python's correctly rounded `a / b` over two integers (`b` nonzero); `None` where the result
/// overflows a float (Python raises `OverflowError`).
pub fn int_truediv(a: &BigInt, b: &BigInt) -> Option<f64> {
    if b.is_zero() {
        return None;
    }
    let negative = a.is_negative() != b.is_negative();
    let (a, b) = (a.magnitude().clone(), b.magnitude().clone());
    if a.is_zero() {
        return Some(if negative { -0.0 } else { 0.0 });
    }
    // Scale so the integer quotient has at least 55 significant bits, then round half to even
    // with a sticky bit from the remainder.
    let shift: i64 = 55 + b.bits() as i64 - a.bits() as i64;
    let (num, den) = if shift >= 0 { (a << shift as usize, b) } else { (a, b << (-shift) as usize) };
    let (q, r) = num.div_rem(&den);
    // q has 55 or 56 bits; reduce to 53 bits with round-half-even.
    let qbits = q.bits() as i64;
    let mut exp2 = -shift;
    let extra = qbits - 53;
    let (mut mant, rest_half, rest_sticky) = if extra > 0 {
        let mask = (BigUint::one() << extra as usize) - 1u32;
        let low = &q & &mask;
        let half = BigUint::one() << (extra as usize - 1);
        exp2 += extra;
        (&q >> extra as usize, low.cmp(&half), !r.is_zero())
    } else {
        (q, Ordering::Less, !r.is_zero())
    };
    let round_up = match rest_half {
        Ordering::Greater => true,
        Ordering::Equal => rest_sticky || mant.is_odd(),
        Ordering::Less => false,
    };
    if round_up {
        mant += 1u32;
    }
    let m = mant.to_f64()?;
    // Subnormal results are not reachable for the operands here (both within 2**64); ldexp.
    let result = m * 2f64.powi(exp2.clamp(-1100, 1100) as i32);
    if !result.is_finite() {
        return None;
    }
    Some(if negative { -result } else { result })
}
