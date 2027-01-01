//! Python arithmetic on `int`, `float` and `complex`, with the errors Python raises: constant
//! folding in the deobfuscators computes with the numbers of the reference interpreter, and
//! what it prints, or whether it raises, is visible in the output.

use std::cmp::Ordering;

use num_bigint::BigInt;
use num_traits::{FromPrimitive, One, Pow, Signed, ToPrimitive, Zero};

use crate::error::{Error, Result};
use crate::value;

/// A Python number. A `complex` appears where a negative number is raised to a fractional
/// power.
#[derive(Clone, Debug, PartialEq)]
pub enum Num {
    Int(BigInt),
    Float(f64),
    Complex(f64, f64),
}

/// `sys.get_int_max_str_digits()`: Python refuses to convert an integer with more digits to or
/// from a decimal string.
pub const MAX_STR_DIGITS: usize = 4300;

/// The largest result of an integer power that is computed, in bits. Python computes any; this
/// bounds memory, and a result of this size cannot be printed by the reference either.
const MAX_POWER_BITS: u64 = 1 << 26;

fn int_too_large() -> Error {
    Error::Overflow("int too large to convert to float".into())
}

/// `float(i)`: `OverflowError` for an integer beyond the range of a float.
pub fn int_to_float(i: &BigInt) -> Result<f64> {
    match i.to_f64() {
        Some(f) if f.is_finite() => Ok(f),
        _ => Err(int_too_large()),
    }
}

impl Num {
    pub fn int<T: Into<BigInt>>(v: T) -> Num {
        Num::Int(v.into())
    }

    fn float(&self) -> Result<f64> {
        match self {
            Num::Int(i) => int_to_float(i),
            Num::Float(f) => Ok(*f),
            Num::Complex(..) => Err(Error::Type("float() argument must be a string or a real number, not 'complex'".into())),
        }
    }

    fn complex(&self) -> Result<(f64, f64)> {
        match self {
            Num::Complex(re, im) => Ok((*re, *im)),
            other => Ok((other.float()?, 0.0)),
        }
    }

    pub fn is_complex(&self) -> bool {
        matches!(self, Num::Complex(..))
    }
}

fn binary(
    a: &Num,
    b: &Num,
    int_op: impl Fn(&BigInt, &BigInt) -> BigInt,
    float_op: impl Fn(f64, f64) -> f64,
    complex_op: impl Fn((f64, f64), (f64, f64)) -> (f64, f64),
) -> Result<Num> {
    match (a, b) {
        (Num::Int(x), Num::Int(y)) => Ok(Num::Int(int_op(x, y))),
        (Num::Complex(..), _) | (_, Num::Complex(..)) => {
            let (re, im) = complex_op(a.complex()?, b.complex()?);
            Ok(Num::Complex(re, im))
        }
        _ => Ok(Num::Float(float_op(a.float()?, b.float()?))),
    }
}

pub fn add(a: &Num, b: &Num) -> Result<Num> {
    binary(a, b, |x, y| x + y, |x, y| x + y, |x, y| (x.0 + y.0, x.1 + y.1))
}

pub fn sub(a: &Num, b: &Num) -> Result<Num> {
    binary(a, b, |x, y| x - y, |x, y| x - y, |x, y| (x.0 - y.0, x.1 - y.1))
}

pub fn mul(a: &Num, b: &Num) -> Result<Num> {
    binary(a, b, |x, y| x * y, |x, y| x * y, |x, y| (x.0 * y.0 - x.1 * y.1, x.0 * y.1 + x.1 * y.0))
}

pub fn truediv(a: &Num, b: &Num) -> Result<Num> {
    match (a, b) {
        (Num::Int(x), Num::Int(y)) => match value::truediv(&value::Value::Int(x.clone()), &value::Value::Int(y.clone()))? {
            value::Value::Float(f) if f.is_finite() => Ok(Num::Float(f)),
            value::Value::Float(_) => Err(Error::Overflow("integer division result too large for a float".into())),
            _ => Err(Error::Type("unsupported operand".into())),
        },
        (Num::Complex(..), _) | (_, Num::Complex(..)) => {
            let (x, y) = (a.complex()?, b.complex()?);
            let norm = y.0 * y.0 + y.1 * y.1;
            if norm == 0.0 {
                return Err(Error::ZeroDivision("division by zero".into()));
            }
            Ok(Num::Complex((x.0 * y.0 + x.1 * y.1) / norm, (x.1 * y.0 - x.0 * y.1) / norm))
        }
        _ => {
            let (x, y) = (a.float()?, b.float()?);
            if y == 0.0 {
                return Err(Error::ZeroDivision("division by zero".into()));
            }
            Ok(Num::Float(x / y))
        }
    }
}

pub fn neg(a: &Num) -> Num {
    match a {
        Num::Int(i) => Num::Int(-i),
        Num::Float(f) => Num::Float(-f),
        Num::Complex(re, im) => Num::Complex(-re, -im),
    }
}

fn is_odd_integer(f: f64) -> bool {
    (f.abs() % 2.0) == 1.0
}

/// `float.__pow__`, which answers with a complex number for a negative base and a fractional
/// exponent.
fn float_pow(iv: f64, iw: f64) -> Result<Num> {
    if iw == 0.0 {
        return Ok(Num::Float(1.0));
    }
    if iv.is_nan() {
        return Ok(Num::Float(iv));
    }
    if iw.is_nan() {
        return Ok(Num::Float(if iv == 1.0 { 1.0 } else { iw }));
    }
    if iw.is_infinite() {
        let base = iv.abs();
        return Ok(Num::Float(if base == 1.0 {
            1.0
        } else if (iw > 0.0) == (base > 1.0) {
            iw.abs()
        } else {
            0.0
        }));
    }
    if iv.is_infinite() {
        let odd = is_odd_integer(iw);
        return Ok(Num::Float(if iw > 0.0 {
            if odd {
                iv
            } else {
                iv.abs()
            }
        } else if odd {
            0.0f64.copysign(iv)
        } else {
            0.0
        }));
    }
    if iv == 0.0 {
        if iw < 0.0 {
            return Err(Error::ZeroDivision("0.0 cannot be raised to a negative power".into()));
        }
        return Ok(Num::Float(if is_odd_integer(iw) { iv } else { 0.0 }));
    }
    let mut base = iv;
    let mut negate = false;
    if base < 0.0 {
        if iw != iw.floor() {
            return complex_pow((iv, 0.0), (iw, 0.0));
        }
        base = -base;
        negate = is_odd_integer(iw);
    }
    if base == 1.0 {
        return Ok(Num::Float(if negate { -1.0 } else { 1.0 }));
    }
    let result = base.powf(iw);
    if result.is_infinite() {
        return Err(Error::Overflow("(34, 'Result too large')".into()));
    }
    Ok(Num::Float(if negate { -result } else { result }))
}

/// `complex.__pow__` for an exponent that is no small integer.
fn complex_pow(a: (f64, f64), b: (f64, f64)) -> Result<Num> {
    let (re, im) = if b.0 == 0.0 && b.1 == 0.0 {
        (1.0, 0.0)
    } else if a.0 == 0.0 && a.1 == 0.0 {
        if b.1 != 0.0 || b.0 < 0.0 {
            return Err(Error::ZeroDivision("zero to a negative or complex power".into()));
        }
        (0.0, 0.0)
    } else {
        let vabs = a.0.hypot(a.1);
        let mut len = vabs.powf(b.0);
        let at = a.1.atan2(a.0);
        let mut phase = at * b.0;
        if b.1 != 0.0 {
            len /= (at * b.1).exp();
            phase += b.1 * vabs.ln();
        }
        (len * phase.cos(), len * phase.sin())
    };
    if re.is_infinite() || im.is_infinite() {
        return Err(Error::Overflow("complex exponentiation".into()));
    }
    Ok(Num::Complex(re, im))
}

/// The operator `**`.
pub fn pow(a: &Num, b: &Num) -> Result<Num> {
    match (a, b) {
        (Num::Int(x), Num::Int(y)) => {
            if y.is_negative() {
                return float_pow(int_to_float(x)?, int_to_float(y)?);
            }
            if y.is_zero() || x.is_one() {
                return Ok(Num::Int(BigInt::one()));
            }
            if x.is_zero() {
                return Ok(Num::Int(BigInt::zero()));
            }
            if *x == BigInt::from(-1) {
                let odd = (y % BigInt::from(2)) != BigInt::zero();
                return Ok(Num::Int(BigInt::from(if odd { -1 } else { 1 })));
            }
            let exponent = y.to_u64().filter(|e| x.bits().saturating_mul(*e) <= MAX_POWER_BITS);
            match exponent.and_then(|e| u32::try_from(e).ok()) {
                Some(e) => Ok(Num::Int(Pow::pow(x, e))),
                // Python computes it; nothing the reference does with a number of this size ends well.
                None => Err(Error::Critical("the result of the exponentiation is too large".into())),
            }
        }
        (Num::Complex(..), _) | (_, Num::Complex(..)) => {
            let (x, y) = (a.complex()?, b.complex()?);
            if y.1 == 0.0 && y.0 == y.0.floor() && y.0.abs() <= 100.0 {
                // Integer powers of a complex number: repeated multiplication, as `c_powi`.
                let n = y.0 as i64;
                let mut result = (1.0, 0.0);
                let mut base = x;
                let mut k = n.unsigned_abs();
                while k > 0 {
                    if k & 1 == 1 {
                        result = (result.0 * base.0 - result.1 * base.1, result.0 * base.1 + result.1 * base.0);
                    }
                    base = (base.0 * base.0 - base.1 * base.1, 2.0 * base.0 * base.1);
                    k >>= 1;
                }
                if n < 0 {
                    let norm = result.0 * result.0 + result.1 * result.1;
                    if norm == 0.0 {
                        return Err(Error::ZeroDivision("zero to a negative or complex power".into()));
                    }
                    result = (result.0 / norm, -result.1 / norm);
                }
                return Ok(Num::Complex(result.0, result.1));
            }
            complex_pow(x, y)
        }
        _ => float_pow(a.float()?, b.float()?),
    }
}

/// The order of two real numbers; `None` if one is NaN.
pub fn compare(a: &Num, b: &Num) -> Option<Ordering> {
    let convert = |n: &Num| match n {
        Num::Int(i) => value::Value::Int(i.clone()),
        Num::Float(f) => value::Value::Float(*f),
        Num::Complex(re, _) => value::Value::Float(*re),
    };
    value::compare(&convert(a), &convert(b)).ok().flatten()
}

/// `str(i)`: `ValueError` for an integer of more than 4300 digits.
pub fn int_str(i: &BigInt) -> Result<String> {
    if i.bits() > 14000 {
        let text = i.to_string();
        if text.trim_start_matches('-').len() > MAX_STR_DIGITS {
            return Err(Error::Value(format!(
                "Exceeds the limit ({} digits) for integer string conversion; use sys.set_int_max_str_digits() to increase the limit",
                MAX_STR_DIGITS
            )));
        }
        return Ok(text);
    }
    Ok(i.to_string())
}

/// `int(text)` for a string of decimal digits of any script, as a lexer that accepts
/// `str.isdigit` characters hands them over: `ValueError` for a digit that is no decimal, for
/// an empty string, and for more than 4300 digits.
pub fn int_from_digits(text: &str) -> Result<BigInt> {
    let bad = || Error::Value(format!("invalid literal for int() with base 10: {}", value::str_repr(text)));
    let ascii = decimal_digits(text).ok_or_else(bad)?;
    if ascii.len() > MAX_STR_DIGITS {
        return Err(Error::Value(format!(
            "Exceeds the limit ({} digits) for integer string conversion: value has {} digits; use sys.set_int_max_str_digits() to increase the limit",
            MAX_STR_DIGITS,
            ascii.len()
        )));
    }
    super::pystr::int(&ascii)
}

/// The text with every decimal digit of any script replaced by its ASCII digit; `None` when it
/// holds a character that `int` and `float` do not read as a digit, sign, point or exponent.
pub fn decimal_digits(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii() {
            out.push(c);
        } else if super::pystr::is_decimal(c) {
            let code = c as u32;
            let start = super::unitables::DECIMAL.iter().find(|(a, b)| (*a..=*b).contains(&code)).map(|(a, _)| *a)?;
            out.push(char::from_digit((code - start) % 10, 10)?);
        } else {
            return None;
        }
    }
    Some(out)
}

fn complex_part(f: f64) -> String {
    let text = value::float_repr(f);
    match text.strip_suffix(".0") {
        Some(whole) => whole.to_string(),
        None => text,
    }
}

/// `str(c)` for a complex number.
pub fn complex_str(re: f64, im: f64) -> String {
    let imaginary = complex_part(im);
    if re == 0.0 && re.is_sign_positive() {
        return format!("{}j", imaginary);
    }
    let sign = if imaginary.starts_with('-') { "" } else { "+" };
    format!("({}{}{}j)", complex_part(re), sign, imaginary)
}

/// `str(n)`.
pub fn num_str(n: &Num) -> Result<String> {
    match n {
        Num::Int(i) => int_str(i),
        Num::Float(f) => Ok(value::float_repr(*f)),
        Num::Complex(re, im) => Ok(complex_str(*re, *im)),
    }
}

/// `int(f)` for a float that is known to be whole.
pub fn whole(f: f64) -> Option<BigInt> {
    BigInt::from_f64(f)
}
