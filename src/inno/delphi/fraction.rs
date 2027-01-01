//! An exact rational number with the semantics of Python's `fractions.Fraction`: always
//! normalized (positive denominator, numerator and denominator coprime), `floor`, `ceil`,
//! `trunc`, `round` (half to even), comparison with integers, and the text of `str`.

use std::cmp::Ordering;
use std::fmt;
use std::ops::{Add, Div, Mul, Neg, Sub};

use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::{One, Signed, ToPrimitive, Zero};

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Fraction {
    numerator: BigInt,
    denominator: BigInt,
}

impl Fraction {
    /// The fraction `numerator / denominator`, normalized. Panics for a zero denominator, where
    /// Python raises `ZeroDivisionError`.
    pub fn new(numerator: impl Into<BigInt>, denominator: impl Into<BigInt>) -> Fraction {
        let mut n: BigInt = numerator.into();
        let mut d: BigInt = denominator.into();
        assert!(!d.is_zero(), "Fraction(_, 0)");
        if d.is_negative() {
            n = -n;
            d = -d;
        }
        let g = n.gcd(&d);
        if !g.is_one() && !g.is_zero() {
            n /= &g;
            d /= &g;
        }
        Fraction { numerator: n, denominator: d }
    }

    pub fn from_int(value: impl Into<BigInt>) -> Fraction {
        Fraction { numerator: value.into(), denominator: BigInt::one() }
    }

    pub fn zero() -> Fraction {
        Fraction::from_int(0)
    }

    /// The exact value of a finite float, as `Fraction(float)`; `None` for an infinity or NaN.
    pub fn from_f64(value: f64) -> Option<Fraction> {
        if !value.is_finite() {
            return None;
        }
        if value == 0.0 {
            return Some(Fraction::zero());
        }
        let bits = value.to_bits();
        let negative = bits >> 63 != 0;
        let exp = ((bits >> 52) & 0x7FF) as i64;
        let frac = bits & ((1u64 << 52) - 1);
        let (m, e) = if exp == 0 { (frac, -1074) } else { (frac | (1u64 << 52), exp - 1075) };
        let m = if negative { -BigInt::from(m) } else { BigInt::from(m) };
        Some(Fraction::from_scaled(m, e))
    }

    /// `mantissa * 2 ** exponent`.
    pub fn from_scaled(mantissa: BigInt, exponent: i64) -> Fraction {
        if exponent >= 0 {
            Fraction::from_int(mantissa << (exponent as usize))
        } else {
            Fraction::new(mantissa, BigInt::one() << ((-exponent) as usize))
        }
    }

    pub fn numerator(&self) -> &BigInt {
        &self.numerator
    }

    pub fn denominator(&self) -> &BigInt {
        &self.denominator
    }

    pub fn is_zero(&self) -> bool {
        self.numerator.is_zero()
    }

    pub fn is_integer(&self) -> bool {
        self.denominator.is_one()
    }

    pub fn is_negative(&self) -> bool {
        self.numerator.is_negative()
    }

    pub fn abs(&self) -> Fraction {
        Fraction { numerator: self.numerator.abs(), denominator: self.denominator.clone() }
    }

    /// `math.floor`.
    pub fn floor(&self) -> BigInt {
        self.numerator.div_floor(&self.denominator)
    }

    /// `math.ceil`.
    pub fn ceil(&self) -> BigInt {
        -((-&self.numerator).div_floor(&self.denominator))
    }

    /// `math.trunc`.
    pub fn trunc(&self) -> BigInt {
        &self.numerator / &self.denominator
    }

    /// `round(fraction)`: the nearest integer, ties to even.
    pub fn round(&self) -> BigInt {
        let (floor, remainder) = self.numerator.div_mod_floor(&self.denominator);
        let twice: BigInt = remainder * 2;
        match twice.cmp(&self.denominator) {
            Ordering::Less => floor,
            Ordering::Greater => floor + 1,
            Ordering::Equal => {
                if floor.is_even() {
                    floor
                } else {
                    floor + 1
                }
            }
        }
    }

    /// `fraction ** exponent` for an integer exponent.
    pub fn pow(&self, exponent: i32) -> Fraction {
        let e = exponent.unsigned_abs();
        let n = num_traits::pow(self.numerator.clone(), e as usize);
        let d = num_traits::pow(self.denominator.clone(), e as usize);
        if exponent >= 0 {
            Fraction { numerator: n, denominator: d }
        } else {
            Fraction::new(d, n)
        }
    }

    /// `float(fraction)`: the nearest float, ties to even, an infinity beyond the range.
    pub fn to_f64(&self) -> f64 {
        if self.numerator.is_zero() {
            return 0.0;
        }
        let negative = self.numerator.is_negative();
        let n = self.numerator.abs();
        let d = &self.denominator;
        // Scale to a quotient of at least 55 bits.
        let shift = 55i64 + d.bits() as i64 - n.bits() as i64;
        let (q, r) = if shift >= 0 {
            (&n << (shift as usize)).div_rem(d)
        } else {
            n.div_rem(&(d << ((-shift) as usize)))
        };
        let sticky = !r.is_zero();
        let exponent = -shift;
        // value = (q + sticky) * 2 ** exponent
        let top = exponent + q.bits() as i64 - 1;
        if top > 1023 {
            return if negative { f64::NEG_INFINITY } else { f64::INFINITY };
        }
        let quantum = top.max(-1022) - 52;
        let drop = quantum - exponent;
        let mut m: BigInt;
        if drop > 0 {
            let half = BigInt::one() << ((drop - 1) as usize);
            let mask = (BigInt::one() << (drop as usize)) - 1;
            let rem = &q & &mask;
            m = &q >> (drop as usize);
            let up = rem > half || (rem == half && (sticky || m.is_odd()));
            if up {
                m += 1;
            }
        } else {
            m = q << ((-drop) as usize);
        }
        let m = m.to_f64().unwrap();
        let value = m * pow2(quantum);
        if negative {
            -value
        } else {
            value
        }
    }

    /// Python's `str` of a fraction: `n` or `n/d`.
    pub fn to_py_str(&self) -> String {
        if self.denominator.is_one() {
            self.numerator.to_string()
        } else {
            format!("{}/{}", self.numerator, self.denominator)
        }
    }

    /// Compares with an integer.
    pub fn cmp_int(&self, other: &BigInt) -> Ordering {
        self.numerator.cmp(&(other * &self.denominator))
    }
}

/// `2 ** e` as a float for exponents from -1074 to 1023 and beyond (saturating).
fn pow2(e: i64) -> f64 {
    if e > 1023 {
        f64::INFINITY
    } else if e >= -1022 {
        f64::from_bits(((e + 1023) as u64) << 52)
    } else if e >= -1074 {
        f64::from_bits(1u64 << (e + 1074))
    } else {
        0.0
    }
}

impl fmt::Display for Fraction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_py_str())
    }
}

impl fmt::Debug for Fraction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fraction({}, {})", self.numerator, self.denominator)
    }
}

impl Default for Fraction {
    fn default() -> Self {
        Fraction::zero()
    }
}

impl Ord for Fraction {
    fn cmp(&self, other: &Self) -> Ordering {
        (&self.numerator * &other.denominator).cmp(&(&other.numerator * &self.denominator))
    }
}

impl PartialOrd for Fraction {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

macro_rules! int_conversions {
    ($($t:ty),*) => {$(
        impl From<$t> for Fraction {
            fn from(value: $t) -> Fraction {
                Fraction::from_int(value)
            }
        }
        impl PartialEq<$t> for Fraction {
            fn eq(&self, other: &$t) -> bool {
                self.denominator.is_one() && self.numerator == BigInt::from(*other)
            }
        }
        impl PartialOrd<$t> for Fraction {
            fn partial_cmp(&self, other: &$t) -> Option<Ordering> {
                Some(self.cmp_int(&BigInt::from(*other)))
            }
        }
    )*};
}

int_conversions!(i32, i64, i128, u32, u64);

impl From<BigInt> for Fraction {
    fn from(value: BigInt) -> Fraction {
        Fraction::from_int(value)
    }
}

impl PartialEq<BigInt> for Fraction {
    fn eq(&self, other: &BigInt) -> bool {
        self.denominator.is_one() && &self.numerator == other
    }
}

impl PartialOrd<BigInt> for Fraction {
    fn partial_cmp(&self, other: &BigInt) -> Option<Ordering> {
        Some(self.cmp_int(other))
    }
}

impl Neg for Fraction {
    type Output = Fraction;
    fn neg(self) -> Fraction {
        Fraction { numerator: -self.numerator, denominator: self.denominator }
    }
}

impl Neg for &Fraction {
    type Output = Fraction;
    fn neg(self) -> Fraction {
        Fraction { numerator: -&self.numerator, denominator: self.denominator.clone() }
    }
}

fn add(a: &Fraction, b: &Fraction) -> Fraction {
    Fraction::new(&a.numerator * &b.denominator + &b.numerator * &a.denominator, &a.denominator * &b.denominator)
}

fn sub(a: &Fraction, b: &Fraction) -> Fraction {
    Fraction::new(&a.numerator * &b.denominator - &b.numerator * &a.denominator, &a.denominator * &b.denominator)
}

fn mul(a: &Fraction, b: &Fraction) -> Fraction {
    Fraction::new(&a.numerator * &b.numerator, &a.denominator * &b.denominator)
}

fn div(a: &Fraction, b: &Fraction) -> Fraction {
    Fraction::new(&a.numerator * &b.denominator, &a.denominator * &b.numerator)
}

macro_rules! binary {
    ($tr:ident, $method:ident, $f:ident) => {
        impl $tr<Fraction> for Fraction {
            type Output = Fraction;
            fn $method(self, rhs: Fraction) -> Fraction {
                $f(&self, &rhs)
            }
        }
        impl $tr<&Fraction> for Fraction {
            type Output = Fraction;
            fn $method(self, rhs: &Fraction) -> Fraction {
                $f(&self, rhs)
            }
        }
        impl $tr<Fraction> for &Fraction {
            type Output = Fraction;
            fn $method(self, rhs: Fraction) -> Fraction {
                $f(self, &rhs)
            }
        }
        impl $tr<&Fraction> for &Fraction {
            type Output = Fraction;
            fn $method(self, rhs: &Fraction) -> Fraction {
                $f(self, rhs)
            }
        }
    };
}

binary!(Add, add, add);
binary!(Sub, sub, sub);
binary!(Mul, mul, mul);
binary!(Div, div, div);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basics() {
        let a = Fraction::new(6, -4);
        assert_eq!(a.to_py_str(), "-3/2");
        assert_eq!(a.floor(), BigInt::from(-2));
        assert_eq!(a.ceil(), BigInt::from(-1));
        assert_eq!(a.round(), BigInt::from(-2));
        assert_eq!(Fraction::new(5, 2).round(), BigInt::from(2));
        assert_eq!(Fraction::new(7, 2).round(), BigInt::from(4));
        assert_eq!(Fraction::from_f64(0.1).unwrap().to_f64(), 0.1);
        assert_eq!(Fraction::from_f64(5e-324).unwrap().to_f64(), 5e-324);
        assert_eq!(Fraction::new(1, 3).to_f64(), 1.0 / 3.0);
        assert!(Fraction::new(1, 3) < 1);
    }
}
