//! The part of Python's `decimal` module that the sine and cosine of `x87` compute with: values
//! `coefficient * 10 ** exponent`, every operation rounded to 80 significant digits, half to even,
//! as `decimal.localcontext(prec=80)` rounds. Only values matter, not the representation, since
//! the results are only compared and converted to fractions.

use std::cmp::Ordering;

use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::{One, Signed, Zero};

use super::fraction::Fraction;

pub const PREC: usize = 80;

#[derive(Clone, Debug)]
pub struct Dec {
    coef: BigInt,
    exp: i64,
}

fn pow10(n: usize) -> BigInt {
    num_traits::pow(BigInt::from(10), n)
}

fn digit_count(n: &BigInt) -> usize {
    if n.is_zero() {
        1
    } else {
        n.magnitude().to_str_radix(10).len()
    }
}

impl Dec {
    /// `Decimal(integer)`, exact.
    pub fn from_int(n: impl Into<BigInt>) -> Dec {
        Dec { coef: n.into(), exp: 0 }
    }

    /// `Decimal(text)` for a text of digits with an optional point, exact.
    pub fn from_digits(text: &str) -> Dec {
        let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
        let coef: BigInt = format!("{whole}{fraction}").parse().unwrap();
        Dec { coef, exp: -(fraction.len() as i64) }
    }

    pub fn is_zero(&self) -> bool {
        self.coef.is_zero()
    }

    /// Rounds `(coef + sticky) * 10 ** exp` to the precision; a set `sticky` says that the exact
    /// value is a little more in magnitude, and the coefficient then has more digits than the
    /// precision.
    fn rounded(coef: BigInt, exp: i64, sticky: bool) -> Dec {
        let digits = digit_count(&coef);
        if digits <= PREC {
            debug_assert!(!sticky);
            return Dec { coef, exp };
        }
        let drop = digits - PREC;
        let negative = coef.is_negative();
        let (mut q, r) = coef.abs().div_rem(&pow10(drop));
        let half = pow10(drop - 1) * 5;
        let up = match r.cmp(&half) {
            Ordering::Greater => true,
            Ordering::Less => false,
            Ordering::Equal => sticky || q.is_odd(),
        };
        let mut exp = exp + drop as i64;
        if up {
            q += 1;
            if digit_count(&q) > PREC {
                q /= 10;
                exp += 1;
            }
        }
        Dec { coef: if negative { -q } else { q }, exp }
    }

    fn aligned(a: &Dec, b: &Dec) -> (BigInt, BigInt, i64) {
        let exp = a.exp.min(b.exp);
        let x = &a.coef * pow10((a.exp - exp) as usize);
        let y = &b.coef * pow10((b.exp - exp) as usize);
        (x, y, exp)
    }

    pub fn add(&self, other: &Dec) -> Dec {
        let (x, y, exp) = Dec::aligned(self, other);
        Dec::rounded(x + y, exp, false)
    }

    pub fn sub(&self, other: &Dec) -> Dec {
        let (x, y, exp) = Dec::aligned(self, other);
        Dec::rounded(x - y, exp, false)
    }

    pub fn mul(&self, other: &Dec) -> Dec {
        Dec::rounded(&self.coef * &other.coef, self.exp + other.exp, false)
    }

    pub fn neg(&self) -> Dec {
        Dec::rounded(-&self.coef, self.exp, false)
    }

    pub fn div(&self, other: &Dec) -> Dec {
        assert!(!other.is_zero());
        if self.is_zero() {
            return Dec { coef: BigInt::zero(), exp: 0 };
        }
        let negative = self.coef.is_negative() != other.coef.is_negative();
        let a = self.coef.abs();
        let b = other.coef.abs();
        let k = (PREC as i64 + 2 + digit_count(&b) as i64 - digit_count(&a) as i64).max(0) as usize;
        let (q, r) = (a * pow10(k)).div_rem(&b);
        let exp = self.exp - other.exp - k as i64;
        let q = if negative { -q } else { q };
        Dec::rounded(q, exp, !r.is_zero())
    }

    /// `to_integral_value(ROUND_FLOOR)`.
    pub fn floor_integral(&self) -> Dec {
        if self.exp >= 0 {
            return self.clone();
        }
        Dec { coef: self.coef.div_floor(&pow10((-self.exp) as usize)), exp: 0 }
    }

    pub fn equals(&self, other: &Dec) -> bool {
        let (x, y, _) = Dec::aligned(self, other);
        x == y
    }

    pub fn to_fraction(&self) -> Fraction {
        if self.exp >= 0 {
            Fraction::from_int(&self.coef * pow10(self.exp as usize))
        } else {
            Fraction::new(self.coef.clone(), pow10((-self.exp) as usize))
        }
    }
}

fn taylor(x: &Dec, term: Dec, start: i64) -> Dec {
    let mut total = term.clone();
    let mut term = term;
    let square = x.mul(x);
    let mut k = start;
    loop {
        term = term.neg().mul(&square).div(&Dec::from_int((k + 1) * (k + 2)));
        if term.is_zero() {
            return total;
        }
        let next = total.add(&term);
        if next.equals(&total) {
            return total;
        }
        total = next;
        k += 2;
    }
}

pub fn sine(x: &Dec) -> Dec {
    taylor(x, x.clone(), 1)
}

pub fn cosine(x: &Dec) -> Dec {
    taylor(x, Dec::from_int(BigInt::one()), 0)
}
