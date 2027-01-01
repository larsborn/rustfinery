//! Python semantics the interpreter of the reference relies on implicitly: the exceptions it
//! raises (and the engine turns into error steps), `float()`, `int()`, `str()`, `repr()`,
//! `datetime.strptime` for the two spellings the macro language writes, `decimal` quantizing,
//! and the Mersenne Twister of `random.Random`.

use std::cmp::Ordering;

use num_bigint::BigInt;
use num_traits::{FromPrimitive, ToPrimitive, Zero};

use crate::scripts::base::pystr;

/// An exception of the reference, as far as the engine distinguishes them.
#[derive(Clone, Debug, PartialEq)]
pub enum Raise {
    /// `_Exhausted`: the step budget or the deadline of the run ran out.
    Exhausted(String),
    /// `RecursionError`.
    Recursion,
    /// Any other exception: `"TypeName: message"`, the spelling of the error step.
    Error(String),
    /// `_Unknown` of the constant folding: the value depends on more than the stored state.
    Unknown,
}

pub type R<T> = Result<T, Raise>;

impl Raise {
    pub fn new(kind: &str, message: impl AsRef<str>) -> Raise {
        Raise::Error(format!("{}: {}", kind, message.as_ref()))
    }

    pub fn index() -> Raise {
        Raise::new("IndexError", "list index out of range")
    }

    /// The text of the error step of the reference: `F'{type(error).__name__}: {error}'`.
    pub fn step_text(&self) -> String {
        match self {
            Raise::Exhausted(m) => m.clone(),
            Raise::Recursion => "RecursionError: maximum recursion depth exceeded".to_string(),
            Raise::Error(m) => m.clone(),
            Raise::Unknown => "_Unknown: ".to_string(),
        }
    }
}

impl From<crate::scripts::base::Failure> for Raise {
    fn from(f: crate::scripts::base::Failure) -> Raise {
        match f {
            crate::scripts::base::Failure::Recursion => Raise::Recursion,
            crate::scripts::base::Failure::Error(e) => Raise::Error(error_text(&e)),
        }
    }
}

/// `TypeName: message` for an error of the crate that mirrors a Python exception.
pub fn error_text(e: &crate::error::Error) -> String {
    use crate::error::Error;
    match e {
        Error::Value(m) => format!("ValueError: {}", m),
        Error::Overflow(m) => format!("OverflowError: {}", m),
        other => format!("Exception: {}", other),
    }
}

/// `str(i)` of a Python integer.
pub fn int_str(i: &BigInt) -> String {
    i.to_string()
}

/// `str(f)` of a Python float.
pub fn float_str(f: f64) -> String {
    crate::value::float_repr(f)
}

/// `float(i)` of a Python integer.
pub fn int_to_float(i: &BigInt) -> R<f64> {
    match i.to_f64() {
        Some(f) if f.is_finite() => Ok(f),
        _ => Err(Raise::new("OverflowError", "int too large to convert to float")),
    }
}

/// `float(text)`.
pub fn str_to_float(text: &str) -> R<f64> {
    pystr::float(text).map_err(|e| Raise::Error(error_text(&e)))
}

/// `int(f)` of a float.
pub fn float_to_int(f: f64) -> R<BigInt> {
    if f.is_nan() {
        return Err(Raise::new("ValueError", "cannot convert float NaN to integer"));
    }
    if f.is_infinite() {
        return Err(Raise::new("OverflowError", "cannot convert float infinity to integer"));
    }
    Ok(BigInt::from_f64(f.trunc()).unwrap_or_else(BigInt::zero))
}

/// An integer as `i64`, saturated; the reference uses unbounded integers only for positions,
/// where a saturated position behaves the same.
pub fn saturate(i: &BigInt) -> i64 {
    i.to_i64().unwrap_or(if i.sign() == num_bigint::Sign::Minus { i64::MIN / 4 } else { i64::MAX / 4 })
}

/// Whether a float is integral (`float.is_integer()`).
pub fn is_integer(f: f64) -> bool {
    f.is_finite() && f.fract() == 0.0
}

/// `math.floor(f)` as an integer.
pub fn floor_int(f: f64) -> R<BigInt> {
    float_to_int(f.floor())
}

/// Python's `x % y` of two floats.
pub fn float_mod(x: f64, y: f64) -> Option<f64> {
    if y == 0.0 {
        return None;
    }
    let mut m = x % y;
    if m != 0.0 {
        if (y < 0.0) != (m < 0.0) {
            m += y;
        }
    } else {
        m = 0.0f64.copysign(y);
    }
    Some(m)
}

/// A moment as `datetime.strptime` reads it: (year, month, day, hour, minute, second, micro).
pub type Moment = (i64, i64, i64, i64, i64, i64, i64);

type Pred = fn(char) -> bool;

fn digit(c: char) -> bool {
    c.is_ascii_digit()
}

/// One alternative of a group: a sequence of predicates.
type Alt = &'static [Pred];

fn d0_1(c: char) -> bool {
    matches!(c, '0' | '1')
}
fn d0_2(c: char) -> bool {
    matches!(c, '0'..='2')
}
fn d0_3(c: char) -> bool {
    matches!(c, '0'..='3')
}
fn d0_5(c: char) -> bool {
    matches!(c, '0'..='5')
}
fn d1_2(c: char) -> bool {
    matches!(c, '1' | '2')
}
fn d1_9(c: char) -> bool {
    matches!(c, '1'..='9')
}
fn c0(c: char) -> bool {
    c == '0'
}
fn c1(c: char) -> bool {
    c == '1'
}
fn c2(c: char) -> bool {
    c == '2'
}
fn c3(c: char) -> bool {
    c == '3'
}
fn c6(c: char) -> bool {
    c == '6'
}
fn sp(c: char) -> bool {
    c == ' '
}

const YEAR: &[Alt] = &[&[digit, digit, digit, digit]];
const MONTH: &[Alt] = &[&[c1, d0_2], &[c0, d1_9], &[d1_9]];
const DAY: &[Alt] = &[&[c3, d0_1], &[d1_2, digit], &[c0, d1_9], &[d1_9], &[sp, d1_9]];
const HOUR: &[Alt] = &[&[c2, d0_3], &[d0_1, digit], &[digit]];
const MINUTE: &[Alt] = &[&[d0_5, digit], &[digit]];
const SECOND: &[Alt] = &[&[c6, d0_1], &[d0_5, digit], &[digit]];

enum Tok {
    Group(&'static [Alt]),
    Lit(char),
    Spaces,
    Fraction,
}

/// The first match of the token sequence at `pos` in priority order, as the backtracking
/// matcher of `re` finds it; returns the end and the captured spans.
fn match_tokens(text: &[char], pos: usize, toks: &[Tok], caps: &mut Vec<(usize, usize)>) -> Option<usize> {
    let Some((first, rest)) = toks.split_first() else {
        return Some(pos);
    };
    match first {
        Tok::Lit(c) => {
            if text.get(pos) == Some(c) {
                match_tokens(text, pos + 1, rest, caps)
            } else {
                None
            }
        }
        Tok::Spaces => {
            let mut end = pos;
            while end < text.len() && pystr::is_space(text[end]) {
                end += 1;
            }
            // greedy with backtracking
            while end > pos {
                if let Some(e) = match_tokens(text, end, rest, caps) {
                    return Some(e);
                }
                end -= 1;
            }
            None
        }
        Tok::Fraction => {
            let mut end = pos;
            while end < text.len() && end - pos < 6 && text[end].is_ascii_digit() {
                end += 1;
            }
            while end > pos {
                caps.push((pos, end));
                if let Some(e) = match_tokens(text, end, rest, caps) {
                    return Some(e);
                }
                caps.pop();
                end -= 1;
            }
            None
        }
        Tok::Group(alts) => {
            for alt in alts.iter() {
                let n = alt.len();
                if pos + n <= text.len() && alt.iter().zip(&text[pos..pos + n]).all(|(p, c)| p(*c)) {
                    caps.push((pos, pos + n));
                    if let Some(e) = match_tokens(text, pos + n, rest, caps) {
                        return Some(e);
                    }
                    caps.pop();
                }
            }
            None
        }
    }
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
    }
}

/// `datetime.datetime.strptime(text, '%Y-%m-%d %H:%M:%S.%f')` and, failing that, with
/// `'%H:%M:%S'`, as `XlmValue.unwrap_date` tries them.
pub fn unwrap_date(text: &str) -> Option<Moment> {
    let chars: Vec<char> = text.chars().collect();
    let num = |s: (usize, usize)| -> i64 { chars[s.0..s.1].iter().filter(|c| **c != ' ').collect::<String>().parse().unwrap_or(0) };
    let full = [
        Tok::Group(YEAR),
        Tok::Lit('-'),
        Tok::Group(MONTH),
        Tok::Lit('-'),
        Tok::Group(DAY),
        Tok::Spaces,
        Tok::Group(HOUR),
        Tok::Lit(':'),
        Tok::Group(MINUTE),
        Tok::Lit(':'),
        Tok::Group(SECOND),
        Tok::Lit('.'),
        Tok::Fraction,
    ];
    let mut caps = Vec::new();
    if let Some(end) = match_tokens(&chars, 0, &full, &mut caps) {
        if end == chars.len() {
            let year = num(caps[0]);
            let month = num(caps[1]);
            let day = num(caps[2]);
            let hour = num(caps[3]);
            let minute = num(caps[4]);
            let second = num(caps[5]);
            let mut frac: String = chars[caps[6].0..caps[6].1].iter().collect();
            while frac.len() < 6 {
                frac.push('0');
            }
            let micro: i64 = frac.parse().unwrap_or(0);
            if year >= 1 && day <= days_in_month(year, month) && second <= 59 {
                return Some((year, month, day, hour, minute, second, micro));
            }
        }
    }
    let short = [Tok::Group(HOUR), Tok::Lit(':'), Tok::Group(MINUTE), Tok::Lit(':'), Tok::Group(SECOND)];
    let mut caps = Vec::new();
    if let Some(end) = match_tokens(&chars, 0, &short, &mut caps) {
        if end == chars.len() {
            let second = num(caps[2]);
            if second <= 59 {
                return Some((1900, 1, 1, num(caps[0]), num(caps[1]), second, 0));
            }
        }
    }
    None
}

/// The rounding modes of `decimal` the interpreter uses.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Rounding {
    Down,
    HalfUp,
    Up,
}

/// `float(Decimal(repr(number)).quantize(Decimal(1).scaleb(-digits), rounding))`, or `None`
/// where `decimal` raises (`InvalidOperation` when the result needs more than 28 digits).
/// `number` is returned as it is where its spelling has no more digits than asked for.
pub fn rounded(number: f64, digits: i64, rounding: Rounding) -> Option<f64> {
    // The decimal digits and exponent of repr(number).
    let repr = crate::value::float_repr(number);
    let negative = repr.starts_with('-');
    let body = repr.trim_start_matches('-');
    let (mantissa, exp10) = match body.split_once('e') {
        Some((m, e)) => (m.to_string(), e.parse::<i64>().unwrap_or(0)),
        None => (body.to_string(), 0),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((a, b)) => (a.to_string(), b.to_string()),
        None => (mantissa.clone(), String::new()),
    };
    let mut coefficient: String = format!("{}{}", int_part, frac_part);
    let exponent = exp10 - frac_part.len() as i64;
    if exponent >= -digits {
        return Some(number);
    }
    // Quantize: the new exponent is -digits; drop (exponent - (-digits)) negative => digits.
    let target = -digits;
    // Default context: Emax = 999999, Emin = -999999, prec = 28; Etiny = Emin - prec + 1.
    if target > 999999 || target < -999999 - 27 {
        return None;
    }
    let drop = (target - exponent) as usize; // > 0
    let trimmed = coefficient.trim_start_matches('0').to_string();
    coefficient = if trimmed.is_empty() { "0".to_string() } else { trimmed };
    let (kept, removed) = if drop >= coefficient.len() {
        (String::new(), format!("{}{}", "0".repeat(drop - coefficient.len()), coefficient))
    } else {
        let split = coefficient.len() - drop;
        (coefficient[..split].to_string(), coefficient[split..].to_string())
    };
    let mut kept_num: BigInt = if kept.is_empty() { BigInt::zero() } else { kept.parse().ok()? };
    let any_nonzero = removed.bytes().any(|b| b != b'0');
    let round_up = match rounding {
        Rounding::Down => false,
        Rounding::Up => any_nonzero,
        Rounding::HalfUp => removed.as_bytes().first().is_some_and(|b| *b >= b'5'),
    };
    if round_up {
        kept_num += 1;
    }
    let digits_count = if kept_num.is_zero() { 1 } else { kept_num.to_string().len() };
    if digits_count > 28 {
        return None;
    }
    let text = format!("{}{}e{}", if negative { "-" } else { "" }, kept_num, target);
    text.parse::<f64>().ok()
}

/// Python's `random.Random`: a Mersenne Twister with the seeding, `random()`, `randint()` and
/// state of the reference (a minimal copy; `crate::random::MersenneTwister` has no floats).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PyRandom {
    state: Vec<u32>,
    index: usize,
}

const MT_N: usize = 624;
const MT_M: usize = 397;

impl PyRandom {
    /// `random.Random(seed)` for a small non-negative integer seed.
    pub fn new(seed: u32) -> PyRandom {
        let mut state = vec![0u32; MT_N];
        state[0] = 19650218;
        for i in 1..MT_N {
            state[i] = 1812433253u32.wrapping_mul(state[i - 1] ^ (state[i - 1] >> 30)).wrapping_add(i as u32);
        }
        let key = [seed];
        let mut i = 1usize;
        let mut j = 0usize;
        for _ in 0..MT_N.max(key.len()) {
            state[i] = (state[i] ^ (state[i - 1] ^ (state[i - 1] >> 30)).wrapping_mul(1664525))
                .wrapping_add(key[j])
                .wrapping_add(j as u32);
            i += 1;
            j += 1;
            if i >= MT_N {
                state[0] = state[MT_N - 1];
                i = 1;
            }
            if j >= key.len() {
                j = 0;
            }
        }
        for _ in 0..MT_N - 1 {
            state[i] = (state[i] ^ (state[i - 1] ^ (state[i - 1] >> 30)).wrapping_mul(1566083941)).wrapping_sub(i as u32);
            i += 1;
            if i >= MT_N {
                state[0] = state[MT_N - 1];
                i = 1;
            }
        }
        state[0] = 0x8000_0000;
        PyRandom { state, index: MT_N }
    }

    fn next_u32(&mut self) -> u32 {
        if self.index >= MT_N {
            let s = &mut self.state;
            for k in 0..MT_N {
                let y = (s[k] & 0x8000_0000) | (s[(k + 1) % MT_N] & 0x7FFF_FFFF);
                let mut next = s[(k + MT_M) % MT_N] ^ (y >> 1);
                if y & 1 != 0 {
                    next ^= 0x9908_B0DF;
                }
                s[k] = next;
            }
            self.index = 0;
        }
        let mut y = self.state[self.index];
        self.index += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9D2C_5680;
        y ^= (y << 15) & 0xEFC6_0000;
        y ^= y >> 18;
        y
    }

    /// `random()`.
    pub fn random(&mut self) -> f64 {
        let a = (self.next_u32() >> 5) as f64;
        let b = (self.next_u32() >> 6) as f64;
        (a * 67108864.0 + b) * (1.0 / 9007199254740992.0)
    }

    /// `getrandbits(k)`.
    fn getrandbits(&mut self, k: u64) -> BigInt {
        if k == 0 {
            return BigInt::zero();
        }
        if k <= 32 {
            return BigInt::from(self.next_u32() >> (32 - k));
        }
        let words = k.div_ceil(32) as usize;
        let mut digits = Vec::with_capacity(words);
        let mut left = k;
        for _ in 0..words {
            let mut r = self.next_u32();
            if left < 32 {
                r >>= 32 - left;
            }
            digits.push(r);
            left = left.saturating_sub(32);
        }
        BigInt::from_slice(num_bigint::Sign::Plus, &digits)
    }

    /// `randint(a, b)`; `None` for the `ValueError` of an empty range.
    pub fn randint(&mut self, a: &BigInt, b: &BigInt) -> Option<BigInt> {
        let width: BigInt = b + 1 - a;
        if width.sign() != num_bigint::Sign::Plus {
            return None;
        }
        let k = width.bits();
        let mut r = self.getrandbits(k);
        while r >= width {
            r = self.getrandbits(k);
        }
        Some(a + r)
    }

    /// A spelling of the state that two generators share exactly when their states are equal.
    pub fn state_key(&self) -> String {
        let mut out = format!("{}:", self.index);
        for w in &self.state {
            out.push_str(&format!("{:x},", w));
        }
        out
    }
}

/// Python's ordering of two strings by code points.
pub fn str_cmp(a: &str, b: &str) -> Ordering {
    pystr::compare(a, b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_matches_python_seed_zero() {
        let mut r = PyRandom::new(0);
        // random.Random(0).random() == 0.8444218515250481
        assert_eq!(r.random(), 0.8444218515250481);
    }
}
