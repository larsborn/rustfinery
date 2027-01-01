//! The unit `bigint` and the units `b58` and `b62`, which are `bigint` with a fixed alphabet.

use num_bigint::{BigInt, BigUint, Sign};
use num_traits::{Signed, ToPrimitive, Zero};

use crate::args::multibin::NumSeq;
use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value;

use super::b32::{is_b32, is_hex};
use super::common;

pub(super) const DEFAULT_ALPHABET: &[u8; 36] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
pub(super) const B58_ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
pub(super) const B62_ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// The base and the alphabet that the argument `base` stands for. A base of zero is only
/// accepted by `bigint`, where it means that the input is an integer literal.
pub(super) fn base_and_alphabet(arg: &Arg, zero: bool) -> Result<(usize, Vec<u8>)> {
    let alphabet: Vec<u8> = match arg {
        Arg::Int(base) | Arg::Seq(NumSeq::Repeat(base)) => {
            return match base.to_usize() {
                Some(0) if zero => Ok((0, Vec::new())),
                Some(58) => Ok((58, B58_ALPHABET.to_vec())),
                Some(62) => Ok((62, B62_ALPHABET.to_vec())),
                Some(64) => Ok((64, common::B64_ALPHABET.to_vec())),
                Some(85) => Ok((85, common::B85_ALPHABET.to_vec())),
                Some(base) if (2..=DEFAULT_ALPHABET.len()).contains(&base) => Ok((base, DEFAULT_ALPHABET[..base].to_vec())),
                _ => Err(Error::Value(format!("base may only be an integer between 2 and {}", DEFAULT_ALPHABET.len()))),
            };
        }
        Arg::Seq(NumSeq::Bytes(b)) | Arg::Bytes(b) => b.clone(),
        Arg::Str(s) => s.as_bytes().to_vec(),
        Arg::Seq(seq) => {
            if seq.infinite() {
                return Err(Error::Value("the alphabet cannot be an unbounded sequence".into()));
            }
            seq.iter()
                .map(|i| i.to_u8().ok_or_else(|| Error::Value("byte must be in range(0, 256)".into())))
                .collect::<Result<Vec<u8>>>()?
        }
        other => return Err(Error::Type(format!("invalid base or alphabet: {:?}", other))),
    };
    let mut seen = [false; 256];
    for letter in &alphabet {
        if std::mem::replace(&mut seen[*letter as usize], true) {
            return Err(Error::Value("the given alphabet contains duplicate letters".into()));
        }
    }
    Ok((alphabet.len(), alphabet))
}

/// The lenient treatment of digits that `bigint` and `base` share: when the alphabet has no
/// lower case letters and the data has no upper case letters, the data is converted to upper case.
pub(super) fn fold_case(text: &mut [u8], alphabet: &[u8]) {
    if !alphabet.iter().any(u8::is_ascii_lowercase) && !text.iter().any(u8::is_ascii_uppercase) {
        text.make_ascii_uppercase();
    }
}

/// Python's `int(text, base)` for a byte string.
fn python_int(text: &[u8], base: usize) -> Result<BigInt> {
    let invalid = || {
        Error::Value(format!(
            "invalid literal for int() with base {}: {}",
            base,
            value::bytes_repr(&text[..text.len().min(200)])
        ))
    };
    let at = |k: usize| text.get(k).copied().unwrap_or(0);
    let mut k = 0;
    while common::is_space(at(k)) {
        k += 1;
    }
    let mut negative = false;
    match at(k) {
        b'+' => k += 1,
        b'-' => {
            negative = true;
            k += 1;
        }
        _ => {}
    }
    let mut radix = base;
    let mut must_be_zero = false;
    if radix == 0 {
        radix = if at(k) != b'0' {
            10
        } else {
            match at(k + 1) {
                b'x' | b'X' => 16,
                b'o' | b'O' => 8,
                b'b' | b'B' => 2,
                _ => {
                    must_be_zero = true;
                    10
                }
            }
        };
    }
    let prefixed = at(k) == b'0'
        && match (radix, at(k + 1)) {
            (16, b'x' | b'X') | (8, b'o' | b'O') | (2, b'b' | b'B') => true,
            _ => false,
        };
    if prefixed {
        k += 2;
        if at(k) == b'_' {
            k += 1;
        }
    }
    if at(k) == b'_' {
        return Err(invalid());
    }
    let digit = |b: u8| (b as char).to_digit(36).filter(|d| (*d as usize) < radix).map(|d| d as u8);
    let mut digits = Vec::with_capacity(text.len() - k.min(text.len()));
    let mut previous = 0u8;
    while k < text.len() {
        let c = text[k];
        if c == b'_' {
            if previous == b'_' {
                return Err(invalid());
            }
        } else if let Some(d) = digit(c) {
            digits.push(d);
        } else {
            break;
        }
        previous = c;
        k += 1;
    }
    if previous == b'_' || digits.is_empty() {
        return Err(invalid());
    }
    while k < text.len() && common::is_space(text[k]) {
        k += 1;
    }
    if k != text.len() {
        return Err(invalid());
    }
    let magnitude = BigUint::from_radix_be(&digits, radix as u32).ok_or_else(invalid)?;
    if must_be_zero && !magnitude.is_zero() {
        return Err(invalid());
    }
    Ok(BigInt::from_biguint(if negative { Sign::Minus } else { Sign::Plus }, magnitude))
}

/// Python's `math.log2` for a base.
fn log2(base: usize) -> f64 {
    if base.is_power_of_two() {
        base.trailing_zeros() as f64
    } else {
        (base as f64).log2()
    }
}

struct Options {
    base: usize,
    alphabet: Vec<u8>,
    strip_padding: bool,
    little_endian: bool,
    strict_digits: bool,
}

impl Options {
    fn new(args: &Args, fixed: Option<&[u8]>) -> Result<Options> {
        let (base, alphabet) = match fixed {
            Some(alphabet) => (alphabet.len(), alphabet.to_vec()),
            None => base_and_alphabet(args.get("base"), true)?,
        };
        if base == 1 {
            // An alphabet with a single letter fails in the reference when it computes with it.
            return Err(Error::Value("int() base must be >= 2 and <= 36, or 0".into()));
        }
        Ok(Options {
            base,
            alphabet,
            strip_padding: args.flag("strip_padding"),
            little_endian: args.flag("little_endian"),
            strict_digits: args.flag("strict_digits"),
        })
    }
}

fn decode(data: &mut Chunk, args: &Args, fixed: Option<&[u8]>, out: &mut Out) -> Result<()> {
    if data.data.is_empty() {
        out.pass(data);
        return Ok(());
    }
    let Options { base, alphabet, strip_padding, little_endian, strict_digits } = Options::new(args, fixed)?;
    let mut text = data.data.clone();
    if !strict_digits {
        fold_case(&mut text, &alphabet);
        if base != 0 {
            text.retain(|b| alphabet.contains(b));
        }
    }
    let result = if alphabet.len() <= DEFAULT_ALPHABET.len() {
        let defaults = &DEFAULT_ALPHABET[..base];
        if alphabet != defaults {
            python_int(&common::translate(&text, &alphabet, defaults), base)?
        } else {
            python_int(&text, base)?
        }
    } else {
        let mut lookup = [None; 256];
        for (k, letter) in alphabet.iter().enumerate() {
            lookup[*letter as usize] = Some(k as u8);
        }
        let mut digits = Vec::with_capacity(text.len());
        for letter in &text {
            digits.push(lookup[*letter as usize].ok_or_else(|| Error::Key(format!("{}", letter)))?);
        }
        BigInt::from(BigUint::from_radix_be(&digits, base as u32).unwrap_or_default())
    };
    let size = if base == 0 || strip_padding {
        result.bits().div_ceil(8) as usize
    } else {
        if result.is_negative() {
            // PYTHON_BUGS.md: the reference never returns for a negative number.
            return Err(Error::Value("cannot convert a negative number to bytes".into()));
        }
        let estimate = (text.len() as f64 * log2(base)) as i64;
        let log2n = if result.is_zero() { -1 } else { estimate.min(result.bits() as i64 - 1) };
        (log2n.div_euclid(8) + 1) as usize
    };
    out.emit(value::int_to_bytes(&result, size, !little_endian, false)?);
    Ok(())
}

fn encode(data: &mut Chunk, args: &Args, fixed: Option<&[u8]>, out: &mut Out) -> Result<()> {
    let Options { base, alphabet, strip_padding, little_endian, .. } = Options::new(args, fixed)?;
    let number = match value::int_from_bytes(&data.data, !little_endian).to_biguint() {
        Some(number) => number,
        None => BigUint::zero(),
    };
    if base == 0 {
        out.emit(format!("0x{:X}", number).into_bytes());
        return Ok(());
    }
    let log2n = data.data.len() * 8;
    let mut count = (log2n as f64 / log2(base)) as usize;
    let mut digits = number.to_radix_le(base as u32);
    if number.is_zero() {
        digits.clear();
    }
    // One more digit is needed if the number is not below the base to the power of the count.
    if digits.len() > count {
        count += 1;
    }
    if strip_padding {
        // The loop of the reference stops after the first digit that leaves nothing.
        count = count.min(digits.len().max(1));
    }
    digits.resize(count, 0);
    let result: Vec<u8> = digits.iter().rev().map(|d| alphabet[*d as usize]).collect();
    out.emit(result);
    Ok(())
}

/// Encodes and decodes data as a single big integer in an arbitrary base. Unlike the block-based
/// `base` unit, this unit treats the entire input as one large number and converts it to or from
/// a positional numeral system with a user-defined alphabet.
#[derive(Default)]
pub struct Bigint;

impl Unit for Bigint {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        decode(data, args, None, out)
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        encode(data, args, None, out)
    }
}

/// Base58 encoding and decoding. It is famously used as an encoding in Bitcoin addresses
/// because the alphabet omits digits and letters that look similar.
#[derive(Default)]
pub struct B58;

impl Unit for B58 {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        decode(data, args, Some(B58_ALPHABET), out)
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        encode(data, args, Some(B58_ALPHABET), out)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        // PYTHON_BUGS.md: the pattern of the reference does not compile, so that it fails here.
        Some(!data.is_empty() && data.iter().all(|b| B58_ALPHABET.contains(b)) && !is_hex(data) && !is_b32(data))
    }
}

/// Base62 encoding and decoding.
#[derive(Default)]
pub struct B62;

impl Unit for B62 {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        decode(data, args, Some(B62_ALPHABET), out)
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        encode(data, args, Some(B62_ALPHABET), out)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        // PYTHON_BUGS.md: the pattern of the reference does not compile, so that it fails here.
        Some(!data.is_empty() && data.iter().all(u8::is_ascii_alphanumeric) && !is_hex(data) && !is_b32(data))
    }
}
