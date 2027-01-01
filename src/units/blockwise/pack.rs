//! The unit `pack`.

use num_bigint::BigInt;
use num_traits::Zero;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::pyexpr;
use crate::unit::{Out, Unit};
use crate::value;

use super::base;

/// Convert integer literals (potentially separated by other letters) to binary.
#[derive(Default)]
pub struct Pack;

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    ToInt,
    Single,
    Double,
}

fn mode(args: &Args) -> Mode {
    if args.flag("single_floats") {
        Mode::Single
    } else if args.flag("double_floats") {
        Mode::Double
    } else {
        Mode::ToInt
    }
}

fn size(args: &Args) -> Result<usize> {
    match mode(args) {
        Mode::Single => Ok(4),
        Mode::Double => Ok(8),
        Mode::ToInt => base::blocksize(args),
    }
}

fn alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

/// The lookahead that ends an integer literal in the pattern `formats.number`:
/// `(?=[uU]?[iI]\d{1,2}|[LlHh]|[^a-zA-Z0-9]|$)`
fn integer_ends(data: &[u8], at: usize) -> bool {
    let Some(&next) = data.get(at) else { return true };
    if !alnum(next) || matches!(next, b'L' | b'l' | b'H' | b'h') {
        return true;
    }
    let k = if matches!(next, b'u' | b'U') { at + 1 } else { at };
    matches!(data.get(k), Some(b'i' | b'I')) && data.get(k + 1).map_or(false, u8::is_ascii_digit)
}

fn span(data: &[u8], mut at: usize, accept: impl Fn(u8) -> bool) -> usize {
    while at < data.len() && accept(data[at]) {
        at += 1;
    }
    at
}

fn exponent(data: &[u8], at: usize) -> usize {
    if !matches!(data.get(at), Some(b'e' | b'E')) {
        return at;
    }
    let mut k = at + 1;
    if matches!(data.get(k), Some(b'-' | b'+')) {
        k += 1;
    }
    let end = span(data, k, |b| b.is_ascii_digit());
    if end > k {
        end
    } else {
        at
    }
}

/// Matches the pattern `formats.number` of the reference implementation at the given position
/// and returns the end of the match:
///
/// ```text
/// [-+]?(?:0[bB][01]+|0[xX][0-9a-fA-F]+|0[1-7][0-7]*|(?:[1-9][0-9]*|0)(?P<fp1>\.[0-9]*)?|(?P<fp2>\.[0-9]+))
/// (?(fp1)(?:[eE][-+]?[0-9]+)?|(?(fp2)(?:[eE][-+]?[0-9]+)?|(?=[uU]?[iI]\d{1,2}|[LlHh]|[^a-zA-Z0-9]|$)))
/// ```
///
/// Giving back digits never helps an alternative to match, because the lookahead then sees a
/// digit; so every alternative is tried with its longest match only.
fn number_at(data: &[u8], start: usize) -> Option<usize> {
    let mut at = start;
    if matches!(data.get(at), Some(b'-' | b'+')) {
        at += 1;
    }
    let first = *data.get(at)?;
    if first == b'0' {
        let second = data.get(at + 1).copied().unwrap_or(0);
        if matches!(second, b'b' | b'B') {
            let end = span(data, at + 2, |b| matches!(b, b'0' | b'1'));
            if end > at + 2 && integer_ends(data, end) {
                return Some(end);
            }
        }
        if matches!(second, b'x' | b'X') {
            let end = span(data, at + 2, |b| b.is_ascii_hexdigit());
            if end > at + 2 && integer_ends(data, end) {
                return Some(end);
            }
        }
        if matches!(second, b'1'..=b'7') {
            let end = span(data, at + 2, |b| matches!(b, b'0'..=b'7'));
            if integer_ends(data, end) {
                return Some(end);
            }
        }
    }
    if first.is_ascii_digit() {
        let end = if first == b'0' { at + 1 } else { span(data, at + 1, |b| b.is_ascii_digit()) };
        if data.get(end) == Some(&b'.') {
            let end = span(data, end + 1, |b| b.is_ascii_digit());
            return Some(exponent(data, end));
        }
        if integer_ends(data, end) {
            return Some(end);
        }
        return None;
    }
    if first == b'.' {
        let end = span(data, at + 1, |b| b.is_ascii_digit());
        if end > at + 1 {
            return Some(exponent(data, end));
        }
    }
    None
}

/// The numeric literals in the data for the given base, in the order of their occurrence.
fn literals(data: &[u8], radix: u32) -> Vec<&[u8]> {
    let mut found = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let end = if radix == 0 {
            number_at(data, at)
        } else {
            // PYTHON_BUGS.md: for a base above ten, the pattern of the reference accepts one
            // letter more than the base has digits; a literal with that letter is an error.
            let (digits, limit) = if radix <= 10 { (radix, 64) } else { (radix + 1, 20) };
            let begin = if matches!(data[at], b'-' | b'+') { at + 1 } else { at };
            let accept = |b: u8| match b {
                b'0'..=b'9' => ((b - b'0') as u32) < digits,
                b'a'..=b'z' => (b - b'a') as u32 + 10 < digits,
                b'A'..=b'Z' => (b - b'A') as u32 + 10 < digits,
                b'{' => digits > 36,
                _ => false,
            };
            let mut end = begin;
            while end < data.len() && end - begin < limit && accept(data[end]) {
                end += 1;
            }
            if end > begin {
                Some(end)
            } else {
                None
            }
        };
        match end {
            Some(end) => {
                found.push(&data[at..end]);
                at = end;
            }
            None => at += 1,
        }
    }
    found
}

fn invalid(literal: &[u8], radix: u32) -> Error {
    Error::Value(format!("invalid literal for int() with base {}: {}", radix, value::bytes_repr(literal)))
}

fn text(literal: &[u8]) -> &str {
    std::str::from_utf8(literal).unwrap_or("")
}

/// Python's `str(float)`: the shortest decimal string that gives back the number, and among
/// the strings of that length the one that is closest to it. The shortest representation of
/// Rust's formatter can differ from Python's in the last digit when the number is exactly
/// halfway between two candidates (781.03521728515625), so the digits are rounded again here
/// with the formatter for a fixed precision, which rounds exactly.
fn float_str(f: f64) -> String {
    if f.is_nan() || f.is_infinite() || f == 0.0 {
        return value::float_repr(f);
    }
    let shortest = format!("{:e}", f);
    let (mantissa, _) = shortest.split_once('e').unwrap();
    let count = mantissa.bytes().filter(u8::is_ascii_digit).count();
    let exact = format!("{:.*e}", count - 1, f);
    let chosen = if exact.parse::<f64>() == Ok(f) { exact } else { shortest };
    let (mantissa, exponent) = chosen.split_once('e').unwrap();
    let exponent: i32 = exponent.parse().unwrap();
    let negative = mantissa.starts_with('-');
    let mut digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    if (-4..16).contains(&exponent) {
        if exponent >= 0 {
            let whole = exponent as usize + 1;
            while digits.len() < whole {
                digits.push('0');
            }
            out.push_str(&digits[..whole]);
            out.push('.');
            out.push_str(if digits.len() > whole { &digits[whole..] } else { "0" });
        } else {
            out.push_str("0.");
            for _ in 0..(-exponent - 1) {
                out.push('0');
            }
            out.push_str(&digits);
        }
    } else {
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push_str(&format!("e{}{:02}", if exponent < 0 { '-' } else { '+' }, exponent.abs()));
    }
    out
}

fn digits(number: &BigInt, radix: u32, width: usize, prefix: &str) -> Vec<u8> {
    let converted = number.to_str_radix(radix).to_uppercase();
    let mut out = String::from(prefix);
    for _ in converted.len()..width {
        out.push('0');
    }
    out.push_str(&converted);
    out.into_bytes()
}

impl Unit for Pack {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        if args.flag("single_floats") && args.flag("double_floats") {
            return Err(Error::Value("The floats and doubles option are mutually exclusive.".into()));
        }
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let radix = args.i64("base")? as u32;
        let strict = args.flag("strict");
        let bigendian = args.flag("bigendian");
        let mode = mode(args);
        let size = size(args)?;
        let mask = base::mask(size);
        let mut result = Vec::new();
        for literal in literals(&data.data, radix) {
            let number = match mode {
                Mode::ToInt => {
                    if radix == 0 {
                        if literal.iter().any(|b| *b == b'.') {
                            return Err(invalid(literal, 0));
                        }
                        if literal[0] == b'0' && literal.len() > 1 && literal[1..].iter().all(u8::is_ascii_digit) {
                            pyexpr::parse_int(text(literal), 8).map_err(|_| invalid(literal, 0))?
                        } else {
                            pyexpr::parse_int(text(literal), 0).map_err(|_| invalid(literal, 0))?
                        }
                    } else {
                        pyexpr::parse_int(text(literal), radix).map_err(|_| invalid(literal, radix))?
                    }
                }
                Mode::Single | Mode::Double => {
                    let number: f64 = text(literal).parse().map_err(|_| {
                        Error::Value(format!("could not convert string to float: {}", value::bytes_repr(literal)))
                    })?;
                    if mode == Mode::Single {
                        let single = number as f32;
                        if single.is_infinite() && number.is_finite() {
                            return Err(Error::Overflow("float too large to pack with f format".into()));
                        }
                        BigInt::from(single.to_bits())
                    } else {
                        BigInt::from(number.to_bits())
                    }
                }
            };
            let reduced = &number & &mask;
            if strict && reduced != number {
                continue;
            }
            result.extend(base::write_big(&reduced, size, bigendian)?);
        }
        out.emit(result);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let radix = match args.i64("base")? {
            0 => 10,
            radix => radix as u32,
        };
        let width = args.opt_int("width")?.unwrap_or_else(BigInt::zero);
        let width = num_traits::ToPrimitive::to_usize(&width).unwrap_or(0);
        let bigendian = args.flag("bigendian");
        let mode = mode(args);
        let size = size(args)?;
        let prefix = match (args.flag("prefix"), radix) {
            (true, 2) => "0b",
            (true, 8) => "0o",
            (true, 16) => "0x",
            _ => "",
        };
        let whole = data.data.len() / size * size;
        for block in data.data[..whole].chunks(size) {
            match mode {
                Mode::ToInt => {
                    let number = value::int_from_bytes(block, bigendian);
                    out.emit(digits(&number, radix, width, prefix));
                }
                Mode::Single => {
                    let bits = base::read_small(block, bigendian) as u32;
                    out.emit(float_str(f32::from_bits(bits) as f64).into_bytes());
                }
                Mode::Double => {
                    let bits = base::read_small(block, bigendian);
                    out.emit(float_str(f64::from_bits(bits)).into_bytes());
                }
            }
        }
        Ok(())
    }
}
