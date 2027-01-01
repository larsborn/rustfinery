use num_bigint::BigInt;
use num_traits::{Num, ToPrimitive};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::common;

const CONSTANTS: &[(&[u8], &[u8])] = &[
    (b"vbcrlf", b"\r\n"),
    (b"vbcr", b"\r"),
    (b"vblf", b"\n"),
    (b"vbnullchar", b"\0"),
    (b"vbtab", b"\t"),
    (b"vbback", b"\x08"),
    (b"vbformfeed", b"\x0c"),
    (b"vbverticaltab", b"\x0b"),
];

enum Token {
    /// A string literal, including its quotes.
    Literal,
    /// A call of Chr or ChrW; the range is that of the integer literal.
    Charcode(usize, usize),
    Constant(&'static [u8]),
}

fn starts_with_ignore_case(data: &[u8], prefix: &[u8]) -> bool {
    data.len() >= prefix.len() && data[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// The end of a string literal that starts at the given quote. The pattern is greedy, so that
/// a literal ends at the last quote that an even number of quotes precedes.
fn literal(data: &[u8], start: usize) -> Option<usize> {
    let mut ends = vec![start + 1];
    let mut k = start + 1;
    while k < data.len() {
        if data[k] != b'"' {
            k += 1;
        } else if data.get(k + 1) == Some(&b'"') {
            k += 2;
        } else {
            break;
        }
        ends.push(k);
    }
    ends.into_iter().rev().find(|end| data.get(*end) == Some(&b'"')).map(|end| end + 1)
}

/// The end of a VB integer literal that starts at the given position.
fn integer(data: &[u8], start: usize) -> Option<usize> {
    let run = |from: usize, test: fn(&u8) -> bool| data[from.min(data.len())..].iter().take_while(|b| test(b)).count();
    if data.get(start) == Some(&b'&') {
        let digits = match data.get(start + 1) {
            Some(b'b' | b'B') => run(start + 2, |b| matches!(b, b'0' | b'1')),
            Some(b'h' | b'H') => run(start + 2, u8::is_ascii_hexdigit),
            Some(b'o' | b'O') => run(start + 2, |b| (b'0'..=b'7').contains(b)),
            _ => 0,
        };
        return (digits > 0).then_some(start + 2 + digits);
    }
    let mut k = start;
    if matches!(data.get(k), Some(b'-' | b'+')) {
        k += 1;
    }
    match data.get(k) {
        Some(b'1'..=b'9') => Some(k + 1 + run(k + 1, u8::is_ascii_digit)),
        Some(b'0') => Some(k + 1),
        _ => None,
    }
}

/// The token that starts at the given position and its end.
fn token(data: &[u8], start: usize) -> Option<(Token, usize)> {
    let rest = &data[start..];
    if rest[0] == b'"' {
        if let Some(end) = literal(data, start) {
            return Some((Token::Literal, end));
        }
    }
    if starts_with_ignore_case(rest, b"chr") {
        let mut k = start + 3;
        if matches!(data.get(k), Some(b'w' | b'W')) {
            k += 1;
        }
        if data.get(k) == Some(&b'$') {
            k += 1;
        }
        if data.get(k) == Some(&b'(') {
            if let Some(end) = integer(data, k + 1) {
                // The integer has to end at a word boundary, which the bracket provides.
                if data.get(end) == Some(&b')') {
                    return Some((Token::Charcode(k + 1, end), end + 1));
                }
            }
        }
    }
    if starts_with_ignore_case(rest, b"vb") {
        for name in ["CrLf", "Cr", "Lf", "NullChar", "Tab", "Back", "FormFeed", "VerticalTab"] {
            if starts_with_ignore_case(&rest[2..], name.as_bytes()) {
                let end = start + 2 + name.len();
                let lower = data[start..end].to_ascii_lowercase();
                let value = CONSTANTS.iter().find(|(k, _)| *k == lower).map(|(_, v)| *v)?;
                return Some((Token::Constant(value), end));
            }
        }
    }
    None
}

fn parse_integer(literal: &[u8]) -> Result<BigInt> {
    let (digits, radix) = match literal {
        [b'&', b'h' | b'H', digits @ ..] => (digits, 16),
        [b'&', b'o' | b'O', digits @ ..] => (digits, 8),
        [b'&', b'b' | b'B', digits @ ..] => (digits, 2),
        digits => (digits, 10),
    };
    let text = std::str::from_utf8(digits).map_err(|_| Error::Value("invalid integer literal".into()))?;
    BigInt::from_str_radix(text.strip_prefix('+').unwrap_or(text), radix).map_err(|_| Error::Value("invalid integer literal".into()))
}

/// Decodes Visual Basic (VB/VBA/VBS) string expressions. Handles concatenation of string
/// literals, Chr/ChrW calls, and named constants like vbCrLf, joined by & or +.
#[derive(Default)]
pub struct Escvb;

impl Unit for Escvb {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let text = &data.data[..];
        let mut result = Vec::with_capacity(text.len());
        let mut k = 0;
        while k < text.len() {
            let Some((token, end)) = token(text, k) else {
                k += 1;
                continue;
            };
            match token {
                Token::Literal => result.extend(common::replace(&text[k + 1..end - 1], b"\"\"", b"\"")),
                Token::Constant(value) => result.extend_from_slice(value),
                Token::Charcode(from, to) => {
                    let code = parse_integer(&text[from..to])?;
                    match code.to_u8() {
                        Some(byte) => result.push(byte),
                        None => {
                            let character = code
                                .to_u32()
                                .and_then(char::from_u32)
                                .ok_or_else(|| Error::Value(format!("the character code {} cannot be encoded", code)))?;
                            let mut buffer = [0u8; 4];
                            result.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
                        }
                    }
                }
            }
            k = end;
        }
        if !result.is_empty() {
            out.emit(result);
        } else if text.len() >= 2 && text[0] == b'"' && text[text.len() - 1] == b'"' {
            out.emit(common::replace(&text[1..text.len() - 1], b"\"\"", b"\""));
        } else {
            out.pass(data);
        }
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        fn flush(run: &mut Vec<u8>, result: &mut Vec<u8>) {
            if !run.is_empty() {
                if !result.is_empty() {
                    result.extend_from_slice(b" & ");
                }
                result.push(b'"');
                result.append(run);
                result.push(b'"');
            }
        }
        let mut run = Vec::new();
        let mut result = Vec::with_capacity(data.data.len() + 2);
        for &b in &data.data {
            // PYTHON_BUGS.md: the exclamation mark is not taken for a printable character.
            if (0x22..=0x7E).contains(&b) || b == 0x20 {
                run.push(b);
                if b == 0x22 {
                    run.push(b);
                }
                continue;
            }
            flush(&mut run, &mut result);
            if !result.is_empty() {
                result.extend_from_slice(b" & ");
            }
            match b {
                0x0 => result.extend_from_slice(b"vbNullChar"),
                0x8 => result.extend_from_slice(b"vbBack"),
                0x9 => result.extend_from_slice(b"vbTab"),
                0xA => result.extend_from_slice(b"vbLf"),
                0xB => result.extend_from_slice(b"vbVerticalTab"),
                0xC => result.extend_from_slice(b"vbFormFeed"),
                0xD => result.extend_from_slice(b"vbCr"),
                _ => result.extend(format!("Chr({})", b).bytes()),
            }
        }
        flush(&mut run, &mut result);
        out.emit(result);
        Ok(())
    }
}
