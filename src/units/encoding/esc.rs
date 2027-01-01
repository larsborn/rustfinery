use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::codecs::{self, Codec, Handler};
use super::common;

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|v| v as u8)
}

fn is_octal(b: u8) -> bool {
    (b'0'..=b'7').contains(&b)
}

/// Whether the quote occurs in the data without a backslash in front of it.
fn has_bare_quote(data: &[u8], quote: &[u8]) -> bool {
    (0..data.len()).any(|k| data[k..].starts_with(quote) && (k == 0 || data[k - 1] != b'\\'))
}

/// Convert from and to C-like string literals using backslash escape sequences. By default,
/// enclosing quotes are removed when unescaping string literals.
#[derive(Default)]
pub struct Esc;

impl Unit for Esc {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut data = &data.data[..];
        if data.is_empty() {
            out.emit(Vec::new());
            return Ok(());
        }
        let rawstring = matches!(data[0], b'r' | b'R') && matches!(data.get(1), Some(b'"' | b'\''));
        let skip = rawstring as usize;
        let head = &data[skip..data.len().min(skip + 3)];
        let quote = if head == b"\"\"\"" || head == b"'''" { head } else { &head[..head.len().min(1)] };
        let is_quoted = matches!(quote.first(), Some(b'"' | b'\''))
            && data.len() >= skip + 2 * quote.len()
            && data.ends_with(quote);
        if is_quoted {
            if !args.flag("unquoted") {
                let strip = &data[skip + quote.len()..data.len() - quote.len()];
                if rawstring {
                    out.emit(strip.to_vec());
                    return Ok(());
                }
                if !has_bare_quote(strip, quote) {
                    data = strip;
                }
            }
        } else if args.flag("quoted") {
            return Err(Error::Value("string is not correctly quoted".into()));
        }
        let unicode = args.flag("unicode");
        let greedy = args.flag("greedy");
        let mut result = Vec::with_capacity(data.len());
        let mut k = 0;
        while k < data.len() {
            let c = data[k];
            // A backslash escapes any character but a line feed.
            let Some(&e) = data.get(k + 1).filter(|e| c == b'\\' && **e != b'\n') else {
                result.push(c);
                k += 1;
                continue;
            };
            k += 2;
            if e == b'u' && data.len() >= k + 4 && data[k..k + 4].iter().all(|b| hex(*b).is_some()) {
                let upper = hex(data[k]).unwrap() << 4 | hex(data[k + 1]).unwrap();
                let lower = hex(data[k + 2]).unwrap() << 4 | hex(data[k + 3]).unwrap();
                k += 4;
                if unicode {
                    let text = codecs::decode(Codec::Utf16Le, &[lower, upper], Handler::Strict)?;
                    result.extend(codecs::encode(Codec::Utf8, &text, Handler::Strict)?);
                } else {
                    result.push(lower);
                }
            } else if e == b'x' && data.get(k).is_some_and(|b| hex(*b).is_some()) {
                let mut value = hex(data[k]).unwrap();
                k += 1;
                if let Some(low) = data.get(k).and_then(|b| hex(*b)) {
                    value = value << 4 | low;
                    k += 1;
                }
                result.push(value);
            } else if is_octal(e) {
                let mut value = (e - b'0') as u32;
                let mut count = 1;
                while count < 3 && data.get(k).is_some_and(|b| is_octal(*b)) {
                    value = value << 3 | (data[k] - b'0') as u32;
                    k += 1;
                    count += 1;
                }
                if count > 1 {
                    result.push((value & 0xFF) as u8);
                } else if e == b'0' {
                    result.push(0);
                } else {
                    // PYTHON_BUGS.md: a single octal digit other than zero is taken literally.
                    result.push(e);
                }
            } else if e == b'u' || e == b'x' {
                if !greedy {
                    result.push(b'\\');
                }
                result.push(e);
            } else {
                result.push(match e {
                    b'a' => 0x07,
                    b'b' => 0x08,
                    b'f' => 0x0C,
                    b'n' => 0x0A,
                    b'r' => 0x0D,
                    b't' => 0x09,
                    b'v' => 0x0B,
                    other => other,
                });
            }
        }
        out.emit(result);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let data = &data.data[..];
        let mut string = Vec::with_capacity(data.len() * 2);
        if args.flag("unicode") {
            let text = codecs::from_str(common::utf8(data)?);
            string = codecs::encode(Codec::UnicodeEscape, &text, Handler::Strict)?;
        } else if args.flag("hex") {
            for b in data {
                string.extend(format!("\\x{:02x}", b).bytes());
            }
        } else {
            let bare = args.flag("bare");
            for &b in data {
                match b {
                    0x07 => string.extend_from_slice(b"\\a"),
                    0x08 => string.extend_from_slice(b"\\b"),
                    0x0C => string.extend_from_slice(b"\\f"),
                    0x0A => string.extend_from_slice(b"\\n"),
                    0x0D => string.extend_from_slice(b"\\r"),
                    0x09 => string.extend_from_slice(b"\\t"),
                    0x0B => string.extend_from_slice(b"\\v"),
                    0x5C => string.extend_from_slice(b"\\\\"),
                    0x27 if !bare => string.extend_from_slice(b"\\'"),
                    0x22 if !bare => string.extend_from_slice(b"\\\""),
                    0x00..=0x1F | 0x7F..=0xFF => string.extend(format!("\\x{:02x}", b).bytes()),
                    _ => string.push(b),
                }
            }
        }
        if args.flag("quoted") {
            string.insert(0, b'"');
            string.push(b'"');
        }
        out.emit(string);
        Ok(())
    }
}
