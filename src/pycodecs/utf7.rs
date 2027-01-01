//! UTF-7 as CPython implements it (`PyUnicode_DecodeUTF7Stateful` and `_PyUnicode_EncodeUTF7`
//! in `Objects/unicodeobject.c`): the decoder is liberal, the encoder conservative, and the
//! encoder never fails, because it writes surrogates like any other UTF-16 code unit.

use super::{decode_error, Handler, Text};
use crate::error::Result;

const NAME: &str = "utf7";

fn is_base64(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'+' || c == b'/'
}

fn from_base64(c: u8) -> u32 {
    (match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        _ => 63,
    }) as u32
}

fn to_base64(n: u64) -> u8 {
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[(n & 0x3F) as usize]
}

fn decode_direct(c: u8) -> bool {
    c <= 127 && c != b'+'
}

/// `utf7_category`: 0 for Set D, 1 for Set O, 2 for whitespace, 3 for characters that always
/// have to be encoded in base 64.
fn category(c: u32) -> u8 {
    match c as u8 {
        b'\t' | b'\n' | b'\r' | b' ' => 2,
        b'!' | b'"' | b'#' | b'$' | b'%' | b'&' | b'*' | b';' | b'<' | b'=' | b'>' | b'@' | b'[' | b']' | b'^'
        | b'_' | b'`' | b'{' | b'|' | b'}' => 1,
        b'\'' | b'(' | b')' | b',' | b'-' | b'.' | b'/' | b':' | b'?' => 0,
        c if c.is_ascii_alphanumeric() => 0,
        _ => 3,
    }
}

/// `ENCODE_DIRECT` with Set O and whitespace written directly, as the codec `utf-7` does.
fn encode_direct(c: u32) -> bool {
    c < 128 && c > 0 && category(c) != 3
}

fn is_high_surrogate(c: u32) -> bool {
    (0xD800..0xDC00).contains(&c)
}

fn is_low_surrogate(c: u32) -> bool {
    (0xDC00..0xE000).contains(&c)
}

/// `codecs.decode(data, 'utf-7', errors)`: the final decoder, which reports a shift sequence
/// that is not terminated at the end of the data.
pub fn decode(data: &[u8], handler: Handler) -> Result<Text> {
    let mut out = Vec::with_capacity(data.len());
    let mut in_shift = false;
    let mut bits: u32 = 0;
    let mut buffer: u64 = 0;
    let mut surrogate: u32 = 0;
    let mut start = 0;
    let mut s = 0;
    let e = data.len();
    loop {
        while s < e {
            let ch = data[s];
            let reason;
            if in_shift {
                if is_base64(ch) {
                    buffer = (buffer << 6) | from_base64(ch) as u64;
                    bits += 6;
                    s += 1;
                    if bits >= 16 {
                        let unit = (buffer >> (bits - 16)) as u32;
                        bits -= 16;
                        buffer &= (1u64 << bits) - 1;
                        if surrogate != 0 {
                            if is_low_surrogate(unit) {
                                out.push(0x10000 + ((surrogate - 0xD800) << 10) + (unit - 0xDC00));
                                surrogate = 0;
                                continue;
                            }
                            out.push(surrogate);
                            surrogate = 0;
                        }
                        if is_high_surrogate(unit) {
                            surrogate = unit;
                        } else {
                            out.push(unit);
                        }
                    }
                    continue;
                }
                in_shift = false;
                if bits > 0 {
                    if bits >= 6 {
                        s += 1;
                        reason = "partial character in shift sequence";
                    } else if buffer != 0 {
                        s += 1;
                        reason = "non-zero padding bits in shift sequence";
                    } else {
                        reason = "";
                    }
                } else {
                    reason = "";
                }
                if reason.is_empty() {
                    if surrogate != 0 && decode_direct(ch) {
                        out.push(surrogate);
                    }
                    surrogate = 0;
                    if ch == b'-' {
                        s += 1;
                    }
                    continue;
                }
            } else if ch == b'+' {
                start = s;
                s += 1;
                if s < e && data[s] == b'-' {
                    s += 1;
                    out.push(b'+' as u32);
                    continue;
                } else if s < e && !is_base64(data[s]) {
                    s += 1;
                    reason = "ill-formed sequence";
                } else {
                    in_shift = true;
                    surrogate = 0;
                    bits = 0;
                    buffer = 0;
                    continue;
                }
            } else if decode_direct(ch) {
                s += 1;
                out.push(ch as u32);
                continue;
            } else {
                start = s;
                s += 1;
                reason = "unexpected special character";
            }
            s = decode_error(NAME, data, start, s, reason, handler, &mut out)?;
        }
        if in_shift {
            in_shift = false;
            if surrogate != 0 || bits >= 6 || (bits > 0 && buffer != 0) {
                s = decode_error(NAME, data, start, e, "unterminated shift sequence", handler, &mut out)?;
                if s < e {
                    continue;
                }
            }
        }
        break;
    }
    Ok(out)
}

/// `codecs.encode(text, 'utf-7')`, which cannot fail.
pub fn encode(text: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2);
    let mut in_shift = false;
    let mut bits: u32 = 0;
    let mut buffer: u64 = 0;
    for &c in text {
        if in_shift {
            if encode_direct(c) {
                if bits > 0 {
                    out.push(to_base64(buffer << (6 - bits)));
                    buffer = 0;
                    bits = 0;
                }
                in_shift = false;
                // A character outside base 64 ends the sequence by itself, except for '-'.
                if is_base64(c as u8) || c == b'-' as u32 {
                    out.push(b'-');
                }
                out.push(c as u8);
                continue;
            }
        } else if c == b'+' as u32 {
            out.extend_from_slice(b"+-");
            continue;
        } else if encode_direct(c) {
            out.push(c as u8);
            continue;
        } else {
            out.push(b'+');
            in_shift = true;
        }
        let mut c = c;
        if c >= 0x10000 {
            bits += 16;
            buffer = (buffer << 16) | (0xD800 + ((c - 0x10000) >> 10)) as u64;
            while bits >= 6 {
                out.push(to_base64(buffer >> (bits - 6)));
                bits -= 6;
            }
            c = 0xDC00 + ((c - 0x10000) & 0x3FF);
        }
        bits += 16;
        buffer = (buffer << 16) | c as u64;
        while bits >= 6 {
            out.push(to_base64(buffer >> (bits - 6)));
            bits -= 6;
        }
    }
    if bits > 0 {
        out.push(to_base64(buffer << (6 - bits)));
    }
    if in_shift {
        out.push(b'-');
    }
    out
}
