use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

const MAXLINESIZE: usize = 76;
const HEX: &[u8; 16] = b"0123456789ABCDEF";

/// `binascii.a2b_qp` without the header mode.
fn decode(data: &[u8]) -> Vec<u8> {
    let hex = |k: usize| data.get(k).and_then(|b| (*b as char).to_digit(16)).map(|v| v as u8);
    let mut out = Vec::with_capacity(data.len());
    let mut k = 0;
    while k < data.len() {
        if data[k] != b'=' {
            out.push(data[k]);
            k += 1;
            continue;
        }
        k += 1;
        if k >= data.len() {
            break;
        }
        if data[k] == b'\n' || data[k] == b'\r' {
            // A soft line break.
            if data[k] != b'\n' {
                while k < data.len() && data[k] != b'\n' {
                    k += 1;
                }
            }
            if k < data.len() {
                k += 1;
            }
        } else if data[k] == b'=' {
            out.push(b'=');
            k += 1;
        } else if let (Some(hi), Some(lo)) = (hex(k), hex(k + 1)) {
            out.push(hi << 4 | lo);
            k += 2;
        } else {
            out.push(b'=');
        }
    }
    out
}

/// `binascii.b2a_qp` for text, without quoting tabs and without the header mode.
fn encode(data: &[u8]) -> Vec<u8> {
    let crlf = match data.iter().position(|b| *b == b'\n') {
        Some(p) => p > 0 && data[p - 1] == b'\r',
        None => false,
    };
    let mut out = Vec::with_capacity(data.len() * 3 / 2);
    let line_break = |out: &mut Vec<u8>| {
        if crlf {
            out.push(b'\r');
        }
        out.push(b'\n');
    };
    let mut linelen = 0;
    let mut k = 0;
    while k < data.len() {
        let c = data[k];
        let last = k + 1 == data.len();
        let next = data.get(k + 1).copied();
        let quote = c > 126
            || c == b'='
            || (c == b'.' && linelen == 0 && (last || matches!(next, Some(b'\n' | b'\r' | 0))))
            || ((c == b'\t' || c == b' ') && last)
            || (c < 33 && c != b'\r' && c != b'\n' && c != b'\t' && c != b' ');
        if quote {
            if linelen + 3 >= MAXLINESIZE {
                out.push(b'=');
                line_break(&mut out);
                linelen = 0;
            }
            out.extend_from_slice(&[b'=', HEX[(c >> 4) as usize], HEX[(c & 15) as usize]]);
            k += 1;
            linelen += 3;
        } else if c == b'\n' || (c == b'\r' && next == Some(b'\n')) {
            linelen = 0;
            // Whitespace at the end of a line is protected.
            if let Some(&ch) = out.last() {
                if ch == b' ' || ch == b'\t' {
                    out.pop();
                    out.extend_from_slice(&[b'=', HEX[(ch >> 4) as usize], HEX[(ch & 15) as usize]]);
                }
            }
            line_break(&mut out);
            k += if c == b'\r' { 2 } else { 1 };
        } else {
            if !last && next != Some(b'\n') && linelen + 1 >= MAXLINESIZE {
                out.push(b'=');
                line_break(&mut out);
                linelen = 0;
            }
            linelen += 1;
            out.push(c);
            k += 1;
        }
    }
    out
}

/// Quoted-Printable (QP) encoding and decoding as specified in RFC 2045, Section 6.7.
#[derive(Default)]
pub struct Qp;

impl Unit for Qp {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(decode(&data.data));
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(encode(&data.data));
        Ok(())
    }
}
