use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

const HEX: &[u8; 16] = b"0123456789ABCDEF";

fn nibble(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|v| v as u8)
}

/// `urllib.parse.unquote_to_bytes`.
fn unquote(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut k = 0;
    while k < data.len() {
        if data[k] == b'%' && k + 2 < data.len() {
            if let (Some(hi), Some(lo)) = (nibble(data[k + 1]), nibble(data[k + 2])) {
                out.push(hi << 4 | lo);
                k += 3;
                continue;
            }
        }
        out.push(data[k]);
        k += 1;
    }
    out
}

/// Decodes and encodes URL-encoding.
///
/// The unit preserves only alphanumeric characters, backslash, slash, underscore, dots, dashes,
/// and the tilde character when encoding. Every other character is escaped by hex-encoding it and
/// prefixing it with a percent symbol. The unit can also unescape seuqences of the form `%uFFFF`
/// as they are used in javascript.
#[derive(Default)]
pub struct Url;

impl Unit for Url {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut text = data.data.clone();
        if args.flag("plus") {
            for b in text.iter_mut().filter(|b| **b == b'+') {
                *b = b' ';
            }
        }
        let text = unquote(&text);
        // Sequences of the form %uFFFF become the two bytes of that number in little endian.
        let mut result = Vec::with_capacity(text.len());
        let mut k = 0;
        while k < text.len() {
            if text[k] == b'%' && k + 5 < text.len() && matches!(text[k + 1], b'u' | b'U') {
                let digits: Option<Vec<u8>> = text[k + 2..k + 6].iter().map(|b| nibble(*b)).collect();
                if let Some(d) = digits {
                    result.push(d[2] << 4 | d[3]);
                    result.push(d[0] << 4 | d[1]);
                    k += 6;
                    continue;
                }
            }
            result.push(text[k]);
            k += 1;
        }
        out.emit(result);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let hex = args.flag("hex");
        let plus = args.flag("plus");
        let mut result = Vec::with_capacity(data.data.len() * 3);
        for &byte in &data.data {
            // PYTHON_BUGS.md: the character class of the reference contains the range from "."
            // to "~", so that every printable character from "." on is kept as it is.
            let keep = !hex && (byte.is_ascii_alphanumeric() || byte == b'_' || (b'.'..=b'~').contains(&byte));
            if keep {
                result.push(byte);
            } else if !hex && plus && byte == b' ' {
                result.push(b'+');
            } else {
                result.extend_from_slice(&[b'%', HEX[(byte >> 4) as usize], HEX[(byte & 15) as usize]]);
            }
        }
        out.emit(result);
        Ok(())
    }
}
