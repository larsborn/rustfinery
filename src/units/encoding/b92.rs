use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

const ALPHABET: &[u8; 91] = b"!#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_abcdefghijklmnopqrstuvwxyz{|}";

fn value(letter: u8) -> Result<u64> {
    ALPHABET
        .iter()
        .position(|c| *c == letter)
        .map(|k| k as u64)
        .ok_or_else(|| Error::Key(format!("{}", letter)))
}

/// `int.to_bytes(size, 'big')` for a small number.
fn to_bytes(number: u64, size: usize) -> Result<Vec<u8>> {
    if size < 8 && number >> (8 * size) != 0 {
        return Err(Error::Overflow("int too big to convert".into()));
    }
    let bytes = number.to_be_bytes();
    let mut out = vec![0u8; size.saturating_sub(8)];
    out.extend_from_slice(&bytes[8usize.saturating_sub(size)..]);
    Ok(out)
}

/// Base92 encoding and decoding.
#[derive(Default)]
pub struct B92;

impl Unit for B92 {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let data = &data.data[..];
        if data == b"~" {
            out.emit(Vec::new());
            return Ok(());
        }
        if data.is_empty() {
            return Err(Error::Index("index out of range".into()));
        }
        let mut output: Vec<u8> = Vec::with_capacity(data.len() * 13 / 16 + 2);
        let (bits, tail, body) = if data.len() % 2 == 1 {
            (6i64, value(data[data.len() - 1])?, &data[..data.len() - 1])
        } else {
            let tail = value(data[data.len() - 2])? * 91 + value(data[data.len() - 1])?;
            (13i64, tail, &data[..data.len() - 2])
        };
        let mut buffer = 0u64;
        let mut length = 0i64;
        for pair in body.chunks_exact(2) {
            let block = value(pair[0])? * 91 + value(pair[1])?;
            buffer = buffer << 13 | block;
            length += 13;
            let size = length / 8;
            length %= 8;
            output.extend(to_bytes(buffer >> length, size as usize)?);
            buffer &= (1 << length) - 1;
        }
        let mut missing = 8 - length;
        let mut shift = bits - missing;
        let bytecount = if shift < 8 {
            1
        } else {
            shift -= 8;
            missing += 8;
            2
        };
        if shift < 0 {
            return Err(Error::Partial { message: format!("Invalid padding, missing {} bits.", -shift), partial: output });
        }
        buffer = buffer << missing | tail >> shift;
        output.extend(to_bytes(buffer, bytecount)?);
        if tail & ((1 << shift) - 1) != 0 {
            let message = format!(
                "Invalid padding, lower {} bits of {:0width$b} are not zero.",
                shift,
                tail,
                width = bits as usize
            );
            return Err(Error::Partial { message, partial: output });
        }
        out.emit(output);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let data = &data.data[..];
        if data.is_empty() {
            out.emit(b"~".to_vec());
            return Ok(());
        }
        let mut output = Vec::with_capacity(data.len() * 16 / 13 + 2);
        let total = data.len() * 8;
        let bit = |k: usize| (data[k / 8] >> (7 - k % 8) & 1) as usize;
        let mut position = 0;
        while position < total {
            let count = (total - position).min(13);
            let mut block = (position..position + count).fold(0usize, |a, k| a << 1 | bit(k));
            position += count;
            if count < 13 {
                if count <= 6 {
                    output.push(ALPHABET[block << (6 - count)]);
                    break;
                }
                block <<= 13 - count;
            }
            output.push(ALPHABET[block / 91]);
            output.push(ALPHABET[block % 91]);
        }
        out.emit(output);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        // The pattern b92: "~", or at least two letters from [!-_a-}].
        let letter = |b: &u8| matches!(b, b'!'..=b'_' | b'a'..=b'}');
        Some(data == b"~" || data.len() >= 2 && data.iter().all(letter))
    }
}
