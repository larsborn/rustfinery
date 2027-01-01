use num_bigint::BigUint;
use num_traits::Zero;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::bigint::{base_and_alphabet, fold_case};
use super::common;
use super::small_tables::BLOCK_PARAMS;

/// The number of bytes and of digits in one block for the given base, as the reference computes
/// them by minimizing the wasted capacity.
fn block_params(base: usize) -> (usize, usize) {
    let (m, n) = BLOCK_PARAMS[base - 2];
    (m as usize, n as usize)
}

fn strip_padding(mut encoded: Vec<u8>) -> Vec<u8> {
    while encoded.last() == Some(&b'=') {
        encoded.pop();
    }
    encoded
}

/// Block-based encoding and decoding with an arbitrary alphabet. The input is split into fixed-size
/// blocks and each block is encoded independently, following the same convention as base32, base64,
/// and base85. This unit generalizes that convention to alphabets of any size.
#[derive(Default)]
pub struct Base;

impl Unit for Base {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        if data.data.is_empty() {
            out.pass(data);
            return Ok(());
        }
        let (base, alphabet) = base_and_alphabet(args.get("base"), false)?;
        let strict = args.flag("strict_digits");
        let mut text = data.data.clone();
        if !strict {
            fold_case(&mut text, &alphabet);
        }
        match base {
            32 => {
                if alphabet != common::B32_ALPHABET {
                    text = common::translate(&text, &alphabet, common::B32_ALPHABET);
                }
                let padding = (8 - text.len() % 8) % 8;
                text.extend(std::iter::repeat(b'=').take(padding));
                out.emit(common::b32decode(&text, false)?);
                return Ok(());
            }
            64 => {
                if alphabet != common::B64_ALPHABET {
                    text = common::translate(&text, &alphabet, common::B64_ALPHABET);
                }
                // PYTHON_BUGS.md: the appended padding makes strict decoding fail for every input.
                text.extend_from_slice(b"===");
                out.emit(common::b64decode(&text, None, strict)?);
                return Ok(());
            }
            85 => {
                if alphabet != common::B85_ALPHABET {
                    text = common::translate(&text, &alphabet, common::B85_ALPHABET);
                }
                out.emit(common::b85decode(&text)?);
                return Ok(());
            }
            // PYTHON_BUGS.md: the reference never returns for an alphabet with fewer than two letters.
            0 | 1 => return Err(Error::Value("the alphabet needs at least two letters".into())),
            _ => {}
        }
        let (m, n) = block_params(base);
        let highest = (alphabet.len() - 1) as u8;
        let mut lookup = [None; 256];
        for (k, letter) in alphabet.iter().enumerate() {
            lookup[*letter as usize] = Some(k as u8);
        }
        let mut result = Vec::with_capacity(text.len() / n * m + m);
        let mut digits = Vec::with_capacity(n);
        for block in text.chunks(n) {
            digits.clear();
            for letter in block {
                digits.push(lookup[*letter as usize].ok_or_else(|| Error::Key(format!("{}", letter)))?);
            }
            let k = if block.len() < n {
                digits.resize(n, highest);
                block.len() * m / n
            } else {
                m
            };
            let number = if base == 256 {
                BigUint::from_bytes_be(&digits)
            } else {
                BigUint::from_radix_be(&digits, base as u32).unwrap_or_default()
            };
            let bytes = number.to_bytes_be();
            let bytes = if number.is_zero() { &[][..] } else { &bytes[..] };
            if bytes.len() > m {
                return Err(Error::Overflow("int too big to convert".into()));
            }
            let mut padded = vec![0u8; m - bytes.len()];
            padded.extend_from_slice(bytes);
            result.extend_from_slice(&padded[..k]);
        }
        out.emit(result);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let (base, alphabet) = base_and_alphabet(args.get("base"), false)?;
        let data = &data.data[..];
        match base {
            32 => {
                let mut encoded = strip_padding(common::b32encode(data));
                if alphabet != common::B32_ALPHABET {
                    encoded = common::translate(&encoded, common::B32_ALPHABET, &alphabet);
                }
                out.emit(encoded);
                return Ok(());
            }
            64 => {
                let mut encoded = strip_padding(common::b64encode(data, None));
                if alphabet != common::B64_ALPHABET {
                    encoded = common::translate(&encoded, common::B64_ALPHABET, &alphabet);
                }
                out.emit(encoded);
                return Ok(());
            }
            85 => {
                let mut encoded = common::b85encode(data);
                if alphabet != common::B85_ALPHABET {
                    encoded = common::translate(&encoded, common::B85_ALPHABET, &alphabet);
                }
                out.emit(encoded);
                return Ok(());
            }
            // PYTHON_BUGS.md: the reference never returns for an alphabet with fewer than two letters.
            0 | 1 => return Err(Error::Value("the alphabet needs at least two letters".into())),
            _ => {}
        }
        let (m, n) = block_params(base);
        let mut result = Vec::with_capacity(data.len().div_ceil(m) * n);
        for block in data.chunks(m) {
            let k = block.len();
            let mut padded = block.to_vec();
            padded.resize(m, 0);
            let count = if k < m { (k * n + m - 1) / m } else { n };
            let number = BigUint::from_bytes_be(&padded);
            let mut digits = if number.is_zero() { Vec::new() } else { number.to_radix_le(base as u32) };
            digits.resize(n, 0);
            result.extend(digits.iter().rev().take(count).map(|d| alphabet[*d as usize]));
        }
        out.emit(result);
        Ok(())
    }
}
