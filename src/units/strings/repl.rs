//! The unit `repl`.

use num_traits::{Signed, ToPrimitive};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

/// Python's `bytes.replace`; no limit applies if `count` is `None`.
pub fn replace(data: &[u8], search: &[u8], replace: &[u8], count: Option<usize>) -> Vec<u8> {
    let mut left = count.unwrap_or(usize::MAX);
    let mut result = Vec::with_capacity(data.len());
    if search.is_empty() {
        // The empty string is found before every byte and at the end.
        for (k, byte) in data.iter().enumerate() {
            if left > 0 {
                left -= 1;
                result.extend_from_slice(replace);
            } else {
                result.extend_from_slice(&data[k..]);
                return result;
            }
            result.push(*byte);
        }
        if left > 0 {
            result.extend_from_slice(replace);
        }
        return result;
    }
    let mut k = 0;
    while k < data.len() {
        if left > 0 && data[k..].starts_with(search) {
            left -= 1;
            result.extend_from_slice(replace);
            k += search.len();
        } else {
            result.push(data[k]);
            k += 1;
        }
    }
    result
}

/// Performs a simple binary string replacement on the input data.
#[derive(Default)]
pub struct Repl;

impl Unit for Repl {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let count = args.int("count")?;
        let count = if count.is_negative() { None } else { Some(count.to_usize().unwrap_or(usize::MAX)) };
        out.emit(replace(&data.data, args.bytes("search")?, args.bytes("replace")?, count));
        Ok(())
    }
}
