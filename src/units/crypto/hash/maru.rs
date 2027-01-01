//! The maru hash: a port of `refinery.lib.crypto.maru`, which matches the implementation in Donut.

use num_traits::ToPrimitive;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

const MARU_MAX_STR: usize = 64;
const MARU_BLK_LEN: usize = 16;

fn speck_round(x: u32, y: u32, k: u32) -> (u32, u32) {
    let x = x.rotate_right(8).wrapping_add(y) ^ k;
    let y = y.rotate_left(3) ^ x;
    (x, y)
}

/// Encrypts the hash value with SPECK-64/128, using the message block as the key.
fn speck_operation(h: u64, m: &[u8; MARU_BLK_LEN]) -> u64 {
    let word = |i: usize| u32::from_le_bytes([m[4 * i], m[4 * i + 1], m[4 * i + 2], m[4 * i + 3]]);
    let (mut a, mut b, mut c, mut d) = (word(0), word(1), word(2), word(3));
    let mut rk = [0u32; 27];
    for i in (0..27).step_by(3) {
        rk[i] = a;
        (b, a) = speck_round(b, a, i as u32);
        rk[i + 1] = a;
        (c, a) = speck_round(c, a, i as u32 + 1);
        rk[i + 2] = a;
        (d, a) = speck_round(d, a, i as u32 + 2);
    }
    let mut x = h as u32;
    let mut y = (h >> 32) as u32;
    for k in rk {
        (x, y) = speck_round(x, y, k);
    }
    (x as u64) | ((y as u64) << 32)
}

pub(crate) fn maru32(value: &[u8], seed: u64) -> u64 {
    let mut m = [0u8; MARU_BLK_LEN];
    let mut h = seed;
    let mut idx = 0;
    let mut length = 0;
    let mut end = false;
    while !end {
        if length == value.len() || length == MARU_MAX_STR {
            m[idx..].fill(0);
            m[idx] = 0x80;
            if idx >= MARU_BLK_LEN - 4 {
                h ^= speck_operation(h, &m);
                m.fill(0);
            }
            m[MARU_BLK_LEN - 4..].copy_from_slice(&((length * 8) as u32).to_le_bytes());
            idx = MARU_BLK_LEN;
            end = true;
        } else {
            m[idx] = value[length];
            length += 1;
            idx += 1;
        }
        if idx == MARU_BLK_LEN {
            h ^= speck_operation(h, &m);
            idx = 0;
        }
    }
    h
}

/// Returns the 64bit maru hash of the input data. A custom hash algorithm used for API hashing in
/// position-independent shellcode.
#[derive(Default)]
pub struct Maru;

impl Unit for Maru {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let seed = args.int("seed")?;
        super::process(data, args, out, |data| {
            // A seed outside of this range leaves bits in the hash that do not fit its 8 bytes.
            let seed = seed.to_u64().ok_or_else(|| Error::Overflow("int too big to convert".into()))?;
            Ok(maru32(data, seed).to_be_bytes().to_vec())
        })
    }
}
