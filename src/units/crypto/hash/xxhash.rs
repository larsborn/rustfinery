//! The 32-bit xxHash: a port of `refinery.lib.thirdparty.xxhash`.

use num_bigint::BigInt;

use super::wrap_u64;
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

const PRIME1: u32 = 0x9E3779B1;
const PRIME2: u32 = 0x85EBCA77;
const PRIME3: u32 = 0xC2B2AE3D;
const PRIME4: u32 = 0x27D4EB2F;
const PRIME5: u32 = 0x165667B1;

fn round(a: u32, b: u32) -> u32 {
    a.wrapping_add(b.wrapping_mul(PRIME2)).rotate_left(13).wrapping_mul(PRIME1)
}

fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

pub(crate) fn xxh32(data: &[u8], seed: u32) -> u32 {
    let mut v1 = seed.wrapping_add(PRIME1).wrapping_add(PRIME2);
    let mut v2 = seed.wrapping_add(PRIME2);
    let mut v3 = seed;
    let mut v4 = seed.wrapping_sub(PRIME1);
    let mut stripes = data.chunks_exact(16);
    for stripe in &mut stripes {
        v1 = round(v1, le32(stripe));
        v2 = round(v2, le32(&stripe[4..]));
        v3 = round(v3, le32(&stripe[8..]));
        v4 = round(v4, le32(&stripe[12..]));
    }
    let rest = stripes.remainder();
    let mut h32 = if data.len() >= 16 {
        v1.rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18))
    } else {
        v3.wrapping_add(PRIME5)
    };
    h32 = h32.wrapping_add(data.len() as u32);
    let mut words = rest.chunks_exact(4);
    for word in &mut words {
        h32 = h32.wrapping_add(le32(word).wrapping_mul(PRIME3));
        h32 = h32.rotate_left(17).wrapping_mul(PRIME4);
    }
    for &c in words.remainder() {
        h32 = h32.wrapping_add((c as u32).wrapping_mul(PRIME5));
        h32 = h32.rotate_left(11).wrapping_mul(PRIME1);
    }
    h32 ^= h32 >> 15;
    h32 = h32.wrapping_mul(PRIME2);
    h32 ^= h32 >> 13;
    h32 = h32.wrapping_mul(PRIME3);
    h32 ^= h32 >> 16;
    h32
}

/// Implements the xxHash hashing algorithm.
#[derive(Default)]
pub struct Xxh;

impl Unit for Xxh {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let seed = wrap_u64(&args.int("seed")?) as u32;
        // The reference implementation passes its switch `text` to the base class in the place
        // of the number of repetitions: without the switch the hash is applied zero times and
        // the input is returned unchanged, and with it the binary digest is returned instead of
        // its hexadecimal representation; see PYTHON_BUGS.md.
        let reps = BigInt::from(args.flag("text") as u8);
        super::run(data, out, &reps, false, |data| Ok(xxh32(data, seed).to_be_bytes().to_vec()))
    }
}
