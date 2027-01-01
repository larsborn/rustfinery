//! Murmur hashes, versions 2 and 3: a port of `refinery.lib.crypto.murmur`.
//!
//! The reference implementation computes with unbounded integers and reduces them only in
//! certain places, so a seed that exceeds the width of the hash (or is negative) influences the
//! result through more than its low bits. The seed is therefore kept in an integer of twice
//! the width of the hash, which holds every bit that can reach the result.

use num_bigint::BigInt;

use super::{wrap_u128, wrap_u64};
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

const M32: u64 = 0xFFFF_FFFF;
const M64: u128 = 0xFFFF_FFFF_FFFF_FFFF;

fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn le64(bytes: &[u8]) -> u64 {
    let mut word = [0u8; 8];
    word.copy_from_slice(&bytes[..8]);
    u64::from_le_bytes(word)
}

fn fmix32(mut h: u64) -> u32 {
    h ^= h >> 16;
    h = h.wrapping_mul(0x85EBCA6B) & M32;
    h ^= h >> 13;
    h = h.wrapping_mul(0xC2B2AE35) & M32;
    h ^= h >> 16;
    h as u32
}

fn fmix64(k: u128) -> u64 {
    let mut k = k as u64;
    k ^= k >> 33;
    k = k.wrapping_mul(0xFF51AFD7ED558CCD);
    k ^= k >> 33;
    k = k.wrapping_mul(0xC4CEB9FE1A85EC53);
    k ^= k >> 33;
    k
}

/// Murmur hash version 3, 32 bits.
pub(crate) fn mmh32(key: &[u8], seed: &BigInt) -> Vec<u8> {
    const C1: u32 = 0xCC9E2D51;
    const C2: u32 = 0x1B873593;
    let length = key.len();
    let tail_size = length & 3;
    let tail_index = length - tail_size;
    let mut h1: u64 = wrap_u64(seed);
    for block in key[..tail_index].chunks_exact(4) {
        let mut k1 = le32(block);
        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2);
        h1 ^= k1 as u64;
        h1 = (h1 << 13 | h1 >> 19) & M32;
        h1 = (h1 * 5 + 0xE6546B64) & M32;
    }
    let tail = &key[tail_index..];
    let mut k1: u32 = 0;
    if tail_size >= 3 {
        k1 ^= (tail[2] as u32) << 16;
    }
    if tail_size >= 2 {
        k1 ^= (tail[1] as u32) << 8;
    }
    if tail_size >= 1 {
        k1 ^= tail[0] as u32;
    }
    if tail_size > 0 {
        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2);
        h1 ^= k1 as u64;
    }
    fmix32(h1 ^ length as u64).to_be_bytes().to_vec()
}

/// Murmur hash version 3, 128 bits, for 64-bit platforms.
pub(crate) fn mmh128x64(key: &[u8], seed: &BigInt) -> Vec<u8> {
    const C1: u64 = 0x87C37B91114253D5;
    const C2: u64 = 0x4CF5AD432745937F;
    let length = key.len();
    let tail_size = length & 15;
    let tail_index = length - tail_size;
    let mut h1: u128 = wrap_u128(seed);
    let mut h2: u128 = h1;
    for block in key[..tail_index].chunks_exact(16) {
        let mut k1 = le64(block);
        let mut k2 = le64(&block[8..]);

        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(31);
        k1 = k1.wrapping_mul(C2);
        h1 ^= k1 as u128;

        h1 = (h1 << 27 | h1 >> 37) & M64;
        h1 = h1.wrapping_add(h2) & M64;
        h1 = (h1 * 5 + 0x52DCE729) & M64;

        k2 = k2.wrapping_mul(C2);
        k2 = k2.rotate_left(33);
        k2 = k2.wrapping_mul(C1);
        h2 ^= k2 as u128;

        h2 = (h2 << 31 | h2 >> 33) & M64;
        h2 = h1.wrapping_add(h2) & M64;
        h2 = (h2 * 5 + 0x38495AB5) & M64;
    }
    let tail = &key[tail_index..];
    let mut k1: u64 = 0;
    let mut k2: u64 = 0;
    for index in (8..tail_size).rev() {
        k2 ^= (tail[index] as u64) << (8 * (index - 8));
    }
    if tail_size > 8 {
        k2 = k2.wrapping_mul(C2);
        k2 = k2.rotate_left(33);
        k2 = k2.wrapping_mul(C1);
        h2 ^= k2 as u128;
    }
    for index in (0..tail_size.min(8)).rev() {
        k1 ^= (tail[index] as u64) << (8 * index);
    }
    if tail_size > 0 {
        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(31);
        k1 = k1.wrapping_mul(C2);
        h1 ^= k1 as u128;
    }
    h1 ^= length as u128;
    h2 ^= length as u128;

    h1 = h1.wrapping_add(h2) & M64;
    h2 = h1.wrapping_add(h2) & M64;

    let mut h1 = fmix64(h1);
    let mut h2 = fmix64(h2);

    h1 = h1.wrapping_add(h2);
    h2 = h1.wrapping_add(h2);

    let mut out = h1.to_be_bytes().to_vec();
    out.extend_from_slice(&h2.to_be_bytes());
    out
}

/// Murmur hash version 3, 128 bits, for 32-bit platforms.
pub(crate) fn mmh128x32(key: &[u8], seed: &BigInt) -> Vec<u8> {
    const C1: u32 = 0x239B961B;
    const C2: u32 = 0xAB0E9789;
    const C3: u32 = 0x38B34AE5;
    const C4: u32 = 0xA1E38B93;
    let length = key.len();
    let tail_size = length & 15;
    let tail_index = length - tail_size;
    let seed = wrap_u64(seed);
    let (mut h1, mut h2, mut h3, mut h4) = (seed, seed, seed, seed);
    for block in key[..tail_index].chunks_exact(16) {
        let mut k1 = le32(block);
        let mut k2 = le32(&block[4..]);
        let mut k3 = le32(&block[8..]);
        let mut k4 = le32(&block[12..]);

        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2);
        h1 ^= k1 as u64;

        h1 = (h1 << 19 | h1 >> 13) & M32;
        h1 = h1.wrapping_add(h2) & M32;
        h1 = (h1 * 5 + 0x561ccd1b) & M32;

        k2 = k2.wrapping_mul(C2);
        k2 = k2.rotate_left(16);
        k2 = k2.wrapping_mul(C3);
        h2 ^= k2 as u64;

        h2 = (h2 << 17 | h2 >> 15) & M32;
        h2 = h2.wrapping_add(h3) & M32;
        h2 = (h2 * 5 + 0x0bcaa747) & M32;

        k3 = k3.wrapping_mul(C3);
        k3 = k3.rotate_left(17);
        k3 = k3.wrapping_mul(C4);
        h3 ^= k3 as u64;

        h3 = (h3 << 15 | h3 >> 17) & M32;
        h3 = h3.wrapping_add(h4) & M32;
        h3 = (h3 * 5 + 0x96cd1c35) & M32;

        k4 = k4.wrapping_mul(C4);
        k4 = k4.rotate_left(18);
        k4 = k4.wrapping_mul(C1);
        h4 ^= k4 as u64;

        h4 = (h4 << 13 | h4 >> 19) & M32;
        h4 = h1.wrapping_add(h4) & M32;
        h4 = (h4 * 5 + 0x32ac3b17) & M32;
    }
    let tail = &key[tail_index..];
    let word = |from: usize| {
        let mut k: u32 = 0;
        for index in (from..tail_size.min(from + 4)).rev() {
            k ^= (tail[index] as u32) << (8 * (index - from));
        }
        k
    };
    if tail_size > 12 {
        let mut k4 = word(12);
        k4 = k4.wrapping_mul(C4);
        k4 = k4.rotate_left(18);
        k4 = k4.wrapping_mul(C1);
        h4 ^= k4 as u64;
    }
    if tail_size > 8 {
        let mut k3 = word(8);
        k3 = k3.wrapping_mul(C3);
        k3 = k3.rotate_left(17);
        k3 = k3.wrapping_mul(C4);
        h3 ^= k3 as u64;
    }
    if tail_size > 4 {
        let mut k2 = word(4);
        k2 = k2.wrapping_mul(C2);
        k2 = k2.rotate_left(16);
        k2 = k2.wrapping_mul(C3);
        h2 ^= k2 as u64;
    }
    if tail_size > 0 {
        let mut k1 = word(0);
        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2);
        h1 ^= k1 as u64;
    }
    let length = length as u64;
    h1 ^= length;
    h2 ^= length;
    h3 ^= length;
    h4 ^= length;

    h1 = h1.wrapping_add(h2) & M32;
    h1 = h1.wrapping_add(h3) & M32;
    h1 = h1.wrapping_add(h4) & M32;
    h2 = h1.wrapping_add(h2) & M32;
    h3 = h1.wrapping_add(h3) & M32;
    h4 = h1.wrapping_add(h4) & M32;

    let mut h1 = fmix32(h1);
    let mut h2 = fmix32(h2);
    let mut h3 = fmix32(h3);
    let mut h4 = fmix32(h4);

    h1 = h1.wrapping_add(h2);
    h1 = h1.wrapping_add(h3);
    h1 = h1.wrapping_add(h4);
    h2 = h1.wrapping_add(h2);
    h3 = h1.wrapping_add(h3);
    h4 = h1.wrapping_add(h4);

    let mut out = Vec::with_capacity(16);
    for h in [h1, h2, h3, h4] {
        out.extend_from_slice(&h.to_be_bytes());
    }
    out
}

const V2_32: u32 = 0x5BD1E995;
const V2_64: u64 = 0xC6A4A7935BD1E995;

/// The tail bytes of the input as one little-endian integer.
fn tail_word(tail: &[u8]) -> u64 {
    let mut t: u64 = 0;
    for (index, &byte) in tail.iter().enumerate() {
        t ^= (byte as u64) << (8 * index);
    }
    t
}

/// Murmur hash version 2, 32 bits.
pub(crate) fn v2_mmh32(data: &[u8], seed: &BigInt) -> Vec<u8> {
    let e = data.len() - data.len() % 4;
    let (body, tail) = data.split_at(e);
    let mut h = (wrap_u64(seed) ^ data.len() as u64) as u32;
    for block in body.chunks_exact(4) {
        let mut k = le32(block);
        k = k.wrapping_mul(V2_32);
        k ^= k >> 24;
        k = k.wrapping_mul(V2_32);
        h = h.wrapping_mul(V2_32);
        h ^= k;
    }
    h ^= tail_word(tail) as u32;
    if !tail.is_empty() {
        h = h.wrapping_mul(V2_32);
    }
    h ^= h >> 13;
    h = h.wrapping_mul(V2_32);
    h ^= h >> 15;
    h.to_be_bytes().to_vec()
}

/// Murmur hash version 2, 64 bits, variant A.
pub(crate) fn v2_mmh64a(data: &[u8], seed: &BigInt) -> Vec<u8> {
    let e = data.len() - data.len() % 8;
    let (body, tail) = data.split_at(e);
    let mut h = wrap_u64(seed) ^ (data.len() as u64).wrapping_mul(V2_64);
    for block in body.chunks_exact(8) {
        let mut k = le64(block);
        k = k.wrapping_mul(V2_64);
        k ^= k >> 47;
        k = k.wrapping_mul(V2_64);
        h ^= k;
        h = h.wrapping_mul(V2_64);
    }
    h ^= tail_word(tail);
    if !tail.is_empty() {
        h = h.wrapping_mul(V2_64);
    }
    h ^= h >> 47;
    h = h.wrapping_mul(V2_64);
    h ^= h >> 47;
    h.to_be_bytes().to_vec()
}

/// Murmur hash version 2, 64 bits, variant B.
pub(crate) fn v2_mmh64b(data: &[u8], seed: &BigInt) -> Vec<u8> {
    let seed = wrap_u64(seed);
    let mut h1 = (seed ^ data.len() as u64) as u32;
    let mut h2 = (seed >> 32) as u32;
    let m = data.len() - data.len() % 4;
    let (body, tail) = data.split_at(m);
    let mix = |h: &mut u32, mut k: u32| {
        k = k.wrapping_mul(V2_32);
        k ^= k >> 24;
        k = k.wrapping_mul(V2_32);
        *h = h.wrapping_mul(V2_32);
        *h ^= k;
    };
    for (index, block) in body.chunks_exact(4).enumerate() {
        if index % 2 == 0 {
            mix(&mut h1, le32(block));
        } else {
            mix(&mut h2, le32(block));
        }
    }
    h2 ^= tail_word(tail) as u32;
    if !tail.is_empty() {
        h2 = h2.wrapping_mul(V2_32);
    }
    h1 ^= h2 >> 18;
    h1 = h1.wrapping_mul(V2_32);
    h2 ^= h1 >> 22;
    h2 = h2.wrapping_mul(V2_32);
    h1 ^= h2 >> 17;
    h1 = h1.wrapping_mul(V2_32);
    h2 ^= h1 >> 19;
    h2 = h2.wrapping_mul(V2_32);
    let mut out = h1.to_be_bytes().to_vec();
    out.extend_from_slice(&h2.to_be_bytes());
    out
}

/// Murmur hash version 2, 32 bits, variant A.
pub(crate) fn v2_mmh32a(data: &[u8], seed: &BigInt) -> Vec<u8> {
    let e = data.len() - data.len() % 4;
    let (body, tail) = data.split_at(e);
    let mut h = wrap_u64(seed) as u32;
    let mix = |h: &mut u32, mut k: u32| {
        k = k.wrapping_mul(V2_32);
        k ^= k >> 24;
        k = k.wrapping_mul(V2_32);
        *h = h.wrapping_mul(V2_32);
        *h ^= k;
    };
    for block in body.chunks_exact(4) {
        mix(&mut h, le32(block));
    }
    mix(&mut h, tail_word(tail) as u32);
    mix(&mut h, data.len() as u32);
    h ^= h >> 13;
    h = h.wrapping_mul(V2_32);
    h ^= h >> 15;
    h.to_be_bytes().to_vec()
}

macro_rules! murmur_units {
    ($($(#[$doc:meta])* $ty:ident => $algorithm:path;)*) => {
        $(
            $(#[$doc])*
            #[derive(Default)]
            pub struct $ty;

            impl Unit for $ty {
                fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
                    let seed = args.int("seed")?;
                    super::process(data, args, out, |data| Ok($algorithm(data, &seed)))
                }
            }
        )*
    };
}

murmur_units! {
    /// Returns the 32bit Murmur Hash, Version 2.
    M2h => v2_mmh32;

    /// Returns the 32bit Murmur Hash, Version 2, Variant A.
    M2ha => v2_mmh32a;

    /// Returns the 64bit Murmur Hash, Version 2, Variant A.
    M2h64a => v2_mmh64a;

    /// Returns the 64bit Murmur Hash, Version 2, Variant B.
    M2h64b => v2_mmh64b;

    /// Returns the 32bit Murmur Hash, Version 3.
    M3h => mmh32;

    /// Returns the 128bit Murmur Hash, Version 3, 64bit digest size.
    M3h64 => mmh128x64;

    /// Returns the 128bit Murmur Hash, Version 3, 32bit digest size.
    M3h32 => mmh128x32;
}
