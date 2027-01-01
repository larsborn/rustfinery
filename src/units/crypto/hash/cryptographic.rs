//! Cryptographic hash algorithms.

use digest::Digest;

use super::hash_units;
use crate::error::{Error, Result};

fn digest<D: Digest>(data: &[u8]) -> Result<Vec<u8>> {
    Ok(D::digest(data).to_vec())
}

/// RIPEMD-128, as `refinery.lib.crypto.ripemd128` computes it.
pub(crate) fn ripemd128(message: &[u8]) -> Vec<u8> {
    const R_: [usize; 64] = [
        0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xA, 0xB, 0xC, 0xD, 0xE, 0xF, //
        0x7, 0x4, 0xD, 0x1, 0xA, 0x6, 0xF, 0x3, 0xC, 0x0, 0x9, 0x5, 0x2, 0xE, 0xB, 0x8, //
        0x3, 0xA, 0xE, 0x4, 0x9, 0xF, 0x8, 0x1, 0x2, 0x7, 0x0, 0x6, 0xD, 0xB, 0x5, 0xC, //
        0x1, 0x9, 0xB, 0xA, 0x0, 0x8, 0xC, 0x4, 0xD, 0x3, 0x7, 0xF, 0xE, 0x5, 0x6, 0x2,
    ];
    const RP: [usize; 64] = [
        0x5, 0xE, 0x7, 0x0, 0x9, 0x2, 0xB, 0x4, 0xD, 0x6, 0xF, 0x8, 0x1, 0xA, 0x3, 0xC, //
        0x6, 0xB, 0x3, 0x7, 0x0, 0xD, 0x5, 0xA, 0xE, 0xF, 0x8, 0xC, 0x4, 0x9, 0x1, 0x2, //
        0xF, 0x5, 0x1, 0x3, 0x7, 0xE, 0x6, 0x9, 0xB, 0x8, 0xC, 0x2, 0xA, 0x0, 0x4, 0xD, //
        0x8, 0x6, 0x4, 0x1, 0x3, 0xB, 0xF, 0x0, 0x5, 0xC, 0x2, 0xD, 0x9, 0x7, 0xA, 0xE,
    ];
    const S_: [u32; 64] = [
        0xB, 0xE, 0xF, 0xC, 0x5, 0x8, 0x7, 0x9, 0xB, 0xD, 0xE, 0xF, 0x6, 0x7, 0x9, 0x8, //
        0x7, 0x6, 0x8, 0xD, 0xB, 0x9, 0x7, 0xF, 0x7, 0xC, 0xF, 0x9, 0xB, 0x7, 0xD, 0xC, //
        0xB, 0xD, 0x6, 0x7, 0xE, 0x9, 0xD, 0xF, 0xE, 0x8, 0xD, 0x6, 0x5, 0xC, 0x7, 0x5, //
        0xB, 0xC, 0xE, 0xF, 0xE, 0xF, 0x9, 0x8, 0x9, 0xE, 0x5, 0x6, 0x8, 0x6, 0x5, 0xC,
    ];
    const SP: [u32; 64] = [
        0x8, 0x9, 0x9, 0xB, 0xD, 0xF, 0xF, 0x5, 0x7, 0x7, 0x8, 0xB, 0xE, 0xE, 0xC, 0x6, //
        0x9, 0xD, 0xF, 0x7, 0xC, 0x8, 0x9, 0xB, 0x7, 0x7, 0xC, 0x7, 0x6, 0xF, 0xD, 0xB, //
        0x9, 0x7, 0xF, 0xB, 0x8, 0x6, 0x6, 0xE, 0xC, 0xD, 0x5, 0xE, 0xD, 0xD, 0x7, 0x5, //
        0xF, 0x5, 0x8, 0xB, 0xE, 0xE, 0x6, 0xE, 0x6, 0x9, 0xC, 0x9, 0xC, 0x5, 0xF, 0x8,
    ];
    const K_: [u32; 4] = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC];
    const KP: [u32; 4] = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x00000000];

    fn f(round: usize, x: u32, y: u32, z: u32) -> u32 {
        match round {
            0 => x ^ y ^ z,
            1 => (x & y) | (z & !x),
            2 => (x | !y) ^ z,
            _ => (x & z) | (y & !z),
        }
    }

    let n = message.len();
    let padding = (56usize.wrapping_sub(n)) % 64;
    let mut msg = message.to_vec();
    msg.push(0x80);
    // The reference implementation computes the padding as (56 - N) % 64 and adds one byte
    // less than that after the marker: when the length is 56 modulo 64, the padded message
    // is one byte longer than a whole number of blocks, and the last byte of the bit count
    // is dropped instead of a further block being added; see PYTHON_BUGS.md.
    msg.resize(n + 1 + padding.saturating_sub(1), 0);
    msg.extend_from_slice(&((n as u64) << 3).to_le_bytes());

    let mut h: [u32; 4] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476];

    for chunk in msg.chunks_exact(64) {
        let mut block = [0u32; 16];
        for (word, bytes) in block.iter_mut().zip(chunk.chunks_exact(4)) {
            *word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (h[0], h[1], h[2], h[3]);
        let (mut ap, mut bp, mut cp, mut dp) = (h[0], h[1], h[2], h[3]);
        for j in 0..64 {
            let k = 63 - j;
            let t = a
                .wrapping_add(f(j / 16, b, c, d))
                .wrapping_add(block[R_[j]])
                .wrapping_add(K_[j / 16])
                .rotate_left(S_[j]);
            (a, d, c, b) = (d, c, b, t);
            let t = ap
                .wrapping_add(f(k / 16, bp, cp, dp))
                .wrapping_add(block[RP[j]])
                .wrapping_add(KP[j / 16])
                .rotate_left(SP[j]);
            (ap, dp, cp, bp) = (dp, cp, bp, t);
        }
        let t = h[1].wrapping_add(c).wrapping_add(dp);
        h[1] = h[2].wrapping_add(d).wrapping_add(ap);
        h[2] = h[3].wrapping_add(a).wrapping_add(bp);
        h[3] = h[0].wrapping_add(b).wrapping_add(cp);
        h[0] = t;
    }

    h.iter().flat_map(|word| word.to_le_bytes()).collect()
}

hash_units! {
    /// Returns the RIPEMD-160 hash of the input data.
    Ripemd160 => digest::<ripemd::Ripemd160>;

    /// Returns the MD2 hash of the input data.
    Md2 => digest::<md2::Md2>;

    /// Returns the MD4 hash of the input data.
    Md4 => digest::<md4::Md4>;

    /// Returns the KECCAK hash of the input data.
    // The reference implementation passes the data to a constructor that accepts only keyword
    // arguments and never specifies a digest size, so that it fails for every input; see
    // PYTHON_BUGS.md. There is no digest size that this unit could be said to mean.
    Keccak => |_| Err(Error::Type("new() takes 0 positional arguments but 1 was given".into()));

    /// Returns the MD5 hash of the input data.
    Md5 => digest::<md5::Md5>;

    /// Returns the SHA1 hash of the input data.
    Sha1 => digest::<sha1::Sha1>;

    /// Returns the SHA224 hash of the input data.
    Sha224 => digest::<sha2::Sha224>;

    /// Returns the SHA256 hash of the input data.
    Sha256 => digest::<sha2::Sha256>;

    /// Returns the SHA384 hash of the input data.
    Sha384 => digest::<sha2::Sha384>;

    /// Returns the SHA512 hash of the input data.
    Sha512 => digest::<sha2::Sha512>;

    /// Returns the BLAKE2B hash of the input data.
    Blake2b => digest::<blake2::Blake2b512>;

    /// Returns the BLAKE2S hash of the input data.
    Blake2s => digest::<blake2::Blake2s256>;

    /// Returns the SHA3-224 hash of the input data.
    Sha3_224 => digest::<sha3::Sha3_224>;

    /// Returns the SHA3-256 hash of the input data.
    Sha3_256 => digest::<sha3::Sha3_256>;

    /// Returns the SHA3-384 hash of the input data.
    Sha3_384 => digest::<sha3::Sha3_384>;

    /// Returns the SHA3-512 hash of the input data.
    Sha3_512 => digest::<sha3::Sha3_512>;

    /// Returns the SHAKE-128 hash of the input data.
    // The reference implementation asks an extendable output function for its digest without
    // saying how long it should be, which fails for every input; see PYTHON_BUGS.md.
    Shake128 => |_| Err(Error::Type("digest() missing required argument 'length' (pos 1)".into()));

    /// Returns the SHAKE-256 hash of the input data.
    // Fails for every input, like shake128; see PYTHON_BUGS.md.
    Shake256 => |_| Err(Error::Type("digest() missing required argument 'length' (pos 1)".into()));

    /// Returns the RIPEMD-128 hash of the input data.
    Ripemd128 => |data| Ok(ripemd128(data));

    /// Returns the SM3 hash of the input data.
    Sm3 => digest::<sm3::Sm3>;
}
