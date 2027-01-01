//! Hash algorithms of short length, commonly used as checksums: `crc32`, `adler32`, `djb2`.

use super::hash_units;

fn adler32(data: &[u8]) -> u32 {
    const MODULUS: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    // 5552 is the largest number of bytes that can be added before the sums overflow.
    for block in data.chunks(5552) {
        for &byte in block {
            a += byte as u32;
            b += a;
        }
        a %= MODULUS;
        b %= MODULUS;
    }
    (b << 16) | a
}

hash_units! {
    /// Returns the CRC32 hash of the input data.
    Crc32 => |data| Ok(crc32fast::hash(data).to_be_bytes().to_vec());

    /// Returns the Adler32 hash of the input data.
    Adler32 => |data| Ok(adler32(data).to_be_bytes().to_vec());

    /// Computes the DJB2 hash of the input data.
    Djb2 => |data| {
        let mut h: u32 = 5381;
        for &b in data {
            h = (h << 5).wrapping_add(h).wrapping_add(b as u32);
        }
        Ok(h.to_be_bytes().to_vec())
    };
}
