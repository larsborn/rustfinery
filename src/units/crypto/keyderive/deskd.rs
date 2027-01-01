use super::des::Des;
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

/// Sets the lowest bit of every byte so that the byte has an odd number of bits set.
fn des_set_odd_parity(key: &mut [u8; 8]) {
    for byte in key.iter_mut() {
        let upper = *byte & 0xFE;
        *byte = upper | (upper.count_ones() as u8 + 1) % 2;
    }
}

/// OpenSSL's `DES_string_to_key`.
pub(crate) fn string_to_key(password: &[u8]) -> [u8; 8] {
    let mut key = [0u8; 8];
    for (i, &p) in password.iter().enumerate() {
        if i % 16 < 8 {
            key[i % 8] ^= p << 1;
        } else {
            key[7 - (i % 8)] ^= p.reverse_bits();
        }
    }
    des_set_odd_parity(&mut key);
    if !password.is_empty() {
        let des = Des::new(&key);
        for block in password.chunks(8) {
            let mut padded = [0u8; 8];
            padded[..block.len()].copy_from_slice(block);
            for (a, b) in padded.iter_mut().zip(key.iter()) {
                *a ^= b;
            }
            key = des.encrypt(&padded);
        }
        des_set_odd_parity(&mut key);
    }
    key
}

/// DES key derivation, compatible with OpenSSL's `DES_string_to_key`.
///
/// Converts a string to an 8 byte DES key with odd byte parity, per FIPS specification. This is
/// not a modern key derivation function.
#[derive(Default)]
pub struct Deskd;

impl Unit for Deskd {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        super::from_buffer(args, out, string_to_key(&data.data).to_vec())
    }
}
