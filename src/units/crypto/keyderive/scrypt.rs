use num_traits::ToPrimitive;

use super::pbkdf2::pbkdf2;
use super::Hash;
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

/// The default memory limit of OpenSSL, which the reference implementation computes with.
const SCRYPT_MAX_MEM: u128 = 1024 * 1024 * 32;
const SCRYPT_PR_MAX: u128 = (1 << 30) - 1;

fn salsa20_8(block: &mut [u32; 16]) {
    let mut x = *block;
    macro_rules! quarter {
        ($a:expr, $b:expr, $c:expr, $d:expr) => {
            x[$b] ^= x[$a].wrapping_add(x[$d]).rotate_left(7);
            x[$c] ^= x[$b].wrapping_add(x[$a]).rotate_left(9);
            x[$d] ^= x[$c].wrapping_add(x[$b]).rotate_left(13);
            x[$a] ^= x[$d].wrapping_add(x[$c]).rotate_left(18);
        };
    }
    for _ in 0..4 {
        quarter!(0, 4, 8, 12);
        quarter!(5, 9, 13, 1);
        quarter!(10, 14, 2, 6);
        quarter!(15, 3, 7, 11);
        quarter!(0, 1, 2, 3);
        quarter!(5, 6, 7, 4);
        quarter!(10, 11, 8, 9);
        quarter!(15, 12, 13, 14);
    }
    for (word, mixed) in block.iter_mut().zip(x.iter()) {
        *word = word.wrapping_add(*mixed);
    }
}

/// Mixes the 2r blocks of 16 words in `input` into `output`.
fn block_mix(input: &[u32], output: &mut [u32], r: usize) {
    let mut x = [0u32; 16];
    x.copy_from_slice(&input[(2 * r - 1) * 16..]);
    for (index, block) in input.chunks_exact(16).enumerate() {
        for (a, b) in x.iter_mut().zip(block.iter()) {
            *a ^= b;
        }
        salsa20_8(&mut x);
        let target = if index % 2 == 0 { index / 2 } else { r + index / 2 };
        output[target * 16..target * 16 + 16].copy_from_slice(&x);
    }
}

fn ro_mix(block: &mut [u8], r: usize, n: usize) {
    let words = 32 * r;
    let mut x: Vec<u32> = block.chunks_exact(4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).collect();
    let mut y = vec![0u32; words];
    let mut v = vec![0u32; words * n];
    for row in v.chunks_exact_mut(words) {
        row.copy_from_slice(&x);
        block_mix(&x, &mut y, r);
        std::mem::swap(&mut x, &mut y);
    }
    for _ in 0..n {
        let last = &x[words - 16..];
        let integer = (last[0] as u64) | ((last[1] as u64) << 32);
        let j = (integer % n as u64) as usize;
        for (a, b) in x.iter_mut().zip(v[j * words..(j + 1) * words].iter()) {
            *a ^= b;
        }
        block_mix(&x, &mut y, r);
        std::mem::swap(&mut x, &mut y);
    }
    for (bytes, word) in block.chunks_exact_mut(4).zip(x.iter()) {
        bytes.copy_from_slice(&word.to_le_bytes());
    }
}

/// Implements scrypt-based key derivation as specified in RFC 7914.
///
/// scrypt is a memory-hard password-based key derivation function designed by Colin Percival. It
/// is intentionally slow and memory-intensive, making brute-force attacks expensive. The cost is
/// controlled by three parameters: N (CPU/memory cost, must be a power of 2), R (block size), and
/// P (parallelism). scrypt is used in cryptocurrency mining (Litecoin, Dogecoin), disk encryption
/// tools, and for password hashing.
#[derive(Default)]
pub struct Scrypt;

impl Unit for Scrypt {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let salt = args.bytes("salt")?;
        // The checks follow `hashlib.scrypt` and the function of OpenSSL that it calls.
        let unsigned = |name: &str, letter: &str| -> Result<u128> {
            args.int(name)?
                .to_u32()
                .map(|value| value as u128)
                .ok_or_else(|| Error::Type(format!("{} is required and must be an unsigned int", letter)))
        };
        let n = unsigned("memorycost", "n")?;
        if n < 2 || n & (n - 1) != 0 {
            return Err(Error::Value("n must be a power of 2.".into()));
        }
        let r = unsigned("blocksize", "r")?;
        let p = unsigned("parallelism", "p")?;
        let size = match args.int("size")?.to_usize() {
            Some(size) if size >= 1 && size <= i32::MAX as usize => size,
            _ => return Err(Error::Value("dklen must be greater than 0 and smaller than 2147483647".into())),
        };
        let invalid = || Error::Value("Invalid parameter combination for n, r, p, maxmem.".into());
        if r == 0 || p == 0 {
            return Err(invalid());
        }
        if p > SCRYPT_PR_MAX / r {
            return Err(invalid());
        }
        if 16 * r <= 63 && n >= 1u128 << (16 * r) {
            return Err(invalid());
        }
        let block_length = p * 128 * r;
        if block_length > i32::MAX as u128 {
            return Err(invalid());
        }
        let memory_length = 128 * r * (n + 2);
        if block_length + memory_length > SCRYPT_MAX_MEM {
            return Err(Error::Value("[digital envelope routines] memory limit exceeded".into()));
        }
        let (n, r, p) = (n as usize, r as usize, p as usize);
        let one = num_bigint::BigInt::from(1);
        let mut blocks = pbkdf2(Hash::Sha256, &data.data, salt, &one, p * 128 * r);
        blocks.truncate(p * 128 * r);
        for block in blocks.chunks_exact_mut(128 * r) {
            ro_mix(block, r, n);
        }
        let mut key = pbkdf2(Hash::Sha256, &data.data, &blocks, &one, size);
        key.truncate(size);
        out.emit(key);
        Ok(())
    }
}
