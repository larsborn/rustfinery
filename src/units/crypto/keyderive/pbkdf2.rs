use num_bigint::BigInt;
use num_traits::{One, Signed};

use super::Hash;
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

/// The first `count` bytes of the PBKDF2 key stream; `rounds` below 1 count as 1.
pub(crate) fn pbkdf2(hash: Hash, password: &[u8], salt: &[u8], rounds: &BigInt, count: usize) -> Vec<u8> {
    let hmac = hash.hmac_key(password);
    let mut stream = Vec::with_capacity(count + hash.digest_size());
    let mut block: u32 = 1;
    while stream.len() < count {
        let mut message = salt.to_vec();
        message.extend_from_slice(&block.to_be_bytes());
        let mut d = hmac.digest(&message);
        let mut t = d.clone();
        let mut remaining = rounds - BigInt::one();
        while remaining.is_positive() {
            d = hmac.digest(&d);
            for (a, b) in t.iter_mut().zip(d.iter()) {
                *a ^= b;
            }
            remaining -= 1;
        }
        stream.extend_from_slice(&t);
        block = block.wrapping_add(1);
    }
    stream
}

/// PBKDF2 Key derivation. This is implemented as Rfc2898DeriveBytes in .NET binaries.
#[derive(Default)]
pub struct Pbkdf2;

impl Unit for Pbkdf2 {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let hash = Hash::from_args(args)?;
        let salt = args.bytes("salt")?;
        let rounds = args.int("iter")?;
        super::from_generator(args, out, |count| Ok(pbkdf2(hash, &data.data, salt, &rounds, count)))
    }
}
