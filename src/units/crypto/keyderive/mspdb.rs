use num_bigint::BigInt;
use num_traits::{One, Signed};

use super::Hash;
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

/// An implementation of the PasswordDeriveBytes routine available from the .NET standard library.
///
/// According to documentation, it is an extension of PBKDF1.
#[derive(Default)]
pub struct Mspdb;

impl Unit for Mspdb {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let hash = Hash::from_args(args)?;
        let size = args.int("size")?;
        let mut rounds = args.int("iter")? - BigInt::one();
        let mut seed = data.data.clone();
        seed.extend_from_slice(args.bytes("salt")?);
        while rounds.is_positive() {
            seed = hash.digest(&seed);
            rounds -= 1;
        }
        let seedhash = seed;
        let mut seed = hash.digest(&seedhash);
        let mut counter: u64 = 1;
        while BigInt::from(seed.len()) < size {
            let mut block = counter.to_string().into_bytes();
            block.extend_from_slice(&seedhash);
            seed.extend_from_slice(&hash.digest(&block));
            counter += 1;
        }
        super::from_buffer(args, out, seed)
    }
}
