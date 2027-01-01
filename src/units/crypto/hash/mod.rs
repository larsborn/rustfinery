//! Units of the group `crypto.hash`.

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::Out;

pub mod checksums;
pub mod cryptographic;
pub mod fnv;
pub mod imphash;
pub mod maru;
pub mod murmur;
pub mod password_hashes;
pub mod xxhash;

/// The `process` method of `HashUnit`: applies the algorithm `reps` times to its own output
/// and optionally encodes the result as hexadecimal text.
pub(crate) fn run(
    data: &mut Chunk,
    out: &mut Out,
    reps: &BigInt,
    text: bool,
    algorithm: impl Fn(&[u8]) -> Result<Vec<u8>>,
) -> Result<()> {
    let reps = if reps.is_negative() { 0 } else { reps.to_u64().unwrap_or(u64::MAX) };
    if reps == 0 {
        // Without any repetition, the reference returns the input chunk itself.
        if text {
            out.emit(hex(&data.data));
        } else {
            out.pass(data);
        }
        return Ok(());
    }
    let mut digest = algorithm(&data.data)?;
    for _ in 1..reps {
        digest = algorithm(&digest)?;
    }
    if text {
        digest = hex(&digest);
    }
    out.emit(digest);
    Ok(())
}

/// The `process` method of a hash unit that has the standard options `reps` and `text`.
pub(crate) fn process(
    data: &mut Chunk,
    args: &Args,
    out: &mut Out,
    algorithm: impl Fn(&[u8]) -> Result<Vec<u8>>,
) -> Result<()> {
    run(data, out, &args.int("reps")?, args.flag("text"), algorithm)
}

pub(crate) fn hex(data: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(data.len() * 2);
    for b in data {
        out.push(DIGITS[(b >> 4) as usize]);
        out.push(DIGITS[(b & 15) as usize]);
    }
    out
}

/// The lowest 64 bits of the two's complement representation of an integer.
pub(crate) fn wrap_u64(value: &BigInt) -> u64 {
    wrap_u128(value) as u64
}

/// The lowest 128 bits of the two's complement representation of an integer.
pub(crate) fn wrap_u128(value: &BigInt) -> u128 {
    let (sign, digits) = value.to_u64_digits();
    let lo = digits.first().copied().unwrap_or(0) as u128;
    let hi = digits.get(1).copied().unwrap_or(0) as u128;
    let magnitude = lo | (hi << 64);
    match sign {
        num_bigint::Sign::Minus => magnitude.wrapping_neg(),
        _ => magnitude,
    }
}

/// Declares hash units that have only the standard options: each is a function from the input
/// to its digest.
macro_rules! hash_units {
    ($($(#[$doc:meta])* $ty:ident => $algorithm:expr;)*) => {
        $(
            $(#[$doc])*
            #[derive(Default)]
            pub struct $ty;

            impl $crate::unit::Unit for $ty {
                fn process(
                    &mut self,
                    data: &mut $crate::chunk::Chunk,
                    args: &$crate::args::Args,
                    out: &mut $crate::unit::Out,
                ) -> $crate::error::Result<()> {
                    $crate::units::crypto::hash::process(data, args, out, $algorithm)
                }
            }
        )*
    };
}
pub(crate) use hash_units;

crate::units::unit_entries! {
    "adler32" => checksums::Adler32,
    "blake2b" => cryptographic::Blake2b,
    "blake2s" => cryptographic::Blake2s,
    "crc32" => checksums::Crc32,
    "djb2" => checksums::Djb2,
    "fnv0" => fnv::Fnv0,
    "fnv1" => fnv::Fnv1,
    "fnv1a" => fnv::Fnv1a,
    "imphash" => imphash::ImpHash,
    "keccak" => cryptographic::Keccak,
    "m2h" => murmur::M2h,
    "m2h64a" => murmur::M2h64a,
    "m2h64b" => murmur::M2h64b,
    "m2ha" => murmur::M2ha,
    "m3h" => murmur::M3h,
    "m3h32" => murmur::M3h32,
    "m3h64" => murmur::M3h64,
    "maru" => maru::Maru,
    "md2" => cryptographic::Md2,
    "md4" => cryptographic::Md4,
    "md5" => cryptographic::Md5,
    "ntlm" => password_hashes::Ntlm,
    "ripemd128" => cryptographic::Ripemd128,
    "ripemd160" => cryptographic::Ripemd160,
    "sha1" => cryptographic::Sha1,
    "sha224" => cryptographic::Sha224,
    "sha256" => cryptographic::Sha256,
    "sha384" => cryptographic::Sha384,
    "sha3_224" => cryptographic::Sha3_224,
    "sha3_256" => cryptographic::Sha3_256,
    "sha3_384" => cryptographic::Sha3_384,
    "sha3_512" => cryptographic::Sha3_512,
    "sha512" => cryptographic::Sha512,
    "shake128" => cryptographic::Shake128,
    "shake256" => cryptographic::Shake256,
    "sm3" => cryptographic::Sm3,
    "xxh" => xxhash::Xxh,
}
