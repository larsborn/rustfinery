//! The Fowler-Noll-Vo (FNV) hash function: `fnv0`, `fnv1`, `fnv1a`.

use num_bigint::{BigInt, BigUint};
use num_traits::{One, ToPrimitive, Zero};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

const SIZES: [u32; 6] = [32, 64, 128, 256, 512, 1024];

/// The prime and the offset basis for a bit size.
fn spec(bits: &BigInt) -> Result<(u32, BigUint, BigUint)> {
    let hex = |text: &str| BigUint::parse_bytes(text.as_bytes(), 16).unwrap();
    let prime = |shift: u32, low: u32| (BigUint::one() << shift) | BigUint::from(low);
    let (prime, basis) = match bits.to_u32() {
        Some(32) => (BigUint::from(0x01000193u32), BigUint::from(0x811c9dc5u32)),
        Some(64) => (BigUint::from(0x00000100_000001b3u64), BigUint::from(0xcbf29ce4_84222325u64)),
        Some(128) => (prime(88, 0x13b), hex("6c62272e07bb014262b821756295c58d")),
        Some(256) => (prime(168, 0x163), hex("dd268dbcaac550362d98c384c4e576ccc8b1536847b6bbb31023b4c8caee0535")),
        Some(512) => (
            prime(344, 0x157),
            hex(concat!(
                "b86db0b1171f4416dca1e50f309990ac",
                "ac87d059c90000000000000000000d21",
                "e948f68a34c192f62ea79bc942dbe7ce",
                "182036415f56e34bac982aac4afe9fd9",
            )),
        ),
        Some(1024) => (
            prime(680, 0x18D),
            hex(concat!(
                "0000000000000000005f7a76758ecc4d",
                "32e56d5a591028b74b29fc4223fdada1",
                "6c3bf34eda3674da9a21d90000000000",
                "00000000000000000000000000000000",
                "00000000000000000000000000000000",
                "0000000000000000000000000004c6d7",
                "eb6e73802734510a555f256cc005ae55",
                "6bde8cc9c6a93b21aff4b16c71ee90b3",
            )),
        ),
        _ => {
            let options: Vec<String> = SIZES.iter().map(|b| b.to_string()).collect();
            return Err(Error::Value(format!(
                "Invalid bit size {}, only the following are supported: {}.",
                bits,
                options.join(", ")
            )));
        }
    };
    Ok((bits.to_u32().unwrap(), prime, basis))
}

#[derive(Clone, Copy)]
enum Version {
    V0,
    V1,
    V1a,
}

fn fnv(version: Version, bits: &BigInt, data: &[u8]) -> Result<Vec<u8>> {
    let (bits, prime, basis) = spec(bits)?;
    let size = (bits / 8) as usize;
    let xor_first = matches!(version, Version::V1a);
    if bits <= 64 {
        // The lower 64 bits of a product depend only on the lower 64 bits of the factors.
        let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
        let prime = prime.to_u64().unwrap();
        let mut h = match version {
            Version::V0 => 0,
            _ => basis.to_u64().unwrap(),
        };
        for &b in data {
            if xor_first {
                h ^= b as u64;
                h = h.wrapping_mul(prime) & mask;
            } else {
                h = h.wrapping_mul(prime) & mask;
                h ^= b as u64;
            }
        }
        return Ok(h.to_be_bytes()[8 - size..].to_vec());
    }
    let mask = (BigUint::one() << bits) - BigUint::one();
    let mut h = match version {
        Version::V0 => BigUint::zero(),
        _ => basis,
    };
    for &b in data {
        if xor_first {
            h ^= BigUint::from(b);
            h = (h * &prime) & &mask;
        } else {
            h = (h * &prime) & &mask;
            h ^= BigUint::from(b);
        }
    }
    let bytes = h.to_bytes_be();
    let mut out = vec![0u8; size - bytes.len()];
    out.extend_from_slice(&bytes);
    Ok(out)
}

fn process(version: Version, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
    let bits = args.int("bits")?;
    super::process(data, args, out, |data| fnv(version, &bits, data))
}

/// The Fowler-Noll-Vo (FNV) hash version 0. A fast non-cryptographic hash function used in hash
/// tables and checksums.
#[derive(Default)]
pub struct Fnv0;

impl Unit for Fnv0 {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        process(Version::V0, data, args, out)
    }
}

/// The Fowler-Noll-Vo (FNV) hash version 1
#[derive(Default)]
pub struct Fnv1;

impl Unit for Fnv1 {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        process(Version::V1, data, args, out)
    }
}

/// The Fowler-Noll-Vo (FNV) hash version 1a
#[derive(Default)]
pub struct Fnv1a;

impl Unit for Fnv1a {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        process(Version::V1a, data, args, out)
    }
}
