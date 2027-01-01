//! Units of the group `crypto.keyderive`.
//!
//! These are mostly meant to be used as modifiers for multibin expressions that can be passed
//! as key arguments to the cipher units.

use digest::Digest;
use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};

use crate::args::{Arg, Args};
use crate::error::{Error, Result};
use crate::unit::Out;

pub mod argon2;
mod des;
pub mod deskd;
pub mod hkdf;
pub mod hmac;
pub mod kblob;
mod mscrypto_tables;
pub mod mscdk;
pub mod mspdb;
pub mod pbkdf1;
pub mod pbkdf2;
pub mod scrypt;
pub mod unixcrypt;
mod unixcrypt_tables;

/// The hash algorithms that key derivation units can be based on: the enumeration `HASH`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hash {
    Md2,
    Md4,
    Md5,
    Sha1,
    Sha256,
    Sha512,
    Sha224,
    Sha384,
}

impl Hash {
    /// The hash algorithm that the argument `hash` of a unit selects.
    pub(crate) fn from_args(args: &Args) -> Result<Hash> {
        let name = match args.get("hash") {
            Arg::None => return Ok(Hash::Sha1),
            Arg::Str(name) => name.to_lowercase(),
            other => return Err(Error::Critical(format!("invalid hash algorithm: {:?}", other))),
        };
        Ok(match name.as_str() {
            "md2" => Hash::Md2,
            "md4" => Hash::Md4,
            "md5" => Hash::Md5,
            "sha1" | "sha" => Hash::Sha1,
            "sha256" => Hash::Sha256,
            "sha512" => Hash::Sha512,
            "sha224" => Hash::Sha224,
            "sha384" => Hash::Sha384,
            _ => return Err(Error::Value(format!("invalid hash algorithm: {}", name))),
        })
    }

    /// The name of the member of the enumeration `HASH`.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Hash::Md2 => "MD2",
            Hash::Md4 => "MD4",
            Hash::Md5 => "MD5",
            Hash::Sha1 => "SHA1",
            Hash::Sha256 => "SHA256",
            Hash::Sha512 => "SHA512",
            Hash::Sha224 => "SHA224",
            Hash::Sha384 => "SHA384",
        }
    }

    pub(crate) fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Hash::Md2 => md2::Md2::digest(data).to_vec(),
            Hash::Md4 => md4::Md4::digest(data).to_vec(),
            Hash::Md5 => md5::Md5::digest(data).to_vec(),
            Hash::Sha1 => sha1::Sha1::digest(data).to_vec(),
            Hash::Sha256 => sha2::Sha256::digest(data).to_vec(),
            Hash::Sha512 => sha2::Sha512::digest(data).to_vec(),
            Hash::Sha224 => sha2::Sha224::digest(data).to_vec(),
            Hash::Sha384 => sha2::Sha384::digest(data).to_vec(),
        }
    }

    pub(crate) fn digest_size(self) -> usize {
        match self {
            Hash::Md2 | Hash::Md4 | Hash::Md5 => 16,
            Hash::Sha1 => 20,
            Hash::Sha224 => 28,
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    pub(crate) fn block_size(self) -> usize {
        match self {
            Hash::Md2 => 16,
            Hash::Md4 | Hash::Md5 | Hash::Sha1 | Hash::Sha224 | Hash::Sha256 => 64,
            Hash::Sha384 | Hash::Sha512 => 128,
        }
    }

    /// A keyed hasher for many messages under the same key.
    pub(crate) fn hmac_key(self, key: &[u8]) -> Hmac {
        let size = self.block_size();
        let mut block = if key.len() <= size { key.to_vec() } else { self.digest(key) };
        block.resize(size, 0);
        Hmac {
            hash: self,
            inner: block.iter().map(|b| b ^ 0x36).collect(),
            outer: block.iter().map(|b| b ^ 0x5C).collect(),
        }
    }

    pub(crate) fn hmac(self, key: &[u8], message: &[u8]) -> Vec<u8> {
        self.hmac_key(key).digest(message)
    }
}

/// HMAC with a fixed key.
pub(crate) struct Hmac {
    hash: Hash,
    inner: Vec<u8>,
    outer: Vec<u8>,
}

impl Hmac {
    pub(crate) fn digest(&self, message: &[u8]) -> Vec<u8> {
        let mut inner = self.inner.clone();
        inner.extend_from_slice(message);
        let mut outer = self.outer.clone();
        outer.extend_from_slice(&self.hash.digest(&inner));
        self.hash.digest(&outer)
    }
}

fn partial(args: &Args, requested: &BigInt, buffer: Vec<u8>) -> Error {
    let hash = Hash::from_args(args).map(Hash::name).unwrap_or("SHA1");
    Error::Partial {
        message: format!(
            "Requested {} bytes, but given HASH.{}, {} can only produce {} bytes.",
            requested,
            hash,
            args.interface.name,
            buffer.len()
        ),
        partial: buffer,
    }
}

/// The end of `KeyDerivation.process` for a unit whose key stream is generated on demand: the
/// function is asked for the requested number of bytes and returns fewer if it runs dry.
pub(crate) fn from_generator(args: &Args, out: &mut Out, generate: impl FnOnce(usize) -> Result<Vec<u8>>) -> Result<()> {
    let requested = args.int("size")?;
    let count = match requested.to_usize() {
        Some(count) if count <= isize::MAX as usize => count,
        _ => {
            return Err(Error::Value(
                "Stop argument for islice() must be None or an integer: 0 <= x <= sys.maxsize.".into(),
            ))
        }
    };
    let mut buffer = generate(count)?;
    if buffer.len() < count {
        return Err(partial(args, &requested, buffer));
    }
    buffer.truncate(count);
    out.emit(buffer);
    Ok(())
}

/// The end of `KeyDerivation.process` for a unit whose key stream is a byte string.
pub(crate) fn from_buffer(args: &Args, out: &mut Out, mut buffer: Vec<u8>) -> Result<()> {
    if buffer.is_empty() {
        // An empty buffer counts as no buffer, and it is then read like a generator.
        return from_generator(args, out, |_| Ok(buffer));
    }
    let requested = args.int("size")?;
    if BigInt::from(buffer.len()) < requested {
        return Err(partial(args, &requested, buffer));
    }
    // The result is the slice `buffer[:size]`, and a negative size counts from the end.
    let end = if requested.is_negative() {
        let cut = (-&requested).to_usize().unwrap_or(usize::MAX);
        buffer.len().saturating_sub(cut)
    } else if requested.is_zero() {
        0
    } else {
        requested.to_usize().unwrap_or(buffer.len())
    };
    buffer.truncate(end);
    out.emit(buffer);
    Ok(())
}

crate::units::unit_entries! {
    "argon2" => argon2::Argon2,
    "deskd" => deskd::Deskd,
    "hkdf" => hkdf::Hkdf,
    "hmac" => hmac::HmacUnit,
    "kblob" => kblob::Kblob,
    "mscdk" => mscdk::Mscdk,
    "mspdb" => mspdb::Mspdb,
    "pbkdf1" => pbkdf1::Pbkdf1,
    "pbkdf2" => pbkdf2::Pbkdf2,
    "scrypt" => scrypt::Scrypt,
    "ucrypt" => unixcrypt::Ucrypt,
}
