use num_bigint::BigInt;
use num_traits::{One, Signed};

use super::Hash;
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

/// PBKDF1 key derivation as specified in RFC 2898. A password-based key derivation function using
/// iterated hashing, predecessor to PBKDF2.
#[derive(Default)]
pub struct Pbkdf1;

impl Unit for Pbkdf1 {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let hash = Hash::from_args(args)?;
        let salt = args.bytes("salt")?;
        let text = std::str::from_utf8(&data.data).map_err(|e| {
            Error::Value(format!(
                "'utf-8' codec can't decode byte 0x{:02x} in position {}: invalid start byte",
                data.data[e.valid_up_to()],
                e.valid_up_to()
            ))
        })?;
        // The reference decodes the password as UTF-8 and hands the string to a library that
        // encodes it as Latin-1: a password with characters beyond U+00FF is rejected, and
        // other non-ASCII characters change their encoding; see PYTHON_BUGS.md.
        let mut password = Vec::with_capacity(text.len());
        for (position, character) in text.chars().enumerate() {
            let code = character as u32;
            if code > 0xFF {
                return Err(Error::Value(format!(
                    "'latin-1' codec can't encode character '\\u{:04x}' in position {}: ordinal not in range(256)",
                    code, position
                )));
            }
            password.push(code as u8);
        }
        password.extend_from_slice(salt);
        let mut digest = hash.digest(&password);
        if salt.len() != 8 {
            return Err(Error::Value(format!("Salt is not 8 bytes long ({} bytes instead).", salt.len())));
        }
        let mut rounds = args.int("iter")? - BigInt::one();
        while rounds.is_positive() {
            digest = hash.digest(&digest);
            rounds -= 1;
        }
        super::from_buffer(args, out, digest)
    }
}
