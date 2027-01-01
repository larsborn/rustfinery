//! Reference:
//! https://docs.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptderivekey

use super::Hash;
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

/// An implementation of the CryptDeriveKey routine available from the Win32 API.
#[derive(Default)]
pub struct Mscdk;

impl Unit for Mscdk {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let hash = Hash::from_args(args)?;
        let seed = hash.digest(&data.data);
        let stream = match hash {
            Hash::Sha224 | Hash::Sha256 | Hash::Sha384 | Hash::Sha512 => seed,
            _ => {
                let mut buffer1 = [0x36u8; 64];
                let mut buffer2 = [0x5Cu8; 64];
                for (k, b) in seed.iter().enumerate() {
                    buffer1[k] ^= b;
                    buffer2[k] ^= b;
                }
                let mut stream = hash.digest(&buffer1);
                stream.extend_from_slice(&hash.digest(&buffer2));
                stream
            }
        };
        super::from_buffer(args, out, stream)
    }
}
