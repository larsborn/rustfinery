use super::Hash;
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

/// HKDF key derivation as specified in RFC 5869. An extract-and-expand key derivation function used
/// in TLS 1.3 and many modern protocols.
#[derive(Default)]
pub struct Hkdf;

impl Unit for Hkdf {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let hash = Hash::from_args(args)?;
        let salt = args.bytes("salt")?;
        super::from_generator(args, out, |count| {
            let mut stream = Vec::new();
            if count == 0 {
                return Ok(stream);
            }
            let expand = hash.hmac_key(&hash.hmac(salt, &data.data));
            let mut previous = vec![0u8];
            for counter in 1..=255u8 {
                *previous.last_mut().unwrap() = counter;
                let block = expand.digest(&previous);
                stream.extend_from_slice(&block);
                if stream.len() >= count {
                    break;
                }
                previous.splice(..previous.len() - 1, block);
            }
            Ok(stream)
        })
    }
}
