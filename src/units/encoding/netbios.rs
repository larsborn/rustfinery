use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

/// Encodes and decodes strings using the same algorithm that is used for NetBIOS labels.
///
/// Each byte 0xUL is encoded as two bytes, which are the sum of 0xU and 0xL with an offset
/// character, respectively. The default offset is the capital letter A.
#[derive(Default)]
pub struct Netbios;

fn key(args: &Args) -> Result<i32> {
    match args.bytes("key")? {
        [key] => Ok(*key as i32),
        _ => Err(Error::Value("The key must be a binary string of length exactly 1".into())),
    }
}

impl Unit for Netbios {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        // A key that depends on the data can only be checked when the data is there.
        if args.get("key").pending() {
            return Ok(());
        }
        key(args).map(|_| ())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let key = key(args)?;
        let mut result = Vec::with_capacity(data.data.len() / 2);
        for pair in data.data.chunks_exact(2) {
            let hi = pair[0] as i32 - key;
            let lo = pair[1] as i32 - key;
            if !(0..16).contains(&hi) || !(0..16).contains(&lo) {
                return Err(Error::Value(format!("Invalid character encoding detected: hi={:X}, lo={:X}.", hi, lo)));
            }
            result.push((hi << 4 | lo) as u8);
        }
        out.emit(result);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let key = key(args)?;
        let mut result = Vec::with_capacity(data.data.len() * 2);
        for byte in &data.data {
            for nibble in [byte >> 4, byte & 15] {
                let value = nibble as i32 + key;
                if value > 255 {
                    return Err(Error::Value("byte must be in range(0, 256)".into()));
                }
                result.push(value as u8);
            }
        }
        out.emit(result);
        Ok(())
    }
}
