use super::mscrypto_tables::{ALGORITHMS, TYPES};
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value::Value;

const SIMPLEBLOB: u8 = 0x1;
const PUBLICKEYBLOB: u8 = 0x6;
const PRIVATEKEYBLOB: u8 = 0x7;
const PLAINTEXTKEYBLOB: u8 = 0x8;
const PUBLICKEYBLOBEX: u8 = 0xA;

const CALG_RSA_KEYX: u32 = 0x0000a400;
const CALG_RSA_SIGN: u32 = 0x00002400;

fn eof(size: usize, rest: &[u8]) -> Error {
    Error::Value(format!("Unexpected end of buffer; attempted to read {} bytes, but got only {}.", size, rest.len()))
}

/// Extracts a key from a Microsoft Crypto API BLOB structure.
#[derive(Default)]
pub struct Kblob;

impl Unit for Kblob {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let data = &data.data;
        if data.len() < 8 {
            return Err(eof(8, data));
        }
        let (header, body) = data.split_at(8);
        let kind = header[0];
        let algorithm = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        let kind_name = TYPES
            .iter()
            .find(|(value, _)| *value == kind)
            .map(|(_, name)| *name)
            .ok_or_else(|| Error::Value(format!("{} is not a valid TYPES", kind)))?;
        let algorithm_name = ALGORITHMS
            .iter()
            .find(|(value, _)| *value == algorithm)
            .map(|(_, name)| *name)
            .ok_or_else(|| Error::Value(format!("{} is not a valid ALGORITHMS", algorithm)))?;
        // Reading the key itself is lenient in the reference: a key that is cut short is
        // returned as far as it is there.
        let key = match kind {
            PLAINTEXTKEYBLOB => {
                if body.len() < 4 {
                    return Err(eof(4, body));
                }
                let size = u32::from_le_bytes([body[0], body[1], body[2], body[3]]) as usize;
                let rest = &body[4..];
                &rest[..size.min(rest.len())]
            }
            SIMPLEBLOB => {
                let magic = &body[..body.len().min(4)];
                if magic != b"\0\xA4\0\0" {
                    let shown: Vec<String> = magic.iter().map(|b| format!("{:02X}", b)).collect();
                    return Err(Error::Value(format!("Invalid magic bytes: {}", shown.join(":"))));
                }
                let rest = &body[4..];
                &rest[..rest.len().min(0x100)]
            }
            PUBLICKEYBLOB | PRIVATEKEYBLOB | PUBLICKEYBLOBEX => {
                if algorithm != CALG_RSA_KEYX && algorithm != CALG_RSA_SIGN {
                    return Err(Error::Value(format!("Unknown algorithm for {}: {}", kind_name, algorithm_name)));
                }
                // The reference parses public and private keys, but then fails to convert any
                // of them to a byte string.
                return Err(Error::Value(format!("unable to derive key from {}", kind_name)));
            }
            _ => return Err(Error::Value(format!("Unsupported type: {}", kind_name))),
        };
        out.emit_labelled(
            key.to_vec(),
            [
                ("type", Value::Bytes(kind_name.as_bytes().to_vec())),
                ("algorithm", Value::Bytes(algorithm_name.as_bytes().to_vec())),
            ],
        );
        Ok(())
    }
}
