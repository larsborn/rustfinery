//! `pesig`: extracts the digital signatures of a PE file.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::executable::pe::{self, DirectoryType, ParserConfig};
use crate::executable::py_slice;
use crate::unit::{Out, Unit};

/// Extracts the contents of the IMAGE_DIRECTORY_ENTRY_SECURITY entry of a PE file, i.e. the
/// digital signatures in DER format.
#[derive(Default)]
pub struct PeSig;

impl Unit for PeSig {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let view = &data.data;
        let binary = pe::parse(view, &ParserConfig::FAST).ok_or_else(|| Error::Value(String::new()))?;
        let Some(security) = binary.data_directory(DirectoryType::CertificateTable) else {
            return Err(Error::Value("'NoneType' object has no attribute 'rva'".into()));
        };
        let (rva, size) = (security.rva as i128, security.size as i128);
        args.log_info(format!("signature offset: 0x{:08X}", rva));
        args.log_info(format!("signature length: 0x{:08X}", size));
        if rva == 0 || size == 0 {
            return Err(Error::Value("IMAGE_DIRECTORY_ENTRY_SECURITY is corrupt.".into()));
        }
        let sgnoff = rva + 8;
        let sgnend = sgnoff + size;
        let header = py_slice(view, sgnoff - 8, sgnoff);
        if header.len() < 8 {
            return Err(Error::Value("unpack requires a buffer of 8 bytes".into()));
        }
        let length = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as i128;
        let signature = py_slice(view, sgnoff, sgnend).to_vec();
        if signature.len() as i128 + 8 != length {
            return Err(Error::Partial {
                message: format!(
                    "Found {} bytes of signature, but length should be {}.",
                    signature.len() + 8,
                    length
                ),
                partial: signature,
            });
        }
        out.emit(signature);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        crate::id::is_likely_pe(data).then_some(true)
    }
}
