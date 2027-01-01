//! Unit `officecrypt`.
#![cfg(any(not(office_only), office_crypt))]

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::id::{get_microsoft_format, Fmt};
use crate::ole::crypto::OfficeFile;
use crate::unit::{Out, Unit};

/// Decrypt encrypted Microsoft Office documents, including Word, Excel, and PowerPoint.
#[derive(Default)]
pub struct OfficeCrypt;

impl Unit for OfficeCrypt {
    fn handles(&self, data: &[u8]) -> Option<bool> {
        if get_microsoft_format(data) == Some(Fmt::OFFICECRYPT) {
            Some(true)
        } else {
            None
        }
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let password = args.bytes("password")?.to_vec();
        let mut doc = OfficeFile::open(&data.data)?;
        if !doc.is_encrypted()? {
            args.log_warn("the document is not encrypted; returning input");
            out.pass(data);
            return Ok(());
        }
        if !password.is_empty() {
            let password = std::str::from_utf8(&password)
                .map_err(|e| Error::Value(format!("'utf-8' codec can't decode bytes: {}", e)))?;
            doc.load_key(password)?;
        }
        match doc.decrypt() {
            Ok(result) => {
                out.emit(result);
                Ok(())
            }
            Err((error, _)) => Err(error.into()),
        }
    }
}
