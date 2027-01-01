//! `ifpsstr`: extracts the string constants of compiled Pascal script files (IFPS format).

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::inno::ifps::{IFPSFile, IFPSString};
use crate::unit::{Out, Unit};

/// Extract strings from compiled Pascal script files (IFPS format).
#[derive(Default)]
pub struct IfpsStr;

impl Unit for IfpsStr {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let codec = args.str("codec")?;
        let file = IFPSFile::parse(&data.data, codec, None, None)?;
        for string in file.strings {
            match string {
                IFPSString::Text(s) => out.emit(s.into_bytes()),
                IFPSString::Surrogate(c) => {
                    return Err(Error::Value(format!(
                        "'utf-8' codec can't encode character '\\u{:04x}' in position 0: surrogates not allowed",
                        c
                    )))
                }
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(IFPSFile::MAGIC))
    }
}
