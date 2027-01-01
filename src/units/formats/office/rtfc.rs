//! Unit `rtfc`.
#![cfg(any(not(office_only), office_rtf))]

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::ole::rtfc;
use crate::unit::{Out, Unit};

/// Implements the RTF compression format. This compression algorithm is used, for example, to
/// compress RTF data in Outlook messages.
#[derive(Default)]
pub struct Rtfc;

impl Unit for Rtfc {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(rtfc::decompress(&data.data)?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(rtfc::compress(&data.data, true));
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.len() >= 12 && &data[8..12] == rtfc::COMPRESSED {
            Some(true)
        } else {
            None
        }
    }
}
