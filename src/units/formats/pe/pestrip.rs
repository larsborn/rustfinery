//! `pestrip`: removes the overlay of a PE file.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

use super::overlay::{handles, overlay_size};

/// Removes the overlay of a PE file and returns the main executable.
#[derive(Default)]
pub struct PeStrip;

impl Unit for PeStrip {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let size = overlay_size(&data.data, args)?;
        // `data[size:] = []`
        let keep = size.clamp(0, data.data.len() as i128) as usize;
        data.data.truncate(keep);
        out.pass(data);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        handles(data)
    }
}
