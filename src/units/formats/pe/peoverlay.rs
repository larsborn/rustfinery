//! `peoverlay`: returns the overlay of a PE file.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

use super::overlay::{handles, overlay_size};

/// Return the overlay of a PE file: everything after the size that `get_pe_size` computes.
#[derive(Default)]
pub struct PeOverlay;

impl Unit for PeOverlay {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let size = overlay_size(&data.data, args)?;
        // `data[:size] = []`
        let cut = size.clamp(0, data.data.len() as i128) as usize;
        data.data.drain(..cut);
        out.pass(data);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        handles(data)
    }
}
