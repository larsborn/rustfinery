use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

/// Generates the exact output that was received as input.
#[derive(Default)]
pub struct Nop;

impl Unit for Nop {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.pass(data);
        Ok(())
    }
}
