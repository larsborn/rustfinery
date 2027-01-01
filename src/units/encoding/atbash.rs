use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

/// Atbash encoding and decoding. Fairly useless in the 21st century, except for picking out crypto
/// nerds.
#[derive(Default)]
pub struct Atbash;

impl Unit for Atbash {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        for letter in data.data.iter_mut() {
            if letter.is_ascii_uppercase() {
                *letter = b'Z' - (*letter - b'A');
            } else if letter.is_ascii_lowercase() {
                *letter = b'z' - (*letter - b'a');
            }
        }
        out.pass(data);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        self.process(data, args, out)
    }
}
