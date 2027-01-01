//! `pymstr`: extracts string constants from Python-marshaled objects.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::pylib::marshal::Marshal;
use crate::unit::{Out, Unit};

/// Extract string constants from Python-Marshaled objects.
#[derive(Default)]
pub struct PyMStr {
    buffers: bool,
    strings: bool,
}

impl Unit for PyMStr {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        self.buffers = args.flag("buffers");
        self.strings = args.flag("strings");
        if !self.buffers && !self.strings {
            self.buffers = true;
            self.strings = true;
        }
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let mut marshaled = Marshal::new(&data.data, false, None);
        marshaled.object()?;
        if self.buffers {
            for b in marshaled.buffers.iter() {
                out.emit(b.clone());
            }
        }
        if self.strings {
            for s in marshaled.strings.iter() {
                out.emit(s.as_bytes().to_vec());
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.len() >= 4 && crate::id::is_pyc_magic(&data[..4]) {
            Some(true)
        } else {
            None
        }
    }
}
