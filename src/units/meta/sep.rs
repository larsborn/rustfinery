use std::cell::Cell;
use std::rc::Rc;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::frame::ChunkIter;
use crate::unit::{Out, Shared, Unit};

/// Inserts a separator between chunks; the default separator is a line break.
///
/// The filter looks one chunk ahead: while another chunk follows, `process` appends the
/// separator after the chunk that it is given.
#[derive(Default)]
pub struct Sep {
    /// The separator of the units `sbs` and `sbc`, which take no arguments.
    fixed: Option<&'static [u8]>,
    separate: Rc<Cell<bool>>,
}

impl Sep {
    pub fn space() -> Sep {
        Sep { fixed: Some(b" "), ..Sep::default() }
    }

    pub fn comma() -> Sep {
        Sep { fixed: Some(b","), ..Sep::default() }
    }
}

/// Separates all chunks by a single space character.
pub struct Sbs(Sep);

impl Default for Sbs {
    fn default() -> Sbs {
        Sbs(Sep::space())
    }
}

/// Separates all chunks by a single comma character.
pub struct Sbc(Sep);

impl Default for Sbc {
    fn default() -> Sbc {
        Sbc(Sep::comma())
    }
}

macro_rules! delegate {
    ($ty:ty) => {
        impl Unit for $ty {
            fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
                self.0.process(data, args, out)
            }
            fn filter(&mut self, chunks: ChunkIter, args: &Shared) -> ChunkIter {
                self.0.filter(chunks, args)
            }
        }
    };
}

delegate!(Sbs);
delegate!(Sbc);

impl Unit for Sep {
    fn filter(&mut self, mut chunks: ChunkIter, args: &Shared) -> ChunkIter {
        let separate = self.separate.clone();
        let scoped = self.fixed.is_none() && args.get().flag("scoped");
        let mut current: Option<Chunk> = None;
        let mut started = false;
        let mut done = false;
        Box::new(std::iter::from_fn(move || {
            if done {
                return None;
            }
            if !started {
                started = true;
                match chunks.next() {
                    None => {
                        done = true;
                        return None;
                    }
                    Some(Err(error)) => {
                        done = true;
                        return Some(Err(error));
                    }
                    Some(Ok(chunk)) => current = Some(chunk),
                }
                separate.set(true);
            }
            match chunks.next() {
                Some(Ok(upcoming)) => {
                    let mut chunk = current.replace(upcoming)?;
                    if !scoped && !chunk.view.is_empty() {
                        chunk.view.pop();
                        chunk.view.push(true);
                    }
                    Some(Ok(chunk))
                }
                Some(Err(error)) => {
                    done = true;
                    Some(Err(error))
                }
                None => {
                    separate.set(false);
                    done = true;
                    current.take().map(Ok)
                }
            }
        }))
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        out.pass(data);
        if self.separate.get() {
            match self.fixed {
                Some(separator) => out.emit(separator.to_vec()),
                None => out.emit(args.bytes("separator")?.to_vec()),
            }
        }
        Ok(())
    }
}
