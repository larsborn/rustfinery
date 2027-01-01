//! `xtcab`: extracts files from Microsoft CAB (cabinet) archives.
//!
//! Multi-volume archives can be extracted if all required disks are present as chunks within
//! the current frame: the filter of the unit gathers the disks of a cabinet set into the chunk
//! of its first disk. The reference stores the gathered cabinet in the attribute `temp` of that
//! chunk; here it is kept by the identifier of the chunk.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{archive, extract, log_info, Item, PathExtractor};
use crate::frame::ChunkIter;
use crate::unit::{Out, Shared, Unit};

use super::cab::{Cabinet, CheckError, MAGIC};

/// The cabinets that the filter gathered, by the identifier of the chunk that carries them.
type Gathered = Rc<RefCell<HashMap<u64, Cabinet>>>;

/// Extract files from Microsoft CAB (cabinet) archives.
#[derive(Default)]
pub struct XtCab {
    temp: Gathered,
}

fn handles(data: &[u8]) -> bool {
    data.starts_with(MAGIC)
}

/// The unit for one chunk, with the cabinet that the filter gathered for it. Without one, it
/// extracts the single cabinet in the chunk; this is what `xt` uses.
#[derive(Default)]
pub struct Unpacker {
    cabinet: Option<Cabinet>,
}

impl PathExtractor for Unpacker {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let cabinet = match self.cabinet.take() {
            Some(cabinet) => cabinet,
            None => {
                let mut cabinet = Cabinet::default();
                cabinet.append(Rc::new(data.data.clone()))?;
                cabinet
            }
        };
        match cabinet.check() {
            Ok(()) => {}
            Err(CheckError::Mismatch(message)) => log_info(args, message),
            // `CabVolumeMissing` is a `LookupError`, which the unit does not catch.
            Err(CheckError::Missing(message)) => return Err(Error::Key(message)),
        }
        let disks = cabinet.len();
        let sets = cabinet.process()?;
        let one = sets.len() == 1;
        // The plural depends on the number of cabinet sets, as in the reference.
        log_info(args, format!("processing CAB with {} disk{}", disks, if one { "" } else { "s" }));
        for (id, files) in sets {
            for file in files {
                let path = if one { file.name.clone() } else { format!("CAB{:04X}/{}", id, file.name) };
                items.push(archive::pack_lazy(args, path, file.timestamp, file.extractor())?);
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(handles(data))
    }
}

impl Unit for XtCab {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let cabinet = self.temp.borrow_mut().remove(&data.id);
        extract(&mut Unpacker { cabinet }, data, args, out)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(handles(data))
    }

    fn filter(&mut self, mut chunks: ChunkIter, _args: &Shared) -> ChunkIter {
        let temp = self.temp.clone();
        // The chunk that receives the cabinet, which is kept in `temp` while disks are added.
        let mut boxed: Option<Chunk> = None;
        let mut pending: Option<Error> = None;
        let mut done = false;
        Box::new(std::iter::from_fn(move || {
            if let Some(error) = pending.take() {
                return Some(Err(error));
            }
            if done {
                return None;
            }
            loop {
                match chunks.next() {
                    None => {
                        done = true;
                        return boxed.take().map(Ok);
                    }
                    Some(Err(error)) => {
                        done = true;
                        return Some(Err(error));
                    }
                    Some(Ok(chunk)) => {
                        if !handles(&chunk.data) {
                            return Some(Ok(chunk));
                        }
                        let mut ready = None;
                        if let Some(current) = &boxed {
                            let more = match temp.borrow().get(&current.id) {
                                Some(cabinet) => cabinet.needs_more_disks(),
                                None => Ok(true),
                            };
                            match more {
                                Ok(true) => {}
                                Ok(false) => ready = boxed.take(),
                                Err(error) => {
                                    done = true;
                                    return Some(Err(error));
                                }
                            }
                        }
                        let id = match &boxed {
                            Some(current) => current.id,
                            None => {
                                temp.borrow_mut().insert(chunk.id, Cabinet::default());
                                chunk.id
                            }
                        };
                        let appended = match temp.borrow_mut().get_mut(&id) {
                            Some(cabinet) => cabinet.append(Rc::new(chunk.data.clone())),
                            None => Ok(()),
                        };
                        if let Err(error) = appended {
                            done = true;
                            // The reference yields the finished chunk before it fails.
                            if let Some(ready) = ready {
                                pending = Some(error);
                                return Some(Ok(ready));
                            }
                            return Some(Err(error));
                        }
                        if boxed.is_none() {
                            boxed = Some(chunk);
                        }
                        if let Some(ready) = ready {
                            return Some(Ok(ready));
                        }
                    }
                }
            }
        }))
    }
}
