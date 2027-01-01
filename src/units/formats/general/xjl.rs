//! `xjl`: extracts all elements of a JSON iterable; a port of `xjl` in
//! `refinery.units.formats.json`.

use std::cell::RefCell;
use std::rc::Rc;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::frame::ChunkIter;
use crate::json::{self, Json};
use crate::unit::{Instance, Out, Shared, Unit};

/// Extract all elements from a JSON iterable as individual outputs. When reversed, the unit
/// collects all chunks in the frame and wraps them as a JSON list.
#[derive(Default)]
pub struct Xjl {
    /// `head.temp`: the decoded chunks of the frame that the filter collected for `reverse`.
    collected: Rc<RefCell<Option<Vec<String>>>>,
}

/// `data | carve_json | libjson.loads`: the carved documents are concatenated and parsed.
fn carved(data: &[u8]) -> Result<Json> {
    let mut carver = Instance::assemble("carve_json", &[] as &[&str])?;
    let outputs = carver.act(Chunk::new(data.to_vec()))?;
    let joined: Vec<u8> = outputs.into_iter().flat_map(|c| c.data).collect();
    json::loads(&joined)
}

impl Unit for Xjl {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let document = match json::loads(&data.data) {
            Ok(document) => document,
            Err(_) => carved(&data.data)?,
        };
        let items: Vec<Json> = match document {
            Json::Object(entries) => entries.into_iter().map(|(_, v)| v).collect(),
            Json::Array(items) => items,
            Json::Str(s) => s.chars().map(|c| Json::Str(c.to_string())).collect(),
            other => return Err(Error::Type(format!("'{}' object is not iterable", other.type_name()))),
        };
        for item in items {
            out.emit(json::dumps(&item, true));
        }
        Ok(())
    }

    fn reverse(&mut self, _data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        // A chunk that did not pass through the filter has no collected data: `temp` is `None`.
        let value = match self.collected.borrow_mut().take() {
            Some(strings) => Json::Array(strings.into_iter().map(Json::Str).collect()),
            None => Json::Null,
        };
        out.emit(json::dumps(&value, false));
        Ok(())
    }

    fn filter(&mut self, mut chunks: ChunkIter, args: &Shared) -> ChunkIter {
        if !args.get().generic.reverse {
            return chunks;
        }
        let collected = self.collected.clone();
        let mut done = false;
        Box::new(std::iter::from_fn(move || {
            if done {
                return None;
            }
            done = true;
            let head = match chunks.next()? {
                Ok(head) => head,
                Err(e) => return Some(Err(e)),
            };
            let mut strings = Vec::new();
            let mut decode = |chunk: &Chunk| -> Result<()> {
                let text = std::str::from_utf8(&chunk.data).map_err(|e| {
                    Error::Value(format!("'utf-8' codec can't decode bytes: {}", e))
                })?;
                strings.push(text.to_string());
                Ok(())
            };
            if let Err(e) = decode(&head) {
                return Some(Err(e));
            }
            for chunk in chunks.by_ref() {
                match chunk {
                    Ok(chunk) => {
                        if let Err(e) = decode(&chunk) {
                            return Some(Err(e));
                        }
                    }
                    Err(e) => return Some(Err(e)),
                }
            }
            *collected.borrow_mut() = Some(strings);
            Some(Ok(head))
        }))
    }
}
