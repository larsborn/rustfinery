//! Unit `xtone`.
#![cfg(any(not(office_only), office_one))]
//!
//! Extracts embedded files from OneNote sections. The parsing is a port of the parts of the
//! third-party package pyOneNote that the unit relies on, see `crate::ole::onenote`.
//!
//! The unit does not use the blanket implementation for path extractors: a file that pyOneNote
//! only knows by its declaration has the string `''` as its content, and in Python the unit then
//! fails with a `TypeError` when it turns the item into a chunk, rather than skipping the item.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{path_variable, selection, Item, Join};
use crate::ole::onenote::{OneDocument, ONE_GUID_BYTES};
use crate::unit::{Out, Unit};
use crate::value::Value;

/// Extract embedded files from Microsoft OneNote documents.
#[derive(Default)]
pub struct XtOne;

impl Unit for XtOne {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let document = OneDocument::new(&data.data)?;
        let files = document.get_files()?;
        let mut items: Vec<Item> = Vec::with_capacity(files.len());
        let mut textual: Vec<bool> = Vec::with_capacity(files.len());
        for file in files {
            let path = format!("{}{}", file.guid, file.extension);
            textual.push(file.content.is_none());
            items.push(Item::new(path, file.content.unwrap_or_default()));
        }
        let metavar = path_variable(args)?;
        let selected = selection(&mut items, data, args, &metavar, None, Join::Below)?;
        let list = args.flag("list");
        let drop = args.flag("drop_path");
        for index in selected {
            let item = &mut items[index];
            if !list {
                if textual[index] {
                    return Err(Error::Type("string argument without an encoding".into()));
                }
                if !drop {
                    let path = item.path.clone();
                    item.set(metavar.clone(), Value::Str(path));
                }
            }
            item.check()?;
            let bytes = if list { item.path.as_bytes().to_vec() } else { item.get_data()?.to_vec() };
            let mut chunk = Chunk::new(bytes);
            for (name, value) in &item.meta {
                chunk.meta.set(name, value.clone());
            }
            out.emit_chunk(chunk);
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(crate::structures::find(data, &ONE_GUID_BYTES, 0).is_some())
    }
}
