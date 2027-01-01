//! `xtchm`: extracts files from CHM (compiled HTML help) files. The library is in `super::chm`.

use std::rc::Rc;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::extract::{log_info, Item, PathExtractor};

use super::chm::{Chm, MAGIC};

/// Extract files from CHM (Windows Help) files. Compiled HTML Help archives contain HTML,
/// images, and scripts used in Microsoft Help.
#[derive(Default)]
pub struct XtChm;

impl PathExtractor for XtChm {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let chm = Rc::new(Chm::parse(&data.data)?);
        log_info(args, format!("language: {}", chm.header.language_name()));
        log_info(args, format!("codepage: {}", chm.header.codepage().unwrap_or("None")));
        let records: Vec<_> = chm.entries().cloned().collect();
        for record in records {
            if record.length == 0 {
                continue;
            }
            let mut path = record.name.clone();
            if path.starts_with("::DataSpace") {
                continue;
            }
            if path.starts_with("/#") || path.starts_with("/$") {
                path = format!("/$CHM{}", path);
            }
            let chm = chm.clone();
            items.push(Item::lazy(path, move || chm.read(&record)));
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.len() >= 4 && &data[..4] == MAGIC)
    }
}
