//! `xtace`: extracts files from an ACE archive.

use std::cell::RefCell;
use std::rc::Rc;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::extract::date::DateTime;
use crate::extract::{archive, Item, PathExtractor};
use crate::value::Value;

use super::ace::Archive;

/// Extract files from an ACE archive.
#[derive(Default)]
pub struct XtAce;

impl PathExtractor for XtAce {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let archive = Archive::open(&data.data)?;
        let password = args.opt_bytes("pwd")?.map(|pwd| pwd.to_vec()).unwrap_or_default();
        let listing: Vec<(String, String, (i64, u32, u32, u32, u32, u32))> =
            archive.members.iter().map(|m| (m.filename.clone(), m.comment.clone(), m.datetime)).collect();
        let archive = Rc::new(RefCell::new(archive));
        for (index, (filename, comment, (year, month, day, hour, minute, second))) in listing.into_iter().enumerate() {
            let date = DateTime::new(year, month, day, hour, minute, second);
            let archive = archive.clone();
            let password = password.clone();
            let mut item = archive::pack_lazy(args, filename, date, move || {
                Ok(archive.borrow_mut().read(index, &password)?)
            })?;
            if !comment.is_empty() {
                item.set("comment", Value::Str(comment));
            }
            items.push(item);
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.get(7..14) == Some(b"**ACE**"))
    }
}
