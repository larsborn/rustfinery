//! `xtiso`: extracts files from ISO 9660 and UDF disc images.

use std::rc::Rc;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{archive, log_info, log_warn, Item, PathExtractor};
use crate::value::Value;

use super::iso::{is_disc_image, FileSystemType, IsoArchive};

/// Extract files from ISO 9660 and UDF disc images. This includes raw CD images, often with the
/// extension `.bin` or `.img`, which store 2352 or 2448 bytes per sector: the 2048 bytes of user
/// data together with the sync pattern, sector header, and error correction data.
#[derive(Default)]
pub struct XtIso;

impl PathExtractor for XtIso {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let fs = args.str("fs")?;
        let fs = FileSystemType::parse(fs).ok_or_else(|| Error::Value(format!("invalid file system type: {}", fs)))?;
        let view: &'a [u8] = &data.data;
        if !is_disc_image(view) {
            log_warn(args, "The data does not look like an ISO file.");
        }
        let mut iso = IsoArchive::new(view);
        let layout = iso.sector_layout;
        if layout.raw() {
            log_info(args, format!("reading raw sectors of {} bytes", layout.sector_size));
        }
        if fs != FileSystemType::Auto && !iso.select_filesystem(fs) {
            log_warn(
                args,
                format!("The image has no {} file system; using {} instead.", fs.value(), iso.filesystem_type()),
            );
        }
        log_info(args, format!("using format: {}", iso.filesystem_type()));
        let date_variable = archive::date_variable(args)?;
        let iso = Rc::new(iso);
        for entry in iso.entries() {
            let iso = iso.clone();
            let key = entry.key;
            let mut item = Item::lazy(entry.path, move || iso.extract(key));
            if let Some(date) = entry.date {
                item.set(date_variable.clone(), Value::Str(date));
            }
            items.push(item);
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(is_disc_image(data))
    }
}
