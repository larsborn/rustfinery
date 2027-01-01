//! `xtdmg`: extracts files from Apple disk images with an HFS+ file system. The library is in
//! `super::dmg`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::extract::{archive, log_warn, Item, PathExtractor};

use super::dmg::hfs::Volume;
use super::dmg::{is_dmg, DiskImage};

/// Extract files from an Apple Disk Image (DMG) files with an HFS+ file system.
#[derive(Default)]
pub struct XtDmg;

impl PathExtractor for XtDmg {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let image = DiskImage::new(&data.data);
        let mut volumes = Vec::new();
        // `DiskImage.files`: partitions without a readable volume first, as they are found.
        for part in image.partitions()? {
            match Volume::new(&part.data) {
                Err(_) => {
                    for warning in &part.warnings {
                        log_warn(args, warning);
                    }
                    if !part.id_truthy {
                        items.push(archive::pack(args, part.name, None, part.data)?);
                    }
                }
                Ok(_) => volumes.push(part),
            }
        }
        for part in volumes {
            let volume = Volume::new(&part.data)?;
            let files = volume.files();
            let mut warnings = part.warnings.clone();
            if files.is_empty() {
                for warning in &warnings {
                    log_warn(args, warning);
                }
                if !part.id_truthy {
                    items.push(archive::pack(args, part.name.clone(), None, part.data.clone())?);
                }
                continue;
            }
            for (path, data, mtime) in files {
                for warning in &warnings {
                    log_warn(args, warning);
                }
                warnings.clear();
                items.push(archive::pack(args, path, mtime, data)?);
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        is_dmg(data)
    }
}
