//! `xtzip`: extracts files from a ZIP archive.

use std::cell::RefCell;
use std::rc::Rc;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{archive, log_info, Item, PathExtractor};

use super::zip::{SubArchives, Zip, ZipError, SIG_DESCRIPTOR, SIG_DIR_ENTRY, SIG_EOCD, SIG_EOCD64, SIG_RECORD};

/// Extract files from a Zip archive.
#[derive(Default)]
pub struct XtZip;

/// Parses the archive with the given password. `None` if the archive needs another password:
/// only the first record that is not a directory is checked.
fn try_password<'a>(data: &'a [u8], password: Option<&str>, subs: &mut SubArchives) -> Result<Option<Zip<'a>>> {
    let zip = match Zip::new(data, password, subs) {
        Ok(zip) => zip,
        Err(ZipError::PasswordRequired | ZipError::InvalidPassword) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if let Some(file) = zip.records.values().find(|file| !file.is_dir()) {
        if !file.is_password_ok(password)? {
            return Ok(None);
        }
    }
    Ok(Some(zip))
}

impl PathExtractor for XtZip {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let view: &'a [u8] = &data.data;
        let password = archive::password(args)?;
        let mut passwords = vec![password.clone()];
        if password.is_none() {
            passwords.extend(archive::COMMON_PASSWORDS.iter().map(|p| Some(p.to_string())));
        }
        let mut subs = SubArchives::new();
        let mut zipf = None;
        for p in &passwords {
            zipf = try_password(view, p.as_deref(), &mut subs)?;
            if zipf.is_some() {
                break;
            }
        }
        let zipf = match zipf {
            Some(zipf) => zipf,
            None => Zip::new(view, password.as_deref(), &mut subs)?,
        };
        let some = zipf.sub_archive_count();
        if some > 0 && args.generic.lenient == 0 {
            return Err(archive::multiple_archives(format!(
                "The input contains {} archives. Use the xtzip unit to extract them individually or set the --lenient/-L option to fuse the archives.",
                some + 1
            )));
        }
        if let Some((_, upper)) = zipf.coverage.boundary() {
            let width = format!("{:#x}", upper).len();
            for (start, end) in zipf.coverage.gaps(0, None) {
                log_info(args, format!("data cave detected at range {:#0w$x}:{:#0w$x}", start, end, w = width));
                let name = format!(".{:#0w$x}.cave", start, w = width);
                let (start, end) = (start.clamp(0, view.len() as i128) as usize, end.clamp(0, view.len() as i128) as usize);
                items.push(archive::pack(args, name, None, &view[start..end.max(start)])?);
            }
        }
        let mut order: Vec<usize> = (0..zipf.directory.len()).collect();
        order.sort_by(|a, b| zipf.directory[*a].name.cmp(&zipf.directory[*b].name));
        let entries: Vec<_> = order
            .into_iter()
            .filter(|index| !zipf.directory[*index].is_dir())
            .map(|index| (index, zipf.directory[index].name.clone(), zipf.directory[index].date))
            .collect();
        let zipf = Rc::new(RefCell::new(zipf));
        for (index, name, date) in entries {
            let zipf = zipf.clone();
            let extract = move || -> Result<Vec<u8>> {
                let record = zipf.borrow_mut().read(index)?;
                let password = zipf.borrow().password.clone();
                match record.unpack(password.as_deref(), true) {
                    Ok(data) => Ok(data),
                    Err(ZipError::InvalidChecksum { data, .. }) => {
                        Err(Error::Partial { message: "invalid checksum".into(), partial: data })
                    }
                    Err(error @ (ZipError::PasswordRequired | ZipError::InvalidPassword)) => match record.data {
                        Some(data) if !data.is_empty() => Err(Error::Partial {
                            message: "invalid password; the data is still encrypted".into(),
                            partial: data.to_vec(),
                        }),
                        _ => Err(error.into()),
                    },
                    Err(ZipError::Unsupported { method, data }) => Err(Error::Partial {
                        message: format!("Compression method {} is not implemented. The data is still compressed.", method),
                        partial: data,
                    }),
                    Err(error) => Err(error.into()),
                }
            };
            items.push(archive::pack_lazy(args, name, date, extract)?);
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.starts_with(SIG_RECORD) || data.starts_with(SIG_DESCRIPTOR) {
            return Some(true);
        }
        for signature in [SIG_EOCD64, SIG_EOCD] {
            if crate::id::buffer_offset(data, signature, 0, None, true).is_some_and(|offset| offset > 0) {
                return Some(true);
            }
        }
        if !crate::id::is_likely_pe(data) {
            return Some(false);
        }
        let tail = &data[data.len().saturating_sub(0x400)..];
        if crate::id::buffer_offset(tail, SIG_DIR_ENTRY, 0, None, false).is_some() {
            return Some(true);
        }
        // The reference goes on to look for an archive behind the end of the executable and
        // for the debug information of the self-extractor of WinRAR, which needs a PE parser.
        None
    }
}
