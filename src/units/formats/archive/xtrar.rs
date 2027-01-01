//! `xtrar`: extracts files from a RAR archive.

use std::rc::Rc;

use super::rar::{self, detect_format, RarError, RarFile};
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{archive, Item, PathExtractor};
use crate::value::Value;

/// Extract files from a RAR archive.
#[derive(Default)]
pub struct XtRar;

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// `_find_rar_file`: the part of the input where the archive starts, `None` if there is none.
fn find_rar_file(data: &[u8]) -> Result<Option<&[u8]>> {
    if detect_format(data).is_some() {
        return Ok(Some(data));
    }
    let pe = crate::id::try_get_pe_type(data)?;
    if pe.is_some() {
        let Some(offset) = rar::pe::get_pe_size(data) else {
            return Err(Error::Value("Unable to parse the PE headers of the input.".into()));
        };
        let overlay = data.get(offset.min(data.len() as u64) as usize..).unwrap_or_default();
        if detect_format(overlay).is_some() {
            return Ok(Some(overlay));
        }
    }
    for signature in [rar::RAR_HEADER_V50, rar::RAR_HEADER_V15, rar::RAR_HEADER_V14] {
        if let Some(offset) = find(data, signature) {
            return Ok(Some(&data[offset..]));
        }
    }
    Ok(None)
}

/// The Python exception that `refinery.lib.unrar` raises, as an error of the unit.
fn error(error: RarError) -> Error {
    match error {
        RarError::Memory => Error::Value("MemoryError".into()),
        other => Error::Value(other.to_string()),
    }
}

/// What the function `extract` of the reference makes of the errors of a member.
fn convert(failure: RarError, name: &str) -> Error {
    match failure {
        RarError::InvalidChecksum { .. } => {
            let message = failure.to_string();
            let RarError::InvalidChecksum { data, .. } = failure else { unreachable!() };
            Error::Partial { message, partial: data }
        }
        RarError::Corrupt { message, partial: Some(partial), .. } => Error::Partial { message, partial },
        RarError::InvalidPassword => Error::Value(format!("invalid password: {}", name)),
        RarError::MissingPassword(_) => Error::Value(format!("missing password: {}", name)),
        other => error(other),
    }
}

impl PathExtractor for XtRar {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let Some(view) = find_rar_file(&data.data)? else {
            return Err(Error::Value("Input does not appear to be a RAR file.".into()));
        };
        let password = archive::password(args)?;
        let rar = Rc::new(RarFile::new(view, password.as_deref()).map_err(error)?);
        if rar.is_encrypted() && password.is_none() && rar.entries.is_empty() {
            return Err(error(RarError::MissingPassword(None)));
        }
        let files: Vec<usize> = (0..rar.entries.len()).filter(|k| !rar.entries[*k].is_dir).collect();
        let mut chosen: Option<String> = password.clone();
        let mut probed: Option<(usize, Vec<u8>)> = None;
        if !args.flag("list") && password.is_none() {
            let encrypted = files.iter().position(|k| {
                let entry = &rar.entries[*k];
                entry.is_encrypted && entry.size != Some(0)
            });
            if let Some(encrypted) = encrypted {
                for pwd in archive::COMMON_PASSWORDS {
                    match rar.read(files[encrypted], Some(pwd)) {
                        Ok(data) => {
                            crate::extract::log_info(args, format!("using password: {}", pwd));
                            chosen = Some(pwd.to_string());
                            probed = Some((encrypted, data));
                            break;
                        }
                        Err(
                            RarError::MissingPassword(_)
                            | RarError::InvalidPassword
                            | RarError::InvalidChecksum { .. }
                            | RarError::Corrupt { .. },
                        ) => continue,
                        Err(_) => break,
                    }
                }
            }
        }
        let date_variable = archive::date_variable(args)?;
        let mut probed = probed;
        for (n, k) in files.iter().copied().enumerate() {
            let entry = &rar.entries[k];
            let name = entry.name.clone();
            let mut item = match probed.take() {
                Some((index, data)) if index == n => Item::new(name.clone(), data),
                other => {
                    probed = other;
                    let rar = Rc::clone(&rar);
                    let pwd = chosen.clone();
                    let member = name.clone();
                    Item::lazy(name.clone(), move || rar.read(k, pwd.as_deref()).map_err(|e| convert(e, &member)))
                }
            };
            if let Some(date) = entry.date {
                item.set(date_variable.clone(), Value::Str(date.isoformat()));
            }
            items.push(item);
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        // An exception in the format check of the reference counts as a negative answer.
        match find_rar_file(data) {
            Ok(found) => Some(found.is_some()),
            Err(_) => Some(false),
        }
    }
}
