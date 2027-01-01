//! `xtiex`: extracts files from IExpress self-extracting archives.
//!
//! The cabinets are the `RCDATA` resources named `CABINET`, selected like `perc` does for the
//! pattern `RCDATA/CABINET/*`; the files of each cabinet are listed like `xtcab` does.

use std::rc::Rc;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{archive, log_info, log_warn, Item, PathExtractor};
#[cfg(feature = "formats-pe")]
use crate::unit::Out;
#[cfg(feature = "formats-pe")]
use crate::value::Value;

use super::cab::{Cabinet, CheckError};

/// Extract files from IExpress setup self-extracting archive.
#[derive(Default)]
pub struct XtIex;

#[cfg(not(feature = "formats-pe"))]
fn cabinets(_data: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    Err(Error::NotImplemented("xtiex needs the unit perc of the feature formats-pe".into()))
}

/// The resources that `data | perc('RCDATA/CABINET/*')` returns, with their paths.
#[cfg(feature = "formats-pe")]
fn cabinets(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    let interface = crate::unit::interface("perc").ok_or_else(|| Error::Critical("the unit perc is missing".into()))?;
    let mut args = crate::args::Args::from_command_line(interface, &["RCDATA/CABINET/*".to_string()])?;
    args.generic.quiet = true;
    let mut perc = crate::units::formats::pe::perc::PeRc;
    let mut out = Out::default();
    crate::extract::extract(&mut perc, &Chunk::new(data.to_vec()), &args, &mut out)?;
    Ok(out
        .chunks
        .into_iter()
        .map(|chunk| {
            let path = match chunk.meta.stored("path") {
                Some(Value::Str(s)) => s.clone(),
                Some(Value::Bytes(b)) => String::from_utf8_lossy(b).into_owned(),
                _ => String::new(),
            };
            (path, chunk.data)
        })
        .collect())
}

/// `xtcab.unpack` for a single cabinet.
fn unpack_cabinet<'a>(data: Vec<u8>, args: &Args) -> Result<Vec<Item<'a>>> {
    let mut cabinet = Cabinet::default();
    cabinet.append(Rc::new(data))?;
    match cabinet.check() {
        Ok(()) => {}
        Err(CheckError::Mismatch(message)) => log_info(args, message),
        Err(CheckError::Missing(message)) => return Err(Error::Key(message)),
    }
    let disks = cabinet.len();
    let sets = cabinet.process()?;
    let one = sets.len() == 1;
    log_info(args, format!("processing CAB with {} disk{}", disks, if one { "" } else { "s" }));
    let mut items = Vec::new();
    for (id, files) in sets {
        for file in files {
            let path = if one { file.name.clone() } else { format!("CAB{:04X}/{}", id, file.name) };
            items.push(archive::pack_lazy(args, path, file.timestamp, file.extractor())?);
        }
    }
    Ok(items)
}

impl PathExtractor for XtIex {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let mut cabinets = cabinets(&data.data)?;
        if cabinets.is_empty() {
            return Err(Error::Value("no RCDATA resource named CABINET was found".into()));
        }
        if cabinets.len() == 1 {
            let (_, cabinet) = cabinets.pop().unwrap_or_default();
            items.extend(unpack_cabinet(cabinet, args)?);
            return Ok(());
        }
        let total = cabinets.len();
        let mut readable = 0;
        for (resource, cabinet) in cabinets {
            let results = match unpack_cabinet(cabinet, args) {
                Ok(results) => results,
                Err(error) => {
                    log_warn(args, format!("failed to read the resource {}: {}", resource, error.to_string().trim()));
                    continue;
                }
            };
            readable += 1;
            for mut result in results {
                result.path = format!("{}/{}", resource, result.path);
                items.push(result);
            }
        }
        if readable == 0 {
            return Err(Error::Value(format!("none of the {} resources named CABINET could be read", total)));
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if !crate::id::is_likely_pe(data) {
            return Some(false);
        }
        Some(crate::id::buffer_contains(data, b"CABINET"))
    }
}
