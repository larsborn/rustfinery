//! `xt7z`: extracts files from a 7zip archive, a port of
//! `refinery.units.formats.archive.xt7z` on top of the port of `refinery.lib.un7z` in
//! [`super::seven`].

use std::rc::Rc;

use num_bigint::BigInt;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{archive, log_debug, log_info, log_warn, Item, PathExtractor};
use crate::value::Value;

use super::seven::{extractor, Extractor, SzArchive, SzError, SIGNATURE};

/// Extract files from a 7zip archive.
#[derive(Default)]
pub struct Xt7z;

type Probed = Option<(usize, Vec<u8>)>;

/// `prepare`: an extractor for every file that is not a directory.
fn prepare<'a>(archive: &Rc<SzArchive<'a>>, password: Option<&str>) -> Vec<(usize, Extractor<'a>)> {
    archive
        .files()
        .iter()
        .enumerate()
        .filter(|(_, info)| !info.is_dir())
        .map(|(k, _)| (k, extractor(archive, k, password)))
        .collect()
}

/// `first_decodable_encrypted_file`: the data of the first encrypted file whose methods are
/// supported.
fn first_decodable_encrypted_file(archive: &SzArchive, extractors: &mut [(usize, Extractor)]) -> std::result::Result<Probed, SzError> {
    for (k, (file, read)) in extractors.iter_mut().enumerate() {
        if !archive.file_encrypted(&archive.files()[*file]) {
            continue;
        }
        match read.read() {
            Ok(data) => return Ok(Some((k, data))),
            Err(SzError::Unsupported(_)) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

struct Opened<'a> {
    archive: Rc<SzArchive<'a>>,
    extractors: Vec<(usize, Extractor<'a>)>,
    probed: Probed,
}

fn try_password<'a>(chunk: &'a [u8], pwd: Option<&str>, created: &mut Option<Rc<SzArchive<'a>>>) -> std::result::Result<Opened<'a>, SzError> {
    let trial = Rc::new(SzArchive::new(chunk, pwd)?);
    *created = Some(trial.clone());
    let mut extractors = prepare(&trial, pwd);
    let probed = first_decodable_encrypted_file(&trial, &mut extractors)?;
    Ok(Opened { archive: trial, extractors, probed })
}

fn unpack_from<'a>(data: &'a [u8], zp: usize, args: &Args, pwd: Option<&str>) -> std::result::Result<Vec<Item<'a>>, SzError> {
    let chunk = &data[zp..];
    let opened = match pwd {
        Some(pwd) => {
            let archive = Rc::new(SzArchive::new(chunk, Some(pwd))?);
            let extractors = prepare(&archive, Some(pwd));
            Opened { archive, extractors, probed: None }
        }
        None => {
            let mut unlocked: Option<Rc<SzArchive<'a>>> = None;
            let mut chosen = None;
            let candidates = std::iter::once(None).chain(archive::COMMON_PASSWORDS.iter().map(|p| Some(*p)));
            for candidate in candidates {
                if log_debug(args) {
                    match candidate {
                        None => args.log_debug("trying empty password"),
                        Some(p) => args.log_debug(format!("trying password: {}", p)),
                    };
                }
                let mut created = None;
                let result = try_password(chunk, candidate, &mut created);
                if candidate.is_none() {
                    unlocked = created.clone();
                }
                match result {
                    Ok(opened) => {
                        chosen = Some(opened);
                        break;
                    }
                    Err(SzError::Unsupported(message)) => return Err(SzError::Other(message)),
                    Err(e) if e.is_corrupt() => {
                        if candidate.is_none() && created.is_none() {
                            return Err(e);
                        }
                    }
                    Err(e) if e.cannot_unpack() => {}
                    Err(e) => {
                        if candidate.is_none() {
                            return Err(e);
                        }
                    }
                }
            }
            match chosen {
                Some(opened) => opened,
                None => {
                    let Some(archive) = unlocked else {
                        return Err(SzError::Other(
                            "a password is required and none of the default passwords worked.".into(),
                        ));
                    };
                    log_info(args, "none of the default passwords worked; extracting the files that are not encrypted");
                    let extractors = prepare(&archive, None);
                    Opened { archive, extractors, probed: None }
                }
            }
        }
    };
    let Opened { archive, extractors, mut probed } = opened;
    for warning in &archive.warnings {
        log_warn(args, warning);
    }
    let date_name = archive::date_variable(args).map_err(|e| SzError::Other(e.to_string()))?;
    let mut items = Vec::with_capacity(extractors.len());
    for (k, (file, mut read)) in extractors.into_iter().enumerate() {
        let info = &archive.files()[file];
        let mut item = match probed.take() {
            Some((index, data)) if index == k => Item::new(info.name().to_string(), data),
            other => {
                probed = other;
                Item::lazy(info.name().to_string(), move || read.read().map_err(Error::from))
            }
        };
        if let Some(crc) = info.crc() {
            item.set("checksum", Value::Int(BigInt::from(crc)));
        }
        if let Some(size) = info.size() {
            item.set("uncompressed", Value::Int(BigInt::from(size)));
        }
        if let Some(date) = info.mtime().or(info.ctime()) {
            item.set(date_name.clone(), Value::Str(date.isoformat()));
        }
        items.push(item);
    }
    Ok(items)
}

fn find(data: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if start > data.len() {
        return None;
    }
    data[start..].windows(needle.len()).position(|w| w == needle).map(|k| k + start)
}

impl PathExtractor for Xt7z {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let data: &'a [u8] = &data.data;
        let mut failure: Option<SzError> = None;
        let mut position = 0usize;
        let mut pwd: Option<Option<String>> = None;
        while let Some(start) = find(data, SIGNATURE, position) {
            position = start + SIGNATURE.len();
            if start != 0 {
                log_info(args, format!("found a header at offset 0x{:X}, trying to extract from there.", start));
            }
            if pwd.is_none() {
                pwd = Some(archive::password(args)?);
            }
            let password = pwd.as_ref().unwrap().as_deref();
            match unpack_from(data, start, args, password) {
                Ok(list) => {
                    items.extend(list);
                    return Ok(());
                }
                Err(e) if e.is_corrupt() || matches!(e, SzError::InvalidPassword(_)) => {
                    if !matches!(failure, Some(SzError::InvalidPassword(_))) {
                        failure = Some(e);
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
        match failure {
            None => Ok(()),
            Some(SzError::InvalidPassword(_)) => {
                Err(Error::Value("cannot open the encrypted archive; the password is likely invalid.".into()))
            }
            Some(e) => Err(Error::Value(e.message().to_string())),
        }
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.get(..6) == Some(SIGNATURE) {
            return Some(true);
        }
        match crate::id::try_is_likely_pe(data) {
            Err(_) => return Some(false),
            Ok(false) => return None,
            Ok(true) => {}
        }
        let Some(offset) = super::seven::pe::get_pe_size(data) else {
            return Some(false);
        };
        let memory = &data[(offset.min(data.len() as u64)) as usize..];
        if memory.get(..10) == Some(b";!@Install") {
            if let Some(k) = crate::id::buffer_offset(memory, SIGNATURE, 0, Some(0x1000), false) {
                if k > 0 {
                    return Some(true);
                }
            }
        }
        None
    }
}
