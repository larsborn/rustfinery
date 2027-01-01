//! `xtnsis`: extracts files from NSIS installers, a port of
//! `refinery.units.formats.archive.xtnsis` on top of the port of `refinery.lib.nsis` in
//! [`crate::nsis`].

use std::rc::Rc;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{archive, log_info, Item, PathExtractor};
use crate::nsis::archive::{encode_utf8, NsArchive, MAGICS};
use crate::value::Value;

/// Extract files from NSIS archives.
#[derive(Default)]
pub struct XtNsis;

/// The positions at which a magic matches with at most two differing bytes, with a mask of the
/// differing bytes.
fn candidates(data: &[u8], magic: &[u8; 16]) -> Vec<(usize, u16)> {
    let mut out = Vec::new();
    if data.len() < 16 {
        return out;
    }
    for p in 0..=data.len() - 16 {
        let window = &data[p..p + 16];
        let mut mask = 0u16;
        let mut count = 0;
        for j in 0..16 {
            if window[j] != magic[j] {
                mask |= 1 << j;
                count += 1;
                if count > 2 {
                    break;
                }
            }
        }
        if count <= 2 {
            out.push((p, mask));
        }
    }
    out
}

/// `xtnsis._find_archive_offset`: the offset of the archive, searched with signatures in which
/// up to two bytes are wildcards, preferring offsets that are aligned to 0x200.
pub fn find_archive_offset(data: &[u8], before: i64, args: Option<&Args>) -> Option<usize> {
    let per_magic: Vec<Vec<(usize, u16)>> = MAGICS.iter().map(|m| candidates(data, m)).collect();
    let mut best_guess: Option<usize> = None;
    let mut signatures: Vec<(u32, usize, u16)> = Vec::new();
    for changes in 0..=2u32 {
        for (k, _) in MAGICS.iter().enumerate() {
            match changes {
                0 => signatures.push((0, k, 0)),
                1 => {
                    for p in 0..16 {
                        signatures.push((1, k, 1 << p));
                    }
                }
                _ => {
                    for p in 0..16 {
                        for q in 0..16 {
                            if p != q {
                                signatures.push((2, k, (1 << p) | (1 << q)));
                            }
                        }
                    }
                }
            }
        }
    }
    for (flaws, k, wildcards) in signatures {
        let limit = if flaws > 1 { 0x20000.min(data.len()) } else { data.len() };
        let mut matches: Vec<usize> = Vec::new();
        let mut last_end = 0usize;
        for &(p, mask) in &per_magic[k] {
            if p + 16 > limit {
                break;
            }
            if p < last_end || mask & !wildcards != 0 {
                continue;
            }
            last_end = p + 16;
            if p >= 4 {
                matches.push(p - 4);
            }
        }
        if before >= 0 {
            matches.retain(|m| (*m as i64) < before);
        }
        let archive = matches.iter().rev().find(|m| *m % 0x200 == 0).copied();
        match archive {
            None => {
                if best_guess.is_none() {
                    best_guess = matches.first().copied();
                }
            }
            Some(archive) => {
                if let Some(args) = args {
                    let mut msg = format!("Archive signature was found at offset 0x{:X}", archive);
                    if flaws > 0 {
                        msg = format!("{}; it has {} imperfections and was likely modified", msg, flaws);
                    }
                    log_info(args, format!("{}.", msg));
                }
                return Some(archive);
            }
        }
    }
    if let Some(guess) = best_guess {
        if let Some(args) = args {
            log_info(args, format!("A signature was found at offset 0x{:08X}; it is not properly aligned.", guess));
        }
    }
    best_guess
}

impl PathExtractor for XtNsis {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let memory: &'a [u8] = &data.data;
        let mut before: i64 = -1;
        let mut error: Option<Error> = None;
        let mut nolog = |_: String| {};
        let arc = loop {
            let Some(offset) = find_archive_offset(memory, before, Some(args)) else {
                return Err(error.unwrap_or_else(|| Error::Value("Unable to find an NSIS archive marker.".into())));
            };
            match NsArchive::parse(&memory[offset..], &mut nolog) {
                Ok(arc) => break arc,
                Err(e) => {
                    error = Some(e);
                    before = offset as i64;
                }
            }
        };
        let header = &arc.header;
        log_info(
            args,
            format!(
                "{} archive, compression type {}, mystery value 0x{:X}, {}, {}, {}",
                header.ty.name(),
                arc.method.value(),
                header.unknown_value,
                if arc.solid { "solid archive" } else { "fragmented archive" },
                if header.is64bit { "64-bit header" } else { "32-bit header" },
                if header.unicode { "unicode" } else { "ascii" },
            ),
        );
        let date_name = archive::date_variable(args)?;
        let script = arc.script()?;
        let script = encode_utf8(&script)?;
        let header_data = arc.header_data.clone();
        let arc = Rc::new(arc);
        for nsitem in arc.header.items.iter() {
            let path = match nsitem.path() {
                Some(p) if !p.is_empty() => p,
                _ => format!("item-0x{:X}", nsitem.offset),
            };
            let reader = arc.clone();
            let entry = nsitem.clone();
            let mut item = Item::lazy(path, move || reader.extract(&entry));
            if let Some(mtime) = &nsitem.mtime {
                item.set(date_name.clone(), Value::Str(mtime.clone()));
            }
            items.push(item);
        }
        items.push(Item::new("setup.bin", header_data));
        items.push(Item::new("setup.nsis", script));
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(MAGICS.iter().any(|m| crate::id::buffer_contains(data, &m[..])))
    }
}
