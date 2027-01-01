//! `xtdmp`: extracts modules and memory segments from minidump files. The library is in
//! `super::dmp`.

use std::rc::Rc;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::date::DateTime;
use crate::extract::{archive, Item, PathExtractor};
use crate::value::Value;

use super::dmp::{pe, Architecture, Minidump};

/// Extract modules and memory segments from Minidump files.
///
/// All extracted PE modules are unmapped by overwriting their section offsets with virtual
/// section offsets.
#[derive(Default)]
pub struct XtDmp;

/// `ntpath.splitdrive`.
fn splitdrive(path: &str) -> (String, String) {
    let chars: Vec<char> = path.chars().collect();
    let norm: Vec<char> = chars.iter().map(|c| if *c == '/' { '\\' } else { *c }).collect();
    let text = |a: usize, b: usize| -> String { chars[a.min(chars.len())..b.min(chars.len())].iter().collect() };
    if norm.first() == Some(&'\\') {
        if norm.get(1) == Some(&'\\') {
            let prefix: String = norm.iter().take(8).collect::<String>().to_uppercase();
            let start = if prefix == "\\\\?\\UNC\\" { 8 } else { 2 };
            let find = |from: usize| (from..norm.len()).find(|k| norm[*k] == '\\');
            let Some(index) = find(start) else { return (path.to_string(), String::new()) };
            let Some(index2) = find(index + 1) else { return (path.to_string(), String::new()) };
            return (text(0, index2), text(index2, chars.len()));
        }
        return (String::new(), path.to_string());
    }
    if norm.get(1) == Some(&':') {
        return (text(0, 2), text(2, chars.len()));
    }
    (String::new(), path.to_string())
}

impl PathExtractor for XtDmp {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let dump = Rc::new(Minidump::parse(&data.data)?);
        let date = DateTime::from_timestamp_utc(dump.reserved as i64)
            .map(|d| format!("{}+00:00", d.isoformat()))
            .ok_or_else(|| Error::Value("year is out of range".into()))?;
        let variable = archive::date_variable(args)?;
        let Some(architecture) = dump.architecture else {
            return Err(Error::Value("'NoneType' object has no attribute 'ProcessorArchitecture'".into()));
        };
        let width = if matches!(architecture, Architecture::Aarch64 | Architecture::Amd64 | Architecture::Ia64) {
            16
        } else {
            8
        };
        let Some(modules) = dump.modules.clone() else {
            return Err(Error::Value("'NoneType' object has no attribute 'modules'".into()));
        };
        let mut unpacked: Vec<Item<'a>> = Vec::new();
        let mut paths: Vec<String> = Vec::new();
        for module in modules {
            let (drive, rest) = splitdrive(&module.name);
            let rest = rest.replace('\\', "/");
            let rest = rest.trim_start_matches('/');
            let first: String = drive.chars().take(1).collect();
            let path = format!("module/{}/{}", first, rest);
            let source = dump.clone();
            let item = Item::lazy(path.clone(), move || pe::unmap(&source.read(module.base, module.size)?));
            unpacked.push(item.with(variable.clone(), Value::Str(date.clone())));
            paths.push(path);
        }
        // `unpacked_modules.sort(key=lambda module: module.path)`, which is stable.
        let mut order: Vec<usize> = (0..unpacked.len()).collect();
        order.sort_by(|a, b| paths[*a].chars().cmp(paths[*b].chars()));
        let mut slots: Vec<Option<Item<'a>>> = unpacked.into_iter().map(Some).collect();
        for k in order {
            items.push(slots[k].take().unwrap());
        }
        for segment in dump.all_segments() {
            let path = format!("memory/{:0width$X}", segment.start, width = width);
            let source = dump.clone();
            let (start, size) = (segment.start, segment.size);
            let item = Item::lazy(path, move || source.read(start, size));
            items.push(item.with(variable.clone(), Value::Str(date.clone())));
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.len() >= 4 && &data[..4] == b"MDMP")
    }
}
