//! `winreg`: extracts values from a Windows registry hive or from a registry export (`.reg`).
//!
//! The reference reads hives with the third-party package `python-registry`; the parts of it
//! that the unit relies on are ported in [`regf`]. The text export path is in [`export`].

mod export;
mod regf;

use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{fnmatch, Item, PathExtractor};
use crate::pyre::{Flags, Regex};

use regf::{Hive, HiveError};

/// Extract values from a Windows registry hive or from a registry export (.reg file).
#[derive(Default)]
pub struct WinReg;

/// What `PathPattern.reach` tells about a path for one pattern.
enum Reach {
    Always,
    /// The wildcard patterns `*{stop}*`, matched against the path as `fnmatch.fnmatch` does on
    /// Windows, where both are passed through `os.path.normcase`.
    Stops(Vec<Regex>),
}

type Decoder = fn(&[u8]) -> Option<String>;

/// `os.path.normcase` on Windows.
fn normcase(text: &str) -> String {
    text.to_lowercase().replace('/', "\\")
}

/// `re.split(R'([/*?]+)', query)`.
fn split_stops(query: &str) -> Vec<String> {
    let mut parts = vec![String::new()];
    let mut in_separator = false;
    for c in query.chars() {
        let separator = matches!(c, '/' | '*' | '?');
        if separator != in_separator {
            parts.push(String::new());
            in_separator = separator;
        }
        parts.last_mut().unwrap().push(c);
    }
    if in_separator {
        parts.push(String::new());
    }
    parts
}

fn text(arg: &Arg) -> Result<String> {
    match arg {
        Arg::Str(s) => Ok(s.clone()),
        Arg::Bytes(b) => Ok(String::from_utf8_lossy(b).into_owned()),
        other => Err(Error::Value(format!("Invalid path pattern: {:?}", other))),
    }
}

/// The inclusion patterns of the unit as far as `PathPattern.reach` needs them; exclusion
/// patterns never reach anything.
fn reach_patterns(args: &Args) -> Result<Vec<Reach>> {
    let regex = args.flag("regex");
    let mut queries: Vec<String> = Vec::new();
    for path in args.list("paths") {
        let query = text(path)?;
        let length = query.chars().count();
        if length >= 0x1000 {
            return Err(Error::Value(format!(
                "Invalid path pattern of length {}.",
                length
            )));
        }
        queries.push(query);
    }
    if queries.is_empty() {
        queries.push(if regex { ".*" } else { "*" }.to_string());
    }
    let mut patterns = Vec::new();
    for query in queries {
        if regex {
            patterns.push(Reach::Always);
            continue;
        }
        let stops = split_stops(&query);
        if stops.len() <= 1 {
            patterns.push(Reach::Always);
            continue;
        }
        let mut compiled = Vec::new();
        for stop in stops.iter().step_by(2) {
            let pattern = normcase(&format!("*{}*", stop));
            compiled.push(Regex::new(
                fnmatch::translate(&pattern).as_bytes(),
                Flags::NONE,
            )?);
        }
        patterns.push(Reach::Stops(compiled));
    }
    Ok(patterns)
}

fn reaches(patterns: &[Reach], here: &str) -> bool {
    let name = normcase(here);
    patterns.iter().any(|pattern| match pattern {
        Reach::Always => true,
        Reach::Stops(stops) => stops
            .iter()
            .any(|stop| stop.fullmatch(name.as_bytes(), 0, usize::MAX).is_some()),
    })
}

fn hive_error(error: HiveError) -> Error {
    Error::Value(error.0)
}

/// `winreg._walk`.
fn walk<'a>(
    hive: &Hive<'a>,
    patterns: &[Reach],
    key: i64,
    path: &mut Vec<String>,
    items: &mut Vec<Item<'a>>,
    args: &Args,
) -> Result<()> {
    if path.len() > regf::MAX_NESTING {
        return Err(Error::Value("maximum recursion depth exceeded".into()));
    }
    let here = path.join("/");
    if !reaches(patterns, &here) {
        args.log_debug(format!("pruning search at {}", here));
        return Ok(());
    }
    for value in hive.values(key).map_err(hive_error)? {
        let name = hive.value_name(value).map_err(hive_error)?;
        let vpath = if name != "(default)" {
            format!("{}/{}", here, name)
        } else {
            here.clone()
        };
        let reader = hive.clone();
        items.push(Item::lazy(vpath, move || {
            reader.raw_data(value).map_err(hive_error)
        }));
    }
    for subkey in hive.subkeys(key, path.len()).map_err(hive_error)? {
        let name = hive.key_name(subkey).map_err(hive_error)?;
        path.push(name);
        walk(hive, patterns, subkey, path, items, args)?;
        path.pop();
    }
    Ok(())
}

/// The error of the unit when the input is neither a hive nor an export: its own
/// `ParseException`, which has no message.
fn parse_exception() -> Error {
    Error::Value(String::new())
}

/// Python's `bytes.decode('utf16')`: a byte order mark selects the byte order, which is little
/// endian otherwise.
fn decode_utf16(data: &[u8]) -> Option<String> {
    if let Some(rest) = data.strip_prefix(b"\xff\xfe") {
        return regf::decode_utf16le(rest);
    }
    if let Some(rest) = data.strip_prefix(b"\xfe\xff") {
        if !rest.len().is_multiple_of(2) {
            return None;
        }
        let units = rest
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]));
        return char::decode_utf16(units)
            .collect::<std::result::Result<String, _>>()
            .ok();
    }
    regf::decode_utf16le(data)
}

impl WinReg {
    fn unpack_hive<'a>(
        &self,
        hive: Hive<'a>,
        args: &Args,
        items: &mut Vec<Item<'a>>,
    ) -> Result<()> {
        let patterns = reach_patterns(args)?;
        let root = hive.root().map_err(hive_error)?;
        let name = hive.key_name(root).map_err(hive_error)?;
        let mut path = vec![name];
        walk(&hive, &patterns, root, &mut path, items, args)
    }

    fn unpack_file<'a>(&self, data: &[u8], args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let decoders: [Decoder; 3] = [decode_utf16, regf::decode_utf16le, |d| {
            std::str::from_utf8(d).ok().map(str::to_string)
        }];
        let text = decoders
            .iter()
            .filter_map(|decode| decode(data))
            .find(|text| {
                text.split('\n')
                    .next()
                    .is_some_and(|line| line.starts_with("Windows Registry Editor"))
            })
            .ok_or_else(parse_exception)?;
        for key in export::read_registry_export(text.split('\n').skip(1)) {
            args.log_debug(&key.name);
            let root = key.name.replace('\\', "/");
            for value in key.values() {
                let path = if value.name.is_empty() {
                    root.clone()
                } else {
                    format!("{}/{}", root, value.name)
                };
                let decoded = match export::decode(&value.data)? {
                    export::Decoded::Missing(name) => {
                        args.log_warn(format!(
                            "Found registry type {}; no decoder implemented.",
                            name
                        ));
                        Vec::new()
                    }
                    export::Decoded::Values(values) => values,
                };
                if decoded.len() == 1 {
                    items.push(Item::new(path, decoded.into_iter().next().unwrap()));
                    continue;
                }
                for (k, d) in decoded.into_iter().enumerate() {
                    items.push(Item::new(format!("{}.{}", path, k), d));
                }
            }
        }
        Ok(())
    }
}

impl PathExtractor for WinReg {
    fn unpack<'a>(
        &mut self,
        data: &'a Chunk,
        args: &Args,
        items: &mut Vec<Item<'a>>,
    ) -> Result<()> {
        let buf = &data.data[..];
        match Hive::new(buf) {
            Ok(hive) => self.unpack_hive(hive, args, items),
            // `struct.error` for an input of less than four bytes is not a `ParseException`.
            Err(error) if buf.len() < 4 => Err(hive_error(error)),
            Err(_) => self.unpack_file(buf, args, items),
        }
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(crate::id::get_reg_export_type(data).is_some())
    }
}
