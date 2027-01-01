//! `perc`: extracts the resources of a PE file.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::executable::pe::{self, resources::Node, resources::NodeKind, ParserConfig};
use crate::extract::{Item, PathExtractor};
use crate::json::Json;
use crate::value::Value;

// The port of `refinery.lib.lcid` belongs to the CHM extractor; it is shared by path.
#[path = "../archive/chm/lcid.rs"]
#[allow(dead_code)]
mod lcid;

/// Extract PE file resources, commonly stored in the .rsrc section.
#[derive(Default)]
pub struct PeRc;

const BITMAP: u32 = 0x02;
const ICON: u32 = 0x03;
const ICON_GROUP: u32 = 0x0E;

/// The member names of `RSRC`.
fn rsrc_name(id: u32) -> Option<&'static str> {
    Some(match id {
        0x01 => "CURSOR",
        0x02 => "BITMAP",
        0x03 => "ICON",
        0x04 => "MENU",
        0x05 => "DIALOG",
        0x06 => "STRING",
        0x07 => "FONTDIR",
        0x08 => "FONT",
        0x09 => "ACCELERATOR",
        0x0A => "RCDATA",
        0x0B => "MESSAGETABLE",
        0x0E => "ICON_GROUP",
        0x10 => "VERSION",
        0x11 => "DLGINCLUDE",
        0x13 => "PLUGPLAY",
        0x14 => "VXD",
        0x15 => "ANICURSOR",
        0x16 => "ANIICON",
        0x17 => "HTML",
        0x18 => "MANIFEST",
        _ => return None,
    })
}

/// A part of a resource path: a member of `RSRC`, a number, or a name.
#[derive(Clone, Debug, PartialEq)]
enum Part {
    Rsrc(u32),
    Id(u32),
    Name(String),
}

impl Part {
    fn text(&self) -> String {
        match self {
            Part::Rsrc(id) => rsrc_name(*id).unwrap_or("").to_string(),
            Part::Id(id) => id.to_string(),
            Part::Name(name) => name.clone(),
        }
    }
}

/// `GRPICONDIRENTRY`.
#[derive(Clone, Copy, Debug)]
struct IconEntry {
    width: u8,
    height: u8,
    color_count: u8,
    planes: u16,
    bit_count: u16,
    bytes_in_res: u32,
    nid: u16,
}

/// `GRPICONDIR.Parse`: fails with an EOF error on truncated data, like the reference.
fn parse_icon_dir(data: &[u8]) -> Result<Vec<IconEntry>> {
    let eof = || Error::Value("EOF".into());
    let u16_at = |k: usize| data.get(k..k + 2).map(|b| u16::from_le_bytes([b[0], b[1]])).ok_or_else(eof);
    let _reserved = u16_at(0)?;
    let _type = u16_at(2)?;
    let count = u16_at(4)? as usize;
    let mut entries = Vec::new();
    for k in 0..count {
        let base = 6 + 14 * k;
        let b = data.get(base..base + 14).ok_or_else(eof)?;
        entries.push(IconEntry {
            width: b[0],
            height: b[1],
            color_count: b[2],
            planes: u16::from_le_bytes([b[4], b[5]]),
            bit_count: u16::from_le_bytes([b[6], b[7]]),
            bytes_in_res: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            nid: u16::from_le_bytes([b[12], b[13]]),
        });
    }
    Ok(entries)
}

include!("perc_langids.rs");

/// `_get_lcid`.
fn get_lcid(id: u32) -> Option<&'static str> {
    let pid = id & 0x3FF;
    let sid = (id >> 10) as i32;
    // `_mktbl`: the first LCID of a primary id is stored under the sub id zero, and later rows
    // overwrite earlier ones.
    let mut table: Vec<(i32, u32)> = Vec::new();
    for (_, s, l) in LANG_IDS.iter().filter(|(p, _, _)| *p == pid) {
        if table.is_empty() {
            table.push((0, *l));
        }
        match table.iter_mut().find(|(k, _)| k == s) {
            Some(entry) => entry.1 = *l,
            None => table.push((*s, *l)),
        }
    }
    if table.is_empty() {
        return None;
    }
    let lcid = table.iter().find(|(k, _)| *k == sid).map(|(_, l)| *l).unwrap_or(0);
    lcid::language_name(lcid)
}

/// `_get_icon_dir`.
fn icon_dir(root: &Node) -> Result<Option<Vec<IconEntry>>> {
    for entry in root.childs() {
        if entry.id != ICON_GROUP {
            continue;
        }
        let index_error = || Error::Index("list index out of range".into());
        let first = entry.childs().first().ok_or_else(index_error)?;
        let child = first.childs().first().ok_or_else(index_error)?;
        if let NodeKind::Data { content, .. } = &child.kind {
            return Ok(Some(parse_icon_dir(content)?));
        }
        return Ok(None);
    }
    Ok(None)
}

fn icon_group_json(content: &[u8]) -> Result<Vec<u8>> {
    let entries = parse_icon_dir(content)?;
    let mut object: Vec<(String, Json)> = Vec::new();
    for e in entries {
        let value = Json::Object(vec![
            ("width".into(), Json::int(e.width)),
            ("height".into(), Json::int(e.height)),
            ("bytes".into(), Json::int(e.bytes_in_res)),
            (
                "color".into(),
                Json::Object(vec![
                    ("count".into(), Json::int(e.color_count)),
                    ("planes".into(), Json::int(e.planes)),
                    ("bits".into(), Json::int(e.bit_count)),
                ]),
            ),
        ]);
        let key = e.nid.to_string();
        match object.iter_mut().find(|(k, _)| *k == key) {
            Some(slot) => slot.1 = value,
            None => object.push((key, value)),
        }
    }
    Ok(crate::json::dumps(&Json::Object(object), true))
}

struct Search<'s> {
    root: &'s Node,
    pretty: bool,
}

impl Search<'_> {
    fn search<'a>(&self, directory: &Node, parts: &[Part], args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        if directory.depth >= 3 {
            args.log_warn(format!("unexpected resource tree level {}", directory.depth + 1));
        }
        for entry in directory.childs() {
            let identifier = if entry.has_name() {
                Part::Name(entry.name_string())
            } else if directory.depth == 0 && rsrc_name(entry.id).is_some() {
                Part::Rsrc(entry.id)
            } else {
                Part::Id(entry.id)
            };
            let mut path_parts = parts.to_vec();
            path_parts.push(identifier);
            match &entry.kind {
                NodeKind::Directory { .. } => self.search(entry, &path_parts, args, items)?,
                NodeKind::Data { content, offset, .. } => {
                    let path = path_parts.iter().map(Part::text).collect::<Vec<_>>().join("/");
                    let content = content.clone();
                    let mut item = None;
                    if self.pretty {
                        let Some(first) = parts.first() else {
                            return Err(Error::Index("tuple index out of range".into()));
                        };
                        if *first == Part::Rsrc(BITMAP) {
                            let content = content.clone();
                            item = Some(Item::lazy(path.clone(), move || {
                                let mut out = b"BM".to_vec();
                                out.extend_from_slice(&((content.len() + 14) as u32).to_le_bytes());
                                out.extend_from_slice(b"\0\0\0\0\x36\0\0\0");
                                out.extend_from_slice(&content);
                                Ok(out)
                            }));
                        } else if *first == Part::Rsrc(ICON) {
                            item = Some(self.icon(path.clone(), content.clone(), parts, args));
                        } else if *first == Part::Rsrc(ICON_GROUP) {
                            let content = content.clone();
                            item = Some(Item::lazy(path.clone(), move || icon_group_json(&content)));
                        }
                    }
                    let item = match item {
                        Some(item) => item,
                        None => Item::new(path, content),
                    };
                    let lcid = get_lcid(entry.id).map(|s| Value::Str(s.to_string())).unwrap_or(Value::None);
                    items.push(item.with("lcid", lcid).with("start", Value::int(*offset as i128)));
                }
            }
        }
        Ok(())
    }

    fn icon<'a>(&self, path: String, content: Vec<u8>, parts: &[Part], args: &Args) -> Item<'a> {
        let info = (|| -> std::result::Result<Option<IconEntry>, String> {
            let dir = match icon_dir(self.root) {
                Ok(Some(dir)) => dir,
                Ok(None) => return Err(String::new()),
                Err(Error::Index(_)) => return Ok(None),
                Err(e) => return Err(e.to_string()),
            };
            let index: i64 = match parts.get(1) {
                Some(Part::Id(id)) | Some(Part::Rsrc(id)) => *id as i64 - 1,
                Some(Part::Name(name)) => match name.trim().parse::<i64>() {
                    Ok(v) => v - 1,
                    Err(_) => return Err(format!("invalid literal for int() with base 10: '{}'", name)),
                },
                None => return Ok(None),
            };
            let n = dir.len() as i64;
            let k = if index < 0 { index + n } else { index };
            if k < 0 || k >= n {
                return Ok(None);
            }
            Ok(Some(dir[k as usize]))
        })();
        let info = match info {
            Ok(Some(info)) => info,
            Ok(None) => return Item::new(path, content),
            Err(message) => {
                args.log_warn(format!("unable to generate icon header: {}", message));
                return Item::new(path, content);
            }
        };
        Item::lazy(path, move || {
            let mut icon = content.clone();
            if icon.starts_with(b"\x28\0\0\0") {
                let mut header = Vec::new();
                header.extend_from_slice(&0u16.to_le_bytes());
                header.extend_from_slice(&1u16.to_le_bytes());
                header.extend_from_slice(&1u16.to_le_bytes());
                header.extend_from_slice(&[info.width, info.height, info.color_count, 0]);
                header.extend_from_slice(&info.planes.to_le_bytes());
                header.extend_from_slice(&info.bit_count.to_le_bytes());
                header.extend_from_slice(&(icon.len() as u32).to_le_bytes());
                header.extend_from_slice(&0x16u32.to_le_bytes());
                header.extend_from_slice(&icon);
                icon = header;
            }
            Ok(icon)
        })
    }
}

impl PathExtractor for PeRc {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let config = ParserConfig { parse_rsrc: true, ..ParserConfig::FAST };
        let Some(binary) = pe::parse(&data.data, &config) else {
            return Err(Error::Value(String::new()));
        };
        let Some(root) = binary.resources.as_ref() else { return Ok(()) };
        if !root.is_directory() {
            return Err(Error::Type("resource root entry was unexpectedly not a directory".into()));
        }
        let search = Search { root, pretty: args.flag("pretty") };
        search.search(root, &[], args, items)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(crate::id::is_likely_pe(data))
    }
}
