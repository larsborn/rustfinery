//! `xtnuitka`: extracts the files of a Nuitka onefile archive.
//!
//! A port of `refinery/units/formats/archive/xtnuitka.py`. The archive starts with the magic
//! `KA` and a flag that is `Y` when the rest is compressed with Zstandard. It is either the
//! input itself or, for a PE file, its overlay or one of its resources.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::executable::pe::{self, resources::Node, resources::NodeKind, ParserConfig};
use crate::extract::{Item, PathExtractor};

/// Extract files packed by Nuitka using the --onefile option.
#[derive(Default)]
pub struct XtNuitka;

const MAGIC: &[u8] = b"KA";

fn eof(size: usize) -> Error {
    Error::Value(format!("Unexpected end of buffer while reading {} bytes.", size))
}

/// `_NuitkaData`.
struct NuitkaData {
    magic: Vec<u8>,
    files: Vec<(String, Vec<u8>)>,
    truncated: bool,
}

/// `codecs.decode(data, 'utf-16')`: little endian unless there is a byte order mark.
fn decode_utf16(data: &[u8]) -> Result<String> {
    let (big, body) = match data {
        [0xFF, 0xFE, rest @ ..] => (false, rest),
        [0xFE, 0xFF, rest @ ..] => (true, rest),
        _ => (false, data),
    };
    let units = body.chunks_exact(2).map(|p| if big { u16::from_be_bytes([p[0], p[1]]) } else { u16::from_le_bytes([p[0], p[1]]) });
    char::decode_utf16(units)
        .collect::<std::result::Result<String, _>>()
        .map_err(|_| Error::Value("'utf-16' codec can't decode bytes: illegal UTF-16 surrogate".into()))
}

impl NuitkaData {
    fn parse(arc: &[u8]) -> Result<NuitkaData> {
        if arc.len() < 2 {
            return Err(eof(2));
        }
        if arc.len() < 3 {
            return Err(eof(1));
        }
        let magic = arc[..2].to_vec();
        let decompressed;
        let body: &[u8] = if arc[2] == b'Y' {
            // A stream that ends early gives what was decompressed, as `ZstdDecompressor` does.
            decompressed = match crate::units::compression::zstd::decompress(&arc[3..]) {
                Ok(data) => data,
                Err(Error::Partial { partial, .. }) => partial,
                Err(error) => return Err(error),
            };
            &decompressed
        } else {
            &arc[3..]
        };
        let mut files = Vec::new();
        let mut truncated = false;
        let mut pos = 0usize;
        while pos < body.len() {
            // `read_w_string`: a null character at an even distance from the start.
            let mut end = None;
            let mut k = pos;
            while k + 2 <= body.len() {
                if body[k] == 0 && body[k + 1] == 0 {
                    end = Some(k);
                    break;
                }
                k += 2;
            }
            let Some(end) = end else {
                return Err(eof(body.len() - pos + 2));
            };
            let path = decode_utf16(&body[pos..end])?;
            pos = end + 2;
            if path.is_empty() {
                break;
            }
            let Some(size) = body.get(pos..pos + 8) else {
                return Err(eof(8));
            };
            let size = u64::from_le_bytes(size.try_into().unwrap());
            pos += 8;
            let available = (body.len() - pos) as u64;
            if size <= available {
                let size = size as usize;
                files.push((path, body[pos..pos + size].to_vec()));
                pos += size;
            } else {
                truncated = true;
                pos = body.len();
            }
        }
        Ok(NuitkaData { magic, files, truncated })
    }
}

fn collect_resources(node: &Node, blobs: &mut Vec<Vec<u8>>) {
    for child in node.childs() {
        match &child.kind {
            NodeKind::Directory { .. } => collect_resources(child, blobs),
            NodeKind::Data { content, .. } => {
                if content.starts_with(MAGIC) {
                    blobs.push(content.clone());
                }
            }
        }
    }
}

/// `_pe_candidates`: the overlay (as `peoverlay` computes it) and the resources (in the order
/// of `perc`) that start with the magic.
fn pe_candidates(data: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut blobs = Vec::new();
    let binary = pe::parse(data, &ParserConfig::FAST).ok_or_else(|| Error::Value("unable to parse PE file".into()))?;
    let sections =
        binary.sections.iter().map(|s| s.pointerto_raw_data as i128 + s.sizeof_raw_data as i128).max().unwrap_or(0);
    let size = (binary.overlay_offset as i128).max(sections).clamp(0, data.len() as i128) as usize;
    if data[size..].starts_with(MAGIC) {
        blobs.push(data[size..].to_vec());
    }
    let config = ParserConfig { parse_rsrc: true, ..ParserConfig::FAST };
    let binary = pe::parse(data, &config).ok_or_else(|| Error::Value("unable to parse PE file".into()))?;
    if let Some(root) = binary.resources.as_ref() {
        if !root.is_directory() {
            return Err(Error::Type("resource root entry was unexpectedly not a directory".into()));
        }
        collect_resources(root, &mut blobs);
    }
    Ok(blobs)
}

impl PathExtractor for XtNuitka {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let arcs = if crate::id::is_likely_pe(&data.data) { pe_candidates(&data.data)? } else { vec![data.data.clone()] };
        for arc in arcs {
            let archive = NuitkaData::parse(&arc)?;
            if archive.truncated {
                args.log_warn("the archive is truncated");
            }
            if archive.magic != MAGIC {
                args.log_warn("the archive data does not start with the correct magic sequence");
            }
            for (path, data) in archive.files {
                items.push(Item::new(path, data));
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if crate::id::is_likely_pe(data) {
            return pe_candidates(data).ok().map(|c| !c.is_empty());
        }
        Some(data.starts_with(MAGIC))
    }
}
