//! Unit `xtdoc`.
#![cfg(any(not(office_only), office_doc))]
//!
//! A port of `refinery.units.formats.office.xtdoc`: extracts the streams of a compound file
//! under their decoded paths, or the files of an OOXML document (a zip archive). The unit
//! `xtmsi` reuses [`XtDoc::streams`] and [`msi_table_stream_name`].

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::extract::{log_info, Item, PathExtractor};
use crate::ole::file::{OleFile, OleFileLike};

const MSI_NAME_ALPHABET: &[u8; 64] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";

/// `convert_msi_name`: decodes the characters by which the Windows Installer packs two
/// characters of a stream name into one.
pub fn convert_msi_name(name: &str) -> String {
    let alphabet = |index: u32| -> char {
        match MSI_NAME_ALPHABET.get(index as usize) {
            Some(c) => *c as char,
            None => '!',
        }
    };
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        let code = c as u32;
        if (0x3800..0x4800).contains(&code) {
            out.push(alphabet((code - 0x3800) & 0x3F));
            out.push(alphabet(((code - 0x3800) >> 6) & 0x3F));
        } else if (0x4800..=0x4840).contains(&code) {
            out.push(alphabet(code - 0x4800));
        } else {
            out.push(c);
        }
    }
    out
}

/// `msi_table_stream_name`: the name of the stream in the compound file that holds the given
/// table of an MSI database.
pub fn msi_table_stream_name(table: &str) -> String {
    let find = |c: char| -> Option<u32> {
        if !c.is_ascii() {
            return None;
        }
        MSI_NAME_ALPHABET.iter().position(|a| *a as char == c).map(|p| p as u32)
    };
    let chars: Vec<char> = table.chars().collect();
    let mut encoded = String::new();
    encoded.push('\u{4840}');
    let mut position = 0;
    while position < chars.len() {
        let first = find(chars[position]);
        let second = chars.get(position + 1).and_then(|c| find(*c));
        match (first, second) {
            (None, _) => {
                encoded.push(chars[position]);
                position += 1;
            }
            (Some(first), None) => {
                encoded.push(char::from_u32(0x4800 + first).unwrap_or('\u{FFFD}'));
                position += 1;
            }
            (Some(first), Some(second)) => {
                encoded.push(char::from_u32(0x3800 + first + (second << 6)).unwrap_or('\u{FFFD}'));
                position += 2;
            }
        }
    }
    encoded
}

/// Extract embedded files from an OLE document such as a Microsoft Word DOCX file.
#[derive(Default)]
pub struct XtDoc;

/// A stream of a compound file: its directory entry, its decoded path, and its data.
pub struct Stream {
    pub entry: usize,
    pub path: String,
    pub data: Vec<u8>,
}

impl XtDoc {
    /// `xtdoc._streams`: every stream of the compound file with its decoded path, in the order
    /// of `walk`. A first character below 20 in the name of a stream is written as its decimal
    /// value in brackets.
    pub fn streams(document: &OleFile, args: &Args) -> Result<Vec<Stream>> {
        let mut streams = Vec::new();
        for (mut item, entry) in document.walk(true, false) {
            let Some(last) = item.last_mut() else { continue };
            let Some(c0) = last.chars().next() else { continue };
            let stream = document.openentry(entry)?;
            if (c0 as u32) < 20 {
                *last = format!("[{}]{}", c0 as u32, &last[c0.len_utf8()..]);
            }
            let path = convert_msi_name(&item.join("/"));
            args.log_debug(format!("exploring: {}", path));
            streams.push(Stream { entry, path, data: stream });
        }
        Ok(streams)
    }
}

/// The arguments with which `xtdoc` runs `xtzip` on input that is no compound file: Python
/// creates a new `xtzip` unit with its default arguments, which is not lenient.
#[cfg(feature = "formats-archive")]
fn zip_args(args: &Args) -> Args {
    let mut zip = args.clone();
    zip.generic.lenient = 0;
    zip
}

impl PathExtractor for XtDoc {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let document = match OleFile::new(&data.data) {
            Ok(document) => document,
            Err(error) if error.is_ole_file_error() => {
                log_info(args, format!("error, {}, treating input as zip file", error));
                return unpack_zip(data, args, items);
            }
            Err(error) => return Err(error.into()),
        };
        for stream in XtDoc::streams(&document, args)? {
            items.push(Item::new(stream.path, stream.data));
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.starts_with(&crate::ole::file::MAGIC) {
            return Some(true);
        }
        Some(crate::id::is_likely_doc(data))
    }
}

#[cfg(feature = "formats-archive")]
fn unpack_zip<'a>(data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
    use crate::units::formats::archive::xtzip::XtZip;
    let zip = zip_args(args);
    XtZip::default().unpack(data, &zip, items)
}

#[cfg(not(feature = "formats-archive"))]
fn unpack_zip<'a>(_data: &'a Chunk, _args: &Args, _items: &mut Vec<Item<'a>>) -> Result<()> {
    Err(crate::error::Error::NotImplemented("xtdoc: zip input needs the feature formats-archive".into()))
}
