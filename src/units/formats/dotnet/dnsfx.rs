//! `dnsfx`: extracts files from .NET single-file bundle applications.

use num_bigint::BigInt;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::dotnet::error::DnError;
use crate::dotnet::reader::{Codec, DnReader};
use crate::error::{Error, Result};
use crate::extract::{Item, PathExtractor};
use crate::id::{buffer_contains, buffer_offset};
use crate::log::Level;
use crate::unit::Instance;

use super::fail;

/// Extracts files from .NET (dotnet) single-file bundle applications.
#[derive(Default)]
pub struct DnSfx;

/// The SHA-256 hash of `.net core bundle`, which marks the bundle.
const SIGNATURE: [u8; 32] = [
    0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32, 0x13, 0xf5, 0xb9,
    0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
];

/// `SizeInt(size)!r`.
fn size_repr(size: u64) -> String {
    crate::format::size_repr(&BigInt::from(size))
}

/// `_find_bundle_manifest_offset`.
fn manifest_offset(data: &[u8]) -> Result<u64> {
    let Some(position) = buffer_offset(data, &SIGNATURE, 0, None, false) else {
        return Err(Error::Value("Cannot find valid Bundle Manifest offset. Is this a .NET Bundle?".into()));
    };
    // `data[position - 8:position]` with the slice semantics of Python.
    let length = data.len() as i64;
    let mut start = position as i64 - 8;
    if start < 0 {
        start = (start + length).max(0);
    }
    let start = start as usize;
    let bytes = if start < position { &data[start..position] } else { &[][..] };
    Ok(bytes.iter().rev().fold(0u64, |acc, b| acc << 8 | *b as u64))
}

/// `data | zl | bytearray`.
fn inflate(data: &[u8]) -> Result<Vec<u8>> {
    let none: [&str; 0] = [];
    let mut zl = Instance::assemble("zl", &none)?;
    let mut out = Vec::new();
    for chunk in zl.act(Chunk::new(data.to_vec()))? {
        out.extend_from_slice(&chunk.data);
    }
    Ok(out)
}

fn seek(reader: &mut DnReader, offset: u64) {
    reader.seekset(offset.min(i64::MAX as u64) as i64);
}

/// The path of an entry, its data and whether that data is compressed.
type Entry<'a> = (String, &'a [u8], bool);

fn read_entry<'a>(r: &mut DnReader<'a>, major: u32, args: &Args) -> std::result::Result<Entry<'a>, DnError> {
    let offset = r.eu64()?;
    let size = r.eu64()?;
    let compressed = if major >= 6 { r.eu64()? } else { 0 };
    let kind = r.eu8()?;
    let path = r.read_dn_string_primitive(None, 1, Codec::Latin1)?;
    if args.logs(Level::Debug) {
        let mut message =
            format!("read item at offset 0x{:08X}, type 0x{:02X}, size {}", offset, kind, size_repr(size));
        if compressed != 0 {
            message.push_str(&format!(", compressed to size {}", size_repr(compressed)));
        } else {
            message.push_str(", uncompressed");
        }
        args.log_debug(message);
    }
    let position = r.tell();
    seek(r, offset);
    let n = if compressed != 0 { compressed } else { size };
    let item = r.read(Some(n.min(usize::MAX as u64) as usize));
    r.seekset(position as i64);
    Ok((path, item, compressed != 0))
}

impl PathExtractor for DnSfx {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let data = &data.data[..];
        let mut reader = DnReader::new(data);
        let r = &mut reader;
        seek(r, manifest_offset(data)?);
        let major = r.eu32().map_err(fail)?;
        let minor = r.eu32().map_err(fail)?;
        args.log_info(format!("version {}.{}", major, minor));
        let count = r.eu32().map_err(fail)?;
        let bundle = r.read_dn_string_primitive(None, 1, Codec::Latin1).map_err(fail)?;
        args.log_info(format!("bundle {} contains {} files", bundle, count));
        if major >= 2 {
            for _ in 0..5 {
                r.eu64().map_err(fail)?;
            }
        }
        for _ in 0..count {
            match read_entry(r, major, args) {
                Ok((path, item, true)) => items.push(Item::new(path, inflate(item)?)),
                Ok((path, item, false)) => items.push(Item::new(path, item)),
                Err(DnError::Eof { .. }) => {
                    args.log_warn("unexpected EOF while parsing bundle, terminating");
                    break;
                }
                Err(error) => return Err(fail(error)),
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(buffer_contains(data, &SIGNATURE))
    }
}
