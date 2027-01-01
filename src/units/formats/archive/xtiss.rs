//! `xtiss`: extracts files from InstallShield Setup (ISS) archives.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{archive, log_info, Item, PathExtractor};
use crate::structures::{decode_utf16le, decode_utf8, rfind, StructReader};
use crate::units::compression::zl::{Inflater, Outcome};

/// Extract files from Install Shield Setup (ISS) files.
#[derive(Default)]
pub struct XtIss;

const MAGIC: [(&[u8], u32); 2] = [(b"InstallShield\0", 1), (b"ISSetupStream\0", 2)];

/// `zlib.decompress`.
fn zlib_decompress(data: &[u8]) -> Result<Vec<u8>> {
    let mut inflater = Inflater::new(data, 15);
    match inflater.feed(data.len()) {
        Ok(Outcome::Eof) => Ok(std::mem::take(&mut inflater.out)),
        Ok(Outcome::More) => {
            Err(Error::Value("Error -5 while decompressing data: incomplete or truncated stream".into()))
        }
        Err(message) => Err(Error::Value(format!("Error -3 while decompressing data: {}", message))),
    }
}

fn decrypt(mut data: Vec<u8>, name: &str, is4: bool, unicode: bool) -> Result<Vec<u8>> {
    const SEED: [u8; 4] = [0x13, 0x35, 0x86, 0x07];
    let mut key: Vec<u8> = name.bytes().enumerate().map(|(k, x)| x ^ SEED[k % 4]).collect();
    if is4 && !key.is_empty() {
        key = key.iter().cycle().take(1024).copied().collect();
    }
    if !key.is_empty() {
        for (i, b) in data.iter_mut().enumerate() {
            let k = key[i % key.len()];
            *b = !(k ^ b.rotate_left(4));
        }
    }
    if unicode {
        data = zlib_decompress(&data)?;
    }
    Ok(data)
}

impl PathExtractor for XtIss {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let buffer: &'a [u8] = &data.data;
        let offset = MAGIC.iter().map(|(m, _)| rfind(buffer, m).map(|k| k as i64).unwrap_or(-1)).max().unwrap_or(-1);
        if offset < 0 {
            return Err(Error::Value("ISS magic not found.".into()));
        }
        let mut reader = StructReader::new(buffer);
        reader.seekset(offset);
        let signature = reader.read(Some(14));
        let version = MAGIC
            .iter()
            .find(|(m, _)| *m == signature)
            .map(|(_, v)| *v)
            .ok_or_else(|| Error::Value("invalid signature for ISS archive".into()))?;
        let count = reader.u16()?;
        reader.seekrel(0x04 + 0x08 + 0x02 + 0x10);
        log_info(args, format!("archive contains {} files according to header", count));
        for _ in 0..count {
            let (name, flags, size, unicode);
            if version == 1 {
                let raw = reader.read(Some(260));
                let end = raw.iter().rposition(|b| *b != 0).map(|k| k + 1).unwrap_or(0);
                name = decode_utf8(&raw[..end])?;
                flags = reader.u32()?;
                reader.seekrel(4);
                size = reader.u32()?;
                reader.seekrel(8);
                unicode = reader.u16()?;
                reader.seekrel(30);
            } else {
                let name_length = reader.u32()?;
                flags = reader.u32()?;
                reader.seekrel(2);
                size = reader.u32()?;
                reader.seekrel(8);
                unicode = reader.u16()?;
                name = decode_utf16le(reader.read(Some(name_length as usize)))?;
            }
            let body = reader.read(Some(size as usize));
            let is4 = flags & 4 == 4;
            let key_name = name.clone();
            items.push(archive::pack_lazy(args, name, None, move || {
                decrypt(body.to_vec(), &key_name, is4, unicode != 0)
            })?);
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if !data.starts_with(b"MZ") {
            return Some(false);
        }
        Some(MAGIC.iter().any(|(m, _)| crate::id::buffer_contains(data, m)))
    }
}
