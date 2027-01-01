//! `swf`: extracts multimedia data and ActionScript bytecode from Shockwave Flash files.

use std::io::Read;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{Item, PathExtractor};
use crate::id::{get_media_format, Fmt};
use crate::structures::StructReader;
#[cfg(feature = "compression")]
use crate::units::compression::zl;
/// The inflater of the unit `zl`, compiled here as well when its feature is not enabled.
#[cfg(not(feature = "compression"))]
#[allow(dead_code)]
#[path = "../../compression/zl.rs"]
mod zl;
use zl::{Inflater, Outcome};

/// Extract content from Shockwave Flash (SWF) files.
#[derive(Default)]
pub struct Swf;

mod tag {
    pub const END: u32 = 0;
    pub const DEFINE_BITS: u32 = 6;
    pub const JPEG_TABLES: u32 = 8;
    pub const DEFINE_FONT: u32 = 10;
    pub const DO_ACTION: u32 = 12;
    pub const DEFINE_SOUND: u32 = 14;
    pub const DEFINE_BITS_LOSSLESS: u32 = 20;
    pub const DEFINE_BITS_JPEG2: u32 = 21;
    pub const DEFINE_BITS_JPEG3: u32 = 35;
    pub const DEFINE_BITS_LOSSLESS2: u32 = 36;
    pub const DEFINE_FONT2: u32 = 48;
    pub const DO_INIT_ACTION: u32 = 59;
    pub const VIDEO_FRAME: u32 = 61;
    pub const DO_ABC: u32 = 72;
    pub const DEFINE_FONT3: u32 = 75;
    pub const SYMBOL_CLASS: u32 = 76;
    pub const DO_ABC2: u32 = 82;
    pub const DEFINE_BINARY_DATA: u32 = 87;
    pub const DEFINE_BITS_JPEG4: u32 = 90;
    pub const DEFINE_FONT4: u32 = 91;
}

fn sound_extension(codec: u8) -> &'static str {
    match codec {
        0 | 1 | 3 => "wav",
        2 => "mp3",
        4..=6 => "pcm",
        11 => "spx",
        _ => "bin",
    }
}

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

/// `zlib.compress` at the default level; the output of zlib itself is not reproduced.
fn zlib_compress(data: &[u8]) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec_zlib(data, 6)
}

/// `lzma.decompress` of an lzma-alone stream with the given properties and size.
fn lzma_alone(props: &[u8], size: u64, data: &[u8]) -> Result<Vec<u8>> {
    let failed = || Error::Value("Compressed data ended before the end-of-stream marker was reached".into());
    if props.len() < 5 {
        return Err(Error::Value("Input format not supported by decoder".into()));
    }
    let dict_size = u32::from_le_bytes([props[1], props[2], props[3], props[4]]);
    let mut reader = lzma_rust2::LzmaReader::new_with_props(data, size, props[0], dict_size, None)
        .map_err(|e| Error::Value(format!("Invalid or unsupported options: {}", e)))?;
    // With a known size, liblzma requires the range decoder to be finished when the last byte
    // is decoded; anything else is corrupt input.
    reader.set_relaxed_end_condition(false);
    let mut out = Vec::new();
    reader.read_to_end(&mut out).map_err(|_| failed())?;
    if (out.len() as u64) < size {
        return Err(failed());
    }
    // liblzma also refuses an end marker behind the last byte of a stream of known size, which
    // the reader accepts. Decoding one byte more finds the marker as a distance that overflows.
    let mut probe = lzma_rust2::LzmaReader::new_with_props(data, size.saturating_add(1), props[0], dict_size, None)
        .map_err(|e| Error::Value(format!("Invalid or unsupported options: {}", e)))?;
    let mut sink = Vec::new();
    if let Err(e) = probe.read_to_end(&mut sink) {
        if e.kind() != std::io::ErrorKind::UnexpectedEof {
            return Err(Error::Value("Corrupt input data".into()));
        }
    }
    Ok(out)
}

struct Tag<'a> {
    code: u32,
    data: &'a [u8],
}

/// `SWF.Parse`: the tags of the file.
fn parse(data: &[u8]) -> Result<(Vec<u8>, Vec<(u32, usize, usize)>)> {
    let mut reader = StructReader::new(data);
    let signature = reader.read_exactly(3)?;
    let file_length = {
        let compression = signature.to_vec();
        if !matches!(&compression[..], b"FWS" | b"CWS" | b"ZWS") {
            return Err(Error::Value(format!(
                "Invalid SWF signature: {}",
                crate::value::bytes_repr(&compression)
            )));
        }
        let _version = reader.u8()?;
        let file_length = reader.u32()?;
        (compression, file_length)
    };
    let (compression, file_length) = file_length;
    let rest = reader.read(None);
    let body = match &compression[..] {
        b"CWS" => zlib_decompress(rest)?,
        b"ZWS" => {
            let compressed_length = {
                let mut b = [0u8; 4];
                for (k, v) in rest.iter().take(4).enumerate() {
                    b[k] = *v;
                }
                u32::from_le_bytes(b) as usize
            };
            let props = &rest[4.min(rest.len())..9.min(rest.len())];
            let end = (4 + compressed_length).min(rest.len()).max(9.min(rest.len()));
            let lzma_data = &rest[9.min(rest.len())..end];
            let Some(size) = (file_length as i64).checked_sub(8).filter(|s| *s >= 0) else {
                return Err(Error::Value("argument out of range".into()));
            };
            lzma_alone(props, size as u64, lzma_data)?
        }
        _ => rest.to_vec(),
    };
    // SWFRect: 5 bits of size and four signed values of that many bits, most significant first.
    let bit = |k: usize| -> Result<u32> {
        let byte = *body.get(k / 8).ok_or_else(|| Error::Value("unexpected end of data while reading bits".into()))?;
        Ok(((byte >> (7 - k % 8)) & 1) as u32)
    };
    let mut nbits = 0usize;
    for k in 0..5 {
        nbits = nbits << 1 | bit(k)? as usize;
    }
    if nbits == 0 {
        // The reference converts values of zero bits to signed ones with a shift by -1; see
        // bugs/formats1.md.
        return Err(Error::Value("negative shift count".into()));
    }
    let total = 5 + 4 * nbits;
    if total > 0 {
        bit(total - 1)?;
    }
    let mut body_reader = StructReader::new(&body);
    body_reader.seekset(total.div_ceil(8) as i64);
    let _frame_rate = body_reader.u16()?;
    let _frame_count = body_reader.u16()?;
    let mut tags = Vec::new();
    while !body_reader.eof() {
        let code_and_length = body_reader.u16()?;
        let code = (code_and_length >> 6) as u32;
        let mut length = (code_and_length & 0x3F) as usize;
        if length == 0x3F {
            length = body_reader.u32()? as usize;
        }
        let start = body_reader.tell();
        body_reader.read_exactly(length)?;
        tags.push((code, start, length));
        if code == tag::END {
            break;
        }
    }
    Ok((body, tags))
}

/// `reconstruct_jpeg`.
fn reconstruct_jpeg(data: &[u8], tables: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    match tables {
        Some(tables) => {
            let mut t = tables;
            if t.starts_with(b"\xFF\xD8") {
                t = &t[2..];
            }
            if t.ends_with(b"\xFF\xD9") {
                t = &t[..t.len() - 2];
            }
            let mut image = data;
            if image.starts_with(b"\xFF\xD8") {
                image = &image[2..];
            }
            out.extend_from_slice(b"\xFF\xD8");
            out.extend_from_slice(t);
            out.extend_from_slice(image);
        }
        None => out.extend_from_slice(data),
    }
    let mut result = Vec::with_capacity(out.len() + 4);
    let mut k = 0;
    while k < out.len() {
        if k + 3 < out.len() && out[k] == 0xFF && out[k + 1] == 0xD9 && out[k + 2] == 0xFF && out[k + 3] == 0xD8 {
            k += 4;
            continue;
        }
        result.push(out[k]);
        k += 1;
    }
    if !result.starts_with(b"\xFF\xD8") {
        result.splice(0..0, [0xFF, 0xD8]);
    }
    if !result.ends_with(b"\xFF\xD9") {
        result.extend_from_slice(b"\xFF\xD9");
    }
    result
}

fn png_chunk(kind: &[u8], data: &[u8]) -> Vec<u8> {
    let mut chunk = Vec::with_capacity(data.len() + 12);
    chunk.extend_from_slice(&(data.len() as u32).to_be_bytes());
    chunk.extend_from_slice(kind);
    chunk.extend_from_slice(data);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(kind);
    hasher.update(data);
    chunk.extend_from_slice(&hasher.finalize().to_be_bytes());
    chunk
}

fn slice(data: &[u8], start: usize, end: usize) -> &[u8] {
    let s = start.min(data.len());
    &data[s..end.min(data.len()).max(s)]
}

/// `reconstruct_png`.
fn reconstruct_png(width: u16, height: u16, alpha: bool, format: u8, table_size: usize, zdata: &[u8]) -> Result<Vec<u8>> {
    let raw = zlib_decompress(zdata)?;
    let (w, h) = (width as usize, height as usize);
    let mut png = b"\x89PNG\r\n\x1A\n".to_vec();
    let ihdr = |color_type: u8| {
        let mut v = Vec::new();
        v.extend_from_slice(&(width as u32).to_be_bytes());
        v.extend_from_slice(&(height as u32).to_be_bytes());
        v.extend_from_slice(&[8, color_type, 0, 0, 0]);
        v
    };
    let index_error = || Error::Index("index out of range".into());
    match format {
        3 => {
            png.extend(png_chunk(b"IHDR", &ihdr(3)));
            let entry = if alpha { 4 } else { 3 };
            let table_bytes = table_size * entry;
            let palette = slice(&raw, 0, table_bytes);
            let pixels = slice(&raw, table_bytes, raw.len());
            let mut plte = Vec::new();
            let mut trns = Vec::new();
            for i in 0..table_size {
                let offset = i * entry;
                if alpha {
                    plte.extend_from_slice(slice(palette, offset + 1, offset + 4));
                    trns.push(*palette.get(offset).ok_or_else(index_error)?);
                } else {
                    plte.extend_from_slice(slice(palette, offset, offset + 3));
                }
            }
            png.extend(png_chunk(b"PLTE", &plte));
            if alpha {
                png.extend(png_chunk(b"tRNS", &trns));
            }
            let mut rows = Vec::new();
            for y in 0..h {
                rows.push(0);
                rows.extend_from_slice(slice(pixels, y * w, y * w + w));
            }
            png.extend(png_chunk(b"IDAT", &zlib_compress(&rows)));
        }
        4 => {
            png.extend(png_chunk(b"IHDR", &ihdr(2)));
            let mut rows = Vec::new();
            for y in 0..h {
                rows.push(0);
                for x in 0..w {
                    let offset = y * w * 2 + x * 2;
                    let p = slice(&raw, offset, offset + 2);
                    let pixel = p.iter().rev().fold(0u32, |a, b| a << 8 | *b as u32);
                    rows.push((((pixel >> 10) & 0x1F) * 255 / 31) as u8);
                    rows.push((((pixel >> 5) & 0x1F) * 255 / 31) as u8);
                    rows.push(((pixel & 0x1F) * 255 / 31) as u8);
                }
            }
            png.extend(png_chunk(b"IDAT", &zlib_compress(&rows)));
        }
        5 => {
            png.extend(png_chunk(b"IHDR", &ihdr(if alpha { 6 } else { 2 })));
            let mut rows = Vec::new();
            for y in 0..h {
                rows.push(0);
                for x in 0..w {
                    let offset = y * w * 4 + x * 4;
                    if alpha {
                        let at = |k: usize| raw.get(k).copied().ok_or_else(index_error);
                        let a = at(offset)? as u32;
                        let (mut r, mut g, mut b) = (at(offset + 1)? as u32, at(offset + 2)? as u32, at(offset + 3)? as u32);
                        if a > 0 && a < 255 {
                            r = (r * 255 / a).min(255);
                            g = (g * 255 / a).min(255);
                            b = (b * 255 / a).min(255);
                        }
                        rows.extend_from_slice(&[r as u8, g as u8, b as u8, a as u8]);
                    } else {
                        rows.extend_from_slice(slice(&raw, offset + 1, offset + 4));
                    }
                }
            }
            png.extend(png_chunk(b"IDAT", &zlib_compress(&rows)));
        }
        _ => return Err(Error::Value(format!("Unknown lossless bitmap format code: {}", format))),
    }
    png.extend(png_chunk(b"IEND", b""));
    Ok(png)
}

/// A name from the bytes of a C string: UTF-8, or Latin-1 where that fails.
fn decode_name(raw: &[u8]) -> String {
    match std::str::from_utf8(raw) {
        Ok(s) => s.to_string(),
        Err(_) => raw.iter().map(|&b| b as char).collect(),
    }
}

impl PathExtractor for Swf {
    fn unpack<'a>(&mut self, data: &'a Chunk, _args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let (body, spans) = parse(&data.data)?;
        let tags: Vec<Tag> = spans.iter().map(|&(code, start, len)| Tag { code, data: &body[start..start + len] }).collect();
        let mut jpeg_tables: Option<&[u8]> = None;
        let mut symbols: Vec<(u16, String)> = Vec::new();
        for t in &tags {
            if t.code == tag::JPEG_TABLES {
                if !t.data.is_empty() {
                    jpeg_tables = Some(t.data);
                }
            } else if t.code == tag::SYMBOL_CLASS {
                let mut reader = StructReader::new(t.data);
                let count = reader.u16()?;
                for _ in 0..count {
                    let id = reader.u16()?;
                    let name = decode_name(reader.read_c_string()?);
                    if !name.is_empty() {
                        match symbols.iter_mut().find(|(k, _)| *k == id) {
                            Some(entry) => entry.1 = name,
                            None => symbols.push((id, name)),
                        }
                    }
                }
            }
        }
        let name = |id: u16| -> String {
            if let Some((_, name)) = symbols.iter().find(|(k, _)| *k == id) {
                let name = name.replace('\\', "/");
                let name = name.rsplit('/').next().unwrap_or("").replace('\0', "");
                if !name.is_empty() {
                    return name;
                }
            }
            id.to_string()
        };
        for t in &tags {
            let mut reader = StructReader::new(t.data);
            match t.code {
                tag::DEFINE_BITS => {
                    let id = reader.u16()?;
                    let image = reader.read(None);
                    items.push(Item::new(format!("images/{}.jpg", name(id)), reconstruct_jpeg(image, jpeg_tables)));
                }
                tag::DEFINE_BITS_JPEG2 => {
                    let id = reader.u16()?;
                    let image = reader.read(None);
                    let (ext, payload) = if image.starts_with(b"\x89PNG\r\n\x1A\n") {
                        ("png", image.to_vec())
                    } else if image.starts_with(b"GIF87a") || image.starts_with(b"GIF89a") {
                        ("gif", image.to_vec())
                    } else {
                        ("jpg", reconstruct_jpeg(image, None))
                    };
                    items.push(Item::new(format!("images/{}.{}", name(id), ext), payload));
                }
                tag::DEFINE_BITS_JPEG3 | tag::DEFINE_BITS_JPEG4 => {
                    let id = reader.u16()?;
                    let alpha_offset = reader.u32()? as usize;
                    if t.code == tag::DEFINE_BITS_JPEG4 {
                        reader.u16()?;
                    }
                    let image = reader.read_exactly(alpha_offset)?;
                    items.push(Item::new(format!("images/{}.jpg", name(id)), reconstruct_jpeg(image, None)));
                }
                tag::DEFINE_BITS_LOSSLESS | tag::DEFINE_BITS_LOSSLESS2 => {
                    let id = reader.u16()?;
                    let format = reader.u8()?;
                    let w = reader.u16()?;
                    let h = reader.u16()?;
                    let table_size = if format == 3 { reader.u8()? as usize + 1 } else { 0 };
                    let zdata = reader.read(None);
                    let alpha = t.code == tag::DEFINE_BITS_LOSSLESS2;
                    let png = reconstruct_png(w, h, alpha, format, table_size, zdata)?;
                    items.push(Item::new(format!("images/{}.png", name(id)), png));
                }
                tag::DEFINE_SOUND => {
                    let id = reader.u16()?;
                    let flags = reader.u8()?;
                    reader.u32()?;
                    let sound = reader.read(None);
                    let ext = sound_extension((flags >> 4) & 0xF);
                    items.push(Item::new(format!("sounds/{}.{}", name(id), ext), sound.to_vec()));
                }
                tag::VIDEO_FRAME => {
                    let stream = reader.u16()?;
                    let frame = reader.u16()?;
                    items.push(Item::new(format!("video/{}/{}.bin", stream, frame), reader.read(None).to_vec()));
                }
                tag::DO_ACTION => items.push(Item::new("scripts/doaction.as", t.data.to_vec())),
                tag::DO_INIT_ACTION => {
                    let sprite = reader.u16()?;
                    items.push(Item::new(format!("scripts/initaction_{}.as", sprite), reader.read(None).to_vec()));
                }
                tag::DO_ABC => items.push(Item::new("scripts/abc.abc", t.data.to_vec())),
                tag::DO_ABC2 => {
                    reader.u32()?;
                    let mut abc_name = decode_name(reader.read_c_string()?);
                    if abc_name.is_empty() {
                        abc_name = "abc".to_string();
                    }
                    items.push(Item::new(format!("scripts/{}.abc", abc_name), reader.read(None).to_vec()));
                }
                tag::DEFINE_BINARY_DATA => {
                    let id = reader.u16()?;
                    reader.u32()?;
                    items.push(Item::new(format!("binary/{}.bin", name(id)), reader.read(None).to_vec()));
                }
                tag::DEFINE_FONT | tag::DEFINE_FONT2 | tag::DEFINE_FONT3 | tag::DEFINE_FONT4 => {
                    let id = reader.u16()?;
                    items.push(Item::new(format!("fonts/{}.font", id), t.data.to_vec()));
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(get_media_format(data) == Some(Fmt::SWF))
    }
}
