//! `png`: extracts the raw data chunks of a PNG image; a port of `refinery.units.formats.png`
//! and of the parser in `refinery.lib.png`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{Item, PathExtractor};
use crate::id::{buffer_offset, get_image_format, Fmt};
use crate::json::{self, Json};
use crate::structures::StructReader;

/// Extract raw data chunks from a PNG image.
#[derive(Default)]
pub struct Png;

pub const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1A\n";

/// The chunk types that `PngChunkType` names.
const PNG_CHUNK_TYPES: &[&str] = &[
    "IHDR", "PLTE", "IDAT", "IEND", "bKGD", "cHRM", "cICP", "dSIG", "eXIf", "gAMA", "hIST", "iCCP", "iTXt",
    "pHYs", "sBIT", "sPLT", "sRGB", "sTER", "tEXt", "tIME", "tRNS", "zTXt",
];

pub struct PngChunk<'a> {
    pub offset: usize,
    pub tag: &'a [u8],
    pub data: &'a [u8],
    pub crc: u32,
}

impl<'a> PngChunk<'a> {
    /// The name of the type if `PngChunkType` knows it.
    pub fn known(&self) -> Option<&'static str> {
        PNG_CHUNK_TYPES.iter().copied().find(|t| t.as_bytes() == self.tag)
    }

    /// `type_name`: the name of the type, or the tag decoded as ASCII with replacements.
    pub fn type_name(&self) -> String {
        match self.known() {
            Some(name) => name.to_string(),
            None => self.tag.iter().map(|b| if *b < 0x80 { *b as char } else { '\u{FFFD}' }).collect(),
        }
    }

    fn is(&self, tag: &str) -> bool {
        self.tag == tag.as_bytes()
    }
}

pub struct PngIhdr {
    pub width: u32,
    pub height: u32,
    pub bit_depth: u8,
    pub color_type: u8,
    pub compression: u8,
    pub filter: u8,
    pub interlace: u8,
}

impl PngIhdr {
    fn parse(data: &[u8]) -> Result<PngIhdr> {
        let mut reader = StructReader::with_order(data, true);
        Ok(PngIhdr {
            width: reader.u32()?,
            height: reader.u32()?,
            bit_depth: reader.u8()?,
            color_type: reader.u8()?,
            compression: reader.u8()?,
            filter: reader.u8()?,
            interlace: reader.u8()?,
        })
    }

    fn to_json(&self) -> Json {
        Json::Object(vec![
            ("width".into(), Json::int(self.width)),
            ("height".into(), Json::int(self.height)),
            ("bit_depth".into(), Json::int(self.bit_depth)),
            ("color_type".into(), Json::int(self.color_type)),
            ("compression".into(), Json::int(self.compression)),
            ("filter".into(), Json::int(self.filter)),
            ("interlace".into(), Json::int(self.interlace)),
        ])
    }
}

/// A parsed PNG image: the class `Png` of `refinery.lib.png`.
pub struct PngImage<'a> {
    pub ihdr: Option<PngIhdr>,
    pub chunks: Vec<PngChunk<'a>>,
    /// Indices into `chunks`.
    pub text_chunks: Vec<usize>,
    pub meta_chunks: Vec<usize>,
}

impl<'a> PngImage<'a> {
    pub fn parse(data: &'a [u8]) -> Result<PngImage<'a>> {
        let mut reader = StructReader::with_order(data, true);
        let signature = reader.read_exactly(8)?;
        if signature != PNG_SIGNATURE {
            return Err(Error::Value("Invalid PNG signature.".into()));
        }
        let mut image = PngImage { ihdr: None, chunks: Vec::new(), text_chunks: Vec::new(), meta_chunks: Vec::new() };
        while !reader.eof() {
            let offset = reader.tell();
            let size = reader.u32()? as usize;
            let tag = reader.read_exactly(4)?;
            let data = reader.read_exactly(size)?;
            let crc = reader.u32()?;
            let chunk = PngChunk { offset, tag, data, crc };
            let index = image.chunks.len();
            let end = chunk.is("IEND");
            if chunk.is("IHDR") {
                if image.ihdr.is_some() {
                    return Err(Error::Value("Duplicate IHDR chunk in PNG file.".into()));
                }
                image.ihdr = Some(PngIhdr::parse(chunk.data)?);
            } else if chunk.is("tEXt") || chunk.is("zTXt") || chunk.is("iTXt") {
                image.text_chunks.push(index);
            } else if chunk.known().is_some() && !(chunk.is("PLTE") || chunk.is("IDAT") || end) {
                image.meta_chunks.push(index);
            }
            image.chunks.push(chunk);
            if end {
                break;
            }
        }
        Ok(image)
    }
}

/// `zlib.decompress`.
fn zlib_decompress(data: &[u8]) -> Result<Vec<u8>> {
    miniz_oxide::inflate::decompress_to_vec_zlib(data)
        .map_err(|e| Error::Value(format!("Error while decompressing data: {:?}", e.status)))
}

fn nul(data: &[u8]) -> Option<usize> {
    buffer_offset(data, b"\0", 0, None, false)
}

impl PathExtractor for Png {
    fn unpack<'a>(&mut self, data: &'a Chunk, _args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let image = PngImage::parse(&data.data)?;
        for (k, chunk) in image.chunks.iter().enumerate() {
            items.push(Item::new(format!("chunks/{}.{}", k, chunk.type_name()), chunk.data));
        }
        for (k, index) in image.text_chunks.iter().enumerate() {
            let chunk = &image.chunks[*index];
            let path = format!("text/{}", k);
            let text: &'a [u8] = chunk.data;
            if chunk.is("tEXt") {
                let text = match nul(text) {
                    Some(sep) => &text[sep + 1..],
                    None => text,
                };
                items.push(Item::new(path, text));
            } else if chunk.is("zTXt") {
                match nul(text) {
                    Some(sep) => {
                        let Some(compression) = text.get(sep + 1) else {
                            // bugs/formats3.md: the reference fails with an IndexError.
                            return Err(Error::Index("index out of range".into()));
                        };
                        if *compression == 0 {
                            let rest = &text[sep + 2..];
                            items.push(Item::lazy(path, move || zlib_decompress(rest)));
                        } else {
                            items.push(Item::new(path, text));
                        }
                    }
                    None => items.push(Item::new(path, text)),
                }
            } else {
                match nul(text) {
                    Some(sep) if text.len() - (sep + 1) >= 2 => {
                        let mut rest = &text[sep + 1..];
                        let compressed = rest[0];
                        let method = rest[1];
                        rest = &rest[2..];
                        if let Some(sep2) = nul(rest) {
                            rest = &rest[sep2 + 1..];
                            if let Some(sep3) = nul(rest) {
                                rest = &rest[sep3 + 1..];
                            }
                        }
                        if compressed != 0 && method == 0 {
                            items.push(Item::lazy(path, move || zlib_decompress(rest)));
                        } else {
                            items.push(Item::new(path, rest));
                        }
                    }
                    _ => items.push(Item::new(path, text)),
                }
            }
        }
        for (k, index) in image.meta_chunks.iter().enumerate() {
            let chunk = &image.chunks[*index];
            items.push(Item::new(format!("meta/{}.{}", k, chunk.type_name()), chunk.data));
        }
        if let Some(ihdr) = &image.ihdr {
            items.push(Item::new("meta/dimensions.json", json::dumps(&ihdr.to_json(), true)));
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(get_image_format(data) == Some(Fmt::PNG))
    }
}
