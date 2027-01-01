//! `jpeg`: extracts the raw segments of a JPEG image; a port of `refinery.units.formats.jpeg`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{log_warn, Item, PathExtractor};
use crate::id::{get_image_format, Fmt};
use crate::json::{self, Json};
use crate::structures::StructReader;

/// Extract the raw segments from a JPG image.
#[derive(Default)]
pub struct Jpeg;

/// The name of a marker in `JpegMarker`, or `None` if the enumeration has no such member.
fn marker_name(marker: u8) -> Option<&'static str> {
    Some(match marker {
        0xD8 => "StartOfImage",
        0xD9 => "EndOfImage",
        0xDA => "StartOfScan",
        0xC0 => "DCTBaseline",
        0xC1 => "DCTExtendedSequential",
        0xC2 => "DCTProgressive",
        0xC3 => "Lossless",
        0xC5 => "DifferentialDCTSequential",
        0xC6 => "DifferentialDCTProgressive",
        0xC7 => "DifferentialLossless",
        0xC8 => "Extension",
        0xC9 => "ArithmeticDCTExtendedSequential",
        0xCA => "ArithmeticDCTProgressive",
        0xCB => "ArithmeticLossless",
        0xCD => "ArithmeticDifferentialDCTSequential",
        0xCE => "ArithmeticDifferentialDCTProgressive",
        0xCF => "ArithmeticDifferentialLossless",
        0xDB => "DefineQuantizationTable",
        0xC4 => "DefineHuffmanTable",
        0xCC => "DefineArithmeticConditioning",
        0xDD => "DefineRestartInterval",
        0xDC => "DefineNumberOfLines",
        0xDE => "DefineHierarchicalProgression",
        0xDF => "ExpandReferenceComponents",
        0xFE => "Comment",
        0x01 => "Temporary",
        0xD0 => "RST0",
        0xD1 => "RST1",
        0xD2 => "RST2",
        0xD3 => "RST3",
        0xD4 => "RST4",
        0xD5 => "RST5",
        0xD6 => "RST6",
        0xD7 => "RST7",
        0xE0 => "App00",
        0xE1 => "App01",
        0xE2 => "App02",
        0xE3 => "App03",
        0xE4 => "App04",
        0xE5 => "App05",
        0xE6 => "App06",
        0xE7 => "App07",
        0xE8 => "App08",
        0xE9 => "App09",
        0xEA => "App10",
        0xEB => "App11",
        0xEC => "App12",
        0xED => "App13",
        0xEE => "App14",
        0xEF => "App15",
        0xF0 => "Ext00",
        0xF1 => "Ext01",
        0xF2 => "Ext02",
        0xF3 => "Ext03",
        0xF4 => "Ext04",
        0xF5 => "Ext05",
        0xF6 => "Ext06",
        0xF7 => "Ext07",
        0xF8 => "Ext08",
        0xF9 => "Ext09",
        0xFA => "Ext10",
        0xFB => "Ext11",
        0xFC => "Ext12",
        0xFD => "Ext13",
        _ => return None,
    })
}

fn is_standalone(marker: u8) -> bool {
    marker == 0x01 || (0xD0..0xDA).contains(&marker)
}

fn is_frame(marker: u8) -> bool {
    (0xC0..0xD0).contains(&marker) && !matches!(marker, 0xC4 | 0xC8 | 0xCC)
}

/// The start of the first run of `0xFF` bytes that is not preceded by `0xFF` and is followed by
/// a byte that `follows` accepts: a search for `(?<!\xFF)\xFF+(?=[...])`.
fn search_marker(data: &[u8], follows: impl Fn(u8) -> bool) -> Option<usize> {
    let mut i = 0;
    while i < data.len() {
        if data[i] != 0xFF {
            i += 1;
            continue;
        }
        let start = i;
        while i < data.len() && data[i] == 0xFF {
            i += 1;
        }
        if i < data.len() && follows(data[i]) {
            return Some(start);
        }
    }
    None
}

/// `_MARKER`
fn search_any_marker(data: &[u8]) -> Option<usize> {
    search_marker(data, |b| b != 0x00)
}

/// `_END_OF_SCAN`
fn search_end_of_scan(data: &[u8]) -> Option<usize> {
    search_marker(data, |b| b != 0x00 && !(0xD0..=0xD7).contains(&b))
}

struct Stream<'a> {
    marker: u8,
    /// All bytes of the stream, from the fill bytes to the end of the scan data.
    raw: &'a [u8],
    size: isize,
    data: &'a [u8],
    scan: &'a [u8],
}

/// Why a stream could not be read: the end of the data, or an error of the reference.
enum StreamError {
    Eof,
    Fail(Error),
}

fn parse_stream<'a>(reader: &mut StructReader<'a>, all: &'a [u8]) -> std::result::Result<Stream<'a>, StreamError> {
    let offset = reader.tell();
    let h = reader.u8().map_err(|_| StreamError::Eof)?;
    if h != 0xFF {
        return Err(StreamError::Fail(Error::Value(format!("Invalid magic byte {:#04x} at start of stream.", h))));
    }
    let marker = loop {
        let m = reader.u8().map_err(|_| StreamError::Eof)?;
        if m != 0xFF {
            break m;
        }
    };
    if marker_name(marker).is_none() {
        return Err(StreamError::Fail(Error::Value(format!("{} is not a valid JpegMarker", marker))));
    }
    let mut stream = Stream { marker, raw: &[], size: 0, data: &[], scan: &[] };
    if !is_standalone(marker) {
        let size = reader.u16().map_err(|_| StreamError::Eof)? as isize - 2;
        if size < 0 {
            return Err(StreamError::Fail(Error::Value(format!("Invalid size {}.", size))));
        }
        stream.size = size;
        stream.data = reader.read(Some(size as usize));
        if marker == 0xDA {
            let end = search_end_of_scan(reader.peek(None));
            stream.scan = reader.read(end);
        }
    }
    stream.raw = &all[offset..reader.tell()];
    Ok(stream)
}

struct Sof {
    precision: u8,
    height: u16,
    width: u16,
    components: Vec<(u8, u8, u8, u8)>,
}

impl Sof {
    fn parse(data: &[u8]) -> Result<Sof> {
        let mut reader = StructReader::with_order(data, true);
        let precision = reader.u8()?;
        let height = reader.u16()?;
        let width = reader.u16()?;
        let count = reader.u8()?;
        let mut components = Vec::new();
        for _ in 0..count {
            let id = reader.u8()?;
            let hv = reader.u8()?;
            let qt = reader.u8()?;
            components.push((id, hv >> 4, hv & 15, qt));
        }
        Ok(Sof { precision, height, width, components })
    }

    fn to_json(&self) -> Json {
        let components = self
            .components
            .iter()
            .map(|(id, hs, vs, qt)| {
                Json::Object(vec![
                    ("id".into(), Json::int(*id)),
                    ("hs".into(), Json::int(*hs)),
                    ("vs".into(), Json::int(*vs)),
                    ("qt".into(), Json::int(*qt)),
                ])
            })
            .collect();
        Json::Object(vec![
            ("precision".into(), Json::int(self.precision)),
            ("height".into(), Json::int(self.height)),
            ("width".into(), Json::int(self.width)),
            ("components".into(), Json::Array(components)),
        ])
    }
}

struct Image<'a> {
    streams: Vec<Stream<'a>>,
    junk: Vec<&'a [u8]>,
    sof: Option<Sof>,
    /// Indices into `streams`.
    scans: Vec<usize>,
    comments: Vec<usize>,
    meta: Vec<usize>,
    /// The number of bytes that belong to the image.
    size: usize,
}

impl<'a> Image<'a> {
    fn parse(data: &'a [u8]) -> Result<Image<'a>> {
        let mut image =
            Image { streams: vec![], junk: vec![], sof: None, scans: vec![], comments: vec![], meta: vec![], size: 0 };
        let mut reader = StructReader::with_order(data, true);
        if reader.peek(Some(2)) != b"\xFF\xD8" {
            return Err(Error::Value("The data does not begin with a start-of-image marker.".into()));
        }
        while !reader.eof() {
            let start = reader.tell();
            match search_any_marker(reader.peek(None)) {
                Some(0) => {}
                found => {
                    let junk = reader.read(found);
                    image.junk.push(junk);
                    continue;
                }
            }
            let stream = match parse_stream(&mut reader, data) {
                Ok(stream) => stream,
                Err(StreamError::Eof) => {
                    reader.seekset(start as i64);
                    image.junk.push(reader.read(None));
                    break;
                }
                Err(StreamError::Fail(e)) => return Err(e),
            };
            let marker = stream.marker;
            let index = image.streams.len();
            let truncated = (stream.data.len() as isize) < stream.size;
            let sof_data = stream.data;
            image.streams.push(stream);
            if is_frame(marker) {
                if image.sof.is_some() {
                    return Err(Error::Value("Duplicate SOF Stream in File.".into()));
                }
                if !truncated {
                    image.sof = Some(Sof::parse(sof_data)?);
                }
            } else if marker == 0xDA {
                image.scans.push(index);
            } else if marker == 0xFE {
                image.comments.push(index);
            } else if (0xE0..=0xEF).contains(&marker) {
                image.meta.push(index);
            } else if marker == 0xD9 {
                break;
            }
        }
        image.size = reader.tell();
        Ok(image)
    }
}

impl PathExtractor for Jpeg {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let view: &'a [u8] = &data.data;
        let jpg = Image::parse(view)?;
        if !jpg.junk.is_empty() {
            log_warn(args, "the image contains data that belongs to none of its segments");
        }
        if jpg.streams.last().map(|s| s.marker) != Some(0xD9) {
            log_warn(args, "the data ends before the end of the image");
        }
        for (k, stream) in jpg.streams.iter().enumerate() {
            let name = marker_name(stream.marker).unwrap_or("");
            items.push(Item::new(format!("streams/{}.{}", k, name), stream.raw));
        }
        for (k, index) in jpg.comments.iter().enumerate() {
            items.push(Item::new(format!("comments/{}", k), jpg.streams[*index].data));
        }
        for (k, index) in jpg.scans.iter().enumerate() {
            items.push(Item::new(format!("scans/{}", k), jpg.streams[*index].scan));
        }
        for (k, index) in jpg.meta.iter().enumerate() {
            let marker = jpg.streams[*index].marker;
            let extension = match marker {
                0xE0 => ".jfif",
                0xE1 => ".exif",
                0xE2 => ".iccp",
                _ => "",
            };
            let name = marker_name(marker).unwrap_or("").to_lowercase();
            items.push(Item::new(format!("meta/{}.{}{}", k, name, extension), jpg.streams[*index].data));
        }
        if let Some(sof) = &jpg.sof {
            items.push(Item::new("meta/dimensions.json", json::dumps(&sof.to_json(), true)));
        }
        for (k, junk) in jpg.junk.iter().enumerate() {
            items.push(Item::new(format!("junk/{}", k), *junk));
        }
        let overlay = &view[jpg.size.min(view.len())..];
        if !overlay.is_empty() {
            items.push(Item::new("overlay", overlay));
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(get_image_format(data) == Some(Fmt::JPG))
    }
}
