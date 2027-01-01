//! BMP and DIB reader: a port of `PIL/BmpImagePlugin.py` (`BmpImageFile._bitmap`,
//! `BmpRleDecoder`).

use super::open::{Opened, PyErr, PyResult, Reader};
use super::palette::{Palette, PaletteMode};
use super::raw::{self, RawTile};
use super::{Image, InfoValue, Mode};
use crate::error::{Error, Result};

pub fn accept(prefix: &[u8]) -> bool {
    prefix.starts_with(b"BM")
}

pub fn accept_dib(prefix: &[u8]) -> bool {
    prefix.len() >= 4 && [12, 40, 52, 56, 64, 108, 124].contains(&u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]))
}

fn i16(s: &[u8], o: usize) -> PyResult<u32> {
    s.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as u32).ok_or(PyErr::Struct)
}

fn i32(s: &[u8], o: usize) -> PyResult<u32> {
    s.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).ok_or(PyErr::Struct)
}

enum Decoder {
    Raw { stride: usize },
    Rle { rle4: bool },
}

/// The parsed header of a bitmap, ready to load.
pub struct Bitmap {
    pub mode: Mode,
    pub rawmode: &'static str,
    pub width: usize,
    pub height: usize,
    direction: i32,
    decoder: Decoder,
    pub offset: usize,
    palette: Option<Palette>,
    palette_error: bool,
    compression: u32,
    format: &'static str,
}

/// `BmpImageFile._bitmap(header, offset)`; `r` is positioned at the header (or `header` is
/// given as an absolute position).
pub fn bitmap(r: &mut Reader, header: usize, offset: usize) -> PyResult<Bitmap> {
    if header != 0 {
        r.seek(header);
    }
    let header_size = i32(r.read(4), 0)? as i64;
    let hd = r.safe_read((header_size - 4).max(0) as usize)?;
    let (width, height, bits, compression, colors0, padding, direction);
    let (mut rgb_mask, mut rgba_mask) = (None, None);
    if header_size == 12 {
        width = i16(hd, 0)? as i64;
        height = i16(hd, 2)? as i64;
        let _planes = i16(hd, 4)?;
        bits = i16(hd, 6)?;
        compression = 0;
        colors0 = 0;
        padding = 3;
        direction = -1;
    } else if [40, 52, 56, 64, 108, 124].contains(&header_size) {
        let y_flip = *hd.get(7).ok_or(PyErr::Index)? == 0xff;
        direction = if y_flip { 1 } else { -1 };
        width = i32(hd, 0)? as i64;
        height = if y_flip { (1i64 << 32) - i32(hd, 4)? as i64 } else { i32(hd, 4)? as i64 };
        let _planes = i16(hd, 8)?;
        bits = i16(hd, 10)?;
        compression = i32(hd, 12)?;
        let _data_size = i32(hd, 16)?;
        let _ppm = (i32(hd, 20)?, i32(hd, 24)?);
        colors0 = i32(hd, 28)?;
        padding = 4;
        if compression == 3 {
            let mut masks = vec![];
            if hd.len() >= 48 {
                let n = if hd.len() >= 52 { 4 } else { 3 };
                for idx in 0..n {
                    masks.push(i32(hd, 36 + idx * 4)?);
                }
                if n == 3 {
                    masks.push(0);
                }
            } else {
                for _ in 0..3 {
                    masks.push(i32(r.read(4), 0)?);
                }
                masks.push(0);
            }
            rgb_mask = Some((masks[0], masks[1], masks[2]));
            rgba_mask = Some((masks[0], masks[1], masks[2], masks[3]));
        }
    } else {
        return Err(PyErr::Os(format!("Unsupported BMP header type ({})", header_size)));
    }
    let colors = if colors0 == 0 {
        // 1 << bits for any bit count; huge values only matter for palettes
        if bits >= 32 {
            u64::MAX
        } else {
            1u64 << bits
        }
    } else {
        colors0 as u64
    };
    let mut offset = offset;
    if offset as i64 == 14 + header_size && bits <= 8 {
        offset += (padding * colors) as usize;
    }
    let (mut mode, mut rawmode) = match bits {
        1 => (Mode::P, "P;1"),
        4 => (Mode::P, "P;4"),
        8 => (Mode::P, "P"),
        16 => (Mode::RGB, "BGR;15"),
        24 => (Mode::RGB, "BGR"),
        32 => (Mode::RGB, "BGRX"),
        _ => return Err(PyErr::Os(format!("Unsupported BMP pixel depth ({})", bits))),
    };
    let mut rle = None;
    match compression {
        3 => {
            let rgba = rgba_mask.unwrap();
            let rgb = rgb_mask.unwrap();
            let m32: &[((u32, u32, u32, u32), &str)] = &[
                ((0xFF0000, 0xFF00, 0xFF, 0x0), "BGRX"),
                ((0xFF000000, 0xFF0000, 0xFF00, 0x0), "XBGR"),
                ((0xFF000000, 0xFF00, 0xFF, 0x0), "BGXR"),
                ((0xFF000000, 0xFF0000, 0xFF00, 0xFF), "ABGR"),
                ((0xFF, 0xFF00, 0xFF0000, 0xFF000000), "RGBA"),
                ((0xFF0000, 0xFF00, 0xFF, 0xFF000000), "BGRA"),
                ((0xFF000000, 0xFF00, 0xFF, 0xFF0000), "BGAR"),
                ((0x0, 0x0, 0x0, 0x0), "BGRA"),
            ];
            let found = match bits {
                32 => m32.iter().find(|(m, _)| *m == rgba).map(|(_, r)| *r),
                24 if rgb == (0xFF0000, 0xFF00, 0xFF) => Some("BGR"),
                16 if rgb == (0xF800, 0x7E0, 0x1F) => Some("BGR;16"),
                16 if rgb == (0x7C00, 0x3E0, 0x1F) => Some("BGR;15"),
                _ => None,
            };
            match found {
                Some(rm) => {
                    rawmode = rm;
                    if bits == 32 && rm.contains('A') {
                        mode = Mode::RGBA;
                    }
                }
                None => return Err(PyErr::Os("Unsupported BMP bitfields layout".into())),
            }
        }
        0 => {
            if bits == 32 && header == 22 {
                rawmode = "BGRA";
                mode = Mode::RGBA;
            }
        }
        1 | 2 => rle = Some(compression == 2),
        _ => return Err(PyErr::Os(format!("Unsupported BMP compression ({})", compression))),
    }
    let mut palette = None;
    if mode == Mode::P {
        if !(0 < colors && colors <= 65536) {
            return Err(PyErr::Os(format!("Unsupported BMP Palette size ({})", colors)));
        }
        let colors = colors as usize;
        let pal = r.read(padding as usize * colors);
        let mut grayscale = true;
        for ind in 0..colors {
            let val = if colors == 2 { [0usize, 255][ind] } else { ind };
            let p = ind * padding as usize;
            let rgb = pal.get(p..p + 3);
            let v = (val & 255) as u8;
            if rgb != Some(&[v, v, v][..]) {
                grayscale = false;
            }
        }
        if grayscale {
            mode = if colors <= 2 { Mode::One } else { Mode::L };
            rawmode = if colors <= 2 { "1" } else { "L" };
        } else {
            palette = Some(pal.to_vec());
        }
    }
    let mut palette_error = false;
    let palette = match palette {
        Some(p) => {
            let per = padding as usize;
            let n = p.len() / per;
            if n > 256 {
                // putpalette fails when the image is loaded
                palette_error = true;
                None
            } else {
                let mut pal = Palette::new(PaletteMode::Rgb);
                for i in 0..n {
                    pal.colors[4 * i] = p[i * per + 2];
                    pal.colors[4 * i + 1] = p[i * per + 1];
                    pal.colors[4 * i + 2] = p[i * per];
                }
                pal.size = n;
                Some(pal)
            }
        }
        None => None,
    };
    if width == 0 || height <= 0 {
        return Err(PyErr::Syntax("not identified by this driver".into()));
    }
    let decoder = match rle {
        Some(rle4) => Decoder::Rle { rle4 },
        None => Decoder::Raw { stride: (((width as u64 * bits as u64 + 31) >> 3) & !3) as usize },
    };
    let offset = if offset != 0 { offset } else { r.tell() };
    Ok(Bitmap {
        mode,
        rawmode,
        width: width as usize,
        height: height as usize,
        direction,
        decoder,
        offset,
        palette,
        palette_error,
        compression,
        format: "BMP",
    })
}

impl Bitmap {
    pub fn set_format(&mut self, format: &'static str) {
        self.format = format;
    }

    pub fn load(self, data: &[u8]) -> Result<Image> {
        let mut image = raw::blank(self.mode, self.width, self.height);
        if self.mode == Mode::P {
            if self.palette_error {
                return Err(Error::Value("invalid palette size".into()));
            }
            if let Some(p) = self.palette {
                image.palette = Some(p);
            }
        }
        match self.decoder {
            Decoder::Raw { stride } => {
                raw::decode_into(&mut image, data, self.offset, &RawTile { rawmode: self.rawmode, stride, ystep: self.direction })?;
            }
            Decoder::Rle { rle4 } => {
                let decoded = rle_decode(data, self.offset, self.width, self.height, rle4);
                let rawmode = if matches!(self.mode, Mode::One | Mode::L) { "L" } else { "P" };
                raw::set_as_raw(&mut image, &decoded, rawmode, self.direction)?;
            }
        }
        image.format = Some(self.format);
        image.info_set("compression", InfoValue::Int(self.compression as i64));
        Ok(image)
    }
}

/// `BmpRleDecoder.decode`.
fn rle_decode(data: &[u8], offset: usize, xsize: usize, ysize: usize, rle4: bool) -> Vec<u8> {
    let mut r = Reader::new(data);
    r.seek(offset);
    let mut out: Vec<u8> = Vec::new();
    let mut x = 0usize;
    let dest = xsize * ysize;
    while out.len() < dest {
        let pixels = r.read(1);
        let byte = r.read(1);
        if pixels.is_empty() || byte.is_empty() {
            break;
        }
        let mut n = pixels[0] as usize;
        let b = byte[0];
        if n != 0 {
            if x + n > xsize {
                n = xsize.saturating_sub(x);
            }
            if rle4 {
                for i in 0..n {
                    out.push(if i % 2 == 0 { b >> 4 } else { b & 0x0f });
                }
            } else {
                out.extend(std::iter::repeat(b).take(n));
            }
            x += n;
        } else if b == 0 {
            while out.len() % xsize != 0 {
                out.push(0);
            }
            x = 0;
        } else if b == 1 {
            break;
        } else if b == 2 {
            let d = r.read(2);
            if d.len() < 2 {
                break;
            }
            let (right, up) = (d[0] as usize, d[1] as usize);
            let n = (dest - out.len()).min(right + up * xsize);
            out.extend(std::iter::repeat(0).take(n));
            x = out.len() % xsize;
        } else {
            let count = (dest - out.len()).min(b as usize);
            let byte_count;
            let read;
            if rle4 {
                byte_count = (count + 1) / 2;
                read = r.read(byte_count);
                for (i, &v) in read.iter().enumerate() {
                    out.push(v >> 4);
                    if i * 2 + 1 < count {
                        out.push(v & 0x0f);
                    }
                }
            } else {
                byte_count = count;
                read = r.read(byte_count);
                out.extend_from_slice(read);
            }
            if read.len() < byte_count || out.len() == dest {
                break;
            }
            x += b as usize;
            if r.tell() % 2 != 0 {
                r.pos += 1;
            }
        }
    }
    out
}

pub fn open(data: &[u8]) -> PyResult<Opened<'_>> {
    let mut r = Reader::new(data);
    let head = r.read(14);
    if !accept(head) {
        return Err(PyErr::Syntax("Not a BMP file".into()));
    }
    let offset = i32(head, 10)? as usize;
    let bm = bitmap(&mut r, 0, offset)?;
    Ok(Opened { width: bm.width, height: bm.height, load: Box::new(move || bm.load(data)) })
}

pub fn open_dib(data: &[u8]) -> PyResult<Opened<'_>> {
    let mut r = Reader::new(data);
    let mut bm = bitmap(&mut r, 0, 0)?;
    bm.format = "DIB";
    Ok(Opened { width: bm.width, height: bm.height, load: Box::new(move || bm.load(data)) })
}
