//! Image decoding, conversion and encoding with results identical to Pillow (PIL), which the
//! reference implementation uses in the units `imgdb`, `imgto`, `imgtp`, `stego` and `qr`.
//!
//! The pixel storage mirrors Pillow's `ImagingMemoryInstance` so that algorithms of
//! `libImaging` can be ported line by line:
//!
//! - modes `1`, `L`, `P`: one byte per pixel (`1` stores 0 or 255);
//! - `I;16`, `I;16L`, `I;16B`, `I;16N`: two bytes per pixel in the byte order of the mode
//!   (`I;16` and `I;16N` are little endian here, as on Windows);
//! - `I` (int32) and `F` (float32): four bytes per pixel, native (little endian);
//! - all other modes: four bytes per pixel. `LA`, `La` and `PA` keep their two bands in bytes 0
//!   and 3 (Pillow also copies the first band into bytes 1 and 2); three-band modes leave byte 3
//!   at the value Pillow writes there (usually 255).

pub mod bmp;
pub mod convert;
pub mod cur;
pub mod gif;
pub mod ico;
pub mod inflate;
pub mod jpeg;
pub mod open;
pub mod ops;
pub mod other;
pub mod pack;
pub mod palette;
pub mod png;
pub mod ppm;
pub mod quant;
pub mod raw;
pub mod resample;
pub mod save;
pub mod sgi;
mod save_png;
pub mod sun;
pub mod gbr;
pub mod tga;
pub mod tiff;
pub mod transform;
pub mod unpack;
pub mod webp;
pub mod xbm;
mod ycc_tables;
pub mod zlibng;

use crate::error::{Error, Result};

pub use palette::Palette;

/// An image mode of Pillow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    One,
    L,
    P,
    I,
    F,
    I16,
    I16L,
    I16B,
    I16N,
    LA,
    La,
    PA,
    RGB,
    RGBA,
    RGBX,
    RGBa,
    CMYK,
    YCbCr,
    LAB,
    HSV,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::One => "1",
            Mode::L => "L",
            Mode::P => "P",
            Mode::I => "I",
            Mode::F => "F",
            Mode::I16 => "I;16",
            Mode::I16L => "I;16L",
            Mode::I16B => "I;16B",
            Mode::I16N => "I;16N",
            Mode::LA => "LA",
            Mode::La => "La",
            Mode::PA => "PA",
            Mode::RGB => "RGB",
            Mode::RGBA => "RGBA",
            Mode::RGBX => "RGBX",
            Mode::RGBa => "RGBa",
            Mode::CMYK => "CMYK",
            Mode::YCbCr => "YCbCr",
            Mode::LAB => "LAB",
            Mode::HSV => "HSV",
        }
    }

    pub fn from_name(name: &str) -> Option<Mode> {
        Some(match name {
            "1" => Mode::One,
            "L" => Mode::L,
            "P" => Mode::P,
            "I" => Mode::I,
            "F" => Mode::F,
            "I;16" => Mode::I16,
            "I;16L" => Mode::I16L,
            "I;16B" => Mode::I16B,
            "I;16N" => Mode::I16N,
            "LA" => Mode::LA,
            "La" => Mode::La,
            "PA" => Mode::PA,
            "RGB" => Mode::RGB,
            "RGBA" => Mode::RGBA,
            "RGBX" => Mode::RGBX,
            "RGBa" => Mode::RGBa,
            "CMYK" => Mode::CMYK,
            "YCbCr" => Mode::YCbCr,
            "LAB" => Mode::LAB,
            "HSV" => Mode::HSV,
            _ => return None,
        })
    }

    /// Number of bands (`len(image.getbands())`).
    pub fn bands(self) -> usize {
        match self {
            Mode::One | Mode::L | Mode::P | Mode::I | Mode::F => 1,
            Mode::I16 | Mode::I16L | Mode::I16B | Mode::I16N => 1,
            Mode::LA | Mode::La | Mode::PA => 2,
            Mode::RGB | Mode::YCbCr | Mode::LAB | Mode::HSV => 3,
            Mode::RGBA | Mode::RGBX | Mode::RGBa | Mode::CMYK => 4,
        }
    }

    /// Bytes per pixel in the storage.
    pub fn pixel_size(self) -> usize {
        match self {
            Mode::One | Mode::L | Mode::P => 1,
            Mode::I16 | Mode::I16L | Mode::I16B | Mode::I16N => 2,
            _ => 4,
        }
    }

    /// Whether the mode stores one unsigned byte per band.
    pub fn is_8bit(self) -> bool {
        !matches!(self, Mode::I | Mode::F | Mode::I16 | Mode::I16L | Mode::I16B | Mode::I16N)
    }

    /// The storage offsets of the bands within a pixel of a 4-byte mode.
    pub fn band_offsets(self) -> &'static [usize] {
        match self {
            Mode::LA | Mode::La | Mode::PA => &[0, 3],
            Mode::RGB | Mode::YCbCr | Mode::LAB | Mode::HSV => &[0, 1, 2],
            Mode::RGBA | Mode::RGBX | Mode::RGBa | Mode::CMYK => &[0, 1, 2, 3],
            _ => &[0],
        }
    }
}

/// The value of `image.info['transparency']`.
#[derive(Clone, Debug, PartialEq)]
pub enum Transparency {
    /// A single palette index or gray value.
    Index(u32),
    /// An RGB triple.
    Rgb(u32, u32, u32),
    /// Per-entry alpha values of a palette (PNG `tRNS` for palette images).
    Bytes(Vec<u8>),
}

/// A pixel value as `getpixel` returns it.
#[derive(Clone, Debug, PartialEq)]
pub enum Pixel {
    Int(i64),
    Float(f64),
    Tuple(Vec<i64>),
}

/// A decoded image.
#[derive(Clone, Debug)]
pub struct Image {
    pub mode: Mode,
    pub width: usize,
    pub height: usize,
    /// Pixel rows, `height * width * mode.pixel_size()` bytes.
    pub data: Vec<u8>,
    /// The palette of a `P` or `PA` image.
    pub palette: Option<Palette>,
    /// `image.info['transparency']`.
    pub transparency: Option<Transparency>,
    /// `image.format`, e.g. `PNG`, `JPEG`, `GIF`, `BMP`; `None` for images that were computed.
    pub format: Option<&'static str>,
    /// Further entries of `image.info` that encoders consult (name, raw value).
    pub info: Vec<(String, InfoValue)>,
}

/// Values of `image.info` entries other than transparency.
#[derive(Clone, Debug, PartialEq)]
pub enum InfoValue {
    Int(i64),
    Float(f64),
    Bytes(Vec<u8>),
    Text(String),
    Pair(f64, f64),
}

impl Image {
    /// `Image.new(mode, (width, height))` with all storage bytes zero, which is the black or
    /// transparent fill of Pillow (`ImagingNewDirty` + memset as in `ImagingNew`).
    pub fn new(mode: Mode, width: usize, height: usize) -> Image {
        Image {
            mode,
            width,
            height,
            data: vec![0; width * height * mode.pixel_size()],
            palette: if matches!(mode, Mode::P | Mode::PA) { Some(Palette::new(palette::PaletteMode::Rgb)) } else { None },
            transparency: None,
            format: None,
            info: Vec::new(),
        }
    }

    /// `Image.new(mode, size, color)` with a fill for 8-bit modes; `color` holds one value per
    /// band.
    pub fn filled(mode: Mode, width: usize, height: usize, color: &[u8]) -> Image {
        let mut image = Image::new(mode, width, height);
        let ps = mode.pixel_size();
        let mut pixel = [0u8; 4];
        match ps {
            1 => pixel[0] = color.first().copied().unwrap_or(0),
            4 => {
                let offsets = mode.band_offsets();
                if offsets == [0, 3] {
                    let v = color.first().copied().unwrap_or(0);
                    pixel = [v, v, v, color.get(1).copied().unwrap_or(0)];
                } else {
                    for (k, &o) in offsets.iter().enumerate() {
                        pixel[o] = color.get(k).copied().unwrap_or(0);
                    }
                    if offsets.len() == 3 {
                        pixel[3] = 255;
                    }
                }
            }
            _ => {}
        }
        for chunk in image.data.chunks_exact_mut(ps) {
            chunk.copy_from_slice(&pixel[..ps]);
        }
        image
    }

    pub fn line_size(&self) -> usize {
        self.width * self.mode.pixel_size()
    }

    pub fn row(&self, y: usize) -> &[u8] {
        let n = self.line_size();
        &self.data[y * n..(y + 1) * n]
    }

    pub fn row_mut(&mut self, y: usize) -> &mut [u8] {
        let n = self.line_size();
        &mut self.data[y * n..(y + 1) * n]
    }

    /// `image.getpixel((x, y))` and the items of `iter(image.im)`.
    pub fn get_pixel(&self, x: usize, y: usize) -> Pixel {
        let ps = self.mode.pixel_size();
        let o = (y * self.width + x) * ps;
        let p = &self.data[o..o + ps];
        match self.mode {
            Mode::One | Mode::L | Mode::P => Pixel::Int(p[0] as i64),
            Mode::I16 | Mode::I16L | Mode::I16N => Pixel::Int(u16::from_le_bytes([p[0], p[1]]) as i64),
            Mode::I16B => Pixel::Int(u16::from_be_bytes([p[0], p[1]]) as i64),
            Mode::I => Pixel::Int(i32::from_le_bytes([p[0], p[1], p[2], p[3]]) as i64),
            Mode::F => Pixel::Float(f32::from_le_bytes([p[0], p[1], p[2], p[3]]) as f64),
            m => Pixel::Tuple(m.band_offsets().iter().map(|&k| p[k] as i64).collect()),
        }
    }

    /// The single-byte value of each pixel for modes `1`, `L` and `P` (`image.tobytes()`).
    pub fn bytes8(&self) -> &[u8] {
        &self.data
    }

    /// The value of an `info` entry.
    pub fn info_get(&self, key: &str) -> Option<&InfoValue> {
        self.info.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn info_set(&mut self, key: &str, value: InfoValue) {
        if let Some(entry) = self.info.iter_mut().find(|(k, _)| k == key) {
            entry.1 = value;
        } else {
            self.info.push((key.to_string(), value));
        }
    }

    pub fn size(&self) -> (usize, usize) {
        (self.width, self.height)
    }
}

/// An error raised while decoding; Pillow raises `OSError` or `SyntaxError` for these.
pub fn decode_error(message: impl Into<String>) -> Error {
    Error::Io(message.into())
}

/// The error of an image format or feature that is not ported.
pub fn unsupported(message: impl Into<String>) -> Error {
    Error::NotImplemented(message.into())
}

pub type ImageResult<T> = Result<T>;
