//! The "raw" decoder (`libImaging/RawDecode.c`) driven by `ImageFile.load`.

use super::{unpack, Image, Mode};
use crate::error::{Error, Result};

/// Arguments of a raw tile: raw mode, stride (0: packed rows), orientation (-1: bottom-up).
pub struct RawTile<'a> {
    pub rawmode: &'a str,
    pub stride: usize,
    pub ystep: i32,
}

/// Decode a raw tile that covers the whole image from `data[offset..]` into `image`. Fails like
/// `ImageFile.load` with "image file is truncated" when the data ends early.
pub fn decode_into(image: &mut Image, data: &[u8], offset: usize, tile: &RawTile) -> Result<()> {
    let (f, bits) = unpack::find(image.mode, tile.rawmode)
        .ok_or_else(|| Error::Value(format!("unknown raw mode for given image mode ({})", tile.rawmode)))?;
    let (w, h) = (image.width, image.height);
    let bytes = (w * bits + 7) / 8;
    let skip = if tile.stride > 0 {
        if tile.stride < bytes {
            // the decoder fails before reading anything; Pillow keeps the blank image
            super::open::set_partial(image.clone());
            return Err(Error::Io("decoder error -8 when reading image file".into()));
        }
        tile.stride - bytes
    } else {
        0
    };
    let src = if offset <= data.len() { &data[offset..] } else { &[][..] };
    let ps = image.mode.pixel_size();
    let mut pos = 0;
    for k in 0..h {
        if k > 0 {
            pos += skip;
        }
        if src.len() < pos + bytes {
            return Err(Error::Io("image file is truncated".into()));
        }
        let y = if tile.ystep < 0 { h - 1 - k } else { k };
        let o = y * w * ps;
        f(&mut image.data[o..o + w * ps], &src[pos..pos + bytes], w);
        pos += bytes;
    }
    Ok(())
}

/// `set_as_raw`: decode bytes that a Python decoder produced; too little data is a
/// `ValueError("not enough image data")`.
pub fn set_as_raw(image: &mut Image, data: &[u8], rawmode: &str, ystep: i32) -> Result<()> {
    match decode_into(image, data, 0, &RawTile { rawmode, stride: 0, ystep }) {
        Err(Error::Io(m)) if m.starts_with("image file is truncated") => Err(Error::Value("not enough image data".into())),
        r => r,
    }
}

/// A new image of the given mode and size for a decoder (`Image.core.new`).
pub fn blank(mode: Mode, width: usize, height: usize) -> Image {
    let mut im = Image::new(mode, width, height);
    if mode != Mode::P && mode != Mode::PA {
        im.palette = None;
    }
    im
}
