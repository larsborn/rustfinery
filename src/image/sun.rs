//! Sun raster reader: a port of `PIL/SunImagePlugin.py` and `libImaging/SunRleDecode.c`.

use super::open::{Opened, PyErr, PyResult};
use super::palette::{Palette, PaletteMode};
use super::tiff::tiles::{self, Tile};
use super::tiff::unpack;
use super::{Image, Mode};
use crate::error::{Error, Result};

fn i32be(s: &[u8], o: usize) -> PyResult<u32> {
    s.get(o..o + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])).ok_or(PyErr::Struct)
}

pub fn accept(prefix: &[u8]) -> bool {
    prefix.len() >= 4 && prefix[..4] == [0x59, 0xA6, 0x6A, 0x95]
}

pub fn open(data: &[u8]) -> PyResult<Opened<'_>> {
    let s = &data[..data.len().min(32)];
    if !accept(s) {
        return Err(PyErr::Syntax("not an SUN raster file".into()));
    }
    let mut offset = 32usize;
    let (w, h) = (i32be(s, 4)? as usize, i32be(s, 8)? as usize);
    let depth = i32be(s, 12)?;
    let file_type = i32be(s, 20)?;
    let palette_type = i32be(s, 24)?;
    let palette_length = i32be(s, 28)? as usize;
    let (mut mode, mut rawmode): (Mode, String) = match depth {
        1 => (Mode::One, "1;I".into()),
        4 => (Mode::L, "L;4".into()),
        8 => (Mode::L, "L".into()),
        24 => (Mode::RGB, if file_type == 3 { "RGB" } else { "BGR" }.into()),
        32 => (Mode::RGB, if file_type == 3 { "RGBX" } else { "BGRX" }.into()),
        _ => return Err(PyErr::Syntax("Unsupported Mode/Bit Depth".into())),
    };
    let mut palette: Option<Vec<u8>> = None;
    if palette_length != 0 {
        if palette_length > 1024 {
            return Err(PyErr::Syntax("Unsupported Color Palette Length".into()));
        }
        if palette_type != 1 {
            return Err(PyErr::Syntax("Unsupported Palette Type".into()));
        }
        offset += palette_length;
        let p = &data[32.min(data.len())..(32 + palette_length).min(data.len())];
        palette = Some(p.to_vec());
        if mode == Mode::L {
            mode = Mode::P;
            rawmode = rawmode.replace('L', "P");
        }
    }
    let stride = ((w * depth as usize + 15) / 16) * 2;
    let rle = match file_type {
        0 | 1 | 3 | 4 | 5 => false,
        2 => true,
        _ => return Err(PyErr::Syntax("Unsupported Sun Raster file type".into())),
    };
    if w == 0 || h == 0 {
        return Err(PyErr::Syntax("not identified by this driver".into()));
    }
    Ok(Opened {
        width: w,
        height: h,
        load: Box::new(move || {
            let mut image = super::raw::blank(mode, w, h);
            let late = if rle {
                rle_load(&mut image, data, offset, &rawmode)?
            } else {
                let tile = Tile { extents: (0, 0, w as i64, h as i64), offset: offset as u64, rawmode: rawmode.clone(), stride: stride as i64, ystep: 1 };
                match tiles::load_raw(&mut image, data, &[tile])? {
                    tiles::Outcome::Done(code) => code,
                }
            };
            image.format = Some("SUN");
            // Image.load realizes the palette: only L/LA/P/PA images take one
            let realize = |mut image: Image| -> Result<Image> {
                if let Some(p) = &palette {
                    if !matches!(image.mode, Mode::P) {
                        return Err(Error::Value("illegal image mode".into()));
                    }
                    let n = p.len() / 3;
                    if n > 256 {
                        return Err(Error::Value("invalid palette size".into()));
                    }
                    let mut pal = Palette::new(PaletteMode::Rgb);
                    for i in 0..n {
                        pal.colors[4 * i] = p[i];
                        pal.colors[4 * i + 1] = p[i + n];
                        pal.colors[4 * i + 2] = p[i + 2 * n];
                    }
                    pal.size = n;
                    image.palette = Some(pal);
                }
                Ok(image)
            };
            if let Some(code) = late {
                if let Ok(p) = realize(image) {
                    super::open::set_partial(p);
                }
                return Err(Error::Io(format!("decoder error {}", code)));
            }
            realize(image)
        }),
    })
}

/// `ImageFile.load` with the `sun_rle` decoder; `Ok(Some(code))` for a decoder error code.
fn rle_load(im: &mut Image, data: &[u8], offset: usize, rawmode: &str) -> Result<Option<i32>> {
    let (shuffle, bits) = unpack::find(im.mode, rawmode)
        .ok_or_else(|| Error::Value("unknown raw mode for given image mode".into()))?;
    let src = &data[offset.min(data.len())..];
    if src.is_empty() {
        return Err(Error::Io("image file is truncated (0 bytes not processed)".into()));
    }
    let xsize = im.width;
    let bytes = (xsize * bits + 7) / 8;
    let mut buffer = vec![0u8; bytes];
    let ps = im.mode.pixel_size();
    let (mut x, mut y) = (0usize, 0usize);
    let mut p = 0usize;
    // UINT8 in SunRleDecode.c
    let mut extra_bytes = 0u8;
    let mut extra_data = 0u8;
    loop {
        let avail = src.len() - p;
        if avail < 1 {
            return Err(Error::Io("image file is truncated (0 bytes not processed)".into()));
        }
        let mut n: usize;
        if src[p] == 0x80 {
            if avail < 2 {
                return Err(Error::Io(format!("image file is truncated ({} bytes not processed)", avail)));
            }
            n = src[p + 1] as usize;
            if n == 0 {
                n = 1;
                buffer[x] = 0x80;
                p += 2;
            } else {
                if avail < 3 {
                    return Err(Error::Io(format!("image file is truncated ({} bytes not processed)", avail)));
                }
                n += 1;
                if x + n > bytes {
                    extra_bytes = n as u8;
                    n = bytes - x;
                    extra_bytes = extra_bytes.wrapping_sub(n as u8);
                    extra_data = src[p + 2];
                }
                buffer[x..x + n].fill(src[p + 2]);
                p += 3;
            }
        } else {
            n = 1;
            buffer[x] = src[p];
            p += 1;
        }
        loop {
            x += n;
            if x >= bytes {
                let o = y * xsize * ps;
                shuffle(&mut im.data[o..o + xsize * ps], &buffer, xsize);
                x = 0;
                y += 1;
                if y >= im.height {
                    return Ok(None);
                }
            }
            if extra_bytes == 0 || x > 0 {
                break;
            }
            n = if extra_bytes as usize >= bytes { bytes } else { extra_bytes as usize };
            buffer[x..x + n].fill(extra_data);
            extra_bytes = extra_bytes.wrapping_sub(n as u8);
        }
    }
}
