//! TGA reader: a port of `PIL/TgaImagePlugin.py` and `libImaging/TgaRleDecode.c`.

use super::open::{Opened, PyErr, PyResult, Reader};
use super::palette::{Palette, PaletteMode};
use super::raw::{self, RawTile};
use super::{unpack, Image, InfoValue, Mode};
use crate::error::{Error, Result};

fn i16(s: &[u8], o: usize) -> PyResult<usize> {
    s.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize).ok_or(PyErr::Struct)
}

pub fn accept(_prefix: &[u8]) -> bool {
    true
}

pub fn open(data: &[u8]) -> PyResult<Opened<'_>> {
    let mut r = Reader::new(data);
    let s = r.read(18);
    let id_len = *s.first().ok_or(PyErr::Index)? as usize;
    let colormaptype = *s.get(1).ok_or(PyErr::Index)?;
    let imagetype = *s.get(2).ok_or(PyErr::Index)?;
    let depth = *s.get(16).ok_or(PyErr::Index)?;
    let flags = *s.get(17).ok_or(PyErr::Index)?;
    let (w, h) = (i16(s, 12)?, i16(s, 14)?);
    if colormaptype > 1 || w == 0 || h == 0 || ![1, 8, 16, 24, 32].contains(&depth) {
        return Err(PyErr::Syntax("not a TGA file".into()));
    }
    let mode = match imagetype {
        3 | 11 => match depth {
            1 => Mode::One,
            16 => Mode::LA,
            _ => Mode::L,
        },
        1 | 9 => {
            if colormaptype != 0 {
                Mode::P
            } else {
                Mode::L
            }
        }
        2 | 10 => {
            if depth == 24 {
                Mode::RGB
            } else {
                Mode::RGBA
            }
        }
        _ => return Err(PyErr::Syntax("unknown TGA mode".into())),
    };
    let orientation_bits = flags & 0x30;
    let flip_h = orientation_bits == 0x10 || orientation_bits == 0x30;
    let orientation: i32 = if orientation_bits == 0x20 || orientation_bits == 0x30 { 1 } else { -1 };
    let mut info = vec![("orientation".to_string(), InfoValue::Int(orientation as i64))];
    if imagetype & 8 != 0 {
        info.push(("compression".into(), InfoValue::Text("tga_rle".into())));
    }
    if id_len > 0 {
        info.push(("id_section".into(), InfoValue::Bytes(r.read(id_len).to_vec())));
    }
    let mut palette = None;
    if colormaptype != 0 {
        let (start, size, mapdepth) = (i16(s, 3)?, i16(s, 5)?, s[7]);
        let per = match mapdepth {
            16 => 2,
            24 => 3,
            32 => 4,
            _ => return Err(PyErr::Syntax("unknown TGA map depth".into())),
        };
        let mut raw = vec![0u8; per * start];
        raw.extend_from_slice(r.read(per * size));
        palette = Some((mapdepth, raw));
    }
    let rawmode: Option<&'static str> = match (imagetype & 7, depth) {
        (1, 8) => Some("P"),
        (3, 1) => Some("1"),
        (3, 8) => Some("L"),
        (3, 16) => Some("LA"),
        (2, 16) => Some("BGRA;15Z"),
        (2, 24) => Some("BGR"),
        (2, 32) => Some("BGRA"),
        _ => None,
    };
    let offset = r.tell();
    let rle = imagetype & 8 != 0;
    Ok(Opened {
        width: w,
        height: h,
        load: Box::new(move || {
            let rawmode = rawmode.ok_or_else(|| Error::Io("cannot load this image".into()))?;
            let mut image = raw::blank(mode, w, h);
            if mode == Mode::P {
                if let Some((mapdepth, raw)) = &palette {
                    image.palette = Some(tga_palette(*mapdepth, raw)?);
                }
            }
            // a P image without colour map (imagetype 1 with colormaptype 0) is "L"
            let (f, bits) = unpack::find(mode, rawmode)
                .ok_or_else(|| Error::Value(format!("unknown raw mode for given image mode ({})", rawmode)))?;
            let mut late_error = None;
            if rle {
                match rle_decode(&mut image, data, offset, f, bits, orientation, depth as usize / 8) {
                    Err(Error::Io(m)) if m.starts_with("decoder error") => late_error = Some(Error::Io(m)),
                    r => r?,
                }
            } else {
                raw::decode_into(&mut image, data, offset, &RawTile { rawmode, stride: 0, ystep: orientation })?;
            }
            if mode == Mode::RGBA {
                let n = data.len();
                let footer = &data[n.saturating_sub(26)..];
                if footer.ends_with(b"TRUEVISION-XFILE.\x00") && footer.len() >= 4 {
                    let ext = u32::from_le_bytes([footer[0], footer[1], footer[2], footer[3]]) as usize;
                    if ext != 0 && data.get(ext + 494) == Some(&0) {
                        for k in 0..w * h {
                            image.data[4 * k + 3] = 255;
                        }
                    }
                }
            }
            if flip_h {
                image = super::transform::transpose(&image, super::transform::Transpose::FlipLeftRight);
            }
            image.format = Some("TGA");
            for (k, v) in info {
                image.info_set(&k, v);
            }
            if let Some(e) = late_error {
                // the decoder failed after ImageFile.load cleared the tiles and ran load_end
                super::open::set_partial(image);
                return Err(e);
            }
            Ok(image)
        }),
    })
}

fn tga_palette(mapdepth: u8, raw: &[u8]) -> Result<Palette> {
    let per = match mapdepth {
        16 => 2,
        24 => 3,
        _ => 4,
    };
    let n = raw.len() / per;
    if n > 256 {
        return Err(Error::Value("invalid palette size".into()));
    }
    let mut pal = Palette::new(if mapdepth == 24 { PaletteMode::Rgb } else { PaletteMode::Rgba });
    for i in 0..n {
        let e = &raw[i * per..(i + 1) * per];
        let c = match mapdepth {
            16 => {
                let p = e[0] as u32 + ((e[1] as u32) << 8);
                let c5 = |v: u32| ((v & 31) * 255 / 31) as u8;
                [c5(p >> 10), c5(p >> 5), c5(p), !(((p >> 15) * 255) as u8)]
            }
            24 => [e[2], e[1], e[0], 255],
            _ => [e[2], e[1], e[0], e[3]],
        };
        pal.colors[4 * i..4 * i + 4].copy_from_slice(&c);
    }
    pal.size = n;
    Ok(pal)
}

/// `ImagingTgaRleDecode` fed with all data after `offset`.
fn rle_decode(
    im: &mut Image,
    data: &[u8],
    offset: usize,
    shuffle: unpack::UnpackFn,
    bits: usize,
    ystep: i32,
    depth: usize,
) -> Result<()> {
    let truncated = || Error::Io("image file is truncated".into());
    let src = if offset <= data.len() { &data[offset..] } else { &[][..] };
    let (xsize, ysize) = (im.width, im.height);
    let bytes = (xsize * bits + 7) / 8;
    let mut buffer = vec![0u8; bytes + depth * 128];
    let mut y: i64 = if ystep < 0 { ysize as i64 - 1 } else { 0 };
    let step: i64 = if ystep < 0 { -1 } else { 1 };
    let mut x = 0usize;
    let mut ptr = 0usize;
    let ps = im.mode.pixel_size();
    if depth == 0 {
        // n is always 0: every byte is consumed without progress
        return Err(truncated());
    }
    loop {
        let avail = src.len() - ptr;
        if avail < 1 {
            return Err(truncated());
        }
        let head = src[ptr];
        let mut n = depth * ((head & 0x7f) as usize + 1);
        let mut extra = 0usize;
        if head & 0x80 != 0 {
            if avail < 1 + depth {
                return Err(truncated());
            }
            if x + n > bytes {
                return Err(Error::Io("decoder error -1 when reading image file".into()));
            }
            for i in (0..n).step_by(depth) {
                buffer[x + i..x + i + depth].copy_from_slice(&src[ptr + 1..ptr + 1 + depth]);
            }
            ptr += 1 + depth;
        } else {
            if avail < 1 + n {
                return Err(truncated());
            }
            if x + n > bytes {
                extra = n;
                n = bytes - x;
                extra -= n;
            }
            buffer[x..x + n].copy_from_slice(&src[ptr + 1..ptr + 1 + n]);
            ptr += 1 + n;
        }
        loop {
            x += n;
            if x >= bytes {
                let o = y as usize * xsize * ps;
                shuffle(&mut im.data[o..o + xsize * ps], &buffer, xsize);
                x = 0;
                y += step;
                if y < 0 || y >= ysize as i64 {
                    return Ok(());
                }
            }
            if extra == 0 || x > 0 {
                break;
            }
            n = extra.min(bytes);
            buffer[x..x + n].copy_from_slice(&src[ptr..ptr + n]);
            ptr += n;
            extra -= n;
        }
    }
}
