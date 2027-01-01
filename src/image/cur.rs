//! CUR reader: a port of `PIL/CurImagePlugin.py` (a BMP variant).

use super::bmp;
use super::convert::convert;
use super::open::{Opened, PyErr, PyResult, Reader};
use super::{Image, Mode};
use crate::error::Error;

pub fn accept(prefix: &[u8]) -> bool {
    prefix.starts_with(b"\0\0\x02\0")
}

pub fn open(data: &[u8]) -> PyResult<Opened<'_>> {
    let mut r = Reader::new(data);
    let s = r.read(6);
    if !accept(s) {
        return Err(PyErr::Syntax("not a CUR file".into()));
    }
    let n = s.get(4..6).map(|b| u16::from_le_bytes([b[0], b[1]])).ok_or(PyErr::Struct)?;
    let mut m: &[u8] = &[];
    for _ in 0..n {
        let s = r.read(16);
        if m.is_empty() {
            m = s;
        } else if *s.first().ok_or(PyErr::Index)? > m[0] && *s.get(1).ok_or(PyErr::Index)? > *m.get(1).ok_or(PyErr::Index)? {
            m = s;
        }
    }
    if m.is_empty() {
        return Err(PyErr::Type);
    }
    let header = m.get(12..16).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).ok_or(PyErr::Struct)? as usize;
    let mut bm = bmp::bitmap(&mut r, header, 0)?;
    bm.set_format("CUR");
    let masked = matches!(bm.mode, Mode::One | Mode::L);
    let full_height = bm.height;
    let half = full_height / 2;
    if bm.width == 0 || half == 0 {
        return Err(PyErr::Syntax("not identified by this driver".into()));
    }
    let width = bm.width;
    if !masked {
        bm.height = half;
        return Ok(Opened { width, height: half, load: Box::new(move || bm.load(data)) });
    }
    Ok(Opened {
        width,
        height: half,
        load: Box::new(move || {
            // load_prepare restores the double height, which loses a row for odd heights
            if half * 2 != full_height {
                return Err(Error::Value("tile cannot extend outside image".into()));
            }
            let im = bm.load(data)?;
            let mut out = Image::new(Mode::LA, width, half);
            out.palette = None;
            let xor = Image {
                height: half,
                data: im.data[half * width..].to_vec(),
                ..im.clone()
            };
            let xor = convert(&xor, Mode::LA)?;
            for k in 0..width * half {
                // ImageOps.invert of the AND mask, used as the paste mask
                let mask = 255 - im.data[k] as u32;
                if im.mode == Mode::One {
                    if mask != 0 {
                        out.data[4 * k..4 * k + 4].copy_from_slice(&xor.data[4 * k..4 * k + 4]);
                    }
                } else {
                    for b in 0..4 {
                        let v = out.data[4 * k + b] as u32 * (255 - mask) + xor.data[4 * k + b] as u32 * mask + 128;
                        out.data[4 * k + b] = (((v >> 8) + v) >> 8) as u8;
                    }
                }
            }
            out.format = Some("CUR");
            out.info = im.info.clone();
            Ok(out)
        }),
    })
}
