//! ICO reader: a port of `PIL/IcoImagePlugin.py` (`IcoFile`, `IcoImageFile`). Pillow loads the
//! largest entry already in `_open`.

use super::bmp;
use super::convert::convert;
use super::open::{bomb_check, Opened, PyErr, PyResult, Reader};
use super::raw::{self, RawTile};
use super::{png, Image, Mode};
use crate::error::Error;

pub fn accept(prefix: &[u8]) -> bool {
    prefix.starts_with(b"\0\0\x01\0")
}

#[derive(Clone, Copy)]
struct Entry {
    bpp: u32,
    size: u32,
    offset: u32,
    square: usize,
    color_depth: u32,
}

fn i16(s: &[u8], o: usize) -> PyResult<u32> {
    s.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as u32).ok_or(PyErr::Struct)
}

fn i32(s: &[u8], o: usize) -> PyResult<u32> {
    s.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).ok_or(PyErr::Struct)
}

fn err(e: Error) -> PyErr {
    match e {
        Error::Io(m) => PyErr::Os(m),
        Error::NotImplemented(m) => PyErr::Unsupported(m),
        e => PyErr::Value(e.message().to_string()),
    }
}

pub fn open(data: &[u8]) -> PyResult<Opened<'_>> {
    let mut r = Reader::new(data);
    let s = r.read(6);
    if !accept(s) {
        return Err(PyErr::Syntax("not an ICO file".into()));
    }
    let n = i16(s, 4)?;
    let mut entries = Vec::new();
    for _ in 0..n {
        let s = r.read(16);
        let width = if *s.first().ok_or(PyErr::Index)? == 0 { 256 } else { s[0] as usize };
        let height = if *s.get(1).ok_or(PyErr::Index)? == 0 { 256 } else { s[1] as usize };
        let nb_color = *s.get(2).ok_or(PyErr::Index)? as u32;
        let _reserved = *s.get(3).ok_or(PyErr::Index)?;
        let _planes = i16(s, 4)?;
        let bpp = i16(s, 6)?;
        let size = i32(s, 8)?;
        let offset = i32(s, 12)?;
        // bpp or (nb_color != 0 and ceil(log(nb_color, 2))) or 256
        let color_depth = if bpp != 0 {
            bpp
        } else if nb_color != 0 {
            let l = (nb_color as f64).ln() / 2f64.ln();
            let c = l.ceil() as u32;
            if c == 0 {
                256
            } else {
                c
            }
        } else {
            256
        };
        entries.push(Entry { bpp, size, offset, square: width * height, color_depth });
    }
    entries.sort_by_key(|e| e.color_depth);
    entries.sort_by(|a, b| b.square.cmp(&a.square));
    let first = *entries.first().ok_or(PyErr::Index)?;
    let image = frame(data, &first)?;
    let (w, h) = (image.width, image.height);
    Ok(Opened { width: w, height: h, load: Box::new(move || Ok(image)) })
}

fn frame(data: &[u8], header: &Entry) -> PyResult<Image> {
    let offset = header.offset as usize;
    let at = if offset <= data.len() { &data[offset..] } else { &[][..] };
    if at.starts_with(png::MAGIC) {
        let opened = png::open(at)?;
        bomb_check(opened.width, opened.height).map_err(err)?;
        let mut im = (opened.load)().map_err(err)?;
        im.transparency = None;
        im.info.retain(|(k, _)| k == super::save::PY_PALETTE);
        im.format = Some("ICO");
        return Ok(im);
    }
    let mut r = Reader::new(data);
    r.seek(offset);
    let mut bm = bmp::bitmap(&mut r, 0, 0)?;
    bomb_check(bm.width, bm.height).map_err(err)?;
    // int(im.size[1] / 2)
    bm.height /= 2;
    let tile_offset = bm.offset;
    let (w, h) = (bm.width, bm.height);
    let mut im = bm.load(data).map_err(err)?;
    let mask = if header.bpp == 32 {
        let start = tile_offset.min(data.len());
        let end = (tile_offset + w * h * 4).min(data.len());
        let alpha: Vec<u8> = data[start..end].iter().skip(3).step_by(4).copied().collect();
        let mut mask = raw::blank(Mode::L, w, h);
        raw::set_as_raw(&mut mask, &alpha, "L", -1).map_err(err)?;
        mask
    } else {
        let mut wp = w;
        if w % 32 > 0 {
            wp += 32 - (w % 32);
        }
        let total = wp * h / 8;
        let mask_offset = (header.offset as i64 + header.size as i64 - total as i64).max(0) as usize;
        let start = mask_offset.min(data.len());
        let end = (mask_offset + total).min(data.len());
        let mut mask = raw::blank(Mode::One, w, h);
        let mask_data = &data[start..end];
        // frombuffer(..., "raw", ("1;I", w / 8, -1)) fails with "not enough image data"
        raw::decode_into(&mut mask, mask_data, 0, &RawTile { rawmode: "1;I", stride: wp / 8, ystep: -1 })
            .map_err(|_| PyErr::Value("not enough image data".into()))?;
        mask
    };
    im = convert(&im, Mode::RGBA).map_err(err)?;
    for k in 0..w * h {
        im.data[4 * k + 3] = mask.data[k];
    }
    im.transparency = None;
    im.info.retain(|(k, _)| k == super::save::PY_PALETTE);
    im.format = Some("ICO");
    Ok(im)
}
