//! Pillow image operations, ported from `libImaging` (Pillow 13.0.0) so that every pixel equals
//! the result of Pillow. Only what the `qr` reader needs is ported, mostly for mode `L`:
//!
//! - [`filter`]: `ImageFilter.BoxBlur`, `Kernel` (3x3, 5x5), `MinFilter`/`MaxFilter`/`RankFilter`;
//! - [`resample`]: `Image.resize` (NEAREST, BOX, BILINEAR, BICUBIC, with a box) and `Image.reduce`;
//! - [`geometry`]: `Image.transform` with AFFINE, PERSPECTIVE, QUAD and MESH;
//! - [`chops`]: `ImageChops.darker/lighter/add/subtract`, `Image.blend`, `Image.composite`;
//! - this module: `crop`, `paste`, `ImageOps.expand/invert`, `point` (lookup tables and the
//!   scale/offset transform of mode `F`), `getextrema`, `getcolors`, `histogram` with a mask,
//!   `alpha_composite`, `frombytes`.

pub mod chops;
pub mod filter;
pub mod geometry;
pub mod resample;

use super::{Image, Mode};
use crate::error::{Error, Result};

pub use chops::{add, blend, composite, darker, lighter, subtract};
pub use filter::{box_blur, kernel, max_filter, min_filter, rank_filter};
pub use geometry::{transform, Method};
pub use resample::{reduce, resize, Filter};

/// The conversion of a C `double` (or `float`) to `int` as MSVC compiles it (`cvttsd2si`):
/// truncation, and `INT_MIN` for NaN and for values out of range.
#[inline]
pub fn c_int(v: f64) -> i32 {
    if v.is_nan() || v >= 2147483648.0 || v <= -2147483649.0 {
        i32::MIN
    } else {
        v as i32
    }
}

/// A new image that computed operations return: no palette, info or format.
pub(crate) fn blank(mode: Mode, width: usize, height: usize) -> Image {
    Image::new(mode, width, height)
}

/// `Image.frombytes('L', size, data)`.
pub fn frombytes_l(width: usize, height: usize, data: &[u8]) -> Result<Image> {
    if data.len() < width * height {
        return Err(Error::Value("not enough image data".into()));
    }
    let mut im = blank(Mode::L, width, height);
    im.data.copy_from_slice(&data[..width * height]);
    Ok(im)
}

/// `ImagingCrop`: the region `(x0, y0, x1, y1)`; parts outside of the image are zero.
pub fn crop_core(im: &Image, x0: i64, y0: i64, x1: i64, y1: i64) -> Image {
    let w = (x1 - x0).max(0) as usize;
    let h = (y1 - y0).max(0) as usize;
    let mut out = blank(im.mode, w, h);
    out.palette = im.palette.clone();
    paste_core(&mut out, im, -x0, -y0);
    out
}

/// `image.crop(box)` with integer coordinates: a copy if the box is the whole image.
pub fn crop(im: &Image, x0: i64, y0: i64, x1: i64, y1: i64) -> Result<Image> {
    if x0 == 0 && y0 == 0 && x1 == im.width as i64 && y1 == im.height as i64 {
        return Ok(copy(im));
    }
    if x1 < x0 {
        return Err(Error::Value("Coordinate 'right' is less than 'left'".into()));
    }
    if y1 < y0 {
        return Err(Error::Value("Coordinate 'lower' is less than 'upper'".into()));
    }
    let mut out = crop_core(im, x0, y0, x1, y1);
    out.info = im.info.clone();
    out.transparency = im.transparency.clone();
    Ok(out)
}

/// `image.copy()`.
pub fn copy(im: &Image) -> Image {
    let mut out = im.clone();
    out.format = None;
    out
}

/// `ImagingPaste` without a mask: `src` is pasted with its top left corner at `(dx, dy)`.
pub fn paste_core(dst: &mut Image, src: &Image, dx: i64, dy: i64) {
    let ps = dst.mode.pixel_size();
    debug_assert_eq!(ps, src.mode.pixel_size());
    let (mut dx0, mut dy0) = (dx, dy);
    let (mut xsize, mut ysize) = (src.width as i64, src.height as i64);
    let (mut sx0, mut sy0) = (0i64, 0i64);
    if dx0 < 0 {
        xsize += dx0;
        sx0 = -dx0;
        dx0 = 0;
    }
    if dx0 + xsize > dst.width as i64 {
        xsize = dst.width as i64 - dx0;
    }
    if dy0 < 0 {
        ysize += dy0;
        sy0 = -dy0;
        dy0 = 0;
    }
    if dy0 + ysize > dst.height as i64 {
        ysize = dst.height as i64 - dy0;
    }
    if xsize <= 0 || ysize <= 0 {
        return;
    }
    let (dw, sw) = (dst.width, src.width);
    let n = xsize as usize * ps;
    for y in 0..ysize as usize {
        let s = ((y + sy0 as usize) * sw + sx0 as usize) * ps;
        let d = ((y + dy0 as usize) * dw + dx0 as usize) * ps;
        dst.data[d..d + n].copy_from_slice(&src.data[s..s + n]);
    }
}

/// `image.paste(src, (x, y))` for images of the same mode.
pub fn paste(dst: &mut Image, src: &Image, x: i64, y: i64) -> Result<()> {
    if dst.mode != src.mode {
        return Err(Error::NotImplemented("paste of an image of another mode".into()));
    }
    paste_core(dst, src, x, y);
    Ok(())
}

/// `ImageOps.expand(image, border, fill)` for single-byte modes without a palette.
pub fn expand(im: &Image, border: usize, fill: u8) -> Image {
    let mut out = Image::filled(im.mode, im.width + 2 * border, im.height + 2 * border, &[fill]);
    out.transparency = im.transparency.clone();
    paste_core(&mut out, im, border as i64, border as i64);
    out
}

/// `image.point(table)` for an image of mode `L` (or `1`) and 256 integer table entries
/// (`Image.point` rounds them and the core clips them to bytes).
pub fn point_lut(im: &Image, table: &[i64]) -> Result<Image> {
    if !matches!(im.mode, Mode::L | Mode::One) || table.len() < 256 {
        return Err(Error::Value("point operation not supported for this mode".into()));
    }
    let lut: Vec<u8> = table[..256].iter().map(|&v| v.clamp(0, 255) as u8).collect();
    let mut out = blank(im.mode, im.width, im.height);
    for (o, &i) in out.data.iter_mut().zip(&im.data) {
        *o = lut[i as usize];
    }
    Ok(out)
}

/// `image.point(table)` with a table of bytes.
pub fn point_bytes(im: &Image, lut: &[u8; 256]) -> Image {
    let mut out = blank(im.mode, im.width, im.height);
    for (o, &i) in out.data.iter_mut().zip(&im.data) {
        *o = lut[i as usize];
    }
    out
}

/// `ImageOps.invert(image)` for mode `L`.
pub fn invert(im: &Image) -> Image {
    let mut out = blank(im.mode, im.width, im.height);
    for (o, &i) in out.data.iter_mut().zip(&im.data) {
        *o = 255 - i;
    }
    out
}

/// `ImagingPointTransform` for mode `F`: `in * scale + offset` in double precision, stored as
/// float.
pub fn point_transform_f(im: &Image, scale: f64, offset: f64) -> Result<Image> {
    if im.mode != Mode::F {
        return Err(Error::Value("point_transform is ported for mode F only".into()));
    }
    let mut out = blank(Mode::F, im.width, im.height);
    for (o, i) in out.data.chunks_exact_mut(4).zip(im.data.chunks_exact(4)) {
        let v = f32::from_le_bytes([i[0], i[1], i[2], i[3]]) as f64;
        let r = (v * scale + offset) as f32;
        o.copy_from_slice(&r.to_le_bytes());
    }
    Ok(out)
}

/// `image.getextrema()` of an image of mode `L`.
pub fn getextrema_l(im: &Image) -> Option<(u8, u8)> {
    let mut it = im.data.iter();
    let first = *it.next()?;
    let (mut lo, mut hi) = (first, first);
    for &v in it {
        if v < lo {
            lo = v;
        } else if v > hi {
            hi = v;
        }
    }
    Some((lo, hi))
}

/// `image.getextrema()` of an image of mode `F` (`ImagingGetExtrema`).
pub fn getextrema_f(im: &Image) -> Option<(f32, f32)> {
    let mut it = im.data.chunks_exact(4).map(|p| f32::from_le_bytes([p[0], p[1], p[2], p[3]]));
    let first = it.next()?;
    let (mut lo, mut hi) = (first, first);
    for v in it {
        if v < lo {
            lo = v;
        } else if v > hi {
            hi = v;
        }
    }
    Some((lo, hi))
}

/// `image.histogram()` of a single-byte image.
pub fn histogram(im: &Image) -> [u64; 256] {
    let mut h = [0u64; 256];
    for &v in &im.data {
        h[v as usize] += 1;
    }
    h
}

/// `image.histogram(mask)`: only the pixels where the mask is not zero count.
pub fn histogram_masked(im: &Image, mask: &Image) -> [u64; 256] {
    let mut h = [0u64; 256];
    for (&v, &m) in im.data.iter().zip(&mask.data) {
        if m != 0 {
            h[v as usize] += 1;
        }
    }
    h
}

/// `image.getcolors(maxcolors)` of a single-byte image: the number of distinct values, or `None`
/// if there are more than `maxcolors`.
pub fn getcolors_count(im: &Image, maxcolors: usize) -> Option<usize> {
    let n = histogram(im).iter().filter(|&&c| c > 0).count();
    if n > maxcolors {
        None
    } else {
        Some(n)
    }
}

#[inline]
fn shift_div255(a: u32) -> u32 {
    ((a >> 8).wrapping_add(a)) >> 8
}

/// `ImagingAlphaComposite` for two images of mode `RGBA` of the same size.
pub fn alpha_composite(dst: &Image, src: &Image) -> Result<Image> {
    if dst.mode != Mode::RGBA && dst.mode != Mode::LA {
        return Err(Error::Value("image has wrong mode".into()));
    }
    if dst.mode != src.mode || dst.width != src.width || dst.height != src.height {
        return Err(Error::Value("images do not match".into()));
    }
    let mut out = blank(dst.mode, dst.width, dst.height);
    const PB: u32 = 7;
    for ((o, d), s) in out.data.chunks_exact_mut(4).zip(dst.data.chunks_exact(4)).zip(src.data.chunks_exact(4)) {
        if s[3] == 0 {
            o.copy_from_slice(d);
            continue;
        }
        let sa = s[3] as u32;
        let blend = d[3] as u32 * (255 - sa);
        let outa255 = sa * 255 + blend;
        let coef1 = sa * 255 * 255 * (1 << PB) / outa255;
        let coef2 = 255 * (1 << PB) - coef1;
        for k in 0..3 {
            let t = s[k] as u32 * coef1 + d[k] as u32 * coef2;
            o[k] = (shift_div255(t + (0x80 << PB)) >> PB) as u8;
        }
        o[3] = shift_div255(outa255 + 0x80) as u8;
    }
    Ok(out)
}
