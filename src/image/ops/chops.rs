//! `libImaging/Chops.c`, `Blend.c` and the masked paste of `Paste.c` behind `Image.composite`.

use super::blank;
use crate::error::{Error, Result};
use crate::image::{Image, Mode};

fn check(a: &Image, b: &Image) -> Result<()> {
    if !a.mode.is_8bit() || a.mode.pixel_size() != b.mode.pixel_size() || a.mode.bands() != b.mode.bands() {
        return Err(Error::Value("images do not match".into()));
    }
    Ok(())
}

/// The `CHOP` macro: an operation on the bytes of two images, clipped to 0..255; the result has
/// the smaller width and height of the two.
fn chop(a: &Image, b: &Image, op: impl Fn(i32, i32) -> i32) -> Result<Image> {
    check(a, b)?;
    let w = a.width.min(b.width);
    let h = a.height.min(b.height);
    let mut out = blank(a.mode, w, h);
    let n = out.line_size();
    for y in 0..h {
        let ra = &a.data[y * a.line_size()..y * a.line_size() + n];
        let rb = &b.data[y * b.line_size()..y * b.line_size() + n];
        let ro = &mut out.data[y * n..(y + 1) * n];
        for x in 0..n {
            let t = op(ra[x] as i32, rb[x] as i32);
            ro[x] = t.clamp(0, 255) as u8;
        }
    }
    Ok(out)
}

/// `ImageChops.darker`.
pub fn darker(a: &Image, b: &Image) -> Result<Image> {
    chop(a, b, |x, y| if x < y { x } else { y })
}

/// `ImageChops.lighter`.
pub fn lighter(a: &Image, b: &Image) -> Result<Image> {
    chop(a, b, |x, y| if x > y { x } else { y })
}

/// `ImageChops.add(a, b, scale, offset)`: `int((a + b) / scale + offset)` in float arithmetic.
pub fn add(a: &Image, b: &Image, scale: f64, offset: i32) -> Result<Image> {
    let scale = scale as f32;
    chop(a, b, move |x, y| super::c_int((((x + y) as f32 / scale) + offset as f32) as f64))
}

/// `ImageChops.subtract(a, b, scale, offset)`.
pub fn subtract(a: &Image, b: &Image, scale: f64, offset: i32) -> Result<Image> {
    let scale = scale as f32;
    chop(a, b, move |x, y| super::c_int((((x - y) as f32 / scale) + offset as f32) as f64))
}

/// `Image.blend(a, b, alpha)` (`ImagingBlend`).
pub fn blend(a: &Image, b: &Image, alpha: f64) -> Result<Image> {
    if !a.mode.is_8bit() || a.mode == Mode::One || a.mode == Mode::P || b.mode == Mode::P || b.mode == Mode::One {
        return Err(Error::Value("image has wrong mode".into()));
    }
    if a.mode.pixel_size() != b.mode.pixel_size() || a.width != b.width || a.height != b.height {
        return Err(Error::Value("images do not match".into()));
    }
    let alpha = alpha as f32;
    if alpha == 0.0 {
        return Ok(super::copy(a));
    } else if alpha == 1.0 {
        return Ok(super::copy(b));
    }
    let mut out = blank(a.mode, a.width, a.height);
    if (0.0..=1.0).contains(&alpha) {
        for ((o, &x), &y) in out.data.iter_mut().zip(&a.data).zip(&b.data) {
            let v = x as i32 as f32 + alpha * (y as i32 - x as i32) as f32;
            *o = super::c_int(v as f64) as u8;
        }
    } else {
        for ((o, &x), &y) in out.data.iter_mut().zip(&a.data).zip(&b.data) {
            let t = x as i32 as f32 + alpha * (y as i32 - x as i32) as f32;
            *o = if t <= 0.0 {
                0
            } else if t >= 255.0 {
                255
            } else {
                t as u8
            };
        }
    }
    out.info = a.info.clone();
    Ok(out)
}

#[inline]
fn div255(a: u32) -> u32 {
    let t = a + 128;
    ((t >> 8) + t) >> 8
}

/// `Image.composite(a, b, mask)` for images of mode `L` and a mask of mode `L`: `b` with `a`
/// pasted through the mask (`paste_mask_L`).
pub fn composite(a: &Image, b: &Image, mask: &Image) -> Result<Image> {
    if a.mode != Mode::L || b.mode != Mode::L || mask.mode != Mode::L {
        return Err(Error::NotImplemented("composite of images other than L".into()));
    }
    if a.width != b.width || a.height != b.height || mask.width != a.width || mask.height != a.height {
        return Err(Error::Value("images do not match".into()));
    }
    let mut out = super::copy(b);
    for ((o, &i), &m) in out.data.iter_mut().zip(&a.data).zip(&mask.data) {
        let m = m as u32;
        *o = div255(*o as u32 * (255 - m) + i as u32 * m) as u8;
    }
    Ok(out)
}
