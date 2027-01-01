//! `Image.resize` (`_imaging.c` `_resize`, `libImaging/Resample.c` with the 8-bit fixed point
//! path) and `Image.reduce` (`libImaging/Reduce.c`) for images of mode `L`.

use super::{blank, c_int};
use crate::error::{Error, Result};
use crate::image::{Image, Mode};

/// The resampling filters of Pillow that are ported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Filter {
    Nearest,
    Box,
    Bilinear,
    Bicubic,
}

fn box_filter(x: f64) -> f64 {
    if x > -0.5 && x <= 0.5 {
        1.0
    } else {
        0.0
    }
}

fn bilinear_filter(x: f64) -> f64 {
    let x = if x < 0.0 { -x } else { x };
    if x < 1.0 {
        1.0 - x
    } else {
        0.0
    }
}

fn bicubic_filter(x: f64) -> f64 {
    const A: f64 = -0.5;
    let x = if x < 0.0 { -x } else { x };
    if x < 1.0 {
        return ((A + 2.0) * x - (A + 3.0)) * x * x + 1.0;
    }
    if x < 2.0 {
        return (((x - 5.0) * x + 8.0) * x - 4.0) * A;
    }
    0.0
}

const PRECISION_BITS: u32 = 32 - 8 - 2;

/// `precompute_coeffs` followed by `normalize_coeffs_8bpc`: the bounds and the fixed point
/// coefficients of each output pixel.
fn coeffs(in_size: usize, in0: f32, in1: f32, out_size: usize, filter: Filter) -> (usize, Vec<(usize, usize)>, Vec<i32>) {
    let (f, support): (fn(f64) -> f64, f64) = match filter {
        Filter::Box => (box_filter, 0.5),
        Filter::Bilinear => (bilinear_filter, 1.0),
        _ => (bicubic_filter, 2.0),
    };
    let scale = (in1 - in0) as f64 / out_size as f64;
    let filterscale = if scale < 1.0 { 1.0 } else { scale };
    let support = support * filterscale;
    let ksize = support.ceil() as usize * 2 + 1;
    let mut kk = vec![0f64; out_size * ksize];
    let mut bounds = Vec::with_capacity(out_size);
    let inv = 1.0 / filterscale;
    for xx in 0..out_size {
        let center = in0 as f64 + (xx as f64 + 0.5) * scale;
        let mut ww = 0.0;
        let mut xmin = c_int(center - support + 0.5) as i64;
        if xmin < 0 {
            xmin = 0;
        }
        let mut xmax = c_int(center + support + 0.5) as i64;
        if xmax > in_size as i64 {
            xmax = in_size as i64;
        }
        xmax -= xmin;
        let xmax = xmax.max(0) as usize;
        let k = &mut kk[xx * ksize..(xx + 1) * ksize];
        for x in 0..xmax {
            let w = f((x as f64 + xmin as f64 - center + 0.5) * inv);
            k[x] = w;
            ww += w;
        }
        if ww != 0.0 {
            for v in k.iter_mut().take(xmax) {
                *v /= ww;
            }
        }
        bounds.push((xmin as usize, xmax));
    }
    let fixed = kk
        .iter()
        .map(|&v| {
            if v < 0.0 {
                c_int(-0.5 + v * (1 << PRECISION_BITS) as f64)
            } else {
                c_int(0.5 + v * (1 << PRECISION_BITS) as f64)
            }
        })
        .collect();
    (ksize, bounds, fixed)
}

#[inline]
fn clip8(v: i32) -> u8 {
    (v >> PRECISION_BITS).clamp(0, 255) as u8
}

/// `ImagingResample` for mode `L` with a box of floats.
fn resample(im: &Image, xsize: usize, ysize: usize, filter: Filter, b: [f32; 4]) -> Image {
    let need_h = xsize != im.width || b[0] != 0.0 || b[2] != xsize as f32;
    let need_v = ysize != im.height || b[1] != 0.0 || b[3] != ysize as f32;
    let horizontal_first = !((im.height as i64 - ysize as i64) > 0
        && (im.height as i64 - ysize as i64) > (im.width as i64 - xsize as i64) * 2);
    let mut vert = None;
    if (need_h && horizontal_first) || need_v {
        vert = Some(coeffs(im.height, b[1], b[3], ysize, filter));
    }
    let (mut ybox_first, mut ybox_last) = (0usize, 0usize);
    let mut horiz = None;
    if need_h {
        if horizontal_first {
            let v = vert.as_mut().unwrap();
            ybox_first = v.1[0].0;
            ybox_last = v.1[ysize - 1].0 + v.1[ysize - 1].1;
            if ybox_first != 0 {
                for bound in v.1.iter_mut() {
                    bound.0 -= ybox_first;
                }
            }
        }
        horiz = Some(coeffs(im.width, b[0], b[2], xsize, filter));
    }
    let horizontal = |src: &Image, h: usize, offset: usize| -> Image {
        let (ksize, bounds, kk) = horiz.as_ref().unwrap();
        let mut out = blank(Mode::L, xsize, h);
        for yy in 0..h {
            let line = src.row(yy + offset);
            for (xx, &(xmin, xmax)) in bounds.iter().enumerate() {
                let k = &kk[xx * ksize..];
                let mut ss: i32 = 1 << (PRECISION_BITS - 1);
                for x in 0..xmax {
                    ss = ss.wrapping_add((line[x + xmin] as i32).wrapping_mul(k[x]));
                }
                out.data[yy * xsize + xx] = clip8(ss);
            }
        }
        out
    };
    let vertical = |src: &Image| -> Image {
        let (ksize, bounds, kk) = vert.as_ref().unwrap();
        let w = src.width;
        let mut out = blank(Mode::L, w, ysize);
        for (yy, &(ymin, ymax)) in bounds.iter().enumerate() {
            let k = &kk[yy * ksize..];
            for xx in 0..w {
                let mut ss: i32 = 1 << (PRECISION_BITS - 1);
                for y in 0..ymax {
                    ss = ss.wrapping_add((src.data[(y + ymin) * w + xx] as i32).wrapping_mul(k[y]));
                }
                out.data[yy * w + xx] = clip8(ss);
            }
        }
        out
    };
    let mut current: Option<Image> = None;
    if horizontal_first {
        if need_h {
            current = Some(horizontal(im, ybox_last - ybox_first, ybox_first));
        }
        if need_v {
            current = Some(vertical(current.as_ref().unwrap_or(im)));
        }
    } else {
        if need_v {
            current = Some(vertical(im));
        }
        if need_h {
            current = Some(horizontal(current.as_ref().unwrap_or(im), ysize, 0));
        }
    }
    current.unwrap_or_else(|| super::copy(im))
}

/// `image.resize((xsize, ysize), filter, box)` for an image of mode `L`; the box defaults to the
/// whole image.
pub fn resize(im: &Image, xsize: usize, ysize: usize, filter: Filter, bx: Option<[f64; 4]>) -> Result<Image> {
    if im.mode != Mode::L {
        return Err(Error::NotImplemented("resize is ported for mode L only".into()));
    }
    let whole = [0.0, 0.0, im.width as f64, im.height as f64];
    let bx64 = bx.unwrap_or(whole);
    if xsize == im.width && ysize == im.height && bx64 == whole {
        return Ok(super::copy(im));
    }
    if xsize < 1 || ysize < 1 {
        return Err(Error::Value("height and width must be > 0".into()));
    }
    let b = [bx64[0] as f32, bx64[1] as f32, bx64[2] as f32, bx64[3] as f32];
    if b[0] < 0.0 || b[1] < 0.0 {
        return Err(Error::Value("box offset can't be negative".into()));
    }
    if b[2] > im.width as f32 || b[3] > im.height as f32 {
        return Err(Error::Value("box can't exceed original image size".into()));
    }
    if b[2] - b[0] < 0.0 || b[3] - b[1] < 0.0 {
        return Err(Error::Value("box can't be empty".into()));
    }
    let mut out = if b[0] - (c_int(b[0] as f64) as f32) == 0.0
        && b[2] - b[0] == xsize as f32
        && b[1] - (c_int(b[1] as f64) as f32) == 0.0
        && b[3] - b[1] == ysize as f32
    {
        super::crop_core(im, c_int(b[0] as f64) as i64, c_int(b[1] as f64) as i64, c_int(b[2] as f64) as i64, c_int(b[3] as f64) as i64)
    } else if filter == Filter::Nearest {
        let a = [
            (b[2] - b[0]) as f64 / xsize as f64,
            0.0,
            b[0] as f64,
            0.0,
            (b[3] - b[1]) as f64 / ysize as f64,
            b[1] as f64,
        ];
        let mut out = blank(Mode::L, xsize, ysize);
        super::geometry::affine_nearest(&mut out, im, &a, true);
        out
    } else {
        resample(im, xsize, ysize, filter, b)
    };
    out.info = im.info.clone();
    Ok(out)
}

#[inline]
fn division(divider: u32) -> u32 {
    let max_dividend = (1u32 << 8).wrapping_mul(divider);
    let max_int = (1u32 << 30) as f32 * 4.0;
    (max_int / max_dividend as f32) as u32
}

/// `image.reduce(n)` for an image of mode `L`.
pub fn reduce(im: &Image, n: usize) -> Result<Image> {
    if im.mode != Mode::L {
        return Err(Error::NotImplemented("reduce is ported for mode L only".into()));
    }
    if n == 0 {
        return Err(Error::Value("scale must be > 0".into()));
    }
    if n == 1 {
        return Ok(super::copy(im));
    }
    let (w, h) = (im.width, im.height);
    if w == 0 || h == 0 {
        return Err(Error::Value("box can't be empty".into()));
    }
    let ow = (w - 1) / n + 1;
    let oh = (h - 1) / n + 1;
    let mut out = blank(Mode::L, ow, oh);
    out.info = im.info.clone();
    let px = |x: usize, y: usize| im.data[y * w + x] as u32;
    let nn = (n * n) as u32;
    let amend = nn / 2;
    let multiplier = division(nn);
    for y in 0..h / n {
        for x in 0..w / n {
            let mut ss = 0u32;
            for yy in y * n..y * n + n {
                for xx in x * n..x * n + n {
                    ss = ss.wrapping_add(px(xx, yy));
                }
            }
            out.data[y * ow + x] = match n {
                2 => (ss + amend) >> 2,
                4 => (ss + amend) >> 4,
                _ => (ss.wrapping_add(amend)).wrapping_mul(multiplier) >> 24,
            } as u8;
        }
    }
    // ImagingReduceCorners
    if w % n != 0 {
        let scale = ((w % n) * n) as u32;
        let multiplier = division(scale);
        let amend = scale / 2;
        let x = w / n;
        for y in 0..h / n {
            let mut ss = amend;
            for yy in y * n..y * n + n {
                for xx in x * n..w {
                    ss = ss.wrapping_add(px(xx, yy));
                }
            }
            out.data[y * ow + x] = (ss.wrapping_mul(multiplier) >> 24) as u8;
        }
    }
    if h % n != 0 {
        let scale = (n * (h % n)) as u32;
        let multiplier = division(scale);
        let amend = scale / 2;
        let y = h / n;
        for x in 0..w / n {
            let mut ss = amend;
            for yy in y * n..h {
                for xx in x * n..x * n + n {
                    ss = ss.wrapping_add(px(xx, yy));
                }
            }
            out.data[y * ow + x] = (ss.wrapping_mul(multiplier) >> 24) as u8;
        }
    }
    if w % n != 0 && h % n != 0 {
        let scale = ((w % n) * (h % n)) as u32;
        let multiplier = division(scale);
        let amend = scale / 2;
        let (x, y) = (w / n, h / n);
        let mut ss = amend;
        for yy in y * n..h {
            for xx in x * n..w {
                ss = ss.wrapping_add(px(xx, yy));
            }
        }
        out.data[y * ow + x] = (ss.wrapping_mul(multiplier) >> 24) as u8;
    }
    Ok(out)
}
