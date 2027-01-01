//! `Image.resize`, `Image.reduce` and `Image.thumbnail` of Pillow 13.0.0 for every mode: ports
//! of `libImaging/Resample.c` (all filters, the 8-bit fixed point path with `PRECISION_BITS`
//! 22, the double precision paths of the 16- and 32-bit modes), `libImaging/Reduce.c`, the
//! nearest neighbour scaling of `Geometry.c` and the Python logic around them (`reducing_gap`,
//! premultiplied alpha for `LA` and `RGBA`, NEAREST for `1` and `P`).
//!
//! `ops::resample` keeps the older mode `L` port that the QR reader uses.

use super::convert::convert;
use super::ops::{c_int, crop_core};
use super::{Image, Mode};
use crate::error::{Error, Result};

/// `Image.Resampling`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resampling {
    Nearest = 0,
    Lanczos = 1,
    Bilinear = 2,
    Bicubic = 3,
    Box = 4,
    Hamming = 5,
    Mks2013 = 6,
    Mks2021 = 7,
}

impl Resampling {
    pub fn from_int(v: i64) -> Option<Resampling> {
        Some(match v {
            0 => Resampling::Nearest,
            1 => Resampling::Lanczos,
            2 => Resampling::Bilinear,
            3 => Resampling::Bicubic,
            4 => Resampling::Box,
            5 => Resampling::Hamming,
            6 => Resampling::Mks2013,
            7 => Resampling::Mks2021,
            _ => return None,
        })
    }

    /// `_filters_support` of `Image.py` (and the support of the C filter).
    fn support(self) -> f64 {
        match self {
            Resampling::Box => 0.5,
            Resampling::Bilinear | Resampling::Hamming => 1.0,
            Resampling::Bicubic => 2.0,
            Resampling::Lanczos => 3.0,
            Resampling::Mks2013 => 2.5,
            Resampling::Mks2021 => 4.5,
            Resampling::Nearest => 0.0,
        }
    }
}

fn box_filter(x: f64) -> f64 {
    if x > -0.5 && x <= 0.5 {
        1.0
    } else {
        0.0
    }
}

fn bilinear_filter(x: f64) -> f64 {
    let x = x.abs();
    if x < 1.0 {
        1.0 - x
    } else {
        0.0
    }
}

fn hamming_filter(x: f64) -> f64 {
    let x = if x < 0.0 { -x } else { x };
    if x == 0.0 {
        return 1.0;
    }
    if x >= 1.0 {
        return 0.0;
    }
    let x = x * std::f64::consts::PI;
    x.sin() / x * (0.54f32 as f64 + 0.46f32 as f64 * x.cos())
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

fn sinc_filter(x: f64) -> f64 {
    if x == 0.0 {
        return 1.0;
    }
    let x = x * std::f64::consts::PI;
    x.sin() / x
}

fn lanczos_filter(x: f64) -> f64 {
    if (-3.0..3.0).contains(&x) {
        sinc_filter(x) * sinc_filter(x / 3.0)
    } else {
        0.0
    }
}

fn mks2013_filter(x: f64) -> f64 {
    let x = if x < 0.0 { -x } else { x };
    if x < 0.5 {
        return 17.0 / 16.0 - 7.0 / 4.0 * x.powf(2.0);
    }
    if x < 1.5 {
        return (1.0 - x) * (7.0 / 4.0 - x);
    }
    if x < 2.5 {
        return -1.0 / 8.0 * (x - 5.0 / 2.0).powf(2.0);
    }
    0.0
}

fn mks2021_filter(x: f64) -> f64 {
    let x = if x < 0.0 { -x } else { x };
    if x < 0.5 {
        return 577.0 / 576.0 - 239.0 / 144.0 * x.powf(2.0);
    }
    if x < 1.5 {
        return 35.0 / 36.0 * (x - 1.0) * (x - 239.0 / 140.0);
    }
    if x < 2.5 {
        return 1.0 / 6.0 * (x - 2.0) * (65.0 / 24.0 - x);
    }
    if x < 3.5 {
        return 1.0 / 36.0 * (x - 3.0) * (x - 15.0 / 4.0);
    }
    if x < 4.5 {
        return -1.0 / 288.0 * (x - 9.0 / 2.0).powf(2.0);
    }
    0.0
}

fn filter_fn(f: Resampling) -> fn(f64) -> f64 {
    match f {
        Resampling::Box => box_filter,
        Resampling::Bilinear => bilinear_filter,
        Resampling::Hamming => hamming_filter,
        Resampling::Bicubic => bicubic_filter,
        Resampling::Lanczos => lanczos_filter,
        Resampling::Mks2013 => mks2013_filter,
        Resampling::Mks2021 => mks2021_filter,
        Resampling::Nearest => box_filter,
    }
}

const PRECISION_BITS: u32 = 32 - 8 - 2;

/// `precompute_coeffs`: the size of a coefficient row, the bounds `(xmin, xmax)` and the
/// normalized double coefficients.
struct Coeffs {
    ksize: usize,
    bounds: Vec<(i32, i32)>,
    kk: Vec<f64>,
}

fn precompute_coeffs(in_size: usize, in0: f32, in1: f32, out_size: usize, filter: Resampling) -> Coeffs {
    let f = filter_fn(filter);
    let scale = (in1 - in0) as f64 / out_size as f64;
    let filterscale = if scale < 1.0 { 1.0 } else { scale };
    let support = filter.support() * filterscale;
    let ksize = (c_int(support.ceil()) * 2 + 1) as usize;
    let mut kk = vec![0f64; out_size * ksize];
    let mut bounds = Vec::with_capacity(out_size);
    let inv = 1.0 / filterscale;
    for xx in 0..out_size {
        let center = in0 as f64 + (xx as f64 + 0.5) * scale;
        let mut ww = 0.0;
        let mut xmin = c_int(center - support + 0.5);
        if xmin < 0 {
            xmin = 0;
        }
        let mut xmax = c_int(center + support + 0.5);
        if xmax > in_size as i32 {
            xmax = in_size as i32;
        }
        xmax -= xmin;
        let k = &mut kk[xx * ksize..(xx + 1) * ksize];
        let mut x = 0i32;
        while x < xmax {
            let w = f(((x + xmin) as f64 - center + 0.5) * inv);
            k[x as usize] = w;
            ww += w;
            x += 1;
        }
        if ww != 0.0 {
            for v in k.iter_mut().take(xmax.max(0) as usize) {
                *v /= ww;
            }
        }
        bounds.push((xmin, xmax));
    }
    Coeffs { ksize, bounds, kk }
}

/// `normalize_coeffs_8bpc`.
fn normalize_8bpc(kk: &[f64]) -> Vec<i32> {
    kk.iter()
        .map(|&v| {
            if v < 0.0 {
                c_int(-0.5 + v * (1 << PRECISION_BITS) as f64)
            } else {
                c_int(0.5 + v * (1 << PRECISION_BITS) as f64)
            }
        })
        .collect()
}

#[inline]
fn clip8(v: i32) -> u8 {
    (v >> PRECISION_BITS).clamp(0, 255) as u8
}

/// `ROUND_UP` of `Resample.c` and `Reduce.c`.
#[inline]
fn round_up(f: f64) -> i32 {
    c_int(if f >= 0.0 { f + 0.5 } else { f - 0.5 })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// One byte per pixel.
    Image8,
    /// Four bytes per pixel, `bands` of them used.
    Uint8(usize),
    I16 { bigendian: bool },
    Int32,
    Float32,
}

fn kind(mode: Mode) -> Kind {
    match mode {
        Mode::One | Mode::L | Mode::P => Kind::Image8,
        // On a little endian host, Resample.c reads `I;16N` as big endian and `I;16B` as little
        // endian (its `bigendian` flag is only set for I;16N there).
        Mode::I16N => Kind::I16 { bigendian: true },
        Mode::I16 | Mode::I16L | Mode::I16B => Kind::I16 { bigendian: false },
        Mode::I => Kind::Int32,
        Mode::F => Kind::Float32,
        m => Kind::Uint8(m.bands()),
    }
}

fn mode_error() -> Error {
    Error::Value("image has wrong mode".into())
}

/// One pass of `_ImagingResampleHorizontal_*` (`vertical == false`, rows `offset..offset+h`
/// of the input) or `_ImagingResampleVertical_*`.
fn pass(im: &Image, out_w: usize, out_h: usize, offset: usize, c: &Coeffs, vertical: bool) -> Image {
    let mut out = Image::new(im.mode, out_w, out_h);
    let ps = im.mode.pixel_size();
    let iw = im.width;
    let ksize = c.ksize;
    // the input pixel (x, y) of output pixel (xx, yy) for the k-th coefficient
    let src = |xx: usize, yy: usize, k: usize| -> usize {
        if vertical {
            let (ymin, _) = c.bounds[yy];
            ((k + ymin as usize) * iw + xx) * ps
        } else {
            let (xmin, _) = c.bounds[xx];
            ((yy + offset) * iw + k + xmin as usize) * ps
        }
    };
    let coeff_row = |xx: usize, yy: usize| if vertical { yy } else { xx };
    match kind(im.mode) {
        Kind::Image8 | Kind::Uint8(_) => {
            let kk = normalize_8bpc(&c.kk);
            let bands: &[usize] = match kind(im.mode) {
                Kind::Image8 => &[0],
                Kind::Uint8(2) => &[0, 3],
                Kind::Uint8(3) => &[0, 1, 2],
                _ => &[0, 1, 2, 3],
            };
            for yy in 0..out_h {
                for xx in 0..out_w {
                    let r = coeff_row(xx, yy);
                    let (_, n) = c.bounds[r];
                    let k = &kk[r * ksize..];
                    let o = (yy * out_w + xx) * ps;
                    for &b in bands {
                        let mut ss: i32 = 1 << (PRECISION_BITS - 1);
                        for x in 0..n.max(0) as usize {
                            ss = ss.wrapping_add((im.data[src(xx, yy, x) + b] as i32).wrapping_mul(k[x]));
                        }
                        out.data[o + b] = clip8(ss);
                    }
                    // the bytes of unused bands are written as zero (MAKE_UINT32)
                }
            }
        }
        Kind::I16 { bigendian } => {
            let (lo, hi) = if bigendian { (1, 0) } else { (0, 1) };
            for yy in 0..out_h {
                for xx in 0..out_w {
                    let r = coeff_row(xx, yy);
                    let (_, n) = c.bounds[r];
                    let k = &c.kk[r * ksize..];
                    let mut ss = 0.0f64;
                    for x in 0..n.max(0) as usize {
                        let s = src(xx, yy, x);
                        let v = im.data[s + lo] as i32 + ((im.data[s + hi] as i32) << 8);
                        ss += v as f64 * k[x];
                    }
                    let v = round_up(ss).clamp(0, 65535);
                    let o = (yy * out_w + xx) * 2;
                    out.data[o + lo] = (v & 0xff) as u8;
                    out.data[o + hi] = (v >> 8) as u8;
                }
            }
        }
        Kind::Int32 | Kind::Float32 => {
            let float = kind(im.mode) == Kind::Float32;
            for yy in 0..out_h {
                for xx in 0..out_w {
                    let r = coeff_row(xx, yy);
                    let (_, n) = c.bounds[r];
                    let k = &c.kk[r * ksize..];
                    let mut ss = 0.0f64;
                    for x in 0..n.max(0) as usize {
                        let s = src(xx, yy, x);
                        let b = [im.data[s], im.data[s + 1], im.data[s + 2], im.data[s + 3]];
                        let v = if float { f32::from_le_bytes(b) as f64 } else { i32::from_le_bytes(b) as f64 };
                        ss += v * k[x];
                    }
                    let o = (yy * out_w + xx) * 4;
                    let bytes = if float { (ss as f32).to_le_bytes() } else { round_up(ss).to_le_bytes() };
                    out.data[o..o + 4].copy_from_slice(&bytes);
                }
            }
        }
    }
    out
}

/// `ImagingResample(im, xsize, ysize, filter, box)`.
pub fn resample_core(im: &Image, xsize: usize, ysize: usize, filter: Resampling, b: [f32; 4]) -> Result<Image> {
    if matches!(im.mode, Mode::P | Mode::One) {
        return Err(mode_error());
    }
    if filter == Resampling::Nearest {
        return Err(Error::Value("unsupported resampling filter".into()));
    }
    let need_h = xsize != im.width || b[0] != 0.0 || b[2] != xsize as f32;
    let need_v = ysize != im.height || b[1] != 0.0 || b[3] != ysize as f32;
    let horizontal_first =
        !((im.height as i64 - ysize as i64) > 0 && (im.height as i64 - ysize as i64) > (im.width as i64 - xsize as i64) * 2);
    let mut vert = None;
    if (need_h && horizontal_first) || need_v {
        vert = Some(precompute_coeffs(im.height, b[1], b[3], ysize, filter));
    }
    let (mut ybox_first, mut ybox_last) = (0i32, 0i32);
    let mut horiz = None;
    if need_h {
        if horizontal_first {
            let v = vert.as_mut().unwrap();
            ybox_first = v.bounds[0].0;
            ybox_last = v.bounds[ysize - 1].0 + v.bounds[ysize - 1].1;
            if ybox_first != 0 {
                for bound in v.bounds.iter_mut() {
                    bound.0 -= ybox_first;
                }
            }
        }
        horiz = Some(precompute_coeffs(im.width, b[0], b[2], xsize, filter));
    }
    let mut cur: Option<Image> = None;
    if horizontal_first {
        if need_h {
            let h = (ybox_last - ybox_first).max(0) as usize;
            cur = Some(pass(im, xsize, h, ybox_first as usize, horiz.as_ref().unwrap(), false));
        }
        if need_v {
            let src = cur.as_ref().unwrap_or(im);
            cur = Some(pass(src, xsize, ysize, 0, vert.as_ref().unwrap(), true));
        }
    } else {
        if need_v {
            cur = Some(pass(im, im.width, ysize, 0, vert.as_ref().unwrap(), true));
        }
        if need_h {
            let src = cur.as_ref().unwrap_or(im);
            cur = Some(pass(src, xsize, ysize, 0, horiz.as_ref().unwrap(), false));
        }
    }
    Ok(cur.unwrap_or_else(|| {
        let mut c = Image::new(im.mode, im.width, im.height);
        c.data.copy_from_slice(&im.data);
        c.palette = im.palette.clone();
        c
    }))
}

/// `ImagingScaleAffine` (and the NEAREST generic transform for the 16-bit modes) as `_resize`
/// calls it: `a = (sx, 0, x0, 0, sy, y0)`, with fill.
fn scale_nearest(im: &Image, xsize: usize, ysize: usize, a: [f64; 6]) -> Image {
    let mut out = Image::new(im.mode, xsize, ysize);
    out.palette = im.palette.clone();
    let ps = im.mode.pixel_size();
    let coord = |v: f64| if v < 0.0 { -1 } else { c_int(v) };
    if matches!(kind(im.mode), Kind::I16 { .. }) {
        // ImagingGenericTransform with affine_transform and nearest_filter16
        for y in 0..ysize {
            for x in 0..xsize {
                let (xin, yin) = (x as f64 + 0.5, y as f64 + 0.5);
                let xx = a[0] * xin + a[1] * yin + a[2];
                let yy = a[3] * xin + a[4] * yin + a[5];
                let (sx, sy) = (coord(xx), coord(yy));
                let o = (y * xsize + x) * 2;
                if sx >= 0 && (sx as i64) < im.width as i64 && sy >= 0 && (sy as i64) < im.height as i64 {
                    let s = (sy as usize * im.width + sx as usize) * 2;
                    out.data[o..o + 2].copy_from_slice(&im.data[s..s + 2]);
                } else {
                    out.data[o] = 0;
                    out.data[o + 1] = 0;
                }
            }
        }
        return out;
    }
    let mut xintab = vec![0usize; xsize];
    let mut xo = a[2] + a[0] * 0.5;
    let mut yo = a[5] + a[4] * 0.5;
    let (mut xmin, mut xmax) = (xsize, 0usize);
    for (x, slot) in xintab.iter_mut().enumerate() {
        let xin = coord(xo);
        if xin >= 0 && (xin as i64) < im.width as i64 {
            xmax = x + 1;
            if x < xmin {
                xmin = x;
            }
            *slot = xin as usize;
        }
        xo += a[0];
    }
    for y in 0..ysize {
        let yi = coord(yo);
        if yi >= 0 && (yi as i64) < im.height as i64 {
            let row = yi as usize * im.width;
            for x in xmin..xmax {
                let s = (row + xintab[x]) * ps;
                let d = (y * xsize + x) * ps;
                out.data[d..d + ps].copy_from_slice(&im.data[s..s + ps]);
            }
        }
        yo += a[4];
    }
    out
}

/// `im.im.resize((xsize, ysize), filter, box)` (`_resize` of `_imaging.c`). The result has no
/// `info`.
pub fn resize_core(im: &Image, xsize: i64, ysize: i64, filter: Resampling, b: [f32; 4]) -> Result<Image> {
    if xsize < 1 || ysize < 1 {
        return Err(Error::Value("height and width must be > 0".into()));
    }
    if b[0] < 0.0 || b[1] < 0.0 {
        return Err(Error::Value("box offset can't be negative".into()));
    }
    if b[2] > im.width as f32 || b[3] > im.height as f32 {
        return Err(Error::Value("box can't exceed original image size".into()));
    }
    if b[2] - b[0] < 0.0 || b[3] - b[1] < 0.0 {
        return Err(Error::Value("box can't be empty".into()));
    }
    let (xs, ys) = (xsize as usize, ysize as usize);
    let ci = |v: f32| c_int(v as f64);
    if b[0] - ci(b[0]) as f32 == 0.0 && b[2] - b[0] == xsize as f32 && b[1] - ci(b[1]) as f32 == 0.0 && b[3] - b[1] == ysize as f32 {
        return Ok(crop_core(im, ci(b[0]) as i64, ci(b[1]) as i64, ci(b[2]) as i64, ci(b[3]) as i64));
    }
    if filter == Resampling::Nearest {
        let a = [(b[2] - b[0]) as f64 / xs as f64, 0.0, b[0] as f64, 0.0, (b[3] - b[1]) as f64 / ys as f64, b[1] as f64];
        return Ok(scale_nearest(im, xs, ys, a));
    }
    resample_core(im, xs, ys, filter, b)
}

/// `Image._new`: keeps `info`, transparency and (for palette images) the palette.
fn adopt(mut out: Image, src: &Image) -> Image {
    out.info = src.info.clone();
    out.transparency = src.transparency.clone();
    if matches!(out.mode, Mode::P | Mode::PA) {
        out.palette = src.palette.clone();
    }
    out.format = None;
    out
}

/// The `(ffff)` argument of `_resize`: Python floats converted to C floats.
fn fbox(b: [f64; 4]) -> [f32; 4] {
    [b[0] as f32, b[1] as f32, b[2] as f32, b[3] as f32]
}

/// `Image._get_safe_box`.
fn safe_box(im: &Image, size: (i64, i64), filter: Resampling, b: [f64; 4]) -> [i64; 4] {
    let filter_support = filter.support() - 0.5;
    let scale_x = (b[2] - b[0]) / size.0 as f64;
    let scale_y = (b[3] - b[1]) / size.1 as f64;
    let support_x = filter_support * scale_x;
    let support_y = filter_support * scale_y;
    [
        ((b[0] - support_x).trunc() as i64).max(0),
        ((b[1] - support_y).trunc() as i64).max(0),
        (im.width as i64).min((b[2] + support_x).ceil() as i64),
        (im.height as i64).min((b[3] + support_y).ceil() as i64),
    ]
}

/// `image.resize(size, resample, box, reducing_gap)`. `box` defaults to the whole image.
pub fn resize(im: &Image, size: (i64, i64), resample: Resampling, bx: Option<[f64; 4]>, reducing_gap: Option<f64>) -> Result<Image> {
    if let Some(g) = reducing_gap {
        if g < 1.0 {
            return Err(Error::Value("reducing_gap must be 1.0 or greater".into()));
        }
    }
    let whole = [0.0, 0.0, im.width as f64, im.height as f64];
    let mut b = bx.unwrap_or(whole);
    if size == (im.width as i64, im.height as i64) && b == whole {
        return Ok(super::ops::copy(im));
    }
    let mut resample = resample;
    if matches!(im.mode, Mode::One | Mode::P) {
        resample = Resampling::Nearest;
    }
    if matches!(im.mode, Mode::LA | Mode::RGBA) && resample != Resampling::Nearest {
        let pre = if im.mode == Mode::LA { Mode::La } else { Mode::RGBa };
        let c = convert(im, pre)?;
        let r = resize(&c, size, resample, Some(b), reducing_gap)?;
        return convert(&r, im.mode);
    }
    let mut src = std::borrow::Cow::Borrowed(im);
    if let Some(gap) = reducing_gap {
        if resample != Resampling::Nearest {
            let fx = ((b[2] - b[0]) / size.0 as f64 / gap).trunc() as i64;
            let fy = ((b[3] - b[1]) / size.1 as f64 / gap).trunc() as i64;
            let fx = if fx == 0 { 1 } else { fx };
            let fy = if fy == 0 { 1 } else { fy };
            if fx > 1 || fy > 1 {
                let rb = safe_box(im, size, resample, b);
                let reduced = reduce(im, (fx, fy), Some(rb))?;
                b = [
                    (b[0] - rb[0] as f64) / fx as f64,
                    (b[1] - rb[1] as f64) / fy as f64,
                    (b[2] - rb[0] as f64) / fx as f64,
                    (b[3] - rb[1] as f64) / fy as f64,
                ];
                src = std::borrow::Cow::Owned(reduced);
            }
        }
    }
    let out = resize_core(&src, size.0, size.1, resample, fbox(b))?;
    Ok(adopt(out, &src))
}

// ---------------------------------------------------------------------------------------------
// Reduce.c

/// `division_UINT32(divider, 8)`.
#[inline]
fn division(divider: u32) -> u32 {
    let max_dividend = (1u32 << 8).wrapping_mul(divider);
    let max_int = (1u32 << 30) as f32 * 4.0;
    (max_int / max_dividend as f32) as u32
}

/// `ImagingReduce(im, xscale, yscale, box)` with `box = (x, y, width, height)`.
fn reduce_image(im: &Image, xscale: usize, yscale: usize, b: [usize; 4]) -> Result<Image> {
    if matches!(im.mode, Mode::P | Mode::One) || matches!(kind(im.mode), Kind::I16 { .. }) {
        return Err(mode_error());
    }
    let ow = (b[2] - 1) / xscale + 1;
    let oh = (b[3] - 1) / yscale + 1;
    let mut out = Image::new(im.mode, ow, oh);
    let ps = im.mode.pixel_size();
    let iw = im.width;
    let at = |x: usize, y: usize| (y * iw + x) * ps;
    match kind(im.mode) {
        Kind::Image8 | Kind::Uint8(_) => {
            let bands: &[usize] = match kind(im.mode) {
                Kind::Image8 => &[0],
                Kind::Uint8(2) => &[0, 3],
                Kind::Uint8(3) => &[0, 1, 2],
                _ => &[0, 1, 2, 3],
            };
            let scale = (xscale * yscale) as u32;
            let amend = scale / 2;
            let multiplier = division(scale);
            let shift = match (xscale, yscale) {
                (1, 2) | (2, 1) => Some(1),
                (2, 2) => Some(2),
                (4, 4) => Some(4),
                _ => None,
            };
            for y in 0..b[3] / yscale {
                for x in 0..b[2] / xscale {
                    let o = (y * ow + x) * ps;
                    for &band in bands {
                        let mut ss = 0u32;
                        for yy in b[1] + y * yscale..b[1] + y * yscale + yscale {
                            for xx in b[0] + x * xscale..b[0] + x * xscale + xscale {
                                ss = ss.wrapping_add(im.data[at(xx, yy) + band] as u32);
                            }
                        }
                        out.data[o + band] = match shift {
                            Some(s) => (ss.wrapping_add(amend)) >> s,
                            None => ss.wrapping_add(amend).wrapping_mul(multiplier) >> 24,
                        } as u8;
                    }
                }
            }
            // ImagingReduceCorners computes every byte of a four-byte pixel
            let all: &[usize] = if ps == 1 { &[0] } else { &[0, 1, 2, 3] };
            let corner = |out: &mut Image, x: usize, y: usize, xr: std::ops::Range<usize>, yr: std::ops::Range<usize>, scale: u32| {
                let multiplier = division(scale);
                let amend = scale / 2;
                let o = (y * ow + x) * ps;
                for &band in all {
                    let mut ss = amend;
                    for yy in yr.clone() {
                        for xx in xr.clone() {
                            ss = ss.wrapping_add(im.data[at(xx, yy) + band] as u32);
                        }
                    }
                    out.data[o + band] = (ss.wrapping_mul(multiplier) >> 24) as u8;
                }
            };
            if b[2] % xscale != 0 {
                let scale = ((b[2] % xscale) * yscale) as u32;
                let x = b[2] / xscale;
                for y in 0..b[3] / yscale {
                    let yf = b[1] + y * yscale;
                    corner(&mut out, x, y, b[0] + x * xscale..b[0] + b[2], yf..yf + yscale, scale);
                }
            }
            if b[3] % yscale != 0 {
                let scale = (xscale * (b[3] % yscale)) as u32;
                let y = b[3] / yscale;
                for x in 0..b[2] / xscale {
                    let xf = b[0] + x * xscale;
                    corner(&mut out, x, y, xf..xf + xscale, b[1] + y * yscale..b[1] + b[3], scale);
                }
            }
            if b[2] % xscale != 0 && b[3] % yscale != 0 {
                let scale = ((b[2] % xscale) * (b[3] % yscale)) as u32;
                let (x, y) = (b[2] / xscale, b[3] / yscale);
                corner(&mut out, x, y, b[0] + x * xscale..b[0] + b[2], b[1] + y * yscale..b[1] + b[3], scale);
            }
        }
        Kind::Int32 | Kind::Float32 => {
            let float = kind(im.mode) == Kind::Float32;
            let rd = |x: usize, y: usize| -> [u8; 4] {
                let s = at(x, y);
                [im.data[s], im.data[s + 1], im.data[s + 2], im.data[s + 3]]
            };
            let fv = |x: usize, y: usize| f32::from_le_bytes(rd(x, y));
            let iv = |x: usize, y: usize| i32::from_le_bytes(rd(x, y));
            let store = |out: &mut Image, x: usize, y: usize, v: f64| {
                let o = (y * ow + x) * 4;
                let bytes = if float { (v as f32).to_le_bytes() } else { round_up(v).to_le_bytes() };
                out.data[o..o + 4].copy_from_slice(&bytes);
            };
            // ImagingReduceNxN_32bpc: pairs of rows and columns are summed in the pixel type
            let multiplier = 1.0 / (yscale * xscale) as f64;
            for y in 0..b[3] / yscale {
                let yy_from = b[1] + y * yscale;
                for x in 0..b[2] / xscale {
                    let xx_from = b[0] + x * xscale;
                    let mut ss = 0.0f64;
                    let mut yy = yy_from;
                    while yy + 1 < yy_from + yscale {
                        let mut xx = xx_from;
                        while xx + 1 < xx_from + xscale {
                            ss += if float {
                                (fv(xx, yy) + fv(xx + 1, yy) + fv(xx, yy + 1) + fv(xx + 1, yy + 1)) as f64
                            } else {
                                iv(xx, yy).wrapping_add(iv(xx + 1, yy)).wrapping_add(iv(xx, yy + 1)).wrapping_add(iv(xx + 1, yy + 1)) as f64
                            };
                            xx += 2;
                        }
                        if xscale & 1 == 1 {
                            ss += if float { (fv(xx, yy) + fv(xx, yy + 1)) as f64 } else { iv(xx, yy).wrapping_add(iv(xx, yy + 1)) as f64 };
                        }
                        yy += 2;
                    }
                    if yscale & 1 == 1 {
                        let mut xx = xx_from;
                        while xx + 1 < xx_from + xscale {
                            ss += if float { (fv(xx, yy) + fv(xx + 1, yy)) as f64 } else { iv(xx, yy).wrapping_add(iv(xx + 1, yy)) as f64 };
                            xx += 2;
                        }
                        if xscale & 1 == 1 {
                            ss += if float { fv(xx, yy) as f64 } else { iv(xx, yy) as f64 };
                        }
                    }
                    store(&mut out, x, y, ss * multiplier);
                }
            }
            // ImagingReduceCorners_32bpc
            let corner = |out: &mut Image, x: usize, y: usize, xr: std::ops::Range<usize>, yr: std::ops::Range<usize>, n: usize| {
                let multiplier = 1.0 / n as f64;
                let mut ss = 0.0f64;
                for yy in yr {
                    for xx in xr.clone() {
                        ss += if float { fv(xx, yy) as f64 } else { iv(xx, yy) as f64 };
                    }
                }
                store(out, x, y, ss * multiplier);
            };
            if b[2] % xscale != 0 {
                let x = b[2] / xscale;
                for y in 0..b[3] / yscale {
                    let yf = b[1] + y * yscale;
                    corner(&mut out, x, y, b[0] + x * xscale..b[0] + b[2], yf..yf + yscale, (b[2] % xscale) * yscale);
                }
            }
            if b[3] % yscale != 0 {
                let y = b[3] / yscale;
                for x in 0..b[2] / xscale {
                    let xf = b[0] + x * xscale;
                    corner(&mut out, x, y, xf..xf + xscale, b[1] + y * yscale..b[1] + b[3], xscale * (b[3] % yscale));
                }
            }
            if b[2] % xscale != 0 && b[3] % yscale != 0 {
                let (x, y) = (b[2] / xscale, b[3] / yscale);
                corner(&mut out, x, y, b[0] + x * xscale..b[0] + b[2], b[1] + y * yscale..b[1] + b[3], (b[2] % xscale) * (b[3] % yscale));
            }
        }
        Kind::I16 { .. } => unreachable!(),
    }
    Ok(out)
}

/// `im.im.reduce((xscale, yscale), box)` (`_reduce` of `_imaging.c`), `box = (x0, y0, x1, y1)`.
pub fn reduce_core(im: &Image, xscale: i64, yscale: i64, b: [i64; 4]) -> Result<Image> {
    if xscale < 1 || yscale < 1 {
        return Err(Error::Value("scale must be > 0".into()));
    }
    if b[0] < 0 || b[1] < 0 {
        return Err(Error::Value("box offset can't be negative".into()));
    }
    if b[2] > im.width as i64 || b[3] > im.height as i64 {
        return Err(Error::Value("box can't exceed original image size".into()));
    }
    if b[2] <= b[0] || b[3] <= b[1] {
        return Err(Error::Value("box can't be empty".into()));
    }
    if xscale == 1 && yscale == 1 {
        return Ok(crop_core(im, b[0], b[1], b[2], b[3]));
    }
    let bx = [b[0] as usize, b[1] as usize, (b[2] - b[0]) as usize, (b[3] - b[1]) as usize];
    reduce_image(im, xscale as usize, yscale as usize, bx)
}

/// `image.reduce(factor, box)`.
pub fn reduce(im: &Image, factor: (i64, i64), bx: Option<[i64; 4]>) -> Result<Image> {
    let b = bx.unwrap_or([0, 0, im.width as i64, im.height as i64]);
    if factor == (1, 1) {
        // Image.crop(box)
        if b == [0, 0, im.width as i64, im.height as i64] {
            return Ok(super::ops::copy(im));
        }
        return super::ops::crop(im, b[0], b[1], b[2], b[3]);
    }
    if matches!(im.mode, Mode::LA | Mode::RGBA) {
        let pre = if im.mode == Mode::LA { Mode::La } else { Mode::RGBa };
        let c = convert(im, pre)?;
        let r = reduce(&c, factor, Some(b))?;
        return convert(&r, im.mode);
    }
    let out = reduce_core(im, factor.0, factor.1, b)?;
    Ok(adopt(out, im))
}

/// The size that `image.thumbnail(size)` gives (`preserve_aspect_ratio`), or `None` if the image
/// is already small enough.
pub fn thumbnail_size(im: &Image, size: (f64, f64)) -> Option<(i64, i64)> {
    let (x, y) = (size.0.floor() as i64, size.1.floor() as i64);
    let (w, h) = (im.width as i64, im.height as i64);
    if x >= w && y >= h {
        return None;
    }
    let aspect = w as f64 / h as f64;
    // max(min(floor(n), ceil(n), key=key), 1): the floor wins ties
    let round_aspect = |number: f64, key: &dyn Fn(i64) -> f64| -> i64 {
        let (f, c) = (number.floor() as i64, number.ceil() as i64);
        let m = if key(c) < key(f) { c } else { f };
        m.max(1)
    };
    if x as f64 / y as f64 >= aspect {
        let nx = round_aspect(y as f64 * aspect, &|n| (aspect - n as f64 / y as f64).abs());
        Some((nx, y))
    } else {
        let ny = round_aspect(x as f64 / aspect, &|n| if n == 0 { 0.0 } else { (aspect - x as f64 / n as f64).abs() });
        Some((x, ny))
    }
}

/// `image.thumbnail(size, resample, reducing_gap)` for images that are not lazily decoded JPEG
/// files (for those, Pillow first calls `draft`, which is not ported); returns the new image.
pub fn thumbnail(im: &Image, size: (f64, f64), resample: Resampling, reducing_gap: Option<f64>) -> Result<Image> {
    let Some(final_size) = thumbnail_size(im, size) else {
        return Ok(im.clone());
    };
    if (im.width as i64, im.height as i64) == final_size {
        return Ok(im.clone());
    }
    let r = resize(im, final_size, resample, None, reducing_gap)?;
    // thumbnail replaces the core image in place: info, palette and transparency of the
    // Python object stay
    let mut out = im.clone();
    out.mode = r.mode;
    out.width = r.width;
    out.height = r.height;
    out.data = r.data;
    if matches!(r.mode, Mode::P | Mode::PA) {
        out.palette = r.palette;
    }
    Ok(out)
}

/// The frames that `IcoImagePlugin._save` writes with the default sizes: the image itself if
/// it is smaller than 16 pixels in one dimension, otherwise thumbnails (LANCZOS, no reducing
/// gap) for the sizes 16, 24, 32, 48, 64, 128 and 256 that fit.
pub fn ico_frames(im: &Image) -> Result<Vec<Image>> {
    let sizes: Vec<(usize, usize)> =
        if im.width.min(im.height) < 16 { vec![(im.width, im.height)] } else { [16, 24, 32, 48, 64, 128, 256].iter().map(|&d| (d, d)).collect() };
    let mut frames = Vec::new();
    for size in sizes {
        if size.0 > im.width.min(256) || size.1 > im.height.min(256) {
            continue;
        }
        if (im.width, im.height) == size {
            frames.push(im.clone());
            continue;
        }
        let mut frame = super::ops::copy(im);
        frame = thumbnail(&frame, (size.0 as f64, size.1 as f64), Resampling::Lanczos, None)?;
        frames.push(frame);
    }
    if frames.is_empty() {
        return Err(Error::Value("All sizes too large for image".into()));
    }
    Ok(frames)
}
