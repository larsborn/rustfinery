//! `Image.transform` (`libImaging/Geometry.c`) for images of mode `L` with the NEAREST and
//! BILINEAR filters, in the double arithmetic and the order of operations of the C code.

use super::{blank, c_int};
use crate::error::{Error, Result};
use crate::image::{Image, Mode};

use super::resample::Filter;

/// The transform methods; MESH holds pairs of a target box and a source quadrilateral.
#[derive(Clone, Debug)]
pub enum Method {
    Affine([f64; 6]),
    Perspective([f64; 8]),
    Quad([f64; 8]),
    Mesh(Vec<([i64; 4], [f64; 8])>),
}

#[inline]
fn coord(v: f64) -> i32 {
    if v < 0.0 {
        -1
    } else {
        c_int(v)
    }
}

#[inline]
fn floor_int(v: f64) -> i32 {
    if v < 0.0 {
        c_int(v.floor())
    } else {
        c_int(v)
    }
}

fn nearest8(im: &Image, xin: f64, yin: f64) -> Option<u8> {
    let x = coord(xin);
    let y = coord(yin);
    if x < 0 || x as i64 >= im.width as i64 || y < 0 || y as i64 >= im.height as i64 {
        return None;
    }
    Some(im.data[y as usize * im.width + x as usize])
}

fn bilinear8(im: &Image, xin: f64, yin: f64) -> Option<u8> {
    let (xsize, ysize) = (im.width as i32, im.height as i32);
    if xin < 0.0 || xin >= xsize as f64 || yin < 0.0 || yin >= ysize as f64 {
        return None;
    }
    let xin = xin - 0.5;
    let yin = yin - 0.5;
    let x = floor_int(xin);
    let y = floor_int(yin);
    let dx = xin - x as f64;
    let dy = yin - y as f64;
    let xclip = |v: i32| if v < 0 { 0 } else if v < xsize { v } else { xsize - 1 };
    let yclip = |v: i32| if v < 0 { 0 } else if v < ysize { v } else { ysize - 1 };
    let row = |r: i32| &im.data[r as usize * im.width..];
    let x0 = xclip(x.wrapping_add(0)) as usize;
    let x1 = xclip(x.wrapping_add(1)) as usize;
    let line = row(yclip(y));
    let (a, b) = (line[x0] as i32, line[x1] as i32);
    let v1 = a as f64 + (b - a) as f64 * dx;
    let y1 = y.wrapping_add(1);
    let v2 = if y1 >= 0 && y1 < ysize {
        let line = row(y1);
        let (a, b) = (line[x0] as i32, line[x1] as i32);
        a as f64 + (b - a) as f64 * dx
    } else {
        v1
    };
    let v = v1 + (v2 - v1) * dy;
    Some(c_int(v) as u8)
}

fn sampler(filter: Filter) -> Result<fn(&Image, f64, f64) -> Option<u8>> {
    match filter {
        Filter::Nearest => Ok(nearest8),
        Filter::Bilinear => Ok(bilinear8),
        _ => Err(Error::NotImplemented("transform filters other than NEAREST and BILINEAR".into())),
    }
}

/// `ImagingGenericTransform` over the box `(x0, y0, x1, y1)` of `out`; pixels that the filter
/// cannot sample are left alone (`fill` is off because a fill colour is given).
fn generic(out: &mut Image, im: &Image, bx: [i64; 4], map: impl Fn(f64, f64) -> (f64, f64), filter: Filter) -> Result<()> {
    let f = sampler(filter)?;
    let x0 = bx[0].max(0);
    let y0 = bx[1].max(0);
    let x1 = bx[2].min(out.width as i64);
    let y1 = bx[3].min(out.height as i64);
    for y in y0..y1 {
        for x in x0..x1 {
            let xin = (x - bx[0].max(0)) as f64 + 0.5;
            let yin = (y - bx[1].max(0)) as f64 + 0.5;
            let (xx, yy) = map(xin, yin);
            if let Some(v) = f(im, xx, yy) {
                out.data[y as usize * out.width + x as usize] = v;
            }
        }
    }
    Ok(())
}

fn affine_map(a: [f64; 6]) -> impl Fn(f64, f64) -> (f64, f64) {
    move |xin, yin| (a[0] * xin + a[1] * yin + a[2], a[3] * xin + a[4] * yin + a[5])
}

/// `ImagingScaleAffine`.
fn scale_affine(out: &mut Image, im: &Image, a: &[f64; 6], fill: bool) {
    let (x0, y0, x1, y1) = (0usize, 0usize, out.width, out.height);
    let mut xintab = vec![0usize; out.width];
    let mut xo = a[2] + a[0] * 0.5;
    let mut yo = a[5] + a[4] * 0.5;
    let mut xmin = x1;
    let mut xmax = x0;
    for x in x0..x1 {
        let xin = coord(xo);
        if xin >= 0 && (xin as i64) < im.width as i64 {
            xmax = x + 1;
            if x < xmin {
                xmin = x;
            }
            xintab[x] = xin as usize;
        }
        xo += a[0];
    }
    let ow = out.width;
    for y in y0..y1 {
        let yi = coord(yo);
        if fill && x1 > x0 {
            out.data[y * ow + x0..y * ow + x1].fill(0);
        }
        if yi >= 0 && (yi as i64) < im.height as i64 {
            let row = yi as usize * im.width;
            for x in xmin..xmax {
                out.data[y * ow + x] = im.data[row + xintab[x]];
            }
        }
        yo += a[4];
    }
}

fn check_fixed(a: &[f64; 6], x: i64, y: i64) -> bool {
    (x as f64 * a[0] + y as f64 * a[1] + a[2]).abs() < 32768.0 && (x as f64 * a[3] + y as f64 * a[4] + a[5]).abs() < 32768.0
}

/// `ImagingTransformAffine` with the NEAREST filter: scaling, 16.16 fixed point, or floats.
pub(crate) fn affine_nearest(out: &mut Image, im: &Image, a: &[f64; 6], fill: bool) {
    if a[1] == 0.0 && a[3] == 0.0 {
        scale_affine(out, im, a, fill);
        return;
    }
    let (x0, y0, x1, y1) = (0i64, 0i64, out.width as i64, out.height as i64);
    let ow = out.width;
    let (xsize, ysize) = (im.width as i32, im.height as i32);
    if check_fixed(a, 0, 0) && check_fixed(a, x1 - x0, y1 - y0) && check_fixed(a, 0, y1 - y0) && check_fixed(a, x1 - x0, 0) {
        let fix = |v: f64| floor_int(v * 65536.0 + 0.5);
        let a0 = fix(a[0]);
        let a1 = fix(a[1]);
        let a3 = fix(a[3]);
        let a4 = fix(a[4]);
        let mut a2 = fix(a[2] + a[0] * 0.5 + a[1] * 0.5);
        let mut a5 = fix(a[5] + a[3] * 0.5 + a[4] * 0.5);
        for y in y0..y1 {
            let mut xx = a2;
            let mut yy = a5;
            let base = y as usize * ow;
            if fill && x1 > x0 {
                out.data[base..base + ow].fill(0);
            }
            for x in x0..x1 {
                let xin = xx >> 16;
                if xin >= 0 && xin < xsize {
                    let yin = yy >> 16;
                    if yin >= 0 && yin < ysize {
                        out.data[base + x as usize] = im.data[yin as usize * im.width + xin as usize];
                    }
                }
                xx = xx.wrapping_add(a0);
                yy = yy.wrapping_add(a3);
            }
            a2 = a2.wrapping_add(a1);
            a5 = a5.wrapping_add(a4);
        }
        return;
    }
    let mut xo = a[2] + a[1] * 0.5 + a[0] * 0.5;
    let mut yo = a[5] + a[4] * 0.5 + a[3] * 0.5;
    for y in y0..y1 {
        let mut xx = xo;
        let mut yy = yo;
        let base = y as usize * ow;
        if fill && x1 > x0 {
            out.data[base..base + ow].fill(0);
        }
        for x in x0..x1 {
            let xin = coord(xx);
            if xin >= 0 && xin < xsize {
                let yin = coord(yy);
                if yin >= 0 && yin < ysize {
                    out.data[base + x as usize] = im.data[yin as usize * im.width + xin as usize];
                }
            }
            xx += a[0];
            yy += a[3];
        }
        xo += a[1];
        yo += a[4];
    }
}

/// `image.transform(size, method, data, resample, fillcolor=fill)` for an image of mode `L`.
pub fn transform(im: &Image, width: usize, height: usize, method: &Method, filter: Filter, fill: u8) -> Result<Image> {
    if im.mode != Mode::L {
        return Err(Error::NotImplemented("transform is ported for mode L only".into()));
    }
    let mut out = Image::filled(Mode::L, width, height, &[fill]);
    out.info = im.info.clone();
    let whole = [0, 0, width as i64, height as i64];
    match method {
        Method::Affine(a) => {
            if filter == Filter::Nearest {
                affine_nearest(&mut out, im, a, false);
            } else {
                generic(&mut out, im, whole, affine_map(*a), filter)?;
            }
        }
        Method::Perspective(a) => {
            let a = *a;
            generic(
                &mut out,
                im,
                whole,
                move |xin, yin| {
                    (
                        (a[0] * xin + a[1] * yin + a[2]) / (a[6] * xin + a[7] * yin + 1.0),
                        (a[3] * xin + a[4] * yin + a[5]) / (a[6] * xin + a[7] * yin + 1.0),
                    )
                },
                filter,
            )?;
        }
        Method::Quad(q) => quad(&mut out, im, whole, q, filter)?,
        Method::Mesh(cells) => {
            for (bx, q) in cells {
                quad(&mut out, im, *bx, q, filter)?;
            }
        }
    }
    Ok(out)
}

/// `Image.__transformer` for QUAD: the four corners NW, SW, SE, NE become a bilinear map.
fn quad(out: &mut Image, im: &Image, bx: [i64; 4], data: &[f64; 8], filter: Filter) -> Result<()> {
    let w = (bx[2] - bx[0]) as f64;
    let h = (bx[3] - bx[1]) as f64;
    let (x0, y0) = (data[0], data[1]);
    let (sw0, sw1) = (data[2], data[3]);
    let (se0, se1) = (data[4], data[5]);
    let (ne0, ne1) = (data[6], data[7]);
    let as_ = 1.0 / w;
    let at = 1.0 / h;
    let a = [
        x0,
        (ne0 - x0) * as_,
        (sw0 - x0) * at,
        (se0 - sw0 - ne0 + x0) * as_ * at,
        y0,
        (ne1 - y0) * as_,
        (sw1 - y0) * at,
        (se1 - sw1 - ne1 + y0) * as_ * at,
    ];
    generic(
        out,
        im,
        bx,
        move |xin, yin| (a[0] + a[1] * xin + a[2] * yin + a[3] * xin * yin, a[4] + a[5] * xin + a[6] * yin + a[7] * xin * yin),
        filter,
    )
}

/// A blank image of mode `L`.
pub fn new_l(width: usize, height: usize) -> Image {
    blank(Mode::L, width, height)
}
