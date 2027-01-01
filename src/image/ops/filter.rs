//! `libImaging/BoxBlur.c`, `Filter.c` and `RankFilter.c` for images of mode `L`.

use super::blank;
use crate::error::{Error, Result};
use crate::image::{Image, Mode};

fn require_l(im: &Image, what: &str) -> Result<()> {
    if im.mode != Mode::L {
        return Err(Error::NotImplemented(format!("{} is ported for mode L only", what)));
    }
    Ok(())
}

/// `ImagingLineBoxBlur8`.
#[allow(clippy::too_many_arguments)]
fn line_box_blur8(out: &mut [u8], line: &[u8], lastx: usize, radius: usize, edge_a: usize, edge_b: usize, ww: u32, fw: u32) {
    let px = |k: usize| line[k] as u32;
    let mut acc: u32 = px(0).wrapping_mul(radius as u32 + 1);
    let mut x = 0;
    while x + 1 < edge_a {
        acc = acc.wrapping_add(px(x));
        x += 1;
    }
    acc = acc.wrapping_add(px(lastx).wrapping_mul((radius as i64 - edge_a as i64 + 1) as u32));
    let mv = |acc: &mut u32, sub: usize, add: usize| {
        *acc = acc.wrapping_add((line[add] as i32 - line[sub] as i32) as u32);
    };
    let far = |acc: u32, left: usize, right: usize| -> u32 {
        acc.wrapping_mul(ww).wrapping_add((px(left) + px(right)).wrapping_mul(fw))
    };
    let save = |bulk: u32| -> u8 { (bulk.wrapping_add(1 << 23) >> 24) as u8 };
    if edge_a <= edge_b {
        for x in 0..edge_a {
            mv(&mut acc, 0, x + radius);
            out[x] = save(far(acc, 0, x + radius + 1));
        }
        for x in edge_a..edge_b {
            mv(&mut acc, x - radius - 1, x + radius);
            out[x] = save(far(acc, x - radius - 1, x + radius + 1));
        }
        for x in edge_b..=lastx {
            mv(&mut acc, x - radius - 1, lastx);
            out[x] = save(far(acc, x - radius - 1, lastx));
        }
    } else {
        for x in 0..edge_b {
            mv(&mut acc, 0, x + radius);
            out[x] = save(far(acc, 0, x + radius + 1));
        }
        for x in edge_b..edge_a {
            mv(&mut acc, 0, lastx);
            out[x] = save(far(acc, 0, lastx));
        }
        for x in edge_a..=lastx {
            mv(&mut acc, x - radius - 1, lastx);
            out[x] = save(far(acc, x - radius - 1, lastx));
        }
    }
}

/// `ImagingHorizontalBoxBlur` on rows of `width` bytes.
fn horizontal_box_blur(data: &mut [u8], width: usize, height: usize, float_radius: f32) {
    let radius = float_radius as i64 as usize;
    let ww = (16777216.0f32 / (float_radius * 2.0 + 1.0)) as u32;
    let fw = 16777216u32.wrapping_sub(((radius * 2 + 1) as u32).wrapping_mul(ww)) / 2;
    let edge_a = (radius + 1).min(width);
    let edge_b = (width as i64 - radius as i64 - 1).max(0) as usize;
    let mut line_out = vec![0u8; width];
    for y in 0..height {
        let row = &mut data[y * width..(y + 1) * width];
        line_box_blur8(&mut line_out, row, width - 1, radius, edge_a, edge_b, ww, fw);
        row.copy_from_slice(&line_out);
    }
}

fn transposed(data: &[u8], width: usize, height: usize) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    for y in 0..height {
        for x in 0..width {
            out[x * height + y] = data[y * width + x];
        }
    }
    out
}

/// `image.filter(ImageFilter.BoxBlur(radius))` with the same radius along both axes.
pub fn box_blur(im: &Image, radius: f32) -> Result<Image> {
    require_l(im, "BoxBlur")?;
    if !(radius >= 0.0) {
        return Err(Error::Value("radius must be >= 0".into()));
    }
    if radius == 0.0 || im.width == 0 || im.height == 0 {
        return Ok(super::copy(im));
    }
    let (w, h) = (im.width, im.height);
    let mut data = im.data.clone();
    horizontal_box_blur(&mut data, w, h, radius);
    let mut t = transposed(&data, w, h);
    horizontal_box_blur(&mut t, h, w, radius);
    let mut out = blank(Mode::L, w, h);
    out.data = transposed(&t, h, w);
    out.info = im.info.clone();
    Ok(out)
}

/// `image.filter(ImageFilter.Kernel(size, kernel, scale, offset))` for a 3x3 or 5x5 kernel. The
/// kernel values are converted to float and divided by the scale in float, as `_imaging.c` does.
pub fn kernel(im: &Image, size: usize, weights: &[f64], scale: f64, offset: f64) -> Result<Image> {
    require_l(im, "Kernel")?;
    if weights.len() != size * size {
        return Err(Error::Value("not enough coefficients in kernel".into()));
    }
    let divisor = scale as f32;
    let k: Vec<f32> = weights.iter().map(|&v| v as f32 / divisor).collect();
    let (w, h) = (im.width, im.height);
    if w < size || h < size {
        return Ok(super::copy(im));
    }
    if size != 3 && size != 5 {
        return Err(Error::Value("bad kernel size".into()));
    }
    let offset = offset as f32 + 0.5;
    let mut out = blank(Mode::L, w, h);
    out.info = im.info.clone();
    out.data.copy_from_slice(&im.data);
    let src = &im.data;
    let clip8 = |v: f32| -> u8 {
        let v = if v < 0.0 { 0.0 } else { v };
        let v = if v > 255.0 { 255.0 } else { v };
        v as u8
    };
    if size == 3 {
        let k3 = |row: usize, x: usize, kk: &[f32]| -> f32 {
            let r = &src[row * w..];
            r[x - 1] as f32 * kk[0] + r[x] as f32 * kk[1] + r[x + 1] as f32 * kk[2]
        };
        for y in 1..h - 1 {
            for x in 1..w - 1 {
                let mut ss = offset;
                ss += k3(y + 1, x, &k[0..3]);
                ss += k3(y, x, &k[3..6]);
                ss += k3(y - 1, x, &k[6..9]);
                out.data[y * w + x] = clip8(ss);
            }
        }
    } else {
        let k5 = |row: usize, x: usize, kk: &[f32]| -> f32 {
            let r = &src[row * w..];
            r[x - 2] as f32 * kk[0] + r[x - 1] as f32 * kk[1] + r[x] as f32 * kk[2] + r[x + 1] as f32 * kk[3]
                + r[x + 2] as f32 * kk[4]
        };
        for y in 2..h - 2 {
            for x in 2..w - 2 {
                let mut ss = offset;
                ss += k5(y + 2, x, &k[0..5]);
                ss += k5(y + 1, x, &k[5..10]);
                ss += k5(y, x, &k[10..15]);
                ss += k5(y - 1, x, &k[15..20]);
                ss += k5(y - 2, x, &k[20..25]);
                out.data[y * w + x] = clip8(ss);
            }
        }
    }
    Ok(out)
}

/// `image.filter(ImageFilter.RankFilter(size, rank))`: the image is expanded by repeating its
/// edges, and each pixel becomes the value of the given rank in the window around it.
pub fn rank_filter(im: &Image, size: usize, rank: usize) -> Result<Image> {
    require_l(im, "RankFilter")?;
    if size % 2 == 0 {
        return Err(Error::Value("bad filter size".into()));
    }
    if rank >= size * size {
        return Err(Error::Value("bad rank value".into()));
    }
    let (w, h) = (im.width, im.height);
    let mut out = blank(Mode::L, w, h);
    out.info = im.info.clone();
    if w == 0 || h == 0 {
        return Ok(out);
    }
    let m = (size / 2) as i64;
    let mut buf = Vec::with_capacity(size * size);
    for y in 0..h as i64 {
        for x in 0..w as i64 {
            buf.clear();
            for dy in -m..=m {
                let yy = (y + dy).clamp(0, h as i64 - 1) as usize;
                for dx in -m..=m {
                    let xx = (x + dx).clamp(0, w as i64 - 1) as usize;
                    buf.push(im.data[yy * w + xx]);
                }
            }
            let v = if rank == 0 {
                *buf.iter().min().unwrap()
            } else if rank == size * size - 1 {
                *buf.iter().max().unwrap()
            } else {
                buf.sort_unstable();
                buf[rank]
            };
            out.data[y as usize * w + x as usize] = v;
        }
    }
    Ok(out)
}

/// `ImageFilter.MinFilter(size)`.
pub fn min_filter(im: &Image, size: usize) -> Result<Image> {
    rank_filter(im, size, 0)
}

/// `ImageFilter.MaxFilter(size)`.
pub fn max_filter(im: &Image, size: usize) -> Result<Image> {
    rank_filter(im, size, size * size - 1)
}
