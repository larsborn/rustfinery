//! Port of `refinery.lib.qr.binarize`: shades of grey, and dark/light pictures (mode `L`, 255
//! where the picture is dark).

use crate::error::{Error, Result};
use crate::image::convert::{convert, getchannel};
use crate::image::ops::{self, Filter};
use crate::image::{Image, Mode};

const CONTRAST: usize = 32;
const SMALL_AREAS: usize = 1000;
const SMALL_REACH: usize = 4;
const EVEN_AREA_MARGIN: u8 = 2;
const BLOCKS: [usize; 3] = [4, 8, 16];

pub fn any_lut() -> [u8; 256] {
    let mut t = [255u8; 256];
    t[0] = 0;
    t
}

pub fn most_lut() -> [u8; 256] {
    let mut t = [0u8; 256];
    for v in t.iter_mut().skip(128) {
        *v = 255;
    }
    t
}

/// `shades_of(image)`: the picture in shades of grey, in one or more ways.
pub fn shades_of(image: &Image) -> Result<Vec<Image>> {
    let name = image.mode.name();
    if name.starts_with('I') || name.starts_with('F') {
        return shades_of_wide_range(&convert(image, Mode::F)?);
    }
    if matches!(image.mode, Mode::RGBA | Mode::LA | Mode::PA | Mode::La | Mode::RGBa) || image.transparency.is_some() {
        return shades_with_alpha(&with_alpha(image)?);
    }
    Ok(vec![convert(image, Mode::L)?])
}

fn shades_of_wide_range(image: &Image) -> Result<Vec<Image>> {
    let Some((low, high)) = ops::getextrema_f(image) else {
        return Ok(Vec::new());
    };
    let (low, high) = (low as f64, high as f64);
    let span = high - low;
    let scale = 255.0 / if span != 0.0 { span } else { 1.0 };
    let offset = 0.0 + -(low * scale);
    let mut out = vec![convert(&ops::point_transform_f(image, scale, offset)?, Mode::L)?];
    if !(0.0 <= low && low <= high && high <= 255.0) {
        out.push(convert(image, Mode::L)?);
    }
    Ok(out)
}

fn with_alpha(image: &Image) -> Result<Image> {
    match convert(image, Mode::RGBA) {
        Err(Error::Type(_)) | Err(Error::Value(_)) => {
            let mut copy = image.clone();
            copy.transparency = None;
            convert(&copy, Mode::RGBA)
        }
        other => other,
    }
}

fn shades_with_alpha(image: &Image) -> Result<Vec<Image>> {
    let shades = convert(image, Mode::L)?;
    let alpha = getchannel(image, 3)?;
    let mut out = Vec::new();
    if ops::getextrema_l(&alpha).map(|e| e.0) == Some(255) {
        out.push(shades);
        return Ok(out);
    }
    for shade in [255u8, 0] {
        let background = Image::filled(Mode::RGBA, image.width, image.height, &[shade, shade, shade, 255]);
        let composed = ops::alpha_composite(&background, image)?;
        out.push(convert(&composed, Mode::L)?);
    }
    let mut lut = [0u8; 256];
    for v in lut.iter_mut().take(CONTRAST) {
        *v = 255;
    }
    let clear = ops::point_bytes(&alpha, &lut);
    if ops::histogram_masked(&shades, &clear).iter().filter(|&&c| c > 0).count() > 1 {
        out.push(shades);
    }
    Ok(out)
}

/// `_extremes(image, reach)`: the darkest and the lightest grey within `reach` pixels.
fn extremes(image: &Image, reach: usize) -> Result<(Image, Image)> {
    let width = 2 * reach + 1;
    let mut result = Vec::new();
    for (darker, fill) in [(true, 255u8), (false, 0u8)] {
        let mut extreme = ops::expand(image, reach, fill);
        for vertical in [false, true] {
            let mut span = 1;
            while span < width {
                let shift = span.min(width - span) as i64;
                let (right, bottom) = (extreme.width as i64, extreme.height as i64);
                let (a, b) = if vertical {
                    (ops::crop(&extreme, 0, 0, right, bottom - shift)?, ops::crop(&extreme, 0, shift, right, bottom)?)
                } else {
                    (ops::crop(&extreme, 0, 0, right - shift, bottom)?, ops::crop(&extreme, shift, 0, right, bottom)?)
                };
                extreme = if darker { ops::darker(&a, &b)? } else { ops::lighter(&a, &b)? };
                span += shift as usize;
            }
        }
        result.push(extreme);
    }
    let lightest = result.pop().unwrap();
    let darkest = result.pop().unwrap();
    Ok((darkest, lightest))
}

/// `binarize(gray)`.
pub fn binarize(gray: &Image) -> Result<Image> {
    let radius = 3.max(gray.width.max(gray.height) / 16);
    let block = 1.max(radius / 4);
    let blocks = ops::reduce(gray, block)?;
    let reach = radius / block;
    let near_mean = ops::box_blur(&blocks, reach as f32)?;
    let far_mean = ops::box_blur(&blocks, (reach * 4) as f32)?;
    let (darkest, lightest) = extremes(&blocks, reach)?;
    let mut lut = [255u8; 256];
    for v in lut.iter_mut().take(CONTRAST) {
        *v = 0;
    }
    let mut threshold = ops::composite(
        &ops::add(&darkest, &lightest, 2.0, 0)?,
        &ops::blend(&near_mean, &far_mean, 0.25)?,
        &ops::point_bytes(&ops::subtract(&lightest, &darkest, 1.0, 0)?, &lut),
    )?;
    if block > 1 {
        threshold = ops::resize(&threshold, gray.width, gray.height, Filter::Bilinear, None)?;
    }
    Ok(ops::point_bytes(&ops::subtract(&threshold, gray, 1.0, 0)?, &any_lut()))
}

/// `binarize_by_small_areas(gray)`.
pub fn binarize_by_small_areas(gray: &Image) -> Result<Image> {
    let block = 2.max(gray.width.max(gray.height) / SMALL_AREAS);
    let (darkest, lightest) = extremes(&ops::reduce(gray, block)?, SMALL_REACH)?;
    let middle = ops::box_blur(&ops::add(&darkest, &lightest, 2.0, 0)?, 3.0)?;
    let mut lut = [0u8; 256];
    for (shade, v) in lut.iter_mut().enumerate() {
        *v = (shade as i64 - EVEN_AREA_MARGIN as i64).max(0) as u8;
    }
    let middle = ops::point_bytes(&middle, &lut);
    let threshold = ops::resize(&middle, gray.width, gray.height, Filter::Bilinear, None)?;
    Ok(ops::point_bytes(&ops::subtract(&threshold, gray, 1.0, 0)?, &any_lut()))
}

/// `smoothed(dark)`.
pub fn smoothed(dark: &Image) -> Result<Image> {
    Ok(ops::point_bytes(&ops::box_blur(dark, 1.0)?, &most_lut()))
}

/// `in_blocks(dark)`.
pub fn in_blocks(dark: &Image) -> Result<Vec<(usize, Image)>> {
    let mut shares = dark.clone();
    let mut last = 1;
    let mut out = Vec::new();
    for side in BLOCKS {
        shares = ops::reduce(&shares, side / last)?;
        last = side;
        out.push((side, ops::point_bytes(&shares, &most_lut())));
    }
    Ok(out)
}

/// `enlarged(blocks, side, size)`.
pub fn enlarged(blocks: &Image, side: usize, size: (usize, usize)) -> Result<Image> {
    let r = ops::resize(blocks, blocks.width * side, blocks.height * side, Filter::Nearest, None)?;
    ops::crop(&r, 0, 0, size.0 as i64, size.1 as i64)
}

/// `rows_of(dark)`.
pub fn rows_of(dark: &Image) -> Vec<&[u8]> {
    if dark.width == 0 {
        return Vec::new();
    }
    dark.data.chunks(dark.width).collect()
}
