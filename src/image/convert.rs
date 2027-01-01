//! `Image.convert`: a port of `libImaging/Convert.c` (`ImagingConvert`,
//! `ImagingConvertTransparent`) and of the Python wrapper in `PIL/Image.py` that handles
//! transparency.

use super::palette::{Palette, PaletteMode};
use super::{Image, Mode, Transparency};
use crate::error::{Error, Result};

fn l24(p: &[u8]) -> u32 {
    (p[0] as u32 * 19595 + p[1] as u32 * 38470 + p[2] as u32 * 7471 + 0x8000) >> 16
}

fn l1000(p: &[u8]) -> i32 {
    p[0] as i32 * 299 + p[1] as i32 * 587 + p[2] as i32 * 114
}

fn muldiv255(a: u32, b: u32) -> u32 {
    let t = a * b + 128;
    ((t >> 8) + t) >> 8
}

fn clip8(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}

/// The base mode of `ImageMode.getmode(mode).basemode`.
pub fn modebase(mode: Mode) -> Mode {
    match mode {
        Mode::One | Mode::L | Mode::I | Mode::F | Mode::LA | Mode::La => Mode::L,
        Mode::I16 | Mode::I16L | Mode::I16B | Mode::I16N => Mode::L,
        Mode::P => Mode::P,
        _ => Mode::RGB,
    }
}

fn new_like(mode: Mode, im: &Image) -> Image {
    let mut out = Image::new(mode, im.width, im.height);
    out.palette = None;
    out
}

type RowFn = fn(&mut [u8], &[u8], usize);

fn converter(from: Mode, to: Mode) -> Option<RowFn> {
    use Mode::*;
    let f: RowFn = match (from, to) {
        (One, L) => |o, i, n| (0..n).for_each(|x| o[x] = if i[x] != 0 { 255 } else { 0 }),
        (One, I) => |o, i, n| {
            (0..n).for_each(|x| o[4 * x..4 * x + 4].copy_from_slice(&(if i[x] != 0 { 255i32 } else { 0 }).to_le_bytes()))
        },
        (One, F) => |o, i, n| {
            (0..n).for_each(|x| o[4 * x..4 * x + 4].copy_from_slice(&(if i[x] != 0 { 255f32 } else { 0.0 }).to_le_bytes()))
        },
        (One, LA) | (One, RGB) | (One, RGBA) | (One, RGBX) => |o, i, n| {
            (0..n).for_each(|x| {
                let v = if i[x] != 0 { 255 } else { 0 };
                o[4 * x..4 * x + 4].copy_from_slice(&[v, v, v, 255]);
            })
        },
        (One, CMYK) => |o, i, n| {
            (0..n).for_each(|x| o[4 * x..4 * x + 4].copy_from_slice(&[0, 0, 0, if i[x] != 0 { 0 } else { 255 }]))
        },
        (One, YCbCr) => |o, i, n| {
            (0..n).for_each(|x| o[4 * x..4 * x + 4].copy_from_slice(&[if i[x] != 0 { 255 } else { 0 }, 128, 128, 255]))
        },
        (L, One) => |o, i, n| (0..n).for_each(|x| o[x] = if i[x] >= 128 { 255 } else { 0 }),
        (L, LA) | (L, RGB) | (L, RGBA) | (L, RGBX) => |o, i, n| {
            (0..n).for_each(|x| o[4 * x..4 * x + 4].copy_from_slice(&[i[x], i[x], i[x], 255]))
        },
        (L, I) => |o, i, n| (0..n).for_each(|x| o[4 * x..4 * x + 4].copy_from_slice(&(i[x] as i32).to_le_bytes())),
        (L, F) => |o, i, n| (0..n).for_each(|x| o[4 * x..4 * x + 4].copy_from_slice(&(i[x] as f32).to_le_bytes())),
        (L, CMYK) => |o, i, n| (0..n).for_each(|x| o[4 * x..4 * x + 4].copy_from_slice(&[0, 0, 0, !i[x]])),
        (L, YCbCr) => |o, i, n| (0..n).for_each(|x| o[4 * x..4 * x + 4].copy_from_slice(&[i[x], 128, 128, 255])),
        (LA, L) => |o, i, n| (0..n).for_each(|x| o[x] = i[4 * x]),
        (LA, La) => |o, i, n| {
            (0..n).for_each(|x| {
                let a = i[4 * x + 3] as u32;
                let p = muldiv255(i[4 * x] as u32, a) as u8;
                o[4 * x..4 * x + 4].copy_from_slice(&[p, p, p, a as u8]);
            })
        },
        (LA, RGB) | (LA, RGBA) | (LA, RGBX) => |o, i, n| {
            (0..n).for_each(|x| {
                let v = i[4 * x];
                o[4 * x..4 * x + 4].copy_from_slice(&[v, v, v, i[4 * x + 3]]);
            })
        },
        (LA, CMYK) => |o, i, n| (0..n).for_each(|x| o[4 * x..4 * x + 4].copy_from_slice(&[0, 0, 0, !i[4 * x]])),
        (LA, YCbCr) => |o, i, n| (0..n).for_each(|x| o[4 * x..4 * x + 4].copy_from_slice(&[i[4 * x], 128, 128, 255])),
        (La, LA) => |o, i, n| {
            (0..n).for_each(|x| {
                let a = i[4 * x + 3] as i32;
                let p = if a == 255 || a == 0 { i[4 * x] } else { clip8(255 * i[4 * x] as i32 / a) };
                o[4 * x..4 * x + 4].copy_from_slice(&[p, p, p, a as u8]);
            })
        },
        (I, L) => |o, i, n| {
            (0..n).for_each(|x| {
                let v = i32::from_le_bytes([i[4 * x], i[4 * x + 1], i[4 * x + 2], i[4 * x + 3]]);
                o[x] = v.clamp(0, 255) as u8;
            })
        },
        (I, F) => |o, i, n| {
            (0..n).for_each(|x| {
                let v = i32::from_le_bytes([i[4 * x], i[4 * x + 1], i[4 * x + 2], i[4 * x + 3]]);
                o[4 * x..4 * x + 4].copy_from_slice(&(v as f32).to_le_bytes());
            })
        },
        (I, RGB) | (I, RGBA) | (I, RGBX) => |o, i, n| {
            (0..n).for_each(|x| {
                let v = i32::from_le_bytes([i[4 * x], i[4 * x + 1], i[4 * x + 2], i[4 * x + 3]]).clamp(0, 255) as u8;
                o[4 * x..4 * x + 4].copy_from_slice(&[v, v, v, 255]);
            })
        },
        (F, L) => |o, i, n| {
            (0..n).for_each(|x| {
                let v = f32::from_le_bytes([i[4 * x], i[4 * x + 1], i[4 * x + 2], i[4 * x + 3]]);
                o[x] = if v <= 0.0 {
                    0
                } else if v >= 255.0 {
                    255
                } else {
                    v as u8
                };
            })
        },
        (F, I) => |o, i, n| {
            (0..n).for_each(|x| {
                let v = f32::from_le_bytes([i[4 * x], i[4 * x + 1], i[4 * x + 2], i[4 * x + 3]]);
                o[4 * x..4 * x + 4].copy_from_slice(&(v as i32).to_le_bytes());
            })
        },
        (RGB, One) | (RGBA, One) | (RGBX, One) => {
            |o, i, n| (0..n).for_each(|x| o[x] = if l1000(&i[4 * x..]) >= 128000 { 255 } else { 0 })
        }
        (RGB, L) | (RGBA, L) | (RGBX, L) => |o, i, n| (0..n).for_each(|x| o[x] = l24(&i[4 * x..]) as u8),
        (RGB, LA) | (RGB, La) | (RGBX, LA) => |o, i, n| {
            (0..n).for_each(|x| {
                let v = l24(&i[4 * x..]) as u8;
                o[4 * x..4 * x + 4].copy_from_slice(&[v, v, v, 255]);
            })
        },
        (RGB, I) | (RGBA, I) | (RGBX, I) => {
            |o, i, n| (0..n).for_each(|x| o[4 * x..4 * x + 4].copy_from_slice(&(l24(&i[4 * x..]) as i32).to_le_bytes()))
        }
        (RGB, I16) | (RGB, I16L) | (RGB, I16N) => |o, i, n| {
            (0..n).for_each(|x| {
                o[2 * x] = l24(&i[4 * x..]) as u8;
                o[2 * x + 1] = 0;
            })
        },
        (RGB, I16B) => |o, i, n| {
            (0..n).for_each(|x| {
                o[2 * x] = 0;
                o[2 * x + 1] = l24(&i[4 * x..]) as u8;
            })
        },
        (RGB, F) | (RGBA, F) | (RGBX, F) => |o, i, n| {
            (0..n).for_each(|x| o[4 * x..4 * x + 4].copy_from_slice(&(l1000(&i[4 * x..]) as f32 / 1000.0f32).to_le_bytes()))
        },
        (RGB, RGBA) | (RGB, RGBa) | (RGB, RGBX) | (RGBA, RGB) | (RGBA, RGBX) | (RGBX, RGB) => |o, i, n| {
            (0..n).for_each(|x| o[4 * x..4 * x + 4].copy_from_slice(&[i[4 * x], i[4 * x + 1], i[4 * x + 2], 255]))
        },
        (RGB, CMYK) | (RGBA, CMYK) | (RGBX, CMYK) => |o, i, n| {
            (0..n).for_each(|x| o[4 * x..4 * x + 4].copy_from_slice(&[!i[4 * x], !i[4 * x + 1], !i[4 * x + 2], 0]))
        },
        (RGBA, LA) => |o, i, n| {
            (0..n).for_each(|x| {
                let v = l24(&i[4 * x..]) as u8;
                o[4 * x..4 * x + 4].copy_from_slice(&[v, v, v, i[4 * x + 3]]);
            })
        },
        (RGBA, RGBa) => |o, i, n| {
            (0..n).for_each(|x| {
                let a = i[4 * x + 3] as u32;
                for c in 0..3 {
                    o[4 * x + c] = muldiv255(i[4 * x + c] as u32, a) as u8;
                }
                o[4 * x + 3] = a as u8;
            })
        },
        (RGBa, RGBA) | (RGBa, RGB) => |o, i, n| {
            (0..n).for_each(|x| {
                let a = i[4 * x + 3] as i32;
                for c in 0..3 {
                    o[4 * x + c] = if a == 255 || a == 0 { i[4 * x + c] } else { clip8(255 * i[4 * x + c] as i32 / a) };
                }
                o[4 * x + 3] = a as u8;
            })
        },
        (CMYK, RGB) | (CMYK, RGBA) | (CMYK, RGBX) => |o, i, n| {
            (0..n).for_each(|x| {
                let s = &i[4 * x..4 * x + 4];
                let nk = 255 - s[3] as i32;
                for c in 0..3 {
                    o[4 * x + c] = clip8(nk - muldiv255(s[c] as u32, nk as u32) as i32);
                }
                o[4 * x + 3] = 255;
            })
        },
        (RGB, YCbCr) | (RGBA, YCbCr) | (RGBX, YCbCr) => rgb2ycbcr,
        (YCbCr, RGB) => ycbcr2rgb,
        (YCbCr, L) => |o, i, n| (0..n).for_each(|x| o[x] = i[4 * x]),
        (YCbCr, LA) => |o, i, n| {
            (0..n).for_each(|x| {
                let v = i[4 * x];
                o[4 * x..4 * x + 4].copy_from_slice(&[v, v, v, 255]);
            })
        },
        (I, I16) | (I, I16L) | (I, I16N) => |o, i, n| {
            (0..n).for_each(|x| {
                let v = i32::from_le_bytes([i[4 * x], i[4 * x + 1], i[4 * x + 2], i[4 * x + 3]]).clamp(0, 65535);
                o[2 * x] = v as u8;
                o[2 * x + 1] = (v >> 8) as u8;
            })
        },
        (I, I16B) => |o, i, n| {
            (0..n).for_each(|x| {
                let v = i32::from_le_bytes([i[4 * x], i[4 * x + 1], i[4 * x + 2], i[4 * x + 3]]).clamp(0, 65535);
                o[2 * x] = (v >> 8) as u8;
                o[2 * x + 1] = v as u8;
            })
        },
        (I16, I) | (I16L, I) | (I16N, I) => {
            |o, i, n| (0..n).for_each(|x| o[4 * x..4 * x + 4].copy_from_slice(&(i[2 * x] as i32 + ((i[2 * x + 1] as i32) << 8)).to_le_bytes()))
        }
        (I16B, I) => {
            |o, i, n| (0..n).for_each(|x| o[4 * x..4 * x + 4].copy_from_slice(&(i[2 * x + 1] as i32 + ((i[2 * x] as i32) << 8)).to_le_bytes()))
        }
        (I16, RGB) => |o, i, n| {
            (0..n).for_each(|x| {
                let v = if i[2 * x + 1] == 0 { i[2 * x] } else { 255 };
                o[4 * x..4 * x + 4].copy_from_slice(&[v, v, v, 255]);
            })
        },
        (L, I16) | (L, I16L) | (L, I16N) => |o, i, n| {
            (0..n).for_each(|x| {
                o[2 * x] = i[x];
                o[2 * x + 1] = 0;
            })
        },
        (L, I16B) => |o, i, n| {
            (0..n).for_each(|x| {
                o[2 * x] = 0;
                o[2 * x + 1] = i[x];
            })
        },
        (I16, L) | (I16L, L) | (I16N, L) => {
            |o, i, n| (0..n).for_each(|x| o[x] = if i[2 * x + 1] != 0 { 255 } else { i[2 * x] })
        }
        (I16B, L) => |o, i, n| (0..n).for_each(|x| o[x] = if i[2 * x] != 0 { 255 } else { i[2 * x + 1] }),
        (I16, F) | (I16L, F) | (I16N, F) => {
            |o, i, n| (0..n).for_each(|x| o[4 * x..4 * x + 4].copy_from_slice(&((i[2 * x] as i32 + ((i[2 * x + 1] as i32) << 8)) as f32).to_le_bytes()))
        }
        (I16B, F) => {
            |o, i, n| (0..n).for_each(|x| o[4 * x..4 * x + 4].copy_from_slice(&((i[2 * x + 1] as i32 + ((i[2 * x] as i32) << 8)) as f32).to_le_bytes()))
        }
        _ => return None,
    };
    Some(f)
}

fn frompalette(im: &Image, mode: Mode) -> Result<Image> {
    let pal = im.palette.as_ref().ok_or_else(|| Error::Value("no palette".into()))?;
    let alpha = im.mode == Mode::PA;
    let mut out = new_like(mode, im);
    if matches!(mode, Mode::P | Mode::PA) {
        out.palette = Some(pal.clone());
    }
    let n = im.width * im.height;
    let index = |k: usize| -> usize { if alpha { im.data[4 * k] as usize } else { im.data[k] as usize } };
    let rgb_mode = pal.mode == PaletteMode::Rgb;
    for k in 0..n {
        let i = index(k);
        let e = pal.entry(i);
        match mode {
            Mode::One => out.data[k] = if l1000(&e) >= 128000 { 255 } else { 0 },
            Mode::L => out.data[k] = l24(&e) as u8,
            Mode::LA => {
                let v = l24(&e) as u8;
                let a = if alpha { im.data[4 * k + 3] } else { e[3] };
                out.data[4 * k..4 * k + 4].copy_from_slice(&[v, v, v, a]);
            }
            Mode::P => out.data[k] = i as u8,
            Mode::PA => {
                let a = if rgb_mode { 255 } else { e[3] };
                let i = i as u8;
                out.data[4 * k..4 * k + 4].copy_from_slice(&[i, i, i, a]);
            }
            Mode::I => out.data[4 * k..4 * k + 4].copy_from_slice(&(l24(&e) as i32).to_le_bytes()),
            Mode::F => out.data[4 * k..4 * k + 4].copy_from_slice(&(l1000(&e) as f32 / 1000.0f32).to_le_bytes()),
            Mode::RGB => out.data[4 * k..4 * k + 4].copy_from_slice(&[e[0], e[1], e[2], 255]),
            Mode::RGBA | Mode::RGBX => {
                let a = if alpha { im.data[4 * k + 3] } else { e[3] };
                out.data[4 * k..4 * k + 4].copy_from_slice(&[e[0], e[1], e[2], a]);
            }
            Mode::CMYK => out.data[4 * k..4 * k + 4].copy_from_slice(&[!e[0], !e[1], !e[2], 0]),
            Mode::YCbCr => rgb2ycbcr(&mut out.data[4 * k..4 * k + 4], &[e[0], e[1], e[2], 255], 1),
            _ => return Err(Error::Value("conversion not supported".into())),
        }
    }
    Ok(out)
}

/// `ImagingConvert(NULL, im, mode, NULL, dither)`.
pub fn core_convert(im: &Image, mode: Mode, dither: bool) -> Result<Image> {
    if im.mode == mode {
        return Ok(im.clone());
    }
    if matches!(im.mode, Mode::P | Mode::PA) {
        return frompalette(im, mode);
    }
    if matches!(mode, Mode::P | Mode::PA) {
        return topalette(im, mode, dither);
    }
    if dither && mode == Mode::One {
        return tobilevel(im);
    }
    let f = converter(im.mode, mode).ok_or_else(|| {
        Error::Value(format!("conversion from {} to {} not supported", im.mode.name(), mode.name()))
    })?;
    let mut out = new_like(mode, im);
    let (ri, ro) = (im.line_size(), out.line_size());
    for y in 0..im.height {
        f(&mut out.data[y * ro..(y + 1) * ro], &im.data[y * ri..(y + 1) * ri], im.width);
    }
    Ok(out)
}

fn tobilevel(im: &Image) -> Result<Image> {
    if im.mode != Mode::L && im.mode != Mode::RGB {
        return Err(Error::Value("conversion not supported".into()));
    }
    let mut out = new_like(Mode::One, im);
    let w = im.width;
    let mut errors = vec![0i32; w + 1];
    for y in 0..im.height {
        let (mut l, mut l0, mut l1) = (0i32, 0i32, 0i32);
        let row = im.row(y);
        let mut x = 0;
        while x < w {
            let v = if im.mode == Mode::L { row[x] as i32 } else { l1000(&row[4 * x..]) / 1000 };
            l = clip8(v + c_div(l + errors[x + 1], 16)) as i32;
            let o = if l > 128 { 255 } else { 0 };
            out.data[y * w + x] = o as u8;
            l -= o;
            let l2 = l;
            let d2 = l + l;
            l += d2;
            errors[x] = l + l0;
            l += d2;
            l0 = l + l1;
            l1 = l2;
            l += d2;
            x += 1;
        }
        errors[x] = l0;
    }
    Ok(out)
}

/// C integer division (truncates toward zero).
fn c_div(a: i32, b: i32) -> i32 {
    a / b
}

fn topalette(im: &Image, mode: Mode, dither: bool) -> Result<Image> {
    if !matches!(im.mode, Mode::L | Mode::RGB | Mode::RGBX | Mode::RGBA | Mode::RGBa) {
        return Err(Error::Value("conversion not supported".into()));
    }
    let alpha = mode == Mode::PA;
    let mut out = new_like(mode, im);
    if im.mode == Mode::L {
        let mut pal = Palette::new(PaletteMode::Rgb);
        pal.size = 256;
        for i in 0..256 {
            pal.colors[4 * i] = i as u8;
            pal.colors[4 * i + 1] = i as u8;
            pal.colors[4 * i + 2] = i as u8;
        }
        out.palette = Some(pal);
        for k in 0..im.width * im.height {
            let v = im.data[k];
            if alpha {
                out.data[4 * k..4 * k + 4].copy_from_slice(&[v, v, v, 255]);
            } else {
                out.data[k] = v;
            }
        }
        return Ok(out);
    }
    let pal = Palette::new_browser();
    let mut cache = super::palette::PaletteCache::new(&pal);
    let w = im.width;
    let put = |out: &mut Image, k: usize, c: u8| {
        if alpha {
            out.data[4 * k..4 * k + 4].copy_from_slice(&[c, c, c, 255]);
        } else {
            out.data[k] = c;
        }
    };
    if dither {
        let mut errors = vec![0i32; 3 * (w + 1)];
        for y in 0..im.height {
            let row = im.row(y);
            let (mut r, mut r0, mut r1) = (0i32, 0i32, 0i32);
            let (mut g, mut g0, mut g1) = (0i32, 0i32, 0i32);
            let (mut b, mut b0, mut b1, mut b2) = (0i32, 0i32, 0i32, 0i32);
            let mut e = 0usize;
            for x in 0..w {
                let p = &row[4 * x..];
                r = clip8(p[0] as i32 + c_div(r + errors[e + 3], 16)) as i32;
                g = clip8(p[1] as i32 + c_div(g + errors[e + 4], 16)) as i32;
                b = clip8(p[2] as i32 + c_div(b + errors[e + 5], 16)) as i32;
                let c = cache.lookup(&pal, r as u8, g as u8, b as u8);
                put(&mut out, y * w + x, c);
                r -= pal.colors[c as usize * 4] as i32;
                g -= pal.colors[c as usize * 4 + 1] as i32;
                b -= pal.colors[c as usize * 4 + 2] as i32;
                let r2 = r;
                let d2 = r + r;
                r += d2;
                errors[e] = r + r0;
                r += d2;
                r0 = r + r1;
                r1 = r2;
                r += d2;
                let g2 = g;
                let d2 = g + g;
                g += d2;
                errors[e + 1] = g + g0;
                g += d2;
                g0 = g + g1;
                g1 = g2;
                g += d2;
                b2 = b;
                let d2 = b + b;
                b += d2;
                errors[e + 2] = b + b0;
                b += d2;
                b0 = b + b1;
                b1 = b2;
                b += d2;
                e += 3;
            }
            errors[e] = b0;
            errors[e + 1] = b1;
            errors[e + 2] = b2;
        }
    } else {
        for y in 0..im.height {
            let row = im.row(y);
            for x in 0..w {
                let p = &row[4 * x..];
                let c = cache.lookup(&pal, p[0], p[1], p[2]);
                put(&mut out, y * w + x, c);
            }
        }
    }
    out.palette = Some(pal);
    Ok(out)
}

/// `ImagingConvertTransparent`.
pub fn convert_transparent(im: &Image, mode: Mode, t: &Transparency) -> Result<Image> {
    let (mut r, mut g, mut b) = match *t {
        Transparency::Index(v) => (v as i64, 0, 0),
        Transparency::Rgb(r, g, b) => (r as i64, g as i64, b as i64),
        Transparency::Bytes(_) => return Err(Error::Type("an integer is required".into())),
    };
    let mut premultiplied = false;
    let mut source_transparency = false;
    let f: RowFn = match (im.mode, mode) {
        (Mode::RGB, Mode::RGBA) | (Mode::RGB, Mode::RGBa) => {
            premultiplied = mode == Mode::RGBa;
            converter(Mode::RGB, Mode::RGBA).unwrap()
        }
        (Mode::RGB, Mode::LA) | (Mode::RGB, Mode::La) => {
            source_transparency = true;
            premultiplied = mode == Mode::La;
            converter(Mode::RGB, Mode::LA).unwrap()
        }
        (Mode::One | Mode::I | Mode::I16 | Mode::L, Mode::RGBA | Mode::LA) => {
            g = r;
            b = r;
            match im.mode {
                Mode::One => converter(Mode::One, Mode::RGB).unwrap(),
                Mode::I => converter(Mode::I, Mode::RGB).unwrap(),
                Mode::I16 => converter(Mode::I16, Mode::RGB).unwrap(),
                _ => converter(Mode::L, Mode::RGB).unwrap(),
            }
        }
        _ => {
            return Err(Error::Value(format!(
                "conversion from {} to {} not supported in convert_transparent",
                im.mode.name(),
                mode.name()
            )))
        }
    };
    let trns = [(r & 0xff) as u8, (g & 0xff) as u8, (b & 0xff) as u8, 0xff];
    let repl = if premultiplied { [0, 0, 0, 0] } else { [trns[0], trns[1], trns[2], 0] };
    let mut out = new_like(mode, im);
    let (ri, ro) = (im.line_size(), out.line_size());
    for y in 0..im.height {
        let src = &im.data[y * ri..(y + 1) * ri];
        let dst = &mut out.data[y * ro..(y + 1) * ro];
        f(dst, src, im.width);
        for x in 0..im.width {
            let reference = if source_transparency { &src[4 * x..4 * x + 4] } else { &dst[4 * x..4 * x + 4] };
            if reference == trns {
                dst[4 * x..4 * x + 4].copy_from_slice(&repl);
            }
        }
    }
    r = 0;
    let _ = r;
    Ok(out)
}

/// `image.convert(mode)` with the default arguments (Floyd-Steinberg dither, web palette).
pub fn convert(image: &Image, mode: Mode) -> Result<Image> {
    let mut src = image.clone();
    if mode == src.mode {
        return Ok(src);
    }
    if src.mode == Mode::RGBA && matches!(mode, Mode::P | Mode::PA) {
        return Err(Error::NotImplemented("quantization of RGBA images".into()));
    }
    let mut trns: Option<Transparency> = None;
    let mut delete_trns = false;
    if let Some(t) = src.transparency.clone() {
        let promote = (matches!(src.mode, Mode::One | Mode::L | Mode::I | Mode::I16) && matches!(mode, Mode::LA | Mode::RGBA))
            || (src.mode == Mode::RGB && matches!(mode, Mode::La | Mode::LA | Mode::RGBa | Mode::RGBA));
        if promote {
            let mut out = convert_transparent(&src, mode, &t)?;
            out.transparency = None;
            copy_info(&mut out, &src);
            return Ok(out);
        } else if matches!(src.mode, Mode::L | Mode::RGB | Mode::P) && matches!(mode, Mode::L | Mode::RGB | Mode::P) {
            match t {
                Transparency::Bytes(_) => delete_trns = true,
                t => {
                    if src.mode == Mode::P && matches!(t, Transparency::Rgb(..)) {
                        return Err(Error::NotImplemented("RGB transparency of a palette image".into()));
                    }
                    if mode == Mode::P {
                        return Err(Error::NotImplemented("transparency in conversions to P".into()));
                    }
                    // a 1x1 image of the source mode with the transparent colour, converted
                    let mut one = Image::new(src.mode, 1, 1);
                    one.palette = src.palette.clone();
                    match (&t, src.mode) {
                        (Transparency::Index(v), Mode::L | Mode::P) => one.data[0] = (*v).min(255) as u8,
                        (Transparency::Rgb(r, g, b), Mode::RGB) => {
                            one.data.copy_from_slice(&[*r as u8, *g as u8, *b as u8, 255]);
                        }
                        (Transparency::Index(v), Mode::RGB) => {
                            let v = (*v).min(255) as u8;
                            one.data.copy_from_slice(&[v, 0, 0, 255]);
                        }
                        _ => return Err(Error::NotImplemented("unusual transparency".into())),
                    }
                    let c = core_convert(&one, mode, true)?;
                    trns = Some(match c.mode {
                        Mode::L => Transparency::Index(c.data[0] as u32),
                        _ => Transparency::Rgb(c.data[0] as u32, c.data[1] as u32, c.data[2] as u32),
                    });
                }
            }
        } else if src.mode == Mode::P && matches!(mode, Mode::LA | Mode::PA | Mode::RGBA) {
            delete_trns = true;
            let pal = src.palette.as_mut().ok_or_else(|| Error::Value("no palette".into()))?;
            match &t {
                Transparency::Bytes(bytes) => {
                    if bytes.len() > 256 {
                        return Err(Error::Value("palette index out of range".into()));
                    }
                    pal.mode = PaletteMode::Rgba;
                    for (i, &a) in bytes.iter().enumerate() {
                        pal.colors[4 * i + 3] = a;
                    }
                }
                Transparency::Index(i) => {
                    if *i >= 256 {
                        return Err(Error::Value("palette index out of range".into()));
                    }
                    pal.mode = PaletteMode::Rgba;
                    pal.colors[4 * *i as usize + 3] = 0;
                }
                Transparency::Rgb(..) => {
                    return Err(Error::Value("Transparency for P mode should be bytes or int".into()))
                }
            }
        }
    }
    let converted = match core_convert(&src, mode, true) {
        Ok(c) => c,
        Err(Error::Value(m)) => {
            let base = modebase(src.mode);
            if base == src.mode {
                return Err(Error::Value(m));
            }
            let b = core_convert(&src, base, false)?;
            core_convert(&b, mode, true)?
        }
        Err(e) => return Err(e),
    };
    let mut out = converted;
    copy_info(&mut out, &src);
    out.transparency = if delete_trns { None } else { src.transparency.clone() };
    if let Some(t) = trns {
        out.transparency = Some(t);
    }
    Ok(out)
}

/// `_new` keeps `info` of the source image.
fn copy_info(out: &mut Image, src: &Image) {
    out.info = src.info.clone();
    out.format = None;
    if out.mode != src.mode {
        // a new Python palette (ImagePalette.raw("RGB", im.getpalette("RGB"))) or none
        out.info.retain(|(k, _)| k != super::save::PY_PALETTE && k != super::save::PY_NO_PALETTE);
    }
}

/// `image.getchannel(index)` for 8-bit multi-band modes.
pub fn getchannel(image: &Image, band: usize) -> Result<Image> {
    let offsets = image.mode.band_offsets();
    if image.mode.pixel_size() != 4 || band >= offsets.len() {
        if image.mode.bands() == 1 && band == 0 {
            let mut out = image.clone();
            out.palette = None;
            out.transparency = None;
            if matches!(image.mode, Mode::P) {
                out.mode = Mode::L;
            }
            return Ok(out);
        }
        return Err(Error::Value("band index out of range".into()));
    }
    let o = offsets[band];
    let mut out = Image::new(Mode::L, image.width, image.height);
    out.palette = None;
    for k in 0..image.width * image.height {
        out.data[k] = image.data[4 * k + o];
    }
    Ok(out)
}

/// `ImagingConvertRGB2YCbCr`.
pub fn rgb2ycbcr(o: &mut [u8], i: &[u8], n: usize) {
    use super::ycc_tables::*;
    for x in 0..n {
        let (r, g, b, a) = (i[4 * x] as usize, i[4 * x + 1] as usize, i[4 * x + 2] as usize, i[4 * x + 3]);
        let y = (Y_R[r] as i32 + Y_G[g] as i32 + Y_B[b] as i32) >> 6;
        let cb = ((CB_R[r] as i32 + CB_G[g] as i32 + CB_B[b] as i32) >> 6) + 128;
        let cr = ((CB_B[r] as i32 + CR_G[g] as i32 + CR_B[b] as i32) >> 6) + 128;
        o[4 * x] = y as u8;
        o[4 * x + 1] = cb as u8;
        o[4 * x + 2] = cr as u8;
        o[4 * x + 3] = a;
    }
}

/// `ImagingConvertYCbCr2RGB`.
pub fn ycbcr2rgb(o: &mut [u8], i: &[u8], n: usize) {
    use super::ycc_tables::*;
    for x in 0..n {
        let (y, cb, cr, a) = (i[4 * x] as i32, i[4 * x + 1] as usize, i[4 * x + 2] as usize, i[4 * x + 3]);
        let r = y + (R_CR[cr] as i32 >> 6);
        let g = y + ((G_CB[cb] as i32 + G_CR[cr] as i32) >> 6);
        let b = y + (B_CB[cb] as i32 >> 6);
        o[4 * x] = clip8(r);
        o[4 * x + 1] = clip8(g);
        o[4 * x + 2] = clip8(b);
        o[4 * x + 3] = a;
    }
}
