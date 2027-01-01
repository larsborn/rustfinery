//! RGB(A) to YUV(A) 4:2:0 conversion of the encoder (`enc/picture_csp_enc.c`,
//! `WebPPictureARGBToYUVA` without dithering and without sharp YUV) and
//! `WebPCleanupTransparentArea` for YUV pictures (`enc/picture_tools_enc.c`).

use super::tables::kInvAlpha;
use std::sync::OnceLock;

/// A YUV(A) picture as `WebPPictureAllocYUVA` lays it out.
pub(super) struct YuvPicture {
    pub width: usize,
    pub height: usize,
    pub y: Vec<u8>,
    pub u: Vec<u8>,
    pub v: Vec<u8>,
    /// The alpha plane, present when the input has a pixel with alpha below 255.
    pub a: Option<Vec<u8>>,
    pub y_stride: usize,
    pub uv_stride: usize,
}

const YUV_FIX: i32 = 16;
const YUV_HALF: i32 = 1 << (YUV_FIX - 1);

const GAMMA_FIX: i32 = 12;
const GAMMA_TAB_FIX: i32 = 7;
const GAMMA_TAB_SIZE: usize = 1 << (GAMMA_FIX - GAMMA_TAB_FIX);
const GAMMA_SCALE: i32 = (1 << GAMMA_FIX) - 1;
const GAMMA_TAB_SCALE: i32 = 1 << GAMMA_TAB_FIX;
const GAMMA_TAB_ROUNDER: i32 = GAMMA_TAB_SCALE >> 1;
const ALPHA_FIX: u32 = 19;

struct GammaTables {
    to_linear: [u16; 256],
    to_gamma: [i32; GAMMA_TAB_SIZE + 1],
}

fn gamma_tables() -> &'static GammaTables {
    static T: OnceLock<GammaTables> = OnceLock::new();
    T.get_or_init(|| {
        let k_gamma = 0.80f64;
        let scale = (1i32 << GAMMA_TAB_FIX) as f64 / GAMMA_SCALE as f64;
        let norm = 1.0 / 255.0;
        let mut to_linear = [0u16; 256];
        for v in 0..=255 {
            to_linear[v] = ((norm * v as f64).powf(k_gamma) * GAMMA_SCALE as f64 + 0.5) as u16;
        }
        let mut to_gamma = [0i32; GAMMA_TAB_SIZE + 1];
        for v in 0..=GAMMA_TAB_SIZE {
            to_gamma[v] = (255.0 * (scale * v as f64).powf(1.0 / k_gamma) + 0.5) as i32;
        }
        GammaTables { to_linear, to_gamma }
    })
}

#[inline]
fn clip_uv(uv: i32, rounding: i32) -> u8 {
    let uv = (uv + rounding + (128 << (YUV_FIX + 2))) >> (YUV_FIX + 2);
    if uv & !0xff == 0 {
        uv as u8
    } else if uv < 0 {
        0
    } else {
        255
    }
}

#[inline]
pub(super) fn rgb_to_y(r: i32, g: i32, b: i32, rounding: i32) -> u8 {
    let luma = 16839 * r + 33059 * g + 6420 * b;
    ((luma + rounding + (16 << YUV_FIX)) >> YUV_FIX) as u8
}

#[inline]
fn rgb_to_u(r: i32, g: i32, b: i32, rounding: i32) -> u8 {
    clip_uv(-9719 * r - 19081 * g + 28800 * b, rounding)
}

#[inline]
fn rgb_to_v(r: i32, g: i32, b: i32, rounding: i32) -> u8 {
    clip_uv(28800 * r - 24116 * g - 4684 * b, rounding)
}

/// The ARGB input: one `u32` per pixel (`0xAARRGGBB`), row stride `width`.
struct Planes<'a> {
    argb: &'a [u32],
    width: usize,
}

impl Planes<'_> {
    #[inline]
    fn ch(&self, idx: usize, c: usize) -> u32 {
        // c: 0 = r, 1 = g, 2 = b, 3 = a
        let p = self.argb[idx];
        match c {
            0 => (p >> 16) & 0xff,
            1 => (p >> 8) & 0xff,
            2 => p & 0xff,
            _ => p >> 24,
        }
    }
}

fn gamma_to_linear(t: &GammaTables, v: u32) -> u32 {
    t.to_linear[v as usize] as u32
}

fn interpolate(t: &GammaTables, v: i32) -> i32 {
    let tab_pos = (v >> (GAMMA_TAB_FIX + 2)) as usize;
    let x = v & ((GAMMA_TAB_SCALE << 2) - 1);
    let v0 = t.to_gamma[tab_pos];
    let v1 = t.to_gamma[tab_pos + 1];
    v1 * x + v0 * ((GAMMA_TAB_SCALE << 2) - x)
}

fn linear_to_gamma(t: &GammaTables, base_value: u32, shift: i32) -> i32 {
    let y = interpolate(t, (base_value << shift) as i32);
    (y + GAMMA_TAB_ROUNDER) >> GAMMA_TAB_FIX
}

/// The row pair starting at pixel index `i0` (first row) and `i1` (second row; equal to `i0` for
/// the last row of an odd height, as `rgb_stride = 0` does in C).
fn accumulate_rgb(t: &GammaTables, p: &Planes, i0: usize, i1: usize, dst: &mut [u16]) {
    let width = p.width;
    let mut d = 0;
    let mut j = 0;
    for _ in 0..(width >> 1) {
        for c in 0..3 {
            let s = gamma_to_linear(t, p.ch(i0 + j, c))
                + gamma_to_linear(t, p.ch(i0 + j + 1, c))
                + gamma_to_linear(t, p.ch(i1 + j, c))
                + gamma_to_linear(t, p.ch(i1 + j + 1, c));
            dst[d + c] = linear_to_gamma(t, s, 0) as u16;
        }
        j += 2;
        d += 4;
    }
    if width & 1 != 0 {
        for c in 0..3 {
            let s = gamma_to_linear(t, p.ch(i0 + j, c)) + gamma_to_linear(t, p.ch(i1 + j, c));
            dst[d + c] = linear_to_gamma(t, s, 1) as u16;
        }
    }
}

fn linear_to_gamma_weighted(t: &GammaTables, p: &Planes, c: usize, idx: [usize; 4], total_a: u32) -> i32 {
    let mut sum: u32 = 0;
    for &k in &idx {
        sum = sum.wrapping_add(p.ch(k, 3) * gamma_to_linear(t, p.ch(k, c)));
    }
    let divided = ((sum as u64 * kInvAlpha[total_a as usize] as u64) >> (ALPHA_FIX - 2)) as u32;
    linear_to_gamma(t, divided, 0)
}

fn accumulate_rgba(t: &GammaTables, p: &Planes, i0: usize, i1: usize, dst: &mut [u16]) {
    let width = p.width;
    let mut d = 0;
    let mut j = 0;
    for _ in 0..(width >> 1) {
        let idx = [i0 + j, i0 + j + 1, i1 + j, i1 + j + 1];
        let a: u32 = idx.iter().map(|&k| p.ch(k, 3)).sum();
        for c in 0..3 {
            let v = if a == 4 * 0xff || a == 0 {
                let s: u32 = idx.iter().map(|&k| gamma_to_linear(t, p.ch(k, c))).sum();
                linear_to_gamma(t, s, 0)
            } else {
                linear_to_gamma_weighted(t, p, c, idx, a)
            };
            dst[d + c] = v as u16;
        }
        dst[d + 3] = a as u16;
        j += 2;
        d += 4;
    }
    if width & 1 != 0 {
        // step = 0: the same pixel twice per row
        let idx = [i0 + j, i0 + j, i1 + j, i1 + j];
        let a = 2 * (p.ch(i0 + j, 3) + p.ch(i1 + j, 3));
        for c in 0..3 {
            let v = if a == 4 * 0xff || a == 0 {
                let s = gamma_to_linear(t, p.ch(i0 + j, c)) + gamma_to_linear(t, p.ch(i1 + j, c));
                linear_to_gamma(t, s, 1)
            } else {
                linear_to_gamma_weighted(t, p, c, idx, a)
            };
            dst[d + c] = v as u16;
        }
        dst[d + 3] = a as u16;
    }
}

/// `WebPPictureARGBToYUVA(picture, WEBP_YUV420)` for an ARGB picture with stride `width`.
pub(super) fn argb_to_yuva(argb: &[u32], width: usize, height: usize) -> YuvPicture {
    let t = gamma_tables();
    let p = Planes { argb, width };
    let has_alpha = argb.iter().any(|&px| (px >> 24) != 0xff);
    let uv_width = (width + 1) >> 1;
    let uv_height = (height + 1) >> 1;
    let mut pic = YuvPicture {
        width,
        height,
        y: vec![0; width * height],
        u: vec![0; uv_width * uv_height],
        v: vec![0; uv_width * uv_height],
        a: if has_alpha { Some(vec![0; width * height]) } else { None },
        y_stride: width,
        uv_stride: uv_width,
    };
    let mut tmp = vec![0u16; 4 * uv_width];
    let convert_row_to_y = |pic: &mut YuvPicture, row: usize| {
        for i in 0..width {
            let k = row * width + i;
            pic.y[k] = rgb_to_y(p.ch(k, 0) as i32, p.ch(k, 1) as i32, p.ch(k, 2) as i32, YUV_HALF);
        }
    };
    // returns true if all alpha values of the rows are 0xff (WebPExtractAlpha)
    let extract_alpha = |pic: &mut YuvPicture, row: usize, rows: usize| -> bool {
        let mut mask = 0xffu32;
        let a = pic.a.as_mut().unwrap();
        for r in row..row + rows {
            for i in 0..width {
                let v = p.ch(r * width + i, 3);
                a[r * width + i] = v as u8;
                mask &= v;
            }
        }
        mask == 0xff
    };
    let convert_uv = |pic: &mut YuvPicture, tmp: &[u16], uv_row: usize| {
        for i in 0..uv_width {
            let (r, g, b) = (tmp[4 * i] as i32, tmp[4 * i + 1] as i32, tmp[4 * i + 2] as i32);
            pic.u[uv_row * uv_width + i] = rgb_to_u(r, g, b, YUV_HALF << 2);
            pic.v[uv_row * uv_width + i] = rgb_to_v(r, g, b, YUV_HALF << 2);
        }
    };
    let mut y = 0;
    while y < (height >> 1) {
        let row = 2 * y;
        let mut rows_have_alpha = has_alpha;
        convert_row_to_y(&mut pic, row);
        convert_row_to_y(&mut pic, row + 1);
        if has_alpha {
            rows_have_alpha &= !extract_alpha(&mut pic, row, 2);
        }
        if !rows_have_alpha {
            accumulate_rgb(t, &p, row * width, (row + 1) * width, &mut tmp);
        } else {
            accumulate_rgba(t, &p, row * width, (row + 1) * width, &mut tmp);
        }
        convert_uv(&mut pic, &tmp, y);
        y += 1;
    }
    if height & 1 != 0 {
        let row = height - 1;
        let mut row_has_alpha = has_alpha;
        convert_row_to_y(&mut pic, row);
        if row_has_alpha {
            row_has_alpha &= !extract_alpha(&mut pic, row, 1);
        }
        if !row_has_alpha {
            accumulate_rgb(t, &p, row * width, row * width, &mut tmp);
        } else {
            accumulate_rgba(t, &p, row * width, row * width, &mut tmp);
        }
        convert_uv(&mut pic, &tmp, height >> 1);
    }
    pic
}

const SIZE: usize = 8;
const SIZE2: usize = SIZE / 2;

fn smoothen_block(a: &[u8], ao: usize, a_stride: usize, y: &mut [u8], yo: usize, y_stride: usize, width: usize, height: usize) -> bool {
    let mut sum = 0u32;
    let mut count = 0usize;
    for r in 0..height {
        for x in 0..width {
            if a[ao + r * a_stride + x] != 0 {
                count += 1;
                sum += y[yo + r * y_stride + x] as u32;
            }
        }
    }
    if count > 0 && count < width * height {
        let avg = (sum / count as u32) as u8;
        for r in 0..height {
            for x in 0..width {
                if a[ao + r * a_stride + x] == 0 {
                    y[yo + r * y_stride + x] = avg;
                }
            }
        }
    }
    count == 0
}

fn flatten(p: &mut [u8], o: usize, v: u8, stride: usize, size: usize) {
    for r in 0..size {
        p[o + r * stride..o + r * stride + size].fill(v);
    }
}

/// `WebPCleanupTransparentArea` for a YUV picture.
pub(super) fn cleanup_transparent_area(pic: &mut YuvPicture) {
    let Some(a) = pic.a.as_ref() else { return };
    let (width, height) = (pic.width, pic.height);
    let (y_stride, uv_stride, a_stride) = (pic.y_stride, pic.uv_stride, pic.width);
    let mut values = [0u8; 3];
    let mut yrow = 0;
    let mut y = 0;
    while y + SIZE <= height {
        let mut need_reset = true;
        let mut x = 0;
        let ao = yrow * a_stride;
        let yo = yrow * y_stride;
        let uo = (yrow / 2) * uv_stride;
        while x + SIZE <= width {
            if smoothen_block(a, ao + x, a_stride, &mut pic.y, yo + x, y_stride, SIZE, SIZE) {
                if need_reset {
                    values = [pic.y[yo + x], pic.u[uo + (x >> 1)], pic.v[uo + (x >> 1)]];
                    need_reset = false;
                }
                flatten(&mut pic.y, yo + x, values[0], y_stride, SIZE);
                flatten(&mut pic.u, uo + (x >> 1), values[1], uv_stride, SIZE2);
                flatten(&mut pic.v, uo + (x >> 1), values[2], uv_stride, SIZE2);
            } else {
                need_reset = true;
            }
            x += SIZE;
        }
        if x < width {
            smoothen_block(a, ao + x, a_stride, &mut pic.y, yo + x, y_stride, width - x, SIZE);
        }
        yrow += SIZE;
        y += SIZE;
    }
    if y < height {
        let sub_height = height - y;
        let ao = yrow * a_stride;
        let yo = yrow * y_stride;
        let mut x = 0;
        while x + SIZE <= width {
            smoothen_block(a, ao + x, a_stride, &mut pic.y, yo + x, y_stride, SIZE, sub_height);
            x += SIZE;
        }
        if x < width {
            smoothen_block(a, ao + x, a_stride, &mut pic.y, yo + x, y_stride, width - x, sub_height);
        }
    }
}
