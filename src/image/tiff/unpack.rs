//! The unpackers of `libImaging/Unpack.c` that the TIFF, SGI and SUN readers need beyond those
//! in `image::unpack` (little-endian host: the `;16N` and `;32N` modes are little endian).

use super::super::unpack::{self as base, UnpackFn};
use super::super::Mode;

static BITFLIP: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = (i as u8).reverse_bits();
        i += 1;
    }
    t
};

/// `ImagingFindUnpacker(mode, rawmode)` with the bits per pixel.
pub fn find(mode: Mode, rawmode: &str) -> Option<(UnpackFn, usize)> {
    use Mode::*;
    let r: (UnpackFn, usize) = match (mode, rawmode) {
        (One, "1;IR") => (unpack1ir, 1),
        (L, "L;2I") => (l2::<true, false>, 2),
        (L, "L;2R") => (l2::<false, true>, 2),
        (L, "L;2IR") => (l2::<true, true>, 2),
        (L, "L;4I") => (l4::<true, false>, 4),
        (L, "L;4R") => (l4::<false, true>, 4),
        (L, "L;4IR") => (l4::<true, true>, 4),
        (L, "L;R") | (P, "P;R") => (unpack_lr, 8),
        (L, "LX") | (P, "PX") => (l16b, 16),
        (La, "La") => (unpack_la, 16),
        (RGB, "RGB;R") => (rgb_r, 24),
        (RGB, "RGB;L") | (RGBX, "RGB;L") => (rgb_l, 24),
        (RGB, "RGB;16L") | (RGB, "RGB;16N") => (rgb16l, 48),
        (RGB, "RGBX;16L") | (RGB, "RGBX;16N") | (RGBX, "RGBX;16N") | (RGBX, "RGBX;16L") | (RGBA, "RGBA;16L")
        | (RGBA, "RGBA;16N") | (CMYK, "CMYK;16L") | (CMYK, "CMYK;16N") => (rgba16l, 64),
        (RGB, "RGBX;16B") | (RGBX, "RGBX;16B") | (CMYK, "CMYK;16B") => (rgba16b, 64),
        (RGB, "RGBXX") | (RGBX, "RGBXX") | (RGBA, "RGBAX") | (CMYK, "CMYKX") => (copy4skip::<1>, 40),
        (RGB, "RGBXXX") | (RGBX, "RGBXXX") | (RGBA, "RGBAXX") | (CMYK, "CMYKXX") => (copy4skip::<2>, 48),
        (RGBA, "RGBaX") => (rgba_premul_skip::<5>, 40),
        (RGBA, "RGBaXX") => (rgba_premul_skip::<6>, 48),
        (RGBA, "RGBa;16L") | (RGBA, "RGBa;16N") => (rgba_premul16::<true>, 64),
        (RGBA, "RGBa;16B") => (rgba_premul16::<false>, 64),
        (RGB, "R") | (RGBA, "R") | (RGBX, "R") | (CMYK, "C") | (LAB, "L") | (HSV, "H") => (band::<0>, 8),
        (RGB, "G") | (RGBA, "G") | (RGBX, "G") | (CMYK, "M") | (LAB, "A") | (HSV, "S") => (band::<1>, 8),
        (RGB, "B") | (RGBA, "B") | (RGBX, "B") | (CMYK, "Y") | (LAB, "B") | (HSV, "V") => (band::<2>, 8),
        (RGBA, "A") | (RGBX, "X") | (CMYK, "K") => (band::<3>, 8),
        (RGB, "R;16L") | (RGBA, "R;16L") | (RGB, "R;16N") | (RGBA, "R;16N") => (band16::<0, 1>, 16),
        (RGB, "G;16L") | (RGBA, "G;16L") | (RGB, "G;16N") | (RGBA, "G;16N") => (band16::<1, 1>, 16),
        (RGB, "B;16L") | (RGBA, "B;16L") | (RGB, "B;16N") | (RGBA, "B;16N") => (band16::<2, 1>, 16),
        (RGBA, "A;16L") | (RGBA, "A;16N") => (band16::<3, 1>, 16),
        (RGB, "R;16B") | (RGBA, "R;16B") => (band16::<0, 0>, 16),
        (RGB, "G;16B") | (RGBA, "G;16B") => (band16::<1, 0>, 16),
        (RGB, "B;16B") | (RGBA, "B;16B") => (band16::<2, 0>, 16),
        (RGBA, "A;16B") => (band16::<3, 0>, 16),
        (YCbCr, "YCbCr") => (rgb3, 24),
        (YCbCr, "YCbCrX") | (YCbCr, "YCbCrK") => (copy4, 32),
        (LAB, "LAB") => (lab, 24),
        (HSV, "HSV") => (rgb3, 24),
        (I, "I;16") => (i16_to_i::<false, false>, 16),
        (I, "I;16S") | (I, "I;16NS") => (i16_to_i::<false, true>, 16),
        (I, "I;16N") => (i16_to_i::<false, false>, 16),
        (I, "I;16BS") => (i16_to_i::<true, true>, 16),
        (I, "I;8") => (i8_to_i::<false>, 8),
        (I, "I;8S") => (i8_to_i::<true>, 8),
        (I, "I;32N") | (I, "I;32S") | (I, "I;32NS") => (copy4, 32),
        (I, "I;32BS") => (swap4, 32),
        (F, "F;32NF") => (copy4, 32),
        (I16, "I;16N") | (I16L, "I;16N") | (I16N, "I;16N") => (copy2, 16),
        (I16B, "I;16N") => (swap2, 16),
        (I16, "I;16R") => (i16r, 16),
        (I16, "I;12") => (i12, 12),
        _ => return base::find(mode, rawmode),
    };
    Some(r)
}

fn copy2(o: &mut [u8], i: &[u8], n: usize) {
    o[..2 * n].copy_from_slice(&i[..2 * n]);
}

fn copy4(o: &mut [u8], i: &[u8], n: usize) {
    o[..4 * n].copy_from_slice(&i[..4 * n]);
}

fn swap2(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        o[2 * k] = i[2 * k + 1];
        o[2 * k + 1] = i[2 * k];
    }
}

fn swap4(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        for j in 0..4 {
            o[4 * k + j] = i[4 * k + 3 - j];
        }
    }
}

fn unpack1ir(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        o[k] = if (i[k / 8] >> (k % 8)) & 1 != 0 { 0 } else { 255 };
    }
}

fn l2<const INV: bool, const REV: bool>(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let mut b = i[k / 4];
        if REV {
            b = BITFLIP[b as usize];
        }
        let v = ((b >> (6 - 2 * (k % 4))) & 3) * 0x55;
        o[k] = if INV { 0xFF - v } else { v };
    }
}

fn l4<const INV: bool, const REV: bool>(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let mut b = i[k / 2];
        if REV {
            b = BITFLIP[b as usize];
        }
        let v = ((b >> (4 - 4 * (k % 2))) & 15) * 0x11;
        o[k] = if INV { 0xFF - v } else { v };
    }
}

fn unpack_lr(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        o[k] = BITFLIP[i[k] as usize];
    }
}

fn l16b(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        o[k] = i[2 * k];
    }
}

fn unpack_la(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let l = i[2 * k];
        o[4 * k..4 * k + 4].copy_from_slice(&[l, l, l, i[2 * k + 1]]);
    }
}

fn rgb_r(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let f = |b: u8| BITFLIP[b as usize];
        o[4 * k..4 * k + 4].copy_from_slice(&[f(i[3 * k]), f(i[3 * k + 1]), f(i[3 * k + 2]), 255]);
    }
}

fn rgb_l(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        o[4 * k..4 * k + 4].copy_from_slice(&[i[k], i[k + n], i[k + 2 * n], 255]);
    }
}

fn rgb3(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        o[4 * k..4 * k + 4].copy_from_slice(&[i[3 * k], i[3 * k + 1], i[3 * k + 2], 255]);
    }
}

fn lab(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        o[4 * k..4 * k + 4].copy_from_slice(&[i[3 * k], i[3 * k + 1] ^ 128, i[3 * k + 2] ^ 128, 255]);
    }
}

fn rgb16l(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        o[4 * k..4 * k + 4].copy_from_slice(&[i[6 * k + 1], i[6 * k + 3], i[6 * k + 5], 255]);
    }
}

fn rgba16l(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        o[4 * k..4 * k + 4].copy_from_slice(&[i[8 * k + 1], i[8 * k + 3], i[8 * k + 5], i[8 * k + 7]]);
    }
}

fn rgba16b(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        o[4 * k..4 * k + 4].copy_from_slice(&[i[8 * k], i[8 * k + 2], i[8 * k + 4], i[8 * k + 6]]);
    }
}

fn copy4skip<const S: usize>(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        o[4 * k..4 * k + 4].copy_from_slice(&i[(4 + S) * k..(4 + S) * k + 4]);
    }
}

fn clip8(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}

fn premul(r: u8, g: u8, b: u8, a: u8) -> [u8; 4] {
    match a {
        0 => [0, 0, 0, 0],
        255 => [r, g, b, 255],
        _ => {
            let a32 = a as i32;
            [clip8(r as i32 * 255 / a32), clip8(g as i32 * 255 / a32), clip8(b as i32 * 255 / a32), a]
        }
    }
}

fn rgba_premul_skip<const STEP: usize>(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let p = &i[STEP * k..STEP * k + 4];
        o[4 * k..4 * k + 4].copy_from_slice(&premul(p[0], p[1], p[2], p[3]));
    }
}

fn rgba_premul16<const LE: bool>(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let p = &i[8 * k..8 * k + 8];
        let px = if LE { premul(p[1], p[3], p[5], p[7]) } else { premul(p[0], p[2], p[4], p[6]) };
        o[4 * k..4 * k + 4].copy_from_slice(&px);
    }
}

fn band<const B: usize>(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        o[4 * k + B] = i[k];
    }
}

/// `band<B>16L` (`LE = 1`, takes the high byte at offset 1) and `band<B>16B` (`LE = 0`).
fn band16<const B: usize, const LE: usize>(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        o[4 * k + B] = i[2 * k + LE];
    }
}

fn i16_to_i<const BE: bool, const SIGNED: bool>(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let b = [i[2 * k], i[2 * k + 1]];
        let u = if BE { u16::from_be_bytes(b) } else { u16::from_le_bytes(b) };
        let v: i32 = if SIGNED { u as i16 as i32 } else { u as i32 };
        o[4 * k..4 * k + 4].copy_from_slice(&v.to_le_bytes());
    }
}

fn i8_to_i<const SIGNED: bool>(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let v: i32 = if SIGNED { i[k] as i8 as i32 } else { i[k] as i32 };
        o[4 * k..4 * k + 4].copy_from_slice(&v.to_le_bytes());
    }
}

fn i16r(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..2 * n {
        o[k] = BITFLIP[i[k] as usize];
    }
}

fn i12(o: &mut [u8], i: &[u8], n: usize) {
    let mut k = 0;
    let mut src = 0;
    while k + 1 < n {
        let p1 = ((i[src] as u16) << 4) + (i[src + 1] >> 4) as u16;
        let p2 = (((i[src + 1] & 0x0F) as u16) << 8) + i[src + 2] as u16;
        o[2 * k..2 * k + 2].copy_from_slice(&p1.to_le_bytes());
        o[2 * k + 2..2 * k + 4].copy_from_slice(&p2.to_le_bytes());
        src += 3;
        k += 2;
    }
    if k + 1 == n {
        let p1 = ((i[src] as u16) << 4) + (i[src + 1] >> 4) as u16;
        o[2 * k..2 * k + 2].copy_from_slice(&p1.to_le_bytes());
    }
}
