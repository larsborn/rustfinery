//! Raw-mode unpackers: a port of the parts of `libImaging/Unpack.c` that the ported decoders
//! use. An unpacker turns `pixels` pixels of packed file data into Pillow's storage layout.

use super::Mode;

pub type UnpackFn = fn(&mut [u8], &[u8], usize);

/// The unpacker for a storage mode and a raw mode, with the number of bits per pixel of the
/// raw data (`ImagingFindUnpacker`).
pub fn find(mode: Mode, rawmode: &str) -> Option<(UnpackFn, usize)> {
    use Mode::*;
    let r: (UnpackFn, usize) = match (mode, rawmode) {
        (One, "1") => (unpack1, 1),
        (One, "1;I") => (unpack1i, 1),
        (One, "1;R") => (unpack1r, 1),
        (One, "1;8") | (One, "L") => (unpack18, 8),
        (L, "L;2") => (unpack_l2, 2),
        (L, "L;4") => (unpack_l4, 4),
        (L, "L") | (P, "P") | (P, "L") => (copy1, 8),
        (L, "L;I") => (unpack_li, 8),
        (L, "L;16B") => (unpack_l16b, 16),
        (L, "L;16") => (unpack_l16, 16),
        (P, "P;1") => (unpack_p1, 1),
        (P, "P;2") => (unpack_p2, 2),
        (P, "P;4") => (unpack_p4, 4),
        (LA, "LA") | (PA, "PA") | (PA, "LA") => (unpack_la, 16),
        (RGB, "RGB") | (RGBX, "RGB") => (unpack_rgb, 24),
        (RGB, "RGB;16B") => (unpack_rgb16b, 48),
        (RGB, "BGR") | (RGBA, "BGR") => (unpack_bgr, 24),
        (RGB, "BGR;15") | (RGB, "BGR;5") => (unpack_bgr15, 16),
        (RGB, "BGR;16") => (unpack_bgr16, 16),
        (RGB, "RGB;15") => (unpack_rgb15, 16),
        (RGB, "RGB;16") => (unpack_rgb16, 16),
        (RGB, "BGRX") => (unpack_bgrx, 32),
        (RGB, "XBGR") => (unpack_xbgr, 32),
        (RGB, "RGBX") | (RGBA, "RGBA") | (RGBX, "RGBX") | (CMYK, "CMYK") => (copy4, 32),
        (RGBA, "LA") => (unpack_la, 16),
        (RGBA, "LA;16B") => (unpack_rgba_la16b, 32),
        (RGBA, "RGBA;16B") => (unpack_rgba16b, 64),
        (RGBA, "BGRA") => (unpack_bgra, 32),
        (RGBA, "BGRA;15") => (unpack_bgra15, 16),
        (RGBA, "BGRA;15Z") => (unpack_bgra15z, 16),
        (RGBA, "RGBA;15") => (unpack_rgba15, 16),
        (RGBA, "RGBa") => (unpack_rgba_premul, 32),
        (RGBA, "ABGR") => (unpack_abgr, 32),
        (RGBA, "ARGB") => (unpack_argb, 32),
        (CMYK, "CMYK;I") => (unpack_cmyki, 32),
        (I16, "I;16") | (I16L, "I;16L") | (I16, "I;16L") | (I16B, "I;16B") => (copy2, 16),
        (I16, "I;16B") => (unpack_i16b_i16, 16),
        (I, "I;16B") => (unpack_i16b_i, 16),
        (I, "I") | (F, "F") | (I, "I;32") | (F, "F;32F") => (copy4, 32),
        (F, "F;32BF") | (I, "I;32B") => (swap4, 32),
        _ => return None,
    };
    Some(r)
}

/// Bytes of packed data for `pixels` pixels with `bits` bits each.
pub fn row_bytes(bits: usize, pixels: usize) -> usize {
    (pixels * bits + 7) / 8
}

fn bits_msb(out: &mut [u8], input: &[u8], pixels: usize, width: u32, map: impl Fn(u8) -> u8) {
    let per = 8 / width as usize;
    let mask = (1u16 << width) - 1;
    for i in 0..pixels {
        let byte = input[i / per];
        let shift = 8 - width as usize * (i % per + 1);
        out[i] = map(((byte as u16 >> shift) & mask) as u8);
    }
}

fn unpack1(o: &mut [u8], i: &[u8], n: usize) {
    bits_msb(o, i, n, 1, |v| if v != 0 { 255 } else { 0 });
}
fn unpack1i(o: &mut [u8], i: &[u8], n: usize) {
    bits_msb(o, i, n, 1, |v| if v != 0 { 0 } else { 255 });
}
fn unpack1r(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let byte = i[k / 8];
        o[k] = if (byte >> (k % 8)) & 1 != 0 { 255 } else { 0 };
    }
}
fn unpack18(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        o[k] = if i[k] > 0 { 255 } else { 0 };
    }
}
fn unpack_l2(o: &mut [u8], i: &[u8], n: usize) {
    bits_msb(o, i, n, 2, |v| v * 0x55);
}
fn unpack_l4(o: &mut [u8], i: &[u8], n: usize) {
    bits_msb(o, i, n, 4, |v| v * 0x11);
}
fn unpack_p1(o: &mut [u8], i: &[u8], n: usize) {
    bits_msb(o, i, n, 1, |v| v);
}
fn unpack_p2(o: &mut [u8], i: &[u8], n: usize) {
    bits_msb(o, i, n, 2, |v| v);
}
fn unpack_p4(o: &mut [u8], i: &[u8], n: usize) {
    bits_msb(o, i, n, 4, |v| v);
}
fn copy1(o: &mut [u8], i: &[u8], n: usize) {
    o[..n].copy_from_slice(&i[..n]);
}
fn copy2(o: &mut [u8], i: &[u8], n: usize) {
    o[..2 * n].copy_from_slice(&i[..2 * n]);
}
fn copy4(o: &mut [u8], i: &[u8], n: usize) {
    o[..4 * n].copy_from_slice(&i[..4 * n]);
}
fn unpack_li(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        o[k] = !i[k];
    }
}
fn unpack_l16b(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        o[k] = i[2 * k];
    }
}
fn unpack_l16(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        o[k] = i[2 * k + 1];
    }
}
fn put(o: &mut [u8], k: usize, p: [u8; 4]) {
    o[4 * k..4 * k + 4].copy_from_slice(&p);
}
fn unpack_la(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let (l, a) = (i[2 * k], i[2 * k + 1]);
        put(o, k, [l, l, l, a]);
    }
}
fn unpack_rgba_la16b(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let s = &i[4 * k..];
        put(o, k, [s[0], s[0], s[0], s[2]]);
    }
}
fn unpack_rgb(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let s = &i[3 * k..];
        put(o, k, [s[0], s[1], s[2], 255]);
    }
}
fn unpack_rgb16b(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let s = &i[6 * k..];
        put(o, k, [s[0], s[2], s[4], 255]);
    }
}
fn unpack_rgba16b(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let s = &i[8 * k..];
        put(o, k, [s[0], s[2], s[4], s[6]]);
    }
}
fn unpack_bgr(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let s = &i[3 * k..];
        put(o, k, [s[2], s[1], s[0], 255]);
    }
}
fn unpack_bgrx(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let s = &i[4 * k..];
        put(o, k, [s[2], s[1], s[0], 255]);
    }
}
fn unpack_xbgr(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let s = &i[4 * k..];
        put(o, k, [s[3], s[2], s[1], 255]);
    }
}
fn unpack_bgra(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let s = &i[4 * k..];
        put(o, k, [s[2], s[1], s[0], s[3]]);
    }
}
fn unpack_abgr(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let s = &i[4 * k..];
        put(o, k, [s[3], s[2], s[1], s[0]]);
    }
}
fn unpack_argb(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let s = &i[4 * k..];
        put(o, k, [s[1], s[2], s[3], s[0]]);
    }
}
fn unpack_cmyki(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..4 * n {
        o[k] = !i[k];
    }
}
fn px16(i: &[u8], k: usize) -> u32 {
    i[2 * k] as u32 + ((i[2 * k + 1] as u32) << 8)
}
fn c5(v: u32) -> u8 {
    ((v & 31) * 255 / 31) as u8
}
fn c6(v: u32) -> u8 {
    ((v & 63) * 255 / 63) as u8
}
fn unpack_bgr15(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let p = px16(i, k);
        put(o, k, [c5(p >> 10), c5(p >> 5), c5(p), 255]);
    }
}
fn unpack_rgb15(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let p = px16(i, k);
        put(o, k, [c5(p), c5(p >> 5), c5(p >> 10), 255]);
    }
}
fn unpack_bgr16(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let p = px16(i, k);
        put(o, k, [c5(p >> 11), c6(p >> 5), c5(p), 255]);
    }
}
fn unpack_rgb16(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let p = px16(i, k);
        put(o, k, [c5(p), c6(p >> 5), c5(p >> 11), 255]);
    }
}
fn unpack_bgra15(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let p = px16(i, k);
        put(o, k, [c5(p >> 10), c5(p >> 5), c5(p), ((p >> 15) * 255) as u8]);
    }
}
fn unpack_bgra15z(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let p = px16(i, k);
        put(o, k, [c5(p >> 10), c5(p >> 5), c5(p), !(((p >> 15) * 255) as u8)]);
    }
}
fn unpack_rgba15(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let p = px16(i, k);
        put(o, k, [c5(p), c5(p >> 5), c5(p >> 10), ((p >> 15) * 255) as u8]);
    }
}
fn clip8(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}
fn unpack_rgba_premul(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let s = &i[4 * k..];
        let a = s[3] as i32;
        let p = if a == 0 {
            [0, 0, 0, 0]
        } else if a == 255 {
            [s[0], s[1], s[2], 255]
        } else {
            [
                clip8(s[0] as i32 * 255 / a),
                clip8(s[1] as i32 * 255 / a),
                clip8(s[2] as i32 * 255 / a),
                a as u8,
            ]
        };
        put(o, k, p);
    }
}
fn unpack_i16b_i16(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        o[2 * k] = i[2 * k + 1];
        o[2 * k + 1] = i[2 * k];
    }
}
fn unpack_i16b_i(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        let v = u16::from_be_bytes([i[2 * k], i[2 * k + 1]]) as i32;
        o[4 * k..4 * k + 4].copy_from_slice(&v.to_le_bytes());
    }
}
fn swap4(o: &mut [u8], i: &[u8], n: usize) {
    for k in 0..n {
        for b in 0..4 {
            o[4 * k + b] = i[4 * k + 3 - b];
        }
    }
}
