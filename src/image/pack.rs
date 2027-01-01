//! Raw-mode packers: the parts of `libImaging/Pack.c` that the ported encoders use. A packer turns
//! `pixels` pixels of Pillow's storage into packed file data.

use super::Mode;

/// Pack one row of storage (`row`, `pixels` pixels of `mode`) into `rawmode`.
pub fn pack(mode: Mode, rawmode: &str, row: &[u8], pixels: usize) -> Option<Vec<u8>> {
    use Mode::*;
    let mut out = Vec::new();
    match (mode, rawmode) {
        (One, "1") | (One, "1;I") => {
            let invert = rawmode == "1;I";
            let mut b = 0u8;
            let mut m = 128u8;
            for &v in &row[..pixels] {
                if (v != 0) != invert {
                    b |= m;
                }
                m >>= 1;
                if m == 0 {
                    out.push(b);
                    b = 0;
                    m = 128;
                }
            }
            if m != 128 {
                out.push(b);
            }
        }
        (L, "L") | (P, "P") | (One, "L") | (L, "P") | (P, "L") | (One, "P") => out.extend_from_slice(&row[..pixels]),
        (LA, "LA") | (PA, "PA") | (PA, "LA") => {
            for k in 0..pixels {
                out.push(row[4 * k]);
                out.push(row[4 * k + 3]);
            }
        }
        (RGB, "RGB") | (RGBA, "RGB") | (RGBX, "RGB") => {
            for k in 0..pixels {
                out.extend_from_slice(&row[4 * k..4 * k + 3]);
            }
        }
        (RGBA, "RGBA") | (RGBX, "RGBX") | (CMYK, "CMYK") | (RGB, "RGBX") => out.extend_from_slice(&row[..4 * pixels]),
        (RGB, "BGR") | (RGBA, "BGR") => {
            for k in 0..pixels {
                out.extend_from_slice(&[row[4 * k + 2], row[4 * k + 1], row[4 * k]]);
            }
        }
        (RGBA, "BGRA") => {
            for k in 0..pixels {
                out.extend_from_slice(&[row[4 * k + 2], row[4 * k + 1], row[4 * k], row[4 * k + 3]]);
            }
        }
        (I, "I;16B") => {
            for k in 0..pixels {
                let v = i32::from_le_bytes([row[4 * k], row[4 * k + 1], row[4 * k + 2], row[4 * k + 3]]).clamp(0, 65535) as u16;
                out.extend_from_slice(&v.to_be_bytes());
            }
        }
        (I16, "I;16B") | (I16L, "I;16B") => {
            for k in 0..pixels {
                out.extend_from_slice(&[row[2 * k + 1], row[2 * k]]);
            }
        }
        (I16B, "I;16B") | (I16, "I;16") | (I16L, "I;16L") | (I16, "I;16L") | (I16N, "I;16N") => out.extend_from_slice(&row[..2 * pixels]),
        (F, "F;32F") | (I, "I;32") | (F, "F") | (I, "I") | (I, "I;32S") => out.extend_from_slice(&row[..4 * pixels]),
        _ => return None,
    }
    Some(out)
}

/// Bits per pixel of a raw mode for the packers above.
pub fn bits(rawmode: &str) -> usize {
    match rawmode {
        "1" | "1;I" => 1,
        "L" | "P" => 8,
        "LA" | "PA" | "I;16B" | "I;16" | "I;16L" | "I;16N" => 16,
        "RGB" | "BGR" => 24,
        _ => 32,
    }
}
