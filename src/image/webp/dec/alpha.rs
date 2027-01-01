//! Alpha plane decoding: port of `src/dec/alpha_dec.c` and the unfilters of
//! `src/dsp/filters.c` (libwebp 1.6.0). Alpha dithering is never enabled by `WebPAnimDecoder`,
//! so `WebPDequantizeLevels` is not needed.

const ALPHA_HEADER_LEN: usize = 1;

#[inline]
fn gradient_predictor(a: u8, b: u8, c: u8) -> u8 {
    let g = a as i32 + b as i32 - c as i32;
    if (g & !0xff) == 0 {
        g as u8
    } else if g < 0 {
        0
    } else {
        255
    }
}

/// `WebPUnfilters[filter](prev, in, out, width)` where `out` is `plane[o..o + width]`, `prev`
/// an offset into `plane`, and `input` the filtered row (`None`: `in == out`).
fn unfilter(filter: u8, plane: &mut [u8], prev: Option<usize>, o: usize, input: Option<&[u8]>, width: usize) {
    let inp = |plane: &[u8], i: usize| -> u8 {
        match input {
            Some(s) => s[i],
            None => plane[o + i],
        }
    };
    let horizontal = |plane: &mut [u8], prev: Option<usize>| {
        let mut pred = match prev {
            None => 0u8,
            Some(p) => plane[p],
        };
        for i in 0..width {
            let v = pred.wrapping_add(inp(plane, i));
            plane[o + i] = v;
            pred = v;
        }
    };
    match filter {
        1 => horizontal(plane, prev),
        2 => match prev {
            None => horizontal(plane, None),
            Some(p) => {
                for i in 0..width {
                    plane[o + i] = plane[p + i].wrapping_add(inp(plane, i));
                }
            }
        },
        3 => match prev {
            None => horizontal(plane, None),
            Some(p) => {
                let mut top = plane[p];
                let mut top_left = top;
                let mut left = top;
                for i in 0..width {
                    top = plane[p + i];
                    left = inp(plane, i).wrapping_add(gradient_predictor(left, top, top_left));
                    top_left = top;
                    plane[o + i] = left;
                }
            }
        },
        _ => {
            if let Some(s) = input {
                plane[o..o + width].copy_from_slice(&s[..width]);
            }
        }
    }
}

/// In-place unfiltering of one row (the lossless path).
pub fn unfilter_in_place(filter: u8, plane: &mut [u8], prev: Option<usize>, o: usize, width: usize) {
    unfilter(filter, plane, prev, o, None, width);
}

/// `VP8DecompressAlphaRows` for the whole picture: the alpha plane (`width * height`), or
/// `None` when the alpha data is invalid.
pub fn decompress_alpha(data: &[u8], width: usize, height: usize) -> Option<Vec<u8>> {
    if data.len() <= ALPHA_HEADER_LEN {
        return None;
    }
    let method = data[0] & 0x03;
    let filter = (data[0] >> 2) & 0x03;
    let pre_processing = (data[0] >> 4) & 0x03;
    let rsrv = (data[0] >> 6) & 0x03;
    if method > 1 || pre_processing > 1 || rsrv != 0 {
        return None;
    }
    let alpha_data = &data[ALPHA_HEADER_LEN..];
    let mut plane = vec![0u8; width * height];
    if method == 0 {
        if alpha_data.len() < width * height {
            return None;
        }
        let mut prev: Option<usize> = None;
        for y in 0..height {
            let o = y * width;
            unfilter(filter, &mut plane, prev, o, Some(&alpha_data[o..o + width]), width);
            prev = Some(o);
        }
        Some(plane)
    } else if super::vp8l::decode_alpha(alpha_data, width as i32, height as i32, filter, &mut plane) {
        Some(plane)
    } else {
        None
    }
}
