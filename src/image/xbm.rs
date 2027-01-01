//! X11 bitmap reader and writer: a port of `PIL/XbmImagePlugin.py`, `libImaging/XbmDecode.c` and
//! `libImaging/XbmEncode.c`.

use super::open::{Opened, PyErr, PyResult};
use super::{Image, InfoValue, Mode};
use crate::error::{Error, Result};

pub fn accept(prefix: &[u8]) -> bool {
    prefix.starts_with(b"#define") || prefix.starts_with(b"\n#define") || prefix.starts_with(b"/*")
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn rstrip(s: &[u8]) -> &[u8] {
    let mut e = s.len();
    while e > 0 && is_space(s[e - 1]) {
        e -= 1;
    }
    &s[..e]
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Python `int(token)` for a bytes token without whitespace; `None` for a `ValueError`.
fn py_int(t: &[u8]) -> Option<i128> {
    let (neg, digits) = match t.first()? {
        b'+' => (false, &t[1..]),
        b'-' => (true, &t[1..]),
        _ => (false, t),
    };
    if digits.is_empty() || digits[0] == b'_' || *digits.last().unwrap() == b'_' {
        return None;
    }
    let mut v: i128 = 0;
    let mut prev_us = false;
    for &c in digits {
        if c == b'_' {
            if prev_us {
                return None;
            }
            prev_us = true;
            continue;
        }
        prev_us = false;
        if !c.is_ascii_digit() {
            return None;
        }
        v = v.saturating_mul(10).saturating_add((c - b'0') as i128);
    }
    Some(if neg { -v } else { v })
}

pub fn open(data: &[u8]) -> PyResult<Opened<'_>> {
    let mut cursor = 0usize;
    // MemoryFile.readline(75): the cursor may move beyond the end of the data
    let readline = |cursor: &mut usize| -> &[u8] {
        let begin = *cursor;
        let end = begin + 75;
        let s = begin.min(data.len());
        let e = end.min(data.len());
        match data[s..e].iter().position(|&b| b == b'\n') {
            Some(p) => {
                *cursor = s + p + 1;
                &data[s..s + p + 1]
            }
            None => {
                *cursor = end;
                &data[s..e]
            }
        }
    };
    let (mut width, mut height, mut x_hot, mut offset) = (None, None, None, None);
    let mut hotspot = None;
    let mut starting = true;
    let mut in_block_comment = false;
    loop {
        let line = readline(&mut cursor);
        if line.is_empty() {
            break;
        }
        let line = rstrip(line);
        if in_block_comment {
            if line.ends_with(b"*/") {
                in_block_comment = false;
            }
            continue;
        }
        if line.starts_with(b"/*") {
            in_block_comment = !line.ends_with(b"*/");
            continue;
        }
        if starting && line.is_empty() {
            starting = false;
            continue;
        }
        if !line.starts_with(b"#define ") {
            if line.ends_with(b"_bits[] = {") {
                offset = Some(cursor);
            }
            break;
        }
        let token = line.split(|&b| is_space(b)).filter(|t| !t.is_empty()).last().unwrap_or(b"");
        let value = py_int(token).ok_or_else(|| PyErr::Value(format!("invalid literal for int() with base 10: {:?}", String::from_utf8_lossy(token))))?;
        if contains(line, b"width ") {
            width = Some(value);
        } else if contains(line, b"height ") {
            height = Some(value);
        } else if contains(line, b"_x_hot ") {
            x_hot = Some(value);
        } else if contains(line, b"_y_hot ") {
            if let Some(x) = x_hot {
                hotspot = Some((x, value));
            }
        }
    }
    let (Some(width), Some(height), Some(offset)) = (width, height, offset) else {
        return Err(PyErr::Syntax("not a XBM file".into()));
    };
    if width <= 0 || height <= 0 {
        return Err(PyErr::Syntax("not identified by this driver".into()));
    }
    let (w, h) = (width.min(u32::MAX as i128 * 16) as usize, height.min(u32::MAX as i128 * 16) as usize);
    Ok(Opened {
        width: w,
        height: h,
        load: Box::new(move || {
            let mut image = super::raw::blank(Mode::One, w, h);
            decode(&mut image, &data[offset.min(data.len())..])?;
            image.format = Some("XBM");
            if let Some((x, y)) = hotspot {
                image.info_set("hotspot", InfoValue::Pair(x as f64, y as f64));
            }
            Ok(image)
        }),
    })
}

fn hex(v: u8) -> u8 {
    match v {
        b'0'..=b'9' => v - b'0',
        b'a'..=b'f' => v - b'a' + 10,
        b'A'..=b'F' => v - b'A' + 10,
        _ => 0,
    }
}

/// `ImagingXbmDecode` over all data from the tile offset.
fn decode(im: &mut Image, src: &[u8]) -> Result<()> {
    let truncated = |n: usize| Error::Io(format!("image file is truncated ({} bytes not processed)", n));
    if src.is_empty() {
        return Err(truncated(0));
    }
    let w = im.width;
    let bytes = (w + 7) / 8;
    let mut buffer = vec![0u8; bytes];
    let (mut x, mut y) = (0usize, 0usize);
    let mut p = 0usize;
    loop {
        while p < src.len() && src[p] != b'x' {
            p += 1;
        }
        if p >= src.len() {
            return Err(truncated(0));
        }
        if src.len() - p < 3 {
            return Err(truncated(src.len() - p));
        }
        buffer[x] = (hex(src[p + 1]) << 4) + hex(src[p + 2]);
        x += 1;
        if x >= bytes {
            let row = &mut im.data[y * w..(y + 1) * w];
            for (k, px) in row.iter_mut().enumerate() {
                *px = if (buffer[k / 8] >> (k % 8)) & 1 != 0 { 255 } else { 0 };
            }
            x = 0;
            y += 1;
            if y >= im.height {
                return Ok(());
            }
        }
        p += 3;
    }
}

/// `XbmImagePlugin._save` without a hotspot.
pub fn save(im: &Image) -> Result<Vec<u8>> {
    if im.mode != Mode::One {
        return Err(Error::Io(format!("cannot write mode {} as XBM", im.mode.name())));
    }
    let mut out = format!("#define im_width {}\n#define im_height {}\nstatic char im_bits[] = {{\n", im.width, im.height).into_bytes();
    const HEXD: &[u8; 16] = b"0123456789abcdef";
    let (w, h) = (im.width, im.height);
    let mut count = 0;
    for y in 0..h {
        let row = im.row(y);
        let mut buffer = vec![0u8; (w + 7) / 8];
        for (k, &v) in row.iter().enumerate() {
            if v != 0 {
                buffer[k / 8] |= 1 << (k % 8);
            }
        }
        let last = y + 1 == h;
        let mut n = 0usize;
        while n < w {
            let i = buffer[n / 8];
            out.extend_from_slice(&[b'0', b'x', HEXD[(i >> 4) as usize], HEXD[(i & 15) as usize]]);
            if !last {
                out.push(b',');
                count += 1;
                if count >= 79 / 5 {
                    out.push(b'\n');
                    count = 0;
                }
            } else if (n as i64) < w as i64 - 8 {
                out.push(b',');
                count += 1;
                if count >= 79 / 5 {
                    out.push(b'\n');
                    count = 0;
                }
            } else {
                out.push(b'\n');
            }
            n += 8;
        }
    }
    out.extend_from_slice(b"};\n");
    Ok(out)
}
