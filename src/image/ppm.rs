//! PBM/PGM/PPM/PFM reader: a port of `PIL/PpmImagePlugin.py` (`PpmImageFile._open`,
//! `PpmPlainDecoder`, `PpmDecoder`).
//!
//! The plain decoder of Pillow reads the data in blocks of 1 MiB; the port treats the rest of the
//! file as one block, which only differs for comments that span such a block boundary.

use super::open::{Opened, PyErr, PyResult, Reader};
use super::raw::{self, RawTile};
use super::{InfoValue, Mode};
use crate::error::{Error, Result};

const WS: &[u8] = b" \t\n\x0b\x0c\r";

pub fn accept(prefix: &[u8]) -> bool {
    prefix.len() >= 2 && prefix[0] == b'P' && b"0123456fy".contains(&prefix[1])
}

fn read_magic(r: &mut Reader) -> Vec<u8> {
    let mut magic = Vec::new();
    for _ in 0..6 {
        let c = r.read(1);
        if c.is_empty() || WS.contains(&c[0]) {
            break;
        }
        magic.push(c[0]);
    }
    magic
}

fn read_token(r: &mut Reader) -> PyResult<Vec<u8>> {
    let mut token = Vec::new();
    while token.len() <= 10 {
        let c = r.read(1);
        if c.is_empty() {
            break;
        }
        let c = c[0];
        if WS.contains(&c) {
            if token.is_empty() {
                continue;
            }
            break;
        } else if c == b'#' {
            loop {
                let d = r.read(1);
                if d.is_empty() || d[0] == b'\r' || d[0] == b'\n' {
                    break;
                }
            }
            continue;
        }
        token.push(c);
    }
    if token.is_empty() {
        return Err(PyErr::Value("Reached EOF while reading header".into()));
    }
    if token.len() > 10 {
        return Err(PyErr::Value("Token too long in file header".into()));
    }
    Ok(token)
}

/// Python's `int(bytes)`: optional whitespace and sign, decimal digits with single underscores
/// between them.
pub fn py_int(token: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(token).ok()?;
    let s = s.trim_matches(|c: char| c.is_ascii_whitespace());
    let (neg, digits) = match s.as_bytes().first()? {
        b'+' => (false, &s[1..]),
        b'-' => (true, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') || digits.contains("__") {
        return None;
    }
    let mut v: i64 = 0;
    for c in digits.chars() {
        if c == '_' {
            continue;
        }
        let d = c.to_digit(10)? as i64;
        v = v.checked_mul(10)?.checked_add(d)?;
    }
    Some(if neg { -v } else { v })
}

/// Python's `float(bytes)` for the scale of a PFM file.
fn py_float(token: &[u8]) -> Option<f64> {
    let s = std::str::from_utf8(token).ok()?.trim();
    let lower = s.to_ascii_lowercase();
    let body = lower.trim_start_matches(['+', '-']);
    if matches!(body, "inf" | "infinity" | "nan") {
        return lower.parse::<f64>().ok().or(Some(if lower.starts_with('-') { f64::NEG_INFINITY } else { f64::INFINITY }));
    }
    if s.contains('_') {
        let cleaned: String = s.chars().filter(|&c| c != '_').collect();
        return cleaned.parse().ok();
    }
    s.parse().ok()
}

fn value_error(m: &str) -> PyErr {
    PyErr::Value(m.into())
}

enum Kind {
    Raw(&'static str, i32),
    Plain(u32),
    Binary(u32),
}

pub fn open(data: &[u8]) -> PyResult<Opened<'_>> {
    let mut r = Reader::new(data);
    let magic = read_magic(&mut r);
    let mut mode = match magic.as_slice() {
        b"P1" | b"P4" => Mode::One,
        b"P2" | b"P5" => Mode::L,
        b"P3" | b"P6" => Mode::RGB,
        b"P0CMYK" | b"PyCMYK" => Mode::CMYK,
        b"Pf" => Mode::F,
        b"PyP" => Mode::P,
        b"PyRGBA" => Mode::RGBA,
        _ => return Err(PyErr::Syntax("not a PPM file".into())),
    };
    let w = py_int(&read_token(&mut r)?).ok_or_else(|| value_error("invalid literal for int()"))?;
    let h = py_int(&read_token(&mut r)?).ok_or_else(|| value_error("invalid literal for int()"))?;
    let plain = matches!(magic.as_slice(), b"P1" | b"P2" | b"P3");
    let mut info = Vec::new();
    let kind;
    if mode == Mode::One {
        kind = if plain { Kind::Plain(1) } else { Kind::Raw("1;I", 1) };
    } else if mode == Mode::F {
        let scale = py_float(&read_token(&mut r)?).ok_or_else(|| value_error("could not convert string to float"))?;
        if scale == 0.0 || !scale.is_finite() {
            return Err(value_error("scale must be finite and non-zero"));
        }
        info.push(("scale".to_string(), InfoValue::Float(scale.abs())));
        kind = Kind::Raw(if scale < 0.0 { "F;32F" } else { "F;32BF" }, -1);
    } else {
        let maxval = py_int(&read_token(&mut r)?).ok_or_else(|| value_error("invalid literal for int()"))?;
        if !(0 < maxval && maxval < 65536) {
            return Err(value_error("maxval must be greater than 0 and less than 65536"));
        }
        if maxval > 255 && mode == Mode::L {
            mode = Mode::I;
        }
        let maxval = maxval as u32;
        kind = if plain {
            Kind::Plain(maxval)
        } else if maxval == 65535 && mode == Mode::I {
            Kind::Raw("I;16B", 1)
        } else if maxval != 255 {
            Kind::Binary(maxval)
        } else {
            Kind::Raw(mode.name(), 1)
        };
    }
    if w <= 0 || h <= 0 {
        return Err(PyErr::Syntax("not identified by this driver".into()));
    }
    let (w, h) = (w as usize, h as usize);
    let offset = r.tell();
    Ok(Opened {
        width: w,
        height: h,
        load: Box::new(move || {
            let mut image = raw::blank(mode, w, h);
            match kind {
                Kind::Raw(rawmode, ystep) => {
                    raw::decode_into(&mut image, data, offset, &RawTile { rawmode, stride: 0, ystep })?
                }
                Kind::Plain(maxval) => {
                    let rest = if offset <= data.len() { &data[offset..] } else { &[][..] };
                    if mode == Mode::One {
                        let d = decode_bitonal(rest, w * h)?;
                        raw::set_as_raw(&mut image, &d, "1;8", 1)?;
                    } else {
                        let d = decode_blocks(rest, mode, maxval, w, h)?;
                        raw::set_as_raw(&mut image, &d, if mode == Mode::I { "I;32" } else { mode.name() }, 1)?;
                    }
                }
                Kind::Binary(maxval) => {
                    let rest = if offset <= data.len() { &data[offset..] } else { &[][..] };
                    let d = decode_binary(rest, mode, maxval, w, h);
                    raw::set_as_raw(&mut image, &d, if mode == Mode::I { "I;32" } else { mode.name() }, 1)?;
                }
            }
            image.format = Some("PPM");
            if mode == Mode::P {
                image.info_set(super::save::PY_NO_PALETTE, InfoValue::Int(1));
            }
            for (k, v) in info {
                image.info_set(&k, v);
            }
            Ok(image)
        }),
    })
}

fn find_comment_end(block: &[u8], start: usize) -> isize {
    let find = |c: u8| block[start.min(block.len())..].iter().position(|&b| b == c).map(|p| (p + start) as isize).unwrap_or(-1);
    let (a, b) = (find(b'\n'), find(b'\r'));
    if a * b > 0 {
        a.min(b)
    } else {
        a.max(b)
    }
}

/// `_ignore_comments` for a single block (no comment spans into a following block).
fn ignore_comments(block: &[u8]) -> Vec<u8> {
    let mut block = block.to_vec();
    loop {
        let start = match block.iter().position(|&b| b == b'#') {
            Some(s) => s,
            None => break,
        };
        let end = find_comment_end(&block, start);
        if end != -1 {
            let mut nb = block[..start].to_vec();
            nb.extend_from_slice(&block[end as usize + 1..]);
            block = nb;
        } else {
            block.truncate(start);
            break;
        }
    }
    block
}

fn split_ws(block: &[u8]) -> Vec<&[u8]> {
    block.split(|b| WS.contains(b)).filter(|t| !t.is_empty()).collect()
}

fn decode_bitonal(rest: &[u8], total: usize) -> Result<Vec<u8>> {
    if rest.is_empty() || total == 0 {
        return Ok(Vec::new());
    }
    let block = ignore_comments(rest);
    let tokens: Vec<u8> = split_ws(&block).concat();
    for &t in &tokens {
        if t != b'0' && t != b'1' {
            return Err(Error::Value("Invalid token for this mode".into()));
        }
    }
    Ok(tokens.iter().take(total).map(|&t| if t == b'0' { 0xff } else { 0x00 }).collect())
}

/// Python's `round(value / maxval * out_max)`: float division, round half to even.
fn scale(value: u32, maxval: u32, out_max: u32) -> u32 {
    let x = value as f64 / maxval as f64 * out_max as f64;
    let f = x.floor();
    let d = x - f;
    let r = if d > 0.5 || (d == 0.5 && (f as u64) % 2 == 1) { f + 1.0 } else { f };
    r as u32
}

fn decode_blocks(rest: &[u8], mode: Mode, maxval: u32, w: usize, h: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    let out_bytes = if mode == Mode::I { 4 } else { 1 };
    let out_max = if mode == Mode::I { 65535 } else { 255 };
    let total = w * h * mode.bands() * out_bytes;
    if total == 0 || rest.is_empty() {
        return Ok(data);
    }
    let block = ignore_comments(rest);
    for token in split_ws(&block) {
        if token.len() > 10 {
            return Err(Error::Value("Token too long found in data".into()));
        }
        let value = py_int(token).ok_or_else(|| Error::Value("invalid literal for int()".into()))?;
        if value < 0 {
            return Err(Error::Value(format!("Channel value is negative: {}", value)));
        }
        if value > maxval as i64 {
            return Err(Error::Value(format!("Channel value too large for this mode: {}", value)));
        }
        let v = scale(value as u32, maxval, out_max);
        if mode == Mode::I {
            data.extend_from_slice(&v.to_le_bytes());
        } else {
            data.push(v as u8);
        }
        if data.len() == total {
            break;
        }
    }
    Ok(data)
}

fn decode_binary(rest: &[u8], mode: Mode, maxval: u32, w: usize, h: usize) -> Vec<u8> {
    let in_bytes = if maxval < 256 { 1 } else { 2 };
    let out_bytes = if mode == Mode::I { 4 } else { 1 };
    let out_max = if mode == Mode::I { 65535 } else { 255 };
    let bands = mode.bands();
    let dest = w * h * bands * out_bytes;
    let mut data = Vec::new();
    let mut pos = 0;
    while data.len() < dest {
        if rest.len() < pos + in_bytes * bands {
            break;
        }
        let px = &rest[pos..pos + in_bytes * bands];
        pos += in_bytes * bands;
        for b in 0..bands {
            let value = if in_bytes == 1 { px[b] as u32 } else { u16::from_be_bytes([px[2 * b], px[2 * b + 1]]) as u32 };
            let v = scale(value, maxval, out_max).min(out_max);
            if mode == Mode::I {
                data.extend_from_slice(&v.to_le_bytes());
            } else {
                data.push(v as u8);
            }
        }
    }
    data
}
