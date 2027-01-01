//! Small helpers for the units that wrap a cipher into a message format: Base64 and Base16 as
//! Python decodes them, HMAC, PBKDF2 and the local time.

use crate::digest;
use crate::error::{Error, Result};

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 63]);
        out.push(B64[(n >> 12) as usize & 63]);
        out.push(if chunk.len() > 1 { B64[(n >> 6) as usize & 63] } else { b'=' });
        out.push(if chunk.len() > 2 { B64[n as usize & 63] } else { b'=' });
    }
    out
}

fn b64value(byte: u8, urlsafe: bool) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        b'-' if urlsafe => Some(62),
        b'_' if urlsafe => Some(63),
        _ => None,
    }
}

/// Python's `base64.b64decode` without validation: characters outside the alphabet are
/// skipped, and nothing is read after a complete padding. With `strict`, only the alphabet and
/// a correct padding are accepted, as `validate=True` requires.
pub fn b64decode(data: &[u8], urlsafe: bool, strict: bool) -> Result<Vec<u8>> {
    let bad = |message: &str| Error::Value(message.to_string());
    let mut out = Vec::with_capacity(data.len() / 4 * 3 + 3);
    let mut quad = 0u8;
    let mut left = 0u8;
    let mut pads = 0u8;
    let mut started = false;
    for (i, byte) in data.iter().enumerate() {
        if *byte == b'=' {
            started = true;
            if strict && quad == 0 {
                return Err(bad(if i == 0 { "Leading padding not allowed" } else { "Excess padding not allowed" }));
            }
            if quad >= 2 {
                pads += 1;
                if quad + pads >= 4 {
                    if strict && i + 1 < data.len() {
                        return Err(bad("Excess data after padding"));
                    }
                    return Ok(out);
                }
            }
            continue;
        }
        let Some(value) = b64value(*byte, urlsafe) else {
            if strict {
                return Err(bad("Only base64 data is allowed"));
            }
            continue;
        };
        if strict && started {
            return Err(bad("Discontinuous padding not allowed"));
        }
        pads = 0;
        match quad {
            0 => {
                quad = 1;
                left = value;
            }
            1 => {
                quad = 2;
                out.push((left << 2) | (value >> 4));
                left = value & 0x0F;
            }
            2 => {
                quad = 3;
                out.push((left << 4) | (value >> 2));
                left = value & 0x03;
            }
            _ => {
                quad = 0;
                out.push((left << 6) | value);
                left = 0;
            }
        }
    }
    match quad {
        0 => Ok(out),
        1 => Err(bad(
            "Invalid base64-encoded string: number of data characters cannot be 1 more than a multiple of 4",
        )),
        _ => Err(bad("Incorrect padding")),
    }
}

/// Python's `base64.b16decode(data, casefold=True)`.
pub fn b16decode(data: &[u8]) -> Result<Vec<u8>> {
    let digit = |b: u8| -> Result<u8> {
        (b as char).to_digit(16).map(|d| d as u8).ok_or_else(|| Error::Value("Non-base16 digit found".into()))
    };
    if data.len() % 2 != 0 {
        for b in data {
            digit(*b)?;
        }
        return Err(Error::Value("Odd-length string".into()));
    }
    data.chunks(2).map(|c| Ok((digit(c[0])? << 4) | digit(c[1])?)).collect()
}

pub fn hex_lower(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn hmac(hash: fn(&[u8]) -> Vec<u8>, key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let digest = hash(key);
        block[..digest.len()].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = block.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(message);
    let mut outer: Vec<u8> = block.iter().map(|b| b ^ 0x5C).collect();
    outer.extend_from_slice(&hash(&inner));
    hash(&outer)
}

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    hmac(digest::sha256, key, message)
}

pub fn hmac_sha1(key: &[u8], message: &[u8]) -> Vec<u8> {
    hmac(digest::sha1, key, message)
}

pub fn pbkdf2_sha1(password: &[u8], salt: &[u8], iterations: usize, length: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(length + 20);
    let mut index = 1u32;
    while key.len() < length {
        let mut message = salt.to_vec();
        message.extend_from_slice(&index.to_be_bytes());
        let mut u = hmac_sha1(password, &message);
        let mut block = u.clone();
        for _ in 1..iterations {
            u = hmac_sha1(password, &u);
            for (b, x) in block.iter_mut().zip(&u) {
                *b ^= *x;
            }
        }
        key.extend_from_slice(&block);
        index += 1;
    }
    key.truncate(length);
    key
}

/// The `unpad` of PyCryptodome for PKCS#7.
pub fn unpad_pkcs7(data: &[u8], block_size: usize) -> Result<&[u8]> {
    let n = data.len();
    if n == 0 {
        return Err(Error::Value("Zero-length input cannot be unpadded".into()));
    }
    if n % block_size != 0 {
        return Err(Error::Value("Input data is not padded".into()));
    }
    let p = data[n - 1] as usize;
    if p < 1 || p > block_size.min(n) {
        return Err(Error::Value("Padding is incorrect.".into()));
    }
    if data[n - p..].iter().any(|b| *b as usize != p) {
        return Err(Error::Value("PKCS#7 padding is incorrect.".into()));
    }
    Ok(&data[..n - p])
}

/// The calendar fields of a time stamp in the local time zone, as `datetime.fromtimestamp`
/// computes them: year, month, day, hour, minute, second.
pub fn local_time(timestamp: i64) -> Option<(i64, u32, u32, u32, u32, u32)> {
    #[repr(C)]
    #[derive(Default)]
    struct Tm {
        tm_sec: i32,
        tm_min: i32,
        tm_hour: i32,
        tm_mday: i32,
        tm_mon: i32,
        tm_year: i32,
        tm_wday: i32,
        tm_yday: i32,
        tm_isdst: i32,
        // glibc and the BSDs append the offset and the name of the zone
        tm_gmtoff: i64,
        tm_zone: usize,
    }
    let mut tm = Tm::default();
    #[cfg(windows)]
    {
        extern "C" {
            fn _localtime64_s(tm: *mut Tm, time: *const i64) -> i32;
        }
        // SAFETY: both pointers refer to live values of the layout that the C runtime expects;
        // the structure is larger than the `struct tm` of the Windows runtime.
        if unsafe { _localtime64_s(&mut tm, &timestamp) } != 0 {
            return None;
        }
    }
    #[cfg(not(windows))]
    {
        extern "C" {
            fn localtime_r(time: *const i64, tm: *mut Tm) -> *mut Tm;
        }
        // SAFETY: both pointers refer to live values; `time_t` has 64 bits on the supported
        // platforms and the structure covers the `struct tm` of the C library.
        if unsafe { localtime_r(&timestamp, &mut tm) }.is_null() {
            return None;
        }
    }
    Some((
        tm.tm_year as i64 + 1900,
        tm.tm_mon as u32 + 1,
        tm.tm_mday as u32,
        tm.tm_hour as u32,
        tm.tm_min as u32,
        tm.tm_sec as u32,
    ))
}
