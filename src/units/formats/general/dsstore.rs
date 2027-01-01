//! `dsstore`: extracts information from `.DS_Store` files left by MacOS.

use num_bigint::BigInt;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::table;
use crate::json::{dict_set, Json};
use crate::structures::StructReader;
use crate::unit::{Out, Unit};

/// Extract information from `.DS_Store` files left by MacOS.
#[derive(Default)]
pub struct DsStore;

const BOOKMARK_HEADER_SIZE: usize = 48;

fn bookmark_key_name(key: u32) -> String {
    let name = match key {
        0x1004 => "path",
        0x1005 => "cnid_path",
        0x1010 => "file_properties",
        0x1020 => "file_id",
        0x1040 => "file_creation_date",
        0x2000 => "volume_info",
        0x2002 => "volume_path",
        0x2005 => "volume_url",
        0x2010 => "volume_name",
        0x2011 => "volume_uuid",
        0x2012 => "volume_size",
        0x2013 => "volume_creation_date",
        0x2020 => "volume_properties",
        0x2030 => "volume_was_boot",
        0x2040 => "disk_image_info",
        0xC001 => "containing_folder_index",
        0xD010 => "creation_options",
        0xF017 => "display_name",
        0xF020 => "icon_data",
        0xF022 => "icon_flavor",
        _ => return format!("0x{:04X}", key),
    };
    name.to_string()
}

fn is_bookmark_key(key: u32) -> bool {
    !bookmark_key_name(key).starts_with("0x")
}

fn struct_error() -> Error {
    Error::Value("unpack_from requires a buffer of more bytes".into())
}

fn le32(raw: &[u8], at: usize) -> Result<u32> {
    raw.get(at..at + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap())).ok_or_else(struct_error)
}

fn be16(raw: &[u8], at: usize) -> Result<u16> {
    raw.get(at..at + 2).map(|b| u16::from_be_bytes(b.try_into().unwrap())).ok_or_else(struct_error)
}

fn be32(raw: &[u8], at: usize) -> Result<u32> {
    raw.get(at..at + 4).map(|b| u32::from_be_bytes(b.try_into().unwrap())).ok_or_else(struct_error)
}

fn utf16be_lossy(raw: &[u8]) -> String {
    let units = raw.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]));
    let mut s: String = char::decode_utf16(units).map(|c| c.unwrap_or('\u{FFFD}')).collect();
    if raw.len() % 2 == 1 {
        s.push('\u{FFFD}');
    }
    s
}

fn latin1(raw: &[u8]) -> String {
    raw.iter().map(|&b| b as char).collect()
}

fn split_nul(raw: &[u8]) -> &[u8] {
    match raw.iter().position(|b| *b == 0) {
        Some(k) => &raw[..k],
        None => raw,
    }
}

// ---------------------------------------------------------------------------------------------
// dates
// ---------------------------------------------------------------------------------------------

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn overflow() -> Error {
    Error::Overflow("date value out of range".into())
}

/// `datetime(year, 1, 1) + timedelta(microseconds=micros)` in the form of `str(datetime)`, or
/// with `seconds` in the form of `isoformat(' ', 'seconds')`.
fn date_text(epoch_year: i64, micros: i128, seconds: bool) -> Result<String> {
    let base = days_from_civil(epoch_year, 1, 1) as i128 * 86_400_000_000;
    let total = base + micros;
    let days = total.div_euclid(86_400_000_000);
    let rest = total.rem_euclid(86_400_000_000);
    let (y, m, d) = civil_from_days(days as i64);
    if !(1..=9999).contains(&y) {
        return Err(overflow());
    }
    let secs = rest / 1_000_000;
    let us = rest % 1_000_000;
    let mut text = format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", y, m, d, secs / 3600, secs % 3600 / 60, secs % 60);
    if !seconds && us != 0 {
        text.push_str(&format!(".{:06}", us));
    }
    Ok(text)
}

/// `timedelta(seconds=f)` in microseconds.
fn float_micros(f: f64) -> Result<i128> {
    if !f.is_finite() {
        return Err(if f.is_nan() { Error::Value("cannot convert float NaN to integer".into()) } else { overflow() });
    }
    let us = (f * 1e6).round_ties_even();
    if us.abs() > 86400e6 * 999_999_999.0 {
        return Err(overflow());
    }
    Ok(us as i128)
}

// ---------------------------------------------------------------------------------------------
// bookmarks and aliases
// ---------------------------------------------------------------------------------------------

fn bookmark_record(raw: &[u8], data_rel: u32, depth: usize) -> Result<Option<Json>> {
    if depth > 900 {
        return Err(Error::Value("maximum recursion depth exceeded".into()));
    }
    let data_abs = data_rel as usize + BOOKMARK_HEADER_SIZE;
    if data_abs + 8 > raw.len() {
        return Ok(None);
    }
    let dlen = le32(raw, data_abs)? as usize;
    let dtype = le32(raw, data_abs + 4)?;
    let end = data_abs + 8 + dlen;
    let payload = &raw[data_abs + 8..end.min(raw.len())];
    Ok(match dtype {
        0x0101 | 0x0901 => Some(Json::Str(String::from_utf8_lossy(payload).into_owned())),
        0x0303 | 0x0304 if dlen == 4 => Some(Json::int(le32(payload, 0)?)),
        0x0303 | 0x0304 if dlen == 8 => {
            let b = payload.get(0..8).ok_or_else(struct_error)?;
            Some(Json::int(u64::from_le_bytes(b.try_into().unwrap())))
        }
        0x0601 => {
            let mut items = Vec::new();
            for j in 0..dlen / 4 {
                let off = le32(payload, j * 4)?;
                items.push(bookmark_record(raw, off, depth + 1)?.unwrap_or(Json::Null));
            }
            Some(Json::Array(items))
        }
        0x0400 if dlen == 8 => {
            let b = payload.get(0..8).ok_or_else(struct_error)?;
            let ts = f64::from_le_bytes(b.try_into().unwrap());
            if ts.is_nan() {
                return Err(Error::Value("cannot convert float NaN to integer".into()));
            }
            match float_micros(ts).and_then(|us| date_text(2001, us, false)) {
                Ok(text) => Some(Json::Str(text)),
                Err(_) => None,
            }
        }
        0x0501 if dlen >= 1 => Some(Json::Bool(*payload.first().ok_or_else(|| Error::Index("index out of range".into()))? != 0)),
        _ => None,
    })
}

fn parse_bookmark(raw: &[u8]) -> Result<Option<Json>> {
    if raw.len() < BOOKMARK_HEADER_SIZE + 4 || &raw[..4] != b"book" {
        return Ok(None);
    }
    let mut result: Vec<(String, Json)> = Vec::new();
    let mut toc_abs = le32(raw, BOOKMARK_HEADER_SIZE)? as usize + BOOKMARK_HEADER_SIZE;
    let mut guard = 0usize;
    while toc_abs != 0 && toc_abs + 20 <= raw.len() {
        guard += 1;
        if guard > 1_000_000 {
            return Err(Error::Value("the table of contents of the bookmark loops".into()));
        }
        if le32(raw, toc_abs + 4)? != 0xFFFFFFFE {
            break;
        }
        let next = le32(raw, toc_abs + 12)? as usize;
        let count = le32(raw, toc_abs + 16)? as usize;
        for i in 0..count {
            let eo = toc_abs + 20 + i * 12;
            if eo + 12 > raw.len() {
                break;
            }
            let key = le32(raw, eo)?;
            let data_rel = le32(raw, eo + 4)?;
            let Some(value) = bookmark_record(raw, data_rel, 0)? else { continue };
            let name = bookmark_key_name(key);
            if !result.iter().any(|(k, _)| *k == name) {
                result.push((name, value));
            }
        }
        toc_abs = if next != 0 { next + BOOKMARK_HEADER_SIZE } else { 0 };
    }
    Ok(if result.is_empty() { None } else { Some(Json::Object(result)) })
}

fn parse_alias(raw: &[u8]) -> Result<Option<Json>> {
    if raw.len() < 150 || be16(raw, 6)? != 2 {
        return Ok(None);
    }
    let mut result: Vec<(String, Json)> = Vec::new();
    let kind = be16(raw, 8)? as i16;
    let kind = match kind {
        0 => Json::str("file"),
        1 => Json::str("directory"),
        k => Json::int(k),
    };
    result.push(("kind".into(), kind));
    let vol_len = (raw[10] as usize).min(27);
    result.push(("volume".into(), Json::Str(latin1(&raw[11..11 + vol_len]))));
    let fn_len = raw[50] as usize;
    if fn_len != 0 {
        result.push(("target".into(), Json::Str(latin1(&raw[51..(51 + fn_len).min(raw.len())]))));
    }
    let mut pos = 150;
    while pos + 4 <= raw.len() {
        let tag = be16(raw, pos)? as i16;
        let tlen = be16(raw, pos + 2)? as usize;
        if tag == -1 || (tlen == 0 && tag == 0) {
            break;
        }
        let tdata = &raw[(pos + 4).min(raw.len())..(pos + 4 + tlen).min(raw.len())];
        let name = match tag {
            0 => Some("parent_directory"),
            1 => Some("parent_cnid"),
            2 => Some("carbon_path"),
            14 => Some("filename"),
            15 => Some("volume_name"),
            18 => Some("posix_path"),
            19 => Some("volume_mount_point"),
            _ => None,
        };
        if let Some(name) = name {
            let value = match tag {
                14 | 15 if tdata.len() >= 2 => {
                    let count = be16(tdata, 0)? as usize;
                    Some(Json::Str(utf16be_lossy(&tdata[2..(2 + count * 2).min(tdata.len())])))
                }
                18 | 19 | 0 => Some(Json::Str(String::from_utf8_lossy(split_nul(tdata)).into_owned())),
                2 => Some(Json::Str(latin1(split_nul(tdata)))),
                1 if tdata.len() >= 4 => Some(Json::int(be32(tdata, 0)?)),
                _ => None,
            };
            if let Some(value) = value {
                dict_set(&mut result, name.to_string(), value);
            }
        }
        pos += 4 + tlen;
        if pos % 2 == 1 {
            pos += 1;
        }
    }
    Ok(if result.is_empty() { None } else { Some(Json::Object(result)) })
}

fn parse_pbb0(toc: &[u8], bookmark: &[u8]) -> Result<Option<Json>> {
    if toc.len() < 12 {
        return Ok(None);
    }
    let offset = if is_bookmark_key(le32(toc, 0)?) { 0 } else { 8 };
    let count = toc.len().saturating_sub(offset) / 12;
    if count < 1 || toc.len() < offset {
        return Ok(None);
    }
    let mut result: Vec<(String, Json)> = Vec::new();
    for i in 0..count {
        let eo = offset + i * 12;
        if eo + 12 > toc.len() {
            break;
        }
        let key = le32(toc, eo)?;
        let data_rel = le32(toc, eo + 4)?;
        let Some(value) = bookmark_record(bookmark, data_rel, 0)? else { continue };
        let name = bookmark_key_name(key);
        if !result.iter().any(|(k, _)| *k == name) {
            result.push((name, value));
        }
    }
    Ok(if result.is_empty() { None } else { Some(Json::Object(result)) })
}

/// `_parse_alias_or_bookmark`: `None` stands for the raw data.
fn alias_or_bookmark(raw: &[u8]) -> Result<Option<Json>> {
    if raw.starts_with(b"book") {
        if let Some(parsed) = parse_bookmark(raw)? {
            return Ok(Some(parsed));
        }
    }
    if raw.len() >= 150 && be16(raw, 6)? == 2 {
        if let Some(parsed) = parse_alias(raw)? {
            return Ok(Some(parsed));
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------------------------
// binary property lists (plistlib), with bookmarks and aliases parsed in byte strings
// ---------------------------------------------------------------------------------------------

struct Bplist<'a> {
    data: &'a [u8],
    offsets: Vec<u64>,
    ref_size: usize,
    active: Vec<u64>,
}

fn invalid() -> Error {
    Error::Value("Invalid file".into())
}

fn be_int(data: &[u8]) -> u64 {
    data.iter().fold(0u64, |a, b| a << 8 | *b as u64)
}

impl<'a> Bplist<'a> {
    fn read(&self, at: usize, n: usize) -> &'a [u8] {
        let s = at.min(self.data.len());
        &self.data[s..(at.saturating_add(n)).min(self.data.len())]
    }

    fn ints(&self, at: usize, n: usize, size: usize) -> Result<Vec<u64>> {
        let total = n.checked_mul(size).ok_or_else(invalid)?;
        let data = self.read(at, total);
        if size == 0 || data.len() != total {
            return Err(invalid());
        }
        Ok(data.chunks(size).map(be_int).collect())
    }

    fn size(&self, low: u8, at: &mut usize) -> Result<u64> {
        if low != 0xF {
            return Ok(low as u64);
        }
        let m = *self.read(*at, 1).first().ok_or_else(invalid)? & 3;
        *at += 1;
        let s = 1usize << m;
        let raw = self.read(*at, s);
        if raw.len() != s {
            return Err(invalid());
        }
        *at += s;
        Ok(be_int(raw))
    }

    fn object(&mut self, reference: u64) -> Result<Json> {
        let offset = *self.offsets.get(reference as usize).ok_or_else(invalid)? as usize;
        if self.active.contains(&reference) {
            // A container that contains itself cannot be written as JSON.
            return Err(Error::Value("Circular reference detected".into()));
        }
        if self.active.len() > 900 {
            return Err(Error::Value("maximum recursion depth exceeded".into()));
        }
        let token = *self.read(offset, 1).first().ok_or_else(invalid)?;
        let mut at = offset + 1;
        let (high, low) = (token & 0xF0, token & 0x0F);
        Ok(match token {
            0x00 => Json::Null,
            0x08 => Json::Bool(false),
            0x09 => Json::Bool(true),
            0x0F => Json::Str(String::new()),
            0x22 => {
                let raw = self.read(at, 4);
                Json::Float(f32::from_be_bytes(raw.try_into().map_err(|_| invalid())?) as f64)
            }
            0x23 => {
                let raw = self.read(at, 8);
                Json::Float(f64::from_be_bytes(raw.try_into().map_err(|_| invalid())?))
            }
            0x33 => {
                let raw = self.read(at, 8);
                let f = f64::from_be_bytes(raw.try_into().map_err(|_| invalid())?);
                Json::Str(date_text(2001, float_micros(f).map_err(|_| invalid())?, true).map_err(|_| invalid())?)
            }
            _ => match high {
                0x10 => {
                    let n = 1usize << low;
                    let raw = self.read(at, n);
                    let signed = low >= 3;
                    let value = if signed {
                        BigInt::from_signed_bytes_be(raw)
                    } else {
                        BigInt::from_bytes_be(num_bigint::Sign::Plus, raw)
                    };
                    let bits = value.bits();
                    if bits > 64 {
                        let hex = format!("{:x}", value.magnitude());
                        Json::Str(if value.sign() == num_bigint::Sign::Minus { format!("-0x{}", hex) } else { format!("0x{}", hex) })
                    } else {
                        Json::Int(value)
                    }
                }
                0x40 => {
                    let s = self.size(low, &mut at)? as usize;
                    let raw = self.read(at, s);
                    if raw.len() != s {
                        return Err(invalid());
                    }
                    match alias_or_bookmark(raw)? {
                        Some(parsed) => parsed,
                        None => Json::Str(latin1(raw)),
                    }
                }
                0x50 => {
                    let s = self.size(low, &mut at)? as usize;
                    let raw = self.read(at, s);
                    if raw.len() != s || !raw.is_ascii() {
                        return Err(invalid());
                    }
                    Json::Str(latin1(raw))
                }
                0x60 => {
                    let s = (self.size(low, &mut at)? as usize).checked_mul(2).ok_or_else(invalid)?;
                    let raw = self.read(at, s);
                    if raw.len() != s {
                        return Err(invalid());
                    }
                    let units = raw.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]));
                    Json::Str(char::decode_utf16(units).collect::<std::result::Result<String, _>>().map_err(|_| invalid())?)
                }
                0x80 => return Err(Error::NotImplemented("dsstore: UID values in property lists".into())),
                0xA0 => {
                    let s = self.size(low, &mut at)? as usize;
                    let refs = self.ints(at, s, self.ref_size)?;
                    self.active.push(reference);
                    let mut items = Vec::new();
                    for r in refs {
                        items.push(self.object(r)?);
                    }
                    self.active.pop();
                    Json::Array(items)
                }
                0xD0 => {
                    let s = self.size(low, &mut at)? as usize;
                    let keys = self.ints(at, s, self.ref_size)?;
                    let values = self.ints(at + s * self.ref_size, s, self.ref_size)?;
                    self.active.push(reference);
                    let mut items: Vec<(String, Json)> = Vec::new();
                    for (k, v) in keys.into_iter().zip(values) {
                        let key = match self.object(k)? {
                            Json::Str(s) => s,
                            _ => return Err(invalid()),
                        };
                        let value = self.object(v)?;
                        dict_set(&mut items, key, value);
                    }
                    self.active.pop();
                    Json::Object(items)
                }
                _ => return Err(invalid()),
            },
        })
    }
}

/// `_deep_parse_plist` and `struct_to_json` for a value of an XML property list.
fn deep_convert(value: Json) -> Result<Json> {
    Ok(match value {
        Json::Bytes(raw) => match alias_or_bookmark(&raw)? {
            Some(parsed) => parsed,
            None => Json::Str(latin1(&raw)),
        },
        Json::Int(i) if i.bits() > 64 => {
            let hex = format!("{:x}", i.magnitude());
            Json::Str(if i.sign() == num_bigint::Sign::Minus { format!("-0x{}", hex) } else { format!("0x{}", hex) })
        }
        Json::Array(items) => Json::Array(items.into_iter().map(deep_convert).collect::<Result<_>>()?),
        Json::Object(items) => {
            Json::Object(items.into_iter().map(|(k, v)| Ok((k, deep_convert(v)?))).collect::<Result<_>>()?)
        }
        other => other,
    })
}

/// `plistlib.loads`; `None` for anything that it rejects, and wherever reading the value or
/// the bookmarks and aliases in it fails.
fn load_plist(raw: &[u8]) -> Result<Option<Json>> {
    if super::dsstore_plist::is_xml(&raw[..raw.len().min(32)]) {
        return Ok(super::dsstore_plist::read_xml(raw).and_then(deep_convert).ok());
    }
    if !raw.starts_with(b"bplist00") {
        return Ok(None);
    }
    if raw.len() < 32 {
        return Ok(None);
    }
    let trailer = &raw[raw.len() - 32..];
    let offset_size = trailer[6] as usize;
    let ref_size = trailer[7] as usize;
    let num_objects = be_int(&trailer[8..16]);
    let top = be_int(&trailer[16..24]);
    let table = be_int(&trailer[24..32]);
    let mut parser = Bplist { data: raw, offsets: Vec::new(), ref_size, active: Vec::new() };
    let Ok(n) = usize::try_from(num_objects) else { return Ok(None) };
    if n > raw.len() {
        return Ok(None);
    }
    parser.offsets = match parser.ints(table as usize, n, offset_size) {
        Ok(o) => o,
        Err(_) => return Ok(None),
    };
    match parser.object(top) {
        Ok(json) => Ok(Some(json)),
        Err(Error::NotImplemented(m)) => Err(Error::NotImplemented(m)),
        Err(_) => Ok(None),
    }
}

// ---------------------------------------------------------------------------------------------
// the buddy allocator and the b-tree
// ---------------------------------------------------------------------------------------------

struct Record {
    name: String,
    record_type: String,
    data: Json,
    raw_blob: Option<Vec<u8>>,
    raw_data: Option<Vec<u8>>,
}

fn parse_blob(record_type: &str, raw: &[u8]) -> Result<(Json, bool)> {
    let get_i32 = |at: usize| be32(raw, at).map(|v| v as i32);
    if record_type == "Iloc" && raw.len() >= 16 {
        let (x, y, index) = (be32(raw, 0)?, be32(raw, 4)?, get_i32(8)?);
        let mut r = vec![("x".to_string(), Json::int(x)), ("y".to_string(), Json::int(y))];
        if index != -1 {
            r.push(("index".to_string(), Json::int(index)));
        }
        return Ok((Json::Object(r), false));
    }
    if record_type == "dilc" && raw.len() >= 32 {
        let (x, y, sx, sy) = (be32(raw, 0)?, be32(raw, 4)?, get_i32(16)?, get_i32(20)?);
        let mut r = vec![("x".to_string(), Json::int(x)), ("y".to_string(), Json::int(y))];
        if sx != -1 || sy != -1 {
            r.push(("screen_x".to_string(), Json::int(sx)));
            r.push(("screen_y".to_string(), Json::int(sy)));
        }
        return Ok((Json::Object(r), false));
    }
    if record_type == "fwi0" && raw.len() >= 8 {
        let names = ["top", "left", "bottom", "right"];
        let r = names.iter().enumerate().map(|(k, n)| Ok((n.to_string(), Json::int(be16(raw, 2 * k)?)))).collect::<Result<Vec<_>>>()?;
        return Ok((Json::Object(r), false));
    }
    if (record_type == "moDD" || record_type == "modD") && raw.len() == 8 {
        let ts = f64::from_le_bytes(raw.try_into().unwrap());
        if let Ok(text) = float_micros(ts).and_then(|us| date_text(2001, us, false)) {
            return Ok((Json::Str(text), false));
        }
    }
    if let Some(parsed) = alias_or_bookmark(raw)? {
        return Ok((parsed, false));
    }
    if let Some(parsed) = load_plist(raw)? {
        return Ok((parsed, false));
    }
    Ok((Json::Str(latin1(raw)), true))
}

fn utf16be_strict(raw: &[u8]) -> Result<String> {
    let units = raw.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]));
    char::decode_utf16(units)
        .collect::<std::result::Result<String, _>>()
        .map_err(|_| Error::Value("'utf-16-be' codec can't decode bytes".into()))
}

fn read_record(reader: &mut StructReader) -> Result<Record> {
    let n = reader.u32()? as usize;
    let name = utf16be_strict(reader.read_bytes(n.checked_mul(2).ok_or_else(overflow)?)?)?;
    let record_type = latin1(reader.read_bytes(4)?);
    let format = reader.read_bytes(4)?.to_vec();
    let mut raw_blob = None;
    let mut raw_data = None;
    let data = match &format[..] {
        b"long" | b"shor" => Json::int(reader.u32()?),
        b"bool" => Json::Bool(reader.u8()? != 0),
        b"blob" => {
            let n = reader.u32()? as usize;
            let raw = reader.read_bytes(n)?.to_vec();
            if record_type == "pBBk" {
                raw_blob = Some(raw.clone());
            }
            let (json, is_raw) = parse_blob(&record_type, &raw)?;
            if is_raw {
                raw_data = Some(raw);
            }
            json
        }
        b"type" => Json::Str(latin1(reader.read_bytes(4)?)),
        b"ustr" => {
            let n = reader.u32()? as usize;
            Json::Str(utf16be_strict(reader.read_bytes(n.checked_mul(2).ok_or_else(overflow)?)?)?)
        }
        b"comp" => Json::int(reader.u64()?),
        b"dutc" => {
            let ts = (reader.u64()? >> 16) as i128;
            Json::Str(date_text(1904, ts * 1_000_000, true)?)
        }
        other => {
            return Err(Error::Value(format!("{} is not a valid Fmt", crate::value::bytes_repr(other))));
        }
    };
    Ok(Record { name, record_type, data, raw_blob, raw_data })
}

#[derive(Clone, Copy)]
struct Block {
    offset: u64,
}

/// `Node.__init__` followed by `Node._collect`: the records in order.
fn read_node(reader: &mut StructReader, blocks: &[Block], depth: usize, out: &mut Vec<Record>) -> Result<()> {
    if depth > 300 {
        return Err(Error::Value("maximum recursion depth exceeded".into()));
    }
    let pnode = reader.u32()?;
    let count = reader.u32()?;
    if pnode == 0 {
        for _ in 0..count {
            out.push(read_record(reader)?);
        }
        return Ok(());
    }
    for _ in 0..count {
        let index = reader.u32()? as usize;
        let block = *blocks.get(index).ok_or_else(|| Error::Index("list index out of range".into()))?;
        let record = read_record(reader)?;
        let mut children = Vec::new();
        let back = reader.tell();
        reader.seekset(block.offset as i64);
        read_node(reader, blocks, depth + 1, &mut children)?;
        reader.seekset(back as i64);
        out.extend(children);
        out.push(record);
    }
    Ok(())
}

fn node_json(records: Vec<Record>) -> Result<Json> {
    let mut grouped: Vec<(String, Json)> = Vec::new();
    let mut pbbk: Vec<(String, Vec<u8>)> = Vec::new();
    let mut pbb0: Vec<(String, Vec<u8>)> = Vec::new();
    for record in records {
        if record.record_type == "pBBk" {
            if let Some(raw) = record.raw_blob.as_ref().filter(|r| !r.is_empty()) {
                dict_set(&mut pbbk, record.name.clone(), raw.clone());
            }
        } else if record.record_type == "pBB0" {
            if let Some(raw) = &record.raw_data {
                dict_set(&mut pbb0, record.name.clone(), raw.clone());
            }
        }
        let entry = match grouped.iter_mut().find(|(k, _)| *k == record.name) {
            Some((_, entry)) => entry,
            None => {
                grouped.push((record.name.clone(), Json::Object(Vec::new())));
                &mut grouped.last_mut().unwrap().1
            }
        };
        if let Json::Object(items) = entry {
            dict_set(items, record.record_type.clone(), record.data);
        }
    }
    for (name, toc) in pbb0 {
        let Some((_, bookmark)) = pbbk.iter().find(|(k, _)| *k == name) else { continue };
        if let Some(parsed) = parse_pbb0(&toc, bookmark)? {
            if let Some((_, Json::Object(items))) = grouped.iter_mut().find(|(k, _)| *k == name) {
                dict_set(items, "pBB0".to_string(), parsed);
            }
        }
    }
    Ok(Json::Object(grouped))
}

fn parse(data: &[u8]) -> Result<Json> {
    let mut reader = StructReader::with_order(data, true);
    if reader.read(Some(4)) != b"Bud1" {
        return Err(Error::Value("Invalid signature.".into()));
    }
    let root_offset = reader.u32()?;
    let _root_length = reader.u32()?;
    if reader.u32()? != root_offset {
        return Err(Error::Value("Invalid format.".into()));
    }
    reader.seekset(root_offset as i64);
    let count = reader.u32()? as usize;
    reader.skip(4);
    let mut blocks = Vec::new();
    for _ in 0..count {
        let value = reader.u32()?;
        blocks.push(Block { offset: ((value >> 5) as u64) << 5 });
    }
    let padding = (256 - count % 256) % 256;
    reader.seekrel(padding as i64 * 4);
    let mut toc: Vec<(String, u32)> = Vec::new();
    for _ in 0..reader.u32()? {
        let n = reader.u8()? as usize;
        let name = reader.read_bytes(n)?;
        if !name.is_ascii() {
            return Err(Error::Value("'ascii' codec can't decode bytes".into()));
        }
        dict_set(&mut toc, latin1(name), reader.u32()?);
    }
    for _ in 0..32 {
        for _ in 0..reader.u32()? {
            reader.u32()?;
        }
    }
    let mut result: Vec<(String, Json)> = Vec::new();
    let index_error = || Error::Index("list index out of range".into());
    for (name, index) in toc {
        let root = *blocks.get(index as usize).ok_or_else(index_error)?;
        reader.seekset(root.offset as i64);
        let root = *blocks.get(reader.u32()? as usize).ok_or_else(index_error)?;
        let back = reader.tell();
        reader.seekset(root.offset as i64);
        let mut records = Vec::new();
        read_node(&mut reader, &blocks, 0, &mut records)?;
        reader.seekset(back as i64);
        dict_set(&mut result, name, node_json(records)?);
    }
    Ok(Json::Object(result))
}

impl Unit for DsStore {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let body = data.data.get(4..).unwrap_or(&[]);
        let parsed = parse(body)?;
        table::try_emit(args, Some(&parsed), out, true)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(b"\0\0\0\x01Bud1"))
    }
}
