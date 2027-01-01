//! `TiffImagePlugin._save`: Pillow's own directory writer (`ImageFileDirectory_v2.tobytes`) for
//! uncompressed images, and the preparation of the tags for the libtiff encoder.

use super::ifd::{lookup, setitem, Ifd, TagVal, V};
use super::super::pack;
use super::super::{Image, InfoValue, Mode};
use super::TAGS_KEY;
use crate::error::{Error, Result};

/// The tags of a directory as bytes for `Image.info` (byte order, then tag, type, length, data).
pub fn serialize_tags(ifd: &Ifd) -> Vec<u8> {
    let mut out = vec![ifd.le as u8];
    for (tag, typ, raw) in &ifd.tagdata {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&typ.to_le_bytes());
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        out.extend_from_slice(raw);
    }
    out
}

pub fn deserialize_tags(b: &[u8]) -> Ifd {
    let mut ifd = Ifd::empty(b.first() == Some(&1));
    let mut p = 1;
    while p + 8 <= b.len() {
        let tag = u16::from_le_bytes([b[p], b[p + 1]]);
        let typ = u16::from_le_bytes([b[p + 2], b[p + 3]]);
        let n = u32::from_le_bytes([b[p + 4], b[p + 5], b[p + 6], b[p + 7]]) as usize;
        p += 8;
        ifd.tagdata.push((tag, typ, b[p..p + n].to_vec()));
        p += n;
    }
    ifd
}

/// `SAVE_INFO`: raw mode, big endian, photometric, sample format, bits, extra samples.
pub fn save_info(mode: Mode) -> Option<(&'static str, bool, i128, i128, &'static [i128], Option<i128>)> {
    Some(match mode {
        Mode::One => ("1", false, 1, 1, &[1], None),
        Mode::L => ("L", false, 1, 1, &[8], None),
        Mode::LA => ("LA", false, 1, 1, &[8, 8], Some(2)),
        Mode::P => ("P", false, 3, 1, &[8], None),
        Mode::PA => ("PA", false, 3, 1, &[8, 8], Some(2)),
        Mode::I => ("I;32S", false, 1, 2, &[32], None),
        Mode::I16 => ("I;16", false, 1, 1, &[16], None),
        Mode::I16L => ("I;16L", false, 1, 1, &[16], None),
        Mode::F => ("F;32F", false, 1, 3, &[32], None),
        Mode::RGB => ("RGB", false, 2, 1, &[8, 8, 8], None),
        Mode::RGBX => ("RGBX", false, 2, 1, &[8, 8, 8, 8], Some(0)),
        Mode::RGBA => ("RGBA", false, 2, 1, &[8, 8, 8, 8], Some(2)),
        Mode::CMYK => ("CMYK", false, 5, 1, &[8, 8, 8, 8], None),
        Mode::YCbCr => ("YCbCr", false, 6, 1, &[8, 8, 8], None),
        Mode::LAB => ("LAB", false, 8, 1, &[8, 8, 8], None),
        Mode::I16B => ("I;16B", true, 1, 1, &[16], None),
        _ => return None,
    })
}

/// A directory being built by `_save`: tag, type, value (as `_tags_v2` holds it).
#[derive(Clone, Debug, Default)]
pub struct OutIfd {
    pub entries: Vec<(u16, u16, TagVal)>,
}

impl OutIfd {
    pub fn get(&self, tag: u16) -> Option<&(u16, u16, TagVal)> {
        self.entries.iter().find(|e| e.0 == tag)
    }

    pub fn contains(&self, tag: u16) -> bool {
        self.get(tag).is_some()
    }

    /// `ifd[tag] = values` for a tag without a type yet: the type comes from `TiffTags` (or
    /// is guessed from the values as Pillow does), ints become floats for rationals.
    pub fn set(&mut self, tag: u16, values: Vec<V>) {
        let typ = match self.get(tag) {
            Some(e) => e.1,
            None => {
                let (t, _, _) = lookup(tag);
                if t != 0 {
                    t
                } else {
                    guess_type(&values)
                }
            }
        };
        self.set_typed(tag, typ, values);
    }

    fn set_typed(&mut self, tag: u16, typ: u16, values: Vec<V>) {
        let values: Vec<V> = if typ == 5 {
            values.into_iter().map(|v| if let V::Int(i) = v { V::Float(i as f64) } else { v }).collect()
        } else {
            values
        };
        let value = match setitem(tag, typ, values) {
            Some(v) => v,
            None => return,
        };
        if let Some(e) = self.entries.iter_mut().find(|e| e.0 == tag) {
            e.2 = value;
        } else {
            self.entries.push((tag, typ, value));
        }
    }

    pub fn set_type(&mut self, tag: u16, typ: u16) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.0 == tag) {
            e.1 = typ;
        }
    }

    pub fn remove(&mut self, tag: u16) {
        self.entries.retain(|e| e.0 != tag);
    }
}

fn guess_type(values: &[V]) -> u16 {
    if values.iter().all(|v| matches!(v, V::Int(_))) {
        let ints: Vec<i128> = values.iter().filter_map(V::as_int).collect();
        if ints.iter().all(|&v| (0..1 << 16).contains(&v)) {
            3
        } else if ints.iter().all(|&v| -(1 << 15) < v && v < 1 << 15) {
            8
        } else if ints.iter().all(|&v| v >= 0) {
            4
        } else {
            9
        }
    } else if values.iter().all(|v| matches!(v, V::Float(_))) {
        12
    } else if values.iter().all(|v| matches!(v, V::Str(_))) {
        2
    } else if values.iter().all(|v| matches!(v, V::Bytes(_))) {
        1
    } else {
        7
    }
}

fn gcd(a: i128, b: i128) -> i128 {
    let (mut a, mut b) = (a.abs(), b.abs());
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

/// `Fraction.limit_denominator(max)` for a reduced fraction `n/d` with `d > 0`.
fn limit_denominator(n: i128, d: i128, max: i128) -> (i128, i128) {
    if d <= max {
        return (n, d);
    }
    let (mut p0, mut q0, mut p1, mut q1) = (0i128, 1i128, 1i128, 0i128);
    let (mut nn, mut dd) = (n, d);
    loop {
        let a = nn.div_euclid(dd);
        let q2 = q0 + a * q1;
        if q2 > max {
            break;
        }
        let (np0, nq0, np1, nq1) = (p1, q1, p0 + a * p1, q2);
        p0 = np0;
        q0 = nq0;
        p1 = np1;
        q1 = nq1;
        let r = nn - a * dd;
        nn = dd;
        dd = r;
        if dd == 0 {
            break;
        }
    }
    let k = (max - q0).div_euclid(q1);
    let (b1n, b1d) = (p0 + k * p1, q0 + k * q1);
    let (b2n, b2d) = (p1, q1);
    // |b2 - n/d| <= |b1 - n/d| picks b2
    let e2 = (b2n * d - n * b2d).abs() * b1d;
    let e1 = (b1n * d - n * b1d).abs() * b2d;
    if e2 <= e1 {
        (b2n, b2d)
    } else {
        (b1n, b1d)
    }
}

/// `Fraction` of a Python float.
fn float_fraction(f: f64) -> Option<(i128, i128)> {
    if !f.is_finite() {
        return None;
    }
    let bits = f.to_bits();
    let sign = if bits >> 63 != 0 { -1i128 } else { 1 };
    let exp = ((bits >> 52) & 0x7ff) as i32;
    let mant = (bits & ((1u64 << 52) - 1)) as i128;
    let (m, e) = if exp == 0 { (mant, -1074) } else { (mant | (1i128 << 52), exp - 1075) };
    if m == 0 {
        return Some((0, 1));
    }
    if e >= 0 {
        if e > 60 {
            return None;
        }
        Some((sign * (m << e), 1))
    } else {
        let sh = (-e).min(120) as u32;
        let d = 1i128 << sh.min(126);
        let g = gcd(m, d);
        Some((sign * m / g, d / g))
    }
}

/// `_limit_rational(val, 2**32 - 1)` for an `IFDRational` or float.
fn limit_rational(v: &V, max: i128) -> Result<(i128, i128)> {
    let (n, d) = match v {
        V::Rat(n, d) => {
            if *d == 0 {
                return Ok((*n as i128, 0));
            }
            let (n, d) = (*n as i128, *d as i128);
            let g = gcd(n, d);
            let (mut n, mut d) = (n / g, d / g);
            if d < 0 {
                n = -n;
                d = -d;
            }
            (n, d)
        }
        V::Float(f) => float_fraction(*f).ok_or_else(|| Error::Value("cannot convert float to rational".into()))?,
        V::Int(i) => (*i, 1),
        _ => return Err(Error::Type("a rational is required".into())),
    };
    let inv = n.abs() > d;
    if inv {
        let (mut a, mut b) = (d, n);
        if b < 0 {
            a = -a;
            b = -b;
        }
        let (p, q) = limit_denominator(a, b, max);
        Ok((q, p))
    } else {
        Ok(limit_denominator(n, d, max))
    }
}

fn struct_error() -> Error {
    Error::Value("struct.error: required argument is not an integer".into())
}

/// `_write_dispatch[typ](*values)`.
fn write_values(typ: u16, values: &[V], le: bool) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let int = |v: &V| -> Result<i128> {
        match v {
            V::Int(i) => Ok(*i),
            _ => Err(struct_error()),
        }
    };
    let range = |v: i128, lo: i128, hi: i128| -> Result<i128> {
        if v < lo || v > hi {
            Err(Error::Value("struct.error: argument out of range".into()))
        } else {
            Ok(v)
        }
    };
    let p16 = |v: u16, out: &mut Vec<u8>| out.extend_from_slice(&if le { v.to_le_bytes() } else { v.to_be_bytes() });
    let p32 = |v: u32, out: &mut Vec<u8>| out.extend_from_slice(&if le { v.to_le_bytes() } else { v.to_be_bytes() });
    let p64 = |v: u64, out: &mut Vec<u8>| out.extend_from_slice(&if le { v.to_le_bytes() } else { v.to_be_bytes() });
    for v in values {
        match typ {
            1 | 7 => match v {
                V::Bytes(b) => out.extend_from_slice(b),
                V::Int(i) if typ == 1 => out.push(range(*i, 0, 255)? as u8),
                V::Int(i) => out.extend_from_slice(i.to_string().as_bytes()),
                V::Rat(n, d) if *d != 0 => {
                    let i = (*n as i128) / (*d as i128);
                    if typ == 1 {
                        out.push(range(i, 0, 255)? as u8)
                    } else {
                        out.extend_from_slice(i.to_string().as_bytes())
                    }
                }
                _ => return Err(Error::Type("bytes-like object is required".into())),
            },
            2 => {
                match v {
                    V::Int(i) => out.extend_from_slice(i.to_string().as_bytes()),
                    V::Bytes(b) => out.extend_from_slice(b),
                    V::Str(s) => out.extend(s.chars().map(|c| if (c as u32) < 128 { c as u8 } else { b'?' })),
                    _ => return Err(Error::Type("expected str".into())),
                }
                out.push(0);
            }
            3 => p16(range(int(v)?, 0, 65535)? as u16, &mut out),
            4 | 13 => p32(range(int(v)?, 0, u32::MAX as i128)? as u32, &mut out),
            6 => out.push(range(int(v)?, -128, 127)? as i8 as u8),
            8 => p16(range(int(v)?, -32768, 32767)? as i16 as u16, &mut out),
            9 => p32(range(int(v)?, i32::MIN as i128, i32::MAX as i128)? as i32 as u32, &mut out),
            16 => p64(range(int(v)?, 0, u64::MAX as i128)? as u64, &mut out),
            11 | 12 => {
                let f = match v {
                    V::Float(f) => *f,
                    V::Int(i) => *i as f64,
                    V::Rat(n, d) => {
                        if *d == 0 {
                            f64::NAN
                        } else {
                            *n as f64 / *d as f64
                        }
                    }
                    _ => return Err(Error::Value("struct.error: required argument is not a float".into())),
                };
                if typ == 11 {
                    p32((f as f32).to_bits(), &mut out)
                } else {
                    p64(f.to_bits(), &mut out)
                }
            }
            5 => {
                let (n, d) = limit_rational(v, u32::MAX as i128)?;
                p32(range(n, 0, u32::MAX as i128)? as u32, &mut out);
                p32(range(d, 0, u32::MAX as i128)? as u32, &mut out);
            }
            10 => {
                let (n, d) = match v {
                    V::Rat(_, 0) => return Err(Error::ZeroDivision("Fraction(n, 0)".into())),
                    V::Rat(n, d) => {
                        let (n, d) = (*n as i128, *d as i128);
                        let g = gcd(n, d);
                        let (mut n, mut d) = (n / g, d / g);
                        if d < 0 {
                            n = -n;
                            d = -d;
                        }
                        (n, d)
                    }
                    other => limit_rational(other, i32::MAX as i128)?,
                };
                let (n, d) = if n.min(d) < i32::MIN as i128 || n.max(d) > i32::MAX as i128 {
                    limit_rational(&V::Rat(n as i64, d as i64), i32::MAX as i128)?
                } else {
                    (n, d)
                };
                p32(range(n, i32::MIN as i128, i32::MAX as i128)? as i32 as u32, &mut out);
                p32(range(d, i32::MIN as i128, i32::MAX as i128)? as i32 as u32, &mut out);
            }
            _ => return Err(Error::Key(format!("{}", typ))),
        }
    }
    Ok(out)
}

/// `ImageFileDirectory_v2.tobytes(offset)` followed by `save`: header, directory, data.
fn ifd_bytes(ifd: &OutIfd, le: bool) -> Result<Vec<u8>> {
    let p16 = |v: u16| if le { v.to_le_bytes() } else { v.to_be_bytes() };
    let p32 = |v: u32| if le { v.to_le_bytes() } else { v.to_be_bytes() };
    let mut out = if le { b"II".to_vec() } else { b"MM".to_vec() };
    out.extend_from_slice(&p16(42));
    out.extend_from_slice(&p32(8));
    let mut entries: Vec<(u16, u16, usize, Vec<u8>, Vec<u8>)> = Vec::new();
    let mut sorted = ifd.entries.clone();
    sorted.sort_by_key(|e| e.0);
    let mut offset = 8 + 2 + sorted.len() * 12 + 4;
    let mut stripoffsets = None;
    for (tag, typ, value) in &sorted {
        if *tag == 273 {
            stripoffsets = Some(entries.len());
        }
        let values = value.items();
        let data = write_values(*typ, &values, le)?;
        let count = if [1, 2, 7].contains(typ) { data.len() } else { values.len() };
        if data.len() <= 4 {
            let mut v = data.clone();
            v.resize(4, 0);
            entries.push((*tag, *typ, count, v, Vec::new()));
        } else {
            entries.push((*tag, *typ, count, p32(offset as u32).to_vec(), data.clone()));
            offset += (data.len() + 1) / 2 * 2;
        }
    }
    if let Some(i) = stripoffsets {
        let (_, typ, _, value, data) = &mut entries[i];
        let typ = *typ;
        if !data.is_empty() {
            let unit = super::ifd::unit_size(typ).unwrap_or(4);
            let probe = Ifd::empty(le);
            let vals: Vec<V> = probe
                .handler(typ, data)
                .into_iter()
                .map(|v| if let V::Int(i) = v { V::Int(i + offset as i128) } else { v })
                .collect();
            let _ = unit;
            *data = write_values(typ, &vals, le)?;
        } else {
            let probe = Ifd::empty(le);
            let v = probe.u32(value) as u64 + offset as u64;
            *value = p32(v as u32).to_vec();
            if v > u32::MAX as u64 {
                return Err(Error::Value("struct.error: argument out of range".into()));
            }
        }
    }
    out.extend_from_slice(&p16(entries.len() as u16));
    for (tag, typ, count, value, _) in &entries {
        out.extend_from_slice(&p16(*tag));
        out.extend_from_slice(&p16(*typ));
        out.extend_from_slice(&p32(*count as u32));
        out.extend_from_slice(value);
    }
    out.extend_from_slice(&p32(0));
    for (_, _, _, _, data) in &entries {
        out.extend_from_slice(data);
        if data.len() & 1 == 1 {
            out.push(0);
        }
    }
    Ok(out)
}

/// Pack one row for the TIFF raw modes.
pub fn pack_row(mode: Mode, rawmode: &str, row: &[u8], w: usize) -> Option<Vec<u8>> {
    match (mode, rawmode) {
        (Mode::YCbCr, "YCbCr") => Some((0..w).flat_map(|k| [row[4 * k], row[4 * k + 1], row[4 * k + 2]]).collect()),
        (Mode::LAB, "LAB") => Some((0..w).flat_map(|k| [row[4 * k], row[4 * k + 1] ^ 128, row[4 * k + 2] ^ 128]).collect()),
        (Mode::I16, "I;16N") | (Mode::I16L, "I;16N") | (Mode::I16, "I;16") => Some(row[..2 * w].to_vec()),
        (Mode::I16B, "I;16N") => Some((0..w).flat_map(|k| [row[2 * k + 1], row[2 * k]]).collect()),
        (Mode::I, "I;32S") => Some(row[..4 * w].to_vec()),
        _ => pack::pack(mode, rawmode, row, w),
    }
}

/// The raw encoder (`RawEncode.c`) with the rows packed into `rawmode`, zero-padded to `stride`.
fn raw_encode(im: &Image, rawmode: &str, stride: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(stride * im.height);
    for y in 0..im.height {
        let row = pack_row(im.mode, rawmode, im.row(y), im.width)
            .ok_or_else(|| Error::Value(format!("No packer found from {} to {}", im.mode.name(), rawmode)))?;
        if row.len() > stride {
            return Err(Error::Io("encoder error -8 when writing image file".into()));
        }
        out.extend_from_slice(&row);
        out.resize(out.len() + (stride - row.len()), 0);
    }
    Ok(out)
}

/// The tags of the TIFF file an image was read from (`im.tag_v2`).
pub fn source_tags(im: &Image) -> Option<Ifd> {
    if im.format != Some("TIFF") {
        return None;
    }
    match im.info_get(TAGS_KEY) {
        Some(InfoValue::Bytes(b)) => Some(deserialize_tags(b)),
        _ => None,
    }
}

/// `TiffImagePlugin._save` for `im.save(fp, "TIFF")` without parameters.
pub fn save(im: &Image) -> Result<Vec<u8>> {
    let (rawmode, big, photo, format, bits, extra) =
        save_info(im.mode).ok_or_else(|| Error::Io(format!("cannot write mode {} as TIFF", im.mode.name())))?;
    let le = !big;
    let compression: String = match im.info_get("compression") {
        None | Some(InfoValue::Int(_)) => "raw".into(),
        Some(InfoValue::Text(t)) => match t.as_str() {
            "tiff_jpeg" => "jpeg".into(),
            "tiff_deflate" => "tiff_adobe_deflate".into(),
            t => t.into(),
        },
        Some(_) => return Err(Error::Type("unsupported compression value".into())),
    };
    let libtiff = compression != "raw";
    let mut ifd = OutIfd::default();
    ifd.set(284, vec![V::Int(1)]);
    ifd.set(256, vec![V::Int(im.width as i128)]);
    ifd.set(257, vec![V::Int(im.height as i128)]);
    let source = source_tags(im);
    // supplied_tags: the tags of the source file, without the EXIF pointer and the sample format
    let mut supplied: Vec<(u16, u16, TagVal)> = Vec::new();
    if let Some(src) = &source {
        let mut tags: Vec<u16> = src.tagdata.iter().map(|t| t.0).collect();
        tags.sort();
        for tag in tags {
            if let Some(v) = src.get(tag) {
                supplied.push((tag, src.tagtype(tag).unwrap(), v));
            }
        }
        let get = |t: u16| supplied.iter().find(|e| e.0 == t).map(|e| e.2.clone());
        if matches!(get(284), Some(TagVal::One(ref v)) if v.eq_int(2)) {
            if let Some(extra) = get(338) {
                let n = extra.items().len() as i128;
                if let Some(e) = supplied.iter_mut().find(|e| e.0 == 277) {
                    if let TagVal::One(V::Int(s)) = e.2 {
                        e.2 = TagVal::One(V::Int(s - n));
                    }
                }
                supplied.retain(|e| e.0 != 338);
            }
        }
        supplied.retain(|e| e.0 != 34665 && e.0 != 339);
        for key in [296u16, 282, 283, 33723, 34377, 700] {
            let Some(v) = src.get(key) else { continue };
            let typ = src.tagtype(key).unwrap();
            if key == 33723 && typ != 1 && typ != 7 {
                supplied.retain(|e| e.0 != key);
                continue;
            }
            let (spec, _, _) = lookup(key);
            let mut values = v.items();
            if spec == 5 {
                values = values.into_iter().map(|v| if let V::Int(i) = v { V::Float(i as f64) } else { v }).collect();
            }
            // `ifd[key] = value` stores with the type of TiffTags, then the type is replaced
            ifd.set_typed(key, spec.max(1), values);
            ifd.set_type(key, typ);
            if let Some(e) = ifd.entries.iter_mut().find(|e| e.0 == key) {
                if let TagVal::Many(items) = &e.2 {
                    // a single value for a tag of length 1 was unpacked by setitem
                    let _ = items;
                }
            }
        }
    }
    if let Some(InfoValue::Bytes(icc)) = im.info_get("icc_profile") {
        if !icc.is_empty() {
            ifd.set(34675, vec![V::Bytes(icc.clone())]);
        }
    }
    if bits != [1] {
        ifd.set(258, bits.iter().map(|&b| V::Int(b)).collect());
        if bits.len() != 1 {
            ifd.set(277, vec![V::Int(bits.len() as i128)]);
        }
    }
    if let Some(e) = extra {
        ifd.set(338, vec![V::Int(e)]);
    }
    if format != 1 {
        ifd.set(339, vec![V::Int(format)]);
    }
    if !ifd.contains(262) {
        ifd.set(262, vec![V::Int(photo)]);
    }
    if matches!(im.mode, Mode::P | Mode::PA) {
        let pal = im.palette.as_ref().ok_or_else(|| Error::Value("no palette".into()))?;
        let mut cm = Vec::with_capacity(768);
        for c in 0..3 {
            for i in 0..pal.size {
                cm.push(V::Int(pal.colors[4 * i + c] as i128 * 256));
            }
            for _ in pal.size..256 {
                cm.push(V::Int(0));
            }
        }
        ifd.set(320, cm);
    }
    let (w, h) = (im.width, im.height);
    let stride = bits.len() * ((w * bits[0] as usize + 7) / 8);
    let rows_per_strip = if libtiff {
        let r = if stride == 0 { 1 } else { (65536 / stride).min(h) };
        let r = if compression == "jpeg" { ((r + 7) / 8 * 8).min(h) } else { r };
        r.max(1)
    } else {
        h.max(1)
    };
    ifd.set(278, vec![V::Int(rows_per_strip as i128)]);
    let strip_byte_counts = if stride == 0 { 1 } else { stride * rows_per_strip };
    let strips = (h + rows_per_strip - 1) / rows_per_strip;
    let mut counts: Vec<V> = vec![V::Int(strip_byte_counts as i128); strips.saturating_sub(1)];
    counts.push(V::Int((stride * h) as i128 - (strip_byte_counts * (strips.saturating_sub(1))) as i128));
    ifd.set(279, counts);
    ifd.set(273, (0..strips).map(|k| V::Int((k * strip_byte_counts) as i128)).collect());
    ifd.set(259, vec![V::Int(super::compression_code(&compression).unwrap_or(1) as i128)]);
    if im.mode == Mode::YCbCr {
        if !ifd.contains(530) {
            ifd.set(530, vec![V::Int(1), V::Int(1)]);
        }
        if !ifd.contains(532) {
            ifd.set(532, [0, 255, 128, 255, 128, 255].iter().map(|&v| V::Int(v)).collect());
        }
    }
    if libtiff {
        return super::libtiff_write::save(im, &ifd, &supplied, &compression, rawmode, bits);
    }
    for tag in [322u16, 323, 324, 325] {
        ifd.remove(tag);
    }
    let mut out = ifd_bytes(&ifd, le)?;
    out.extend_from_slice(&raw_encode(im, rawmode, stride)?);
    Ok(out)
}
