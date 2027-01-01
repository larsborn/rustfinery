//! The libtiff encoder of Pillow (`TiffDecode.c` `ImagingLibTiffEncode`, `encode.c`
//! `PyImaging_LibTiffEncoderNew`) with the parts of libtiff it drives: `TIFFSetField` for the tags
//! Pillow passes, the strip encoders and the directory writer (`tif_dirwrite.c`).

use super::super::Image;
use super::ifd::{lookup, TagVal, V};
use super::write::{pack_row, OutIfd};
use crate::error::{Error, Result};
use std::collections::BTreeMap;

/// A value in `atts` as Pillow hands it to the encoder.
#[derive(Clone, Debug)]
enum A {
    Int(i128),
    Float(f64),
    Bytes(Vec<u8>),
    Tuple(Vec<V>),
}

fn pending(m: impl Into<String>) -> Error {
    Error::NotImplemented(m.into())
}

/// The directory that libtiff writes.
#[derive(Default)]
struct WDir {
    width: Option<u32>,
    length: Option<u32>,
    xres: Option<f32>,
    yres: Option<f32>,
    bps: Option<u16>,
    compression: Option<u16>,
    photometric: Option<u16>,
    fillorder: Option<u16>,
    orientation: Option<u16>,
    spp: Option<u16>,
    rowsperstrip: Option<u32>,
    planar: Option<u16>,
    resunit: Option<u16>,
    colormap: Option<Vec<u16>>,
    extrasamples: Option<Vec<u16>>,
    sampleformat: Option<u16>,
    ycbcr_sub: Option<(u16, u16)>,
    refbw: Option<[f32; 6]>,
    predictor: Option<u16>,
    /// Custom values in the order they were set: tag, type, raw little-endian bytes, count.
    custom: Vec<(u16, u16, Vec<u8>, u32)>,
}

/// `DoubleToRational` of `tif_dirwrite.c`.
fn double_to_rational(value: f64) -> (u32, u32) {
    if !(value >= 0.0) {
        return (0, 0);
    }
    if value > 0xFFFF_FFFFu32 as f64 {
        return (0xFFFF_FFFF, 0);
    }
    if value == (value as u32) as f64 {
        return (value as u32, 1);
    }
    if value < 1.0 / 0xFFFF_FFFFu32 as f64 {
        return (0, 0xFFFF_FFFF);
    }
    let (n1, d1) = euclid(value, false, false);
    let (n2, d2) = euclid(value, false, true);
    let diff1 = (value - n1 as f64 / d1 as f64).abs();
    let diff2 = (value - n2 as f64 / d2 as f64).abs();
    if diff1 < diff2 {
        (n1 as u32, d1 as u32)
    } else {
        (n2 as u32, d2 as u32)
    }
}

/// `ToRationalEuclideanGCD`.
fn euclid(value: f64, signed: bool, small: bool) -> (u64, u64) {
    let mut num_sum: [u64; 3] = [0, 1, 0];
    let mut denom_sum: [u64; 3] = [1, 0, 0];
    let n_max: u64 = if small { (2147483647 - 1) / 2 } else { (9223372036854775807 - 1) / 2 };
    let f_max = n_max as f64;
    let max_denom: u64 = if signed { 2147483647 } else { 0xFFFF_FFFF };
    let return_limit = max_denom;
    let mut value = value;
    let mut big_denom: u64 = 1;
    while value != value.floor() && value < f_max && big_denom < n_max {
        big_denom <<= 1;
        value *= 2.0;
    }
    let mut big_num = value as u64;
    let mut i = 0;
    while i < 64 {
        if big_denom == 0 {
            break;
        }
        let val = big_num / big_denom;
        let aux0 = big_num;
        big_num = big_denom;
        big_denom = aux0 % big_denom;
        let mut aux = val;
        if denom_sum[1].wrapping_mul(val).wrapping_add(denom_sum[0]) >= max_denom {
            aux = (max_denom - denom_sum[0]) / denom_sum[1];
            if aux * 2 >= val || denom_sum[1] >= max_denom {
                i = 64 + 1;
            } else {
                break;
            }
        }
        num_sum[2] = aux.wrapping_mul(num_sum[1]).wrapping_add(num_sum[0]);
        num_sum[0] = num_sum[1];
        num_sum[1] = num_sum[2];
        denom_sum[2] = aux.wrapping_mul(denom_sum[1]).wrapping_add(denom_sum[0]);
        denom_sum[0] = denom_sum[1];
        denom_sum[1] = denom_sum[2];
        i += 1;
    }
    while num_sum[1] > return_limit || denom_sum[1] > return_limit {
        num_sum[1] /= 2;
        denom_sum[1] /= 2;
    }
    (num_sum[1], denom_sum[1])
}

fn as_int(a: &A) -> Option<i128> {
    match a {
        A::Int(i) => Some(*i),
        _ => None,
    }
}

/// `TIFFSetField` for the tags that Pillow passes, in the form `PyImaging_LibTiffEncoderNew`
/// passes them.
fn set_field(d: &mut WDir, tag: u16, value: &A, types: &BTreeMap<u16, u16>) -> Result<()> {
    let int = || as_int(value).map(|v| v as u32).ok_or_else(|| pending(format!("TIFF tag {} with a value of this type", tag)));
    match tag {
        256 => d.width = Some(int()?),
        257 => d.length = Some(int()?),
        258 => d.bps = Some(int()? as u16),
        259 => d.compression = Some(int()? as u16),
        262 => d.photometric = Some(int()? as u16),
        266 => {
            let v = int()? as u16;
            if v == 1 || v == 2 {
                d.fillorder = Some(v);
            }
        }
        274 => {
            let v = int()? as u16;
            if (1..=8).contains(&v) {
                d.orientation = Some(v);
            }
        }
        277 => d.spp = Some(int()? as u16),
        278 => d.rowsperstrip = Some(int()?),
        284 => d.planar = Some(int()? as u16),
        296 => d.resunit = Some(int()? as u16),
        282 | 283 => {
            let f = match value {
                A::Float(f) => *f as f32,
                A::Int(i) => *i as u32 as f32,
                _ => return Err(pending("a resolution of this type")),
            };
            if tag == 282 {
                d.xres = Some(f);
            } else {
                d.yres = Some(f);
            }
        }
        339 => d.sampleformat = Some(int()? as u16),
        317 => {
            if !matches!(d.compression, Some(5) | Some(8) | Some(32946)) {
                return Err(pending("a predictor with a codec that does not use one"));
            }
            d.predictor = Some(int()? as u16);
        }
        320 => {
            let A::Tuple(items) = value else { return Err(pending("a colour map of this type")) };
            let bps = d.bps.unwrap_or(1) as usize;
            let n = 1usize << bps;
            if items.len() != 3 * n {
                return Err(Error::Value("Tag value does not match libtiff field definition".into()));
            }
            d.colormap = Some(items.iter().map(|v| v.as_int().unwrap_or(0) as u16).collect());
        }
        338 => {
            let A::Tuple(items) = value else { return Err(pending("extra samples of this type")) };
            // the values are passed as 32-bit integers but read as 16-bit ones
            let words: Vec<u16> = items.iter().flat_map(|v| {
                let x = v.as_int().unwrap_or(0) as u32;
                [x as u16, (x >> 16) as u16]
            }).collect();
            let n = items.len();
            d.extrasamples = Some(words[..n].to_vec());
        }
        530 => {
            let A::Tuple(items) = value else { return Err(pending("YCbCr subsampling of this type")) };
            if items.len() != 2 {
                return Err(Error::Value("Tag value does not match libtiff field definition".into()));
            }
            d.ycbcr_sub = Some((items[0].as_int().unwrap_or(0) as u16, items[1].as_int().unwrap_or(0) as u16));
        }
        532 => {
            let A::Tuple(items) = value else { return Err(pending("ReferenceBlackWhite of this type")) };
            if items.len() != 6 {
                return Err(pending("ReferenceBlackWhite with another count"));
            }
            let mut r = [0f32; 6];
            for (k, v) in items.iter().enumerate() {
                r[k] = v.num().unwrap_or(0.0) as f32;
            }
            d.refbw = Some(r);
        }
        270 | 271 | 272 | 285 | 305 | 306 | 315 | 316 | 33432 => {
            let A::Bytes(b) = value else { return Err(pending("an ASCII tag of this type")) };
            let s: Vec<u8> = b.iter().take_while(|&&c| c != 0).cloned().collect();
            let mut raw = s.clone();
            raw.push(0);
            let count = raw.len() as u32;
            d.custom.retain(|c| c.0 != tag);
            d.custom.push((tag, 2, raw, count));
        }
        34675 | 33723 | 700 | 34377 => {
            let A::Bytes(b) = value else { return Err(Error::Value("Incorrect tag value type".into())) };
            let typ = match tag {
                34675 | 33723 => 7,
                _ => 1,
            };
            let _ = types;
            d.custom.retain(|c| c.0 != tag);
            d.custom.push((tag, typ, b.clone(), b.len() as u32));
        }
        _ => return Err(pending(format!("TIFF written by libtiff with tag {}", tag))),
    }
    Ok(())
}

/// A directory entry being written: tag, type, count, inline or out-of-line bytes.
struct DirWriter {
    le: bool,
    entries: Vec<(u16, u16, u32, Vec<u8>)>,
}

impl DirWriter {
    fn add(&mut self, tag: u16, typ: u16, count: u32, data: Vec<u8>) {
        let pos = self.entries.iter().position(|e| e.0 > tag).unwrap_or(self.entries.len());
        self.entries.insert(pos, (tag, typ, count, data));
    }

    fn p16(&self, v: u16) -> [u8; 2] {
        if self.le {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }
    }

    fn p32(&self, v: u32) -> [u8; 4] {
        if self.le {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }
    }

    fn short(&mut self, tag: u16, v: u16) {
        let d = self.p16(v).to_vec();
        self.add(tag, 3, 1, d);
    }

    fn short_array(&mut self, tag: u16, vals: &[u16]) {
        let d: Vec<u8> = vals.iter().flat_map(|&v| self.p16(v)).collect();
        self.add(tag, 3, vals.len() as u32, d);
    }

    fn short_long(&mut self, tag: u16, v: u32) {
        if v <= 0xFFFF {
            self.short(tag, v as u16);
        } else {
            let d = self.p32(v).to_vec();
            self.add(tag, 4, 1, d);
        }
    }

    fn long_array(&mut self, tag: u16, vals: &[u64]) {
        let d: Vec<u8> = vals.iter().flat_map(|&v| self.p32(v as u32)).collect();
        self.add(tag, 4, vals.len() as u32, d);
    }

    fn rational(&mut self, tag: u16, v: f64) -> Result<()> {
        if v < 0.0 || v.is_nan() {
            return Err(Error::Io("encoder error -2 when writing image file".into()));
        }
        let (n, dd) = double_to_rational(v);
        let mut d = self.p32(n).to_vec();
        d.extend_from_slice(&self.p32(dd));
        self.add(tag, 5, 1, d);
        Ok(())
    }

    fn rational_array(&mut self, tag: u16, vals: &[f32]) {
        let mut d = Vec::new();
        for &v in vals {
            let (n, dd) = double_to_rational(v as f64);
            d.extend_from_slice(&self.p32(n));
            d.extend_from_slice(&self.p32(dd));
        }
        self.add(tag, 5, vals.len() as u32, d);
    }
}

/// Encode the strips of the image.
fn encode_strips(im: &Image, d: &WDir, rawmode: &str) -> Result<Vec<Vec<u8>>> {
    let h = im.height;
    let rps = d.rowsperstrip.unwrap_or(u32::MAX).min(h as u32).max(1) as usize;
    let comp = d.compression.unwrap_or(1);
    let bps = d.bps.unwrap_or(1) as usize;
    let spp = d.spp.unwrap_or(1) as usize;
    let rows: Vec<Vec<u8>> = (0..h)
        .map(|y| pack_row(im.mode, rawmode, im.row(y), im.width).ok_or_else(|| Error::Value(format!("No packer found from {} to {}", im.mode.name(), rawmode))))
        .collect::<Result<_>>()?;
    let scanline = (im.width * bps * spp + 7) / 8;
    if scanline > rows.first().map(|r| r.len()).unwrap_or(0).max(scanline) {
        return Err(Error::Io("encoder error -8 when writing image file".into()));
    }
    let reverse = d.fillorder == Some(2);
    let strip_size = scanline * rps;
    let mut strips = Vec::new();
    for chunk in rows.chunks(rps) {
        let mut rowdata: Vec<Vec<u8>> = chunk.iter().map(|r| r[..scanline.min(r.len())].to_vec()).collect();
        if let Some(p) = d.predictor {
            if p != 1 {
                super::predict::check(p, bps as u16, d.sampleformat.unwrap_or(1)).map_err(|_| Error::Io("encoder error -2 when writing image file".into()))?;
                let stride = if d.planar.unwrap_or(1) == 1 { spp } else { 1 };
                rowdata = rowdata
                    .iter()
                    .map(|r| super::predict::encode_row(p, bps, stride, false, r))
                    .collect::<std::result::Result<_, _>>()
                    .map_err(|_| Error::Io("encoder error -2 when writing image file".into()))?;
            }
        }
        let flat: Vec<u8> = rowdata.concat();
        let mut out = match comp {
            1 => flat,
            5 => super::lzw::encode(&flat),
            8 | 32946 => zip_encode(&flat, scanline, strip_size)?,
            32773 => {
                let mut o = Vec::new();
                for r in &rowdata {
                    super::packbits::encode_row(r, &mut o);
                }
                o
            }
            2 | 3 | 4 | 32771 => {
                let mut p = super::fax::Params::new(comp, im.width);
                p.fill_order = d.fillorder.unwrap_or(1);
                p.y_resolution = d.yres.unwrap_or(0.0);
                p.resolution_unit = d.resunit.unwrap_or(2);
                let o = super::fax::encode(&p, &flat, scanline).map_err(|_| Error::Io("encoder error -2 when writing image file".into()))?;
                strips.push(o);
                continue;
            }
            c => return Err(pending(format!("encoding TIFF compression {}", c))),
        };
        if reverse {
            out.iter_mut().for_each(|b| *b = b.reverse_bits());
        }
        strips.push(out);
    }
    Ok(strips)
}

/// `ZIPEncode` with zlib-ng's deflate at the default level, fed one scanline at a time into a
/// raw buffer of `bufsize` bytes like `TIFFWriteScanline` does.
fn zip_encode(data: &[u8], scanline: usize, strip_size: usize) -> Result<Vec<u8>> {
    let mut bufsize = strip_size + strip_size / 10;
    if bufsize < 8 * 1024 {
        bufsize = 8 * 1024;
    }
    let chunks = super::super::zlibng::compress_chunked(-1, 8, 0, data, scanline.max(1), bufsize)
        .ok_or_else(|| Error::Io("encoder error -2 when writing image file".into()))?;
    Ok(chunks.concat())
}

/// Save with libtiff: `ifd` holds what `_save` put into its directory, `supplied` the tags of
/// the source file.
pub fn save(im: &Image, ifd: &OutIfd, supplied: &[(u16, u16, TagVal)], compression: &str, rawmode: &str, bits: &[i128]) -> Result<Vec<u8>> {
    if compression == "jpeg" || compression == "tiff_jpeg" {
        return Err(pending("TIFF written by libtiff with JPEG compression"));
    }
    let blocklist = [322u16, 323, 324, 325, 255, 279, 273, 301, 330];
    let mut atts: BTreeMap<u16, A> = BTreeMap::new();
    let mut types: BTreeMap<u16, u16> = BTreeMap::new();
    atts.insert(258, A::Int(bits[0]));
    let to_a = |v: &TagVal| -> A {
        match v {
            TagVal::One(V::Int(i)) => A::Int(*i),
            TagVal::One(V::Float(f)) => A::Float(*f),
            TagVal::One(V::Rat(n, d)) => A::Float(if *d == 0 { f64::NAN } else { *n as f64 / *d as f64 }),
            TagVal::One(V::Bytes(b)) => A::Bytes(b.clone()),
            TagVal::One(V::Str(s)) => {
                let mut b: Vec<u8> = s.chars().map(|c| if (c as u32) < 128 { c as u8 } else { b'?' }).collect();
                b.push(0);
                A::Bytes(b)
            }
            TagVal::Many(items) => A::Tuple(items.clone()),
        }
    };
    let mut sorted_ifd = ifd.entries.clone();
    sorted_ifd.sort_by_key(|e| e.0);
    for (tag, typ, value) in sorted_ifd.iter().map(|e| (e.0, e.1, &e.2)).chain(supplied.iter().map(|e| (e.0, e.1, &e.2))) {
        if !super::tags::LIBTIFF_CORE.contains(&tag) {
            if let Some(t) = ifd.get(tag).map(|e| e.1) {
                types.insert(tag, t);
            } else {
                let (t, _, _) = lookup(tag);
                if t != 0 {
                    types.insert(tag, t);
                }
            }
        }
        let _ = typ;
        if !atts.contains_key(&tag) && !blocklist.contains(&tag) {
            atts.insert(tag, to_a(value));
        }
    }
    if let Some(A::Tuple(items)) = atts.get(&339) {
        if items.len() == 1 {
            let v = items[0].as_int().unwrap_or(1);
            atts.insert(339, A::Int(v));
        }
    }
    // _validate_tags
    if let Some(A::Tuple(cm)) = atts.get(&320) {
        let bps = as_int(atts.get(&258).unwrap()).unwrap_or(1);
        let expected = (1i128 << bps) * 3;
        if cm.len() as i128 != expected {
            return Err(Error::Value(format!("Requiring {} items for Colormap", expected)));
        }
    }
    let mut d = WDir::default();
    for (tag, value) in &atts {
        set_field(&mut d, *tag, value, &types)?;
    }
    if d.width.is_none() && d.length.is_none() {
        return Err(Error::Io("encoder error -2 when writing image file".into()));
    }
    // libtiff expects the samples in native order
    let rawmode = if matches!(im.mode, super::super::Mode::I16 | super::super::Mode::I16B | super::super::Mode::I16L) { "I;16N" } else { rawmode };
    let strips = encode_strips(im, &d, rawmode)?;
    // file: header, strips, directory
    let le = true;
    let mut out = b"II\x2a\x00\0\0\0\0".to_vec();
    let mut offsets = Vec::new();
    let mut counts = Vec::new();
    for s in &strips {
        offsets.push(out.len() as u64);
        counts.push(s.len() as u64);
        out.extend_from_slice(s);
    }
    let mut w = DirWriter { le, entries: Vec::new() };
    // the order of the out-of-line data follows the order in which libtiff processes the fields
    let mut order: Vec<u16> = Vec::new();
    macro_rules! note {
        ($t:expr) => {
            order.push($t)
        };
    }
    if d.width.is_some() || d.length.is_some() {
        w.short_long(256, d.width.unwrap_or(0));
        w.short_long(257, d.length.unwrap_or(0));
        note!(256);
        note!(257);
    }
    if d.xres.is_some() || d.yres.is_some() {
        w.rational(282, d.xres.unwrap_or(0.0) as f64)?;
        w.rational(283, d.yres.unwrap_or(0.0) as f64)?;
        note!(282);
        note!(283);
    }
    let spp = d.spp.unwrap_or(1);
    if let Some(b) = d.bps {
        w.short_array(258, &vec![b; spp as usize]);
        note!(258);
    }
    if let Some(c) = d.compression {
        w.short(259, c);
    }
    if let Some(p) = d.photometric {
        w.short(262, p);
    }
    if let Some(f) = d.fillorder {
        w.short(266, f);
    }
    if let Some(o) = d.orientation {
        w.short(274, o);
    }
    if let Some(s) = d.spp {
        w.short(277, s);
    }
    w.short_long(278, d.rowsperstrip.unwrap_or(u32::MAX));
    if let Some(p) = d.planar {
        w.short(284, p);
    }
    if let Some(r) = d.resunit {
        w.short(296, r);
    }
    w.long_array(279, &counts);
    note!(279);
    w.long_array(273, &offsets);
    note!(273);
    if let Some(cm) = &d.colormap {
        w.short_array(320, cm);
        note!(320);
    }
    if let Some(e) = &d.extrasamples {
        if !e.is_empty() {
            w.short_array(338, e);
            note!(338);
        }
    }
    if let Some(f) = d.sampleformat {
        w.short_array(339, &vec![f; spp as usize]);
        note!(339);
    }
    if let Some((a, b)) = d.ycbcr_sub {
        w.short_array(530, &[a, b]);
        note!(530);
    }
    if let Some(r) = &d.refbw {
        w.rational_array(532, r);
        note!(532);
    }
    if let Some(p) = d.predictor {
        w.short(317, p);
        note!(317);
    }
    for (tag, typ, raw, count) in &d.custom {
        w.add(*tag, *typ, *count, raw.clone());
        note!(*tag);
    }
    // directory at an even offset after the data, out-of-line values after it
    if out.len() & 1 == 1 {
        out.push(0);
    }
    let diroff = out.len();
    out[4..8].copy_from_slice(&(diroff as u32).to_le_bytes());
    let n = w.entries.len();
    let mut dataoff = diroff + 2 + 12 * n + 4;
    if dataoff & 1 == 1 {
        dataoff += 1;
    }
    let mut placed: BTreeMap<u16, usize> = BTreeMap::new();
    let mut blob = Vec::new();
    for tag in &order {
        let Some(e) = w.entries.iter().find(|e| e.0 == *tag) else { continue };
        if e.3.len() > 4 && !placed.contains_key(tag) {
            placed.insert(*tag, dataoff + blob.len());
            blob.extend_from_slice(&e.3);
            if blob.len() & 1 == 1 {
                blob.push(0);
            }
        }
    }
    out.extend_from_slice(&(n as u16).to_le_bytes());
    for (tag, typ, count, data) in &w.entries {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&typ.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        if data.len() <= 4 {
            let mut v = data.clone();
            v.resize(4, 0);
            out.extend_from_slice(&v);
        } else {
            out.extend_from_slice(&(placed[tag] as u32).to_le_bytes());
        }
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    if out.len() < dataoff {
        out.resize(dataoff, 0);
    }
    out.extend_from_slice(&blob);
    // the last item is not padded in the file
    if let Some(last) = order.iter().rev().find(|t| placed.contains_key(t)) {
        let e = w.entries.iter().find(|e| e.0 == *last).unwrap();
        if e.3.len() & 1 == 1 && placed[last] + e.3.len() + 1 == out.len() {
            out.pop();
        }
    }
    Ok(out)
}
