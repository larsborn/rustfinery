//! JPEG (and MPO) reading and writing with results identical to Pillow 13.0.0 built with
//! libjpeg-turbo 3.2.0 (the oracle's build on Windows x86-64).
//!
//! - [`accept`] is `JpegImagePlugin._accept`.
//! - [`open`] is `JpegImagePlugin.jpeg_factory` (the Python marker parser of
//!   `JpegImageFile._open`, the EXIF resolution lookup and the MPO detection); its loader runs
//!   `ImageFile.load` with Pillow's JPEG decoder (`JpegDecode.c` driving libjpeg-turbo, ported in
//!   `dec.rs`).
//! - [`decode`] is `Image.open(BytesIO(data))` followed by `load()`.
//! - [`encode`] is `image.save(out, "JPEG")` with default parameters, [`encode_mpo`] is
//!   `image.save(out, "MPO")` (identical for a single frame).
//!
//! All decoding processes that this libjpeg-turbo build supports are ported: baseline and
//! extended Huffman, progressive Huffman, sequential and progressive arithmetic coding, lossless
//! (SOF3, 8-bit), restart markers, block smoothing of incomplete progressive data, all integral
//! upsampling ratios, and the error behaviour on truncated and corrupt data (including the
//! dependence on Pillow's 64 KiB read blocks). The inverse DCT follows the AVX2 code that Pillow
//! executes on x86-64 (`idct.rs`), which differs from `jidctint.c` for corrupt coefficients.
//! `Error::NotImplemented` remains only for combinations that Pillow cannot reach without an
//! error first (Python and libjpeg disagreeing on the frame size; RGB-to-gray conversion).

mod dec;
mod enc;
mod idct;
mod tiff;

use super::open::{bomb_check, Opened, PyErr, PyResult};
use super::{Image, InfoValue, Mode};
use crate::error::{Error, Result};

pub use enc::{encode, encode_mpo, encode_with};

/// `JpegImagePlugin._accept`.
pub fn accept(prefix: &[u8]) -> bool {
    prefix.starts_with(b"\xff\xd8\xff")
}

/// The state of `JpegImageFile` after `_open` (and `jpeg_factory`).
#[derive(Clone, Debug)]
pub struct Header {
    pub mode: Mode,
    pub width: usize,
    pub height: usize,
    /// `image.format`: `JPEG` or `MPO`.
    pub format: &'static str,
    pub info: Vec<(String, InfoValue)>,
    /// Whether a start-of-scan marker was found (`self.tile` is set).
    pub has_tile: bool,
}

fn info_set(info: &mut Vec<(String, InfoValue)>, key: &str, value: InfoValue) {
    if let Some(e) = info.iter_mut().find(|(k, _)| k == key) {
        e.1 = value;
    } else {
        info.push((key.to_string(), value));
    }
}

fn info_get<'a>(info: &'a [(String, InfoValue)], key: &str) -> Option<&'a InfoValue> {
    info.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn i16be(s: &[u8], o: usize) -> PyResult<usize> {
    if s.len() < o + 2 {
        return Err(PyErr::Struct);
    }
    Ok(((s[o] as usize) << 8) | s[o + 1] as usize)
}

fn i32be(s: &[u8], o: usize) -> Option<u32> {
    if s.len() < o + 4 {
        return None;
    }
    Some(u32::from_be_bytes([s[o], s[o + 1], s[o + 2], s[o + 3]]))
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn read(&mut self, n: usize) -> &'a [u8] {
        let start = self.pos.min(self.data.len());
        let end = start.saturating_add(n).min(self.data.len());
        self.pos = end;
        &self.data[start..end]
    }

    /// `ImageFile._safe_read`.
    fn safe_read(&mut self, n: i64) -> PyResult<&'a [u8]> {
        if n <= 0 {
            return Ok(&[]);
        }
        let s = self.read(n as usize);
        if (s.len() as i64) < n {
            return Err(PyErr::Os("Truncated File Read".into()));
        }
        Ok(s)
    }

    /// `n = i16(self.fp.read(2)) - 2`
    fn length(&mut self) -> PyResult<i64> {
        let b = self.read(2);
        Ok(i16be(b, 0)? as i64 - 2)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Handler {
    None,
    Skip,
    App,
    Com,
    Sof,
    Dqt,
}

fn marker_handler(m: usize) -> Option<Handler> {
    Some(match m {
        0xffc0..=0xffc3 | 0xffc5..=0xffc7 | 0xffc9..=0xffcb | 0xffcd..=0xffcf | 0xffde => Handler::Sof,
        0xffc4 | 0xffcc | 0xffda | 0xffdc | 0xffdd | 0xffdf => Handler::Skip,
        0xffc8 | 0xffd0..=0xffd9 | 0xfff0..=0xfffd => Handler::None,
        0xffdb => Handler::Dqt,
        0xffe0..=0xffef => Handler::App,
        0xfffe => Handler::Com,
        _ => return None,
    })
}

/// `JpegImageFile._open` (without the MPO check).
pub fn parse_header(data: &[u8]) -> PyResult<Header> {
    let mut fp = Reader { data, pos: 0 };
    let s3 = fp.read(3);
    if !accept(s3) {
        return Err(PyErr::Syntax("not a JPEG file".into()));
    }
    let mut info: Vec<(String, InfoValue)> = Vec::new();
    let mut applist: Vec<(String, Vec<u8>)> = Vec::new();
    let mut icclist: Vec<Vec<u8>> = Vec::new();
    let mut mode: Option<Mode> = None;
    let mut size = (0usize, 0usize);
    let mut has_tile = false;
    let mut s: Vec<u8> = vec![0xff];
    while !s.is_empty() {
        let i;
        if s[0] == 0xff {
            s.extend_from_slice(fp.read(1));
            if s.len() < 2 {
                break;
            }
            i = ((s[0] as usize) << 8) | s[1] as usize;
        } else {
            s = fp.read(1).to_vec();
            continue;
        }
        if let Some(h) = marker_handler(i) {
            match h {
                Handler::None => {}
                Handler::Skip => {
                    let n = fp.length()?;
                    fp.safe_read(n)?;
                }
                Handler::App => {
                    let n = fp.length()?;
                    let seg = fp.safe_read(n)?;
                    let app = format!("APP{}", i & 15);
                    applist.push((app, seg.to_vec()));
                    app_marker(&mut info, &mut icclist, i, seg, fp.pos as i64 - n)?;
                }
                Handler::Com => {
                    let n = fp.length()?;
                    let seg = fp.safe_read(n)?;
                    info_set(&mut info, "comment", InfoValue::Bytes(seg.to_vec()));
                    applist.push(("COM".into(), seg.to_vec()));
                }
                Handler::Sof => {
                    let n = fp.length()?;
                    let seg = fp.safe_read(n)?;
                    size = (i16be(seg, 3)?, i16be(seg, 1)?);
                    let bits = seg[0];
                    if bits != 8 {
                        return Err(PyErr::Syntax(format!("cannot handle {}-bit layers", bits)));
                    }
                    let layers = match seg.get(5) {
                        Some(&l) => l,
                        None => return Err(PyErr::Index),
                    };
                    mode = Some(match layers {
                        1 => Mode::L,
                        3 => Mode::RGB,
                        4 => Mode::CMYK,
                        _ => return Err(PyErr::Syntax(format!("cannot handle {}-layer images", layers))),
                    });
                    if matches!(i, 0xffc2 | 0xffc6 | 0xffca | 0xffce) {
                        info_set(&mut info, "progressive", InfoValue::Int(1));
                        info_set(&mut info, "progression", InfoValue::Int(1));
                    }
                    if !icclist.is_empty() {
                        icclist.sort();
                        let first = &icclist[0];
                        if first.len() <= 13 {
                            return Err(PyErr::Index);
                        }
                        if first[13] as usize == icclist.len() {
                            let mut p = Vec::new();
                            for e in &icclist {
                                p.extend_from_slice(&e[14.min(e.len())..]);
                            }
                            info_set(&mut info, "icc_profile", InfoValue::Bytes(p));
                        } else {
                            // icc_profile = None (wrong number of fragments)
                            mark_none(&mut info, "icc_profile");
                        }
                        icclist.clear();
                    }
                }
                Handler::Dqt => {
                    let n = fp.length()?;
                    let mut seg = fp.safe_read(n)?;
                    while !seg.is_empty() {
                        let v = seg[0];
                        let precision = if v / 16 == 0 { 1 } else { 2 };
                        let qt_length = 1 + precision * 64;
                        if seg.len() < qt_length {
                            return Err(PyErr::Syntax("bad quantization table marker".into()));
                        }
                        seg = &seg[qt_length..];
                    }
                }
            }
            if i == 0xffda {
                has_tile = true;
                break;
            }
            s = fp.read(1).to_vec();
        } else if i == 0 || i == 0xffff {
            s = vec![0xff];
        } else if i == 0xff00 {
            s = fp.read(1).to_vec();
        } else {
            return Err(PyErr::Syntax("no marker found".into()));
        }
    }
    read_dpi_from_exif(&mut info)?;
    let mode = match mode {
        Some(m) if size.0 > 0 && size.1 > 0 => m,
        _ => return Err(PyErr::Syntax("not identified by this driver".into())),
    };
    let mut header = Header { mode, width: size.0, height: size.1, format: "JPEG", info, has_tile };
    mpo_check(&mut header, &applist)?;
    Ok(header)
}

/// Placeholder key marking a Python `None` value; removed before the info reaches an image.
const NONE_MARK: &str = "\u{0}none";

fn mark_none(info: &mut Vec<(String, InfoValue)>, key: &str) {
    info_set(info, key, InfoValue::Text(NONE_MARK.into()));
}

fn app_marker(
    info: &mut Vec<(String, InfoValue)>,
    icclist: &mut Vec<Vec<u8>>,
    marker: usize,
    s: &[u8],
    data_start: i64,
) -> PyResult<()> {
    if marker == 0xffe0 && s.starts_with(b"JFIF") {
        let version = i16be(s, 5)?;
        info_set(info, "jfif", InfoValue::Int(version as i64));
        info_set(info, "jfif_version", InfoValue::Pair((version / 256) as f64, (version % 256) as f64));
        if s.len() >= 12 {
            let unit = s[7];
            let d = (i16be(s, 8)? as f64, i16be(s, 10)? as f64);
            if unit == 1 {
                info_set(info, "dpi", InfoValue::Pair(d.0, d.1));
            } else if unit == 2 {
                info_set(info, "dpi", InfoValue::Pair(d.0 * 2.54, d.1 * 2.54));
            }
            info_set(info, "jfif_unit", InfoValue::Int(unit as i64));
            info_set(info, "jfif_density", InfoValue::Pair(d.0, d.1));
        }
    } else if marker == 0xffe1 && s.starts_with(b"Exif\0\0") {
        match info_get(info, "exif") {
            Some(InfoValue::Bytes(old)) => {
                let mut v = old.clone();
                v.extend_from_slice(&s[6..]);
                info_set(info, "exif", InfoValue::Bytes(v));
            }
            _ => info_set(info, "exif", InfoValue::Bytes(s.to_vec())),
        }
    } else if marker == 0xffe1 && s.starts_with(b"http://ns.adobe.com/xap/1.0/\x00") {
        let pos = s.iter().position(|&b| b == 0).unwrap();
        info_set(info, "xmp", InfoValue::Bytes(s[pos + 1..].to_vec()));
    } else if marker == 0xffe2 && s.starts_with(b"FPXR\0") {
        info_set(info, "flashpix", InfoValue::Bytes(s.to_vec()));
    } else if marker == 0xffe2 && s.starts_with(b"ICC_PROFILE\0") {
        icclist.push(s.to_vec());
    } else if marker == 0xffed && s.starts_with(b"Photoshop 3.0\x00") {
        // `info["photoshop"]` is a dict and not kept; only the exceptions of the parser matter
        let mut offset = 14usize;
        while s.len() >= offset + 4 && &s[offset..offset + 4] == b"8BIM" {
            offset += 4;
            if s.len() < offset + 2 {
                break; // struct.error
            }
            offset += 2;
            let name_len = match s.get(offset) {
                Some(&n) => n as usize,
                None => return Err(PyErr::Index),
            };
            offset += 1 + name_len;
            offset += offset & 1;
            let size = match i32be(s, offset) {
                Some(v) => v as usize,
                None => break,
            };
            offset += 4;
            offset += size;
            offset += offset & 1;
        }
    } else if marker == 0xffee && s.starts_with(b"Adobe") {
        let v = i16be(s, 5)?;
        info_set(info, "adobe", InfoValue::Int(v as i64));
        if let Some(&t) = s.get(11) {
            info_set(info, "adobe_transform", InfoValue::Int(t as i64));
        }
    } else if marker == 0xffe2 && s.starts_with(b"MPF\0") {
        info_set(info, "mp", InfoValue::Bytes(s[4..].to_vec()));
        info_set(info, "mpoffset", InfoValue::Int(data_start + 4));
    }
    Ok(())
}

/// `JpegImageFile._read_dpi_from_exif`. Most failures fall back to (72, 72); an `IndexError`
/// (an XResolution of type BYTE with one value, or a short ASCII value) is not caught there and
/// makes `Image.open` reject the file.
fn read_dpi_from_exif(info: &mut Vec<(String, InfoValue)>) -> PyResult<()> {
    if info_get(info, "dpi").is_some() {
        return Ok(());
    }
    let exif = match info_get(info, "exif") {
        Some(InfoValue::Bytes(b)) => b.clone(),
        _ => return Ok(()),
    };
    let dpi = exif_dpi(&exif)?.unwrap_or((72.0, 72.0));
    info_set(info, "dpi", InfoValue::Pair(dpi.0, dpi.1));
    Ok(())
}

fn exif_dpi(exif: &[u8]) -> PyResult<Option<(f64, f64)>> {
    use tiff::Value;
    let mut data = exif;
    for _ in 0..2 {
        if data.starts_with(b"Exif\0\0") {
            data = &data[6..];
        }
    }
    if data.is_empty() {
        return Ok(None); // KeyError
    }
    let head = &data[..data.len().min(8)];
    let mut ifd = match tiff::Ifd::new(head) {
        Ok(i) => i,
        Err(_) => return Ok(None), // SyntaxError
    };
    let next = ifd.next;
    ifd.load(data, next);
    let unit = match ifd.get(0x0128) {
        Some(u) => u,
        None => return Ok(None),
    };
    let xres = match ifd.get(0x011a) {
        Some(x) => x,
        None => return Ok(None),
    };
    let mut dpi = match xres {
        Value::Rational(n, d) => {
            if d == 0 {
                return Ok(None); // nan -> ValueError
            }
            n as f64 / d as f64
        }
        Value::Int(v) => v as f64,
        Value::Float(f) => {
            if f.is_nan() {
                return Ok(None);
            }
            f
        }
        Value::Bytes(b) => {
            // float(x[0]) / x[1]
            if b.len() < 2 {
                return Err(PyErr::Index);
            }
            if b[1] == 0 {
                return Ok(None); // ZeroDivisionError
            }
            b[0] as f64 / b[1] as f64
        }
        Value::Str(t) => {
            // float(x[0]) raises IndexError or ValueError, then `/ x[1]` IndexError or TypeError
            let c: Vec<char> = t.chars().collect();
            if c.is_empty() || (c[0].is_ascii_digit() && c.len() < 2) {
                return Err(PyErr::Index);
            }
            return Ok(None);
        }
    };
    let cm = match unit {
        Value::Int(u) => u == 3,
        Value::Float(f) => f == 3.0,
        Value::Rational(n, d) => d != 0 && n == 3 * d,
        _ => false,
    };
    if cm {
        dpi *= 2.54;
    }
    Ok(Some((dpi, dpi)))
}

/// `jpeg_factory`: turn the image into an `MpoImageFile` if the MPF index lists more than one
/// image.
fn mpo_check(header: &mut Header, applist: &[(String, Vec<u8>)]) -> PyResult<()> {
    let mp = match info_get(&header.info, "mp") {
        Some(InfoValue::Bytes(b)) => b.clone(),
        _ => return Ok(()),
    };
    let quant = match getmp(&mp) {
        Ok(Some(q)) => q,
        _ => return Ok(()),
    };
    if quant > 1 {
        for (seg, content) in applist {
            if seg == "APP1" && content.windows(16).any(|w| w == b" hdrgm:Version=\"") {
                return Ok(());
            }
        }
        header.format = "MPO";
        header.info.retain(|(k, _)| k != "mpoffset");
    }
    Ok(())
}

/// `_getmp` reduced to what `jpeg_factory` needs: `Ok(Some(n))` for the number of images when
/// the index is valid, `Ok(None)`/`Err(())` when Pillow falls back to a plain JPEG (a
/// `TypeError`, `IndexError` or `SyntaxError`).
fn getmp(data: &[u8]) -> std::result::Result<Option<i64>, ()> {
    use tiff::Value;
    let head = &data[..data.len().min(8)];
    let little = !head.starts_with(b"\x4d\x4d\x00\x2a");
    let mut ifd = tiff::Ifd::new(head).map_err(|_| ())?;
    let next = ifd.next;
    ifd.load(data, next);
    let quant = match ifd.get(0xb001) {
        Some(Value::Int(q)) => q,
        Some(_) => return Err(()), // comparisons or range() with non-int values: TypeError
        None => return Err(()),    // KeyError -> SyntaxError
    };
    let raw = match ifd.get(0xb002) {
        Some(Value::Bytes(b)) => Some(b),
        Some(_) => {
            if quant > 0 {
                return Err(()); // unpack_from on a non-buffer: TypeError
            }
            None
        }
        None => return Err(()), // KeyError -> SyntaxError
    };
    for entry in 0..quant.max(0) as usize {
        let raw = raw.as_ref().unwrap();
        let o = entry * 16;
        if raw.len() < o + 16 {
            return Err(());
        }
        let attr = if little {
            u32::from_le_bytes(raw[o..o + 4].try_into().unwrap())
        } else {
            u32::from_be_bytes(raw[o..o + 4].try_into().unwrap())
        };
        if (attr >> 24) & 7 != 0 {
            return Err(()); // unsupported picture format in MPO
        }
    }
    Ok(Some(quant))
}

fn strip_none(info: &mut Vec<(String, InfoValue)>) {
    info.retain(|(_, v)| !matches!(v, InfoValue::Text(t) if t == NONE_MARK));
}

/// `jpeg_factory` as an `Image.open` plugin.
pub fn open(data: &[u8]) -> PyResult<Opened<'_>> {
    let header = parse_header(data)?;
    let (width, height) = (header.width, header.height);
    Ok(Opened { width, height, load: Box::new(move || load(data, header)) })
}

/// `Image.open(BytesIO(data))` and `load()`.
pub fn decode(data: &[u8]) -> Result<Image> {
    let header = parse_header(data).map_err(|e| match e {
        PyErr::Syntax(_) | PyErr::Index | PyErr::Type | PyErr::Key | PyErr::Struct | PyErr::Eof(_) => {
            super::open::unidentified()
        }
        e => e.into_error(),
    })?;
    bomb_check(header.width, header.height)?;
    load(data, header)
}

/// `ImageFile.load` with the JPEG decoder.
pub fn load(data: &[u8], header: Header) -> Result<Image> {
    if !header.has_tile {
        return Err(Error::Io("cannot load this image".into()));
    }
    let (w, h) = (header.width, header.height);
    let out = match header.mode {
        Mode::L => dec::OutMode::L,
        Mode::RGB => dec::OutMode::Rgbx,
        _ => dec::OutMode::CmykInverted,
    };
    let mut d = dec::Decoder::new(data);
    let truncated = |consumed: usize| {
        Error::Io(format!("image file is truncated ({} bytes not processed)", data.len() - consumed))
    };
    let broken = || Error::Io("broken data stream when reading image file".into());
    let result = (|| -> std::result::Result<Vec<u8>, dec::Fail> {
        d.read_header()?;
        let (ups, conv) = d.start_decompress(out)?;
        if d.image_width > w || d.image_height > h && d.image_width == w {
            return Err(dec::Fail::Broken);
        }
        d.read_single_scan()?;
        if d.image_width != w || d.image_height != h {
            // Python and libjpeg disagree on the frame size; not reachable without an error
            return Err(dec::Fail::Unsupported);
        }
        Ok(d.output(&ups, conv))
    })();
    let pixels = match result {
        Ok(p) => p,
        Err(dec::Fail::Suspend) => return Err(truncated(d.consumed())),
        Err(dec::Fail::Broken) => return Err(broken()),
        Err(dec::Fail::Unsupported) => {
            return Err(super::unsupported("JPEG frame/mode combination not supported by the port"))
        }
    };
    match d.finish() {
        Ok(()) | Err(dec::Fail::Suspend) => {}
        Err(dec::Fail::Broken) => return Err(broken()),
        Err(dec::Fail::Unsupported) => return Err(super::unsupported("JPEG feature not supported by the port")),
    }
    let mut info = header.info;
    strip_none(&mut info);
    Ok(Image {
        mode: header.mode,
        width: w,
        height: h,
        data: pixels,
        palette: None,
        transparency: None,
        format: Some(header.format),
        info,
    })
}
