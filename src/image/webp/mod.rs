//! WebP (`WebPImagePlugin` of Pillow 13 on top of libwebp 1.6.0): decoding through the port of
//! libwebp's decoder and `WebPAnimDecoder` in [`dec`], and `Image.save(fp, 'WEBP')` through the
//! ports of libwebp's lossy encoder ([`enc`]) and lossless encoder ([`vp8l_enc`]), with the
//! configuration that Pillow's `_webp.WebPEncode` passes.

pub mod dec;
pub mod enc;
pub mod vp8l_enc;

use super::convert::convert;
use super::open::{bomb_check, Opened, PyErr, PyResult};
use super::palette::PaletteMode;
use super::{Image, InfoValue, Mode};
use crate::error::{Error, Result};

/// `WebPImagePlugin._accept`.
pub fn accept(prefix: &[u8]) -> bool {
    prefix.starts_with(b"RIFF") && prefix.get(8..12) == Some(b"WEBP") && matches!(prefix.get(12..16), Some(b"VP8 " | b"VP8X" | b"VP8L"))
}

/// `WebPImagePlugin._get_size`: the canvas size from the first 30 bytes.
fn header_size(data: &[u8]) -> Option<(usize, usize)> {
    let s = &data[..data.len().min(30)];
    let i16 = |o: usize| u16::from_le_bytes([s[o], s[o + 1]]) as usize;
    let i24 = |o: usize| s[o] as usize | (s[o + 1] as usize) << 8 | (s[o + 2] as usize) << 16;
    match s.get(12..16)? {
        b"VP8 " if s.len() >= 30 && &s[23..26] == b"\x9d\x01\x2a" => Some((i16(26) & 0x3fff, i16(28) & 0x3fff)),
        b"VP8X" if s.len() >= 30 => Some((i24(24) + 1, i24(27) + 1)),
        b"VP8L" if s.len() >= 25 && s[20] == 0x2f => {
            let bits = u32::from_le_bytes([s[21], s[22], s[23], s[24]]) as usize;
            Some(((bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1))
        }
        _ => None,
    }
}

/// The state of `WebPImageFile` after `_open`.
struct WebpFile<'a> {
    decoder: dec::AnimDecoder<'a>,
    rgba: bool,
    info: Vec<(String, InfoValue)>,
    n_frames: usize,
    timestamp: i32,
}

fn open_file(data: &[u8]) -> PyResult<WebpFile<'_>> {
    if let Some((w, h)) = header_size(data) {
        bomb_check(w, h).map_err(|e| PyErr::Value(e.to_string()))?;
    }
    let decoder = dec::AnimDecoder::new(data).map_err(|_| PyErr::Os("could not create decoder object".into()))?;
    let info = *decoder.info();
    let rgba = dec::get_features(data).map(|f| f.has_alpha).unwrap_or(false);
    let bg = info.bgcolor;
    let mut entries = vec![
        ("loop".to_string(), InfoValue::Int(info.loop_count as i64)),
        (
            "background".to_string(),
            InfoValue::Text(format!("({}, {}, {}, {})", (bg >> 16) & 255, (bg >> 8) & 255, bg & 255, (bg >> 24) & 255)),
        ),
    ];
    for (key, fourcc) in [("icc_profile", b"ICCP"), ("exif", b"EXIF"), ("xmp", b"XMP ")] {
        if let Some(v) = decoder.get_chunk(fourcc) {
            if !v.is_empty() {
                entries.push((key.to_string(), InfoValue::Bytes(v.to_vec())));
            }
        }
    }
    Ok(WebpFile { decoder, rgba, info: entries, n_frames: info.frame_count as usize, timestamp: 0 })
}

impl WebpFile<'_> {
    /// `_get_next` and the raw decoding of `load()`: the next frame as an image.
    fn next_frame(&mut self) -> Result<Image> {
        let (w, h) = {
            let i = self.decoder.info();
            (i.canvas_width as usize, i.canvas_height as usize)
        };
        let (canvas, ts) = self.decoder.get_next().map_err(|_| Error::Io("failed to read next frame".into()))?;
        let duration = ts - self.timestamp;
        let start = self.timestamp;
        self.timestamp = ts;
        // rawmode RGBA, or RGBX for mode RGB (`copy4` keeps the fourth byte)
        let mut image = Image::new(if self.rgba { Mode::RGBA } else { Mode::RGB }, w, h);
        image.data.copy_from_slice(&canvas[..w * h * 4]);
        image.format = Some("WEBP");
        image.info = self.info.clone();
        image.info_set("timestamp", InfoValue::Int(start as i64));
        image.info_set("duration", InfoValue::Int(duration as i64));
        Ok(image)
    }
}

/// `WebPImageFile._open` for `Image.open`; the loader decodes the first frame.
pub fn open(data: &[u8]) -> PyResult<Opened<'_>> {
    let mut file = open_file(data)?;
    let (w, h) = {
        let i = file.decoder.info();
        (i.canvas_width as usize, i.canvas_height as usize)
    };
    Ok(Opened { width: w, height: h, load: Box::new(move || file.next_frame()) })
}

/// The result of decoding several frames (for tests): the frames that could be decoded, the
/// number of frames of the file, and the error of the first frame that failed.
pub struct Frames {
    pub frames: Vec<Image>,
    pub n_frames: usize,
    pub error: Option<Error>,
}

/// `Image.open` followed by `seek(k); load()` for `k` up to `max_frames - 1`. An error while
/// opening is returned as `Err`.
pub fn open_frames(data: &[u8], max_frames: usize) -> Result<Frames> {
    if !accept(data) {
        return Err(super::open::unidentified());
    }
    let mut file = open_file(data).map_err(PyErr::into_error)?;
    bomb_check(file.decoder.info().canvas_width as usize, file.decoder.info().canvas_height as usize)?;
    let mut out = Frames { frames: Vec::new(), n_frames: file.n_frames, error: None };
    for _ in 0..max_frames.max(1).min(file.n_frames) {
        match file.next_frame() {
            Ok(f) => out.frames.push(f),
            Err(e) => {
                out.error = Some(e);
                break;
            }
        }
    }
    Ok(out)
}

/// The keyword arguments of `Image.save(fp, 'WEBP', ...)` that reach the encoder.
#[derive(Clone, Debug)]
pub struct SaveOptions {
    pub lossless: bool,
    pub quality: f64,
    pub alpha_quality: f64,
    pub method: i64,
    pub exact: bool,
}

impl Default for SaveOptions {
    fn default() -> SaveOptions {
        SaveOptions { lossless: false, quality: 80.0, alpha_quality: 100.0, method: 4, exact: false }
    }
}

/// `Image.has_transparency_data`.
fn has_transparency_data(im: &Image) -> bool {
    if matches!(im.mode, Mode::LA | Mode::La | Mode::PA | Mode::RGBA | Mode::RGBa) || im.transparency.is_some() {
        return true;
    }
    if im.mode == Mode::P {
        return im.palette.as_ref().map(|p| p.mode == PaletteMode::Rgba).unwrap_or(false);
    }
    false
}

/// `image.save(fp, 'WEBP')` with the default options.
pub fn save(im: &Image) -> Result<Vec<u8>> {
    save_with(im, &SaveOptions::default())
}

/// `WebPImagePlugin._save` followed by `_webp.WebPEncode` (with its `WebPMux` pass, which does
/// not change a file without metadata).
pub fn save_with(im: &Image, opts: &SaveOptions) -> Result<Vec<u8>> {
    // _convert_frame
    let frame;
    let im = if matches!(im.mode, Mode::RGBX | Mode::RGBA | Mode::RGB) {
        im
    } else {
        frame = convert(im, if has_transparency_data(im) { Mode::RGBA } else { Mode::RGB })?;
        &frame
    };
    let ignore_alpha = im.mode != Mode::RGBA;
    let argb: Vec<u32> = im
        .data
        .chunks_exact(4)
        .map(|p| {
            let a = if ignore_alpha { 0xff } else { p[3] as u32 };
            (a << 24) | ((p[0] as u32) << 16) | ((p[1] as u32) << 8) | p[2] as u32
        })
        .collect();
    let encoder_error = |e: String| Error::Value(format!("encoding error: {}", e));
    // WebPConfigInit + the fields that Pillow sets; WebPValidateConfig fails for values out of
    // range, which makes WebPEncode_wrapper raise
    let quality = opts.quality as f32;
    let alpha_quality = opts.alpha_quality as f32 as i32;
    let method = opts.method;
    if !(0.0..=100.0).contains(&quality) || !(0..=100).contains(&alpha_quality) || !(0..=6).contains(&method) {
        return Err(Error::Value("invalid configuration".into()));
    }
    let (w, h) = (im.width, im.height);
    if w > 16383 || h > 16383 {
        return Err(Error::Value("encoding error 5: Image size exceeds WebP limit of 16383 pixels".into()));
    }
    if opts.lossless {
        let config = vp8l_enc::Config { quality, method: method as i32, exact: opts.exact, ..vp8l_enc::Config::default() };
        return vp8l_enc::encode_image(&config, &argb, w, h).map_err(|e| encoder_error(e.to_string()));
    }
    let config = enc::Config { quality, method: method as i32, alpha_quality, exact: opts.exact, ..enc::Config::default() };
    enc::encode_lossy(&config, &argb, w, h).map_err(encoder_error)
}
