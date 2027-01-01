//! Helpers of `tests/quantize.rs` and `tests/resample.rs`: images as the vector generators
//! (`conformance/tools/quant_vectors.py`, `resample_vectors.py`) write them, i.e. mode, size,
//! `tobytes()` (raw `L` for mode `1`), palette and transparency.
#![allow(dead_code)]

use rustfinery::image::palette::{Palette, PaletteMode};
use rustfinery::image::{Image, InfoValue, Mode, Transparency};
use serde_json::Value as Json;
use std::path::PathBuf;

/// Whether a file below `conformance/core` exists.
pub fn root_exists(name: &str) -> bool {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core").join(name).is_file()
}

/// The JSON lines of a file below `conformance/core`.
pub fn load(name: &str) -> Vec<Json> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core").join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {}", path.display(), e));
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

/// A number; the generators write floats that JSON cannot carry exactly as `f:<repr>`.
pub fn num(v: &Json) -> f64 {
    match v.as_str() {
        Some(s) => s.strip_prefix("f:").unwrap().parse().unwrap(),
        None => v.as_f64().unwrap(),
    }
}

/// The bytes of `image.tobytes()`: the bands of each pixel without padding.
pub fn packed(im: &Image) -> Vec<u8> {
    let ps = im.mode.pixel_size();
    if ps != 4 || !im.mode.is_8bit() {
        return im.data.clone();
    }
    let offsets = im.mode.band_offsets();
    let mut out = Vec::with_capacity(im.width * im.height * offsets.len());
    for p in im.data.chunks_exact(4) {
        for &o in offsets {
            out.push(p[o]);
        }
    }
    lab_xor(im.mode, &mut out);
    out
}

/// Pillow's `LAB` packer and unpacker store the a and b bands with the sign bit flipped.
fn lab_xor(mode: Mode, bytes: &mut [u8]) {
    if mode == Mode::LAB {
        for p in bytes.chunks_exact_mut(3) {
            p[1] ^= 0x80;
            p[2] ^= 0x80;
        }
    }
}

/// An image from its `tobytes()`, in the storage layout of `rustfinery::image`.
pub fn from_packed(mode: Mode, w: usize, h: usize, raw: &[u8]) -> Image {
    let mut im = Image::new(mode, w, h);
    let ps = mode.pixel_size();
    if ps != 4 || !mode.is_8bit() {
        im.data.copy_from_slice(raw);
        return im;
    }
    let offsets = mode.band_offsets();
    let n = offsets.len();
    let mut raw = raw.to_vec();
    lab_xor(mode, &mut raw);
    for (i, p) in im.data.chunks_exact_mut(4).enumerate() {
        let s = &raw[i * n..(i + 1) * n];
        match n {
            2 => {
                p.copy_from_slice(&[s[0], s[0], s[0], s[1]]);
            }
            3 => {
                p.copy_from_slice(&[s[0], s[1], s[2], 255]);
            }
            _ => p.copy_from_slice(s),
        }
    }
    im
}

pub fn palette_mode(name: &str) -> PaletteMode {
    match name {
        "RGB" => PaletteMode::Rgb,
        "RGBA" => PaletteMode::Rgba,
        "CMYK" => PaletteMode::Cmyk,
        m => panic!("palette mode {}", m),
    }
}

pub fn image(v: &Json) -> Image {
    let mode = Mode::from_name(v["mode"].as_str().unwrap()).unwrap();
    let (w, h) = (v["w"].as_u64().unwrap() as usize, v["h"].as_u64().unwrap() as usize);
    let mut im = from_packed(mode, w, h, &unhex(v["hex"].as_str().unwrap()));
    if let Some(pm) = v.get("pmode") {
        let pm = palette_mode(pm.as_str().unwrap());
        let bands = if pm == PaletteMode::Rgb { 3 } else { 4 };
        im.palette = Some(Palette::from_raw(pm, &unhex(v["palette"].as_str().unwrap()), bands));
    }
    im.transparency = match v.get("trns") {
        None => None,
        Some(Json::Number(n)) => Some(Transparency::Index(n.as_u64().unwrap() as u32)),
        Some(Json::Array(a)) => {
            let c: Vec<u32> = a.iter().map(|x| x.as_u64().unwrap() as u32).collect();
            Some(Transparency::Rgb(c[0], c[1], c[2]))
        }
        Some(Json::String(s)) => Some(Transparency::Bytes(unhex(s.strip_prefix("h:").unwrap()))),
        Some(x) => panic!("transparency {}", x),
    };
    if let Some(bg) = v.get("bg") {
        im.info_set("background", InfoValue::Int(bg.as_i64().unwrap()));
    }
    im
}

/// Compares an image with its recorded description; returns a description of the difference.
pub fn compare(got: &Image, want: &Json) -> Option<String> {
    let mode = want["mode"].as_str().unwrap();
    if got.mode.name() != mode {
        return Some(format!("mode {} instead of {}", got.mode.name(), mode));
    }
    let (w, h) = (want["w"].as_u64().unwrap() as usize, want["h"].as_u64().unwrap() as usize);
    if (got.width, got.height) != (w, h) {
        return Some(format!("size {:?} instead of {:?}", (got.width, got.height), (w, h)));
    }
    let data = hex(&packed(got));
    let expected = want["hex"].as_str().unwrap();
    if data != expected {
        let pos = data.bytes().zip(expected.bytes()).position(|(a, b)| a != b).unwrap_or(0) / 2;
        return Some(format!("pixels differ from byte {}", pos));
    }
    if let Some(pm) = want.get("pmode") {
        let pal = match got.palette.as_ref() {
            Some(p) => p,
            None => return Some("no palette".into()),
        };
        let pmode = palette_mode(pm.as_str().unwrap());
        if pal.mode != pmode {
            return Some(format!("palette mode {:?} instead of {}", pal.mode, pm));
        }
        let bands = if pmode == PaletteMode::Rgb { 3 } else { 4 };
        let bytes: Vec<u8> = (0..pal.size).flat_map(|i| pal.colors[4 * i..4 * i + bands].to_vec()).collect();
        if hex(&bytes) != want["palette"].as_str().unwrap() {
            return Some(format!("palette {} instead of {}", hex(&bytes), want["palette"].as_str().unwrap()));
        }
    }
    let trns = match &got.transparency {
        None => Json::Null,
        Some(Transparency::Index(i)) => Json::from(*i),
        Some(Transparency::Rgb(r, g, b)) => Json::from(vec![*r, *g, *b]),
        Some(Transparency::Bytes(b)) => Json::from(format!("h:{}", hex(b))),
    };
    let want_trns = want.get("trns").cloned().unwrap_or(Json::Null);
    if trns != want_trns {
        return Some(format!("transparency {} instead of {}", trns, want_trns));
    }
    None
}

/// The Python exception class that corresponds to an error of the port.
pub fn error_class(e: &rustfinery::Error) -> &'static str {
    use rustfinery::Error as E;
    match e {
        E::Value(_) => "ValueError",
        E::Type(_) => "TypeError",
        E::Key(_) => "KeyError",
        E::Index(_) => "IndexError",
        E::Io(_) => "OSError",
        E::ZeroDivision(_) => "ZeroDivisionError",
        E::Overflow(_) => "OverflowError",
        E::NotImplemented(_) => "NotImplemented",
        _ => "other",
    }
}

pub fn error_message(e: &rustfinery::Error) -> String {
    use rustfinery::Error as E;
    match e {
        E::Value(m) | E::Type(m) | E::Key(m) | E::Index(m) | E::Io(m) | E::ZeroDivision(m) | E::Overflow(m) | E::NotImplemented(m) => m.clone(),
        other => format!("{:?}", other),
    }
}

/// Tallies and reports the failures of a differential test.
#[derive(Default)]
pub struct Tally {
    pub pass: usize,
    pub failures: Vec<String>,
}

impl Tally {
    pub fn check(&mut self, label: impl FnOnce() -> String, problem: Option<String>) {
        match problem {
            None => self.pass += 1,
            Some(p) => self.failures.push(format!("{}: {}", label(), p)),
        }
    }

    pub fn finish(self, name: &str) {
        eprintln!("{}: {} passed, {} failed", name, self.pass, self.failures.len());
        for f in self.failures.iter().take(40) {
            eprintln!("  {}", f);
        }
        assert!(self.failures.is_empty(), "{}: {} of {} vectors failed", name, self.failures.len(), self.pass + self.failures.len());
        assert!(self.pass > 0, "{}: no vectors", name);
    }
}
