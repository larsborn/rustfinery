//! Decoding (`Image.open` + `load`) and `Image.convert` against Pillow.

use super::common::{hex, load, unhex};
use rustfinery::image::{convert::convert, open::open, Image, Mode, Pixel, Transparency};
use rustfinery::Error;

fn pixdump(im: &Image) -> String {
    let mut out = Vec::new();
    for y in 0..im.height {
        for x in 0..im.width {
            match im.get_pixel(x, y) {
                Pixel::Int(v) => match im.mode {
                    Mode::I16 | Mode::I16L | Mode::I16B | Mode::I16N => out.extend_from_slice(&(v as u16).to_le_bytes()),
                    Mode::I => out.extend_from_slice(&(v as i32).to_le_bytes()),
                    _ => out.push(v as u8),
                },
                Pixel::Float(f) => out.extend_from_slice(&(f as f32).to_le_bytes()),
                Pixel::Tuple(t) => out.extend(t.iter().map(|&v| v as u8)),
            }
        }
    }
    let h = hex(&out);
    if h.len() > 400000 {
        use sha2::Digest;
        let d = sha2::Sha256::digest(&out);
        return format!("sha256:{}", hex(&d));
    }
    h
}

fn trns(t: &Option<Transparency>) -> serde_json::Value {
    match t {
        None => serde_json::Value::Null,
        Some(Transparency::Index(i)) => serde_json::json!({ "i": i }),
        Some(Transparency::Rgb(r, g, b)) => serde_json::json!({ "t": [r, g, b] }),
        Some(Transparency::Bytes(b)) => serde_json::json!({ "b": hex(b) }),
    }
}

/// Compare an image with a record; returns a description of the first difference.
fn compare(im: &Image, rec: &serde_json::Value) -> Option<String> {
    if im.mode.name() != rec["mode"].as_str().unwrap_or("") {
        return Some(format!("mode {} != {}", im.mode.name(), rec["mode"]));
    }
    let size = serde_json::json!([im.width, im.height]);
    if size != rec["size"] {
        return Some(format!("size {} != {}", size, rec["size"]));
    }
    let px = pixdump(im);
    if px != rec["pixels"].as_str().unwrap_or("") {
        let want = rec["pixels"].as_str().unwrap_or("");
        let at = px.bytes().zip(want.bytes()).position(|(a, b)| a != b).unwrap_or(0);
        return Some(format!("pixels differ at hex offset {}: {} vs {}", at, &px[at..(at + 32).min(px.len())], &want[at.min(want.len())..(at + 32).min(want.len())]));
    }
    if trns(&im.transparency) != rec["transparency"] {
        return Some(format!("transparency {} != {}", trns(&im.transparency), rec["transparency"]));
    }
    if let Some(p) = rec.get("palette") {
        let mine = im.palette.as_ref().map(|p| hex(&p.rgb_bytes())).unwrap_or_default();
        if p.as_str() != Some(mine.as_str()) {
            return Some(format!("palette {} != {}", mine, p));
        }
    }
    None
}

struct Tally {
    pass: usize,
    fail: usize,
    pending: usize,
    failures: Vec<String>,
}

impl Tally {
    fn new() -> Self {
        Tally { pass: 0, fail: 0, pending: 0, failures: Vec::new() }
    }

    fn check(&mut self, name: &str, result: Result<Image, Error>, rec: &serde_json::Value) {
        let expects_error = rec.get("error").is_some();
        match result {
            Err(Error::NotImplemented(_)) => self.pending += 1,
            Err(_) if expects_error => self.pass += 1,
            Err(e) => {
                self.fail += 1;
                self.failures.push(format!("{}: unexpected error {:?}", name, e));
            }
            Ok(_) if expects_error => {
                self.fail += 1;
                self.failures.push(format!("{}: expected {} {}", name, rec["error"], rec["message"]));
            }
            Ok(im) => match compare(&im, rec) {
                None => self.pass += 1,
                Some(d) => {
                    self.fail += 1;
                    self.failures.push(format!("{}: {}", name, d));
                }
            },
        }
    }

    fn finish(self, what: &str) {
        let verbose = std::env::var("RF_VERBOSE").is_ok();
        for (i, f) in self.failures.iter().enumerate() {
            if verbose || i < 40 {
                eprintln!("FAIL {}", f);
            }
        }
        eprintln!("{}: {} passed, {} failed, {} pending", what, self.pass, self.fail, self.pending);
        assert_eq!(self.fail, 0, "{} failures", what);
    }
}

#[test]
fn decode_matches_pillow() {
    let filter = std::env::var("RF_IMAGE").unwrap_or_default();
    let mut tally = Tally::new();
    for rec in load("image_decode.jsonl") {
        let name = rec["name"].as_str().unwrap_or("").to_string();
        if !name.contains(&filter) {
            continue;
        }
        let data = unhex(rec["input"].as_str().unwrap());
        let result = std::panic::catch_unwind(|| open(&data));
        match result {
            Ok(r) => tally.check(&name, r, &rec),
            Err(_) => {
                tally.fail += 1;
                tally.failures.push(format!("{}: panic", name));
            }
        }
    }
    tally.finish("decode");
}

#[test]
fn convert_matches_pillow() {
    let filter = std::env::var("RF_IMAGE").unwrap_or_default();
    let mut tally = Tally::new();
    for rec in load("image_convert.jsonl") {
        let name = format!("{}->{}", rec["name"].as_str().unwrap_or(""), rec["target"].as_str().unwrap_or(""));
        if !name.contains(&filter) {
            continue;
        }
        let data = unhex(rec["input"].as_str().unwrap());
        let target = Mode::from_name(rec["target"].as_str().unwrap()).unwrap();
        let result = std::panic::catch_unwind(|| open(&data).and_then(|im| convert(&im, target)));
        match result {
            Ok(r) => tally.check(&name, r, &rec),
            Err(_) => {
                tally.fail += 1;
                tally.failures.push(format!("{}: panic", name));
            }
        }
    }
    tally.finish("convert");
}
