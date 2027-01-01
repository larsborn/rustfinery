//! Differential tests of the TIFF, SGI, SUN and XBM support of `rustfinery::image` against
//! Pillow 13.0.0 with libtiff 4.7.2:
//!
//! - `conformance/core/tiff_open*.jsonl`, `tiff_other.jsonl` (written by
//!   `conformance/tools/tiff_vectors.py`): decoding, the pixels that Pillow keeps after a failed
//!   load, and the frames of multi-page files;
//! - `conformance/core/tiff_save.jsonl`, `tiff_other.jsonl`: an image opened from a file and saved
//!   again (TIFF through Pillow's writer or libtiff, SGI, XBM), byte for byte;
//! - `conformance/core/tiff_fax.jsonl` (written by `conformance/tools/tiff_fax_vectors.py`): the
//!   CCITT codecs.

#[path = "tiff/fax.rs"]
mod fax;

use rustfinery::image::{open::open_with_partial, save::save, tiff::TiffFile, Image, InfoValue, Mode, Pixel};
use std::path::PathBuf;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn load(prefix: &str) -> Vec<serde_json::Value> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core");
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy().to_string();
            n.starts_with(prefix) && n.ends_with(".jsonl")
        })
        .collect();
    paths.sort();
    assert!(!paths.is_empty(), "no vectors {}*.jsonl", prefix);
    let mut out = Vec::new();
    for p in paths {
        let text = std::fs::read_to_string(&p).unwrap();
        out.extend(text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()));
    }
    out
}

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
    if h.len() > 200000 {
        use sha2::Digest;
        return format!("sha256:{}", hex(&sha2::Sha256::digest(&out)));
    }
    h
}

/// The first difference between an image and a description.
fn compare(im: &Image, rec: &serde_json::Value) -> Option<String> {
    if im.mode.name() != rec["mode"].as_str().unwrap_or("") {
        return Some(format!("mode {} != {}", im.mode.name(), rec["mode"]));
    }
    let size = serde_json::json!([im.width, im.height]);
    if size != rec["size"] {
        return Some(format!("size {} != {}", size, rec["size"]));
    }
    let px = pixdump(im);
    let want = rec["pixels"].as_str().unwrap_or("");
    if px != want {
        let at = px.bytes().zip(want.bytes()).position(|(a, b)| a != b).unwrap_or(px.len().min(want.len()));
        return Some(format!(
            "pixels differ at hex offset {} of {}/{}: {} vs {}",
            at,
            px.len(),
            want.len(),
            &px[at.min(px.len())..(at + 32).min(px.len())],
            &want[at.min(want.len())..(at + 32).min(want.len())]
        ));
    }
    if let Some(p) = rec.get("palette") {
        let mine = im.palette.as_ref().map(|p| hex(&p.rgb_bytes())).unwrap_or_default();
        if p.as_str() != Some(mine.as_str()) {
            return Some(format!("palette {} != {}", mine, p));
        }
    }
    let comp = match im.info_get("compression") {
        Some(InfoValue::Text(t)) => Some(t.clone()),
        _ => None,
    };
    if comp.as_deref() != rec.get("compression").and_then(|c| c.as_str()) {
        return Some(format!("compression {:?} != {:?}", comp, rec.get("compression")));
    }
    None
}

#[derive(Default)]
struct Tally {
    pass: usize,
    fail: usize,
    pending: usize,
    failures: Vec<String>,
    reasons: std::collections::BTreeMap<String, usize>,
}

impl Tally {
    fn record(&mut self, name: &str, result: Result<(), String>) {
        match result {
            Ok(()) => self.pass += 1,
            Err(e) if e.starts_with("pending:") => {
                self.pending += 1;
                *self.reasons.entry(e).or_default() += 1;
            }
            Err(e) => {
                self.fail += 1;
                if self.failures.len() < 40 {
                    self.failures.push(format!("{}: {}", name, e));
                }
            }
        }
    }

    fn report(&self, what: &str) {
        for f in &self.failures {
            eprintln!("  - {}", f);
        }
        for (r, n) in &self.reasons {
            eprintln!("  {} x {}", n, r);
        }
        eprintln!("{}: {} passed, {} failed, {} pending", what, self.pass, self.fail, self.pending);
    }
}

fn check_open(rec: &serde_json::Value) -> Result<(), String> {
    let data = unhex(rec["input"].as_str().unwrap());
    let result = open_with_partial(&data);
    if let Err((rustfinery::Error::NotImplemented(m), _)) = &result {
        return Err(format!("pending: {}", m));
    }
    match (result, rec.get("error")) {
        (Ok(im), None) => {
            if let Some(d) = compare(&im, rec) {
                return Err(d);
            }
        }
        (Ok(_), Some(e)) => return Err(format!("expected {}, got an image", e)),
        (Err((e, _)), None) => return Err(format!("unexpected error {} ({})", e, e.python_name())),
        (Err((e, partial)), Some(_)) => match (partial, rec.get("partial")) {
            (None, None) | (None, Some(serde_json::Value::Null)) => {}
            (Some(p), Some(want)) if !want.is_null() => {
                if let Some(d) = compare(&p, want) {
                    return Err(format!("partial image: {}", d));
                }
            }
            (Some(_), _) => return Err(format!("error {} keeps pixels that Pillow does not", e)),
            (None, Some(_)) => return Err(format!("error {} keeps no pixels, Pillow does", e)),
        },
    }
    if rec.get("n_frames").is_some() || rec.get("n_frames_error").is_some() {
        let mut file = TiffFile::open(&data).map_err(|e| format!("reopen: {:?}", e))?;
        // the generator loads the first frame before it counts and seeks
        let _ = file.load();
        match (file.n_frames(), rec.get("n_frames")) {
            (Ok(n), Some(want)) if want.as_u64() == Some(n as u64) => {}
            (Err(_), None) => return Ok(()),
            (got, want) => return Err(format!("n_frames {:?} != {:?}", got.ok(), want)),
        }
        if let Some(frames) = rec.get("frames").and_then(|f| f.as_array()) {
            for (k, want) in frames.iter().enumerate() {
                let seeked = file.seek(k + 1);
                if want.get("error").is_some() {
                    if seeked.is_ok() && file.load().is_ok() {
                        return Err(format!("frame {}: expected an error", k + 1));
                    }
                    break;
                }
                seeked.map_err(|e| format!("frame {}: seek {:?}", k + 1, e))?;
                let im = file.load().map_err(|(e, _)| format!("frame {}: {}", k + 1, e))?;
                if let Some(d) = compare(&im, want) {
                    return Err(format!("frame {}: {}", k + 1, d));
                }
            }
        }
    }
    Ok(())
}

fn check_save(rec: &serde_json::Value) -> Result<(), String> {
    let data = unhex(rec["source"].as_str().unwrap());
    let im = match open_with_partial(&data) {
        Ok(im) => im,
        Err((rustfinery::Error::NotImplemented(m), _)) => return Err(format!("pending: {}", m)),
        Err((e, _)) => return Err(format!("source does not open: {}", e)),
    };
    let fmt = rec["format"].as_str().unwrap();
    match (save(&im, fmt), rec.get("output")) {
        (Err(rustfinery::Error::NotImplemented(m)), _) => Err(format!("pending: {}", m)),
        (Ok(out), Some(want)) => {
            let got = hex(&out);
            let want = want.as_str().unwrap();
            if got != want {
                let at = got.bytes().zip(want.bytes()).position(|(a, b)| a != b).unwrap_or(got.len().min(want.len()));
                return Err(format!(
                    "output differs at hex offset {} ({} vs {} bytes): {} vs {}",
                    at,
                    got.len() / 2,
                    want.len() / 2,
                    &got[at.min(got.len())..(at + 40).min(got.len())],
                    &want[at.min(want.len())..(at + 40).min(want.len())]
                ));
            }
            Ok(())
        }
        (Ok(_), None) => Err(format!("expected {}, got output", rec["error"])),
        (Err(e), Some(_)) => Err(format!("unexpected error {}", e)),
        (Err(_), None) => Ok(()),
    }
}

#[test]
fn tiff_open() {
    let mut t = Tally::default();
    for rec in load("tiff_open") {
        t.record(rec["name"].as_str().unwrap_or("?"), check_open(&rec));
    }
    t.report("tiff_open");
    assert_eq!(t.fail, 0);
}

#[test]
fn tiff_save() {
    let mut t = Tally::default();
    for rec in load("tiff_save") {
        t.record(rec["name"].as_str().unwrap_or("?"), check_save(&rec));
    }
    t.report("tiff_save");
    assert_eq!(t.fail, 0);
}

#[test]
fn sgi_sun_xbm() {
    let mut t = Tally::default();
    for rec in load("tiff_other") {
        let name = rec["name"].as_str().unwrap_or("?").to_string();
        if rec.get("source").is_some() {
            t.record(&name, check_save(&rec));
        } else {
            t.record(&name, check_open(&rec));
        }
    }
    t.report("sgi_sun_xbm");
    assert_eq!(t.fail, 0);
}

/// `TIFF_DEBUG=<vector name> cargo test --test tiff debug_one -- --ignored --nocapture`
#[test]
#[ignore]
fn debug_one() {
    let Ok(name) = std::env::var("TIFF_DEBUG") else { return };
    for prefix in ["tiff_open", "tiff_save", "tiff_other"] {
        for rec in load(prefix) {
            if rec["name"].as_str() != Some(name.as_str()) {
                continue;
            }
            let r = if rec.get("source").is_some() { check_save(&rec) } else { check_open(&rec) };
            eprintln!("{}: {:?}", name, r);
            let data = unhex(rec.get("input").or(rec.get("source")).unwrap().as_str().unwrap());
            if let Ok(f) = TiffFile::open(&data) {
                eprintln!("ifd offset {} tags {:?}", f.ifd.offset, f.ifd.tagdata.iter().map(|t| (t.0, t.1, t.2.len())).collect::<Vec<_>>());
                eprintln!("libtiff dir: {:?}", rustfinery::image::tiff::libtiff::read_directory(&data, f.ifd.offset).map(|d| (d.width, d.length, d.compression, d.stripoffsets, d.stripbytecounts)));
            }
        }
    }
}
