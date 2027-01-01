//! Differential tests of `rustfinery::image::webp` against Pillow 13.0.0 with libwebp 1.6.0:
//!
//! - `conformance/core/webp_save_*.jsonl` (written by `conformance/tools/webp_vectors.py`):
//!   `Image.save(fp, 'WEBP', **options)` for images of every mode, lossy and lossless;
//! - `conformance/core/webp_decode*.jsonl` (written by `conformance/tools/webp_decode_vectors.py`):
//!   `Image.open` of WebP files (lossy, lossless, alpha, animation) with the decoded frames;
//! - `conformance/core/webp_lossless_*.jsonl` (written by `conformance/tools/webp_lossless_vectors.py`):
//!   lossless saves of raw RGB/RGBA pixels, and ALPH payloads of lossy saves, which are the
//!   output of the lossless encoder for the alpha plane.

use rustfinery::error::Error;
use rustfinery::image::webp::{self, SaveOptions};
use rustfinery::image::{open, Image, InfoValue, Mode};
use serde_json::Value;
use std::path::PathBuf;

fn core_files(prefix: &str) -> Vec<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core");
    let mut out: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy();
            n.starts_with(prefix) && n.ends_with(".jsonl")
        })
        .collect();
    out.sort();
    out
}

fn load(prefix: &str) -> Vec<Value> {
    let mut recs = Vec::new();
    for p in core_files(prefix) {
        let text = std::fs::read_to_string(&p).unwrap();
        for l in text.lines().filter(|l| !l.trim().is_empty()) {
            recs.push(serde_json::from_str(l).unwrap());
        }
    }
    recs
}

fn unhex(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("h:").unwrap_or(s);
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn options(v: &Value) -> SaveOptions {
    let mut o = SaveOptions::default();
    if let Some(x) = v.get("lossless") {
        o.lossless = x.as_bool().unwrap();
    }
    if let Some(x) = v.get("quality") {
        o.quality = x.as_f64().unwrap();
    }
    if let Some(x) = v.get("alpha_quality") {
        o.alpha_quality = x.as_f64().unwrap();
    }
    if let Some(x) = v.get("method") {
        o.method = x.as_i64().unwrap();
    }
    if let Some(x) = v.get("exact") {
        o.exact = x.as_bool().unwrap();
    }
    o
}

fn check_save(prefix: &str) {
    let recs = load(prefix);
    assert!(!recs.is_empty(), "no vectors for {}", prefix);
    let mut failures = Vec::new();
    let mut passed = 0;
    for rec in &recs {
        let name = rec["name"].as_str().unwrap();
        let input = unhex(rec["input"].as_str().unwrap());
        let opts = options(&rec["options"]);
        let img = match open::open(&input) {
            Ok(i) => i,
            Err(e) => {
                failures.push(format!("{} {}: input not decoded: {:?}", name, rec["options"], e));
                continue;
            }
        };
        let got = webp::save_with(&img, &opts);
        match (&got, rec["output"].as_str()) {
            (Ok(bytes), Some(exp)) => {
                if hex(bytes) == exp {
                    passed += 1;
                } else {
                    failures.push(format!("{} {}: output differs ({} vs {} bytes)", name, rec["options"], bytes.len(), exp.len() / 2));
                }
            }
            (Err(_), None) => passed += 1,
            (Ok(_), None) => failures.push(format!("{} {}: expected {}", name, rec["options"], rec["error"])),
            (Err(e), Some(_)) => failures.push(format!("{} {}: error {:?}", name, rec["options"], e)),
        }
    }
    eprintln!("{}: {} passed, {} failed", prefix, passed, failures.len());
    for f in failures.iter().take(20) {
        eprintln!("  {}", f);
    }
    assert!(failures.is_empty(), "{} of {} vectors failed", failures.len(), recs.len());
}

#[test]
fn webp_save_lossy() {
    check_save("webp_save_lossy");
}

#[test]
fn webp_save_lossless() {
    check_save("webp_save_lossless");
}

/// `image.tobytes()` of an 8-bit image.
fn tobytes(img: &Image) -> Vec<u8> {
    match img.mode {
        Mode::RGB => img.data.chunks_exact(4).flat_map(|p| p[..3].to_vec()).collect(),
        _ => img.data.clone(),
    }
}

fn error_text(e: &Error) -> String {
    match e {
        Error::Value(m) => format!("ValueError: {}", m),
        Error::Io(m) => format!("OSError: {}", m),
        other => format!("{:?}", other),
    }
}

fn info_json(img: &Image) -> serde_json::Map<String, Value> {
    let mut out = serde_json::Map::new();
    for (k, v) in &img.info {
        let v = match v {
            InfoValue::Int(i) => Value::from(*i),
            InfoValue::Bytes(b) => Value::from(format!("h:{}", hex(b))),
            // the background tuple
            InfoValue::Text(t) => Value::Array(
                t.trim_matches(|c| c == '(' || c == ')').split(", ").map(|x| Value::from(x.parse::<i64>().unwrap())).collect(),
            ),
            other => Value::from(format!("{:?}", other)),
        };
        out.insert(k.clone(), v);
    }
    out
}

#[test]
fn webp_decode() {
    let recs = load("webp_decode");
    assert!(!recs.is_empty(), "no decode vectors");
    let mut failures = Vec::new();
    let mut passed = 0;
    for rec in &recs {
        let name = rec["name"].as_str().unwrap();
        let input = unhex(rec["input"].as_str().unwrap());
        let exp_err = rec["error"].as_str();
        let mut problems = Vec::new();
        match webp::open_frames(&input, 4) {
            Err(e) => {
                if !exp_err.map(|x| x.starts_with("open:")).unwrap_or(false) {
                    problems.push(format!("open error {} vs {:?}", error_text(&e), exp_err));
                }
            }
            Ok(got) => {
                let got_err = got.error.as_ref().map(|e| {
                    let k = got.frames.len();
                    let stage = if k == 0 { "load".to_string() } else { format!("frame{}", k) };
                    format!("{}: {}", stage, error_text(e))
                });
                if got_err.as_deref() != exp_err {
                    problems.push(format!("error {:?} vs {:?}", got_err, exp_err));
                }
                let first = got.frames.first();
                if let Some(img) = first {
                    if Some(img.mode.name()) != rec["mode"].as_str() {
                        problems.push(format!("mode {} vs {}", img.mode.name(), rec["mode"]));
                    }
                    if rec["size"] != serde_json::json!([img.width, img.height]) {
                        problems.push(format!("size {}x{} vs {}", img.width, img.height, rec["size"]));
                    }
                    if let Some(exp) = rec["info"].as_object() {
                        let got_info = info_json(img);
                        if &got_info != exp {
                            problems.push(format!("info {:?} vs {:?}", got_info, exp));
                        }
                    }
                }
                if rec["n_frames"].as_u64() != Some(got.n_frames as u64) {
                    problems.push(format!("n_frames {} vs {}", got.n_frames, rec["n_frames"]));
                }
                let exp_frames = rec["frames"].as_array().unwrap();
                if exp_frames.len() != got.frames.len() {
                    problems.push(format!("{} frames vs {}", got.frames.len(), exp_frames.len()));
                }
                for (k, (e, g)) in exp_frames.iter().zip(got.frames.iter()).enumerate() {
                    if e.as_str().unwrap() != hex(&tobytes(g)) {
                        problems.push(format!("frame {} pixels differ", k));
                    }
                }
                for (k, (fi, g)) in rec["frame_info"].as_array().unwrap().iter().zip(got.frames.iter()).enumerate() {
                    let ts = g.info_get("timestamp");
                    let du = g.info_get("duration");
                    if ts != Some(&InfoValue::Int(fi[0].as_i64().unwrap())) || du != Some(&InfoValue::Int(fi[1].as_i64().unwrap())) {
                        problems.push(format!("frame {} timing {:?}/{:?} vs {}", k, ts, du, fi));
                    }
                }
            }
        }
        if problems.is_empty() {
            passed += 1;
        } else {
            failures.push(format!("{}: {}", name, problems.join("; ")));
        }
    }
    eprintln!("webp_decode: {} passed, {} failed", passed, failures.len());
    for f in failures.iter().take(20) {
        eprintln!("  {}", f);
    }
    assert!(failures.is_empty(), "{} of {} decode vectors failed", failures.len(), recs.len());
}

#[test]
fn webp_lossless_pixels() {
    let recs: Vec<Value> = load("webp_lossless_").into_iter().filter(|r| r.get("pixels").is_some()).collect();
    assert!(!recs.is_empty(), "no lossless vectors");
    let mut failures = Vec::new();
    for rec in &recs {
        let mode = Mode::from_name(rec["mode"].as_str().unwrap()).unwrap();
        let (w, h) = (rec["size"][0].as_u64().unwrap() as usize, rec["size"][1].as_u64().unwrap() as usize);
        let px = unhex(rec["pixels"].as_str().unwrap());
        let mut img = Image::new(mode, w, h);
        let bands = if mode == Mode::RGBA { 4 } else { 3 };
        for i in 0..w * h {
            img.data[4 * i..4 * i + bands].copy_from_slice(&px[bands * i..bands * i + bands]);
            if bands == 3 {
                img.data[4 * i + 3] = 255;
            }
        }
        let got = webp::save_with(&img, &options(&rec["options"])).map(|b| hex(&b)).unwrap_or_default();
        if got != rec["output"].as_str().unwrap() {
            failures.push(format!("{} {}", rec["name"], rec["options"]));
        }
    }
    eprintln!("webp_lossless_pixels: {} passed, {} failed", recs.len() - failures.len(), failures.len());
    for f in failures.iter().take(20) {
        eprintln!("  {}", f);
    }
    assert!(failures.is_empty());
}

#[test]
fn webp_lossless_alpha_streams() {
    let recs = load("webp_lossless_alpha");
    assert!(!recs.is_empty(), "no alpha stream vectors");
    let mut failures = Vec::new();
    for rec in &recs {
        let (w, h) = (rec["size"][0].as_u64().unwrap() as usize, rec["size"][1].as_u64().unwrap() as usize);
        let argb: Vec<u32> = unhex(rec["alpha"].as_str().unwrap()).iter().map(|&a| (a as u32) << 8).collect();
        let o = &rec["options"];
        let config = webp::vp8l_enc::Config {
            quality: o["quality"].as_f64().unwrap() as f32,
            method: o["method"].as_i64().unwrap() as i32,
            exact: o["exact"].as_bool().unwrap(),
            ..webp::vp8l_enc::Config::default()
        };
        let got = webp::vp8l_enc::encode_stream(&config, &argb, w, h).map(|b| hex(&b)).unwrap_or_default();
        if got != rec["output"].as_str().unwrap() {
            failures.push(rec["name"].to_string());
        }
    }
    eprintln!("webp_lossless_alpha_streams: {} passed, {} failed", recs.len() - failures.len(), failures.len());
    assert!(failures.is_empty(), "{:?}", failures);
}
