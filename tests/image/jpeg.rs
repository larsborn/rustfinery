//! Differential tests of `rustfinery::image::jpeg` against Pillow 13.0.0 / libjpeg-turbo 3.2.0
//! (`conformance/core/image_jpeg*.jsonl`, written by `conformance/tools/image_vectors_jpeg.py`).

use super::common::{hex, load, unhex};
use rustfinery::error::Error;
use rustfinery::image::{jpeg, Image, InfoValue, Mode};
use serde_json::{json, Value};

/// `image.tobytes()`.
fn tobytes(img: &Image) -> Vec<u8> {
    match img.mode {
        Mode::L | Mode::One | Mode::P => img.data.clone(),
        Mode::RGB | Mode::YCbCr => img.data.chunks_exact(4).flat_map(|p| p[..3].to_vec()).collect(),
        _ => img.data.clone(),
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

fn info_json(img: &Image) -> Value {
    let keys = [
        "jfif", "jfif_version", "dpi", "jfif_unit", "jfif_density", "exif", "xmp", "flashpix", "icc_profile", "adobe",
        "adobe_transform", "mp", "mpoffset", "comment", "progressive", "progression",
    ];
    let mut out = Vec::new();
    for (k, v) in &img.info {
        if !keys.contains(&k.as_str()) {
            continue;
        }
        let v = match v {
            InfoValue::Int(i) => json!(i),
            InfoValue::Float(f) => json!(f),
            InfoValue::Bytes(b) => json!({ "hex": hex(b) }),
            InfoValue::Text(t) => json!(t),
            InfoValue::Pair(a, b) => json!([a, b]),
        };
        out.push(json!([k, v]));
    }
    Value::Array(out)
}

fn error_text(e: &Error) -> String {
    match e {
        Error::Value(m) if m == "cannot identify image file" => format!("UnidentifiedImageError: {}", m),
        Error::Value(m) => format!("ValueError: {}", m),
        Error::Io(m) => format!("OSError: {}", m),
        other => format!("{:?}", other),
    }
}

fn floats_close(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Array(x), Value::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| floats_close(p, q)),
        (Value::Number(p), Value::Number(q)) => {
            let (p, q) = (p.as_f64().unwrap(), q.as_f64().unwrap());
            (p - q).abs() <= 1e-9 * p.abs().max(1.0)
        }
        _ => a == b,
    }
}

#[test]
fn jpeg_decode() {
    let recs = load("image_jpeg.jsonl");
    assert!(!recs.is_empty(), "no vectors");
    let mut failures = Vec::new();
    let mut unsupported = Vec::new();
    let mut passed = 0;
    for rec in &recs {
        let name = rec["name"].as_str().unwrap();
        let input = unhex(rec["input"].as_str().unwrap());
        let result = jpeg::decode(&input);
        match (rec.get("error"), result) {
            (Some(expected), Err(e)) => {
                let got = error_text(&e);
                if let Error::NotImplemented(_) = e {
                    unsupported.push(format!("{}: expected {}", name, expected));
                } else if got != expected.as_str().unwrap() {
                    failures.push(format!("{}: error {:?}, expected {:?}", name, got, expected));
                } else {
                    passed += 1;
                }
            }
            (Some(expected), Ok(img)) => {
                failures.push(format!("{}: decoded {}x{} {:?}, expected error {}", name, img.width, img.height, img.mode, expected))
            }
            (None, Err(e)) => {
                if let Error::NotImplemented(_) = e {
                    unsupported.push(format!("{}: {}", name, e));
                } else {
                    failures.push(format!("{}: error {:?}, expected an image", name, error_text(&e)));
                }
            }
            (None, Ok(img)) => {
                let mut problems = Vec::new();
                if img.format.unwrap_or("") != rec["format"].as_str().unwrap() {
                    problems.push(format!("format {:?}", img.format));
                }
                if img.mode.name() != rec["mode"].as_str().unwrap() {
                    problems.push(format!("mode {}", img.mode.name()));
                }
                if json!([img.width, img.height]) != rec["size"] {
                    problems.push(format!("size {}x{}", img.width, img.height));
                }
                let px = tobytes(&img);
                if let Some(p) = rec.get("pixels") {
                    let expected = unhex(p.as_str().unwrap());
                    if px != expected {
                        let diff = px.iter().zip(&expected).filter(|(a, b)| a != b).count();
                        let first = px.iter().zip(&expected).position(|(a, b)| a != b);
                        problems.push(format!("pixels differ ({} of {}, first at {:?})", diff, expected.len(), first));
                    }
                } else {
                    let (crc, len) = (rec["crc"].as_u64().unwrap() as u32, rec["len"].as_u64().unwrap() as usize);
                    if crc32(&px) != crc || px.len() != len {
                        problems.push("pixel checksum differs".into());
                    }
                }
                let info = info_json(&img);
                if !floats_close(&info, &rec["info"]) {
                    problems.push(format!("info {} vs {}", info, rec["info"]));
                }
                if problems.is_empty() {
                    passed += 1;
                } else {
                    failures.push(format!("{}: {}", name, problems.join("; ")));
                }
            }
        }
    }
    eprintln!(
        "jpeg decode: {} vectors, {} passed, {} failed, {} not implemented",
        recs.len(),
        passed,
        failures.len(),
        unsupported.len()
    );
    for u in &unsupported {
        eprintln!("  not implemented: {}", u);
    }
    for f in &failures {
        eprintln!("  FAIL {}", f);
    }
    assert!(failures.is_empty(), "{} JPEG decode vectors failed", failures.len());
}

#[test]
fn jpeg_save() {
    let recs = load("image_jpeg_save.jsonl");
    assert!(!recs.is_empty(), "no vectors");
    let mut failures = Vec::new();
    let mut passed = 0;
    for rec in &recs {
        let name = rec["name"].as_str().unwrap();
        let mode = Mode::from_name(rec["mode"].as_str().unwrap()).unwrap();
        let (w, h) = (rec["size"][0].as_u64().unwrap() as usize, rec["size"][1].as_u64().unwrap() as usize);
        let raw = unhex(rec["pixels"].as_str().unwrap());
        let mut img = Image::new(mode, w, h);
        match mode {
            Mode::RGB | Mode::YCbCr => {
                for (i, p) in raw.chunks_exact(3).enumerate() {
                    img.data[i * 4..i * 4 + 3].copy_from_slice(p);
                    img.data[i * 4 + 3] = 255;
                }
            }
            Mode::One => {
                // tobytes() packs mode "1" into bits, rows padded to whole bytes
                let stride = (w + 7) / 8;
                for y in 0..h {
                    for x in 0..w {
                        let bit = raw[y * stride + x / 8] >> (7 - (x % 8)) & 1;
                        img.data[y * w + x] = if bit != 0 { 255 } else { 0 };
                    }
                }
            }
            Mode::LA => {
                for (i, p) in raw.chunks_exact(2).enumerate() {
                    img.data[i * 4..i * 4 + 4].copy_from_slice(&[p[0], p[0], p[0], p[1]]);
                }
            }
            _ => {
                if raw.len() == img.data.len() {
                    img.data.copy_from_slice(&raw);
                }
            }
        }
        if let Some(c) = rec.get("comment") {
            if let Some(hx) = c.get("hex") {
                img.info_set("comment", InfoValue::Bytes(unhex(hx.as_str().unwrap())));
            } else {
                img.info_set("comment", InfoValue::Text(c["text"].as_str().unwrap().to_string()));
            }
        }
        let params = &rec["params"];
        let quality = params.get("quality").map(|q| q.as_i64().unwrap() as i32).unwrap_or(75);
        let subsampling = params.get("subsampling").map(|s| s.as_u64().unwrap() as u8);
        let result = if rec["format"] == "MPO" {
            jpeg::encode_mpo(&img)
        } else if params.as_object().map(|o| o.is_empty()).unwrap_or(true) {
            jpeg::encode(&img)
        } else {
            jpeg::encode_with(&img, quality, subsampling)
        };
        match (rec.get("expected"), result) {
            (Some(exp), Ok(bytes)) => {
                let exp = unhex(exp.as_str().unwrap());
                if bytes == exp {
                    passed += 1;
                } else {
                    let first = bytes.iter().zip(&exp).position(|(a, b)| a != b);
                    failures.push(format!("{}: bytes differ (len {} vs {}, first at {:?})", name, bytes.len(), exp.len(), first));
                }
            }
            (Some(_), Err(e)) => failures.push(format!("{}: error {}", name, e)),
            (None, Ok(_)) => failures.push(format!("{}: encoded, expected {}", name, rec["error"])),
            (None, Err(e)) => {
                if error_text(&e) == rec["error"].as_str().unwrap() {
                    passed += 1;
                } else {
                    failures.push(format!("{}: error {:?}, expected {}", name, error_text(&e), rec["error"]));
                }
            }
        }
    }
    eprintln!("jpeg save: {} vectors, {} passed, {} failed", recs.len(), passed, failures.len());
    for f in &failures {
        eprintln!("  FAIL {}", f);
    }
    assert!(failures.is_empty(), "{} JPEG save vectors failed", failures.len());
}

/// Mutated corpus inputs must give an image or an error, never a panic.
#[test]
fn jpeg_mutations_do_not_panic() {
    let recs = load("image_jpeg.jsonl");
    let rounds: usize = std::env::var("RF_JPEG_FUZZ").ok().and_then(|v| v.parse().ok()).unwrap_or(3);
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for rec in &recs {
        let input = unhex(rec["input"].as_str().unwrap());
        if input.len() < 4 || input.len() > 20000 {
            continue;
        }
        for _ in 0..rounds {
            let mut d = input.clone();
            let n = 1 + (next() % 4) as usize;
            for _ in 0..n {
                let pos = (next() as usize) % d.len();
                match next() % 4 {
                    0 => d[pos] ^= 1 << (next() % 8),
                    1 => d[pos] = 0xff,
                    2 => d[pos] = (next() & 0xff) as u8,
                    _ => d.truncate(pos.max(3)),
                }
            }
            let _ = jpeg::decode(&d);
        }
    }
}

#[test]
fn jpeg_accept() {
    assert!(jpeg::accept(b"\xff\xd8\xff\xe0"));
    assert!(jpeg::accept(b"\xff\xd8\xff"));
    assert!(!jpeg::accept(b"\xff\xd8"));
    assert!(!jpeg::accept(b"\xff\xd9\xff"));
}
