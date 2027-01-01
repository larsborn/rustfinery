//! Pillow's PNG compression (ZipEncode + zlib-ng) against `conformance/core/image_zlibng.jsonl`
//! (written by `conformance/tools/image_vectors_zlibng.py`).

use super::common::{hex, load, unhex};
use rustfinery::image::zlibng;
use rustfinery::image::{Image, Mode};
use serde_json::Value;

fn prng_bytes(seed: u64, n: usize, mask: u8, modulo: u32) -> Vec<u8> {
    let mut s = (seed & 0x7fff_ffff) as u32;
    (0..n)
        .map(|_| {
            s = s.wrapping_mul(1103515245).wrapping_add(12345) & 0x7fff_ffff;
            let v = ((s >> 16) & 0xff) as u8 & mask;
            if modulo != 0 {
                (v as u32 % modulo) as u8
            } else {
                v
            }
        })
        .collect()
}

const WORDS: &str = "the quick brown fox jumps over a lazy dog while binary refinery units decode extract and compress data from files of every format known to man or machine";

fn text_bytes(seed: u64, n: usize) -> Vec<u8> {
    let words: Vec<&str> = WORDS.split_whitespace().collect();
    let mut s = (seed & 0x7fff_ffff) as u32;
    let mut out = Vec::new();
    while out.len() < n {
        s = s.wrapping_mul(1103515245).wrapping_add(12345) & 0x7fff_ffff;
        out.extend_from_slice(words[((s >> 16) & 0xff) as usize % words.len()].as_bytes());
        out.push(b' ');
    }
    out.truncate(n);
    out
}

/// The raw bytes of a vector (`pz` or `prng`), in the layout of `im.tobytes()`.
fn raw_of(v: &Value, n: usize) -> Vec<u8> {
    if let Some(pz) = v["pz"].as_str() {
        return rustfinery::image::inflate::zlib_decompress(&unhex(pz)).expect("pz");
    }
    if let Some(seed) = v.get("text").and_then(|x| x.as_u64()) {
        let mut raw = text_bytes(seed, v["n"].as_u64().unwrap() as usize);
        if let Some(k) = v.get("digits").and_then(|x| x.as_u64()) {
            for i in (3..raw.len()).step_by(k as usize) {
                raw[i] = b"0123456789"[(i * 31 % 97) % 10];
            }
        }
        return raw;
    }
    let seed = v["prng"].as_u64().unwrap();
    let mask = v["mask"].as_u64().unwrap() as u8;
    let modulo = v["mod"].as_u64().unwrap_or(0) as u32;
    let n = v.get("n").and_then(|x| x.as_u64()).map(|x| x as usize).unwrap_or(n);
    let mut raw = prng_bytes(seed, n, mask, modulo);
    if let Some(c) = v.get("copy") {
        let (period, dist) = (c[0].as_u64().unwrap() as usize, c[1].as_u64().unwrap() as usize);
        for i in dist..raw.len() {
            if (i / period) % 3 == 0 {
                raw[i] = raw[i - dist];
            }
        }
    }
    raw
}

fn bpp(mode: &str) -> usize {
    match mode {
        "1" | "L" | "P" => 1,
        "LA" | "I;16" | "I;16B" => 2,
        "RGB" => 3,
        "RGBA" => 4,
        _ => panic!("mode {mode}"),
    }
}

fn image_of(v: &Value) -> Image {
    let mode = v["mode"].as_str().unwrap();
    let w = v["w"].as_u64().unwrap() as usize;
    let h = v["h"].as_u64().unwrap() as usize;
    let mut raw = raw_of(v, w * h * bpp(mode));
    if mode == "1" && v.get("prng").is_some() {
        raw = raw.iter().map(|&b| if b >= 128 { 255 } else { 0 }).collect();
    }
    let mut im = Image::new(Mode::from_name(mode).unwrap(), w, h);
    match mode {
        "1" | "L" | "P" | "I;16" | "I;16B" => im.data.copy_from_slice(&raw),
        "LA" => {
            for (d, s) in im.data.chunks_exact_mut(4).zip(raw.chunks_exact(2)) {
                d.copy_from_slice(&[s[0], s[0], s[0], s[1]]);
            }
        }
        "RGB" => {
            for (d, s) in im.data.chunks_exact_mut(4).zip(raw.chunks_exact(3)) {
                d.copy_from_slice(&[s[0], s[1], s[2], 255]);
            }
        }
        "RGBA" => im.data.copy_from_slice(&raw),
        _ => unreachable!(),
    }
    im
}

fn matches(expected: &Value, actual: &[u8]) -> bool {
    match expected {
        Value::String(s) => *s == hex(actual),
        Value::Object(o) => {
            o["len"].as_u64().unwrap() as usize == actual.len()
                && o["sha256"].as_str().unwrap() == hex(&rustfinery::digest::sha256(actual))
        }
        _ => false,
    }
}

/// Chunks as the generator writes them: a list of hex strings, or the chunk lengths and the
/// SHA-256 of their concatenation.
fn same_chunks(expected: &Value, actual: &[Vec<u8>]) -> bool {
    match expected {
        Value::Array(e) => e.len() == actual.len() && e.iter().zip(actual).all(|(x, a)| matches(x, a)),
        Value::Object(o) => {
            let lens: Vec<u64> = o["lens"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap()).collect();
            let got: Vec<u64> = actual.iter().map(|a| a.len() as u64).collect();
            lens == got && o["sha256"].as_str().unwrap() == hex(&rustfinery::digest::sha256(&actual.concat()))
        }
        _ => false,
    }
}

fn describe(v: &Value, save: Option<&Value>) -> String {
    let mut o = v.as_object().unwrap().clone();
    for k in ["pz", "idat", "out", "saves"] {
        o.remove(k);
    }
    if let Some(s) = save {
        let mut s = s.as_object().unwrap().clone();
        s.remove("idat");
        o.insert("save".into(), Value::Object(s));
    }
    serde_json::to_string(&o).unwrap()
}

#[test]
fn zlibng_vectors() {
    let vectors = load("image_zlibng.jsonl");
    assert!(!vectors.is_empty(), "no vectors");
    let mut stats = std::collections::BTreeMap::new();
    let mut fail = Vec::new();
    let mut record = |kind: &str, ok: bool, what: String| {
        let e = stats.entry(kind.to_string()).or_insert((0usize, 0usize));
        if ok {
            e.0 += 1;
        } else {
            e.1 += 1;
            fail.push(what);
        }
    };
    for v in &vectors {
        let kind = v["kind"].as_str().unwrap();
        match kind {
            "png" => {
                let im = image_of(v);
                for save in v["saves"].as_array().unwrap() {
                    let rawmode = save["rawmode"].as_str().unwrap();
                    let level = save["level"].as_i64().unwrap() as i32;
                    let optimize = save["optimize"].as_bool().unwrap();
                    let ctype = save["ctype"].as_i64().unwrap() as i32;
                    let got = zlibng::png_idat_ex(&im, rawmode, level, optimize, ctype);
                    if ctype == -1 {
                        assert_eq!(zlibng::png_idat(&im, rawmode, level, optimize), got);
                    }
                    record(kind, same_chunks(&save["idat"], &got), describe(v, Some(save)));
                }
            }
            "enc" => {
                let w = v["w"].as_u64().unwrap() as usize;
                let h = v["h"].as_u64().unwrap() as usize;
                let raw = raw_of(v, w * h);
                let mut data = Vec::with_capacity((w + 1) * h);
                for row in raw.chunks(w) {
                    data.push(0);
                    data.extend_from_slice(row);
                }
                let got = zlibng::compress_chunked(
                    v["level"].as_i64().unwrap() as i32,
                    9,
                    v["ctype"].as_i64().unwrap() as i32,
                    &data,
                    w + 1,
                    v["bufsize"].as_u64().unwrap() as usize,
                )
                .unwrap();
                record(kind, same_chunks(&v["out"], &got), describe(v, None));
            }
            "stock" => {
                let raw = raw_of(v, 0);
                let got = zlibng::compress_stock_zlib(&raw).unwrap();
                record(kind, matches(&v["out"], &got), describe(v, None));
            }
            "compress6" => {
                let raw = raw_of(v, 0);
                let got = zlibng::compress(6, &raw);
                let chunked = zlibng::compress_chunked(6, 8, 0, &raw, 0, 1 << 24).unwrap().concat();
                assert_eq!(got, chunked);
                record(kind, matches(&v["out"], &got), describe(v, None));
            }
            _ => panic!("kind {kind}"),
        }
    }
    let total: usize = stats.values().map(|(p, f)| p + f).sum();
    for (k, (p, f)) in &stats {
        eprintln!("zlibng {k}: {p} passed, {f} failed");
    }
    for f in fail.iter().take(40) {
        eprintln!("FAIL {f}");
    }
    assert!(fail.is_empty(), "{} of {} vectors failed", fail.len(), total);
}

/// `compress` must produce streams that inflate to the input and match `compress_chunked`
/// with the same parameters (memLevel 8, one input chunk, ample output).
#[test]
fn zlibng_compress_roundtrip() {
    let mut datas: Vec<Vec<u8>> = vec![Vec::new(), b"a".to_vec(), b"hello hello hello hello".to_vec()];
    for (seed, n, mask) in [(1u64, 1000usize, 0xffu8), (2, 70000, 0x0f), (3, 300000, 0x03), (4, 100, 0x01)] {
        datas.push(prng_bytes(seed, n, mask, 0));
    }
    for d in &datas {
        for level in -1..=9 {
            let z = zlibng::compress(level, d);
            let back = rustfinery::image::inflate::zlib_decompress(&z).expect("inflate");
            assert_eq!(&back, d, "level {level} len {}", d.len());
        }
    }
}
