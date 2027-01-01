//! Differential tests of `rustfinery::image::tiff::fax` (port of libtiff 4.7.2's CCITT codecs)
//! against vectors that libtiff computed through Pillow 13.0.0
//! (`conformance/core/tiff_fax.jsonl`, written by `conformance/tools/tiff_fax_vectors.py`).
//!
//! Vector kinds:
//! - `{"op":"encode", ..., "rows":n, "rows_data":hex, "out":hex}`: one strip encoded by libtiff.
//! - `{"op":"decode", ..., "rows":n, "pre":hex, "pre_out":hex, "data":hex, "ok":bool,
//!   "out":hex|null}`: a two-strip file decoded by Pillow. Strip 0 (`pre`) is valid and decodes
//!   to `pre_out` into a zeroed buffer; strip 1 (`data`, possibly mutated) is then decoded by the
//!   same decoder into the same buffer (Pillow reuses it), so rows libtiff leaves untouched keep
//!   strip 0's pixels. `ok` is whether libtiff's decode succeeded; `out` is the buffer after a
//!   successful decode (Pillow drops the strip on failure, so there is nothing to compare then).



use rustfinery::image::tiff::fax;
use std::path::PathBuf;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn load() -> Vec<serde_json::Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core").join("tiff_fax.jsonl");
    let text = std::fs::read_to_string(&path).expect("tiff_fax.jsonl missing");
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn params(v: &serde_json::Value) -> fax::Params {
    let mut p = fax::Params::new(v["compression"].as_u64().unwrap() as u16, v["width"].as_u64().unwrap() as usize);
    p.group3_options = v["g3opts"].as_u64().unwrap_or(0) as u32;
    p.fill_order = v["fill"].as_u64().unwrap_or(1) as u16;
    p.y_resolution = v["yres"].as_f64().unwrap_or(0.0) as f32;
    p.resolution_unit = v["unit"].as_u64().unwrap_or(2) as u16;
    p
}

fn check(v: &serde_json::Value) -> Result<(), String> {
    let p = params(v);
    let rb = p.width.div_ceil(8);
    let rows = v["rows"].as_u64().unwrap() as usize;
    match v["op"].as_str().unwrap() {
        "encode" => {
            let data = unhex(v["rows_data"].as_str().unwrap());
            let got = fax::encode(&p, &data, rb)?;
            let want = v["out"].as_str().unwrap();
            if hex(&got) != want {
                return Err(format!("encode: got {} want {}", hex(&got), want));
            }
        }
        "decode" => {
            let mut dec = fax::Decoder::new(&p, rb)?;
            let mut buf = vec![0u8; rows * rb];
            let pre = unhex(v["pre"].as_str().unwrap());
            dec.decode_strip(&pre, &mut buf).map_err(|e| format!("pre strip failed: {}", e))?;
            if hex(&buf) != v["pre_out"].as_str().unwrap() {
                return Err(format!("pre strip: got {} want {}", hex(&buf), v["pre_out"].as_str().unwrap()));
            }
            dec.odd_address = v["odd"].as_u64().unwrap_or(0) != 0;
            let data = unhex(v["data"].as_str().unwrap());
            let res = dec.decode_strip(&data, &mut buf);
            let want_ok = v["ok"].as_bool().unwrap();
            if res.is_ok() != want_ok {
                return Err(format!("decode: ok={} ({:?}) want ok={}", res.is_ok(), res.err(), want_ok));
            }
            if want_ok {
                let want = v["out"].as_str().unwrap();
                if hex(&buf) != want {
                    return Err(format!("decode: got {} want {}", hex(&buf), want));
                }
            }
        }
        op => return Err(format!("unknown op {}", op)),
    }
    Ok(())
}

#[test]
fn tiff_fax_vectors() {
    let vectors = load();
    assert!(!vectors.is_empty());
    let mut fails = 0usize;
    let mut counts = std::collections::BTreeMap::<String, (usize, usize)>::new();
    for (i, v) in vectors.iter().enumerate() {
        let key = format!("{}/{}", v["op"].as_str().unwrap_or("?"), v["compression"]);
        let entry = counts.entry(key.clone()).or_default();
        entry.0 += 1;
        if let Err(e) = check(v) {
            entry.1 += 1;
            fails += 1;
            if fails <= 20 {
                let note = v["note"].as_str().unwrap_or("");
                eprintln!("vector {} ({}, g3opts {}, fill {}, width {}, {}): {}", i, key, v["g3opts"], v["fill"], v["width"], note, e);
            }
        }
    }
    for (k, (n, f)) in &counts {
        eprintln!("{:<16} {:>6} vectors, {:>4} failing", k, n, f);
    }
    eprintln!("total {} vectors, {} failing", vectors.len(), fails);
    assert_eq!(fails, 0, "{} of {} fax vectors fail", fails, vectors.len());
}
