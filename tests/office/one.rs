//! Library tests of onenote.
#![cfg(any(not(office_only), office_one))]
//!
//! Compares `rustfinery::ole::onenote` (the port of what `xtone` uses of pyOneNote) with what
//! pyOneNote computes for the corpus in `conformance/core/office_one.jsonl` (written by
//! `conformance/tools/office_vectors_one.py`, which documents the format).
//!
//!     RUSTFLAGS="--cfg office_only --cfg office_one" cargo test --no-default-features \
//!       --features formats-office --test office one

use std::fs;
use std::path::Path;

use rustfinery::ole::onenote::OneDocument;
use serde_json::{json, Value};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|k| u8::from_str_radix(&text[2 * k..2 * k + 2], 16).unwrap()).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn analyze(data: &[u8]) -> Value {
    let Ok(document) = OneDocument::new(data) else { return json!({ "open": "error" }) };
    let Ok(files) = document.get_files() else { return json!({ "files": "error" }) };
    let files: Vec<Value> =
        files.iter().map(|f| json!([f.guid, f.extension, f.content.as_ref().map(|c| hex(c))])).collect();
    json!({ "files": files })
}

#[test]
fn onenote_vectors() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core/office_one.jsonl");
    let text = fs::read_to_string(&path).expect("conformance/core/office_one.jsonl");
    let (mut passed, mut failed) = (0, 0);
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let vector: Value = serde_json::from_str(line).unwrap();
        let got = analyze(&unhex(vector["input"].as_str().unwrap()));
        if got == vector["result"] {
            passed += 1;
        } else {
            failed += 1;
            if failed <= 20 {
                let mut g = got.to_string();
                g.truncate(500);
                let mut w = vector["result"].to_string();
                w.truncate(500);
                eprintln!("{}:\n   want {}\n   got  {}", vector["name"], w, g);
            }
        }
    }
    eprintln!("office_one: {} passed, {} failed", passed, failed);
    assert_eq!(failed, 0);
}
