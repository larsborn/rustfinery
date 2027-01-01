//! Differential tests of `Ps1IexInlining` (`src/scripts/ps1/deobfuscation/iexinline.rs`) against
//! the rows `conformance/tools/scripts_ps1_pass_iexinline_vectors.py` records:
//!
//! - `conformance/core/scripts_ps1_pass_iexinline.jsonl`: parse, one model cache, one run of the
//!   pass, then `changed` and the synthesized tree (or the exception) are compared;
//! - `conformance/core/scripts_ps1_iex_inflate.jsonl`: `zlib.decompress(data, -15)` and
//!   `gzip.decompress(data)` against [`zlib_decompress_raw`] and [`gzip_decompress`].
//!
//! Environment variables: `RF_VERBOSE` prints every difference instead of the first few,
//! `RF_FILTER` restricts the pass run to rows whose source contains the given text.
#![cfg(feature = "scripting-ps1")]

#[path = "ps1_iex/common.rs"]
mod common;

use std::fs;
use std::path::Path;

use rustfinery::scripts::ps1::deobfuscation::iexinline::{gzip_decompress, spec, zlib_decompress_raw};
use serde_json::{json, Value as Json};
use sha2::{Digest, Sha256};

#[test]
fn iexinline() {
    common::run("scripts_ps1_pass_iexinline.jsonl", spec());
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|k| u8::from_str_radix(&text[k..k + 2], 16).unwrap()).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn inflate() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core/scripts_ps1_iex_inflate.jsonl");
    let text = fs::read_to_string(path).expect("the vectors exist");
    let mut failures = 0;
    let mut total = 0;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let row: Json = serde_json::from_str(line).unwrap();
        let data = unhex(row["data"].as_str().unwrap());
        let out = match row["kind"].as_str().unwrap() {
            "gzip" => gzip_decompress(&data),
            _ => zlib_decompress_raw(&data),
        };
        let got = match out {
            None => Json::Null,
            Some(out) if out.len() <= 2048 => Json::String(hex(&out)),
            Some(out) => json!({"len": out.len(), "sha256": hex(&Sha256::digest(&out))}),
        };
        total += 1;
        if got != row["out"] {
            failures += 1;
            if failures <= 10 {
                let shown: String = row["data"].as_str().unwrap().chars().take(120).collect();
                eprintln!("--- {} {}\n    expected {}\n    got      {}", row["kind"], shown, row["out"], got);
            }
        }
    }
    eprintln!("scripts_ps1_iex_inflate.jsonl: {failures} of {total} rows fail");
    assert!(total > 0);
    assert_eq!(failures, 0);
}
