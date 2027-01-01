//! Differential tests of the MuPDF document model (`rustfinery::pdf::mupdf`) against pymupdf.
//!
//! The vectors in `conformance/core/pdf_mupdf.jsonl` are written by
//! `conformance/tools/pdf_vectors.py core`: for every document of the PDF corpus and password,
//! whether pymupdf opens it, needs a password and accepts the password, its metadata, page
//! count and page images, and the bytes that `pdfcrypt` writes. The second element of the /ID
//! array of that output is random (MuPDF replaces it on every save); it is masked on both sides.
//!
//!     cargo test --no-default-features --features formats,formats-archive,compression,crypto-cipher,crypto-hash --test pdf -- --nocapture
//!
//! Set `PDF_VERBOSE=1` to see every mismatch.

#![cfg(feature = "formats")]

use std::fs;
use std::path::PathBuf;

use rustfinery::chunk::Chunk;
use rustfinery::pdf::mupdf;
use rustfinery::unit::Instance;
use serde_json::Value;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|k| u8::from_str_radix(&text[2 * k..2 * k + 2], 16).unwrap()).collect()
}

/// Skips one string token (literal or hexadecimal) at the position and returns its end.
fn skip_string(data: &[u8], mut i: usize) -> Option<usize> {
    match data.get(i)? {
        b'<' => {
            while i < data.len() && data[i] != b'>' {
                i += 1;
            }
            Some(i + 1)
        }
        b'(' => {
            let mut depth = 0;
            while i < data.len() {
                match data[i] {
                    b'\\' => i += 1,
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(i + 1);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            None
        }
        _ => None,
    }
}

/// Replaces the second string of the /ID array in the last trailer with a placeholder.
fn mask_id(data: &[u8]) -> Vec<u8> {
    let Some(t) = data.windows(8).rposition(|w| w == b"trailer\n") else { return data.to_vec() };
    let Some(k) = data[t..].windows(4).position(|w| w == b"/ID[") else { return data.to_vec() };
    let start = t + k + 4;
    let Some(first_end) = skip_string(data, start) else { return data.to_vec() };
    let Some(second_end) = skip_string(data, first_end) else { return data.to_vec() };
    // The first string is random too if the input has no /ID.
    let mut out = data[..start].to_vec();
    out.extend_from_slice(b"<MASKED>");
    out.extend_from_slice(&data[second_end..]);
    out
}

fn json_metadata(md: &[(&'static str, Option<String>)]) -> Value {
    Value::Array(
        md.iter()
            .map(|(k, v)| {
                Value::Array(vec![
                    Value::String(k.to_string()),
                    match v {
                        Some(s) => Value::String(s.clone()),
                        None => Value::Null,
                    },
                ])
            })
            .collect(),
    )
}

#[test]
fn mupdf_model() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance/core/pdf_mupdf.jsonl");
    let text = fs::read_to_string(&path).expect("vector file");
    let verbose = std::env::var("PDF_VERBOSE").is_ok();
    let (mut pass, mut fail) = (0usize, 0usize);
    let mut failures: Vec<String> = Vec::new();
    let mut check = |ok: bool, what: String| {
        if ok {
            pass += 1;
        } else {
            fail += 1;
            failures.push(what);
        }
    };
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let row: Value = serde_json::from_str(line).unwrap();
        let name = row["name"].as_str().unwrap().to_string();
        let password = row["password"].as_str().map(|s| s.to_string());
        let label = format!("{} [{}]", name, password.as_deref().unwrap_or("-"));
        let data = unhex(row["input"].as_str().unwrap());
        let opened = mupdf::Document::open(&data);
        check(opened.is_ok() == row.get("open").is_none(), format!("{}: open differs ({:?})", label, opened.as_ref().err()));
        if let Ok(mut doc) = opened {
            if let Some(want) = row.get("needs_password").and_then(Value::as_bool) {
                check(doc.needs_password() == want, format!("{}: needs_password differs", label));
            }
            if let (Some(want), Some(pw)) = (row.get("authenticated").and_then(Value::as_bool), password.as_deref()) {
                let got = doc.authenticate(pw);
                check(got == want, format!("{}: authenticate differs: {} vs {}", label, got, want));
            }
            if let Some(want) = row.get("metadata") {
                let got = json_metadata(&doc.metadata().unwrap_or_default());
                check(&got == want, format!("{}: metadata differs:\n      want {}\n      got  {}", label, want, got));
            }
            if let Some(want) = row.get("pages") {
                let got = doc.page_count();
                match (want.as_u64(), &got) {
                    (Some(n), Ok(m)) => check(n as usize == *m, format!("{}: page count {} vs {}", label, m, n)),
                    (None, Err(_)) => check(true, String::new()),
                    _ => check(false, format!("{}: page count differs: {:?} vs {}", label, got, want)),
                }
                if let (Ok(count), Some(images)) = (got, row.get("images").and_then(Value::as_array)) {
                    for k in 0..count.min(images.len()) {
                        let got = doc.page_images(k);
                        let want = &images[k];
                        match (want.as_array(), &got) {
                            (Some(list), Ok(items)) => {
                                let got_json: Vec<Value> =
                                    items.iter().map(|(x, e)| serde_json::json!([x, e])).collect();
                                check(
                                    &got_json == list,
                                    format!("{}: images of page {} differ: {:?} vs {:?}", label, k, got_json, list),
                                );
                            }
                            (None, Err(_)) => check(true, String::new()),
                            _ => check(false, format!("{}: images of page {} differ: {:?} vs {}", label, k, got, want)),
                        }
                    }
                }
            }
        }
        let argv: Vec<String> = password.iter().cloned().collect();
        let mut unit = Instance::assemble("pdfcrypt", &argv).unwrap();
        let result = unit.act(Chunk::new(data.clone()));
        match (&row["decrypted"], result) {
            (Value::String(hex), Ok(outputs)) => {
                let want = mask_id(&unhex(hex));
                let got = mask_id(&outputs[0].data);
                let same = want == got;
                if !same && verbose {
                    let at = want.iter().zip(got.iter()).position(|(a, b)| a != b).unwrap_or(want.len().min(got.len()));
                    let lo = at.saturating_sub(60);
                    eprintln!(
                        "{}: first difference at {}:\n  want {:?}\n  got  {:?}",
                        label,
                        at,
                        String::from_utf8_lossy(&want[lo..(at + 60).min(want.len())]),
                        String::from_utf8_lossy(&got[lo..(at + 60).min(got.len())])
                    );
                }
                check(same, format!("{}: pdfcrypt output differs ({} vs {} bytes)", label, got.len(), want.len()));
            }
            // A document that pymupdf cannot open has no recorded output: pdfcrypt fails.
            (Value::Object(_) | Value::Null, Err(_)) => check(true, String::new()),
            (want, got) => check(
                false,
                format!("{}: pdfcrypt {} vs {:?}", label, if want.is_object() { "error" } else { "output" }, got.err()),
            ),
        }
    }
    let limit = if verbose { usize::MAX } else { 25 };
    for f in failures.iter().take(limit) {
        println!("  - {}", f);
    }
    println!("pdf mupdf model: {} passed, {} failed", pass, fail);
    assert_eq!(fail, 0);
}
