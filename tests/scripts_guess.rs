//! Differential test of `rustfinery::scripts::guess` against `refinery.lib.scripts.guess`:
//! `conformance/core/scripts_guess.jsonl`, written by `conformance/tools/scripts_guess_vectors.py`.
//!
//! Each vector holds the input bytes, the result of `guess_language` on them, and the name and the
//! error count of `select_backend` over the default backends on the decoded text.
//! `RF_GUESS_FILE` replaces the vector file (to check that a wrong vector is caught).
#![cfg(all(feature = "scripting-ps1", feature = "scripting-vba", feature = "scripting-js"))]

use std::path::PathBuf;

use rustfinery::scripts::base::pystr::{self, Errors};
use rustfinery::scripts::guess::{guess_language_bytes, select_backend, BACKENDS};
use serde_json::Value as Json;

fn decode(text: &str) -> Vec<u8> {
    let digits = text.strip_prefix("h:").expect("data is prefixed with h:");
    (0..digits.len()).step_by(2).map(|k| u8::from_str_radix(&digits[k..k + 2], 16).unwrap()).collect()
}

#[test]
fn scripts_guess() {
    let path = match std::env::var("RF_GUESS_FILE") {
        Ok(path) => PathBuf::from(path),
        Err(_) => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance/core/scripts_guess.jsonl"),
    };
    let text = std::fs::read_to_string(&path).expect("the vector file is readable");
    let (mut passed, mut failed) = (0usize, 0usize);
    for (row, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let vector: Json = serde_json::from_str(line).expect("a vector is JSON");
        let data = decode(vector["input"].as_str().unwrap());
        let want_guess = vector["guess"].as_str();
        let want_name = vector["name"].as_str();
        let want_errors = vector["errors"].as_u64().map(|e| e as usize);
        let got_guess = guess_language_bytes(&data).expect("the input decodes");
        let decoded = pystr::decode(&data, "utf8", Errors::SurrogateEscape).unwrap();
        let selected = select_backend(&decoded, &BACKENDS, None);
        let got_name = selected.as_ref().map(|s| s.name());
        let got_errors = selected.as_ref().map(|s| s.errors);
        if got_guess == want_guess && got_name == want_name && got_errors == want_errors {
            passed += 1;
        } else {
            failed += 1;
            if failed <= 20 {
                eprintln!(
                    "row {}: input {:?}\n    want guess={:?} select={:?}/{:?}\n    got  guess={:?} select={:?}/{:?}",
                    row,
                    String::from_utf8_lossy(&data),
                    want_guess,
                    want_name,
                    want_errors,
                    got_guess,
                    got_name,
                    got_errors
                );
            }
        }
    }
    eprintln!("scripts_guess: {} passed, {} failed", passed, failed);
    assert!(passed > 0, "no vectors were read");
    assert_eq!(failed, 0, "{} of {} vectors failed", failed, passed + failed);
}
