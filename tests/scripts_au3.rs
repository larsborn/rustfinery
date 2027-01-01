//! A differential test of the AutoIt3 parser and synthesizer against what the Python reference
//! prints for the same source without any transform (`conformance/core/scripts_au3.jsonl`,
//! written by `conformance/tools/scripts_au3_vectors.py`).
//!
//! Environment variables: `RF_VERBOSE` prints every difference instead of the first few.
#![cfg(feature = "scripting-au3")]

use std::fs;
use std::path::Path;

use rustfinery::scripts::au3::model::Au3Tree;
use rustfinery::scripts::au3::parser::Parser;
use rustfinery::scripts::au3::synth::Synthesizer;
use serde_json::Value as Json;

fn roundtrip(source: &str) -> Result<String, String> {
    let mut tree = Au3Tree::new();
    tree.set_frame_limit(1 << 20, 0);
    let script = Parser::new(source, &mut tree).parse();
    if let Some(failure) = tree.take_failure() {
        return Err(format!("{:?}", failure));
    }
    let script = script.ok_or_else(|| "no script".to_string())?;
    let text = Synthesizer::new().convert(&mut tree, script);
    match tree.take_failure() {
        Some(failure) => Err(format!("{:?}", failure)),
        None => Ok(text),
    }
}

#[test]
fn parse_and_synthesize() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core/scripts_au3.jsonl");
    let text = fs::read_to_string(&path).expect("the vectors exist");
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let rows: Vec<Json> = text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect();
    let failures = std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || {
            let mut failures = 0;
            for row in &rows {
                let source = row["src"].as_str().unwrap();
                let got = roundtrip(source);
                let ok = match (&got, row.get("out"), row.get("err")) {
                    (Ok(out), Some(Json::String(expected)), _) => out == expected,
                    (Err(_), None, Some(_)) => true,
                    _ => false,
                };
                if !ok {
                    failures += 1;
                    if verbose || failures <= 5 {
                        eprintln!("--- source:\n{}\n--- expected: {:?} {:?}\n--- got: {:?}", source, row.get("out"), row.get("err"), got);
                    }
                }
            }
            eprintln!("{} of {} parse/synthesize vectors fail", failures, rows.len());
            failures
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(failures, 0);
}
