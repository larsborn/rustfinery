//! Differential tests of the decompiler port (`src/decompile`): `decompile_buffer` on pyc files
//! compiled by real CPython 3.8 and 2.7 compilers and on mutations of their bytecode, compared
//! with what `refinery.lib.py.decompile_buffer` returned for them. Vectors come from
//! `conformance/tools/decompile_vectors.py` (`conformance/core/decompile_<set>.jsonl`; the files
//! `decompile_stage_*` hold vectors of single stages and are tested in the modules).
//!
//! A vector for which the port reports `NotImplemented` counts as pending. `RF_VERBOSE=1` lists
//! every failure, `RF_ONLY=<prefix>` restricts the run to vector ids with that prefix. The
//! addresses of code objects in disassemblies and messages are `id()` values in Python and
//! are masked on both sides.

#![cfg(feature = "decompile")]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use rustfinery::Error;
use serde_json::Value as Json;

#[derive(Default)]
struct Tally {
    pass: usize,
    fail: usize,
    pending: usize,
}

/// Masks the addresses of code objects (`at 0x1f2e...`), which are `id()` values in Python.
fn mask(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i..].starts_with(b"at 0x") {
            out.extend_from_slice(b"at 0x?");
            i += 5;
            while i < b.len() && b[i].is_ascii_hexdigit() {
                i += 1;
            }
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn decompile_vectors() {
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let only = std::env::var("RF_ONLY").ok();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core");
    let mut files: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            name.starts_with("decompile_") && !name.starts_with("decompile_stage_") && name.ends_with(".jsonl")
        })
        .collect();
    files.sort();
    let mut tallies: BTreeMap<String, Tally> = BTreeMap::new();
    let mut pending_reasons: BTreeMap<String, usize> = BTreeMap::new();
    let mut failures = Vec::new();
    for path in files {
        let set = path.file_stem().unwrap().to_string_lossy().to_string();
        for line in fs::read_to_string(&path).unwrap().lines().filter(|l| !l.trim().is_empty()) {
            let v: Json = serde_json::from_str(line).unwrap();
            let id = v["id"].as_str().unwrap().to_string();
            if let Some(only) = &only {
                if !id.starts_with(only.as_str()) {
                    continue;
                }
            }
            let input = hex(v["input"].as_str().unwrap());
            let tally = tallies.entry(set.clone()).or_default();
            let got = std::panic::catch_unwind(|| rustfinery::pylib::decompile_buffer(&input, None));
            let got = match got {
                Ok(g) => g,
                Err(_) => {
                    tally.fail += 1;
                    failures.push(format!("{}: panic", id));
                    continue;
                }
            };
            if let Err(Error::NotImplemented(m)) = &got {
                tally.pending += 1;
                *pending_reasons.entry(m.clone()).or_default() += 1;
                continue;
            }
            let problem = match (&got, v.get("error")) {
                (Ok(out), None) => {
                    let want = match (v.get("output"), v.get("output_hex")) {
                        (Some(Json::String(s)), _) => s.as_bytes().to_vec(),
                        (_, Some(Json::String(h))) => hex(h),
                        _ => panic!("vector {} without output", id),
                    };
                    if mask(out) == mask(&want) {
                        None
                    } else {
                        Some(format!(
                            "output differs\n--- want\n{}\n--- got\n{}",
                            String::from_utf8_lossy(&want),
                            String::from_utf8_lossy(out)
                        ))
                    }
                }
                (Err(e), Some(kind)) => {
                    let kind = kind.as_str().unwrap();
                    let message = v["message"].as_str().unwrap_or("");
                    let got_kind = e.python_name();
                    let got_message = rustfinery::decompile::engine::message(e);
                    if mask(got_message.as_bytes()) == mask(message.as_bytes()) && (got_kind == kind || e.message() == kind || e.message().starts_with(&format!("{}: ", kind))) {
                        None
                    } else {
                        Some(format!("error differs: want {}: {}; got {}: {}", kind, message, got_kind, e.message()))
                    }
                }
                (Ok(_), Some(kind)) => Some(format!("want error {}, got output", kind)),
                (Err(e), None) => Some(format!("want output, got error {}: {}", e.python_name(), e.message())),
            };
            match problem {
                None => tally.pass += 1,
                Some(p) => {
                    tally.fail += 1;
                    failures.push(format!("{}: {}", id, p));
                }
            }
        }
    }
    println!();
    for (set, t) in &tallies {
        println!("{:<28} {:>5} pass {:>5} fail {:>5} pending", set, t.pass, t.fail, t.pending);
    }
    for (reason, n) in &pending_reasons {
        println!("pending {:>5}: {}", n, reason);
    }
    let limit = if verbose { usize::MAX } else { 5 };
    for f in failures.iter().take(limit) {
        println!("FAIL {}", f);
    }
    assert!(failures.is_empty(), "{} decompiler vectors fail", failures.len());
}
