//! Differential test of the pattern library against `refinery.lib.patterns`.
//!
//! `conformance/core/patterns.jsonl` is produced by `conformance/tools/pattern_vectors.py`,
//! which documents its format. Every pattern in it was built by the reference implementation.
//!
//!     cargo test --no-default-features --test patterns --target-dir target/pattern -- --nocapture

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use rustfinery::patterns::{self, Pattern};
use rustfinery::pyre::Flags;
use serde_json::Value;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|k| u8::from_str_radix(&text[2 * k..2 * k + 2], 16).unwrap()).collect()
}

fn vectors() -> Vec<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core").join("patterns.jsonl");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {}", path.display(), e));
    text.lines().filter(|line| !line.trim().is_empty()).map(|line| serde_json::from_str(line).unwrap()).collect()
}

/// Compares one pattern with its vector; returns a description of the difference, if any.
fn compare(pattern: &Pattern, vector: &Value) -> Option<String> {
    let expected = unhex(vector["pattern"].as_str().unwrap());
    if pattern.bin_pattern() != expected.as_slice() {
        return Some(format!(
            "pattern differs\n  python: {}\n  rust:   {}",
            String::from_utf8_lossy(&expected),
            pattern.str_pattern()
        ));
    }
    if pattern.flags.bits() as u64 != vector["flags"].as_u64().unwrap() {
        return Some(format!("flags differ: python {}, rust {}", vector["flags"], pattern.flags.bits()));
    }
    let compiles = vector["compiles"].as_bool().unwrap();
    match (pattern.bin(), compiles) {
        (Ok(_), true) | (Err(_), false) => {}
        (Ok(_), false) => return Some("compiles here, but not in Python".into()),
        (Err(error), true) => return Some(format!("does not compile: {}", error)),
    }
    // Without the group around it, a pattern compiles if and only if it does with it.
    if pattern.regex().is_ok() != compiles {
        return Some("the pattern without a group compiles differently".into());
    }
    None
}

#[test]
fn patterns() {
    let mut names: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut failures = Vec::new();
    let mut total = 0;
    let mut broken = 0;
    for vector in vectors() {
        let collection = vector["collection"].as_str().unwrap();
        let name = vector["name"].as_str().unwrap();
        total += 1;
        if !vector["compiles"].as_bool().unwrap() {
            broken += 1;
        }
        let difference = match collection {
            "sized" => {
                let lower = vector["lower"].as_i64();
                let upper = vector["upper"].as_i64();
                let base = patterns::formats().get(name).unwrap_or_else(|| panic!("no format {}", name));
                let sized = patterns::pattern_with_size_limits(base, lower, upper);
                compare(&sized, &vector).map(|d| format!("{} sized {:?}..{:?}: {}", name, lower, upper, d))
            }
            "other" => {
                let pattern = if name == "AnsiColor" {
                    patterns::ansi_color().clone()
                } else if name == "vbastr_token" {
                    Pattern::new(patterns::pattern_vbastr_token(), Flags::NONE)
                } else if let Some(size) = name.strip_prefix("hexline") {
                    Pattern::new(patterns::make_hexline_pattern(size.parse().unwrap()), Flags::NONE)
                } else {
                    panic!("unknown pattern {}", name)
                };
                compare(&pattern, &vector).map(|d| format!("{}: {}", name, d))
            }
            _ => {
                names.entry(collection.to_string()).or_default().push(name.to_string());
                let table = patterns::collection(collection).unwrap_or_else(|| panic!("no collection {}", collection));
                match table.get(name) {
                    None => Some(format!("{}.{} is missing", collection, name)),
                    Some(pattern) => {
                        let canonical = vector["canonical"].as_str().unwrap();
                        let description = vector["description"].as_str().unwrap();
                        if pattern.name != canonical {
                            Some(format!("{}.{} is {} instead of {}", collection, name, pattern.name, canonical))
                        } else if pattern.description != description {
                            Some(format!("{}.{}: description {:?}", collection, name, pattern.description))
                        } else {
                            compare(pattern, &vector).map(|d| format!("{}.{}: {}", collection, name, d))
                        }
                    }
                }
            }
        };
        if let Some(difference) = difference {
            failures.push(difference);
        }
    }
    // The names and their order have to be the same, aliases included.
    for (collection, expected) in &names {
        let table = patterns::collection(collection).unwrap();
        let actual: Vec<String> = table.names().map(str::to_string).collect();
        if &actual != expected {
            failures.push(format!("names of {} differ:\n  python: {:?}\n  rust:   {:?}", collection, expected, actual));
        }
        let canonical: Vec<&str> = table.members().map(|p| p.name).collect();
        let unique: Vec<&str> = actual.iter().map(String::as_str).filter(|name| canonical.contains(name)).collect();
        if canonical != unique {
            failures.push(format!("members of {} are not in the order of definition", collection));
        }
    }
    assert_eq!(names.len(), 5, "the vectors do not cover all collections");
    println!("patterns: {} checked, of which {} do not compile in Python either; {} failures", total, broken, failures.len());
    for failure in failures.iter().take(20) {
        println!("FAIL {}", failure);
    }
    assert!(failures.is_empty(), "{} patterns differ from the reference", failures.len());
}

#[test]
fn lookup() {
    let formats = patterns::formats();
    assert!(formats.get("nope").is_none());
    assert_eq!(formats.get("b64").unwrap().name, "base64");
    assert_eq!(patterns::format_from_dashname("[hex]").unwrap().name, "hexarray");
    assert_eq!(patterns::indicators().from_dashname("hostname").unwrap().name, "host");
    // The patterns that the reference implementation cannot compile are reported as such.
    for name in ["b58", "b62", "numarray"] {
        assert!(formats.get(name).unwrap().bin().is_err(), "{} compiles", name);
    }
    let ipv4 = patterns::indicators().get("ipv4").unwrap().bin().unwrap();
    let m = ipv4.search(b"address 192.168.1.20, port 80", 0, usize::MAX).unwrap();
    assert_eq!(m.group(1), Some(&b"192.168.1.20"[..]));
}
