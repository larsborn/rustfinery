//! Library tests of ole::pcode and ole::decompiler.
#![cfg(any(not(office_only), office_pcode))]
//!
//! Compares the port with `conformance/core/office_pcode*.jsonl`, which
//! `conformance/tools/office_vectors_pcode.py` writes from the reference. Set `PCODE_VERBOSE=1`
//! to see every mismatch and `PCODE_NAME` to a substring of the vector names to run only those.

use std::fs;
use std::path::PathBuf;

use rustfinery::ole::decompiler::{vba_string_literal, PCodeParser};
use rustfinery::ole::pcode::{format_pcode_text, get_identifiers, pcode_dump, PCodeModule};
use serde_json::Value;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|k| u8::from_str_radix(&text[2 * k..2 * k + 2], 16).unwrap()).collect()
}

fn records(name: &str) -> Vec<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance/core").join(name);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {}", path.display(), e));
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn first_difference(a: &str, b: &str) -> String {
    let al: Vec<&str> = a.split('\n').collect();
    let bl: Vec<&str> = b.split('\n').collect();
    for k in 0..al.len().max(bl.len()) {
        let x = al.get(k).copied().unwrap_or("<none>");
        let y = bl.get(k).copied().unwrap_or("<none>");
        if x != y {
            return format!("line {}:\n  expected: {:?}\n  actual:   {:?}", k, x, y);
        }
    }
    "no line differs".into()
}

struct Tally {
    pass: usize,
    fail: usize,
    shown: usize,
    verbose: bool,
}

impl Tally {
    fn new() -> Self {
        Tally { pass: 0, fail: 0, shown: 0, verbose: std::env::var("PCODE_VERBOSE").is_ok() }
    }
    fn check(&mut self, name: &str, what: &str, expected: &str, actual: &str) -> bool {
        if expected == actual {
            return true;
        }
        if self.verbose || self.shown < 8 {
            self.shown += 1;
            eprintln!("MISMATCH {} [{}]: {}", name, what, first_difference(expected, actual));
        }
        false
    }
    fn record(&mut self, ok: bool) {
        if ok {
            self.pass += 1;
        } else {
            self.fail += 1;
        }
    }
}

fn selected(name: &str) -> bool {
    match std::env::var("PCODE_NAME") {
        Ok(filter) => name.contains(&filter),
        Err(_) => true,
    }
}

#[test]
fn pcode_dump_vectors() {
    let mut tally = Tally::new();
    for r in records("office_pcode.jsonl") {
        let name = r["name"].as_str().unwrap();
        if !selected(name) {
            continue;
        }
        let module = unhex(r["module"].as_str().unwrap());
        let project = unhex(r["project"].as_str().unwrap());
        let codec = r["codec"].as_str().unwrap();
        let is64 = r["is64"].as_bool().unwrap();
        let ids = get_identifiers(&project, codec);
        let expected_ids: Vec<String> =
            r["ids"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
        let mut ok = tally.check(name, "ids", &expected_ids.join("\u{1}"), &ids.join("\u{1}"));
        match pcode_dump(&module, &project, &ids, is64, codec) {
            Err(_) => ok &= tally.check(name, "error", &r["error"].to_string(), "true"),
            Ok(lines) => {
                ok &= tally.check(name, "error", &r["error"].to_string(), "false");
                let raw = format_pcode_text("Module", module.len(), &lines);
                ok &= tally.check(name, "raw", r["raw"].as_str().unwrap(), &raw);
                let pm = PCodeModule { path: "Module".into(), lines, identifiers_stripped: false };
                let code = PCodeParser::new().decompile_module(&pm);
                ok &= tally.check(name, "code", r["code"].as_str().unwrap(), &code);
            }
        }
        tally.record(ok);
    }
    eprintln!("office_pcode.jsonl: {} passed, {} failed", tally.pass, tally.fail);
    assert_eq!(tally.fail, 0);
}

#[test]
fn identifier_and_literal_vectors() {
    let mut tally = Tally::new();
    for r in records("office_pcode_ids.jsonl") {
        let ok = match r["kind"].as_str().unwrap() {
            "ids" => {
                let name = r["name"].as_str().unwrap();
                let project = unhex(r["project"].as_str().unwrap());
                let ids = get_identifiers(&project, r["codec"].as_str().unwrap());
                let expected: Vec<String> =
                    r["ids"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
                tally.check(name, "ids", &expected.join("\u{1}"), &ids.join("\u{1}"))
            }
            _ => {
                let input = r["input"].as_str().unwrap();
                tally.check(input, "literal", r["output"].as_str().unwrap(), &vba_string_literal(input))
            }
        };
        tally.record(ok);
    }
    eprintln!("office_pcode_ids.jsonl: {} passed, {} failed", tally.pass, tally.fail);
    assert_eq!(tally.fail, 0);
}
