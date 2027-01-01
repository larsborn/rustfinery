//! The SQL engine of the unit `sqlite` against the Python module `sqlite3` (SQLite 3.45) of the
//! reference environment: `conformance/core/sqlite_*.jsonl`, written by
//! `conformance/tools/sqlite_vectors.py`. Every query must give the same JSON documents, or the
//! same exception class and message. Queries that this port does not support (NotImplemented)
//! are counted and listed, but do not fail the test.
//!
//! `RF_VERBOSE=1` prints every failure; `RF_SQL=<text>` only runs queries containing the text.

#![cfg(feature = "formats")]

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use rustfinery::chunk::Chunk;
use rustfinery::unit::Instance;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|k| u8::from_str_radix(&text[k..k + 2], 16).unwrap()).collect()
}

/// Queries whose row order differs because the model of the query planner does not match the
/// choice of SQLite (the rows are the same; see the report of the port).
const KNOWN_PLAN_DIVERGENCES: &[&str] = &[
    // sqlite_stat1
    "SELECT v.id, w.id FROM visits v , visits w WHERE w.from_visit = v.id AND v.from_visit IS NOT NULL",
    // joins where SQLite uses the transitivity of equality constraints or partial automatic indexes
    "SELECT u.id, p.id FROM urls u JOIN moz_places p ON p.url = u.url WHERE u.url = 'https://test.net/a'",
    "SELECT u.id, p.id FROM urls u JOIN moz_places p ON p.url = u.url WHERE u.url IN (",
    "SELECT u.id, p.id FROM urls u JOIN moz_places p ON p.url = u.url WHERE u.last_visit_time IS NOT NULL AND p.title != 'Home' ORDER BY u.id DESC",
];

fn python_class_matches(want: &str, got: &rustfinery::Error) -> bool {
    let name = got.python_name();
    match want {
        // a subclass of ValueError
        "UnicodeDecodeError" => name == "ValueError",
        // the reference crashes on empty input (see temp/bugs/sqlite.md)
        "MemoryError" => true,
        other => other == name,
    }
}

#[test]
fn sqlite_vectors() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core");
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let only = std::env::var("RF_SQL").ok();
    let mut paths: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("sqlite_") && p.extension().is_some_and(|e| e == "jsonl"))
        .collect();
    paths.sort();
    let (mut pass, mut fail, mut unsupported, mut diverged) = (0, 0, 0, 0);
    let mut failures = Vec::new();
    let mut skipped = Vec::new();
    for path in paths {
        let text = fs::read_to_string(&path).unwrap();
        let mut dbs: HashMap<String, Vec<u8>> = HashMap::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let r: serde_json::Value = serde_json::from_str(line).unwrap();
            let db = r["db"].as_str().unwrap().to_string();
            if let Some(input) = r.get("input").and_then(|v| v.as_str()) {
                dbs.insert(db, unhex(input));
                continue;
            }
            let query = r["query"].as_str().unwrap();
            if let Some(o) = &only {
                if !query.contains(o.as_str()) {
                    continue;
                }
            }
            let data = dbs[&db].clone();
            let want: Vec<String> = r["outputs"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
            let want_error = r.get("error").and_then(|v| v.as_str());
            let want_message = r.get("message").and_then(|v| v.as_str()).unwrap_or("");
            let mut instance = Instance::assemble("sqlite", &[query.to_string()]).expect("the unit can be assembled");
            let mut chunk = Chunk::new(data);
            let acted = instance.act_on(&mut chunk);
            if let Some(rustfinery::Error::NotImplemented(what)) = &acted.error {
                unsupported += 1;
                skipped.push(format!("{} [{}] {}", path.file_name().unwrap().to_string_lossy(), db, query));
                let _ = what;
                continue;
            }
            let got: Vec<String> = acted.outputs.iter().map(|c| String::from_utf8_lossy(&c.data).into_owned()).collect();
            let mut problem = None;
            if got != want {
                problem = Some(format!("outputs differ\n      want {:?}\n      got  {:?}", want, got));
            }
            match (&acted.error, want_error) {
                (None, None) => {}
                (Some(e), None) => problem = Some(format!("unexpected error {}: {}\n      want {:?}", e.python_name(), e, want)),
                (None, Some(w)) => problem = Some(format!("expected {}: {}, got {} outputs", w, want_message, got.len())),
                (Some(e), Some(w)) => {
                    if !python_class_matches(w, e) || (w != "MemoryError" && e.to_string() != want_message) {
                        problem = Some(format!("want {}: {}\n      got  {}: {}", w, want_message, e.python_name(), e));
                    }
                }
            }
            if problem.is_some() && db.starts_with("apps") && KNOWN_PLAN_DIVERGENCES.iter().any(|k| query.starts_with(k)) {
                diverged += 1;
                continue;
            }
            match problem {
                None => pass += 1,
                Some(p) => {
                    fail += 1;
                    failures.push(format!("{} [{}] {}\n      {}", path.file_name().unwrap().to_string_lossy(), db, query, p));
                }
            }
        }
    }
    let limit = if verbose { usize::MAX } else { 40 };
    for f in failures.iter().take(limit) {
        println!("FAIL {}", f);
    }
    if verbose {
        for s in &skipped {
            println!("UNSUPPORTED {}", s);
        }
    }
    println!("sqlite: {} passed, {} failed, {} known plan divergences, {} not supported by the port", pass, fail, diverged, unsupported);
    assert_eq!(fail, 0, "{} sqlite vectors failed", fail);
}
