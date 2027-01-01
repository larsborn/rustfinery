//! `rustfinery::idb` against python-idb 0.8.0 (conformance/core/idb.jsonl, written by
//! conformance/tools/idb_vectors.py): whether a database parses, exact B-tree lookups and the
//! iteration of netnode tags, including the Python exception class of every failure.

#![cfg(feature = "formats")]

use rustfinery::idb::{Idb, PyErr};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|k| u8::from_str_radix(&text[k..k + 2], 16).unwrap()).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn name(e: &PyErr) -> &'static str {
    e.kind.python_name()
}

fn check(record: &serde_json::Value) -> Result<(), String> {
    let data = unhex(record["input"].as_str().unwrap());
    let want = record["parse"].as_str().unwrap();
    let db = match Idb::parse(&data) {
        Ok(db) => db,
        Err(e) if name(&e) == want => return Ok(()),
        Err(e) => return Err(format!("parse: want {}, got {}", want, e)),
    };
    if want != "ok" {
        return Err(format!("parse: want {}, got a database", want));
    }
    if record["wordsize"].as_u64() != Some(db.wordsize as u64) {
        return Err("word size differs".into());
    }
    for op in record["ops"].as_array().unwrap() {
        let op = op.as_array().unwrap();
        match op[0].as_str().unwrap() {
            "find" => {
                let key = unhex(op[1].as_str().unwrap());
                let got = db.id0().and_then(|id0| id0.find(&key).map(|c| c.value()));
                let want = op[2].as_str().unwrap();
                match got {
                    Ok(value) if want == "ok" && op[3].as_str().unwrap() == hex(&value) => {}
                    Err(e) if name(&e) == want => {}
                    Ok(value) => return Err(format!("find {}: want {}, got value {}", op[1], want, hex(&value))),
                    Err(e) => return Err(format!("find {}: want {}, got {}", op[1], want, e)),
                }
            }
            _ => {
                let node = op[1].as_str().unwrap();
                let tag = op[2].as_str().unwrap().chars().next().unwrap();
                let want = op[3].as_str().unwrap();
                let want_items: Vec<(String, String)> = op[4]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|kv| (kv[0].as_str().unwrap().to_string(), kv[1].as_str().unwrap().to_string()))
                    .collect();
                let mut items = Vec::new();
                let outcome = (|| {
                    let nodeid = db.netnode(node)?;
                    for entry in db.id0()?.tag_entries(nodeid, tag, db.wordsize)? {
                        let (k, v) = entry?;
                        items.push((hex(&k), hex(&v)));
                    }
                    Ok::<(), PyErr>(())
                })();
                let got = match &outcome {
                    Ok(()) => "ok",
                    Err(e) => name(e),
                };
                if got != want || items != want_items {
                    return Err(format!(
                        "entries {} {}: want {} with {} items, got {} with {} items ({:?})",
                        node,
                        tag,
                        want,
                        want_items.len(),
                        got,
                        items.len(),
                        outcome.err()
                    ));
                }
            }
        }
    }
    Ok(())
}

#[test]
fn idb_library() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/conformance/core/idb.jsonl");
    let text = std::fs::read_to_string(path).unwrap();
    let mut failed = 0;
    let mut total = 0;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let record: serde_json::Value = serde_json::from_str(line).unwrap();
        total += 1;
        if let Err(message) = check(&record) {
            failed += 1;
            if failed <= 20 {
                eprintln!("FAIL {}: {}", record["name"].as_str().unwrap_or("?"), message);
            }
        }
    }
    eprintln!("idb: {} of {} records pass", total - failed, total);
    assert_eq!(failed, 0);
}
