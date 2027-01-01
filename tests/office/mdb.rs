//! Library tests of access.
#![cfg(any(not(office_only), office_mdb))]
//!
//! Compares `rustfinery::ole::access` with what `refinery.lib.access` computes for the corpus in
//! `conformance/core/office_mdb.jsonl` (written by `conformance/tools/office_vectors_mdb.py`,
//! which documents the format). The Rust side builds the same JSON structure as the generator and
//! compares it as a whole. The parts that need the OLE reader (`metadata`, `open_vba`,
//! `vba_references`, `import_export_paths`) are only compared when `office_olefile` is compiled.
//!
//!     RUSTFLAGS="--cfg office_only --cfg office_mdb --cfg office_olefile" cargo test \
//!       --no-default-features --features formats-office --test office mdb
//!
//! `MDB_VERBOSE=1` prints every mismatch instead of the first twenty.

use std::fs;
use std::path::Path;

use rustfinery::ole::access::{
    is_access_database, mdb_date, numeric_to_string, parse_import_export_spec, parse_type, parse_vba_references,
    profile_paths, AccessDatabase, Cell, Table,
};
use serde_json::{json, Value};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|k| u8::from_str_radix(&text[2 * k..2 * k + 2], 16).unwrap()).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn cell(c: &Cell) -> Value {
    match c {
        Cell::None => Value::Null,
        Cell::Bool(b) => json!({ "b": b }),
        Cell::Int(i) => json!({ "i": i.to_string() }),
        Cell::Float(f) => json!({ "f": rustfinery::value::float_repr(*f) }),
        Cell::Str(s) => json!({ "s": s }),
        Cell::Bytes(b) => json!({ "x": hex(b) }),
        Cell::Date(d) => json!({ "d": d.isoformat('T') }),
        Cell::Guid(_) => json!({ "u": c.to_py_str().unwrap() }),
    }
}

fn table(t: &Table) -> Value {
    Value::Array(t.iter().map(|(k, v)| json!([k, v.iter().map(cell).collect::<Vec<_>>()])).collect())
}

fn guarded(result: rustfinery::Result<Table>) -> Value {
    match result {
        Ok(t) => table(&t),
        Err(_) => json!({ "error": true }),
    }
}

fn analyze(data: &[u8]) -> Value {
    let mut result = serde_json::Map::new();
    result.insert("is_access".into(), json!(is_access_database(data)));
    let db = match AccessDatabase::new(data) {
        Ok(db) => db,
        Err(_) => {
            result.insert("db".into(), json!({ "error": true }));
            return Value::Object(result);
        }
    };
    let mut out = serde_json::Map::new();
    out.insert("version".into(), json!(db.version() as u8));
    out.insert("tables".into(), Value::Array(db.tables.iter().map(|(n, id)| json!([n, cell(id)])).collect()));
    out.insert("objects".into(), table(db.objects()));
    out.insert(
        "parsed".into(),
        Value::Array(db.tables.iter().map(|(n, id)| json!([n, guarded(db.parse_table_id(id))])).collect()),
    );
    let mut names: Vec<String> =
        ["MSysObjects", "MSysAccessStorage", "MSysAccessObjects", "Nope"].iter().map(|s| s.to_string()).collect();
    names.extend(db.tables.iter().map(|(n, _)| n.clone()));
    out.insert("by_name".into(), Value::Array(names.iter().map(|n| json!([n, guarded(db.parse_table(n))])).collect()));
    out.insert(
        "table_id".into(),
        Value::Array(names.iter().map(|n| json!([n, db.table_id(n).as_ref().map(cell).unwrap_or(Value::Null)])).collect()),
    );
    #[cfg(any(not(office_only), office_olefile))]
    {
        use rustfinery::ole::file::OleFileLike;
        let meta = db.metadata();
        let date = |d: Option<rustfinery::ole::access::AccessDate>| d.map(|d| json!(d.isoformat('T'))).unwrap_or(Value::Null);
        let mut m = serde_json::Map::new();
        m.insert("Engine".into(), json!(meta.engine));
        m.insert("Created".into(), date(meta.created));
        m.insert("Updated".into(), date(meta.updated));
        if !meta.import_export_paths.is_empty() {
            m.insert("ImportExportPaths".into(), json!(meta.import_export_paths));
        }
        if !meta.vba_profile_paths.is_empty() {
            m.insert("VBAProfilePaths".into(), json!(meta.vba_profile_paths));
        }
        out.insert("metadata".into(), Value::Object(m));
        let tree = match db.open_vba() {
            Err(_) => json!({ "error": true }),
            Ok(None) => Value::Null,
            Ok(Some(vba)) => {
                let mut entries = Vec::new();
                let mut failed = false;
                for (parts, entry) in vba.walk(true, false) {
                    match vba.openentry(entry) {
                        Ok(data) => entries.push(json!([parts.join("/"), hex(&data)])),
                        Err(_) => failed = true,
                    }
                }
                if failed {
                    json!({ "error": true })
                } else {
                    Value::Array(entries)
                }
            }
        };
        out.insert("vba".into(), tree);
        let refs: Vec<Value> = db
            .vba_references(None)
            .into_iter()
            .map(|r| json!([r.guid, r.version, r.lcid, r.path, r.description]))
            .collect();
        out.insert("refs".into(), Value::Array(refs));
        out.insert("imex".into(), json!(db.import_export_paths(None)));
    }
    result.insert("db".into(), Value::Object(out));
    Value::Object(result)
}

/// Removes what this build cannot compute from an expected analysis.
fn trim(mut expected: Value) -> Value {
    if cfg!(all(office_only, not(office_olefile))) {
        if let Some(db) = expected.get_mut("db").and_then(Value::as_object_mut) {
            for key in ["metadata", "vba", "refs", "imex"] {
                db.remove(key);
            }
        }
    }
    expected
}

fn check(vector: &Value) -> Option<String> {
    let kind = vector["kind"].as_str().unwrap();
    let (got, want) = match kind {
        "db" => (analyze(&unhex(vector["input"].as_str().unwrap())), trim(vector["analysis"].clone())),
        "date" => {
            let raw = vector["raw"].as_u64().unwrap();
            (mdb_date(raw).map(|d| json!(d.isoformat('T'))).unwrap_or(Value::Null), vector["value"].clone())
        }
        "numeric" => {
            let data = unhex(vector["data"].as_str().unwrap());
            (json!(numeric_to_string(&data, vector["scale"].as_u64().unwrap() as usize)), vector["value"].clone())
        }
        "type" => {
            let data = unhex(vector["data"].as_str().unwrap());
            let length = vector["length"].as_u64().map(|n| n as usize);
            let got = match parse_type(vector["type"].as_u64().unwrap() as u8, &data, length, vector["v3"].as_bool().unwrap()) {
                Ok(c) => cell(&c),
                Err(_) => json!({ "error": true }),
            };
            (got, vector["value"].clone())
        }
        "refs" => {
            let data = unhex(vector["data"].as_str().unwrap());
            let refs: Vec<Value> = parse_vba_references(&data)
                .into_iter()
                .map(|r| json!([r.guid, r.version, r.lcid, r.path, r.description]))
                .collect();
            (Value::Array(refs), vector["value"].clone())
        }
        "imex" => {
            let data = unhex(vector["data"].as_str().unwrap());
            (json!(parse_import_export_spec(&data)), vector["value"].clone())
        }
        "profile" => {
            let paths: Vec<String> =
                vector["paths"].as_array().unwrap().iter().map(|p| p.as_str().unwrap().to_string()).collect();
            (json!(profile_paths(&paths)), vector["value"].clone())
        }
        other => panic!("unknown vector kind {}", other),
    };
    if got == want {
        return None;
    }
    let label = vector.get("name").or(vector.get("raw")).or(vector.get("data")).cloned().unwrap_or(Value::Null);
    let mut g = got.to_string();
    let mut w = want.to_string();
    if g.len() > 600 || w.len() > 600 {
        // show the first difference
        let k = g.bytes().zip(w.bytes()).position(|(a, b)| a != b).unwrap_or(g.len().min(w.len()));
        let lo = k.saturating_sub(200);
        g = g.get(lo..(k + 300).min(g.len())).unwrap_or("").to_string();
        w = w.get(lo..(k + 300).min(w.len())).unwrap_or("").to_string();
    }
    Some(format!("{} {}:\n   want {}\n   got  {}", kind, label, w, g))
}

#[test]
fn access_vectors() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core/office_mdb.jsonl");
    let text = fs::read_to_string(&path).expect("conformance/core/office_mdb.jsonl");
    let verbose = std::env::var("MDB_VERBOSE").is_ok();
    let (mut passed, mut failed) = (0, 0);
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let vector: Value = serde_json::from_str(line).unwrap();
        match check(&vector) {
            None => passed += 1,
            Some(message) => {
                failed += 1;
                if verbose || failed <= 20 {
                    eprintln!("{}", message);
                }
            }
        }
    }
    eprintln!("office_mdb: {} passed, {} failed", passed, failed);
    assert_eq!(failed, 0);
}
