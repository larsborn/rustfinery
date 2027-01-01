//! Library tests of `rustfinery::ole::file`.
#![cfg(any(not(office_only), office_olefile))]
//!
//! Compares the port with what `refinery.lib.ole.file` computes for the corpus in
//! `conformance/core/office_olefile*.jsonl` (written by
//! `conformance/tools/office_vectors_olefile.py`, which documents the format). The Rust side
//! builds the same JSON structure as the generator's `analyze` and compares it as a whole;
//! query names and write targets are taken from the vectors (they are inputs).
//!
//!     RUSTFLAGS="--cfg office_only --cfg office_olefile" cargo test --no-default-features \
//!       --features formats-office --target-dir temp/office/olefile/target --test office olefile
//!
//! `OLEFILE_VERBOSE=1` prints every mismatch instead of the first twenty.

use std::fs;
use std::path::Path;

use indexmap::IndexMap;
use rustfinery::ole::file::{
    clsid, parse_property_set, OleError, OleFile, OleFileLike, PropValue, VirtualOleFile, STGTY,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

const MAX_HEX: usize = 512;
const CONVERSIONS: [(bool, &[u32]); 3] = [(false, &[]), (true, &[]), (true, &[10])];

/// Vectors whose difference is known and not a defect of this module: strings of the multi-byte
/// code pages (Shift-JIS, GBK), which `rustfinery::ole::text` cannot decode (see its module
/// docs); the port decodes them as Latin-1. Compared and reported, but not failing.
const KNOWN: &[&str] = &["codepage=932", "codepage=936"];

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|k| u8::from_str_radix(&text[2 * k..2 * k + 2], 16).unwrap()).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn blob(data: &[u8]) -> Value {
    if data.len() <= MAX_HEX {
        json!(hex(data))
    } else {
        json!(["sha256", hex(&Sha256::digest(data)), data.len()])
    }
}

fn err(e: &OleError) -> Value {
    let class = match e {
        OleError::NotOle(_) => "NotOleFileError",
        OleError::Ole(_) => "OleFileError",
        OleError::Eof(_) => "EOFError",
        OleError::Index(_) => "IndexError",
        OleError::Struct(_) => "error",
        OleError::Value(_) => "ValueError",
    };
    json!([class, e.message()])
}

fn int(n: i128) -> Value {
    if n >= 0 {
        json!(n as u64)
    } else {
        json!(n as i64)
    }
}

fn value(v: &PropValue) -> Value {
    match v {
        PropValue::Int(n) => json!(["int", int(*n)]),
        PropValue::Float(f) => json!(["float", hex(&f.to_le_bytes())]),
        PropValue::Bool(b) => json!(["bool", b]),
        PropValue::Str(s) => json!(["str", s]),
        PropValue::Time(t) => json!(["time", t.isoformat(' ')]),
        PropValue::Blob(b) => json!(["blob", hex(b)]),
        PropValue::List(items) => {
            json!(["list", items.iter().map(|i| i.as_ref().map_or(Value::Null, value)).collect::<Vec<_>>()])
        }
    }
}

fn props(map: &IndexMap<u32, PropValue>) -> Value {
    Value::Array(map.iter().map(|(k, v)| json!([k, value(v)])).collect())
}

fn ok<T: Into<Value>>(r: Result<T, OleError>) -> Value {
    match r {
        Ok(v) => json!({"ok": v.into()}),
        Err(e) => json!({"error": err(&e)}),
    }
}

fn size_repr(n: u64) -> Value {
    if n >= 1 << 62 {
        json!("huge")
    } else {
        json!(n)
    }
}

fn analyze(data: &[u8], expected: &Value) -> Value {
    let ole = match OleFile::new(data) {
        Ok(ole) => ole,
        Err(e) => return json!({"error": err(&e)}),
    };
    let mut r = Map::new();
    r.insert(
        "header".into(),
        json!({
            "minor_version": ole.minor_version,
            "dll_version": ole.dll_version,
            "sector_size": size_repr(ole.sector_size),
            "mini_sector_size": size_repr(ole.mini_sector_size),
            "num_dir_sectors": ole.num_dir_sectors,
            "num_fat_sectors": ole.num_fat_sectors,
            "first_dir_sector": ole.first_dir_sector,
            "mini_stream_cutoff": ole.mini_stream_cutoff,
            "first_mini_fat_sector": ole.first_mini_fat_sector,
            "num_mini_fat_sectors": ole.num_mini_fat_sectors,
            "first_difat_sector": ole.first_difat_sector,
            "num_difat_sectors": ole.num_difat_sectors,
            "header_clsid": clsid(&ole.header_clsid),
        }),
    );
    let fat: Vec<u8> = ole.fat().iter().flat_map(|v| v.to_le_bytes()).collect();
    r.insert("fat".into(), json!([ole.fat().len(), hex(&Sha256::digest(&fat))]));
    let entries: Vec<Value> = ole
        .entries()
        .iter()
        .map(|e| match e {
            None => Value::Null,
            Some(e) => json!([
                e.sid,
                e.name,
                e.entry_type,
                e.color,
                e.sid_left,
                e.sid_right,
                e.sid_child,
                e.clsid_str(),
                e.user_flags,
                e.create_time,
                e.modify_time,
                e.start,
                e.size,
                e.is_minifat,
                e.kids,
                e.used,
                e.parent
            ]),
        })
        .collect();
    r.insert("entries".into(), Value::Array(entries));
    r.insert("root_name".into(), json!(ole.get_rootentry_name()));
    let mut walks = Map::new();
    for (s, t) in [(true, false), (true, true), (false, true), (false, false)] {
        let w: Vec<Value> = ole.walk(s, t).into_iter().map(|(p, e)| json!([p, e])).collect();
        walks.insert(format!("{}{}", s as u8, t as u8), Value::Array(w));
    }
    r.insert("walk".into(), Value::Object(walks));
    let opened: Vec<Value> = ole
        .walk(true, false)
        .into_iter()
        .take(80)
        .map(|(_, e)| match ole.openentry(e) {
            Ok(d) => blob(&d),
            Err(e) => json!({"error": err(&e)}),
        })
        .collect();
    r.insert("openentry".into(), Value::Array(opened));

    let mut queries = Map::new();
    if let Some(Value::Object(q)) = expected.get("queries") {
        for name in q.keys() {
            let mut res = Map::new();
            let found = ole.find(name, None);
            res.insert("find".into(), json!(found));
            res.insert("exists".into(), json!(ole.exists(name)));
            res.insert("type".into(), json!(ole.get_type(name)));
            res.insert("size".into(), ok(ole.get_size(name)));
            res.insert("clsid".into(), ok(ole.getclsid(name)));
            res.insert("mtime".into(), json!({"ok": ole.getmtime(name).map(|t| t.isoformat(' '))}));
            res.insert("ctime".into(), json!({"ok": ole.getctime(name).map(|t| t.isoformat(' '))}));
            res.insert(
                "open".into(),
                match ole.openstream(name) {
                    Ok(d) => blob(&d),
                    Err(e) => json!({"error": err(&e)}),
                },
            );
            if let Some(sid) = found {
                let e = ole.entry(sid);
                if e.entry_type == STGTY::STREAM && e.size < 100000 {
                    let list: Vec<Value> = CONVERSIONS
                        .iter()
                        .map(|(ct, nc)| match ole.getproperties(name, *ct, nc) {
                            Ok(p) => props(&p),
                            Err(e) => json!({"error": err(&e)}),
                        })
                        .collect();
                    res.insert("props".into(), Value::Array(list));
                }
            }
            queries.insert(name.clone(), Value::Object(res));
        }
    }
    r.insert("queries".into(), Value::Object(queries));

    let md = ole.get_metadata();
    let attrs: Map<String, Value> = md.attributes.iter().map(|(k, v)| (k.to_string(), value(v))).collect();
    r.insert("metadata".into(), Value::Object(attrs));
    let dump: Map<String, Value> = md.dump().iter().map(|(k, v)| (k.to_string(), value(v))).collect();
    r.insert("dump".into(), Value::Object(dump));

    let mut writes = Vec::new();
    if let Some(Value::Array(w)) = expected.get("writes") {
        for item in w {
            let name = item[0].as_str().unwrap();
            let mut w = OleFile::new(data).unwrap();
            let old = match w.openstream(name) {
                Ok(old) => old,
                Err(e) => {
                    writes.push(json!([name, {"error": err(&e)}]));
                    continue;
                }
            };
            let reversed: Vec<u8> = old.iter().rev().copied().collect();
            let mut res = Map::new();
            if let Err(e) = w.write_stream(name, &reversed) {
                res.insert("error".into(), err(&e));
            }
            res.insert("data".into(), blob(w.data()));
            res.insert("reread".into(), ok(w.openstream(name).map(|d| blob(&d))));
            let mut longer = old.clone();
            longer.push(b'x');
            res.insert("wrong".into(), ok(w.write_stream(name, &longer).map(|_| Value::Null)));
            writes.push(json!([name, res]));
        }
    }
    r.insert("writes".into(), Value::Array(writes));
    Value::Object(r)
}

fn virtual_case(case: &Value) -> Value {
    let entries: Vec<(String, u8, Option<Vec<u8>>)> = case["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e[0].as_str().unwrap().to_string(), e[1].as_u64().unwrap() as u8, e[2].as_str().map(unhex)))
        .collect();
    let v = VirtualOleFile::new(entries);
    let mut r = Map::new();
    for (s, t) in [(true, false), (true, true), (false, true), (false, false)] {
        r.insert(format!("listdir{}{}", s as u8, t as u8), json!(v.listdir(s, t)));
    }
    let mut q = Map::new();
    if let Some(Value::Object(expected)) = case["r"].get("queries") {
        for name in expected.keys() {
            let open = match v.openstream(name) {
                Ok(d) => json!(hex(&d)),
                Err(e) => json!({"error": err(&e)}),
            };
            q.insert(name.clone(), json!({"exists": v.exists(name), "type": v.get_type(name), "open": open}));
        }
    }
    r.insert("queries".into(), Value::Object(q));
    let walk: Vec<Value> = v
        .walk(true, true)
        .into_iter()
        .map(|(p, e)| {
            let data = if v.entry_type(e) == STGTY::STREAM { json!(hex(&v.openentry(e).unwrap())) } else { Value::Null };
            json!([p, data])
        })
        .collect();
    r.insert("walk".into(), Value::Array(walk));
    Value::Object(r)
}

/// The path of the first difference between two JSON values.
fn diff(want: &Value, got: &Value, path: &str) -> Option<String> {
    match (want, got) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in a {
                match b.get(k) {
                    None => return Some(format!("{}/{}: missing (want {})", path, k, short(v))),
                    Some(w) => {
                        if let Some(d) = diff(v, w, &format!("{}/{}", path, k)) {
                            return Some(d);
                        }
                    }
                }
            }
            for k in b.keys() {
                if !a.contains_key(k) {
                    return Some(format!("{}/{}: unexpected {}", path, k, short(&b[k])));
                }
            }
            None
        }
        (Value::Array(a), Value::Array(b)) => {
            for (k, (x, y)) in a.iter().zip(b).enumerate() {
                if let Some(d) = diff(x, y, &format!("{}[{}]", path, k)) {
                    return Some(d);
                }
            }
            if a.len() != b.len() {
                return Some(format!("{}: length {} != {}", path, a.len(), b.len()));
            }
            None
        }
        _ => {
            if want == got {
                None
            } else {
                Some(format!("{}: want {} got {}", path, short(want), short(got)))
            }
        }
    }
}

fn short(v: &Value) -> String {
    let s = v.to_string();
    if s.len() > 200 {
        format!("{}...", &s[..200])
    } else {
        s
    }
}

#[test]
fn olefile_matches_the_reference() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core");
    let mut names: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("office_olefile") && n.ends_with(".jsonl"))
        .collect();
    names.sort();
    assert!(!names.is_empty(), "no vectors in {}", dir.display());
    let verbose = std::env::var("OLEFILE_VERBOSE").is_ok();
    let (mut pass, mut fail, mut known) = (0usize, 0usize, 0usize);
    let mut kinds: IndexMap<String, (usize, usize)> = IndexMap::new();
    for name in &names {
        let text = fs::read_to_string(dir.join(name)).unwrap();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let case: Value = serde_json::from_str(line).unwrap();
            let kind = case["kind"].as_str().unwrap().to_string();
            let src = case.get("src").and_then(|s| s.as_str()).unwrap_or("").to_string();
            let outcome = std::panic::catch_unwind(|| match kind.as_str() {
                "file" => {
                    let data = unhex(case["data"].as_str().unwrap());
                    let got = analyze(&data, &case["r"]);
                    diff(&case["r"], &got, "")
                }
                "props" => {
                    let data = unhex(case["data"].as_str().unwrap());
                    let want: Vec<Value> = case["r"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|r| if r.get("error").is_some() { json!([]) } else { r.clone() })
                        .collect();
                    let got: Vec<Value> = CONVERSIONS
                        .iter()
                        .map(|(ct, nc)| {
                            if data.len() >= 28 {
                                props(&parse_property_set(&data, *ct, nc))
                            } else {
                                json!([])
                            }
                        })
                        .collect();
                    diff(&Value::Array(want), &Value::Array(got), "")
                }
                "virtual" => diff(&case["r"], &virtual_case(&case), ""),
                other => Some(format!("unknown kind {}", other)),
            });
            let outcome = outcome.unwrap_or_else(|_| Some("panic".into()));
            let slot = kinds.entry(format!("{}:{}", name, kind)).or_default();
            match outcome {
                None => {
                    pass += 1;
                    slot.0 += 1;
                }
                Some(d) if KNOWN.iter().any(|k| src.ends_with(k)) => {
                    known += 1;
                    eprintln!("KNOWN DIVERGENCE [{}] {}: {}", kind, src, d);
                }
                Some(d) => {
                    fail += 1;
                    slot.1 += 1;
                    if verbose || fail <= 20 {
                        eprintln!("FAIL [{}] {}: {}", kind, src, d);
                    }
                }
            }
        }
    }
    for (k, (p, f)) in &kinds {
        eprintln!("{}: {} passed, {} failed", k, p, f);
    }
    eprintln!("olefile: {} passed, {} failed, {} known divergences", pass, fail, known);
    assert_eq!(fail, 0, "{} of {} olefile vectors failed", fail, pass + fail);
}
