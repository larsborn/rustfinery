//! Differential tests of `rustfinery::dotnet` against `refinery.lib.dotnet`.
//!
//! The vectors in `conformance/core/dotnet*.jsonl` are produced by
//! `conformance/tools/dotnet_vectors.py`, which documents their format. Every expected result
//! in them was computed by the reference.
//!
//!     cargo test --no-default-features --test dotnet --target-dir temp/dotnet/target -- --nocapture
//!
//! Set `DN_VECTORS` to a vector file to run only that one, `DN_SRC` to a substring of the names
//! of the buffers to run, and `DN_VERBOSE=1` to see every mismatch instead of the first few.

use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;

use rustfinery::dotnet::codepath::CodePath;
use rustfinery::dotnet::deserialize::{self, Options};
use rustfinery::dotnet::disassembler::{disasm, OutputFactory};
use rustfinery::dotnet::error::DnError;
use rustfinery::dotnet::header::{table, DotNetHeader, MethodBodyInfo};
use rustfinery::dotnet::resources::{self, RsrcValue};
use rustfinery::dotnet::signatures::{parse_signature, MethodSig, Signature, TypeSig};
use rustfinery::json::{self, Json};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const TEXT_LIMIT: usize = 4000;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|k| u8::from_str_radix(&text[2 * k..2 * k + 2], 16).unwrap()).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn sha(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn err(e: &DnError) -> Value {
    json!({"error": e.python_name()})
}

fn digest(text: &[u8]) -> Value {
    let mut out = json!({"sha": sha(text), "size": text.len()});
    if text.len() <= TEXT_LIMIT {
        out["text"] = json!(String::from_utf8_lossy(text));
    }
    out
}

fn py_bool(value: bool) -> &'static str {
    if value {
        "True"
    } else {
        "False"
    }
}

fn type_text(t: &TypeSig) -> String {
    let size = t.byte_size().map_or("-".to_string(), |s| s.to_string());
    let inner = match t {
        TypeSig::Primitive { element_type } => element_type.to_string(),
        TypeSig::TypeDefOrRef { element_type, table_id, row_index } => {
            format!("{},{},{}", element_type, table_id, row_index)
        }
        TypeSig::SzArray(e) | TypeSig::Pointer(e) | TypeSig::ByRef(e) | TypeSig::Pinned(e) => type_text(e),
        TypeSig::Array { element, rank, sizes, lower_bounds } => {
            let list = |v: Vec<String>| format!("[{}]", v.join(", "));
            format!(
                "{};{};{};{}",
                type_text(element),
                rank,
                list(sizes.iter().map(|x| x.to_string()).collect()),
                list(lower_bounds.iter().map(|x| x.to_string()).collect())
            )
        }
        TypeSig::GenericInst { generic_type, type_arguments } => format!(
            "{};{}",
            type_text(generic_type),
            type_arguments.iter().map(type_text).collect::<Vec<_>>().join(",")
        ),
        TypeSig::GenericVar(i) | TypeSig::GenericMVar(i) => i.to_string(),
        TypeSig::CustomMod { modifier, required, inner } => {
            format!("{};{};{}", type_text(modifier), py_bool(*required), type_text(inner))
        }
        TypeSig::FnPtr(method) => method_text(method),
        TypeSig::Sentinel => String::new(),
    };
    format!("{}<{}|{}|{}>", t.class_name(), t.name(), size, inner)
}

fn types_text(ts: &[TypeSig]) -> String {
    format!("[{}]", ts.iter().map(type_text).collect::<Vec<_>>().join(","))
}

fn method_text(m: &MethodSig) -> String {
    format!(
        "Method({};{};{};{})",
        m.attributes,
        m.generic_param_count,
        type_text(&m.return_type),
        types_text(&m.param_types)
    )
}

fn sig_text(s: &Signature) -> String {
    match s {
        Signature::Field { attributes, field_type } => format!("Field({};{})", attributes, type_text(field_type)),
        Signature::Method(m) => method_text(m),
        Signature::Property { attributes, property_type, param_types } => {
            format!("Property({};{};{})", attributes, type_text(property_type), types_text(param_types))
        }
        Signature::LocalVar { attributes, variable_types } => {
            format!("Local({};{})", attributes, types_text(variable_types))
        }
        Signature::GenericInstMethod { attributes, type_arguments } => {
            format!("GenericInst({};{})", attributes, types_text(type_arguments))
        }
    }
}

fn float_repr(value: f64) -> String {
    rustfinery::value::float_repr(value)
}

fn value_text(v: &RsrcValue, big: bool) -> Value {
    match v {
        RsrcValue::None => json!(["None", ""]),
        RsrcValue::Bool(b) => json!(["bool", py_bool(*b)]),
        RsrcValue::Int(i) => json!(["int", i.to_string()]),
        RsrcValue::Float(f) => json!(["float", float_repr(*f)]),
        RsrcValue::Str(s) => json!(["str", s]),
        RsrcValue::Data(_) | RsrcValue::Bytes(_) => {
            let data = v.as_bytes().unwrap();
            if big {
                json!(["bytes#", sha(data)])
            } else {
                json!(["bytes", hex(data)])
            }
        }
        RsrcValue::DateTime(text) => json!(["datetime", text]),
        RsrcValue::TimeDelta(us) => json!(["timedelta", us.to_string()]),
    }
}

fn rsrc_entries(data: &[u8]) -> Value {
    match resources::parse(data) {
        Err(e) => err(&e),
        Ok(entries) => Value::Array(
            entries
                .iter()
                .map(|e| {
                    let big = e.data.len() > 512;
                    json!({
                        "name": e.name,
                        "offset": e.offset,
                        "size": e.size,
                        "type": if e.type_name.is_empty() { Value::Null } else { json!(e.type_name) },
                        "error": e.error,
                        "data": if big { sha(e.data) } else { hex(e.data) },
                        "value": value_text(&e.value, big && e.value.as_bytes().is_some()),
                    })
                })
                .collect(),
        ),
    }
}

fn disassembly(code: &[u8]) -> Value {
    let factory = OutputFactory { il_refs: true, ..OutputFactory::default() };
    let mut lines = Vec::new();
    let mut error = Value::Null;
    for instruction in disasm(code, None) {
        match instruction.and_then(|i| factory.instruction(&i)) {
            Ok(line) => lines.push(line),
            Err(e) => {
                error = json!(e.python_name());
                break;
            }
        }
    }
    json!({"lines": lines, "error": error})
}

const SIGNATURE_COLUMNS: &[(&str, u8, usize)] = &[
    ("Field", table::FIELD, 2),
    ("MethodDef", table::METHOD_DEF, 4),
    ("MemberRef", table::MEMBER_REF, 2),
    ("StandAloneSig", table::STAND_ALONE_SIG, 0),
    ("Property", table::PROPERTY, 2),
    ("TypeSpec", table::TYPE_SPEC, 0),
    ("MethodSpec", table::METHOD_SPEC, 1),
];

fn header_record(data: &[u8]) -> Value {
    let dn = match DotNetHeader::new(data, true) {
        Ok(dn) => dn,
        Err(e) => return err(&e),
    };
    let mut out = serde_json::Map::new();
    let document = dn.meta.json().map(|meta| {
        Json::Object(vec![
            ("Head".to_string(), dn.head.json()),
            ("Meta".to_string(), meta),
            ("RSRC".to_string(), dn.resources_json()),
        ])
    });
    out.insert(
        "json".into(),
        match document {
            Ok(document) => digest(&json::dumps(&document, true)),
            Err(e) => err(&e),
        },
    );
    out.insert("imagebase".into(), json!(dn.pe.imagebase));
    let tables = match dn.tables() {
        Ok(tables) => tables,
        Err(e) => {
            out.insert("tables".into(), err(&e));
            return Value::Object(out);
        }
    };
    let mut cp = match CodePath::new(&dn) {
        Ok(cp) => Some(cp),
        Err(e) => {
            out.insert("codepath".into(), err(&e));
            None
        }
    };
    let mut methods = Vec::new();
    for method in tables.table(table::METHOD_DEF) {
        let rva = method.int(0);
        if rva == 0 || method.int(1) & 3 != 0 {
            continue;
        }
        let offset = dn.pe.rva_to_offset(rva as u64);
        let rest = data.get(offset.min(data.len() as u64) as usize..).unwrap_or(b"");
        let body = match MethodBodyInfo::parse(rest) {
            Err(e) => err(&e),
            Ok(body) => json!([
                body.fat,
                body.max_stack,
                body.init_locals,
                body.more_sections,
                body.local_var_sig_tok,
                hex(body.code),
                disassembly(body.code)
            ]),
        };
        let (spec, path) = match cp.as_mut() {
            None => (Value::Null, Value::Null),
            Some(cp) => (
                cp.method_spec(offset).map_or_else(|e| err(&e), |s| json!(s)),
                cp.method_path(offset).map_or_else(|e| err(&e), |s| json!(s)),
            ),
        };
        methods.push(json!([rva, offset, body, spec, path]));
    }
    out.insert("methods".into(), Value::Array(methods));
    let mut sigs = Vec::new();
    for (name, id, column) in SIGNATURE_COLUMNS {
        let column_name = if *name == "Property" {
            "Type"
        } else if *name == "MethodSpec" {
            "Instantiation"
        } else {
            "Signature"
        };
        for (k, row) in tables.table(*id).iter().enumerate() {
            let blob = row.blob(*column);
            let result = match parse_signature(blob) {
                Ok(s) => json!(sig_text(&s)),
                Err(e) => err(&e),
            };
            sigs.push(json!([name, column_name, k, hex(blob), result]));
        }
    }
    out.insert("signatures".into(), Value::Array(sigs));
    out.insert(
        "resources".into(),
        Value::Array(dn.resources.iter().map(|r| json!([r.name, rsrc_entries(r.data)])).collect()),
    );
    Value::Object(out)
}

const BF_OPTIONS: [(bool, bool, bool); 5] =
    [(false, true, false), (true, true, false), (true, false, false), (false, false, true), (true, true, true)];

fn bf_record(data: &[u8]) -> Value {
    let mut results = Vec::new();
    for (keep_meta, dereference, ignore_errors) in BF_OPTIONS {
        match deserialize::parse(data, Options { keep_meta, dereference, ignore_errors }) {
            Err(e) => results.push(json!({"error": e.python_name(), "msg": e.to_string()})),
            Ok(bf) => {
                let entries: Vec<Value> = bf
                    .entries
                    .iter()
                    .map(|id| {
                        let text = match bf.to_json(*id) {
                            Ok(value) => digest(&json::dumps(&value, true)),
                            Err(e) => err(&e),
                        };
                        json!([bf.type_name(*id), text])
                    })
                    .collect();
                results.push(json!({"entries": entries, "warnings": bf.warnings}));
            }
        }
    }
    Value::Array(results)
}

fn vector_files() -> Vec<PathBuf> {
    if let Ok(path) = std::env::var("DN_VECTORS") {
        return vec![PathBuf::from(path)];
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core");
    let mut files: Vec<PathBuf> = fs::read_dir(&root)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            let name = p.file_name().unwrap().to_string_lossy();
            name.starts_with("dotnet") && name.ends_with(".jsonl")
        })
        .collect();
    files.sort();
    files
}

fn first_difference(expected: &Value, actual: &Value, path: &str) -> Option<String> {
    match (expected, actual) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in a {
                match b.get(k) {
                    None => return Some(format!("{}/{}: missing", path, k)),
                    Some(w) => {
                        if let Some(d) = first_difference(v, w, &format!("{}/{}", path, k)) {
                            return Some(d);
                        }
                    }
                }
            }
            for k in b.keys() {
                if !a.contains_key(k) {
                    return Some(format!("{}/{}: unexpected", path, k));
                }
            }
            None
        }
        (Value::Array(a), Value::Array(b)) => {
            for (k, (v, w)) in a.iter().zip(b).enumerate() {
                if let Some(d) = first_difference(v, w, &format!("{}[{}]", path, k)) {
                    return Some(d);
                }
            }
            if a.len() != b.len() {
                return Some(format!("{}: length {} != {}", path, a.len(), b.len()));
            }
            None
        }
        _ if expected == actual => None,
        _ => {
            let e = expected.to_string();
            let a = actual.to_string();
            Some(format!("{}: expected {} got {}", path, &e[..e.len().min(600)], &a[..a.len().min(600)]))
        }
    }
}

#[test]
fn dotnet_vectors() {
    let verbose = std::env::var("DN_VERBOSE").is_ok();
    let filter = std::env::var("DN_SRC").ok();
    let mut total = 0;
    let mut failed = 0;
    for file in vector_files() {
        let text = fs::read_to_string(&file).unwrap();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let record: Value = serde_json::from_str(line).unwrap();
            let src = record["src"].as_str().unwrap_or("?").to_string();
            if let Some(f) = &filter {
                if !src.contains(f.as_str()) {
                    continue;
                }
            }
            let data = unhex(record["data"].as_str().unwrap());
            for key in ["header", "rsrc", "bf"] {
                let Some(expected) = record.get(key) else {
                    continue;
                };
                total += 1;
                let actual = catch_unwind(AssertUnwindSafe(|| match key {
                    "header" => header_record(&data),
                    "rsrc" => rsrc_entries(&data),
                    _ => bf_record(&data),
                }));
                let difference = match actual {
                    Err(_) => Some("panic".to_string()),
                    Ok(actual) => first_difference(expected, &actual, key),
                };
                if let Some(d) = difference {
                    failed += 1;
                    if verbose || failed <= 10 {
                        eprintln!("{} {}: {}", file.file_name().unwrap().to_string_lossy(), src, d);
                    }
                }
            }
        }
    }
    eprintln!("dotnet vectors: {} checks, {} failed", total, failed);
    assert!(total > 0, "no vectors");
    assert_eq!(failed, 0);
}
