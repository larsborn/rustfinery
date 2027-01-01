//! `rustfinery::inno::ifps` and `rustfinery::inno::symbols` against `refinery.lib.inno.ifps` and
//! `refinery.lib.inno.symbols` (conformance/core/inno_ifps*.jsonl, written by
//! conformance/tools/inno_ifps_vectors.py): the whole model of a parsed script for several
//! parameters of `IFPSFile.Parse`, and the declaration tables.
#![cfg(any(feature = "formats", feature = "formats-archive"))]

use std::fs;
use std::path::Path;

use rustfinery::inno::ifps::text::{repr_code_points, repr_str};
use rustfinery::inno::ifps::{DeclSpec, Function, IFPSFile, IFPSString, IFPSType, Instruction, TypeKind};
use rustfinery::inno::symbols::{self, IFPSSignature};
use serde_json::{json, Value};

fn lines(name: &str) -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core").join(name);
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn err() -> Value {
    json!({"error": "?"})
}

fn is_err(v: &Value) -> bool {
    v.as_object().map(|o| o.len() == 1 && o.contains_key("error")).unwrap_or(false)
}

/// The first difference between the two values; error objects match each other.
fn diff(path: &str, want: &Value, got: &Value) -> Option<String> {
    if is_err(want) && is_err(got) {
        return None;
    }
    match (want, got) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in a {
                match b.get(k) {
                    None => return Some(format!("{path}.{k}: missing")),
                    Some(w) => {
                        if let Some(d) = diff(&format!("{path}.{k}"), v, w) {
                            return Some(d);
                        }
                    }
                }
            }
            for k in b.keys() {
                if !a.contains_key(k) {
                    return Some(format!("{path}.{k}: unexpected"));
                }
            }
            None
        }
        (Value::Array(a), Value::Array(b)) => {
            for (k, (v, w)) in a.iter().zip(b).enumerate() {
                if let Some(d) = diff(&format!("{path}[{k}]"), v, w) {
                    return Some(d);
                }
            }
            if a.len() != b.len() {
                return Some(format!("{path}: length {} != {}", a.len(), b.len()));
            }
            None
        }
        _ if want == got => None,
        _ => Some(format!("{path}: want {} got {}", short(want), short(got))),
    }
}

fn short(v: &Value) -> String {
    let s = v.to_string();
    if s.len() > 300 {
        format!("{}...", &s[..300])
    } else {
        s
    }
}

fn tstr(t: &Option<rustfinery::inno::ifps::TypeRef>) -> Value {
    match t {
        None => Value::Null,
        Some(t) => json!(t.borrow().to_string()),
    }
}

fn decl_dump(d: &Option<DeclSpec>) -> Value {
    let Some(d) = d else { return Value::Null };
    json!({
        "void": d.void,
        "name": d.name,
        "calling_convention": d.calling_convention,
        "return_type": tstr(&d.return_type),
        "module": d.module,
        "classname": d.classname,
        "method": d.method,
        "delay_load": d.delay_load,
        "vtable_index": d.vtable_index,
        "load_with_altered_search_path": d.load_with_altered_search_path,
        "parameters": d.parameters.iter().map(|p| json!([p.const_, tstr(&p.type_), p.name])).collect::<Vec<_>>(),
        "repr": d.repr(),
        "type": d.type_().to_string(),
    })
}

fn type_dump(t: &IFPSType) -> Value {
    let mut out = json!({
        "code": t.code.name(),
        "str": t.to_string(),
        "display": t.display(0),
        "display1": t.display(1),
        "simple": t.simple(false),
        "primitive": t.primitive(),
        "container": t.container(),
        "boolean": t.boolean(),
        "attributes": t.attributes.as_ref().map(|a| a.iter().map(|x| x.repr()).collect::<Vec<_>>()),
    });
    match &t.kind {
        TypeKind::TClass { name } => out["class"] = json!(name),
        TypeKind::TSet { .. } => out["size_in_bytes"] = json!(t.size_in_bytes()),
        TypeKind::TRecord { members } => out["size"] = json!(members.len()),
        _ => {}
    }
    out
}

fn insn_dump(i: &Instruction) -> Value {
    json!({
        "offset": i.offset,
        "opcode": i.opcode.name(),
        "encoded": i.encoded.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "stack": i.stack,
        "repr": i.repr().map(Value::from).unwrap_or_else(|_| err()),
        "jumptarget": i.jumptarget,
        "size": i.size(),
        "branches": i.branches(),
        "jumps": i.jumps(),
        "stack_delta": i.stack_delta(),
        "operator": i.operator.map(|o| o.to_string()),
    })
}

fn function_dump(fr: &rustfinery::inno::ifps::FunctionRef) -> Value {
    let computed = fr.borrow_mut().get_basic_blocks().is_ok();
    let f: &Function = &fr.borrow();
    let mut out = json!({
        "symbol": f.symbol,
        "name": f.name(),
        "repr": f.repr(),
        "reference": f.reference(false),
        "reference_rel": f.reference(true),
        "type": f.type_().to_string(),
        "attributes": f.attributes.as_ref().map(|a| a.iter().map(|x| x.repr()).collect::<Vec<_>>()),
        "decl": decl_dump(&f.decl),
    });
    out["bbs"] = match f.basic_blocks().filter(|_| computed) {
        Some(bbs) => json!(bbs
            .values()
            .map(|bb| {
                let body = f.body.as_ref().map(|b| bb.body.iter().map(|k| b[*k].offset).collect::<Vec<_>>()).unwrap_or_default();
                json!([bb.offset, bb.stack, body, bb.sources.iter().collect::<Vec<_>>(), bb.targets.iter().collect::<Vec<_>>()])
            })
            .collect::<Vec<_>>()),
        None => err(),
    };
    out["body"] = match &f.body {
        None => Value::Null,
        Some(b) => json!(b.iter().map(insn_dump).collect::<Vec<_>>()),
    };
    out
}

fn dump(data: &[u8], codec: &str, unicode: Option<bool>, load_flags: Option<u32>, text: bool) -> Value {
    let f = match IFPSFile::parse(data, codec, unicode, load_flags) {
        Ok(f) => f,
        Err(_) => return err(),
    };
    let mut out = json!({});
    if text {
        out["disassembly"] = f.disassembly(false, 12).map(Value::from).unwrap_or_else(|_| err());
        out["disassembly_b"] = f.disassembly(true, 7).map(Value::from).unwrap_or_else(|_| err());
    } else {
        let _ = f.disassembly(false, 12);
    }
    out["version"] = json!(f.version);
    out["count_types"] = json!(f.count_types);
    out["count_functions"] = json!(f.count_functions);
    out["count_variables"] = json!(f.count_variables);
    out["entry"] = json!(f.entry);
    out["import_size"] = json!(f.import_size);
    out["unicode"] = json!(f.unicode);
    out["dialect"] = json!(f.dialect as u32);
    out["platform"] = json!(f.platform as u32);
    out["strings"] = json!(f
        .strings
        .iter()
        .map(|s| match s {
            IFPSString::Text(t) => repr_str(t),
            IFPSString::Surrogate(c) => repr_code_points(&[*c]),
        })
        .collect::<Vec<_>>());
    // The types added for missing names are compared without their order (see the generator).
    let n = (f.count_types as usize).min(f.types.len());
    let mut types: Vec<Value> = f.types.iter().map(|t| type_dump(&t.borrow())).collect();
    types[n..].sort_by_key(|v| sorted_json(v));
    out["types"] = json!(types);
    // Python's `items()` resolves each key through the case-folded map.
    let mut tbn: Vec<(String, String)> =
        f.types_by_name.keys().map(|k| (k.clone(), f.types_by_name.get(k).unwrap().borrow().to_string())).collect();
    tbn.sort();
    out["types_by_name"] = json!(tbn.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>());
    out["globals"] = json!(f.globals.iter().map(|g| g.to_string()).collect::<Vec<_>>());
    out["functions"] = json!(f.functions.iter().map(|fr| function_dump(fr)).collect::<Vec<_>>());
    out
}

/// The text of `json.dumps(value, sort_keys=True)` for ordering; Python's separators.
fn sorted_json(v: &Value) -> String {
    match v {
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys.iter().map(|k| format!("{}: {}", Value::from(k.as_str()), sorted_json(&o[k.as_str()]))).collect();
            format!("{{{}}}", parts.join(", "))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(sorted_json).collect::<Vec<_>>().join(", ")),
        Value::Bool(b) => if *b { "true".into() } else { "false".into() },
        other => other.to_string(),
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|k| u8::from_str_radix(&s[k..k + 2], 16).unwrap()).collect()
}

#[test]
fn ifps_model() {
    let records = lines("inno_ifps.jsonl");
    let mut failures = Vec::new();
    for r in &records {
        let data = hex(r["input"].as_str().unwrap());
        let codec = r["codec"].as_str().unwrap();
        let unicode = r["unicode"].as_bool();
        let load_flags = r["load_flags"].as_u64().map(|v| v as u32);
        let want = &r["expected"];
        let text = want.get("disassembly").is_some() || is_err(want);
        let got = dump(&data, codec, unicode, load_flags, text);
        if let Some(d) = diff("", want, &got) {
            failures.push(format!("{} {} {:?} {:?}: {}", r["name"], codec, unicode, load_flags, d));
        }
    }
    for f in failures.iter().take(20) {
        println!("FAIL {f}");
    }
    println!("inno_ifps: {} of {} records pass", records.len() - failures.len(), records.len());
    assert!(failures.is_empty());
}

fn sig_dump(s: &IFPSSignature) -> Value {
    json!({
        "name": s.name,
        "kind": s.kind,
        "return_type": s.return_type,
        "void": s.void,
        "parameters": s.parameters.iter().map(|p| json!([p.name, p.type_, p.const_])).collect::<Vec<_>>(),
    })
}

#[test]
fn ifps_symbols() {
    let records = lines("inno_ifps_symbols.jsonl");
    let mut n = 0;
    for r in &records {
        match r["table"].as_str().unwrap() {
            "api" | "events" => {
                let table = if r["table"] == "api" { symbols::ifps_api() } else { symbols::ifps_events() };
                let key = r["key"].as_str().unwrap();
                let sig = table.get(r["lookup"].as_str().unwrap()).unwrap_or_else(|| panic!("missing {key}"));
                assert_eq!(sig_dump(sig), r["sig"], "{key}");
                assert!(table.keys().any(|k| k == key));
            }
            "classes" => {
                let c = symbols::ifps_classes().classes.get(r["lookup"].as_str().unwrap()).unwrap();
                assert_eq!(c.name, r["name"].as_str().unwrap());
                let members: Vec<Value> = c.members.iter().map(|(k, m)| json!([k, sig_dump(m)])).collect();
                assert_eq!(Value::from(members), r["members"]);
            }
            "types" => {
                let items: Vec<Value> = symbols::ifps_classes().types.iter().map(|(k, v)| json!([k, v])).collect();
                assert_eq!(Value::from(items), r["items"]);
            }
            other => panic!("unknown table {other}"),
        }
        n += 1;
    }
    assert_eq!(symbols::ifps_api().len(), records.iter().filter(|r| r["table"] == "api").count());
    assert_eq!(symbols::ifps_events().len(), records.iter().filter(|r| r["table"] == "events").count());
    println!("inno_ifps_symbols: {n} records pass");
}
