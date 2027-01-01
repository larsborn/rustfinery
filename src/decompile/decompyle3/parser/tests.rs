//! Replays the parser calls of the stage dumps (`conformance/core/decompile_stage_d3_38*.jsonl`):
//! per file one persistent exec parser and a lazily created persistent lambda parser, as the
//! walker has them, and for every `parse` entry the tokens, the customization and the
//! instructions of the matching `ingest` entry (each code object is ingested twice before its
//! parse, so parse `k` goes with ingest `2k + 1`). Compares the tree or the error, and the
//! customization afterwards.

use std::collections::HashMap;
use std::rc::Rc;

use num_bigint::BigInt;
use serde_json::{json, Value as Json};

use crate::decompile::scan::{self, Inst};
use crate::decompile::stage;
use crate::decompile::tree::Node;
use crate::error::Error;
use crate::pylib::obj::Obj;

use super::*;

fn intern(cache: &mut HashMap<String, &'static str>, s: &str) -> &'static str {
    if let Some(v) = cache.get(s) {
        return v;
    }
    let v: &'static str = Box::leak(s.to_string().into_boxed_str());
    cache.insert(s.to_string(), v);
    v
}

fn decode_inst(j: &Json, root: &Obj, cache: &mut HashMap<String, &'static str>) -> Inst {
    Inst {
        opname: intern(cache, j["opname"].as_str().unwrap()),
        opcode: j["opcode"].as_u64().unwrap() as u32,
        arg: j["arg"].as_i64(),
        argval: stage::decode_obj(&j["argval"], root),
        argrepr: stage::decode_obj(&j["argrepr"], root),
        offset: j["offset"].as_i64().unwrap(),
        starts_line: j["starts_line"].as_i64(),
        is_jump_target: j["is_jump_target"].as_bool().unwrap_or(false),
        has_arg: j["has_arg"].as_bool().unwrap_or(false),
        optype: intern(cache, j["optype"].as_str().unwrap_or("")),
        inst_size: j["inst_size"].as_i64().unwrap_or(2),
        has_extended_arg: j["has_extended_arg"].as_bool().unwrap_or(false),
        tos_str: j["tos_str"].as_str().map(|s| s.to_string()),
        start_offset: j["start_offset"].as_i64(),
    }
}

/// A value of `customize` as `json.dumps(..., default=enc)` writes it.
pub(crate) fn decode_plain(j: &Json, root: &Obj) -> Obj {
    match j {
        Json::Null => Obj::None,
        Json::Bool(b) => Obj::Bool(*b),
        Json::Number(n) => Obj::Int(BigInt::from(n.as_i64().unwrap())),
        Json::String(s) => Obj::str(s),
        Json::Array(a) => Obj::tuple(a.iter().map(|x| decode_plain(x, root)).collect()),
        Json::Object(_) => stage::decode_obj(j, root),
    }
}

fn encode_plain(o: &Obj, paths: &[(*const (), Vec<usize>)]) -> Json {
    match o {
        Obj::None => Json::Null,
        Obj::Bool(b) => json!(b),
        Obj::Int(i) => serde_json::from_str(&i.to_string()).unwrap(),
        Obj::Str(s) => json!(s.to_string()),
        Obj::Tuple(t) => Json::Array(t.iter().map(|x| encode_plain(x, paths)).collect()),
        Obj::List(l) => Json::Array(l.borrow().iter().map(|x| encode_plain(x, paths)).collect()),
        other => stage::encode_obj(other, paths),
    }
}

/// `(type(e).__name__, str(e))` of an error of the port.
fn py_error(e: &Error) -> (String, String) {
    let m = e.message().to_string();
    match e {
        Error::Syntax(_) => ("ParserError".into(), m),
        Error::Index(_) => ("IndexError".into(), m),
        Error::Type(_) => ("TypeError".into(), m),
        Error::Key(_) => ("KeyError".into(), m),
        Error::NotImplemented(_) => ("NotImplemented".into(), m),
        _ => {
            for prefix in ["AssertionError", "RuntimeError", "AttributeError", "UnboundLocalError"] {
                if let Some(rest) = m.strip_prefix(&format!("{}: ", prefix)) {
                    return (prefix.into(), rest.to_string());
                }
            }
            (e.python_name().to_string(), m)
        }
    }
}

/// The first place where two JSON values differ.
fn first_diff(a: &Json, b: &Json, path: &str) -> Option<String> {
    match (a, b) {
        (Json::Object(x), Json::Object(y)) => {
            if x.get("kind") != y.get("kind") {
                return Some(format!("{}: kind {:?} vs {:?}", path, x.get("kind"), y.get("kind")));
            }
            for (k, v) in x {
                match y.get(k) {
                    Some(w) => {
                        if let Some(d) = first_diff(v, w, &format!("{}.{}", path, k)) {
                            return Some(d);
                        }
                    }
                    None => return Some(format!("{}.{}: missing on the right", path, k)),
                }
            }
            if x.len() != y.len() {
                return Some(format!("{}: keys {:?} vs {:?}", path, x.keys().collect::<Vec<_>>(), y.keys().collect::<Vec<_>>()));
            }
            None
        }
        (Json::Array(x), Json::Array(y)) => {
            for (i, (v, w)) in x.iter().zip(y.iter()).enumerate() {
                if let Some(d) = first_diff(v, w, &format!("{}[{}]", path, i)) {
                    return Some(d);
                }
            }
            if x.len() != y.len() {
                return Some(format!("{}: length {} vs {}", path, x.len(), y.len()));
            }
            None
        }
        _ => {
            if a != b {
                Some(format!("{}: {} vs {}", path, a, b))
            } else {
                None
            }
        }
    }
}

struct Counts {
    pass: usize,
    fail: usize,
    not_implemented: usize,
    failures: Vec<String>,
}

fn replay(name: &str, version: (u32, u32), pypy: bool) -> Counts {
    let lines = stage::load(name);
    assert!(!lines.is_empty(), "no stage dump {}", name);
    let mut counts = Counts { pass: 0, fail: 0, not_implemented: 0, failures: Vec::new() };
    let mut cache = HashMap::new();
    let opc = scan::opcode_module(&scan::opcode_module_name(version, pypy)).unwrap();
    let only = std::env::var("RF_PARSE_ONLY").ok();
    for (file_no, line) in lines.iter().enumerate() {
        let id = line["id"].to_string();
        if let Some(o) = &only {
            if !id.contains(o.as_str()) {
                continue;
            }
        }
        let root = stage::root_code(line);
        let paths = stage::code_paths(&root);
        let ingest = line["ingest"].as_array().unwrap();
        let mut exec = get_python_parser(version, CompileMode::Exec, pypy).unwrap();
        let mut lambda: Option<PythonParser> = None;
        for (k, entry) in line["parse"].as_array().unwrap().iter().enumerate() {
            let is_lambda = entry["is_lambda"].as_bool().unwrap();
            let ing = &ingest[2 * k + 1];
            let insts: Vec<Inst> =
                ing["insts"].as_array().unwrap().iter().map(|i| decode_inst(i, &root, &mut cache)).collect();
            let offset2inst_index: HashMap<i64, usize> = ing["offset2inst_index"]
                .as_array()
                .unwrap()
                .iter()
                .map(|kv| (kv[0].as_i64().unwrap(), kv[1].as_u64().unwrap() as usize))
                .collect();
            let mut tokens: Vec<Node> = entry["tokens"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| Node::token(stage::decode_token(t, &root)))
                .collect();
            let mut customize: Customize = entry["customize"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), decode_plain(v, &root)))
                .collect();
            let p = if is_lambda {
                lambda.get_or_insert_with(|| get_python_parser(version, CompileMode::Lambda, pypy).unwrap())
            } else {
                exec.opc = Some(opc);
                &mut exec
            };
            p.insts = insts;
            p.offset2inst_index = offset2inst_index;
            let result = parse(p, &mut tokens, &mut customize, is_lambda);
            let label = format!("{} #{} parse {}{}", name, file_no, k, if is_lambda { " (lambda)" } else { "" });
            let problem = match (&result, entry.get("tree")) {
                (Err(Error::NotImplemented(m)), _) => {
                    counts.not_implemented += 1;
                    counts.failures.push(format!("{}: not implemented: {}", label, m));
                    continue;
                }
                (Ok(tree), Some(expected)) => {
                    let got = stage::encode_node(tree, &paths);
                    let want = stage::normalize(expected);
                    if got != want {
                        Some(format!("tree differs at {}", first_diff(&got, &want, "").unwrap_or_default()))
                    } else {
                        let got_c: serde_json::Map<String, Json> =
                            customize.iter().map(|(k, v)| (k.clone(), encode_plain(v, &paths))).collect();
                        let want_c = entry["customize_after"].as_object().cloned().unwrap_or_default();
                        if got_c != want_c {
                            Some(format!(
                                "customize_after differs: {}",
                                first_diff(&Json::Object(got_c), &Json::Object(want_c), "").unwrap_or_default()
                            ))
                        } else {
                            None
                        }
                    }
                }
                (Ok(_), None) => Some(format!(
                    "parsed, expected {}: {}",
                    entry["error"].as_str().unwrap_or(""),
                    entry["message"].as_str().unwrap_or("").trim_end()
                )),
                (Err(e), Some(_)) => {
                    let (c, m) = py_error(e);
                    Some(format!("failed with {}: {}, expected a tree", c, m.trim_end()))
                }
                (Err(e), None) => {
                    let (c, m) = py_error(e);
                    let (wc, wm) = (entry["error"].as_str().unwrap_or(""), entry["message"].as_str().unwrap_or(""));
                    if c != wc || m != wm {
                        Some(format!("error {}: {:?}, expected {}: {:?}", c, m, wc, wm))
                    } else {
                        None
                    }
                }
            };
            match problem {
                None => counts.pass += 1,
                Some(msg) => {
                    counts.fail += 1;
                    counts.failures.push(format!("{} [{}]: {}", label, id, msg));
                }
            }
        }
        let _ = Rc::new(());
    }
    counts
}

fn report(name: &str, version: (u32, u32), pypy: bool) {
    let c = replay(name, version, pypy);
    eprintln!("{}: {} pass, {} fail, {} not implemented", name, c.pass, c.fail, c.not_implemented);
    for f in c.failures.iter().take(40) {
        eprintln!("  {}", f);
    }
    assert_eq!(c.fail + c.not_implemented, 0, "{}: {} failures", name, c.fail + c.not_implemented);
}

#[test]
fn stage_d3_38() {
    report("d3_38", (3, 8), false);
}

#[test]
fn stage_d3_38_mut() {
    report("d3_38_mut", (3, 8), false);
}

#[test]
fn stage_d3_37ify() {
    report("d3_37ify", (3, 8), false);
}

#[test]
fn stage_d3_37ify_mut() {
    report("d3_37ify_mut", (3, 8), false);
}

/// The parse calls of `d3_38` replayed with the 3.7 parsers by
/// `conformance/tools/decompile_parse_replay.py`.
#[test]
fn stage_d3_replay37() {
    report("d3_replay37", (3, 7), false);
}

#[test]
fn stage_d3_replay37_mut() {
    report("d3_replay37_mut", (3, 7), false);
}

/// The parse calls of `d3_38` replayed with the 3.8 PyPy parsers (and the "PyPy" entry that the
/// PyPy scanner adds to `customize`).
#[test]
fn stage_d3_replay38pypy() {
    report("d3_replay38pypy", (3, 8), true);
}

#[test]
fn stage_d3_replay38pypy_mut() {
    report("d3_replay38pypy_mut", (3, 8), true);
}
