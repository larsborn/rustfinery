//! Replays the parser calls of the uncompyle6 stage dumps
//! (`conformance/core/decompile_stage_u6_*.jsonl`, see
//! `conformance/tools/decompile_stage_dump_u6.py`): per file one persistent parser, as the walker
//! has it, and for every `parse` entry its tokens and customization with the instructions of the
//! ingest entry that it belongs to (the scanner entries come in order; the wrappers of the
//! scanner class hierarchy record one scan several times, and code objects without tokens are
//! scanned but not parsed, so the entry is the next one whose tokens the parse tokens start
//! with). Compares the tree or the error, and the customization afterwards.

use std::collections::HashMap;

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
            for prefix in ["AssertionError", "RuntimeError", "AttributeError", "UnboundLocalError", "NameError"] {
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

pub(crate) struct Counts {
    pub pass: usize,
    pub fail: usize,
    pub not_implemented: usize,
    pub failures: Vec<String>,
}

/// Harness normalizations of dumped values that the port cannot represent: a `linestart` of
/// `False` (the stage decoder reads it as `None`) and objects dumped by `repr` (decoded as the
/// string `"<repr X>"`; their type is dropped).
fn scrub(j: &Json, got: bool) -> Json {
    match j {
        Json::Object(m) => {
            if got {
                if let (1, Some(Json::String(s))) = (m.len(), m.get("s")) {
                    if let Some(inner) = s.strip_prefix("<repr ").and_then(|x| x.strip_suffix('>')) {
                        return json!({ "repr": inner });
                    }
                }
            } else if m.contains_key("repr") {
                return json!({ "repr": m["repr"] });
            }
            let mut out = serde_json::Map::new();
            for (k, v) in m {
                if k == "linestart" && v == &json!(false) {
                    out.insert(k.clone(), Json::Null);
                    continue;
                }
                out.insert(k.clone(), scrub(v, got));
            }
            Json::Object(out)
        }
        Json::Array(a) => Json::Array(a.iter().map(|x| scrub(x, got)).collect()),
        other => other.clone(),
    }
}

/// The offsets of the tokens of an entry, without the tokens that `build_ast` appends (offset
/// -1).
fn offsets(tokens: &Json) -> Vec<Json> {
    let mut v: Vec<Json> = tokens.as_array().unwrap().iter().map(|t| t["offset"].clone()).collect();
    while v.last().is_some_and(|o| o == &json!(-1)) {
        v.pop();
    }
    v
}

/// The index of the ingest entry of a parse entry, searching from `start`.
fn find_ingest(ingest: &[Json], start: usize, parse: &Json) -> Option<usize> {
    let want = offsets(&parse["tokens"]);
    (start..ingest.len()).find(|&k| {
        let e = &ingest[k];
        if e.get("tokens").is_none() {
            return false;
        }
        let have = offsets(&e["tokens"]);
        have.len() >= want.len() && have.len() <= want.len() + 2 && have[..want.len()] == want[..]
    })
}

pub(crate) fn replay(name: &str, version: (u32, u32)) -> Counts {
    let lines = stage::load(name);
    assert!(!lines.is_empty(), "no stage dump {}", name);
    let mut counts = Counts { pass: 0, fail: 0, not_implemented: 0, failures: Vec::new() };
    let mut cache = HashMap::new();
    let opc = scan::opcode_module(&scan::opcode_module_name(version, false)).unwrap();
    let only = std::env::var("RF_PARSE_ONLY").ok();
    for (file_no, line) in lines.iter().enumerate() {
        if line.get("timeout").is_some() {
            continue;
        }
        let id = line["id"].to_string();
        if let Some(o) = &only {
            if !id.contains(o.as_str()) {
                continue;
            }
        }
        let root = stage::root_code(line);
        let paths = stage::code_paths(&root);
        let ingest = line["ingest"].as_array().unwrap();
        let mut p = get_python_parser(&[version.0, version.1], "exec", false).unwrap();
        let mut next_ingest = 0;
        for (k, entry) in line["parse"].as_array().unwrap().iter().enumerate() {
            let label = format!("{} #{} parse {}", name, file_no, k);
            let Some(ik) = find_ingest(ingest, next_ingest, entry) else {
                counts.fail += 1;
                counts.failures.push(format!("{} [{}]: no ingest entry", label, id));
                break;
            };
            next_ingest = ik + 1;
            let ing = &ingest[ik];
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
                .map(|(k, v)| (k.clone(), crate::decompile::decompyle3::parser::tests::decode_plain(v, &root)))
                .collect();
            p.insts = insts;
            p.offset2inst_index = offset2inst_index;
            p.opc = Some(opc);
            let result = parse_tokens_of(&mut p, &mut tokens, &mut customize);
            let problem = match (&result, entry.get("tree")) {
                (Err(Error::NotImplemented(m)), _) => {
                    counts.not_implemented += 1;
                    counts.failures.push(format!("{}: not implemented: {}", label, m));
                    break;
                }
                (Ok(tree), Some(expected)) => {
                    let got = scrub(&stage::encode_node(tree, &paths), true);
                    let want = scrub(&stage::normalize(expected), false);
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
                    // the parser state after a difference is not comparable any more
                    break;
                }
            }
        }
    }
    counts
}

/// A tree in the compact format of `decompile_u6_parser_replay.py`: tokens by their index in
/// the input tokens.
fn encode_compact(n: &Node, tokens: &[Node]) -> Json {
    if n.is_token() {
        let index = tokens.iter().position(|t| t.same(n)).map(|i| json!(i)).unwrap_or(Json::Null);
        return json!({ "t": index, "k": n.kind().to_string() });
    }
    json!({
        "k": n.kind().to_string(),
        "c": n.children().iter().map(|c| encode_compact(c, tokens)).collect::<Vec<_>>(),
    })
}

/// Replays the parse calls of `decompile_u6_parser_replay.py` (`decompile_stage_<name>*.jsonl`):
/// one persistent parser per file, every entry compared (tree or error, and the customization
/// afterwards, also after errors).
pub(crate) fn replay_compact(name: &str) -> Counts {
    let lines = stage::load(name);
    assert!(!lines.is_empty(), "no stage dump {}", name);
    let mut counts = Counts { pass: 0, fail: 0, not_implemented: 0, failures: Vec::new() };
    let mut cache = HashMap::new();
    let only = std::env::var("RF_PARSE_ONLY").ok();
    for (file_no, line) in lines.iter().enumerate() {
        let id = line["id"].to_string();
        if let Some(o) = &only {
            if !id.contains(o.as_str()) {
                continue;
            }
        }
        let version: Vec<u32> = line["version"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as u32).collect();
        let opc = scan::opcode_module(&scan::opcode_module_name((version[0], version[1]), false)).unwrap();
        let root = stage::root_code(line);
        let paths = stage::code_paths(&root);
        let mode = line["mode"].as_str().unwrap_or("exec");
        let mut p = get_python_parser(&version, mode, false).unwrap();
        for (k, entry) in line["parse"].as_array().unwrap().iter().enumerate() {
            let label = format!("{} #{} parse {}", name, file_no, k);
            let insts: Vec<Inst> = entry["insts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| Inst {
                    opname: intern(&mut cache, i[0].as_str().unwrap()),
                    opcode: 0,
                    arg: i[1].as_i64(),
                    argval: stage::decode_obj(&i[2], &root),
                    argrepr: Obj::None,
                    offset: i[3].as_i64().unwrap(),
                    starts_line: None,
                    is_jump_target: false,
                    has_arg: false,
                    optype: "",
                    inst_size: 2,
                    has_extended_arg: false,
                    tos_str: None,
                    start_offset: None,
                })
                .collect();
            p.insts = insts;
            p.offset2inst_index = entry["o2i"]
                .as_array()
                .unwrap()
                .iter()
                .map(|kv| (kv[0].as_i64().unwrap(), kv[1].as_u64().unwrap() as usize))
                .collect();
            p.opc = Some(opc);
            let mut tokens: Vec<Node> = entry["tokens"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| {
                    let j = json!({
                        "kind": t[0], "attr": t[1], "pattr": t[2], "offset": t[3], "linestart": t[4],
                        "op": t[5], "has_arg": t[6], "optype": t[7],
                    });
                    Node::token(stage::decode_token(&j, &root))
                })
                .collect();
            let mut customize: Customize = entry["customize"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), crate::decompile::decompyle3::parser::tests::decode_plain(v, &root)))
                .collect();
            let result = parse_tokens_of(&mut p, &mut tokens, &mut customize);
            let mut problem = match (&result, entry.get("tree")) {
                (Err(Error::NotImplemented(m)), _) => {
                    counts.not_implemented += 1;
                    counts.failures.push(format!("{}: not implemented: {}", label, m));
                    break;
                }
                (Ok(tree), Some(expected)) => {
                    let got = encode_compact(tree, &tokens);
                    if &got != expected {
                        Some(format!("tree differs at {}", first_diff(&got, expected, "").unwrap_or_default()))
                    } else {
                        None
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
            if problem.is_none() {
                if let Some(want_c) = entry["customize_after"].as_object() {
                    let got_c: serde_json::Map<String, Json> =
                        customize.iter().map(|(k, v)| (k.clone(), encode_plain(v, &paths))).collect();
                    if &got_c != want_c {
                        problem = Some(format!(
                            "customize_after differs: {}",
                            first_diff(&Json::Object(got_c), &Json::Object(want_c.clone()), "").unwrap_or_default()
                        ));
                    }
                }
            }
            match problem {
                None => counts.pass += 1,
                Some(msg) => {
                    counts.fail += 1;
                    counts.failures.push(format!("{} [{}]: {}", label, id, msg));
                    break;
                }
            }
        }
    }
    counts
}

/// The replays of `decompile_u6_parser_replay.py` that exist (`decompile_stage_u6r_*`).
#[test]
fn stage_u6_replays() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter_map(|f| f.strip_prefix("decompile_stage_").and_then(|s| s.strip_suffix(".jsonl")).map(|s| s.to_string()))
        .filter(|s| s.starts_with("u6r_"))
        .filter(|s| !s.rsplit('_').next().is_some_and(|x| x.chars().all(|c| c.is_ascii_digit())) || s.matches('_').count() < 2)
        .collect();
    names.sort();
    names.dedup();
    let mut bad = 0;
    for name in &names {
        let c = replay_compact(name);
        eprintln!("{}: {} pass, {} fail, {} not implemented", name, c.pass, c.fail, c.not_implemented);
        for f in c.failures.iter().take(15) {
            eprintln!("  {}", f);
        }
        bad += c.fail + c.not_implemented;
    }
    assert_eq!(bad, 0, "{} failures in the replays", bad);
}

fn report(name: &str, version: (u32, u32)) {
    let c = replay(name, version);
    eprintln!("{}: {} pass, {} fail, {} not implemented", name, c.pass, c.fail, c.not_implemented);
    for f in c.failures.iter().take(40) {
        eprintln!("  {}", f);
    }
    assert_eq!(c.fail + c.not_implemented, 0, "{}: {} failures", name, c.fail + c.not_implemented);
}

#[test]
fn stage_u6_38() {
    report("u6_38", (3, 8));
}

#[test]
fn stage_u6_38_mut() {
    report("u6_38_mut", (3, 8));
}

#[test]
fn stage_u6_27() {
    report("u6_27", (2, 7));
}

#[test]
fn stage_u6_27_mut() {
    report("u6_27_mut", (2, 7));
}
