//! Differential tests of the scanners against the stage dumps of
//! `conformance/tools/decompile_stage_dump_u6.py` (`u6_*`) and
//! `conformance/tools/decompile_u6_scan_dump.py` (`u6scan_*`).

use super::*;
use crate::decompile::stage;
use crate::decompile::uncompyle6::tok;
use serde_json::{json, Value as Json};

/// The class name and `str()` of the exception that an error stands for.
fn class_and_message(e: &Error) -> (String, String) {
    let m = e.message();
    if m == "AssertionError" {
        return ("AssertionError".into(), String::new());
    }
    for prefix in ["AttributeError", "AssertionError", "RuntimeError", "ImportError", "ModuleNotFoundError"] {
        if let Some(rest) = m.strip_prefix(&format!("{}: ", prefix)) {
            return (prefix.to_string(), rest.to_string());
        }
    }
    (e.python_name().to_string(), m.to_string())
}

/// Replaces the memory addresses in code object representations (`at 0x...`).
fn scrub(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(k) = rest.find(" at 0x") {
        out.push_str(&rest[..k + 6]);
        rest = &rest[k + 6..];
        let hex_len = rest.chars().take_while(|c| c.is_ascii_hexdigit()).count();
        rest = &rest[hex_len..];
    }
    out.push_str(rest);
    out
}

fn scrub_json(j: &Json) -> Json {
    match j {
        Json::String(s) => Json::String(scrub(s)),
        Json::Array(a) => Json::Array(a.iter().map(scrub_json).collect()),
        Json::Object(m) => Json::Object(m.iter().map(|(k, v)| (k.clone(), scrub_json(v))).collect()),
        other => other.clone(),
    }
}

/// A dumped token for comparisons: `linestart` of `False` (the `COLLECTION_START` tokens) is
/// `None` in the port.
fn normalize_token(j: &Json) -> Json {
    let mut n = stage::normalize(j);
    if n["linestart"] == json!(false) {
        n["linestart"] = Json::Null;
    }
    n
}

/// `enc` of the dump scripts: as `stage::encode_obj`, but a `UnicodeForPython3` (a `str`
/// subclass) is written with its repr.
fn enc(o: &Obj, paths: &[(*const (), Vec<usize>)]) -> Json {
    let items = |v: &[Obj]| Json::Array(v.iter().map(|x| enc(x, paths)).collect());
    match o {
        Obj::Unicode2(_) => json!({"repr": crate::pylib::obj::repr(o), "type": "UnicodeForPython3"}),
        Obj::Tuple(t) => json!({ "t": items(t) }),
        Obj::List(l) => json!({"l": items(&l.borrow())}),
        Obj::FrozenSet(s) => json!({ "fs": items(s) }),
        Obj::Set(s) => json!({ "set": items(s) }),
        Obj::Dict(d) => {
            json!({"d": d.borrow().iter().map(|(k, v)| json!([enc(k, paths), enc(v, paths)])).collect::<Vec<_>>()})
        }
        other => stage::encode_obj(other, paths),
    }
}

fn encode_token(t: &Token, paths: &[(*const (), Vec<usize>)]) -> Json {
    let mut j = stage::encode_token(t, paths);
    j["attr"] = enc(&t.attr, paths);
    j["pattr"] = enc(&t.pattr, paths);
    j
}

fn encode_inst(i: &Inst, paths: &[(*const (), Vec<usize>)]) -> Json {
    json!({
        "opname": i.opname, "opcode": i.opcode, "arg": i.arg,
        "argval": enc(&i.argval, paths), "argrepr": enc(&i.argrepr, paths),
        "offset": i.offset, "starts_line": i.starts_line, "is_jump_target": i.is_jump_target,
        "has_arg": i.has_arg, "optype": i.optype, "inst_size": i.inst_size,
        "has_extended_arg": i.has_extended_arg, "tos_str": i.tos_str, "start_offset": i.start_offset,
    })
}

fn encode_customize(c: &Customize, paths: &[(*const (), Vec<usize>)]) -> Vec<(String, Json)> {
    let mut v: Vec<(String, Json)> = c
        .iter()
        .map(|(k, v)| {
            let j = match v {
                Obj::Int(i) => json!(i.to_string().parse::<i64>().unwrap()),
                other => enc(other, paths),
            };
            (k.clone(), j)
        })
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

/// Compares the state after a stage with a dump entry; formats the tokens first, as the dump
/// does (with the side effect of `Token.format`). Returns the first difference.
fn compare(
    scanner: &Scanner,
    tokens: &[Node],
    customize: &Customize,
    entry: &Json,
    paths: &[(*const (), Vec<usize>)],
) -> Option<String> {
    if let Some(e) = entry.get("error") {
        return Some(format!("got tokens, expected {}: {}", e, entry["message"]));
    }
    let expected = entry["tokens"].as_array().unwrap();
    let mut got = Vec::new();
    let mut formats = Vec::new();
    for t in tokens {
        let f = match tok::try_format(&t.tok().unwrap(), "", None) {
            Ok(s) => json!(s),
            Err(e) => {
                let (c, m) = class_and_message(&e);
                json!({"error": c, "message": m})
            }
        };
        formats.push(f);
        tok::apply_format_side_effect(&mut t.tok_mut().unwrap()).unwrap();
        got.push(encode_token(&t.tok().unwrap(), paths));
    }
    if got.len() != expected.len() {
        let gk: Vec<String> = tokens.iter().map(|t| t.kind().to_string()).collect();
        let ek: Vec<&str> = expected.iter().map(|t| t["kind"].as_str().unwrap()).collect();
        return Some(format!("token count {} != {}\n  got {:?}\n  exp {:?}", got.len(), expected.len(), gk, ek));
    }
    for (k, (g, e)) in got.iter().zip(expected.iter()).enumerate() {
        let en = normalize_token(e);
        if scrub_json(g) != scrub_json(&en) {
            return Some(format!("token {}: got {} expected {}", k, g, en));
        }
        let ef = &e["format"];
        if scrub_json(&formats[k]) != scrub_json(ef) {
            return Some(format!("format {}: got {} expected {}", k, formats[k], ef));
        }
    }
    let gc = encode_customize(customize, paths);
    let mut ec: Vec<(String, Json)> =
        entry["customize"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    ec.sort_by(|a, b| a.0.cmp(&b.0));
    if gc != ec {
        return Some(format!("customize {:?} != {:?}", gc, ec));
    }
    // decompile_u6_scan_dump.py leaves out the instructions where they are those of the entry
    // before (which has been compared)
    let Some(ei) = entry.get("insts").and_then(|i| i.as_array()) else { return None };
    if ei.len() != scanner.insts.len() {
        return Some(format!("inst count {} != {}", scanner.insts.len(), ei.len()));
    }
    for (k, (g, e)) in scanner.insts.iter().zip(ei.iter()).enumerate() {
        let g = encode_inst(g, paths);
        if scrub_json(&g) != scrub_json(e) {
            return Some(format!("inst {}: got {} expected {}", k, g, e));
        }
    }
    let mut go: Vec<(i64, i64)> = scanner.offset2inst_index.iter().map(|(k, v)| (*k, *v as i64)).collect();
    go.sort();
    let mut eo: Vec<(i64, i64)> = entry["offset2inst_index"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p[0].as_i64().unwrap(), p[1].as_i64().unwrap()))
        .collect();
    eo.sort();
    if go != eo {
        return Some("offset2inst_index differs".into());
    }
    None
}

fn compare_error(e: &Error, entry: &Json) -> Option<String> {
    let (c, m) = class_and_message(e);
    match (entry.get("error"), entry.get("message")) {
        (Some(ec), Some(em)) if ec.as_str() == Some(&c) && em.as_str() == Some(&m) => None,
        _ => Some(format!("error {}: {} expected {:?}: {:?}", c, m, entry.get("error"), entry.get("message"))),
    }
}

/// The class names that a mangled name of a code object points to (`_C__x` -> `C`).
fn classname_candidates(co: &Code) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for o in [&co.names, &co.varnames, &co.cellvars, &co.freevars] {
        for n in o.seq_items().unwrap_or_default() {
            if let Some(s) = n.str_data() {
                if let Some(rest) = s.strip_prefix('_') {
                    if let Some(k) = rest.find("__") {
                        if k > 0 {
                            let c = rest[..k].to_string();
                            if !out.contains(&c) {
                                out.push(c);
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

/// Runs one `ingest` call with all its stages and compares each with its dump entry; returns
/// the first difference.
fn check_call(
    scanner: &mut Scanner,
    co: &Rc<Code>,
    classname: Option<&str>,
    group: &[Json],
    paths: &[(*const (), Vec<usize>)],
) -> std::result::Result<(), String> {
    let stages = scanner.stages();
    match scanner.ingest_first(co, classname) {
        Err(e) => {
            if matches!(e, Error::NotImplemented(_)) {
                return Err(format!("not implemented: {}", e.message()));
            }
            for g in group {
                if let Some(m) = compare_error(&e, g) {
                    return Err(m);
                }
            }
            Ok(())
        }
        Ok((tokens, customize)) => {
            if let Some(m) = compare(scanner, &tokens, &customize, &group[0], paths) {
                return Err(m);
            }
            let mut result = (tokens, customize);
            for (k, stage) in stages.into_iter().enumerate() {
                let Some(entry) = group.get(k + 1) else { return Err("missing stage entry".into()) };
                match scanner.ingest_post(stage, result) {
                    Err(e) => {
                        for g in &group[k + 1..] {
                            if let Some(m) = compare_error(&e, g) {
                                return Err(m);
                            }
                        }
                        return Ok(());
                    }
                    Ok(r) => {
                        if let Some(m) = compare(scanner, &r.0, &r.1, entry, paths) {
                            return Err(m);
                        }
                        result = r;
                    }
                }
            }
            Ok(())
        }
    }
}

struct Outcome {
    pass: usize,
    fail: usize,
    skipped: usize,
    failures: Vec<String>,
}

/// Runs the scanner on every `ingest` entry of the stage dumps of a name.
fn run(name: &str) -> Outcome {
    let lines = stage::load(name);
    let mut out = Outcome { pass: 0, fail: 0, skipped: 0, failures: Vec::new() };
    for line in &lines {
        let id = line["id"].as_str().map(|s| s.to_string()).unwrap_or_else(|| line["id"].to_string());
        if line.get("timeout").is_some() {
            out.skipped += 1;
            continue;
        }
        let data = stage::hex(line["input"].as_str().unwrap());
        let Ok(codes) = crate::pylib::decompile::extract_code_from_buffer(&data, None) else {
            out.skipped += 1;
            continue;
        };
        let pycode = &codes[0];
        let root = pycode.container.clone();
        let paths = stage::code_paths(&root);
        let (version, is_pypy) = match line.get("version") {
            Some(v) => (
                v.as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as u32).collect::<Vec<u32>>(),
                line["is_pypy"].as_bool().unwrap(),
            ),
            None => (pycode.version.clone(), pycode.is_pypy),
        };
        let entries = line["ingest"].as_array().cloned().unwrap_or_default();
        let mut scanner = match Scanner::new(&version, is_pypy) {
            Ok(s) => s,
            Err(e) => {
                if entries.is_empty() {
                    out.pass += 1;
                } else {
                    out.fail += 1;
                    out.failures.push(format!("{}: get_scanner failed: {}", id, e.message()));
                }
                continue;
            }
        };
        if line.get("hang").is_some() {
            // Python loops forever on one of the code objects: the port must refuse
            let mut refused = false;
            for (_, path) in &paths {
                if let Obj::Code(co) = stage::code_at(&root, &json!(path)) {
                    if let Err(Error::NotImplemented(_)) = scanner.ingest(&co, None) {
                        refused = true;
                        break;
                    }
                }
            }
            if refused {
                out.pass += 1;
            } else {
                out.fail += 1;
                out.failures.push(format!("{}: Python hangs, the port does not", id));
            }
            continue;
        }
        let per = 1 + scanner.stages().len();
        let mut k = 0;
        while k < entries.len() {
            let group = &entries[k..(k + per).min(entries.len())];
            k += per;
            let path = &group[0]["code"];
            if path.is_null() {
                out.skipped += 1;
                continue;
            }
            let co = match stage::code_at(&root, path) {
                Obj::Code(c) => c,
                _ => panic!("not code"),
            };
            let classname = group[0].get("classname").and_then(|c| c.as_str()).map(|s| s.to_string());
            let mut result = check_call(&mut scanner, &co, classname.as_deref(), group, &paths);
            if result.is_err() && group[0].get("classname").is_none() && scanner.family != Family::S3 {
                for c in classname_candidates(&co) {
                    if check_call(&mut scanner, &co, Some(&c), group, &paths).is_ok() {
                        result = Ok(());
                        break;
                    }
                }
            }
            match result {
                Ok(()) => out.pass += group.len(),
                Err(m) => {
                    out.fail += group.len();
                    if out.failures.len() < 40 {
                        out.failures.push(format!("{} {} {:?}: {}", id, path, version, m));
                    }
                }
            }
        }
    }
    out
}

fn check(name: &str) {
    let o = run(name);
    for f in &o.failures {
        eprintln!("{}", f);
    }
    eprintln!("uncompyle6 scanner, {}: {} entries passed, {} failed, {} skipped", name, o.pass, o.fail, o.skipped);
    assert!(o.pass > 0);
    assert_eq!(o.fail, 0);
}

#[test]
fn stage_u6_38() {
    check("u6_38");
}

#[test]
fn stage_u6_38_mut() {
    check("u6_38_mut");
}

#[test]
fn stage_u6_27() {
    check("u6_27");
}

#[test]
fn stage_u6_27_mut() {
    check("u6_27_mut");
}

/// The scanners of 1.0 to 2.6 and PyPy 2.7 on CPython 2.7 code objects
/// (decompile_u6_scan_dump.py).
#[test]
fn scan_27() {
    check("u6scan_27");
}

/// The scanners of 1.0 to 2.2 on 2.7 code objects with the conditional jumps of 2.6 and
/// `SET_LINENO` instructions (decompile_u6_oldify.py `ji,sl`).
#[test]
fn scan_27old() {
    check("u6scan_27old");
}

/// The scanners of 2.3 to 2.6 and 3.0 on 2.7 code objects with the conditional jumps of 2.6
/// (decompile_u6_oldify.py `ji`).
#[test]
fn scan_27ji() {
    check("u6scan_27ji");
}

/// The extra snippets of decompile_u6_snippets.py: CPython 2.7 with the scanners of 2.7 and
/// PyPy 2.7, 1.0 to 2.6 and 3.0 to 3.5, and with the transformations of decompile_u6_oldify.py;
/// CPython 3.8 with the scanners of 3.6 to 3.8 and PyPy 3.6 to 3.8.
#[test]
fn scan_x() {
    check("u6scan_27x");
    check("u6scan_27x_old");
    check("u6scan_27xold");
    check("u6scan_27xji");
    check("u6scan_38x");
}

/// The scanners of 3.0 to 3.5 and PyPy 3.2, 3.3, 3.5 on CPython 2.7 code objects.
#[test]
fn scan_27_3x() {
    check("u6scan_27_3x");
}

/// All scanners with the 3-byte instruction format on mutated 2.7 code objects.
#[test]
fn scan_27_mut() {
    check("u6scan_27_mut");
}

/// The scanners of 3.6, 3.7 and PyPy 3.6 to 3.8 on CPython 3.8 code objects.
#[test]
fn scan_38() {
    check("u6scan_38");
}

#[test]
fn scan_38_mut() {
    check("u6scan_38_mut");
}

/// The scanners of 3.6 and 3.7 on pyc files with the loop blocks of 3.7 (decompile_py37ify.py).
#[test]
fn scan_37ify() {
    check("u6scan_37ify");
    check("u6scan_37ify_mut");
}

/// `x = 1; y = 2` of CPython 2.7 with `JUMP_ABSOLUTE 0` as the first instruction, on which
/// `Scanner2.build_statement_indices` loops forever (temp/decomp-u6scan/hang27.py).
#[test]
fn hang_jump_absolute_at_zero() {
    let pyc = stage::hex("03f30d0a0000005f630000000000000000010000004000000073100000007100005a00006401005a0100640200532803000000690100000069020000004e28020000007401000000787401000000792800000000280000000028000000007304000000742e707974080000003c6d6f64756c653e0100000073020000000601");
    let codes = crate::pylib::decompile::extract_code_from_buffer(&pyc, None).unwrap();
    let Obj::Code(co) = codes[0].container.clone() else { panic!() };
    let mut s = Scanner::new(&[2, 7], false).unwrap();
    assert!(matches!(s.ingest(&co, None), Err(Error::NotImplemented(_))));
}

/// The scanner classes that replace the opcode module or the version given to them.
#[test]
fn scanner_classes() {
    let s = Scanner::new(&[2, 5], false).unwrap();
    assert_eq!((s.opc.name, s.version), ("opcode_26", (2, 5)));
    let s = Scanner::new(&[3, 3], true).unwrap();
    assert_eq!((s.opc.name, s.is_pypy, s.class_name.as_str()), ("opcode_33pypy", false, "ScannerPyPy33"));
    let s = Scanner::new(&[2, 4], false).unwrap();
    assert_eq!((s.opc.name, s.genexpr_name), ("opcode_24", "<generator expression>"));
    let s = Scanner::new(&[3, 8, 0], true).unwrap();
    assert_eq!((s.opc.name, s.attr("BREAK_LOOP").unwrap()), ("opcode_38pypy", 80));
}

#[test]
fn get_scanner_errors() {
    let m = |v: &[u32], p: bool| match Scanner::new(v, p) {
        Ok(_) => String::new(),
        Err(e) => crate::decompile::engine::message(&e),
    };
    assert_eq!(m(&[3, 9, 0], false), "Unsupported Python version, 3.9.0, for decompilation");
    assert_eq!(m(&[1, 2], false), "Unsupported Python version, 1.2, for decompilation");
    assert_eq!(m(&[2, 6], true), "No module named 'uncompyle6.scanners.pypy26'");
    for v in PYTHON_VERSIONS {
        assert_eq!(m(&[v.0, v.1], false), "");
    }
    for v in PYPY_VERSIONS {
        assert_eq!(m(&[v.0, v.1], true), "");
    }
}
