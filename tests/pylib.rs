//! Differential tests of `rustfinery::pylib` against `refinery.lib.py` and xdis.
//!
//! The vectors in `conformance/core/pylib_*.jsonl` are produced by
//! `conformance/tools/pylib_vectors.py vectors` from the corpus that `temp/pylib/build_corpus.py`
//! and `temp/pylib/synth.py` write. Every expected result was computed by the reference.
//!
//!     cargo test --no-default-features --test pylib --target-dir temp/pylib/target -- --nocapture
//!
//! `PYLIB_VERBOSE=1` prints every mismatch, `PYLIB_GROUP=load_real` runs one vector file and
//! `PYLIB_ID=<substring>` only the vectors whose id contains the substring.
//!
//! - `load` vectors: `extract_code_from_buffer`, a canonical dump of every code object, the
//!   disassembly listing as `decompile_buffer` prints it, the argument values of the
//!   instructions, and the output of `decompile_buffer` for versions that the decompilers do
//!   not support.
//! - `marshal` vectors: `Marshal(data, dumpcode, version).object()`, the collected strings and
//!   byte strings, and the guessed version range.
//!
//! Code objects are printed with their memory address by the reference; addresses are replaced
//! by `0xADDR` on both sides. Vectors marked `random` had different results for two hash seeds
//! (sets of strings); for them only the parts that do not depend on set order are compared.

use std::fs;
use std::path::PathBuf;

use rustfinery::error::Error;
use rustfinery::pylib::code::{Code, CodeClass};
use rustfinery::pylib::decompile::{decompile_code, extract_code_from_buffer, listing};
use rustfinery::pylib::marshal::{version2tuple, Marshal};
use rustfinery::pylib::obj::{repr, Obj};
use serde_json::Value;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|k| u8::from_str_radix(&text[2 * k..2 * k + 2], 16).unwrap()).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Replaces `at 0x<hex>` by `at 0xADDR`.
fn normalize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(k) = rest.find("at 0x") {
        out.push_str(&rest[..k]);
        out.push_str("at 0x");
        let tail = &rest[k + 5..];
        let n = tail.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
        if n > 0 {
            out.push_str("ADDR");
        }
        rest = &tail[n..];
    }
    out.push_str(rest);
    out
}

fn int_field(v: i64) -> String {
    format!("i{}", v)
}

fn dump_code(c: &Code) -> String {
    let class = c.class;
    let name = match class {
        CodeClass::Native => "code",
        other => other.name(),
    };
    let native = class == CodeClass::Native;
    let ge = |k: CodeClass| native || class >= k;
    let mut parts: Vec<String> = Vec::new();
    parts.push(int_field(c.argcount));
    parts.push(if ge(CodeClass::Code38) { int_field(c.posonlyargcount.unwrap_or(0)) } else { "-".into() });
    parts.push(if ge(CodeClass::Code3) { int_field(c.kwonlyargcount) } else { "-".into() });
    parts.push(int_field(c.nlocals));
    parts.push(if ge(CodeClass::Code15) { int_field(c.stacksize) } else { "-".into() });
    parts.push(int_field(c.flags));
    parts.push(dump(&c.code));
    parts.push(dump(&c.consts));
    parts.push(dump(&c.names));
    parts.push(dump(&c.varnames));
    parts.push(if ge(CodeClass::Code2) { dump(&c.freevars) } else { "-".into() });
    parts.push(if ge(CodeClass::Code2) { dump(&c.cellvars) } else { "-".into() });
    parts.push(dump(&c.filename));
    parts.push(dump(&c.name));
    parts.push(if ge(CodeClass::Code311) { dump(&c.qualname) } else { "-".into() });
    parts.push(if ge(CodeClass::Code15) { int_field(c.firstlineno) } else { "-".into() });
    parts.push(if ge(CodeClass::Code15) { dump(&c.linetable) } else { "-".into() });
    parts.push(if ge(CodeClass::Code311) {
        c.exceptiontable.as_ref().map(dump).unwrap_or_else(|| "N".into())
    } else {
        "-".into()
    });
    format!("{}<{}>", name, parts.join(";"))
}

/// The canonical dump of `pylib_vectors.dump`.
fn dump(o: &Obj) -> String {
    match o {
        Obj::None => "N".into(),
        Obj::StopIteration => "S".into(),
        Obj::Ellipsis => ".".into(),
        Obj::Bool(true) => "T".into(),
        Obj::Bool(false) => "F".into(),
        Obj::Long(v) => format!("L{}", v),
        Obj::Int(v) => format!("i{}", v),
        Obj::Float(_) => format!("f{}", repr(o)),
        Obj::Complex(..) => format!("c{}", repr(o)),
        Obj::Unicode2(b) => format!("U{}", hex(b)),
        Obj::Str(s) => format!("s{}", hex(s.as_bytes())),
        Obj::Bytes(b) => format!("b{}", hex(b)),
        Obj::Tuple(t) => format!("({})", t.iter().map(dump).collect::<Vec<_>>().join(",")),
        Obj::List(l) => format!("[{}]", l.borrow().iter().map(dump).collect::<Vec<_>>().join(",")),
        Obj::FrozenSet(s) | Obj::Set(s) => {
            let mut items: Vec<String> = s.iter().map(dump).collect();
            items.sort();
            format!("{}{{{}}}", if matches!(o, Obj::FrozenSet(_)) { "z" } else { "x" }, items.join(","))
        }
        Obj::Dict(d) => format!(
            "{{{}}}",
            d.borrow().iter().map(|(k, v)| format!("{}:{}", dump(k), dump(v))).collect::<Vec<_>>().join(",")
        ),
        Obj::Slice(s) => format!("slice({},{},{})", dump(&s.0), dump(&s.1), dump(&s.2)),
        Obj::Code(c) => dump_code(c),
    }
}

struct Stats {
    pass: usize,
    fail: usize,
    skipped: usize,
    shown: usize,
    verbose: bool,
}

impl Stats {
    fn fail(&mut self, id: &str, what: String) {
        self.fail += 1;
        if self.verbose || self.shown < 25 {
            self.shown += 1;
            println!("FAIL {}: {}", id, what);
        }
    }
}

fn error_name(e: &Error) -> String {
    format!("{} ({})", e.python_name(), e)
}

fn check_load(v: &Value, stats: &mut Stats) -> Result<(), String> {
    let input = unhex(v["input"].as_str().unwrap());
    let filename = v["filename"].as_str();
    let random = v["random"].as_bool().unwrap_or(false);
    let result = extract_code_from_buffer(&input, filename);
    let codes = match (result, v.get("error")) {
        (Err(Error::NotImplemented(_)), _) => {
            stats.skipped += 1;
            return Ok(());
        }
        (Err(_), Some(_)) => return Ok(()),
        (Err(e), None) => return Err(format!("unexpected error {}", error_name(&e))),
        (Ok(_), Some(e)) => return Err(format!("expected error {}", e)),
        (Ok(codes), None) => codes,
    };
    let version: Vec<u32> = v["version"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as u32).collect();
    if codes[0].version != version {
        return Err(format!("version {:?} != {:?}", codes[0].version, version));
    }
    if codes[0].timestamp.map(|t| t as u64) != v["timestamp"].as_u64() {
        return Err(format!("timestamp {:?} != {}", codes[0].timestamp, v["timestamp"]));
    }
    if codes[0].magic as u64 != v["magic"].as_u64().unwrap() {
        return Err(format!("magic {} != {}", codes[0].magic, v["magic"]));
    }
    if codes[0].is_pypy != v["pypy"].as_bool().unwrap() {
        return Err("pypy flag differs".into());
    }
    let expected = v["codes"].as_array().unwrap();
    if expected.len() != codes.len() {
        return Err(format!("{} codes instead of {}", codes.len(), expected.len()));
    }
    for (code, want) in codes.iter().zip(expected) {
        let got = normalize(&dump(&code.container));
        let wanted = want["dump"].as_str().unwrap();
        if got != wanted {
            return Err(format!("dump differs:\n      want {}\n      got  {}", wanted, got));
        }
        match (listing(code), want.get("listing_error")) {
            (Err(Error::NotImplemented(_)), _) => {
                stats.skipped += 1;
                continue;
            }
            (Err(_), Some(_)) => {}
            (Err(e), None) => return Err(format!("listing: unexpected error {}", error_name(&e))),
            (Ok(_), Some(e)) => return Err(format!("listing: expected error {}", e)),
            (Ok((text, instructions)), None) => {
                if !random {
                    let text = normalize(&text);
                    let wanted = want["listing"].as_str().unwrap();
                    if text != wanted {
                        let (a, b): (Vec<&str>, Vec<&str>) = (text.lines().collect(), wanted.lines().collect());
                        let k = a.iter().zip(b.iter()).position(|(x, y)| x != y).unwrap_or(a.len().min(b.len()));
                        return Err(format!(
                            "listing differs at line {} ({} vs {} lines):\n      want {:?}\n      got  {:?}",
                            k,
                            b.len(),
                            a.len(),
                            b.get(k),
                            a.get(k)
                        ));
                    }
                    let argvals: Vec<String> = instructions.iter().map(|i| normalize(&dump(&i.argval))).collect();
                    let wanted: Vec<String> = want["argvals"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|x| normalize(x.as_str().unwrap()))
                        .collect();
                    if argvals != wanted {
                        let k = argvals.iter().zip(wanted.iter()).position(|(x, y)| x != y).unwrap_or(0);
                        return Err(format!(
                            "argval {} differs: want {:?} got {:?}",
                            k,
                            wanted.get(k),
                            argvals.get(k)
                        ));
                    }
                }
            }
        }
        if want.get("decompile").is_some() || want.get("decompile_error").is_some() {
            match (decompile_code(code), want.get("decompile_error")) {
                (Err(_), Some(_)) => {}
                (Err(e), None) => return Err(format!("decompile: unexpected error {}", error_name(&e))),
                (Ok(_), Some(e)) => return Err(format!("decompile: expected error {}", e)),
                (Ok(text), None) => {
                    let text = normalize(&String::from_utf8_lossy(&text));
                    if !random && text != want["decompile"].as_str().unwrap() {
                        return Err("decompile output differs".into());
                    }
                }
            }
        }
    }
    Ok(())
}

fn check_marshal(v: &Value) -> Result<(), String> {
    let input = unhex(v["input"].as_str().unwrap());
    let dumpcode = v["dumpcode"].as_bool().unwrap();
    let version = match v["version"].as_str() {
        Some(s) => Some(version2tuple(s).map_err(|e| e.to_string())?),
        None => None,
    };
    let mut m = Marshal::new(&input, dumpcode, version);
    let result = m.object();
    match (result, v.get("error")) {
        (Err(_), Some(_)) => {}
        (Err(e), None) => return Err(format!("unexpected error {}", error_name(&e))),
        (Ok(o), Some(e)) => return Err(format!("expected error {}, got {}", e, normalize(&dump(&o)))),
        (Ok(o), None) => {
            let got = normalize(&dump(&o));
            let wanted = v["dump"].as_str().unwrap();
            if got != wanted {
                return Err(format!("dump differs:\n      want {}\n      got  {}", wanted, got));
            }
        }
    }
    let strings: Vec<String> = m.strings.iter().map(|s| hex(s.as_bytes())).collect();
    let wanted: Vec<String> = v["strings"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
    if strings != wanted {
        return Err(format!("strings differ: want {:?} got {:?}", wanted, strings));
    }
    let buffers: Vec<String> = m.buffers.iter().map(|b| hex(b)).collect();
    let wanted: Vec<String> = v["buffers"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
    if buffers != wanted {
        return Err(format!("buffers differ: want {:?} got {:?}", wanted, buffers));
    }
    let tuple = |x: &Value| -> (u32, u32, u32) {
        let a = x.as_array().unwrap();
        (a[0].as_u64().unwrap() as u32, a[1].as_u64().unwrap() as u32, a[2].as_u64().unwrap() as u32)
    };
    if m.min_version() != tuple(&v["min"]) || m.max_version() != tuple(&v["max"]) {
        return Err(format!(
            "version range {:?}..{:?} instead of {}..{}",
            m.min_version(),
            m.max_version(),
            v["min"],
            v["max"]
        ));
    }
    Ok(())
}

#[test]
fn pylib_vectors() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core");
    let group = std::env::var("PYLIB_GROUP").ok();
    let only = std::env::var("PYLIB_ID").ok();
    let mut stats = Stats {
        pass: 0,
        fail: 0,
        skipped: 0,
        shown: 0,
        verbose: std::env::var("PYLIB_VERBOSE").is_ok(),
    };
    let mut files: Vec<PathBuf> = fs::read_dir(&root)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            name.starts_with("pylib_") && name.ends_with(".jsonl")
        })
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no pylib vectors");
    for path in files {
        let name = path.file_stem().unwrap().to_string_lossy().to_string();
        if let Some(g) = &group {
            if name != format!("pylib_{}", g) {
                continue;
            }
        }
        let (before_pass, before_fail) = (stats.pass, stats.fail);
        for line in fs::read_to_string(&path).unwrap().lines() {
            if line.trim().is_empty() {
                continue;
            }
            let v: Value = serde_json::from_str(line).unwrap();
            let id = v["id"].as_str().unwrap_or("?").to_string();
            if let Some(o) = &only {
                if !id.contains(o.as_str()) {
                    continue;
                }
            }
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut local = Stats { pass: 0, fail: 0, skipped: 0, shown: 0, verbose: false };
                let r = match v["kind"].as_str().unwrap() {
                    "load" => check_load(&v, &mut local),
                    _ => check_marshal(&v),
                };
                (r, local.skipped)
            }));
            match outcome {
                Ok((Ok(()), skipped)) => {
                    if skipped > 0 {
                        stats.skipped += 1;
                    } else {
                        stats.pass += 1;
                    }
                }
                Ok((Err(msg), _)) => stats.fail(&format!("{}:{}", name, id), msg),
                Err(_) => stats.fail(&format!("{}:{}", name, id), "panic".into()),
            }
        }
        println!("{}: {} passed, {} failed", name, stats.pass - before_pass, stats.fail - before_fail);
    }
    println!("pylib: {} passed, {} failed, {} skipped (not implemented)", stats.pass, stats.fail, stats.skipped);
    assert_eq!(stats.fail, 0, "{} pylib vectors failed", stats.fail);
}
