//! Differential tests of `rustfinery::executable` against `refinery.lib.executable`.
//!
//! The vectors in `conformance/core/executable*.jsonl` are produced by
//! `conformance/tools/executable_vectors.py`, which documents their format. Every expected
//! result in them was computed by the reference.
//!
//!     cargo test --no-default-features --test executable --target-dir temp/exe/target -- --nocapture
//!
//! Set `EXE_VECTORS` to a vector file to run only that one, `EXE_SRC` to a substring of the
//! names of the buffers to run, and `EXE_VERBOSE=1` to see every mismatch instead of the first
//! few.

use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;

use rustfinery::executable::{ExeError, ExeResult, Executable, Generated, Location, Relocation, Section, Symbol};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const HEAD: usize = 200;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|k| u8::from_str_radix(&text[2 * k..2 * k + 2], 16).unwrap()).collect()
}

fn n(value: i128) -> Value {
    json!(value.to_string())
}

fn err(e: &ExeError) -> Value {
    json!({"error": e.kind})
}

fn section_item(s: &Section) -> Value {
    json!([s.name, n(s.physical.lower), n(s.physical.upper), n(s.virt.lower), n(s.virt.upper), s.synthetic])
}

fn py_bool(value: bool) -> &'static str {
    if value {
        "True"
    } else {
        "False"
    }
}

fn symbol_line(s: &Symbol) -> String {
    let section = match &s.section {
        None => "-".to_string(),
        Some(x) => format!(
            "{},{},{},{},{},{}",
            x.name,
            x.physical.lower,
            x.physical.upper,
            x.virt.lower,
            x.virt.upper,
            py_bool(x.synthetic)
        ),
    };
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}",
        s.address,
        s.name.as_deref().unwrap_or("~"),
        s.size.map_or("None".to_string(), |v| v.to_string()),
        s.function as u8,
        s.exported as u8,
        s.imported as u8,
        s.is_entry as u8,
        section
    )
}

fn relocation_line(r: &Relocation) -> String {
    format!("{}|{}|{}", r.address, r.value, r.size)
}

fn generated<T>(result: Generated<T>, line: impl Fn(&T) -> String) -> Value {
    let (items, error) = result;
    let lines: Vec<String> = items.iter().map(line).collect();
    let mut digest = Sha256::new();
    for text in &lines {
        digest.update(text.as_bytes());
        digest.update(b"\n");
    }
    let digest: String = digest.finalize().iter().map(|b| format!("{:02x}", b)).collect();
    json!({
        "count": lines.len(),
        "digest": digest,
        "head": lines.iter().take(HEAD).collect::<Vec<_>>(),
        "error": error.map(|e| e.kind),
    })
}

fn location(result: ExeResult<Location>) -> Value {
    match result {
        Err(e) => err(&e),
        Ok(l) => json!([
            n(l.physical.bounds.lower),
            n(l.physical.bounds.upper),
            n(l.physical.position),
            n(l.virt.bounds.lower),
            n(l.virt.bounds.upper),
            n(l.virt.position)
        ]),
    }
}

fn number(value: &Value) -> i128 {
    value.as_str().expect("a number as a string").parse().unwrap()
}

/// Compares one run; the expected record tells which locations to look up.
fn run(data: &[u8], want: &Value, problems: &mut Vec<String>) {
    let Some(base) = want.get("base") else {
        // The run failed in the reference as a whole, which only happens when loading fails.
        problems.push(format!("the reference failed for a run: {}", want));
        return;
    };
    let base = if base.is_null() { None } else { Some(number(base)) };
    let label = format!("base={:?}", base);
    let exe = match Executable::load(data, base) {
        Ok(exe) => exe,
        Err(e) => {
            problems.push(format!("{}: cannot load: {}", label, e));
            return;
        }
    };
    let mut check = |name: &str, got: Value| {
        if got != want[name] {
            let (g, w) = (got.to_string(), want[name].to_string());
            let at = g.bytes().zip(w.bytes()).position(|(a, b)| a != b).unwrap_or(g.len().min(w.len()));
            let from = at.saturating_sub(100);
            let cut = |s: &str| s.chars().skip(from).take(360).collect::<String>();
            problems.push(format!("{}: {} differs at {}:\n      want {}\n      got  {}", label, name, at, cut(&w), cut(&g)));
        }
    };
    check("sections", Value::Array(exe.sections().iter().map(section_item).collect()));
    check(
        "segments",
        Value::Array(
            exe.segments(true)
                .iter()
                .map(|s| {
                    json!([
                        s.name,
                        n(s.physical.lower),
                        n(s.physical.upper),
                        n(s.virt.lower),
                        n(s.virt.upper),
                        s.sections.as_ref().map(|x| x.iter().map(section_item).collect::<Vec<_>>())
                    ])
                })
                .collect(),
        ),
    );
    check("symbols", generated(exe.symbols(), symbol_line));
    check("relocations", generated(exe.relocations(), relocation_line));
    check("size", n(exe.image_defined_size()));
    check(
        "space",
        match exe.image_defined_address_space() {
            Ok(r) => json!([n(r.lower), n(r.upper)]),
            Err(e) => err(&e),
        },
    );
    let empty = Vec::new();
    let va: Vec<Value> = want["va"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .map(|item| json!([item[0], location(exe.location_from_address(number(&item[0])))]))
        .collect();
    check("va", Value::Array(va));
    let off: Vec<Value> = want["off"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .map(|item| json!([item[0], location(exe.location_from_offset(number(&item[0])))]))
        .collect();
    check("off", Value::Array(off));
    let read: Vec<Value> = want["read"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .map(|item| {
            let size = if item[1].is_null() { None } else { Some(number(&item[1])) };
            let result = match exe.read_integer(number(&item[0]), size) {
                Ok(value) => json!(value.to_string()),
                Err(e) => err(&e),
            };
            json!([item[0], item[1], result])
        })
        .collect();
    check("read", Value::Array(read));
}

fn compare(vector: &Value) -> Vec<String> {
    let data = unhex(vector["data"].as_str().unwrap());
    let mut problems = Vec::new();
    let loaded = Executable::load(&data, None);
    if !vector["load"].is_null() {
        if loaded.is_ok() {
            problems.push("the reference fails to load the buffer, but it was loaded".to_string());
        }
        return problems;
    }
    let exe = match loaded {
        Ok(exe) => exe,
        Err(e) => {
            problems.push(format!("cannot load: {}", e));
            return problems;
        }
    };
    let mut check = |name: &str, got: Value| {
        if got != vector[name] {
            problems.push(format!("{} differs: want {}, got {}", name, vector[name], got));
        }
    };
    check("type", json!(exe.exe_type().value()));
    check("bo", json!(exe.byte_order().value()));
    check("ib", n(exe.image_defined_base()));
    check(
        "arch",
        match exe.arch() {
            Ok(arch) => json!(arch.id()),
            Err(e) => err(&e),
        },
    );
    for want in vector["runs"].as_array().unwrap() {
        run(&data, want, &mut problems);
    }
    problems
}

#[test]
fn executable_vectors() {
    let files: Vec<PathBuf> = match std::env::var("EXE_VECTORS") {
        Ok(path) => vec![PathBuf::from(path)],
        Err(_) => {
            let core = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core");
            let mut files: Vec<PathBuf> = fs::read_dir(&core)
                .unwrap()
                .filter_map(|entry| entry.ok().map(|e| e.path()))
                .filter(|path| {
                    let name = path.file_name().unwrap().to_string_lossy().to_string();
                    name.starts_with("executable") && name.ends_with(".jsonl")
                })
                .collect();
            files.sort();
            files
        }
    };
    let verbose = std::env::var("EXE_VERBOSE").is_ok();
    let only = std::env::var("EXE_SRC").ok();
    let (mut total, mut failed) = (0usize, 0usize);
    for file in &files {
        let text = fs::read_to_string(file).unwrap();
        let (mut count, mut bad) = (0usize, 0usize);
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let vector: Value = serde_json::from_str(line).unwrap();
            let src = vector["src"].as_str().unwrap_or("?").to_string();
            if only.as_ref().is_some_and(|o| !src.contains(o.as_str())) {
                continue;
            }
            count += 1;
            let problems = match catch_unwind(AssertUnwindSafe(|| compare(&vector))) {
                Ok(problems) => problems,
                Err(panic) => {
                    let message = panic
                        .downcast_ref::<String>()
                        .cloned()
                        .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                        .unwrap_or_default();
                    vec![format!("panic: {}", message)]
                }
            };
            if !problems.is_empty() {
                bad += 1;
                if verbose || bad <= 5 {
                    println!("FAIL {} ({} problems)", src, problems.len());
                    for problem in problems.iter().take(if verbose { usize::MAX } else { 4 }) {
                        println!("    {}", problem);
                    }
                }
            }
        }
        println!("{}: {} buffers, {} failed", file.file_name().unwrap().to_string_lossy(), count, bad);
        total += count;
        failed += bad;
    }
    println!("executable: {} buffers, {} failed", total, failed);
    assert_eq!(failed, 0, "{} of {} buffers differ from the reference", failed, total);
}
