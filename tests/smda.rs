//! Differential tests of `rustfinery::smda` (port of smda 1.14.3) against smda itself.
//!
//! The vectors in `conformance/core/smda_*.jsonl` are produced by
//! `conformance/tools/smda_vectors.py`, which documents their format.
//!
//!     cargo test --release --no-default-features --features smda --test smda --target-dir temp/smda/target -- --nocapture
//!
//! Environment: `RF_SMDA_FILTER` restricts the function vectors to inputs whose name contains
//! the value; `RF_SMDA_VERBOSE=1` prints every mismatch.
#![cfg(feature = "smda")]

use std::fs;
use std::path::PathBuf;

use rustfinery::smda::{disassemble_unmapped_buffer, testing::PairSet};
use serde_json::Value;

fn unhex(text: &str) -> Vec<u8> {
    let text = text.strip_prefix("h:").unwrap_or(text);
    (0..text.len() / 2).map(|k| u8::from_str_radix(&text[2 * k..2 * k + 2], 16).unwrap()).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core")
}

fn lines(prefix: &str) -> Vec<(String, Value)> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir())
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy();
            n.starts_with(prefix) && n.ends_with(".jsonl")
        })
        .collect();
    files.sort();
    let mut out = Vec::new();
    for path in files {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        for line in fs::read_to_string(&path).unwrap().lines() {
            if !line.trim().is_empty() {
                out.push((name.clone(), serde_json::from_str(line).unwrap()));
            }
        }
    }
    out
}

fn int(v: &Value) -> i128 {
    if let Some(i) = v.as_i64() {
        return i as i128;
    }
    if let Some(u) = v.as_u64() {
        return u as i128;
    }
    v.to_string().parse().unwrap()
}

/// The report in the format of the vectors.
fn actual(data: &[u8]) -> Result<Value, String> {
    let report = disassemble_unmapped_buffer(data).map_err(|e| e.to_string())?;
    let mut functions = Vec::new();
    for (offset, function) in &report.functions {
        let mut blocks = Vec::new();
        for (start, block) in &function.blocks {
            let mut instructions = Vec::new();
            for ins in block {
                let refs = match report.data_refs(ins) {
                    None => Value::Null,
                    Some(r) => Value::Array(r.iter().map(|x| Value::from(*x as i64)).collect()),
                };
                instructions.push(serde_json::json!([
                    ins.offset as i64,
                    hex(&ins.bytes),
                    ins.mnemonic,
                    ins.operands,
                    refs
                ]));
            }
            blocks.push(serde_json::json!([*start as i64, instructions]));
        }
        functions.push(serde_json::json!([*offset as i64, blocks]));
    }
    Ok(serde_json::json!({
        "base": report.base_addr as i64,
        "size": report.binary_size as i64,
        "bitness": report.bitness,
        "functions": functions,
    }))
}

fn first_difference(want: &Value, got: &Value, path: &str) -> Option<String> {
    match (want, got) {
        (Value::Array(a), Value::Array(b)) => {
            for (k, (x, y)) in a.iter().zip(b.iter()).enumerate() {
                if let Some(d) = first_difference(x, y, &format!("{}[{}]", path, k)) {
                    return Some(d);
                }
            }
            if a.len() != b.len() {
                return Some(format!("{}: length {} != {}", path, a.len(), b.len()));
            }
            None
        }
        _ if want.is_number() && got.is_number() => {
            if int(want) != int(got) {
                Some(format!("{}: want {} got {}", path, want, got))
            } else {
                None
            }
        }
        _ => {
            if want != got {
                Some(format!("{}: want {} got {}", path, want, got))
            } else {
                None
            }
        }
    }
}

#[test]
fn smda_functions() {
    let filter = std::env::var("RF_SMDA_FILTER").unwrap_or_default();
    let verbose = std::env::var("RF_SMDA_VERBOSE").is_ok();
    let (mut pass, mut fail) = (0, 0);
    let (mut functions, mut instructions) = (0usize, 0usize);
    for (file, v) in lines("smda_functions") {
        let name = v["name"].as_str().unwrap().to_string();
        if !name.contains(&filter) {
            continue;
        }
        let data = unhex(v["input"].as_str().unwrap());
        let got = std::panic::catch_unwind(|| actual(&data));
        let outcome = match got {
            Err(_) => Some("panic".to_string()),
            Ok(Err(e)) => {
                if v["error"].as_bool().unwrap() {
                    None
                } else {
                    Some(format!("unexpected error {}", e))
                }
            }
            Ok(Ok(report)) => {
                if v["error"].as_bool().unwrap() {
                    Some(format!("expected an error ({})", v["message"]))
                } else {
                    let mut d = None;
                    for key in ["base", "size", "bitness"] {
                        if int(&v[key]) != int(&report[key]) {
                            d = Some(format!("{}: want {} got {}", key, v[key], report[key]));
                            break;
                        }
                    }
                    if d.is_none() {
                        let want: Vec<i128> = v["functions"].as_array().unwrap().iter().map(|f| int(&f[0])).collect();
                        let have: Vec<i128> = report["functions"].as_array().unwrap().iter().map(|f| int(&f[0])).collect();
                        let mut ws = want.clone();
                        let mut hs = have.clone();
                        ws.sort();
                        hs.sort();
                        if ws != hs {
                            let missing: Vec<String> =
                                ws.iter().filter(|a| !hs.contains(a)).map(|a| format!("{:#x}", a)).collect();
                            let extra: Vec<String> =
                                hs.iter().filter(|a| !ws.contains(a)).map(|a| format!("{:#x}", a)).collect();
                            d = Some(format!("function sets differ: missing {:?}, extra {:?}", missing, extra));
                        } else if want != have {
                            d = Some("function order differs".to_string());
                        } else {
                            d = first_difference(&v["functions"], &report["functions"], "functions");
                        }
                    }
                    if d.is_none() {
                        functions += want_len(&v);
                        instructions += v["functions"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .flat_map(|f| f[1].as_array().unwrap().iter())
                            .map(|b| b[1].as_array().unwrap().len())
                            .sum::<usize>();
                    }
                    d
                }
            }
        };
        match outcome {
            None => pass += 1,
            Some(d) => {
                fail += 1;
                if verbose || fail <= 10 {
                    println!("FAIL {} {}: {}", file, name, d);
                }
            }
        }
    }
    println!("smda functions: {} pass, {} fail ({} functions, {} instructions)", pass, fail, functions, instructions);
    assert_eq!(fail, 0);
}

fn want_len(v: &Value) -> usize {
    v["functions"].as_array().map(|a| a.len()).unwrap_or(0)
}

#[test]
fn smda_pyset() {
    let (mut pass, mut fail) = (0, 0);
    for (_, v) in lines("smda_pyset") {
        let mut set = PairSet::default();
        for op in v["ops"].as_array().unwrap() {
            let key = (int(&op[1]), int(&op[2]));
            if op[0].as_i64().unwrap() > 0 {
                set.insert(key);
            } else {
                set.remove(key);
            }
        }
        let want: Vec<(i128, i128)> = v["order"].as_array().unwrap().iter().map(|p| (int(&p[0]), int(&p[1]))).collect();
        let got: Vec<(i128, i128)> = set.iter().collect();
        if want == got {
            pass += 1;
        } else {
            fail += 1;
            if fail <= 3 {
                println!("FAIL pyset: want {:?}\n   got {:?}", want, got);
            }
        }
    }
    println!("smda pyset: {} pass, {} fail", pass, fail);
    assert_eq!(fail, 0);
}

#[test]
fn smda_detail() {
    let (mut pass, mut fail) = (0, 0);
    for (_, v) in lines("smda_detail") {
        let code = unhex(v["code"].as_str().unwrap());
        let address = v["address"].as_u64().unwrap();
        let bits = v["mode"].as_u64().unwrap() as u32;
        let decoded = rustfinery::disasm::disasm_x86_detail(&code, address, bits, 0);
        let got = decoded.last().map(|(_, ops)| {
            ops.iter().map(|o| serde_json::json!([o.mem, o.value, o.base_rip])).collect::<Vec<_>>()
        });
        let want = v["ops"].as_array().cloned();
        let same = match (&want, &got) {
            (None, None) => true,
            (Some(w), Some(g)) => {
                w.len() == g.len()
                    && w.iter().zip(g.iter()).all(|(a, b)| a[0] == b[0] && int(&a[1]) == int(&b[1]) && a[2] == b[2])
            }
            _ => false,
        };
        if same {
            pass += 1;
        } else {
            fail += 1;
            if fail <= 10 {
                println!("FAIL detail {} {}: want {:?} got {:?}", bits, v["code"], want, got);
            }
        }
    }
    println!("smda detail: {} pass, {} fail", pass, fail);
    assert_eq!(fail, 0);
}
