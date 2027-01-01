//! Differential tests of `rustfinery::disasm` (port of capstone 5.0.9) against capstone itself.
//!
//! The vectors in `conformance/core/disasm_*.jsonl` are produced by
//! `conformance/tools/disasm_vectors.py`, which documents their format; every expected value was
//! computed by capstone through its Python binding.
//!
//!     cargo test --no-default-features --features formats-exe --test disasm --target-dir temp/capstone/target -- --nocapture
//!
//! Environment:
//! - `RF_DISASM_DIR`: read the vector files from this directory instead (for large runs that
//!   are not stored in the repository);
//! - `RF_DISASM_FILTER`: only files whose name contains this substring;
//! - `RF_DISASM_VERBOSE=1`: print every mismatch instead of the first few per file.
//!
//! Architectures that are not ported yet count as pending.
#![cfg(feature = "disasm")]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use rustfinery::disasm::{disasm, Arch, Insn};
use serde_json::Value;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|k| u8::from_str_radix(&text[2 * k..2 * k + 2], 16).unwrap()).collect()
}

#[derive(Default)]
struct Count {
    pass: u64,
    fail: u64,
    pending: u64,
    insns: u64,
}

fn show(insns: &[Insn]) -> String {
    insns
        .iter()
        .map(|i| format!("[{:#x} {} {:?} {:?}]", i.address, i.size, i.mnemonic, i.op_str))
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn disasm_vectors() {
    let dir = std::env::var("RF_DISASM_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core"));
    let filter = std::env::var("RF_DISASM_FILTER").unwrap_or_default();
    let verbose = std::env::var("RF_DISASM_VERBOSE").is_ok();
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy();
            n.starts_with("disasm_") && n.ends_with(".jsonl") && n.contains(&filter)
        })
        .collect();
    files.sort();
    let mut per_arch: BTreeMap<String, Count> = BTreeMap::new();
    let mut shown = 0usize;
    for path in &files {
        let text = fs::read_to_string(path).unwrap();
        let mut file_failures = 0usize;
        for (lineno, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let v: Value = serde_json::from_str(line).unwrap();
            let arch_name = v["arch"].as_str().unwrap().to_string();
            let arch = Arch::from_name(&arch_name).unwrap();
            let c = per_arch.entry(arch_name.clone()).or_default();
            if let Some(fails) = v.get("fail") {
                for f in fails.as_array().unwrap() {
                    let code = unhex(f.as_str().unwrap());
                    match disasm(arch, &code, 0, 1) {
                        Err(_) => c.pending += 1,
                        Ok(got) if got.is_empty() => c.pass += 1,
                        Ok(got) => {
                            c.fail += 1;
                            file_failures += 1;
                            if verbose || (file_failures <= 3 && shown < 60) {
                                shown += 1;
                                eprintln!("{}:{} fail {} expected nothing, got {}", path.display(), lineno + 1, f, show(&got));
                            }
                        }
                    }
                }
                continue;
            }
            let code = unhex(v["code"].as_str().unwrap());
            let off = v["off"].as_u64().unwrap();
            let n = v["n"].as_u64().unwrap() as usize;
            let expected: Vec<Insn> = v["insns"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| {
                    let address = i[0].as_u64().unwrap();
                    let size = i[1].as_u64().unwrap() as u16;
                    let start = address.wrapping_sub(off) as usize;
                    Insn {
                        address,
                        size,
                        bytes: code[start..start + size as usize].to_vec(),
                        mnemonic: i[2].as_str().unwrap().to_string(),
                        op_str: i[3].as_str().unwrap().to_string(),
                    }
                })
                .collect();
            match disasm(arch, &code, off, n) {
                Err(_) => c.pending += 1,
                Ok(got) => {
                    if got == expected {
                        c.pass += 1;
                        c.insns += expected.len() as u64;
                    } else {
                        c.fail += 1;
                        file_failures += 1;
                        if verbose || (file_failures <= 3 && shown < 60) {
                            shown += 1;
                            // report the first differing instruction
                            let k = got.iter().zip(expected.iter()).take_while(|(a, b)| a == b).count();
                            let start = k.saturating_sub(1);
                            eprintln!(
                                "{}:{} {} off={:#x} n={} code={}\n  expected: {}\n  got:      {}",
                                path.display(),
                                lineno + 1,
                                arch_name,
                                off,
                                n,
                                &v["code"].as_str().unwrap()[..v["code"].as_str().unwrap().len().min(200)],
                                show(&expected[start.min(expected.len())..(k + 1).min(expected.len())]),
                                show(&got[start.min(got.len())..(k + 1).min(got.len())]),
                            );
                        }
                    }
                }
            }
        }
    }
    let mut total_fail = 0;
    for (arch, c) in &per_arch {
        eprintln!(
            "{:>7}: {} records pass ({} instructions), {} fail, {} pending",
            arch, c.pass, c.insns, c.fail, c.pending
        );
        total_fail += c.fail;
    }
    assert!(!files.is_empty(), "no vector files in {}", dir.display());
    assert_eq!(total_fail, 0, "{} disassembly records differ from capstone", total_fail);
}
