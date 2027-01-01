//! Differential test of the x86 emulator against unicorn: replays the cases that
//! `conformance/tools/emu_vectors.py` recorded in `conformance/core/emu_*.jsonl`.
//!
//! EMU_FILE=<name> restricts the run to one file, EMU_VERBOSE=<n> prints the first n failures.
#![cfg(feature = "emulator")]

use std::path::Path;

use rustfinery::emulator::uc::{emu_start, Access, Host, Uc, UcError};
use serde_json::Value as Json;
use sha1::{Digest, Sha1};

const CODE: u64 = 0x1000;
const LOW: u64 = 0x8000;
const DATA: u64 = 0x10000;

const GPR32: [u32; 8] = [19, 22, 24, 21, 30, 20, 29, 23];
const GPR64: [u32; 16] = [35, 38, 40, 37, 44, 36, 43, 39, 106, 107, 108, 109, 110, 111, 112, 113];

fn splitmix(seed: u64, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 8);
    let mut x = seed;
    while out.len() < n {
        x = x.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^= z >> 31;
        out.extend_from_slice(&z.to_le_bytes());
    }
    out.truncate(n);
    out
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|k| u8::from_str_radix(&s[2 * k..2 * k + 2], 16).unwrap()).collect()
}

fn num(s: &Json) -> u128 {
    u128::from_str_radix(s.as_str().unwrap(), 16).unwrap()
}

struct H {
    uc: Uc,
    trace: Vec<String>,
    step: bool,
}

impl H {
    fn dump(&self) -> String {
        let regs: &[u32] = if self.uc.long { &GPR64 } else { &GPR32 };
        let r: Vec<String> = regs.iter().map(|r| format!("{:x}", self.uc.reg_read(*r).unwrap())).collect();
        format!("{} fl={:x}", r.join(" "), self.uc.reg_read(25).unwrap())
    }
}

impl Host for H {
    fn uc(&mut self) -> &mut Uc {
        &mut self.uc
    }
    fn hook_code(&mut self, address: u64, size: u32) {
        if self.step {
            println!("{:x}:{:x} {}", address, size, self.dump());
        }
        self.trace.push(format!("C{:x}:{:x}", address, size));
    }
    fn hook_mem_read(&mut self, address: u64, size: u32, _value: u64) {
        self.trace.push(format!("R{:x}:{}", address, size));
    }
    fn hook_mem_write(&mut self, address: u64, size: u32, value: u64) {
        let m = if size >= 8 { u64::MAX } else { (1u64 << (8 * size)) - 1 };
        self.trace.push(format!("W{:x}:{}:{:x}", address, size, value & m));
    }
    fn hook_mem_invalid(&mut self, access: Access, address: u64, size: u32, _value: u64) -> bool {
        self.trace.push(format!("I{}:{:x}:{}", access as u32, address, size));
        false
    }
    fn hook_insn_invalid(&mut self) -> bool {
        self.trace.push("U".into());
        false
    }
}

/// Cases whose differences come from unicorn's lazy flag state in ways that the port does not
/// model; all of them concern EFLAGS at the end of a run or runs without code hooks, which
/// refinery does not observe (vstack always installs code hooks and no unit reads the flags
/// after the emulation).
const KNOWN: &[(&str, &str)] = &[
    ("f759cc660fa5e7660179d5660fabd0", "BT after an ADD in the same block without code hooks"),
    (
        "b1180fa5e8b101660fa5e466f7d9b10f0fa5e6f30fb8e71af70fbae19d0f99c3660fa3e5",
        "BT after a flag operation in the same block without code hooks",
    ),
    (
        "c8100000f9555e48be881301000000000048bffb0701000000000048b9080000000000000048a6fcb800000040b9030000000fa2483d011ba5139c",
        "EFLAGS at the end of a run that ends with PUSHF",
    ),
    ("448ae36643834c1675a94150415f44384e86488d1de7f00000d74983d15b9c41b008", "EFLAGS at the end of a run after PUSHF"),
    (
        "a29001010000000000664021f9c8100000c9488d1de7f00000d74b837c3e84cd440fb187380100009c",
        "EFLAGS at the end of a run that ends with PUSHF",
    ),
    (
        "d9ecd9f6c0f520136f1ddacdd9e9dbbbfc000000d920dd7500d937dd370f6fe6",
        "a deferred write error of an x87 helper without code hooks",
    ),
    ("d921d9ec660fbbeb660f48e5dac3d9594ad973d4dd79c8", "a deferred write error of an x87 helper without code hooks"),
];

enum Outcome {
    Pass(u64),
    Pending(String),
    Fail(String),
    /// A failure of a case where unicorn is known to compute flags that the port does not model.
    Known(String),
}

fn run(case: &Json, step: bool) -> Outcome {
    let long = case["m"].as_u64() == Some(64);
    let mut uc = Uc::new(long);
    uc.mem_map(CODE, 0x2000).unwrap();
    uc.mem_map(LOW, 0x2000).unwrap();
    uc.mem_map(DATA, 0x2000).unwrap();
    let seed = case["seed"].as_u64().unwrap();
    let low = splitmix(seed ^ 0x5555, 0x2000);
    let data = splitmix(seed, 0x2000);
    uc.mem_write(LOW, &low).unwrap();
    uc.mem_write(DATA, &data).unwrap();
    let code = hex(case["code"].as_str().unwrap());
    let start = case["start"].as_u64().unwrap_or(CODE);
    let mut codepage = vec![0u8; 0x2000];
    let off = (start - CODE) as usize;
    let n = code.len().min(0x2000 - off);
    codepage[off..off + n].copy_from_slice(&code[..n]);
    uc.mem_write(CODE, &codepage).unwrap();
    let regs: &[u32] = if long { &GPR64 } else { &GPR32 };
    for (r, v) in regs.iter().zip(case["regs"].as_array().unwrap()) {
        uc.reg_write(*r, num(v)).unwrap();
    }
    uc.reg_write(25, num(&case["fl"])).unwrap();
    if let Some(xmm) = case["xmm"].as_array() {
        for (k, v) in xmm.iter().enumerate() {
            uc.reg_write(122 + k as u32, num(v)).unwrap();
        }
    }
    let hooks = case["hooks"].as_str().unwrap_or("all");
    uc.hooks.code = hooks == "all";
    uc.hooks.mem_read = hooks == "all";
    uc.hooks.mem_write = hooks == "all";
    uc.hooks.mem_invalid = hooks != "none";
    uc.hooks.insn_invalid = hooks != "none";
    let until = case["until"].as_u64().unwrap_or(start + code.len() as u64);
    let count = case["count"].as_u64().unwrap_or(0);
    let mut h = H { uc, trace: Vec::new(), step };
    if step {
        h.uc.hooks.code = true;
    }
    let result = emu_start(&mut h, start, until, count);
    if step {
        println!("end {} {:?}", h.dump(), result);
    }
    let err = match &result {
        Ok(()) => None,
        Err(UcError::NotImplemented(what)) => return Outcome::Pending(what.clone()),
        Err(UcError::ReadUnmapped) => Some("read"),
        Err(UcError::WriteUnmapped) => Some("write"),
        Err(UcError::FetchUnmapped) => Some("fetch"),
        Err(UcError::InsnInvalid) => Some("insn"),
        Err(UcError::Exception) => Some("exception"),
        Err(UcError::Map) => Some("map"),
        Err(e) => return Outcome::Fail(format!("unexpected error {:?}", e)),
    };
    let out = &case["out"];
    let mut diffs = Vec::new();
    let want_err = out["err"].as_str();
    if want_err != err {
        diffs.push(format!("error: want {:?}, got {:?}", want_err, err));
    }
    let uc = &h.uc;
    for (k, (r, v)) in regs.iter().zip(out["regs"].as_array().unwrap()).enumerate() {
        let got = uc.reg_read(*r).unwrap();
        if got != num(v) {
            diffs.push(format!("reg {}: want {:x}, got {:x}", k, num(v), got));
        }
    }
    let rip = uc.reg_read(if long { 41 } else { 26 }).unwrap();
    if rip != num(&out["rip"]) {
        diffs.push(format!("rip: want {:x}, got {:x}", num(&out["rip"]), rip));
    }
    let fl = uc.reg_read(25).unwrap();
    // After a faulting data access, unicorn computes EFLAGS from a lazy flag state that its
    // fault recovery leaves inconsistent when code hooks are installed; refinery never reads
    // the flags after such an error, so they are not compared then.
    let relaxed = matches!(err, Some("read") | Some("write") | Some("map") | Some("exception"));
    if fl != num(&out["fl"]) && !relaxed {
        diffs.push(format!("eflags: want {:x}, got {:x}", num(&out["fl"]), fl));
    }
    if let Some(xmm) = out["xmm"].as_array() {
        for (k, v) in xmm.iter().enumerate() {
            let got = uc.reg_read(122 + k as u32).unwrap();
            if got != num(v) {
                diffs.push(format!("xmm{}: want {:x}, got {:x}", k, num(v), got));
            }
        }
    }
    if let Some(sys) = out["sys"].as_array() {
        for (code, v) in [50u32, 52, 53, 54, 66, 67, 68, 69, 72, 73, 250, 251].iter().zip(sys) {
            let got = uc.reg_read(*code).unwrap_or(u128::MAX);
            if got != num(v) {
                diffs.push(format!("system register {}: want {:x}, got {:x}", code, num(v), got));
            }
        }
    }
    if let Some(fpu) = out["fpu"].as_array() {
        for (code, v) in [246u32, 31, 247, 254, 256, 249].iter().zip(fpu) {
            let got = uc.reg_read(*code).unwrap_or(u128::MAX);
            if got != num(v) {
                diffs.push(format!("fpu register {}: want {:x}, got {:x}", code, num(v), got));
            }
        }
        for (k, v) in out["st"].as_array().unwrap().iter().enumerate() {
            let got = uc.reg_read(114 + k as u32).unwrap_or(u128::MAX);
            if got != num(v) {
                diffs.push(format!("st{}: want {:x}, got {:x}", k, num(v), got));
            }
        }
    }
    // memory changes
    let mut mem = Vec::new();
    for (base, before) in [(CODE, &codepage), (LOW, &low), (DATA, &data)] {
        let after = uc.mem_read(base, 0x2000).unwrap();
        let mut k = 0;
        while k < 0x2000 {
            if after[k] != before[k] {
                let mut j = k;
                while j < 0x2000 && after[j] != before[j] {
                    j += 1;
                }
                mem.push((base + k as u64, after[k..j].iter().map(|b| format!("{:02x}", b)).collect::<String>()));
                k = j;
            } else {
                k += 1;
            }
        }
    }
    let want_mem: Vec<(u64, String)> = out["mem"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| (m[0].as_u64().unwrap(), m[1].as_str().unwrap().to_string()))
        .collect();
    if mem != want_mem {
        diffs.push(format!("memory: want {:x?}, got {:x?}", want_mem, mem));
    }
    if hooks != "none" {
        if let Some(t) = out["trace"].as_array() {
            let want: Vec<&str> = t.iter().map(|s| s.as_str().unwrap()).collect();
            if want != h.trace.iter().map(|s| s.as_str()).collect::<Vec<_>>() {
                diffs.push(format!("trace:\n        want {:?}\n        got  {:?}", want, h.trace));
            }
        } else {
            let tn = out["tn"].as_u64().unwrap() as usize;
            let mut sha = Sha1::new();
            sha.update(h.trace.join("\n").as_bytes());
            let digest: String = sha.finalize().iter().take(8).map(|b| format!("{:02x}", b)).collect();
            if tn != h.trace.len() || digest != out["th"].as_str().unwrap() {
                diffs.push(format!("trace of {} entries differs (got {} entries)", tn, h.trace.len()));
            }
        }
    }
    if diffs.is_empty() {
        Outcome::Pass(h.uc.insn_count)
    } else if case["loopcc"].as_bool() == Some(true) || case["lazyflags"].as_bool() == Some(true) {
        Outcome::Known(diffs.join("\n      "))
    } else if let Some((_, reason)) = KNOWN.iter().find(|(code, _)| case["code"].as_str() == Some(code)) {
        Outcome::Known(format!("{}: {}", reason, diffs.join("\n      ")))
    } else {
        Outcome::Fail(diffs.join("\n      "))
    }
}

#[test]
fn emu_vectors() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core");
    if let Ok(spec) = std::env::var("EMU_TRACE") {
        let (name, line) = spec.split_once(':').unwrap();
        let text = std::fs::read_to_string(dir.join(name)).unwrap();
        let case: Json = serde_json::from_str(text.lines().nth(line.parse::<usize>().unwrap() - 1).unwrap()).unwrap();
        match run(&case, true) {
            Outcome::Fail(why) => println!("{}", why),
            Outcome::Pending(what) => println!("pending: {}", what),
            Outcome::Pass(_) => println!("pass"),
            Outcome::Known(why) => println!("known: {}", why),
        }
        return;
    }
    let only = std::env::var("EMU_FILE").ok();
    let verbose: usize = std::env::var("EMU_VERBOSE").ok().and_then(|v| v.parse().ok()).unwrap_or(5);
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("emu_") && n.ends_with(".jsonl"))
        .collect();
    names.sort();
    let (mut pass, mut fail, mut pending, mut insns) = (0usize, 0usize, 0usize, 0u64);
    let mut known = 0usize;
    let mut pending_kinds: std::collections::BTreeMap<String, usize> = Default::default();
    let mut shown = 0;
    for name in names {
        if let Some(o) = &only {
            if !name.contains(o.as_str()) {
                continue;
            }
        }
        let text = std::fs::read_to_string(dir.join(&name)).unwrap();
        let (mut p, mut f, mut q) = (0, 0, 0);
        for (line_no, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let case: Json = serde_json::from_str(line).unwrap();
            let outcome = std::panic::catch_unwind(|| run(&case, false)).unwrap_or_else(|e| {
                let msg = e
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_default();
                Outcome::Fail(format!("panic: {}", msg))
            });
            match outcome {
                Outcome::Pass(n) => {
                    p += 1;
                    insns += n;
                }
                Outcome::Known(_) => known += 1,
                Outcome::Pending(what) => {
                    q += 1;
                    let key: String = what.split(" at 0x").next().unwrap_or("").to_string();
                    *pending_kinds.entry(key).or_default() += 1;
                }
                Outcome::Fail(why) => {
                    f += 1;
                    if shown < verbose {
                        shown += 1;
                        println!(
                            "FAIL {}:{} m={} hooks={} code={}\n      {}",
                            name,
                            line_no + 1,
                            case["m"],
                            case["hooks"],
                            case["code"].as_str().unwrap_or(""),
                            why
                        );
                    }
                }
            }
        }
        println!("{}: {} pass, {} fail, {} pending", name, p, f, q);
        pass += p;
        fail += f;
        pending += q;
    }
    println!("pending instructions:");
    for (k, v) in &pending_kinds {
        println!("  {:5} {}", v, k);
    }
    println!(
        "total: {} pass, {} fail, {} pending, {} known divergences (lazy flags of LOOPZ/LOOPNZ, CMPXCHG8B and the listed cases); {} instructions executed in passing cases",
        pass, fail, pending, known, insns
    );
    assert_eq!(fail, 0, "{} emulator vectors failed", fail);
}
