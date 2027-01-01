//! Parse level of the pipelines that are published in the refinery documentation, tutorials,
//! issues and blogs (`conformance/pipelines/catalog.jsonl`).
//!
//! `conformance/pipelines/parse.jsonl` records, from the Python reference
//! (`conformance/tools/published_parse.py`), how a POSIX shell splits each command line into
//! stages and, for every stage, which parameter the unit's argument parser assigns each token to
//! (type conversion off) and whether the unit can be assembled from the arguments. This test
//! checks that the Rust side agrees:
//!
//! - the stage splitting of `rustfinery::pipeline::shell_split` with the `|` handling of
//!   `Pipeline::parse` gives the same stages;
//! - for every stage whose unit is implemented, `args::parse::parse` assigns the tokens to the
//!   same parameters, and `Instance::assemble` accepts or rejects the arguments like Python.
//!
//! Stages whose unit is not implemented in Rust are pending, not failures; the list is printed.
//! The execution level (constructed benign inputs) is a set of ordinary stream vectors in
//! `conformance/vectors/pipeline/published.jsonl`, run by `tests/conformance.rs`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use rustfinery::args::parse::{parse, Raw};
use rustfinery::args::spec::Kind;
use rustfinery::pipeline::split_stages;
use rustfinery::unit::{self, Instance};
use serde_json::Value as Json;

/// Catalogued pipelines whose stage split is known to differ, with the reason. They are reported
/// but do not fail the test; remove an entry once it passes.
const KNOWN_SPLIT: &[(&str, &str)] = &[];

/// Execution vectors that are known to differ, with the reason.
const KNOWN_RUN: &[(&str, &str)] = &[
    // zlib compression output is not canonical; Rust's deflate differs from Python's zlib.
    ("q9be7e3dc650", "roundtrip: zl -R output differs from Python's zlib"),
];

const DEFAULT: &str = "\u{0}DEFAULT";
const CONST: &str = "\u{0}CONST";

/// The stages as `Pipeline::parse` forms them from the shell tokens, without resolving the unit
/// names (`Pipeline::parse` additionally replaces the first word by its file stem).
fn rust_stages(commandline: &str) -> Result<Vec<Vec<String>>, String> {
    split_stages(commandline).map_err(|e| e.to_string())
}

fn strings(json: &Json) -> Vec<String> {
    json.as_array().map(|a| a.iter().map(|v| v.as_str().unwrap_or("").to_string()).collect()).unwrap_or_default()
}

/// Compares the token assignment of the Rust parser with the recorded one; the same comparison
/// as in `tests/argparse.rs`.
fn compare_values(name: &str, argv: &[String], stage: &Json) -> Result<(), String> {
    let interface = unit::interface(name).ok_or_else(|| format!("no interface for {}", name))?;
    let parsed = parse(interface, argv);
    let rejected = match &parsed {
        Err(_) => true,
        Ok(parsed) => !parsed.extras.is_empty(),
    };
    let Some(values) = stage.get("values").and_then(Json::as_object) else {
        return if rejected {
            Ok(())
        } else {
            Err(format!("the reference parser rejects it: {}", stage["error"].as_str().unwrap_or("")))
        };
    };
    let parsed = match parsed {
        Ok(parsed) if parsed.extras.is_empty() => parsed,
        Ok(parsed) => return Err(format!("unrecognized arguments: {:?}", parsed.extras)),
        Err(error) => return Err(format!("rejected: {}", error)),
    };
    let generic = &parsed.generic;
    let number = |key: &str| values.get(key).and_then(Json::as_i64);
    let flag = |key: &str| values.get(key).and_then(Json::as_bool);
    let numbers: [(&str, Option<i64>, i64); 4] = [
        ("lenient", number("lenient"), generic.lenient as i64),
        ("verbose", number("verbose"), generic.verbose as i64),
        ("iff", number("iff"), generic.iff as i64),
        ("nesting", number("nesting"), generic.nesting as i64),
    ];
    for (key, want, got) in numbers {
        if let Some(want) = want {
            if want != got {
                return Err(format!("{} is {}, expected {}", key, got, want));
            }
        }
    }
    let flags: [(&str, Option<bool>, bool); 4] = [
        ("quiet", flag("quiet"), generic.quiet),
        ("reverse", flag("reverse"), generic.reverse),
        ("trypass", flag("trypass"), generic.trypass),
        ("squeeze", flag("squeeze"), generic.squeeze),
    ];
    for (key, want, got) in flags {
        if let Some(want) = want {
            if want != got {
                return Err(format!("{} is {}, expected {}", key, got, want));
            }
        }
    }
    for (index, param) in interface.params.iter().enumerate() {
        let Some(want) = values.get(param.dest) else { continue };
        let got = parsed.get(index);
        let same = match (param.kind, got, want) {
            (Kind::StoreTrue, None, Json::Bool(false)) | (Kind::StoreFalse, None, Json::Bool(true)) => true,
            (_, Some(Raw::Flag(a)), Json::Bool(b)) => a == b,
            (Kind::Count, None, Json::Number(n)) => n.as_i64() == Some(0),
            (_, Some(Raw::Count(a)), Json::Number(b)) => Some(*a as i64) == b.as_i64(),
            (_, None, Json::String(s)) | (_, Some(Raw::Default), Json::String(s)) => s == DEFAULT,
            (Kind::Append, None, Json::Null) => true,
            (_, Some(Raw::Constant), Json::String(s)) => s == CONST,
            (_, Some(Raw::One(a)), Json::String(b)) => a == b,
            (_, Some(Raw::Many(a)), Json::Array(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(x, y)| y.as_str() == Some(x.as_str()))
            }
            _ => false,
        };
        if !same {
            return Err(format!("{} is {:?}, expected {}", param.dest, got, want));
        }
    }
    Ok(())
}

fn check_stage(name: &str, argv: &[String], stage: &Json) -> Result<(), String> {
    compare_values(name, argv, stage)?;
    let want = stage["accepted"].as_bool().unwrap_or(false);
    match Instance::assemble(name, argv) {
        Ok(_) if want => Ok(()),
        Err(rustfinery::Error::NotImplemented(_)) => Ok(()),
        Err(_) if !want => Ok(()),
        Ok(_) => Err(format!("accepted, but the reference rejects it: {}", stage["error"].as_str().unwrap_or(""))),
        Err(e) => Err(format!("rejected ({}: {}), but the reference accepts it", e.python_name(), e)),
    }
}

fn decode(text: &str) -> Vec<u8> {
    if let Some(rest) = text.strip_prefix("t:") {
        return rest.as_bytes().to_vec();
    }
    let digits = text.strip_prefix("h:").expect("data is prefixed with t: or h:");
    (0..digits.len()).step_by(2).map(|k| u8::from_str_radix(&digits[k..k + 2], 16).unwrap()).collect()
}

fn show(data: &[u8]) -> String {
    if data.len() <= 100 && data.iter().all(|b| (0x20..0x7F).contains(b) || *b == b'\n') {
        format!("{:?}", String::from_utf8_lossy(data))
    } else {
        let hex: String = data.iter().take(48).map(|b| format!("{:02x}", b)).collect();
        format!("h:{}{} ({} bytes)", hex, if data.len() > 48 { "..." } else { "" }, data.len())
    }
}

enum Run {
    Pass,
    Pending(String),
    Fail(String),
}

fn run_vector(vector: &Json) -> Run {
    let stages: Vec<Vec<String>> = vector["pipeline"].as_array().unwrap().iter().map(strings).collect();
    for stage in &stages {
        if !unit::implemented(&stage[0].replace('-', "_")) {
            return Run::Pending(stage[0].clone());
        }
    }
    let expects_error = vector.get("error").is_some();
    let pipeline = match rustfinery::pipeline::Pipeline::from_stages(&stages) {
        Ok(p) => p,
        Err(rustfinery::Error::NotImplemented(what)) => return Run::Pending(what),
        Err(_) if expects_error => return Run::Pass,
        Err(e) => return Run::Fail(format!("cannot be assembled: {} ({})", e, e.python_name())),
    };
    let input = decode(vector["input"].as_str().unwrap());
    match pipeline.run(&input) {
        Err(rustfinery::Error::NotImplemented(what)) => Run::Pending(what),
        Err(_) if expects_error => Run::Pass,
        Err(e) => Run::Fail(format!("unexpected error: {} ({})", e, e.python_name())),
        Ok(_) if expects_error => Run::Fail(format!(
            "expected an error ({}: {})",
            vector["error"].as_str().unwrap_or(""),
            vector["message"].as_str().unwrap_or("")
        )),
        Ok(feed) => {
            let want = decode(vector["output"].as_str().unwrap());
            let got = feed.to_bytes();
            if got == want {
                Run::Pass
            } else {
                Run::Fail(format!("output differs:\n      want {}\n      got  {}", show(&want), show(&got)))
            }
        }
    }
}

/// Runs the execution-level vectors (`conformance/vectors/pipeline/published.jsonl`) one by one
/// with a time limit, so that a pipeline which does not terminate in Rust is reported by name
/// instead of stalling the run. `tests/conformance.rs` checks the same vectors without a limit.
#[test]
fn published_pipelines_run_like_the_reference() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/vectors/pipeline/published.jsonl");
    let text = fs::read_to_string(path).expect("run conformance/tools/published_exec.py first");
    let limit = std::time::Duration::from_secs(
        std::env::var("RF_TIMEOUT").ok().and_then(|t| t.parse().ok()).unwrap_or(30),
    );
    // Vectors that `conformance/divergences.json` lists are known, as in the conformance harness.
    let divergences: Json = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/divergences.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or(Json::Null);
    let (mut pass, mut pending) = (0, BTreeMap::<String, usize>::new());
    let mut failures = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let vector: Json = serde_json::from_str(line).unwrap();
        let id = vector["id"].as_str().unwrap().to_string();
        let origin = vector["tests"][0].as_str().unwrap_or("").to_string();
        let command = vector["pipeline"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| strings(s).join(" "))
            .collect::<Vec<_>>()
            .join(" | ");
        let command: String = command.chars().take(200).collect();
        let (sender, receiver) = std::sync::mpsc::channel();
        let job = vector.clone();
        std::thread::spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_vector(&job)))
                .unwrap_or_else(|_| Run::Fail("panicked".into()));
            let _ = sender.send(outcome);
        });
        match receiver.recv_timeout(limit) {
            Ok(Run::Pass) => pass += 1,
            Ok(Run::Pending(what)) => *pending.entry(what).or_default() += 1,
            Ok(Run::Fail(problem)) => match KNOWN_RUN
                .iter()
                .find(|(k, _)| *k == id)
                .map(|(_, reason)| reason.to_string())
                .or_else(|| divergences.get(&id).and_then(|r| r.as_str()).map(str::to_string))
            {
                Some(reason) => println!("  known: {} ({}): {}", id, reason, problem.replace('\n', " ")),
                None => failures.push(format!("{} ({})\n      `{}`\n      {}", id, origin, command, problem)),
            },
            Err(_) => failures.push(format!("{} ({})\n      `{}`\n      does not finish within {:?}", id, origin, command, limit)),
        }
    }
    for failure in &failures {
        println!("  - {}", failure);
    }
    println!(
        "published vectors: {} pass, {} fail, {} pending ({})",
        pass,
        failures.len(),
        pending.values().sum::<usize>(),
        pending.iter().map(|(k, v)| format!("{} ({})", k, v)).collect::<Vec<_>>().join(", ")
    );
    assert!(failures.is_empty(), "{} published pipeline vectors fail", failures.len());
}

#[test]
fn published_pipelines_parse_like_the_reference() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/pipelines");
    let text = fs::read_to_string(root.join("parse.jsonl")).expect("run conformance/tools/published_parse.py first");
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let mut failures: Vec<String> = Vec::new();
    let mut pending: BTreeMap<String, usize> = BTreeMap::new();
    let mut external: BTreeMap<String, usize> = BTreeMap::new();
    let (mut pipelines, mut stages_ok, mut split_ok, mut complete) = (0, 0, 0, 0);
    let mut loader_defects: Vec<String> = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let record: Json = serde_json::from_str(line).unwrap();
        pipelines += 1;
        let id = record["id"].as_str().unwrap();
        let command = record["command"].as_str().unwrap();
        let rust = std::panic::catch_unwind(|| rust_stages(command)).unwrap_or_else(|_| Err("panicked".into()));
        if record.get("split_error").is_some() {
            if rust.is_ok() {
                failures.push(format!("{} `{}`\n      the shell rejects the quoting, Rust splits it", id, command));
            }
            continue;
        }
        let stages = record["stages"].as_array().unwrap();
        let want: Vec<Vec<String>> = stages.iter().map(|s| strings(&s["argv"])).collect();
        // `Pipeline::parse` is the counterpart of Python's `load_pipeline`, so the split is
        // compared with that one. Where `load_pipeline` itself deviates from the shell (it zips
        // the posix and non-posix splits of `shlex`, which misalign for some quotings), a Rust
        // split that equals the shell's is counted as a defect of the reference, not a failure.
        let loader: Option<Vec<Vec<String>>> =
            record["loader"].as_array().map(|stages| stages.iter().map(strings).collect());
        match (&rust, &loader) {
            (Ok(got), Some(reference)) if got == reference => split_ok += 1,
            (Ok(got), _) if *got == want && record.get("shell_ops").is_none() => {
                split_ok += 1;
                loader_defects.push(id.to_string());
            }
            (Ok(_), _) if record.get("shell_ops").is_some() => {}
            (Ok(_), _) if KNOWN_SPLIT.iter().any(|(k, _)| *k == id) => {
                println!("  known: {} {}", id, KNOWN_SPLIT.iter().find(|(k, _)| *k == id).unwrap().1);
            }
            (Ok(got), _) => failures.push(format!(
                "{} `{}`\n      split into {:?}\n      load_pipeline {:?}\n      the shell     {:?}",
                id, command, got, loader, want
            )),
            (Err(_), None) => split_ok += 1,
            (Err(e), _) => failures.push(format!("{} `{}`\n      cannot be split: {}", id, command, e)),
        }
        let mut all = true;
        for (stage, argv) in stages.iter().zip(&want) {
            // The command word may carry an installation prefix (`r.b64`) or `.exe`; the
            // reference records which unit it runs.
            let name = stage["unit"].as_str().unwrap_or(&argv[0]).replace('-', "_");
            if stage.get("external").is_some() {
                *external.entry(argv[0].clone()).or_default() += 1;
                all = false;
                continue;
            }
            if stage.get("help").is_some() {
                continue;
            }
            if !unit::implemented(&name) {
                *pending.entry(name).or_default() += 1;
                all = false;
                continue;
            }
            let outcome = std::panic::catch_unwind(|| check_stage(&name, &argv[1..], stage))
                .unwrap_or_else(|_| Err("panicked".into()));
            match outcome {
                Ok(()) => stages_ok += 1,
                Err(problem) => {
                    all = false;
                    failures.push(format!("{} `{}`\n      stage {:?}: {}", id, command, argv, problem));
                }
            }
        }
        if all {
            complete += 1;
        }
    }
    let limit = if verbose { usize::MAX } else { 40 };
    for failure in failures.iter().take(limit) {
        println!("  - {}", failure);
    }
    println!(
        "published pipelines: {} pipelines, {} split like the shell, {} stages agree, {} pipelines entirely implemented and agreeing, {} failures",
        pipelines,
        split_ok,
        stages_ok,
        complete,
        failures.len()
    );
    println!(
        "split like the shell where Python's load_pipeline does not: {}",
        loader_defects.join(", ")
    );
    println!(
        "pending units: {}",
        pending.iter().map(|(k, v)| format!("{} ({})", k, v)).collect::<Vec<_>>().join(", ")
    );
    println!(
        "not refinery units: {}",
        external.iter().map(|(k, v)| format!("{} ({})", k, v)).collect::<Vec<_>>().join(", ")
    );
    assert!(failures.is_empty(), "{} published pipeline checks fail", failures.len());
}
