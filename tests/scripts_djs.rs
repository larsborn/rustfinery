//! End-to-end test of the JavaScript deobfuscator `djs` against the vectors recorded from the
//! Python reference: `conformance/vectors/act/djs.jsonl` and `conformance/vectors/extra/djs_*.jsonl`.
//!
//! The unit `rustfinery::units::scripting::js::djs::Djs` is run directly with arguments parsed from the
//! recorded `argv` by the generated interface of `djs`, as `Instance::assemble` would. A vector is
//! compared like `tests/conformance.rs` does (outputs, error presence, partial result) and, for a
//! partial result, also the message.
//!
//! Environment variables:
//! - `RF_DJS_DIR`: the vector folder instead of `conformance/vectors`.
//! - `RF_DJS_FILE`: only vector files whose name contains this text (`djs_t0`, `act/djs`, ...).
//! - `RF_DJS_RANGE`: `a..b` (row indices within each selected file, end exclusive) or `a`.
//! - `RF_DJS_ID`: only the vector with this id (comma-separated list allowed).
//! - `RF_DJS_JOBS`: worker threads (default: available parallelism).
//! - `RF_DJS_TIMEOUT`: seconds per vector before it counts as a hang (default 120).
//! - `RF_VERBOSE`: print every failure (otherwise the first few per class).
//! - `RF_DJS_FAILS`: write the ids of the failing vectors, one `file<TAB>row<TAB>id<TAB>class` per line, to this path.
#![cfg(feature = "scripting-js")]

use std::collections::BTreeMap;
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use rustfinery::args::Args;
use rustfinery::chunk::Chunk;
use rustfinery::units::scripting::js::djs::Djs;
use rustfinery::unit::{Out, Unit};
use serde_json::Value as Json;

/// The vector folder (holding `act/` and `extra/`); `RF_DJS_DIR` replaces it (to check that the
/// harness catches a deliberately wrong vector).
fn root() -> PathBuf {
    match std::env::var("RF_DJS_DIR") {
        Ok(dir) => PathBuf::from(dir),
        Err(_) => Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance").join("vectors"),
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
    let text = String::from_utf8_lossy(&data[..data.len().min(160)]).into_owned();
    format!("{:?}{} ({} bytes)", text, if data.len() > 160 { "..." } else { "" }, data.len())
}

fn strings(json: &Json) -> Vec<String> {
    json.as_array().map(|a| a.iter().map(|v| v.as_str().unwrap_or("").to_string()).collect()).unwrap_or_default()
}

/// Panic messages of every thread (the unit runs on a thread of its own, whose payload the base
/// discards): the hook appends `(time, message)` and the worker claims those that arrived while
/// its vector ran. With one job this is exact; with several, a message may land on a neighbour.
static PANICS: Mutex<Vec<(Instant, String)>> = Mutex::new(Vec::new());

fn install_hook() {
    std::panic::set_hook(Box::new(|info| {
        let payload = info
            .payload()
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| info.payload().downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_else(|| "unknown".into());
        let location = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_default();
        let first = payload.lines().next().unwrap_or("").chars().take(160).collect::<String>();
        if let Ok(mut panics) = PANICS.lock() {
            panics.push((Instant::now(), format!("{} at {}", first, location)));
        }
    }));
}

fn claim_panics(since: Instant) -> Vec<String> {
    let mut panics = PANICS.lock().unwrap();
    let (mine, rest): (Vec<_>, Vec<_>) = panics.drain(..).partition(|(t, _)| *t >= since);
    *panics = rest;
    mine.into_iter().map(|(_, m)| m).collect()
}

struct Verdict {
    class: String,
    detail: String,
}

fn verdict(class: impl Into<String>, detail: impl Into<String>) -> Option<Verdict> {
    Some(Verdict { class: class.into(), detail: detail.into() })
}

/// Runs one vector; `None` is a pass.
fn check(vector: &Json) -> Option<Verdict> {
    let argv = strings(&vector["argv"]);
    let interface = rustfinery::unit::interface("djs").expect("djs is in the interface table");
    let expects_error = vector.get("error").is_some();
    let args = match Args::from_command_line(interface, &argv) {
        Ok(args) => args,
        Err(_) if expects_error => return None,
        Err(e) => return verdict("args", format!("the arguments are rejected: {}", e)),
    };
    let input = decode(vector["input"].as_str().unwrap());
    let mut chunk = Chunk::new(input.clone());
    let mut out = Out::default();
    let started = Instant::now();
    let result = catch_unwind(AssertUnwindSafe(|| Djs.process(&mut chunk, &args, &mut out)));
    let result = match result {
        Ok(result) => result,
        Err(_) => Err(rustfinery::Error::Critical("panic outside the worker".into())),
    };
    if let Err(rustfinery::Error::Critical(message)) = &result {
        let panics = claim_panics(started);
        let first = panics.first().cloned().unwrap_or_else(|| message.clone());
        // The class is the location of the panic, without the message.
        let location = first.rsplit(" at ").next().unwrap_or("?").to_string();
        return verdict(format!("panic {}", location), first);
    }
    let outputs: Vec<Vec<u8>> = out.chunks.iter().map(|c| c.data.clone()).collect();
    let expected: Vec<Vec<u8>> =
        vector["outputs"].as_array().unwrap().iter().map(|o| decode(o["data"].as_str().unwrap())).collect();
    if let Some(partial) = vector.get("partial").and_then(Json::as_str) {
        let want = decode(partial);
        let message = vector["message"].as_str().unwrap_or("");
        return match &result {
            Err(rustfinery::Error::Partial { partial: got, message: mine }) => {
                if got != &want {
                    verdict("partial differs", format!("want {}\n      got  {}", show(&want), show(got)))
                } else if mine != message {
                    verdict("partial message differs", format!("want {:?}\n      got  {:?}", message, mine))
                } else {
                    None
                }
            }
            Err(other) => verdict("error instead of partial", format!("{} ({})", other, other.python_name())),
            Ok(()) => verdict(
                "output instead of partial",
                format!("want partial {}\n      got  {}", show(&want), outputs.first().map(|o| show(o)).unwrap_or_default()),
            ),
        };
    }
    match (&result, expects_error) {
        (Err(rustfinery::Error::Partial { message, partial }), false) => {
            let lead: String = message.chars().take(70).collect();
            let class = if expected.first() == Some(&input) {
                "partial; python left the input unchanged".to_string()
            } else {
                format!("partial: {}", lead.split(';').next().unwrap_or(""))
            };
            return verdict(class, format!("{}\n      partial {}", message, show(partial)));
        }
        (Err(e), false) => {
            let text = e.to_string();
            let short: String = text.chars().take(60).collect();
            return verdict(format!("error {}: {}", e.python_name(), short), text);
        }
        (Ok(()), true) => {
            return verdict(
                "missing error",
                format!("{}: {}", vector["error"].as_str().unwrap_or(""), vector["message"].as_str().unwrap_or("")),
            )
        }
        _ => {}
    }
    if outputs.len() != expected.len() {
        return verdict("output count", format!("expected {} outputs, got {}", expected.len(), outputs.len()));
    }
    for (got, want) in outputs.iter().zip(&expected) {
        if got != want {
            let class = if want == &input {
                "python left the input unchanged (recursion?)"
            } else if got == &input {
                "rust left the input unchanged (recursion?)"
            } else {
                "output differs"
            };
            return verdict(class, format!("want {}\n      got  {}", show(want), show(got)));
        }
    }
    None
}

struct Job {
    file: String,
    row: usize,
    vector: Json,
}

fn range() -> (usize, usize) {
    match std::env::var("RF_DJS_RANGE") {
        Err(_) => (0, usize::MAX),
        Ok(text) => match text.split_once("..") {
            Some((a, b)) => (a.parse().unwrap_or(0), b.parse().unwrap_or(usize::MAX)),
            None => {
                let a: usize = text.parse().expect("RF_DJS_RANGE is a..b or a row index");
                (a, a + 1)
            }
        },
    }
}

fn jobs() -> Vec<Job> {
    let only = std::env::var("RF_DJS_FILE").ok();
    let ids: Option<Vec<String>> = std::env::var("RF_DJS_ID").ok().map(|t| t.split(',').map(str::to_string).collect());
    let (start, end) = range();
    let mut paths = vec![root().join("act").join("djs.jsonl")];
    let mut extra: Vec<PathBuf> = fs::read_dir(root().join("extra"))
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            let name = p.file_name().unwrap().to_string_lossy();
            name.starts_with("djs") && name.ends_with(".jsonl")
        })
        .collect();
    extra.sort();
    paths.extend(extra);
    let mut out = Vec::new();
    for path in paths {
        let file = format!(
            "{}/{}",
            path.parent().unwrap().file_name().unwrap().to_string_lossy(),
            path.file_stem().unwrap().to_string_lossy()
        );
        if only.as_ref().is_some_and(|o| !file.contains(o.as_str())) {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        for (row, line) in text.lines().filter(|l| !l.trim().is_empty()).enumerate() {
            if row < start || row >= end {
                continue;
            }
            let vector: Json = serde_json::from_str(line).unwrap();
            if let Some(ids) = &ids {
                if !ids.iter().any(|id| vector["id"].as_str() == Some(id.as_str())) {
                    continue;
                }
            }
            out.push(Job { file: file.clone(), row, vector });
        }
    }
    out
}

/// Prints every pass that changed the tree, with the text after it, for the source in the file
/// named by `RF_DJS_TRACE` (or the vector `RF_DJS_ID`); the counterpart of `temp/djs/gen/e2e_trace.py`.
/// `RF_DJS_ARGS` gives flags (`-s -m -c -l -e node`); without `-s` eval is trusted as in the unit.
mod trace {
    use super::*;
    use rustfinery::scripts::base::pipeline::{PipelineObserver, TransformerSpec};
    use rustfinery::scripts::base::NodeId;
    use rustfinery::scripts::js::analysis::environment::HostEnvironment;
    use rustfinery::scripts::js::deobfuscation::pipeline::{deobfuscate, MAX_STEPS};
    use rustfinery::scripts::js::model::{Js, JsTree};
    use rustfinery::scripts::js::options::{DeobfuscationOptions, ExecutionModel};
    use rustfinery::scripts::js::synth::{JsSynthesizer, SynthOptions};

    pub struct Trace {
        pub depth: usize,
        pub forks: usize,
    }

    impl PipelineObserver<Js> for Trace {
        fn after(&mut self, group: &str, spec: &TransformerSpec<Js>, tree: &mut JsTree, ast: NodeId, changed: bool) {
            if changed {
                let pad = "  ".repeat(self.depth);
                println!("{}[{}] {}.{}", pad, self.depth, group, spec.name);
                let text = JsSynthesizer::new(SynthOptions::default()).convert(tree, ast);
                for line in text.lines() {
                    println!("{}    | {}", pad, line);
                }
            }
        }
        fn failed(&mut self, group: &str, spec: &TransformerSpec<Js>) {
            println!("{}[{}] FAILED {}.{}", "  ".repeat(self.depth), self.depth, group, spec.name);
        }
        fn fork(&mut self) -> Box<dyn PipelineObserver<Js>> {
            self.forks += 1;
            println!("{}-- fork {}", "  ".repeat(self.depth), self.forks);
            Box::new(Trace { depth: self.depth + 1, forks: 0 })
        }
        fn merge(&mut self, _fork: Box<dyn PipelineObserver<Js>>) {
            println!("{}-- merge", "  ".repeat(self.depth));
        }
    }

    pub fn options(argv: &[String]) -> DeobfuscationOptions {
        let mut options = DeobfuscationOptions { trust_eval: true, ..DeobfuscationOptions::default() };
        let mut module = false;
        let mut commonjs = false;
        let mut k = 0;
        while k < argv.len() {
            match argv[k].as_str() {
                "-s" => options.trust_eval = false,
                "-m" => module = true,
                "-c" => commonjs = true,
                "-l" => options.loaded_by_other_files = true,
                "-e" => {
                    k += 1;
                    options.environment = HostEnvironment::from_value(&argv[k]).expect("environment");
                }
                other if other.starts_with("--environment=") => {
                    options.environment = HostEnvironment::from_value(&other[14..]).expect("environment")
                }
                other => options.entrypoints.push(other.to_string()),
            }
            k += 1;
        }
        options.execution =
            if commonjs { ExecutionModel::Commonjs } else if module { ExecutionModel::Module } else { ExecutionModel::Script };
        options
    }
}

#[test]
fn djs_trace() {
    let (src, argv) = if let Ok(path) = std::env::var("RF_DJS_TRACE") {
        let argv: Vec<String> =
            std::env::var("RF_DJS_ARGS").unwrap_or_default().split_whitespace().map(str::to_string).collect();
        (fs::read_to_string(path).unwrap(), argv)
    } else if std::env::var("RF_DJS_ID").is_ok() && std::env::var("RF_DJS_TRACE_ID").is_ok() {
        let jobs = jobs();
        let job = jobs.first().expect("no vector with that id");
        (String::from_utf8(decode(job.vector["input"].as_str().unwrap())).unwrap(), strings(&job.vector["argv"]))
    } else {
        return;
    };
    let handle = std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || {
            let options = trace::options(&argv);
            let (mut tree, script) = rustfinery::scripts::js::parser::parse(&src).ok().expect("parses");
            for k in 0..50 {
                println!("== round {}", k);
                let mut observer = trace::Trace { depth: 0, forks: 0 };
                let result = rustfinery::scripts::js::deobfuscation::pipeline::deobfuscate(
                    &mut tree,
                    script,
                    rustfinery::scripts::js::deobfuscation::pipeline::MAX_STEPS,
                    options.clone(),
                    Some(&mut observer),
                );
                match result {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(stop) => {
                        println!("== stop: {}", stop.message());
                        break;
                    }
                }
            }
            println!("== result");
            println!(
                "{}",
                rustfinery::scripts::js::synth::JsSynthesizer::new(rustfinery::scripts::js::synth::SynthOptions::default())
                    .convert(&mut tree, script)
            );
        })
        .unwrap();
    handle.join().unwrap();
}

#[derive(Default)]
struct Tally {
    pass: usize,
    fail: usize,
}

#[test]
fn djs_end_to_end() {
    install_hook();
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let timeout = Duration::from_secs(std::env::var("RF_DJS_TIMEOUT").ok().and_then(|t| t.parse().ok()).unwrap_or(120));
    let workers = std::env::var("RF_DJS_JOBS")
        .ok()
        .and_then(|t| t.parse().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4));
    let jobs = Arc::new(jobs());
    let next = Arc::new(AtomicUsize::new(0));
    let total = jobs.len();
    let (send, receive) = mpsc::channel::<(usize, Option<Verdict>)>();
    let started = Instant::now();
    // Each vector runs on a thread of its own so that a hang can be abandoned; a worker waits for
    // it with a deadline and moves on (the abandoned thread keeps running until the process ends).
    for _ in 0..workers {
        let jobs = jobs.clone();
        let next = next.clone();
        let send = send.clone();
        std::thread::spawn(move || loop {
            let k = next.fetch_add(1, Ordering::SeqCst);
            if k >= jobs.len() {
                break;
            }
            let (tx, rx) = mpsc::channel();
            let jobs2 = jobs.clone();
            let spawned = std::thread::Builder::new().stack_size(64 << 20).spawn(move || {
                let _ = tx.send(check(&jobs2[k].vector));
            });
            let outcome = match spawned {
                Err(e) => verdict("spawn", e.to_string()),
                Ok(_) => match rx.recv_timeout(timeout) {
                    Ok(v) => v,
                    Err(_) => verdict("hang", format!("no result after {:?}", timeout)),
                },
            };
            if send.send((k, outcome)).is_err() {
                break;
            }
        });
    }
    drop(send);
    // Vectors listed in the divergences file are known to differ; as in the conformance harness, a
    // listed vector that passes is a failure unless its difference is machine-dependent.
    let divergences: Json = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/divergences.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or(Json::Null);
    let mut known = 0;
    let mut per_file: BTreeMap<String, Tally> = BTreeMap::new();
    let mut classes: BTreeMap<String, Vec<(usize, String)>> = BTreeMap::new();
    let mut done = 0;
    for (k, outcome) in receive {
        done += 1;
        let job = &jobs[k];
        let tally = per_file.entry(job.file.clone()).or_default();
        let listed = job.vector["id"].as_str().and_then(|id| divergences.get(id)).and_then(Json::as_str);
        match (outcome, listed) {
            (Some(_), Some(_)) => known += 1,
            (None, Some(reason)) if !reason.starts_with("machine-dependent") => {
                tally.fail += 1;
                classes.entry("listed as a divergence but passes".into()).or_default().push((k, reason.to_string()));
            }
            (None, _) => tally.pass += 1,
            (Some(v), None) => {
                tally.fail += 1;
                classes.entry(v.class).or_default().push((k, v.detail));
            }
        }
        if done % 500 == 0 {
            eprintln!("[djs] {}/{} after {:.0?}", done, total, started.elapsed());
        }
    }
    println!();
    let mut fails_out = String::new();
    let mut by_size: Vec<(&String, &Vec<(usize, String)>)> = classes.iter().collect();
    by_size.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(b.0)));
    for (class, list) in &by_size {
        let mut list: Vec<&(usize, String)> = list.iter().collect();
        list.sort_by_key(|(k, _)| *k);
        println!("CLASS {:>5}  {}", list.len(), class);
        let limit = if verbose { usize::MAX } else { 3 };
        for (k, detail) in list.iter().take(limit) {
            let job = &jobs[*k];
            let input = decode(job.vector["input"].as_str().unwrap());
            println!(
                "  - {} row {} id {} argv {:?}\n      input {}\n      {}",
                job.file,
                job.row,
                job.vector["id"].as_str().unwrap_or("?"),
                strings(&job.vector["argv"]),
                show(&input),
                detail
            );
        }
        for (k, _) in &list {
            let job = &jobs[*k];
            fails_out.push_str(&format!("{}\t{}\t{}\t{}\n", job.file, job.row, job.vector["id"].as_str().unwrap_or("?"), class));
        }
    }
    if let Ok(path) = std::env::var("RF_DJS_FAILS") {
        fs::write(path, fails_out).unwrap();
    }
    println!();
    let mut pass = 0;
    let mut fail = 0;
    for (file, tally) in &per_file {
        println!("FILE {:<22} {:>6} pass {:>6} fail of {:>6}", file, tally.pass, tally.fail, tally.pass + tally.fail);
        pass += tally.pass;
        fail += tally.fail;
    }
    println!(
        "djs end to end: {} passed, {} failed, {} known divergences of {} in {:.0?}",
        pass,
        fail,
        known,
        total,
        started.elapsed()
    );
    assert_eq!(fail, 0, "{} djs vectors fail", fail);
}
