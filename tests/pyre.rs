//! Differential tests of the regular expression engine against Python's `re`.
//!
//! The vectors under `conformance/regex/` are produced by `conformance/tools/regex_vectors.py`,
//! which documents their format. Every expected result in them was computed by CPython.
//!
//!     cargo test --no-default-features --test pyre --target-dir target/pyre -- --nocapture
//!
//! Set `PYRE_EXTRA` to a directory to also run the vector files in it (for fuzzing runs).

use std::collections::BTreeMap;
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::time::Instant;

use rustfinery::pyre::{Flags, Match, Regex};
use serde_json::{json, Value};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|k| u8::from_str_radix(&text[2 * k..2 * k + 2], 16).unwrap())
        .collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn show(data: &[u8]) -> String {
    let mut out = String::new();
    for b in data.iter().take(300) {
        match b {
            b'\n' => out.push_str("\\n"),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7E => out.push(*b as char),
            _ => out.push_str(&format!("\\x{:02x}", b)),
        }
    }
    if data.len() > 300 {
        out.push_str(&format!("... ({} bytes)", data.len()));
    }
    out
}

fn flags_of(bits: u64) -> Flags {
    let mut flags = Flags::NONE;
    for flag in [Flags::IGNORECASE, Flags::MULTILINE, Flags::DOTALL, Flags::VERBOSE, Flags::ASCII] {
        if bits & flag.bits() as u64 != 0 {
            flags |= flag;
        }
    }
    flags
}

fn encode_match(m: &Match) -> Value {
    let mut out = vec![json!(m.lastindex().map_or(-1, |index| index as i64))];
    for group in 0..=m.regex().groups() {
        match m.span(group) {
            Some((start, end)) => {
                out.push(json!(start));
                out.push(json!(end));
            }
            None => {
                out.push(json!(-1));
                out.push(json!(-1));
            }
        }
    }
    Value::Array(out)
}

fn position(text: &str, n: usize) -> usize {
    match text {
        "n" => n,
        "n-1" => n.saturating_sub(1),
        "n/2" => n / 2,
        "n/3" => n / 3,
        "2n/3" => 2 * n / 3,
        number => number.parse().unwrap(),
    }
}

/// Runs an operation of a battery and encodes the result like the generator does.
fn run(regex: &Regex, subject: &[u8], operation: &str) -> Value {
    let n = subject.len();
    let (operation, mut pos, mut end) = (operation, 0, usize::MAX);
    let operation = match operation.split_once('@') {
        Some((operation, place)) => {
            match place.split_once(',') {
                Some((p, e)) => {
                    pos = position(p, n);
                    end = position(e, n);
                }
                None => pos = position(place, n),
            }
            operation
        }
        None => operation,
    };
    let parts: Vec<&str> = operation.split(':').collect();
    let optional = |m: Option<Match>| m.map_or(Value::Null, |m| encode_match(&m));
    match parts[0] {
        "m" => optional(regex.match_at(subject, pos, end)),
        "fm" => optional(regex.fullmatch(subject, pos, end)),
        "s" => optional(regex.search(subject, pos, end)),
        "it" => Value::Array(regex.find_iter(subject, pos, end).map(|m| encode_match(&m)).collect()),
        "sp" => {
            let maxsplit = parts.get(1).map_or(0, |n| n.parse().unwrap());
            Value::Array(
                regex
                    .split(subject, maxsplit)
                    .into_iter()
                    .map(|piece| piece.map_or(Value::Null, |piece| json!(hex(piece))))
                    .collect(),
            )
        }
        "sub" => {
            let template = unhex(parts[1]);
            let count = parts.get(2).map_or(0, |n| n.parse().unwrap());
            match regex.subn(&template, subject, count) {
                Ok((result, count)) => json!([hex(&result), count]),
                Err(_) => json!({"err": 1}),
            }
        }
        other => panic!("unknown operation {}", other),
    }
}

fn agrees(expected: &Value, actual: &Value) -> bool {
    if let Some(digest) = expected.get("h") {
        let text = serde_json::to_string(actual).unwrap();
        return digest.as_u64() == Some(crc32fast::hash(text.as_bytes()) as u64)
            && expected["l"].as_u64() == Some(text.len() as u64);
    }
    expected == actual
}

#[derive(Default)]
struct Report {
    patterns: usize,
    cases: usize,
    failures: usize,
    by_feature: BTreeMap<String, (usize, Vec<String>)>,
}

impl Report {
    fn fail(&mut self, feature: &str, message: String) {
        self.failures += 1;
        let entry = self.by_feature.entry(feature.to_string()).or_default();
        entry.0 += 1;
        if entry.1.len() < 12 {
            entry.1.push(message);
        }
    }
}

fn subject_of(spec: &Value) -> Vec<u8> {
    match spec {
        Value::String(text) => unhex(text),
        spec => unhex(spec["rep"].as_str().unwrap()).repeat(spec["n"].as_u64().unwrap() as usize),
    }
}

fn run_line(line: &Value, subjects: &[Vec<u8>], report: &mut Report) {
    let feature = line["f"].as_str().unwrap();
    let pattern = unhex(line["p"].as_str().unwrap());
    let bits = line["fl"].as_u64().unwrap();
    let label = match line.get("name").and_then(Value::as_str) {
        Some(name) => format!("{} = /{}/ flags={}", name, show(&pattern), bits),
        None => format!("/{}/ flags={}", show(&pattern), bits),
    };
    report.patterns += 1;
    let compiled = Regex::new(&pattern, flags_of(bits));
    if line.get("err").is_some() {
        report.cases += 1;
        if compiled.is_ok() {
            report.fail(feature, format!("{}: compiles, but Python rejects it", label));
        }
        return;
    }
    let regex = match compiled {
        Ok(regex) => regex,
        Err(error) => {
            report.cases += 1;
            report.fail(feature, format!("{}: rejected ({}), but Python compiles it", label, error));
            return;
        }
    };
    report.cases += 1;
    let groupindex: BTreeMap<String, u64> =
        regex.groupindex().iter().map(|(name, index)| (name.clone(), *index as u64)).collect();
    let expected_index: BTreeMap<String, u64> = line["gi"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, index)| (name.clone(), index.as_u64().unwrap()))
        .collect();
    if regex.groups() as u64 != line["g"].as_u64().unwrap()
        || regex.flags().bits() as u64 != line["pf"].as_u64().unwrap()
        || groupindex != expected_index
    {
        report.fail(
            feature,
            format!(
                "{}: groups={} flags={} groupindex={:?}, expected groups={} flags={} groupindex={:?}",
                label,
                regex.groups(),
                regex.flags().bits(),
                groupindex,
                line["g"],
                line["pf"],
                expected_index
            ),
        );
    }
    let batteries = line["b"].as_array().unwrap();
    for entry in line["c"].as_array().unwrap() {
        let entry = entry.as_array().unwrap();
        let subject = &subjects[entry[0].as_u64().unwrap() as usize];
        let battery = batteries[entry[1].as_u64().unwrap() as usize].as_array().unwrap();
        for (operation, expected) in battery.iter().zip(&entry[2..]) {
            let operation = operation.as_str().unwrap();
            report.cases += 1;
            let actual = catch_unwind(AssertUnwindSafe(|| run(&regex, subject, operation)));
            match actual {
                Ok(actual) if agrees(expected, &actual) => {}
                Ok(actual) => {
                    let mut actual = serde_json::to_string(&actual).unwrap();
                    if actual.len() > 400 {
                        actual = format!("{}... ({} characters)", &actual[..400], actual.len());
                    }
                    report.fail(
                        feature,
                        format!(
                            "{}\n      subject  \"{}\"\n      op       {}\n      expected {}\n      actual   {}",
                            label,
                            show(subject),
                            operation,
                            expected,
                            actual
                        ),
                    );
                }
                Err(_) => report.fail(
                    feature,
                    format!("{}\n      subject  \"{}\"\n      op       {}: panic", label, show(subject), operation),
                ),
            }
        }
    }
}

fn run_file(path: &Path, report: &mut Report) {
    let text = fs::read_to_string(path).unwrap();
    let mut lines = text.lines();
    let header: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    let subjects: Vec<Vec<u8>> = header["subjects"].as_array().unwrap().iter().map(subject_of).collect();
    for line in lines {
        let line: Value = serde_json::from_str(line).unwrap();
        run_line(&line, &subjects, report);
    }
}

/// `conformance/regex` in the directory of the crate, or in the closest directory above it that
/// has one (the engine can be built on its own from `temp/pyre/iso`).
fn vector_directory() -> PathBuf {
    let mut root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    loop {
        let candidate = root.join("conformance").join("regex");
        if candidate.is_dir() || !root.pop() {
            return candidate;
        }
    }
}

fn vector_files() -> Vec<PathBuf> {
    let mut directories = vec![vector_directory()];
    if let Ok(extra) = std::env::var("PYRE_EXTRA") {
        directories.push(PathBuf::from(extra));
    }
    let mut files = Vec::new();
    for directory in directories {
        let mut found: Vec<PathBuf> = fs::read_dir(&directory)
            .unwrap_or_else(|error| panic!("{}: {}", directory.display(), error))
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "jsonl"))
            .collect();
        found.sort();
        files.extend(found);
    }
    files
}

#[test]
fn vectors() {
    let mut total = Report::default();
    let files = vector_files();
    assert!(!files.is_empty(), "there are no vector files");
    for path in &files {
        let mut report = Report::default();
        let start = Instant::now();
        run_file(path, &mut report);
        println!(
            "{:<16} {:>6} patterns {:>8} cases {:>6} failures  {:.1}s",
            path.file_name().unwrap().to_string_lossy(),
            report.patterns,
            report.cases,
            report.failures,
            start.elapsed().as_secs_f64()
        );
        for (feature, (count, messages)) in &report.by_feature {
            println!("  {}: {} failures", feature, count);
            for message in messages {
                println!("    {}", message);
            }
        }
        total.patterns += report.patterns;
        total.cases += report.cases;
        total.failures += report.failures;
    }
    println!(
        "pyre vectors: {} files, {} patterns, {} cases, {} failures",
        files.len(),
        total.patterns,
        total.cases,
        total.failures
    );
    assert_eq!(total.failures, 0, "{} vectors disagree with Python", total.failures);
}

/// A pattern that is nested as deeply as Python permits compiles on a thread with the stack
/// size of the main thread on Windows.
#[test]
fn deep_nesting_does_not_overflow_the_stack() {
    let handle = std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(|| {
            for (open, close) in [("(", ")"), ("(?:", ")*"), ("(?=", ")"), ("(?>", ")+"), ("(?:x|", ")")] {
                let pattern = format!("{}a{}", open.repeat(495), close.repeat(495));
                let regex = Regex::new(pattern.as_bytes(), Flags::NONE).unwrap();
                regex.search(b"xxaxx", 0, usize::MAX);
                let pattern = format!("{}a{}", open.repeat(5000), close.repeat(5000));
                assert!(Regex::new(pattern.as_bytes(), Flags::NONE).is_err());
            }
        })
        .unwrap();
    handle.join().unwrap();
}

/// Prints how much stack compiling a deeply nested pattern needs.
#[test]
#[ignore]
fn measure_stack() {
    for (open, close) in [("(", ")"), ("(?:", ")*"), ("(?=", ")"), ("(?>", ")+"), ("(?:x|", ")")] {
        for kilobytes in [128usize, 256, 384, 512, 768, 1024, 1536, 2048, 4096, 8192] {
            let pattern = format!("{}a{}", open.repeat(495), close.repeat(495));
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["stack_probe", "--ignored", "--exact"])
                .env("PYRE_PROBE", &pattern)
                .env("PYRE_PROBE_STACK", kilobytes.to_string())
                .output()
                .unwrap();
            if status.status.success() {
                println!("{:8} needs at most {} KiB", open, kilobytes);
                break;
            }
        }
    }
}

#[test]
#[ignore]
fn stack_probe() {
    let pattern = std::env::var("PYRE_PROBE").unwrap();
    let kilobytes: usize = std::env::var("PYRE_PROBE_STACK").unwrap().parse().unwrap();
    std::thread::Builder::new()
        .stack_size(kilobytes << 10)
        .spawn(move || {
            let regex = Regex::new(pattern.as_bytes(), Flags::NONE).unwrap();
            regex.search(b"xxaxx", 0, usize::MAX);
        })
        .unwrap()
        .join()
        .unwrap();
}

/// Deep backtracking on long subjects works on a thread with a small stack.
#[test]
fn deep_backtracking_does_not_overflow_the_stack() {
    let handle = std::thread::Builder::new()
        .stack_size(256 << 10)
        .spawn(|| {
            let subject = b"ab".repeat(1 << 19);
            for pattern in [&b"(?:a|b)*"[..], b"(?:ab|cd)*", b"(?s).*", b"(a|b)*c", b"(?:(a)|(b))*?$", b"(?:ab)*+"] {
                let regex = Regex::new(pattern, Flags::NONE).unwrap();
                let matched = regex.match_at(&subject, 0, usize::MAX);
                if pattern != b"(a|b)*c" {
                    assert_eq!(matched.unwrap().end(), subject.len(), "{}", show(pattern));
                } else {
                    assert!(matched.is_none());
                }
            }
        })
        .unwrap();
    handle.join().unwrap();
}

#[test]
fn api() {
    let regex = Regex::new(br"(?P<key>\w+)=(?P<value>\d+)?(;)?", Flags::IGNORECASE).unwrap();
    assert_eq!(regex.groups(), 3);
    assert_eq!(regex.group_name(1), Some("key"));
    assert_eq!(regex.group_name(3), None);
    assert_eq!(regex.groupindex().get("value"), Some(&2));
    assert!(regex.flags().contains(Flags::IGNORECASE));
    let m = regex.search(b"  ab=12 cd=", 0, usize::MAX).unwrap();
    assert_eq!((m.start(), m.end()), (2, 7));
    assert_eq!(m.as_bytes(), b"ab=12");
    assert_eq!(m.group(1), Some(&b"ab"[..]));
    assert_eq!(m.name("value"), Some(&b"12"[..]));
    assert_eq!(m.group(3), None);
    assert_eq!(m.group(4), None);
    assert_eq!(m.groups(), vec![Some(&b"ab"[..]), Some(&b"12"[..]), None]);
    assert_eq!(m.lastindex(), Some(2));
    assert_eq!(m.lastgroup(), Some("value"));
    assert_eq!(m.expand(br"\g<value>:\1\3").unwrap(), b"12:ab");
    let dict = m.groupdict();
    assert_eq!(dict.get("key"), Some(&Some(&b"ab"[..])));
    let all: Vec<_> = regex.find_iter(b"a=1;b=;c=3", 0, usize::MAX).map(|m| m.as_bytes().to_vec()).collect();
    assert_eq!(all, vec![b"a=1;".to_vec(), b"b=;".to_vec(), b"c=3".to_vec()]);
    let upper = regex
        .sub_with(b"a=1 b=2", 1, |m| Ok(m.as_bytes().to_ascii_uppercase()))
        .unwrap();
    assert_eq!(upper, b"A=1 b=2");
    assert_eq!(regex.subn(b"-", b"a=1 b=2", 0).unwrap(), (b"- -".to_vec(), 2));
    assert!(regex.sub(br"\9", b"a=1", 0).is_err());
    assert!(Regex::new(b"(", Flags::NONE).is_err());
    assert_eq!(rustfinery::pyre::escape(b"a.b*c d"), b"a\\.b\\*c\\ d");
    assert_eq!(Flags::from_letters("im").unwrap(), Flags::IGNORECASE | Flags::MULTILINE);
}

/// Times `find_iter` for the patterns of refinery on the corpus; `temp/pyre/bench.py` does the
/// same with Python. Run with `--release`, `--ignored` and `--nocapture`.
#[test]
#[ignore]
fn bench() {
    let path = vector_directory().join("refinery.jsonl");
    let text = fs::read_to_string(path).unwrap();
    let mut lines = text.lines();
    let header: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    let subjects: Vec<Vec<u8>> = header["subjects"].as_array().unwrap().iter().map(subject_of).collect();
    let longest = subjects.iter().max_by_key(|subject| subject.len()).unwrap();
    let subject = longest.repeat(40);
    println!("subject: {} bytes", subject.len());
    let wanted = std::env::var("PYRE_BENCH").unwrap_or_default();
    for line in lines {
        let line: Value = serde_json::from_str(line).unwrap();
        let Some(name) = line.get("name").and_then(Value::as_str) else { continue };
        if line.get("err").is_some() || name.ends_with("(bin)") || !name.contains('.') {
            continue;
        }
        if !wanted.is_empty() && !wanted.split(',').any(|w| w == name) {
            continue;
        }
        let pattern = unhex(line["p"].as_str().unwrap());
        let regex = Regex::new(&pattern, flags_of(line["fl"].as_u64().unwrap())).unwrap();
        let mut best = f64::MAX;
        let mut count = 0;
        for _ in 0..3 {
            let start = Instant::now();
            count = regex.find_iter(&subject, 0, usize::MAX).count();
            best = best.min(start.elapsed().as_secs_f64());
            if best > 2.0 {
                break;
            }
        }
        println!("{:<28} {:>8} {:>10.3}", name, count, best * 1000.0);
    }
}

/// Prints the result of one operation, for comparing with Python by hand:
/// `PYRE_P=<hex pattern> PYRE_S=<hex subject> PYRE_OP=it PYRE_FL=0 cargo test ... debug_one -- --ignored --nocapture`
#[test]
#[ignore]
fn debug_one() {
    let pattern = unhex(&std::env::var("PYRE_P").unwrap());
    let subject = unhex(&std::env::var("PYRE_S").unwrap_or_default());
    let operation = std::env::var("PYRE_OP").unwrap_or_else(|_| "it".into());
    let bits = std::env::var("PYRE_FL").map_or(0, |bits| bits.parse().unwrap());
    match Regex::new(&pattern, flags_of(bits)) {
        Ok(regex) => println!("{}", run(&regex, &subject, &operation)),
        Err(error) => println!("error: {}", error),
    }
}
