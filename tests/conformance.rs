//! Runs the conformance vectors that were recorded from the Python reference implementation.
//!
//! Every vector whose units are implemented must pass, unless it is listed in
//! `conformance/divergences.json` with the reason why this implementation deliberately differs.
//! Vectors for units that are not implemented yet are counted as pending.
//!
//! A reason that starts with `roundtrip` is for encoders whose output is not canonical, such as
//! compressors: the output may differ from the reference, but applying the same unit in the
//! other direction to it has to give back the input of the vector.
//!
//! Environment variables:
//! - `RF_UNIT`: only run vectors that involve this unit.
//! - `RF_VERBOSE`: print every failure in full instead of the first few per unit.
//! - `RF_PENDING`: print every vector whose pending reason contains this text (when empty:
//!   whose reason is empty); several texts can be separated by `|`.
//!
//! Vectors of units that are not in the reference package (units that a Python test defines
//! for itself) are skipped; see `foreign`.

use std::collections::BTreeMap;
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};

use num_bigint::BigInt;
use rustfinery::chunk::Chunk;
use rustfinery::pipeline::Pipeline;
use rustfinery::unit::{self, Instance};
use rustfinery::value::Value;
use serde_json::Value as Json;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance")
}

fn decode(text: &str) -> Vec<u8> {
    if let Some(rest) = text.strip_prefix("t:") {
        return rest.as_bytes().to_vec();
    }
    let digits = text.strip_prefix("h:").expect("data is prefixed with t: or h:");
    (0..digits.len()).step_by(2).map(|k| u8::from_str_radix(&digits[k..k + 2], 16).unwrap()).collect()
}

fn show(data: &[u8]) -> String {
    let text: String = data.iter().take(120).map(|b| *b as char).collect();
    if data.len() <= 120 && data.iter().all(|b| (0x20..0x7F).contains(b)) {
        format!("{:?}", text)
    } else {
        let hex: String = data.iter().take(60).map(|b| format!("{:02x}", b)).collect();
        format!("h:{}{} ({} bytes)", hex, if data.len() > 60 { "..." } else { "" }, data.len())
    }
}

/// Converts a recorded meta value. Values of types that the recorder could not describe are
/// returned as `None` and not compared.
fn meta_value(json: &Json) -> Option<Value> {
    if json.is_null() {
        return Some(Value::None);
    }
    let object = json.as_object()?;
    let (kind, value) = object.iter().next()?;
    Some(match kind.as_str() {
        "B" => Value::Bool(value.as_bool()?),
        "i" => Value::Int(value.as_str()?.parse::<BigInt>().ok()?),
        "f" => Value::Float(value.as_str()?.parse::<f64>().ok()?),
        "s" => Value::Str(value.as_str()?.to_string()),
        "b" => Value::Bytes(decode(value.as_str()?)),
        "l" => Value::List(value.as_array()?.iter().map(meta_value).collect::<Option<Vec<_>>>()?),
        "d" => Value::Dict(
            value
                .as_array()?
                .iter()
                .map(|pair| Some((meta_value(&pair[0])?, meta_value(&pair[1])?)))
                .collect::<Option<Vec<_>>>()?,
        ),
        _ => return None,
    })
}

/// Meta values are equal if they are equal in Python after serialization: strings and byte
/// strings with the same UTF-8 encoding are the same value, and tuples are lists.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Str(x), Value::Bytes(y)) | (Value::Bytes(y), Value::Str(x)) => x.as_bytes() == &y[..],
        (Value::List(x), Value::List(y))
        | (Value::Tuple(x), Value::List(y))
        | (Value::List(x), Value::Tuple(y))
        | (Value::Tuple(x), Value::Tuple(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| same(p, q)),
        (Value::Dict(x), Value::Dict(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.iter().any(|(k2, v2)| same(k, k2) && same(v, v2)))
        }
        (Value::Float(x), Value::Float(y)) => x == y || (x - y).abs() <= 1e-12 * x.abs().max(y.abs()),
        _ => rustfinery::value::equals(a, b),
    }
}

fn strings(json: &Json) -> Vec<String> {
    json.as_array().map(|a| a.iter().map(|v| v.as_str().unwrap_or("").to_string()).collect()).unwrap_or_default()
}

enum Outcome {
    Pass,
    Pending(String),
    Fail(String),
    /// The vector involves a unit that is not part of the reference implementation.
    Skip(String),
}

/// The recorder hooks `Unit.act` and `Unit.assemble` of the reference, so it also records
/// units that a Python test defines for itself (`foo`, `prefixer` and `inspector` in
/// `test_pipelines.py` and `test_frame.py`). They are not in the package, have no interface in
/// the generated table, and their code exists only inside the test; there is nothing to port.
/// Their vectors are skipped, not counted as pending.
fn foreign(name: &str) -> bool {
    !unit::exists(name)
}

/// Whether the reference raised `NotImplementedError` with this message for the vector.
fn python_not_implemented(vector: &Json, message: &str) -> bool {
    vector["error"].as_str() == Some("NotImplementedError") && vector["message"].as_str().unwrap_or("") == message
}

fn run_act(vector: &Json) -> Outcome {
    let name = vector["unit"].as_str().unwrap();
    if foreign(name) {
        return Outcome::Skip(name.to_string());
    }
    if !unit::implemented(name) {
        return Outcome::Pending(name.to_string());
    }
    let argv = strings(&vector["argv"]);
    let expects_error = vector.get("error").is_some();
    let mut instance = match Instance::assemble(name, &argv) {
        Ok(instance) => instance,
        Err(rustfinery::Error::NotImplemented(what)) => return Outcome::Pending(what),
        // A vector that was asked from the reference may record that the command line itself
        // is rejected.
        Err(_) if expects_error => return Outcome::Pass,
        Err(e) => return Outcome::Fail(format!("the unit could not be assembled: {} ({})", e, e.python_name())),
    };
    let mut chunk = Chunk::new(decode(vector["input"].as_str().unwrap()));
    if let Some(meta) = vector["meta"].as_object() {
        for (key, value) in meta {
            if let Some(value) = meta_value(value) {
                chunk.meta.set(key, value);
            }
        }
    }
    if let (Some(path), Some(view)) = (vector["path"].as_array(), vector["view"].as_array()) {
        chunk.path = path.iter().map(|p| p.as_u64().unwrap_or(0) as u32).collect();
        chunk.view = view.iter().map(|v| v.as_bool().unwrap_or(true)).collect();
        chunk.meta.scope = chunk.path.len();
    }
    chunk.meta.index = vector["index"].as_u64().map(|i| i as usize);
    let mut chunk = chunk;
    let acted = instance.act_on(&mut chunk);
    if let Some(rustfinery::Error::NotImplemented(what)) = &acted.error {
        // The reference itself may raise `NotImplementedError`, for example for an architecture
        // that it does not support; the same error with the same message is the same result.
        if !python_not_implemented(vector, what) {
            return Outcome::Pending(what.clone());
        }
    }
    let expected = vector["outputs"].as_array().unwrap();
    // A unit that gives up with a partial result has to give up with the same one.
    if let Some(partial) = vector.get("partial").and_then(Json::as_str) {
        let want = decode(partial);
        match &acted.error {
            Some(rustfinery::Error::Partial { partial: got, .. }) if got == &want => {}
            Some(rustfinery::Error::Partial { partial: got, .. }) => {
                return Outcome::Fail(format!(
                    "the partial result differs:\n      want {}\n      got  {}",
                    show(&want),
                    show(got)
                ));
            }
            Some(other) => {
                return Outcome::Fail(format!(
                    "expected a partial result of {} bytes, got the error: {} ({})",
                    want.len(),
                    other,
                    other.python_name()
                ));
            }
            None => {}
        }
    }
    match (&acted.error, expects_error) {
        (Some(e), false) => {
            return Outcome::Fail(format!("unexpected error: {} ({})", e, e.python_name()));
        }
        (None, true) => {
            return Outcome::Fail(format!(
                "expected an error ({}: {}), but got {} outputs",
                vector["error"].as_str().unwrap_or(""),
                vector["message"].as_str().unwrap_or(""),
                acted.outputs.len()
            ));
        }
        _ => {}
    }
    if acted.outputs.len() != expected.len() {
        return Outcome::Fail(format!(
            "expected {} outputs, got {}; first: {}",
            expected.len(),
            acted.outputs.len(),
            acted.outputs.first().map(|c| show(&c.data)).unwrap_or_default()
        ));
    }
    for (k, (got, want)) in acted.outputs.iter().zip(expected).enumerate() {
        let data = decode(want["data"].as_str().unwrap());
        if got.data != data {
            return Outcome::Fail(format!("output {} differs:\n      want {}\n      got  {}", k, show(&data), show(&got.data)));
        }
        if let Some(meta) = want["meta"].as_object() {
            for (key, value) in meta {
                let Some(value) = meta_value(value) else { continue };
                match got.meta.stored(key) {
                    Some(mine) if same(mine, &value) => {}
                    Some(mine) => {
                        return Outcome::Fail(format!(
                            "output {} has {} = {}, expected {}",
                            k,
                            key,
                            mine.repr(),
                            value.repr()
                        ))
                    }
                    None => return Outcome::Fail(format!("output {} lacks the variable {} = {}", k, key, value.repr())),
                }
            }
            for key in got.meta.current.keys() {
                if !meta.contains_key(key) {
                    return Outcome::Fail(format!("output {} has the unexpected variable {}", k, key));
                }
            }
        }
    }
    Outcome::Pass
}

/// Checks that the unit undoes its own output for the input of an act vector.
fn roundtrip(vector: &Json) -> Result<(), String> {
    if vector["kind"].as_str() != Some("act") {
        return Err("only act vectors can be checked by a round trip".into());
    }
    let name = vector["unit"].as_str().unwrap();
    let argv = strings(&vector["argv"]);
    let input = decode(vector["input"].as_str().unwrap());
    let mut forward = Instance::assemble(name, &argv).map_err(|e| e.to_string())?;
    let mut backward = Instance::assemble(name, &argv).map_err(|e| e.to_string())?;
    backward.configure(|generic| generic.reverse = !generic.reverse);
    let outputs = forward.act(Chunk::new(input.clone())).map_err(|e| e.to_string())?;
    let [output] = &outputs[..] else { return Err(format!("expected one output, got {}", outputs.len())) };
    let restored = backward.act(Chunk::new(output.data.clone())).map_err(|e| e.to_string())?;
    let [restored] = &restored[..] else { return Err(format!("expected one restored output, got {}", restored.len())) };
    if restored.data == input {
        Ok(())
    } else {
        Err(format!("the round trip gives {} instead of {}", show(&restored.data), show(&input)))
    }
}

fn run_stream(vector: &Json) -> Outcome {
    let stages: Vec<Vec<String>> = vector["pipeline"].as_array().unwrap().iter().map(strings).collect();
    if let Some(stage) = stages.iter().find(|stage| foreign(&stage[0])) {
        return Outcome::Skip(stage[0].clone());
    }
    for stage in &stages {
        if !unit::implemented(&stage[0]) {
            return Outcome::Pending(stage[0].clone());
        }
    }
    let expects_error = vector.get("error").is_some();
    let pipeline = match Pipeline::from_stages(&stages) {
        Ok(pipeline) => pipeline,
        Err(rustfinery::Error::NotImplemented(what)) => return Outcome::Pending(what),
        Err(_) if expects_error => return Outcome::Pass,
        Err(e) => return Outcome::Fail(format!("the pipeline could not be assembled: {} ({})", e, e.python_name())),
    };
    let input = decode(vector["input"].as_str().unwrap());
    match pipeline.run(&input) {
        Err(rustfinery::Error::NotImplemented(what)) if !python_not_implemented(vector, &what) => Outcome::Pending(what),
        Err(_) if expects_error => Outcome::Pass,
        Err(e) => Outcome::Fail(format!("unexpected error: {} ({})", e, e.python_name())),
        Ok(_) if expects_error => Outcome::Fail(format!(
            "expected an error ({}: {})",
            vector["error"].as_str().unwrap_or(""),
            vector["message"].as_str().unwrap_or("")
        )),
        Ok(feed) => {
            let want = decode(vector["output"].as_str().unwrap());
            let got = feed.to_bytes();
            if got == want {
                Outcome::Pass
            } else {
                Outcome::Fail(format!("output differs:\n      want {}\n      got  {}", show(&want), show(&got)))
            }
        }
    }
}

fn describe(vector: &Json) -> String {
    let command = match vector["kind"].as_str() {
        Some("act") => format!("{} {}", vector["unit"].as_str().unwrap(), strings(&vector["argv"]).join(" ")),
        _ => vector["pipeline"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| strings(s).join(" "))
            .collect::<Vec<_>>()
            .join(" | "),
    };
    let input = decode(vector["input"].as_str().unwrap());
    format!(
        "{} [{}] `{}` on {}\n      from {}",
        vector["id"].as_str().unwrap(),
        vector["kind"].as_str().unwrap(),
        command,
        show(&input),
        vector["tests"][0].as_str().unwrap_or("?")
    )
}

#[derive(Default)]
struct Tally {
    pass: usize,
    fail: usize,
    diverged: usize,
    failures: Vec<String>,
}

/// Reads a vector file: plain JSONL, or gzip-compressed JSONL when the name ends in `.gz`. The
/// compressed form keeps large vector files small.
fn read_vectors(path: &std::path::Path) -> String {
    let raw = fs::read(path).unwrap_or_else(|e| panic!("cannot read {}: {}", path.display(), e));
    let bytes = if path.extension().is_some_and(|x| x == "gz") { gunzip(&raw, path) } else { raw };
    String::from_utf8(bytes).unwrap_or_else(|e| panic!("{} is not UTF-8: {}", path.display(), e))
}

/// Decompresses all members of a gzip file (RFC 1952).
fn gunzip(mut data: &[u8], path: &std::path::Path) -> Vec<u8> {
    let bad = |what: &str| -> ! { panic!("{}: {}", path.display(), what) };
    let mut out = Vec::new();
    while !data.is_empty() {
        if data.len() < 18 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
            bad("not a gzip member");
        }
        let flags = data[3];
        let mut k = 10;
        if flags & 4 != 0 {
            let n = u16::from_le_bytes([data[k], data[k + 1]]) as usize;
            k += 2 + n;
        }
        for bit in [8, 16] {
            if flags & bit != 0 {
                k += data[k..].iter().position(|&b| b == 0).unwrap_or_else(|| bad("unterminated header field")) + 1;
            }
        }
        if flags & 2 != 0 {
            k += 2;
        }
        let mut inflater = miniz_oxide::inflate::stream::InflateState::new_boxed(miniz_oxide::DataFormat::Raw);
        let start = out.len();
        let mut input = &data[k..];
        let mut buffer = vec![0u8; 1 << 16];
        loop {
            let r = miniz_oxide::inflate::stream::inflate(
                &mut inflater,
                input,
                &mut buffer,
                miniz_oxide::MZFlush::None,
            );
            input = &input[r.bytes_consumed..];
            out.extend_from_slice(&buffer[..r.bytes_written]);
            match r.status {
                Ok(miniz_oxide::MZStatus::StreamEnd) => break,
                Ok(_) if r.bytes_consumed > 0 || r.bytes_written > 0 => continue,
                _ => bad("corrupt deflate stream"),
            }
        }
        if input.len() < 8 {
            bad("truncated trailer");
        }
        let size = u32::from_le_bytes(input[4..8].try_into().unwrap());
        if (out.len() - start) as u32 != size {
            bad("size mismatch");
        }
        data = &input[8..];
    }
    out
}

#[test]
fn conformance_vectors() {
    let only = std::env::var("RF_UNIT").ok().map(|u| u.replace('-', "_"));
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let divergences: BTreeMap<String, String> = fs::read_to_string(root().join("divergences.json"))
        .ok()
        .map(|text| serde_json::from_str(&text).expect("divergences.json is a map from vector id to reason"))
        .unwrap_or_default();
    let mut tallies: BTreeMap<String, Tally> = BTreeMap::new();
    let mut pending: BTreeMap<String, usize> = BTreeMap::new();
    let mut skipped: BTreeMap<String, usize> = BTreeMap::new();
    let show_pending = std::env::var("RF_PENDING").ok();
    let mut used: Vec<String> = Vec::new();

    for folder in ["act", "extra", "stream", "pipeline", "fuzz"] {
        let Ok(entries) = fs::read_dir(root().join("vectors").join(folder)) else { continue };
        let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
        paths.sort();
        for path in paths {
            let text = read_vectors(&path);
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                let vector: Json = serde_json::from_str(line).unwrap();
                let units: Vec<String> = match vector["kind"].as_str() {
                    Some("act") => vec![vector["unit"].as_str().unwrap().replace('-', "_")],
                    _ => vector["pipeline"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|s| s[0].as_str().unwrap().replace('-', "_"))
                        .collect(),
                };
                if let Some(only) = &only {
                    if !units.contains(only) {
                        continue;
                    }
                }
                let id = vector["id"].as_str().unwrap().to_string();
                let outcome = catch_unwind(AssertUnwindSafe(|| match vector["kind"].as_str() {
                    Some("act") => run_act(&vector),
                    _ => run_stream(&vector),
                }))
                .unwrap_or_else(|panic| {
                    let message = panic
                        .downcast_ref::<String>()
                        .cloned()
                        .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                        .unwrap_or_else(|| "unknown".into());
                    Outcome::Fail(format!("panic: {}", message))
                });
                let key = match folder {
                    "pipeline" => format!("{} (pipelines)", units[0]),
                    "fuzz" => "(random pipelines)".to_string(),
                    _ => units[0].clone(),
                };
                match outcome {
                    Outcome::Skip(name) => *skipped.entry(name).or_default() += 1,
                    Outcome::Pending(what) => {
                        let shown = |p: &str| p == what || (!p.is_empty() && what.contains(p));
                        if show_pending.as_deref().is_some_and(|p| p.split('|').any(shown)) {
                            println!("pending: {}", describe(&vector));
                        }
                        *pending.entry(what).or_default() += 1
                    }
                    Outcome::Pass => {
                        let tally = tallies.entry(key).or_default();
                        if divergences.get(&id).is_some_and(|reason| !reason.starts_with("machine-dependent")) {
                            tally.failures.push(format!(
                                "{}\n      passes, but is listed in divergences.json; remove it there",
                                describe(&vector)
                            ));
                            tally.fail += 1;
                        } else {
                            tally.pass += 1;
                        }
                    }
                    Outcome::Fail(reason) => {
                        let tally = tallies.entry(key).or_default();
                        if let Some(excuse) = divergences.get(&id) {
                            if excuse.starts_with("roundtrip") {
                                if let Err(problem) = roundtrip(&vector) {
                                    tally.fail += 1;
                                    tally.failures.push(format!("{}
      {}", describe(&vector), problem));
                                    continue;
                                }
                            }
                            used.push(id);
                            tally.diverged += 1;
                        } else {
                            tally.fail += 1;
                            tally.failures.push(format!("{}\n      {}", describe(&vector), reason));
                        }
                    }
                }
            }
        }
    }

    let mut total = Tally::default();
    println!();
    for (unit, tally) in &tallies {
        total.pass += tally.pass;
        total.fail += tally.fail;
        total.diverged += tally.diverged;
        if tally.fail > 0 {
            println!("FAIL {:<28} {} of {} vectors fail", unit, tally.fail, tally.pass + tally.fail);
            let limit = if verbose { usize::MAX } else { 3 };
            for failure in tally.failures.iter().take(limit) {
                println!("  - {}", failure);
            }
        }
    }
    let pending_vectors: usize = pending.values().sum();
    // A machine-readable summary, from which `conformance/tools/status.py` renders the status
    // page of the project.
    let report = serde_json::json!({
        "implemented": rustfinery::units::entries().map(|e| e.name).collect::<Vec<_>>(),
        "units": tallies
            .iter()
            .map(|(unit, tally)| (unit.clone(), serde_json::json!({
                "pass": tally.pass,
                "fail": tally.fail,
                "diverged": tally.diverged,
            })))
            .collect::<serde_json::Map<String, Json>>(),
        "pending": pending,
        "skipped": skipped,
    });
    if only.is_none() {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let _ = fs::create_dir_all(&folder);
        let _ = fs::write(folder.join("conformance-report.json"), serde_json::to_string_pretty(&report).unwrap());
    }
    println!();
    println!(
        "conformance: {} passed, {} failed, {} known divergences, {} pending for {} units or features that are not implemented",
        total.pass,
        total.fail,
        total.diverged,
        pending_vectors,
        pending.len()
    );
    if !skipped.is_empty() {
        let names: Vec<String> = skipped.iter().map(|(name, n)| format!("{} ({})", name, n)).collect();
        println!(
            "skipped: {} vectors of units that only the Python tests define: {}",
            skipped.values().sum::<usize>(),
            names.join(", ")
        );
    }
    println!(
        "units: {} implemented of {} in the reference implementation",
        rustfinery::units::entries().count(),
        rustfinery::generated::interfaces::INTERFACES.len()
    );
    assert_eq!(total.fail, 0, "{} conformance vectors fail", total.fail);
}

#[test]
fn every_implemented_unit_has_an_interface() {
    for entry in rustfinery::units::entries() {
        assert!(unit::interface(entry.name).is_some(), "the unit {} is not in the generated interface table", entry.name);
    }
}
