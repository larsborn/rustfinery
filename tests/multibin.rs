//! Compares the evaluation of argument expressions with the reference implementation.
//!
//! The vectors in `conformance/core/multibin.jsonl` are multibin expressions, numbers, integer
//! sequences and slices, evaluated by refinery's argument types without data and against a fixed
//! chunk with meta variables (see `conformance/tools/multibin_vectors.py`).

use std::fs;
use std::path::Path;

use num_bigint::BigInt;
use rustfinery::args::multibin::{NumSeq, SliceVal};
use rustfinery::args::spec::{Case, Type};
use rustfinery::args::{convert_argument, Arg};
use rustfinery::chunk::Chunk;
use rustfinery::value::Value;
use rustfinery::Error;
use serde_json::{json, Value as Json};

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn chunk() -> Chunk {
    let mut chunk = Chunk::new(b"Binary Refinery!".to_vec());
    chunk.meta.set("x", Value::int(5));
    chunk.meta.set("k", Value::Bytes(b"KEY".to_vec()));
    chunk.meta.set("name", Value::Str("k".into()));
    chunk.meta.set("big", Value::Int(BigInt::from(1) << 70));
    chunk.meta.set("neg", Value::int(-3));
    chunk.meta.set("txt", Value::Str("text".into()));
    chunk.meta.set("sl", Value::Bytes(b"2:6".to_vec()));
    chunk.meta.set("lst", Value::List(vec![Value::int(1), Value::int(2), Value::int(3)]));
    chunk.meta.index = Some(3);
    chunk
}

fn value_json(value: &Value) -> Json {
    match value {
        Value::None => Json::Null,
        Value::Bool(b) => json!({ "B": b }),
        Value::Int(i) => json!({ "i": i.to_string() }),
        Value::Float(f) => json!({ "f": rustfinery::value::float_repr(*f) }),
        Value::Str(s) => json!({ "s": s }),
        Value::Bytes(b) => json!({ "b": hex(b) }),
        Value::List(items) | Value::Tuple(items) => json!({ "l": items.iter().map(value_json).collect::<Vec<_>>() }),
        other => json!({ "?": other.type_name() }),
    }
}

fn arg_json(arg: &Arg) -> Json {
    let int = |i: &BigInt| json!({ "i": i.to_string() });
    let part = |v: &Option<BigInt>| v.as_ref().map(int).unwrap_or(Json::Null);
    match arg {
        Arg::None => Json::Null,
        Arg::Bool(b) => json!({ "B": b }),
        Arg::Count(n) => json!({ "i": n.to_string() }),
        Arg::Str(s) => json!({ "s": s }),
        Arg::Bytes(b) | Arg::Seq(NumSeq::Bytes(b)) => json!({ "b": hex(b) }),
        Arg::Int(i) => int(i),
        Arg::Float(f) => json!({ "f": rustfinery::value::float_repr(*f) }),
        Arg::Seq(NumSeq::Repeat(i)) => json!({ "repeat": i.to_string() }),
        Arg::Seq(NumSeq::List(items)) => json!({ "l": items.iter().map(int).collect::<Vec<_>>() }),
        Arg::Seq(seq @ NumSeq::Lazy(..)) => json!({ "head": seq.iter().take(12).map(|i| int(&i)).collect::<Vec<_>>() }),
        Arg::Slice(SliceVal::Int(i)) => int(i),
        Arg::Slice(SliceVal::Slice(a, b, c)) => json!({ "slice": [part(a), part(b), part(c)] }),
        Arg::Val(v) => value_json(v),
        Arg::List(items) => json!({ "l": items.iter().map(arg_json).collect::<Vec<_>>() }),
        Arg::Delayed(_) | Arg::DelayedSlice { .. } => json!({ "?": "delayed" }),
    }
}

/// The reference describes a lazy sequence by its first items; a finite list with the same
/// items is the same value.
fn same(want: &Json, got: &Json) -> bool {
    if want == got {
        return true;
    }
    // A boolean is an integer in Python; for a number argument the two are the same value.
    if let (Some(flag), Some(number)) = (want.get("B").and_then(Json::as_bool), got.get("i").and_then(Json::as_str)) {
        return number == if flag { "1" } else { "0" };
    }
    if let (Some(head), Some(list)) = (want.get("head").and_then(Json::as_array), got.get("l").and_then(Json::as_array)) {
        return head.len() <= 12 && list.len() >= head.len() && head[..] == list[..head.len()] && (head.len() == 12 || list.len() == head.len());
    }
    false
}

enum Outcome {
    Pass,
    Pending,
    Fail(String),
}

fn compare(case: &Json) -> Outcome {
    let kind = case["kind"].as_str().unwrap();
    let expression = case["expr"].as_str().unwrap();
    let ty = match kind {
        "binary" => Type::Binary,
        "path" => Type::Path,
        "regexp" => Type::RegExp,
        "number" => Type::Number { min: None, max: None },
        "numseq" => Type::NumSeq { typecheck: true },
        "slice" => Type::Bounds { intok: false },
        "intok" => Type::Bounds { intok: true },
        _ => Type::Str(Case::Keep),
    };
    let fails_early = case.get("stage").is_some();
    let arg = match convert_argument(expression, ty) {
        Err(Error::NotImplemented(_)) => return Outcome::Pending,
        Err(_) if fails_early => return Outcome::Pass,
        Err(error) => return Outcome::Fail(format!("rejected: {} ({})", error, error.python_name())),
        Ok(_) if fails_early => {
            return Outcome::Fail(format!("the reference rejects it with {}", case["error"].as_str().unwrap_or("")))
        }
        Ok(arg) => arg,
    };
    let delayed = case["delayed"].as_bool().unwrap_or(false);
    if arg.pending() != delayed {
        return Outcome::Fail(format!("delayed is {}, expected {}; value {}", arg.pending(), delayed, arg_json(&arg)));
    }
    if !case["data"].as_bool().unwrap() {
        if delayed {
            return Outcome::Pass;
        }
        let got = arg_json(&arg);
        return if same(&case["value"], &got) {
            Outcome::Pass
        } else {
            Outcome::Fail(format!("want {}\n      got  {}", case["value"], got))
        };
    }
    let mut chunk = chunk();
    let result = arg.manifest(&mut chunk);
    match (result, case.get("error")) {
        (Err(Error::NotImplemented(_)), _) => Outcome::Pending,
        (Err(_), Some(_)) => Outcome::Pass,
        (Err(error), None) => Outcome::Fail(format!("fails with data: {} ({})", error, error.python_name())),
        (Ok(value), Some(error)) => Outcome::Fail(format!("the reference fails with {}; got {}", error, arg_json(&value))),
        (Ok(value), None) => {
            let got = arg_json(&value);
            if !same(&case["value"], &got) {
                return Outcome::Fail(format!("want {}\n      got  {}", case["value"], got));
            }
            if case["after"].as_str() != Some(hex(&chunk.data).as_str()) {
                return Outcome::Fail(format!("the chunk is {} afterwards, expected {}", hex(&chunk.data), case["after"]));
            }
            let mut vars: Vec<String> = chunk.meta.current.keys().cloned().collect();
            vars.sort();
            let want: Vec<String> = case["vars"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
            if vars != want {
                return Outcome::Fail(format!("the variables are {:?} afterwards, expected {:?}", vars, want));
            }
            Outcome::Pass
        }
    }
}

#[test]
fn argument_expressions_evaluate_like_the_reference() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core/multibin.jsonl");
    let text = fs::read_to_string(path).expect("run conformance/tools/multibin_vectors.py first");
    let known_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core/multibin_divergences.json");
    let known: std::collections::BTreeMap<String, String> =
        serde_json::from_str(&fs::read_to_string(known_path).unwrap_or_else(|_| "{}".into())).unwrap();
    let mut total = 0;
    let mut pending = 0;
    let mut diverged = 0;
    let mut wrong: Vec<String> = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let case: Json = serde_json::from_str(line).unwrap();
        total += 1;
        let key = format!(
            "{}|{}|{}",
            case["kind"].as_str().unwrap(),
            if case["data"].as_bool().unwrap() { "data" } else { "" },
            case["expr"].as_str().unwrap()
        );
        match std::panic::catch_unwind(|| compare(&case)).unwrap_or_else(|_| Outcome::Fail("panicked".into())) {
            Outcome::Pass if known.contains_key(&key) => {
                wrong.push(format!("{}\n      agrees with the reference but is listed as a divergence", key))
            }
            Outcome::Pass => {}
            Outcome::Pending => pending += 1,
            Outcome::Fail(_) if known.contains_key(&key) => diverged += 1,
            Outcome::Fail(problem) => wrong.push(format!(
                "[{}{}] {}\n      {}",
                case["kind"].as_str().unwrap(),
                if case["data"].as_bool().unwrap() { ", with data" } else { "" },
                case["expr"].as_str().unwrap(),
                problem
            )),
        }
    }
    let limit = if std::env::var("RF_VERBOSE").is_ok() { usize::MAX } else { 60 };
    for failure in wrong.iter().take(limit) {
        println!("  - {}", failure);
    }
    println!(
        "multibin: {} expressions, {} evaluated differently, {} known divergences, {} pending",
        total,
        wrong.len(),
        diverged,
        pending
    );
    assert!(wrong.is_empty(), "{} argument expressions evaluate differently", wrong.len());
}
