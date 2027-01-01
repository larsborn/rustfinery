//! Compares the expression evaluator with the reference implementation.
//!
//! The vectors in `conformance/core/pyexpr.jsonl` were produced by evaluating each expression
//! with refinery's own `PythonExpression` (see `conformance/tools/pyexpr_vectors.py`).

use std::fs;
use std::path::Path;

use num_bigint::BigInt;
use rustfinery::args::multibin::parse_expression;
use rustfinery::value::Value;
use serde_json::Value as Json;

fn variable(name: &str) -> Option<Value> {
    Some(match name {
        "x" => Value::int(13),
        "y" => Value::int(-7),
        "z" => Value::int(0),
        "n" => Value::Int("79228162514264337593543950337".parse::<BigInt>().unwrap()),
        "s" => Value::Bytes(b"refinery".to_vec()),
        "e" => Value::Bytes(Vec::new()),
        "f" => Value::Float(2.5),
        "t" => Value::Bool(true),
        "k" => Value::List(vec![Value::int(3), Value::int(1), Value::int(2)]),
        _ => return None,
    })
}

#[test]
fn expressions_evaluate_like_the_reference() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core/pyexpr.jsonl");
    let text = fs::read_to_string(path).expect("run conformance/tools/pyexpr_vectors.py first");
    let unsupported_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core/pyexpr_unsupported.txt");
    let unsupported_text = fs::read_to_string(unsupported_path).unwrap_or_default();
    let unsupported: Vec<&str> = unsupported_text.lines().filter(|l| !l.trim().is_empty()).collect();
    let mut total = 0;
    let mut wrong: Vec<String> = Vec::new();
    let mut other_error = 0;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let case: Json = serde_json::from_str(line).unwrap();
        let source = case["expr"].as_str().unwrap();
        total += 1;
        // Each expression is evaluated on its own thread, so that one that does not terminate
        // is reported instead of stopping the test.
        let (sender, receiver) = std::sync::mpsc::channel();
        let owned = source.to_string();
        std::thread::spawn(move || {
            let outcome = std::panic::catch_unwind(|| parse_expression(&owned).and_then(|e| e.eval(&variable)));
            let _ = sender.send(outcome);
        });
        let outcome = match receiver.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => {
                wrong.push(format!("{}\n      panicked", source));
                continue;
            }
            Err(_) => {
                wrong.push(format!("{}\n      does not terminate", source));
                continue;
            }
        };
        match (outcome, case.get("result").and_then(Json::as_str), case.get("error").and_then(Json::as_str)) {
            (Ok(value), Some(expected), _) => {
                if value.repr() != expected {
                    wrong.push(format!("{}\n      want {}\n      got  {}", source, expected, value.repr()));
                }
            }
            (Ok(value), None, Some(error)) => {
                wrong.push(format!("{}\n      want {}\n      got  {}", source, error, value.repr()));
            }
            // What the evaluator deliberately does not support has to fail; it may never give a
            // different value than the reference.
            (Err(_), Some(_), _) if unsupported.contains(&source) => {}
            (Err(error), Some(expected), _) => {
                wrong.push(format!("{}\n      want {}\n      got  {}: {}", source, expected, error.python_name(), error));
            }
            (Err(error), None, Some(expected)) => {
                if error.python_name() != expected {
                    other_error += 1;
                }
            }
            _ => unreachable!(),
        }
    }
    let limit = if std::env::var("RF_VERBOSE").is_ok() { usize::MAX } else { 40 };
    for failure in wrong.iter().take(limit) {
        println!("  - {}", failure);
    }
    println!(
        "pyexpr: {} expressions, {} wrong, {} that fail with a different kind of error than the reference",
        total,
        wrong.len(),
        other_error
    );
    assert!(wrong.is_empty(), "{} expressions evaluate differently", wrong.len());
}

/// The vectors are `repr(f)` of CPython 3.13 for random doubles, random single precision values
/// widened to doubles, and a few chosen ones; each line holds the little-endian bytes of the
/// double in hexadecimal and its representation.
#[test]
fn floats_are_represented_like_in_python() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core/pyexpr_floats.txt");
    let text = fs::read_to_string(path).unwrap();
    let mut wrong = Vec::new();
    let mut total = 0;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let (bits, expected) = line.split_once(' ').unwrap();
        let bits = u64::from_str_radix(bits, 16).unwrap().swap_bytes();
        let value = f64::from_bits(bits);
        total += 1;
        let got = rustfinery::value::float_repr(value);
        if got != expected {
            wrong.push(format!("want {} got {}", expected, got));
        }
    }
    for failure in wrong.iter().take(20) {
        println!("  - {}", failure);
    }
    println!("floats: {} values, {} represented differently", total, wrong.len());
    assert!(wrong.is_empty());
}
