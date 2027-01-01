//! Compares command line parsing with the reference implementation.
//!
//! The vectors in `conformance/core/argparse.jsonl` are random command lines for every unit,
//! parsed by the argument parser of the Python unit with type conversion switched off (see
//! `conformance/tools/argparse_vectors.py`). They pin which parameter each token is assigned to.

use std::fs;
use std::path::Path;

use rustfinery::args::parse::{parse, Raw};
use rustfinery::args::spec::Kind;
use rustfinery::unit;
use serde_json::Value as Json;

const DEFAULT: &str = "\u{0}DEFAULT";
const CONST: &str = "\u{0}CONST";

fn compare(case: &Json) -> Result<(), String> {
    let name = case["unit"].as_str().unwrap();
    let interface = unit::interface(name).ok_or_else(|| format!("no interface for {}", name))?;
    let argv: Vec<String> = case["argv"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_string()).collect();
    let parsed = parse(interface, &argv);
    let rejected = match &parsed {
        Err(_) => true,
        Ok(parsed) => !parsed.extras.is_empty(),
    };
    let Some(values) = case.get("values").and_then(Json::as_object) else {
        return if rejected {
            Ok(())
        } else {
            Err(format!("the reference rejects it: {}", case["error"].as_str().unwrap_or("")))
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
    let checks: [(&str, Option<i64>, i64); 4] = [
        ("lenient", number("lenient"), generic.lenient as i64),
        ("verbose", number("verbose"), generic.verbose as i64),
        ("iff", number("iff"), generic.iff as i64),
        ("nesting", number("nesting"), generic.nesting as i64),
    ];
    for (key, want, got) in checks {
        if let Some(want) = want {
            if want != got {
                return Err(format!("{} is {}, expected {}", key, got, want));
            }
        }
    }
    let checks: [(&str, Option<bool>, bool); 4] = [
        ("quiet", flag("quiet"), generic.quiet),
        ("reverse", flag("reverse"), generic.reverse),
        ("trypass", flag("trypass"), generic.trypass),
        ("squeeze", flag("squeeze"), generic.squeeze),
    ];
    for (key, want, got) in checks {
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

#[test]
fn command_lines_are_parsed_like_the_reference() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core/argparse.jsonl");
    let text = fs::read_to_string(path).expect("run conformance/tools/argparse_vectors.py first");
    let mut total = 0;
    let mut wrong: Vec<String> = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let case: Json = serde_json::from_str(line).unwrap();
        total += 1;
        let outcome = std::panic::catch_unwind(|| compare(&case)).unwrap_or_else(|_| Err("panicked".into()));
        if let Err(problem) = outcome {
            wrong.push(format!("{} {}\n      {}", case["unit"].as_str().unwrap(), case["argv"], problem));
        }
    }
    let limit = if std::env::var("RF_VERBOSE").is_ok() { usize::MAX } else { 30 };
    for failure in wrong.iter().take(limit) {
        println!("  - {}", failure);
    }
    println!("argparse: {} command lines, {} parsed differently", total, wrong.len());
    assert!(wrong.is_empty(), "{} command lines are parsed differently", wrong.len());
}
