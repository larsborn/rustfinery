//! The shared harness of the per-pass tests `tests/scripts_ps1_pass_{simplify,aliases,expandable,
//! typecast,rename}.rs`: each row of `conformance/core/scripts_ps1_pass_<name>.jsonl` (written by
//! `conformance/tools/scripts_ps1_pass_<name>_vectors.py`) is parsed, one transformer is run once
//! with a fresh model cache under the row's options, and `changed` and the synthesized text (or
//! the exception) are compared with what the reference recorded.
//!
//! Environment variables: `RF_VERBOSE` prints every difference instead of the first few;
//! `RF_FILTER` runs only the rows whose source contains the given text.
#![allow(dead_code)]

use std::fs;
use std::path::Path;

use rustfinery::scripts::base::{Failure, TransformerSpec};
use rustfinery::scripts::ps1::analysis::cache::new_cache;
use rustfinery::scripts::ps1::model::{Ps1, Ps1Tree};
use rustfinery::scripts::ps1::options::DeobfuscationOptions;
use rustfinery::scripts::ps1::parser::Parser;
use rustfinery::scripts::ps1::synth::Synthesizer;
use serde_json::{json, Value as Json};

/// What one run of the pass gives: the reference's row shape.
pub fn run_pass(spec: &TransformerSpec<Ps1>, src: &str, options: DeobfuscationOptions) -> Json {
    let mut tree = Ps1Tree::new();
    tree.set_frame_limit(1 << 24, 0);
    let root = Parser::new(src, &mut tree).parse();
    let root = match (root, tree.take_failure()) {
        (Some(root), None) => root,
        (_, Some(Failure::Recursion)) => return json!({"err": "parse:RecursionError"}),
        _ => return json!({"err": "parse:Exception"}),
    };
    let shared = options.shared();
    let cache = new_cache(&tree, root, Some(shared.clone()));
    let mut transformer = (spec.make)();
    transformer.state_mut().models = Some(cache.shared());
    transformer.state_mut().options = Some(shared);
    transformer.visit(&mut tree, root);
    if let Some(failure) = tree.take_failure() {
        return match failure {
            Failure::Recursion => json!({"exc": "RecursionError"}),
            Failure::Error(e) => json!({"exc": e.python_name(), "msg": e.to_string()}),
        };
    }
    let changed = transformer.changed();
    let out = Synthesizer::new().convert(&mut tree, root);
    if let Some(failure) = tree.take_failure() {
        return json!({"exc": format!("synth:{:?}", failure)});
    }
    json!({"changed": changed, "out": out})
}

fn rows(name: &str) -> Vec<Json> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core").join(name);
    let text = fs::read_to_string(&path).expect("the vectors exist");
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn expected(row: &Json) -> Json {
    if let Some(err) = row.get("err") {
        return json!({"err": err});
    }
    if let Some(exc) = row.get("exc") {
        return json!({"exc": exc});
    }
    json!({"changed": row["changed"], "out": row["out"]})
}

fn comparable(got: Json) -> Json {
    if let Some(exc) = got.get("exc") {
        return json!({"exc": exc});
    }
    got
}

/// Compares every row of `scripts_ps1_pass_<name>.jsonl` on a thread with a large stack.
pub fn compare(name: &'static str, spec: fn() -> TransformerSpec<Ps1>) {
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let filter = std::env::var("RF_FILTER").ok();
    let (total, failures) = std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || {
            let spec = spec();
            let rows = rows(&format!("scripts_ps1_pass_{name}.jsonl"));
            let mut failures = 0;
            let mut total = 0;
            for row in &rows {
                let src = row["src"].as_str().unwrap();
                if let Some(filter) = &filter {
                    if !src.contains(filter.as_str()) {
                        continue;
                    }
                }
                total += 1;
                let flags = row["options"].as_array().unwrap();
                let options = DeobfuscationOptions {
                    preserve_bare_output: flags[0].as_bool().unwrap(),
                    trust_eval: flags[1].as_bool().unwrap(),
                    preserve_environment: flags[2].as_bool().unwrap(),
                };
                let got = comparable(run_pass(&spec, src, options));
                let want = expected(row);
                if got != want {
                    failures += 1;
                    if verbose || failures <= 5 {
                        eprintln!("--- {name}: {src:?}\n    want {want}\n    got  {got}");
                    }
                }
            }
            (total, failures)
        })
        .unwrap()
        .join()
        .unwrap();
    eprintln!("{name}: {} of {total} rows agree", total - failures);
    assert_eq!(failures, 0, "{failures} of {total} rows of {name} differ");
}

/// The frames of the generator below the parse, the pass and the synthesis of a calibration row:
/// the three frames of a `threading.Thread`, `work` and `calibration_run`.
pub const CALIBRATION_FRAMES: usize = 5;

/// The recursion limit of the unit.
pub const FRAME_LIMIT: usize = 10000;

/// One calibration run: the stage that ran out of frames, or the result.
pub fn calibration_run(spec: &TransformerSpec<Ps1>, src: &str, used: usize) -> Json {
    let mut tree = Ps1Tree::new();
    tree.set_frame_limit(FRAME_LIMIT, used);
    let root = Parser::new(src, &mut tree).parse();
    if tree.take_failure().is_some() {
        return json!({"stage": "parse"});
    }
    let root = root.unwrap();
    let shared = DeobfuscationOptions::default().shared();
    let cache = new_cache(&tree, root, Some(shared.clone()));
    let mut transformer = (spec.make)();
    transformer.state_mut().models = Some(cache.shared());
    transformer.state_mut().options = Some(shared);
    transformer.visit(&mut tree, root);
    if tree.take_failure().is_some() {
        return json!({"stage": "visit"});
    }
    let changed = transformer.changed();
    let out = Synthesizer::new().convert(&mut tree, root);
    if tree.take_failure().is_some() {
        return json!({"stage": "synth", "changed": changed});
    }
    json!({"stage": "done", "changed": changed, "out": out})
}

/// Compares the calibration rows of `scripts_ps1_pass_<name>_calib.jsonl`: the depth at which a
/// nested shape first runs out of frames, and the rows on both sides of it.
pub fn compare_calibration(name: &'static str, spec: fn() -> TransformerSpec<Ps1>) {
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let (total, failures) = std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || {
            let spec = spec();
            let rows = rows(&format!("scripts_ps1_pass_{name}_calib.jsonl"));
            let mut failures = 0;
            for row in &rows {
                let src = row["src"].as_str().unwrap();
                let got = calibration_run(&spec, src, CALIBRATION_FRAMES);
                let mut want = row.clone();
                let object = want.as_object_mut().unwrap();
                object.remove("src");
                let shape = object.remove("shape").unwrap();
                let depth = object.remove("depth").unwrap();
                if got != want {
                    failures += 1;
                    if verbose || failures <= 5 {
                        eprintln!("--- {name} calibration {shape} at {depth}\n    want {want}\n    got  {got}");
                    }
                }
            }
            (rows.len(), failures)
        })
        .unwrap()
        .join()
        .unwrap();
    eprintln!("{name} calibration: {} of {total} rows agree", total - failures);
    assert_eq!(failures, 0, "{failures} of {total} calibration rows of {name} differ");
}
