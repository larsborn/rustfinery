//! A differential test of the PowerShell passes `Ps1ConstantInlining`, `Ps1NullVariableInlining`,
//! `Ps1SuccessFlagInlining`, `Ps1DeadStoreElimination`, `Ps1JunkStatementRemoval`,
//! `Ps1UnusedVariableRemoval` and `Ps1DeadCodeElimination` against the Python reference
//! (`conformance/core/scripts_ps1_pass_<name>.jsonl`, written by
//! `conformance/tools/scripts_ps1_pass_constants_vectors.py`).
//!
//! Each row names a snippet and the options of the run; the snippet is parsed, a model cache is
//! built over it with those options, one object of the pass is run once over the tree as the
//! pipeline runs it, and `changed` and the synthesized tree (or the error) are compared.
//!
//! Environment variables: `RF_VERBOSE` prints every difference instead of the first few,
//! `RF_FILTER` runs only the rows whose source contains the given text.
#![cfg(feature = "scripting-ps1")]

use std::fs;
use std::path::Path;

use rustfinery::scripts::base::{Failure, NodeId, Transformer, TransformerSpec};
use rustfinery::scripts::ps1::analysis::cache::new_cache;
use rustfinery::scripts::ps1::deobfuscation::{constants, deadcode, unused};
use rustfinery::scripts::ps1::model::{Ps1, Ps1Tree};
use rustfinery::scripts::ps1::options::DeobfuscationOptions;
use rustfinery::scripts::ps1::parser::Parser;
use rustfinery::scripts::ps1::synth::Synthesizer;
use serde_json::{json, Value as Json};

/// The interpreter frames below the call of `visit` in the generator (`<module>`, `generate`,
/// `run_pass`).
const FRAMES_USED: usize = 3;
const FRAME_LIMIT: usize = 10000;

fn rows(name: &str) -> Vec<Json> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core").join(name);
    let text = fs::read_to_string(&path).expect("the vectors exist");
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn failure_name(failure: Failure) -> String {
    match failure {
        Failure::Recursion => "RecursionError".to_string(),
        other => format!("{other:?}"),
    }
}

/// Runs the pass over the snippet of `row` and gives back the row the reference would write.
fn compute(spec: &TransformerSpec<Ps1>, row: &Json) -> Option<Json> {
    let source = row["source"].as_str()?;
    let flags: Vec<bool> = row["options"].as_array()?.iter().map(|v| v.as_bool().unwrap()).collect();
    let mut tree = Ps1Tree::new();
    tree.set_frame_limit(FRAME_LIMIT, FRAMES_USED + 1);
    let root = Parser::new(source, &mut tree).parse();
    if tree.take_failure().is_some() {
        return None;
    }
    let root: NodeId = root?;
    tree.set_frame_limit(FRAME_LIMIT, FRAMES_USED);
    let before = Synthesizer::new().convert(&mut tree, root);
    let before = if tree.take_failure().is_some() { None } else { Some(before) };
    let options = DeobfuscationOptions { preserve_bare_output: flags[0], trust_eval: flags[1], preserve_environment: flags[2] }.shared();
    let cache = new_cache(&tree, root, Some(options.clone()));
    let mut transformer = (spec.make)();
    transformer.state_mut().models = Some(cache.shared());
    transformer.state_mut().options = Some(options);
    transformer.visit(&mut tree, root);
    if let Some(failure) = tree.take_failure() {
        return Some(json!({"source": source, "options": flags, "error": failure_name(failure)}));
    }
    let changed = transformer.changed();
    let output = Synthesizer::new().convert(&mut tree, root);
    if tree.take_failure().is_some() {
        return Some(json!({"source": source, "options": flags, "error": "RecursionError(synth)"}));
    }
    if Some(&output) == before.as_ref() {
        return Some(json!({"source": source, "options": flags, "changed": changed, "same": true}));
    }
    Some(json!({"source": source, "options": flags, "changed": changed, "output": output}))
}

fn compare(name: &'static str, spec: fn() -> TransformerSpec<Ps1>) {
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let filter = std::env::var("RF_FILTER").ok();
    let file = format!("scripts_ps1_pass_{name}.jsonl");
    let (failures, total) = std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || {
            let spec = spec();
            let rows = rows(&file);
            let mut failures = 0;
            let mut total = 0;
            for row in &rows {
                if let Some(filter) = &filter {
                    if !row["source"].as_str().unwrap_or("").contains(filter.as_str()) {
                        continue;
                    }
                }
                total += 1;
                let got = compute(&spec, row);
                if got.as_ref() != Some(row) {
                    failures += 1;
                    if verbose || failures <= 5 {
                        eprintln!(
                            "--- {}: {:?} options {}\n    expected {}\n    got      {}",
                            file,
                            row["source"].as_str().unwrap_or(""),
                            row["options"],
                            serde_json::to_string(&strip(row)).unwrap(),
                            got.as_ref().map(|g| serde_json::to_string(&strip(g)).unwrap()).unwrap_or_else(|| "no parse".into()),
                        );
                    }
                }
            }
            eprintln!("{}: {} of {} rows fail", file, failures, total);
            (failures, total)
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(total > 0 || std::env::var("RF_FILTER").is_ok());
    assert_eq!(failures, 0);
}

/// The row without the repeated source, for printing.
fn strip(row: &Json) -> Json {
    let mut row = row.clone();
    if let Some(object) = row.as_object_mut() {
        object.remove("source");
        object.remove("options");
    }
    row
}

#[test]
fn constant_inlining() {
    compare("constant_inlining", constants::spec);
}

#[test]
fn null_variable_inlining() {
    compare("null_variable_inlining", constants::spec_null_variable_inlining);
}

#[test]
fn success_flag_inlining() {
    compare("success_flag_inlining", constants::spec_success_flag_inlining);
}

#[test]
fn dead_store_elimination() {
    compare("dead_store_elimination", unused::spec_dead_store_elimination);
}

#[test]
fn junk_statement_removal() {
    compare("junk_statement_removal", unused::spec_junk_statement_removal);
}

#[test]
fn unused_variable_removal() {
    compare("unused_variable_removal", unused::spec_unused_variable_removal);
}

#[test]
fn dead_code_elimination() {
    compare("dead_code_elimination", deadcode::spec);
}
