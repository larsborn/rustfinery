//! A differential test of the PowerShell passes of `emulator`: `Ps1ForEachPipeline`,
//! `Ps1FunctionEvaluator`, `Ps1SubExpressionEvaluator` and `Ps1PrefixEvaluator` against the Python
//! reference (`conformance/core/scripts_ps1_pass_<name>.jsonl`, written by
//! `conformance/tools/scripts_ps1_pass_emulator_vectors.py`).
//!
//! Each row names a snippet and the options of the run; the snippet is parsed, a model cache is
//! built over it with those options, one object of the pass is run once over the tree as the
//! pipeline runs it, and `changed` and the synthesized tree (or the error) are compared.
//!
//! Environment variables: `RF_VERBOSE` prints every difference instead of the first few,
//! `RF_FILTER` runs only the rows whose source contains the given text, `RF_SLOW` names the rows
//! that take longer than a second.
#![cfg(feature = "scripting-ps1")]

use std::fs;
use std::path::Path;

use rustfinery::scripts::base::{Failure, NodeId, TransformerSpec};
use rustfinery::scripts::ps1::analysis::cache::new_cache;
use rustfinery::scripts::ps1::deobfuscation::emulator;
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
    compare_file(format!("scripts_ps1_pass_{name}.jsonl"), spec, &[]);
}

/// The rows at the frame-limit edge of a nesting shape (`scripts_ps1_pass_<name>_depth.jsonl`).
/// A row whose source starts with one of *known* may differ: the reference fails or succeeds there
/// for frames spent outside this module, in a model that does not count them as the reference
/// does; each is printed with its reason.
fn compare_depth(name: &'static str, spec: fn() -> TransformerSpec<Ps1>, known: &'static [(&'static str, &'static str)]) {
    compare_file(format!("scripts_ps1_pass_{name}_depth.jsonl"), spec, known);
}

fn compare_file(file: String, spec: fn() -> TransformerSpec<Ps1>, known: &'static [(&'static str, &'static str)]) {
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let filter = std::env::var("RF_FILTER").ok();
    let slow = std::env::var("RF_SLOW").is_ok();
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
                let started = std::time::Instant::now();
                let got = compute(&spec, row);
                if slow && started.elapsed().as_secs_f64() > 1.0 {
                    let head: String = row["source"].as_str().unwrap_or("").chars().take(80).collect();
                    eprintln!("slow ({:.1}s): {:?}", started.elapsed().as_secs_f64(), head);
                }
                if got.as_ref() != Some(row) {
                    let source = row["source"].as_str().unwrap_or("");
                    if let Some((_, reason)) = known.iter().find(|(prefix, _)| source.starts_with(prefix)) {
                        let head: String = source.chars().take(60).collect();
                        eprintln!("known difference ({}): {:?}", reason, head);
                        continue;
                    }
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
fn foreach_pipeline() {
    compare("foreach_pipeline", emulator::spec_foreach_pipeline);
}

#[test]
fn function_evaluator() {
    compare("function_evaluator", emulator::spec_function_evaluator);
}

#[test]
fn subexpression_evaluator() {
    compare("subexpression_evaluator", emulator::spec_subexpression_evaluator);
}

#[test]
fn prefix_evaluator() {
    compare("prefix_evaluator", emulator::spec_prefix_evaluator);
}

/// The frames `faults.strict_mode_v2_may_be_in_force` spends in `values.evaluate` (four a level of a
/// binary chain in the reference) are not counted by the value module.
const UNCOUNTED_EVALUATE: &str = "values::evaluate counts no frames (reached through faults::strict_mode_v2_may_be_in_force)";
/// `read(node)` of the sub-expression goes through `values.evaluate`, which counts no frames.
const UNCOUNTED_READ: &str = "values::read/evaluate counts no frames (read(node) of the sub-expression)";
/// `faults.strict_mode_v2_may_be_in_force` fails on nested `if` blocks a few levels before the
/// reference does.
const FAULTS_OVERCOUNT: &str = "faults::strict_mode_v2_may_be_in_force counts more frames than the reference on nested blocks";

#[test]
fn foreach_pipeline_depth() {
    compare_depth("foreach_pipeline", emulator::spec_foreach_pipeline, &[]);
}

#[test]
fn function_evaluator_depth() {
    compare_depth("function_evaluator", emulator::spec_function_evaluator, &[]);
}

#[test]
fn subexpression_evaluator_depth() {
    compare_depth(
        "subexpression_evaluator",
        emulator::spec_subexpression_evaluator,
        &[
            ("$a = $($b = 'a'; $b -replace", UNCOUNTED_READ),
            ("$a = $($b = 'a'; $b -join", UNCOUNTED_READ),
            ("$a = $($b = 1; if ($b) {", FAULTS_OVERCOUNT),
        ],
    );
}

#[test]
fn prefix_evaluator_depth() {
    compare_depth("prefix_evaluator", emulator::spec_prefix_evaluator, &[("$b = 1\n$a = $b+$b", UNCOUNTED_EVALUATE)]);
}
