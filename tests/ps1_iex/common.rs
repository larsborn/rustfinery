//! The shared runner of `tests/scripts_ps1_pass_{iexinline,wildcards,unflatten}.rs`: rows written
//! by `conformance/tools/scripts_ps1_pass_deobcore_common.py` (`src`, `options`, and `changed` +
//! `out`, or `exc` + `msg`, or `err` for a snippet the parser rejects).
//!
//! The generator runs without a meaningful recursion limit, so no frame limit is set here.

use std::fs;
use std::path::Path;

use rustfinery::scripts::base::{Failure, NodeId, TransformerSpec};
use rustfinery::scripts::ps1::analysis::cache::new_cache;
use rustfinery::scripts::ps1::model::{Ps1, Ps1Tree};
use rustfinery::scripts::ps1::options::DeobfuscationOptions;
use rustfinery::scripts::ps1::parser::Parser;
use rustfinery::scripts::ps1::synth::Synthesizer;
use serde_json::{json, Value as Json};

fn rows(name: &str) -> Vec<Json> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core").join(name);
    let text = fs::read_to_string(&path).unwrap_or_else(|_| panic!("{} exists", name));
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

/// What the comparison looks at: `changed` and `out`, or that the run raised.
fn verdict(row: &Json) -> Json {
    if row.get("err").is_some() {
        return json!({"err": true});
    }
    if row.get("exc").is_some() {
        return json!({"exc": true});
    }
    json!({"changed": row["changed"], "out": row["out"]})
}

fn compute(spec: &TransformerSpec<Ps1>, row: &Json) -> Json {
    let source = row["src"].as_str().unwrap();
    let flags: Vec<bool> = row["options"].as_array().unwrap().iter().map(|v| v.as_bool().unwrap()).collect();
    let mut tree = Ps1Tree::new();
    let root = Parser::new(source, &mut tree).parse();
    if tree.take_failure().is_some() {
        return json!({"err": true});
    }
    let Some(root): Option<NodeId> = root else {
        return json!({"err": true});
    };
    let options =
        DeobfuscationOptions { preserve_bare_output: flags[0], trust_eval: flags[1], preserve_environment: flags[2] }.shared();
    let cache = new_cache(&tree, root, Some(options.clone()));
    let mut transformer = (spec.make)();
    transformer.state_mut().models = Some(cache.shared());
    transformer.state_mut().options = Some(options);
    transformer.visit(&mut tree, root);
    if let Some(failure) = tree.take_failure() {
        let message = match failure {
            Failure::Recursion => "RecursionError".to_string(),
            Failure::Error(error) => format!("{error:?}"),
        };
        return json!({"exc": true, "msg": message});
    }
    let changed = transformer.changed();
    let out = Synthesizer::new().convert(&mut tree, root);
    json!({"changed": changed, "out": out})
}

/// Runs every row of `file` (in `conformance/core`) through the pass `spec` makes.
pub fn run(file: &'static str, spec: TransformerSpec<Ps1>) {
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let filter = std::env::var("RF_FILTER").ok();
    let (failures, total) = std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || {
            let rows = rows(file);
            let mut failures = 0;
            let mut total = 0;
            for row in &rows {
                let source = row["src"].as_str().unwrap_or("");
                if let Some(filter) = &filter {
                    if !source.contains(filter.as_str()) {
                        continue;
                    }
                }
                total += 1;
                let expected = verdict(row);
                let got = compute(&spec, row);
                let got_verdict = verdict(&got);
                if expected != got_verdict {
                    failures += 1;
                    if verbose || failures <= 5 {
                        eprintln!(
                            "--- {}: {:?} options {}\n    expected {}\n    got      {}",
                            file,
                            source,
                            row["options"],
                            serde_json::to_string(&row).unwrap(),
                            serde_json::to_string(&got).unwrap(),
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
