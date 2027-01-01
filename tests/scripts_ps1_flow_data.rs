//! A differential test of `refinery.lib.scripts.ps1.analysis.dataflow` (`Ps1VariableFlow`) against
//! `conformance/core/scripts_ps1_flow_data.jsonl`, written by
//! `conformance/tools/scripts_ps1_flow_vectors.py`. Kept apart from `scripts_ps1_flow.rs` because it
//! needs the PowerShell control-flow builder (`src/scripts/ps1/analysis/cfg.rs`).
//!
//! Environment variables: `RF_VERBOSE` prints every difference instead of the first few.
#![cfg(feature = "scripting-ps1")]

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::rc::Rc;

use rustfinery::scripts::base::analysis::cfg::{CfgNode, ControlFlowGraph};
use rustfinery::scripts::base::analysis::cycles::{BodySite, CycleModel};
use rustfinery::scripts::base::NodeId;
use rustfinery::scripts::ps1::analysis::blocks::{build_block_model, Shadowed};
use rustfinery::scripts::ps1::analysis::cfg::build_control_flow_model;
use rustfinery::scripts::ps1::analysis::dataflow::{build_variable_flow, FlowGraphs, ObservedWrite};
use rustfinery::scripts::ps1::analysis::dominance::build_dominance;
use rustfinery::scripts::ps1::analysis::model::build_semantic_model;
use rustfinery::scripts::ps1::model::{Ps1, Ps1Tree};
use rustfinery::scripts::ps1::parser::Parser;
use serde_json::{json, Value as Json};

fn data_row(row: &Json) -> Option<Json> {
    let src = row["src"].as_str().unwrap();
    let mut tree = Ps1Tree::new();
    tree.set_frame_limit(1 << 20, 0);
    let root = Parser::new(src, &mut tree).parse()?;
    if tree.take_failure().is_some() {
        return None;
    }
    let nodes = tree.walk_in_order(root);
    let ids: HashMap<NodeId, usize> = nodes.iter().enumerate().map(|(k, &n)| (n, k)).collect();
    let ix = |n: Option<NodeId>| -> Json {
        match n {
            None => Json::Null,
            Some(n) => json!(ids.get(&n).map(|&k| k as i64).unwrap_or(-1)),
        }
    };
    let semantic = Rc::new(build_semantic_model(&mut tree, root));
    let control = Rc::new(build_control_flow_model(&mut tree, root));
    let blocks = Rc::new(build_block_model(root, Shadowed::new()));
    let dominance = Rc::new(build_dominance(control.clone()));
    let site_blocks = blocks.clone();
    let body_site: BodySite<Ps1> = Rc::new(move |tree: &Ps1Tree, owner: NodeId| site_blocks.body_site(tree, owner));
    let cycles = Rc::new(CycleModel::new(control.clone(), Some(body_site)));
    let flow = build_variable_flow(semantic.clone(), control.clone(), dominance, blocks, cycles, None);
    let tree = &tree;
    let cfg_row = |graph: &ControlFlowGraph, node: CfgNode| -> Json {
        match graph.element(node) {
            Some(e) => ix(Some(e)),
            None => json!(-2),
        }
    };
    let mut variables = Vec::new();
    for &node in &nodes {
        if !matches!(tree.kind(node), Ps1::Variable { .. }) {
            continue;
        }
        let reaching = flow.writes_reaching(tree, node);
        variables.push(json!([
            ix(Some(node)),
            ix(flow.reaching_definition(tree, node)),
            match reaching {
                None => Json::Null,
                Some(list) => Json::Array(list.into_iter().map(|n| ix(Some(n))).collect()),
            },
            flow.written_before(tree, node),
            flow.foreign_write_before(tree, node),
            flow.ambient_value_survives(tree, node),
            flow.positions_on_the_way_out(tree, node)
                .iter()
                .map(|(g, c)| json!([ix(Some(g.owner)), cfg_row(g, *c)]))
                .collect::<Vec<_>>(),
        ]));
    }
    let mut bindings = Vec::new();
    let mut stack = vec![semantic.root_scope];
    while let Some(scope) = stack.pop() {
        let record = semantic.scope(scope);
        for (key, &binding) in &record.bindings {
            bindings.push(json!([ix(Some(record.node)), key, flow.unknowns(tree, binding).value()]));
        }
        stack.extend(record.children.iter().rev().copied());
    }
    let mut keys: Vec<String> = semantic.scope(semantic.root_scope).bindings.keys().cloned().collect();
    keys.push("ofs".to_string());
    keys.push("x".to_string());
    keys.sort();
    keys.dedup();
    let body: Vec<NodeId> = tree.kind(root).body_list().unwrap_or(&[]).to_vec();
    let mut observed = Vec::new();
    for &statement in &body {
        let mut entry = vec![ix(Some(statement))];
        for key in &keys {
            entry.push(match flow.write_observed_at(tree, key, statement) {
                ObservedWrite::Write(n) => ix(Some(n)),
                ObservedWrite::Nothing => json!("NOTHING"),
                ObservedWrite::Unknown => json!("UNKNOWN"),
            });
        }
        entry.push(json!(flow.unattributable_write_may_precede(tree, statement)));
        observed.push(Json::Array(entry));
    }
    let mut graphs: Vec<(i64, Json)> = control
        .flow_graphs()
        .values()
        .map(|g| {
            let owner = ids.get(&g.owner).map(|&k| k as i64).unwrap_or(-1);
            let placed: Vec<Json> = flow.unattributable_writes(tree, g).into_iter().map(|n| cfg_row(g, n)).collect();
            (owner, json!([owner, placed]))
        })
        .collect();
    graphs.sort_by_key(|g| g.0);
    Some(json!({
        "src": src,
        "variables": variables,
        "bindings": bindings,
        "keys": keys,
        "observed": observed,
        "graphs": graphs.into_iter().map(|g| g.1).collect::<Vec<_>>(),
        "flags": [flow.has_unattributable_writes(tree), flow.deferred_unattributable_writes(tree)],
    }))
}

#[test]
fn dataflow() {
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let failures = std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || {
            let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core/scripts_ps1_flow_data.jsonl");
            let text = fs::read_to_string(&path).expect("the vectors exist");
            let rows: Vec<Json> = text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect();
            let mut failures = 0;
            for row in &rows {
                if row.get("err").is_some() {
                    continue;
                }
                let got = data_row(row);
                if got.as_ref() != Some(row) {
                    failures += 1;
                    if verbose || failures <= 5 {
                        for (key, expected) in row.as_object().unwrap() {
                            let found = got.as_ref().and_then(|g| g.get(key));
                            if found != Some(expected) {
                                eprintln!("--- {:?} [{}]\n    expected {}\n    got      {:?}", row["src"], key, expected, found);
                            }
                        }
                    }
                }
            }
            eprintln!("scripts_ps1_flow_data.jsonl: {} of {} rows fail", failures, rows.len());
            failures
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(failures, 0);
}
