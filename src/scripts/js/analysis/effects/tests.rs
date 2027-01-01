//! Replays `conformance/core/scripts_djs_effects_*.jsonl` (`temp/djs/gen/effects_vectors.py`):
//! what the model-free functions of `effects`, `summaries` and `tampering` answer of every node of
//! many parsed snippets, and (ignored until a semantic model can be built in Rust end to end) what
//! the models a `ModelCache` serves answer.

use std::collections::HashSet;

use serde_json::{json, Map, Value as Json};

use super::*;
use crate::scripts::js::analysis::cache::ModelCache;
use crate::scripts::js::analysis::summaries::{kind_of, runs_of_unit, EffectSummary};
use crate::scripts::js::analysis::tampering::{denotes_function_constructor, key_is_known, spells_constructor, IntrinsicQuestion};
use crate::scripts::js::keys::testkit::{self, dec, Index, Tally};
use crate::scripts::js::keys::unheld;

fn put(out: &mut Map<String, Json>, key: &str, value: Json) {
    let empty = match &value {
        Json::Null => true,
        Json::Bool(b) => !b,
        Json::Array(a) => a.is_empty(),
        Json::Object(o) => o.is_empty(),
        _ => false,
    };
    if !empty {
        out.insert(key.to_string(), value);
    }
}

fn tri(value: Option<bool>) -> Json {
    match value {
        None => json!("none"),
        Some(b) => json!(b),
    }
}

fn free_answers(tree: &mut JsTree, index: &Index, n: NodeId) -> Map<String, Json> {
    let mut out = Map::new();
    let assumptions = unheld();
    if tree.kind(n).is_expression() {
        let leaves: Vec<Json> = value_leaves(tree, Some(n)).into_iter().map(|leaf| index.opt(leaf).as_i64().map_or(json!(-1), |k| json!(k))).collect();
        put(&mut out, "leaves", json!(leaves));
        put(&mut out, "prim", json!(is_a_primitive_by_its_form(tree, Some(n))));
        put(&mut out, "conv", json!(may_convert_an_object(tree, n, &mut None)));
        put(&mut out, "noobj", json!(value_cannot_be_an_object(tree, Some(n), &mut None)));
        let mut scan = SideEffectScan::new(&assumptions);
        put(&mut out, "sef", json!(scan.free(tree, n, false)));
        let defunct: HashSet<String> = ["f", "x"].iter().map(|s| s.to_string()).collect();
        let mut scan = SideEffectScan::new(&assumptions);
        scan.defunct = Some(&defunct);
        put(&mut out, "sefd", json!(scan.free(tree, n, true)));
        let mut scan = SideEffectScan::new(&assumptions);
        scan.coercions_may_write = true;
        put(&mut out, "sefc", json!(scan.free(tree, n, false)));
    }
    if matches!(tree.kind(n), Js::BinaryExpression { .. }) {
        put(&mut out, "cmpnull", json!(comparison_with_null(tree, n)));
    }
    let runs = runs_of_unit(tree, n, None);
    put(&mut out, "runs", json!([index.at(runs.own), runs.around.map_or(json!(-1), |a| index.at(a))]));
    put(&mut out, "kind", json!(kind_of(tree, n).0));
    if matches!(tree.kind(n), Js::MemberExpression { .. }) {
        put(&mut out, "known", json!(key_is_known(tree, n)));
        put(&mut out, "ctor", json!(spells_constructor(tree, n)));
        let mut question = IntrinsicQuestion::default();
        let verdict = denotes_function_constructor(tree, n, &mut question, None, &assumptions);
        put(&mut out, "dfc", tri(verdict));
    }
    out
}

#[test]
fn model_free_functions() {
    testkit::on_big_stack(|| {
        let mut tally = Tally::new("effects/free");
        for row in testkit::rows("scripts_djs_effects") {
            let Some(free) = row.get("free") else { continue };
            let src = dec(&row["src"]);
            let Some((mut tree, root)) = testkit::parse(&src) else {
                tally.fail("parse", &row["src"], &json!("parsed"), &json!("refused"));
                continue;
            };
            tree.set_frame_limit(10000, 40);
            let index = Index::new(&tree, root);
            let expected: std::collections::HashMap<u64, &Json> = free.as_array().unwrap().iter().map(|item| (item[0].as_u64().unwrap(), &item[1])).collect();
            for (k, &n) in index.nodes.clone().iter().enumerate() {
                let got = Json::Object(free_answers(&mut tree, &index, n));
                let want = expected.get(&(k as u64)).map_or(json!({}), |v| (*v).clone());
                tally.total += 1;
                tally.check("free", &json!([row["src"], k]), &want, &got);
            }
        }
        tally.finish();
    });
}

fn binding_name(tree: &JsTree, index: &Index, model: &crate::scripts::js::analysis::model::SemanticModel, binding: BindingId) -> String {
    let _ = tree;
    let held = &model.arena[binding];
    let at = held.declarations.first().map_or(json!(-1), |d| index.at(*d));
    format!("{}@{}", held.name, at)
}

fn summary_out(tree: &JsTree, index: &Index, model: &crate::scripts::js::analysis::model::SemanticModel, summary: &EffectSummary) -> Json {
    let mut out = Map::new();
    put(&mut out, "writes_global", json!(summary.writes_global));
    put(&mut out, "throws", json!(summary.throws));
    put(&mut out, "calls_unknown", json!(summary.calls_unknown));
    put(&mut out, "mutates_returned_local", json!(summary.mutates_returned_local));
    put(&mut out, "wraps_return", json!(summary.wraps_return));
    put(&mut out, "calls_through_a_global_name", json!(summary.calls_through_a_global_name));
    for (name, set) in [("captured_writes", &summary.captured_writes), ("written_bindings", &summary.written_bindings), ("dead_zone_reads", &summary.dead_zone_reads)] {
        let mut names: Vec<String> = set.iter().map(|b| binding_name(tree, index, model, *b)).collect();
        names.sort();
        put(&mut out, name, json!(names));
    }
    Json::Object(out)
}

fn answered(tree: &mut JsTree, value: crate::error::Result<bool>) -> Json {
    match value {
        Ok(b) => json!(b),
        Err(_) => {
            tree.take_failure();
            json!({"error": "error"})
        }
    }
}

/// What `model_answers` of the generator records, of the nodes `alive` (every node where `None`).
fn model_answers(tree: &mut JsTree, index: &Index, cache: &mut ModelCache, alive: Option<&HashSet<NodeId>>) -> Json {
    let effects = match cache.effects(tree) {
        Ok(effects) => effects,
        Err(_) => return json!("error"),
    };
    let model = cache.model(tree).unwrap();
    let mut got = Map::new();
    got.insert("pristine".into(), json!(crate::scripts::js::analysis::summaries::intrinsics_pristine(tree, &model.borrow())));
    let installs = crate::scripts::js::analysis::summaries::global_installs(tree, &mut model.borrow_mut());
    got.insert("installs".into(), json!([installs.pristine, installs.keys.map(|k| k.into_iter().collect::<Vec<_>>())]));
    let functions = effects.state().functions.clone();
    let runs: Vec<Json> = functions.iter().map(|run| json!([index.at(*run), summary_out(tree, index, &model.borrow(), &effects.summary_of(*run))])).collect();
    got.insert("runs".into(), json!(runs));
    let mut nodes = Vec::new();
    for (k, &n) in index.nodes.clone().iter().enumerate() {
        if alive.is_some_and(|alive| !alive.contains(&n)) {
            continue;
        }
        let mut out = Map::new();
        let kind = tree.kind(n).clone();
        if matches!(kind, Js::CallExpression { .. } | Js::NewExpression { .. }) {
            put(&mut out, "pure", json!(effects.is_pure_call(tree, n)));
            put(&mut out, "pured", json!(effects.is_pure_call_discarded(tree, n)));
            let established = cache.call_established(tree, n);
            put(&mut out, "established", answered(tree, established));
            let intact = cache.builtins_intact_at(tree, n);
            put(&mut out, "intact", answered(tree, intact));
            if matches!(kind, Js::CallExpression { .. }) {
                put(&mut out, "foldable", json!(effects.call_is_foldable(tree, n, None, None)));
            }
        }
        if let Js::ExpressionStatement { expression: Some(e), .. } = kind {
            put(&mut out, "free", json!(effects.is_side_effect_free(tree, e, None, None, None, false, false, None, false)));
            put(&mut out, "freet", json!(effects.is_side_effect_free(tree, e, None, None, None, true, true, None, false)));
            put(&mut out, "noconv", json!(effects.converts_no_object(tree, e)));
        }
        if matches!(kind, Js::Identifier { .. }) {
            put(&mut out, "noobj", json!(effects.holds_no_object(tree, n)));
            let established = cache.read_established(tree, n);
            put(&mut out, "read_est", answered(tree, established));
        }
        if kind.is_function() {
            put(&mut out, "summarized", json!(effects.summarizes(n)));
        }
        if !out.is_empty() {
            nodes.push(json!([k, Json::Object(out)]));
        }
    }
    got.insert("nodes".into(), json!(nodes));
    Json::Object(got)
}

#[test]
fn models_of_the_cache() {
    testkit::on_big_stack(|| {
        let mut tally = Tally::new("effects/model");
        for row in testkit::rows("scripts_djs_effects") {
            let (expected, edited) = match (row.get("model"), row.get("edited")) {
                (Some(expected), _) => (expected, false),
                (None, Some(expected)) => (expected, true),
                _ => continue,
            };
            if expected.get("error").is_some() {
                continue;
            }
            let src = dec(&row["src"]);
            let Some((mut tree, root)) = testkit::parse(&src) else { continue };
            tree.set_frame_limit(10000, 40);
            let index = Index::new(&tree, root);
            let mut cache = ModelCache::new(&tree, root, None, None, None, None);
            let got = if edited {
                let ready = cache.effects(&mut tree).is_ok() && cache.tampering(&mut tree).is_ok();
                let first = match tree.kind(root) {
                    Js::Script { body, .. } => body.first().copied(),
                    _ => None,
                };
                match (ready, first) {
                    (true, Some(first)) => {
                        tree.remove_from_parent(first);
                        let alive: HashSet<NodeId> = tree.walk(root).into_iter().collect();
                        model_answers(&mut tree, &index, &mut cache, Some(&alive))
                    }
                    _ => json!("error"),
                }
            } else {
                model_answers(&mut tree, &index, &mut cache, None)
            };
            tally.total += 1;
            tally.check(if edited { "edited" } else { "model" }, &row["src"], expected, &got);
        }
        tally.finish();
    });
}
