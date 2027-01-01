//! Replays `conformance/core/scripts_djs_flow_models.jsonl` (`temp/djs/gen/flow_vectors.py
//! models`): what the flow models of W3c (dominance, liveness, definite assignment, reaching,
//! foreign code, localization) answer over the models a `ModelCache` serves for many snippets.
//! Every model query runs on the Rust models a `ModelCache` serves.

use std::collections::HashMap;

use serde_json::{json, Value as Json};

use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::cache::ModelCache;
use crate::scripts::js::analysis::foreign::may_run_code_it_does_not_hold;
use crate::scripts::js::analysis::localization::localization_target;
use crate::scripts::js::analysis::model::{BindingId, ScopeId};
use crate::scripts::js::keys::testkit::{dec, enc, on_big_stack, parse, rows, Index, Tally};
use crate::scripts::js::model::{Js, JsTree};

fn models_row(tree: &mut JsTree, script: NodeId) -> serde_json::Map<String, Json> {
    let index = Index::new(tree, script);
    let ix = |n: Option<NodeId>| n.map_or(json!(-1), |n| index.at(n));
    let mut row = serde_json::Map::new();
    row.insert("n".into(), json!(index.nodes.len()));
    tree.set_frame_limit(10000, 0);
    let mut cache = ModelCache::new(tree, script, None, None, None, None);
    let model = cache.model(tree).expect("the model");
    let dominance = cache.dominance(tree).expect("the dominance");
    let liveness = cache.liveness(tree).expect("the liveness");
    let assignment = cache.assignment(tree).expect("the assignment");
    let reaching = cache.reaching(tree).expect("the reaching");
    let flow = cache.control_flow(tree).expect("the graphs");
    let (bindings, root_scope) = {
        let m = model.borrow();
        let mut bindings: Vec<BindingId> = Vec::new();
        fn collect(m: &crate::scripts::js::analysis::model::SemanticModel, scope: ScopeId, out: &mut Vec<BindingId>) {
            for &b in m.arena[scope].bindings.values() {
                if !out.contains(&b) {
                    out.push(b);
                }
            }
            for &child in &m.arena[scope].children {
                collect(m, child, out);
            }
        }
        collect(&m, m.root_scope, &mut bindings);
        (bindings, m.root_scope)
    };
    let bpos: HashMap<BindingId, usize> = bindings.iter().enumerate().map(|(k, &b)| (b, k)).collect();
    let bx = |b: Option<BindingId>| b.map_or(Json::Null, |b| bpos.get(&b).map_or(json!(-2), |&k| json!(k)));
    {
        let m = model.borrow();
        row.insert(
            "bindings".into(),
            Json::Array(bindings.iter().map(|&b| json!([enc(&m.arena[b].name), index.at(m.arena[m.arena[b].scope].node), m.arena[b].kind.value()])).collect()),
        );
    }
    let mut refs: Vec<(usize, NodeId, BindingId)> = Vec::new();
    for (i, &n) in index.nodes.iter().enumerate() {
        if matches!(tree.kind(n), Js::Identifier { .. }) {
            let m = model.borrow();
            if m.is_reference(tree, n) {
                if let Some(b) = m.resolve(tree, n) {
                    refs.push((i, n, b));
                }
            }
        }
    }
    refs.truncate(400);
    let stores_of = |tree: &JsTree, b: BindingId| {
        let m = model.borrow();
        m.arena[b].store_sites(tree, &m.arena)
    };
    let mut dom = vec![];
    for &(i, n, b) in &refs {
        let t: &JsTree = tree;
        let stores: Vec<NodeId> = stores_of(t, b).into_iter().take(4).collect();
        let declared = !model.borrow().arena[b].declarations.is_empty();
        dom.push(json!([
            i,
            bx(Some(b)),
            stores.iter().map(|&s| index.at(s)).collect::<Vec<_>>(),
            stores.iter().map(|&s| dominance.runs_before(t, s, n) as i32).collect::<Vec<_>>(),
            stores.iter().map(|&s| dominance.completes_before(t, s, n) as i32).collect::<Vec<_>>(),
            if declared { json!(dominance.past_dead_zone(t, b, n) as i32) } else { Json::Null },
            dominance.binding_established_before(t, Some(b), n) as i32,
            index.at(dominance.activation_of(t, n)),
            dominance.lifted_activations(t, n).iter().map(|&o| index.at(o)).collect::<Vec<_>>(),
        ]));
    }
    row.insert("dom".into(), json!(dom));
    let functions: Vec<usize> = index.nodes.iter().enumerate().filter(|(_, &n)| tree.kind(n).is_function()).map(|(i, _)| i).collect();
    let stmts: Vec<usize> = index
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, &n)| tree.kind(n).is_statement() && !matches!(tree.kind(n), Js::Script { .. }))
        .map(|(i, _)| i)
        .take(12)
        .collect();
    let mut rbf = vec![];
    for &d in &stmts {
        for &f in functions.iter().take(6) {
            let t: &JsTree = tree;
            let (dn, fnode) = (index.nodes[d], index.nodes[f]);
            rbf.push(json!([d, f, dominance.runs_before_function(t, dn, fnode) as i32, dominance.runs_before_every_invocation(t, dn, fnode) as i32]));
        }
    }
    row.insert("rbf".into(), json!(rbf));
    let mut live = vec![];
    for graph in flow.graphs().values() {
        for (k, &c) in graph.nodes().iter().enumerate() {
            let mut li: Vec<i64> = liveness.live_in(tree, c).iter().map(|b| bpos.get(b).map_or(-2, |&k| k as i64)).collect();
            let mut lo: Vec<i64> = liveness.live_out(tree, c).iter().map(|b| bpos.get(b).map_or(-2, |&k| k as i64)).collect();
            li.sort();
            lo.sort();
            if !li.is_empty() || !lo.is_empty() {
                live.push(json!([index.at(graph.owner), k, li, lo]));
            }
        }
    }
    row.insert("live".into(), json!(live));
    row.insert("dead".into(), json!(liveness.dead_stores(tree).iter().map(|&n| index.at(n)).collect::<Vec<_>>()));
    let mut entry = vec![];
    for &b in bindings.iter().take(20) {
        for &f in functions.iter().take(6) {
            entry.push(json!([bx(Some(b)), f, liveness.is_dead_on_entry(tree, b, index.nodes[f]) as i32]));
        }
    }
    row.insert("entry".into(), json!(entry));
    row.insert("pseudo".into(), json!(bindings.iter().map(|&b| json!([bx(Some(b)), ix(liveness.pseudo_local_owner(tree, b))])).collect::<Vec<_>>()));
    row.insert(
        "assigned".into(),
        json!(refs.iter().map(|&(i, n, b)| json!([i, assignment.definitely_assigned_at(tree, Some(b), n) as i32])).collect::<Vec<_>>()),
    );
    let mut reach = vec![];
    for &(i, n, b) in &refs {
        let t: &JsTree = tree;
        let stores: Vec<NodeId> = stores_of(t, b).into_iter().take(3).collect();
        reach.push(json!([i, ix(reaching.reaching_store(t, b, n)), stores.iter().map(|&s| reaching.value_preserved(t, b, s, n) as i32).collect::<Vec<_>>()]));
    }
    row.insert("reach".into(), json!(reach));
    let mut foreign = vec![];
    for &b in bindings.iter().take(20) {
        for &f in functions.iter().take(6) {
            let kills = reaching.foreign_kills(tree, b, index.nodes[f]);
            foreign.push(json!([bx(Some(b)), f, kills.map_or(Json::Null, |k| json!(k.iter().map(|&x| index.at(x)).collect::<Vec<_>>()))]));
        }
    }
    row.insert("foreign".into(), json!(foreign));
    let code = {
        let m = model.borrow();
        may_run_code_it_does_not_hold(tree, &m, Some(&dominance))
    };
    row.insert("code".into(), json!(code as i32));
    let mut local = vec![];
    for &b in &bindings {
        if model.borrow().arena[b].scope == root_scope {
            local.push(json!([bx(Some(b)), ix(localization_target(tree, &liveness, &reaching, b))]));
        }
    }
    row.insert("local".into(), json!(local));
    row
}

#[test]
fn models_vectors() {
    on_big_stack(|| {
        let mut tally = Tally::new("scripts_djs_flow_models");
        for row in rows("scripts_djs_flow_models") {
            if row.get("error").is_some() {
                continue;
            }
            let src = dec(&row["src"]);
            let Some((mut tree, script)) = parse(&src) else {
                tally.total += 1;
                tally.fail("parse", &row["src"], &json!("parsed"), &json!(null));
                continue;
            };
            let got = models_row(&mut tree, script);
            for (key, expected) in row.as_object().unwrap() {
                if key == "src" {
                    continue;
                }
                tally.total += 1;
                tally.check(key, &row["src"], expected, got.get(key).unwrap_or(&Json::Null));
            }
        }
        tally.finish();
    });
}
