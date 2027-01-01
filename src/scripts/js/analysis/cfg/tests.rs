//! Replays `conformance/core/scripts_djs_flow_cfg*.jsonl` (`temp/djs/gen/flow_vectors.py`): the
//! graph of every run owner of many parsed snippets and what the finders of the model answer of
//! every node.

use std::collections::HashMap;

use serde_json::{json, Value as Json};

use super::*;
use crate::scripts::js::keys::testkit::{dec, on_big_stack, parse, rows, Index, Tally};

fn dump_graph(index: &Index, graph: &ControlFlowGraph) -> Json {
    let position: HashMap<CfgNode, usize> = graph.nodes().iter().enumerate().map(|(k, &n)| (n, k)).collect();
    let el = |e: Option<NodeId>| e.map_or(json!(-1), |e| index.at(e));
    let nodes: Vec<Json> = graph
        .nodes()
        .iter()
        .map(|&n| json!([el(graph.element(n)), graph.is_resumption_hub(n) as i32, graph.is_hub_bound(n) as i32]))
        .collect();
    let succ: Vec<Json> = graph.nodes().iter().map(|&n| json!(graph.successors(n).iter().map(|s| position[s]).collect::<Vec<_>>())).collect();
    let pred: Vec<Json> = graph.nodes().iter().map(|&n| json!(graph.predecessors(n).iter().map(|s| position[s]).collect::<Vec<_>>())).collect();
    let kinds: Vec<Json> =
        graph.nodes().iter().map(|&n| json!(graph.successors(n).iter().map(|&s| graph.edge_kind(n, s).bits()).collect::<Vec<_>>())).collect();
    let mut completions: Vec<(i64, Vec<usize>)> = Vec::new();
    let mut spans: Vec<(i64, usize, usize)> = Vec::new();
    let mut node_of: Vec<(i64, usize)> = Vec::new();
    for (k, &element) in index.nodes.iter().enumerate() {
        if let Some(ends) = graph.completion_of(element) {
            completions.push((k as i64, ends.iter().map(|e| position[e]).collect()));
        }
        if let Some(span) = graph.span_of(element) {
            spans.push((k as i64, span.start, span.end));
        }
        if let Some(node) = graph.node_of(element) {
            node_of.push((k as i64, position[&node]));
        }
    }
    completions.sort();
    spans.sort();
    node_of.sort();
    let mut hub_bound: Vec<usize> = graph.nodes().iter().enumerate().filter(|(_, n)| graph.hub_bound().contains(*n)).map(|(k, _)| k).collect();
    hub_bound.sort();
    json!({
        "owner": index.at(graph.owner),
        "nodes": nodes,
        "succ": succ,
        "pred": pred,
        "kinds": kinds,
        "completions": completions.iter().map(|(s, e)| json!([s, e])).collect::<Vec<_>>(),
        "spans": spans.iter().map(|(s, a, b)| json!([s, a, b])).collect::<Vec<_>>(),
        "node_of": node_of.iter().map(|(s, p)| json!([s, p])).collect::<Vec<_>>(),
        "resuming": graph.carries_resumption(),
        "hub_bound": hub_bound,
    })
}

fn cfg_row(tree: &mut JsTree, script: NodeId) -> serde_json::Map<String, Json> {
    let index = Index::new(tree, script);
    let mut row = serde_json::Map::new();
    row.insert("n".into(), json!(index.nodes.len()));
    tree.set_frame_limit(10000, 0);
    let model = build_control_flow_model(tree, script);
    if tree.take_failure().is_some() {
        row.insert("recursion".into(), json!(true));
        return row;
    }
    let t: &JsTree = tree;
    let graphs: Vec<Rc<ControlFlowGraph>> = model.graphs().values().cloned().collect();
    row.insert("graphs".into(), Json::Array(graphs.iter().map(|g| dump_graph(&index, g)).collect()));
    let gpos = |g: &Rc<ControlFlowGraph>| graphs.iter().position(|x| Rc::ptr_eq(x, g)).unwrap();
    let npos = |g: &ControlFlowGraph, c: CfgNode| g.nodes().iter().position(|&x| x == c).unwrap();
    let (mut located, mut node_of, mut run_of, mut around, mut part) = (vec![], vec![], vec![], vec![], vec![]);
    for (i, &n) in index.nodes.iter().enumerate() {
        if let Some((g, c)) = model.locate(t, n) {
            located.push(json!([i, gpos(&g), npos(&g, c)]));
        }
        if let Some(c) = model.node_of(t, n) {
            let g = model.graph_of_node(c).unwrap();
            node_of.push(json!([i, gpos(&g), npos(&g, c)]));
        }
        run_of.push(index.at(model.run_of(t, n)));
        if t.kind(n).is_statement() {
            let g = model.graph_around(t, n);
            around.push(json!([i, g.map(|g| gpos(&g))]));
        }
    }
    for (k, g) in graphs.iter().enumerate() {
        for &c in g.nodes() {
            if let Some(element) = g.element(c) {
                let p = evaluated_part(t, g, element);
                if p != element {
                    part.push(json!([k, index.at(element), index.at(p)]));
                }
            }
        }
    }
    row.insert("located".into(), json!(located));
    row.insert("node_of".into(), json!(node_of));
    row.insert("run_of".into(), json!(run_of));
    row.insert("around".into(), json!(around));
    row.insert("part".into(), json!(part));
    row
}

#[test]
fn cfg_vectors() {
    on_big_stack(|| {
        let mut tally = Tally::new("scripts_djs_flow_cfg");
        for row in rows("scripts_djs_flow_cfg") {
            let src = dec(&row["src"]);
            let Some((mut tree, script)) = parse(&src) else {
                tally.total += 1;
                tally.fail("parse", &row["src"], &json!("parsed"), &json!(null));
                continue;
            };
            let got = cfg_row(&mut tree, script);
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
