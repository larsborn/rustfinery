//! Replays `conformance/core/scripts_djs_intrinsics_*.jsonl` (`temp/djs/gen/intrinsics_vectors.py`).

use serde_json::{json, Map, Value as Json};

use super::*;
use crate::scripts::js::keys::testkit::{dec, on_big_stack, parse, rows, Index, Tally};

fn sorted(names: &Names) -> Json {
    let mut out: Vec<&String> = names.iter().collect();
    out.sort_by(|a, b| crate::scripts::base::pystr::compare(a, b));
    json!(out)
}

fn assumed_out(index: &Index, assumed: &KeyAssumptions) -> Json {
    let items: Vec<Json> = assumed
        .items()
        .into_iter()
        .map(|(k, v)| json!([index.at(k), v.map(|v| sorted(&v))]))
        .collect();
    json!(items)
}

fn put(out: &mut Map<String, Json>, key: &str, value: Json) {
    let empty = match &value {
        Json::Null => true,
        Json::Bool(b) => !*b,
        Json::Array(a) => a.is_empty(),
        Json::Object(o) => o.is_empty(),
        _ => false,
    };
    if !empty {
        out.insert(key.to_string(), value);
    }
}

fn node_answers(tree: &JsTree, index: &Index, node: NodeId) -> Json {
    let mut out = Map::new();
    let list = |nodes: Vec<NodeId>| json!(nodes.into_iter().map(|n| index.at(n)).collect::<Vec<_>>());
    put(&mut out, "dl", list(denoting_leaves(tree, Some(node), None)));
    put(&mut out, "dr", list(denoted_roots(tree, Some(node), None)));
    put(&mut out, "lo", json!(literal_owner(tree, Some(node))));
    put(&mut out, "ls", sorted(&literal_owners(tree, Some(node))));
    let a = KeyAssumptions::default();
    put(&mut out, "so", sorted(&spelled_owners(tree, node, &a)));
    put(&mut out, "soa", assumed_out(index, &a));
    let a = KeyAssumptions::default();
    put(&mut out, "osa", sorted(&owners_spelled_at(tree, node, &a)));
    put(&mut out, "osaa", assumed_out(index, &a));
    let target = write_target(tree, node);
    put(&mut out, "wt", index.opt(target));
    put(&mut out, "wm", list(written_members(tree, target)));
    put(&mut out, "fv", index.opt(forwarded_value(tree, node)));
    put(&mut out, "rt", index.opt(rebinding_target(tree, node)));
    put(&mut out, "wth", json!(written_through(tree, node)));
    let a = KeyAssumptions::default();
    put(&mut out, "lts", json!(leads_to_the_surface(tree, Some(node), &a)));
    put(&mut out, "ltsa", assumed_out(index, &a));
    let a = KeyAssumptions::default();
    put(&mut out, "mwt", index.opt(member_written_through(tree, node, &a)));
    put(&mut out, "mwta", assumed_out(index, &a));
    put(&mut out, "cv", json!(computes_its_value(tree, node)));
    match tree.kind(node) {
        Js::MemberExpression { .. } => {
            put(&mut out, "mcf", index.opt(member_chain_foot(tree, node)));
            put(&mut out, "im", json!(index.at(innermost_member(tree, node))));
            put(&mut out, "mcr", list(member_chain_roots(tree, Some(node))));
            put(&mut out, "iaw", json!(invokes_a_write(tree, node)));
            put(&mut out, "ris", json!(reaches_intrinsic_surface(tree, node)));
        }
        Js::Identifier { .. } => {
            put(&mut out, "nmp", json!(names_a_member_property(tree, node)));
            put(&mut out, "dub", json!(destructured_under_a_builtin_key(tree, node)));
        }
        _ => {}
    }
    Json::Object(out)
}

fn constants() -> Json {
    let mut owners: Vec<(&str, &str)> = PROTOTYPE_OWNERS.to_vec();
    owners.sort();
    let mut kinds: Vec<&str> = INDEXED_KINDS.kinds().into_iter().map(|k| k.value()).collect();
    kinds.sort();
    json!({
        "SPECIES_KEYS": sorted(&SPECIES_KEYS),
        "KEYED_WRITE_ROOTS": sorted(&KEYED_WRITE_ROOTS),
        "STORED_ROOTS": sorted(&STORED_ROOTS),
        "ESCAPE_RECORDED_ROOTS": sorted(&ESCAPE_RECORDED_ROOTS),
        "ESCAPE_WATCHED_ROOTS": sorted(&ESCAPE_WATCHED_ROOTS),
        "KEY_RECORDED_ROOTS": sorted(&KEY_RECORDED_ROOTS),
        "WRITING_METHODS": sorted(&WRITING_METHODS),
        "SURFACE_KEYS": sorted(&SURFACE_KEYS),
        "PROTOTYPE_OWNERS": owners.into_iter().map(|(t, o)| json!([t, o])).collect::<Vec<_>>(),
        "INDEXED_KINDS": kinds,
    })
}

/// The tree-only helpers over every node of every snippet, and the registries.
#[test]
fn tree_helpers_agree_with_the_reference() {
    on_big_stack(|| {
        let mut tally = Tally::new("intrinsics");
        for row in rows("scripts_djs_intrinsics") {
            if let Some(expected) = row.get("constants") {
                tally.total += 1;
                tally.check("constants", &json!("constants"), expected, &constants());
                continue;
            }
            let Some(nodes) = row.get("nodes") else { continue };
            let src = dec(&row["src"]);
            let Some((tree, root)) = parse(&src) else {
                tally.total += 1;
                tally.fail("parse", &row["src"], &json!("parsed"), &json!("refused"));
                continue;
            };
            let index = Index::new(&tree, root);
            let mut expected: std::collections::HashMap<u64, &Json> = std::collections::HashMap::new();
            for entry in nodes.as_array().unwrap() {
                expected.insert(entry[0].as_u64().unwrap(), &entry[1]);
            }
            let empty = json!({});
            for (k, &node) in index.nodes.iter().enumerate() {
                tally.total += 1;
                let want = expected.get(&(k as u64)).copied().unwrap_or(&empty);
                let got = node_answers(&tree, &index, node);
                if *want != got {
                    // name the first differing answer
                    let mut keys: Vec<String> = want.as_object().unwrap().keys().cloned().collect();
                    keys.extend(got.as_object().unwrap().keys().cloned());
                    keys.sort();
                    keys.dedup();
                    let part = keys.into_iter().find(|key| want.get(key) != got.get(key)).unwrap_or_default();
                    tally.fail(&part, &json!({"src": row["src"], "node": k}), want, &got);
                }
            }
        }
        assert!(tally.total > 1000, "too few vectors: {}", tally.total);
        tally.finish();
    });
}

/// The scan over a built semantic model.
#[test]
fn scan_over_the_model_agrees_with_the_reference() {
    on_big_stack(|| {
        use crate::scripts::js::analysis::assembly::build_semantic_model;
        use crate::scripts::js::analysis::environment::{FileKind, HostEnvironment};
        use crate::scripts::js::analysis::records::{build_records, every_binding, BindingRecords};
        let mut tally = Tally::new("intrinsics model");
        for row in rows("scripts_djs_intrinsics") {
            let Some(expected) = row.get("model") else { continue };
            let src = dec(&row["src"]);
            let Some((mut tree, root)) = parse(&src) else { continue };
            tally.total += 1;
            let model = build_semantic_model(&mut tree, root, HostEnvironment::Universal, false, FileKind::Script, true, &[]);
            if tree.failed() {
                tally.fail("build", &row["src"], expected, &json!({"error": "failed"}));
                continue;
            }
            let records = BindingRecords::new(Rc::new(RefCell::new(build_records(&tree, &model))));
            let writes = build_intrinsic_writes(&mut tree, &model, Some(records.clone()));
            let keys_out = |keys: Vec<(String, Option<Vec<String>>)>| -> Json {
                let mut keys = keys;
                keys.sort_by(|a, b| crate::scripts::base::pystr::compare(&a.0, &b.0));
                let mut map = Map::new();
                for (k, v) in keys {
                    map.insert(k, v.map_or(Json::Null, |mut v| {
                        v.sort_by(|a, b| crate::scripts::base::pystr::compare(a, b));
                        json!(v)
                    }));
                }
                Json::Object(map)
            };
            let keys = keys_out(writes.keys.iter().map(|(k, v)| (k.clone(), v.as_ref().map(|v| v.iter().cloned().collect()))).collect());
            let stored = keys_out(
                writes
                    .stored
                    .iter()
                    .map(|(k, v)| {
                        let texts = v.as_ref().map(|v| {
                            v.iter()
                                .map(|x| match x {
                                    KeySpelling::Text(t) => t.clone(),
                                    KeySpelling::Node(_) => "<node>".to_string(),
                                })
                                .collect()
                        });
                        (k.clone(), texts)
                    })
                    .collect(),
            );
            let bindings: Vec<Json> = every_binding(&model)
                .into_iter()
                .map(|b| json!([model.arena[b].name, sorted(&records.names_of(b)), records.may_hold_unattributed(b)]))
                .collect();
            let got = json!({
                "names": sorted(&writes.names),
                "keys": keys,
                "stored": stored,
                "placed": sorted(&writes.placed),
                "ownerless": sorted(&writes.ownerless),
                "followable": writes.followable,
                "bindings": bindings,
            });
            tally.check("model", &row["src"], expected, &got);
        }
        tally.finish();
    });
}
