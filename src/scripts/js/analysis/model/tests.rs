//! Replays `conformance/core/scripts_djs_model_free*.jsonl` and `scripts_djs_model_helpers.jsonl`
//! (`temp/djs/gen/model_vectors.py`): the module-level functions of `analysis.model` over every
//! node of many parsed snippets, and scripted runs of the helper classes that need no model.

use std::collections::{HashMap, HashSet};

use serde_json::{json, Value as Json};

use super::*;
use crate::scripts::base::units::covering_unit;
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::environment::FileKind;
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::keys::testkit::{self, dec, enc, Index, Tally};
use crate::scripts::js::keys::{unheld, KeyAssumptions};
use crate::scripts::js::model::{Js, JsTree};

/// Names sorted as Python sorts strings, each written whole.
fn names_out<'a>(names: impl IntoIterator<Item = &'a String>) -> Json {
    Json::Array(crate::scripts::js::keys::sorted_names(names).iter().map(|s| enc(s)).collect())
}

type Pred = Box<dyn Fn(&JsTree, NodeId) -> bool>;
type NodeFn = Box<dyn Fn(&JsTree, NodeId) -> Option<NodeId>>;

fn any(_: &JsTree, _: NodeId) -> bool {
    true
}

fn is_identifier(tree: &JsTree, n: NodeId) -> bool {
    matches!(tree.kind(n), Js::Identifier { .. })
}

fn is_member(tree: &JsTree, n: NodeId) -> bool {
    matches!(tree.kind(n), Js::MemberExpression { .. })
}

fn is_call(tree: &JsTree, n: NodeId) -> bool {
    matches!(tree.kind(n), Js::CallExpression { .. })
}

fn is_class(tree: &JsTree, n: NodeId) -> bool {
    tree.kind(n).is_class()
}

fn is_function(tree: &JsTree, n: NodeId) -> bool {
    tree.kind(n).is_function()
}

fn is_function_declaration(tree: &JsTree, n: NodeId) -> bool {
    matches!(tree.kind(n), Js::FunctionDeclaration { .. })
}

fn predicates(assumptions: &'static KeyAssumptions) -> Vec<(&'static str, fn(&JsTree, NodeId) -> bool, Pred)> {
    let a = assumptions;
    vec![
        ("unread", any, Box::new(is_unread_source)),
        ("tolerates", any, Box::new(tolerates_unresolvable)),
        ("invoked", any, Box::new(is_invocation_target)),
        ("applied", any, Box::new(is_constructed_or_invoked)),
        ("mwrite", any, Box::new(is_member_write_target)),
        ("bsite", is_identifier, Box::new(is_binding_site)),
        ("simple", any, Box::new(is_simple_assignment_target)),
        ("plain", any, Box::new(is_plain_store_target)),
        ("verdict", any, Box::new(read_forwards_no_alias)),
        ("tested", any, Box::new(|t, n| read_is_only_tested(t, n, true))),
        ("tested_strict", any, Box::new(|t, n| read_is_only_tested(t, n, false))),
        ("ctor_harmless", any, Box::new(constructor_read_is_harmless)),
        ("ctor_escape", any, Box::new(lets_a_constructor_escape)),
        ("trusted_root", any, Box::new(writes_a_trusted_root)),
        ("var_home", any, Box::new(is_a_var_home)),
        ("hoists", any, Box::new(hoists_its_functions)),
        ("module_run", any, Box::new(lets_another_module_run)),
        ("script_this", any, Box::new(is_the_this_of_a_script)),
        ("own_args", any, Box::new(references_own_arguments)),
        ("args_name_fn", any, Box::new(arguments_name_their_function)),
        ("new_target", any, Box::new(references_new_target)),
        ("observes_aliasing", any, Box::new(observes_arguments_aliasing)),
        ("global_base", any, Box::new(|t, n| is_global_object_base(t, Some(n)))),
        ("may_global_base", any, Box::new(|t, n| may_be_global_object_base(t, Some(n)))),
        ("named_global_base", any, Box::new(|t, n| is_a_named_global_object_base(t, Some(n)))),
        ("spelled_global", any, Box::new(|t, n| may_be_spelled_as_the_global_object(t, Some(n)))),
        ("direct_eval", any, Box::new(is_direct_eval_call)),
        ("delete_operand", any, Box::new(is_delete_operand)),
        ("ctor_no_code", any, Box::new(|t, n| constructor_builds_no_code(t, Some(n)))),
        ("fn_proto", any, Box::new(function_reaches_its_prototype)),
        ("proto_escapes", is_member, Box::new(prototype_surface_escapes)),
        ("code_spot", is_member, Box::new(builds_code_on_the_spot)),
        ("exports_test", any, Box::new(tests_or_replaces_the_exports)),
        ("alias_access", any, Box::new(is_global_alias_access)),
        ("loop_head", |t, n| matches!(t.kind(n), Js::VariableDeclarator { .. }), Box::new(loop_head_assigns)),
        ("no_store", any, Box::new(declares_without_storing)),
        ("strict", any, Box::new(strict_at)),
        ("outside_fn", any, Box::new(outside_every_function)),
        ("in_literal", any, Box::new(written_in_a_literal)),
        ("mapped_sloppy", any, Box::new(|t, n| has_mapped_arguments(t, n, false))),
        ("mapped_strict", any, Box::new(|t, n| has_mapped_arguments(t, n, true))),
        ("unnamed_class", is_class, Box::new(constructed_without_its_name)),
        ("index_key", is_member, Box::new(names_an_index)),
        ("dispatch", is_member, Box::new(move |t, n| member_reaches_dispatch_surface(t, n, a))),
        ("unseen", any, Box::new(move |t, n| constructs_unseen(t, n, a))),
        ("installer", any, Box::new(move |t, n| destructures_an_installer(t, n, a))),
        ("reflective", is_member, Box::new(move |t, n| is_reflective_member(t, n, a, &[]))),
        ("reflective_trusted", is_member, Box::new(move |t, n| is_reflective_member(t, n, a, &["Function", "constructor"]))),
        ("string_timer", is_call, Box::new(move |t, n| is_string_timer(t, n, a, false))),
        ("string_timer_text", is_call, Box::new(move |t, n| is_string_timer(t, n, a, true))),
        (
            "args_alias",
            is_function,
            Box::new(|t, n| {
                let params: Vec<Option<NodeId>> = t.kind(n).function_params().unwrap().iter().map(|p| Some(*p)).collect();
                aliases_arguments(t, &params, false)
            }),
        ),
        ("use", is_identifier, Box::new(is_use_position)),
        ("binds_unread", any, Box::new(|t, n| pattern_binds_unread_names(t, Some(n)))),
    ]
}

fn node_functions() -> Vec<(&'static str, fn(&JsTree, NodeId) -> bool, NodeFn)> {
    vec![
        ("enc_op", any, Box::new(enclosing_operator)),
        ("list_holding", any, Box::new(statement_list_holding)),
        ("under_export", |t, n| t.kind(n).is_statement(), Box::new(|t, n| declaration_under_export(t, Some(n)))),
        ("enc_fn", any, Box::new(enclosing_function)),
        ("receiver", any, Box::new(receiver_owner)),
        ("call_of", any, Box::new(call_of)),
        ("member_of", any, Box::new(enclosing_member_access)),
        ("enc_call", any, Box::new(enclosing_call)),
        ("arg_call", any, Box::new(call_whose_argument_may_be)),
        ("ctor_class", any, Box::new(constructed_class)),
        ("extended", any, Box::new(extended_by)),
        ("runs", is_call, Box::new(function_a_call_runs)),
        ("bound", any, Box::new(|t, n| function_bound_by(t, Some(n)))),
        ("given", any, Box::new(|t, n| function_given_by(t, Some(n)))),
        ("sole_ret", is_function, Box::new(sole_returned_function)),
        ("comma_call", any, Box::new(call_through_a_comma)),
        ("stored", any, Box::new(stored_value)),
        ("named_by", any, Box::new(declaration_named_by)),
        ("home_script", is_function_declaration, Box::new(|t, n| annex_b_var_home(t, n, FileKind::Script, None))),
        ("home_cjs", is_function_declaration, Box::new(|t, n| annex_b_var_home(t, n, FileKind::Commonjs, None))),
        ("home_esm", is_function_declaration, Box::new(|t, n| annex_b_var_home(t, n, FileKind::EsModule, None))),
        ("home_fn", is_function_declaration, Box::new(|t, n| annex_b_function_home(t, n, None))),
        ("copy_home_cjs", is_function_declaration, Box::new(|t, n| annex_b_copy_home(t, n, FileKind::CommonjsOrEsModule, None))),
    ]
}

fn checksum(index: &Index, nodes: &[NodeId]) -> Json {
    let mut total: i64 = 0;
    for (k, n) in nodes.iter().enumerate() {
        let ix = index.get(*n).map_or(-2, |i| i as i64);
        total = (total + (k as i64 + 1) * (ix + 1)).rem_euclid(1_000_000_007);
    }
    json!([nodes.len(), total])
}

fn is_pattern(kind: &Js) -> bool {
    matches!(kind, Js::ObjectPattern { .. } | Js::ArrayPattern { .. } | Js::AssignmentPattern { .. } | Js::RestElement { .. })
}

fn free_row(src: &str, tree: &JsTree, script: NodeId, row: &Json, assumptions: &'static KeyAssumptions) -> HashMap<String, Json> {
    let index = Index::new(tree, script);
    let nodes = index.nodes.clone();
    let ix = |n: NodeId| -> Json { json!(index.get(n).map_or(-2, |i| i as i64)) };
    let ox = |n: Option<NodeId>| -> Json { n.map_or(Json::Null, ix) };
    let mut out: HashMap<String, Json> = HashMap::new();
    out.insert("n".into(), json!(nodes.len()));
    let _ = src;
    for (key, applies, function) in predicates(assumptions) {
        let hits: Vec<usize> = nodes.iter().enumerate().filter(|(_, n)| applies(tree, **n) && function(tree, **n)).map(|(i, _)| i).collect();
        out.insert(key.into(), json!(hits));
    }
    for (key, applies, function) in node_functions() {
        let mut hits = Vec::new();
        for (i, n) in nodes.iter().enumerate() {
            if applies(tree, *n) {
                if let Some(r) = function(tree, *n) {
                    hits.push(json!([i, ix(r)]));
                }
            }
        }
        out.insert(key.into(), Json::Array(hits));
    }
    let names: Vec<String> = row.get("names").and_then(|v| v.as_array()).map(|a| a.iter().map(dec).collect()).unwrap_or_default();
    let names_all: HashSet<String> = names.iter().cloned().collect();
    let names_few: HashSet<String> = names.iter().take(3).cloned().collect();
    let mut lists: HashMap<&str, Vec<Json>> = HashMap::new();
    let mut push = |key: &'static str, value: Json| lists.entry(key).or_default().push(value);
    for (i, &n) in nodes.iter().enumerate() {
        let kind = tree.kind(n);
        if matches!(kind, Js::Identifier { .. } | Js::MemberExpression { .. } | Js::ThisExpression {}) {
            push("role", json!([i, reference_role(tree, n).value()]));
            let (g, t) = governing_target(tree, n);
            push("gov", json!([i, ox(g), ix(t)]));
            if let Some((call, through)) = invocation(tree, n) {
                let arguments = call.arguments.map_or(Json::Null, |a| Json::Array(a.into_iter().map(ix).collect()));
                push("inv", json!([i, ix(call.node), arguments, through]));
            }
        }
        if matches!(kind, Js::Identifier { .. }) {
            push("crole", json!([i, container_reference_role(tree, n).value()]));
            let unit = covering_unit(tree, &MODEL_UNITS, n, None);
            let w = store_watched(tree, n, unit);
            push("watched", json!([i, ix(unit), w.map_or(Json::Null, |(node, governs)| json!([ix(node), governs]))]));
            if let Some((function, position, default)) = declared_parameter(tree, n) {
                push("dparam", json!([i, ix(function), position, ox(default)]));
            }
        }
        if let Some(k) = object_leaf_kind(tree, n) {
            push("leaf", json!([i, k.value()]));
        }
        let declarator_id = match tree.parent(n).map(|p| tree.kind(p)) {
            Some(Js::VariableDeclarator { id, .. }) => *id == Some(n),
            _ => false,
        };
        if is_pattern(kind) || declarator_id {
            let targets: Vec<Json> = pattern_targets(tree, Some(n)).into_iter().map(ix).collect();
            let idents: Vec<Json> = pattern_identifiers(tree, Some(n)).into_iter().map(ix).collect();
            push("targets", json!([i, targets, idents]));
        }
        if let Some(stmts) = statement_list_of(tree, n) {
            push("slists", json!([i, stmts.iter().map(|s| ix(*s)).collect::<Vec<_>>()]));
            push(
                "lexical",
                json!([i, names_out(&lexically_declared_names(tree, &stmts)), names_out(&lexical_function_names(tree, &stmts))]),
            );
            push("wsf", json!([i, checksum(&index, &walk_skipping_functions(tree, &stmts))]));
        }
        if kind.is_statement() {
            let s = annex_b_suppressor_names(tree, n, FileKind::Script, None);
            if !s.is_empty() {
                push("suppress", json!([i, names_out(&s)]));
            }
        }
        if kind.is_class() {
            let calls = super_calls(tree, n);
            push("super", json!([i, calls.map_or(Json::Null, |c| Json::Array(c.into_iter().map(ix).collect()))]));
        }
        if matches!(kind, Js::ObjectPattern { .. }) {
            let e = pattern_reflective_exposure(tree, n);
            push("expo", json!([i, e.named.iter().map(|s| enc(s)).collect::<Vec<_>>(), e.dynamic_key, e.rest]));
        }
        if let Js::CallExpression { callee, .. } = kind {
            if let Some(name) = timer_callee_name(tree, *callee, &unheld(), None) {
                push("timer", json!([i, name]));
            }
        }
        if matches!(kind, Js::AssignmentExpression { .. }) {
            if let Some(k) = key_a_store_spells(tree, n) {
                push("ktext", json!([i, enc(&k)]));
            }
            push("stored_values", json!([i, stored_values(tree, n).into_iter().map(ox).collect::<Vec<_>>()]));
        }
        if matches!(kind, Js::MemberExpression { .. }) {
            push("epos", json!([i, element_positions(tree, n).map_or(Json::Null, |r| json!([r.start, r.end]))]));
        }
        if let Some((object, key)) = presence_test(tree, n) {
            push("presence", json!([i, ix(object), ix(key)]));
        }
        if let Some(f) = forwarded_operands(tree, n) {
            push("fwd", json!([i, f.into_iter().map(ox).collect::<Vec<_>>()]));
            push("leaves", json!([i, object_leaves(tree, Some(n), None).into_iter().map(ix).collect::<Vec<_>>()]));
        }
        if matches!(kind, Js::FunctionDeclaration { .. }) {
            let t = annex_b_target(tree, n, FileKind::Commonjs, None);
            push("atarget", json!([i, t.map_or(Json::Null, |t| json!([ix(t.home), t.own_arguments]))]));
            if let Some(h) = annex_b_copy_home(tree, n, FileKind::Script, None) {
                push(
                    "own_arguments",
                    json!([i, writes_own_arguments(tree, n, h, FileKind::Script), writes_own_arguments(tree, n, h, FileKind::Commonjs)]),
                );
            }
        }
        if kind.is_function() || matches!(kind, Js::Script { .. }) || kind.is_class() {
            push("wrs", json!([i, checksum(&index, &walk_receiver_scope(tree, n))]));
        }
        if kind.is_function() || matches!(kind, Js::Script { .. }) {
            let scope = Scope::new(ScopeId(0), ScopeKind::Function, n, None);
            push("uses", json!([i, checksum(&index, &name_uses_in_scope(tree, &names_all, &scope))]));
            let scope = Scope::new(ScopeId(0), ScopeKind::Name, n, None);
            push("uses", json!([i, checksum(&index, &name_uses_in_scope(tree, &names_few, &scope))]));
        }
    }
    for key in [
        "role", "crole", "leaf", "gov", "inv", "watched", "targets", "slists", "lexical", "super", "dparam", "expo", "timer", "ktext", "epos",
        "presence", "fwd", "leaves", "stored_values", "suppress", "atarget", "own_arguments", "wsf", "wrs", "uses",
    ] {
        out.insert(key.into(), Json::Array(lists.remove(key).unwrap_or_default()));
    }
    out.insert("read_names".into(), names_out(&names_read_in(tree, script)));
    out
}

#[test]
fn free_functions() {
    testkit::on_big_stack(|| {
        let assumptions: &'static KeyAssumptions = Box::leak(Box::new(KeyAssumptions::unrecorded(crate::scripts::js::keys::no_known_keys())));
        let mut tally = Tally::new("model_free");
        for row in testkit::rows("scripts_djs_model_free") {
            let src = dec(&row["src"]);
            let input = json!(src.chars().take(200).collect::<String>());
            tally.total += 1;
            let Some((tree, script)) = testkit::parse(&src) else {
                tally.fail("parse", &input, &json!("parsed"), &json!("refused"));
                continue;
            };
            let got = free_row(&src, &tree, script, &row, assumptions);
            let expected_row = row.as_object().unwrap();
            for key in expected_row.keys() {
                if key != "src" && key != "names" && !got.contains_key(key) {
                    tally.fail(key, &input, &expected_row[key], &json!("missing"));
                }
            }
            let mut keys: Vec<&String> = got.keys().collect();
            keys.sort();
            for key in keys {
                // The generator leaves out the keys whose list is empty.
                let expected = expected_row.get(key).cloned().unwrap_or(json!([]));
                tally.check(key, &input, &expected, &got[key]);
            }
        }
        tally.finish();
    });
}

#[test]
fn helper_classes() {
    let mut tally = Tally::new("model_helpers");
    let mut tree = JsTree::new();
    let units: Vec<NodeId> = (0..12).map(|_| tree.add(Js::identifier("u"))).collect();
    let unit_of = |k: &Json| units[k.as_u64().unwrap() as usize];
    let back = |n: NodeId| units.iter().position(|u| *u == n).unwrap();
    for row in testkit::rows("scripts_djs_model_helpers") {
        tally.total += 1;
        match row["kind"].as_str().unwrap() {
            "units" => {
                let mut u: Units<String> = Units::new();
                let mut x: UnitIndex<String> = UnitIndex::default();
                let keys: Vec<String> = (0..5).map(|k| format!("k{}", k)).collect();
                for step in row["steps"].as_array().unwrap() {
                    let op = &step[0];
                    let unit = unit_of(&op[2]);
                    match op[0].as_str().unwrap() {
                        "add" => u.add(op[1].as_str().unwrap().to_string(), unit),
                        "discard" => u.discard(&op[1].as_str().unwrap().to_string(), unit),
                        "record" => x.record(unit, op[1].as_array().unwrap().iter().map(|k| k.as_str().unwrap().to_string())),
                        _ => x.forget(unit),
                    }
                    let mut state = serde_json::Map::new();
                    for k in &keys {
                        if u.contains(k) {
                            let mut held: Vec<usize> = u.get(k).iter().map(|n| back(*n)).collect();
                            held.sort();
                            state.insert(k.clone(), json!(held));
                        }
                    }
                    let mut naming: Vec<usize> = x.naming(keys[..3].iter()).into_iter().map(back).collect();
                    naming.sort();
                    let got = json!([op, state, u.len(), naming]);
                    tally.check("units", op, step, &got);
                }
            }
            "reclose" => {
                let key = |k: &Json| HolderKey::Returned(unit_of(k));
                let mut closure: HashSet<HolderKey> = row["closure"].as_array().unwrap().iter().map(key).collect();
                let changed: Vec<HolderKey> = row["changed"].as_array().unwrap().iter().map(key).collect();
                let mut dependents: HashMap<HolderKey, HashSet<HolderKey>> = HashMap::new();
                for (k, v) in row["dependents"].as_object().unwrap() {
                    dependents.insert(HolderKey::Returned(units[k.parse::<usize>().unwrap()]), v.as_array().unwrap().iter().map(key).collect());
                }
                let mut results = HashMap::new();
                for (k, v) in row["results"].as_object().unwrap() {
                    let level = match v[0].as_u64() {
                        None => None,
                        Some(1) => Some(Level::Wide),
                        Some(_) => Some(Level::Held),
                    };
                    results.insert(HolderKey::Returned(units[k.parse::<usize>().unwrap()]), (level, v[1].as_array().unwrap().iter().map(key).collect()));
                }
                let level = if row["level"].as_u64() == Some(1) { Level::Wide } else { Level::Held };
                let admitted: Option<HashSet<HolderKey>> = row["admitted"].as_array().map(|a| a.iter().map(key).collect());
                let admits = |k: &HolderKey| admitted.as_ref().map_or(true, |a| a.contains(k));
                reclose(&mut closure, changed, &dependents, &results, level, &admits);
                let mut out: Vec<usize> = closure
                    .into_iter()
                    .map(|k| match k {
                        HolderKey::Returned(n) => back(n),
                        _ => unreachable!(),
                    })
                    .collect();
                out.sort();
                tally.check("reclose", &row, &row["out"], &json!(out));
            }
            "placed" => {
                let kept: Vec<u64> = row["kept"].as_array().unwrap().iter().map(|v| v.as_u64().unwrap()).collect();
                let leaving: HashSet<u64> = row["leaving"].as_array().unwrap().iter().map(|v| v.as_u64().unwrap()).collect();
                let placed: Vec<(Place, u64)> =
                    row["placed"].as_array().unwrap().iter().map(|v| (vec![v.as_u64().unwrap() as usize], v.as_u64().unwrap())).collect();
                let out = placed_into(&kept, &leaving, placed, &|v: &u64| vec![*v as usize]);
                tally.check("placed", &row, &row["out"], &json!(out));
            }
            "last" => {
                let params: Vec<Option<BindingId>> =
                    row["params"].as_array().unwrap().iter().map(|v| v.as_u64().map(|k| BindingId(k as u32))).collect();
                let out: Vec<Option<u32>> = last_positions(&params).into_iter().map(|b| b.map(|b| b.0)).collect();
                tally.check("last", &row, &row["out"], &json!(out));
            }
            "entry" => {
                let patterns: Vec<String> = row["patterns"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
                let out = names_an_entrypoint(&patterns, row["name"].as_str().unwrap());
                tally.check("entry", &row, &row["out"], &json!(out));
            }
            other => panic!("unknown helper row {}", other),
        }
    }
    tally.finish();
}
