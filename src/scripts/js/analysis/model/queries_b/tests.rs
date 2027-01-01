//! Replay of `conformance/core/scripts_djs_queries_b*.jsonl` (`temp/djs/gen/queries_b_vectors.py`)
//! over models built by `assembly::build_semantic_model`; run with
//! `cargo test --lib --no-default-features --features scripting-js --target-dir
//! temp/djs/target-<you> scripts::js::analysis::model::queries_b`.

use std::collections::HashSet;

use serde_json::{json, Map, Value as Json};

use super::super::binding::ScopeId;
use super::super::semantic::SemanticModel;
use crate::scripts::base::pystr;
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::assembly::build_semantic_model;
use crate::scripts::js::analysis::environment::{FileKind, HostEnvironment};
use crate::scripts::js::keys::testkit::{self, dec, enc, Index, Tally};
use crate::scripts::js::model::{Js, JsTree};

const EXTRA_NAMES: &[&str] = &["x", "eval", "undefined", "location", "onload", "module", "zz"];
const SPECIFIERS: &[Option<&str>] =
    &[None, Some("fs"), Some("node:fs"), Some("vm"), Some("node:vm"), Some("child_process"), Some("./local"), Some("path"), Some("")];

fn sorted_enc<'a>(names: impl IntoIterator<Item = &'a String>) -> Json {
    let mut names: Vec<&String> = names.into_iter().collect();
    names.sort_by(|a, b| pystr::compare(a, b));
    Json::Array(names.into_iter().map(|n| enc(n)).collect())
}

fn name_key(name: &str) -> String {
    match enc(name) {
        Json::String(s) => s,
        Json::Object(map) => format!("h:{}", map["h"].as_str().unwrap_or_default()),
        other => other.to_string(),
    }
}

fn nodes_out(ix: &Index, nodes: Option<Vec<NodeId>>) -> Json {
    match nodes {
        None => Json::Null,
        Some(nodes) => Json::Array(nodes.into_iter().map(|n| ix.at(n)).collect()),
    }
}

fn options(variant: &str) -> (HostEnvironment, bool, FileKind, bool, Vec<String>) {
    match variant {
        "commonjs" => (HostEnvironment::Universal, false, FileKind::Commonjs, false, vec![]),
        "module" => (HostEnvironment::Universal, false, FileKind::EsModule, true, vec![]),
        "browser_trust" => (HostEnvironment::Browser, true, FileKind::Script, true, vec!["main".into(), "on*".into()]),
        _ => (HostEnvironment::Universal, false, FileKind::Script, true, vec![]),
    }
}

fn prog_out(model: &mut SemanticModel, tree: &JsTree, ix: &Index) -> Map<String, Json> {
    let mut p = Map::new();
    p.insert("reflection".into(), json!(model.has_reflection_surface(tree)));
    p.insert("unorderable".into(), json!(model.has_unorderable_construct(tree)));
    p.insert("caller".into(), json!(model.spells_caller(tree)));
    p.insert("gkeys".into(), sorted_enc(model.global_keys_read(tree)));
    p.insert("troots".into(), json!(model.writes_a_trusted_root(tree)));
    p.insert("only_fns".into(), json!(model.declares_only_functions(tree)));
    p.insert("hidden".into(), json!(model.constructions_may_be_hidden(tree)));
    p.insert("ctor_escape".into(), json!(model.constructors_may_escape(tree)));
    p.insert("unseen".into(), sorted_enc(&model.strings_still_unseen(tree)));
    p.insert("ogw".into(), json!(model.has_opaque_global_write(tree)));
    p.insert("ogw_sites".into(), nodes_out(ix, model.opaque_global_write_sites(tree)));
    p.insert("reentered".into(), json!(model.module_may_be_reentered(tree)));
    p.insert("ors".into(), nodes_out(ix, Some(model.opaque_reflection_sites(tree))));
    p.insert("loads".into(), nodes_out(ix, Some(model.code_load_sites(tree))));
    p.insert("imports".into(), json!(model.imports_code(tree)));
    p.insert("exports_unread".into(), json!(model.module_exports_unread(tree)));
    // Sorted: the reference inserts these keys in the iteration order of a `frozenset` of strings,
    // which depends on the hash seed; `queries_b` sorts the recorded list as well.
    p.insert("ttexts".into(), sorted_enc(model.trusted_text_sites(tree).named.keys()));
    p.insert("specifiers".into(), Json::Array(SPECIFIERS.iter().map(|s| json!(model.specifier_loads_code(tree, *s))).collect()));
    let installs = model.installs_in_code(tree);
    p.insert(
        "installs".into(),
        json!([installs.pristine, installs.keys.as_ref().map_or(Json::Null, |keys| sorted_enc(keys.iter()))]),
    );
    p
}

fn bindings_out(model: &SemanticModel, tree: &JsTree, ix: &Index) -> (Map<String, Json>, Map<String, Json>) {
    let mut bindings = Map::new();
    let mut scopes = Map::new();
    let mut pending: std::collections::VecDeque<ScopeId> = [model.root_scope].into_iter().collect();
    while let Some(scope) = pending.pop_front() {
        pending.extend(model.arena[scope].children.iter().copied());
        let skey = format!("{}:{}", ix.at(model.arena[scope].node), model.arena[scope].kind.name());
        let entries: Vec<(String, _)> = model.arena[scope].bindings.iter().map(|(n, b)| (n.clone(), *b)).collect();
        for (name, binding) in &entries {
            let binding = *binding;
            let mut b = Map::new();
            b.insert("named".into(), json!(model.named_by_the_host(tree, binding)));
            b.insert("kept".into(), json!(model.kept_by_the_host(tree, binding)));
            b.insert("host_calls".into(), json!(model.called_by_the_host(tree, binding)));
            b.insert("by_name".into(), json!(model.called_by_name(tree, binding)));
            b.insert("outside".into(), json!(model.reached_from_outside(tree, binding)));
            b.insert("called_out".into(), json!(model.called_from_outside(tree, binding)));
            b.insert("no_read".into(), json!(model.reached_without_a_read(tree, binding)));
            b.insert("seen".into(), json!(model.seen_without_its_name(tree, binding)));
            b.insert("importer".into(), json!(model.importer_may_run_first(tree, binding)));
            b.insert("ogw_repl".into(), nodes_out(ix, model.opaque_global_write_replacement_sites(tree, binding)));
            b.insert("replaceable".into(), json!(model.replaceable_by_an_opaque_global_write(tree, binding)));
            b.insert("reach".into(), json!(model.reflection_can_reach(tree, binding)));
            b.insert("reach_scope".into(), json!(model.reflection_can_reach_from_its_scope(tree, binding)));
            b.insert("opaque".into(), json!(model.reachable_by_opaque_reflection(tree, binding)));
            b.insert("rewritable".into(), json!(model.rewritable_by_code_it_cannot_read(tree, binding)));
            b.insert("surfaces".into(), nodes_out(ix, Some(model.reflection_surface_sites(tree, binding))));
            b.insert("local_eval".into(), json!(model.local_reachable_by_direct_eval(tree, binding)));
            b.insert("unread".into(), json!(model.unread_source_can_reach(tree, binding)));
            b.insert("rebind".into(), nodes_out(ix, model.binding_dynamic_rebind_sites(tree, binding)));
            b.insert("reassigned".into(), json!(model.binding_maybe_reassigned_dynamically(tree, binding)));
            b.insert("kills".into(), nodes_out(ix, model.binding_reflection_kill_sites(tree, binding)));
            b.insert("host_passed".into(), json!(model.holds_what_the_host_passed(tree, binding)));
            b.insert("supplied".into(), json!(model.supplied_from_outside(tree, Some(binding))));
            b.insert("never".into(), json!(model.binding_never_reassigned(tree, binding)));
            b.insert("global_obj".into(), json!(model.reaches_global_object(tree, binding)));
            b.insert("global_code".into(), json!(model.global_code_finds(tree, binding)));
            let one: HashSet<String> = [name.clone()].into_iter().collect();
            b.insert("land".into(), json!(model.declaration_may_land(tree, &one, scope, &[])));
            b.insert("on_host".into(), json!(model.lands_on_the_host(tree, name, scope)));
            b.insert("prog_reads".into(), json!(model.lands_where_the_program_reads(tree, name, scope)));
            b.insert("host_global".into(), json!(model.host_reaches_global(tree, name)));
            bindings.insert(format!("{}:{}", skey, name_key(name)), Json::Object(b));
        }
        let mut names: HashSet<String> = entries.iter().map(|(n, _)| n.clone()).collect();
        names.extend(EXTRA_NAMES.iter().map(|n| n.to_string()));
        let mut s = Map::new();
        s.insert("names".into(), sorted_enc(&names));
        s.insert("capture".into(), json!(model.would_capture(tree, &names, scope, &[])));
        s.insert("captured".into(), sorted_enc(&model.captured_names(tree, &names, scope, &[])));
        s.insert("land".into(), json!(model.declaration_may_land(tree, &names, scope, &[])));
        scopes.insert(skey, Json::Object(s));
    }
    (bindings, scopes)
}

fn nodes_queries(model: &SemanticModel, tree: &JsTree, ix: &Index) -> Map<String, Json> {
    let mut lists: Vec<(&str, Vec<Json>)> = [
        "caller_at", "opaque", "free_eval", "unnamed", "callable", "var_home", "copy_obs", "runs_nothing",
        "global_code_name", "holds_eval", "code_run", "extends", "require_name", "decl_loads", "bare_host", "reads_intrinsic",
    ]
    .into_iter()
    .map(|k| (k, Vec::new()))
    .collect();
    let mut push = |key: &str, value: Json| {
        lists.iter_mut().find(|(k, _)| *k == key).unwrap().1.push(value);
    };
    for (k, &node) in ix.nodes.iter().enumerate() {
        let kind = tree.kind(node);
        if model.may_read_caller_at(tree, node) {
            push("caller_at", json!(k));
        }
        if model.is_opaque_surface(tree, node) {
            push("opaque", json!(k));
        }
        if let Js::Identifier { name, .. } = kind {
            if model.free_name_reachable_by_direct_eval(tree, node) {
                push("free_eval", json!(k));
            }
            if model.reads_reflective_intrinsic(tree, node) {
                push("reads_intrinsic", json!([k, true]));
            }
            if let Some(read) = SemanticModel::name_read_as_global_code(tree, node) {
                push("global_code_name", json!([k, enc(&read)]));
            }
            if model.bare_name_reaches_the_host(tree, name, node) {
                push("bare_host", json!([k, true]));
            }
        }
        if kind.is_function() {
            push("unnamed", json!([k, model.reached_without_its_name(tree, node)]));
            push("callable", json!([k, model.callable_from_outside(tree, node)]));
            push("holds_eval", json!([k, model.holds_a_direct_eval(tree, node)]));
        }
        if matches!(kind, Js::FunctionDeclaration { .. }) {
            push("var_home", json!([k, ix.opt(model.annex_b_var_home_of(tree, node))]));
            push("copy_obs", json!([k, model.annex_b_copy_observed(tree, node)]));
        }
        if matches!(kind, Js::CallExpression { .. } | Js::Identifier { .. } | Js::MemberExpression { .. }) {
            if let Some((call, scope, builds, sources)) = model.code_run_at(tree, node) {
                let scope = scope.map_or(Json::Null, |s| ix.at(model.arena[s].node));
                let sources: Vec<Json> = sources.iter().map(|s| enc(s)).collect();
                push("code_run", json!([k, [ix.at(call), scope, builds, sources]]));
                push("runs_nothing", json!([k, model.runs_code_naming_nothing_of_the_file(tree, node)]));
            }
        }
        if kind.is_class() {
            push("extends", json!([k, model.extends_beyond_the_program(tree, node)]));
        }
        if matches!(kind, Js::Identifier { .. } | Js::MemberExpression { .. }) {
            if let Some(name) = model.host_require_name(tree, node) {
                push("require_name", json!([k, ix.at(name)]));
            }
        }
        if matches!(kind, Js::ImportDeclaration { .. } | Js::ExportAllDeclaration { .. } | Js::ExportNamedDeclaration { .. }) {
            push("decl_loads", json!([k, model.declaration_loads_code(tree, node)]));
        }
    }
    let mut out = Map::new();
    for (k, v) in lists {
        out.insert(k.to_string(), Json::Array(v));
    }
    let holders: Vec<NodeId> =
        ix.nodes.iter().copied().filter(|&n| matches!(tree.kind(n), Js::VariableDeclarator { .. })).collect();
    out.insert("require_loads".into(), nodes_out(ix, Some(model.loads_through_names_holding_require(tree, &holders))));
    out
}

fn compare(tally: &mut Tally, part: &str, input: &Json, expected: &Json, got: &Map<String, Json>) {
    let Some(expected) = expected.as_object() else {
        tally.fail(part, input, expected, &json!("an object"));
        return;
    };
    let mut keys: Vec<&String> = expected.keys().chain(got.keys()).collect();
    keys.sort();
    keys.dedup();
    for key in keys {
        let e = expected.get(key).cloned().unwrap_or(json!("missing"));
        let g = got.get(key).cloned().unwrap_or(json!("missing"));
        tally.check(&format!("{part}.{key}"), input, &e, &g);
    }
}

#[test]
fn queries_b() {
    testkit::on_big_stack(|| {
        let mut tally = Tally::new("queries_b");
        for row in testkit::rows("scripts_djs_queries_b") {
            let src = dec(&row["src"]);
            let variant = row["variant"].as_str().unwrap_or("default").to_string();
            let input = json!([variant, src.chars().take(200).collect::<String>()]);
            tally.total += 1;
            if row.get("build_err").is_some() {
                continue;
            }
            let Some((mut tree, script)) = testkit::parse(&src) else {
                tally.fail("parse", &input, &json!("parsed"), &json!("refused"));
                continue;
            };
            let (environment, trust_eval, file_kind, exports_read_outside, entrypoints) = options(&variant);
            let mut model =
                build_semantic_model(&mut tree, script, environment, trust_eval, file_kind, exports_read_outside, &entrypoints);
            let ix = Index::new(&tree, script);
            let prog = prog_out(&mut model, &tree, &ix);
            let mut recorded = row["prog"].clone();
            if let Some(Json::Array(keys)) = recorded.get("ttexts") {
                let names: Vec<String> = keys.iter().map(dec).collect();
                recorded["ttexts"] = sorted_enc(names.iter());
            }
            compare(&mut tally, "prog", &input, &recorded, &prog);
            let (bindings, scopes) = bindings_out(&model, &tree, &ix);
            let expected = row["bindings"].as_object().cloned().unwrap_or_default();
            for (key, value) in &expected {
                match bindings.get(key) {
                    Some(Json::Object(got)) => compare(&mut tally, "binding", &json!([input, key]), value, got),
                    _ => tally.fail("binding", &input, &json!(key), &json!("missing")),
                }
            }
            for key in bindings.keys() {
                if !expected.contains_key(key) {
                    tally.fail("binding", &input, &json!("absent"), &json!(key));
                }
            }
            compare(&mut tally, "scopes", &input, &row["scopes"], &scopes);
            let nodes = nodes_queries(&model, &tree, &ix);
            compare(&mut tally, "nodes", &input, &row["nodes"], &nodes);
        }
        tally.finish();
    });
}
