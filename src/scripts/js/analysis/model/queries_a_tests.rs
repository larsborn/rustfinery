//! Replays `conformance/core/scripts_djs_queries_a*.jsonl` (`temp/djs/gen/queries_a_vectors.py`):
//! the answers of the queries of `queries_a.rs` over a model built for each snippet, asked in the
//! order the generator asks them (the notes of the first questions depend on what the model kept).

use std::collections::{HashMap, HashSet};

use serde_json::{json, Value as Json};

use super::super::binding::{BindingId, ScopeId};
use super::super::semantic::SemanticModel;
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::assembly::build_semantic_model;
use crate::scripts::js::analysis::environment::{FileKind, HostEnvironment};
use crate::scripts::js::analysis::reads::{self, flattened, new_notes, Notes};
use crate::scripts::js::analysis::model::JsModel;
use crate::scripts::js::keys::sorted_names;
use crate::scripts::js::keys::testkit::{self, dec, enc, Index, Tally};
use crate::scripts::js::model::{Js, JsTree};

/// `json.dumps(x, sort_keys=True, ensure_ascii=False)` with the separators of Python, the key the
/// generator sorts sets by.
fn pyj(value: &Json) -> String {
    match value {
        Json::Array(items) => format!("[{}]", items.iter().map(pyj).collect::<Vec<_>>().join(", ")),
        Json::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys.iter().map(|k| format!("{}: {}", Json::String((*k).clone()), pyj(&map[*k]))).collect();
            format!("{{{}}}", parts.join(", "))
        }
        other => other.to_string(),
    }
}

fn sset(mut items: Vec<Json>) -> Json {
    items.sort_by_key(pyj);
    Json::Array(items)
}

fn names_json<'a>(names: impl IntoIterator<Item = &'a String>) -> Json {
    Json::Array(sorted_names(names).iter().map(|s| enc(s)).collect())
}

/// Whether `got` answers what `expected` records, where a recorded `"ERR:..."` (the reference
/// raised) matches anything.
fn same(expected: &Json, got: &Json) -> bool {
    match (expected, got) {
        (Json::String(s), _) if s.starts_with("ERR:") => true,
        (Json::Array(a), Json::Array(b)) => a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same(x, y)),
        _ => expected == got,
    }
}

struct Namer<'t> {
    tree: &'t JsTree,
    index: Index,
    keys: HashMap<BindingId, Json>,
    bindings: Vec<BindingId>,
    scopes: Vec<ScopeId>,
}

impl<'t> Namer<'t> {
    fn new(tree: &'t JsTree, script: NodeId, model: &SemanticModel) -> Namer<'t> {
        let index = Index::new(tree, script);
        let mut namer = Namer { tree, index, keys: HashMap::new(), bindings: Vec::new(), scopes: Vec::new() };
        let mut stack = vec![model.root_scope];
        while let Some(scope) = stack.pop() {
            namer.scopes.push(scope);
            let s = &model.arena[scope];
            for (name, binding) in &s.bindings {
                if !namer.keys.contains_key(binding) {
                    let key = json!([namer.ix(s.node), s.kind.value(), enc(name)]);
                    namer.keys.insert(*binding, key);
                    namer.bindings.push(*binding);
                }
            }
            stack.extend(s.children.iter().rev().copied());
        }
        namer
    }

    fn ix(&self, node: NodeId) -> Json {
        json!(self.index.get(node).map_or(-2, |i| i as i64))
    }

    fn ox(&self, node: Option<NodeId>) -> Json {
        node.map_or(Json::Null, |n| self.ix(n))
    }

    fn ixs(&self, nodes: &[NodeId]) -> Json {
        Json::Array(nodes.iter().map(|n| self.ix(*n)).collect())
    }

    fn oxs(&self, nodes: Option<Vec<NodeId>>) -> Json {
        nodes.map_or(Json::Null, |n| self.ixs(&n))
    }

    fn b(&self, model: &SemanticModel, binding: Option<BindingId>) -> Json {
        match binding {
            None => Json::Null,
            Some(b) => self.keys.get(&b).cloned().unwrap_or_else(|| json!(["?", enc(&model.arena[b].name)])),
        }
    }

    fn sc(&self, model: &SemanticModel, scope: Option<ScopeId>) -> Json {
        scope.map_or(Json::Null, |s| json!([self.ix(model.arena[s].node), model.arena[s].kind.value()]))
    }

    fn notes_out(&self, model: &SemanticModel, notes: &Notes<JsModel>) -> Json {
        let flat = flattened(notes);
        let kinds = |k: crate::scripts::js::analysis::reads::KindSet| {
            let mut v: Vec<&str> = k.kinds().iter().map(|k| k.value()).collect();
            v.sort();
            json!(v)
        };
        let sorted_ix = |nodes: &mut dyn Iterator<Item = &NodeId>| {
            let mut v: Vec<i64> = nodes.map(|n| self.index.get(*n).map_or(-2, |i| i as i64)).collect();
            v.sort();
            json!(v)
        };
        let mut facts: Vec<(&str, &str)> = flat.facts.iter().map(|f| (f.class_name(), f.value())).collect();
        facts.sort();
        json!([
            sset(flat.bindings.iter().map(|(b, k)| json!([self.b(model, Some(*b)), kinds(*k)])).collect()),
            sset(flat.functions.iter().map(|(n, k)| json!([self.ix(*n), kinds(*k)])).collect()),
            sorted_ix(&mut flat.bodies.iter()),
            sorted_ix(&mut flat.units.iter()),
            sorted_ix(&mut flat.standing.iter()),
            names_json(flat.names.iter()),
            Json::Array(facts.iter().map(|(c, v)| json!([c, v])).collect()),
            flat.whole,
        ])
    }

    fn values(&self, answer: (Vec<NodeId>, bool)) -> Json {
        json!([self.ixs(&answer.0), answer.1])
    }

    fn calls(&self, answer: (Vec<super::super::free_b::ShownCall>, bool)) -> Json {
        let calls: Vec<Json> =
            answer.0.iter().map(|c| json!([self.ix(c.node), c.arguments.as_ref().map_or(Json::Null, |a| self.ixs(a))])).collect();
        json!([calls, answer.1])
    }
}

fn under_notes(run: impl FnOnce()) -> Notes<JsModel> {
    let notes = new_notes::<JsModel>();
    {
        let _frame = reads::noting(&notes);
        run();
    }
    notes
}

fn function_row(n: &Namer, model: &SemanticModel, i: usize, f: NodeId) -> Json {
    let tree = n.tree;
    let mut row = vec![json!(i)];
    row.push(n.sc(model, model.function_scope(tree, f)));
    row.push(n.sc(model, model.parameter_scope(tree, f)));
    row.push(n.b(model, model.arguments_declared_by(tree, f)));
    row.push(match model.function_names(tree, f) {
        None => Json::Null,
        Some(names) => json!([n.b(model, Some(names.own)), names.copy.map_or(Json::Null, |c| n.b(model, Some(model.arena[c].var)))]),
    });
    if tree.kind(f).is_function() {
        row.push(n.oxs(model.shown_calls(tree, f)));
        row.push(json!(model.reached_only_by_shown_calls(tree, f, false)));
        row.push(json!(model.reached_only_by_shown_calls(tree, f, true)));
        row.push(n.values(model.arguments_through_calls(tree, f, None)));
        row.push(n.values(model.arguments_through_calls(tree, f, Some(0))));
        row.push(n.values(model.arguments_through_calls(tree, f, Some(1))));
        row.push(n.calls(model.calls_shown(tree, f, false)));
        row.push(n.calls(model.calls_shown(tree, f, true)));
        row.push(Json::Array(model.shown_names(tree, f).iter().map(|(b, r)| json!([n.b(model, Some(*b)), n.ixs(r)])).collect()));
    }
    Json::Array(row)
}

fn binding_row(n: &Namer, model: &SemanticModel, binding: BindingId) -> Json {
    let tree = n.tree;
    let b = Some(binding);
    let mut row = vec![n.b(model, b)];
    row.push(n.ixs(&model.references(tree, binding, None)));
    row.push(n.ixs(&model.reads_of(binding)));
    row.push(n.ixs(&model.writes_of(binding)));
    row.push(n.ixs(&model.indefinite_writes_of(binding)));
    row.push(n.ixs(&model.declarations_of(binding)));
    row.push(n.oxs(model.declarators_of(tree, binding)));
    row.push(sset(model.units_of_the_references_of(tree, binding).iter().map(|(k, u)| json!([n.ix(*k), n.ix(*u)])).collect()));
    row.push(sset(model.units_referencing(tree, binding).iter().map(|u| n.ix(*u)).collect()));
    row.push(json!(model.a_dynamic_reference_may_store(tree, binding)));
    row.push(json!(model.receives_a_copy(binding)));
    row.push(json!(model.written_through_the_global_object(tree, binding, None)));
    row.push(Json::Array(
        model
            .annex_b_copies_of(binding)
            .iter()
            .map(|c| {
                let c = &model.arena[*c];
                json!([n.ix(c.declaration), n.b(model, Some(c.block)), n.b(model, Some(c.var)), c.conditional])
            })
            .collect(),
    ));
    row.push(json!(model.reached_without_a_reference(tree, binding)));
    row.push(n.ixs(&model.dynamic_references(tree, binding, None)));
    row.push(n.values(model.binding_values(tree, b, false)));
    row.push(n.values(model.binding_values(tree, b, true)));
    row.push(n.values(model.values_through_calls(tree, b)));
    row.push(n.oxs(model.binding_value_sites(tree, b)));
    row.push(n.ox(model.singular_value(tree, b)));
    row.push(n.oxs(model.binding_establishment_sites(tree, b, false)));
    row.push(n.oxs(model.binding_establishment_sites(tree, b, true)));
    row.push(json!(model.parameter_never_passed(tree, binding, false)));
    row.push(json!(model.parameter_never_passed(tree, binding, true)));
    row.push(n.ox(model.declared_value(tree, b)));
    row.push(Json::Array(model.judged_references(tree, binding).iter().map(|(k, x)| json!([k.value(), n.ix(*x)])).collect()));
    row.push(json!(model.is_lexical(binding)));
    let (channels, complete) = model.binding_value_channels(tree, b, None, false);
    let mut out: Vec<Json> = channels.iter().map(|(s, v)| json!([n.ix(*s), n.ix(*v)])).collect();
    out.push(json!(complete));
    row.push(Json::Array(out));
    row.push(match model.singular_value(tree, b) {
        Some(value) => json!(model.binding_pinned_to(tree, binding, value)),
        None => Json::Null,
    });
    Json::Array(row)
}

fn snippet(tree: &JsTree, script: NodeId, model: &SemanticModel) -> HashMap<String, Json> {
    let n = Namer::new(tree, script, model);
    let mut out: HashMap<String, Json> = HashMap::new();
    let mut notes_rows = Vec::new();
    for &binding in &n.bindings {
        let b = Some(binding);
        let mut entry = vec![n.b(model, b)];
        entry.push(n.notes_out(model, &under_notes(|| {
            model.binding_values(tree, b, false);
        })));
        entry.push(n.notes_out(model, &under_notes(|| {
            model.values_through_calls(tree, b);
        })));
        entry.push(n.notes_out(model, &under_notes(|| model.reading_the_references_of(tree, binding, || ()))));
        entry.push(n.notes_out(model, &under_notes(|| model.read_around_the_reads_of(tree, binding))));
        entry.push(n.notes_out(model, &under_notes(|| {
            model.a_dynamic_reference_may_store(tree, binding);
        })));
        notes_rows.push(Json::Array(entry));
    }
    out.insert("notes".into(), Json::Array(notes_rows));
    out.insert(
        "whole".into(),
        json!([
            names_json(model.names_read_in_the_program(tree).iter()),
            names_json(model.names_a_dynamic_scope_may_create(tree).iter()),
            model.holds_a_with_statement(),
        ]),
    );
    let (mut ids, mut units, mut holding, mut fns, mut stmts, mut exprs, mut texts, mut timers, mut shadow) =
        (vec![], vec![], vec![], vec![], vec![], vec![], vec![], vec![], vec![]);
    for (i, &node) in n.index.nodes.iter().enumerate() {
        let kind = tree.kind(node);
        if let Js::Identifier { name, .. } = kind {
            ids.push(json!([
                i,
                model.is_reference(tree, node),
                n.b(model, model.resolve(tree, node)),
                model.read_has_dynamic_effect(tree, node),
                model.read_may_throw(tree, node),
                n.b(model, model.lexical_binding_read(tree, node)),
                model.read_may_raise_reference_error(tree, node),
                model.may_run_as_strict(tree, node),
                model.knows(node),
                n.b(model, model.copy_written_at(tree, node)),
                n.b(model, model.declarator_store_binding(tree, node)),
                model.stores_elsewhere(tree, node),
                model.dynamic_reference_may_store(tree, node),
                n.b(model, model.binding_of(tree, node)),
            ]));
            if model.resolve(tree, node).is_some() {
                let around = model.scope_of(node).unwrap_or(model.root_scope);
                shadow.push(json!([i, model.is_shadowed(tree, name, node, model.root_scope), model.is_shadowed(tree, name, node, around)]));
            }
        }
        let u = model.unit_of(tree, node);
        let r = model.unit_as_read(tree, node);
        if u.is_some() || r.is_some() {
            units.push(json!([i, n.ox(u), n.ox(r)]));
        }
        if let Some(h) = model.name_holding(tree, node) {
            holding.push(json!([i, n.b(model, Some(h))]));
        }
        if kind.is_function() || matches!(kind, Js::ClassDeclaration { .. } | Js::ClassExpression { .. }) {
            fns.push(function_row(&n, model, i, node));
        }
        if kind.is_statement() || matches!(kind, Js::VariableDeclarator { .. }) {
            stmts.push(json!([i, model.statement_cannot_throw(tree, Some(node), None)]));
        }
        if kind.is_expression() && model.evaluation_cannot_throw(tree, Some(node), None) {
            exprs.push(json!(i));
        }
        if let Js::CallExpression { callee, arguments, .. } | Js::NewExpression { callee, arguments, .. } = kind {
            for &a in arguments {
                let t = model.texts_an_argument_may_give(tree, a);
                texts.push(json!([
                    n.ix(a),
                    [t.spelled.iter().map(|s| enc(s)).collect::<Vec<_>>(), t.held.iter().map(|s| enc(s)).collect::<Vec<_>>()]
                ]));
            }
            if let Some(c) = callee {
                timers.push(json!([n.ix(*c), names_json(model.timers_a_callee_may_be(tree, *c).iter())]));
            }
        }
    }
    for (key, value) in [
        ("ids", ids),
        ("units", units),
        ("holding", holding),
        ("fns", fns),
        ("stmts", stmts),
        ("exprs", exprs),
        ("texts", texts),
        ("timers", timers),
        ("shadow", shadow),
    ] {
        out.insert(key.into(), Json::Array(value));
    }
    let mut bindings = vec![];
    let mut excl = vec![];
    for &binding in &n.bindings {
        bindings.push(binding_row(&n, model, binding));
        let b = &model.arena[binding];
        let refs: Vec<NodeId> = b.reads.iter().chain(b.writes.iter()).chain(b.dynamic_refs.iter()).copied().take(3).collect();
        for r in refs {
            for exclude in [Some(r), tree.parent(r)].into_iter().flatten() {
                excl.push(json!([
                    n.b(model, Some(binding)),
                    n.ix(exclude),
                    n.ixs(&model.references(tree, binding, Some(exclude))),
                    n.ixs(&model.dynamic_references(tree, binding, Some(exclude))),
                ]));
            }
        }
    }
    out.insert("bindings".into(), Json::Array(bindings));
    out.insert("excl".into(), Json::Array(excl));
    let names: HashSet<String> = n.index.nodes.iter().filter_map(|x| tree.kind(*x).identifier_name().map(str::to_string)).collect();
    let names: Vec<String> = sorted_names(names.iter()).into_iter().take(16).collect();
    let mut lookups = vec![];
    for &scope in &n.scopes {
        for name in &names {
            let a = model.lookup(tree, name, Some(scope), false, &[]);
            let b = model.lookup(tree, name, Some(scope), true, &[]);
            let c = model.looked_up_from(tree, name, Some(scope));
            if a.is_some() || b.is_some() || c.is_some() {
                lookups.push(json!([n.sc(model, Some(scope)), enc(name), n.b(model, a), n.b(model, b), n.b(model, c)]));
            }
        }
    }
    out.insert("lookup".into(), Json::Array(lookups));
    out
}

#[test]
fn queries_a_vectors() {
    testkit::on_big_stack(|| {
        let mut tally = Tally::new("queries_a");
        let mut errs = 0usize;
        for row in testkit::rows("scripts_djs_queries_a") {
            let src = dec(&row["src"]);
            let input = json!(src.chars().take(200).collect::<String>());
            tally.total += 1;
            let Some((mut tree, script)) = testkit::parse(&src) else {
                tally.fail("parse", &input, &json!("parsed"), &json!("refused"));
                continue;
            };
            let model = build_semantic_model(&mut tree, script, HostEnvironment::Universal, false, FileKind::Script, true, &[]);
            if tree.take_failure().is_some() {
                tally.fail("build", &input, &json!("built"), &json!("failed"));
                continue;
            }
            let got = snippet(&tree, script, &model);
            let expected = row.as_object().unwrap();
            let mut keys: Vec<&String> = got.keys().collect();
            keys.sort();
            for key in keys {
                let e = expected.get(key).cloned().unwrap_or(json!([]));
                errs += e.to_string().matches("\"ERR:").count();
                if !same(&e, &got[key]) {
                    tally.fail(key, &input, &e, &got[key]);
                }
            }
        }
        eprintln!("queries_a: {} answers recorded as raising in the reference were not compared", errs);
        tally.finish();
    });
}

#[test]
fn python_json_sort_key() {
    assert_eq!(pyj(&json!([1, "a", [2, null], true])), "[1, \"a\", [2, null], true]");
    assert_eq!(pyj(&json!({"b": 1, "a": [2]})), "{\"a\": [2], \"b\": 1}");
    assert!(same(&json!(["ERR:TypeError", 1]), &json!([null, 1])));
    assert!(!same(&json!([2, 1]), &json!([null, 1])));
}
