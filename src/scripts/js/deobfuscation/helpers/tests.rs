//! Replays `conformance/core/scripts_djs_helpers*.jsonl` (`temp/djs/gen/helpers_vectors.py`): the
//! helpers that read only the tree, over every node of many parsed snippets, the edit helpers on
//! fresh parses, and the helpers over values. The rows of `denoted_value` over the semantic model
//! wait on the model (ignored test).

use std::collections::HashSet;

use indexmap::IndexMap;
use serde_json::{json, Value as Json};

use super::*;
use crate::scripts::base::{pystr, NodeId, TransformerState};
use crate::scripts::js::keys::testkit::{self, dec, enc, hs, Index, Tally};
use crate::scripts::js::model::{stands_in_a_with_body, strip_parens, Js, JsTree};
use crate::scripts::js::strict::statement_list;
use crate::scripts::js::synth::{JsSynthesizer, SynthOptions};
use crate::scripts::js::values::Value;

fn v_enc(v: &Value) -> Json {
    match v {
        Value::Undefined => json!("undefined"),
        Value::Null => json!("null"),
        Value::Hole => json!("hole"),
        Value::Bool(b) => json!({ "b": b }),
        Value::Number(n) => json!({ "n": crate::value::float_repr(*n) }),
        Value::Str(s) => json!({ "s": enc(s) }),
        Value::Buffer(a) => json!({ "buf": a.borrow().iter().map(v_enc).collect::<Vec<_>>() }),
        Value::Array(a) => json!({ "a": a.borrow().iter().map(v_enc).collect::<Vec<_>>() }),
        Value::Object(o) => json!({ "o": o.borrow().iter().map(|(k, x)| json!([enc(k), v_enc(x)])).collect::<Vec<_>>() }),
        Value::RegExp(r) => json!({ "re": enc(&r.source) }),
        Value::Builtin(f) => json!({ "fn": enc(&f.name) }),
        Value::ArrayIterator(_) => json!("iter"),
        Value::Function(_) => json!("function"),
    }
}

fn v_dec(j: &Json) -> Value {
    match j {
        Json::String(s) => match s.as_str() {
            "undefined" => Value::Undefined,
            "null" => Value::Null,
            "hole" => Value::Hole,
            "iter" => Value::new_array_iterator(),
            other => panic!("unknown value {}", other),
        },
        Json::Object(map) => {
            let (key, inner) = map.iter().next().unwrap();
            match key.as_str() {
                "b" => Value::Bool(inner.as_bool().unwrap()),
                "n" => Value::Number(match inner.as_str().unwrap() {
                    "nan" => f64::NAN,
                    "inf" => f64::INFINITY,
                    "-inf" => f64::NEG_INFINITY,
                    text => text.parse().unwrap(),
                }),
                "s" => Value::Str(dec(inner)),
                "a" => Value::new_array(inner.as_array().unwrap().iter().map(v_dec).collect()),
                "buf" => Value::new_buffer(inner.as_array().unwrap().iter().map(v_dec).collect()),
                "o" => Value::new_object(inner.as_array().unwrap().iter().map(|p| (dec(&p[0]), v_dec(&p[1]))).collect::<IndexMap<_, _>>()),
                "re" => Value::new_regexp(&dec(inner)),
                other => panic!("unknown value {}", other),
            }
        }
        other => panic!("unknown value {}", other),
    }
}

/// `depth` of the generator: the nesting of arrays and objects.
fn depth(v: &Value) -> usize {
    match v {
        Value::Array(a) | Value::Buffer(a) => 1 + a.borrow().iter().map(depth).max().unwrap_or(0),
        Value::Object(o) => 1 + o.borrow().values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn synth(tree: &mut JsTree, node: NodeId) -> Json {
    match JsSynthesizer::new(SynthOptions::default()).synthesize(tree, node) {
        Ok(text) => hs(&text),
        Err(_) => json!("error"),
    }
}

fn opt_enc(text: Option<String>) -> Json {
    text.map_or(Json::Null, |t| enc(&t))
}

fn sorted_enc(names: impl IntoIterator<Item = String>) -> Json {
    let mut names: Vec<String> = names.into_iter().collect();
    names.sort_by(|a, b| pystr::compare(a, b));
    Json::Array(names.iter().map(|n| enc(n)).collect())
}

fn is_class_or_function_or_script(kind: &Js) -> bool {
    kind.is_function() || kind.is_class() || matches!(kind, Js::Script { .. })
}

type Pred = fn(&mut JsTree, NodeId) -> bool;

fn predicates() -> Vec<(&'static str, Pred)> {
    vec![
        ("literal", |t, n| is_literal(t, n)),
        ("while_true", |t, n| matches!(t.kind(n), Js::WhileStatement { .. }) && is_while_true(t, n)),
        ("simple", |t, n| is_simple_expression(t, n)),
        ("reference", |t, n| matches!(t.kind(n), Js::Identifier { .. }) && is_reference(t, n)),
        ("nan", |t, n| denotes_nan(t, n)),
        ("wrapper", |t, n| matches!(t.kind(n), Js::FunctionDeclaration { .. }) && declares_a_self_disabling_wrapper(t, n)),
        ("wrapper_code", |t, n| matches!(t.kind(n), Js::FunctionDeclaration { .. }) && has_the_code_of_a_self_disabling_wrapper(t, n)),
        ("returns", |t, n| t.kind(n).is_function() && returns_an_expression(t, n)),
        ("this", |t, n| is_class_or_function_or_script(t.kind(n)) && references_receiver_this(t, n)),
        ("shorthand_out", |t, n| matches!(t.kind(n), Js::Identifier { .. }) && shorthand_can_be_written_out(t, n)),
        ("by_shorthand", |t, n| matches!(t.kind(n), Js::Identifier { .. }) && spelled_by_a_shorthand(t, n)),
        ("may_run", |t, n| inline::may_run_code(t, &[Some(n)])),
        ("watched", |t, n| t.kind(n).is_statement() && declares_a_watched_name(t, &[n])),
        ("nested_scope", |t, n| inline::introduces_nested_scope(t, n)),
        ("reads_nothing", |t, n| t.kind(n).is_expression() && inline::reads_nothing_code_may_change(t, n)),
    ]
}

fn tree_row(tree: &mut JsTree, script: NodeId, row: &Json, tally: &mut Tally) {
    let index = Index::new(tree, script);
    let nodes = index.nodes.clone();
    let ix = |n: Option<NodeId>| -> Json { n.map_or(json!(-1), |n| json!(index.get(n).map_or(-2, |i| i as i64))) };
    let input = json!({ "src": row["src"] });
    tally.total += 1;
    tally.check("n", &input, &row["n"], &json!(nodes.len()));
    for (key, predicate) in predicates() {
        let hits: Vec<usize> = nodes.iter().enumerate().filter(|(_, n)| predicate(tree, **n)).map(|(i, _)| i).collect();
        tally.total += 1;
        tally.check(key, &input, &row[key], &json!(hits));
    }
    let mut fns: IndexMap<&'static str, Vec<Json>> = IndexMap::new();
    let mut push = |key: &'static str, value: Json| fns.entry(key).or_default().push(value);
    for (i, &n) in nodes.iter().enumerate() {
        if let Some(value) = extract_literal_value(tree, n).filter(|v| depth(v) <= 50) {
            push("literal_value", json!([i, v_enc(&value)]));
            let node = value_to_node(tree, &value);
            let text = node.map_or(Json::Null, |node| synth(tree, node));
            push("to_node", json!([i, text]));
        }
        if tree.kind(n).is_expression() {
            if let Some(sv) = string_value(tree, Some(n)) {
                push("string_value", json!([i, enc(&sv)]));
            }
        }
        if matches!(tree.kind(n), Js::Property { .. }) {
            push("property_key", json!([i, opt_enc(property_key(tree, n))]));
        }
        if matches!(tree.kind(n), Js::MemberExpression { .. }) {
            push("access_key", json!([i, opt_enc(access_key(tree, n))]));
        }
        if let Some(value) = integer_literal(tree, Some(n)) {
            push("integer", json!([i, value.to_string()]));
        }
        if let Some(t) = allocated_object_type(tree, Some(n)) {
            push("allocated", json!([i, t]));
        }
        push("landing", json!([i, value_landing(tree, n, None).map(|l| l.name())]));
        if let Some(parent) = tree.parent(n) {
            push("landing_up", json!([i, value_landing(tree, n, Some(parent)).map(|l| l.name())]));
        }
        if let Some(scope) = scope_decided_at(tree, n) {
            push("scope", json!([i, ix(Some(scope))]));
        }
        if is_class_or_function_or_script(tree.kind(n)) {
            push("this_list", json!([i, receiver_this_expressions(tree, n).into_iter().map(|t| ix(Some(t))).collect::<Vec<_>>()]));
        }
        if tree.kind(n).is_function() {
            if let Some(answered) = expression_a_call_answers(tree, n) {
                let allowed: HashSet<String> = answered.param_names.iter().cloned().collect();
                let closed: Vec<bool> = answered.parts.iter().map(|p| is_closed_expression(tree, *p, &allowed)).collect();
                push(
                    "answers",
                    json!([
                        i,
                        answered.parts.iter().map(|p| ix(Some(*p))).collect::<Vec<_>>(),
                        answered.param_names.iter().map(|p| enc(p)).collect::<Vec<_>>(),
                        closed
                    ]),
                );
            }
        }
        if tree.kind(n).is_expression() {
            let names = names_used_under_a_nested_scope(tree, n);
            if !names.is_empty() {
                push("deferred", json!([i, sorted_enc(names)]));
            }
            let events = collect_unconditional_evaluation(tree, n);
            if !events.is_empty() {
                push("events", json!([i, events.iter().map(|e| e.as_ref().map_or(Json::Null, |e| enc(e))).collect::<Vec<_>>()]));
            }
        }
        if let Some(body) = get_body(tree, n) {
            push("bodies", json!([i, body_completes_empty(tree, &body), body_returns_undefined(tree, &body)]));
        }
        if let Js::CallExpression { callee, arguments, .. } = tree.kind(n).clone() {
            if let Some(func) = strip_parens(tree, callee).filter(|f| tree.kind(*f).is_function()) {
                if let Some(answered) = expression_a_call_answers(tree, func) {
                    let subst = arguments_substitutable(tree, &arguments, &answered.param_names);
                    let safe = if subst {
                        json!(is_safe_iife_inline(tree, &answered.parts, &answered.param_names, &arguments, InlineOracles::default()))
                    } else {
                        Json::Null
                    };
                    push("iife", json!([i, subst, safe]));
                }
            }
        }
    }
    let expected = row["fn"].as_object().unwrap();
    for (key, expected) in expected {
        let got = fns.get(key.as_str()).map_or(json!([]), |v| Json::Array(v.clone()));
        tally.total += 1;
        tally.check(key, &input, expected, &got);
    }
    for key in fns.keys() {
        if !expected.contains_key(*key) {
            tally.total += 1;
            tally.fail(key, &input, &Json::Null, &Json::Array(fns[key].clone()));
        }
    }
    let names = collect_identifier_names(tree, script);
    tally.total += 1;
    tally.check("names", &input, &row["names"], &sorted_enc(names.iter().cloned()));
    let reversed: Vec<NodeId> = nodes[1..].iter().rev().copied().collect();
    let outermost: Vec<Json> = outermost_first(tree, reversed).into_iter().take(64).map(|n| ix(Some(n))).collect();
    tally.total += 1;
    tally.check("outermost", &input, &row["outermost"], &json!(outermost));
}

fn fresh(src: &str, k: usize) -> (JsTree, NodeId, NodeId) {
    let (tree, script) = testkit::parse(src).expect("the source parses");
    let node = tree.walk_in_order(script)[k];
    (tree, script, node)
}

fn edit_row(src: &str, edit: &Json, tally: &mut Tally) {
    let kind = edit[0].as_str().unwrap();
    let k = edit[1].as_u64().unwrap() as usize;
    let (mut tree, script, node) = fresh(src, k);
    let tree = &mut tree;
    let got = match kind {
        "rm_stmt" => {
            remove_statement(tree, node);
            json!([kind, k, synth(tree, script)])
        }
        "rm_decl" => {
            remove_declarator(tree, node);
            json!([kind, k, synth(tree, script)])
        }
        "prologue" => {
            let declaration = var_declaration(tree, &["zz1".to_string(), "zz2".to_string()]);
            insert_after_prologue(tree, node, vec![declaration]);
            json!([kind, k, synth(tree, script)])
        }
        "this_global" => {
            let made = rewrite_receiver_this_to_global(tree, node);
            json!([kind, k, made.len(), synth(tree, script)])
        }
        "subst" | "subst_opt" => {
            let optional = kind == "subst_opt";
            let object = tree.add(Js::identifier(if optional { "a" } else { "o" }));
            let property = tree.add(Js::identifier(if optional { "b" } else { "m" }));
            let replacement = tree.add(Js::MemberExpression { object: Some(object), property: Some(property), computed: false, optional });
            let done = if optional {
                substitute_use_position(tree, node, replacement, &mut |_, _| true, false)
            } else {
                substitute_use_position(tree, node, replacement, &mut |t, n| stands_in_a_with_body(t, n), false)
            };
            json!([kind, k, done, synth(tree, script)])
        }
        "sanitize" => {
            let body = tree.kind(node).function_body().unwrap();
            let statements = statement_list(tree, Some(body)).unwrap();
            let result = sanitize_inlined_body(tree, statements);
            let out = result.map_or(Json::Null, |stmts| Json::Array(stmts.into_iter().map(|s| synth(tree, s)).collect()));
            json!([kind, k, out])
        }
        "params" => {
            let Js::CallExpression { callee, arguments, .. } = tree.kind(node).clone() else { panic!("a call") };
            let func = strip_parens(tree, callee).unwrap();
            let answered = expression_a_call_answers(tree, func).unwrap();
            let params: Vec<NodeId> = tree.kind(func).function_params().unwrap().to_vec();
            let mut state = TransformerState::new();
            let mut parts = Vec::new();
            for part in answered.parts {
                if inline::introduces_nested_scope(tree, part) {
                    parts.push(Json::Null);
                    continue;
                }
                let result = substitute_params(tree, part, &params, &arguments, &mut state, None, &mut |t, n| stands_in_a_with_body(t, n));
                parts.push(synth(tree, result));
            }
            json!([kind, k, parts])
        }
        "end_value" => {
            let body = statement_list(tree, Some(node)).unwrap();
            let a = preserve_script_end_value(tree, body.clone(), true, true);
            let b = seed_script_end_value(tree, body.clone(), true);
            let changed = if !b.is_empty() && !body.is_empty() { json!(b[0] != body[0]) } else { Json::Null };
            json!([kind, k, a.len(), b.len(), changed])
        }
        other => panic!("unknown edit {}", other),
    };
    // Where the synthesizer of the reference raised on the edited tree (a function body that
    // `remove_statement` replaced by an empty statement: `_emit_block_node` reads `.body` of it;
    // temp/bugs/scripting-djs.md), only the edit's own answers are compared.
    let last = edit.as_array().unwrap().len() - 1;
    if edit[last] == "error" {
        let mut got = got.as_array().unwrap().clone();
        got[last] = json!("error");
        tally.total += 1;
        tally.check(kind, &json!({ "src": enc(src), "edit": edit }), edit, &Json::Array(got));
        return;
    }
    tally.total += 1;
    tally.check(kind, &json!({ "src": enc(src), "edit": edit }), edit, &got);
}

fn pure_row(row: &Json, tally: &mut Tally) {
    let mut tree = JsTree::new();
    let tree = &mut tree;
    let op = row["op"].as_str().unwrap();
    let got = match op {
        "keys" => {
            let Value::Object(o) = v_dec(&row["obj"]) else { panic!("an object") };
            let keys = own_property_keys(&o.borrow());
            json!(keys.iter().map(|k| enc(k)).collect::<Vec<_>>())
        }
        "read" => {
            let (outcome, value) = read_data_property(&v_dec(&row["obj"]), row["key"].as_str().unwrap());
            json!([outcome.name(), v_enc(&value)])
        }
        "points" => json!(code_points(&dec(&row["text"])).iter().map(|p| enc(p)).collect::<Vec<_>>()),
        "inherited" => {
            let t = row["type"].as_str().unwrap();
            let key = row["key"].as_str().unwrap();
            json!([
                property_is_inherited(t, key),
                property_provably_absent(tree, None, t, key),
                property_absent_from_written_chain(tree, None, t, key),
                property_is_inherited_from_an_intact_chain(tree, None, t, key),
                property_is_inherited_from_an_unwritten_chain(tree, None, t, key)
            ])
        }
        "plain" => {
            let p = dec(&row["p"]);
            json!([is_plain_pattern(&p, false), is_plain_pattern(&p, true)])
        }
        "ident" => {
            let name = dec(&row["name"]);
            json!([is_valid_identifier(&name), is_valid_property_key(&name)])
        }
        "fresh" => {
            let taken: HashSet<String> = row["taken"].as_array().unwrap().iter().map(|t| t.as_str().unwrap().to_string()).collect();
            json!(fresh_name(row["base"].as_str().unwrap(), &mut |c| taken.contains(c)))
        }
        "number" => {
            let Value::Number(x) = v_dec(&row["x"]) else { panic!("a number") };
            match make_numeric_literal(tree, x) {
                None => Json::Null,
                Some(node) => match tree.kind(node) {
                    Js::NumericLiteral { raw, .. } => json!(raw),
                    _ => unreachable!(),
                },
            }
        }
        "to_node" => {
            let value = v_dec(&row["v"]);
            let node = value_to_node(tree, &value);
            let folded = folded_literal(tree, &value);
            json!([node.map_or(Json::Null, |n| synth(tree, n)), folded.map_or(Json::Null, |n| synth(tree, n))])
        }
        "coerces" => json!(coerces_uninterceptably(tree, None, &v_dec(&row["v"]))),
        other => panic!("unknown pure op {}", other),
    };
    tally.total += 1;
    tally.check(op, row, &row["out"], &got);
}

#[test]
fn helpers_replay() {
    testkit::on_big_stack(|| {
        let mut tally = Tally::new("scripts_djs_helpers");
        for row in testkit::rows("scripts_djs_helpers") {
            match row["kind"].as_str().unwrap() {
                "pure" => pure_row(&row, &mut tally),
                "tree" => {
                    let src = dec(&row["src"]);
                    let Some((mut tree, script)) = testkit::parse(&src) else {
                        tally.total += 1;
                        tally.fail("parse", &row["src"], &json!("parsed"), &Json::Null);
                        continue;
                    };
                    tree_row(&mut tree, script, &row, &mut tally);
                    if let Some(edits) = row.get("edits").and_then(|e| e.as_array()) {
                        for edit in edits {
                            edit_row(&src, edit, &mut tally);
                        }
                    }
                }
                _ => {}
            }
        }
        tally.finish();
    });
}

#[test]
fn helpers_model_replay() {
    use crate::scripts::js::analysis::assembly::build_default;
    use crate::scripts::js::values::converts_uninterceptably;
    testkit::on_big_stack(|| {
        let mut tally = Tally::new("scripts_djs_helpers_model");
        for row in testkit::rows("scripts_djs_helpers") {
            if row["kind"] != "model" {
                continue;
            }
            let src = dec(&row["src"]);
            let Some((mut tree, script)) = testkit::parse(&src) else { continue };
            let model = build_default(&mut tree, script);
            let nodes = tree.walk_in_order(script);
            let mut got = Vec::new();
            for (i, &n) in nodes.iter().enumerate() {
                if !tree.kind(n).is_expression() {
                    continue;
                }
                if let Some(value) = denoted_value(&mut tree, Some(n), &model, &mut |_, v| converts_uninterceptably(v), None, None) {
                    got.push(json!([i, v_enc(&value)]));
                }
            }
            tally.total += 1;
            tally.check("denoted", &row["src"], &row["denoted"], &Json::Array(got));
        }
        tally.finish();
    });
}
