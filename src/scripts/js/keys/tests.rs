//! Replays `conformance/core/scripts_djs_keys*.jsonl` (`temp/djs/gen/keys_vectors.py`): what the
//! key helpers answer of every node of many parsed snippets, and a scripted run of one
//! `KeyAssumptions` with edits, `forget`, `sweep`, `look_at_what_waits` and `KeyReveals`.

use std::rc::Rc;

use indexmap::IndexMap;
use serde_json::{json, Value as Json};

use super::testkit::{climb_out, dec, hs, names_out, ohs, on_big_stack, parse, rows, Index, Tally};
use super::*;

const KEY_NAMES: &[&str] = &[
    "constructor", "eval", "defineProperty", "call", "apply", "prototype", "__proto__", "0", "1", "length", "toString", "a", "x", "null",
    "true", "undefined",
];
const CODE_NAMES: &[&str] = &["eval", "Function", "constructor", "setTimeout", "x"];

fn spelling_out(index: &Index, value: &Option<KeySpelling>) -> Json {
    match value {
        None => Json::Null,
        Some(KeySpelling::Text(t)) => json!({ "t": hs(t) }),
        Some(KeySpelling::Node(n)) => index.at(*n),
    }
}

fn items_out(index: &Index, items: &[(NodeId, Option<Names>)]) -> Json {
    Json::Array(items.iter().map(|(k, v)| json!([index.at(*k), v.as_ref().map_or(Json::Null, |v| names_out(v))])).collect())
}

fn places_out(places: &IndexMap<KeyPlace, Names>) -> Json {
    Json::Array(places.iter().map(|((o, t), v)| json!([o, t, names_out(v)])).collect())
}

fn strings(texts: &[String]) -> Json {
    Json::Array(texts.iter().map(|s| hs(s)).collect())
}

fn is_call(tree: &JsTree, n: NodeId) -> bool {
    matches!(tree.kind(n), Js::CallExpression { .. } | Js::NewExpression { .. })
}

fn matters() -> TextMatters {
    Rc::new(|_tree: &JsTree, _index: usize, texts: &ArgumentTexts| {
        texts.spelled.iter().chain(texts.held.iter()).filter(|t| t.contains('(')).cloned().collect()
    })
}

fn callee_names(tree: &JsTree, node: NodeId) -> Names {
    match tree.kind(node) {
        Js::Identifier { name, .. } if CODE_NAMES.contains(&name.as_str()) => [name.clone()].into_iter().collect(),
        _ => Names::new(),
    }
}

fn keys_row(tree: &mut JsTree, script: NodeId) -> serde_json::Map<String, Json> {
    let index = Index::new(tree, script);
    let key_names = names(KEY_NAMES);
    let mut row = serde_json::Map::new();
    row.insert("n".into(), json!(index.nodes.len()));
    let mut flags = vec![];
    let mut ek = vec![];
    let mut ksb = vec![];
    let mut ct = vec![];
    let mut kt = vec![];
    let mut aim = vec![];
    let mut cri = vec![];
    let mut ir = vec![];
    let mut ai = vec![];
    let mut ss = vec![];
    let mut ca = vec![];
    let mut sup = vec![];
    let mut plus = vec![];
    let t: &JsTree = tree;
    for (i, &n) in index.nodes.iter().enumerate() {
        let s = Some(n);
        let mut bits = 0;
        bits |= if evaluates_to_a_primitive(t, s) { 1 } else { 0 };
        bits |= if may_be_callable(t, s) { 2 } else { 0 };
        bits |= if may_be_object(t, s) { 4 } else { 0 };
        bits |= if spelled_whole(t, s) { 8 } else { 0 };
        bits |= if string_spells(t, s, "caller") { 16 } else { 0 };
        bits |= if string_spells(t, s, "constructor") { 32 } else { 0 };
        flags.push(json!(bits));
        if let Some(text) = expression_key(t, s) {
            ek.push(json!([i, hs(&text)]));
            let string = static_string(t, s).is_some();
            let climb: Vec<(Json, String)> = spelled_upward(t, n, text, string).map(|(m, x)| (index.at(m), x)).collect();
            if climb.len() > 1 {
                sup.push(json!([i, string, climb_out(&climb)]));
            }
        }
        let spelled = keys_spelled_by(t, s);
        if !spelled.is_empty() {
            ksb.push(json!([i, strings(&spelled)]));
        }
        let texts = code_texts(t, s, &unheld());
        if !texts.is_empty() {
            ct.push(json!([i, strings(&texts)]));
        }
        if is_keyed(t.kind(n)) {
            let a = KeyAssumptions::default();
            let is_ = key_is(t, n, &key_names, &a);
            let a2 = KeyAssumptions::default();
            let named = key_named(t, n, &a2);
            kt.push(json!([
                i,
                ohs(&key_text(t, n)),
                spelling_out(&index, &key_text_or_node(t, n)),
                key_may_be(t, n, &key_names),
                is_,
                items_out(&index, &a.items()),
                ohs(&named),
                items_out(&index, &a2.items()),
                key_spells(t, n, "caller"),
                key_spells(t, n, "constructor"),
            ]));
        }
        if let Js::MemberExpression { .. } = t.kind(n) {
            let a = KeyAssumptions::default();
            let m = accessor_install_method(t, n, &a);
            if m.is_some() || !a.items().is_empty() {
                aim.push(json!([i, ohs(&m), items_out(&index, &a.items())]));
            }
            if let Some(c) = call_reading_an_installer(t, n) {
                cri.push(json!([i, index.at(c)]));
            }
        }
        if is_call(t, n) {
            let read = installers_read(t, n);
            if !read.is_empty() {
                ir.push(json!([i, read.iter().map(|(m, r)| json!([index.at(*m), r])).collect::<Vec<_>>()]));
            }
            ca.push(json!([
                i,
                (0..4).map(|k| index.opt(call_argument(t, n, k))).collect::<Vec<_>>(),
                (0..3).map(|k| ohs(&argument_key(t, n, k))).collect::<Vec<_>>(),
                (0..3).map(|k| spelling_out(&index, &argument_spelled(t, n, k))).collect::<Vec<_>>(),
            ]));
        }
        if let Js::CallExpression { .. } = t.kind(n) {
            let installs = accessor_installs(t, n);
            if !installs.is_empty() {
                ai.push(json!([i, installs.iter().map(|x| json!([index.opt(x.target), ohs(&x.key)])).collect::<Vec<_>>()]));
            }
            let a = KeyAssumptions::default();
            let stores = stores_spelled_by(t, n, &a);
            if !stores.is_empty() || !a.items().is_empty() {
                ss.push(json!([
                    i,
                    stores
                        .iter()
                        .map(|s| json!([index.at(s.target), s.keys.iter().map(|k| spelling_out(&index, k)).collect::<Vec<_>>()]))
                        .collect::<Vec<_>>(),
                    items_out(&index, &a.items()),
                ]));
            }
        }
        if let Js::BinaryExpression { operator, .. } = t.kind(n) {
            if operator == "+" {
                plus.push(n);
            }
        }
    }
    for (key, value) in [
        ("flags", flags),
        ("ek", ek),
        ("ksb", ksb),
        ("ct", ct),
        ("kt", kt),
        ("aim", aim),
        ("cri", cri),
        ("ir", ir),
        ("ai", ai),
        ("ss", ss),
        ("ca", ca),
        ("sup", sup),
    ] {
        row.insert(key.into(), Json::Array(value));
    }
    if !plus.is_empty() {
        row.insert("cs".into(), json!([concatenation_spells(t, &plus, "caller"), concatenation_spells(t, &plus, "constructor")]));
    }
    row.insert("sc".into(), scenario(tree, script, &index));
    row
}

fn scenario(tree: &mut JsTree, script: NodeId, index: &Index) -> Json {
    let code_names = names(CODE_NAMES);
    let key_names = names(KEY_NAMES);
    let nodes = &index.nodes;
    let mut known: IndexMap<KeyPlace, Names> = IndexMap::new();
    {
        let t: &JsTree = tree;
        let computed: Vec<NodeId> =
            nodes.iter().copied().filter(|&n| is_keyed(t.kind(n)) && key_text(t, n).is_none() && key_of(t, n).is_some()).collect();
        for (k, &owner) in computed.iter().enumerate() {
            if k % 3 == 1 {
                if let Some(place) = key_place(t, key_of(t, owner).unwrap()) {
                    known.insert(place, if k % 2 == 1 { names(&["eval", "Function"]) } else { names(&["constructor"]) });
                }
            }
        }
        let calls: Vec<NodeId> = nodes.iter().copied().filter(|&n| is_call(t, n) && !call_arguments(t, n).is_empty()).collect();
        for (k, &call) in calls.iter().enumerate() {
            if k % 4 == 1 {
                if let Some(place) = text_place(t, call_arguments(t, call)[0]) {
                    known.insert(place, names(&["run()", "x"]));
                }
            }
        }
    }
    let kk = Rc::new(KnownKeys::new(known.clone()));
    let a = KeyAssumptions::new(kk.clone());
    let mut log = vec![];
    {
        let t: &JsTree = tree;
        for (i, &n) in nodes.iter().enumerate() {
            if is_keyed(t.kind(n)) {
                log.push(json!(["ki", i, key_is(t, n, &key_names, &a)]));
                let ht = t.parent(n).filter(|p| matches!(t.kind(*p), Js::CallExpression { .. }));
                log.push(json!(["ck", i, ohs(&code_key(t, n, &code_names, &a, ht))]));
                if i % 3 == 0 {
                    log.push(json!(["kn", i, ohs(&key_named(t, n, &a))]));
                }
            }
            if is_call(t, n) {
                log.push(json!(["cct", i, strings(&call_code_texts(t, n, 0, &a, matters()))]));
                if let Some(callee) = call_callee(t, n) {
                    if let Js::Identifier { .. } = t.kind(callee) {
                        a.check_callee(callee, n, &code_names, Rc::new(callee_names), i % 2 == 0);
                    }
                }
            }
            if let Js::ConditionalExpression { .. } = t.kind(n) {
                log.push(json!(["ctx", i, strings(&code_texts(t, Some(n), &a))]));
            }
        }
    }
    let items0 = a.items();
    let mut out = serde_json::Map::new();
    out.insert("known".into(), places_out(&known));
    out.insert("log".into(), Json::Array(log));
    out.insert("items".into(), items_out(index, &items0));
    let mut edits: Vec<(NodeId, Js)> = vec![];
    {
        let t: &JsTree = tree;
        for (i, &n) in nodes.iter().enumerate() {
            if i % 2 == 0 && is_keyed(t.kind(n)) && key_text(t, n).is_none() {
                if let Some(key) = key_of(t, n) {
                    edits.push((key, Js::StringLiteral { value: Some("eval".into()), raw: "'eval'".into(), terminated: true }));
                }
            }
            if is_call(t, n) {
                let arguments = call_arguments(t, n);
                if i % 2 == 0 && !arguments.is_empty() && !spelled_whole(t, Some(arguments[0])) {
                    edits.push((arguments[0], Js::StringLiteral { value: Some("run()".into()), raw: "'run()'".into(), terminated: true }));
                }
                if i % 4 == 0 {
                    if let Some(callee) = call_callee(t, n) {
                        if let Js::Identifier { .. } = t.kind(callee) {
                            edits.push((callee, Js::identifier("eval")));
                        }
                    }
                }
            }
        }
    }
    let edits: Vec<(NodeId, NodeId)> = edits.into_iter().map(|(old, kind)| (old, tree.add(kind))).collect();
    let mut done = vec![];
    for (old, new) in edits {
        done.push(json!(tree.replace_in_parent(old, new)));
    }
    out.insert("edits".into(), Json::Array(done));
    let t: &JsTree = tree;
    let mut drained = vec![];
    a.forget(t, items0.iter().step_by(2).map(|(k, _)| *k), Some(script));
    drained.push(a.drained());
    a.sweep(t, script, &mut |t, n| spelled_texts(t, n), &mut callee_names);
    drained.push(a.drained());
    a.look_at_what_waits(t, script, &mut |t, n| spelled_texts(t, n), &mut callee_names);
    drained.push(a.drained());
    out.insert("drained".into(), Json::Array(drained.iter().map(places_out).collect()));
    out.insert("holds".into(), json!(a.holds(items0.iter().map(|(k, v)| (*k, v.as_ref())))));
    out.insert("items2".into(), items_out(index, &a.items()));
    out.insert("rb".into(), Json::Array(items0.iter().map(|(k, _)| json!(a.revealed_by(*k, "eval"))).collect()));
    let b = KeyAssumptions::default();
    b.take(items0.iter().skip(1).step_by(2).map(|(k, v)| (*k, v.as_ref())));
    out.insert("covers".into(), json!([a.covers(&b), b.covers(&a)]));
    let mut reveals = KeyReveals::new(kk);
    for d in &drained {
        reveals.take(d);
    }
    let learned = reveals.learned();
    out.insert("kr".into(), json!([reveals.revealed(), learned.map_or(Json::Null, |l| places_out(&l.places))]));
    Json::Object(out)
}

#[test]
fn keys_vectors() {
    on_big_stack(|| {
        let mut tally = Tally::new("keys");
        for row in rows("scripts_djs_keys") {
            tally.total += 1;
            let src = dec(&row["src"]);
            let Some((mut tree, script)) = parse(&src) else {
                tally.fail("parse", &row["src"], &json!("parses"), &json!("refused"));
                continue;
            };
            let got = keys_row(&mut tree, script);
            for (key, value) in &got {
                let expected = row.get(key).cloned().unwrap_or(Json::Null);
                tally.check(key, &row["src"], &expected, value);
            }
            if row.get("cs").is_some() && !got.contains_key("cs") {
                tally.fail("cs", &row["src"], &row["cs"], &Json::Null);
            }
        }
        tally.finish();
    });
}
