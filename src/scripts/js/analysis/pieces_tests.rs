//! Replays `conformance/core/scripts_djs_pieces_*.jsonl` (`temp/djs/gen/pieces_vectors.py`): the
//! pieces, the scope tree and the maps of a semantic model after a build from scratch and after a
//! few edits followed by an update in place, with the report of the update.
//!
//!     cargo test --lib --no-default-features --features scripting-js --target-dir temp/djs/target-pieces scripts::js::analysis::pieces::tests -- --nocapture

use std::collections::HashMap;

use serde_json::{json, Value as Json};

use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::assembly::{build_semantic_model, update_model_in_place};
use crate::scripts::js::analysis::environment::{FileKind, HostEnvironment};
use crate::scripts::js::analysis::changes::ModelChange;
use crate::scripts::js::analysis::model::{BindingId, PartItem, ScopeId, SemanticModel};
use crate::scripts::js::analysis::pieces::{Piece, ScopeEntry, TopDeclarations};
use crate::scripts::js::keys::testkit::{dec, enc, parse, rows};
use crate::scripts::js::model::{Js, JsTree, VarKind};

struct Dump<'m> {
    model: &'m SemanticModel,
    nodes: Vec<NodeId>,
    index: HashMap<NodeId, usize>,
    scopes: HashMap<ScopeId, usize>,
    order: Vec<ScopeId>,
}

impl<'m> Dump<'m> {
    fn new(model: &'m SemanticModel, tree: &JsTree, script: NodeId) -> Dump<'m> {
        let nodes = tree.walk_in_order(script);
        let index = nodes.iter().enumerate().map(|(k, n)| (*n, k)).collect();
        let mut scopes = HashMap::new();
        let mut order = Vec::new();
        let mut pending = vec![model.root_scope];
        while let Some(scope) = pending.pop() {
            scopes.insert(scope, order.len());
            order.push(scope);
            pending.extend(model.arena[scope].children.iter().rev().copied());
        }
        Dump { model, nodes, index, scopes, order }
    }

    fn at(&self, node: Option<NodeId>) -> Json {
        json!(node.and_then(|n| self.index.get(&n)).map_or(-1, |k| *k as i64))
    }

    fn scope(&self, scope: Option<ScopeId>) -> Json {
        match scope {
            None => Json::Null,
            Some(s) => match self.scopes.get(&s) {
                Some(k) => json!(format!("S{k}")),
                None => json!(format!("?{}", self.model.arena[s].kind.value())),
            },
        }
    }

    fn binding(&self, binding: Option<BindingId>) -> Json {
        match binding {
            None => Json::Null,
            Some(b) => {
                let b = &self.model.arena[b];
                json!([self.scope(Some(b.scope)), enc(&b.name)])
            }
        }
    }

    fn item(&self, item: &PartItem) -> Json {
        match item {
            PartItem::Node(n) => self.at(Some(*n)),
            PartItem::Region(u) => json!(format!("R{}", self.at(Some(*u)))),
            PartItem::Copy(c) => {
                let copy = &self.model.arena[*c];
                json!([self.at(Some(copy.declaration)), self.binding(Some(copy.block)), self.binding(Some(copy.var)), copy.conditional])
            }
        }
    }

    fn items(&self, items: &[PartItem]) -> Json {
        Json::Array(items.iter().map(|i| self.item(i)).collect())
    }

    fn nodes(&self, nodes: &[NodeId]) -> Json {
        Json::Array(nodes.iter().map(|n| self.at(Some(*n))).collect())
    }

    fn top(&self, top: &Option<TopDeclarations>) -> Json {
        let Some(top) = top else { return Json::Null };
        json!({
            "hoisted": top.hoisted.iter().map(|i| json!([enc(&i.name), i.kind.name(), self.at(Some(i.identifier)), i.copied])).collect::<Vec<_>>(),
            "into": self.nodes(&top.into_arguments),
            "imported": top.imported.iter().map(|i| json!([enc(&i.name), i.kind.name(), self.at(Some(i.identifier))])).collect::<Vec<_>>(),
            "lexical": top.lexical.iter().map(|i| json!([
                enc(&i.name), i.kind.name(), self.at(Some(i.identifier)), self.at(i.declaration),
                i.target.map_or(Json::Null, |t| json!([self.at(Some(t.home)), t.own_arguments]))
            ])).collect::<Vec<_>>(),
        })
    }

    fn sorted_names(names: &std::collections::HashSet<String>) -> Json {
        let mut names: Vec<&String> = names.iter().collect();
        names.sort_by(|a, b| crate::scripts::base::pystr::compare(a, b));
        Json::Array(names.into_iter().map(|n| enc(n)).collect())
    }

    fn piece(&self, unit: NodeId, piece: &Piece) -> Json {
        let entries: Vec<Json> = piece
            .entries
            .iter()
            .map(|(s, e)| {
                let items: Vec<Json> = e
                    .iter()
                    .map(|i| match i {
                        ScopeEntry::Scope(s) => self.scope(Some(*s)),
                        ScopeEntry::Region(u) => json!(format!("R{}", self.at(Some(*u)))),
                    })
                    .collect();
                json!([self.scope(Some(*s)), items])
            })
            .collect();
        json!({
            "unit": self.at(Some(unit)),
            "standing": self.scope(Some(piece.standing)),
            "scopes": piece.scopes.iter().map(|s| self.scope(Some(*s))).collect::<Vec<_>>(),
            "entries": entries,
            "walk": self.items(&piece.walk),
            "members": self.items(&piece.members),
            "holder_stores": self.nodes(&piece.holder_stores),
            "global_holder_stores": self.nodes(&piece.global_holder_stores),
            "hand_overs": self.items(&piece.hand_overs),
            "deletes": self.nodes(&piece.deletes),
            "identifiers": self.items(&piece.identifiers),
            "reflective": self.items(&piece.reflective),
            "exports": self.nodes(&piece.exports),
            "runs": piece.runs_another_module,
            "declarations": piece.declarations.iter().map(|(b, d)| json!([self.binding(Some(*b)), self.at(Some(*d))])).collect::<Vec<_>>(),
            "misdirected": piece.misdirected.iter().map(|(b, d)| json!([self.binding(Some(*b)), self.at(Some(*d))])).collect::<Vec<_>>(),
            "copies": self.items(&piece.copies),
            "top": self.top(&piece.top),
            "strict": piece.strict,
            "block_functions": Self::sorted_names(&piece.block_functions),
            "script_names": Self::sorted_names(&piece.script_names),
            "ends": piece.ends_the_prologue,
        })
    }

    fn dump(&self) -> Json {
        let model = self.model;
        let arena = &model.arena;
        let scopes: Vec<Json> = self
            .order
            .iter()
            .map(|s| {
                let scope = &arena[*s];
                let bindings: Vec<Json> = scope
                    .bindings
                    .iter()
                    .map(|(name, b)| json!([enc(name), arena[*b].kind.name(), self.nodes(&arena[*b].declarations)]))
                    .collect();
                json!([scope.kind.name(), self.at(Some(scope.node)), self.scope(scope.parent), scope.is_dynamic, self.scope(scope.function_body), bindings])
            })
            .collect();
        let mut node_scope = Vec::new();
        let mut binding_of = Vec::new();
        let mut misdirected = Vec::new();
        for (k, node) in self.nodes.iter().enumerate() {
            if let Some(s) = model.node_scope.get(node) {
                node_scope.push(json!([k, self.scope(Some(*s))]));
            }
            if let Some(b) = model.binding_of.get(node) {
                binding_of.push(json!([k, self.binding(Some(*b))]));
            }
            if let Some(b) = model.misdirected.get(node) {
                misdirected.push(json!([k, self.binding(*b)]));
            }
        }
        let copies: Vec<PartItem> = model.layers.annex_b_copies.iter().map(|c| PartItem::Copy(*c)).collect();
        json!({
            "scopes": scopes,
            "node_scope": node_scope,
            "binding_of": binding_of,
            "misdirected": misdirected,
            "pieces": model.pieces.iter().map(|(u, p)| self.piece(*u, p)).collect::<Vec<_>>(),
            "copies": self.items(&copies),
        })
    }

    fn report(&self, report: &ModelChange<crate::scripts::js::analysis::model::JsModel>) -> Json {
        let units = |set: &indexmap::IndexSet<NodeId>| {
            let mut out: Vec<i64> = set.iter().map(|u| self.at(Some(*u)).as_i64().unwrap()).collect();
            out.sort();
            json!(out)
        };
        let bindings = |set: &indexmap::IndexSet<BindingId>| {
            let mut out: Vec<String> = set.iter().map(|b| py_dumps(&self.binding(Some(*b)))).collect();
            out.sort();
            json!(out)
        };
        let mut published: Vec<(String, u16)> =
            report.published_bindings.iter().map(|(b, p)| (py_dumps(&self.binding(Some(*b))), p.value())).collect();
        published.sort();
        let mut renamed: Vec<String> = report.renamed_scopes.iter().map(|s| self.scope(Some(*s)).as_str().unwrap().to_string()).collect();
        renamed.sort();
        let mut facts: Vec<&str> = report.facts.iter().map(|f| f.value()).collect();
        facts.sort();
        json!({
            "rebuilt": units(&report.rebuilt_units),
            "new": units(&report.new_units),
            "dropped": units(&report.dropped_units),
            "relisted": units(&report.relisted_units),
            "reheld": units(&report.reheld_units),
            "published": published.into_iter().map(|(b, p)| json!([b, p])).collect::<Vec<_>>(),
            "made": bindings(&report.new_bindings),
            "gone": bindings(&report.dropped_bindings),
            "renamed": renamed,
            "facts": facts,
        })
    }
}

/// `json.dumps` with the defaults of Python (`', '`, `': '`, ASCII only).
fn py_dumps(value: &Json) -> String {
    match value {
        Json::Null => "null".into(),
        Json::Bool(b) => b.to_string(),
        Json::Number(n) => n.to_string(),
        Json::String(s) => {
            let mut out = String::from("\"");
            for c in s.chars() {
                match c {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    '\u{8}' => out.push_str("\\b"),
                    '\u{c}' => out.push_str("\\f"),
                    c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                        let mut units = [0u16; 2];
                        for u in c.encode_utf16(&mut units) {
                            out.push_str(&format!("\\u{:04x}", u));
                        }
                    }
                    c => out.push(c),
                }
            }
            out.push('"');
            out
        }
        Json::Array(items) => format!("[{}]", items.iter().map(py_dumps).collect::<Vec<_>>().join(", ")),
        Json::Object(map) => format!("{{{}}}", map.iter().map(|(k, v)| format!("{}: {}", py_dumps(&json!(k)), py_dumps(v))).collect::<Vec<_>>().join(", ")),
    }
}

fn build(tree: &mut JsTree, script: NodeId, variant: &Json) -> SemanticModel {
    let environment = variant.get("environment").and_then(|v| v.as_str()).map_or(HostEnvironment::Universal, |v| HostEnvironment::from_value(v).unwrap());
    let file_kind = match variant.get("file_kind").and_then(|v| v.as_str()) {
        None | Some("script") => FileKind::Script,
        Some("commonjs") => FileKind::Commonjs,
        Some("es-module") => FileKind::EsModule,
        Some("commonjs-or-es-module") => FileKind::CommonjsOrEsModule,
        Some(other) => panic!("file kind {other}"),
    };
    let trust_eval = variant.get("trust_eval").and_then(|v| v.as_bool()).unwrap_or(false);
    build_semantic_model(tree, script, environment, trust_eval, file_kind, true, &[])
}

fn apply(tree: &mut JsTree, script: NodeId, edit: &Json) {
    let kind = edit[0].as_str().unwrap();
    let k = edit[1].as_i64().unwrap();
    let nodes = tree.walk_in_order(script);
    match kind {
        "name" => {
            let value = dec(&edit[2]);
            tree.edit(nodes[k as usize], |node| {
                if let Js::Identifier { name, .. } = node {
                    *name = value;
                }
            });
        }
        "let" => tree.edit(nodes[k as usize], |node| {
            if let Js::VariableDeclaration { kind, .. } = node {
                *kind = VarKind::Let;
            }
        }),
        "remove" => {
            let mut node = nodes[k as usize];
            if edit[2].as_str() == Some("inner") {
                if let Js::BlockStatement { body, .. } = tree.kind(node) {
                    node = body[0];
                }
            }
            tree.remove_from_parent(node);
        }
        "swap" => {
            let Js::Script { body, .. } = tree.kind(script) else { panic!("a script") };
            let mut body = body.clone();
            body.swap(0, 1);
            tree.set_body(script, body);
        }
        other => panic!("edit {other}"),
    }
}

fn first_difference(path: &str, a: &Json, b: &Json) -> Option<String> {
    match (a, b) {
        (Json::Object(x), Json::Object(y)) => {
            for (k, v) in x {
                if let Some(d) = first_difference(&format!("{path}.{k}"), v, y.get(k).unwrap_or(&Json::Null)) {
                    return Some(d);
                }
            }
            None
        }
        (Json::Array(x), Json::Array(y)) => {
            for (i, (v, w)) in x.iter().zip(y.iter()).enumerate() {
                if let Some(d) = first_difference(&format!("{path}[{i}]"), v, w) {
                    return Some(d);
                }
            }
            if x.len() != y.len() {
                return Some(format!("{path}: length {} != {}", x.len(), y.len()));
            }
            None
        }
        _ if a == b => None,
        _ => Some(format!("{path}: expected {a} got {b}")),
    }
}

/// Runs one closure on a thread with a large stack, turning a panic into `Err`.
fn guarded<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    let handle = std::thread::Builder::new().stack_size(256 << 20).spawn(f).unwrap();
    handle.join().map_err(|e| {
        e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_else(|| "panic".into())
    })
}

#[test]
fn pieces_vectors() {
    let rows = rows("scripts_djs_pieces");
    let (mut ok, mut bad, mut panics) = (0usize, 0usize, 0usize);
    let mut shown = 0;
    let mut panic_kinds: HashMap<String, usize> = HashMap::new();
    for row in &rows {
        let src = dec(&row["src"]);
        let variant = row["variant"].clone();
        let expected_build = row.get("build").cloned();
        let edits: Vec<Json> = row.get("edits").and_then(|e| e.as_array().cloned()).unwrap_or_default();
        let mut cases: Vec<(Option<Json>, Json)> = vec![(None, json!({"build": expected_build.clone().unwrap_or(Json::Null), "err": row.get("err")}))];
        for edit in edits {
            cases.push((Some(edit["edit"].clone()), edit));
        }
        for (edit, expected) in cases {
            let (src2, variant2, edit2) = (src.clone(), variant.clone(), edit.clone());
            let got = guarded(move || {
                let Some((mut tree, script)) = parse(&src2) else { return json!("unparsed") };
                let mut model = build(&mut tree, script, &variant2);
                if tree.failed() {
                    return json!({"err": "failed"});
                }
                match edit2 {
                    None => json!({"build": Dump::new(&model, &tree, script).dump()}),
                    Some(edit) => {
                        let since = tree.tree_version(script);
                        apply(&mut tree, script, &edit);
                        update_model_in_place(&mut tree, &mut model, since);
                        if tree.failed() {
                            return json!({"err": "failed"});
                        }
                        let dump = Dump::new(&model, &tree, script);
                        json!({"model": dump.dump(), "report": dump.report(&model.change)})
                    }
                }
            });
            let got = match got {
                Ok(got) => got,
                Err(message) => {
                    panics += 1;
                    let key: String = message.chars().take(80).collect();
                    *panic_kinds.entry(key).or_default() += 1;
                    continue;
                }
            };
            let wanted = match &edit {
                None => match expected.get("err") {
                    Some(Json::String(_)) => json!({"err": "failed"}),
                    _ => json!({"build": expected["build"]}),
                },
                Some(_) => match expected.get("err") {
                    Some(_) => json!({"err": "failed"}),
                    None => json!({"model": expected["model"], "report": expected["report"]}),
                },
            };
            if wanted == got {
                ok += 1;
            } else {
                bad += 1;
                if shown < 8 {
                    shown += 1;
                    eprintln!("MISMATCH {:?} {:?} {:?}: {}", src.chars().take(100).collect::<String>(), variant, edit, first_difference("", &wanted, &got).unwrap_or_default());
                }
            }
        }
    }
    let mut kinds: Vec<_> = panic_kinds.into_iter().collect();
    kinds.sort_by(|a, b| b.1.cmp(&a.1));
    for (k, n) in kinds.iter().take(10) {
        eprintln!("PANIC x{n}: {k}");
    }
    eprintln!("pieces vectors: {ok} agree, {bad} differ, {panics} panic");
    assert_eq!((bad, panics), (0, 0));
}

/// Replays `conformance/core/scripts_djs_pieces_reach.jsonl` (`temp/djs/gen/pieces_reach_vectors.py`):
/// scripted `take`/`drop` runs of a `reach::NoteIndex`.
#[test]
fn reach_vectors() {
    use crate::scripts::js::analysis::changes::{EffectFact, Fact, ProgramFact};
    use crate::scripts::js::analysis::reach::{readers_of_the_code_of, Holder, NoteIndex, SubjectKey, Where};
    use crate::scripts::js::analysis::reads::{new_notes, ReadKind, Subject};

    fn holder(value: &str) -> Holder {
        [Holder::Part, Holder::LastStep, Holder::Flow, Holder::Store, Holder::Places, Holder::Answer]
            .into_iter()
            .find(|h| h.value() == value)
            .unwrap()
    }
    fn fact(item: &Json) -> Fact {
        let value = item[1].as_str().unwrap();
        match item[0].as_str().unwrap() {
            "program" => Fact::Program(ProgramFact::from_value(value).unwrap()),
            _ => Fact::Effect(EffectFact::from_value(value).unwrap()),
        }
    }
    fn fact_out(fact: &Fact) -> Json {
        match fact {
            Fact::Program(f) => json!(["program", f.value()]),
            Fact::Effect(f) => json!(["effect", f.value()]),
            other => panic!("{other:?}"),
        }
    }

    let rows = rows("scripts_djs_pieces_reach");
    let (mut ok, mut bad) = (0usize, 0usize);
    for row in &rows {
        let (tree, script) = parse(row["src"].as_str().unwrap()).unwrap();
        let nodes = tree.walk_in_order(script);
        let index_of: HashMap<NodeId, usize> = nodes.iter().enumerate().map(|(k, n)| (*n, k)).collect();
        let specs = row["notes"].as_array().unwrap();
        let notes: Vec<_> = specs.iter().map(|_| new_notes::<crate::scripts::js::analysis::model::JsModel>()).collect();
        for (k, spec) in specs.iter().enumerate() {
            let mut n = notes[k].borrow_mut();
            for read in spec["reads"].as_array().unwrap() {
                let kind = ReadKind::from_value(read[0].as_str().unwrap()).unwrap();
                let subject = match &read[1] {
                    Json::Object(m) => Subject::Name(m["n"].as_str().unwrap().to_string()),
                    v => Subject::Node(nodes[v.as_u64().unwrap() as usize]),
                };
                n.read(subject, kind);
            }
            for unit in spec["units"].as_array().unwrap() {
                n.looked_at(nodes[unit.as_u64().unwrap() as usize]);
            }
            let facts: Vec<Fact> = spec["facts"].as_array().unwrap().iter().map(fact).collect();
            if !facts.is_empty() {
                n.read_facts(facts);
            }
            if spec["whole"].as_bool().unwrap() {
                n.whole = true;
            }
        }
        for (k, spec) in specs.iter().enumerate() {
            for j in spec["taken"].as_array().unwrap() {
                let other = notes[j.as_u64().unwrap() as usize].clone();
                notes[k].borrow_mut().took(&other);
            }
        }
        let mut index = NoteIndex::default();
        for step in row["steps"].as_array().unwrap() {
            let op = &step["op"];
            let owner = (holder(op[1].as_str().unwrap()), nodes[op[2].as_u64().unwrap() as usize]);
            let taken = &notes[op[3].as_u64().unwrap() as usize];
            match op[0].as_str().unwrap() {
                "take" => index.take(owner, Some(taken)),
                _ => index.drop(owner, Some(taken)),
            }
            let mut holdings: Vec<Json> = index
                .holdings()
                .into_iter()
                .map(|(place, entry)| {
                    let (category, at) = match place {
                        Where::Subject(SubjectKey::Node(n)) => ("subject", json!(index_of[&n])),
                        Where::Subject(SubjectKey::Name(s)) => ("subject", json!({"n": s})),
                        Where::Subject(other) => panic!("{other:?}"),
                        Where::Unit(n) => ("unit", json!(index_of[&n])),
                        Where::Fact(f) => ("fact", fact_out(&f)),
                        Where::Whole => ("whole", Json::Null),
                    };
                    let mut owned: Vec<(String, usize, Vec<&str>)> = entry
                        .into_iter()
                        .map(|((h, n), kinds)| {
                            let mut kinds: Vec<&str> = kinds.kinds().into_iter().map(|k| k.value()).collect();
                            kinds.sort();
                            (h.value().to_string(), index_of[&n], kinds)
                        })
                        .collect();
                    owned.sort();
                    json!([category, at, owned.into_iter().map(|(h, n, k)| json!([h, n, k])).collect::<Vec<_>>()])
                })
                .collect();
            holdings.sort_by_key(py_dumps);
            let mut named: Vec<&str> = index.states_named().into_iter().map(|s| s.name()).collect();
            named.sort();
            let probe: Vec<NodeId> = step["probe"].as_array().unwrap().iter().map(|k| nodes[k.as_u64().unwrap() as usize]).collect();
            let readers = index.owners_of(readers_of_the_code_of(&tree, &index, probe));
            let mut readers: Vec<(String, usize)> = readers.into_iter().map(|(h, n)| (h.value().to_string(), index_of[&n])).collect();
            readers.sort();
            let got = json!({
                "holdings": holdings,
                "named": named,
                "readers": readers.into_iter().map(|(h, n)| json!([h, n])).collect::<Vec<_>>(),
            });
            let wanted = json!({"holdings": step["holdings"], "named": step["named"], "readers": step["readers"]});
            if got == wanted {
                ok += 1;
            } else {
                bad += 1;
                if bad <= 5 {
                    eprintln!("MISMATCH {:?}: {}", op, first_difference("", &wanted, &got).unwrap_or_default());
                }
            }
        }
    }
    eprintln!("reach vectors: {ok} agree, {bad} differ");
    assert_eq!(bad, 0);
}
