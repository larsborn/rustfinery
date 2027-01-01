//! Replays `conformance/core/scripts_djs_judgments_*.jsonl` (`temp/djs/gen/judgments_vectors.py`):
//! the registries, scripted runs of `ConversionSettlement`, what the model-free helpers of
//! `conversions` and `judgments` answer of every node of many parsed snippets, and
//! what `EffectJudgments` and the install scans answer.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use serde_json::{json, Map, Value as Json};

use super::*;
use crate::scripts::js::analysis::conversions::{is_direct_callee, owns_a_prototype, spread_out, stores_under_its_key, ConversionSettlement};
use crate::scripts::js::keys::testkit::{self, dec, Index, Tally};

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

fn number(value: f64) -> Json {
    if value.is_infinite() {
        return json!(if value > 0.0 { "inf" } else { "-inf" });
    }
    // The generator writes an integral value as an integer (exact in JSON either way).
    if value == value.trunc() && value.abs() < 9.223372036854775807e18 {
        return json!(value as i64);
    }
    json!(value)
}

fn free_answers(tree: &JsTree, index: &Index, n: NodeId) -> Map<String, Json> {
    let mut out = Map::new();
    let methods: Names = ["split", "m"].iter().map(|s| s.to_string()).collect();
    put(&mut out, "direct_callee", json!(is_direct_callee(tree, n)));
    put(&mut out, "owns_proto", json!(owns_a_prototype(tree, Some(n))));
    let kind = tree.kind(n);
    if matches!(kind, Js::MemberExpression { .. }) {
        put(&mut out, "stores", json!(stores_under_its_key(tree, n)));
        put(&mut out, "poison", json!(is_poison_pill_property(tree, n, &no_is_stricter())));
    }
    if let Js::CallExpression { arguments, .. } | Js::NewExpression { arguments, .. } = kind {
        let (values, hidden) = spread_out(tree, arguments);
        put(&mut out, "spread", json!([values.iter().map(|v| index.at(*v)).collect::<Vec<_>>(), hidden]));
    }
    if let Js::NewExpression { arguments, .. } = kind {
        put(&mut out, "array_pure", json!(array_construct_is_pure(tree, arguments)));
    }
    put(&mut out, "plain", json!(container_literal_access_is_plain(tree, Some(n))));
    put(&mut out, "litnum", literal_number(tree, n).map_or(Json::Null, number));
    put(&mut out, "reads_array", json!(method_call_reads_an_array(tree, n)));
    put(&mut out, "inert", json!(method_call_is_inert(tree, n, Some(&methods))));
    put(&mut out, "every_pos", json!(owns_every_position(tree, Some(n))));
    put(&mut out, "nowhere", json!(result_goes_nowhere(tree, n)));
    put(&mut out, "by_name", json!(is_called_by_name(tree, n)));
    if kind.is_function() {
        put(&mut out, "returns", json!(returns_on_every_path(tree, n)));
    }
    put(&mut out, "recv_type", literal_receiver_type(kind).map_or(Json::Null, |t| json!(t)));
    put(&mut out, "read_type", literal_read_type(kind).map_or(Json::Null, |t| json!(t)));
    out
}

fn sorted(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut items: Vec<String> = items.into_iter().collect();
    items.sort();
    items
}

#[test]
fn constants_and_settlement() {
    let mut tally = Tally::new("judgments_constants");
    for row in testkit::rows("scripts_djs_judgments") {
        if let Some(constants) = row.get("constants") {
            tally.total += 1;
            let mut pure = Map::new();
            for root in crate::scripts::js::builtins::PURE_INTRINSIC_ROOTS.iter() {
                pure.insert(root.to_string(), json!(pure_methods_of(root)));
            }
            let pure: Map<String, Json> = {
                let mut keys: Vec<&String> = pure.keys().collect();
                keys.sort();
                keys.into_iter().map(|k| (k.clone(), pure[k].clone())).collect()
            };
            tally.check("PURE_METHODS_OF", &json!("constants"), &constants["PURE_METHODS_OF"], &Json::Object(pure));
            let words = |list: &[&str]| json!(sorted(list.iter().map(|s| s.to_string())));
            tally.check("CONVERSION_KEYS", &json!("constants"), &constants["CONVERSION_KEYS"], &words(CONVERSION_KEYS));
            tally.check(
                "NON_FUNCTION_BUILDERS",
                &json!("constants"),
                &constants["NON_FUNCTION_BUILDERS"],
                &words(crate::scripts::js::analysis::conversions::NON_FUNCTION_BUILDERS),
            );
            tally.check("REGEXP_TEXT_KEYS", &json!("constants"), &constants["REGEXP_TEXT_KEYS"], &words(REGEXP_TEXT_KEYS));
            let data: Vec<&str> = SPEC_GLOBAL_INTRINSICS.iter().chain(HOST_GLOBAL_INTRINSICS).copied().collect();
            tally.check("GLOBAL_DATA_PROPERTIES", &json!("constants"), &constants["GLOBAL_DATA_PROPERTIES"], &words(&data));
        }
        if let Some(runs) = row.get("settlement") {
            for run in runs.as_array().unwrap() {
                tally.total += 1;
                let mut s = ConversionSettlement::new();
                let mut trace = Vec::new();
                for step in run.as_array().unwrap() {
                    let op = step[0].as_str().unwrap();
                    let arg = step[1].as_u64();
                    let answer = match op {
                        "settled" => json!(s.settled(arg.unwrap())),
                        "waits_on" => json!(s.waits_on(arg.unwrap())),
                        "defer" => {
                            s.defer(arg.unwrap());
                            Json::Null
                        }
                        "settle" => {
                            s.settle(arg.unwrap());
                            Json::Null
                        }
                        "reopen" => {
                            s.reopen();
                            Json::Null
                        }
                        other => panic!("unknown op {other}"),
                    };
                    trace.push(json!([op, step[1], answer, s.version, s.waiting]));
                }
                tally.check("settlement", &json!("settlement"), run, &Json::Array(trace));
            }
        }
    }
    tally.finish();
}

#[test]
fn model_free_helpers() {
    testkit::on_big_stack(|| {
        let mut tally = Tally::new("judgments_free");
        for row in testkit::rows("scripts_djs_judgments") {
            let Some(expected) = row.get("nodes") else { continue };
            let src = dec(&row["src"]);
            let input = json!(src.chars().take(200).collect::<String>());
            tally.total += 1;
            let Some((tree, script)) = testkit::parse(&src) else {
                tally.fail("parse", &input, &json!("parsed"), &json!("refused"));
                continue;
            };
            let index = Index::new(&tree, script);
            let mut got = Vec::new();
            for (k, n) in index.nodes.iter().enumerate() {
                let answers = free_answers(&tree, &index, *n);
                if !answers.is_empty() {
                    got.push(json!([k, Json::Object(answers)]));
                }
            }
            tally.check("nodes", &input, expected, &Json::Array(got));
        }
        tally.finish();
    });
}

const VALUE_TYPES: &[&str] = &[
    "str",
    "list",
    "float",
    "bool",
    "dict",
    "int",
    "RegExpObject",
    "JsFunctionExpression",
    "JsArrowFunctionExpression",
    "JsFunctionDeclaration",
    "set",
];

fn intr(value: Option<Intrinsic>) -> Json {
    match value {
        None => Json::Null,
        Some(Intrinsic::GlobalObject) => json!("<global>"),
        Some(Intrinsic::Named(name)) => json!(name),
    }
}

fn tri(value: Option<bool>) -> Json {
    match value {
        None => json!("unknown"),
        Some(b) => json!(b),
    }
}

fn model_answers(tree: &mut JsTree, script: NodeId, index: &Index) -> Json {
    use crate::scripts::js::analysis::assembly::build_semantic_model;
    use crate::scripts::js::analysis::environment::{FileKind, HostEnvironment};
    use crate::scripts::js::analysis::intrinsics::build_intrinsic_writes;
    use crate::scripts::js::analysis::model::{enclosing_function, is_member_write_target};
    use crate::scripts::js::analysis::summaries::{global_installs, intrinsics_pristine};

    let mut model = build_semantic_model(tree, script, HostEnvironment::Universal, false, FileKind::Script, true, &[]);
    let writes = Rc::new(build_intrinsic_writes(tree, &model, None));
    let pristine = intrinsics_pristine(tree, &model);
    let installs = global_installs(tree, &mut model);
    let settlement = Rc::new(RefCell::new(ConversionSettlement::new()));
    let records = Rc::new(RunRecords::new(Some(settlement.clone()), None, None));
    let model = Rc::new(RefCell::new(model));
    let effects = EffectJudgments::new(tree, model.clone(), None, writes, records, pristine, installs);
    let held = |set: &Option<std::collections::HashSet<NodeId>>| -> Json {
        match set {
            None => Json::Null,
            Some(set) => {
                let mut items: Vec<i64> = set.iter().map(|n| index.at(*n).as_i64().unwrap()).collect();
                items.sort();
                json!(items)
            }
        }
    };
    let ix = |n: Option<NodeId>| index.opt(n);

    let mut program = Map::new();
    program.insert("intrinsics_pristine".into(), json!(effects.intrinsics_pristine()));
    program.insert("global_pristine".into(), json!(effects.global_pristine()));
    program.insert("rebind".into(), json!(effects.code_may_rebind_a_global_name(tree)));
    program.insert("followed".into(), json!(effects.builtin_writes_followed()));
    program.insert("iterator".into(), json!(effects.array_iterator_conversion_untouched(tree)));
    program.insert("trusted_prototype".into(), json!(VALUE_TYPES.iter().filter(|t| effects.trusted_prototype(tree, t)).collect::<Vec<_>>()));
    program.insert("proto_unwritten".into(), json!(VALUE_TYPES.iter().filter(|t| effects.prototype_name_unwritten(t)).collect::<Vec<_>>()));
    program.insert("chain_intact".into(), json!(VALUE_TYPES.iter().filter(|t| effects.read_chain_intact(tree, t, None)).collect::<Vec<_>>()));
    program.insert("chain_unwritten".into(), json!(VALUE_TYPES.iter().filter(|t| effects.chain_roots_unwritten(t)).collect::<Vec<_>>()));
    program.insert(
        "installed_under".into(),
        json!(["x", "location", "f", "toString", "Math"].iter().filter(|k| effects.installed_under(k)).collect::<Vec<_>>()),
    );
    program.insert(
        "trusted_names".into(),
        json!(["Math", "Object", "Array", "String", "Symbol", "f", "x"].iter().filter(|k| effects.trusted_intrinsic_name(tree, k)).collect::<Vec<_>>()),
    );
    let builtins = [BuiltinFunction::new("push", false), BuiltinFunction::new("String", true)];
    program.insert("builtin_text".into(), json!(builtins.iter().map(|b| effects.builtin_function_text(tree, b)).collect::<Vec<_>>()));
    program.insert("builtin_named".into(), json!(builtins.iter().map(|b| effects.builtin_function_named(b)).collect::<Vec<_>>()));
    program.insert("builtin_ctor".into(), json!(builtins.iter().map(|b| effects.builtin_function_constructor_untouched(b)).collect::<Vec<_>>()));
    program.insert("regexp_text".into(), json!(effects.regexp_text(tree, &RegExpObject { source: "a+b".into() })));
    program.insert("foreign".into(), json!(effects.may_run_code_it_does_not_hold(tree)));
    let reach = effects.conversion_installs(tree).map_or(Json::Null, |s| held(&s.reach));
    program.insert("reach".into(), reach);
    let name_reach = effects.name_installs(tree).map_or(Json::Null, |s| held(&s.reach));
    program.insert("name_reach".into(), name_reach);

    let mut seen: std::collections::HashSet<BindingId> = std::collections::HashSet::new();
    let mut rows = Vec::new();
    let inert: Names = ["split", "m"].iter().map(|s| s.to_string()).collect();
    for (k, &n) in index.nodes.iter().enumerate() {
        let mut out = Map::new();
        let installs = effects.conversion_installs(tree);
        let kind = tree.kind(n).clone();
        if kind.is_expression() {
            put(&mut out, "intrinsic_of", intr(effects.intrinsic_of(tree, Some(n))));
            put(&mut out, "trusted", json!(effects.trusted_intrinsic(tree, Some(n))));
            put(&mut out, "unwritten", json!(effects.intrinsic_name_unwritten(tree, Some(n))));
            put(&mut out, "base_safe", json!(effects.base_is_safe(tree, n)));
            put(&mut out, "base_getter_safe", json!(effects.base_getter_safe(tree, n, None)));
            if let Some(installs) = &installs {
                put(&mut out, "may_hold", json!(installs.may_hold_function(tree, &effects, Some(n), 0)));
                let h = installs.held_functions(tree, &effects, Some(n), 0);
                put(&mut out, "held", if h.is_none() { json!("any") } else { held(&h) });
                put(&mut out, "spells_key", tri(installs.spells_key(tree, &effects, Some(n))));
            }
        }
        if kind.is_function() {
            put(&mut out, "escapes", json!(effects.function_escapes(tree, n)));
            put(&mut out, "closures", json!(effects.keeps_its_closures(tree, n)));
            put(&mut out, "stands", json!(effects.runs_where_it_stands(tree, n)));
            put(&mut out, "use", json!(effects.function_use(tree, n, &[]).value()));
            put(&mut out, "untouched", json!(effects.function_object_untouched(tree, n, &[])));
            put(&mut out, "conv_untouched", json!(effects.function_conversion_untouched(tree, n, &[])));
            put(&mut out, "keeps_name", json!(effects.function_keeps_its_name(tree, n)));
            put(&mut out, "uses_arguments", json!(effects.callee_uses_arguments(tree, n)));
            let root = effects.model().root;
            put(&mut out, "version_waits", json!(settlement.borrow().waits_on(tree.tree_version(root))));
        }
        if matches!(kind, Js::Identifier { .. }) {
            let binding = effects.model().resolve(tree, n);
            if let Some(binding) = binding {
                if seen.insert(binding) {
                    put(&mut out, "immutable", json!(effects.binding_is_immutable_container(tree, binding, None, None, false)));
                    put(&mut out, "immutable_inert", json!(effects.binding_is_immutable_container(tree, binding, Some(&inert), None, false)));
                    put(&mut out, "held_intrinsic", intr(effects.intrinsic_held_by(tree, binding)));
                    put(&mut out, "write_unobservable", json!(effects.write_unobservable(tree, binding)));
                    put(&mut out, "rest", json!(effects.is_rest_param(tree, binding)));
                    put(&mut out, "rest_array", json!(effects.holds_its_rest_array(tree, binding)));
                    put(&mut out, "contained", json!(effects.container_non_escaping(tree, binding)));
                    put(&mut out, "species", json!(effects.species_written(tree, binding)));
                    put(&mut out, "dead_zone", json!(effects.binding_reads_past_dead_zone(tree, binding, None)));
                    put(&mut out, "function_of", ix(effects.function_of(tree, Some(binding))));
                    put(&mut out, "unambiguous", ix(effects.unambiguous_function(tree, Some(binding))));
                    if let Some(func) = enclosing_function(tree, n) {
                        put(&mut out, "owns", json!(effects.owns_binding(binding, func, tree)));
                        put(&mut out, "fresh", json!(effects.fresh_container_origin(tree, binding, func)));
                    }
                }
            }
        }
        if let Js::MemberExpression { property, computed, .. } = kind {
            put(&mut out, "getter_free", json!(effects.member_read_getter_free(tree, n, None)));
            put(&mut out, "getter_free_read", json!(effects.getter_free_read(tree, n, None)));
            put(&mut out, "trusted_global", json!(effects.is_trusted_global_read(tree, n)));
            let alias = effects.trusted_global_alias_read(tree, n).map(|b| effects.model().arena[b].name.clone());
            put(&mut out, "alias_read", json!(alias));
            put(&mut out, "unobserved", json!(effects.store_unobserved(tree, n)));
            if let Some(func) = enclosing_function(tree, n) {
                if is_member_write_target(tree, n) {
                    let class = effects.member_write_class(tree, n, func, &mut HashMap::new());
                    out.insert("write_class".into(), json!(class as i64));
                }
            }
            if let Some(installs) = &installs {
                put(&mut out, "spells_member", tri(installs.spells_member_key(tree, &effects, property, computed)));
            }
        }
        if matches!(kind, Js::CallExpression { .. } | Js::NewExpression { .. } | Js::TaggedTemplateExpression { .. }) {
            put(&mut out, "pure_intrinsic", json!(effects.calls_a_pure_intrinsic(tree, n)));
            put(&mut out, "global_name", json!(effects.calls_through_a_global_name(tree, n)));
            let resolved = match effects.resolve_callee(tree, n) {
                None => Json::Null,
                Some(ResolvedCallee::Pure) => json!("pure"),
                Some(ResolvedCallee::Function(f)) => index.at(f),
            };
            put(&mut out, "resolved", resolved);
        }
        if matches!(kind, Js::NewExpression { .. }) {
            put(&mut out, "pure_construct", json!(effects.pure_construct(tree, n)));
        }
        if matches!(kind, Js::CallExpression { .. }) {
            put(&mut out, "static", ix(effects.static_callee(tree, n)));
            put(&mut out, "unambiguous_callee", ix(effects.unambiguous_callee(tree, n)));
            put(&mut out, "binds_callee", json!(effects.a_name_this_file_binds_holds_the_callee(tree, n)));
            put(&mut out, "unwritten_builtin", json!(effects.call_names_an_unwritten_builtin(tree, n, None)));
            if let Some(installs) = &installs {
                let mut found = Vec::new();
                for installer in installs.installers_of_call(tree, &effects, n) {
                    let spelled: Vec<Json> = [-1, 0, 3].iter().map(|t| tri(installs.install_spelled(tree, &effects, n, &installer, *t))).collect();
                    found.push(json!([installer, spelled]));
                }
                put(&mut out, "installers", json!(found));
            }
        }
        if !out.is_empty() {
            rows.push(json!([k, Json::Object(out)]));
        }
    }
    let root = effects.model().root;
    settlement.borrow_mut().settle(tree.tree_version(root));
    let mut settled = Vec::new();
    for (k, &n) in index.nodes.iter().enumerate() {
        if tree.kind(n).is_function() {
            settled.push(json!([k, effects.function_conversion_untouched(tree, n, &[]), effects.function_keeps_its_name(tree, n)]));
        }
    }
    json!({ "program": Json::Object(program), "nodes": rows, "settled": settled })
}

#[test]
fn effect_judgments() {
    testkit::on_big_stack(|| {
        let mut tally = Tally::new("judgments_model");
        for row in testkit::rows("scripts_djs_judgments") {
            let Some(expected) = row.get("model") else { continue };
            let src = dec(&row["src"]);
            let input = json!(src.chars().take(200).collect::<String>());
            tally.total += 1;
            let Some((mut tree, script)) = testkit::parse(&src) else {
                tally.fail("parse", &input, &json!("parsed"), &json!("refused"));
                continue;
            };
            let index = Index::new(&tree, script);
            let got = model_answers(&mut tree, script, &index);
            if tree.failed() {
                tally.fail("failed", &input, expected, &json!("tree failure"));
                continue;
            }
            for part in ["program", "nodes", "settled"] {
                tally.check(part, &input, &expected[part], &got[part]);
            }
        }
        tally.finish();
    });
}
