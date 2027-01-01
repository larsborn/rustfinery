//! A differential test of `src/scripts/ps1/analysis/textops.rs` (and its `strre` regex layer)
//! against `refinery.lib.scripts.ps1.analysis.textops` and Python's `re`, recorded by
//! `conformance/tools/scripts_ps1_textops_vectors.py` into `conformance/core/scripts_ps1_textops*.jsonl`.
//!
//! A row the Rust side answers with `Unsupported` where Python answers is counted and printed,
//! never accepted as a different answer. `RF_VERBOSE` prints every difference.
#![cfg(feature = "scripting-ps1")]

use std::fs;
use std::path::Path;

use num_bigint::BigInt;
use rustfinery::scripts::base::pystr;
use rustfinery::scripts::ps1::analysis::textops as X;
use rustfinery::scripts::ps1::analysis::textops::strre;
use rustfinery::scripts::ps1::analysis::values::decimal::Decimal;
use rustfinery::scripts::ps1::analysis::values::{ArrayRef, Fact, Payload, ValueSettings};
use rustfinery::scripts::ps1::data::named_type;
use serde_json::{json, Value as Json};

fn text_in(j: &Json) -> String {
    if let Some(s) = j.get("s") {
        return s.as_str().unwrap().to_string();
    }
    j["u"].as_array().unwrap().iter().map(|c| pystr::chr(c.as_u64().unwrap() as u32).unwrap()).collect()
}

fn text_out(s: &str) -> Json {
    let n = pystr::len(s);
    if n > 2000 {
        return json!({"L": [n, text_out(pystr::slice(s, 0, 64)), text_out(pystr::slice(s, n - 64, n))]});
    }
    if s.chars().any(pystr::is_surrogate) {
        return json!({"u": s.chars().map(pystr::ord).collect::<Vec<u32>>()});
    }
    json!({"s": s})
}

fn payload_in(j: &Json) -> Payload {
    if let Some(b) = j.get("b") {
        return Payload::Bool(b.as_bool().unwrap());
    }
    if let Some(i) = j.get("i") {
        return Payload::Int(i.as_str().unwrap().parse().unwrap());
    }
    if let Some(f) = j.get("f") {
        return Payload::Float(pystr::float(f.as_str().unwrap()).unwrap());
    }
    if let Some(d) = j.get("d") {
        let d = d.as_array().unwrap();
        let digits: Vec<u8> = d[1].as_str().unwrap().bytes().map(|b| b - b'0').collect();
        return Payload::Decimal(Decimal::from_tuple(d[0].as_u64().unwrap() == 1, &digits, d[2].as_i64().unwrap()));
    }
    if let Some(a) = j.get("a") {
        return Payload::Tuple(a.as_array().unwrap().iter().map(fact_in).collect());
    }
    Payload::Str(text_in(j))
}

fn fact_in(j: &Json) -> Fact {
    match j {
        Json::String(s) if s == "U" => Fact::Unknown,
        Json::String(s) if s == "N" => Fact::Null,
        _ => {
            if let Some(t) = j.get("t") {
                return Fact::Typed(named_type(t.as_str().unwrap()));
            }
            if let Some(t) = j.get("A") {
                return Fact::Array(ArrayRef::new(named_type(t.as_str().unwrap()), j["e"].as_array().unwrap().iter().map(fact_in).collect()));
            }
            Fact::constant(named_type(j["c"].as_str().unwrap()), payload_in(&j["p"]))
        }
    }
}

fn payload_out(p: &Payload) -> Json {
    match p {
        Payload::Bool(b) => json!({"b": b}),
        Payload::Int(i) => json!({"i": i.to_string()}),
        Payload::Float(f) => json!({"f": rustfinery::value::float_repr(*f)}),
        Payload::Decimal(d) => {
            let (sign, digits, exponent) = d.as_tuple();
            let digits: String = digits.iter().map(|b| (b + b'0') as char).collect();
            json!({"d": [sign, digits, exponent]})
        }
        Payload::Str(s) => text_out(s),
        Payload::Tuple(items) => json!({"a": items.iter().map(fact_out).collect::<Vec<Json>>()}),
    }
}

fn fact_out(f: &Fact) -> Json {
    match f {
        Fact::Unknown => json!("U"),
        Fact::Null => json!("N"),
        Fact::Typed(t) => json!({"t": t.to_string()}),
        Fact::Constant(c) => json!({"c": c.ty.to_string(), "p": payload_out(&c.payload)}),
        Fact::Array(a) => json!({"A": a.ty().to_string(), "e": a.elements().iter().map(fact_out).collect::<Vec<Json>>()}),
    }
}

fn raised(name: &str) -> Json {
    json!({"raise": name})
}

fn opt_text(v: Option<String>) -> Json {
    v.map_or(Json::Null, |s| text_out(&s))
}

fn regex_result(r: Result<String, X::RegexError>) -> Result<Json, String> {
    match r {
        Ok(s) => Ok(text_out(&s)),
        Err(X::RegexError::Dotnet) => Ok(raised("DotnetRegexError")),
        Err(X::RegexError::Re(_)) => Ok(raised("PatternError")),
        Err(X::RegexError::Unsupported(m)) => Err(m),
    }
}

fn char_offset(text: &str, byte: usize) -> usize {
    pystr::len(&text[..byte])
}

/// What one `re` row records, computed by `strre`.
fn re_result(row: &Json) -> Result<Json, String> {
    let pattern = text_in(&row["pattern"]);
    let flags = row["flags"].as_u64().unwrap() as u32;
    let subject = text_in(&row["text"]);
    let compiled = match strre::compile(&pattern, flags) {
        Ok(c) => c,
        Err(strre::ReError::Error(_)) => return Ok(raised("PatternError")),
        Err(strre::ReError::Overflow) => return Ok(raised("OverflowError")),
        Err(strre::ReError::Recursion) => return Ok(raised("RecursionError")),
        Err(strre::ReError::Unsupported(m)) => return Err(m),
    };
    let unsupported = |e: strre::ReError| format!("{:?}", e);
    let mut matches = Vec::new();
    for m in compiled.find_iter(&subject).map_err(unsupported)? {
        let groups: Vec<Json> = (1..=compiled.groups()).map(|g| m.group(g).map_or(Json::Null, text_out)).collect();
        matches.push(json!([char_offset(&subject, m.start()), char_offset(&subject, m.end()), groups]));
    }
    let split: Vec<Json> =
        compiled.split(&subject, 0).map_err(unsupported)?.into_iter().map(|p| p.map_or(Json::Null, |s| text_out(&s))).collect();
    let sub = compiled
        .sub_with::<()>(&subject, |m| Ok(format!("<{}>", m.whole())))
        .map_err(unsupported)?
        .unwrap();
    let span = |m: Option<strre::StrMatch>| m.map_or(Json::Null, |m| json!([char_offset(&subject, m.start()), char_offset(&subject, m.end())]));
    let search = span(compiled.search(&subject).map_err(unsupported)?);
    let full = span(compiled.fullmatch(&subject).map_err(unsupported)?);
    let names: Vec<Json> = compiled.groupindex().iter().map(|(k, v)| json!([k, v])).collect();
    Ok(json!({
        "groups": compiled.groups(),
        "names": names,
        "matches": matches,
        "split": split,
        "sub": text_out(&sub),
        "search": search,
        "full": full,
    }))
}

fn method_arg(j: &Json) -> X::MethodArg {
    match j {
        Json::Number(n) => X::MethodArg::Int(BigInt::from(n.as_i64().unwrap())),
        other => X::MethodArg::Str(text_in(other)),
    }
}

fn facts(j: &Json) -> Vec<Fact> {
    j.as_array().unwrap().iter().map(fact_in).collect()
}

fn small() -> ValueSettings {
    ValueSettings { max_size: 8, separator: None }
}

/// What one textops row records, computed by the port.
fn textops_result(row: &Json) -> Result<Json, String> {
    let a = row["args"].as_array().unwrap();
    let f = row["fn"].as_str().unwrap();
    let settings = ValueSettings::default();
    Ok(match f {
        "dotnet_regex_pattern" => regex_result(X::dotnet_regex_pattern(&text_in(&a[0])))?,
        "reads_alike_from_the_right" => json!(X::reads_alike_from_the_right(&text_in(&a[0]))),
        "dotnet_regex_replace" => regex_result(X::dotnet_regex_replace(
            &text_in(&a[0]),
            &text_in(&a[1]),
            &text_in(&a[2]),
            a[3].as_u64().unwrap() as u32,
        ))?,
        "dotnet_from_base64" => X::dotnet_from_base64(&text_in(&a[0])).map_or(Json::Null, |b| json!(hex(&b))),
        "apply_string_method" => {
            let args: Vec<X::MethodArg> = a[2].as_array().unwrap().iter().map(method_arg).collect();
            match X::apply_string_method(&text_in(&a[0]), a[1].as_str().unwrap(), &args) {
                Ok(X::MethodValue::Str(s)) => text_out(&s),
                Ok(X::MethodValue::Int(i)) => json!({"i": i.to_string()}),
                Ok(X::MethodValue::Bool(b)) => json!({"b": b}),
                Ok(X::MethodValue::List(l)) => json!({"list": l.iter().map(|s| text_out(s)).collect::<Vec<Json>>()}),
                Err(e) => raised(e.class_name()),
            }
        }
        "format_arguments" => X::format_arguments(&fact_in(&a[0])).map_or(Json::Null, |v| json!(v.iter().map(fact_out).collect::<Vec<Json>>())),
        "format_text" => opt_text(X::format_text(&text_in(&a[0]), &facts(&a[1]))),
        "dotnet_decoded" => opt_text(X::dotnet_decoded(a[0].as_str().unwrap(), &unhex(a[1].as_str().unwrap()))),
        "stream_reader_text" => opt_text(X::stream_reader_text(&unhex(a[0].as_str().unwrap()), a[1].as_str().unwrap())),
        "split_unary" => fact_out(&X::split_unary(&fact_in(&a[0]))),
        "string_method" => fact_out(&X::string_method(&fact_in(&a[0]), a[1].as_str().unwrap(), &facts(&a[2]), &settings)),
        "string_method_small" => fact_out(&X::string_method(&fact_in(&a[0]), a[1].as_str().unwrap(), &facts(&a[2]), &small())),
        "convert_method" => fact_out(&X::convert_method(a[0].as_str().unwrap(), &facts(&a[1]))),
        "decoded_text" => fact_out(&X::decoded_text(&fact_in(&a[0]), a[1].as_str().unwrap())),
        "math_method" => fact_out(&X::math_method(a[0].as_str().unwrap(), &facts(&a[1]))),
        "string_static" => fact_out(&X::string_static(a[0].as_str().unwrap(), &facts(&a[1]), &settings)),
        "string_static_small" => fact_out(&X::string_static(a[0].as_str().unwrap(), &facts(&a[1]), &small())),
        "split_operator" => fact_out(&X::split_operator(&fact_in(&a[0]), &fact_in(&a[1]), a[2].as_bool().unwrap())),
        "replace_operator" => fact_out(&X::replace_operator(&fact_in(&a[0]), &fact_in(&a[1]), a[2].as_bool().unwrap(), &settings)),
        "replace_operator_small" => fact_out(&X::replace_operator(&fact_in(&a[0]), &fact_in(&a[1]), a[2].as_bool().unwrap(), &small())),
        "match_operator" => match X::match_operator(&fact_in(&a[0]), &fact_in(&a[1]), a[2].as_bool().unwrap()) {
            None => Json::Null,
            Some((found, table)) => {
                json!([found, table.iter().map(|(k, v)| json!([k, text_out(v)])).collect::<Vec<Json>>()])
            }
        },
        "like_operator" => fact_out(&X::like_operator(&fact_in(&a[0]), &fact_in(&a[1]), a[2].as_bool().unwrap())),
        "join_operator" => fact_out(&X::join_operator(&fact_in(&a[0]), &fact_in(&a[1]), &settings)),
        "join_operator_small" => fact_out(&X::join_operator(&fact_in(&a[0]), &fact_in(&a[1]), &small())),
        other => return Err(format!("unknown function {}", other)),
    })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|k| u8::from_str_radix(&s[k..k + 2], 16).unwrap()).collect()
}

fn run(file: &str, compute: fn(&Json) -> Result<Json, String>) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core").join(file);
    let content = fs::read_to_string(&path).unwrap();
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let (mut passed, mut failed, mut unsupported) = (0, 0, 0);
    for (line, raw) in content.lines().enumerate() {
        let row: Json = serde_json::from_str(raw).unwrap();
        let expected = &row["result"];
        match compute(&row) {
            Ok(actual) if actual == *expected => passed += 1,
            Ok(actual) => {
                failed += 1;
                if verbose || failed <= 10 {
                    let mut shown = row.clone();
                    shown.as_object_mut().unwrap().remove("result");
                    let clip = |j: &Json| j.to_string().chars().take(600).collect::<String>();
                    eprintln!("{}:{}: {}\n  expected {}\n  actual   {}", file, line + 1, clip(&shown), clip(expected), clip(&actual));
                }
            }
            Err(message) => {
                unsupported += 1;
                if verbose || unsupported <= 5 {
                    eprintln!("{}:{}: unsupported ({}): {}", file, line + 1, message, raw.chars().take(300).collect::<String>());
                }
            }
        }
    }
    eprintln!("{}: {} passed, {} failed, {} unsupported", file, passed, failed, unsupported);
    assert_eq!(failed, 0, "{} rows of {} differ", failed, file);
}

#[test]
fn python_re_over_str() {
    run("scripts_ps1_textops_re.jsonl", re_result);
}

#[test]
fn textops_strings() {
    run("scripts_ps1_textops.jsonl", textops_result);
}

#[test]
fn textops_facts() {
    run("scripts_ps1_textops_facts.jsonl", textops_result);
}

// ------------------------------------------------------------------------------------------------
// mutation, handoff, variable_types over parsed snippets
// ------------------------------------------------------------------------------------------------

mod models {
    use std::collections::HashMap;
    use std::rc::Rc;

    use rustfinery::scripts::base::analysis::cycles::{BodySite, CycleModel};
    use rustfinery::scripts::base::NodeId;
    use rustfinery::scripts::ps1::analysis::blocks::{build_block_model, Shadowed};
    use rustfinery::scripts::ps1::analysis::cfg::build_control_flow_model;
    use rustfinery::scripts::ps1::analysis::dataflow::build_variable_flow;
    use rustfinery::scripts::ps1::analysis::dominance::build_dominance;
    use rustfinery::scripts::ps1::analysis::handoff::{assignment_handoff, object_handoff, CallTrust};
    use rustfinery::scripts::ps1::analysis::model::{build_semantic_model, written_call_slot};
    use rustfinery::scripts::ps1::analysis::mutation::value_after;
    use rustfinery::scripts::ps1::analysis::variable_types as VT;
    use rustfinery::scripts::ps1::ast::stored_value;
    use rustfinery::scripts::ps1::model::{Ps1, Ps1Tree};
    use rustfinery::scripts::ps1::parser::Parser;
    use rustfinery::scripts::ps1::synth::Synthesizer;
    use serde_json::{json, Value as Json};

    pub fn model_result(row: &Json) -> Result<Json, String> {
        let src = row["src"].as_str().unwrap();
        let mut tree = Ps1Tree::new();
        tree.set_frame_limit(1 << 20, 0);
        let root = Parser::new(src, &mut tree).parse().ok_or("does not parse")?;
        if tree.take_failure().is_some() {
            return Err("the parser failed".into());
        }
        let nodes = tree.walk_in_order(root);
        let ids: HashMap<NodeId, usize> = nodes.iter().enumerate().map(|(k, &n)| (n, k)).collect();
        let semantic = Rc::new(build_semantic_model(&mut tree, root));
        let control = Rc::new(build_control_flow_model(&mut tree, root));
        let blocks = Rc::new(build_block_model(root, Shadowed::new()));
        let dominance = Rc::new(build_dominance(control.clone()));
        let site_blocks = blocks.clone();
        let body_site: BodySite<Ps1> = Rc::new(move |tree: &Ps1Tree, owner: NodeId| site_blocks.body_site(tree, owner));
        let cycles = Rc::new(CycleModel::new(control.clone(), Some(body_site)));
        let flow = build_variable_flow(semantic.clone(), control.clone(), dominance, blocks, cycles, None);
        let trusting = CallTrust { trusts: Rc::new(|_| true), closed_at: Rc::new(|_, _| true) };
        let doubting = CallTrust { trusts: Rc::new(|_| false), closed_at: Rc::new(|_, _| false) };
        let (mut variables, mut assigns, mut after, mut constrained) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let name = |t: Option<rustfinery::scripts::ps1::dotnet::TypeName>| t.map_or(Json::Null, |t| json!(t.to_string()));
        for &node in &nodes {
            match tree.kind(node) {
                Ps1::Variable { .. } => {
                    let t = VT::type_at(&tree, node, &flow);
                    let o = VT::non_null_type_at(&tree, node, &flow, None);
                    variables.push(json!([
                        ids[&node],
                        name(t),
                        name(o),
                        object_handoff(&tree, node, &trusting).name(),
                        object_handoff(&tree, node, &doubting).name()
                    ]));
                    if written_call_slot(&tree, node).is_some() {
                        let write = flow.reaching_definition(&tree, node);
                        let previous = write
                            .filter(|&w| matches!(tree.kind(w), Ps1::Variable { .. }))
                            .and_then(|w| stored_value(&tree, w))
                            .and_then(|s| s.value)
                            .filter(|&v| tree.kind(v).is_expression());
                        if let Some(previous) = previous {
                            let result = value_after(&mut tree, node, previous);
                            let text = result.map_or(Json::Null, |r| json!(Synthesizer::new().convert(&mut tree, r)));
                            after.push(json!([ids[&node], ids[&previous], text]));
                        }
                    }
                    let stored = stored_value(&tree, node).and_then(|s| s.value).filter(|&v| tree.kind(v).is_expression());
                    if let Some(value) = stored {
                        let converted = VT::value_under_declared_constraint(&mut tree, node, value);
                        let text = converted.map_or(Json::Null, |r| json!(Synthesizer::new().convert(&mut tree, r)));
                        let binding = semantic.binding_of(node).map(|b| semantic.binding(b));
                        constrained.push(json!([ids[&node], text, VT::constraint_converts(&tree, binding, value)]));
                    }
                }
                Ps1::AssignmentExpression { .. } => {
                    assigns.push(json!([
                        ids[&node],
                        assignment_handoff(&tree, node, &trusting).name(),
                        assignment_handoff(&tree, node, &doubting).name()
                    ]));
                }
                _ => {}
            }
        }
        if tree.take_failure().is_some() {
            return Err("a step failed".into());
        }
        Ok(json!({"src": src, "variables": variables, "assigns": assigns, "after": after, "constrained": constrained}))
    }
}

#[test]
fn mutation_handoff_variable_types() {
    // A model row is its own expectation (no `result` key): compare the whole row and report the
    // first differing section.
    run("scripts_ps1_textops_models.jsonl", |row| {
        let actual = models::model_result(row)?;
        for key in ["variables", "assigns", "after", "constrained"] {
            if actual[key] != row[key] {
                return Ok(json!({"section": key, "expected": row[key], "actual": actual[key]}));
            }
        }
        Ok(Json::Null)
    });
}
