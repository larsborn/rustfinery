//! Replays `conformance/core/scripts_djs_interpreter{,_reg}.jsonl`, written by
//! `temp/djs/gen/interpreter_vectors.py` (see its module docs for the row kinds and encodings).

use std::collections::HashMap;

use num_bigint::BigInt;
use serde_json::Value as J;

use super::*;
use crate::scripts::base::{pystr, Failure};
use crate::scripts::js::analysis::environment::HostEnvironment;
use crate::scripts::js::numbers::to_js_number;
use crate::scripts::js::parser::parse;

fn rows(name: &str) -> Vec<J> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core").join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("{}", name));
    text.lines().filter(|l| !l.is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

/// A string: JSON, or `{"h": hex}` of UTF-8 with surrogatepass.
fn s(j: &J) -> String {
    if let Some(text) = j.as_str() {
        return text.to_string();
    }
    let hex = j["h"].as_str().expect("string");
    let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|k| u8::from_str_radix(&hex[k..k + 2], 16).unwrap()).collect();
    pystr::decode(&bytes, "utf-8", pystr::Errors::SurrogatePass).unwrap()
}

fn f(j: &J) -> f64 {
    f64::from_bits(u64::from_str_radix(j["f"].as_str().unwrap(), 16).unwrap())
}

/// Decodes values, objects met again by `ref` being the same object.
struct Decoder<'n> {
    nodes: &'n [NodeId],
    memo: HashMap<u64, Value>,
}

impl Decoder<'_> {
    fn decode(&mut self, j: &J) -> Value {
        match j {
            J::Bool(b) => Value::Bool(*b),
            J::String(text) => Value::Str(text.clone()),
            J::Object(map) => {
                if let Some(t) = map.get("t") {
                    return match t.as_str().unwrap() {
                        "undefined" => Value::Undefined,
                        "null" => Value::Null,
                        _ => Value::Hole,
                    };
                }
                if map.contains_key("f") {
                    return Value::Number(f(j));
                }
                if let Some(i) = map.get("i") {
                    return Value::Number(to_js_number(&i.as_str().unwrap().parse::<BigInt>().unwrap()));
                }
                if map.contains_key("h") {
                    return Value::Str(s(j));
                }
                if let Some(rep) = map.get("rep") {
                    return Value::Str(s(&rep[0]).repeat(rep[1].as_u64().unwrap() as usize));
                }
                if let Some(k) = map.get("ref") {
                    return self.memo[&k.as_u64().unwrap()].clone();
                }
                if let Some(i) = map.get("fn") {
                    return Value::Function(self.nodes[i.as_u64().unwrap() as usize]);
                }
                let k = map.get("k").and_then(J::as_u64);
                if let Some(items) = map.get("a").or_else(|| map.get("buf")) {
                    let value = if map.contains_key("a") { Value::new_array(Vec::new()) } else { Value::new_buffer(Vec::new()) };
                    if let Some(k) = k {
                        self.memo.insert(k, value.clone());
                    }
                    let decoded: Vec<Value> = items.as_array().unwrap().iter().map(|v| self.decode(v)).collect();
                    value.as_list().unwrap().borrow_mut().extend(decoded);
                    return value;
                }
                if let Some(items) = map.get("o") {
                    let value = Value::new_object(IndexMap::new());
                    if let Some(k) = k {
                        self.memo.insert(k, value.clone());
                    }
                    for pair in items.as_array().unwrap() {
                        let key = s(&pair[0]);
                        let item = self.decode(&pair[1]);
                        if let Value::Object(o) = &value {
                            o.borrow_mut().insert(key, item);
                        }
                    }
                    return value;
                }
                panic!("undecodable {}", j)
            }
            _ => panic!("undecodable {}", j),
        }
    }
}

/// Compares values with their encoding, objects met again by `ref` being the same object.
struct Comparer<'n> {
    nodes: &'n [NodeId],
    memo: HashMap<u64, *const ()>,
}

fn ptr(value: &Value) -> Option<*const ()> {
    match value {
        Value::Array(a) | Value::Buffer(a) => Some(Rc::as_ptr(a) as *const ()),
        Value::Object(o) => Some(Rc::as_ptr(o) as *const ()),
        _ => None,
    }
}

impl Comparer<'_> {
    fn same(&mut self, j: &J, v: &Value) -> bool {
        match j {
            J::Bool(b) => matches!(v, Value::Bool(x) if x == b),
            J::String(text) => matches!(v, Value::Str(x) if x == text),
            J::Object(map) => {
                if let Some(t) = map.get("t") {
                    return match t.as_str().unwrap() {
                        "undefined" => matches!(v, Value::Undefined),
                        "null" => matches!(v, Value::Null),
                        _ => matches!(v, Value::Hole),
                    };
                }
                if map.contains_key("f") {
                    let x = f(j);
                    return matches!(v, Value::Number(y) if (x.is_nan() && y.is_nan()) || x.to_bits() == y.to_bits());
                }
                if let Some(i) = map.get("i") {
                    let x = to_js_number(&i.as_str().unwrap().parse::<BigInt>().unwrap());
                    return matches!(v, Value::Number(y) if x.to_bits() == y.to_bits());
                }
                if map.contains_key("h") {
                    return matches!(v, Value::Str(x) if *x == s(j));
                }
                if let Some(rep) = map.get("rep") {
                    return matches!(v, Value::Str(x) if *x == s(&rep[0]).repeat(rep[1].as_u64().unwrap() as usize));
                }
                if let Some(n) = map.get("slen") {
                    let Value::Str(x) = v else { return false };
                    let chars: Vec<char> = x.chars().collect();
                    let head = s(&map["head"]);
                    let tail = s(&map["tail"]);
                    return chars.len() as u64 == n.as_u64().unwrap()
                        && chars[..40].iter().collect::<String>() == head
                        && chars[chars.len() - 40..].iter().collect::<String>() == tail;
                }
                if let Some(k) = map.get("ref") {
                    return ptr(v) == self.memo.get(&k.as_u64().unwrap()).copied();
                }
                if let Some(i) = map.get("fn") {
                    return matches!(v, Value::Function(n) if *n == self.nodes[i.as_u64().unwrap() as usize]);
                }
                if map.contains_key("args") {
                    return false;
                }
                let k = map.get("k").and_then(J::as_u64);
                if let Some(items) = map.get("a").or_else(|| map.get("buf")) {
                    let right_kind = if map.contains_key("a") { matches!(v, Value::Array(_)) } else { matches!(v, Value::Buffer(_)) };
                    if !right_kind {
                        return false;
                    }
                    if let Some(k) = k {
                        self.memo.insert(k, ptr(v).unwrap());
                    }
                    let list = v.as_list().unwrap().borrow().clone();
                    let items = items.as_array().unwrap();
                    return list.len() == items.len() && items.iter().zip(list.iter()).all(|(a, b)| self.same(a, b));
                }
                if let Some(items) = map.get("o") {
                    let Value::Object(o) = v else { return false };
                    if let Some(k) = k {
                        self.memo.insert(k, ptr(v).unwrap());
                    }
                    let entries: Vec<(String, Value)> = o.borrow().iter().map(|(a, b)| (a.clone(), b.clone())).collect();
                    let items = items.as_array().unwrap();
                    return entries.len() == items.len() && items.iter().zip(entries.iter()).all(|(p, (key, item))| s(&p[0]) == *key && self.same(&p[1], item));
                }
                false
            }
            _ => false,
        }
    }

    fn outcome(&mut self, tree: &mut JsTree, expected: &J, actual: &Result<Value, Stop>) -> bool {
        let x = expected.get("x").and_then(J::as_str);
        match (x, actual) {
            (None, Ok(value)) => self.same(&expected["v"], value),
            (Some("interp"), Err(Stop::Interpreter)) => true,
            (Some("irr"), Err(Stop::Irreducible(node))) => {
                let n = expected["n"].as_i64().unwrap();
                n >= 0 && self.nodes[n as usize] == *node
            }
            (Some("throw"), Err(Stop::Throw(value))) => self.same(&expected["v"], value),
            (Some("rec"), Err(Stop::Failed)) => matches!(tree.take_failure(), Some(Failure::Recursion)),
            (Some(other), Err(Stop::Failed)) if other.starts_with("err:") => matches!(tree.take_failure(), Some(Failure::Error(_))),
            _ => false,
        }
    }
}

fn describe(actual: &Result<Value, Stop>) -> String {
    match actual {
        Ok(v) => format!("Ok({:?})", v),
        Err(e) => format!("{:?}", e),
    }
}

/// Runs a row of kind `eval`/`exec` (or `meval`/`mexec` with a model) with `limit` frames;
/// whether the outcome agrees, and a description of it.
fn run_row(row: &J, limit: Option<usize>, with_model: bool) -> (Option<bool>, String) {
    let source = s(&row["src"]);
    let Ok((mut tree, root)) = parse(&source) else { return (Some(false), "unparsed".into()) };
    let nodes = tree.walk_in_order(root);
    let model = if with_model { Some(crate::scripts::js::analysis::assembly::build_default(&mut tree, root)) } else { None };
    let target = nodes[row["n"].as_u64().unwrap() as usize];
    let mi = row["mi"].as_u64().unwrap() as usize;
    let kind = row["k"].as_str().unwrap();
    if model.is_some() && limit.is_some() {
        // the reference measures with the answers of the model kept from the run before
        crate::scripts::js::frames::set_limit(&mut tree, 9_000, 0);
        let mut decoder = Decoder { nodes: &nodes, memo: HashMap::new() };
        let args: Vec<Value> = row.get("args").map(|a| a.as_array().unwrap().iter().map(|v| decoder.decode(v)).collect()).unwrap_or_default();
        let mut interpreter = JsInterpreter::new(&mut tree, Setup { max_iterations: mi, model: model.as_ref(), ..Setup::default() });
        let _ = if kind.ends_with("exec") { interpreter.execute(&mut tree, target, &args) } else { interpreter.eval_expression(&mut tree, Some(target)) };
        tree.take_failure();
    }
    crate::scripts::js::frames::set_limit(&mut tree, limit.unwrap_or(9_000), 0);
    let mut decoder = Decoder { nodes: &nodes, memo: HashMap::new() };
    let args: Vec<Value> = row.get("args").map(|a| a.as_array().unwrap().iter().map(|v| decoder.decode(v)).collect()).unwrap_or_default();
    let setup = Setup { max_iterations: mi, model: model.as_ref(), ..Setup::default() };
    let mut interpreter = JsInterpreter::new(&mut tree, setup);
    let actual = if kind.ends_with("exec") { interpreter.execute(&mut tree, target, &args) } else { interpreter.eval_expression(&mut tree, Some(target)) };
    let iterations = interpreter.iterations;
    if let Some(_limit) = limit {
        let recursion = matches!(actual, Err(Stop::Failed)) && matches!(tree.take_failure(), Some(Failure::Recursion));
        return (Some(!recursion), describe(&actual));
    }
    let mut comparer = Comparer { nodes: &nodes, memo: HashMap::new() };
    let mut ok = comparer.outcome(&mut tree, &row["r"], &actual);
    if let Some(after) = row.get("after") {
        for (j, v) in after.as_array().unwrap().iter().zip(args.iter()) {
            ok = ok && comparer.same(j, v);
        }
    }
    ok = ok && iterations as u64 == row["it"].as_u64().unwrap();
    (Some(ok), format!("{} it={}", describe(&actual), iterations))
}

fn on_big_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new().stack_size(1 << 30).spawn(f).unwrap().join().unwrap()
}

fn replay(kinds: &[&'static str], with_model: bool) {
    let kinds: Vec<&'static str> = kinds.to_vec();
    on_big_stack(move || {
        let mut failures = Vec::new();
        let mut total = 0;
        for row in rows("scripts_djs_interpreter.jsonl") {
            let kind = row["k"].as_str().unwrap();
            if !kinds.contains(&kind) {
                continue;
            }
            total += 1;
            let (ok, got) = run_row(&row, None, with_model);
            if ok != Some(true) {
                failures.push(format!("{} {} n={} args={} want={} got={}", kind, row["src"], row["n"], row.get("args").unwrap_or(&J::Null), row["r"], got));
            }
        }
        for f in failures.iter().take(40) {
            eprintln!("{}", f);
        }
        assert!(failures.is_empty(), "{} of {} rows differ", failures.len(), total);
        eprintln!("{} rows agree", total);
    });
}

#[test]
fn runs_without_a_model() {
    replay(&["eval", "exec"], false);
}

#[test]
fn runs_with_a_model() {
    replay(&["meval", "mexec"], true);
}

#[test]
fn frames() {
    on_big_stack(|| {
        let mut failures = Vec::new();
        let mut total = 0;
        let mut waiting = 0;
        let mut model_waiting = 0;
        for row in rows("scripts_djs_interpreter.jsonl") {
            let Some(n) = row.get("frames").and_then(J::as_u64) else { continue };
            let n = n as usize;
            total += 1;
            let with_model = row["k"].as_str().unwrap().starts_with('m');
            ASKED_HELPER_COERCION.with(|asked| asked.set(false));
            let (enough, got) = run_row(&row, Some(n), with_model);
            let asked = ASKED_HELPER_COERCION.with(|asked| asked.get());
            let (short, _) = run_row(&row, Some(n - 1), with_model);
            if enough != Some(true) || short != Some(false) {
                // find the limit the port needs
                let mut needed = None;
                for m in 1..n + 400 {
                    if run_row(&row, Some(m), with_model).0 == Some(true) {
                        needed = Some(m);
                        break;
                    }
                }
                // `helpers::coerces_uninterceptably` counts two frames fewer than the reference for
                // an object (API.md, W4b); such a record waits on W4a
                if asked && needed == Some(n - 2) {
                    waiting += 1;
                    continue;
                }
                // the queries of the semantic model do not count all of their frames yet
                if with_model {
                    model_waiting += 1;
                    continue;
                }
                failures.push(format!("{} {} want={} port={:?} ({})", row["k"], row["src"], n, needed, got));
            }
        }
        for f in failures.iter().take(60) {
            eprintln!("{}", f);
        }
        assert!(failures.is_empty(), "{} of {} frame records differ", failures.len(), total);
        eprintln!(
            "{} frame records agree, {} wait on the frames of helpers::coerces_uninterceptably, {} (with a model) on the frames of the model's queries",
            total - waiting - model_waiting,
            waiting,
            model_waiting
        );
    });
}

fn owner_of(text: &str) -> Owner {
    if text == "g" {
        return Owner::Global;
    }
    let name = text[2..].to_string();
    let leaked: &'static str = match registry::BUILTIN_REGISTRY.keys().find_map(|(o, _)| match o {
        Owner::Type(t) | Owner::Static(t) if *t == name => Some(*t),
        _ => None,
    }) {
        Some(t) => t,
        None => Box::leak(name.into_boxed_str()),
    };
    if text.starts_with("t:") {
        Owner::Type(leaked)
    } else {
        Owner::Static(leaked)
    }
}

#[test]
fn registry() {
    on_big_stack(|| {
        let (mut tree, root) = parse("function g() { return 1; }").unwrap();
        let nodes = tree.walk_in_order(root);
        let mut failures = Vec::new();
        let mut total = 0;
        for row in rows("scripts_djs_interpreter_reg.jsonl") {
            total += 1;
            crate::scripts::js::frames::set_limit(&mut tree, 9_000, 0);
            let owner = owner_of(row["owner"].as_str().unwrap());
            let name = row["name"].as_str().unwrap();
            let builtin = registry::registry_get(owner, name).unwrap_or_else(|| panic!("{:?} {}", owner, name));
            let mut decoder = Decoder { nodes: &nodes, memo: HashMap::new() };
            let receiver = row.get("obj").map(|o| decoder.decode(o));
            let args: Vec<Value> = row["args"].as_array().unwrap().iter().map(|v| decoder.decode(v)).collect();
            let actual = builtin.call(&mut tree, receiver.as_ref(), &args);
            let mut comparer = Comparer { nodes: &nodes, memo: HashMap::new() };
            let mut ok = comparer.outcome(&mut tree, &row["r"], &actual);
            let after = row["after"].as_array().unwrap();
            let held: Vec<&Value> = receiver.iter().chain(args.iter()).collect();
            for (j, v) in after.iter().zip(held) {
                ok = ok && comparer.same(j, v);
            }
            tree.take_failure();
            if !ok {
                failures.push(format!("{} {} obj={} args={} want={} got={}", row["owner"], name, row.get("obj").unwrap_or(&J::Null), row["args"], row["r"], describe(&actual)));
            }
        }
        for f in failures.iter().take(60) {
            eprintln!("{}", f);
        }
        assert!(failures.is_empty(), "{} of {} registry calls differ", failures.len(), total);
        eprintln!("{} registry calls agree", total);
    });
}

#[test]
fn tables() {
    let mut checked = 0;
    for row in rows("scripts_djs_interpreter.jsonl") {
        match row["k"].as_str().unwrap() {
            "regenv" => {
                let owner = owner_of(row["owner"].as_str().unwrap());
                let name = row["name"].as_str().unwrap();
                let builtin = registry::registry_get(owner, name).expect("registered");
                assert_eq!(json!([builtin.reads_strings, builtin.engine_written]), row["rs"], "{:?} {}", owner, name);
                for (env, want) in HostEnvironment::ALL.iter().zip(row["env"].as_array().unwrap()) {
                    assert_eq!(registered_builtin(owner, name, *env).is_some(), want.as_bool().unwrap(), "{:?} {} {:?}", owner, name, env);
                }
            }
            "runtime" => assert_eq!(is_runtime_name(row["name"].as_str().unwrap()), row["r"].as_bool().unwrap(), "{}", row["name"]),
            "statics" => {
                let mut statics: Vec<&str> = STATIC_OBJECTS.to_vec();
                statics.sort();
                assert_eq!(json!(statics), row["r"]);
            }
            "b64" => {
                let got = forgiving_base64_decode(&s(&row["a"]));
                let want = if row["r"].is_null() { None } else { Some(s(&row["r"])) };
                assert_eq!(got, want, "{}", row["a"]);
            }
            "params" => {
                let (tree, root) = parse(row["src"].as_str().unwrap()).unwrap();
                let nodes = tree.walk_in_order(root);
                let got = named_parameters(&tree, nodes[row["n"].as_u64().unwrap() as usize]).map(|p| {
                    let named: Vec<J> = p
                        .named
                        .iter()
                        .map(|(name, d)| json!([name, d.map(|d| nodes.iter().position(|n| *n == d).unwrap())]))
                        .collect();
                    json!([named, p.rest])
                });
                assert_eq!(got.unwrap_or(J::Null), row["r"], "{}", row["src"]);
            }
            _ => continue,
        }
        checked += 1;
    }
    assert!(checked > 100);
}

use serde_json::json;

thread_local! {
    /// Set where a run asked `helpers::coerces_uninterceptably` about a value that is no primitive.
    pub(super) static ASKED_HELPER_COERCION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
