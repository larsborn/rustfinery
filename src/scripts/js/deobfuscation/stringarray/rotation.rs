//! A port of `refinery.lib.scripts.js.deobfuscation.stringarray.rotation`: the rotation of a
//! string array: a function called where it stands, which moves the first string to the end until
//! a checksum computed from the strings matches its target, or as often as it is told.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive};

use super::arithmetic::{eval_arithmetic, EvaluationError, Evaluated};
use super::kits::{calls_with_nothing, decode_call, position_asked, AccessorFunction, KeptStrings, StringTable};
use super::templates::{form_of_source, function_held, Form, NormalForm};
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::effects::side_effect_free_reading;
use crate::scripts::js::analysis::model::SemanticModel;
use crate::scripts::js::deobfuscation::helpers::access_key;
use crate::scripts::js::keys::unheld;
use crate::scripts::js::model::{sole_statement, strip_parens, Js, JsTree};
use crate::scripts::js::numbers::{exact_integer, js_parse_int};

/// `RotationIIFE`: a rotation: the `node` to remove with it, the number it is passed (`target`),
/// which is the checksum it turns the table until or, where it is `counted`, how often it turns
/// it, and the statements of its function (`body`), in which `target_param` names that number.
#[derive(Clone, Debug, PartialEq)]
pub struct RotationIIFE {
    pub node: NodeId,
    pub target: f64,
    pub body: Vec<NodeId>,
    pub target_param: Option<String>,
    pub counted: bool,
}

fn call_parts(tree: &JsTree, call: NodeId) -> (Option<NodeId>, Vec<NodeId>) {
    match tree.kind(call) {
        Js::CallExpression { callee, arguments, .. } => (*callee, arguments.clone()),
        _ => (None, Vec::new()),
    }
}

/// `find_rotation_iife`: detect the rotation IIFE pattern among the statements of `body`.
pub fn find_rotation_iife(tree: &mut JsTree, model: &SemanticModel, body: &[NodeId], table: &StringTable) -> Option<RotationIIFE> {
    let passed_itself = matches!(tree.kind(table.node), Js::VariableDeclarator { .. });
    for &stmt in body {
        let Js::ExpressionStatement { expression, .. } = tree.kind(stmt) else { continue };
        let mut expr = *expression;
        if let Some(Js::ParenthesizedExpression { expression, .. }) = expr.map(|e| tree.kind(e)) {
            expr = *expression;
        }
        let mut candidates: Vec<(NodeId, NodeId)> = Vec::new();
        match expr.map(|e| (e, tree.kind(e))) {
            Some((e, Js::CallExpression { .. })) => candidates.push((stmt, e)),
            Some((_, Js::SequenceExpression { expressions })) => {
                for &sub in expressions {
                    if matches!(tree.kind(sub), Js::CallExpression { .. }) {
                        candidates.push((sub, sub));
                    }
                }
            }
            _ => {}
        }
        for (removable, call) in candidates {
            let (callee, arguments) = call_parts(tree, call);
            let mut function = callee;
            if let Some(Js::ParenthesizedExpression { expression, .. }) = function.map(|f| tree.kind(f)) {
                function = *expression;
            }
            let Some(function) = function.filter(|f| matches!(tree.kind(*f), Js::FunctionExpression { .. })) else { continue };
            if tree.kind(function).function_is_generator() || tree.walk(function).iter().any(|n| matches!(tree.kind(*n), Js::AwaitExpression { .. })) {
                continue;
            }
            if arguments.len() != 2 {
                continue;
            }
            let (first_arg, second_arg) = (arguments[0], arguments[1]);
            if tree.kind(first_arg).identifier_name() != Some(table.name.as_str()) {
                continue;
            }
            let Ok(target) = eval_arithmetic(tree, second_arg, None) else { continue };
            let Js::FunctionExpression { params, body: function_body, .. } = tree.kind(function).clone() else { continue };
            let Some(function_body) = function_body else { continue };
            let statements = match tree.kind(function_body) {
                Js::BlockStatement { body, .. } => body.clone(),
                _ => Vec::new(),
            };
            if passed_itself && turns_as_often_as_told(tree, model, function) {
                return Some(RotationIIFE { node: removable, target, body: statements, target_param: None, counted: true });
            }
            let loops: Vec<NodeId> = statements.iter().copied().filter(|s| matches!(tree.kind(*s), Js::WhileStatement { .. })).collect();
            if loops.is_empty() || !loops.iter().all(|l| rotates_left(tree, *l)) {
                continue;
            }
            let get = if passed_itself { None } else { params.first().copied() };
            let mut prepares = true;
            for &s in &statements {
                if loops.contains(&s) {
                    continue;
                }
                if !only_prepares(tree, s, get) {
                    prepares = false;
                    break;
                }
            }
            if !prepares {
                continue;
            }
            let target_param = params.get(1).and_then(|p| tree.kind(*p).identifier_name()).filter(|_| params.len() >= 2).map(str::to_string);
            return Some(RotationIIFE { node: removable, target, body: statements, target_param, counted: false });
        }
    }
    None
}

const TURNS_WHERE_IT_WAS_NOT_FORMATTED: &str = r##"
    function (a, n) {
      var f = function (k) { while (--k) { a.push(a.shift()); } };
      var g = function () {
        var h = {
          data: { key: 'cookie', value: 'timeout' },
          setCookie: function (r, s, v, o) {
            o = o || {};
            var u = s + '=' + v;
            var w = 0;
            for (var $counter = 0, l = r.length; $counter < l; $counter++) {
              var x = r[$counter];
              u += '; ' + x;
              var y = r[x];
              r.push(y);
              l = r.length;
              if (y !== true) { u += '=' + y; }
            }
            o.cookie = u;
          },
          removeCookie: function () { return 'dev'; },
          getCookie: function (p, q) {
            p = p || function (z) { return z; };
            var m = p(new RegExp('(?:^|; )' + q.replace(/([.$$?*|{}()[]\/+^])/g, '$$1') + '=([^;]*)'));
            var c = function (e, t) { e(++t); };
            c(f, n);
            return m ? decodeURIComponent(m[1]) : undefined;
          }
        };
        var i = function () {
          var j = new RegExp('\\w+ *\\(\\) *{\\w+ *[\'|"].+[\'|"];? *}');
          return j.test(h.removeCookie.toString());
        };
        h.updateCookie = i;
        var b = '';
        var d = h.updateCookie();
        if (!d) {
          h.setCookie(['*'], 'counter', 1);
        } else if (d) {
          b = h.getCookie(null, 'counter');
        } else {
          h.removeCookie();
        }
      };
      g();
    }
"##;

/// `_TURNS_BY_A_COUNT`.
fn turns_by_a_count() -> Vec<String> {
    use super::templates::substitute;
    vec![
        "function (a, n) { var f = function (k) { while (--k) { a.push(a.shift()); } }; f(++n); }".to_string(),
        substitute(TURNS_WHERE_IT_WAS_NOT_FORMATTED, &[("counter", "w")]),
        substitute(TURNS_WHERE_IT_WAS_NOT_FORMATTED, &[("counter", "w1")]),
    ]
}

thread_local! {
    static COUNTED_FORMS: RefCell<Option<Rc<Vec<Form>>>> = const { RefCell::new(None) };
}

/// `_forms_of_counted_rotations`: the normal forms of `_TURNS_BY_A_COUNT` (memoized per thread).
fn forms_of_counted_rotations() -> Rc<Vec<Form>> {
    if let Some(forms) = COUNTED_FORMS.with(|f| f.borrow().clone()) {
        return forms;
    }
    let mut forms: Vec<Form> = Vec::new();
    for text in turns_by_a_count() {
        let form = form_of_source(&format!("var R = {};", text), |tree, root| {
            let Js::Script { body, .. } = tree.kind(root) else { return None };
            let declaration = *body.first()?;
            let Js::VariableDeclaration { declarations, .. } = tree.kind(declaration) else { return None };
            let function = function_held(tree, declarations.first().copied())?;
            Some((function, Vec::new()))
        });
        if !forms.contains(&form) {
            forms.push(form);
        }
    }
    let forms = Rc::new(forms);
    COUNTED_FORMS.with(|f| *f.borrow_mut() = Some(forms.clone()));
    forms
}

/// `counts_down_in_a_loop`: whether all `function` does is run a loop while the number it is
/// passed, less one each time, is not zero.
pub fn counts_down_in_a_loop(tree: &JsTree, function: NodeId) -> bool {
    let Js::FunctionExpression { params, body, .. } = tree.kind(function) else { return false };
    if params.len() != 1 {
        return false;
    }
    let Some(lp) = sole_statement(tree, *body) else { return false };
    let Js::WhileStatement { test, .. } = tree.kind(lp) else { return false };
    strip_parens(tree, *test).is_some_and(|c| matches!(tree.kind(c), Js::UpdateExpression { operator, .. } if operator == "--"))
}

/// `turns_as_often_as_told`: whether `function` turns the array it is passed by one string as
/// often as its second argument says and does nothing else.
pub fn turns_as_often_as_told(tree: &mut JsTree, model: &SemanticModel, function: NodeId) -> bool {
    let params = tree.kind(function).function_params().map_or(0, |p| p.len());
    if params != 2 || !tree.walk(function).into_iter().any(|n| counts_down_in_a_loop(tree, n)) {
        return false;
    }
    match NormalForm::new(tree, model, function, &[]) {
        Ok(normal) => forms_of_counted_rotations().contains(&normal.form),
        Err(_) => false,
    }
}

/// `_only_prepares`: whether `statement`, one beside the loop of a rotation, only declares what
/// the loop uses.
fn only_prepares(tree: &mut JsTree, statement: NodeId, get: Option<NodeId>) -> bool {
    match tree.kind(statement).clone() {
        Js::VariableDeclaration { declarations, .. } => {
            let assumptions = unheld();
            for declarator in declarations {
                let Js::VariableDeclarator { init, .. } = tree.kind(declarator).clone() else { return false };
                let Some(init) = init else { continue };
                if side_effect_free_reading(tree, init, None, &assumptions) {
                    continue;
                }
                let getter = get.and_then(|g| tree.kind(g).identifier_name().map(str::to_string));
                if getter.is_some_and(|name| calls_with_nothing(tree, Some(init), &name)) {
                    continue;
                }
                return false;
            }
            true
        }
        Js::FunctionDeclaration { .. } | Js::EmptyStatement {} => true,
        _ => false,
    }
}

/// `_ARRAY_MOVES`.
const ARRAY_MOVES: [&str; 9] = ["push", "shift", "unshift", "pop", "splice", "reverse", "sort", "fill", "copyWithin"];

fn is_array_move(key: Option<&str>) -> bool {
    key.is_some_and(|k| ARRAY_MOVES.contains(&k))
}

/// `_rotates_left`: whether every move `loop` makes on an array is the one a rotation is
/// simulated as: the first element shifted off and pushed onto the end of the same array.
pub fn rotates_left(tree: &JsTree, lp: NodeId) -> bool {
    let mut shifted: HashSet<NodeId> = HashSet::new();
    let mut moves: Vec<(NodeId, String)> = Vec::new();
    for node in tree.walk(lp) {
        match tree.kind(node) {
            Js::AssignmentExpression { .. } | Js::UpdateExpression { .. } => return false,
            Js::ExpressionStatement { expression, .. } if !is_a_move(tree, *expression) => return false,
            Js::CallExpression { callee, .. } => {
                if let Some(callee) = strip_parens(tree, *callee) {
                    if matches!(tree.kind(callee), Js::MemberExpression { .. }) {
                        let key = access_key(tree, callee);
                        if is_array_move(key.as_deref()) {
                            moves.push((node, key.unwrap()));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    for (call, key) in &moves {
        if key != "push" {
            continue;
        }
        let (callee, arguments) = call_parts(tree, *call);
        let callee = strip_parens(tree, callee);
        let Some(Js::MemberExpression { object: array, .. }) = callee.map(|c| tree.kind(c)) else { return false };
        if arguments.len() != 1 {
            return false;
        }
        let Some(inner) = strip_parens(tree, Some(arguments[0])) else { return false };
        let Js::CallExpression { callee: shift, arguments: inner_arguments, .. } = tree.kind(inner) else { return false };
        if !inner_arguments.is_empty() {
            return false;
        }
        let Some(shift) = strip_parens(tree, *shift) else { return false };
        let Js::MemberExpression { object: source, .. } = tree.kind(shift) else { return false };
        if access_key(tree, shift).as_deref() != Some("shift") {
            return false;
        }
        let (array, source) = (strip_parens(tree, *array), strip_parens(tree, *source));
        let array_name = array.and_then(|a| tree.kind(a).identifier_name());
        let source_name = source.and_then(|s| tree.kind(s).identifier_name());
        match (array_name, source_name) {
            (Some(a), Some(s)) if a == s => {}
            _ => return false,
        }
        shifted.insert(inner);
    }
    !moves.is_empty() && moves.iter().all(|(call, key)| key == "push" || shifted.contains(call))
}

/// `_is_a_move`: whether `node` calls a method that moves elements of an array.
fn is_a_move(tree: &JsTree, node: Option<NodeId>) -> bool {
    let Some(call) = strip_parens(tree, node) else { return false };
    let Js::CallExpression { callee, .. } = tree.kind(call) else { return false };
    let Some(callee) = strip_parens(tree, *callee) else { return false };
    matches!(tree.kind(callee), Js::MemberExpression { .. }) && is_array_move(access_key(tree, callee).as_deref())
}

/// `extract_checksum_expression`: the checksum expression of the rotation IIFE body.
pub fn extract_checksum_expression(tree: &JsTree, iife_body: &[NodeId], target_param: Option<&str>) -> Option<NodeId> {
    let mut checksum: Option<NodeId> = None;
    for &s in iife_body {
        let Js::WhileStatement { body: Some(_), .. } = tree.kind(s) else { continue };
        'walk: for ws in tree.walk(s) {
            if let Js::VariableDeclaration { declarations, .. } = tree.kind(ws) {
                for &declaration in declarations {
                    if let Js::VariableDeclarator { init: Some(init), .. } = tree.kind(declaration) {
                        checksum = Some(*init);
                        break 'walk;
                    }
                }
            }
        }
        if checksum.is_none() {
            if let Some(target_param) = target_param {
                for ws in tree.walk(s) {
                    let Js::IfStatement { test: Some(test), consequent, .. } = tree.kind(ws) else { continue };
                    let Js::BinaryExpression { left, operator, right } = tree.kind(*test) else { continue };
                    if operator != "===" {
                        continue;
                    }
                    if !sole_statement(tree, *consequent).is_some_and(|c| matches!(tree.kind(c), Js::BreakStatement { .. })) {
                        continue;
                    }
                    let names = |n: Option<NodeId>| n.and_then(|n| tree.kind(n).identifier_name()) == Some(target_param);
                    if names(*right) {
                        checksum = *left;
                    } else if names(*left) {
                        checksum = *right;
                    }
                    if checksum.is_some() {
                        break;
                    }
                }
            }
        }
        break;
    }
    checksum
}

/// `_eval_checksum`: evaluate a checksum expression against the current array state.
fn eval_checksum(
    tree: &mut JsTree,
    node: NodeId,
    strings: &[String],
    decoder_calls: &HashMap<NodeId, AccessorFunction>,
    parse_int_calls: &HashSet<NodeId>,
) -> Evaluated<f64> {
    if !tree.enter(1) {
        return Err(EvaluationError);
    }
    let result = eval_arithmetic(tree, node, Some(&mut |tree: &mut JsTree, call: NodeId| parse_int(tree, call, strings, decoder_calls, parse_int_calls)));
    tree.leave(1);
    result
}

/// `parse_int` of `_eval_checksum`.
fn parse_int(
    tree: &mut JsTree,
    call: NodeId,
    strings: &[String],
    decoder_calls: &HashMap<NodeId, AccessorFunction>,
    parse_int_calls: &HashSet<NodeId>,
) -> Evaluated<f64> {
    if !tree.enter(1) {
        return Err(EvaluationError);
    }
    let result = (|| {
        let (_, arguments) = call_parts(tree, call);
        if !parse_int_calls.contains(&call) || arguments.is_empty() {
            return Err(EvaluationError);
        }
        let radix = checksum_radix(tree, &arguments[1..], &mut |tree: &mut JsTree, argument: NodeId| {
            eval_arithmetic(tree, argument, Some(&mut |tree: &mut JsTree, c: NodeId| parse_int(tree, c, strings, decoder_calls, parse_int_calls)))
        })?;
        let inner = arguments[0];
        if let Js::StringLiteral { value, .. } = tree.kind(inner) {
            let Some(value) = value.clone() else { return Err(EvaluationError) };
            return checksum_parse_int(&value, &radix);
        }
        if let Some(accessor) = decoder_calls.get(&inner) {
            let text = decode_call(tree, inner, accessor, strings)?;
            return checksum_parse_int(&text, &radix);
        }
        Err(EvaluationError)
    })();
    tree.leave(1);
    result
}

/// `_checksum_parse_int`: the Number `parseInt` answers for `text` in `radix` inside a checksum.
fn checksum_parse_int(text: &str, radix: &BigInt) -> Evaluated<f64> {
    // a radix beyond every `i64` is outside 2..=36 as well
    let radix = radix.to_i64().unwrap_or(-1);
    match js_parse_int(text, radix) {
        Ok(Some(value)) => Ok(value),
        _ => Err(EvaluationError),
    }
}

/// `_checksum_radix`: the radix a `parseInt` call in a checksum expression names, or `0`.
fn checksum_radix(tree: &mut JsTree, rest: &[NodeId], recurse: &mut dyn FnMut(&mut JsTree, NodeId) -> Evaluated<f64>) -> Evaluated<BigInt> {
    if !tree.enter(1) {
        return Err(EvaluationError);
    }
    let result = match rest.first() {
        None => Ok(BigInt::from(0)),
        Some(&first) => recurse(tree, first).and_then(|v| exact_integer(v).ok_or(EvaluationError)),
    };
    tree.leave(1);
    result
}

/// `RotatedStrings`: a table as its rotation leaves it, and where the accessors found the strings
/// they kept while the rotation read it.
#[derive(Clone, Debug)]
pub struct RotatedStrings {
    pub strings: Vec<String>,
    pub kept: KeptStrings,
}

/// `counted_turns`: the table `strings` once a rotation has turned it `count` times, or `None`
/// where `count` is no whole number or a negative one.
pub fn counted_turns(strings: &[String], count: f64) -> Option<RotatedStrings> {
    let turns = exact_integer(count)?;
    if turns.is_negative() {
        return None;
    }
    let turns = (turns % BigInt::from(strings.len())).to_usize().unwrap();
    let mut turned: Vec<String> = strings[turns..].to_vec();
    turned.extend_from_slice(&strings[..turns]);
    Some(RotatedStrings { strings: turned, kept: KeptStrings::new() })
}

/// `simulate_rotation`: simulate the array rotation loop. For each rotation position, evaluate
/// the checksum expression against the current array state; stop when the checksum matches the
/// target, or bail after `len(strings)` attempts.
pub fn simulate_rotation(
    tree: &mut JsTree,
    strings: &[String],
    checksum_node: NodeId,
    decoder_calls: &HashMap<NodeId, AccessorFunction>,
    parse_int_calls: &HashSet<NodeId>,
    target: f64,
) -> Option<RotatedStrings> {
    let mut array: Vec<String> = strings.to_vec();
    let mut kept = KeptStrings::new();
    let calls: Vec<(NodeId, AccessorFunction)> = tree
        .walk(checksum_node)
        .into_iter()
        .filter(|n| matches!(tree.kind(*n), Js::CallExpression { .. }))
        .filter_map(|n| decoder_calls.get(&n).map(|a| (n, a.clone())))
        .collect();
    let mut asked: Vec<(AccessorFunction, BigInt)> = Vec::new();
    for (call, accessor) in calls {
        let position = position_asked(tree, call, &accessor).ok()?;
        asked.push((accessor, position));
    }
    for _ in 0..array.len() {
        for (accessor, position) in &asked {
            kept.keep(accessor, position, &array).ok()?;
        }
        if let Ok(value) = eval_checksum(tree, checksum_node, &array, decoder_calls, parse_int_calls) {
            if value == target {
                return Some(RotatedStrings { strings: array, kept });
            }
        }
        let first = array.remove(0);
        array.push(first);
    }
    None
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value as Json};

    use super::*;
    use crate::scripts::js::deobfuscation::stringarray::arithmetic::tests::float_in;
    use crate::scripts::js::deobfuscation::stringarray::codec::{Encoding, HOST_BASE64, OWN_BASE64, OWN_BASE64_PADDED};
    use crate::scripts::js::deobfuscation::stringarray::templates::Cache;
    use crate::scripts::js::keys::testkit::{dec, on_big_stack, parse, rows, Tally};

    fn accessor_in(value: &Json, node: NodeId) -> AccessorFunction {
        let base64 = match value["form"].as_str().unwrap() {
            "own" => OWN_BASE64,
            "own_padded" => OWN_BASE64_PADDED,
            _ => HOST_BASE64,
        };
        AccessorFunction {
            node,
            name: value["name"].as_str().unwrap().to_string(),
            base_offset: value["offset"].as_str().unwrap().parse().unwrap(),
            encoding: Encoding::from_value(value["encoding"].as_str().unwrap()).unwrap(),
            base64,
            cache: Cache::from_value(value["cache"].as_str().unwrap()).unwrap(),
        }
    }

    fn strings_in(value: &Json) -> Vec<String> {
        value.as_array().unwrap().iter().map(dec).collect()
    }

    fn sim(row: &Json) -> Json {
        let strings = strings_in(&row["strings"]);
        let checksum = row["checksum"].as_str().unwrap();
        let (mut tree, root) = parse(checksum).unwrap();
        let Js::Script { body, .. } = tree.kind(root).clone() else { unreachable!() };
        let Js::ExpressionStatement { expression: Some(expression), .. } = tree.kind(body[0]).clone() else { unreachable!() };
        let cache = Cache::from_value(row["cache"].as_str().unwrap()).unwrap();
        let make = |name: &str, offset: i64| AccessorFunction {
            node: root,
            name: name.to_string(),
            base_offset: BigInt::from(offset),
            encoding: Encoding::None,
            base64: OWN_BASE64,
            cache,
        };
        let mut decoder_calls = HashMap::new();
        let mut parse_int_calls = HashSet::new();
        for node in tree.walk(expression) {
            if let Js::CallExpression { callee: Some(callee), .. } = tree.kind(node) {
                match tree.kind(*callee).identifier_name() {
                    Some("D") => {
                        decoder_calls.insert(node, make("D", 0));
                    }
                    Some("E") => {
                        decoder_calls.insert(node, make("E", 0x10));
                    }
                    Some("parseInt") => {
                        parse_int_calls.insert(node);
                    }
                    _ => {}
                }
            }
        }
        let target = float_in(&row["target"]);
        let got = simulate_rotation(&mut tree, &strings, expression, &decoder_calls, &parse_int_calls, target);
        got.map_or(Json::Null, |r| json!(r.strings))
    }

    fn kept(row: &Json) -> Json {
        let (_, root) = parse("0").unwrap();
        let accessors: Vec<AccessorFunction> = row["accessors"].as_array().unwrap().iter().map(|a| accessor_in(a, root)).collect();
        let mut strings = strings_in(&row["strings"]);
        let mut kept = KeptStrings::new();
        let mut got = Vec::new();
        for step in row["steps"].as_array().unwrap() {
            let op = step[0].as_str().unwrap();
            if op == "turn" {
                let first = strings.remove(0);
                strings.push(first);
                got.push(json!(["turn"]));
                continue;
            }
            let a = step[1].as_u64().unwrap() as usize;
            let position = BigInt::from(step[2].as_i64().unwrap());
            let result = if op == "keep" { kept.keep(&accessors[a], &position, &strings) } else { kept.check(&accessors[a], &position, &strings) };
            got.push(json!([op, a, step[2], if result.is_ok() { "ok" } else { "error" }]));
        }
        Json::Array(got)
    }

    #[test]
    fn simulation_vectors() {
        on_big_stack(|| {
            let mut tally = Tally::new("stringarray rotation");
            for row in rows("scripts_djs_stringarray_sim") {
                tally.total += 1;
                match row["kind"].as_str().unwrap() {
                    "kept" => tally.check("kept", &row, &row["steps"], &kept(&row)),
                    "counted" => {
                        let strings = strings_in(&row["strings"]);
                        let got = counted_turns(&strings, float_in(&row["count"])).map_or(Json::Null, |r| json!(r.strings));
                        tally.check("counted", &row, &row["out"], &got);
                    }
                    _ => tally.check("sim", &row, &row["out"], &sim(&row)),
                }
            }
            tally.finish();
        });
    }
}
