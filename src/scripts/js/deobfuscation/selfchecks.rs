//! A port of `refinery.lib.scripts.js.deobfuscation.selfchecks`: fold the two self-checks an
//! obfuscator inserts that read the source text of a function.
//!
//! The line-break check tests a function's text for a line break, which the obfuscator's one-line
//! output never holds. The hash guard runs a copy of a function only while the cyrb53 hash of its
//! stripped text equals a constant. Both checks are decided on the text the parser kept for the
//! function. A hash helper is recognized only where it equals its template up to the changes
//! other transforms make ([`super::templates`]); a statement another transform inserted into a
//! helper is left out when it is compared, and a guard decided over helpers that carry one keeps
//! its hash call as a statement of its own.
//!
//! Port notes: `_HelperRecognizer` holds the shared model and effect model; its memo keys the
//! binding or function by its id. The recursion of `_helper_names` counts one frame per level.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::LazyLock;

use indexmap::IndexMap;
use num_bigint::BigInt;
use num_traits::ToPrimitive;

use super::helpers::{batched_looking, batched_submit, cached, integer_literal, remove_declarator, BatchedTransformer, BatchedUnitTransformer, PlanBatch, PlanState, FUNCTION_MEMBERS};
use super::templates::{matches, template_form, Template};
use super::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::base::unitpass::{unit_visit, Due, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::{model_cache, SharedModel};
use crate::scripts::js::analysis::completion::reaches_script_completion;
use crate::scripts::js::analysis::dominance::DominanceModel;
use crate::scripts::js::analysis::effects::EffectModel;
use crate::scripts::js::analysis::evaluation::walk_scope;
use crate::scripts::js::analysis::model::{
    enclosing_operator, is_constructed_or_invoked, is_invocation_target, references_new_target, statement_list_of, walk_receiver_scope, BindingId,
    SemanticModel,
};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::model::{static_property_key, static_string, strip_parens, wraps_return, Js, JsTree};
use crate::scripts::js::options::{preserves_script_return, DeobfuscationOptions};
use crate::scripts::js::utf16::to_code_units;

/// The characters `_STRIPPED_PATTERN` matches: ` |\n|;|,|\{|\}|\(|\)|\.|\[|\]`.
const STRIPPED: [char; 11] = [' ', '\n', ';', ',', '{', '}', '(', ')', '.', '[', ']'];

/// `_STRIPPED_PATTERN`, as the reference writes it.
const STRIPPED_PATTERN: &str = r" |\n|;|,|\{|\}|\(|\)|\.|\[|\]";

/// `re.sub(_STRIPPED_PATTERN, '', text)`.
pub fn stripped(text: &str) -> String {
    text.chars().filter(|c| !STRIPPED.contains(c)).collect()
}

/// `_HASH_TEMPLATE`.
static HASH_TEMPLATE: LazyLock<Template> = LazyLock::new(|| {
    Template::with(
        concat!(
            "function HASH(str, seed) {",
            " var h1 = 0xdeadbeef ^ seed; var h2 = 0x41c6ce57 ^ seed;",
            " for (var i = 0, ch; i < str.length; i++) {",
            " ch = str.charCodeAt(i); h1 = IMUL(h1 ^ ch, 2654435761); h2 = IMUL(h2 ^ ch, 1597334677); }",
            " h1 = IMUL(h1 ^ (h1 >>> 16), 2246822507) ^ IMUL(h2 ^ (h2 >>> 13), 3266489909);",
            " h2 = IMUL(h2 ^ (h2 >>> 16), 2246822507) ^ IMUL(h1 ^ (h1 >>> 13), 3266489909);",
            " return 4294967296 * (2097151 & h2) + (h1 >>> 0); }"
        ),
        &["IMUL"],
    )
});

/// `_TEXT_HASH_TEMPLATE`.
static TEXT_HASH_TEMPLATE: LazyLock<Template> = LazyLock::new(|| {
    Template::with(
        format!(
            "function TEXTHASH(fnObject, seed, regex = new RegExp(\"{}\", \"g\")) {{ var fnStringed = fnObject.toString().replace(regex, \"\"); return HASH(fnStringed, seed); }}",
            STRIPPED_PATTERN.replace('\\', "\\\\")
        ),
        &["HASH"],
    )
});

/// `_TEXT_TEMPLATE`.
static TEXT_TEMPLATE: LazyLock<Template> =
    LazyLock::new(|| Template::new(format!("function TEXT(x) {{ return x.toString().replace(/{}/g, \"\"); }}", STRIPPED_PATTERN)));

/// `_POLYFILL_TEMPLATE`.
static POLYFILL_TEMPLATE: LazyLock<Template> = LazyLock::new(|| {
    Template::new(concat!(
        "function POLYFILL(opA, opB) { opB |= 0; var result = (opA & 0x003fffff) * opB;",
        " if (opA & 0xffc00000) { result += (opA & 0xffc00000) * opB | 0; } return result | 0; }"
    ))
});

/// `_imul`.
fn imul(a: u32, b: u32) -> u32 {
    a.wrapping_mul(b)
}

/// `cyrb53`: the cyrb53 hash of `text` read as UTF-16 code units.
pub fn cyrb53(text: &str, seed: &BigInt) -> u64 {
    let low: u32 = {
        let modulus = BigInt::from(1u64 << 32);
        let mut r = seed % &modulus;
        if r < BigInt::from(0) {
            r += &modulus;
        }
        r.to_u32().unwrap_or(0)
    };
    let mut h1: u32 = 0xDEADBEEF ^ low;
    let mut h2: u32 = 0x41C6CE57 ^ low;
    for unit in to_code_units(text).chars() {
        let code = crate::scripts::base::pystr::ord(unit);
        h1 = imul(h1 ^ code, 2654435761);
        h2 = imul(h2 ^ code, 1597334677);
    }
    h1 = imul(h1 ^ (h1 >> 16), 2246822507) ^ imul(h2 ^ (h2 >> 13), 3266489909);
    h2 = imul(h2 ^ (h2 >> 16), 2246822507) ^ imul(h1 ^ (h1 >> 13), 3266489909);
    4294967296u64 * (2097151 & h2) as u64 + h1 as u64
}

// ------------------------------------------------------------------------------------------------
// Inserted statements
// ------------------------------------------------------------------------------------------------

/// `_leaves`.
fn leaves(tree: &JsTree, jump: NodeId, statement: NodeId) -> bool {
    let (label, is_continue) = match tree.kind(jump) {
        Js::ContinueStatement { label } => (*label, true),
        Js::BreakStatement { label } => (*label, false),
        _ => return false,
    };
    if label.is_some() {
        return true;
    }
    let mut cursor = tree.parent(jump);
    while let Some(node) = cursor {
        if node == statement {
            break;
        }
        let kind = tree.kind(node);
        if kind.is_loop() || (!is_continue && matches!(kind, Js::SwitchStatement { .. })) {
            return false;
        }
        cursor = tree.parent(node);
    }
    true
}

/// `_is_inserted`.
fn is_inserted(tree: &JsTree, model: &SemanticModel, function: NodeId, statement: NodeId) -> bool {
    if !matches!(tree.kind(statement), Js::IfStatement { alternate: None, .. }) {
        return false;
    }
    for node in walk_scope(tree, statement, false) {
        match tree.kind(node) {
            Js::ReturnStatement { .. } | Js::YieldExpression { .. } | Js::AwaitExpression { .. } => return false,
            Js::BreakStatement { .. } | Js::ContinueStatement { .. } if leaves(tree, node, statement) => return false,
            _ => {}
        }
    }
    if references_new_target(tree, statement) {
        return false;
    }
    if walk_receiver_scope(tree, statement).into_iter().any(|n| matches!(tree.kind(n), Js::ThisExpression {})) {
        return false;
    }
    let outside = |use_: NodeId| use_ != statement && !tree.is_descendant_of(use_, statement);
    let mut checked: HashSet<BindingId> = HashSet::new();
    for node in tree.walk(statement) {
        match tree.kind(node) {
            Js::WithStatement { .. } => return false,
            Js::Identifier { name, .. } => {
                if name == "arguments" || name == "eval" || name == "super" {
                    return false;
                }
            }
            _ => continue,
        }
        let Some(binding) = model.resolve(tree, node).or_else(|| model.binding_of(tree, node)) else { continue };
        if !checked.insert(binding) {
            continue;
        }
        let record = &model.arena[binding];
        if !record.declared_within(tree, &model.arena, function) {
            continue;
        }
        for &copy in &record.copies_made {
            let var = &model.arena[model.arena[copy].var];
            if var.declarations.iter().chain(var.reads.iter()).chain(var.writes.iter()).any(|u| outside(*u)) {
                return false;
            }
        }
        if tree.is_descendant_of(model.arena[record.scope].node, statement) {
            continue;
        }
        if record.declarations.iter().chain(record.reads.iter()).chain(record.writes.iter()).any(|u| outside(*u)) {
            return false;
        }
    }
    true
}

/// `_inserted_statements`.
fn inserted_statements(tree: &JsTree, model: &SemanticModel, function: NodeId) -> Vec<NodeId> {
    let mut inserted = Vec::new();
    let mut stack: Vec<NodeId> = tree.kind(function).function_body().into_iter().collect();
    while let Some(node) = stack.pop() {
        if tree.kind(node).is_function() {
            continue;
        }
        let Js::BlockStatement { body, .. } = tree.kind(node) else {
            stack.extend(tree.children(node));
            continue;
        };
        for &statement in body {
            if is_inserted(tree, model, function, statement) {
                inserted.push(statement);
            } else {
                stack.push(statement);
            }
        }
    }
    inserted
}

// ------------------------------------------------------------------------------------------------
// The recognizer
// ------------------------------------------------------------------------------------------------

/// `_Hashed`: a hash call the pass recognized.
#[derive(Clone, Debug)]
pub struct Hashed {
    pub subject: NodeId,
    pub seed: BigInt,
    pub call: NodeId,
    pub helpers: Vec<BindingId>,
    pub carries: bool,
}

/// `_HelperRecognizer`: recognizes the hash helpers of one script, each function once.
pub struct HelperRecognizer {
    model: SharedModel,
    effects: Rc<EffectModel>,
    memo: RefCell<HashMap<(&'static str, usize, bool), bool>>,
    inserted: RefCell<HashMap<NodeId, Rc<Vec<NodeId>>>>,
}

impl HelperRecognizer {
    pub fn new(model: SharedModel, effects: Rc<EffectModel>) -> HelperRecognizer {
        HelperRecognizer { model, effects, memo: RefCell::new(HashMap::new()), inserted: RefCell::new(HashMap::new()) }
    }

    /// `function_held_by`.
    pub fn function_held_by(&self, tree: &JsTree, name: Option<NodeId>) -> (Option<BindingId>, Option<NodeId>) {
        let model = self.model.borrow();
        let Some(name) = strip_parens(tree, name) else { return (None, None) };
        if !matches!(tree.kind(name), Js::Identifier { .. }) {
            return (None, None);
        }
        let Some(binding) = model.resolve(tree, name) else { return (None, None) };
        let record = &model.arena[binding];
        if !record.dynamic_refs.is_empty() || record.exported {
            return (None, None);
        }
        match model.singular_value(tree, Some(binding)) {
            Some(value) if tree.kind(value).is_function() => (Some(binding), Some(value)),
            _ => (None, None),
        }
    }

    fn remembered(&self, kind: &'static str, subject: usize, es2015: bool, decide: impl FnOnce() -> bool) -> bool {
        let key = (kind, subject, es2015);
        if let Some(known) = self.memo.borrow().get(&key) {
            return *known;
        }
        let known = decide();
        self.memo.borrow_mut().insert(key, known);
        known
    }

    /// `inserted_statements`.
    pub fn inserted_statements(&self, tree: &JsTree, function: NodeId) -> Rc<Vec<NodeId>> {
        if let Some(known) = self.inserted.borrow().get(&function) {
            return known.clone();
        }
        let known = Rc::new(inserted_statements(tree, &self.model.borrow(), function));
        self.inserted.borrow_mut().insert(function, known.clone());
        known
    }

    /// `_matches`.
    fn matches(&self, tree: &mut JsTree, function: NodeId, template: &Template, placeholders: &HashMap<BindingId, String>) -> bool {
        let count = tree.kind(function).function_params().map_or(0, |p| p.len());
        if count != template_form(template).params.len() {
            return false;
        }
        let inserted = self.inserted_statements(tree, function);
        let model = self.model.borrow();
        matches(tree, &model, function, std::slice::from_ref(template), placeholders, &HashMap::new(), &inserted)
    }

    /// `multiplication`.
    pub fn multiplication(&self, tree: &mut JsTree, binding: BindingId, es2015: bool) -> bool {
        self.remembered("imul", binding.0 as usize, es2015, || self.multiplication_inner(tree, binding, es2015))
    }

    fn multiplication_inner(&self, tree: &mut JsTree, binding: BindingId, es2015: bool) -> bool {
        let value = {
            let model = self.model.borrow();
            let record = &model.arena[binding];
            if !record.dynamic_refs.is_empty() || record.exported {
                return false;
            }
            strip_parens(tree, model.singular_value(tree, Some(binding)))
        };
        let Some(Js::LogicalExpression { left, operator, right }) = value.map(|v| tree.kind(v)) else { return false };
        if operator != "||" {
            return false;
        }
        let (left, right) = (*left, *right);
        let Some(method) = strip_parens(tree, left) else { return false };
        let Js::MemberExpression { object, .. } = tree.kind(method) else { return false };
        if static_property_key(tree, method).as_deref() != Some("imul") {
            return false;
        }
        if self.effects.trusted_intrinsic(tree, *object).as_deref() != Some("Math") {
            return false;
        }
        let mut fallback = strip_parens(tree, right);
        if !fallback.is_some_and(|f| tree.kind(f).is_function()) {
            fallback = self.function_held_by(tree, fallback).1;
        }
        let Some(fallback) = fallback else { return false };
        es2015 || self.matches(tree, fallback, &POLYFILL_TEMPLATE, &HashMap::new())
    }

    /// `hash`.
    pub fn hash(&self, tree: &mut JsTree, function: NodeId, es2015: bool) -> bool {
        self.remembered("hash", function.index(), es2015, || self.hash_inner(tree, function, es2015))
    }

    fn hash_inner(&self, tree: &mut JsTree, function: NodeId, es2015: bool) -> bool {
        let mut placeholders: HashMap<BindingId, String> = HashMap::new();
        let calls = outer_calls(tree, &self.model.borrow(), function);
        for (_, binding) in calls {
            let value = self.model.borrow().singular_value(tree, Some(binding));
            if let Some(value) = value {
                let kind = tree.kind(value);
                if kind.is_function() && kind.function_params().is_some_and(|p| p.is_empty()) && statement_list_of(tree, value).is_some_and(|s| s.is_empty()) {
                    continue;
                }
            }
            if !self.multiplication(tree, binding, es2015) {
                return false;
            }
            placeholders.insert(binding, "IMUL".to_string());
        }
        self.matches(tree, function, &HASH_TEMPLATE, &placeholders) && self.effects.trusted_prototype(tree, "str")
    }

    /// `text_hash`.
    pub fn text_hash(&self, tree: &mut JsTree, function: NodeId) -> bool {
        self.remembered("text_hash", function.index(), false, || self.text_hash_inner(tree, function))
    }

    fn text_hash_inner(&self, tree: &mut JsTree, function: NodeId) -> bool {
        let mut placeholders: HashMap<BindingId, String> = HashMap::new();
        let calls = outer_calls(tree, &self.model.borrow(), function);
        for (call, binding) in calls {
            let Js::CallExpression { callee, .. } = tree.kind(call) else { return false };
            let (_, value) = self.function_held_by(tree, *callee);
            let Some(value) = value else { return false };
            if !self.hash(tree, value, true) {
                return false;
            }
            placeholders.insert(binding, "HASH".to_string());
        }
        self.matches(tree, function, &TEXT_HASH_TEMPLATE, &placeholders)
            && self.effects.trusted_intrinsic_name(tree, "RegExp")
            && self.effects.trusted_prototype(tree, "str")
    }

    /// `text`.
    pub fn text(&self, tree: &mut JsTree, function: NodeId) -> bool {
        self.remembered("text", function.index(), false, || {
            self.matches(tree, function, &TEXT_TEMPLATE, &HashMap::new())
                && self.effects.trusted_intrinsic_name(tree, "RegExp")
                && self.effects.trusted_prototype(tree, "str")
        })
    }

    /// `hashed`: the hash call `call` is, when it runs recognized helpers on one name.
    pub fn hashed(&self, tree: &mut JsTree, call: Option<NodeId>) -> Option<Hashed> {
        let call = strip_parens(tree, call)?;
        let Js::CallExpression { callee, arguments, .. } = tree.kind(call).clone() else { return None };
        if arguments.len() != 2 {
            return None;
        }
        let seed = integer_literal(tree, Some(arguments[1]))?;
        let (helper_name, helper) = self.function_held_by(tree, callee);
        let helper_name = helper_name?;
        let helper = helper.filter(|h| matches!(tree.kind(*h), Js::FunctionDeclaration { .. }))?;
        let subject = strip_parens(tree, Some(arguments[0]))?;
        match tree.kind(subject).clone() {
            Js::Identifier { .. } => {
                if !self.text_hash(tree, helper) {
                    return None;
                }
                Some(self.hashed_inner(tree, subject, seed, call, &[helper_name]))
            }
            Js::CallExpression { callee: text_callee, arguments: text_arguments, .. } if text_arguments.len() == 1 => {
                let (text_name, text) = self.function_held_by(tree, text_callee);
                let (text_name, text) = (text_name?, text?);
                if !self.text(tree, text) || !self.hash(tree, helper, false) {
                    return None;
                }
                let name = strip_parens(tree, Some(text_arguments[0]))?;
                if !matches!(tree.kind(name), Js::Identifier { .. }) {
                    return None;
                }
                Some(self.hashed_inner(tree, name, seed, call, &[helper_name, text_name]))
            }
            _ => None,
        }
    }

    fn hashed_inner(&self, tree: &mut JsTree, subject: NodeId, seed: BigInt, call: NodeId, names: &[BindingId]) -> Hashed {
        let mut helpers: IndexMap<BindingId, BindingId> = IndexMap::new();
        for &name in names {
            helpers.insert(name, name);
            let function = self.model.borrow().singular_value(tree, Some(name));
            if let Some(function) = function {
                helper_names(tree, &self.model.borrow(), function, &mut helpers);
            }
        }
        let mut carries = false;
        for &helper in helpers.values() {
            let model = self.model.borrow();
            let mut function = strip_parens(tree, model.singular_value(tree, Some(helper)));
            if let Some(Js::LogicalExpression { right, .. }) = function.map(|f| tree.kind(f)) {
                function = strip_parens(tree, *right);
            }
            drop(model);
            if let Some(function) = function {
                if tree.kind(function).is_function() && !self.inserted_statements(tree, function).is_empty() {
                    carries = true;
                }
            }
        }
        Hashed { subject, seed, call, helpers: helpers.values().copied().collect(), carries }
    }
}

/// `_outer_calls`: the calls in `function` of a name declared in the file outside it, each with
/// the binding of that name, in the order `function` holds them.
fn outer_calls(tree: &JsTree, model: &SemanticModel, function: NodeId) -> Vec<(NodeId, BindingId)> {
    let mut out = Vec::new();
    for node in tree.walk(function) {
        let Js::CallExpression { callee: Some(callee), .. } = tree.kind(node) else { continue };
        if !matches!(tree.kind(*callee), Js::Identifier { .. }) {
            continue;
        }
        let Some(binding) = model.resolve(tree, *callee) else { continue };
        if model.supplied_from_outside(tree, Some(binding)) {
            continue;
        }
        if model.arena[binding].declared_within(tree, &model.arena, function) {
            continue;
        }
        out.push((node, binding));
    }
    out
}

/// `_helper_names`.
fn helper_names(tree: &mut JsTree, model: &SemanticModel, function: NodeId, found: &mut IndexMap<BindingId, BindingId>) {
    if !tree.enter(1) {
        return;
    }
    for (_, binding) in outer_calls(tree, model, function) {
        if found.contains_key(&binding) {
            continue;
        }
        found.insert(binding, binding);
        let mut value = strip_parens(tree, model.singular_value(tree, Some(binding)));
        if let Some(Js::LogicalExpression { right, .. }) = value.map(|v| tree.kind(v)) {
            value = strip_parens(tree, *right);
            if let Some(Js::Identifier { .. }) = value.map(|v| tree.kind(v)) {
                let Some(fallback) = model.resolve(tree, value.unwrap()) else { continue };
                found.insert(fallback, fallback);
                value = model.singular_value(tree, Some(fallback));
            }
        }
        if let Some(value) = value {
            if tree.kind(value).is_function() {
                helper_names(tree, model, value, found);
            }
        }
    }
    tree.leave(1);
}

// ------------------------------------------------------------------------------------------------
// Shapes
// ------------------------------------------------------------------------------------------------

/// `_LineBreakShape`.
struct LineBreakShape {
    subject: NodeId,
    receiver: NodeId,
    declarator: Option<NodeId>,
}

/// `_line_break_shape`.
fn line_break_shape(tree: &JsTree, check: NodeId) -> Option<LineBreakShape> {
    let kind = tree.kind(check);
    if !kind.function_params().is_some_and(|p| p.is_empty()) || wraps_return(tree, check) {
        return None;
    }
    let body = statement_list_of(tree, check)?;
    if body.is_empty() || body.len() > 2 {
        return None;
    }
    let Js::ReturnStatement { argument } = tree.kind(*body.last().unwrap()) else { return None };
    let test = strip_parens(tree, *argument)?;
    let Js::CallExpression { callee, arguments, optional: false, .. } = tree.kind(test) else { return None };
    if arguments.len() != 1 {
        return None;
    }
    let method = strip_parens(tree, *callee)?;
    let Js::MemberExpression { object, optional: false, .. } = tree.kind(method) else { return None };
    if static_property_key(tree, method).as_deref() != Some("test") {
        return None;
    }
    let subject = strip_parens(tree, Some(arguments[0]))?;
    if !matches!(tree.kind(subject), Js::Identifier { .. }) {
        return None;
    }
    let receiver = strip_parens(tree, *object)?;
    let mut construction = Some(receiver);
    let mut declarator = None;
    if body.len() == 2 {
        let Js::VariableDeclaration { declarations, .. } = tree.kind(body[0]) else { return None };
        if declarations.len() != 1 {
            return None;
        }
        let first = declarations[0];
        if !matches!(tree.kind(receiver), Js::Identifier { .. }) {
            return None;
        }
        let Js::VariableDeclarator { id, init } = tree.kind(first) else { return None };
        if !matches!(id.map(|i| tree.kind(i)), Some(Js::Identifier { .. })) {
            return None;
        }
        declarator = Some(first);
        construction = strip_parens(tree, *init);
    }
    let Some(Js::NewExpression { arguments, .. }) = construction.map(|c| tree.kind(c)) else { return None };
    if arguments.len() != 1 {
        return None;
    }
    if static_string(tree, Some(arguments[0])).as_deref() != Some("\n") {
        return None;
    }
    Some(LineBreakShape { subject, receiver, declarator })
}

/// `_hash_call_shape`.
fn hash_call_shape(tree: &JsTree, expression: Option<NodeId>) -> Option<NodeId> {
    let mut expression = strip_parens(tree, expression)?;
    if let Js::LogicalExpression { operator, right, .. } = tree.kind(expression) {
        if operator == "||" {
            let store = strip_parens(tree, *right)?;
            let Js::AssignmentExpression { right, .. } = tree.kind(store) else { return None };
            expression = strip_parens(tree, *right)?;
        }
    }
    let Js::CallExpression { callee, arguments, .. } = tree.kind(expression) else { return None };
    if !matches!(strip_parens(tree, *callee).map(|c| tree.kind(c)), Some(Js::Identifier { .. })) || arguments.len() != 2 {
        return None;
    }
    integer_literal(tree, Some(arguments[1]))?;
    let subject = strip_parens(tree, Some(arguments[0]))?;
    match tree.kind(subject) {
        Js::Identifier { .. } => Some(expression),
        Js::CallExpression { callee, arguments, .. }
            if matches!(strip_parens(tree, *callee).map(|c| tree.kind(c)), Some(Js::Identifier { .. }))
                && arguments.len() == 1
                && matches!(strip_parens(tree, Some(arguments[0])).map(|a| tree.kind(a)), Some(Js::Identifier { .. })) =>
        {
            Some(expression)
        }
        _ => None,
    }
}

/// `_may_be_a_hash_call`.
fn may_be_a_hash_call(tree: &JsTree, model: &SemanticModel, expression: Option<NodeId>) -> bool {
    let Some(call) = hash_call_shape(tree, expression) else { return false };
    let Js::CallExpression { callee, .. } = tree.kind(call) else { return false };
    let callee = strip_parens(tree, *callee).unwrap();
    let binding = model.resolve(tree, callee);
    matches!(model.singular_value(tree, binding).map(|v| tree.kind(v)), Some(Js::FunctionDeclaration { .. }))
}

/// `_may_be_a_hash_guard`.
fn may_be_a_hash_guard(tree: &JsTree, model: &SemanticModel, guard: NodeId) -> bool {
    let Js::IfStatement { test, .. } = tree.kind(guard) else { return false };
    let Some(test) = strip_parens(tree, *test) else { return false };
    let Js::BinaryExpression { left, operator, right } = tree.kind(test) else { return false };
    if operator != "==" && operator != "===" {
        return false;
    }
    let Some(name) = strip_parens(tree, *left) else { return false };
    if !matches!(tree.kind(name), Js::Identifier { .. }) || integer_literal(tree, *right).is_none() {
        return false;
    }
    let Some(binding) = model.resolve(tree, name) else { return false };
    if model.reads_of(binding) != vec![name]
        || !model.writes_of(binding).is_empty()
        || !model.dynamic_references(tree, binding, None).is_empty()
        || model.declarations_of(binding).len() != 1
    {
        return false;
    }
    model.reading_the_values_of(tree, binding, || declared_holding_a_hash_call(tree, model, binding))
}

/// `_declared_holding_a_hash_call`.
fn declared_holding_a_hash_call(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> bool {
    let declaration = model.declarations_of(binding)[0];
    let Some(declarator) = tree.parent(declaration) else { return false };
    let Js::VariableDeclarator { init, .. } = tree.kind(declarator) else { return false };
    may_be_a_hash_call(tree, model, *init)
}

/// `_regexp_statics_observable`.
fn regexp_statics_observable(tree: &JsTree, model: &SemanticModel, root: NodeId) -> bool {
    if model.has_reflection_surface(tree) || model.has_opaque_global_write(tree) {
        return true;
    }
    for node in tree.walk(root) {
        let is_member = matches!(tree.kind(node), Js::MemberExpression { .. });
        if is_member && static_property_key(tree, node).as_deref() == Some("constructor") {
            return true;
        }
        if let Js::Identifier { name, .. } = tree.kind(node) {
            if name != "RegExp" || !model.is_reference(tree, node) || model.resolve(tree, node).is_some() {
                continue;
            }
        } else if !is_member || model.may_name_a_global(tree, node, &model.assumed_keys).as_deref() != Some("RegExp") {
            continue;
        }
        if !is_constructed_or_invoked(tree, node) {
            return true;
        }
    }
    false
}

// ------------------------------------------------------------------------------------------------
// The pass
// ------------------------------------------------------------------------------------------------

/// `_Folds`: what a look decided to fold.
pub struct Folds {
    root: NodeId,
    folds: Vec<(NodeId, bool)>,
    decided: Vec<(NodeId, Hashed)>,
    alone: Vec<NodeId>,
    statics: bool,
}

/// `_SharedByTheLooks`: what the looks of the pass share while they decide on one version of the
/// tree of the program.
pub struct SharedByTheLooks {
    program: NodeId,
    version: u64,
    model: SharedModel,
    statics: Option<bool>,
    recognizer: Rc<HelperRecognizer>,
}

impl SharedByTheLooks {
    fn new(tree: &JsTree, program: NodeId, model: SharedModel, effects: Rc<EffectModel>) -> SharedByTheLooks {
        let recognizer = Rc::new(HelperRecognizer::new(model.clone(), effects));
        SharedByTheLooks { program, version: tree.tree_version(program), model, statics: None, recognizer }
    }

    /// `describes`.
    fn describes(&self, tree: &JsTree, program: NodeId) -> bool {
        program == self.program && tree.tree_version(program) == self.version
    }

    /// `regexp_statics_observable`.
    fn regexp_statics_observable(&mut self, tree: &JsTree) -> bool {
        if let Some(statics) = self.statics {
            return statics;
        }
        let statics = regexp_statics_observable(tree, &self.model.borrow(), self.program);
        self.statics = Some(statics);
        statics
    }
}

fn options_of(state: &TransformerState) -> Option<Rc<DeobfuscationOptions>> {
    state.options.clone().and_then(|o| o.downcast::<DeobfuscationOptions>().ok())
}

/// `JsSelfCheckFolding`: fold every line-break check and hash guard whose answer the input text
/// decides.
#[derive(Default)]
pub struct JsSelfCheckFolding {
    state: TransformerState,
    units: UnitState<Js>,
    plans: PlanState<Folds>,
    shared: Option<SharedByTheLooks>,
}

impl JsSelfCheckFolding {
    fn keeps_the_end_value(&self) -> bool {
        let options = options_of(&self.state);
        preserves_script_return(options.as_deref())
    }

    fn look_inner(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !matches!(tree.kind(program), Js::Script { .. }) {
            return;
        }
        let check = if tree.kind(unit).is_function() && line_break_shape(tree, unit).is_some() { Some(unit) } else { None };
        let mut guards: Vec<NodeId> = Vec::new();
        let mut statements: Vec<NodeId> = Vec::new();
        for node in self.code_of(tree, unit) {
            match tree.kind(node) {
                Js::IfStatement { .. } => guards.push(node),
                Js::ExpressionStatement { expression, .. } if hash_call_shape(tree, *expression).is_some() => statements.push(node),
                _ => {}
            }
        }
        if check.is_none() && guards.is_empty() && statements.is_empty() {
            return;
        }
        let models = model_cache(&mut self.state, tree, program);
        let Some(model_rc) = cached(tree, &models, |c, t| c.model(t)) else { return };
        {
            let model = model_rc.borrow();
            guards.retain(|guard| may_be_a_hash_guard(tree, &model, *guard));
            statements.retain(|statement| {
                let Js::ExpressionStatement { expression, .. } = tree.kind(*statement) else { return false };
                may_be_a_hash_call(tree, &model, *expression)
            });
        }
        if check.is_none() && guards.is_empty() && statements.is_empty() {
            return;
        }
        let Some(effects) = cached(tree, &models, |c, t| c.effects(t)) else { return };
        let Some(dominance) = cached(tree, &models, |c, t| c.dominance(t)) else { return };
        let mut folds: Vec<(NodeId, bool)> = Vec::new();
        if let Some(check) = check {
            model_rc.borrow().noting_the_whole_program();
            let calls = line_break_checks(tree, &model_rc, &effects, &dominance, check);
            folds.extend(calls.into_iter().map(|call| (call, false)));
        }
        let recognizer = self.shared_by_the_looks(tree, program, &model_rc, &effects).recognizer.clone();
        let mut decided: Vec<(NodeId, Hashed)> = Vec::new();
        let mut lone: Vec<(NodeId, Hashed, NodeId)> = Vec::new();
        for guard in guards {
            if tree.failed() {
                return;
            }
            model_rc.borrow().noting_the_whole_program();
            let found = decided_hash(tree, &model_rc, &effects, &dominance, &recognizer, guard);
            let Js::IfStatement { test, .. } = tree.kind(guard) else { continue };
            if let (Some(found), Some(test)) = (found, *test) {
                folds.push((test, true));
                decided.push(found);
            }
        }
        let keeps = self.keeps_the_end_value();
        for statement in statements {
            if tree.failed() {
                return;
            }
            model_rc.borrow().noting_the_whole_program();
            if let Some((hashed, subject)) = lone_hash_call(tree, &model_rc, &effects, &dominance, &recognizer, statement, program, keeps) {
                lone.push((statement, hashed, subject));
            }
        }
        let statics = if !decided.is_empty() || !lone.is_empty() {
            model_rc.borrow().noting_the_whole_program();
            self.shared.as_mut().map_or(false, |shared| shared.regexp_statics_observable(tree))
        } else {
            false
        };
        let mut alone: Vec<NodeId> = Vec::new();
        if !statics {
            for (statement, hashed, subject) in &lone {
                model_rc.borrow().noting_the_whole_program();
                if effects.function_conversion_untouched(tree, *subject, &[hashed.subject]) {
                    alone.push(*statement);
                }
            }
        }
        if !folds.is_empty() || !alone.is_empty() {
            self.submit(Folds { root: program, folds, decided, alone, statics });
        }
    }

    /// `_shared_by_the_looks`.
    fn shared_by_the_looks(&mut self, tree: &JsTree, program: NodeId, model: &SharedModel, effects: &Rc<EffectModel>) -> &mut SharedByTheLooks {
        let fresh = match &self.shared {
            Some(shared) => !shared.describes(tree, program),
            None => true,
        };
        if fresh {
            self.shared = Some(SharedByTheLooks::new(tree, program, model.clone(), effects.clone()));
        }
        self.shared.as_mut().unwrap()
    }
}

/// `_line_break_checks`.
fn line_break_checks(tree: &mut JsTree, model_rc: &SharedModel, effects: &EffectModel, dominance: &DominanceModel, check: NodeId) -> Vec<NodeId> {
    let (value, subject, calls) = {
        let model = model_rc.borrow();
        let Some(subject) = line_break_subject(tree, &model, effects, check) else { return Vec::new() };
        let Some(binding) = model.resolve(tree, subject) else { return Vec::new() };
        let record = &model.arena[binding];
        if !record.is_hoisted() || !record.dynamic_refs.is_empty() || record.exported {
            return Vec::new();
        }
        let Some(value) = model.singular_value(tree, Some(binding)) else { return Vec::new() };
        let kind = tree.kind(value);
        if !kind.is_function() {
            return Vec::new();
        }
        match kind.source_text() {
            Some(text) if !text.contains('\n') => {}
            _ => return Vec::new(),
        }
        if !effects.read_chain_intact(tree, tree.name(value), None) {
            return Vec::new();
        }
        let Some(declarator) = tree.parent(check) else { return Vec::new() };
        let Js::VariableDeclarator { id: Some(id), .. } = tree.kind(declarator) else { return Vec::new() };
        if !matches!(tree.kind(*id), Js::Identifier { .. }) {
            return Vec::new();
        }
        let Some(name) = model.binding_of(tree, *id) else { return Vec::new() };
        if model.singular_value(tree, Some(name)) != Some(check) {
            return Vec::new();
        }
        let mut calls = Vec::new();
        for &read in &model.arena[name].reads {
            if !matches!(tree.kind(read), Js::Identifier { .. }) {
                continue;
            }
            let Some(call) = enclosing_operator(tree, read) else { continue };
            let Js::CallExpression { arguments, .. } = tree.kind(call) else { continue };
            if is_invocation_target(tree, read) && arguments.is_empty() && dominance.binding_established_before(tree, Some(name), call) {
                calls.push(call);
            }
        }
        (value, subject, calls)
    };
    if calls.is_empty() || !effects.function_conversion_untouched(tree, value, &[subject]) {
        return Vec::new();
    }
    calls
}

/// `_line_break_subject`.
fn line_break_subject(tree: &JsTree, model: &SemanticModel, effects: &EffectModel, check: NodeId) -> Option<NodeId> {
    let shape = line_break_shape(tree, check)?;
    let mut construction = Some(shape.receiver);
    if let Some(declarator) = shape.declarator {
        let receiver = shape.receiver;
        let Js::VariableDeclarator { id, init } = tree.kind(declarator) else { return None };
        let name = (*id)?;
        if !matches!(tree.kind(receiver), Js::Identifier { .. }) || !matches!(tree.kind(name), Js::Identifier { .. }) {
            return None;
        }
        let binding = model.resolve(tree, receiver)?;
        if Some(binding) != model.binding_of(tree, name) || model.arena[binding].reads.len() != 1 {
            return None;
        }
        if model.singular_value(tree, Some(binding)) != *init {
            return None;
        }
        construction = strip_parens(tree, *init);
    }
    let Some(Js::NewExpression { callee, .. }) = construction.map(|c| tree.kind(c)) else { return None };
    if effects.trusted_intrinsic(tree, *callee).as_deref() != Some("RegExp") {
        return None;
    }
    Some(shape.subject)
}

/// `_decided_hash`.
fn decided_hash(
    tree: &mut JsTree,
    model_rc: &SharedModel,
    effects: &EffectModel,
    dominance: &DominanceModel,
    recognizer: &HelperRecognizer,
    guard: NodeId,
) -> Option<(NodeId, Hashed)> {
    let (declarator, name, binding, expected, init) = {
        let model = model_rc.borrow();
        let Js::IfStatement { test, .. } = tree.kind(guard) else { return None };
        let test = strip_parens(tree, *test)?;
        let Js::BinaryExpression { left, operator, right } = tree.kind(test) else { return None };
        if operator != "==" && operator != "===" {
            return None;
        }
        let name = strip_parens(tree, *left)?;
        let expected = integer_literal(tree, *right)?;
        if !matches!(tree.kind(name), Js::Identifier { .. }) {
            return None;
        }
        let binding = model.resolve(tree, name)?;
        let record = &model.arena[binding];
        if record.reads != vec![name] || !record.writes.is_empty() || !record.dynamic_refs.is_empty() || record.exported || record.declarations.len() != 1 {
            return None;
        }
        let declaration = record.declarations[0];
        let declarator = tree.parent(declaration)?;
        let Js::VariableDeclarator { id, init } = tree.kind(declarator) else { return None };
        if *id != Some(declaration) {
            return None;
        }
        let init = *init;
        let statement = tree.parent(declarator)?;
        let Js::VariableDeclaration { declarations, .. } = tree.kind(statement) else { return None };
        if declarations.len() != 1 {
            return None;
        }
        let holder = tree.parent(statement)?;
        if !statement_list_of(tree, holder).unwrap_or_default().contains(&statement) {
            return None;
        }
        (declarator, name, binding, expected, init)
    };
    let call = hash_call(tree, model_rc, effects, dominance, init);
    let hashed = recognizer.hashed(tree, call)?;
    if !dominance.binding_established_before(tree, Some(binding), name) {
        return None;
    }
    let subject = hashed_function(tree, effects, dominance, recognizer, &hashed)?;
    let source = tree.kind(subject).source_text()?.to_string();
    if BigInt::from(cyrb53(&stripped(&source), &hashed.seed)) != expected {
        return None;
    }
    if !effects.function_conversion_untouched(tree, subject, &[hashed.subject]) {
        return None;
    }
    Some((declarator, hashed))
}

/// `_hashed_function`.
fn hashed_function(tree: &mut JsTree, effects: &EffectModel, dominance: &DominanceModel, recognizer: &HelperRecognizer, hashed: &Hashed) -> Option<NodeId> {
    let (subject_binding, subject) = recognizer.function_held_by(tree, Some(hashed.subject));
    let (subject_binding, subject) = (subject_binding?, subject?);
    for helper in hashed.helpers.iter().copied().chain(std::iter::once(subject_binding)) {
        if !dominance.binding_established_before(tree, Some(helper), hashed.call) {
            return None;
        }
    }
    if !effects.read_chain_intact(tree, tree.name(subject), None) {
        return None;
    }
    Some(subject)
}

/// `_lone_hash_call`.
#[allow(clippy::too_many_arguments)]
fn lone_hash_call(
    tree: &mut JsTree,
    model_rc: &SharedModel,
    effects: &EffectModel,
    dominance: &DominanceModel,
    recognizer: &HelperRecognizer,
    statement: NodeId,
    root: NodeId,
    keeps_the_end_value: bool,
) -> Option<(Hashed, NodeId)> {
    let Js::ExpressionStatement { expression, .. } = tree.kind(statement) else { return None };
    let expression = *expression;
    let call = hash_call(tree, model_rc, effects, dominance, expression);
    let hashed = recognizer.hashed(tree, call)?;
    if hashed.carries {
        return None;
    }
    let holder = tree.parent(statement)?;
    if !statement_list_of(tree, holder).unwrap_or_default().contains(&statement) {
        return None;
    }
    if keeps_the_end_value && reaches_script_completion(tree, statement, root) {
        return None;
    }
    let subject = hashed_function(tree, effects, dominance, recognizer, &hashed)?;
    Some((hashed, subject))
}

/// `_hash_call`: the hash call `init` makes: `init` itself, or the call it keeps in a property
/// of the one function `F` a name holds, as `F.P || (F.P = call)`.
fn hash_call(tree: &mut JsTree, model_rc: &SharedModel, effects: &EffectModel, dominance: &DominanceModel, init: Option<NodeId>) -> Option<NodeId> {
    let init = strip_parens(tree, init)?;
    if matches!(tree.kind(init), Js::CallExpression { .. }) {
        return Some(init);
    }
    let Js::LogicalExpression { left, operator, right } = tree.kind(init) else { return None };
    if operator != "||" {
        return None;
    }
    let read = strip_parens(tree, *left)?;
    let store = strip_parens(tree, *right)?;
    let Js::MemberExpression { object: read_object, optional: read_optional, .. } = tree.kind(read) else { return None };
    let Js::AssignmentExpression { left: store_left, operator: store_operator, right: store_right } = tree.kind(store) else { return None };
    let write = strip_parens(tree, *store_left)?;
    let Js::MemberExpression { object: write_object, .. } = tree.kind(write) else { return None };
    if store_operator != "=" || *read_optional {
        return None;
    }
    let key = static_property_key(tree, read)?;
    if FUNCTION_MEMBERS.contains(key.as_str()) || static_property_key(tree, write).as_deref() != Some(key.as_str()) {
        return None;
    }
    let owner = strip_parens(tree, *read_object)?;
    let other = strip_parens(tree, *write_object)?;
    if !matches!(tree.kind(owner), Js::Identifier { .. }) || !matches!(tree.kind(other), Js::Identifier { .. }) {
        return None;
    }
    let store_right = *store_right;
    let (binding, value) = {
        let model = model_rc.borrow();
        let binding = model.resolve(tree, owner)?;
        if Some(binding) != model.resolve(tree, other) {
            return None;
        }
        (binding, model.singular_value(tree, Some(binding)))
    };
    let value = value.filter(|v| tree.kind(*v).is_function())?;
    if !dominance.binding_established_before(tree, Some(binding), owner) {
        return None;
    }
    if !effects.function_object_untouched(tree, value, &[owner, other]) || !effects.read_chain_intact(tree, tree.name(value), None) {
        return None;
    }
    store_right
}

impl Transformer<Js> for JsSelfCheckFolding {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        unit_visit(self, tree, node)
    }
}

impl UnitTransformer<Js> for JsSelfCheckFolding {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    fn look_at_each(&mut self, tree: &mut JsTree, program: NodeId, due: &Due) {
        super::helpers::batched_look_at_each(self, tree, program, due)
    }

    fn looking<R>(&mut self, tree: &mut JsTree, unit: NodeId, block: impl FnOnce(&mut Self, &mut JsTree) -> R) -> R {
        batched_looking(self, tree, unit, block)
    }

    fn look(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !tree.enter(1) {
            return;
        }
        self.look_inner(tree, program, unit);
        tree.leave(1);
    }
}

impl JsUnitTransformer for JsSelfCheckFolding {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}

impl BatchedTransformer for JsSelfCheckFolding {}

impl PlanBatch<Folds> for JsSelfCheckFolding {
    fn plan_state(&mut self) -> &mut PlanState<Folds> {
        &mut self.plans
    }

    fn submit(&mut self, plan: Folds) {
        batched_submit(self, plan)
    }

    /// `_apply_plan`.
    fn apply_plan(&mut self, tree: &mut JsTree, plan: Folds) {
        for (site, value) in plan.folds {
            if tree.is_attached(site) {
                let literal = tree.add(Js::BooleanLiteral { value });
                tree.replace_in_parent(site, literal);
            }
        }
        let keeps_the_end_value = self.keeps_the_end_value();
        for (declarator, hashed) in plan.decided {
            if !tree.is_attached(declarator) {
                continue;
            }
            let declaration = tree.parent(declarator);
            if !plan.statics && !hashed.carries {
                remove_declarator(tree, declarator);
                continue;
            }
            let Js::VariableDeclarator { init, .. } = tree.kind(declarator) else { continue };
            let init = *init;
            if let (Some(declaration), Some(init)) = (declaration, init) {
                if !(keeps_the_end_value && reaches_script_completion(tree, declaration, plan.root)) {
                    let statement = tree.add(Js::ExpressionStatement { expression: Some(init), directive: false });
                    tree.replace_in_parent(declaration, statement);
                }
            }
        }
        for statement in plan.alone {
            if tree.is_attached(statement) {
                tree.remove_from_parent(statement);
            }
        }
        self.mark_changed(tree);
    }
}

impl BatchedUnitTransformer<Folds> for JsSelfCheckFolding {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scripts::js::deobfuscation::pipeline::JsSpec;
    use crate::scripts::js::deobfuscation::templates::test_rows::{check_passes, pure, s};

    #[test]
    fn cyrb53_vectors() {
        let rows = pure("cyrb53");
        assert!(!rows.is_empty());
        for row in &rows {
            let text = s(&row["text"]);
            let seed: BigInt = row["seed"].as_str().unwrap().parse().unwrap();
            assert_eq!(cyrb53(&text, &seed).to_string(), row["out"].as_str().unwrap(), "{:?} {}", text, seed);
        }
        for row in pure("strip") {
            assert_eq!(stripped(&s(&row["text"])), s(&row["out"]));
        }
    }

    #[test]
    fn pass_alone_vectors() {
        check_passes("JsSelfCheckFolding", JsSpec::unit::<JsSelfCheckFolding>("JsSelfCheckFolding", false));
    }
}

/// `_TEXT_TEMPLATE`, for the tests of `templates`.
#[cfg(test)]
pub(crate) fn text_template() -> Template {
    TEXT_TEMPLATE.clone()
}

/// `_POLYFILL_TEMPLATE`, for the tests of `templates`.
#[cfg(test)]
pub(crate) fn polyfill_template() -> Template {
    POLYFILL_TEMPLATE.clone()
}
