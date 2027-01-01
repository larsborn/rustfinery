//! A port of `refinery.lib.scripts.js.deobfuscation.reflection`.
//!
//! Inline reflectively executed JavaScript code: eval, Function constructor, constructor chains,
//! and setTimeout/setInterval with string arguments. An obfuscator which wraps the entire program
//! in
//!
//! ```text
//! Function(param, code)(proxyObject)
//! ```
//!
//! is handled as a special case with automatic proxy object resolution.
//!
//! Port notes:
//! - The resolvers the reference builds in `run` as closures over the root (`_read_effect`,
//!   `_alias_name`, `_free_global`, `_base_droppable`, `_eval_string`, `_intrinsic_callee`,
//!   `_builtin_function`) are methods of [`Ctx`], which holds what they close over: the shared
//!   cache of the run (`model_cache(self, root)` hands the same object throughout a run), the
//!   root, the names spliced (`_Splices`) and whether the held models were built.
//! - `_Splices.__contains__` notes a read of the whole program where it finds a name, through
//!   `held_models()`, whose first call builds the models the pass reads. [`Ctx::held_models`]
//!   does the same and keeps [`PinnedState::models_built`] in step (`forget_edits`,
//!   `renewal_pending`).
//! - A failure of the cache (an exception of the reference) is noted on the tree and answered
//!   with the declining value; the pass stops deciding once the tree failed.
//! - Frames: the unit pass machinery counts its own; `_scope_redeclares` counts its recursion.
//!   The leaf depths of the decorators (`_read_of_the_whole_program`) are not modelled yet
//!   (calibration happens with the djs vectors).

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use crate::error::Result;
use crate::scripts::base::modelcache::{ModelCache as ModelCacheTrait, Shared};
use crate::scripts::base::unitpass::{UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{BodyEdit, NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::assembly::build_default;
use crate::scripts::js::analysis::cache::{model_cache, ModelCache, SharedModel};
use crate::scripts::js::analysis::completion::reaches_script_completion;
use crate::scripts::js::analysis::dominance::DominanceModel;
use crate::scripts::js::analysis::effects::{build_effects, side_effect_free_reading, EffectModel};
use crate::scripts::js::analysis::environment::{SYNC_EVAL_NAMES, TIMER_NAMES};
use crate::scripts::js::analysis::evaluation::walk_scope;
use crate::scripts::js::analysis::model::{
    crosses_dynamic_scope, enclosing_function, enclosing_operator, is_direct_eval_call, is_member_write_target,
    name_uses_in_scope, reference_role, references_new_target, walk_receiver_scope, Arena, BindingId, BindingKind,
    JsModel, Role, ScopeId, SemanticModel, REFLECTIVE_INTRINSICS,
};
use crate::scripts::js::analysis::reads::{self, apart, KindSet, ReadKind};
use crate::scripts::js::analysis::tampering::{denotes_function_intrinsic, function_intrinsic_aliases, IntrinsicQuestion, TamperingModel};
use crate::scripts::js::analysis::texts::{built_function_source, spells_its_source};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::helpers::{
    body_returns_undefined, coerces_uninterceptably, denoted_value, expression_a_call_answers, extract_literal_value,
    get_body, hoist_path_is_clear, host_landing_names, inlined_declarations_safe, is_valid_identifier,
    make_string_literal, names_this_realms_global_object, nothing_still_names, pinned_renewal_pending,
    pinned_unit_run, preserve_script_end_value, references_receiver_this, remove_declarator, rename_bindings,
    replace_with_value, rewrite_receiver_this_to_global, sanitize_inlined_body, seed_script_end_value, string_value,
    PinnedState, PinnedTransformer, PinnedUnitTransformer,
};
use crate::scripts::js::deobfuscation::interpreter::{JsInterpreter, Setup, Stop};
use crate::scripts::js::deobfuscation::nameproxy::{NameProxy, Reading};
use crate::scripts::js::deobfuscation::strict_divergence::diverges_under_strict;
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::keys::unheld;
use crate::scripts::js::model::{code_context_at, function_context, strip_parens, CodeContext, Js, JsTree, SCRIPT_CONTEXT};
use crate::scripts::js::numbers::trim;
use crate::scripts::js::options::{preserves_script_return, DeobfuscationOptions};
use crate::scripts::js::parser::JsParser;
use crate::scripts::js::strict::{
    collect_strict_violations, declares_use_strict, directive_prologue, strict_mode_at, target_identifiers,
};
use crate::scripts::js::utf16::{from_code_units, is_well_formed};
use crate::scripts::js::values::Value;

/// The name of the pass in the pipeline (group `unpack`).
pub const NAME: &str = "JsReflectionInlining";

/// `_REFLECTIVE_CALLEE_NAMES = REFLECTIVE_INTRINSICS | TIMER_NAMES | SYNC_EVAL_NAMES`.
fn is_reflective_callee_name(name: &str) -> bool {
    REFLECTIVE_INTRINSICS.contains(&name) || TIMER_NAMES.contains(name) || SYNC_EVAL_NAMES.contains(name)
}

/// The models the pass reads (`reads`).
const READS: &[&str] = &["model", "binding_records", "intrinsic_writes", "control_flow", "effects", "assignment", "tampering"];

/// `ReflectedScope`: the execution scope of reflectively evaluated code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReflectedScope {
    FunctionConstructor,
    GlobalEval,
    ClassicScript,
    DirectEval,
}

/// `_EndValueMode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndValueMode {
    None,
    ForceUndefined,
    SeedUndefined,
}

/// A failure of the cache is the exception of the reference: noted, answered with `None`.
fn ok<T>(tree: &mut JsTree, result: Result<T>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            tree.fail_with(error);
            None
        }
    }
}

/// `except INTERPRETATION_FAILURES`: a failure the tree holds is one of them as well.
fn caught(tree: &mut JsTree, stop: Stop) {
    if matches!(stop, Stop::Failed) {
        tree.take_failure();
    }
}

fn name_of(tree: &JsTree, node: Option<NodeId>) -> Option<String> {
    match node.map(|n| tree.kind(n)) {
        Some(Js::Identifier { name, .. }) => Some(name.clone()),
        _ => None,
    }
}

fn is_identifier(tree: &JsTree, node: Option<NodeId>) -> bool {
    matches!(node.map(|n| tree.kind(n)), Some(Js::Identifier { .. }))
}

fn call_arguments(tree: &JsTree, call: NodeId) -> Vec<NodeId> {
    match tree.kind(call) {
        Js::CallExpression { arguments, .. } | Js::NewExpression { arguments, .. } => arguments.clone(),
        _ => Vec::new(),
    }
}

fn call_callee(tree: &JsTree, call: NodeId) -> Option<NodeId> {
    match tree.kind(call) {
        Js::CallExpression { callee, .. } | Js::NewExpression { callee, .. } => *callee,
        _ => None,
    }
}

fn is_call_or_new(tree: &JsTree, node: Option<NodeId>) -> bool {
    matches!(node.map(|n| tree.kind(n)), Some(Js::CallExpression { .. } | Js::NewExpression { .. }))
}

fn script_body(tree: &JsTree, script: NodeId) -> Vec<NodeId> {
    match tree.kind(script) {
        Js::Script { body, .. } | Js::BlockStatement { body, .. } => body.clone(),
        _ => Vec::new(),
    }
}

fn root_bindings(model: &SemanticModel) -> &IndexMap<String, BindingId> {
    &model.arena[model.root_scope].bindings
}

// ------------------------------------------------------------------------------------------------
// Parsing the reflected text
// ------------------------------------------------------------------------------------------------

/// `_try_parse`: the script the reflected code spells, parsed into `tree`, or `None` where it
/// spells no program this pass believes.
pub fn try_parse(tree: &mut JsTree, code: &str, strict: bool, module: bool, context: CodeContext) -> Option<NodeId> {
    let failed_before = tree.failed();
    let source = from_code_units(code);
    let parsed = JsParser::new(&source, tree).parse();
    if !failed_before && tree.failed() {
        // `except Exception` catches the `RecursionError` of the parser as well.
        tree.take_failure();
        return None;
    }
    let parsed = parsed.ok()?;
    let Js::Script { body, module: is_module, .. } = tree.kind(parsed) else { return None };
    if body.is_empty() || *is_module || !spells_its_source(tree, parsed) {
        return None;
    }
    if spells_a_lone_surrogate(tree, parsed) {
        return None;
    }
    if has_top_level_await(tree, &script_body(tree, parsed)) {
        return None;
    }
    if !collect_strict_violations(tree, parsed, strict, module, context).is_empty() {
        return None;
    }
    if jump_leaves_its_target(tree, parsed) || redeclares_a_lexical_name(tree, parsed) {
        return None;
    }
    Some(parsed)
}

/// `_spells_a_lone_surrogate`.
fn spells_a_lone_surrogate(tree: &JsTree, root: NodeId) -> bool {
    for node in tree.walk(root) {
        match tree.kind(node) {
            Js::TemplateElement { raw, .. } | Js::RegExpLiteral { raw, .. } if !is_well_formed(raw) => return true,
            _ => {}
        }
        let n = tree.node(node);
        if !n.leading_comments.iter().chain(n.trailing_comments.iter()).all(|c| is_well_formed(c)) {
            return true;
        }
    }
    false
}

/// `_leading_arguments_bind_parameters`.
fn leading_arguments_bind_parameters(tree: &JsTree, leading: &[NodeId]) -> bool {
    if leading.len() != 1 {
        return !leading.is_empty();
    }
    let text = string_value(tree, Some(leading[0]));
    text.is_some_and(|t| !t.is_empty() && !trim(&t).is_empty())
}

/// `_ResolvedConstruction`.
#[derive(Clone, Debug)]
pub struct ResolvedConstruction {
    pub construction: NodeId,
    pub retire: Option<BindingId>,
    pub code: String,
    pub binds: bool,
}

/// `_parse_construction_function`: the script wrapping a construction's body as the function it
/// builds, and that function.
pub fn parse_construction_function(tree: &mut JsTree, ctor_call: NodeId, code: &str) -> Option<(NodeId, NodeId)> {
    let arguments = call_arguments(tree, ctor_call);
    let leading: Vec<Option<String>> = arguments[..arguments.len().saturating_sub(1)]
        .iter()
        .map(|a| string_value(tree, Some(*a)))
        .collect();
    if leading.iter().any(|t| t.is_none()) {
        return None;
    }
    let parameters = leading.into_iter().flatten().collect::<Vec<_>>().join(",");
    parse_built_function(tree, &parameters, "")?;
    let (parsed, function) = parse_built_function(tree, &parameters, code)?;
    let params = tree.kind(function).function_params().unwrap_or(&[]).to_vec();
    if !params.iter().all(|p| is_identifier(tree, Some(*p))) {
        return None;
    }
    if declares_use_strict(tree, tree.kind(function).function_body()) {
        return None;
    }
    Some((parsed, function))
}

/// `_parse_built_function`.
fn parse_built_function(tree: &mut JsTree, parameters: &str, body: &str) -> Option<(NodeId, NodeId)> {
    let source = built_function_source(&[parameters.to_string()], body, "function");
    let parsed = try_parse(tree, &source, false, false, function_context(false, false))?;
    let body = script_body(tree, parsed);
    if body.len() != 1 {
        return None;
    }
    let Js::ExpressionStatement { expression: Some(expression), .. } = tree.kind(body[0]) else { return None };
    let function = strip_parens(tree, Some(*expression))?;
    if !matches!(tree.kind(function), Js::FunctionExpression { .. }) {
        return None;
    }
    Some((parsed, function))
}

/// `_holds_no_function_reading_its_receiver`.
fn holds_no_function_reading_its_receiver(tree: &JsTree, binding: Option<BindingId>, model: &SemanticModel) -> bool {
    let Some(binding) = binding else { return true };
    let b = &model.arena[binding];
    if b.supplied_by_host && b.writes.is_empty() && b.declarations.is_empty() {
        return true;
    }
    let (values, complete) = model.binding_values(tree, Some(binding), false);
    if !complete {
        return false;
    }
    values.iter().all(|v| tree.kind(*v).is_function() && !may_read_its_receiver(tree, *v))
}

/// `_may_read_its_receiver`.
fn may_read_its_receiver(tree: &JsTree, function: NodeId) -> bool {
    references_receiver_this(tree, function) || walk_receiver_scope(tree, function).into_iter().any(|n| is_direct_eval_call(tree, n))
}

/// `_substitute_proxy_accesses`: the identifiers written, or `None`.
fn substitute_proxy_accesses(
    tree: &mut JsTree,
    parsed: NodeId,
    body_model: &SemanticModel,
    param_name: &str,
    proxy: &NameProxy,
    model: &SemanticModel,
) -> Option<Vec<NodeId>> {
    if let Some(bound) = root_bindings(body_model).get(param_name) {
        if body_model.arena[*bound].kind != BindingKind::ImplicitGlobal {
            return None;
        }
    }
    let mut replaced = Vec::new();
    for node in tree.walk(parsed) {
        if name_of(tree, Some(node)).as_deref() != Some(param_name) {
            continue;
        }
        if !body_model.is_reference(tree, node) {
            continue;
        }
        if let Some(binding) = body_model.resolve(tree, node) {
            if body_model.arena[binding].kind != BindingKind::ImplicitGlobal {
                continue;
            }
        }
        let member = tree.parent(node)?;
        match tree.kind(member) {
            Js::MemberExpression { object, .. } if *object == Some(node) => {}
            _ => return None,
        }
        let stand_in = proxy.stand_in(tree, member)?;
        if stand_in.late.is_some() {
            return None;
        }
        if stand_in.receiver {
            for &(written, read) in &stand_in.names {
                let name = name_of(tree, Some(written)).unwrap_or_default();
                if !(holds_no_function_reading_its_receiver(tree, model.resolve(tree, read), model)
                    && holds_no_function_reading_its_receiver(tree, root_bindings(body_model).get(&name).copied(), body_model))
                {
                    return None;
                }
            }
        }
        tree.replace_in_parent(member, stand_in.node);
        replaced.extend(stand_in.names.iter().map(|(w, _)| *w));
    }
    Some(replaced)
}

/// `_has_top_level_await`.
fn has_top_level_await(tree: &JsTree, stmts: &[NodeId]) -> bool {
    stmts.iter().any(|s| {
        walk_scope(tree, *s, false)
            .into_iter()
            .any(|n| matches!(tree.kind(n), Js::AwaitExpression { .. } | Js::ForOfStatement { is_await: true, .. }))
    })
}

/// `_has_top_level_return`.
fn has_top_level_return(tree: &JsTree, stmts: &[NodeId]) -> bool {
    stmts.iter().any(|s| walk_scope(tree, *s, false).into_iter().any(|n| matches!(tree.kind(n), Js::ReturnStatement { .. })))
}

/// `_free_references`.
fn free_references(tree: &JsTree, body_model: &SemanticModel, parsed: NodeId) -> Vec<NodeId> {
    let mut found = Vec::new();
    for ident in tree.walk(parsed) {
        if !is_identifier(tree, Some(ident)) || !body_model.is_reference(tree, ident) {
            continue;
        }
        match body_model.resolve(tree, ident) {
            None => found.push(ident),
            Some(b) if body_model.arena[b].kind == BindingKind::ImplicitGlobal => found.push(ident),
            _ => {}
        }
    }
    found
}

/// `_body_free_names`.
fn body_free_names(tree: &JsTree, body_model: &SemanticModel, parsed: NodeId) -> HashSet<String> {
    free_references(tree, body_model, parsed).into_iter().filter_map(|i| name_of(tree, Some(i))).collect()
}

fn is_loop_statement(kind: &Js) -> bool {
    matches!(
        kind,
        Js::DoWhileStatement { .. } | Js::ForStatement { .. } | Js::ForInStatement { .. } | Js::ForOfStatement { .. } | Js::WhileStatement { .. }
    )
}

/// `_labels_a_loop`.
fn labels_a_loop(tree: &JsTree, mut body: Option<NodeId>) -> bool {
    while let Some(Js::LabeledStatement { body: inner, .. }) = body.map(|b| tree.kind(b)) {
        body = *inner;
    }
    body.is_some_and(|b| is_loop_statement(tree.kind(b)))
}

/// `_jump_leaves_its_target`.
fn jump_leaves_its_target(tree: &JsTree, script: NodeId) -> bool {
    type Labels = Rc<HashSet<(String, bool)>>;
    let empty: Labels = Rc::new(HashSet::new());
    let mut stack: Vec<(NodeId, bool, bool, Labels)> =
        script_body(tree, script).into_iter().rev().map(|s| (s, false, false, empty.clone())).collect();
    while let Some((node, in_loop, in_switch, labels)) = stack.pop() {
        let (mut child_loop, mut child_switch, mut child_labels) = (in_loop, in_switch, labels.clone());
        let kind = tree.kind(node);
        match kind {
            Js::BreakStatement { label } => match name_of(tree, *label) {
                None if label.is_none() => {
                    if !in_loop && !in_switch {
                        return true;
                    }
                }
                name => {
                    let name = name.unwrap_or_default();
                    if labels.iter().all(|(n, _)| *n != name) {
                        return true;
                    }
                }
            },
            Js::ContinueStatement { label } => {
                if label.is_none() {
                    if !in_loop {
                        return true;
                    }
                } else {
                    let name = name_of(tree, *label).unwrap_or_default();
                    if !labels.contains(&(name, true)) {
                        return true;
                    }
                }
            }
            _ if is_loop_statement(kind) => child_loop = true,
            Js::SwitchStatement { .. } => child_switch = true,
            Js::LabeledStatement { label: Some(label), body } => {
                let mut set = (*labels).clone();
                set.insert((name_of(tree, Some(*label)).unwrap_or_default(), labels_a_loop(tree, *body)));
                child_labels = Rc::new(set);
            }
            _ if kind.is_function() => {
                child_loop = false;
                child_switch = false;
                child_labels = empty.clone();
            }
            _ => {}
        }
        for child in tree.children(node) {
            stack.push((child, child_loop, child_switch, child_labels.clone()));
        }
    }
    false
}

/// `_parameter_names`.
fn parameter_names(tree: &JsTree, func: NodeId) -> Vec<String> {
    let mut names = Vec::new();
    for param in tree.kind(func).function_params().unwrap_or(&[]).to_vec() {
        names.extend(target_identifiers(tree, Some(param)).into_iter().filter_map(|i| name_of(tree, Some(i))));
    }
    names
}

/// `_scope_redeclares` (recursive; one frame per level).
fn scope_redeclares(tree: &mut JsTree, stmts: &[NodeId], prebound: &HashSet<String>) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let result = scope_redeclares_framed(tree, stmts, prebound);
    tree.leave(1);
    result
}

fn scope_redeclares_framed(tree: &mut JsTree, stmts: &[NodeId], prebound: &HashSet<String>) -> bool {
    let mut lex: HashSet<String> = HashSet::new();
    let mut var: HashSet<String> = HashSet::new();
    let mut pending: Vec<(Vec<NodeId>, HashSet<String>)> = Vec::new();
    for &stmt in stmts {
        let mut current = Some(stmt);
        while let Some(Js::LabeledStatement { body, .. }) = current.map(|c| tree.kind(c)) {
            current = *body;
        }
        let Some(current) = current else { continue };
        match tree.kind(current).clone() {
            Js::VariableDeclaration { declarations, kind } => {
                for decl in declarations {
                    let Js::VariableDeclarator { id, .. } = tree.kind(decl) else { continue };
                    let Some(name) = name_of(tree, *id) else { continue };
                    if kind == crate::scripts::js::model::VarKind::Var {
                        var.insert(name);
                    } else if lex.contains(&name) || var.contains(&name) || prebound.contains(&name) {
                        return true;
                    } else {
                        lex.insert(name);
                    }
                }
            }
            Js::FunctionDeclaration { id, .. } => {
                if let Some(name) = name_of(tree, id) {
                    var.insert(name);
                }
            }
            Js::ClassDeclaration { id, .. } => {
                let Some(name) = name_of(tree, id) else { continue };
                if lex.contains(&name) || var.contains(&name) || prebound.contains(&name) {
                    return true;
                }
                lex.insert(name);
            }
            kind if kind.is_function() => {
                let body = kind.function_body();
                if let Some(Js::BlockStatement { body: inner, .. }) = body.map(|b| tree.kind(b)) {
                    pending.push((inner.clone(), parameter_names(tree, current).into_iter().collect()));
                }
            }
            Js::BlockStatement { body, .. } => pending.push((body, HashSet::new())),
            Js::IfStatement { consequent, alternate, .. } => {
                for branch in [consequent, alternate].into_iter().flatten() {
                    pending.push((vec![branch], HashSet::new()));
                }
            }
            Js::ForStatement { init, body, .. } => {
                let mut head = Vec::new();
                if let Some(init) = init.filter(|i| matches!(tree.kind(*i), Js::VariableDeclaration { .. })) {
                    head.push(init);
                }
                if let Some(body) = body {
                    head.push(body);
                }
                pending.push((head, HashSet::new()));
            }
            Js::ForInStatement { left, body, .. } | Js::ForOfStatement { left, body, .. } => {
                let mut parts = Vec::new();
                if let Some(left) = left.filter(|l| matches!(tree.kind(*l), Js::VariableDeclaration { .. })) {
                    parts.push(left);
                }
                if let Some(body) = body {
                    parts.push(body);
                }
                pending.push((parts, HashSet::new()));
            }
            Js::WhileStatement { body, .. } | Js::DoWhileStatement { body, .. } | Js::WithStatement { body, .. } => {
                if let Some(body) = body {
                    pending.push((vec![body], HashSet::new()));
                }
            }
            Js::SwitchStatement { cases, .. } => {
                let mut all = Vec::new();
                for case in cases {
                    if let Js::SwitchCase { body, .. } = tree.kind(case) {
                        all.extend(body.iter().copied());
                    }
                }
                pending.push((all, HashSet::new()));
            }
            Js::TryStatement { block, handler, finalizer } => {
                if let Some(block) = block {
                    pending.push((script_body(tree, block), HashSet::new()));
                }
                if let Some(finalizer) = finalizer {
                    pending.push((script_body(tree, finalizer), HashSet::new()));
                }
                if let Some(Js::CatchClause { param, body: Some(body) }) = handler.map(|h| tree.kind(h)) {
                    let caught: HashSet<String> =
                        target_identifiers(tree, *param).into_iter().filter_map(|i| name_of(tree, Some(i))).collect();
                    pending.push((script_body(tree, *body), caught));
                }
            }
            _ => {
                for nested in walk_scope(tree, current, false) {
                    let kind = tree.kind(nested);
                    if kind.is_function() {
                        if let Some(Js::BlockStatement { body, .. }) = kind.function_body().map(|b| tree.kind(b)) {
                            pending.push((body.clone(), parameter_names(tree, nested).into_iter().collect()));
                        }
                    }
                }
            }
        }
    }
    if !lex.is_disjoint(&var) || !lex.is_disjoint(prebound) {
        return true;
    }
    pending.iter().any(|(nested, pre)| scope_redeclares(tree, nested, pre))
}

/// `_redeclares_a_lexical_name`.
fn redeclares_a_lexical_name(tree: &mut JsTree, script: NodeId) -> bool {
    let body = script_body(tree, script);
    scope_redeclares(tree, &body, &HashSet::new())
}

/// `_body_declared_bindings`.
fn body_declared_bindings(body_model: &SemanticModel) -> Vec<BindingId> {
    root_bindings(body_model).values().copied().filter(|b| body_model.arena[*b].kind != BindingKind::ImplicitGlobal).collect()
}

/// `_landing_scope`: `binding` of the body's model, `site_scope` of the root's.
fn landing_scope(body_arena: &Arena, binding: BindingId, scope: ReflectedScope, root_arena: &Arena, site_scope: ScopeId) -> Option<ScopeId> {
    let b = &body_arena[binding];
    if b.is_lexical() {
        return Some(site_scope);
    }
    if scope == ReflectedScope::FunctionConstructor && b.is_hoisted() {
        return root_arena.var_scope(site_scope);
    }
    None
}

/// `_global_code_reads`.
fn global_code_reads(tree: &JsTree, parsed: NodeId, body_model: &SemanticModel, names: &HashSet<String>) -> Option<Vec<(NodeId, String)>> {
    let mut found = Vec::new();
    for ident in tree.walk(parsed) {
        let Some(name) = name_of(tree, Some(ident)) else { continue };
        if !names.contains(&name) || !body_model.is_reference(tree, ident) {
            continue;
        }
        if reference_role(tree, ident) != Role::Read {
            return None;
        }
        if let Some(Js::Property { shorthand: true, .. }) = tree.parent(ident).map(|p| tree.kind(p)) {
            return None;
        }
        if !body_model.bare_name_reaches_the_host(tree, &name, ident) {
            return None;
        }
        if !body_model.bare_name_reaches_the_host(tree, "eval", ident) {
            return None;
        }
        let holder = enclosing_operator(tree, ident);
        match holder.map(|h| (h, tree.kind(h))) {
            Some((h, Js::UnaryExpression { operator, .. })) if operator == "typeof" => found.push((h, format!("typeof {}", name))),
            _ => found.push((ident, name)),
        }
    }
    Some(found)
}

/// `_indirect_eval_of`.
fn indirect_eval_of(tree: &mut JsTree, text: &str) -> NodeId {
    let zero = tree.add(Js::NumericLiteral { value: 0.0, raw: "0".into() });
    let eval = tree.add(Js::identifier("eval"));
    let sequence = tree.add(Js::SequenceExpression { expressions: vec![zero, eval] });
    let argument = make_string_literal(tree, text);
    tree.add(Js::CallExpression { callee: Some(sequence), arguments: vec![argument], optional: false, terminated: true })
}

/// `_as_the_function_it_answers`.
fn as_the_function_it_answers(tree: &mut JsTree, parsed: NodeId) -> Option<NodeId> {
    let prologue = directive_prologue(tree, Some(parsed));
    let strict = declares_use_strict(tree, Some(parsed));
    if prologue.len() != strict as usize {
        return None;
    }
    let body = script_body(tree, parsed);
    let rest = &body[prologue.len()..];
    if rest.len() != 2 {
        return None;
    }
    let (declaration, answer) = (rest[0], rest[1]);
    let Js::FunctionDeclaration { id: Some(id), params, body: fbody, generator, is_async, .. } = tree.kind(declaration).clone() else {
        return None;
    };
    let Js::ExpressionStatement { expression, .. } = tree.kind(answer) else { return None };
    let name = strip_parens(tree, *expression);
    let declared_name = name_of(tree, Some(id));
    if name_of(tree, name).is_none() || name_of(tree, name) != declared_name {
        return None;
    }
    if strict && !params.iter().all(|p| is_identifier(tree, Some(*p))) {
        return None;
    }
    let body_model = build_default(tree, parsed);
    let binding = body_model.binding_of(tree, id)?;
    if !body_model.binding_never_reassigned(tree, binding) {
        return None;
    }
    let fbody = fbody?;
    if strict {
        let mut statements = prologue.clone();
        statements.extend(script_body(tree, fbody));
        tree.set_body(fbody, statements);
    }
    let new_id = tree.add(Js::identifier(declared_name.unwrap_or_default()));
    let function = tree.add(Js::FunctionExpression {
        id: Some(new_id),
        params,
        body: Some(fbody),
        generator,
        is_async,
        source_text: None,
        source_name: None,
    });
    let statement = tree.add(Js::ExpressionStatement { expression: Some(function), directive: false });
    tree.set_body(parsed, vec![statement]);
    Some(parsed)
}

/// `_body_written_free_names`.
fn body_written_free_names(tree: &JsTree, body_model: &SemanticModel, parsed: NodeId) -> HashSet<String> {
    let mut written: HashSet<String> = free_references(tree, body_model, parsed)
        .into_iter()
        .filter(|i| reference_role(tree, *i) != Role::Read)
        .filter_map(|i| name_of(tree, Some(i)))
        .collect();
    for node in tree.walk(parsed) {
        if matches!(tree.kind(node), Js::MemberExpression { .. }) && is_member_write_target(tree, node) {
            if let Some(name) = body_model.global_alias_member_name(tree, node) {
                written.insert(name);
            }
        }
    }
    written
}

/// `_never_a_string`.
fn never_a_string(tree: &JsTree, node: NodeId) -> bool {
    matches!(
        strip_parens(tree, Some(node)).map(|n| tree.kind(n)),
        Some(
            Js::FunctionExpression { .. }
                | Js::ArrowFunctionExpression { .. }
                | Js::ClassExpression { .. }
                | Js::ObjectExpression { .. }
                | Js::ArrayExpression { .. }
                | Js::NumericLiteral { .. }
                | Js::BigIntLiteral { .. }
                | Js::BooleanLiteral { .. }
                | Js::NullLiteral { .. }
                | Js::RegExpLiteral { .. }
        )
    )
}

/// `_names_no_string`.
fn names_no_string(tree: &JsTree, model: &SemanticModel, node: NodeId) -> bool {
    let name = strip_parens(tree, Some(node));
    if !is_identifier(tree, name) {
        return false;
    }
    let Some(binding) = model.resolve(tree, name.unwrap()) else { return false };
    model.reading_the_values_of(tree, binding, || {
        let value = model.singular_value(tree, Some(binding));
        match value.map(|v| tree.kind(v)) {
            Some(Js::FunctionDeclaration { .. } | Js::ClassDeclaration { .. }) => true,
            Some(_) => never_a_string(tree, value.unwrap()),
            None => false,
        }
    })
}

/// `_try_eval_string_arg`.
fn try_eval_string_arg(tree: &mut JsTree, node: NodeId, model: &SemanticModel, effects: Rc<EffectModel>) -> Option<String> {
    let mut interpreter = JsInterpreter::new(tree, Setup { model: Some(model), effects: Some(&effects), ..Default::default() });
    match interpreter.eval_expression(tree, Some(node)) {
        Ok(Value::Str(text)) => Some(text),
        Ok(_) => None,
        Err(stop) => {
            caught(tree, stop);
            None
        }
    }
}

// ------------------------------------------------------------------------------------------------
// The context of one run
// ------------------------------------------------------------------------------------------------

/// What the resolvers of one run close over (see the module notes).
#[derive(Clone)]
pub struct Ctx {
    pub cache: Shared<ModelCache>,
    pub root: NodeId,
    /// `_Splices._names`.
    spliced: Rc<RefCell<HashSet<String>>>,
    /// `PinnedState.models_built`, as seen by `held_models`.
    built: Rc<Cell<bool>>,
}

impl Ctx {
    fn new(cache: Shared<ModelCache>, root: NodeId) -> Ctx {
        Ctx { cache, root, spliced: Rc::new(RefCell::new(HashSet::new())), built: Rc::new(Cell::new(false)) }
    }

    /// `held_models()`: the first call renews the models the pass reads.
    fn held_models(&self, tree: &mut JsTree) -> Shared<ModelCache> {
        if !self.built.get() {
            let result = self.cache.with(|c| c.renew(tree, READS));
            if ok(tree, result).is_some() {
                self.built.set(true);
            }
        }
        self.cache.clone()
    }

    /// `_reading_the_whole_program`: `held_models().model.noting_the_whole_program()`.
    fn note_whole_program(&self, tree: &mut JsTree) {
        let held = self.held_models(tree);
        let model = held.with(|c| c.model(tree));
        if ok(tree, model).is_some() {
            let _ = reads::enter_read_path::<JsModel>(ReadKind::Whole, None, &[]);
        }
    }

    /// `name in self._spliced_names`.
    fn spliced(&self, tree: &mut JsTree, name: &str) -> bool {
        let found = self.spliced.borrow().contains(name);
        if found {
            self.note_whole_program(tree);
        }
        found
    }

    /// `_Splices.isdisjoint`.
    fn spliced_isdisjoint<'n>(&self, tree: &mut JsTree, names: impl IntoIterator<Item = &'n String>) -> bool {
        let mut any = false;
        for name in names {
            if self.spliced(tree, name) {
                any = true;
            }
        }
        !any
    }

    /// `bool(self._spliced_names)`.
    fn spliced_any(&self) -> bool {
        !self.spliced.borrow().is_empty()
    }

    /// `_Splices.add`.
    fn add_spliced(&self, names: impl IntoIterator<Item = String>) {
        self.spliced.borrow_mut().extend(names);
    }

    fn model(&self, tree: &mut JsTree) -> Option<SharedModel> {
        let result = self.cache.with(|c| c.model(tree));
        ok(tree, result)
    }

    fn effects(&self, tree: &mut JsTree) -> Option<Rc<EffectModel>> {
        let result = self.cache.with(|c| c.effects(tree));
        ok(tree, result)
    }

    fn dominance(&self, tree: &mut JsTree) -> Option<Rc<DominanceModel>> {
        let result = self.cache.with(|c| c.dominance(tree));
        ok(tree, result)
    }

    fn tampering(&self, tree: &mut JsTree) -> Option<Rc<TamperingModel>> {
        let result = self.cache.with(|c| c.tampering(tree));
        ok(tree, result)
    }

    fn call_established(&self, tree: &mut JsTree, call: NodeId) -> bool {
        let result = self.cache.with(|c| c.call_established(tree, call));
        ok(tree, result).unwrap_or(false)
    }

    fn read_established(&self, tree: &mut JsTree, node: NodeId) -> bool {
        let result = self.cache.with(|c| c.read_established(tree, node));
        ok(tree, result).unwrap_or(false)
    }

    /// `_droppable`.
    fn droppable(&self, tree: &mut JsTree, node: NodeId, member_safe: Option<&mut dyn FnMut(&mut JsTree, NodeId) -> bool>) -> bool {
        let Some(effects) = self.effects(tree) else { return false };
        let mut call_established = |tree: &mut JsTree, call: NodeId| self.call_established(tree, call);
        let mut read_established = |tree: &mut JsTree, node: NodeId| self.read_established(tree, node);
        effects.is_side_effect_free(tree, node, None, member_safe, Some(&mut call_established), true, true, Some(&mut read_established), false)
    }

    /// `_dynamic_read_effect`.
    fn read_effect(&self, tree: &mut JsTree, node: NodeId) -> bool {
        let Some(effects) = self.effects(tree) else { return false };
        effects.read_throws(tree, node, &mut |tree, n| self.read_established(tree, n))
    }

    /// `_alias_member_name`.
    fn alias_name(&self, tree: &mut JsTree, callee: Option<NodeId>) -> Option<String> {
        let member = strip_parens(tree, callee)?;
        let Js::MemberExpression { object, .. } = tree.kind(member) else { return None };
        let base = strip_parens(tree, *object);
        if let Some(name) = name_of(tree, base) {
            if self.spliced(tree, &name) {
                return None;
            }
        }
        let model = self.model(tree)?;
        let name = {
            let model = model.borrow();
            model.scope_of(member)?;
            model.global_alias_member_name(tree, member)
        };
        if let Some(n) = &name {
            if self.spliced(tree, n) {
                return None;
            }
        }
        name
    }

    /// `_reflective_base_droppable`.
    fn base_droppable(&self, tree: &mut JsTree, callee: Option<NodeId>) -> bool {
        let member = callee.and_then(|c| strip_parens(tree, Some(c)));
        let Some(Js::MemberExpression { object, .. }) = member.map(|m| tree.kind(m)) else { return false };
        let object = *object;
        let Some(model) = self.model(tree) else { return false };
        let model = model.borrow();
        let base = strip_parens(tree, object);
        if !is_identifier(tree, base) || !names_this_realms_global_object(tree, &model, base) {
            return false;
        }
        !model.read_may_throw(tree, base.unwrap())
    }

    /// `_free_global_name`.
    fn free_global(&self, tree: &mut JsTree, callee: Option<NodeId>) -> Option<String> {
        let ident = strip_parens(tree, callee)?;
        let name = name_of(tree, Some(ident))?;
        if !is_reflective_callee_name(&name) {
            return None;
        }
        if self.spliced(tree, &name) {
            return None;
        }
        let model = self.model(tree)?;
        let model = model.borrow();
        model.scope_of(ident)?;
        if model.resolve(tree, ident).is_none() && !model.read_has_dynamic_effect(tree, ident) {
            return Some(name);
        }
        None
    }

    /// `_no_opaque_global_write_before`.
    fn no_opaque_global_write_before(&self, tree: &mut JsTree, at: NodeId) -> bool {
        let Some(model) = self.model(tree) else { return false };
        if !model.borrow().has_opaque_global_write(tree) {
            return true;
        }
        let result = self.cache.with(|c| c.builtins_intact_at(tree, at));
        ok(tree, result).unwrap_or(false)
    }

    /// `_string_argument_value`.
    fn eval_string(&self, tree: &mut JsTree, node: Option<NodeId>) -> Option<String> {
        let node = node?;
        if never_a_string(tree, node) {
            return None;
        }
        let model = self.model(tree)?;
        let unit = {
            let m = model.borrow();
            if m.scope_of(node).is_none() || names_no_string(tree, &m, node) {
                return None;
            }
            let unit = m.unit_of(tree, node);
            match unit {
                None => m.noting_the_whole_program(),
                Some(unit) => m.reading_the_code_of(tree, unit, || ()),
            }
            unit
        };
        let _ = unit;
        // `folded(node, model, cache.effects)`: the effect model is read as the argument.
        let effects = self.effects(tree)?;
        if self.spliced_any() {
            for ident in tree.walk(node) {
                if let Some(name) = name_of(tree, Some(ident)) {
                    if self.spliced(tree, &name) {
                        return None;
                    }
                }
            }
        }
        let m = model.borrow();
        try_eval_string_arg(tree, node, &m, effects)
    }

    /// `_function_intrinsic_callee`.
    fn intrinsic_callee(&self, tree: &mut JsTree, callee: Option<NodeId>) -> bool {
        let Some(model) = self.model(tree) else { return false };
        let Some(callee) = callee else { return false };
        model.borrow().reading_the_code_of(tree, callee, || ());
        let Some(effects) = self.effects(tree) else { return false };
        let Some(dominance) = self.dominance(tree) else { return false };
        let Some(tampering) = self.tampering(tree) else { return false };
        let mut eval_string = |tree: &mut JsTree, n: Option<NodeId>| self.eval_string(tree, n);
        let mut read_effect = |tree: &mut JsTree, n: NodeId| self.read_effect(tree, n);
        let mut positioned = |tree: &mut JsTree, b: BindingId, at: NodeId| tampering.singular_value_at(tree, Some(b), at);
        let mut builtin = |tree: &mut JsTree, n: NodeId| self.builtin_function(tree, n);
        // The recognizer asks `name in spliced_names` of a set (W3e), which notes no read.
        let names = self.spliced.borrow().clone();
        let mut question = IntrinsicQuestion {
            eval_string: Some(&mut eval_string),
            read_effect: Some(&mut read_effect),
            positioned_value: Some(&mut positioned),
            spliced_names: Some(&names),
            builtin_function: Some(&mut builtin),
        };
        let m = model.borrow();
        denotes_function_intrinsic(tree, Some(callee), &m, &effects, &dominance, &mut question, 0) == Some(true)
    }

    /// `function_intrinsic_aliases` with the resolvers of the run.
    fn intrinsic_aliases(&self, tree: &mut JsTree, callee: Option<NodeId>) -> Option<Vec<BindingId>> {
        let model = self.model(tree)?;
        let effects = self.effects(tree)?;
        let dominance = self.dominance(tree)?;
        let tampering = self.tampering(tree)?;
        let mut eval_string = |tree: &mut JsTree, n: Option<NodeId>| self.eval_string(tree, n);
        let mut read_effect = |tree: &mut JsTree, n: NodeId| self.read_effect(tree, n);
        let mut positioned = |tree: &mut JsTree, b: BindingId, at: NodeId| tampering.singular_value_at(tree, Some(b), at);
        let mut builtin = |tree: &mut JsTree, n: NodeId| self.builtin_function(tree, n);
        let names = self.spliced.borrow().clone();
        let mut question = IntrinsicQuestion {
            eval_string: Some(&mut eval_string),
            read_effect: Some(&mut read_effect),
            positioned_value: Some(&mut positioned),
            spliced_names: Some(&names),
            builtin_function: Some(&mut builtin),
        };
        let m = model.borrow();
        function_intrinsic_aliases(tree, callee, &m, &effects, &dominance, &mut question)
    }

    /// `_builtin_function`.
    fn builtin_function(&self, tree: &mut JsTree, node: NodeId) -> bool {
        let Some(model) = self.model(tree) else { return false };
        if model.borrow().scope_of(node).is_none() {
            return false;
        }
        // The thunk `lambda: cache.effects` of the reference is asked before the fold here.
        let Some(effects) = self.effects(tree) else { return false };
        let held = effects.clone();
        let value = {
            let m = model.borrow();
            let mut uninterceptable = |tree: &mut JsTree, v: &Value| coerces_uninterceptably(tree, Some(&held), v);
            let mut thunk = |_tree: &mut JsTree| effects.clone();
            denoted_value(tree, Some(node), &m, &mut uninterceptable, Some(&mut thunk), None)
        };
        match value {
            Some(Value::Builtin(function)) => effects.builtin_function_constructor_untouched(function),
            _ => false,
        }
    }

    /// `_destination_may_be_strict`.
    fn destination_may_be_strict(&self, tree: &mut JsTree, site: NodeId) -> bool {
        let Some(model) = self.model(tree) else { return false };
        let strict = model.borrow().may_run_as_strict(tree, site);
        strict
    }

    /// `model.file_kind.may_be_an_es_module`.
    fn may_be_an_es_module(&self, tree: &mut JsTree) -> bool {
        self.model(tree).is_some_and(|m| m.borrow().file_kind().may_be_an_es_module())
    }

    // --------------------------------------------------------------------------------------------
    // Extraction of the code a call runs (the module functions that take the resolvers)
    // --------------------------------------------------------------------------------------------

    /// `string_value(argument) or eval_string(argument)`.
    fn code_of_argument(&self, tree: &mut JsTree, argument: NodeId) -> Option<String> {
        match string_value(tree, Some(argument)) {
            Some(text) if !text.is_empty() => Some(text),
            _ => self.eval_string(tree, Some(argument)),
        }
    }

    /// `_extract_eval_code`.
    fn extract_eval_code(&self, tree: &mut JsTree, node: NodeId) -> Option<String> {
        if self.free_global(tree, call_callee(tree, node)).as_deref() != Some("eval") {
            return None;
        }
        let arguments = call_arguments(tree, node);
        if arguments.len() != 1 {
            return None;
        }
        self.code_of_argument(tree, arguments[0])
    }

    /// `_extract_indirect_eval_code`.
    fn extract_indirect_eval_code(&self, tree: &mut JsTree, node: NodeId) -> Option<String> {
        let arguments = call_arguments(tree, node);
        if arguments.len() != 1 {
            return None;
        }
        let callee = call_callee(tree, node);
        let stripped = callee.and_then(|c| strip_parens(tree, Some(c)));
        if let Some(Js::SequenceExpression { expressions }) = stripped.map(|s| tree.kind(s)) {
            let exprs = expressions.clone();
            if exprs.len() >= 2 && self.free_global(tree, Some(exprs[exprs.len() - 1])).as_deref() == Some("eval") {
                let assumptions = unheld();
                let mut all = true;
                for e in &exprs[..exprs.len() - 1] {
                    let mut read_effect = |tree: &mut JsTree, n: NodeId| self.read_effect(tree, n);
                    if !side_effect_free_reading(tree, *e, Some(&mut read_effect), &assumptions) {
                        all = false;
                        break;
                    }
                }
                if all {
                    return self.code_of_argument(tree, arguments[0]);
                }
            }
        }
        if self.alias_name(tree, callee).as_deref() == Some("eval") {
            if !self.base_droppable(tree, callee) {
                return None;
            }
            return self.code_of_argument(tree, arguments[0]);
        }
        None
    }

    /// `_extract_string_call_code`: `names` selects the globals (`TIMER_NAMES` or
    /// `SYNC_EVAL_NAMES`).
    fn extract_string_call_code(&self, tree: &mut JsTree, node: NodeId, names: &HashSet<String>) -> Option<String> {
        let callee = call_callee(tree, node)?;
        let name = match self.free_global(tree, Some(callee)) {
            Some(name) if !name.is_empty() => Some(name),
            _ => self.alias_name(tree, Some(callee)),
        };
        if !name.is_some_and(|n| names.contains(&n)) {
            return None;
        }
        let arguments = call_arguments(tree, node);
        let first = *arguments.first()?;
        self.code_of_argument(tree, first)
    }

    /// `_extract_function_body_code`: the body and whether the construction binds parameters.
    fn extract_function_body_code(&self, tree: &mut JsTree, constructor_call: NodeId) -> Option<(String, bool)> {
        let args = call_arguments(tree, constructor_call);
        let last = *args.last()?;
        let body = self.code_of_argument(tree, last)?;
        let leading = &args[..args.len() - 1];
        if !leading.iter().all(|a| matches!(tree.kind(*a), Js::StringLiteral { .. })) {
            return None;
        }
        Some((body, leading_arguments_bind_parameters(tree, leading)))
    }

    /// `_pack_shape`.
    fn pack_shape(&self, tree: &mut JsTree, node: NodeId) -> Option<(NodeId, NodeId)> {
        let inner = call_callee(tree, node)?;
        let Js::CallExpression { callee: inner_callee, .. } = tree.kind(inner) else { return None };
        let inner_callee = *inner_callee;
        if self.free_global(tree, inner_callee).as_deref() != Some("Function") {
            return None;
        }
        let arguments = call_arguments(tree, node);
        if arguments.len() != 1 || !matches!(tree.kind(arguments[0]), Js::ObjectExpression { .. }) {
            return None;
        }
        Some((inner, arguments[0]))
    }

    /// `_try_unpack_function_constructor`: the substituted body, the names whose site resolution
    /// the substitution settled, and the identifiers it introduced.
    fn try_unpack_function_constructor(&self, tree: &mut JsTree, node: NodeId, model: &SemanticModel) -> Option<(NodeId, HashSet<String>, Vec<NodeId>)> {
        let (inner, proxy_obj) = self.pack_shape(tree, node)?;
        let inner_args = call_arguments(tree, inner);
        let (param_name, code) = match inner_args.len() {
            1 => (String::new(), string_value(tree, Some(inner_args[0]))),
            2 => {
                let param_name = string_value(tree, Some(inner_args[0]));
                let code = string_value(tree, Some(inner_args[1]));
                let param_name = trim(&param_name?).to_string();
                if !param_name.is_empty() && !is_valid_identifier(&from_code_units(&param_name)) {
                    return None;
                }
                (param_name, code)
            }
            _ => return None,
        };
        let code = code?;
        let proxy = NameProxy::read(tree, proxy_obj, model)?;
        if proxy.members.values().any(|m| m.reading == Some(Reading::Literal)) {
            return None;
        }
        let strict = model.may_run_as_strict(tree, node);
        let module = model.file_kind().may_be_an_es_module();
        let context = code_context_at(tree, node, SCRIPT_CONTEXT);
        let parsed = try_parse(tree, &code, strict, module, context)?;
        if param_name.is_empty() {
            return Some((parsed, HashSet::new(), Vec::new()));
        }
        let body_model = build_default(tree, parsed);
        let originally_free = body_free_names(tree, &body_model, parsed);
        let replaced = substitute_proxy_accesses(tree, parsed, &body_model, &param_name, &proxy, model)?;
        let introduced: HashSet<String> = replaced.iter().filter_map(|i| name_of(tree, Some(*i))).collect();
        let settled = introduced.into_iter().filter(|n| !(originally_free.contains(n) && *n != param_name)).collect();
        Some((parsed, settled, replaced))
    }

    /// `_direct_eval_of_its_parameter`.
    fn direct_eval_of_its_parameter(&self, tree: &mut JsTree, function: NodeId) -> Option<NodeId> {
        if !tree.kind(function).is_function() {
            return None;
        }
        let answered = expression_a_call_answers(tree, function)?;
        let answer = answered.sole_expression()?;
        if answered.param_names.is_empty() {
            return None;
        }
        let evaluated = strip_parens(tree, Some(answer))?;
        if !matches!(tree.kind(evaluated), Js::CallExpression { .. }) || !is_direct_eval_call(tree, evaluated) {
            return None;
        }
        if self.free_global(tree, call_callee(tree, evaluated)).as_deref() != Some("eval") {
            return None;
        }
        let arguments = call_arguments(tree, evaluated);
        if arguments.len() != 1 {
            return None;
        }
        let argument = strip_parens(tree, Some(arguments[0]));
        if name_of(tree, argument).as_deref() != Some(answered.param_names[0].as_str()) {
            return None;
        }
        Some(evaluated)
    }
}

// ------------------------------------------------------------------------------------------------
// The pass
// ------------------------------------------------------------------------------------------------

/// `JsReflectionInlining`.
pub struct JsReflectionInlining {
    state: TransformerState,
    units: UnitState<Js>,
    pinned: PinnedState,
    ctx: Option<Ctx>,
    /// `_pending_retire`: site -> the one declaration of its temporary.
    pending_retire: HashMap<NodeId, NodeId>,
    /// `_retire_candidates`.
    retire_candidates: IndexMap<NodeId, NodeId>,
    /// `_pending_atomic`.
    pending_atomic: HashMap<NodeId, Vec<NodeId>>,
}

impl Default for JsReflectionInlining {
    fn default() -> Self {
        Self::new()
    }
}

impl JsReflectionInlining {
    pub fn new() -> JsReflectionInlining {
        JsReflectionInlining {
            state: TransformerState::new(),
            units: UnitState::new(),
            pinned: PinnedState::default(),
            ctx: None,
            pending_retire: HashMap::new(),
            retire_candidates: IndexMap::new(),
            pending_atomic: HashMap::new(),
        }
    }

    fn ctx(&self) -> Ctx {
        self.ctx.clone().expect("the context of the run")
    }

    fn options(&self) -> Option<Rc<dyn std::any::Any>> {
        self.state.options.clone()
    }

    /// `run`.
    fn run_inner(&mut self, tree: &mut JsTree, program: NodeId) {
        if !tree.enter(1) {
            return;
        }
        let cache = model_cache(self.state_mut(), tree, program);
        self.ctx = Some(Ctx::new(cache, program));
        self.pending_retire.clear();
        self.retire_candidates.clear();
        self.pending_atomic.clear();
        pinned_unit_run(self, tree, program);
        {
            let _frame = apart::<JsModel>();
            self.retire_consumed_temporaries(tree, program);
        }
        tree.leave(1);
    }

    /// `look`.
    fn look_inner(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !tree.enter(1) {
            return;
        }
        let mut version = tree.tree_version(program);
        let mut code = self.code_of(tree, unit);
        self.inline_statements(tree, program, unit, &code);
        if tree.tree_version(program) != version {
            if !tree.is_attached(unit) {
                tree.leave(1);
                return;
            }
            version = tree.tree_version(program);
            code = self.code_of(tree, unit);
        }
        if !tree.failed() {
            self.inline_expressions(tree, program, &code);
        }
        if tree.tree_version(program) != version {
            code = self.code_of(tree, unit);
        }
        if !tree.failed() {
            self.lower_timers(tree, program, &code);
        }
        tree.leave(1);
    }

    /// `_note_retirement`.
    fn note_retirement(&mut self, tree: &mut JsTree, site: NodeId, binding: Option<BindingId>) {
        let Some(binding) = binding else { return };
        let ctx = self.ctx();
        let held = ctx.held_models(tree);
        let result = held.with(|c| c.model(tree));
        let Some(model) = ok(tree, result) else { return };
        let declarations = {
            let m = model.borrow();
            m.reading_the_values_of(tree, binding, || m.arena[binding].declarations.clone())
        };
        if declarations.len() == 1 {
            self.pending_retire.insert(site, declarations[0]);
        }
    }

    /// `_confirm_retirement`.
    fn confirm_retirement(&mut self, site: NodeId) {
        if let Some(declaration) = self.pending_retire.remove(&site) {
            self.retire_candidates.insert(declaration, declaration);
        }
    }

    /// `_retire_consumed_temporaries`.
    fn retire_consumed_temporaries(&mut self, tree: &mut JsTree, _root: NodeId) {
        if self.retire_candidates.is_empty() || tree.failed() {
            return;
        }
        let ctx = self.ctx();
        let Some(model) = ctx.model(tree) else { return };
        let mut transparent: HashSet<Option<NodeId>> = HashSet::new();
        type Candidate = (BindingId, NodeId, Vec<NodeId>, Option<NodeId>);
        let mut candidates: Vec<Candidate> = Vec::new();
        for declaration in self.retire_candidates.values().copied().collect::<Vec<_>>() {
            let m = model.borrow();
            let Some(binding) = m.binding_of(tree, declaration) else { continue };
            let b = &m.arena[binding];
            if b.exported || b.declarations.len() != 1 {
                continue;
            }
            if m.stores_elsewhere(tree, declaration) {
                continue;
            }
            let Some(declarator) = tree.parent(b.declarations[0]) else { continue };
            let Js::VariableDeclarator { init: Some(init), .. } = tree.kind(declarator) else { continue };
            let Some(value) = strip_parens(tree, Some(*init)) else { continue };
            if is_call_or_new(tree, Some(value)) {
                transparent.insert(call_callee(tree, value));
                candidates.push((binding, declarator, call_arguments(tree, value), None));
            } else if name_of(tree, Some(value)).as_deref() == Some("eval") && m.resolve(tree, value).is_none() {
                candidates.push((binding, declarator, Vec::new(), Some(value)));
            }
        }
        let mut retired: Vec<NodeId> = Vec::new();
        let mut pending = candidates;
        while !pending.is_empty() {
            let mut left: Vec<Candidate> = Vec::new();
            for candidate in &pending {
                let (binding, declarator, arguments, read) = candidate;
                {
                    let m = model.borrow();
                    if !nothing_still_names(tree, &m, &[*declarator]) || m.reached_from_outside(tree, *binding) {
                        continue;
                    }
                }
                if !arguments.iter().all(|a| ctx.droppable(tree, *a, None)) {
                    continue;
                }
                let sites = model.borrow().reflection_surface_sites(tree, *binding);
                if sites.iter().any(|site| !transparent.contains(&Some(*site)) && Some(*site) != *read) {
                    left.push(candidate.clone());
                    continue;
                }
                retired.push(*declarator);
                if let Some(read) = read {
                    transparent.insert(Some(*read));
                }
            }
            if left.len() == pending.len() || tree.failed() {
                break;
            }
            pending = left;
        }
        for declarator in retired {
            remove_declarator(tree, declarator);
            self.mark_changed(tree);
        }
    }

    /// `_inline_statements`.
    fn inline_statements(&mut self, tree: &mut JsTree, root: NodeId, unit: NodeId, code: &[NodeId]) {
        if tree.parent(unit) == Some(root) && tree.kind(unit).is_statement() {
            if let Some(parsed) = self.statements_inlined(tree, unit, root, true) {
                self.remove_consumed_temporaries_of(tree, unit, None, 0);
                let mut edit = BodyEdit::new(root, "body");
                edit.splice(unit, parsed);
                edit.apply(tree);
                self.confirm_retirement(unit);
                self.mark_changed(tree);
                return;
            }
        }
        for &container in code {
            if !matches!(tree.kind(container), Js::BlockStatement { .. }) {
                continue;
            }
            let mut i = 0usize;
            while i < script_body(tree, container).len() {
                if tree.failed() {
                    return;
                }
                let original = script_body(tree, container)[i];
                let Some(parsed) = self.statements_inlined(tree, original, root, false) else {
                    i += 1;
                    continue;
                };
                i -= self.remove_consumed_temporaries_of(tree, original, Some(container), i);
                let body = script_body(tree, container);
                let mut statements: Vec<NodeId> = body[..i].to_vec();
                statements.extend(parsed.iter().copied());
                statements.extend(body[i + 1..].iter().copied());
                tree.set_body(container, statements);
                self.confirm_retirement(original);
                self.mark_changed(tree);
                i += parsed.len();
            }
        }
    }

    /// `_statements_inlined`.
    fn statements_inlined(&mut self, tree: &mut JsTree, original: NodeId, root: NodeId, at_global_scope: bool) -> Option<Vec<NodeId>> {
        let (mode, parsed) = self.try_resolve_statement(tree, original, root, at_global_scope)?;
        let Some(mut parsed) = sanitize_inlined_body(tree, parsed) else {
            self.pending_atomic.remove(&original);
            return None;
        };
        let options = self.options();
        let options = options.as_ref().and_then(|o| o.downcast_ref::<DeobfuscationOptions>());
        if preserves_script_return(options) && mode != EndValueMode::None {
            let reaches = reaches_script_completion(tree, original, root);
            parsed = if mode == EndValueMode::SeedUndefined {
                seed_script_end_value(tree, parsed, reaches)
            } else {
                preserve_script_end_value(tree, parsed, true, reaches)
            };
        }
        Some(parsed)
    }

    /// `_inline_expressions`.
    fn inline_expressions(&mut self, tree: &mut JsTree, root: NodeId, code: &[NodeId]) {
        for &node in code {
            if tree.failed() {
                return;
            }
            if !matches!(tree.kind(node), Js::CallExpression { .. }) {
                continue;
            }
            if matches!(tree.parent(node).map(|p| tree.kind(p)), Some(Js::ExpressionStatement { .. })) {
                continue;
            }
            let Some(replacement) = self.try_resolve_expression(tree, node, root) else { continue };
            tree.replace_in_parent(node, replacement);
            self.remove_consumed_temporaries_of(tree, node, None, 0);
            self.confirm_retirement(node);
            self.mark_changed(tree);
        }
    }

    /// `_lower_timers`.
    fn lower_timers(&mut self, tree: &mut JsTree, root: NodeId, code: &[NodeId]) {
        for &node in code {
            if tree.failed() {
                return;
            }
            if matches!(tree.kind(node), Js::CallExpression { .. }) {
                self.try_lower_timer(tree, node, root);
            }
        }
    }

    /// `_try_lower_timer`.
    fn try_lower_timer(&mut self, tree: &mut JsTree, node: NodeId, root: NodeId) {
        let ctx = self.ctx();
        let Some(code) = ctx.extract_string_call_code(tree, node, &*TIMER_NAMES) else { return };
        let Some(resolved) = self.resolve_reflected_body(
            tree,
            &code,
            node,
            root,
            ReflectedScope::ClassicScript,
            false,
            BodyOptions { destination: Some(function_context(false, false)), ..Default::default() },
        ) else {
            return;
        };
        let body = script_body(tree, resolved);
        let block = tree.add(Js::BlockStatement { body: body.clone(), terminated: true });
        let wrapper = tree.add(Js::FunctionExpression {
            id: None,
            params: Vec::new(),
            body: Some(block),
            generator: false,
            is_async: false,
            source_text: None,
            source_name: None,
        });
        tree.adopt(wrapper, block);
        for stmt in body {
            tree.adopt(block, stmt);
        }
        let first = call_arguments(tree, node)[0];
        tree.replace_in_parent(first, wrapper);
        self.mark_changed(tree);
    }

    /// `_try_resolve_statement`.
    fn try_resolve_statement(&mut self, tree: &mut JsTree, stmt: NodeId, root: NodeId, at_global_scope: bool) -> Option<(EndValueMode, Vec<NodeId>)> {
        let Js::ExpressionStatement { expression: Some(node), .. } = tree.kind(stmt) else { return None };
        let node = *node;
        if !matches!(tree.kind(node), Js::CallExpression { .. }) {
            return None;
        }
        let ctx = self.ctx();
        if let Some(sync) = ctx.extract_string_call_code(tree, node, &*SYNC_EVAL_NAMES) {
            let parsed = self.resolve_reflected_body(tree, &sync, stmt, root, ReflectedScope::ClassicScript, at_global_scope, BodyOptions::default())?;
            return Some((EndValueMode::ForceUndefined, script_body(tree, parsed)));
        }
        if ctx.pack_shape(tree, node).is_some() {
            return self.unpacked(tree, node, stmt, root, at_global_scope);
        }
        let (scope, script) = self.resolve_reflected_call(tree, node, stmt, root, at_global_scope)?;
        let body = script_body(tree, script);
        let mode = if scope == ReflectedScope::FunctionConstructor {
            if body_returns_undefined(tree, &body) {
                EndValueMode::ForceUndefined
            } else {
                EndValueMode::None
            }
        } else {
            EndValueMode::SeedUndefined
        };
        Some((mode, body))
    }

    /// `_unpacked` (a read of the whole program).
    fn unpacked(&mut self, tree: &mut JsTree, node: NodeId, stmt: NodeId, root: NodeId, at_global_scope: bool) -> Option<(EndValueMode, Vec<NodeId>)> {
        let ctx = self.ctx();
        ctx.note_whole_program(tree);
        let model = ctx.model(tree)?;
        let pack = {
            let m = model.borrow();
            ctx.try_unpack_function_constructor(tree, node, &m)
        };
        let (packed, site_resolved, substituted) = pack?;
        let admitted = self.admit_reflected_body(
            tree,
            packed,
            stmt,
            root,
            ReflectedScope::FunctionConstructor,
            at_global_scope,
            AdmitOptions { site_resolved, substituted, ..Default::default() },
        )?;
        let body = script_body(tree, admitted);
        let constructed = if body_returns_undefined(tree, &body) { EndValueMode::ForceUndefined } else { EndValueMode::None };
        Some((constructed, body))
    }

    /// `_try_resolve_expression`.
    fn try_resolve_expression(&mut self, tree: &mut JsTree, node: NodeId, root: NodeId) -> Option<NodeId> {
        let (scope, parsed) = self.resolve_reflected_call(tree, node, node, root, false)?;
        let body = script_body(tree, parsed);
        if scope == ReflectedScope::FunctionConstructor {
            if body.len() == 1 {
                if let Js::ReturnStatement { argument: Some(argument) } = tree.kind(body[0]) {
                    return Some(*argument);
                }
            }
            return self.called_in_place(tree, parsed, node, root);
        }
        if body.len() != 1 {
            return None;
        }
        match tree.kind(body[0]) {
            Js::ExpressionStatement { expression: Some(expression), .. } => Some(*expression),
            _ => None,
        }
    }

    /// `_called_in_place`.
    fn called_in_place(&mut self, tree: &mut JsTree, parsed: NodeId, node: NodeId, _root: NodeId) -> Option<NodeId> {
        let ctx = self.ctx();
        let strict = ctx.destination_may_be_strict(tree, node);
        let module = ctx.may_be_an_es_module(tree);
        if !collect_strict_violations(tree, parsed, strict, module, function_context(false, false)).is_empty() {
            return None;
        }
        let body = script_body(tree, parsed);
        let block = tree.add(Js::BlockStatement { body: body.clone(), terminated: true });
        let function = tree.add(Js::FunctionExpression {
            id: None,
            params: Vec::new(),
            body: Some(block),
            generator: false,
            is_async: false,
            source_text: None,
            source_name: None,
        });
        let call = tree.add(Js::CallExpression { callee: Some(function), arguments: Vec::new(), optional: false, terminated: true });
        tree.adopt(function, block);
        tree.adopt(call, function);
        for stmt in body {
            tree.adopt(block, stmt);
        }
        Some(call)
    }

    /// `_resolve_reflected_call`.
    fn resolve_reflected_call(&mut self, tree: &mut JsTree, node: NodeId, site: NodeId, root: NodeId, at_global_scope: bool) -> Option<(ReflectedScope, NodeId)> {
        let ctx = self.ctx();
        if let Some(resolved) = self.resolved_constructor_call(tree, node, root) {
            let ResolvedConstruction { construction: ctor_call, retire, code, binds: ctor_binds } = resolved;
            let parsed = self.resolve_reflected_body(
                tree,
                &code,
                site,
                root,
                ReflectedScope::FunctionConstructor,
                at_global_scope,
                BodyOptions { binds: ctor_binds, invocation_arguments: Some(call_arguments(tree, node)), ..Default::default() },
            );
            if let Some(parsed) = parsed {
                self.note_retirement(tree, site, retire);
                return Some((ReflectedScope::FunctionConstructor, parsed));
            }
            let parsed = self.try_atomic_construction_inline(tree, node, site, ctor_call, retire, &code, root, at_global_scope, ctor_binds);
            if let Some(parsed) = parsed {
                return Some((ReflectedScope::FunctionConstructor, parsed));
            }
            self.try_evaluate_construction(tree, node, site, ctor_call, &code, retire, root);
            return None;
        }
        if let Some(direct) = ctx.extract_eval_code(tree, node) {
            let parsed = self.resolve_reflected_body(tree, &direct, site, root, ReflectedScope::DirectEval, at_global_scope, BodyOptions::default())?;
            return Some((ReflectedScope::DirectEval, parsed));
        }
        let mut code = ctx.extract_indirect_eval_code(tree, node);
        let mut temporary = None;
        if code.is_none() {
            if let Some((through, binding)) = self.eval_through_a_name(tree, node, root) {
                code = Some(through);
                temporary = Some(binding);
            }
        }
        if let Some(code) = code {
            let parsed = self.resolve_reflected_body(tree, &code, site, root, ReflectedScope::GlobalEval, at_global_scope, BodyOptions::default())?;
            self.note_retirement(tree, site, temporary);
            return Some((ReflectedScope::GlobalEval, parsed));
        }
        let parsed = self.resolve_eval_wrapper_call(tree, node, site, root)?;
        Some((ReflectedScope::DirectEval, parsed))
    }

    /// `_eval_through_a_name`.
    fn eval_through_a_name(&mut self, tree: &mut JsTree, node: NodeId, root: NodeId) -> Option<(String, BindingId)> {
        let _ = root;
        let ctx = self.ctx();
        let Js::CallExpression { callee, arguments, optional, .. } = tree.kind(node) else { return None };
        let (callee, arguments, optional) = (strip_parens(tree, *callee), arguments.clone(), *optional);
        if optional || arguments.len() != 1 || !is_identifier(tree, callee) {
            return None;
        }
        let callee = callee.unwrap();
        let name = name_of(tree, Some(callee)).unwrap_or_default();
        if ctx.spliced(tree, &name) {
            return None;
        }
        let model = ctx.model(tree)?;
        let binding = model.borrow().resolve(tree, callee)?;
        model.borrow().reading_the_values_of(tree, binding, || ());
        let holds_eval = (|| {
            let value = {
                let m = model.borrow();
                strip_parens(tree, m.singular_value(tree, Some(binding)))
            };
            if !is_identifier(tree, value) || ctx.free_global(tree, value).as_deref() != Some("eval") {
                return false;
            }
            {
                let m = model.borrow();
                if m.reads_of(binding) != vec![callee] {
                    return false;
                }
                if !m.reflection_surface_sites(tree, binding).iter().all(|site| Some(*site) == value) {
                    return false;
                }
            }
            let Some(dominance) = ctx.dominance(tree) else { return false };
            dominance.binding_established_before(tree, Some(binding), node)
        })();
        if !holds_eval || !ctx.no_opaque_global_write_before(tree, node) {
            return None;
        }
        let code = ctx.code_of_argument(tree, arguments[0])?;
        Some((code, binding))
    }

    /// `_resolve_eval_wrapper_call`.
    fn resolve_eval_wrapper_call(&mut self, tree: &mut JsTree, node: NodeId, site: NodeId, root: NodeId) -> Option<NodeId> {
        let Js::CallExpression { arguments, optional, .. } = tree.kind(node) else { return None };
        if *optional || arguments.is_empty() || arguments.iter().any(|a| matches!(tree.kind(*a), Js::SpreadElement { .. })) {
            return None;
        }
        let ctx = self.ctx();
        let model = ctx.model(tree)?;
        let effects = ctx.effects(tree)?;
        let function = effects.static_callee(tree, node)?;
        if !model.borrow().holds_a_direct_eval(tree, function) {
            return None;
        }
        model.borrow().reading_the_code_below(tree, function, || ());
        let origin = ctx.direct_eval_of_its_parameter(tree, function)?;
        self.eval_wrapper_call_resolved(tree, node, site, root, origin)
    }

    /// `_eval_wrapper_call_resolved` (a read of the whole program).
    fn eval_wrapper_call_resolved(&mut self, tree: &mut JsTree, node: NodeId, site: NodeId, root: NodeId, origin: NodeId) -> Option<NodeId> {
        let ctx = self.ctx();
        ctx.note_whole_program(tree);
        let dominance = ctx.dominance(tree)?;
        if !dominance.callee_established_before(tree, node) {
            return None;
        }
        let arguments = call_arguments(tree, node);
        let code = ctx.code_of_argument(tree, arguments[0]);
        let Some(code) = code else { return None };
        if !ctx.no_opaque_global_write_before(tree, node) {
            return None;
        }
        for &argument in &arguments[1..] {
            if !self.argument_may_be_dropped(tree, argument, root) {
                return None;
            }
        }
        let strict = strict_mode_at(tree, origin) || ctx.destination_may_be_strict(tree, site);
        let module = ctx.may_be_an_es_module(tree);
        let context = code_context_at(tree, origin, SCRIPT_CONTEXT);
        let mut parsed = try_parse(tree, &code, strict, module, context)?;
        if script_body(tree, parsed).len() != 1 {
            parsed = as_the_function_it_answers(tree, parsed)?;
        }
        self.admit_reflected_body(tree, parsed, site, root, ReflectedScope::DirectEval, false, AdmitOptions { origin: Some(origin), ..Default::default() })
    }

    /// `_resolved_constructor_call`.
    fn resolved_constructor_call(&mut self, tree: &mut JsTree, node: NodeId, root: NodeId) -> Option<ResolvedConstruction> {
        let ctx = self.ctx();
        let callee = strip_parens(tree, call_callee(tree, node))?;
        if is_call_or_new(tree, Some(callee)) {
            if !ctx.intrinsic_callee(tree, call_callee(tree, callee)) {
                return None;
            }
            let (code, binds) = ctx.extract_function_body_code(tree, callee)?;
            return Some(ResolvedConstruction { construction: callee, retire: None, code, binds });
        }
        let name = name_of(tree, Some(callee))?;
        if ctx.spliced(tree, &name) {
            return None;
        }
        let model = ctx.model(tree)?;
        let binding = model.borrow().resolve(tree, callee)?;
        let value = model.borrow().singular_value(tree, Some(binding));
        if !matches!(value.map(|v| tree.kind(v)), Some(Js::CallExpression { .. } | Js::NewExpression { .. } | Js::ParenthesizedExpression { .. })) {
            return None;
        }
        model.borrow().reading_the_values_of(tree, binding, || ());
        self.construction_held_by(tree, binding, node, root)
    }

    /// `_construction_held_by`.
    fn construction_held_by(&mut self, tree: &mut JsTree, binding: BindingId, node: NodeId, _root: NodeId) -> Option<ResolvedConstruction> {
        let ctx = self.ctx();
        let model = ctx.model(tree)?;
        let value = {
            let m = model.borrow();
            strip_parens(tree, m.singular_value(tree, Some(binding)))
        };
        if !is_call_or_new(tree, value) {
            return None;
        }
        let value = value.unwrap();
        if !ctx.intrinsic_callee(tree, call_callee(tree, value)) {
            return None;
        }
        let at_the_root = {
            let m = model.borrow();
            m.arena[binding].scope == m.root_scope
        };
        if at_the_root && !ctx.no_opaque_global_write_before(tree, node) {
            return None;
        }
        let dominance = ctx.dominance(tree)?;
        if !dominance.binding_established_before(tree, Some(binding), node) {
            return None;
        }
        let (code, binds) = ctx.extract_function_body_code(tree, value)?;
        Some(ResolvedConstruction { construction: value, retire: Some(binding), code, binds })
    }

    /// `_try_atomic_construction_inline` (a read of the whole program).
    #[allow(clippy::too_many_arguments)]
    fn try_atomic_construction_inline(
        &mut self,
        tree: &mut JsTree,
        node: NodeId,
        site: NodeId,
        ctor_call: NodeId,
        retire: Option<BindingId>,
        code: &str,
        root: NodeId,
        at_global_scope: bool,
        binds: bool,
    ) -> Option<NodeId> {
        let ctx = self.ctx();
        ctx.note_whole_program(tree);
        if binds {
            return None;
        }
        let aliases = ctx.intrinsic_aliases(tree, call_callee(tree, ctor_call))?;
        let mut consumed = aliases;
        if let Some(retire) = retire {
            consumed.push(retire);
        }
        if consumed.is_empty() {
            return None;
        }
        let declarators = self.consumed_temporaries_may_go(tree, &consumed, ctor_call, site)?;
        let parsed = self.resolve_reflected_body(
            tree,
            code,
            site,
            root,
            ReflectedScope::FunctionConstructor,
            at_global_scope,
            BodyOptions { invocation_arguments: Some(call_arguments(tree, node)), exclude: consumed.clone(), ..Default::default() },
        )?;
        let model = ctx.model(tree)?;
        let names: Vec<String> = consumed.iter().map(|b| model.borrow().arena[*b].name.clone()).collect();
        ctx.add_spliced(names);
        self.pending_atomic.insert(site, declarators);
        Some(parsed)
    }

    /// `_consumed_temporaries_may_go`.
    fn consumed_temporaries_may_go(&mut self, tree: &mut JsTree, consumed: &[BindingId], ctor_call: NodeId, site: NodeId) -> Option<Vec<NodeId>> {
        let ctx = self.ctx();
        let model = ctx.model(tree)?;
        let mut declarators = Vec::new();
        for &binding in consumed {
            let m = model.borrow();
            let b = &m.arena[binding];
            if b.exported || b.declarations.len() != 1 {
                return None;
            }
            let declaration = b.declarations[0];
            let declarator = tree.parent(declaration)?;
            if !matches!(tree.kind(declarator), Js::VariableDeclarator { init: Some(_), .. }) {
                return None;
            }
            if m.stores_elsewhere(tree, declaration) {
                return None;
            }
            if m.reached_from_outside(tree, binding) {
                return None;
            }
            declarators.push(declarator);
        }
        let mut region = vec![site];
        region.extend(declarators.iter().copied());
        if !nothing_still_names(tree, &model.borrow(), &region) {
            return None;
        }
        for &binding in consumed {
            let sites = model.borrow().reflection_surface_sites(tree, binding);
            if sites.iter().any(|surface| !region.iter().any(|removed| surface == removed || tree.is_descendant_of(*surface, *removed))) {
                return None;
            }
        }
        for &declarator in &declarators {
            let Js::VariableDeclarator { init, .. } = tree.kind(declarator) else { continue };
            let init = strip_parens(tree, *init);
            if init == Some(ctor_call) {
                continue;
            }
            if !self.droppable_within_region(tree, init?, &region) {
                return None;
            }
        }
        for argument in call_arguments(tree, ctor_call) {
            if !self.droppable_within_region(tree, argument, &region) {
                return None;
            }
        }
        Some(declarators)
    }

    /// `_droppable_within_region`.
    fn droppable_within_region(&mut self, tree: &mut JsTree, node: NodeId, region: &[NodeId]) -> bool {
        let ctx = self.ctx();
        let Some(effects) = ctx.effects(tree) else { return false };
        let mut member_safe = |tree: &mut JsTree, member: NodeId| effects.getter_free_read_dropped_with(tree, member, region);
        ctx.droppable(tree, node, Some(&mut member_safe))
    }

    /// `_remove_consumed_temporaries_of`.
    fn remove_consumed_temporaries_of(&mut self, tree: &mut JsTree, site: NodeId, container: Option<NodeId>, index: usize) -> usize {
        let removed = self.pending_atomic.remove(&site).unwrap_or_default();
        let mut vanished = 0;
        let body = container.and_then(|c| get_body(tree, c));
        for declarator in removed {
            let declaration = tree.parent(declarator);
            if let (Some(body), Some(declaration)) = (&body, declaration) {
                if let Js::VariableDeclaration { declarations, .. } = tree.kind(declaration) {
                    if tree.parent(declaration) == container
                        && declarations.len() == 1
                        && body.iter().position(|s| *s == declaration).unwrap_or(body.len()) < index
                    {
                        vanished += 1;
                    }
                }
            }
            remove_declarator(tree, declarator);
        }
        vanished
    }

    /// `_try_evaluate_construction` (a read of the whole program).
    #[allow(clippy::too_many_arguments)]
    fn try_evaluate_construction(
        &mut self,
        tree: &mut JsTree,
        node: NodeId,
        site: NodeId,
        ctor_call: NodeId,
        code: &str,
        retire: Option<BindingId>,
        root: NodeId,
    ) {
        let ctx = self.ctx();
        ctx.note_whole_program(tree);
        let Some((fragment_script, function)) = parse_construction_function(tree, ctor_call, code) else { return };
        let fragment_model: SharedModel = Rc::new(RefCell::new(build_default(tree, fragment_script)));
        if !body_written_free_names(tree, &fragment_model.borrow(), fragment_script).is_empty() {
            return;
        }
        let free = body_free_names(tree, &fragment_model.borrow(), fragment_script);
        let Some(model) = ctx.model(tree) else { return };
        if free.iter().any(|name| root_bindings(&model.borrow()).contains_key(name)) {
            return;
        }
        if !ctx.spliced_isdisjoint(tree, free.iter()) {
            return;
        }
        let Some(argument_values) = self.construction_argument_values(tree, node, root) else { return };
        let mut summaries = None;
        if tree.walk(function).into_iter().any(|nested| nested != function && tree.kind(nested).is_function()) {
            let _frame = apart::<JsModel>();
            summaries = Some(Rc::new(build_effects(tree, fragment_model.clone(), None, None, None, None)));
        }
        let Some(effects) = ctx.effects(tree) else { return };
        let Some(tampering) = ctx.tampering(tree) else { return };
        let result = {
            let fragment = fragment_model.borrow();
            let mut interpreter = JsInterpreter::new(
                tree,
                Setup {
                    effects: Some(&effects),
                    model: Some(&fragment),
                    anchor: Some(node),
                    tampering: Some(&tampering),
                    summaries: summaries.as_ref(),
                    ..Default::default()
                },
            );
            interpreter.execute(tree, function, &argument_values)
        };
        let result = match result {
            Ok(result) => result,
            Err(stop) => {
                caught(tree, stop);
                return;
            }
        };
        if tree.failed() {
            return;
        }
        self.note_retirement(tree, site, retire);
        if !replace_with_value(tree, node, &result) {
            return;
        }
        self.confirm_retirement(site);
        self.mark_changed(tree);
    }

    /// `_construction_argument_values`.
    fn construction_argument_values(&mut self, tree: &mut JsTree, node: NodeId, _root: NodeId) -> Option<Vec<Value>> {
        let ctx = self.ctx();
        let mut values = Vec::new();
        for argument in call_arguments(tree, node) {
            if let Some(value) = extract_literal_value(tree, argument) {
                values.push(value);
                continue;
            }
            if !ctx.droppable(tree, argument, None) {
                return None;
            }
            let effects = ctx.effects(tree)?;
            let tampering = ctx.tampering(tree)?;
            let dominance = ctx.dominance(tree)?;
            let established = |tree: &mut JsTree, binding: BindingId, at: NodeId| dominance.binding_established_before(tree, Some(binding), at);
            let model = effects.model();
            let mut interpreter = JsInterpreter::new(
                tree,
                Setup {
                    effects: Some(&effects),
                    model: Some(&model),
                    anchor: Some(node),
                    tampering: Some(&tampering),
                    established: Some(&established),
                    ..Default::default()
                },
            );
            match interpreter.eval_expression(tree, Some(argument)) {
                Ok(value) => values.push(value),
                Err(stop) => {
                    caught(tree, stop);
                    return None;
                }
            }
        }
        Some(values)
    }

    /// `_argument_may_be_dropped`.
    fn argument_may_be_dropped(&mut self, tree: &mut JsTree, argument: NodeId, _root: NodeId) -> bool {
        if extract_literal_value(tree, argument).is_none() {
            return false;
        }
        self.ctx().droppable(tree, argument, None)
    }

    /// `_resolve_reflected_body` (a read of the whole program).
    #[allow(clippy::too_many_arguments)]
    fn resolve_reflected_body(
        &mut self,
        tree: &mut JsTree,
        code: &str,
        site: NodeId,
        root: NodeId,
        scope: ReflectedScope,
        at_global_scope: bool,
        options: BodyOptions,
    ) -> Option<NodeId> {
        let ctx = self.ctx();
        ctx.note_whole_program(tree);
        if options.binds {
            return None;
        }
        let strict = ctx.destination_may_be_strict(tree, site);
        let module = ctx.may_be_an_es_module(tree);
        let context = match options.destination {
            None => code_context_at(tree, site, SCRIPT_CONTEXT),
            Some(destination) => destination,
        };
        let parsed = try_parse(tree, code, strict, module, context)?;
        self.admit_reflected_body(
            tree,
            parsed,
            site,
            root,
            scope,
            at_global_scope,
            AdmitOptions { invocation_arguments: options.invocation_arguments, exclude: options.exclude, ..Default::default() },
        )
    }

    /// `_admit_reflected_body` (a read of the whole program).
    #[allow(clippy::too_many_arguments)]
    fn admit_reflected_body(
        &mut self,
        tree: &mut JsTree,
        parsed: NodeId,
        site: NodeId,
        root: NodeId,
        scope: ReflectedScope,
        at_global_scope: bool,
        options: AdmitOptions,
    ) -> Option<NodeId> {
        let ctx = self.ctx();
        ctx.note_whole_program(tree);
        let AdmitOptions { site_resolved, substituted, invocation_arguments, exclude, origin } = options;
        let resolves_globally = scope != ReflectedScope::DirectEval;
        let site_is_strict = strict_mode_at(tree, site);
        if declares_use_strict(tree, Some(parsed)) && (resolves_globally || !site_is_strict) {
            return None;
        }
        let mut synthesized = Vec::new();
        if resolves_globally {
            synthesized = rewrite_receiver_this_to_global(tree, parsed);
            if references_receiver_this(tree, parsed) || references_new_target(tree, parsed) {
                return None;
            }
        }
        if scope != ReflectedScope::FunctionConstructor && has_top_level_return(tree, &script_body(tree, parsed)) {
            return None;
        }
        if let Some(arguments) = &invocation_arguments {
            for &argument in arguments {
                if !self.argument_may_be_dropped(tree, argument, root) {
                    return None;
                }
            }
        }
        let body_model = build_default(tree, parsed);
        for &ident in &substituted {
            if let Some(binding) = body_model.resolve(tree, ident) {
                if body_model.arena[binding].kind != BindingKind::ImplicitGlobal {
                    return None;
                }
            }
        }
        if !synthesized.iter().all(|ident| body_model.bare_name_reaches_the_host(tree, "globalThis", *ident)) {
            return None;
        }
        if resolves_globally && ctx.destination_may_be_strict(tree, site) && diverges_under_strict(tree, parsed, &body_model, &site_resolved) {
            return None;
        }
        let free = body_free_names(tree, &body_model, parsed);
        if resolves_globally && free.contains("arguments") {
            return None;
        }
        let declarations = body_declared_bindings(&body_model);
        let declared: HashSet<String> = declarations.iter().map(|b| body_model.arena[*b].name.clone()).collect();
        let union: HashSet<String> = free.union(&declared).cloned().collect();
        if !ctx.spliced_isdisjoint(tree, union.iter()) {
            return None;
        }
        if let Some(origin) = origin {
            if !self.runs_alike_at_its_origin(tree, parsed, &body_model, &free, &declared, origin, site, root) {
                return None;
            }
        }
        if free.is_empty() && declared.is_empty() {
            return Some(parsed);
        }
        let root_model = ctx.model(tree)?;
        let site_scope = root_model.borrow().scope_of(site)?;
        if !synthesized.is_empty() && !root_model.borrow().bare_name_reaches_the_host(tree, "globalThis", site) {
            return None;
        }
        let mut host_bound: HashSet<String> = HashSet::new();
        let mut global_reads: Vec<(NodeId, String)> = Vec::new();
        if resolves_globally && !free.is_empty() {
            let rm = root_model.borrow();
            if crosses_dynamic_scope(&rm.arena, Some(site_scope)) {
                return None;
            }
            if rm.file_kind().scopes_declarations_to_the_file() && tree.walk(parsed).into_iter().any(|n| is_direct_eval_call(tree, n)) {
                return None;
            }
            for name in &free {
                if site_resolved.contains(name) {
                    continue;
                }
                let Some(binding) = rm.lookup(tree, name, Some(site_scope), false, &exclude) else { continue };
                if rm.global_code_finds(tree, binding) {
                    continue;
                }
                if scope != ReflectedScope::FunctionConstructor || !rm.arena[binding].supplied_by_host {
                    return None;
                }
                host_bound.insert(name.clone());
            }
        }
        if !host_bound.is_empty() {
            if ctx.spliced(tree, "eval")
                || !root_model.borrow().bare_name_reaches_the_host(tree, "eval", site)
                || !ctx.no_opaque_global_write_before(tree, site)
            {
                return None;
            }
            global_reads = global_code_reads(tree, parsed, &body_model, &host_bound)?;
        }
        let mut renamed: IndexMap<BindingId, String> = IndexMap::new();
        if !declared.is_empty() {
            let landing = {
                let rm = root_model.borrow();
                let mut landing = |b: BindingId| landing_scope(&body_model.arena, b, scope, &rm.arena, site_scope);
                host_landing_names(tree, &declarations, &mut landing, &rm, &[root, parsed], &body_model)
            };
            let landing = landing?;
            if !self.reflected_declarations_safe(tree, &body_model, &root_model, site_scope, site, scope, at_global_scope, &landing, &exclude) {
                return None;
            }
            renamed = landing;
        }
        for (read, text) in global_reads {
            let replacement = indirect_eval_of(tree, &text);
            tree.replace_in_parent(read, replacement);
        }
        rename_bindings(tree, &body_model, &renamed);
        let names: Vec<String> =
            declarations.iter().map(|b| renamed.get(b).cloned().unwrap_or_else(|| body_model.arena[*b].name.clone())).collect();
        ctx.add_spliced(names);
        ctx.add_spliced(body_written_free_names(tree, &body_model, parsed));
        Some(parsed)
    }

    /// `_runs_alike_at_its_origin`.
    #[allow(clippy::too_many_arguments)]
    fn runs_alike_at_its_origin(
        &mut self,
        tree: &mut JsTree,
        parsed: NodeId,
        body_model: &SemanticModel,
        free: &HashSet<String>,
        declared: &HashSet<String>,
        origin: NodeId,
        site: NodeId,
        _root: NodeId,
    ) -> bool {
        let ctx = self.ctx();
        if !declared.is_empty() || free.contains("arguments") {
            return false;
        }
        if tree.walk(parsed).into_iter().any(|n| is_direct_eval_call(tree, n)) {
            return false;
        }
        if references_receiver_this(tree, parsed) || references_new_target(tree, parsed) {
            return false;
        }
        let origin_is_strict = strict_mode_at(tree, origin) || declares_use_strict(tree, Some(parsed));
        let differs = if origin_is_strict { !strict_mode_at(tree, site) } else { ctx.destination_may_be_strict(tree, site) };
        if differs && diverges_under_strict(tree, parsed, body_model, &HashSet::new()) {
            return false;
        }
        let Some(model) = ctx.model(tree) else { return false };
        let m = model.borrow();
        let function = enclosing_function(tree, origin);
        let origin_scope = m.scope_of(origin);
        let site_scope = m.scope_of(site);
        let (Some(function), Some(origin_scope), Some(site_scope)) = (function, origin_scope, site_scope) else { return false };
        if crosses_dynamic_scope(&m.arena, Some(origin_scope)) || crosses_dynamic_scope(&m.arena, Some(site_scope)) {
            return false;
        }
        let origin_argument = call_arguments(tree, origin)[0];
        for name in free {
            let binding = m.lookup(tree, name, Some(origin_scope), false, &[]);
            if binding != m.lookup(tree, name, Some(site_scope), false, &[]) {
                return false;
            }
            match binding {
                None => {
                    if m.free_name_reachable_by_direct_eval(tree, origin_argument) || m.free_name_reachable_by_direct_eval(tree, site) {
                        return false;
                    }
                }
                Some(binding) => {
                    if m.arena[binding].declared_within(tree, &m.arena, function) {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// `_reflected_declarations_safe`.
    #[allow(clippy::too_many_arguments)]
    fn reflected_declarations_safe(
        &mut self,
        tree: &mut JsTree,
        body_model: &SemanticModel,
        root_model: &SharedModel,
        site_scope: ScopeId,
        site: NodeId,
        scope: ReflectedScope,
        at_global_scope: bool,
        renamed: &IndexMap<BindingId, String>,
        exclude: &[BindingId],
    ) -> bool {
        if scope == ReflectedScope::FunctionConstructor {
            let rm = root_model.borrow();
            return inlined_declarations_safe(tree, body_model, body_model.root_scope, &rm, site_scope, exclude, renamed);
        }
        self.eval_declarations_safe(tree, body_model, root_model, site_scope, site, scope, at_global_scope, renamed)
    }

    /// `_eval_declarations_safe`.
    #[allow(clippy::too_many_arguments)]
    fn eval_declarations_safe(
        &mut self,
        tree: &mut JsTree,
        body_model: &SemanticModel,
        root_model: &SharedModel,
        site_scope: ScopeId,
        site: NodeId,
        scope: ReflectedScope,
        at_global_scope: bool,
        renamed: &IndexMap<BindingId, String>,
    ) -> bool {
        let ctx = self.ctx();
        let bindings = root_bindings(body_model).clone();
        let lexical: HashSet<String> = bindings
            .iter()
            .filter(|(_, b)| body_model.arena[**b].is_lexical())
            .map(|(name, b)| renamed.get(b).cloned().unwrap_or_else(|| name.clone()))
            .collect();
        if !lexical.is_empty() && scope == ReflectedScope::ClassicScript {
            return false;
        }
        if !lexical.is_empty() && !root_model.borrow().declaration_may_land(tree, &lexical, site_scope, &[]) {
            return false;
        }
        let hoisted: HashSet<String> =
            bindings.iter().filter(|(_, b)| body_model.arena[**b].is_hoisted()).map(|(name, _)| name.clone()).collect();
        if hoisted.is_empty() {
            return true;
        }
        if scope == ReflectedScope::GlobalEval || scope == ReflectedScope::ClassicScript {
            if root_model.borrow().file_kind().scopes_declarations_to_the_file() || !at_global_scope {
                return false;
            }
        } else if ctx.destination_may_be_strict(tree, site) || declares_use_strict(tree, Some(body_model.root)) {
            return false;
        }
        let var_scope = {
            let rm = root_model.borrow();
            let Some(var_scope) = rm.arena.var_scope(site_scope) else { return false };
            if !hoist_path_is_clear(&rm.arena, &hoisted, site_scope, var_scope, &[]) {
                return false;
            }
            for name in &hoisted {
                if let Some(binding) = rm.arena[var_scope].bindings.get(name) {
                    let b = &rm.arena[*binding];
                    if b.is_lexical() || b.kind == BindingKind::Function {
                        return false;
                    }
                }
            }
            var_scope
        };
        let Some(dominance) = ctx.dominance(tree) else { return false };
        let uses = name_uses_in_scope(tree, &hoisted, &root_model.borrow().arena[var_scope]);
        uses.into_iter().all(|node| dominance.strictly_dominates(tree, site, node))
    }
}

/// The keyword arguments of `_resolve_reflected_body`.
#[derive(Default)]
struct BodyOptions {
    binds: bool,
    destination: Option<CodeContext>,
    invocation_arguments: Option<Vec<NodeId>>,
    exclude: Vec<BindingId>,
}

/// The keyword arguments of `_admit_reflected_body`.
#[derive(Default)]
struct AdmitOptions {
    site_resolved: HashSet<String>,
    substituted: Vec<NodeId>,
    invocation_arguments: Option<Vec<NodeId>>,
    exclude: Vec<BindingId>,
    origin: Option<NodeId>,
}

// ------------------------------------------------------------------------------------------------
// The declarations of the pass
// ------------------------------------------------------------------------------------------------

impl Transformer<Js> for JsReflectionInlining {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        crate::scripts::base::unitpass::unit_visit(self, tree, node)
    }
}

impl UnitTransformer<Js> for JsReflectionInlining {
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

    /// `walks = False`.
    fn walks(&self) -> bool {
        false
    }

    fn pass_name(&self) -> &'static str {
        NAME
    }

    fn run(&mut self, tree: &mut JsTree, program: NodeId) {
        self.run_inner(tree, program)
    }

    fn look(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        self.look_inner(tree, program, unit)
    }

    fn renewal_pending(&mut self, tree: &mut JsTree) -> bool {
        if self.ctx.as_ref().is_some_and(|c| c.built.get()) {
            self.pinned.models_built = true;
        }
        pinned_renewal_pending(self, tree)
    }
}

impl JsUnitTransformer for JsReflectionInlining {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}

impl PinnedTransformer for JsReflectionInlining {
    fn pinned_state(&self) -> &PinnedState {
        &self.pinned
    }

    fn pinned_state_mut(&mut self) -> &mut PinnedState {
        &mut self.pinned
    }

    fn reads(&self) -> &'static [&'static str] {
        READS
    }

    /// A renewal builds the models `held_models` would have built.
    fn forget_edits(&mut self) {
        if let Some(ctx) = &self.ctx {
            ctx.built.set(true);
        }
    }
}

impl PinnedUnitTransformer for JsReflectionInlining {
    fn renews_after_edits(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests;
