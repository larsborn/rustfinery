//! A port of `refinery.lib.scripts.js.deobfuscation.globalfinder`: resolve global-object-finder
//! functions to `globalThis`.
//!
//! A global-object finder is a function that locates the host's global object by probing a
//! sequence of candidates (`globalThis`, `global`, `window`, `self`, `this`, or closures returning
//! them) and returns the first that works. A call of one is rewritten as `globalThis`. This is a
//! trusted judgment under the standard-host assumption the obfuscator relies on, confined by strict
//! gates (see the reference's module documentation).

use std::collections::HashSet;
use std::rc::Rc;

use crate::scripts::base::unitpass::{unit_visit, Due, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::model_cache;
use crate::scripts::js::analysis::dominance::DominanceModel;
use crate::scripts::js::analysis::effects::EffectModel;
use crate::scripts::js::analysis::environment::GLOBAL_OBJECT_ALIASES;
use crate::scripts::js::analysis::evaluation::walk_run;
use crate::scripts::js::analysis::judgments::Intrinsic;
use crate::scripts::js::analysis::model::{call_of, BindingId, SemanticModel};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::flatfunctions::Models;
use crate::scripts::js::deobfuscation::helpers::{
    batched_look_at_each, batched_looking, batched_submit, coerces_uninterceptably, is_nullish, is_truthy, names_this_realms_global_object,
    never_leaves_for_a_handler, BatchedTransformer, BatchedUnitTransformer, PlanBatch, PlanState,
};
use crate::scripts::js::deobfuscation::parameters::is_function_kind;
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::keys::NameSet;
use crate::scripts::js::model::{strip_parens, wraps_return, Js, JsTree};

/// `_CLOSURE_NODES`.
fn is_closure(kind: &Js) -> bool {
    matches!(kind, Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. })
}

/// `JsGlobalFinderInlining`: replace each call to a recognized global-object-finder function with
/// the identifier `globalThis`.
#[derive(Default)]
pub struct JsGlobalFinderInlining {
    state: TransformerState,
    units: UnitState<Js>,
    plans: PlanState<NodeId>,
    replaced: bool,
}

impl Transformer<Js> for JsGlobalFinderInlining {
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

impl BatchedTransformer for JsGlobalFinderInlining {}

impl PlanBatch<NodeId> for JsGlobalFinderInlining {
    fn plan_state(&mut self) -> &mut PlanState<NodeId> {
        &mut self.plans
    }

    fn submit(&mut self, plan: NodeId) {
        batched_submit(self, plan);
    }

    /// `_apply_plan`: replace the call of a finder by `globalThis`, where the tree still holds it.
    fn apply_plan(&mut self, tree: &mut JsTree, plan: NodeId) {
        if !tree.is_attached(plan) {
            return;
        }
        let replacement = tree.add(Js::identifier("globalThis"));
        if tree.replace_in_parent(plan, replacement) {
            self.mark_changed(tree);
            self.replaced = true;
        }
    }
}

impl UnitTransformer<Js> for JsGlobalFinderInlining {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn looks_at(&self) -> Option<fn(&Js) -> bool> {
        Some(is_function_kind)
    }

    fn pass_name(&self) -> &'static str {
        "JsGlobalFinderInlining"
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    /// `run`: sweep until a sweep replaces no call.
    fn run(&mut self, tree: &mut JsTree, program: NodeId) {
        if !tree.enter(1) {
            return;
        }
        if matches!(tree.kind(program), Js::Script { .. }) {
            loop {
                self.replaced = false;
                self.sweep(tree, program);
                if !self.replaced || tree.failed() {
                    break;
                }
            }
        }
        tree.leave(1);
    }

    fn look_at_each(&mut self, tree: &mut JsTree, program: NodeId, due: &Due) {
        batched_look_at_each(self, tree, program, due);
    }

    fn looking<R>(&mut self, tree: &mut JsTree, unit: NodeId, block: impl FnOnce(&mut Self, &mut JsTree) -> R) -> R {
        batched_looking(self, tree, unit, block)
    }

    fn look(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !tree.enter(1) {
            return;
        }
        if matches!(tree.kind(program), Js::Script { .. }) && tree.kind(unit).is_function() {
            let cache = model_cache(&mut self.state, tree, program);
            if let Some(models) = Models::new(tree, cache) {
                for call in finder_calls(tree, unit, &models) {
                    self.submit(call);
                }
            }
        }
        tree.leave(1);
    }
}

impl BatchedUnitTransformer<NodeId> for JsGlobalFinderInlining {}

impl JsUnitTransformer for JsGlobalFinderInlining {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}

/// The body of `look` past the cache: the calls of the finder `unit` to replace.
fn finder_calls(tree: &mut JsTree, unit: NodeId, models: &Models) -> Vec<NodeId> {
    let called = {
        let model = models.model.borrow();
        let t: &JsTree = tree;
        let binding = model.reading_the_code_around(t, unit, || binding_naming_where_it_stands(t, &model, unit));
        let Some(binding) = binding else { return Vec::new() };
        if !may_be_a_finder(t, unit, &model) {
            return Vec::new();
        }
        let mut called: Vec<(BindingId, Vec<NodeId>)> = Vec::new();
        for name in names_holding(t, &model, binding, unit) {
            let calls = model.reading_the_references_of(t, name, || bare_calls_outside(t, &model, name, unit));
            if !calls.is_empty() {
                called.push((name, calls));
            }
        }
        called
    };
    if called.is_empty() {
        return Vec::new();
    }
    models.model.borrow().noting_the_whole_program();
    calls_of_a_finder(tree, unit, &called, models)
}

/// `_may_be_a_finder`.
fn may_be_a_finder(tree: &JsTree, function: NodeId, model: &SemanticModel) -> bool {
    model.reading_the_code_of(tree, function, || returns_what_may_be_the_global_object(tree, function))
        && model.reading_the_code_below(tree, function, || references_an_alias_and_constructs_nothing(tree, function, model))
}

/// `_bare_calls_outside`.
fn bare_calls_outside(tree: &JsTree, model: &SemanticModel, binding: BindingId, function: NodeId) -> Vec<NodeId> {
    let mut calls = Vec::new();
    for reference in model.references(tree, binding, None) {
        let Some(call) = call_of(tree, reference) else { continue };
        if let Js::CallExpression { arguments, .. } = tree.kind(call) {
            if arguments.is_empty() && !tree.is_descendant_of(call, function) {
                calls.push(call);
            }
        }
    }
    calls
}

/// `_calls_of_a_finder`.
fn calls_of_a_finder(tree: &mut JsTree, function: NodeId, called: &[(BindingId, Vec<NodeId>)], models: &Models) -> Vec<NodeId> {
    let held: Vec<&Vec<NodeId>> = {
        let model = models.model.borrow();
        called.iter().filter(|(binding, _)| model.singular_value(tree, Some(*binding)) == Some(function)).map(|(_, calls)| calls).collect()
    };
    if held.is_empty() || !is_finder(tree, function, models) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for calls in held {
        for &call in calls {
            let Some(dominance) = models.dominance(tree) else { return Vec::new() };
            if dominance.callee_established_before(tree, call) && models.model.borrow().bare_name_reaches_the_host(tree, "globalThis", call) {
                out.push(call);
            }
        }
    }
    out
}

/// `_names_holding`.
fn names_holding(tree: &JsTree, model: &SemanticModel, binding: BindingId, function: NodeId) -> Vec<BindingId> {
    let mut names = vec![binding];
    if matches!(tree.kind(function), Js::FunctionDeclaration { .. }) {
        for copy in model.annex_b_copies_of(binding) {
            let copy = &model.arena[copy];
            if copy.declaration == function {
                names.push(copy.var);
            }
        }
    }
    names
}

/// `_binding_naming`.
fn binding_naming(tree: &JsTree, model: &SemanticModel, function: NodeId) -> Option<BindingId> {
    let parent = tree.parent(function);
    if let Js::FunctionDeclaration { id: Some(id), .. } = tree.kind(function) {
        return model.binding_of(tree, *id);
    }
    match parent.map(|p| tree.kind(p)) {
        Some(Js::VariableDeclarator { id: Some(id), init }) if *init == Some(function) && matches!(tree.kind(*id), Js::Identifier { .. }) => {
            model.binding_of(tree, *id)
        }
        Some(Js::AssignmentExpression { left, operator, right }) if operator == "=" && *right == Some(function) => {
            let name = strip_parens(tree, *left)?;
            if matches!(tree.kind(name), Js::Identifier { .. }) {
                model.resolve(tree, name)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// `_binding_naming_where_it_stands`.
fn binding_naming_where_it_stands(tree: &JsTree, model: &SemanticModel, function: NodeId) -> Option<BindingId> {
    let parent = tree.parent(function)?;
    model.reading_the_code_around(tree, parent, || binding_naming(tree, model, function))
}

/// `_returns_what_may_be_the_global_object`.
fn returns_what_may_be_the_global_object(tree: &JsTree, function: NodeId) -> bool {
    let Some(body) = tree.kind(function).function_body() else { return false };
    let mut stops = |tree: &JsTree, node: NodeId| (MODEL_UNITS.nested_kind)(tree.kind(node)) && (MODEL_UNITS.is_unit)(tree, node);
    let returns: Vec<NodeId> = tree.walk_short_of(body, &mut stops).into_iter().filter(|&n| matches!(tree.kind(n), Js::ReturnStatement { .. })).collect();
    !returns.is_empty()
        && returns.iter().all(|&node| {
            let Js::ReturnStatement { argument } = *tree.kind(node) else { return false };
            may_be_global_valued(tree, argument)
        })
}

/// `_may_be_global_valued`.
fn may_be_global_valued(tree: &JsTree, expression: Option<NodeId>) -> bool {
    let Some(expression) = strip_parens(tree, expression) else { return false };
    match tree.kind(expression) {
        Js::ThisExpression {} | Js::Identifier { .. } | Js::CallExpression { .. } => true,
        Js::LogicalExpression { left, right, .. } => may_be_global_valued(tree, *left) || may_be_global_valued(tree, *right),
        Js::ConditionalExpression { consequent, alternate, .. } => may_be_global_valued(tree, *consequent) || may_be_global_valued(tree, *alternate),
        _ => false,
    }
}

/// `_references_an_alias_and_constructs_nothing`.
fn references_an_alias_and_constructs_nothing(tree: &JsTree, function: NodeId, model: &SemanticModel) -> bool {
    let mut alias = false;
    for node in tree.walk(function) {
        if matches!(tree.kind(node), Js::NewExpression { .. }) {
            return false;
        }
        alias = alias || is_global_alias(tree, node, model);
    }
    alias
}

/// `_is_finder`.
fn is_finder(tree: &mut JsTree, func: NodeId, models: &Models) -> bool {
    let Some(effects) = models.effects(tree) else { return false };
    if !effects.summary_of(func).is_expression_replaceable() {
        return false;
    }
    {
        let model = models.model.borrow();
        let t: &JsTree = tree;
        if !t.walk(func).into_iter().any(|node| is_global_alias(t, node, &model)) {
            return false;
        }
        for node in t.walk(func) {
            match t.kind(node) {
                Js::NewExpression { .. } => return false,
                Js::CallExpression { callee, .. } if !root_is_local(t, *callee, func, &model) => return false,
                _ => {}
            }
        }
    }
    let Some(dominance) = models.dominance(tree) else { return false };
    let freedom = FinderThrowFreedom { func, models, effects: effects.clone(), dominance };
    if !freedom.certifies(tree) {
        return false;
    }
    let this_is_global = receiver_is_global(tree, func, &models.model.borrow(), true, false);
    let values = GlobalValues::new(tree, func, models, this_is_global, HashSet::new());
    values.every_return_answers_it(tree)
}

/// `_receiver_is_global`.
fn receiver_is_global(tree: &JsTree, function: NodeId, model: &SemanticModel, called_bare: bool, lexical: bool) -> bool {
    if matches!(tree.kind(function), Js::ArrowFunctionExpression { .. }) {
        return lexical;
    }
    called_bare && !model.may_run_as_strict(tree, function)
}

/// `_GlobalValues`.
struct GlobalValues<'m> {
    func: NodeId,
    models: &'m Models,
    this_is_global: bool,
    visiting: HashSet<NodeId>,
    handled: HashSet<NodeId>,
    holders: HashSet<BindingId>,
}

impl<'m> GlobalValues<'m> {
    fn new(tree: &mut JsTree, func: NodeId, models: &'m Models, this_is_global: bool, visiting: HashSet<NodeId>) -> GlobalValues<'m> {
        let mut handled = HashSet::new();
        for clause in walk_run(tree, func) {
            if matches!(tree.kind(clause), Js::CatchClause { .. }) {
                handled.extend(tree.walk(clause));
            }
        }
        let mut stores: Vec<(BindingId, Option<NodeId>)> = Vec::new();
        {
            let model = models.model.borrow();
            for node in walk_run(tree, func) {
                if handled.contains(&node) {
                    continue;
                }
                let (binding, value) = match tree.kind(node) {
                    Js::VariableDeclarator { id: Some(id), init: Some(init) } if matches!(tree.kind(*id), Js::Identifier { .. }) => {
                        (model.declarator_store_binding(tree, *id), Some(*init))
                    }
                    Js::AssignmentExpression { left: Some(left), operator, right } if operator == "=" && matches!(tree.kind(*left), Js::Identifier { .. }) => {
                        (model.resolve(tree, *left), *right)
                    }
                    _ => continue,
                };
                if let Some(binding) = binding {
                    if binding_within(tree, Some(binding), func, &model) {
                        stores.push((binding, value));
                    }
                }
            }
        }
        let mut values = GlobalValues { func, models, this_is_global, visiting, handled, holders: HashSet::new() };
        let mut changed = true;
        while changed {
            changed = false;
            for &(binding, value) in &stores {
                if tree.failed() {
                    return values;
                }
                if !values.holders.contains(&binding) && values.answers_it(tree, value) {
                    values.holders.insert(binding);
                    changed = true;
                }
            }
        }
        values
    }

    /// `every_return_answers_it`.
    fn every_return_answers_it(&self, tree: &mut JsTree) -> bool {
        let returns: Vec<NodeId> = walk_run(tree, self.func).into_iter().filter(|&n| matches!(tree.kind(n), Js::ReturnStatement { .. })).collect();
        if !returns.iter().any(|n| !self.handled.contains(n)) {
            return false;
        }
        for node in returns {
            let Js::ReturnStatement { argument } = *tree.kind(node) else { return false };
            if argument.is_none() || !self.answers_it(tree, argument) {
                return false;
            }
        }
        true
    }

    /// `answers_it`.
    fn answers_it(&self, tree: &mut JsTree, expr: Option<NodeId>) -> bool {
        if !tree.enter(1) {
            return false;
        }
        let result = self.answers_it_inner(tree, expr);
        tree.leave(1);
        result
    }

    fn answers_it_inner(&self, tree: &mut JsTree, expr: Option<NodeId>) -> bool {
        let Some(expr) = strip_parens(tree, expr) else { return false };
        match tree.kind(expr).clone() {
            Js::ThisExpression {} => self.this_is_global,
            Js::Identifier { .. } => {
                let model = self.models.model.borrow();
                names_this_realms_global_object(tree, &model, Some(expr))
                    || model.resolve(tree, expr).is_some_and(|b| self.holders.contains(&b))
            }
            Js::LogicalExpression { left, operator, right } => {
                if operator == "&&" {
                    return self.answers_it(tree, right) && left.is_some_and(|left| is_truthy(tree, left, &self.models.cache) != Some(false));
                }
                if self.never_without_it(tree, left) {
                    return true;
                }
                if operator == "??" {
                    return self.answers_it_or_nullish(tree, left) && self.answers_it(tree, right);
                }
                self.answers_it_or_nothing(tree, left) && self.answers_it(tree, right)
            }
            Js::ConditionalExpression { consequent, alternate, .. } => self.answers_it(tree, consequent) && self.answers_it(tree, alternate),
            Js::CallExpression { callee, .. } => {
                let closures = callee_closures(tree, callee, self.func, &self.models.model.borrow());
                let called_bare = !matches!(strip_parens(tree, callee).map(|c| tree.kind(c)), Some(Js::MemberExpression { .. }));
                if closures.is_empty() {
                    return false;
                }
                for closure in closures {
                    let this_is_global = receiver_is_global(tree, closure, &self.models.model.borrow(), called_bare, self.this_is_global);
                    if !closure_returns_global(tree, closure, self.models, &self.visiting, this_is_global) {
                        return false;
                    }
                }
                true
            }
            _ => false,
        }
    }

    /// `answers_it_or_nothing`.
    fn answers_it_or_nothing(&self, tree: &mut JsTree, expr: Option<NodeId>) -> bool {
        let Some(expr) = strip_parens(tree, expr) else { return false };
        if !tree.enter(1) {
            return false;
        }
        let result = (|| {
            if self.answers_it(tree, Some(expr)) || is_truthy(tree, expr, &self.models.cache) == Some(false) {
                return true;
            }
            match tree.kind(expr).clone() {
                Js::LogicalExpression { left, operator, right } => {
                    if operator == "&&" {
                        return self.answers_it_or_nothing(tree, right);
                    }
                    self.answers_it_or_nothing(tree, left) && self.answers_it_or_nothing(tree, right)
                }
                Js::ConditionalExpression { consequent, alternate, .. } => {
                    self.answers_it_or_nothing(tree, consequent) && self.answers_it_or_nothing(tree, alternate)
                }
                _ => false,
            }
        })();
        tree.leave(1);
        result
    }

    /// `answers_it_or_nullish`.
    fn answers_it_or_nullish(&self, tree: &mut JsTree, expr: Option<NodeId>) -> bool {
        let Some(expr) = strip_parens(tree, expr) else { return false };
        if !tree.enter(1) {
            return false;
        }
        let result = (|| {
            if self.answers_it(tree, Some(expr)) || self.is_nullish(tree, expr) {
                return true;
            }
            match tree.kind(expr).clone() {
                Js::LogicalExpression { left, operator, right } => {
                    if operator == "||" {
                        return self.answers_it_or_nothing(tree, left) && self.answers_it_or_nullish(tree, right);
                    }
                    self.answers_it_or_nullish(tree, left) && self.answers_it_or_nullish(tree, right)
                }
                Js::ConditionalExpression { consequent, alternate, .. } => {
                    self.answers_it_or_nullish(tree, consequent) && self.answers_it_or_nullish(tree, alternate)
                }
                _ => false,
            }
        })();
        tree.leave(1);
        result
    }

    /// `_is_nullish`.
    fn is_nullish(&self, tree: &mut JsTree, expr: NodeId) -> bool {
        let Some(effects) = self.models.effects(tree) else { return false };
        let model = self.models.model.borrow();
        let mut uninterceptable = |tree: &mut JsTree, converted: &crate::scripts::js::values::Value| coerces_uninterceptably(tree, Some(&effects), converted);
        is_nullish(tree, expr, &model, &mut uninterceptable) == Some(true)
    }

    /// `_never_without_it`.
    fn never_without_it(&self, tree: &JsTree, expr: Option<NodeId>) -> bool {
        let expr = strip_parens(tree, expr);
        match expr.map(|e| tree.kind(e)) {
            Some(Js::ThisExpression {}) => self.this_is_global,
            Some(Js::Identifier { .. }) => names_this_realms_global_object(tree, &self.models.model.borrow(), expr),
            _ => false,
        }
    }
}

/// `_callee_closures`.
fn callee_closures(tree: &JsTree, callee: Option<NodeId>, func: NodeId, model: &SemanticModel) -> Vec<NodeId> {
    let Some(callee) = strip_parens(tree, callee) else { return Vec::new() };
    match tree.kind(callee) {
        kind if is_closure(kind) => vec![callee],
        Js::Identifier { .. } => function_declarations(tree, model.resolve(tree, callee), model),
        Js::MemberExpression { object, .. } => match strip_parens(tree, *object) {
            Some(base) if matches!(tree.kind(base), Js::Identifier { .. }) => array_closures(tree, model.resolve(tree, base), func, model),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// `_array_closures`.
fn array_closures(tree: &JsTree, binding: Option<BindingId>, func: NodeId, model: &SemanticModel) -> Vec<NodeId> {
    let value = strip_parens(tree, sole_value(tree, binding, func, model));
    let Some(Js::ArrayExpression { elements, .. }) = value.map(|v| tree.kind(v)) else { return Vec::new() };
    let mut closures = Vec::new();
    for &element in elements {
        let element = strip_parens(tree, element);
        match element {
            Some(e) if is_closure(tree.kind(e)) => closures.push(e),
            _ => return Vec::new(),
        }
    }
    closures
}

/// `_closure_returns_global`.
fn closure_returns_global(tree: &mut JsTree, closure: NodeId, models: &Models, visiting: &HashSet<NodeId>, this_is_global: bool) -> bool {
    if tree.kind(closure).is_function() && wraps_return(tree, closure) {
        return false;
    }
    if visiting.contains(&closure) {
        return false;
    }
    if !tree.enter(1) {
        return false;
    }
    let mut visiting = visiting.clone();
    visiting.insert(closure);
    let values = GlobalValues::new(tree, closure, models, this_is_global, visiting);
    let body = tree.kind(closure).function_body();
    let result = if matches!(tree.kind(closure), Js::ArrowFunctionExpression { .. })
        && !matches!(body.map(|b| tree.kind(b)), Some(Js::BlockStatement { .. }))
    {
        values.answers_it(tree, body)
    } else {
        values.every_return_answers_it(tree)
    };
    tree.leave(1);
    result
}

/// `_sole_value`: the one value `binding` holds, or `None` where no single one does.
fn sole_value(tree: &JsTree, binding: Option<BindingId>, func: NodeId, model: &SemanticModel) -> Option<NodeId> {
    let binding = binding?;
    let mut values = Vec::new();
    for decl in model.declarations_of(binding) {
        if let Some(parent) = tree.parent(decl) {
            if let Js::VariableDeclarator { init: Some(init), .. } = tree.kind(parent) {
                if !model.stores_elsewhere(tree, decl) {
                    values.push(*init);
                }
            }
        }
    }
    for node in walk_run(tree, func) {
        if let Js::AssignmentExpression { left: Some(left), operator, right: Some(right) } = tree.kind(node) {
            if operator == "=" && matches!(tree.kind(*left), Js::Identifier { .. }) && model.resolve(tree, *left) == Some(binding) {
                values.push(*right);
            }
        }
    }
    for write in model.writes_of(binding) {
        if matches!(tree.kind(write), Js::Identifier { .. }) && model.stores_elsewhere(tree, write) {
            return None;
        }
    }
    if values.len() == 1 {
        Some(values[0])
    } else {
        None
    }
}

/// `_root_is_local`.
fn root_is_local(tree: &JsTree, expr: Option<NodeId>, func: NodeId, model: &SemanticModel) -> bool {
    let Some(expr) = strip_parens(tree, expr) else { return false };
    match tree.kind(expr) {
        kind if is_closure(kind) => true,
        Js::Identifier { .. } => binding_within(tree, model.resolve(tree, expr), func, model),
        Js::MemberExpression { object, .. } => root_is_local(tree, *object, func, model),
        Js::CallExpression { callee, .. } => root_is_local(tree, *callee, func, model),
        _ => false,
    }
}

/// `_binding_within`.
fn binding_within(tree: &JsTree, binding: Option<BindingId>, func: NodeId, model: &SemanticModel) -> bool {
    let Some(binding) = binding else { return false };
    match model.function_scope(tree, func) {
        Some(scope) => model.arena.contains(scope, model.arena[binding].scope, false),
        None => false,
    }
}

/// `_FinderThrowFreedom`: whether calling a recognized finder cannot raise a `ReferenceError` in
/// any host.
struct FinderThrowFreedom<'m> {
    func: NodeId,
    models: &'m Models,
    effects: Rc<EffectModel>,
    dominance: Rc<DominanceModel>,
}

impl FinderThrowFreedom<'_> {
    fn certifies(&self, tree: &mut JsTree) -> bool {
        if !tree.kind(self.func).function_params().unwrap_or(&[]).iter().all(|&p| matches!(tree.kind(p), Js::Identifier { .. })) {
            return false;
        }
        let Some(body) = tree.kind(self.func).function_body() else { return false };
        let Js::BlockStatement { body: statements, .. } = tree.kind(body).clone() else { return false };
        self.stmts(tree, &statements)
    }

    /// `_stmts`.
    fn stmts(&self, tree: &mut JsTree, stmts: &[NodeId]) -> bool {
        if !tree.enter(1) {
            return false;
        }
        let result = stmts.iter().all(|&stmt| self.dominance.never_runs(tree, stmt) || self.stmt(tree, Some(stmt)));
        tree.leave(1);
        result
    }

    /// `_stmt`.
    fn stmt(&self, tree: &mut JsTree, stmt: Option<NodeId>) -> bool {
        let Some(stmt) = stmt else { return true };
        if !tree.enter(1) {
            return false;
        }
        let result = match tree.kind(stmt).clone() {
            Js::EmptyStatement {} | Js::BreakStatement { .. } | Js::ContinueStatement { .. } | Js::FunctionDeclaration { .. } => true,
            Js::ReturnStatement { argument } => self.expr(tree, argument),
            Js::ExpressionStatement { expression, .. } => self.expr(tree, expression),
            Js::VariableDeclaration { declarations, .. } => declarations.into_iter().all(|d| match *tree.kind(d) {
                Js::VariableDeclarator { id: Some(id), init } => matches!(tree.kind(id), Js::Identifier { .. }) && self.expr(tree, init),
                _ => false,
            }),
            Js::BlockStatement { body, .. } => self.stmts(tree, &body),
            Js::LabeledStatement { body, .. } => self.stmt(tree, body),
            Js::IfStatement { test, consequent, alternate } => self.expr(tree, test) && self.stmt(tree, consequent) && self.stmt(tree, alternate),
            Js::TryStatement { block, handler, finalizer } => {
                let block_ok = match handler {
                    Some(handler) => {
                        let Js::CatchClause { param, body } = *tree.kind(handler) else {
                            tree.leave(1);
                            return false;
                        };
                        if param.is_some_and(|p| !matches!(tree.kind(p), Js::Identifier { .. })) {
                            tree.leave(1);
                            return false;
                        }
                        let model = self.models.model.borrow();
                        never_leaves_for_a_handler(tree, &self.dominance, &model, block) || {
                            drop(model);
                            self.stmt(tree, body)
                        }
                    }
                    None => self.stmt(tree, block),
                };
                block_ok && self.stmt(tree, finalizer)
            }
            Js::ForStatement { init, test, update, body } => {
                let init_ok = if init.is_some_and(|i| matches!(tree.kind(i), Js::VariableDeclaration { .. })) {
                    self.stmt(tree, init)
                } else {
                    self.expr(tree, init)
                };
                init_ok && self.expr(tree, test) && self.expr(tree, update) && self.stmt(tree, body)
            }
            Js::WhileStatement { test, body } | Js::DoWhileStatement { test, body } => self.expr(tree, test) && self.stmt(tree, body),
            _ => false,
        };
        tree.leave(1);
        result
    }

    /// `_expr`.
    fn expr(&self, tree: &mut JsTree, expr: Option<NodeId>) -> bool {
        let Some(expr) = expr else { return true };
        let Some(expr) = strip_parens(tree, Some(expr)) else { return false };
        if !tree.enter(1) {
            return false;
        }
        let result = match tree.kind(expr).clone() {
            Js::Identifier { .. } => {
                let model = self.models.model.borrow();
                if model.read_may_throw(tree, expr) {
                    false
                } else {
                    match model.lexical_binding_read(tree, expr) {
                        None => true,
                        Some(binding) => self.dominance.past_dead_zone(tree, binding, expr),
                    }
                }
            }
            Js::ThisExpression {}
            | Js::NumericLiteral { .. }
            | Js::StringLiteral { .. }
            | Js::BooleanLiteral { .. }
            | Js::NullLiteral {}
            | Js::FunctionExpression { .. }
            | Js::ArrowFunctionExpression { .. } => true,
            Js::ArrayExpression { elements, .. } => elements.into_iter().all(|e| self.expr(tree, e)),
            Js::UnaryExpression { operand, .. } => self.expr(tree, operand),
            Js::UpdateExpression { argument, .. } => self.expr(tree, argument),
            Js::BinaryExpression { left, right, .. } => self.expr(tree, left) && self.expr(tree, right),
            Js::LogicalExpression { left, operator, right } => {
                if (operator == "||" || operator == "??") && self.guaranteed_truthy(tree, left) {
                    self.expr(tree, left)
                } else {
                    self.expr(tree, left) && self.expr(tree, right)
                }
            }
            Js::ConditionalExpression { test, consequent, alternate } => {
                self.expr(tree, test) && self.expr(tree, consequent) && self.expr(tree, alternate)
            }
            Js::SequenceExpression { expressions } => expressions.into_iter().all(|e| self.expr(tree, Some(e))),
            Js::AssignmentExpression { left, right, .. } => self.expr(tree, left) && self.expr(tree, right),
            Js::MemberExpression { object, property, computed, .. } => {
                let key_ok = !computed || self.expr(tree, property);
                self.expr(tree, object) && key_ok
            }
            Js::CallExpression { callee, arguments, .. } => {
                if !self.expr(tree, callee) || !arguments.into_iter().all(|a| self.expr(tree, Some(a))) {
                    false
                } else {
                    let closures = callee_closures(tree, callee, self.func, &self.models.model.borrow());
                    !closures.is_empty() && closures.into_iter().all(|c| self.call_cannot_throw(tree, c, expr))
                }
            }
            _ => false,
        };
        tree.leave(1);
        result
    }

    /// `_call_cannot_throw`.
    fn call_cannot_throw(&self, tree: &JsTree, closure: NodeId, call: NodeId) -> bool {
        let summary = self.effects.summary_of(closure);
        if summary.throws {
            return false;
        }
        summary.dead_zone_reads.iter().all(|&b| self.dominance.past_dead_zone(tree, b, call))
    }

    /// `_guaranteed_truthy`.
    fn guaranteed_truthy(&self, tree: &mut JsTree, expr: Option<NodeId>) -> bool {
        let Some(expr) = strip_parens(tree, expr) else { return false };
        if !tree.enter(1) {
            return false;
        }
        let result = match tree.kind(expr).clone() {
            Js::Identifier { name, .. } => {
                let model = self.models.model.borrow();
                if name == "globalThis" && is_global_alias(tree, expr, &model) {
                    true
                } else {
                    match model.resolve(tree, expr) {
                        Some(binding) if self.dominance.binding_established_before(tree, Some(binding), expr) => {
                            let value = sole_value(tree, Some(binding), self.func, &model);
                            drop(model);
                            matches!(self.effects.intrinsic_of(tree, value), Some(Intrinsic::GlobalObject))
                        }
                        _ => false,
                    }
                }
            }
            Js::LogicalExpression { left, operator, .. } if operator == "||" || operator == "??" => self.guaranteed_truthy(tree, left),
            _ => false,
        };
        tree.leave(1);
        result
    }
}

/// `_is_global_alias`.
fn is_global_alias(tree: &JsTree, node: NodeId, model: &SemanticModel) -> bool {
    let Js::Identifier { name, .. } = tree.kind(node) else { return false };
    if !GLOBAL_OBJECT_ALIASES.has(name) {
        return false;
    }
    match model.scope_of(node) {
        Some(scope) => model.lookup(tree, name, Some(scope), false, &[]).is_none(),
        None => false,
    }
}

/// `_function_declarations`.
fn function_declarations(tree: &JsTree, binding: Option<BindingId>, model: &SemanticModel) -> Vec<NodeId> {
    let Some(binding) = binding else { return Vec::new() };
    model.declarations_of(binding).into_iter().filter_map(|decl| tree.parent(decl).filter(|&p| tree.kind(p).is_function())).collect()
}
