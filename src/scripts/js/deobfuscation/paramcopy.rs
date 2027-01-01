//! A port of `refinery.lib.scripts.js.deobfuscation.paramcopy`: fold a parameter into the local
//! its function copies it to before anything else runs.
//!
//! `function (a_1) { var a; a = a_1; ... a ... }` becomes `function (a) { ... a ... }`.

use std::collections::HashSet;

use indexmap::IndexMap;

use crate::scripts::base::unitpass::{unit_visit, Due, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::model_cache;
use crate::scripts::js::analysis::model::{pattern_identifiers, references_own_arguments, strict_at, BindingId, BindingKind, ScopeId, SemanticModel};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::helpers::{
    batched_look_at_each, batched_looking, batched_submit, fail_on, remove_declarator, spelled_by_a_shorthand, BatchedTransformer,
    BatchedUnitTransformer, PlanBatch, PlanState,
};
use crate::scripts::js::deobfuscation::parameters::is_function_kind;
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::model::{Js, JsTree};
use crate::scripts::js::strict::directive_prologue;

/// `_Copy`: an entry copy decided for coalescing.
#[derive(Clone, Debug)]
pub struct Copy {
    pub assignment: NodeId,
    pub param: NodeId,
    pub name: String,
    pub declarators: Vec<NodeId>,
}

/// `_parameters`: the names the parameter list binds that a rename of their identifier alone
/// gives another name, keyed by the identifier.
fn parameters(tree: &JsTree, function: NodeId) -> IndexMap<NodeId, NodeId> {
    let mut params = IndexMap::new();
    for &param in tree.kind(function).function_params().unwrap_or(&[]) {
        for name in pattern_identifiers(tree, Some(param)) {
            if !spelled_by_a_shorthand(tree, name) {
                params.insert(name, name);
            }
        }
    }
    params
}

/// `_entry_copies`.
fn entry_copies(tree: &JsTree, function: NodeId, model: &SemanticModel) -> Vec<NodeId> {
    let Some(body) = tree.kind(function).function_body() else { return Vec::new() };
    let Js::BlockStatement { body: all, .. } = tree.kind(body) else { return Vec::new() };
    let params = parameters(tree, function);
    let body_scope = model.function_scope(tree, function);
    let prologue = directive_prologue(tree, Some(body)).len();
    let mut copies = Vec::new();
    for &statement in all.get(prologue..).unwrap_or(&[]) {
        match tree.kind(statement) {
            Js::FunctionDeclaration { .. } => continue,
            Js::VariableDeclaration { declarations, .. } => {
                if declarations.iter().all(|&d| matches!(tree.kind(d), Js::VariableDeclarator { init: None, .. })) {
                    continue;
                }
                break;
            }
            Js::ExpressionStatement { expression, .. } => {
                let parts: Vec<Option<NodeId>> = match expression.map(|e| (e, tree.kind(e))) {
                    Some((_, Js::SequenceExpression { expressions })) => expressions.iter().map(|&e| Some(e)).collect(),
                    _ => vec![*expression],
                };
                for part in parts {
                    if !copies_a_parameter(tree, part, &params, body_scope, model) {
                        return copies;
                    }
                    copies.push(part.unwrap());
                }
            }
            _ => break,
        }
    }
    copies
}

/// `_copies_a_parameter`.
fn copies_a_parameter(tree: &JsTree, part: Option<NodeId>, params: &IndexMap<NodeId, NodeId>, body_scope: Option<ScopeId>, model: &SemanticModel) -> bool {
    let Some(part) = part else { return false };
    let Js::AssignmentExpression { left: Some(left), operator, right: Some(right) } = tree.kind(part) else { return false };
    if operator != "=" || !matches!(tree.kind(*left), Js::Identifier { .. }) || !matches!(tree.kind(*right), Js::Identifier { .. }) {
        return false;
    }
    let Some(source) = model.resolve(tree, *right) else { return false };
    if model.arena[source].kind != BindingKind::Param || !model.declarations_of(source).iter().any(|d| params.contains_key(d)) {
        return false;
    }
    let Some(local) = model.resolve(tree, *left) else { return false };
    model.arena[local].kind == BindingKind::Var && Some(model.arena[local].scope) == body_scope
}

/// `_is_sole_access`.
fn is_sole_access(tree: &JsTree, binding: Option<BindingId>, reference: NodeId, model: &SemanticModel) -> bool {
    let Some(binding) = binding else { return false };
    model.references(tree, binding, None) == [reference]
        && model.dynamic_references(tree, binding, None).is_empty()
        && model.indefinite_writes_of(binding).is_empty()
        && !model.arena[binding].exported
        && !model.reflection_can_reach(tree, binding)
}

/// `_names_in_the_parameter_list`.
fn names_in_the_parameter_list(tree: &JsTree, function: NodeId) -> HashSet<String> {
    let mut names = HashSet::new();
    for &param in tree.kind(function).function_params().unwrap_or(&[]) {
        for node in tree.walk(param) {
            if let Js::Identifier { name, .. } = tree.kind(node) {
                names.insert(name.clone());
            }
        }
    }
    names
}

/// `_declared_in_a_statement`.
fn declared_in_a_statement(tree: &JsTree, declaration: NodeId) -> bool {
    let Some(declarator) = tree.parent(declaration) else { return false };
    let Js::VariableDeclarator { id, init } = tree.kind(declarator) else { return false };
    if *id != Some(declaration) {
        return false;
    }
    let Some(statement) = tree.parent(declarator) else { return false };
    init.is_none()
        && matches!(tree.kind(statement), Js::VariableDeclaration { .. })
        && matches!(tree.parent(statement).map(|p| tree.kind(p)), Some(Js::BlockStatement { .. } | Js::Script { .. } | Js::SwitchCase { .. }))
}

/// `_coalescible`: the entry copies of `function` whose parameter can take the local's place.
fn coalescible(tree: &JsTree, function: NodeId, model: &SemanticModel) -> Vec<Copy> {
    let entry = entry_copies(tree, function, model);
    if entry.is_empty() {
        return Vec::new();
    }
    let mut spelled = model.reading_the_code_below(tree, function, || names_in_the_parameter_list(tree, function));
    if !strict_at(tree, function) && references_own_arguments(tree, function) {
        return Vec::new();
    }
    let params = parameters(tree, function);
    let mut copies = Vec::new();
    for assignment in entry {
        let Js::AssignmentExpression { left: Some(left), right: Some(right), .. } = *tree.kind(assignment) else { continue };
        let Some(source) = model.resolve(tree, right) else { continue };
        let sources = model.declarations_of(source);
        if sources.len() != 1 || !params.contains_key(&sources[0]) || !is_sole_access(tree, Some(source), right, model) {
            continue;
        }
        let Some(local) = model.resolve(tree, left) else { continue };
        let b = &model.arena[local];
        if spelled.contains(&b.name)
            || !b.is_read()
            || model.singular_value(tree, Some(local)) != Some(right)
            || !model.dynamic_references(tree, local, None).is_empty()
            || b.exported
            || model.reflection_can_reach(tree, local)
        {
            continue;
        }
        let declarations = model.declarations_of(local);
        if !declarations.iter().all(|&d| declared_in_a_statement(tree, d)) {
            continue;
        }
        spelled.insert(b.name.clone());
        let declarators: Vec<NodeId> = declarations
            .iter()
            .filter_map(|&d| tree.parent(d).filter(|&p| matches!(tree.kind(p), Js::VariableDeclarator { .. })))
            .collect();
        copies.push(Copy { assignment, param: params[&sources[0]], name: b.name.clone(), declarators });
    }
    copies
}

/// `_drop`: remove an entry copy from the statement that holds it, and the statement with its
/// last copy.
fn drop_copy(tree: &mut JsTree, assignment: NodeId) {
    let Some(parent) = tree.parent(assignment) else { return };
    if matches!(tree.kind(parent), Js::SequenceExpression { .. }) {
        tree.remove_from_parent(assignment);
        if let Js::SequenceExpression { expressions } = tree.kind(parent) {
            if expressions.len() == 1 {
                let only = expressions[0];
                tree.replace_in_parent(parent, only);
            }
        }
        return;
    }
    tree.remove_from_parent(parent);
}

/// `JsParameterCopyCoalescing`.
#[derive(Default)]
pub struct JsParameterCopyCoalescing {
    state: TransformerState,
    units: UnitState<Js>,
    plans: PlanState<Copy>,
}

impl Transformer<Js> for JsParameterCopyCoalescing {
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

impl BatchedTransformer for JsParameterCopyCoalescing {}

impl PlanBatch<Copy> for JsParameterCopyCoalescing {
    fn plan_state(&mut self) -> &mut PlanState<Copy> {
        &mut self.plans
    }

    fn submit(&mut self, plan: Copy) {
        batched_submit(self, plan);
    }

    /// `_apply_plan`: coalesce the copy, where the tree still holds its copy and its parameter.
    fn apply_plan(&mut self, tree: &mut JsTree, plan: Copy) {
        if !tree.is_attached(plan.assignment) || !tree.is_attached(plan.param) {
            return;
        }
        for &declarator in &plan.declarators {
            remove_declarator(tree, declarator);
        }
        let renamed = tree.add(Js::identifier(plan.name.clone()));
        tree.replace_in_parent(plan.param, renamed);
        drop_copy(tree, plan.assignment);
        self.mark_changed(tree);
    }
}

impl UnitTransformer<Js> for JsParameterCopyCoalescing {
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
        "JsParameterCopyCoalescing"
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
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
            let model = cache.with(|c| c.model(tree));
            if let Some(model) = fail_on(tree, model) {
                let copies = coalescible(tree, unit, &model.borrow());
                for copy in copies {
                    self.submit(copy);
                }
            }
        }
        tree.leave(1);
    }
}

impl BatchedUnitTransformer<Copy> for JsParameterCopyCoalescing {}

impl JsUnitTransformer for JsParameterCopyCoalescing {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}
