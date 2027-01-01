//! A port of `refinery.lib.scripts.js.deobfuscation.unpassed`: put back the declarations an
//! obfuscation moved into the parameter list of a function.
//!
//! `function parse(source, decode) { if (!decode) { decode = function (n) { ... }; } ... }` becomes
//! `function parse(source) { function decode(n) { ... } ... }` where no call passes `decode`.

use std::collections::HashSet;

use indexmap::IndexMap;

use crate::scripts::base::unitpass::{unit_visit, Due, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::model_cache;
use crate::scripts::js::analysis::evaluation::walk_scope;
use crate::scripts::js::analysis::model::{arguments_aliasing_changes, pattern_identifiers, strict_at, BindingId, SemanticModel};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::flatfunctions::Models;
use crate::scripts::js::deobfuscation::helpers::{
    batched_look_at_each, batched_looking, batched_submit, is_literal, BatchedTransformer, BatchedUnitTransformer, PlanBatch, PlanState,
};
use crate::scripts::js::deobfuscation::parameters::is_function_kind;
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::model::{sole_statement, Js, JsTree, PropertyKind, VarKind};
use crate::scripts::js::strict::directive_prologue;
use crate::scripts::js::values::function_source;

/// `_made_of_literals`.
fn made_of_literals(tree: &mut JsTree, node: Option<NodeId>) -> bool {
    let Some(n) = node else { return primitive_literal(tree, None) };
    if !tree.enter(1) {
        return false;
    }
    let result = match tree.kind(n).clone() {
        Js::ArrayExpression { elements, .. } => elements.into_iter().all(|e| made_of_literals(tree, e)),
        Js::ObjectExpression { properties, .. } => properties.into_iter().all(|prop| match *tree.kind(prop) {
            Js::Property { value, computed: false, method: false, kind: PropertyKind::Init, .. } => made_of_literals(tree, value),
            _ => false,
        }),
        Js::ConditionalExpression { test, consequent, alternate } => {
            [test, consequent, alternate].into_iter().all(|part| made_of_literals(tree, part))
        }
        Js::LogicalExpression { left, right, .. } => made_of_literals(tree, left) && made_of_literals(tree, right),
        Js::UnaryExpression { operator, operand, .. } if operator == "!" || operator == "void" => made_of_literals(tree, operand),
        _ => primitive_literal(tree, node),
    };
    tree.leave(1);
    result
}

/// `_primitive_literal`.
fn primitive_literal(tree: &mut JsTree, node: Option<NodeId>) -> bool {
    let Some(n) = node else { return false };
    if matches!(tree.kind(n), Js::BigIntLiteral { .. }) {
        return false;
    }
    if !tree.enter(1) {
        return false;
    }
    let result = match tree.kind(n).clone() {
        Js::UnaryExpression { operator, operand, .. } if matches!(operator.as_str(), "-" | "+" | "~") => primitive_literal(tree, operand),
        Js::BinaryExpression { left, operator, right } => {
            if operator == "in" || operator == "instanceof" {
                false
            } else {
                primitive_literal(tree, left) && primitive_literal(tree, right)
            }
        }
        _ => is_literal(tree, n),
    };
    tree.leave(1);
    result
}

/// `_Store`: a statement `if (!p) { p = function () {...}; }`, the read of `p` it tests, and the
/// function.
#[derive(Clone, Debug)]
pub struct Store {
    pub statement: NodeId,
    pub test: NodeId,
    pub function: NodeId,
}

/// `_Local`: a parameter no call passes, by its name, with its default and the store of the
/// function it holds where it holds one.
#[derive(Clone, Debug)]
pub struct Local {
    pub name: String,
    pub default: Option<NodeId>,
    pub store: Option<Store>,
}

impl Local {
    /// `declaration`: the declaration the parameter becomes, made of the nodes of the tree when
    /// the edit is made.
    fn declaration(&self, tree: &mut JsTree) -> Option<NodeId> {
        if let Some(store) = &self.store {
            let function = store.function;
            let Js::FunctionExpression { params, body, generator, is_async, .. } = tree.kind(function).clone() else { return None };
            let source_text = function_source(tree, function).ok()?;
            let id = tree.add(Js::identifier(self.name.clone()));
            return Some(tree.add(Js::FunctionDeclaration {
                id: Some(id),
                params,
                body,
                generator,
                is_async,
                source_text: Some(source_text),
                source_name: None,
            }));
        }
        let id = tree.add(Js::identifier(self.name.clone()));
        let declarator = tree.add(Js::VariableDeclarator { id: Some(id), init: self.default });
        Some(tree.add(Js::VariableDeclaration { declarations: vec![declarator], kind: VarKind::Var }))
    }
}

/// `_function_store`.
fn function_store(tree: &JsTree, statement: NodeId, read: NodeId, binding: BindingId, model: &SemanticModel) -> Option<Store> {
    if model.resolve(tree, read) != Some(binding) {
        return None;
    }
    let Js::IfStatement { consequent, .. } = *tree.kind(statement) else { return None };
    let body = sole_statement(tree, consequent)?;
    let Js::ExpressionStatement { expression: Some(store), .. } = *tree.kind(body) else { return None };
    let Js::AssignmentExpression { left: Some(target), operator, right: Some(function) } = tree.kind(store) else { return None };
    if operator != "=" || !matches!(tree.kind(*target), Js::Identifier { .. }) {
        return None;
    }
    if !matches!(tree.kind(*function), Js::FunctionExpression { id: None, .. }) || model.writes_of(binding) != [*target] {
        return None;
    }
    Some(Store { statement, test: read, function: *function })
}

/// `_tested_names`.
fn tested_names(tree: &JsTree, statements: &[NodeId]) -> IndexMap<String, Vec<(NodeId, NodeId)>> {
    let mut tested: IndexMap<String, Vec<(NodeId, NodeId)>> = IndexMap::new();
    for &statement in statements {
        let Js::IfStatement { test: Some(test), alternate: None, .. } = *tree.kind(statement) else { continue };
        let Js::UnaryExpression { operator, operand: Some(read), .. } = tree.kind(test) else { continue };
        if operator != "!" {
            continue;
        }
        if let Js::Identifier { name, .. } = tree.kind(*read) {
            tested.entry(name.clone()).or_default().push((statement, *read));
        }
    }
    tested
}

/// `_names_declared_in_the_body`.
fn names_declared_in_the_body(tree: &JsTree, function: NodeId) -> HashSet<String> {
    let mut declared = HashSet::new();
    let Some(body) = tree.kind(function).function_body() else { return declared };
    let add = |declared: &mut HashSet<String>, ids: Vec<NodeId>| {
        for identifier in ids {
            if let Some(name) = tree.kind(identifier).identifier_name() {
                declared.insert(name.to_string());
            }
        }
    };
    for node in walk_scope(tree, body, false) {
        match tree.kind(node) {
            Js::FunctionDeclaration { id: Some(id), .. } | Js::ClassDeclaration { id: Some(id), .. } => {
                if let Some(name) = tree.kind(*id).identifier_name() {
                    declared.insert(name.to_string());
                }
            }
            Js::VariableDeclarator { id, .. } => add(&mut declared, pattern_identifiers(tree, *id)),
            Js::CatchClause { param, .. } => add(&mut declared, pattern_identifiers(tree, *param)),
            _ => {}
        }
    }
    declared
}

/// `_locals`: the parameters that end the list of `function` and become declarations of its body,
/// last first, or `None` where none does.
fn locals(tree: &mut JsTree, function: NodeId, models: &Models) -> Option<Vec<Local>> {
    let body = tree.kind(function).function_body()?;
    let Js::BlockStatement { body: all, .. } = tree.kind(body).clone() else { return None };
    let prologue = directive_prologue(tree, Some(body)).len();
    let statements = all.get(prologue..).unwrap_or(&[]).to_vec();
    let tested = tested_names(tree, &statements);
    let params: Vec<NodeId> = tree.kind(function).function_params().unwrap_or(&[]).to_vec();
    if !params.iter().any(|&p| matches!(tree.kind(p), Js::Identifier { name, .. } if tested.contains_key(name))) {
        return None;
    }
    let model_rc = models.model.clone();
    if !model_rc.borrow().reached_only_by_shown_calls(tree, function, true) {
        return None;
    }
    let declared = {
        let model = model_rc.borrow();
        let t: &JsTree = tree;
        model.reading_the_code_below(t, function, || names_declared_in_the_body(t, function))
    };
    let mut found: Vec<Local> = Vec::new();
    for &parameter in params.iter().rev() {
        let mut default = None;
        let mut name = Some(parameter);
        if let Js::AssignmentPattern { left, right } = *tree.kind(parameter) {
            name = left;
            default = right;
            if !made_of_literals(tree, default) {
                break;
            }
        }
        let Some(name) = name else { break };
        let Js::Identifier { name: spelled, .. } = tree.kind(name).clone() else { break };
        if declared.contains(&spelled) {
            break;
        }
        let (binding, stored, reads) = {
            let model = model_rc.borrow();
            let t: &JsTree = tree;
            let Some(binding) = model.binding_of(t, name) else { break };
            if !model.parameter_never_passed(t, binding, true) || model.reflection_can_reach(t, binding) || !model.references(t, binding, Some(body)).is_empty()
            {
                break;
            }
            let mut stored = None;
            if default.is_none() {
                for &(statement, read) in tested.get(&spelled).map(|v| v.as_slice()).unwrap_or(&[]) {
                    if let Some(store) = function_store(t, statement, read, binding, &model) {
                        stored = Some(store);
                        break;
                    }
                }
            }
            let reads: Vec<NodeId> = match &stored {
                Some(store) => model.reads_of(binding).into_iter().filter(|&r| r != store.test).collect(),
                None => Vec::new(),
            };
            (binding, stored, reads)
        };
        let _ = binding;
        if let Some(store) = &stored {
            let mut holds = true;
            for read in reads {
                let Some(dominance) = models.dominance(tree) else { return None };
                if !dominance.runs_before(tree, store.statement, read) {
                    holds = false;
                    break;
                }
            }
            if !holds {
                break;
            }
        }
        found.push(Local { name: spelled, default, store: stored });
    }
    if !found.iter().any(|local| local.store.is_some()) {
        return None;
    }
    let kept: Vec<Option<NodeId>> = params[..params.len() - found.len()].iter().map(|&p| Some(p)).collect();
    if kept.is_empty() {
        return Some(found);
    }
    let all_params: Vec<Option<NodeId>> = params.iter().map(|&p| Some(p)).collect();
    let model = model_rc.borrow();
    let t: &JsTree = tree;
    let strict = strict_at(t, body);
    if model.reading_the_code_below(t, function, || arguments_aliasing_changes(t, function, &all_params, &kept, strict)) {
        return None;
    }
    Some(found)
}

/// `_Unpassed`.
#[derive(Clone, Debug)]
pub struct Unpassed {
    pub function: NodeId,
    pub found: Vec<Local>,
}

/// `JsUnpassedParameters`.
#[derive(Default)]
pub struct JsUnpassedParameters {
    state: TransformerState,
    units: UnitState<Js>,
    plans: PlanState<Unpassed>,
}

impl Transformer<Js> for JsUnpassedParameters {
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

impl BatchedTransformer for JsUnpassedParameters {}

impl PlanBatch<Unpassed> for JsUnpassedParameters {
    fn plan_state(&mut self) -> &mut PlanState<Unpassed> {
        &mut self.plans
    }

    fn submit(&mut self, plan: Unpassed) {
        batched_submit(self, plan);
    }

    /// `_apply_plan`.
    fn apply_plan(&mut self, tree: &mut JsTree, plan: Unpassed) {
        let function = plan.function;
        let Some(body) = tree.kind(function).function_body() else { return };
        if !tree.is_attached(function) || !matches!(tree.kind(body), Js::BlockStatement { .. }) {
            return;
        }
        let params: Vec<NodeId> = tree.kind(function).function_params().unwrap_or(&[]).to_vec();
        tree.set_child_list(function, "params", params[..params.len() - plan.found.len()].to_vec());
        let mut statements = match tree.kind(body) {
            Js::BlockStatement { body, .. } => body.clone(),
            _ => return,
        };
        let prologue = directive_prologue(tree, Some(body)).len();
        let mut placed = Vec::new();
        for local in plan.found.iter().rev() {
            if local.store.is_none() {
                let Some(declaration) = local.declaration(tree) else { return };
                placed.push(declaration);
            }
        }
        for local in &plan.found {
            if let Some(store) = &local.store {
                let Some(declaration) = local.declaration(tree) else { return };
                let index = statements.iter().position(|&s| s == store.statement).expect("the store stands in the body");
                statements[index] = declaration;
            }
        }
        statements.splice(prologue..prologue, placed);
        tree.set_child_list(body, "body", statements);
        self.mark_changed(tree);
    }
}

impl UnitTransformer<Js> for JsUnpassedParameters {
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
        "JsUnpassedParameters"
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
        if matches!(tree.kind(program), Js::Script { .. })
            && tree.kind(unit).is_function()
            && !tree.kind(unit).function_params().unwrap_or(&[]).is_empty()
        {
            let cache = model_cache(&mut self.state, tree, program);
            // `_locals` reads `cache.model` only once the body tests a parameter; the cache is
            // handed over and the model asked there.
            if let Some(found) = locals_with_cache(tree, unit, cache) {
                self.submit(Unpassed { function: unit, found });
            }
        }
        tree.leave(1);
    }
}

/// `_locals(function, cache)` with the model asked lazily, as the reference does.
fn locals_with_cache(tree: &mut JsTree, function: NodeId, cache: crate::scripts::base::modelcache::Shared<crate::scripts::js::analysis::cache::ModelCache>) -> Option<Vec<Local>> {
    let body = tree.kind(function).function_body()?;
    let Js::BlockStatement { body: all, .. } = tree.kind(body) else { return None };
    let prologue = directive_prologue(tree, Some(body)).len();
    let statements = all.get(prologue..).unwrap_or(&[]).to_vec();
    let tested = tested_names(tree, &statements);
    let params = tree.kind(function).function_params().unwrap_or(&[]);
    if !params.iter().any(|&p| matches!(tree.kind(p), Js::Identifier { name, .. } if tested.contains_key(name))) {
        return None;
    }
    let models = Models::new(tree, cache)?;
    locals(tree, function, &models)
}

impl BatchedUnitTransformer<Unpassed> for JsUnpassedParameters {}

impl JsUnitTransformer for JsUnpassedParameters {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}
