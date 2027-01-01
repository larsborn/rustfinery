//! A port of `refinery.lib.scripts.js.deobfuscation.iifeaccessor`: promote IIFE-bound function
//! accessors to plain function declarations.
//!
//! `var X = function () { var c1 = <literal>; return function (p) { ... }; }();` becomes
//! `function X(p) { var c1 = <literal>; ... }` where the returned function assigns no captured
//! variable and only reads through a captured list or object, and no list or object such a read
//! answers leaves the call (`closed_over_containers_stay_unchanged`).

use std::rc::Rc;

use crate::scripts::base::modelcache::Shared;
use crate::scripts::base::unitpass::{unit_visit, Due, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::{model_cache, ModelCache, SharedModel};
use crate::scripts::js::analysis::effects::EffectModel;
use crate::scripts::js::analysis::evaluation::walk_scope;
use crate::scripts::js::analysis::model::{
    container_reference_role, enclosing_member_access, enclosing_operator, hoists_its_functions, walk_receiver_scope, BindingId, ContainerRole,
};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::helpers::{
    batched_look_at_each, batched_looking, batched_submit, extract_identifier_params, fail_on, is_literal, references_receiver_this,
    BatchedTransformer, BatchedUnitTransformer, PlanBatch, PlanState,
};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::keys::{key_text, Names};
use crate::scripts::js::model::{object_sets_prototype, strip_parens, wraps_return, Js, JsTree};
use crate::scripts::js::strict::directive_prologue;
use crate::scripts::js::values::{function_source, name_where_nothing_names};

/// `_is_literal_initializer`.
fn is_literal_initializer(tree: &mut JsTree, node: Option<NodeId>) -> bool {
    let Some(node) = node else { return false };
    if !tree.enter(1) {
        return false;
    }
    let result = (|| {
        if is_literal(tree, node) {
            return true;
        }
        match tree.kind(node).clone() {
            Js::ArrayExpression { elements, .. } => elements.into_iter().all(|el| el.is_some() && is_literal_initializer(tree, el)),
            Js::ObjectExpression { properties, .. } => {
                for prop in properties {
                    let Js::Property { key, value, computed, .. } = *tree.kind(prop) else { return false };
                    if computed && key.is_none_or(|key| !is_literal(tree, key)) {
                        return false;
                    }
                    if value.is_none() || !is_literal_initializer(tree, value) {
                        return false;
                    }
                }
                true
            }
            _ => false,
        }
    })();
    tree.leave(1);
    result
}

/// `_Pattern`.
#[derive(Clone, Debug)]
pub struct Pattern {
    pub declaration: NodeId,
    pub name: String,
    pub closure_decls: Vec<NodeId>,
    pub inner_func: NodeId,
}

/// `_detect`.
fn detect(tree: &mut JsTree, declarator: NodeId, callee: NodeId) -> Option<Pattern> {
    let Js::VariableDeclarator { id: Some(id), .. } = *tree.kind(declarator) else { return None };
    let name = tree.kind(id).identifier_name()?.to_string();
    let declaration = tree.parent(declarator)?;
    let Js::VariableDeclaration { declarations, .. } = tree.kind(declaration) else { return None };
    if declarations.len() != 1 {
        return None;
    }
    let mut statement = declaration;
    if let Some(parent) = tree.parent(statement) {
        if matches!(tree.kind(parent), Js::ExportNamedDeclaration { .. }) {
            statement = parent;
        }
    }
    let holder = tree.parent(statement)?;
    if !hoists_its_functions(tree, holder) {
        return None;
    }
    if wraps_return(tree, callee) {
        return None;
    }
    if !tree.kind(callee).function_params().unwrap_or(&[]).is_empty() {
        return None;
    }
    let body = tree.kind(callee).function_body()?;
    let Js::BlockStatement { body: statements, .. } = tree.kind(body).clone() else { return None };
    if statements.is_empty() {
        return None;
    }
    let mut closure_decls = Vec::new();
    let mut inner_func = None;
    for stmt in statements {
        if inner_func.is_some() {
            return None;
        }
        match tree.kind(stmt).clone() {
            Js::VariableDeclaration { declarations, .. } => {
                for decl in declarations {
                    let Js::VariableDeclarator { id, init } = *tree.kind(decl) else { return None };
                    if !matches!(id.map(|i| tree.kind(i)), Some(Js::Identifier { .. })) {
                        return None;
                    }
                    if !is_literal_initializer(tree, init) {
                        return None;
                    }
                }
                closure_decls.push(stmt);
            }
            Js::ReturnStatement { argument } => {
                let ret_arg = strip_parens(tree, argument)?;
                if !matches!(tree.kind(ret_arg), Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. }) {
                    return None;
                }
                let body = tree.kind(ret_arg).function_body()?;
                if !matches!(tree.kind(body), Js::BlockStatement { .. }) {
                    return None;
                }
                inner_func = Some(ret_arg);
            }
            _ => return None,
        }
    }
    Some(Pattern { declaration, name, closure_decls, inner_func: inner_func? })
}

/// `_closure_names`.
fn closure_names(tree: &JsTree, closure_decls: &[NodeId]) -> Vec<String> {
    let mut names = Vec::new();
    for &decl in closure_decls {
        let Js::VariableDeclaration { declarations, .. } = tree.kind(decl) else { continue };
        for &d in declarations {
            if let Js::VariableDeclarator { id: Some(id), .. } = tree.kind(d) {
                if let Some(name) = tree.kind(*id).identifier_name() {
                    if !names.iter().any(|n| n == name) {
                        names.push(name.to_string());
                    }
                }
            }
        }
    }
    names
}

/// `_is_safe_to_promote`.
fn is_safe_to_promote(tree: &JsTree, inner: NodeId, closure_names: &[String]) -> bool {
    let named = |n: Option<NodeId>| -> bool {
        matches!(n.map(|n| tree.kind(n)), Some(Js::Identifier { name, .. }) if closure_names.contains(name))
    };
    let params = tree.kind(inner).function_params().unwrap_or(&[]);
    let Some(param_names) = extract_identifier_params(tree, params) else { return false };
    if param_names.iter().any(|p| closure_names.contains(p)) {
        return false;
    }
    let Some(body) = tree.kind(inner).function_body() else { return false };
    if !matches!(tree.kind(body), Js::BlockStatement { .. }) {
        return false;
    }
    let inner_name = match tree.kind(inner) {
        Js::FunctionExpression { id: Some(id), .. } => tree.kind(*id).identifier_name().map(str::to_string),
        _ => None,
    };
    if references_receiver_this(tree, body) {
        return false;
    }
    for node in walk_receiver_scope(tree, body) {
        if matches!(tree.kind(node), Js::Identifier { name, .. } if name == "arguments") {
            return false;
        }
    }
    if let Some(inner_name) = &inner_name {
        for node in walk_scope(tree, body, false) {
            if matches!(tree.kind(node), Js::Identifier { name, .. } if name == inner_name) {
                return false;
            }
        }
    }
    for node in tree.walk(body) {
        match tree.kind(node) {
            Js::AssignmentExpression { left, .. } if named(*left) => return false,
            Js::UpdateExpression { argument, .. } if named(*argument) => return false,
            Js::VariableDeclarator { id, .. } if named(*id) => return false,
            kind if kind.is_function() && node != inner => {
                if kind.function_params().unwrap_or(&[]).iter().any(|&p| named(Some(p))) {
                    return false;
                }
                if let Js::FunctionDeclaration { id, .. } = kind {
                    if named(*id) {
                        return false;
                    }
                }
            }
            _ => {}
        }
    }
    true
}

fn is_container(tree: &JsTree, node: NodeId) -> bool {
    matches!(tree.kind(node), Js::ArrayExpression { .. } | Js::ObjectExpression { .. })
}

/// `_containers`.
fn containers(tree: &JsTree, values: &[NodeId]) -> Vec<NodeId> {
    values.iter().copied().filter(|&v| is_container(tree, v)).collect()
}

/// `_held_values`.
fn held_values(tree: &JsTree, literal: NodeId) -> Vec<NodeId> {
    match tree.kind(literal) {
        Js::ArrayExpression { elements, .. } => elements.iter().flatten().copied().collect(),
        Js::ObjectExpression { properties, .. } => properties
            .iter()
            .filter_map(|&p| match tree.kind(p) {
                Js::Property { value: Some(value), .. } => Some(*value),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// `_containers_within`.
fn containers_within(tree: &mut JsTree, literal: NodeId, out: &mut Vec<NodeId>) {
    if !tree.enter(1) {
        return;
    }
    out.push(literal);
    let held = held_values(tree, literal);
    for held in containers(tree, &held) {
        containers_within(tree, held, out);
    }
    tree.leave(1);
}

/// `_values_read_under`.
fn values_read_under(tree: &JsTree, literal: NodeId, key: Option<&str>) -> Vec<NodeId> {
    let Some(key) = key else { return held_values(tree, literal) };
    match tree.kind(literal) {
        Js::ArrayExpression { elements, .. } => {
            if key.is_empty() || !key.bytes().all(|b| b.is_ascii_digit()) || (key.len() > 1 && key.starts_with('0')) {
                return Vec::new();
            }
            // Deviates where the key has more than 4300 digits: the reference raises (temp/bugs/scripting-djs.md).
            let Ok(index) = key.parse::<usize>() else { return Vec::new() };
            match elements.get(index) {
                Some(Some(element)) => vec![*element],
                _ => Vec::new(),
            }
        }
        Js::ObjectExpression { properties, .. } => properties
            .iter()
            .filter_map(|&p| match tree.kind(p) {
                Js::Property { value: Some(value), .. } => {
                    let text = key_text(tree, p);
                    if text.is_none() || text.as_deref() == Some(key) {
                        Some(*value)
                    } else {
                        None
                    }
                }
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// The models a look reads: the semantic model and, asked lazily, the effect model.
struct Models {
    cache: Shared<ModelCache>,
    model: SharedModel,
}

impl Models {
    fn effects(&self, tree: &mut JsTree) -> Option<Rc<EffectModel>> {
        let effects = self.cache.with(|c| c.effects(tree));
        fail_on(tree, effects)
    }

    fn immutable_container(&self, tree: &mut JsTree, binding: BindingId, inert: Option<&Names>) -> bool {
        match self.effects(tree) {
            Some(effects) => effects.binding_is_immutable_container(tree, binding, inert, None, false),
            None => false,
        }
    }
}

/// `_read_values_stay_in_the_call`.
fn read_values_stay_in_the_call(tree: &mut JsTree, models: &Models, binding: BindingId, held: &[NodeId]) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let result = (|| {
        let holds_containers = held.iter().any(|&c| !containers(tree, &held_values(tree, c)).is_empty());
        let references = {
            let model = models.model.borrow();
            if !model.arena[binding].dynamic_refs.is_empty() && holds_containers {
                return false;
            }
            model.references(tree, binding, None)
        };
        for reference in references {
            let role = container_reference_role(tree, reference);
            if role == ContainerRole::VerdictRead {
                continue;
            }
            if role == ContainerRole::MemberCall && !holds_containers {
                continue;
            }
            if role == ContainerRole::Escape {
                if !stored_where_it_is_only_read_through(tree, models, reference, held) {
                    return false;
                }
                continue;
            }
            if role != ContainerRole::MemberRead {
                return false;
            }
            let mut read = reference;
            let mut values: Vec<NodeId> = held.to_vec();
            while let Some(member) = enclosing_member_access(tree, read) {
                let key = key_text(tree, member);
                let mut next = Vec::new();
                for container in containers(tree, &values) {
                    next.extend(values_read_under(tree, container, key.as_deref()));
                }
                values = next;
                read = member;
            }
            let answered = containers(tree, &values);
            if answered.is_empty() {
                continue;
            }
            if container_reference_role(tree, read) == ContainerRole::VerdictRead {
                continue;
            }
            if !stored_where_it_is_only_read_through(tree, models, read, &answered) {
                return false;
            }
        }
        true
    })();
    tree.leave(1);
    result
}

/// `_stored_where_it_is_only_read_through`.
fn stored_where_it_is_only_read_through(tree: &mut JsTree, models: &Models, read: NodeId, answered: &[NodeId]) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let result = (|| {
        let declarator = enclosing_operator(tree, read)?;
        let Js::VariableDeclarator { id, init } = *tree.kind(declarator) else { return None };
        if strip_parens(tree, init) != Some(read) {
            return None;
        }
        let name = id.filter(|&i| matches!(tree.kind(i), Js::Identifier { .. }))?;
        let variable = {
            let model = models.model.borrow();
            let variable = model.binding_of(tree, name)?;
            let b = &model.arena[variable];
            if model.stores_elsewhere(tree, name) || b.declarations.len() != 1 || !b.writes.is_empty() {
                return None;
            }
            variable
        };
        Some(models.immutable_container(tree, variable, None) && read_values_stay_in_the_call(tree, models, variable, answered))
    })()
    .unwrap_or(false);
    tree.leave(1);
    result
}

/// `_closed_over_containers_stay_unchanged`.
fn closed_over_containers_stay_unchanged(tree: &mut JsTree, models: &Models, closure_decls: &[NodeId]) -> bool {
    for &statement in closure_decls {
        let declarations = match tree.kind(statement) {
            Js::VariableDeclaration { declarations, .. } => declarations.clone(),
            _ => Vec::new(),
        };
        for declarator in declarations {
            let Js::VariableDeclarator { id, init } = *tree.kind(declarator) else { return false };
            let Some(literal) = init.filter(|&l| is_container(tree, l)) else { continue };
            let Some(name) = id.filter(|&i| matches!(tree.kind(i), Js::Identifier { .. })) else { return false };
            let Some(binding) = models.model.borrow().declarator_store_binding(tree, name) else { return false };
            let nested = !containers(tree, &held_values(tree, literal)).is_empty();
            let empty = Names::new();
            let inert = if nested { None } else { Some(&empty) };
            if !models.immutable_container(tree, binding, inert) {
                return false;
            }
            if nested {
                let mut within = Vec::new();
                containers_within(tree, literal, &mut within);
                if within.iter().any(|&c| matches!(tree.kind(c), Js::ObjectExpression { .. }) && object_sets_prototype(tree, c)) {
                    return false;
                }
            }
            if !read_values_stay_in_the_call(tree, models, binding, &[literal]) {
                return false;
            }
        }
    }
    true
}

/// `_promotable`.
fn promotable(tree: &mut JsTree, declarator: NodeId, callee: NodeId, models: &Models) -> Option<Pattern> {
    let pattern = detect(tree, declarator, callee)?;
    let names = closure_names(tree, &pattern.closure_decls);
    if !is_safe_to_promote(tree, pattern.inner_func, &names) {
        return None;
    }
    if !closed_over_containers_stay_unchanged(tree, models, &pattern.closure_decls) {
        return None;
    }
    Some(pattern)
}

/// `JsIIFEAccessorPromoter`.
#[derive(Default)]
pub struct JsIIFEAccessorPromoter {
    state: TransformerState,
    units: UnitState<Js>,
    plans: PlanState<Pattern>,
}

impl JsIIFEAccessorPromoter {
    /// `_promote`: rewrite the accessor as a function declaration of the same kind, moving the
    /// closure's declarations behind the directive prologue of the inner function's body.
    fn promote(&mut self, tree: &mut JsTree, pattern: &Pattern) {
        let inner = pattern.inner_func;
        let Some(inner_body) = tree.kind(inner).function_body() else { return };
        let Js::BlockStatement { body: statements, .. } = tree.kind(inner_body).clone() else { return };
        let carried: Vec<NodeId> = statements.into_iter().map(|s| tree.clone_node(s)).collect();
        let prologue = directive_prologue(tree, Some(inner_body)).len();
        let mut new_body: Vec<NodeId> = carried[..prologue].to_vec();
        for &d in &pattern.closure_decls {
            new_body.push(tree.clone_node(d));
        }
        new_body.extend_from_slice(&carried[prologue..]);
        let params: Vec<NodeId> = tree.kind(inner).function_params().unwrap_or(&[]).to_vec();
        let params: Vec<NodeId> = params.into_iter().map(|p| tree.clone_node(p)).collect();
        let generator = tree.kind(inner).function_is_generator();
        let is_async = tree.kind(inner).function_is_async();
        let Ok(source_text) = function_source(tree, inner) else { return };
        let source_name = name_where_nothing_names(tree, inner);
        let id = tree.add(Js::identifier(pattern.name.clone()));
        let block = tree.add(Js::BlockStatement { body: new_body, terminated: true });
        let new_func = tree.add(Js::FunctionDeclaration {
            id: Some(id),
            params,
            body: Some(block),
            generator,
            is_async,
            source_text: Some(source_text),
            source_name: Some(source_name),
        });
        tree.replace_in_parent(pattern.declaration, new_func);
        self.mark_changed(tree);
    }
}

impl Transformer<Js> for JsIIFEAccessorPromoter {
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

impl BatchedTransformer for JsIIFEAccessorPromoter {}

impl PlanBatch<Pattern> for JsIIFEAccessorPromoter {
    fn plan_state(&mut self) -> &mut PlanState<Pattern> {
        &mut self.plans
    }

    fn submit(&mut self, plan: Pattern) {
        batched_submit(self, plan);
    }

    /// `_apply_plan`: promote the accessor of `plan`, where the tree still holds its declaration.
    fn apply_plan(&mut self, tree: &mut JsTree, plan: Pattern) {
        if tree.is_attached(plan.declaration) {
            self.promote(tree, &plan);
        }
    }
}

impl UnitTransformer<Js> for JsIIFEAccessorPromoter {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn pass_name(&self) -> &'static str {
        "JsIIFEAccessorPromoter"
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
        if matches!(tree.kind(program), Js::Script { .. }) {
            let cache = model_cache(&mut self.state, tree, program);
            for declarator in self.code_of(tree, unit) {
                if tree.failed() {
                    break;
                }
                let Js::VariableDeclarator { init, .. } = *tree.kind(declarator) else { continue };
                let Some(init) = strip_parens(tree, init) else { continue };
                let Js::CallExpression { callee, arguments, .. } = tree.kind(init) else { continue };
                if !arguments.is_empty() {
                    continue;
                }
                let Some(callee) = strip_parens(tree, *callee) else { continue };
                if !matches!(tree.kind(callee), Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. }) {
                    continue;
                }
                // `cache.model` is read for every candidate, as the reference does.
                let model = cache.with(|c| c.model(tree));
                let Some(model) = fail_on(tree, model) else { break };
                let models = Models { cache: cache.clone(), model: model.clone() };
                // `reading_the_code_below(callee, ...)`: the read path noted, then the read.
                model.borrow().noting_the_code_below(tree, callee);
                let pattern = promotable(tree, declarator, callee, &models);
                if let Some(pattern) = pattern {
                    self.submit(pattern);
                }
            }
        }
        tree.leave(1);
    }
}

impl BatchedUnitTransformer<Pattern> for JsIIFEAccessorPromoter {}

impl JsUnitTransformer for JsIIFEAccessorPromoter {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}
