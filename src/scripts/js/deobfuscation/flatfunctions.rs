//! A port of `refinery.lib.scripts.js.deobfuscation.flatfunctions`: undo function flattening.
//!
//! The obfuscation moves the body of a function into a flat function at the top of the program
//! and leaves the function a wrapper that calls the flat function with its arguments and with an
//! object whose members stand for every name the body read, wrote or called. The pass reads the
//! wrapper, the object and the flat function together, writes every access through the object as
//! the access on the name its member stands for ([`super::nameproxy`]), and puts the body back
//! into the wrapper. It also undoes forwarders (`function F() { return G(...arguments); }`) and
//! forwarders to a function kept in an array (`T[k].apply(this, [T, arguments])`).

use std::collections::HashSet;
use std::rc::Rc;

use crate::scripts::base::modelcache::Shared;
use crate::scripts::base::unitpass::{unit_visit, Due, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::{model_cache, ModelCache, SharedModel};
use crate::scripts::js::analysis::dominance::DominanceModel;
use crate::scripts::js::analysis::model::{
    aliases_arguments, arguments_name_their_function, crosses_dynamic_scope, enclosing_operator, is_direct_eval_call,
    observes_arguments_aliasing, references_new_target, walk_receiver_scope, BindingId, ScopeId, SemanticModel,
};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::helpers::{
    batched_look_at_each, batched_looking, batched_submit, fail_on, references_receiver_this, BatchedTransformer, BatchedUnitTransformer,
    PlanBatch, PlanState,
};
use crate::scripts::js::deobfuscation::nameproxy::NameProxy;
use crate::scripts::js::deobfuscation::parameters::{parameter_list, unpacking_moves_into_parameters, ParameterList};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::model::{static_property_key, strip_parens, Js, JsTree, PropertyKind, VarKind};
use crate::scripts::js::numbers::exact_integer;
use crate::scripts::js::strict::{declares_use_strict, directive_prologue, strict_mode_at};

/// The model cache of a look with the semantic model it serves; the derived models are asked
/// lazily, as the reference reads them off the cache.
pub(crate) struct Models {
    pub cache: Shared<ModelCache>,
    pub model: SharedModel,
}

impl Models {
    pub(crate) fn new(tree: &mut JsTree, cache: Shared<ModelCache>) -> Option<Models> {
        let model = cache.with(|c| c.model(tree));
        let model = fail_on(tree, model)?;
        Some(Models { cache, model })
    }

    pub(crate) fn effects(&self, tree: &mut JsTree) -> Option<Rc<crate::scripts::js::analysis::effects::EffectModel>> {
        let effects = self.cache.with(|c| c.effects(tree));
        fail_on(tree, effects)
    }

    pub(crate) fn dominance(&self, tree: &mut JsTree) -> Option<Rc<DominanceModel>> {
        let dominance = self.cache.with(|c| c.dominance(tree));
        fail_on(tree, dominance)
    }

    /// `cache.dominance.binding_established_before(binding, reference)`.
    pub(crate) fn established_before(&self, tree: &mut JsTree, binding: Option<BindingId>, reference: NodeId) -> bool {
        match self.dominance(tree) {
            Some(dominance) => dominance.binding_established_before(tree, binding, reference),
            None => false,
        }
    }

    /// `cache.trust_at(anchor).chain(value_type)`.
    pub(crate) fn trusted_chain(&self, tree: &mut JsTree, anchor: NodeId, value_type: &str) -> bool {
        let trust = self.cache.with(|c| c.trust_at(tree, anchor));
        match fail_on(tree, trust) {
            Some(trust) => trust.chain(tree, value_type),
            None => false,
        }
    }

    /// `cache.effects.is_side_effect_free(node, None, call_established=cache.call_established,
    /// discarded=True, reads_may_throw=True, read_established=cache.read_established,
    /// coercions_may_write=True)`.
    pub(crate) fn discardable(&self, tree: &mut JsTree, node: NodeId) -> bool {
        let effects = self.cache.with(|c| c.effects(tree));
        let Some(effects) = fail_on(tree, effects) else { return false };
        let cache = self.cache.clone();
        let mut call_established = |tree: &mut JsTree, call: NodeId| {
            let answer = cache.with(|c| c.call_established(tree, call));
            fail_on(tree, answer).unwrap_or(false)
        };
        let cache = self.cache.clone();
        let mut read_established = |tree: &mut JsTree, node: NodeId| {
            let answer = cache.with(|c| c.read_established(tree, node));
            fail_on(tree, answer).unwrap_or(false)
        };
        effects.is_side_effect_free(tree, node, None, None, Some(&mut call_established), true, true, Some(&mut read_established), true)
    }
}

/// `_Held`: a function a name holds as its one value, the statement at the top of the program
/// holding it, and the name.
#[derive(Clone, Debug)]
struct Held {
    function: NodeId,
    holder: NodeId,
    name: String,
}

/// `_Flattened`: a wrapper read with its flat function.
#[derive(Clone, Debug)]
pub struct Flattened {
    wrapper: NodeId,
    flat: NodeId,
    flat_holder: NodeId,
    flat_name: String,
    call: NodeId,
    declaration: NodeId,
    literal: NodeId,
    object_first: bool,
    pattern: NodeId,
    parameter: NodeId,
    pair: Option<NodeId>,
    source: Option<NodeId>,
    statements: Vec<NodeId>,
    wrapper_scope: ScopeId,
    nested: bool,
    removed: Vec<BindingId>,
}

/// `_Restoration` and its kinds: `_Forwarded`, `_Merge`, `_Nest` (the two `_Plan`s) and
/// `_TableForwarded`.
#[derive(Clone, Debug)]
pub enum Restoration {
    Forwarded { forwarder: NodeId, target: NodeId, target_holder: NodeId, parameters: ParameterList },
    Merge { reading: Box<Flattened>, substitutions: Vec<(NodeId, NodeId)>, parameters: ParameterList },
    Nest { reading: Box<Flattened>, substitutions: Vec<(NodeId, NodeId)> },
    TableForwarded { forwarder: NodeId, element: NodeId, target: NodeId, parameters: ParameterList, directive: Option<NodeId> },
}

impl Restoration {
    pub fn wrapper(&self) -> NodeId {
        match self {
            Restoration::Forwarded { forwarder, .. } | Restoration::TableForwarded { forwarder, .. } => *forwarder,
            Restoration::Merge { reading, .. } | Restoration::Nest { reading, .. } => reading.wrapper,
        }
    }

    pub fn holder(&self) -> NodeId {
        match self {
            Restoration::Forwarded { target_holder, .. } => *target_holder,
            Restoration::TableForwarded { element, .. } => *element,
            Restoration::Merge { reading, .. } | Restoration::Nest { reading, .. } => reading.flat_holder,
        }
    }

    fn apply(&self, tree: &mut JsTree) {
        match self {
            Restoration::Forwarded { forwarder, target, parameters, .. } => {
                let body = tree.kind(*forwarder).function_body().expect("the forwarder has a body");
                let moved = tree.kind(*target).function_body().expect("the target has a body");
                let params = parameters.build(tree);
                tree.set_child_list(*forwarder, "params", params);
                let statements = block_body(tree, moved);
                tree.set_child_list(body, "body", statements);
            }
            Restoration::Merge { reading, substitutions, parameters } => {
                for &(member, stand_in) in substitutions {
                    tree.replace_in_parent(member, stand_in);
                }
                let body = tree.kind(reading.wrapper).function_body().expect("the wrapper has a body");
                let params = parameters.build(tree);
                tree.set_child_list(reading.wrapper, "params", params);
                tree.set_child_list(body, "body", reading.statements.clone());
            }
            Restoration::Nest { reading, substitutions } => {
                for &(member, stand_in) in substitutions {
                    tree.replace_in_parent(member, stand_in);
                }
                let body = tree.kind(reading.wrapper).function_body().expect("the wrapper has a body");
                let call = reading.call;
                let kept = match tree.kind(call) {
                    Js::CallExpression { arguments, .. } => arguments[if reading.object_first { 1 } else { 0 }],
                    _ => unreachable!("the call is a call"),
                };
                tree.set_child_list(call, "arguments", vec![kept]);
                let mut flat = reading.flat;
                match reading.pair {
                    Some(pair) => tree.set_sparse_list(pair, "elements", vec![Some(reading.pattern)]),
                    None => tree.set_child_list(flat, "params", vec![reading.pattern]),
                }
                tree.remove_from_parent(reading.declaration);
                if let Js::FunctionExpression { params, body, is_async, .. } = tree.kind(flat).clone() {
                    let id = tree.add(Js::identifier(reading.flat_name.clone()));
                    flat = tree.add(Js::FunctionDeclaration {
                        id: Some(id),
                        params,
                        body,
                        generator: false,
                        is_async,
                        source_text: None,
                        source_name: None,
                    });
                }
                let mut statements = vec![flat];
                statements.extend(block_body(tree, body));
                tree.set_child_list(body, "body", statements);
            }
            Restoration::TableForwarded { forwarder, target, parameters, directive, .. } => {
                let body = tree.kind(*forwarder).function_body().expect("the forwarder has a body");
                let moved = tree.kind(*target).function_body().expect("the target has a body");
                let mut statements = directive_prologue(tree, Some(body));
                if let Some(directive) = directive {
                    statements.push(tree.clone_node(*directive));
                }
                statements.extend(block_body(tree, moved));
                let params = parameters.build(tree);
                tree.set_child_list(*forwarder, "params", params);
                tree.set_child_list(body, "body", statements);
                tree.set_child_list(*target, "params", Vec::new());
                tree.set_child_list(moved, "body", Vec::new());
            }
        }
    }
}

/// The statements of a block (`block.body`).
fn block_body(tree: &JsTree, block: NodeId) -> Vec<NodeId> {
    match tree.kind(block) {
        Js::BlockStatement { body, .. } => body.clone(),
        _ => Vec::new(),
    }
}

/// `_ancestry`.
fn ancestry(tree: &JsTree, node: NodeId) -> Vec<NodeId> {
    let mut out = Vec::new();
    let mut cursor = Some(node);
    while let Some(n) = cursor {
        out.push(n);
        cursor = tree.parent(n);
    }
    out
}

/// `_apart`: the plans to make in one pass: each in turn, unless its wrapper or its flat function
/// holds one of a plan taken before it or lies inside one.
fn apart(tree: &JsTree, plans: Vec<Restoration>) -> Vec<Restoration> {
    let mut taken = Vec::new();
    let mut ends: HashSet<NodeId> = HashSet::new();
    let mut around: HashSet<NodeId> = HashSet::new();
    for plan in plans {
        let own = [plan.wrapper(), plan.holder()];
        if own.iter().any(|end| around.contains(end)) {
            continue;
        }
        if own.iter().any(|&end| ancestry(tree, end).iter().any(|above| ends.contains(above))) {
            continue;
        }
        for &end in &own {
            ends.insert(end);
            around.extend(ancestry(tree, end));
        }
        taken.push(plan);
    }
    taken
}

/// `_stored_function`: the function expression `binding` holds as its one value where a statement
/// `name = function …;` stores it, the one write of the name, and nothing reads its own name.
fn stored_function(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> Option<Held> {
    let function = model.singular_value(tree, Some(binding))?;
    let Js::FunctionExpression { id, .. } = tree.kind(function) else { return None };
    let id = *id;
    let store = enclosing_operator(tree, function)?;
    let Js::AssignmentExpression { left, operator, right } = tree.kind(store) else { return None };
    if operator != "=" || strip_parens(tree, *right) != Some(function) {
        return None;
    }
    let target = strip_parens(tree, *left)?;
    let Js::Identifier { name, .. } = tree.kind(target) else { return None };
    if model.arena[binding].writes != [target] {
        return None;
    }
    let holder = tree.parent(store)?;
    if !matches!(tree.kind(holder), Js::ExpressionStatement { .. }) {
        return None;
    }
    if let Some(id) = id {
        let own = model.binding_of(tree, id)?;
        if !model.references(tree, own, None).is_empty() || !model.arena[own].dynamic_refs.is_empty() {
            return None;
        }
    }
    Some(Held { function, holder, name: name.clone() })
}

/// `_moving_function`: the function `binding` names, where its body may move into `wrapper` and
/// `callee` is the only way to it.
fn moving_function(tree: &mut JsTree, models: &Models, binding: Option<BindingId>, callee: NodeId, wrapper: NodeId, root: NodeId) -> Option<Held> {
    let model_rc = models.model.clone();
    let model = model_rc.borrow();
    let binding = binding?;
    let b = &model.arena[binding];
    if b.declarations.len() != 1 {
        return None;
    }
    let name = b.declarations[0];
    let declared = tree.parent(name);
    let held = match declared.map(|d| (d, tree.kind(d))) {
        Some((declared, Js::FunctionDeclaration { id, .. })) if *id == Some(name) => {
            if !b.writes.is_empty() {
                return None;
            }
            Held { function: declared, holder: declared, name: tree.kind(name).identifier_name().unwrap_or_default().to_string() }
        }
        _ => {
            let held = stored_function(tree, &model, binding)?;
            if !models.established_before(tree, Some(binding), callee) {
                return None;
            }
            held
        }
    };
    let function = held.function;
    let (generator, is_async, body) = match tree.kind(function) {
        Js::FunctionDeclaration { generator, is_async, body, .. } | Js::FunctionExpression { generator, is_async, body, .. } => {
            (*generator, *is_async, *body)
        }
        _ => return None,
    };
    let wrapper_body = tree.kind(wrapper).function_body();
    if tree.parent(held.holder) != Some(root) || generator || is_async != tree.kind(wrapper).function_is_async() || body.is_none() || wrapper_body.is_none()
    {
        return None;
    }
    let b = &model.arena[binding];
    if b.reads != [callee]
        || !b.dynamic_refs.is_empty()
        || b.exported
        || model.reflection_can_reach(tree, binding)
        || model.reached_from_outside(tree, binding)
    {
        return None;
    }
    if strict_mode_at(tree, body.unwrap()) != strict_mode_at(tree, wrapper_body.unwrap()) {
        return None;
    }
    for node in tree.walk(function) {
        if is_direct_eval_call(tree, node) || matches!(tree.kind(node), Js::WithStatement { .. }) {
            return None;
        }
    }
    Some(held)
}

/// `_wrapper_scope_holds`: whether a body moved into `wrapper` finds its names where the text says.
fn wrapper_scope_holds(tree: &JsTree, wrapper: NodeId, wrapper_scope: ScopeId, model: &SemanticModel, reframed: bool) -> bool {
    if crosses_dynamic_scope(&model.arena, Some(wrapper_scope)) {
        return false;
    }
    if model.direct_eval_declares_below(tree, wrapper, model.root_scope) {
        return false;
    }
    !reframed || !model.spells_caller(tree)
}

/// `_names_land`: whether every name the function `moving` reads and does not declare, but `own`
/// and the read `skipped`, finds from inside the wrapper the binding it finds where it stands;
/// none spells `barred`.
fn names_land(
    tree: &JsTree,
    moving: NodeId,
    wrapper_scope: ScopeId,
    model: &SemanticModel,
    removed: &[BindingId],
    own: Option<BindingId>,
    skipped: Option<NodeId>,
    barred: Option<&str>,
) -> bool {
    for node in tree.walk(moving) {
        let Js::Identifier { name, .. } = tree.kind(node) else { continue };
        if Some(node) == skipped || !model.is_reference(tree, node) {
            continue;
        }
        let found = model.resolve(tree, node);
        if let Some(f) = found {
            if Some(f) == own || model.arena[f].declared_within(tree, &model.arena, moving) {
                continue;
            }
        }
        if Some(name.as_str()) == barred {
            return false;
        }
        if model.lookup(tree, name, Some(wrapper_scope), false, removed) != found {
            return false;
        }
    }
    true
}

/// `_read`: the wrapper read with its flat function, or `None` where it is not one.
fn read(tree: &mut JsTree, wrapper: NodeId, root: NodeId, models: &Models) -> Option<Flattened> {
    let model_rc = models.model.clone();
    let model = model_rc.borrow();
    let shape = (|| {
        let t: &JsTree = tree;
        let (params, body) = match t.kind(wrapper) {
            Js::FunctionDeclaration { params, body, generator: false, .. } | Js::FunctionExpression { params, body, generator: false, .. } => {
                (params.clone(), (*body)?)
            }
            _ => return None,
        };
        if params.len() != 1 {
            return None;
        }
        let Js::RestElement { argument: Some(rest_name) } = *t.kind(params[0]) else { return None };
        if !matches!(t.kind(rest_name), Js::Identifier { .. }) {
            return None;
        }
        let statements = block_body(t, body);
        if statements.len() != 2 {
            return None;
        }
        let declaration = statements[0];
        let Js::VariableDeclaration { declarations, kind: VarKind::Var } = t.kind(declaration) else { return None };
        if declarations.len() != 1 {
            return None;
        }
        let Js::VariableDeclarator { id: Some(object_name), init: Some(literal) } = *t.kind(declarations[0]) else { return None };
        if !matches!(t.kind(object_name), Js::Identifier { .. }) || !matches!(t.kind(literal), Js::ObjectExpression { .. }) {
            return None;
        }
        let Js::ReturnStatement { argument: Some(call) } = *t.kind(statements[1]) else { return None };
        let Js::CallExpression { callee: Some(callee), arguments, optional: false, .. } = t.kind(call) else { return None };
        if !matches!(t.kind(*callee), Js::Identifier { .. }) || arguments.len() != 2 {
            return None;
        }
        Some((rest_name, declaration, object_name, literal, call, *callee, arguments[0], arguments[1]))
    })();
    let (rest_name, declaration, object_name, literal, call, callee, first, second) = shape?;
    let t: &JsTree = tree;
    if !matches!(t.kind(first), Js::Identifier { .. }) || !matches!(t.kind(second), Js::Identifier { .. }) {
        return None;
    }
    let rest_binding = model.binding_of(t, rest_name)?;
    let object_binding = model.binding_of(t, object_name)?;
    let object_first = if model.resolve(t, first) == Some(rest_binding) && model.resolve(t, second) == Some(object_binding) {
        false
    } else if model.resolve(t, first) == Some(object_binding) && model.resolve(t, second) == Some(rest_binding) {
        true
    } else {
        return None;
    };
    let (passed_object, passed_rest) = if object_first { (first, second) } else { (second, first) };
    if model.references(t, rest_binding, None) != [passed_rest]
        || model.references(t, object_binding, None) != [passed_object]
        || model.arena[rest_binding].declarations != [rest_name]
        || model.arena[object_binding].declarations != [object_name]
    {
        return None;
    }
    let resolved = model.resolve(t, callee);
    drop(model);
    let held = moving_function(tree, models, resolved, callee, wrapper, root)?;
    let model = model_rc.borrow();
    let t: &JsTree = tree;
    let flat = held.function;
    let flat_body = t.kind(flat).function_body()?;
    let mut flat_statements = block_body(t, flat_body);
    let flat_params: Vec<NodeId> = t.kind(flat).function_params().unwrap_or(&[]).to_vec();
    let mut pair = None;
    let mut source = None;
    let (parameter, pattern) = if !flat_params.is_empty() {
        if flat_params.len() != 2 {
            return None;
        }
        if object_first {
            (Some(flat_params[0]), Some(flat_params[1]))
        } else {
            (Some(flat_params[1]), Some(flat_params[0]))
        }
    } else {
        let prologue = directive_prologue(t, Some(flat_body)).len();
        let rest_of_body: Vec<NodeId> = flat_statements.get(prologue..).map(|s| s.to_vec()).unwrap_or_default();
        let unpacking = *rest_of_body.first()?;
        let Js::VariableDeclaration { declarations, kind: VarKind::Var } = t.kind(unpacking) else { return None };
        if declarations.len() != 1 {
            return None;
        }
        let Js::VariableDeclarator { id: Some(p), init: Some(s) } = *t.kind(declarations[0]) else { return None };
        let Js::ArrayPattern { elements, .. } = t.kind(p) else { return None };
        if !matches!(t.kind(s), Js::Identifier { name, .. } if name == "arguments") || elements.len() != 2 {
            return None;
        }
        pair = Some(p);
        source = Some(s);
        flat_statements = rest_of_body[1..].to_vec();
        if object_first {
            (elements[0], elements[1])
        } else {
            (elements[1], elements[0])
        }
    };
    let pattern = pattern.filter(|&p| matches!(t.kind(p), Js::ArrayPattern { .. }))?;
    let parameter = parameter.filter(|&p| matches!(t.kind(p), Js::Identifier { .. }))?;
    let wrapper_scope = model.function_scope(t, wrapper)?;
    let nested = t.kind(flat).function_is_async();
    let mut removed = vec![object_binding];
    if !nested {
        removed.push(rest_binding);
        if let Some(&own_arguments) = model.arena[wrapper_scope].bindings.get("arguments") {
            removed.push(own_arguments);
        }
    }
    Some(Flattened {
        wrapper,
        flat,
        flat_holder: held.holder,
        flat_name: held.name,
        call,
        declaration,
        literal,
        object_first,
        pattern,
        parameter,
        pair,
        source,
        statements: flat_statements,
        wrapper_scope,
        nested,
        removed,
    })
}

/// `_lands`: whether the name `name`, written in place of the access `member`, means what the
/// identifier `accessor` in the member of the object means.
fn lands(tree: &JsTree, name: &str, accessor: NodeId, member: NodeId, reading: &Flattened, model: &SemanticModel) -> bool {
    let landed = model.lookup(tree, name, model.scope_of(member), false, &[]);
    if let Some(landed) = landed {
        if model.arena[landed].declared_within(tree, &model.arena, reading.flat) {
            return false;
        }
    }
    if reading.nested && name == reading.flat_name {
        return false;
    }
    let found = model.lookup(tree, name, Some(reading.wrapper_scope), false, &reading.removed);
    found == model.resolve(tree, accessor)
}

/// `_call_order_holds`.
fn call_order_holds(tree: &mut JsTree, accessor: NodeId, call: NodeId, models: &Models) -> bool {
    let target = {
        let model = models.model.borrow();
        model.resolve(tree, accessor).filter(|&t| model.arena[t].dynamic_refs.is_empty())
    };
    if let Some(target) = target {
        if models.established_before(tree, Some(target), call) {
            return true;
        }
    }
    let arguments = match tree.kind(call) {
        Js::CallExpression { arguments, .. } => arguments.clone(),
        _ => Vec::new(),
    };
    arguments.into_iter().all(|argument| models.discardable(tree, argument))
}

/// `_plan`: the edit that puts the flat function of `wrapper` back into it.
fn plan(tree: &mut JsTree, wrapper: NodeId, root: NodeId, models: &Models) -> Option<Restoration> {
    let reading = read(tree, wrapper, root, models)?;
    let model_rc = models.model.clone();
    let mut model = model_rc.borrow();
    let flat = reading.flat;
    let t: &JsTree = tree;
    let proxy = NameProxy::read(t, reading.literal, &model)?;
    if !reading.nested && (references_receiver_this(t, flat) || references_new_target(t, flat)) {
        return None;
    }
    for node in walk_receiver_scope(t, flat) {
        if matches!(t.kind(node), Js::Identifier { name, .. } if name == "arguments") && Some(node) != reading.source && model.is_reference(t, node) {
            return None;
        }
    }
    let own_name = match t.kind(flat) {
        Js::FunctionDeclaration { id: Some(id), .. } | Js::FunctionExpression { id: Some(id), .. } => {
            t.kind(*id).identifier_name().unwrap_or_default().to_string()
        }
        _ => reading.flat_name.clone(),
    };
    let reframed = !reading.nested || own_name != reading.flat_name;
    if !wrapper_scope_holds(t, wrapper, reading.wrapper_scope, &model, reframed) {
        return None;
    }
    let parameter = model.binding_of(t, reading.parameter)?;
    if model.arena[parameter].declarations != [reading.parameter] {
        return None;
    }
    let barred = if reading.nested { Some(reading.flat_name.as_str()) } else { None };
    if !names_land(t, flat, reading.wrapper_scope, &model, &reading.removed, Some(parameter), reading.source, barred) {
        return None;
    }
    let mut substitutions = Vec::new();
    for reference in model.references(tree, parameter, None) {
        let member = tree.parent(reference)?;
        if !matches!(tree.kind(member), Js::MemberExpression { object: Some(o), .. } if *o == reference) {
            return None;
        }
        if !reading.object_first && tree.is_descendant_of(member, reading.pattern) {
            return None;
        }
        let stand_in = proxy.stand_in(tree, member)?;
        if stand_in.receiver {
            return None;
        }
        if let Some(late) = stand_in.late {
            // The effect model may be built here, which borrows the model mutably.
            drop(model);
            let holds = call_order_holds(tree, stand_in.names[0].1, late, models);
            model = model_rc.borrow();
            if !holds {
                return None;
            }
        }
        let t: &JsTree = tree;
        for &(written, accessor) in &stand_in.names {
            let name = t.kind(written).identifier_name().unwrap_or_default().to_string();
            if !lands(t, &name, accessor, member, &reading, &model) {
                return None;
            }
        }
        substitutions.push((member, stand_in.node));
    }
    drop(model);
    finish_plan(tree, wrapper, models, reading, parameter, substitutions)
}


/// The end of `_plan`: a nest, or a merge with the parameter list it takes.
fn finish_plan(
    tree: &mut JsTree,
    wrapper: NodeId,
    models: &Models,
    reading: Flattened,
    parameter: BindingId,
    substitutions: Vec<(NodeId, NodeId)>,
) -> Option<Restoration> {
    if reading.nested {
        return Some(Restoration::Nest { reading: Box::new(reading), substitutions });
    }
    let model_rc = models.model.clone();
    let model = model_rc.borrow();
    if reading.pair.is_some() && !unpacking_moves_into_parameters(tree, &model, reading.pattern, reading.flat, &[parameter]) {
        return None;
    }
    let t: &JsTree = tree;
    let length = if model.reached_only_by_shown_calls(t, wrapper, false) { None } else { Some(0) };
    let elements = match t.kind(reading.pattern) {
        Js::ArrayPattern { elements, .. } => elements.clone(),
        _ => return None,
    };
    let parameters = parameter_list(t, &elements, wrapper, length)?;
    Some(Restoration::Merge { reading: Box::new(reading), substitutions, parameters })
}

/// `_forwarded`: the edit that puts the parameters and the body of `G` back into the forwarder
/// `wrapper`, `function F() { return G(...arguments); }`.
fn forwarded(tree: &mut JsTree, wrapper: NodeId, root: NodeId, models: &Models) -> Option<Restoration> {
    let shape = (|| {
        let t: &JsTree = tree;
        let Js::FunctionDeclaration { params, body: Some(body), generator: false, is_async: false, .. } = t.kind(wrapper) else { return None };
        if t.parent(wrapper) != Some(root) || !params.is_empty() {
            return None;
        }
        let statements = block_body(t, *body);
        let prologue = directive_prologue(t, Some(*body)).len();
        let statements = statements.get(prologue..).unwrap_or(&[]);
        if statements.len() != 1 {
            return None;
        }
        let Js::ReturnStatement { argument: Some(call) } = *t.kind(statements[0]) else { return None };
        let Js::CallExpression { callee: Some(callee), arguments, optional: false, .. } = t.kind(call) else { return None };
        if !matches!(t.kind(*callee), Js::Identifier { .. }) || arguments.len() != 1 {
            return None;
        }
        let Js::SpreadElement { argument: Some(source) } = *t.kind(arguments[0]) else { return None };
        if !matches!(t.kind(source), Js::Identifier { name, .. } if name == "arguments") {
            return None;
        }
        Some((call, *callee, source))
    })();
    let (call, callee, source) = shape?;
    let (wrapper_scope, own_arguments, resolved) = {
        let model = models.model.borrow();
        let wrapper_scope = model.function_scope(tree, wrapper)?;
        let own_arguments = *model.arena[wrapper_scope].bindings.get("arguments")?;
        if model.resolve(tree, source) != Some(own_arguments) {
            return None;
        }
        (wrapper_scope, own_arguments, model.resolve(tree, callee))
    };
    if !models.trusted_chain(tree, call, "list") {
        return None;
    }
    let held = moving_function(tree, models, resolved, callee, wrapper, root)?;
    let target = held.function;
    tree.kind(target).function_body()?;
    if references_receiver_this(tree, target) {
        return None;
    }
    let model = models.model.borrow();
    let parameters = forwarded_parameters(tree, wrapper, wrapper_scope, own_arguments, target, &model)?;
    Some(Restoration::Forwarded { forwarder: wrapper, target, target_holder: held.holder, parameters })
}

/// `_forwarded_parameters`: the parameters a forwarder `wrapper` takes from `target`.
fn forwarded_parameters(
    tree: &JsTree,
    wrapper: NodeId,
    wrapper_scope: ScopeId,
    own_arguments: BindingId,
    target: NodeId,
    model: &SemanticModel,
) -> Option<ParameterList> {
    let target_body = tree.kind(target).function_body().expect("the target has a body");
    if references_new_target(tree, target) || arguments_name_their_function(tree, target) {
        return None;
    }
    if !wrapper_scope_holds(tree, wrapper, wrapper_scope, model, true) {
        return None;
    }
    if !names_land(tree, target, wrapper_scope, model, &[own_arguments], None, None, None) {
        return None;
    }
    let target_params: Vec<NodeId> = tree.kind(target).function_params().unwrap_or(&[]).to_vec();
    let as_elements: Vec<Option<NodeId>> = target_params.iter().map(|&p| Some(p)).collect();
    let parameters = if model.reached_only_by_shown_calls(tree, wrapper, false) {
        ParameterList { head: target_params.clone(), tail: Vec::new() }
    } else {
        parameter_list(tree, &as_elements, target, Some(0))?
    };
    let strict = strict_mode_at(tree, target_body);
    let before = aliases_arguments(tree, &as_elements, strict);
    let after = parameters.aliases_arguments(tree, strict);
    if before != after && observes_arguments_aliasing(tree, target) {
        return None;
    }
    Some(parameters)
}

/// `_table_forwarding`: for a forwarder `function F() { return T[k].apply(this, [T, arguments]); }`,
/// the call, the read of the element, the binding of `T` and the index `k`.
fn table_forwarding(tree: &JsTree, wrapper: NodeId, model: &SemanticModel) -> Option<(NodeId, NodeId, BindingId, usize)> {
    let (params, body) = match tree.kind(wrapper) {
        Js::FunctionDeclaration { params, body, generator: false, is_async: false, .. }
        | Js::FunctionExpression { params, body, generator: false, is_async: false, .. } => (params, (*body)?),
        _ => return None,
    };
    if !params.is_empty() {
        return None;
    }
    let statements = block_body(tree, body);
    let prologue = directive_prologue(tree, Some(body)).len();
    let statements = statements.get(prologue..).unwrap_or(&[]);
    if statements.len() != 1 {
        return None;
    }
    let Js::ReturnStatement { argument: Some(call) } = *tree.kind(statements[0]) else { return None };
    let Js::CallExpression { callee: Some(method), arguments, optional: false, .. } = tree.kind(call) else { return None };
    let Js::MemberExpression { object: Some(element), optional: false, .. } = *tree.kind(*method) else { return None };
    if static_property_key(tree, *method).as_deref() != Some("apply") {
        return None;
    }
    let Js::MemberExpression { object: Some(table), property: Some(index), computed: true, optional: false } = *tree.kind(element) else {
        return None;
    };
    let Js::NumericLiteral { value, .. } = *tree.kind(index) else { return None };
    if !matches!(tree.kind(table), Js::Identifier { .. }) || arguments.len() != 2 || !matches!(tree.kind(arguments[0]), Js::ThisExpression {}) {
        return None;
    }
    let Js::ArrayExpression { elements, .. } = tree.kind(arguments[1]) else { return None };
    if elements.len() != 2 {
        return None;
    }
    let (Some(again), Some(source)) = (elements[0], elements[1]) else { return None };
    if !matches!(tree.kind(again), Js::Identifier { .. }) || !matches!(tree.kind(source), Js::Identifier { name, .. } if name == "arguments") {
        return None;
    }
    let k = exact_integer(value)?;
    if k < 0.into() {
        return None;
    }
    let k: usize = k.try_into().unwrap_or(usize::MAX);
    let binding = model.resolve(tree, table)?;
    if model.resolve(tree, again) != Some(binding) {
        return None;
    }
    let scope = model.function_scope(tree, wrapper)?;
    if model.resolve(tree, source) != model.arena[scope].bindings.get("arguments").copied() {
        return None;
    }
    Some((call, element, binding, k))
}

/// `_forwarding_element`: for an array element that is a function forwarding its second argument
/// to a function it declares, the declaration of `G`, the element's `use strict` directive where
/// it has one, and the unpacking of the arguments.
fn forwarding_element(tree: &JsTree, element: Option<NodeId>, model: &SemanticModel) -> Option<(NodeId, Option<NodeId>, NodeId)> {
    let element = element?;
    let Js::FunctionExpression { id: element_id, params, body: Some(body), generator: false, is_async: false, .. } = tree.kind(element) else {
        return None;
    };
    if !params.is_empty() {
        return None;
    }
    let (element_id, body) = (*element_id, *body);
    let prologue = directive_prologue(tree, Some(body));
    let strict = declares_use_strict(tree, Some(body));
    if prologue.len() != strict as usize {
        return None;
    }
    let statements = block_body(tree, body);
    let statements = &statements[prologue.len()..];
    if statements.len() != 3 {
        return None;
    }
    let (unpacking, target, forward) = (statements[0], statements[1], statements[2]);
    let Js::VariableDeclaration { declarations, kind: VarKind::Var } = tree.kind(unpacking) else { return None };
    if declarations.len() != 1 {
        return None;
    }
    let Js::VariableDeclarator { id: Some(pattern), init } = *tree.kind(declarations[0]) else { return None };
    let Js::ArrayPattern { elements, .. } = tree.kind(pattern) else { return None };
    if elements.len() != 2 {
        return None;
    }
    let (Some(table), Some(args)) = (elements[0], elements[1]) else { return None };
    if !matches!(tree.kind(table), Js::Identifier { .. }) || !matches!(tree.kind(args), Js::Identifier { .. }) {
        return None;
    }
    let source = init?;
    if !matches!(tree.kind(source), Js::Identifier { name, .. } if name == "arguments") {
        return None;
    }
    let Js::FunctionDeclaration { id: Some(target_id), body: Some(_), generator: false, is_async: false, .. } = *tree.kind(target) else {
        return None;
    };
    let Js::ReturnStatement { argument: Some(call) } = *tree.kind(forward) else { return None };
    let Js::CallExpression { callee: Some(method), arguments, optional: false, .. } = tree.kind(call) else { return None };
    let Js::MemberExpression { object: Some(callee), optional: false, .. } = *tree.kind(*method) else { return None };
    if static_property_key(tree, *method).as_deref() != Some("apply")
        || !matches!(tree.kind(callee), Js::Identifier { .. })
        || arguments.len() != 2
        || !matches!(tree.kind(arguments[0]), Js::ThisExpression {})
        || !matches!(tree.kind(arguments[1]), Js::Identifier { .. })
    {
        return None;
    }
    let handed = arguments[1];
    let scope = model.function_scope(tree, element)?;
    if model.resolve(tree, source) != model.arena[scope].bindings.get("arguments").copied() {
        return None;
    }
    let unread = model.binding_of(tree, table)?;
    let passed = model.binding_of(tree, args)?;
    let declared = model.binding_of(tree, target_id)?;
    if !model.references(tree, unread, None).is_empty() || model.references(tree, passed, None) != [handed] {
        return None;
    }
    if model.references(tree, declared, None) != [callee] || !model.arena[declared].dynamic_refs.is_empty() {
        return None;
    }
    if let Some(id) = element_id {
        let own = model.binding_of(tree, id)?;
        if !model.references(tree, own, None).is_empty() {
            return None;
        }
    }
    Some((target, if strict { Some(prologue[0]) } else { None }, unpacking))
}

/// `_is_a_method`.
fn is_a_method(tree: &JsTree, function: NodeId) -> bool {
    match tree.parent(function).map(|owner| tree.kind(owner)) {
        Some(Js::MethodDefinition { .. }) => true,
        Some(Js::Property { method, kind, .. }) => *method || *kind != PropertyKind::Init,
        _ => false,
    }
}

/// `_forwarded_through_a_table`.
fn forwarded_through_a_table(tree: &mut JsTree, wrapper: NodeId, models: &Models) -> Option<Restoration> {
    let model_rc = models.model.clone();
    let model = model_rc.borrow();
    let t: &JsTree = tree;
    let (_, read, table, k) = table_forwarding(t, wrapper, &model)?;
    if is_a_method(t, wrapper) {
        return None;
    }
    let b = &model.arena[table];
    if b.declarations.len() != 1
        || !b.writes.is_empty()
        || !b.dynamic_refs.is_empty()
        || b.exported
        || model.reflection_can_reach(t, table)
        || model.reached_from_outside(t, table)
    {
        return None;
    }
    let array = model.declared_value(t, Some(table))?;
    let Js::ArrayExpression { elements: array_elements, .. } = t.kind(array) else { return None };
    let array_elements = array_elements.clone();
    if k >= array_elements.len() {
        return None;
    }
    let mut elements = Vec::new();
    for &element in &array_elements {
        elements.push(forwarding_element(t, element, &model)?);
    }
    let mut readers: Vec<usize> = Vec::new();
    for reference in model.references(t, table, None) {
        let mut holder = t.parent(reference);
        while let Some(h) = holder {
            if t.kind(h).is_function() {
                break;
            }
            holder = t.parent(h);
        }
        let other = holder.and_then(|h| table_forwarding(t, h, &model));
        let Some(other) = other else { return None };
        if other.2 != table {
            return None;
        }
        if matches!(t.kind(other.1), Js::MemberExpression { object: Some(o), .. } if *o == reference) {
            readers.push(other.3);
        }
    }
    if readers.iter().filter(|&&r| r == k).count() != 1 {
        return None;
    }
    drop(model);
    if !models.established_before(tree, Some(table), read) {
        return None;
    }
    let (target, directive, unpacking) = elements[k];
    if !models.model.borrow().intrinsic_dispatch_trusted(tree) {
        return None;
    }
    if !models.trusted_chain(tree, unpacking, "list") {
        return None;
    }
    let model = model_rc.borrow();
    let t: &JsTree = tree;
    for node in t.walk(target) {
        if is_direct_eval_call(t, node) || matches!(t.kind(node), Js::WithStatement { .. }) {
            return None;
        }
    }
    let body = t.kind(wrapper).function_body().expect("the forwarder has a body");
    let target_body = t.kind(target).function_body().expect("the target has a body");
    let target_is_strict = strict_mode_at(t, target_body);
    let wrapper_is_strict = strict_mode_at(t, body);
    if wrapper_is_strict && !target_is_strict {
        return None;
    }
    let mut moved_directive = None;
    if target_is_strict && !wrapper_is_strict {
        if directive.is_none() || references_receiver_this(t, target) {
            return None;
        }
        moved_directive = directive;
    }
    let wrapper_scope = model.function_scope(t, wrapper)?;
    let own_arguments = *model.arena[wrapper_scope].bindings.get("arguments")?;
    let parameters = forwarded_parameters(t, wrapper, wrapper_scope, own_arguments, target, &model)?;
    let says_use_strict = moved_directive.is_some() || declares_use_strict(t, Some(body));
    let plain = parameters.tail.is_empty() && parameters.head.iter().all(|&p| matches!(t.kind(p), Js::Identifier { .. }));
    if says_use_strict && !plain {
        return None;
    }
    let element = array_elements[k].expect("the element was read");
    Some(Restoration::TableForwarded { forwarder: wrapper, element, target, parameters, directive: moved_directive })
}

/// `_may_forward`: whether the code of `function` has the shape of a wrapper or forwarder the
/// pass reads, read off its own code.
fn may_forward(tree: &JsTree, function: NodeId) -> bool {
    let Some(body) = tree.kind(function).function_body() else { return false };
    if tree.kind(function).function_is_generator() {
        return false;
    }
    let all = block_body(tree, body);
    let prologue = directive_prologue(tree, Some(body)).len();
    let statements = all.get(prologue..).unwrap_or(&[]);
    let Some(&last) = statements.last() else { return false };
    let Js::ReturnStatement { argument } = *tree.kind(last) else { return false };
    let Some(call) = strip_parens(tree, argument) else { return false };
    let Js::CallExpression { callee, arguments, .. } = tree.kind(call) else { return false };
    let callee = strip_parens(tree, *callee);
    let is_identifier = |n: Option<NodeId>| matches!(n.map(|n| tree.kind(n)), Some(Js::Identifier { .. }));
    let params = tree.kind(function).function_params().unwrap_or(&[]);
    if statements.len() == 2 {
        return params.len() == 1
            && matches!(tree.kind(params[0]), Js::RestElement { .. })
            && matches!(tree.kind(statements[0]), Js::VariableDeclaration { .. })
            && is_identifier(callee)
            && arguments.len() == 2
            && arguments.iter().all(|&a| is_identifier(Some(a)));
    }
    if statements.len() != 1 || !params.is_empty() {
        return false;
    }
    if arguments.len() == 1 {
        return is_identifier(callee) && spreads_arguments(tree, Some(arguments[0]));
    }
    if arguments.len() != 2 || !matches!(tree.kind(arguments[0]), Js::ThisExpression {}) {
        return false;
    }
    let Some(callee) = callee else { return false };
    let Js::MemberExpression { object, .. } = *tree.kind(callee) else { return false };
    if static_property_key(tree, callee).as_deref() != Some("apply") {
        return false;
    }
    let Some(element) = strip_parens(tree, object) else { return false };
    let Js::MemberExpression { property, .. } = *tree.kind(element) else { return false };
    if !matches!(property.map(|p| tree.kind(p)), Some(Js::NumericLiteral { .. })) {
        return false;
    }
    let Js::ArrayExpression { elements, .. } = tree.kind(arguments[1]) else { return false };
    elements.len() == 2 && is_identifier(elements[0]) && names_arguments(tree, elements[1])
}

/// `_spreads_arguments`.
fn spreads_arguments(tree: &JsTree, node: Option<NodeId>) -> bool {
    matches!(node.map(|n| tree.kind(n)), Some(Js::SpreadElement { argument })  if names_arguments(tree, *argument))
}

/// `_names_arguments`.
fn names_arguments(tree: &JsTree, node: Option<NodeId>) -> bool {
    matches!(node.map(|n| tree.kind(n)), Some(Js::Identifier { name, .. }) if name == "arguments")
}

/// `_restoration`: a merge with its flat function (`_plan`), a forwarder taking its flat function
/// (`_forwarded`), or one taking the function an element of an array declares
/// (`_forwarded_through_a_table`), or `None`.
fn restoration(tree: &mut JsTree, function: NodeId, root: NodeId, models: &Models) -> Option<Restoration> {
    if let Some(plan) = plan(tree, function, root, models) {
        return Some(plan);
    }
    if tree.failed() {
        return None;
    }
    if let Some(plan) = forwarded(tree, function, root, models) {
        return Some(plan);
    }
    if tree.failed() {
        return None;
    }
    forwarded_through_a_table(tree, function, models)
}

/// `JsFunctionUnflattening`: put the body of a flattened function back into its wrapper.
#[derive(Default)]
pub struct JsFunctionUnflattening {
    state: TransformerState,
    units: UnitState<Js>,
    plans: PlanState<Restoration>,
    root: Option<NodeId>,
}

impl Transformer<Js> for JsFunctionUnflattening {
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

impl BatchedTransformer for JsFunctionUnflattening {}

impl PlanBatch<Restoration> for JsFunctionUnflattening {
    fn plan_state(&mut self) -> &mut PlanState<Restoration> {
        &mut self.plans
    }

    fn submit(&mut self, plan: Restoration) {
        batched_submit(self, plan);
    }

    /// `_apply_plans`: apply the restorations that keep apart from each other, and remove the
    /// statements at the top that held the flat functions they moved.
    fn apply_plans(&mut self, tree: &mut JsTree) {
        let plans = std::mem::take(&mut self.plans.plans);
        let taken = apart(tree, plans);
        let Some(root) = self.root else { return };
        if taken.is_empty() {
            return;
        }
        for plan in &taken {
            plan.apply(tree);
        }
        let moved: HashSet<NodeId> = taken.iter().map(|p| p.holder()).collect();
        let body: Vec<NodeId> = block_list(tree, root).into_iter().filter(|s| !moved.contains(s)).collect();
        tree.set_child_list(root, "body", body);
        self.mark_changed(tree);
    }

    fn apply_plan(&mut self, _tree: &mut JsTree, _plan: Restoration) {
        unreachable!("JsFunctionUnflattening applies its plans together")
    }
}

/// `root.body` of the script.
fn block_list(tree: &JsTree, root: NodeId) -> Vec<NodeId> {
    match tree.kind(root) {
        Js::Script { body, .. } => body.clone(),
        _ => Vec::new(),
    }
}

/// `looks_at = (JsFunctionDeclaration, JsFunctionExpression)`.
fn declaration_or_expression(kind: &Js) -> bool {
    matches!(kind, Js::FunctionDeclaration { .. } | Js::FunctionExpression { .. })
}

impl UnitTransformer<Js> for JsFunctionUnflattening {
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
        Some(declaration_or_expression)
    }

    fn pass_name(&self) -> &'static str {
        "JsFunctionUnflattening"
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
        if matches!(tree.kind(program), Js::Script { .. }) && declaration_or_expression(tree.kind(unit)) && may_forward(tree, unit) {
            self.root = Some(program);
            let cache = model_cache(&mut self.state, tree, program);
            if let Some(models) = Models::new(tree, cache) {
                // `reading_the_whole_program(...)`: the read path noted, then the read, with no
                // borrow of the model held (the effect model may be built inside).
                models.model.borrow().noting_the_whole_program();
                let plan = restoration(tree, unit, program, &models);
                if let Some(plan) = plan {
                    self.submit(plan);
                }
            }
        }
        tree.leave(1);
    }
}

impl BatchedUnitTransformer<Restoration> for JsFunctionUnflattening {}

impl JsUnitTransformer for JsFunctionUnflattening {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}
