//! Activations, the wrappers of a shared machine, the argument stores of a wrapper's run, and the
//! declarations of what a scope object holds (Python lines 4178-5205).

use std::collections::HashMap;
use std::ops::{Index, IndexMut};

use indexmap::{IndexMap, IndexSet};

use super::*;
use crate::scripts::js::analysis::evaluation::evaluated_later;
use crate::scripts::js::analysis::model::{is_direct_eval_call, is_invocation_target, is_member_write_target, is_simple_assignment_target, references_own_arguments};
use crate::scripts::js::deobfuscation::helpers::{
    access_key, fresh_name, is_reference, is_valid_identifier, make_undefined_expression, sanitize_inlined_body, substitute_use_position, var_declaration,
};
use crate::scripts::js::deobfuscation::parameters::parameter_list;
use crate::scripts::js::model::{is_anonymous_definition, stands_in_a_with_body, VarKind};
use crate::scripts::js::strict::directive_prologue;

/// Index of an activation in [`Activations`]; identity (`is`) of the reference.
pub(crate) type ActId = usize;

/// The activation of the main run.
pub(crate) const MAIN_ACTIVATION: ActId = 0;

/// `_Activation`: a run of the generator that the recovery turns into the body of one function.
#[derive(Clone, Debug)]
pub(crate) struct Activation {
    pub function: Option<NodeId>,
    pub namespaces: IndexMap<String, NodeId>,
    pub inherited: IndexSet<String>,
    pub props: IndexSet<String>,
    pub routing: Slots,
}

impl Activation {
    /// `holds`.
    pub(crate) fn holds(&self, name: &str) -> bool {
        self.namespaces.contains_key(name) || self.inherited.contains(name) || self.props.contains(name)
    }
}

/// The activations of one recovery; the main one first.
pub(crate) struct Activations(Vec<Activation>);

impl Activations {
    pub(crate) fn new(main: Activation) -> Activations {
        Activations(vec![main])
    }

    fn push(&mut self, activation: Activation) -> ActId {
        self.0.push(activation);
        self.0.len() - 1
    }
}

impl Index<ActId> for Activations {
    type Output = Activation;

    fn index(&self, index: ActId) -> &Activation {
        &self.0[index]
    }
}

impl IndexMut<ActId> for Activations {
    fn index_mut(&mut self, index: ActId) -> &mut Activation {
        &mut self.0[index]
    }
}

/// `_creating_activation`: the activation of the run that creates the wrapper `node`.
fn creating_activation(tree: &JsTree, node: NodeId, by_node: &IndexMap<NodeId, ActId>) -> ActId {
    let mut cursor = node;
    while let Some(parent) = tree.parent(cursor) {
        if let Js::FunctionExpression { body: Some(body), .. } = tree.kind(parent) {
            if *body == cursor {
                if let Some(&activation) = by_node.get(&parent) {
                    return activation;
                }
            }
        }
        cursor = parent;
    }
    MAIN_ACTIVATION
}

/// `_wrapper_activation`: the activation of the run a wrapper's call starts.
fn wrapper_activation(tree: &JsTree, node: NodeId, scope_arg: NodeId, creator: ActId, activations: &mut Activations, matched: &MachineMatch) -> Option<ActId> {
    if let Js::Identifier { name, .. } = tree.kind(scope_arg) {
        if Some(name) == matched.scope_param_name.as_ref() {
            return if bound_on_the_way_to(tree, scope_arg, name) { None } else { Some(creator) };
        }
    }
    if !matches!(tree.kind(scope_arg), Js::ObjectExpression { .. }) {
        return None;
    }
    let properties = scope_object_properties(tree, scope_arg)?;
    let mut activation = Activation { function: Some(node), namespaces: IndexMap::new(), inherited: IndexSet::new(), props: IndexSet::new(), routing: Slots::new() };
    for (key, value) in properties {
        if matches!(tree.kind(value), Js::ObjectExpression { .. }) && is_inert(tree, Some(value)) && !reads_a_name(tree, value) {
            activation.namespaces.insert(key, value);
        } else if matches!(tree.kind(value), Js::Identifier { name, .. } if *name == key)
            && activations[creator].holds(&key)
            && !bound_on_the_way_to(tree, value, &key)
        {
            activation.inherited.insert(key);
        } else {
            return None;
        }
    }
    Some(activations.push(activation))
}

/// `_reads_a_name`.
fn reads_a_name(tree: &JsTree, node: NodeId) -> bool {
    tree.walk(node).into_iter().any(|part| matches!(tree.kind(part), Js::Identifier { .. }) && is_reference(tree, part))
}

/// `_bound_on_the_way_to`.
fn bound_on_the_way_to(tree: &JsTree, node: NodeId, name: &str) -> bool {
    let mut cursor = node;
    while let Some(parent) = tree.parent(cursor) {
        for (child, bound) in scoped_children(tree, parent) {
            if child == cursor {
                if bound.contains(name) {
                    return true;
                }
                break;
            }
        }
        cursor = parent;
    }
    false
}

/// `entries.get(id(cursor)) == initial_state`: a list of floats and tuples compared with `==`.
fn same_entry(a: &[SmValue], b: &[SmValue]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| match (x, y) {
            (SmValue::Number(x), SmValue::Number(y)) => x == y,
            (SmValue::Array(x), SmValue::Array(y)) => x.len() == y.len() && x.iter().zip(y.iter()).all(|(p, q)| p == q),
            _ => false,
        })
}

/// `_resolve_shared_wrappers`: resolve every wrapper of the shared generator in the recovered
/// statements; the activations of the resolved wrappers, each once, or `None`.
pub(crate) fn resolve_shared_wrappers(
    tree: &mut JsTree,
    stmts: &[NodeId],
    machine: &StateMachine,
    matched: &MachineMatch,
    activations: &mut Activations,
    main_order: &RunOrder,
    absent: Absent,
) -> Option<Vec<ActId>> {
    let gen_names = matched.machine_names.clone();
    let mut named: Names = gen_names.iter().cloned().collect();
    if let Some(runtime) = &matched.runtime_name {
        named.insert(runtime.clone());
    }
    let mut by_node: IndexMap<NodeId, ActId> = IndexMap::new();
    let mut orders: HashMap<NodeId, RunOrder> = HashMap::new();
    let mut entries: HashMap<NodeId, Vec<SmValue>> = HashMap::new();
    loop {
        let mut resolved_any = false;
        let reads_of_the_machine: std::collections::HashSet<NodeId> = references_to(tree, stmts, &named).into_iter().collect();
        let nodes: Vec<NodeId> = walk_all(tree, stmts);
        for node in nodes {
            if tree.failed() {
                return None;
            }
            if !matches!(tree.kind(node), Js::FunctionExpression { .. }) || by_node.contains_key(&node) {
                continue;
            }
            let Some(wrapper_info) = matched.design.wrapper(tree, node, matched) else { continue };
            if !matches!(tree.kind(node), Js::FunctionExpression { body: Some(_), .. }) {
                continue;
            }
            if !wrapper_info.machine_reads.iter().all(|read| reads_of_the_machine.contains(read)) {
                continue;
            }
            if reenters(tree, node, &wrapper_info.initial_state, &entries) {
                return None;
            }
            let creator = creating_activation(tree, node, &by_node);
            let activation = wrapper_activation(tree, node, wrapper_info.scope_arg, creator, activations, matched)?;
            if activation != creator {
                let (namespaces, inherited) = (activations[activation].namespaces.clone(), activations[activation].inherited.clone());
                let creator_routing = activations[creator].routing.clone();
                activations[activation].routing =
                    initial_slots(tree, &machine.routing, matched.scope_param_name.as_deref(), &namespaces, &inherited, &creator_routing, absent);
            }
            let mut synthetic = MachineMatch::new(
                matched.machine,
                gen_names.clone(),
                matched.design,
                matched.state_var_names.clone(),
                wrapper_info.initial_state.clone(),
                matched.end_state,
                matched.loop_sum,
                matched.switch_stmt,
                matched.switch_label.clone(),
                matched.scope_param_name.clone(),
                matched.arg_var_name.clone(),
                matched.flag.clone(),
                None,
                0,
                0,
            );
            synthetic.with_redirect_var = matched.with_redirect_var.clone();
            synthetic.scope_default_props = matched.scope_default_props.clone();
            synthetic.namespaces = matched.namespaces.clone();
            synthetic.namespace_homes = matched.namespace_homes.clone();
            synthetic.runtime_name = matched.runtime_name.clone();
            synthetic.calls = matched.calls.clone();
            let routing = activations[activation].routing.clone();
            let result = execute_machine(tree, machine, &mut synthetic, routing, false)?;
            if tree.failed() {
                return None;
            }
            activations[activation].props.extend(synthetic.scope_prop_names.iter().cloned());
            by_node.insert(node, activation);
            entries.insert(node, wrapper_info.initial_state.clone());
            let mut order = result.order;
            let mut recovered = result.statements;
            let target = wrapper_arg_param_name(tree, matched, &wrapper_info, &recovered);
            if let (Some(arg), Some(target)) = (&matched.arg_var_name, &target) {
                if !arg.is_empty() && arg != target {
                    recovered = rebind_free_arg_var(tree, recovered, arg, target);
                }
            }
            let Js::FunctionExpression { body: Some(old_body), .. } = tree.kind(node) else { return None };
            let old_body = *old_body;
            let recovered = keeping_directives(tree, old_body, recovered);
            let new_body = block(tree, recovered);
            tree.set_child(node, "body", Some(new_body));
            if let Some(target) = &target {
                if Some(target) != wrapper_info.rest_param_name.as_ref() {
                    let params = match tree.kind(node) {
                        Js::FunctionExpression { params, .. } => params.clone(),
                        _ => Vec::new(),
                    };
                    let rebound = rebind_wrapper_param(tree, &params, target);
                    tree.set_child_list(node, "params", rebound);
                }
            }
            if activation != creator {
                let snapshot = activations[activation].clone();
                unpack_argument_stores(tree, node, &snapshot, &mut order);
            }
            orders.insert(node, order);
            resolved_any = true;
        }
        if !resolved_any {
            break;
        }
    }
    let mut resolved: Vec<ActId> = Vec::new();
    for &activation in by_node.values() {
        if !resolved.contains(&activation) {
            resolved.push(activation);
        }
    }
    if !stores_precede_the_wrappers(tree, stmts, &by_node, activations, &orders, main_order) {
        return None;
    }
    Some(resolved)
}

/// The key `_own_run` gives: the main run (`_MAIN_RUN`), or the wrapper whose body holds a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RunKey {
    Main,
    Wrapper(NodeId),
}

/// `_stores_precede_the_wrappers`.
fn stores_precede_the_wrappers(
    tree: &JsTree,
    stmts: &[NodeId],
    by_node: &IndexMap<NodeId, ActId>,
    activations: &Activations,
    orders: &HashMap<NodeId, RunOrder>,
    main_order: &RunOrder,
) -> bool {
    let wrappers: Vec<ActId> =
        by_node.values().copied().filter(|&a| activations[a].function.is_some() && !activations[a].inherited.is_empty()).collect();
    let names: Names = wrappers.iter().flat_map(|&a| activations[a].inherited.iter().cloned()).collect();
    if names.is_empty() {
        return true;
    }
    if stmts.iter().any(|&stmt| tree.walk(stmt).into_iter().any(|node| is_direct_eval_call(tree, node))) {
        return false;
    }
    let watched = Rc::new(names.clone());
    for &stmt in stmts {
        for (node, shadowed) in walk_scoped(tree, stmt, &watched, None) {
            let Js::Identifier { name, .. } = tree.kind(node) else { continue };
            if !(names.contains(name) && !shadowed.contains(name) && is_reference(tree, node) && is_member_write_target(tree, node)) {
                continue;
            }
            let Some(owner) = own_run(tree, node, by_node) else { return false };
            for &activation in &wrappers {
                if !activations[activation].inherited.contains(name) {
                    continue;
                }
                let mut wrapper = activations[activation].function.expect("a wrapper's activation has its function");
                let mut creator = creating_activation(tree, wrapper, by_node);
                while let Some(function) = activations[creator].function {
                    if !activations[creator].inherited.contains(name) {
                        break;
                    }
                    wrapper = function;
                    creator = creating_activation(tree, wrapper, by_node);
                }
                if own_run(tree, wrapper, by_node) != Some(owner) {
                    return false;
                }
                let (order, expected) = match owner {
                    RunKey::Main => (main_order, MAIN_ACTIVATION),
                    RunKey::Wrapper(function) => (&orders[&function], by_node[&function]),
                };
                if creator != expected {
                    return false;
                }
                if !order.runs_only_before(tree, node, wrapper) {
                    return false;
                }
            }
        }
    }
    true
}

/// `_own_run`.
fn own_run(tree: &JsTree, node: NodeId, by_node: &IndexMap<NodeId, ActId>) -> Option<RunKey> {
    let mut cursor = tree.parent(node);
    while let Some(current) = cursor {
        let kind = tree.kind(current);
        if kind.is_function() {
            return by_node.contains_key(&current).then_some(RunKey::Wrapper(current));
        }
        if matches!(kind, Js::ClassBody { .. }) {
            return None;
        }
        cursor = tree.parent(current);
    }
    Some(RunKey::Main)
}

/// `_reenters`.
fn reenters(tree: &JsTree, node: NodeId, initial_state: &[SmValue], entries: &HashMap<NodeId, Vec<SmValue>>) -> bool {
    let mut cursor = tree.parent(node);
    while let Some(current) = cursor {
        if entries.get(&current).is_some_and(|entry| same_entry(entry, initial_state)) {
            return true;
        }
        cursor = tree.parent(current);
    }
    false
}

/// `_is_activation_slot`.
fn is_activation_slot(tree: &JsTree, target: Option<NodeId>, activation: &Activation) -> bool {
    let Some(target) = target else { return false };
    match tree.kind(target) {
        Js::Identifier { name, .. } => activation.props.contains(name) && !activation.inherited.contains(name),
        Js::MemberExpression { object: Some(object), .. } => {
            matches!(tree.kind(*object), Js::Identifier { name, .. } if activation.namespaces.contains_key(name)) && access_key(tree, target).is_some()
        }
        _ => false,
    }
}

/// `_ArgumentSlot` / `_ArgumentPattern`.
#[derive(Clone, Debug)]
enum ArgumentPart {
    Slot { target: NodeId, default: Option<NodeId> },
    Pattern(ArgumentPattern),
}

impl ArgumentPart {
    fn default(&self) -> Option<NodeId> {
        match self {
            ArgumentPart::Slot { default, .. } => *default,
            ArgumentPart::Pattern(pattern) => pattern.default,
        }
    }
}

#[derive(Clone, Debug)]
struct ArgumentPattern {
    elements: Vec<ArgumentPart>,
    remainder: Option<NodeId>,
    default: Option<NodeId>,
}

impl ArgumentPattern {
    /// `nested`.
    fn nested(&self) -> bool {
        self.elements.iter().any(|e| matches!(e, ArgumentPart::Pattern(_)))
    }

    /// `slots`.
    fn slots(&self) -> Vec<NodeId> {
        let mut out = Vec::new();
        for element in &self.elements {
            match element {
                ArgumentPart::Pattern(pattern) => out.extend(pattern.slots()),
                ArgumentPart::Slot { target, .. } => out.push(*target),
            }
        }
        out.extend(self.remainder);
        out
    }

    /// `defaulted`.
    fn defaulted(&self) -> Vec<(NodeId, usize)> {
        let mut out = Vec::new();
        let mut filled = 0;
        for element in &self.elements {
            if let Some(default) = element.default() {
                out.push((default, filled));
            }
            match element {
                ArgumentPart::Pattern(pattern) => {
                    for (default, before) in pattern.defaulted() {
                        out.push((default, filled + before));
                    }
                    filled += pattern.slots().len();
                }
                ArgumentPart::Slot { .. } => filled += 1,
            }
        }
        out
    }
}

/// `_argument_pattern`.
fn argument_pattern(tree: &JsTree, pattern: NodeId, activation: &Activation, default: Option<NodeId>) -> Option<ArgumentPattern> {
    let mut elements: Vec<Option<NodeId>> = match tree.kind(pattern) {
        Js::ArrayExpression { elements, .. } | Js::ArrayPattern { elements, .. } => elements.clone(),
        _ => return None,
    };
    let mut remainder = None;
    if let Some(Some(last)) = elements.last() {
        if let Js::RestElement { argument } | Js::SpreadElement { argument } = tree.kind(*last) {
            remainder = *argument;
            elements.pop();
            if !is_activation_slot(tree, remainder, activation) {
                return None;
            }
        }
    }
    let mut parts = Vec::new();
    for element in elements {
        let (mut target, mut value) = (element, None);
        if let Some(Js::AssignmentPattern { left, right }) = element.map(|e| tree.kind(e)) {
            target = *left;
            value = *right;
        }
        if matches!(target.map(|t| tree.kind(t)), Some(Js::ArrayExpression { .. } | Js::ArrayPattern { .. })) {
            parts.push(ArgumentPart::Pattern(argument_pattern(tree, target?, activation, value)?));
        } else if target.is_some() && is_activation_slot(tree, target, activation) {
            parts.push(ArgumentPart::Slot { target: target?, default: value });
        } else {
            return None;
        }
    }
    Some(ArgumentPattern { elements: parts, remainder, default })
}

/// `_activation_slot_identity`: `(namespace, key)`, `(name,)`, `()`, or `None`.
fn activation_slot_identity(tree: &JsTree, node: NodeId, activation: &Activation) -> Option<Vec<String>> {
    match tree.kind(node) {
        Js::Identifier { name, .. } => {
            if activation.namespaces.contains_key(name) {
                return Some(Vec::new());
            }
            if activation.props.contains(name) && !activation.inherited.contains(name) {
                return Some(vec![name.clone()]);
            }
            None
        }
        Js::MemberExpression { object: Some(object), .. } => {
            let Js::Identifier { name, .. } = tree.kind(*object) else { return None };
            if !activation.namespaces.contains_key(name) {
                return None;
            }
            let key = access_key(tree, node)?;
            Some(vec![name.clone(), key])
        }
        _ => None,
    }
}

/// `_default_reads`.
fn default_reads(tree: &mut JsTree, default: NodeId, earlier: &[NodeId], function: NodeId, activation: &Activation) -> Option<HashMap<NodeId, usize>> {
    if is_anonymous_definition(tree, Some(default)) {
        return None;
    }
    let bound = function_bound_names(tree, function);
    let mut slots: HashMap<Vec<String>, usize> = HashMap::new();
    for (index, &target) in earlier.iter().enumerate() {
        if let Some(identity) = activation_slot_identity(tree, target, activation) {
            if !identity.is_empty() {
                slots.insert(identity, index);
            }
        }
    }
    let mut reads = HashMap::new();
    if visit_default(tree, default, false, &bound, &slots, activation, &mut reads) {
        Some(reads)
    } else {
        None
    }
}

/// `visit` of `_default_reads`.
fn visit_default(
    tree: &mut JsTree,
    node: NodeId,
    nested: bool,
    bound: &Names,
    slots: &HashMap<Vec<String>, usize>,
    activation: &Activation,
    reads: &mut HashMap<NodeId, usize>,
) -> bool {
    if !tree.enter(2) {
        return false;
    }
    let result = (|| {
        if matches!(tree.kind(node), Js::ThisExpression {}) || is_direct_eval_call(tree, node) {
            return false;
        }
        if let Js::Identifier { name, .. } = tree.kind(node) {
            if !is_reference(tree, node) {
                return true;
            }
            if bound.contains(name) {
                return false;
            }
        }
        if let Some(identity) = activation_slot_identity(tree, node, activation) {
            if nested || identity.is_empty() || is_member_write_target(tree, node) || is_invocation_target(tree, node) {
                return false;
            }
            let Some(&index) = slots.get(&identity) else { return false };
            reads.insert(node, index);
            return true;
        }
        for child in tree.children(node) {
            let later = nested || evaluated_later(tree, node, child);
            if !visit_default(tree, child, later, bound, slots, activation, reads) {
                return false;
            }
        }
        true
    })();
    tree.leave(2);
    result
}

/// `_unpack_argument_stores`: give a wrapper whose run owns its scope object the parameters its
/// run stores its arguments into.
fn unpack_argument_stores(tree: &mut JsTree, function: NodeId, activation: &Activation, order: &mut RunOrder) {
    let (params, body, generator) = match tree.kind(function) {
        Js::FunctionExpression { params, body, generator, .. } => (params.clone(), *body, *generator),
        _ => return,
    };
    let Some(body) = body else { return };
    if params.len() != 1 {
        return;
    }
    let Js::RestElement { argument: Some(rest_argument) } = tree.kind(params[0]) else { return };
    let Some(rest_name) = identifier_text(tree, *rest_argument) else { return };
    if references_own_arguments(tree, function) {
        return;
    }
    let statements = match tree.kind(body) {
        Js::BlockStatement { body, .. } => body.clone(),
        _ => return,
    };
    let mut stores: Vec<(NodeId, ArgumentPattern)> = Vec::new();
    for read in references_to(tree, &statements, &Names::from([rest_name])) {
        let Some(store) = tree.parent(read) else { return };
        let Js::AssignmentExpression { left: Some(pattern), operator, right } = tree.kind(store) else { return };
        let pattern = *pattern;
        if operator != "=" || *right != Some(read) {
            return;
        }
        let Some(statement) = tree.parent(store) else { return };
        if !matches!(tree.kind(statement), Js::ExpressionStatement { .. }) || tree.parent(statement) != Some(body) {
            return;
        }
        if !matches!(tree.kind(pattern), Js::ArrayExpression { .. } | Js::ArrayPattern { .. }) {
            return;
        }
        let Some(argument) = argument_pattern(tree, pattern, activation, None) else { return };
        stores.push((store, argument));
    }
    if stores.is_empty() {
        return;
    }
    let mut best = 0;
    for (index, (_, argument)) in stores.iter().enumerate() {
        if argument.slots().len() > stores[best].1.slots().len() {
            best = index;
        }
    }
    let (store, argument) = stores[best].clone();
    let runs_code = argument.nested() || !argument.defaulted().is_empty();
    if stores.len() > 1 && stores.iter().any(|(_, other)| other.remainder.is_some() || other.nested() || !other.defaulted().is_empty()) {
        return;
    }
    if runs_code && (tree.parent(store) != statements.first().copied() || generator) {
        return;
    }
    let filled = argument.slots();
    let mut defaults: HashMap<NodeId, HashMap<NodeId, usize>> = HashMap::new();
    for (default, before) in argument.defaulted() {
        let Some(reads) = default_reads(tree, default, &filled[..before], function, activation) else { return };
        defaults.insert(default, reads);
    }
    let mut taken: Names = Names::new();
    for node in tree.walk(function) {
        if let Js::Identifier { name, .. } = tree.kind(node) {
            taken.insert(name.clone());
        }
    }
    for node in tree.walk(function) {
        if matches!(tree.kind(node), Js::MemberExpression { .. }) {
            if let Some(key) = access_key(tree, node) {
                taken.insert(key);
            }
        }
    }
    let filled_by: Vec<Vec<NodeId>> = stores.iter().map(|(_, other)| other.slots()).collect();
    let mut names = Vec::new();
    for index in 0..filled.len() {
        let slot = filled_by.iter().find(|slots| index < slots.len()).map(|slots| slots[index]).expect("a slot fills every index");
        let base = deepest_property_name(tree, slot);
        let base = match base {
            Some(base) if !base.is_empty() && is_valid_identifier(&base) => base,
            _ => "p".to_string(),
        };
        let name = fresh_name(&base, &mut |candidate| taken.contains(candidate));
        taken.insert(name.clone());
        names.push(name);
    }
    let mut builder = ParameterBuilder { names: &names, defaults: &defaults, next: 0 };
    let elements = builder.parameters_of(tree, &argument);
    let Some(parameters) = parameter_list(tree, &elements, function, None) else { return };
    for (store, argument) in &stores {
        let mut assignments = Vec::new();
        for (slot, name) in argument.slots().into_iter().zip(&names) {
            let identifier = tree.add(Js::identifier(name.clone()));
            assignments.push(tree.add(Js::AssignmentExpression { left: Some(slot), operator: "=".to_string(), right: Some(identifier) }));
        }
        let Some(statement) = tree.parent(*store) else { continue };
        let current = match tree.kind(body) {
            Js::BlockStatement { body, .. } => body.clone(),
            _ => continue,
        };
        let Some(at) = current.iter().position(|kept| *kept == statement) else { continue };
        let separate: Vec<NodeId> =
            assignments.into_iter().map(|assignment| tree.add(Js::ExpressionStatement { expression: Some(assignment), directive: false })).collect();
        let mut replaced = current[..at].to_vec();
        replaced.extend(separate.iter().copied());
        replaced.extend_from_slice(&current[at + 1..]);
        tree.set_child_list(body, "body", replaced);
        order.replace(statement, &separate);
    }
    let built = parameters.build(tree);
    tree.set_child_list(function, "params", built);
}

/// The closures `value`, `parameter` and `parameters_of` of `_unpack_argument_stores`.
struct ParameterBuilder<'a> {
    names: &'a [String],
    defaults: &'a HashMap<NodeId, HashMap<NodeId, usize>>,
    next: usize,
}

impl ParameterBuilder<'_> {
    fn unbound(&mut self) -> String {
        let name = self.names[self.next].clone();
        self.next += 1;
        name
    }

    fn value(&self, tree: &mut JsTree, default: NodeId) -> NodeId {
        let reads = &self.defaults[&default];
        let mut copied = tree.clone_node(default);
        let pairs: Vec<(NodeId, NodeId)> = tree.walk(default).into_iter().zip(tree.walk(copied)).collect();
        for (node, copy) in pairs {
            let Some(&slot) = reads.get(&node) else { continue };
            let identifier = tree.add(Js::identifier(self.names[slot].clone()));
            if copy == copied {
                copied = identifier;
            } else {
                tree.replace_in_parent(copy, identifier);
            }
        }
        copied
    }

    fn parameter(&mut self, tree: &mut JsTree, part: &ArgumentPart) -> NodeId {
        let bound = match part {
            ArgumentPart::Pattern(pattern) => {
                let elements = self.parameters_of(tree, pattern);
                tree.add(Js::ArrayPattern { elements, terminated: true })
            }
            ArgumentPart::Slot { .. } => {
                let name = self.unbound();
                tree.add(Js::identifier(name))
            }
        };
        match part.default() {
            None => bound,
            Some(default) => {
                let right = self.value(tree, default);
                tree.add(Js::AssignmentPattern { left: Some(bound), right: Some(right) })
            }
        }
    }

    fn parameters_of(&mut self, tree: &mut JsTree, pattern: &ArgumentPattern) -> Vec<Option<NodeId>> {
        let mut elements: Vec<Option<NodeId>> = pattern.elements.iter().map(|part| Some(self.parameter(tree, part))).collect();
        if pattern.remainder.is_some() {
            let name = self.unbound();
            let identifier = tree.add(Js::identifier(name));
            elements.push(Some(tree.add(Js::RestElement { argument: Some(identifier) })));
        }
        elements
    }
}

/// `_walk_all`.
pub(crate) fn walk_all(tree: &JsTree, stmts: &[NodeId]) -> Vec<NodeId> {
    stmts.iter().flat_map(|&stmt| tree.walk(stmt)).collect()
}

/// `_rebind_wrapper_param`.
fn rebind_wrapper_param(tree: &mut JsTree, params: &[NodeId], target: &str) -> Vec<NodeId> {
    if params.is_empty() {
        let identifier = tree.add(Js::identifier(target));
        return vec![tree.add(Js::RestElement { argument: Some(identifier) })];
    }
    let mut result = params.to_vec();
    let last = *result.last().expect("the list is not empty");
    let identifier = tree.add(Js::identifier(target));
    let replacement = if matches!(tree.kind(last), Js::RestElement { .. }) { tree.add(Js::RestElement { argument: Some(identifier) }) } else { identifier };
    *result.last_mut().expect("the list is not empty") = replacement;
    result
}

/// `_wrapper_arg_param_name`.
fn wrapper_arg_param_name(tree: &JsTree, matched: &MachineMatch, wrapper_info: &WrapperFunctionInfo, recovered: &[NodeId]) -> Option<String> {
    let arg_var_name = matched.arg_var_name.as_ref()?;
    let mut taken = Names::new();
    let mut referenced = Names::new();
    for node in walk_all(tree, recovered) {
        if let Js::Identifier { name, .. } = tree.kind(node) {
            taken.insert(name.clone());
            if is_reference(tree, node) {
                referenced.insert(name.clone());
            }
        }
    }
    if !referenced.contains(arg_var_name) {
        return None;
    }
    if let Some(rest) = &wrapper_info.rest_param_name {
        if !matched.state_var_names.contains(rest) && !taken.contains(rest) {
            return Some(rest.clone());
        }
    }
    Some(fresh_name(arg_var_name, &mut |candidate| taken.contains(candidate)))
}

/// `_rebind_free_arg_var`.
fn rebind_free_arg_var(tree: &mut JsTree, stmts: Vec<NodeId>, arg_var_name: &str, param_name: &str) -> Vec<NodeId> {
    for &stmt in &stmts {
        rebind_arg_var_in_scope(tree, stmt, arg_var_name, param_name);
    }
    stmts
}

fn rebind_arg_var_in_scope(tree: &mut JsTree, node: NodeId, arg_var_name: &str, param_name: &str) {
    if !tree.enter(1) {
        return;
    }
    for (child, bound) in scoped_children(tree, node) {
        if tree.failed() {
            break;
        }
        if bound.contains(arg_var_name) || bound.contains(param_name) {
            continue;
        }
        if matches!(tree.kind(child), Js::Identifier { name, .. } if name == arg_var_name) {
            let offset = tree.offset(child);
            let replacement = tree.add_at(Js::identifier(param_name), offset);
            substitute_use_position(tree, child, replacement, &mut |t: &JsTree, n| stands_in_a_with_body(t, n), false);
            continue;
        }
        rebind_arg_var_in_scope(tree, child, arg_var_name, param_name);
    }
    tree.leave(1);
}

/// `_emit_scope_namespace_declarations`.
fn emit_scope_namespace_declarations(tree: &mut JsTree, namespaces: &IndexMap<String, NodeId>, referenced: &Names) -> Vec<NodeId> {
    let mut declarations = Vec::new();
    for (name, &init) in namespaces {
        if !referenced.contains(name) {
            continue;
        }
        let id = tree.add(Js::identifier(name.clone()));
        let init = tree.clone_node(init);
        let declarator = tree.add(Js::VariableDeclarator { id: Some(id), init: Some(init) });
        declarations.push(tree.add(Js::VariableDeclaration { declarations: vec![declarator], kind: VarKind::Var }));
    }
    declarations
}

/// `_collect_read_names`.
fn collect_read_names(tree: &mut JsTree, node: Option<NodeId>, out: &mut Names) {
    let Some(node) = node else { return };
    if !tree.enter(1) {
        return;
    }
    match tree.kind(node).clone() {
        Js::AssignmentExpression { left, operator, right } => {
            match left.map(|l| tree.kind(l)) {
                Some(Js::Identifier { name, .. }) => {
                    if operator != "=" {
                        out.insert(name.clone());
                    }
                }
                _ => collect_read_names(tree, left, out),
            }
            if right.is_some() {
                collect_read_names(tree, right, out);
            }
        }
        Js::VariableDeclarator { init, .. } => {
            if init.is_some() {
                collect_read_names(tree, init, out);
            }
        }
        Js::MemberExpression { object, property, computed, .. } => {
            collect_read_names(tree, object, out);
            if computed {
                collect_read_names(tree, property, out);
            }
        }
        Js::Property { key, value, computed, .. } => {
            if computed {
                collect_read_names(tree, key, out);
            }
            collect_read_names(tree, value, out);
        }
        Js::Identifier { name, .. } => {
            out.insert(name);
        }
        _ => {
            for child in tree.children(node) {
                collect_read_names(tree, Some(child), out);
            }
        }
    }
    tree.leave(1);
}

/// `_is_pure_rhs`.
fn is_pure_rhs(tree: &JsTree, node: NodeId, known: &Names) -> bool {
    for n in tree.walk(node) {
        match tree.kind(n) {
            Js::CallExpression { .. }
            | Js::NewExpression { .. }
            | Js::TaggedTemplateExpression { .. }
            | Js::AssignmentExpression { .. }
            | Js::UpdateExpression { .. }
            | Js::YieldExpression { .. }
            | Js::AwaitExpression { .. } => return false,
            Js::UnaryExpression { operator, .. } if operator == "delete" => return false,
            Js::Identifier { name, .. } if !known.contains(name) && is_reference(tree, n) => return false,
            _ => {}
        }
    }
    true
}

/// `_namespace_keys_read`: for each namespace, the keys `stmts` read from it, or `None` where
/// they may read any key.
fn namespace_keys_read(tree: &JsTree, stmts: &[NodeId], namespaces: &Names, names: &Names) -> HashMap<String, Option<Names>> {
    if namespaces.is_empty() {
        return HashMap::new();
    }
    let watched = Rc::new(namespaces.clone());
    let mut keys: HashMap<String, Option<Names>> = namespaces.iter().map(|name| (name.clone(), Some(names.clone()))).collect();
    for &stmt in stmts {
        for (node, shadowed) in walk_scoped(tree, stmt, &watched, None) {
            let Js::Identifier { name, .. } = tree.kind(node) else { continue };
            if !watched.contains(name) || shadowed.contains(name) || !is_reference(tree, node) {
                continue;
            }
            if keys[name].is_none() {
                continue;
            }
            let member = tree.parent(node);
            let is_object = match member.map(|m| tree.kind(m)) {
                Some(Js::MemberExpression { object, .. }) => *object == Some(node),
                _ => false,
            };
            if !is_object {
                keys.insert(name.clone(), None);
                continue;
            }
            let member = member.expect("the access holds the name");
            if is_simple_assignment_target(tree, member) {
                continue;
            }
            match access_key(tree, member) {
                None => {
                    keys.insert(name.clone(), None);
                }
                Some(key) => {
                    if let Some(Some(read)) = keys.get_mut(name) {
                        read.insert(key);
                    }
                }
            }
        }
    }
    keys
}

/// `_remove_dead_scope_writes`.
fn remove_dead_scope_writes(tree: &mut JsTree, stmts: Vec<NodeId>, dead: &Names, keys_read: &HashMap<String, Option<Names>>, known: &Names) -> Vec<NodeId> {
    let is_dead = |tree: &mut JsTree, target: NodeId, value: NodeId| -> bool {
        match tree.kind(target) {
            Js::Identifier { name, .. } => dead.contains(name) && is_pure_rhs(tree, value, known),
            Js::MemberExpression { object: Some(object), .. } => {
                let Js::Identifier { name, .. } = tree.kind(*object) else { return false };
                let Some(Some(read)) = keys_read.get(name) else { return false };
                let Some(key) = access_key(tree, target) else { return false };
                !read.contains(&key) && eval_number(tree, Some(value)).is_some()
            }
            _ => false,
        }
    };
    rewrite_comma_parts(tree, stmts, &mut |tree, expr| {
        let Some(pairs) = store_pairs(tree, expr) else { return Some(expr) };
        let mut live = Vec::new();
        for &(target, value) in &pairs {
            if !is_dead(tree, target, value) {
                live.push((target, value));
            }
        }
        if live.len() == pairs.len() {
            return Some(expr);
        }
        if live.is_empty() {
            return None;
        }
        if live.len() == 1 && is_pure_rhs(tree, live[0].1, known) {
            let (target, value) = live[0];
            return Some(tree.add(Js::AssignmentExpression { left: Some(target), operator: "=".to_string(), right: Some(value) }));
        }
        let targets = live.iter().map(|(t, _)| Some(*t)).collect();
        let values = live.iter().map(|(_, v)| Some(*v)).collect();
        let left = tree.add(Js::ArrayPattern { elements: targets, terminated: true });
        let right = tree.add(Js::ArrayExpression { elements: values, terminated: true });
        Some(tree.add(Js::AssignmentExpression { left: Some(left), operator: "=".to_string(), right: Some(right) }))
    })
}

/// `_declare_recovered_scope_vars`: declare what the scope object of `activation` holds at the
/// head of the body `recovered` recovers for it.
pub(crate) fn declare_recovered_scope_vars(tree: &mut JsTree, recovered: Vec<NodeId>, activation: &Activation) -> Vec<NodeId> {
    let props = &activation.props;
    let mut reads = Names::new();
    for &stmt in &recovered {
        collect_read_names(tree, Some(stmt), &mut reads);
    }
    let dead: Names = props.iter().filter(|p| !reads.contains(*p)).cloned().collect();
    let namespace_names: Names = activation.namespaces.keys().cloned().collect();
    let keys_read = namespace_keys_read(tree, &recovered, &namespace_names, &reads);
    let declared = declared_names_in_stmts(tree, &recovered);
    let mut known: Names = props.iter().cloned().collect();
    known.extend(activation.inherited.iter().cloned());
    known.extend(namespace_names.iter().cloned());
    known.extend(declared.iter().cloned());
    let recovered = remove_dead_scope_writes(tree, recovered, &dead, &keys_read, &known);
    let present: Names = walk_all(tree, &recovered).into_iter().filter_map(|node| identifier_text(tree, node)).collect();
    let mut exclude = declared;
    exclude.extend(namespace_names);
    exclude.extend(activation.inherited.iter().cloned());
    let mut to_declare: Vec<String> = props.iter().filter(|p| present.contains(*p) && !exclude.contains(*p)).cloned().collect();
    to_declare.sort_by(|a, b| crate::scripts::base::pystr::compare(a, b));
    let mut declarations = emit_scope_namespace_declarations(tree, &activation.namespaces, &present);
    if !to_declare.is_empty() {
        declarations.push(var_declaration(tree, &to_declare));
    }
    declarations.extend(recovered);
    declarations
}

/// `_declare_wrapper_scope_vars`.
pub(crate) fn declare_wrapper_scope_vars(tree: &mut JsTree, activation: &Activation) {
    let function = activation.function.expect("a wrapper's activation has its function");
    let Js::FunctionExpression { body: Some(body_node), .. } = tree.kind(function) else { return };
    let body_node = *body_node;
    let body = match tree.kind(body_node) {
        Js::BlockStatement { body, .. } => body.clone(),
        _ => return,
    };
    let split = directive_prologue(tree, Some(body_node)).len();
    let recovered = declare_recovered_scope_vars(tree, body[split..].to_vec(), activation);
    let mut statements = body[..split].to_vec();
    statements.extend(recovered);
    tree.set_child_list(body_node, "body", statements);
}

/// `_bind_main_arguments`: every read of the argument variable the recovered code keeps becomes
/// `void 0`; a store to it gives `false`.
pub(crate) fn bind_main_arguments(tree: &mut JsTree, recovered: &[NodeId], matched: &MachineMatch) -> bool {
    let Some(arg) = &matched.arg_var_name else { return true };
    let reads = references_to(tree, recovered, &Names::from([arg.clone()]));
    if reads.iter().any(|&read| is_member_write_target(tree, read)) {
        return false;
    }
    for read in reads {
        let undefined = make_undefined_expression(tree);
        substitute_use_position(tree, read, undefined, &mut |t: &JsTree, n| stands_in_a_with_body(t, n), false);
    }
    true
}

/// `_settle_returns`.
pub(crate) fn settle_returns(tree: &mut JsTree, recovered: Vec<NodeId>, matched: &MachineMatch, trailing: &[NodeId], wrapped: bool, returns: &RunReturns) -> Option<Vec<NodeId>> {
    if matched.returns_value {
        return if trailing.is_empty() { Some(recovered) } else { None };
    }
    if matched.guarded {
        if returns.plain || (!trailing.is_empty() && (wrapped || returns.intercepted)) {
            return None;
        }
        return Some(recovered);
    }
    sanitize_inlined_body(tree, recovered)
}
