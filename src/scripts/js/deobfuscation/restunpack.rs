//! A port of `refinery.lib.scripts.js.deobfuscation.restunpack`: unpack rest-parameter arrays
//! that pack multiple variables into a single parameter.
//!
//! `function(...stack) { stack.length = N; ... }`: the pass builds a variable map from the
//! collected access keys and replaces indexed accesses with fresh named identifiers.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;
use num_bigint::BigInt;

use crate::scripts::base::pystr;
use crate::scripts::base::tree::BodyEdit;
use crate::scripts::base::unitpass::{unit_visit, Due, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::model_cache;
use crate::scripts::js::analysis::model::{
    arguments_name_their_function, enclosing_operator, is_invocation_target, is_member_write_target, BindingId, SemanticModel,
};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::flatfunctions::Models;
use crate::scripts::js::deobfuscation::helpers::{
    batched_look_at_each, batched_looking, batched_submit, insert_after_prologue, numeric_value, property_is_inherited, references_receiver_this,
    var_declaration, BatchedTransformer, BatchedUnitTransformer, PlanBatch, PlanState,
};
use crate::scripts::js::deobfuscation::parameters::{parameter_list, ParameterList};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::model::{strip_parens, Js, JsTree};
use crate::scripts::js::numbers::{canonical_array_index, exact_integer, js_number_to_string};

/// `_MAX_PARAMETERS`.
pub const MAX_PARAMETERS: i64 = 65535;

/// `_extract_truncation`: the `.length = N` truncation of the rest array in the function body,
/// as the parameter count and the member written.
fn extract_truncation(tree: &JsTree, stmts: &[NodeId], rest_name: &str) -> Option<(usize, NodeId)> {
    for &stmt in stmts {
        let Js::ExpressionStatement { expression: Some(expr), .. } = *tree.kind(stmt) else { continue };
        let Js::AssignmentExpression { left: Some(lhs), operator, right } = tree.kind(expr) else { continue };
        if operator != "=" {
            continue;
        }
        let Js::MemberExpression { object: Some(obj), property: Some(property), computed: false, .. } = *tree.kind(*lhs) else { continue };
        if !matches!(tree.kind(property), Js::Identifier { name, .. } if name == "length") {
            continue;
        }
        if !matches!(tree.kind(obj), Js::Identifier { name, .. } if name == rest_name) {
            continue;
        }
        let length = right.and_then(|rhs| numeric_value(tree, rhs)).and_then(exact_integer)?;
        if length < BigInt::from(0) || length > BigInt::from(MAX_PARAMETERS) {
            return None;
        }
        let length: usize = length.try_into().ok()?;
        return Some((length, *lhs));
    }
    None
}

/// The accesses of the rest array by key, in the order found.
pub type Accesses = IndexMap<String, Vec<NodeId>>;

/// `_collect_accesses_simple`.
fn collect_accesses_simple(tree: &JsTree, model: &SemanticModel, binding: BindingId, length_access: NodeId, param_count: usize) -> Option<Accesses> {
    let mut accesses: Accesses = IndexMap::new();
    let mut called: Vec<String> = Vec::new();
    for reference in model.references(tree, binding, None) {
        let member = tree.parent(reference)?;
        if !matches!(tree.kind(reference), Js::Identifier { .. }) {
            return None;
        }
        let Js::MemberExpression { object, .. } = tree.kind(member) else { return None };
        if *object != Some(reference) {
            return None;
        }
        if member == length_access {
            continue;
        }
        if let Some(operator) = enclosing_operator(tree, member) {
            if matches!(tree.kind(operator), Js::UnaryExpression { operator, .. } if operator == "delete") {
                return None;
            }
        }
        let key = extract_access_key(tree, member)?;
        if canonical_array_index(&key).is_none() && property_is_inherited("list", &key) {
            return None;
        }
        if is_invocation_target(tree, member) && !called.contains(&key) {
            called.push(key.clone());
        }
        accesses.entry(key).or_default().push(member);
    }
    for key in &called {
        if let Some(index) = canonical_array_index(key) {
            if (index as u128) < param_count as u128 {
                return None;
            }
        }
        for &member in &accesses[key] {
            if is_member_write_target(tree, member) && !stores_a_function_reading_no_receiver(tree, model, member) {
                return None;
            }
        }
    }
    Some(accesses)
}

/// `_stores_a_function_reading_no_receiver`.
fn stores_a_function_reading_no_receiver(tree: &JsTree, model: &SemanticModel, member: NodeId) -> bool {
    let Some(store) = enclosing_operator(tree, member) else { return false };
    let Js::AssignmentExpression { left, operator, right } = tree.kind(store) else { return false };
    if operator != "=" || strip_parens(tree, *left) != Some(member) {
        return false;
    }
    let Some(value) = strip_parens(tree, *right) else { return false };
    if !tree.kind(value).is_function() {
        return false;
    }
    !model.reading_the_code_below(tree, value, || references_receiver_this(tree, value))
}

/// `_numeric_key`.
fn numeric_key(value: f64) -> Option<String> {
    exact_integer(value)?;
    Some(js_number_to_string(value))
}

/// `_extract_access_key`.
fn extract_access_key(tree: &JsTree, node: NodeId) -> Option<String> {
    let Js::MemberExpression { property, computed, .. } = *tree.kind(node) else { return None };
    let prop = property.map(|p| tree.kind(p));
    let key = if !computed {
        match prop {
            Some(Js::Identifier { name, .. }) => Some(name.clone()),
            _ => None,
        }
    } else {
        match prop {
            Some(Js::NumericLiteral { value, .. }) => numeric_key(*value),
            Some(Js::StringLiteral { value, .. }) => value.clone(),
            Some(Js::UnaryExpression { operator, operand: Some(operand), .. }) if operator == "-" => match tree.kind(*operand) {
                Js::NumericLiteral { value, .. } => numeric_key(-*value),
                _ => None,
            },
            _ => None,
        }
    };
    key.filter(|k| k != "length")
}

/// `_StackNames`.
struct StackNames {
    of_key: HashMap<String, String>,
    params: Vec<String>,
    local_names: Vec<String>,
}

/// `_sort_key`.
fn sort_key_cmp(a: &str, b: &str) -> Ordering {
    match (canonical_array_index(a), canonical_array_index(b)) {
        (Some(x), Some(y)) => x.cmp(&y),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => pystr::compare(a, b),
    }
}

/// `_generate_names`.
fn generate_names(param_count: usize, keys: &[String], taken: &HashSet<String>) -> StackNames {
    let mut used = taken.clone();
    let mut params = Vec::new();
    let mut candidate = 0usize;
    while params.len() < param_count {
        let name = format!("p{}", candidate);
        candidate += 1;
        if !used.contains(&name) {
            used.insert(name.clone());
            params.push(name);
        }
    }
    let mut of_key = HashMap::new();
    let mut local_names = Vec::new();
    let mut candidate = 0usize;
    let mut sorted: Vec<&String> = keys.iter().collect();
    sorted.sort_by(|a, b| sort_key_cmp(a, b));
    for key in sorted {
        if let Some(index) = canonical_array_index(key) {
            if (index as u128) < param_count as u128 {
                of_key.insert(key.clone(), params[index as usize].clone());
                continue;
            }
        }
        let name = loop {
            let name = format!("v{}", candidate);
            candidate += 1;
            if !used.contains(&name) {
                break name;
            }
        };
        used.insert(name.clone());
        of_key.insert(key.clone(), name.clone());
        local_names.push(name);
    }
    StackNames { of_key, params, local_names }
}

/// `_remove_truncation`: remove the statement the match recorded.
fn remove_truncation(tree: &mut JsTree, body: NodeId, length_access: NodeId) {
    let stmts = match tree.kind(body) {
        Js::BlockStatement { body, .. } => body.clone(),
        _ => return,
    };
    for stmt in stmts {
        let Js::ExpressionStatement { expression: Some(expr), .. } = *tree.kind(stmt) else { continue };
        if matches!(tree.kind(expr), Js::AssignmentExpression { left: Some(l), .. } if *l == length_access) {
            let mut edit = BodyEdit::new(body, "body");
            edit.splice(stmt, Vec::new());
            edit.apply(tree);
            return;
        }
    }
}

/// `_Unpacking`.
#[derive(Clone, Debug)]
pub struct Unpacking {
    pub function: NodeId,
    pub param_count: usize,
    pub length_access: NodeId,
    pub accesses: Accesses,
    pub own: usize,
}

/// `JsRestArrayUnpacking`.
#[derive(Default)]
pub struct JsRestArrayUnpacking {
    state: TransformerState,
    units: UnitState<Js>,
    plans: PlanState<Unpacking>,
    minted: HashMap<NodeId, Rc<HashSet<String>>>,
}

impl JsRestArrayUnpacking {
    /// `_names_to_avoid`.
    fn names_to_avoid(&self, tree: &JsTree, body: NodeId, accesses: &Accesses) -> HashSet<String> {
        let minted = &self.minted;
        let mut holding: HashSet<NodeId> = HashSet::new();
        for nodes in accesses.values() {
            for &node in nodes {
                let mut cursor = tree.parent(node);
                while let Some(c) = cursor {
                    if c == body {
                        break;
                    }
                    if minted.contains_key(&c) {
                        holding.insert(c);
                    }
                    cursor = tree.parent(c);
                }
            }
        }
        let mut taken = HashSet::new();
        let mut stack: Vec<(NodeId, Rc<HashSet<String>>)> = vec![(body, Rc::new(HashSet::new()))];
        while let Some((node, mut own)) = stack.pop() {
            if let Some(names) = minted.get(&node) {
                if !holding.contains(&node) {
                    let mut union: HashSet<String> = (*own).clone();
                    union.extend(names.iter().cloned());
                    own = Rc::new(union);
                }
            }
            if let Js::Identifier { name, .. } = tree.kind(node) {
                if !own.contains(name) {
                    taken.insert(name.clone());
                }
            }
            for child in tree.children(node) {
                stack.push((child, own.clone()));
            }
        }
        taken
    }

    /// `_decide`.
    fn decide(&mut self, tree: &mut JsTree, function: NodeId, models: &Models) -> Option<Unpacking> {
        let model_rc = models.model.clone();
        let model = model_rc.borrow();
        let t: &JsTree = tree;
        let params = t.kind(function).function_params().unwrap_or(&[]);
        if params.len() != 1 {
            return None;
        }
        let Js::RestElement { argument: Some(argument) } = *t.kind(params[0]) else { return None };
        let Js::Identifier { name: rest_name, .. } = t.kind(argument) else { return None };
        let body = t.kind(function).function_body()?;
        let Js::BlockStatement { body: statements, .. } = t.kind(body) else { return None };
        if statements.is_empty() {
            return None;
        }
        let first_statement = statements[0];
        let (param_count, length_access) = extract_truncation(t, statements, rest_name)?;
        let binding = model.binding_of(t, argument)?;
        let own_id = match t.kind(function) {
            Js::FunctionDeclaration { id, .. } | Js::FunctionExpression { id, .. } => *id,
            _ => None,
        };
        if model.declarations_of(binding).iter().any(|&site| site != argument && Some(site) != own_id)
            || !model.dynamic_references(t, binding, None).is_empty()
            || model.reflection_can_reach(t, binding)
        {
            return None;
        }
        let Js::MemberExpression { object: Some(stack), .. } = *t.kind(length_access) else { return None };
        if !matches!(t.kind(stack), Js::Identifier { .. }) || model.resolve(t, stack) != Some(binding) {
            return None;
        }
        let accesses = model.reading_the_references_of(t, binding, || collect_accesses_simple(t, &model, binding, length_access, param_count))?;
        drop(model);
        let every_access: Vec<NodeId> = accesses.values().flatten().copied().collect();
        let dominance = models.dominance(tree)?;
        if !dominance.runs_before_all(tree, length_access, every_access) {
            return None;
        }
        if param_count > 0 && !(0..param_count).any(|i| accesses.contains_key(&i.to_string())) {
            return None;
        }
        if param_count == 0 && arguments_name_their_function(tree, function) {
            return None;
        }
        let length = if model_rc.borrow().reached_only_by_shown_calls(tree, function, false) { None } else { Some(0) };
        let names: Vec<Option<NodeId>> = (0..param_count).map(|k| Some(tree.add(Js::identifier(format!("p{}", k))))).collect();
        let shape = parameter_list(tree, &names, function, length)?;
        if !shape.tail.is_empty() && !models.trusted_chain(tree, first_statement, "list") {
            return None;
        }
        Some(Unpacking { function, param_count, length_access, accesses, own: shape.head.len() })
    }

    /// `_unpack`.
    fn unpack(&mut self, tree: &mut JsTree, unpacking: &Unpacking) -> bool {
        let function = unpacking.function;
        let body = tree.kind(function).function_body().expect("the function has a block body");
        if unpacking.accesses.is_empty() {
            remove_truncation(tree, body, unpacking.length_access);
            tree.set_child_list(function, "params", Vec::new());
            return true;
        }
        let taken = self.names_to_avoid(tree, body, &unpacking.accesses);
        let keys: Vec<String> = unpacking.accesses.keys().cloned().collect();
        let names = generate_names(unpacking.param_count, &keys, &taken);
        let named: Vec<NodeId> = names.params.iter().map(|name| tree.add(Js::identifier(name.clone()))).collect();
        let parameters = ParameterList { head: named[..unpacking.own].to_vec(), tail: named[unpacking.own..].iter().map(|&n| Some(n)).collect() };
        let minted: HashSet<String> = names.params.iter().chain(names.local_names.iter()).cloned().collect();
        self.minted.insert(function, Rc::new(minted));
        for (key, nodes) in &unpacking.accesses {
            let name = &names.of_key[key];
            for &access in nodes {
                let replacement = tree.add(Js::identifier(name.clone()));
                tree.replace_in_parent(access, replacement);
            }
        }
        remove_truncation(tree, body, unpacking.length_access);
        let params = parameters.build(tree);
        tree.set_child_list(function, "params", params);
        if !names.local_names.is_empty() {
            let declaration = var_declaration(tree, &names.local_names);
            insert_after_prologue(tree, body, vec![declaration]);
        }
        true
    }
}

impl Transformer<Js> for JsRestArrayUnpacking {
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

impl BatchedTransformer for JsRestArrayUnpacking {}

impl PlanBatch<Unpacking> for JsRestArrayUnpacking {
    fn plan_state(&mut self) -> &mut PlanState<Unpacking> {
        &mut self.plans
    }

    /// `_open_batch`: start a batch that holds no plan, in a sweep that has unpacked no function.
    fn open_batch(&mut self) {
        self.plans.plans.clear();
        self.minted.clear();
    }

    fn submit(&mut self, plan: Unpacking) {
        batched_submit(self, plan);
    }

    /// `_apply_plan`.
    fn apply_plan(&mut self, tree: &mut JsTree, plan: Unpacking) {
        if tree.is_attached(plan.function) && tree.is_attached(plan.length_access) && self.unpack(tree, &plan) {
            self.mark_changed(tree);
        }
    }
}

/// `looks_at = (JsFunctionExpression, JsFunctionDeclaration)`.
fn expression_or_declaration(kind: &Js) -> bool {
    matches!(kind, Js::FunctionDeclaration { .. } | Js::FunctionExpression { .. })
}

impl UnitTransformer<Js> for JsRestArrayUnpacking {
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
        Some(expression_or_declaration)
    }

    fn pass_name(&self) -> &'static str {
        "JsRestArrayUnpacking"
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
        if matches!(tree.kind(program), Js::Script { .. }) && expression_or_declaration(tree.kind(unit)) {
            let cache = model_cache(&mut self.state, tree, program);
            if let Some(models) = Models::new(tree, cache) {
                if let Some(unpacking) = self.decide(tree, unit, &models) {
                    self.submit(unpacking);
                }
            }
        }
        tree.leave(1);
    }
}

impl BatchedUnitTransformer<Unpacking> for JsRestArrayUnpacking {}

impl JsUnitTransformer for JsRestArrayUnpacking {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}
