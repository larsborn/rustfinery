//! Reflection property reads and method calls rewritten as the direct members they resolve to: a
//! port of `refinery.lib.scripts.ps1.deobfuscation.reflection` (`Ps1ReflectionMembers`).
//!
//! Public API: [`ReflectionMembers`] (the pass), [`spec`]. The pass embeds the state of
//! `VariableTypeAwareTransformer` from `typenames.rs`. An overload record is the collected JSON;
//! `applicable[0] is not selected` compares the records by address.

use crate::json::Json;
use crate::scripts::base::{generic_visit, pystr, NodeId, Transformer, TransformerSpec, TransformerState};
use crate::scripts::ps1::analysis::cache::Variables;
use crate::scripts::ps1::analysis::effects::reflection_read_cannot_throw;
use crate::scripts::ps1::analysis::values::{non_null_type, Calls};
use crate::scripts::ps1::ast::{get_member_name, is_builtin_variable_in, string_value_ref, unwrap_parens};
use crate::scripts::ps1::data::{
    canonical_member, instance_overloads, is_assignable_to, is_enumerable, member_record, named_type, resolve_type,
    static_overloads, type_is_value_type, CONCRETE_GENERIC_METHODS,
};
use crate::scripts::ps1::dotnet::TypeName;
use crate::scripts::ps1::model::{AccessKind, Ps1, Ps1Tree};

use super::substitution::substituted;
use super::typenames::{handler, VariableTypeAwareTransformer};

/// `_spells_a_concrete_type`.
fn spells_a_concrete_type(spelling: Option<&Json>) -> Option<TypeName> {
    let spelling = spelling?.as_str()?;
    if spelling.is_empty() {
        return None;
    }
    let resolved = resolve_type(spelling)?;
    if resolved.byref || (resolved.arity != 0 && resolved.arguments.is_empty()) {
        return None;
    }
    Some(resolved)
}

fn parameters_of(overload: &Json) -> &[Json] {
    overload.get("parameters").and_then(Json::as_array).unwrap_or(&[])
}

fn is_true(value: Option<&Json>) -> bool {
    matches!(value, Some(Json::Bool(true)))
}

fn str_of<'a>(record: &'a Json, key: &str) -> Option<&'a str> {
    record.get(key).and_then(Json::as_str)
}

/// `_reflection_lookup`: the receiver (a type expression), member name and arguments of a
/// `[T].<getter>('Name', ...)` call with `arity` arguments.
fn reflection_lookup(tree: &Ps1Tree, lookup: Option<NodeId>, getter: &str, arity: usize) -> Option<(NodeId, String, Vec<NodeId>)> {
    let lookup = lookup?;
    let Ps1::InvokeMember { object, arguments, access, .. } = tree.kind(lookup) else { return None };
    if *access != AccessKind::Instance {
        return None;
    }
    let named = get_member_name(tree, lookup)?;
    if pystr::lower(&named) != getter {
        return None;
    }
    let receiver = (*object)?;
    if !matches!(tree.kind(receiver), Ps1::TypeExpression { .. }) {
        return None;
    }
    if arguments.len() != arity {
        return None;
    }
    let name = string_value_ref(tree, Some(arguments[0]))?;
    Some((receiver, name, arguments.clone()))
}

fn type_expression_name(tree: &Ps1Tree, node: NodeId) -> String {
    match tree.kind(node) {
        Ps1::TypeExpression { name } => name.clone(),
        _ => String::new(),
    }
}

/// `_reads_a_static_target`.
fn reads_a_static_target(tree: &Ps1Tree, arguments: &[NodeId]) -> bool {
    matches!(arguments.len(), 1 | 2) && arguments.iter().all(|&a| is_builtin_variable_in(tree, Some(a), &["null"]))
}

/// `_invocation_arguments`.
fn invocation_arguments(tree: &Ps1Tree, argument: NodeId) -> Option<Vec<NodeId>> {
    let spelled = unwrap_parens(tree, argument);
    let Ps1::ArrayExpression { body } = tree.kind(spelled) else { return None };
    let mut arguments = Vec::new();
    for &statement in body {
        let Ps1::ExpressionStatement { expression: Some(expression) } = tree.kind(statement) else { return None };
        let expression = unwrap_parens(tree, *expression);
        let kind = tree.kind(expression);
        if matches!(kind, Ps1::ArrayLiteral { .. } | Ps1::SubExpression { .. } | Ps1::Pipeline { .. }) {
            return None;
        }
        if !kind.is_expression() {
            return None;
        }
        arguments.push(expression);
    }
    Some(arguments)
}

/// `_type_array`.
fn type_array(tree: &Ps1Tree, argument: NodeId) -> Option<Vec<TypeName>> {
    let cast = unwrap_parens(tree, argument);
    let Ps1::CastExpression { type_name, operand } = tree.kind(cast) else { return None };
    if resolve_type(type_name.as_str()) != Some(named_type("System.Type[]")) {
        return None;
    }
    let spelled = unwrap_parens(tree, (*operand)?);
    let Ps1::ArrayExpression { body } = tree.kind(spelled) else { return None };
    let mut types = Vec::new();
    for &statement in body {
        let Ps1::ExpressionStatement { expression: Some(expression) } = tree.kind(statement) else { return None };
        let expression = unwrap_parens(tree, *expression);
        let literals: Vec<NodeId> = match tree.kind(expression) {
            Ps1::ArrayLiteral { elements } => elements.clone(),
            _ => vec![expression],
        };
        for literal in literals {
            let literal = unwrap_parens(tree, literal);
            let Ps1::TypeExpression { name } = tree.kind(literal) else { return None };
            types.push(resolve_type(name.as_str())?);
        }
    }
    Some(types)
}

/// `_matches_type_array`.
fn matches_type_array(overload: &Json, types: &[TypeName]) -> bool {
    let parameters = parameters_of(overload);
    if parameters.len() != types.len() {
        return false;
    }
    for (parameter, spelled) in parameters.iter().zip(types) {
        if parameter.get("byref").is_some_and(Json::truthy) {
            return false;
        }
        let declared = str_of(parameter, "type").and_then(resolve_type);
        if declared.as_ref() != Some(spelled) {
            return false;
        }
    }
    true
}

/// `_argument_binds_identically`.
fn argument_binds_identically(judged: &TypeName, parameter: &Json) -> bool {
    let declared = str_of(parameter, "type").unwrap_or("");
    if is_assignable_to(judged, declared) != Some(true) {
        return false;
    }
    (*judged == named_type("System.String") || type_is_value_type(judged)) && is_enumerable(judged) != Some(true)
}

/// `Ps1ReflectionMembers`.
#[derive(Default)]
pub struct ReflectionMembers {
    state: TransformerState,
    base: VariableTypeAwareTransformer,
}

impl ReflectionMembers {
    pub fn new() -> Self {
        Self::default()
    }

    fn visit_invoke_member(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        let direct = self.direct_member(tree, node);
        substituted(tree, node, direct, &[], None::<&Variables>, None)
    }

    /// `_direct_member`.
    fn direct_member(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        if let Some(read) = self.direct_read(tree, node) {
            return Some(read);
        }
        self.direct_call(tree, node)
    }

    /// `_direct_read`.
    fn direct_read(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let member = get_member_name(tree, node)?;
        if pystr::lower(&member) != "getvalue" {
            return None;
        }
        let Ps1::InvokeMember { object, arguments, access, .. } = tree.kind(node) else { return None };
        if *access != AccessKind::Instance {
            return None;
        }
        if !reads_a_static_target(tree, arguments) {
            return None;
        }
        let (receiver, name, _) = reflection_lookup(tree, *object, "getproperty", 1)?;
        let resolved = resolve_type(type_expression_name(tree, receiver).as_str())?;
        let record = member_record(&resolved, &name).ok()?;
        if str_of(record, "kind") != Some("property") || !is_true(record.get("static")) {
            return None;
        }
        if str_of(record, "source") != Some("reflection") {
            return None;
        }
        if !reflection_read_cannot_throw(&resolved, &name) {
            return None;
        }
        let spelled = canonical_member(&resolved, &name)?;
        if name != spelled {
            return None;
        }
        Some(tree.add(Ps1::MemberAccess {
            object: Some(receiver),
            member: None,
            member_name: spelled.to_string(),
            access: AccessKind::Static,
        }))
    }

    /// `_direct_call`.
    fn direct_call(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let member = get_member_name(tree, node)?;
        if pystr::lower(&member) != "invoke" {
            return None;
        }
        let Ps1::InvokeMember { object, arguments, access, .. } = tree.kind(node) else { return None };
        if *access != AccessKind::Instance || arguments.len() != 2 {
            return None;
        }
        let (object, invoked) = (*object, arguments.clone());
        if !is_builtin_variable_in(tree, Some(invoked[0]), &["null"]) {
            return None;
        }
        let arguments = invocation_arguments(tree, invoked[1])?;
        let (receiver, name, lookup_arguments) = reflection_lookup(tree, object, "getmethod", 2)?;
        let types = type_array(tree, lookup_arguments[1])?;
        if types.len() != arguments.len() {
            return None;
        }
        let resolved = resolve_type(type_expression_name(tree, receiver).as_str())?;
        let record = member_record(&resolved, &name).ok()?;
        if str_of(record, "kind") != Some("method") || str_of(record, "source") != Some("reflection") {
            return None;
        }
        if CONCRETE_GENERIC_METHODS.contains(&(resolved.generic_definition(), pystr::lower(&name))) {
            return None;
        }
        let spelled = canonical_member(&resolved, &name)?;
        if name != spelled {
            return None;
        }
        let mut overloads = static_overloads(&resolved, &name);
        overloads.extend(instance_overloads(&resolved, &name));
        let matching: Vec<&Json> = overloads.iter().copied().filter(|o| matches_type_array(o, &types)).collect();
        if matching.len() != 1 || !is_true(matching[0].get("static")) {
            return None;
        }
        let selected = matching[0];
        match spells_a_concrete_type(selected.get("returns")) {
            None => return None,
            Some(returns) if returns == named_type("System.Void") => return None,
            _ => {}
        }
        if parameters_of(selected).iter().any(|p| spells_a_concrete_type(p.get("type")).is_none()) {
            return None;
        }
        let calls = self.base.calls.clone();
        let mut judged: Vec<TypeName> = Vec::new();
        for (&argument, parameter) in arguments.iter().zip(parameters_of(selected)) {
            let origin = self.base.with_typing(|typed, origin| {
                non_null_type(tree, argument, Some(typed), Some(origin), calls.as_deref().map(|c| c as &dyn Calls))
            });
            match origin {
                Some(origin) if argument_binds_identically(&origin, parameter) => judged.push(origin),
                _ => return None,
            }
        }
        let applicable: Vec<&Json> = overloads
            .iter()
            .copied()
            .filter(|overload| {
                let parameters = parameters_of(overload);
                parameters.len() == arguments.len()
                    && judged.iter().zip(parameters).all(|(origin, parameter)| {
                        is_assignable_to(origin, str_of(parameter, "type").unwrap_or("")) == Some(true)
                    })
            })
            .collect();
        if applicable.len() != 1 || !std::ptr::eq(applicable[0], selected) {
            return None;
        }
        Some(tree.add(Ps1::InvokeMember {
            object: Some(receiver),
            member: None,
            member_name: name,
            arguments,
            access: AccessKind::Static,
        }))
    }
}

impl Transformer<Ps1> for ReflectionMembers {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        // `VariableTypeAwareTransformer.visit` and `Visitor.visit`.
        if !tree.enter(2) {
            return None;
        }
        let root = self.base.enter_root(&mut self.state, tree, node);
        let mut result = None;
        if !tree.failed() {
            result = match tree.kind(node) {
                Ps1::InvokeMember { .. } => handler(tree, |tree| self.visit_invoke_member(tree, node)),
                _ => {
                    generic_visit(self, tree, node);
                    None
                }
            };
        }
        if root {
            self.base.leave_root();
        }
        tree.leave(2);
        if tree.failed() {
            return None;
        }
        result
    }
}

/// The transformer class `Ps1ReflectionMembers`.
pub fn spec() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1ReflectionMembers", || Box::new(ReflectionMembers::new()))
}
