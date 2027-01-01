//! A port of `refinery.lib.scripts.js.deobfuscation.nameproxy`.
//!
//! An object literal whose members stand for names: each key has a getter that answers with one
//! name, with `typeof` of one name or with a literal, a setter that stores into one name, or a
//! method that calls one name with its own arguments. An access through such an object means what
//! the same access on the name means, and [`NameProxy::stand_in`] writes that access down.
//!
//! ```text
//! {
//!   get k() { return V; },
//!   set k(v) { V = v; },
//!   get t() { return typeof W; },
//!   c(...a) { return F(...a); },
//! }
//! ```

use indexmap::IndexMap;

use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::model::{
    enclosing_operator, is_invocation_target, reference_role, tolerates_unresolvable, Role, SemanticModel,
};
use crate::scripts::js::deobfuscation::helpers::{access_key, is_literal, property_key};
use crate::scripts::js::model::{strip_parens, Js, JsTree, PropertyKind};

/// `Reading`: what a getter answers with: a name, `typeof` of a name, or a literal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reading {
    Name,
    Typeof,
    Literal,
}

impl Reading {
    pub fn value(self) -> &'static str {
        match self {
            Reading::Name => "name",
            Reading::Typeof => "typeof",
            Reading::Literal => "literal",
        }
    }
}

/// `NameMember`: the members one key of the object has.
#[derive(Clone, Debug, Default)]
pub struct NameMember {
    pub reading: Option<Reading>,
    pub read: Option<NodeId>,
    pub stored: Option<NodeId>,
    pub called: Option<NodeId>,
    pub paired: bool,
}

/// `StandIn`: what an access through the object is written as on the names. `names` pairs each
/// identifier written with the identifier inside the member it stands for.
#[derive(Clone, Debug)]
pub struct StandIn {
    pub node: NodeId,
    pub names: Vec<(NodeId, NodeId)>,
    pub late: Option<NodeId>,
    pub receiver: bool,
}

/// `_OWN_NAMES`.
const OWN_NAMES: [&str; 2] = ["arguments", "eval"];

fn identifier_name(tree: &JsTree, node: Option<NodeId>) -> Option<&str> {
    match node.map(|n| tree.kind(n)) {
        Some(Js::Identifier { name, .. }) => Some(name.as_str()),
        _ => None,
    }
}

fn block_body(tree: &JsTree, block: Option<NodeId>) -> Option<&[NodeId]> {
    match block.map(|b| tree.kind(b)) {
        Some(Js::BlockStatement { body, .. }) => Some(body.as_slice()),
        _ => None,
    }
}

/// `_single_return`.
fn single_return(tree: &JsTree, function: NodeId) -> Option<NodeId> {
    let body = block_body(tree, tree.kind(function).function_body())?;
    if body.len() != 1 {
        return None;
    }
    match tree.kind(body[0]) {
        Js::ReturnStatement { argument } => *argument,
        _ => None,
    }
}

/// `_plain`.
fn plain(tree: &JsTree, function: Option<NodeId>) -> Option<NodeId> {
    let function = function?;
    match tree.kind(function) {
        Js::FunctionExpression { generator: false, is_async: false, .. } => Some(function),
        _ => None,
    }
}

fn params(tree: &JsTree, function: NodeId) -> &[NodeId] {
    tree.kind(function).function_params().unwrap_or(&[])
}

/// `_getter`.
fn getter(tree: &JsTree, function: NodeId) -> Option<(Reading, NodeId)> {
    if !params(tree, function).is_empty() {
        return None;
    }
    let value = single_return(tree, function);
    if let Some(name) = identifier_name(tree, value) {
        if name != "arguments" {
            return Some((Reading::Name, value.unwrap()));
        }
    }
    if let Some(v) = value {
        if let Js::UnaryExpression { operator, operand, .. } = tree.kind(v) {
            if operator == "typeof" {
                if let Some(name) = identifier_name(tree, *operand) {
                    if name != "arguments" {
                        return Some((Reading::Typeof, operand.unwrap()));
                    }
                }
            }
        }
        if is_literal(tree, v) {
            return Some((Reading::Literal, v));
        }
    }
    None
}

/// `_setter`.
fn setter(tree: &JsTree, function: NodeId, model: &SemanticModel) -> Option<NodeId> {
    let ps = params(tree, function);
    if ps.len() != 1 {
        return None;
    }
    let parameter = ps[0];
    let parameter_name = identifier_name(tree, Some(parameter))?;
    let body = block_body(tree, tree.kind(function).function_body())?;
    if body.len() != 1 {
        return None;
    }
    let store = match tree.kind(body[0]) {
        Js::ReturnStatement { argument } => *argument,
        Js::ExpressionStatement { expression, .. } => *expression,
        _ => return None,
    };
    let Some(Js::AssignmentExpression { left, operator, right }) = store.map(|s| tree.kind(s)) else { return None };
    if operator != "=" {
        return None;
    }
    let target_name = identifier_name(tree, *left)?;
    identifier_name(tree, *right)?;
    if OWN_NAMES.contains(&target_name) || target_name == parameter_name {
        return None;
    }
    if model.resolve(tree, right.unwrap()) != model.binding_of(tree, parameter) {
        return None;
    }
    *left
}

/// `_method`.
fn method(tree: &JsTree, function: NodeId, model: &SemanticModel) -> Option<NodeId> {
    let ps = params(tree, function);
    if ps.len() != 1 {
        return None;
    }
    let Js::RestElement { argument: rest_argument } = tree.kind(ps[0]) else { return None };
    identifier_name(tree, *rest_argument)?;
    let call = single_return(tree, function)?;
    let Js::CallExpression { callee, arguments, optional, .. } = tree.kind(call) else { return None };
    if *optional {
        return None;
    }
    let callee_name = identifier_name(tree, *callee)?;
    if OWN_NAMES.contains(&callee_name) || arguments.len() != 1 {
        return None;
    }
    let Js::SpreadElement { argument: spread_argument } = tree.kind(arguments[0]) else { return None };
    identifier_name(tree, *spread_argument)?;
    if model.resolve(tree, spread_argument.unwrap()) != model.binding_of(tree, rest_argument.unwrap()) {
        return None;
    }
    *callee
}

/// `_same_name`.
fn same_name(tree: &JsTree, model: &SemanticModel, a: NodeId, b: NodeId) -> bool {
    identifier_name(tree, Some(a)) == identifier_name(tree, Some(b)) && model.resolve(tree, a) == model.resolve(tree, b)
}

/// `NameProxy`: an object literal whose members stand for names, read by [`NameProxy::read`].
#[derive(Clone, Debug)]
pub struct NameProxy {
    pub members: IndexMap<String, NameMember>,
}

impl NameProxy {
    pub fn new(members: IndexMap<String, NameMember>) -> NameProxy {
        NameProxy { members }
    }

    /// `NameProxy.read`: the members of `literal`, or `None` where one of them stands for no name
    /// or a key is given twice.
    pub fn read(tree: &JsTree, literal: NodeId, model: &SemanticModel) -> Option<NameProxy> {
        let Js::ObjectExpression { properties, .. } = tree.kind(literal) else { return None };
        let mut members: IndexMap<String, NameMember> = IndexMap::new();
        for &prop in properties {
            let Js::Property { value, method: is_method, kind, .. } = tree.kind(prop) else { return None };
            let function = plain(tree, *value)?;
            let key = property_key(tree, prop)?;
            let member = members.entry(key).or_default();
            if member.called.is_some() {
                return None;
            }
            match kind {
                PropertyKind::Get => {
                    if member.reading.is_some() {
                        return None;
                    }
                    let (reading, read) = getter(tree, function)?;
                    member.reading = Some(reading);
                    member.read = Some(read);
                }
                PropertyKind::Set => {
                    if member.stored.is_some() {
                        return None;
                    }
                    member.stored = Some(setter(tree, function, model)?);
                }
                _ if *is_method && member.reading.is_none() && member.stored.is_none() => {
                    member.called = Some(method(tree, function, model)?);
                }
                _ => return None,
            }
        }
        for member in members.values_mut() {
            member.paired = member.reading == Some(Reading::Name)
                && identifier_name(tree, member.read).is_some()
                && member.stored.is_some()
                && same_name(tree, model, member.read.unwrap(), member.stored.unwrap());
        }
        Some(NameProxy { members })
    }

    /// `NameProxy.stand_in`: what the access `member`, whose object is a reference to this
    /// object, is written as on the names (the identifiers written are added to the tree,
    /// unattached), or `None`.
    pub fn stand_in(&self, tree: &mut JsTree, member: NodeId) -> Option<StandIn> {
        let key = access_key(tree, member)?;
        let entry = self.members.get(&key)?;
        let operator = enclosing_operator(tree, member);
        if let Some(op) = operator {
            if matches!(tree.kind(op), Js::UnaryExpression { operator, .. } if operator == "delete") {
                return None;
            }
        }
        let role = reference_role(tree, member);
        if role == Role::Read {
            return self.read_inner(tree, member, entry, operator);
        }
        if matches!(tree.kind(member), Js::MemberExpression { optional: true, .. }) {
            return None;
        }
        let stored = entry.stored?;
        let stored_name = identifier_name(tree, Some(stored)).unwrap_or("").to_string();
        if role == Role::Write {
            let written = tree.add(Js::identifier(stored_name));
            return Some(StandIn { node: written, names: vec![(written, stored)], late: None, receiver: false });
        }
        let op = operator?;
        let writes_it = match tree.kind(op) {
            Js::AssignmentExpression { left, .. } => strip_parens(tree, *left) == Some(member),
            Js::UpdateExpression { argument, .. } => strip_parens(tree, *argument) == Some(member),
            _ => false,
        };
        if !writes_it || !entry.paired {
            return None;
        }
        let written = tree.add(Js::identifier(stored_name));
        Some(StandIn { node: written, names: vec![(written, stored)], late: None, receiver: false })
    }

    /// `NameProxy._read`.
    fn read_inner(&self, tree: &mut JsTree, member: NodeId, entry: &NameMember, operator: Option<NodeId>) -> Option<StandIn> {
        let invoked = is_invocation_target(tree, member);
        if let Some(called) = entry.called {
            let op = operator?;
            let Js::CallExpression { callee, optional, .. } = tree.kind(op) else { return None };
            if !invoked || strip_parens(tree, *callee) != Some(member) || *optional {
                return None;
            }
            let name = identifier_name(tree, Some(called)).unwrap_or("").to_string();
            let written = tree.add(Js::identifier(name));
            return Some(StandIn { node: written, names: vec![(written, called)], late: Some(op), receiver: false });
        }
        let read = entry.read?;
        if entry.reading == Some(Reading::Literal) {
            if invoked {
                return None;
            }
            let copy = tree.clone_node(read);
            return Some(StandIn { node: copy, names: Vec::new(), late: None, receiver: false });
        }
        let name = identifier_name(tree, Some(read)).expect("a getter reading a name").to_string();
        if entry.reading == Some(Reading::Typeof) {
            if invoked {
                return None;
            }
            let written = tree.add(Js::identifier(name));
            let node = tree.add(Js::UnaryExpression { operator: "typeof".into(), operand: Some(written), prefix: true });
            return Some(StandIn { node, names: vec![(written, read)], late: None, receiver: false });
        }
        if tolerates_unresolvable(tree, member) {
            return None;
        }
        if invoked && name == "eval" {
            return None;
        }
        let written = tree.add(Js::identifier(name));
        Some(StandIn { node: written, names: vec![(written, read)], late: None, receiver: invoked })
    }
}
