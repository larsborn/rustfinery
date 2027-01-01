//! Which object the value of an expression may be: a port of
//! `refinery.lib.scripts.ps1.analysis.identity`.
//!
//! PowerShell hands objects on rather than copying them, and several expressions give back the
//! very object one of their operands evaluated to. [`object_sources`] is the one place that reads
//! them; it reads the tree and the type names it spells and nothing else.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use num_bigint::BigInt;

use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data;
use crate::scripts::ps1::dotnet;
use crate::scripts::ps1::model::{integer_value, AccessKind, Ps1, Ps1Tree, ScopeModifier};

/// `Ps1ObjectSources`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ObjectSources {
    pub operand: Option<NodeId>,
    pub made_here: bool,
    pub unknown: bool,
}

impl ObjectSources {
    /// `Ps1ObjectSources(operand)`.
    pub fn of(operand: Option<NodeId>) -> ObjectSources {
        ObjectSources { operand, made_here: false, unknown: false }
    }

    /// `certain`: whether the value is the object of `operand` and nothing else.
    pub fn certain(&self) -> bool {
        self.operand.is_some() && !self.made_here && !self.unknown
    }
}

/// `Ps1Passage`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Passage {
    pub expression: NodeId,
    pub certain: bool,
    pub whole: bool,
}

/// `_UNKNOWN`.
pub const UNKNOWN: ObjectSources = ObjectSources { operand: None, made_here: false, unknown: true };

/// `_MADE_HERE`.
pub const MADE_HERE: ObjectSources = ObjectSources { operand: None, made_here: true, unknown: false };

/// `_IDENTITY_MEMBERS`.
const IDENTITY_MEMBERS: [&str; 4] = ["baseobject", "immediatebaseobject", "psobject", "syncroot"];

/// `_LOCAL_QUALIFIERS`.
fn is_local_qualifier(scope: ScopeModifier) -> bool {
    matches!(scope, ScopeModifier::None | ScopeModifier::Local | ScopeModifier::Private)
}

/// `get_member_name` over the two fields of the arena's member: the string `member_name` where
/// `member` is `None`, the value of a string literal, and `None` for anything else.
pub fn member_name(tree: &Ps1Tree, member: Option<NodeId>, member_name: &str) -> Option<String> {
    match member {
        None => Some(member_name.to_string()),
        Some(node) => match tree.kind(node) {
            Ps1::StringLiteral { value, .. } => Some(value.clone()),
            _ => None,
        },
    }
}

/// `object_sources(expression)` with the default *trusts*, which trusts no command name.
pub fn object_sources(tree: &Ps1Tree, expression: NodeId) -> ObjectSources {
    object_sources_trusting(tree, expression, &|_| false)
}

/// `object_sources(expression, trusts)`.
pub fn object_sources_trusting(tree: &Ps1Tree, expression: NodeId, trusts: &dyn Fn(&str) -> bool) -> ObjectSources {
    match tree.kind(expression) {
        Ps1::ParenExpression { expression: inner } => match inner {
            None => UNKNOWN,
            Some(_) => ObjectSources::of(*inner),
        },
        Ps1::CastExpression { .. } => converted(tree, expression),
        Ps1::BinaryExpression { .. } => operated(tree, expression),
        Ps1::AssignmentExpression { .. } => assigned(tree, expression),
        Ps1::ArrayExpression { .. } => collected(tree, expression),
        Ps1::MemberAccess { .. } => member(tree, expression),
        Ps1::InvokeMember { .. } => {
            if constructs_an_array(tree, expression) {
                MADE_HERE
            } else {
                UNKNOWN
            }
        }
        Ps1::CommandInvocation { .. } => {
            if makes_an_object(tree, expression, trusts) {
                MADE_HERE
            } else {
                UNKNOWN
            }
        }
        Ps1::ArrayLiteral { .. }
        | Ps1::HashLiteral { .. }
        | Ps1::ScriptBlock { .. }
        | Ps1::RangeExpression { .. }
        | Ps1::UnaryExpression { .. }
        | Ps1::StringLiteral { .. }
        | Ps1::HereString { .. }
        | Ps1::ExpandableString { .. }
        | Ps1::ExpandableHereString { .. }
        | Ps1::IntegerLiteral { .. }
        | Ps1::RealLiteral { .. } => MADE_HERE,
        _ => UNKNOWN,
    }
}

/// `passage_out_of`.
pub fn passage_out_of(tree: &Ps1Tree, node: NodeId) -> Option<Passage> {
    let mut outer = tree.parent(node)?;
    match tree.kind(outer) {
        Ps1::ExpressionStatement { .. } => {
            outer = tree.parent(outer)?;
            if !matches!(tree.kind(outer), Ps1::ArrayExpression { .. }) {
                return None;
            }
        }
        Ps1::AssignmentExpression { value, .. } => {
            if *value != Some(node) {
                return None;
            }
            if let Some(parent) = tree.parent(outer) {
                if matches!(tree.kind(parent), Ps1::ExpressionStatement { .. }) {
                    return None;
                }
            }
        }
        _ => {}
    }
    if !tree.kind(outer).is_expression() {
        return None;
    }
    let sources = object_sources(tree, outer);
    if sources.operand != Some(node) {
        return None;
    }
    Some(Passage { expression: outer, certain: sources.certain(), whole: !sources.unknown })
}

/// `_converted`.
fn converted(tree: &Ps1Tree, cast: NodeId) -> ObjectSources {
    if ast::is_reference_cast(tree, Some(cast)) {
        return UNKNOWN;
    }
    match tree.kind(cast) {
        Ps1::CastExpression { type_name, operand } => {
            if data::is_type(type_name, "System.Void") {
                return MADE_HERE;
            }
            ObjectSources { operand: *operand, made_here: true, unknown: false }
        }
        _ => UNKNOWN,
    }
}

/// `_operated`.
fn operated(tree: &Ps1Tree, expression: NodeId) -> ObjectSources {
    let (left, operator, right) = match tree.kind(expression) {
        Ps1::BinaryExpression { left, operator, right } => (*left, pystr::lower(operator), *right),
        _ => return UNKNOWN,
    };
    match operator.as_str() {
        "-as" => ObjectSources { operand: left, made_here: true, unknown: false },
        "*" => {
            if is_a_count_other_than_one(tree, right) {
                MADE_HERE
            } else {
                ObjectSources { operand: left, made_here: true, unknown: false }
            }
        }
        "+" => {
            if is_never_null(tree, left) {
                MADE_HERE
            } else {
                ObjectSources { operand: right, made_here: true, unknown: false }
            }
        }
        _ => MADE_HERE,
    }
}

/// `_is_a_count_other_than_one`.
fn is_a_count_other_than_one(tree: &Ps1Tree, count: Option<NodeId>) -> bool {
    let count = match count {
        Some(count) => ast::unwrap_parens(tree, count),
        None => return false,
    };
    match tree.kind(count) {
        Ps1::IntegerLiteral { raw, .. } => integer_value(raw) != BigInt::from(1),
        _ => false,
    }
}

/// `_is_never_null`.
fn is_never_null(tree: &Ps1Tree, node: Option<NodeId>) -> bool {
    let node = match node {
        Some(node) => ast::unwrap_parens(tree, node),
        None => return false,
    };
    if let Ps1::Variable { name, scope: ScopeModifier::None, .. } = tree.kind(node) {
        let lowered = pystr::lower(name);
        if lowered == "true" || lowered == "false" {
            return true;
        }
    }
    matches!(
        tree.kind(node),
        Ps1::ArrayExpression { .. }
            | Ps1::ArrayLiteral { .. }
            | Ps1::ExpandableHereString { .. }
            | Ps1::ExpandableString { .. }
            | Ps1::HashLiteral { .. }
            | Ps1::HereString { .. }
            | Ps1::IntegerLiteral { .. }
            | Ps1::RealLiteral { .. }
            | Ps1::ScriptBlock { .. }
            | Ps1::StringLiteral { .. }
            | Ps1::TypeExpression { .. }
    )
}

/// `_assigned`.
fn assigned(tree: &Ps1Tree, assignment: NodeId) -> ObjectSources {
    let (target, operator, value) = match tree.kind(assignment) {
        Ps1::AssignmentExpression { target, operator, value } => (*target, operator.as_str(), *value),
        _ => return UNKNOWN,
    };
    if operator == "+=" {
        return ObjectSources { operand: value, made_here: true, unknown: false };
    }
    if operator != "=" {
        return UNKNOWN;
    }
    let mut target = target;
    while let Some(Ps1::ParenExpression { expression }) = target.map(|t| tree.kind(t)) {
        target = *expression;
    }
    if let Some(t) = target {
        match tree.kind(t) {
            Ps1::ArrayLiteral { .. } => return ObjectSources { operand: value, made_here: false, unknown: true },
            Ps1::Variable { name, scope, .. } => {
                if is_local_qualifier(*scope) && !constraints_in(tree, body_of(tree, t)).contains_key(&pystr::lower(name)) {
                    return ObjectSources::of(value);
                }
            }
            _ => {}
        }
    }
    ObjectSources { operand: value, made_here: true, unknown: false }
}

/// `_collected`.
fn collected(tree: &Ps1Tree, array: NodeId) -> ObjectSources {
    let body = match tree.kind(array) {
        Ps1::ArrayExpression { body } => body,
        _ => return MADE_HERE,
    };
    if body.len() != 1 {
        return MADE_HERE;
    }
    let expression = match tree.kind(body[0]) {
        Ps1::ExpressionStatement { expression: Some(expression) } => *expression,
        _ => return MADE_HERE,
    };
    let pure = ast::unwrap_parens(tree, expression);
    match tree.kind(pure) {
        Ps1::ArrayLiteral { .. } | Ps1::ArrayExpression { .. } => ObjectSources::of(Some(expression)),
        Ps1::CastExpression { type_name, .. } if !ast::is_reference_cast(tree, Some(pure)) => {
            if names_an_array_type(type_name) {
                ObjectSources::of(Some(expression))
            } else {
                MADE_HERE
            }
        }
        Ps1::Variable { .. } if may_be_a_typed_array(tree, pure) => {
            ObjectSources { operand: Some(expression), made_here: true, unknown: false }
        }
        _ => MADE_HERE,
    }
}

/// `_member`.
fn member(tree: &Ps1Tree, access: NodeId) -> ObjectSources {
    match tree.kind(access) {
        Ps1::MemberAccess { object, member, member_name: name, access } => {
            if *access == AccessKind::Static {
                return UNKNOWN;
            }
            match member_name(tree, *member, name) {
                None => ObjectSources { operand: *object, made_here: false, unknown: true },
                Some(name) if IDENTITY_MEMBERS.contains(&pystr::lower(&name).as_str()) => {
                    ObjectSources { operand: *object, made_here: false, unknown: true }
                }
                Some(_) => UNKNOWN,
            }
        }
        _ => UNKNOWN,
    }
}

/// `_constructs_an_array`.
fn constructs_an_array(tree: &Ps1Tree, call: NodeId) -> bool {
    match tree.kind(call) {
        Ps1::InvokeMember { object: Some(object), member, member_name: name, access: AccessKind::Static, .. } => {
            let type_name = match tree.kind(*object) {
                Ps1::TypeExpression { name } => name,
                _ => return false,
            };
            match member_name(tree, *member, name) {
                Some(name) => pystr::lower(&name) == "new" && names_an_array_type(type_name),
                None => false,
            }
        }
        _ => false,
    }
}

/// `_makes_an_object`.
fn makes_an_object(tree: &Ps1Tree, cmd: NodeId, trusts: &dyn Fn(&str) -> bool) -> bool {
    let name = match ast::get_command_name(tree, cmd) {
        Some(name) => name,
        None => return false,
    };
    if !trusts(&pystr::lower(&name)) {
        return false;
    }
    match ast::extract_new_object(tree, cmd) {
        Some((type_name, arguments)) => arguments.is_empty() || names_an_array_type(&type_name),
        None => false,
    }
}

/// `_names_an_array_type`.
fn names_an_array_type(name: &str) -> bool {
    dotnet::parse_type_name(name).is_some_and(|parsed| parsed.is_array())
}

/// `_may_be_a_typed_array`.
fn may_be_a_typed_array(tree: &Ps1Tree, var: NodeId) -> bool {
    match tree.kind(var) {
        Ps1::Variable { name, scope, .. } => {
            if !is_local_qualifier(*scope) {
                return false;
            }
            let name = pystr::lower(name);
            if name == "args" {
                return true;
            }
            constraints_in(tree, body_of(tree, var)).get(&name).copied().unwrap_or(false)
        }
        _ => false,
    }
}

/// `_body_of`.
fn body_of(tree: &Ps1Tree, node: NodeId) -> NodeId {
    let mut cursor = node;
    while let Some(parent) = tree.parent(cursor) {
        if tree.kind(parent).is_code() {
            return parent;
        }
        cursor = parent;
    }
    cursor
}

type Constraints = Rc<HashMap<String, bool>>;

thread_local! {
    /// The memo of `_constraints_in` while [`memoized`] runs, keyed by body.
    static CONSTRAINED: RefCell<Option<HashMap<NodeId, Constraints>>> = const { RefCell::new(None) };
}

/// Runs `work` with `_constraints_in` memoized per body, as the reference memoizes it per body
/// and mutation epoch. The caller promises that the tree is not edited while `work` runs and that
/// `work` reads one tree only (a `NodeId` does not name its tree). Outside of this the result is
/// computed afresh on every call, which is the same answer.
pub fn memoized<R>(work: impl FnOnce() -> R) -> R {
    let armed = CONSTRAINED.with(|memo| {
        let mut memo = memo.borrow_mut();
        if memo.is_some() {
            return false;
        }
        *memo = Some(HashMap::new());
        true
    });
    struct Disarm(bool);
    impl Drop for Disarm {
        fn drop(&mut self) {
            if self.0 {
                CONSTRAINED.with(|memo| *memo.borrow_mut() = None);
            }
        }
    }
    let _disarm = Disarm(armed);
    work()
}

/// `_constraints_in`.
fn constraints_in(tree: &Ps1Tree, body: NodeId) -> Constraints {
    if let Some(found) = CONSTRAINED.with(|memo| memo.borrow().as_ref().and_then(|m| m.get(&body).cloned())) {
        return found;
    }
    let found = Rc::new(collect_constraints(tree, body));
    CONSTRAINED.with(|memo| {
        if let Some(memo) = memo.borrow_mut().as_mut() {
            memo.insert(body, found.clone());
        }
    });
    found
}

/// `_collect_constraints`.
fn collect_constraints(tree: &Ps1Tree, body: NodeId) -> HashMap<String, bool> {
    let mut constrained: HashMap<String, bool> = HashMap::new();
    let mut stack: Vec<NodeId> = tree.children(body);
    while let Some(node) = stack.pop() {
        if matches!(tree.kind(node), Ps1::ScriptBlock { .. }) {
            continue;
        }
        stack.extend(tree.children(node));
        let mut named: Option<NodeId> = None;
        let mut type_name: Option<String> = None;
        match tree.kind(node) {
            Ps1::Variable { .. } => {
                named = Some(node);
                type_name = ast::target_constraint(tree, node);
            }
            Ps1::ParameterDeclaration { attributes, variable, .. } => {
                for &attribute in attributes {
                    if let Ps1::TypeExpression { name } = tree.kind(attribute) {
                        named = *variable;
                        type_name = Some(name.clone());
                    }
                }
            }
            _ => {}
        }
        let (named, type_name) = match (named, type_name) {
            (Some(named), Some(type_name)) => (named, type_name),
            _ => continue,
        };
        if let Ps1::Variable { name, scope, .. } = tree.kind(named) {
            if !is_local_qualifier(*scope) {
                continue;
            }
            let name = pystr::lower(name);
            let previous = constrained.get(&name).copied().unwrap_or(false);
            constrained.insert(name, previous || names_an_array_type(&type_name));
        }
    }
    constrained
}
