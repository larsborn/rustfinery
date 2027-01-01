//! Where the object a variable occurrence reads goes once the expression around it has run: a
//! port of `refinery.lib.scripts.ps1.analysis.handoff`.
//!
//! [`object_handoff`] classifies a read and [`assignment_handoff`] an assignment used as a value
//! by which place keeps the object ([`Handoff`]); what a command or a call is believed to let go
//! of is what a [`CallTrust`] allows. [`binds_a_name`] is the command test the reference exports.

use std::rc::Rc;

use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::ast::{binds_parameter, get_command_name, get_member_name, unwrap_assignment_target};
use crate::scripts::ps1::data;
use crate::scripts::ps1::model::{AccessKind, ArgumentKind, Ps1, Ps1Tree};

use super::arguments::{keeps_nothing, RECEIVER};
use super::identity::passage_out_of;
use super::model::written_slots_of;
use super::naming::{named_references, NameRole};
use super::values::{read, resolve_expression_type};

/// `Ps1Handoff`: what keeps the object a read produces once the expression around it has run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Handoff {
    Nowhere = 0,
    Parts = 1,
    Object = 2,
}

impl Handoff {
    /// `widest`: whichever of the two keeps more of the object.
    pub fn widest(self, other: Handoff) -> Handoff {
        if self >= other {
            self
        } else {
            other
        }
    }

    /// The name of the enumeration member in the reference.
    pub fn name(self) -> &'static str {
        match self {
            Handoff::Nowhere => "NOWHERE",
            Handoff::Parts => "PARTS",
            Handoff::Object => "OBJECT",
        }
    }
}

/// `_CONSUMING_COMMANDS`.
const CONSUMING_COMMANDS: &[&str] =
    &["out-host", "out-null", "out-string", "write-debug", "write-host", "write-verbose", "write-warning"];
/// `_PASSING_COMMANDS`.
const PASSING_COMMANDS: &[&str] = &["write-output"];
/// `_FILTERING_COMMANDS`.
const FILTERING_COMMANDS: &[&str] = &["select-object", "sort-object", "where-object"];

/// `binds_a_name`: whether *cmd* gives one of the values it is handed to a name that outlives it.
pub fn binds_a_name(tree: &Ps1Tree, cmd: NodeId) -> bool {
    named_references(tree, cmd).iter().any(|reference| reference.role != NameRole::Reads)
}

/// `Ps1CallTrust`: whether a command name still runs the command it names (`trusts`, handed the
/// lowercased name), and whether no code this analysis cannot read has run by the time a node is
/// evaluated (`closed_at`).
#[derive(Clone)]
pub struct CallTrust {
    pub trusts: Rc<dyn Fn(&str) -> bool>,
    pub closed_at: Rc<dyn Fn(&Ps1Tree, NodeId) -> bool>,
}

/// `object_handoff`: what keeps the object *var* reads once the expression around it has run.
pub fn object_handoff(tree: &Ps1Tree, var: NodeId, trust: &CallTrust) -> Handoff {
    climb(tree, var, Position { depth: 0, streamed: false }, trust)
}

/// `assignment_handoff`: what keeps the object *assignment* stores, apart from its own target.
pub fn assignment_handoff(tree: &Ps1Tree, assignment: NodeId, trust: &CallTrust) -> Handoff {
    if !yields_its_value(tree, assignment) {
        return Handoff::Nowhere;
    }
    climb(tree, assignment, Position { depth: 0, streamed: false }, trust)
}

/// `_Position`.
#[derive(Clone, Copy, Debug)]
struct Position {
    depth: i64,
    streamed: bool,
}

/// `_STREAMING_PARENTS`.
fn is_streaming_parent(kind: &Ps1) -> bool {
    matches!(kind, Ps1::Pipeline { .. } | Ps1::PipelineElement { .. } | Ps1::ExpressionStatement { .. } | Ps1::ReturnStatement { .. })
}

/// `_wrapped`.
fn wrapped(depth: i64) -> i64 {
    if depth >= 0 {
        depth + 1
    } else {
        depth
    }
}

/// `_unrolled`.
fn unrolled(depth: i64) -> i64 {
    if depth > 0 {
        depth - 1
    } else {
        depth.min(-1)
    }
}

/// `_kept`.
fn kept(depth: i64) -> Handoff {
    if depth >= 0 {
        Handoff::Object
    } else {
        Handoff::Parts
    }
}

/// `_takes_a_part`.
fn takes_a_part(tree: &Ps1Tree, node: NodeId) -> bool {
    match tree.kind(node) {
        Ps1::InvokeMember { .. } => get_member_name(tree, node).is_some(),
        _ => true,
    }
}

/// `_is_no_enumerate`.
fn is_no_enumerate(tree: &Ps1Tree, cmd: NodeId) -> bool {
    let Ps1::CommandInvocation { arguments, .. } = tree.kind(cmd) else {
        return false;
    };
    arguments.iter().any(|&argument| match tree.kind(argument) {
        Ps1::CommandArgument { kind, name, .. } => *kind != ArgumentKind::Positional && binds_parameter(name, "noenumerate"),
        _ => false,
    })
}

/// `_hands_only_constants`.
fn hands_only_constants(tree: &Ps1Tree, cmd: NodeId) -> bool {
    let Ps1::CommandInvocation { arguments, .. } = tree.kind(cmd) else {
        return true;
    };
    for &argument in arguments {
        let value = match tree.kind(argument) {
            Ps1::CommandArgument { value, .. } => *value,
            _ => Some(argument),
        };
        if let Some(value) = value {
            if read(tree, Some(value)).is_unknown() {
                return false;
            }
        }
    }
    true
}

/// `_yields_its_value`.
fn yields_its_value(tree: &Ps1Tree, assignment: NodeId) -> bool {
    !tree.parent(assignment).is_some_and(|p| matches!(tree.kind(p), Ps1::ExpressionStatement { .. }))
}

/// `_is_a_store_target`.
fn is_a_store_target(tree: &Ps1Tree, index: NodeId) -> bool {
    let mut cursor = index;
    let mut parent = tree.parent(cursor);
    while let Some(p) = parent {
        if !matches!(tree.kind(p), Ps1::ParenExpression { .. } | Ps1::CastExpression { .. } | Ps1::ArrayLiteral { .. }) {
            break;
        }
        cursor = p;
        parent = tree.parent(cursor);
    }
    match parent.map(|p| tree.kind(p)) {
        Some(Ps1::AssignmentExpression { target, .. }) => *target == Some(cursor),
        _ => false,
    }
}

/// `_is_a_method_body`.
fn is_a_method_body(tree: &Ps1Tree, block: NodeId) -> bool {
    let Some(definition) = tree.parent(block) else {
        return false;
    };
    matches!(tree.kind(definition), Ps1::FunctionDefinition { .. })
        && tree.parent(definition).is_some_and(|m| matches!(tree.kind(m), Ps1::MethodMember { .. }))
}

/// `_assigned`.
fn assigned(tree: &Ps1Tree, assignment: NodeId, at: Position) -> Handoff {
    let Ps1::AssignmentExpression { target, operator, .. } = tree.kind(assignment) else {
        return kept(at.depth);
    };
    let target = unwrap_assignment_target(tree, *target);
    if operator == "=" && target.is_some_and(|t| matches!(tree.kind(t), Ps1::ArrayLiteral { .. })) {
        return kept(unrolled(at.depth));
    }
    kept(at.depth)
}

/// `_climb`.
fn climb(tree: &Ps1Tree, start: NodeId, at: Position, trust: &CallTrust) -> Handoff {
    let Position { mut depth, mut streamed } = at;
    let mut cursor = start;
    loop {
        let Some(parent) = tree.parent(cursor) else {
            return Handoff::Nowhere;
        };
        let parent_kind = tree.kind(parent);
        if streamed && !is_streaming_parent(parent_kind) {
            depth = wrapped(depth);
            streamed = false;
        }
        if let Ps1::AssignmentExpression { value, .. } = parent_kind {
            if *value != Some(cursor) {
                return Handoff::Nowhere;
            }
            let held = assigned(tree, parent, Position { depth, streamed });
            if !yields_its_value(tree, parent) {
                return held;
            }
            return held.widest(climb(tree, parent, Position { depth, streamed: false }, trust));
        }
        if let Some(passage) = passage_out_of(tree, cursor) {
            cursor = passage.expression;
            continue;
        }
        match parent_kind {
            Ps1::BinaryExpression { operator, .. } if pystr::lower(operator) == "-as" => return Handoff::Nowhere,
            Ps1::ArrayLiteral { .. } | Ps1::HashLiteral { .. } => depth = wrapped(depth),
            Ps1::IndexExpression { object, index } => {
                if *object != Some(cursor) {
                    if *index == Some(cursor) && is_a_store_target(tree, parent) {
                        return kept(depth);
                    }
                    return Handoff::Nowhere;
                }
                if takes_a_part(tree, parent) {
                    depth = unrolled(depth);
                }
            }
            Ps1::MemberAccess { object, .. } => {
                if *object != Some(cursor) {
                    return Handoff::Nowhere;
                }
                if takes_a_part(tree, parent) {
                    depth = unrolled(depth);
                }
            }
            Ps1::InvokeMember { object, arguments, .. } => {
                if *object != Some(cursor) {
                    if arguments.contains(&cursor) {
                        return kept_by_callee(tree, parent, cursor, depth, trust);
                    }
                    return Handoff::Nowhere;
                }
                if hands_its_receiver_on(tree, parent) {
                    return kept(unrolled(depth));
                }
                if takes_a_part(tree, parent) {
                    depth = unrolled(depth);
                }
            }
            Ps1::BinaryExpression { .. } | Ps1::UnaryExpression { .. } => {
                if depth <= 0 {
                    depth = unrolled(depth);
                }
            }
            Ps1::CommandInvocation { name, .. } => {
                if *name == Some(cursor) {
                    return Handoff::Nowhere;
                }
                if let Some(held) = handed_to_command(tree, parent, depth, trust) {
                    return held;
                }
                if !is_no_enumerate(tree, parent) {
                    depth = unrolled(depth);
                }
                streamed = true;
            }
            Ps1::Pipeline { .. } => return piped(tree, parent, cursor, Position { depth, streamed }, trust),
            Ps1::ExpressionStatement { .. } | Ps1::ReturnStatement { .. } => {
                return written_out(tree, parent, Position { depth, streamed }, trust)
            }
            Ps1::ForEachLoop { iterable, .. } => {
                return if *iterable == Some(cursor) { kept(unrolled(depth)) } else { Handoff::Nowhere };
            }
            Ps1::SwitchStatement { value, .. } => {
                return if *value == Some(cursor) { kept(unrolled(depth)) } else { Handoff::Nowhere };
            }
            Ps1::ParameterDeclaration { default_value, .. } => {
                return if *default_value == Some(cursor) { kept(depth) } else { Handoff::Nowhere };
            }
            Ps1::PropertyMember { initial_value, .. } => {
                return if *initial_value == Some(cursor) { kept(depth) } else { Handoff::Nowhere };
            }
            Ps1::ThrowStatement { .. } => return kept(depth),
            Ps1::ExpandableString { .. } | Ps1::RangeExpression { .. } => return Handoff::Nowhere,
            Ps1::CommandArgument { .. } | Ps1::PipelineElement { .. } => {}
            other if other.is_expression() => return kept(depth),
            _ => return Handoff::Nowhere,
        }
        cursor = parent;
    }
}

/// `_hands_its_receiver_on`.
fn hands_its_receiver_on(tree: &Ps1Tree, call: NodeId) -> bool {
    let Ps1::InvokeMember { arguments, member, member_name, .. } = tree.kind(call) else {
        return false;
    };
    if arguments.iter().any(|&a| matches!(tree.kind(a), Ps1::ScriptBlock { .. })) {
        return true;
    }
    if member.is_some() {
        return true;
    }
    !written_slots_of(tree, call, member_name).slots.is_empty()
}

/// `_kept_by_callee`.
fn kept_by_callee(tree: &Ps1Tree, call: NodeId, argument: NodeId, depth: i64, trust: &CallTrust) -> Handoff {
    let Ps1::InvokeMember { member, member_name, arguments, .. } = tree.kind(call) else {
        return kept(depth);
    };
    if member.is_some() || !(trust.closed_at)(tree, call) {
        return kept(depth);
    }
    if keeps_nothing_call(tree, call, member_name) {
        return Handoff::Nowhere;
    }
    let written = written_slots_of(tree, call, member_name).slots;
    let slot = arguments.iter().position(|&candidate| candidate == argument).map(|p| p as i64);
    if written.is_empty() || written.contains(&RECEIVER) || slot.is_some_and(|s| written.contains(&s)) {
        return kept(depth);
    }
    kept(unrolled(depth))
}

/// `_keeps_nothing`.
fn keeps_nothing_call(tree: &Ps1Tree, call: NodeId, member: &str) -> bool {
    let Ps1::InvokeMember { object, access, .. } = tree.kind(call) else {
        return false;
    };
    let Some(named) = *object else {
        return false;
    };
    if *access == AccessKind::Static {
        let Ps1::TypeExpression { name } = tree.kind(named) else {
            return false;
        };
        return data::resolve_type(name.as_str()).is_some_and(|resolved| keeps_nothing(&resolved, member, true));
    }
    resolve_expression_type(tree, named, None).is_some_and(|resolved| keeps_nothing(&resolved, member, false))
}

/// `_handed_to_command`.
fn handed_to_command(tree: &Ps1Tree, cmd: NodeId, depth: i64, trust: &CallTrust) -> Option<Handoff> {
    if binds_a_name(tree, cmd) {
        return Some(kept(depth));
    }
    let Some(name) = get_command_name(tree, cmd) else {
        return Some(kept(depth));
    };
    let name = pystr::lower(&name);
    if !(trust.trusts)(&name) {
        return Some(kept(depth));
    }
    if CONSUMING_COMMANDS.contains(&name.as_str()) {
        return Some(Handoff::Nowhere);
    }
    if PASSING_COMMANDS.contains(&name.as_str()) {
        return None;
    }
    if FILTERING_COMMANDS.contains(&name.as_str()) && hands_only_constants(tree, cmd) {
        return None;
    }
    Some(kept(depth))
}

/// `_piped`.
fn piped(tree: &Ps1Tree, pipeline: NodeId, element: NodeId, at: Position, trust: &CallTrust) -> Handoff {
    let Position { mut depth, mut streamed } = at;
    let Ps1::Pipeline { elements } = tree.kind(pipeline) else {
        return kept(depth);
    };
    let Some(position) = elements.iter().position(|&candidate| candidate == element) else {
        return kept(depth);
    };
    for &following in &elements[position + 1..] {
        if !streamed {
            depth = unrolled(depth);
            streamed = true;
        }
        let command = match tree.kind(following) {
            Ps1::PipelineElement { expression, .. } => *expression,
            _ => None,
        };
        let Some(command) = command.filter(|&c| matches!(tree.kind(c), Ps1::CommandInvocation { .. })) else {
            return kept(depth);
        };
        if let Some(held) = handed_to_command(tree, command, depth, trust) {
            return held;
        }
    }
    climb(tree, pipeline, Position { depth, streamed }, trust)
}

/// `_written_out`.
fn written_out(tree: &Ps1Tree, statement: NodeId, at: Position, trust: &CallTrust) -> Handoff {
    let depth = if at.streamed { at.depth } else { unrolled(at.depth) };
    let written = Position { depth, streamed: true };
    let mut cursor = statement;
    loop {
        let Some(parent) = tree.parent(cursor) else {
            return Handoff::Nowhere;
        };
        match tree.kind(parent) {
            Ps1::Script { .. } => return Handoff::Nowhere,
            Ps1::ScriptBlock { .. } => {
                if !is_a_method_body(tree, parent) {
                    return kept(depth);
                }
                if matches!(tree.kind(statement), Ps1::ReturnStatement { .. }) {
                    return kept(at.depth);
                }
                return Handoff::Nowhere;
            }
            Ps1::ArrayExpression { .. } | Ps1::SubExpression { .. } => return climb(tree, parent, written, trust),
            other if other.is_expression() => return climb(tree, cursor, written, trust),
            _ => {}
        }
        cursor = parent;
    }
}
