//! What a call leaves in the slot it writes through: a port of
//! `refinery.lib.scripts.ps1.analysis.mutation`.
//!
//! [`value_after`] answers the value a name holds once the call around the occurrence has run
//! (`[Array]::Reverse`, `[Array]::Clear`, `[Array]::Sort`), as a fresh node built in the tree and
//! free of it (not adopted by any parent), or `None` where no rule names one.

use std::cmp::Ordering;

use crate::scripts::base::NodeId;
use crate::scripts::ps1::data;
use crate::scripts::ps1::model::{AccessKind, Ps1, Ps1Tree};

use super::arguments::RECEIVER;
use super::model::written_call_slot;
use super::values::{integer_of, null_expression, read, sort_key, type_of, unwrap_to_array_literal};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Member {
    Reverse,
    Clear,
    Sort,
}

/// `_REVERSE`, `_CLEAR`, `_SORT`: the members whose effect on their slot is written down here.
fn member_rule(resolved: &crate::scripts::ps1::dotnet::TypeName, member: &str) -> Option<Member> {
    let array = data::required_type_key("array");
    if resolved.generic_definition() != array {
        return None;
    }
    match member {
        "reverse" => Some(Member::Reverse),
        "clear" => Some(Member::Clear),
        "sort" => Some(Member::Sort),
        _ => None,
    }
}

/// `value_after`: the value the name *occurrence* stands for holds once the call around it has
/// run, given the value *previous* it held before, or `None` where no rule names one.
pub fn value_after(tree: &mut Ps1Tree, occurrence: NodeId, previous: NodeId) -> Option<NodeId> {
    let found = written_call_slot(tree, occurrence)?;
    if found.written.slots.len() != 1 || !found.written.slots.contains(&found.slot) {
        return None;
    }
    if found.slot == RECEIVER || found.through_a_part || found.may_be_a_copy {
        return None;
    }
    let (object, member_name, arguments) = match tree.kind(found.call) {
        Ps1::InvokeMember { object, member: None, member_name, arguments, access: AccessKind::Static } => {
            (*object, member_name.clone(), arguments.clone())
        }
        _ => return None,
    };
    let named = object?;
    let Ps1::TypeExpression { name } = tree.kind(named) else {
        return None;
    };
    let resolved = data::resolve_type(name.as_str())?;
    let rule = member_rule(&resolved, &crate::scripts::base::pystr::lower(&member_name))?;
    let start = (found.slot + 1) as usize;
    let bounds: Vec<NodeId> = arguments.get(start..).map(<[NodeId]>::to_vec).unwrap_or_default();
    match rule {
        Member::Reverse => reversed(tree, previous, &bounds),
        Member::Clear => cleared(tree, previous, &bounds),
        Member::Sort => sorted(tree, previous, &bounds),
    }
}

fn elements_of(tree: &Ps1Tree, array: NodeId) -> Vec<NodeId> {
    match tree.kind(array) {
        Ps1::ArrayLiteral { elements } => elements.clone(),
        _ => Vec::new(),
    }
}

/// The range `start, length` the bounds name, refused where it does not fit `count` elements.
fn fitting_range(tree: &Ps1Tree, bounds: &[NodeId], count: usize) -> Option<(usize, usize)> {
    let start = integer_of(&read(tree, Some(bounds[0])))?;
    let length = integer_of(&read(tree, Some(bounds[1])))?;
    use num_bigint::BigInt;
    use num_traits::{Signed, ToPrimitive};
    if start.is_negative() || length.is_negative() || &start + &length > BigInt::from(count) {
        return None;
    }
    Some((start.to_usize()?, length.to_usize()?))
}

/// `_reversed`.
fn reversed(tree: &mut Ps1Tree, previous: NodeId, bounds: &[NodeId]) -> Option<NodeId> {
    let array = unwrap_to_array_literal(tree, previous)?;
    let elements = elements_of(tree, array);
    let (start, length) = if bounds.is_empty() {
        (0, elements.len())
    } else {
        if bounds.len() != 2 {
            return None;
        }
        fitting_range(tree, bounds, elements.len())?
    };
    let stop = start + length;
    let copies: Vec<NodeId> = elements.iter().map(|&e| tree.clone_node(e)).collect();
    let mut order: Vec<NodeId> = copies[..start].to_vec();
    order.extend(copies[start..stop].iter().rev());
    order.extend_from_slice(&copies[stop..]);
    Some(tree.add(Ps1::ArrayLiteral { elements: order }))
}

/// `_cleared`.
fn cleared(tree: &mut Ps1Tree, previous: NodeId, bounds: &[NodeId]) -> Option<NodeId> {
    let array = unwrap_to_array_literal(tree, previous)?;
    if bounds.len() != 2 {
        return None;
    }
    let elements = elements_of(tree, array);
    let (start, length) = fitting_range(tree, bounds, elements.len())?;
    let stop = start + length;
    let copies: Vec<NodeId> = elements.iter().map(|&e| tree.clone_node(e)).collect();
    let nulls: Vec<NodeId> = (start..stop).map(|_| null_expression(tree)).collect();
    let mut order: Vec<NodeId> = copies[..start].to_vec();
    order.extend(nulls);
    order.extend_from_slice(&copies[stop..]);
    Some(tree.add(Ps1::ArrayLiteral { elements: order }))
}

/// `_sorted`.
fn sorted(tree: &mut Ps1Tree, previous: NodeId, bounds: &[NodeId]) -> Option<NodeId> {
    let array = unwrap_to_array_literal(tree, previous)?;
    if !bounds.is_empty() {
        return None;
    }
    let elements = elements_of(tree, array);
    let facts: Vec<_> = elements.iter().map(|&e| read(tree, Some(e))).collect();
    let first = type_of(facts.first()?)?;
    if facts.iter().any(|f| type_of(f).as_ref() != Some(&first)) {
        return None;
    }
    let mut keys = Vec::with_capacity(facts.len());
    for fact in &facts {
        keys.push(sort_key(fact)?);
    }
    for i in 0..keys.len() {
        for j in 0..i {
            if keys[i].py_eq(&keys[j]) {
                return None;
            }
        }
    }
    let mut order: Vec<usize> = (0..keys.len()).collect();
    order.sort_by(|&a, &b| keys[a].py_cmp(&keys[b]).unwrap_or(Ordering::Equal));
    let copies: Vec<NodeId> = order.into_iter().map(|index| tree.clone_node(elements[index])).collect();
    Some(tree.add(Ps1::ArrayLiteral { elements: copies }))
}
