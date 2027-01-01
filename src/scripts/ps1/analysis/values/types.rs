//! The type side of the domain (`values.py`, `resolve_expression_type`, `resolve_type_floor`,
//! `member_owner_floor`, `non_null_type`, `_vouched_return`, `is_pipeline_variable`,
//! `candidate_types` and its helpers).

use super::evaluate::{Calls, VariableTyping};
use super::fact::*;
use super::read::read;
use crate::json::Json;
use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data;
use crate::scripts::ps1::dotnet::TypeName;
use crate::scripts::ps1::model::{AccessKind, Ps1, Ps1Tree, ScopeModifier};

/// `resolve_expression_type(expr, type_of_variable)`: the one .NET type of an expression.
pub fn resolve_expression_type(tree: &Ps1Tree, expr: NodeId, tov: Option<VariableTyping>) -> Option<TypeName> {
    let expr = ast::unwrap_parens(tree, expr);
    let kind = tree.kind(expr);
    if !kind.is_expression() {
        return None;
    }
    match kind {
        Ps1::StringLiteral { .. } | Ps1::HereString { .. } => return Some(STRING.clone()),
        Ps1::IntegerLiteral { .. } | Ps1::RealLiteral { .. } => return type_of(&read(tree, Some(expr))),
        Ps1::ArrayLiteral { .. } => return Some(OBJECT_ARRAY.clone()),
        Ps1::ArrayExpression { body } => {
            if body.len() == 1 {
                if let Ps1::ExpressionStatement { expression: Some(e) } = tree.kind(body[0]) {
                    if matches!(tree.kind(*e), Ps1::ArrayLiteral { .. }) {
                        return Some(OBJECT_ARRAY.clone());
                    }
                }
            }
            return None;
        }
        Ps1::Variable { name, .. } => {
            if let Some(tov) = tov {
                return tov(tree, expr);
            }
            let declared = data::VARIABLE_TYPES.get(&pystr::lower(name))?;
            return data::resolve_type(declared.as_str());
        }
        Ps1::TypeExpression { name } => return data::resolve_type(name.as_str()),
        Ps1::CastExpression { type_name, .. } => return data::resolve_type(type_name.as_str()),
        Ps1::CommandInvocation { .. } => {
            if let Some(cmd_name) = ast::get_command_name(tree, expr) {
                let lower = pystr::lower(&cmd_name);
                if data::OBJ_COMMANDS.contains(&lower.as_str()) || data::WMI_COMMANDS.contains(&lower.as_str()) {
                    if let Some(text) = ast::extract_first_positional_string_ref(tree, expr) {
                        return data::resolve_type(text.as_str());
                    }
                }
            }
            return None;
        }
        Ps1::MemberAccess { object, .. } => {
            let object = (*object)?;
            let obj_type = resolve_expression_type(tree, object, tov)?;
            let member_name = ast::get_member_name(tree, expr)?;
            return data::resolve_member_type(&obj_type, &member_name);
        }
        _ => {}
    }
    None
}

fn overload_returns(overload: &Json) -> Option<String> {
    overload.get("returns").and_then(|r| r.as_str()).map(str::to_string)
}

/// `resolve_type_floor(expr, type_of_variable)`.
pub fn resolve_type_floor(tree: &Ps1Tree, expr: NodeId, tov: Option<VariableTyping>) -> Option<TypeName> {
    let unwrapped = ast::unwrap_parens(tree, expr);
    let kind = tree.kind(unwrapped);
    if !kind.is_expression() {
        return None;
    }
    let holder = match kind {
        Ps1::MemberAccess { object: Some(object), access, .. } => Some((*object, *access, false)),
        Ps1::InvokeMember { object: Some(object), access, .. } => Some((*object, *access, true)),
        _ => None,
    };
    if let Some((object, access, invoke)) = holder {
        let owner = member_owner_floor(tree, object, access, tov);
        let member = ast::get_member_name(tree, unwrapped);
        let (Some(owner), Some(member)) = (owner, member) else {
            return None;
        };
        if !invoke {
            return data::resolve_member_type(&owner, &member);
        }
        let overloads =
            if access == AccessKind::Static { data::static_overloads(&owner, &member) } else { data::instance_overloads(&owner, &member) };
        let mut returns: Vec<Option<String>> = Vec::new();
        for overload in overloads {
            let r = overload_returns(overload);
            if !returns.contains(&r) {
                returns.push(r);
            }
        }
        if returns.len() != 1 {
            return None;
        }
        return match returns.pop().unwrap() {
            Some(declared) if !declared.is_empty() => data::resolve_type(declared.as_str()),
            _ => None,
        };
    }
    resolve_expression_type(tree, unwrapped, tov)
}

/// `member_owner_floor(receiver, access, type_of_variable)`.
pub fn member_owner_floor(tree: &Ps1Tree, receiver: NodeId, access: AccessKind, tov: Option<VariableTyping>) -> Option<TypeName> {
    let named = ast::unwrap_parens(tree, receiver);
    if access == AccessKind::Static {
        return match tree.kind(named) {
            Ps1::TypeExpression { name } => data::resolve_type(name.as_str()),
            _ => None,
        };
    }
    if matches!(tree.kind(named), Ps1::TypeExpression { .. }) {
        return data::resolve_type("System.Type");
    }
    resolve_type_floor(tree, receiver, tov)
}

/// `non_null_type(expr, type_of_variable, join, calls)`.
pub fn non_null_type(
    tree: &Ps1Tree,
    expr: NodeId,
    tov: Option<VariableTyping>,
    join: Option<VariableTyping>,
    calls: Option<&dyn Calls>,
) -> Option<TypeName> {
    let unwrapped = ast::unwrap_parens(tree, expr);
    if !tree.kind(unwrapped).is_expression() {
        return None;
    }
    let fact = read(tree, Some(unwrapped));
    match &fact {
        Fact::Null => return None,
        Fact::Typed(ty) => return Some(ty.clone()),
        Fact::Constant(c) => return Some(c.ty.clone()),
        _ => {}
    }
    match tree.kind(unwrapped) {
        Ps1::Variable { .. } => join.and_then(|join| join(tree, unwrapped)),
        Ps1::InvokeMember { .. } => calls.and_then(|calls| vouched_return(tree, unwrapped, tov, calls)),
        _ => None,
    }
}

/// `_vouched_return(call, type_of_variable, calls)`.
fn vouched_return(tree: &Ps1Tree, call: NodeId, tov: Option<VariableTyping>, calls: &dyn Calls) -> Option<TypeName> {
    let Ps1::InvokeMember { object: Some(object), access: AccessKind::Instance, .. } = tree.kind(call) else {
        return None;
    };
    let receiver = resolve_expression_type(tree, *object, tov)?;
    calls.vouch(tree, call, &receiver)
}

/// `_CLOSED_OUTPUT_CMDLETS`.
pub const CLOSED_OUTPUT_CMDLETS: &[&str] = &["get-date", "measure-object"];

/// `is_pipeline_variable(node)`: whether *node* reads the current pipeline object.
pub fn is_pipeline_variable(tree: &Ps1Tree, node: NodeId) -> bool {
    match tree.kind(node) {
        Ps1::Variable { name, scope: ScopeModifier::None, splatted: false, .. } => {
            let lower = pystr::lower(name);
            lower == "_" || lower == "psitem"
        }
        _ => false,
    }
}
