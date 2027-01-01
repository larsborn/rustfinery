//! `candidate_types` and its helpers (`values.py`, `_pipeline_variable_candidates`,
//! `candidate_types`, `_static_method_candidates`, `_command_candidates`).

use indexmap::IndexSet;

use super::evaluate::VariableTyping;
use super::types::{is_pipeline_variable, resolve_expression_type, CLOSED_OUTPUT_CMDLETS};
use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::analysis::blocks::binds_the_pipeline_variable;
use crate::scripts::ps1::analysis::worldflow::WorldReach;
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data;
use crate::scripts::ps1::dotnet::TypeName;
use crate::scripts::ps1::model::{AccessKind, Ps1, Ps1Tree};

/// `_pipeline_variable_candidates(node, world, type_of_variable)`.
fn pipeline_variable_candidates(tree: &Ps1Tree, node: NodeId, world: &WorldReach, tov: Option<VariableTyping>) -> IndexSet<TypeName> {
    let mut block = tree.parent(node);
    while let Some(b) = block {
        if matches!(tree.kind(b), Ps1::ScriptBlock { .. }) {
            break;
        }
        block = tree.parent(b);
    }
    let Some(block) = block else {
        return IndexSet::new();
    };
    let Some(command) = binds_the_pipeline_variable(tree, block, world.shadowed_names()) else {
        return IndexSet::new();
    };
    let Some(element) = tree.parent(command) else {
        return IndexSet::new();
    };
    if !matches!(tree.kind(element), Ps1::PipelineElement { .. }) {
        return IndexSet::new();
    }
    let Some(pipeline) = tree.parent(element) else {
        return IndexSet::new();
    };
    let Ps1::Pipeline { elements } = tree.kind(pipeline) else {
        return IndexSet::new();
    };
    let mut upstream = None;
    for &candidate in elements {
        if candidate == element {
            break;
        }
        upstream = Some(candidate);
    }
    let Some(upstream) = upstream else {
        return IndexSet::new();
    };
    match tree.kind(upstream) {
        Ps1::PipelineElement { expression: Some(e), .. } if matches!(tree.kind(*e), Ps1::CommandInvocation { .. }) => {
            command_candidates(tree, *e, world, tov)
        }
        _ => IndexSet::new(),
    }
}

/// `candidate_types(expr, world, type_of_variable)`: the types the expression's value could have.
pub fn candidate_types(tree: &Ps1Tree, expr: NodeId, world: &WorldReach, tov: Option<VariableTyping>) -> IndexSet<TypeName> {
    let expr = ast::unwrap_parens(tree, expr);
    let kind = tree.kind(expr);
    if !kind.is_expression() {
        return IndexSet::new();
    }
    match kind {
        Ps1::InvokeMember { .. } => return static_method_candidates(tree, expr),
        Ps1::CommandInvocation { .. } => return command_candidates(tree, expr, world, tov),
        _ => {}
    }
    if is_pipeline_variable(tree, expr) {
        return pipeline_variable_candidates(tree, expr, world, tov);
    }
    resolve_expression_type(tree, expr, tov).into_iter().collect()
}

/// `_static_method_candidates(node)`.
fn static_method_candidates(tree: &Ps1Tree, node: NodeId) -> IndexSet<TypeName> {
    let Ps1::InvokeMember { object: Some(object), member: None, member_name, access: AccessKind::Static, .. } = tree.kind(node) else {
        return IndexSet::new();
    };
    let Ps1::TypeExpression { name } = tree.kind(*object) else {
        return IndexSet::new();
    };
    let mut returns: Vec<Option<TypeName>> = Vec::new();
    for overload in data::static_overloads(name.as_str(), member_name) {
        let Some(declared) = overload.get("returns").filter(|r| r.truthy()) else {
            continue;
        };
        let resolved = declared.as_str().and_then(data::resolve_type);
        if !returns.contains(&resolved) {
            returns.push(resolved);
        }
    }
    if returns.len() != 1 {
        return IndexSet::new();
    }
    returns.pop().unwrap().into_iter().collect()
}

/// `_command_candidates(cmd, world, type_of_variable)`.
fn command_candidates(tree: &Ps1Tree, cmd: NodeId, world: &WorldReach, tov: Option<VariableTyping>) -> IndexSet<TypeName> {
    let Some(name) = ast::get_command_name(tree, cmd) else {
        return IndexSet::new();
    };
    let lower = pystr::lower(&name);
    if !world.may_trust_command_name_at(tree, &lower, cmd) {
        return IndexSet::new();
    }
    if data::TYPE_ARG_COMMANDS.contains(&lower.as_str()) {
        return resolve_expression_type(tree, cmd, tov).into_iter().collect();
    }
    if !CLOSED_OUTPUT_CMDLETS.contains(&lower.as_str()) {
        return IndexSet::new();
    }
    let Some(declared) = data::command_output_types(&name) else {
        return IndexSet::new();
    };
    declared.iter().filter_map(|one| data::resolve_type(one.as_str())).collect()
}
