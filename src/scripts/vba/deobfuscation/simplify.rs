//! VBA expression simplification and constant folding: a port of
//! `refinery.lib.scripts.vba.deobfuscation.simplify`.

use std::collections::HashSet;

use num_bigint::BigInt;

use super::builtins::{builtin_constant, VBA_BUILTIN_CONSTANTS};
use super::helpers::*;
use super::names::{dispatch_builtin, is_chr_name, CompareMode, Raised, Value};
use crate::error::Error;
use crate::scripts::base::pynum::{self, Num};
use crate::scripts::base::{generic_visit, pystr, NodeId, Transformer, TransformerState};
use crate::scripts::vba::model::*;

/// `_try_evaluate_call`: statically evaluates a VBA builtin call with constant arguments.
/// `Ok(None)` where the reference raises `_EvaluationFailed`.
fn try_evaluate_call(tree: &VbaTree, node: NodeId, compare_mode: CompareMode) -> Result<Option<Value>, Error> {
    let Vba::CallExpression { callee, arguments } = tree.kind(node) else { return Ok(None) };
    let Some(name) = callee.and_then(|c| tree.kind(c).identifier()) else { return Ok(None) };
    let Some(values) = constant_args(tree, arguments) else { return Ok(None) };
    match dispatch_builtin(&pystr::lower(name), &values, compare_mode) {
        Ok(result) => Ok(result),
        Err(Raised::Caught) => Ok(None),
        Err(Raised::Crash(error)) => Err(error),
    }
}

fn has_oern(tree: &VbaTree, body: &[NodeId]) -> bool {
    body.iter().any(|s| matches!(tree.kind(*s), Vba::OnErrorStatement { action: OnErrorAction::ResumeNext, .. }))
}

fn is_concat(operator: &str) -> bool {
    operator == "&" || operator == "+"
}

/// `VbaSimplifications`.
#[derive(Default)]
pub struct VbaSimplifications {
    state: TransformerState,
    assigned_names: HashSet<String>,
    /// The procedures, and the module, whose body holds `On Error Resume Next`.
    oern_bodies: HashSet<NodeId>,
    compare_mode: Option<CompareMode>,
}

impl VbaSimplifications {
    pub fn new() -> VbaSimplifications {
        VbaSimplifications::default()
    }

    fn mode(&self) -> CompareMode {
        self.compare_mode.unwrap_or(CompareMode::Binary)
    }

    fn collect_context(&mut self, tree: &VbaTree, module: NodeId) {
        self.assigned_names = VBA_BUILTIN_CONSTANTS.iter().map(|(name, _)| name.to_string()).collect();
        self.oern_bodies = HashSet::new();
        self.compare_mode = Some(module_compare_mode(tree, module));
        for n in tree.walk(module) {
            let kind = tree.kind(n);
            match kind {
                Vba::LetStatement { target, .. } => {
                    if let Some(name) = target.and_then(|t| tree.kind(t).identifier()) {
                        self.assigned_names.insert(pystr::lower(name));
                    }
                }
                Vba::ConstDeclaration { declarators, .. } => {
                    for d in declarators {
                        if let Vba::ConstDeclarator { name, .. } = tree.kind(*d) {
                            self.assigned_names.insert(pystr::lower(name));
                        }
                    }
                }
                Vba::ForStatement { variable, .. } | Vba::ForEachStatement { variable, .. } => {
                    if let Some(name) = variable.and_then(|v| tree.kind(v).identifier()) {
                        self.assigned_names.insert(pystr::lower(name));
                    }
                }
                _ => {}
            }
            if kind.is_procedure() {
                for p in kind.procedure_params().unwrap_or(&[]) {
                    if let Vba::Parameter { name, .. } = tree.kind(*p) {
                        self.assigned_names.insert(pystr::lower(name));
                    }
                }
                let name = kind.procedure_name().unwrap_or("");
                if !name.is_empty() {
                    self.assigned_names.insert(pystr::lower(name));
                }
                if has_oern(tree, kind.procedure_body().unwrap_or(&[])) {
                    self.oern_bodies.insert(n);
                }
            }
        }
        if let Vba::Module { body } = tree.kind(module) {
            if has_oern(tree, body) {
                self.oern_bodies.insert(module);
            }
        }
    }

    fn remove_self_assignments(tree: &mut VbaTree, module: NodeId) -> Result<bool, Error> {
        let mut removals = Vec::new();
        for body in BodyLists::collect(tree, module) {
            for (index, statement) in body_items(tree, body).into_iter().enumerate() {
                let Some(statement) = statement else { continue };
                if let Vba::LetStatement { target, value, .. } = tree.kind(statement) {
                    let target = target.and_then(|t| tree.kind(t).identifier());
                    let value = value.and_then(|v| tree.kind(v).identifier());
                    if let (Some(target), Some(value)) = (target, value) {
                        if pystr::lower(target) == pystr::lower(value) {
                            removals.push((index, body));
                        }
                    }
                }
            }
        }
        apply_removals(tree, removals)
    }

    fn is_oern_undefined(&self, tree: &VbaTree, node: Option<NodeId>) -> bool {
        let Some(node) = node else { return false };
        let Some(name) = tree.kind(node).identifier() else { return false };
        if self.assigned_names.contains(&pystr::lower(name)) {
            return false;
        }
        let mut parent = tree.parent(node);
        while let Some(current) = parent {
            let kind = tree.kind(current);
            if kind.is_procedure() || matches!(kind, Vba::Module { .. }) {
                return self.oern_bodies.contains(&current);
            }
            parent = tree.parent(current);
        }
        false
    }

    fn visit_binary(&mut self, tree: &mut VbaTree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        let Vba::BinaryExpression { left, operator, right } = tree.kind(node).clone() else { return None };
        if left.is_none() || right.is_none() {
            return None;
        }
        if is_concat(&operator) {
            if let Some(result) = self.fold_string_concat(tree, node) {
                return Some(result);
            }
        }
        match Self::fold_numeric_binary(tree, node) {
            Ok(result) => result,
            Err(error) => {
                tree.fail_with(error);
                None
            }
        }
    }

    fn fold_string_concat(&mut self, tree: &mut VbaTree, node: NodeId) -> Option<NodeId> {
        let Vba::BinaryExpression { left, operator, right } = tree.kind(node).clone() else { return None };
        let empty = |tree: &VbaTree, side: Option<NodeId>| match side.map(|s| tree.kind(s)) {
            Some(Vba::EmptyLiteral {}) => true,
            Some(Vba::StringLiteral { value, .. }) => value.is_empty(),
            _ => false,
        };
        if operator == "&" {
            if empty(tree, right) {
                return left;
            }
            if empty(tree, left) {
                return right;
            }
        }
        let lhs = string_value(tree, left);
        let rhs = string_value(tree, right);
        if self.is_oern_undefined(tree, left) && rhs.is_some() {
            return right;
        }
        if self.is_oern_undefined(tree, right) && lhs.is_some() {
            return left;
        }
        if let (Some(lhs), Some(rhs)) = (&lhs, &rhs) {
            return Some(make_string_literal(tree, &format!("{}{}", lhs, rhs)));
        }
        if let (Some(rhs), Some(left)) = (&rhs, left) {
            if let Vba::BinaryExpression { operator: inner_operator, right: inner_right, .. } = tree.kind(left).clone() {
                if is_concat(&inner_operator) {
                    if let Some(inner) = string_value(tree, inner_right) {
                        let merged = make_string_literal(tree, &format!("{}{}", inner, rhs));
                        tree.set_child(left, "right", Some(merged));
                        return Some(left);
                    }
                }
            }
        }
        if let Some(lhs) = &lhs {
            let concat = |tree: &VbaTree, n: Option<NodeId>| -> Option<Option<NodeId>> {
                match tree.kind(n?) {
                    Vba::BinaryExpression { operator, left, .. } if is_concat(operator) => Some(*left),
                    _ => None,
                }
            };
            let mut inner = right;
            while let Some(inner_left) = concat(tree, inner) {
                if concat(tree, inner_left).is_some() {
                    inner = inner_left;
                } else {
                    break;
                }
            }
            if let (Some(inner_left), Some(inner)) = (concat(tree, inner), inner) {
                if let Some(text) = string_value(tree, inner_left) {
                    let merged = make_string_literal(tree, &format!("{}{}", lhs, text));
                    tree.set_child(inner, "left", Some(merged));
                    return right;
                }
            }
        }
        None
    }

    fn fold_numeric_binary(tree: &mut VbaTree, node: NodeId) -> Result<Option<NodeId>, Error> {
        let Vba::BinaryExpression { left, operator, right } = tree.kind(node).clone() else { return Ok(None) };
        let (Some(lhs), Some(rhs)) = (numeric_value(tree, left), numeric_value(tree, right)) else { return Ok(None) };
        // The reference catches `ZeroDivisionError`, `ValueError` and `OverflowError` around
        // the operation, and nothing around the construction of the literal.
        let caught = |error: Error| -> Result<Option<NodeId>, Error> {
            match error {
                Error::ZeroDivision(_) | Error::Value(_) | Error::Overflow(_) => Ok(None),
                other => Err(other),
            }
        };
        match operator.as_str() {
            "+" | "-" | "*" | "/" => {
                let result = match operator.as_str() {
                    "+" => pynum::add(&lhs, &rhs),
                    "-" => pynum::sub(&lhs, &rhs),
                    "*" => pynum::mul(&lhs, &rhs),
                    _ => pynum::truediv(&lhs, &rhs),
                };
                match result {
                    Err(error) => caught(error),
                    Ok(Num::Float(f)) if f.is_nan() || f.is_infinite() => Ok(None),
                    Ok(result) => make_numeric_literal(tree, &result).map(Some),
                }
            }
            "\\" | "Mod" => {
                let result = if operator == "Mod" { vba_mod(&lhs, &rhs) } else { vba_int_div(&lhs, &rhs) };
                match result {
                    Err(error) => caught(error),
                    Ok(result) => make_integer_literal(tree, result).map(Some),
                }
            }
            "^" => match pynum::pow(&lhs, &rhs) {
                Err(error) => caught(error),
                Ok(result) => make_numeric_literal(tree, &result).map(Some),
            },
            _ => Ok(None),
        }
    }

    fn visit_call(&mut self, tree: &mut VbaTree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        let result = match try_evaluate_call(tree, node, self.mode()) {
            Ok(Some(result)) => result,
            Ok(None) => return None,
            Err(error) => {
                tree.fail_with(error);
                return None;
            }
        };
        if let Value::Str(text) = &result {
            let mut chars = text.chars();
            if let (Some(only), None) = (chars.next(), chars.next()) {
                if !pystr::is_printable(only) {
                    if let Vba::CallExpression { callee, .. } = tree.kind(node) {
                        if callee.and_then(|c| tree.kind(c).identifier()).is_some_and(|name| is_chr_name(&pystr::lower(name))) {
                            return None;
                        }
                    }
                }
            }
        }
        match value_to_node(tree, &result) {
            Ok(replacement) => Some(replacement),
            Err(error) => {
                tree.fail_with(error);
                None
            }
        }
    }

    fn visit_identifier(&mut self, tree: &mut VbaTree, node: NodeId) -> Option<NodeId> {
        let name = tree.kind(node).identifier()?;
        let value = builtin_constant(&pystr::lower(name))?;
        make_integer_literal(tree, BigInt::from(value)).ok()
    }

    fn visit_paren(&mut self, tree: &mut VbaTree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        let Vba::ParenExpression { expression } = tree.kind(node) else { return None };
        let inner = (*expression)?;
        if let Some(parent) = tree.parent(node) {
            if let Vba::CallExpression { arguments, .. } = tree.kind(parent) {
                if arguments.contains(&Some(node)) {
                    return None;
                }
            }
        }
        if matches!(tree.kind(inner), Vba::Identifier { .. } | Vba::ParenExpression { .. }) || is_literal(tree, inner) {
            return Some(inner);
        }
        None
    }

    fn visit_unary(&mut self, tree: &mut VbaTree, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node);
        if tree.failed() {
            return None;
        }
        let Vba::UnaryExpression { operator, operand } = tree.kind(node).clone() else { return None };
        let operand = operand?;
        let result = if operator == "-" {
            match numeric_value(tree, Some(operand)) {
                Some(value) => make_numeric_literal(tree, &pynum::neg(&value)).map(Some),
                None => Ok(None),
            }
        } else if operator == "Not" {
            if let Vba::BooleanLiteral { value } = tree.kind(operand) {
                let value = !*value;
                return Some(tree.add(Vba::BooleanLiteral { value }));
            }
            match numeric_value(tree, Some(operand)) {
                Some(Num::Int(value)) => make_integer_literal(tree, -value - 1).map(Some),
                _ => Ok(None),
            }
        } else {
            Ok(None)
        };
        match result {
            Ok(result) => result,
            Err(error) => {
                tree.fail_with(error);
                None
            }
        }
    }

    /// `Visitor.visit` and the handler it finds.
    fn dispatch(&mut self, tree: &mut VbaTree, node: NodeId) -> Option<NodeId> {
        let handler: fn(&mut Self, &mut VbaTree, NodeId) -> Option<NodeId> = match tree.kind(node) {
            Vba::BinaryExpression { .. } => Self::visit_binary,
            Vba::CallExpression { .. } => Self::visit_call,
            Vba::Identifier { .. } => Self::visit_identifier,
            Vba::ParenExpression { .. } => Self::visit_paren,
            Vba::UnaryExpression { .. } => Self::visit_unary,
            // `generic_visit` enters its own frame.
            _ => return generic_visit(self, tree, node),
        };
        if !tree.enter(1) {
            return None;
        }
        let result = handler(self, tree, node);
        tree.leave(1);
        result
    }
}

impl Transformer<Vba> for VbaSimplifications {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    /// The override of `visit` and `Visitor.visit` below it: two frames.
    fn visit(&mut self, tree: &mut VbaTree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(2) {
            return None;
        }
        let result = if matches!(tree.kind(node), Vba::Module { .. }) {
            self.collect_context(tree, node);
            self.dispatch(tree, node);
            if !tree.failed() {
                match Self::remove_self_assignments(tree, node) {
                    Ok(true) => self.mark_changed(tree),
                    Ok(false) => {}
                    Err(error) => tree.fail_with(error),
                }
            }
            None
        } else {
            self.dispatch(tree, node)
        };
        tree.leave(2);
        result
    }
}
