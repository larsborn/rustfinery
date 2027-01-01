//! PowerShell type cast simplification: a port of
//! `refinery.lib.scripts.ps1.deobfuscation.typecast` (`Ps1TypeCasts`).
//!
//! The variable flow is captured once when the walk enters the script and dropped when it leaves
//! it. Frames: the overridden `visit` and `Visitor.visit` are two frames per node, a `visit_X`
//! handler one more.

use std::rc::Rc;
use std::sync::LazyLock;

use crate::scripts::base::{generic_visit, pystr, NodeId, Transformer, TransformerSpec, TransformerState};
use crate::scripts::ps1::analysis::cache::{model_cache, Variables};
use crate::scripts::ps1::analysis::separator::coerced_text_at;
use crate::scripts::ps1::analysis::values::{convert, make_string_literal, read, render, text_of, Outcome};
use crate::scripts::ps1::canonical::canonical;
use crate::scripts::ps1::data::{named_type, resolve_type};
use crate::scripts::ps1::dotnet::{parse_type_name, TypeName};
use crate::scripts::ps1::model::{Ps1, Ps1Tree};

use super::helpers::unwrap_single_paren;

/// `_TYPE`.
static TYPE: LazyLock<TypeName> = LazyLock::new(|| named_type("System.Type"));
/// `_STRING`.
static STRING: LazyLock<TypeName> = LazyLock::new(|| named_type("System.String"));

/// The class `Ps1TypeCasts`.
pub fn spec() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1TypeCasts", || Box::new(TypeCasts::new()))
}

/// `Ps1TypeCasts`: a cast written back as the value it produces.
#[derive(Default)]
pub struct TypeCasts {
    state: TransformerState,
    flow: Option<Rc<Variables>>,
    entry: bool,
}

impl TypeCasts {
    pub fn new() -> Self {
        Self::default()
    }

    fn dispatch(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        // `Ps1TypeCasts.visit` and `Visitor.visit`.
        if !tree.enter(2) {
            return None;
        }
        let result = match tree.kind(node) {
            Ps1::BinaryExpression { .. } | Ps1::CastExpression { .. } => {
                if tree.enter(1) {
                    generic_visit(self, tree, node);
                    let result = if tree.failed() {
                        None
                    } else if matches!(tree.kind(node), Ps1::BinaryExpression { .. }) {
                        self.visit_binary(tree, node)
                    } else {
                        self.visit_cast(tree, node)
                    };
                    tree.leave(1);
                    result
                } else {
                    None
                }
            }
            _ => generic_visit(self, tree, node),
        };
        tree.leave(2);
        result
    }

    /// `visit_Ps1BinaryExpression`: `x -as [T]`.
    fn visit_binary(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let Ps1::BinaryExpression { left, operator, right } = tree.kind(node) else { return None };
        if pystr::lower(operator) != "-as" || left.is_none() {
            return None;
        }
        let Ps1::TypeExpression { name } = tree.kind((*right)?) else { return None };
        let target = resolve_type(name.as_str())?;
        let outcome = convert(&read(tree, *left), &target);
        spelled(tree, node, &outcome)
    }

    /// `visit_Ps1CastExpression`.
    fn visit_cast(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let Ps1::CastExpression { type_name, operand } = tree.kind(node) else { return None };
        let operand = *operand;
        let target = resolve_type(type_name.as_str())?;
        if let Some(found) = Self::named_type(tree, node, operand, &target) {
            return Some(found);
        }
        let outcome = convert(&read(tree, operand), &target);
        if let Some(found) = spelled(tree, node, &outcome) {
            return Some(found);
        }
        if tree.failed() {
            return None;
        }
        self.joined_collection(tree, node, operand, &target)
    }

    /// `_named_type`: `[type] 'X'`.
    fn named_type(tree: &mut Ps1Tree, node: NodeId, operand: Option<NodeId>, target: &TypeName) -> Option<NodeId> {
        if target != &*TYPE {
            return None;
        }
        let named = text_of(&read(tree, operand))?;
        if parse_type_name(&named).is_none() || named.chars().any(pystr::is_space) {
            return None;
        }
        let offset = tree.offset(node);
        Some(tree.add_at(Ps1::TypeExpression { name: named }, offset))
    }

    /// `_joined_collection`: `[string]` of a collection, joined with `$OFS` where it stands.
    fn joined_collection(&self, tree: &mut Ps1Tree, node: NodeId, operand: Option<NodeId>, target: &TypeName) -> Option<NodeId> {
        if target != &*STRING {
            return None;
        }
        let operand = operand?;
        let flow = self.flow.as_ref()?;
        let text = coerced_text_at(tree, Some(unwrap_single_paren(tree, operand)), node, flow)?;
        Some(make_string_literal(tree, &text))
    }
}

/// `_spelled`: the expression an outcome is written as, or `None` where nothing is written.
pub fn spelled(tree: &mut Ps1Tree, node: NodeId, outcome: &Outcome) -> Option<NodeId> {
    if outcome.may_throw() {
        return None;
    }
    let spelled = render(tree, &outcome.value)?;
    let mine = canonical(tree, spelled)?;
    let theirs = canonical(tree, node)?;
    if mine == theirs {
        return None;
    }
    Some(spelled)
}

impl Transformer<Ps1> for TypeCasts {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        if self.entry || !matches!(tree.kind(node), Ps1::Script { .. }) {
            return self.dispatch(tree, node);
        }
        self.entry = true;
        let models = model_cache(&mut self.state, tree, node);
        self.flow = Some(models.with(|cache| cache.variable_flow(tree)));
        let result = if tree.failed() { None } else { self.dispatch(tree, node) };
        self.entry = false;
        self.flow = None;
        result
    }
}
