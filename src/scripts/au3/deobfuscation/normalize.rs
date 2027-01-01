//! The group `normalize`: ports of `refinery.lib.scripts.au3.deobfuscation.execute`,
//! `indirect` and `names`.

use std::rc::Rc;

use crate::scripts::au3::analysis::aliases::Au3AliasModel;
use crate::scripts::au3::analysis::builtins::is_option_setter;
use crate::scripts::au3::analysis::cache::model_cache;
use crate::scripts::au3::analysis::scopes::Au3ScopeModel;
use crate::scripts::au3::analysis::usage::callee_census;
use crate::scripts::au3::analysis::values::Functions;
use crate::scripts::au3::ast;
use crate::scripts::au3::functions::is_autoit_function;
use crate::scripts::au3::lexer::is_au3_identifier;
use crate::scripts::au3::model::*;
use crate::scripts::au3::parser::Parser;
use crate::scripts::base::modelcache::ModelCache;
use crate::scripts::base::{generic_visit, pystr, NodeId, Transformer, TransformerState};

/// `Au3ExecuteFlattening`: an `Execute` call over a string literal becomes the expression the
/// literal spells.
#[derive(Default)]
pub struct Au3ExecuteFlattening {
    state: TransformerState,
    functions: Rc<Functions>,
    error_state_is_observable: bool,
}

impl Au3ExecuteFlattening {
    pub fn new() -> Self {
        Self::default()
    }

    /// `_flattenable_expression`.
    fn flattenable_expression(&self, tree: &mut Au3Tree, call: NodeId) -> Option<NodeId> {
        if ast::direct_callee_name(tree, call) != Some("execute") {
            return None;
        }
        if self.functions.contains("execute") || self.error_state_is_observable {
            return None;
        }
        let arguments = tree.arguments(call).to_vec();
        if arguments.len() != 1 {
            return None;
        }
        let literal = ast::unwrap_parens(tree, Some(arguments[0]))?;
        let value = tree.string_value(literal)?.to_string();
        // `Au3Parser(...)` and `parse_expression` are frames of the reference.
        if !tree.enter(1) {
            return None;
        }
        let expression = Parser::new(&value, tree).parse_expression();
        tree.leave(1);
        let expression = expression?;
        if matches!(tree.kind(expression), Au3::Identifier { .. }) {
            return None;
        }
        if ast::contains_an_array_literal(tree, expression) {
            return None;
        }
        for node in tree.walk(expression) {
            if !tree.is_call(node) {
                continue;
            }
            let callee = ast::direct_callee_name(tree, node)?;
            if !self.functions.contains(callee) && !is_autoit_function(callee) {
                return None;
            }
        }
        Some(expression)
    }

    /// `_splice`.
    fn splice(&mut self, tree: &mut Au3Tree, call: NodeId, expression: NodeId) {
        let statement = ast::owning_statement(tree, call);
        if let Some(statement) = statement {
            if let Au3::ExpressionStatement { expression: inner } = tree.kind(statement) {
                if ast::unwrap_parens(tree, *inner) == Some(call) {
                    if matches!(tree.kind(expression), Au3::BinaryExpression { operator: "=", .. }) {
                        return;
                    }
                    tree.set_child(statement, "expression", Some(expression));
                    self.mark_changed(tree);
                    return;
                }
            }
        }
        if !tree.replace_in_parent(call, expression) {
            return;
        }
        self.mark_changed(tree);
    }
}

impl Transformer<Au3> for Au3ExecuteFlattening {
    super::state_accessors!();

    fn visit(&mut self, tree: &mut Au3Tree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        if matches!(tree.kind(node), Au3::Script { .. }) {
            let cache = model_cache(&mut self.state, tree, node);
            let (functions, observable) = cache.with(|c| (c.scopes(tree).function_names(), c.may_read_error_state(tree)));
            self.functions = functions;
            self.error_state_is_observable = observable;
        }
        if !tree.failed() {
            generic_visit(self, tree, node);
        }
        if !tree.failed() && tree.is_call(node) {
            if let Some(expression) = self.flattenable_expression(tree, node) {
                self.splice(tree, node, expression);
            }
        }
        tree.leave(1);
        None
    }
}

/// `Au3IndirectCallRewrite`: a call through an alias variable becomes the call of the function
/// the variable provably names.
#[derive(Default)]
pub struct Au3IndirectCallRewrite {
    state: TransformerState,
    aliases: Rc<Au3AliasModel>,
}

impl Au3IndirectCallRewrite {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Transformer<Au3> for Au3IndirectCallRewrite {
    super::state_accessors!();

    fn visit(&mut self, tree: &mut Au3Tree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        if matches!(tree.kind(node), Au3::Script { .. }) {
            let cache = model_cache(&mut self.state, tree, node);
            self.aliases = cache.with(|c| c.aliases(tree));
        }
        if !tree.failed() {
            generic_visit(self, tree, node);
        }
        if !tree.failed() {
            if let Au3::Call { callee, .. } = tree.kind(node) {
                let callee = ast::unwrap_parens(tree, *callee);
                if let Some(name) = callee.and_then(|c| tree.variable_name(c)).map(str::to_string) {
                    let scope = ast::enclosing_function(tree, node);
                    if let Some(alias) = self.aliases.alias(scope, &name).cloned() {
                        let identifier = tree.add(Au3::Identifier { name: alias.name, raw: alias.raw });
                        tree.set_child(node, "callee", Some(identifier));
                        self.mark_changed(tree);
                    }
                }
            }
        }
        tree.leave(1);
        None
    }
}

/// `_TreeFacts`.
#[derive(Default, Clone, Copy)]
struct TreeFacts {
    observes_error_state: bool,
    calls_autoit_set_option: bool,
}

/// `_ARGUMENT_LITERALS`.
fn is_argument_literal(kind: &Au3) -> bool {
    matches!(
        kind,
        Au3::BooleanLiteral { .. } | Au3::DefaultLiteral {} | Au3::FloatLiteral { .. } | Au3::IntLiteral { .. } | Au3::NullLiteral {} | Au3::StringLiteral { .. }
    )
}

/// `_BYREF_LITERALS`.
fn is_byref_literal(kind: &Au3) -> bool {
    matches!(kind, Au3::BooleanLiteral { .. } | Au3::FloatLiteral { .. } | Au3::IntLiteral { .. } | Au3::StringLiteral { .. })
}

/// `_arguments_fill`.
fn arguments_fill(tree: &Au3Tree, arguments: &[NodeId], function: NodeId) -> bool {
    let params = tree.params(function);
    if arguments.len() > params.len() {
        return false;
    }
    params[arguments.len()..].iter().all(|p| matches!(tree.kind(*p), Au3::Parameter { default: Some(_), .. }))
}

/// `Au3DynamicNameFlattening`: `Call`, `Assign` and `Eval` over a literal name become the direct
/// call, the plain write and the plain read that name spells.
#[derive(Default)]
pub struct Au3DynamicNameFlattening {
    state: TransformerState,
    scopes: Rc<Au3ScopeModel>,
    facts: TreeFacts,
}

impl Au3DynamicNameFlattening {
    pub fn new() -> Self {
        Self::default()
    }

    /// `_literal_name`.
    fn literal_name(&self, tree: &Au3Tree, call: NodeId, builtin: &str) -> Option<String> {
        if self.scopes.functions.contains_key(builtin) || self.scopes.holds_an_include || self.scopes.holds_a_parse_error() {
            return None;
        }
        let first = *tree.arguments(call).first()?;
        let literal = ast::unwrap_parens(tree, Some(first))?;
        let value = tree.string_value(literal)?;
        if !is_au3_identifier(value) {
            return None;
        }
        Some(value.to_string())
    }

    fn flatten_call(&mut self, tree: &mut Au3Tree, call: NodeId) {
        let Some(spelling) = self.literal_name(tree, call, "call") else { return };
        if ast::in_callee_position(tree, call) {
            return;
        }
        let name = pystr::lower(&spelling);
        let Some(target) = self.scopes.functions.get(&name).copied() else { return };
        let arguments = tree.arguments(call)[1..].to_vec();
        if !arguments_fill(tree, &arguments, target) {
            return;
        }
        if arguments.iter().any(|a| ast::contains_an_array_literal(tree, *a)) {
            return;
        }
        if arguments.len() == 1 && !ast::unwrap_parens(tree, Some(arguments[0])).is_some_and(|a| is_argument_literal(tree.kind(a))) {
            return;
        }
        for (parameter, argument) in tree.params(target).iter().zip(&arguments) {
            if matches!(tree.kind(*parameter), Au3::Parameter { by_ref: true, .. }) {
                let kind = tree.kind(*argument);
                if !matches!(kind, Au3::Variable { .. }) && !is_byref_literal(kind) {
                    return;
                }
            }
        }
        let identifier = tree.add(Au3::Identifier { name, raw: spelling });
        tree.set_child(call, "callee", Some(identifier));
        tree.set_child_list(call, "arguments", arguments);
        self.mark_changed(tree);
    }

    /// Whether the call is the whole expression of its expression statement, and that statement.
    fn sole_statement(tree: &Au3Tree, call: NodeId) -> Option<NodeId> {
        let statement = ast::owning_statement(tree, call)?;
        match tree.kind(statement) {
            Au3::ExpressionStatement { expression } if ast::unwrap_parens(tree, *expression) == Some(call) => Some(statement),
            _ => None,
        }
    }

    fn flatten_assign(&mut self, tree: &mut Au3Tree, call: NodeId) {
        let Some(spelling) = self.literal_name(tree, call, "assign") else { return };
        let name = pystr::lower(&spelling);
        if self.scopes.constant_names.contains(&name) || self.facts.observes_error_state {
            return;
        }
        let arguments = tree.arguments(call).to_vec();
        if arguments.len() != 2 && arguments.len() != 3 {
            return;
        }
        if arguments.len() == 3 {
            let flag = ast::unwrap_parens(tree, Some(arguments[2]));
            if !matches!(flag.map(|f| tree.kind(f)), Some(Au3::IntLiteral { value: 0, .. })) {
                return;
            }
        }
        let value = arguments[1];
        if ast::contains_an_array_literal(tree, value) {
            return;
        }
        let Some(statement) = Self::sole_statement(tree, call) else { return };
        if self.facts.calls_autoit_set_option {
            let scope = ast::enclosing_function(tree, call);
            if !self.scopes.declaration_backs_write(tree, scope, statement, &name) {
                return;
            }
        }
        let assignment = tree.add(Au3::Assignment { target: None, operator: "=", value: None });
        let variable = tree.add(Au3::Variable { name, raw: format!("${}", spelling) });
        tree.set_child(assignment, "target", Some(variable));
        tree.set_child(assignment, "value", Some(value));
        tree.set_child(statement, "expression", Some(assignment));
        self.mark_changed(tree);
    }

    fn flatten_eval(&mut self, tree: &mut Au3Tree, call: NodeId) {
        let Some(spelling) = self.literal_name(tree, call, "eval") else { return };
        let name = pystr::lower(&spelling);
        if self.facts.observes_error_state {
            return;
        }
        if tree.arguments(call).len() != 1 || ast::in_callee_position(tree, call) {
            return;
        }
        let scope = ast::enclosing_function(tree, call);
        if !self.scopes.local_precedes_read(tree, scope, call, &name) {
            return;
        }
        if self.in_byref_slot(tree, call) {
            return;
        }
        let variable = tree.add(Au3::Variable { name, raw: format!("${}", spelling) });
        if let Some(statement) = Self::sole_statement(tree, call) {
            tree.set_child(statement, "expression", Some(variable));
        } else if !tree.replace_in_parent(call, variable) {
            return;
        }
        self.mark_changed(tree);
    }

    /// `_in_byref_slot`.
    fn in_byref_slot(&self, tree: &Au3Tree, call: NodeId) -> bool {
        let Some(parent) = tree.parent(call) else { return false };
        let Au3::Call { callee, arguments } = tree.kind(parent) else { return false };
        let Some(index) = arguments.iter().position(|a| *a == call) else { return false };
        let callee = ast::unwrap_parens(tree, *callee);
        let callee_name = match callee.map(|c| tree.kind(c)) {
            Some(Au3::Identifier { name, .. }) => name.clone(),
            Some(Au3::MemberAccess { .. }) | Some(Au3::WithMember { .. }) => return false,
            _ => return true,
        };
        let mut offset = 0;
        let name = if callee_name == "call" && !self.scopes.functions.contains_key("call") {
            let Some(first) = arguments.first() else { return false };
            let literal = ast::unwrap_parens(tree, Some(*first));
            let Some(value) = literal.and_then(|l| tree.string_value(l)) else { return true };
            offset = 1;
            pystr::lower(value)
        } else {
            callee_name
        };
        let Some(target) = self.scopes.functions.get(&name) else { return false };
        let position = index as i64 - offset;
        let params = tree.params(*target);
        if position < 0 || position as usize >= params.len() {
            return false;
        }
        matches!(tree.kind(params[position as usize]), Au3::Parameter { by_ref: true, .. })
    }
}

impl Transformer<Au3> for Au3DynamicNameFlattening {
    super::state_accessors!();

    fn visit(&mut self, tree: &mut Au3Tree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        if matches!(tree.kind(node), Au3::Script { .. }) {
            let cache = model_cache(&mut self.state, tree, node);
            let (scopes, facts) = cache.with(|c| {
                let scopes = c.scopes(tree);
                let usage = c.usage(tree);
                let root = c.root();
                let census = callee_census(tree, root, &usage.functions, usage.unparsed.values());
                let facts = TreeFacts {
                    observes_error_state: census.observes_error_state(),
                    calls_autoit_set_option: census.computed_callee || census.callees.iter().any(|c| is_option_setter(c)),
                };
                (scopes, facts)
            });
            self.scopes = scopes;
            self.facts = facts;
        }
        if !tree.failed() {
            generic_visit(self, tree, node);
        }
        if !tree.failed() && tree.is_call(node) {
            match ast::direct_callee_name(tree, node) {
                Some("call") => self.flatten_call(tree, node),
                Some("assign") => self.flatten_assign(tree, node),
                Some("eval") => self.flatten_eval(tree, node),
                _ => {}
            }
        }
        tree.leave(1);
        None
    }
}
