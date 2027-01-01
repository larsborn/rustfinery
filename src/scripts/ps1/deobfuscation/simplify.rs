//! PowerShell syntax normalization: a port of `refinery.lib.scripts.ps1.deobfuscation.simplify`
//! (`Ps1Simplifications`).
//!
//! The models (`commands`, `variable_flow`, `raises(True)`) are captured once when the walk enters
//! the script and dropped when it leaves it, as in the reference. Frames: the overridden `visit`
//! and `Visitor.visit` are two frames per node, a `visit_X` handler one more.
//!
//! `DEFAULT_ENVIRONMENT_TEMPLATE` of `refinery.lib.scripts.win32const` lives in the batch
//! deobfuscator (`src/scripts/bat/win32const.rs`); it is included here by `#[path]` so that the
//! feature `scripting-ps1` does not need `scripting-bat`.

use std::collections::HashMap;
use std::rc::Rc;
use std::sync::LazyLock;

use crate::scripts::base::{generic_visit, pystr, NodeId, Transformer, TransformerSpec, TransformerState};
use crate::scripts::ps1::analysis::cache::{model_cache, Commands, Variables};
use crate::scripts::ps1::analysis::commands::CommandKind;
use crate::scripts::ps1::analysis::raising::RaiseModel;
use crate::scripts::ps1::analysis::separator::coerced_text_at;
use crate::scripts::ps1::analysis::values::make_string_literal;
use crate::scripts::ps1::ast::{get_command_name, has_wildcard};
use crate::scripts::ps1::data::{
    abbreviated_parameter, is_simple_identifier, ALL_PARAMETER_NAMES, KNOWN_PS_OPERATORS, KNOWN_PS_SWITCHES,
    PS1_KNOWN_VARIABLES, TYPE_ARG_COMMANDS,
};
use crate::scripts::ps1::model::{ArgumentKind, Ps1, Ps1Tree, ScopeModifier};
use crate::scripts::ps1::token::{parameter_name, strip_backtick_noop};

use super::helpers::is_bare_command_name;
use super::substitution::{substitute_field, substitute_list};
use super::typenames::canonical_type_name;

#[allow(dead_code)]
#[path = "../../bat/win32const.rs"]
mod win32const;

/// `_KNOWN_ENV_NAMES`.
static KNOWN_ENV_NAMES: LazyLock<HashMap<String, &'static str>> = LazyLock::new(|| {
    let mut names = HashMap::new();
    for (name, _) in win32const::DEFAULT_ENVIRONMENT_TEMPLATE {
        names.insert(pystr::lower(name), *name);
    }
    names
});

/// The class `Ps1Simplifications`.
pub fn spec() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1Simplifications", || Box::new(Simplifications::new()))
}

/// `Ps1Simplifications`.
#[derive(Default)]
pub struct Simplifications {
    state: TransformerState,
    commands: Option<Rc<Commands>>,
    flow: Option<Rc<Variables>>,
    raises: Option<Rc<RaiseModel>>,
    entry: bool,
}

fn set_name(tree: &mut Ps1Tree, node: NodeId, new: String) {
    tree.edit(node, |kind| match kind {
        Ps1::Variable { name, .. }
        | Ps1::FunctionDefinition { name, .. }
        | Ps1::ClassDefinition { name, .. }
        | Ps1::CommandArgument { name, .. } => *name = new,
        _ => {}
    });
}

fn set_operator(tree: &mut Ps1Tree, node: NodeId, new: String) {
    tree.edit(node, |kind| match kind {
        Ps1::BinaryExpression { operator, .. } | Ps1::UnaryExpression { operator, .. } => *operator = new,
        _ => {}
    });
}

fn set_invocation_operator(tree: &mut Ps1Tree, node: NodeId, new: &str) {
    tree.edit(node, |kind| {
        if let Ps1::CommandInvocation { invocation_operator, .. } = kind {
            *invocation_operator = new.to_string();
        }
    });
}

fn name_of(tree: &Ps1Tree, node: NodeId) -> String {
    match tree.kind(node) {
        Ps1::Variable { name, .. }
        | Ps1::FunctionDefinition { name, .. }
        | Ps1::ClassDefinition { name, .. }
        | Ps1::CommandArgument { name, .. } => name.clone(),
        _ => String::new(),
    }
}

impl Simplifications {
    pub fn new() -> Self {
        Self::default()
    }

    fn dispatch(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        // `Ps1Simplifications.visit` and `Visitor.visit`.
        if !tree.enter(2) {
            return None;
        }
        let handled = match tree.kind(node) {
            Ps1::Variable { .. } => Some(Handler::Variable),
            Ps1::FunctionDefinition { .. } | Ps1::ClassDefinition { .. } => Some(Handler::Definition),
            Ps1::ParenExpression { .. } => Some(Handler::Paren),
            Ps1::SubExpression { .. } => Some(Handler::SubExpression),
            Ps1::ExpandableString { .. } => Some(Handler::Expandable),
            Ps1::MemberAccess { .. } | Ps1::InvokeMember { .. } => Some(Handler::Member),
            Ps1::BinaryExpression { .. } | Ps1::UnaryExpression { .. } => Some(Handler::Operator),
            Ps1::CommandArgument { .. } => Some(Handler::Argument),
            Ps1::TypeExpression { .. } => Some(Handler::TypeExpression),
            Ps1::CastExpression { .. } => Some(Handler::Cast),
            Ps1::CommandInvocation { .. } => Some(Handler::Command),
            _ => None,
        };
        let result = match handled {
            None => generic_visit(self, tree, node),
            Some(handler) => {
                if tree.enter(1) {
                    let result = self.handle(tree, node, handler);
                    tree.leave(1);
                    result
                } else {
                    None
                }
            }
        };
        tree.leave(2);
        result
    }

    fn handle(&mut self, tree: &mut Ps1Tree, node: NodeId, handler: Handler) -> Option<NodeId> {
        if !matches!(handler, Handler::TypeExpression) {
            generic_visit(self, tree, node);
            if tree.failed() {
                return None;
            }
        }
        match handler {
            Handler::Variable => {
                self.visit_variable(tree, node);
                None
            }
            Handler::Definition => {
                let name = name_of(tree, node);
                if name.contains('`') {
                    set_name(tree, node, strip_backtick_noop(&name));
                    self.mark_changed(tree);
                }
                None
            }
            Handler::Paren => self.visit_paren(tree, node),
            Handler::SubExpression => self.visit_subexpression(tree, node),
            Handler::Expandable => self.visit_expandable(tree, node),
            Handler::Member => {
                self.normalize_member(tree, node);
                None
            }
            Handler::Operator => {
                let operator = match tree.kind(node) {
                    Ps1::BinaryExpression { operator, .. } | Ps1::UnaryExpression { operator, .. } => operator.clone(),
                    _ => return None,
                };
                let normalized =
                    KNOWN_PS_OPERATORS.get(&pystr::lower(&operator)).cloned().unwrap_or_else(|| operator.clone());
                if normalized != operator {
                    set_operator(tree, node, normalized);
                    self.mark_changed(tree);
                }
                None
            }
            Handler::Argument => {
                self.visit_argument(tree, node);
                None
            }
            Handler::TypeExpression | Handler::Cast => {
                let spelled = match tree.kind(node) {
                    Ps1::TypeExpression { name } => name.clone(),
                    Ps1::CastExpression { type_name, .. } => type_name.clone(),
                    _ => return None,
                };
                let normalized = self.normalize_type_name(tree, &spelled);
                if normalized != spelled {
                    tree.edit(node, |kind| match kind {
                        Ps1::TypeExpression { name } => *name = normalized,
                        Ps1::CastExpression { type_name, .. } => *type_name = normalized,
                        _ => {}
                    });
                }
                None
            }
            Handler::Command => {
                self.visit_command(tree, node);
                None
            }
        }
    }

    fn visit_variable(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        let Ps1::Variable { name, .. } = tree.kind(node) else { return };
        if name.contains('`') {
            let stripped = strip_backtick_noop(name);
            set_name(tree, node, stripped);
            self.mark_changed(tree);
        }
        let Ps1::Variable { name, braced, .. } = tree.kind(node) else { return };
        if *braced && is_simple_identifier(name) {
            tree.edit(node, |kind| {
                if let Ps1::Variable { braced, .. } = kind {
                    *braced = false;
                }
            });
            self.mark_changed(tree);
        }
        let Ps1::Variable { name, .. } = tree.kind(node) else { return };
        if let Some(canonical) = PS1_KNOWN_VARIABLES.get(&pystr::lower(name)) {
            if canonical != name {
                let canonical = canonical.clone();
                set_name(tree, node, canonical);
                self.mark_changed(tree);
            }
        }
        let Ps1::Variable { name, scope, .. } = tree.kind(node) else { return };
        if *scope == ScopeModifier::Env {
            if let Some(&canonical) = KNOWN_ENV_NAMES.get(&pystr::lower(name)) {
                if canonical != name {
                    set_name(tree, node, canonical.to_string());
                    self.mark_changed(tree);
                }
            }
        }
    }

    /// `visit_Ps1ParenExpression`.
    fn visit_paren(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let Ps1::ParenExpression { expression: Some(inner) } = tree.kind(node) else {
            return None;
        };
        let inner = *inner;
        if !matches!(
            tree.kind(inner),
            Ps1::StringLiteral { .. }
                | Ps1::HereString { .. }
                | Ps1::IntegerLiteral { .. }
                | Ps1::RealLiteral { .. }
                | Ps1::TypeExpression { .. }
        ) {
            return None;
        }
        if let Some(parent) = tree.parent(node) {
            if let Ps1::CastExpression { type_name, operand } = tree.kind(parent) {
                if *operand == Some(node) && type_name.ends_with("[]") {
                    return None;
                }
            }
        }
        Some(inner)
    }

    /// `visit_Ps1SubExpression`.
    fn visit_subexpression(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        if let Some(parent) = tree.parent(node) {
            if matches!(tree.kind(parent), Ps1::ExpandableString { .. }) {
                return None;
            }
        }
        let Ps1::SubExpression { body } = tree.kind(node) else { return None };
        if body.len() != 1 {
            return None;
        }
        let Ps1::ExpressionStatement { expression: Some(inner) } = tree.kind(body[0]) else {
            return None;
        };
        let inner = *inner;
        match tree.kind(inner) {
            Ps1::StringLiteral { .. } | Ps1::IntegerLiteral { .. } | Ps1::RealLiteral { .. } | Ps1::TypeExpression { .. } => {
                Some(inner)
            }
            Ps1::Variable { .. } | Ps1::CastExpression { .. } => {
                let raises = self.raises.as_ref()?;
                raises.cannot_fault(tree, inner, node).then_some(inner)
            }
            _ => None,
        }
    }

    /// `visit_Ps1ExpandableString`.
    fn visit_expandable(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        let flow = self.flow.clone()?;
        let Ps1::ExpandableString { parts, .. } = tree.kind(node) else { return None };
        let mut texts: Vec<String> = Vec::new();
        for &p in parts {
            match tree.kind(p) {
                Ps1::StringLiteral { value, .. } => {
                    texts.push(value.clone());
                    continue;
                }
                Ps1::SubExpression { body } if body.len() == 1 => {
                    if let Ps1::ExpressionStatement { expression: Some(expression) } = tree.kind(body[0]) {
                        if let Some(sv) = coerced_text_at(tree, Some(*expression), node, &flow) {
                            texts.push(sv);
                            continue;
                        }
                    }
                }
                _ => {}
            }
            return None;
        }
        Some(make_string_literal(tree, &texts.concat()))
    }

    /// `_normalize_member`.
    fn normalize_member(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        let member = match tree.kind(node) {
            Ps1::MemberAccess { member, .. } | Ps1::InvokeMember { member, .. } => *member,
            _ => return,
        };
        let Some(member) = member else { return };
        let Ps1::StringLiteral { value, raw } = tree.kind(member) else { return };
        let mut name = value.clone();
        if let Some(raw) = raw {
            if raw.starts_with('"') && raw.contains('`') {
                let chars: Vec<char> = raw.chars().collect();
                let inner: String = if chars.len() >= 2 { chars[1..chars.len() - 1].iter().collect() } else { String::new() };
                name = strip_backtick_noop(&inner);
            }
        }
        if is_simple_identifier(&name) {
            tree.edit(node, |kind| match kind {
                Ps1::MemberAccess { member, member_name, .. } | Ps1::InvokeMember { member, member_name, .. } => {
                    *member = None;
                    *member_name = name;
                }
                _ => {}
            });
            self.mark_changed(tree);
        }
    }

    /// `visit_Ps1CommandArgument`.
    fn visit_argument(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        let Ps1::CommandArgument { kind, name, .. } = tree.kind(node) else { return };
        if !matches!(kind, ArgumentKind::Switch | ArgumentKind::Named) {
            return;
        }
        if name.contains('`') {
            let stripped = strip_backtick_noop(name);
            set_name(tree, node, stripped);
            self.mark_changed(tree);
        }
        if !self.binds_parameters_by_name(tree, node) {
            return;
        }
        let name = name_of(tree, node);
        let name_lower = format!("-{}", parameter_name(&name));
        let mut normalized = self.expanded_abbreviation(tree, node);
        if normalized.is_none() {
            normalized = KNOWN_PS_OPERATORS.get(&name_lower).cloned();
        }
        if normalized.is_none() {
            normalized = KNOWN_PS_SWITCHES.get(&name_lower).cloned();
        }
        if normalized.is_none() {
            if let Some(canonical) = ALL_PARAMETER_NAMES.get(&parameter_name(&name)) {
                normalized = Some(format!("-{canonical}"));
            }
        }
        if let Some(normalized) = normalized {
            if normalized != name {
                set_name(tree, node, normalized);
                self.mark_changed(tree);
            }
        }
    }

    /// `_expanded_abbreviation`.
    fn expanded_abbreviation(&self, tree: &Ps1Tree, node: NodeId) -> Option<String> {
        let command = tree.parent(node)?;
        let commands = self.commands.as_ref()?;
        if !matches!(tree.kind(command), Ps1::CommandInvocation { .. }) {
            return None;
        }
        let denotation = commands.denotation(tree, command);
        if !matches!(denotation.kind, CommandKind::Cmdlet | CommandKind::Alias) {
            return None;
        }
        let target = denotation.target?;
        let expanded = abbreviated_parameter(&target, &name_of(tree, node))?;
        Some(format!("-{expanded}"))
    }

    /// `_binds_parameters_by_name`.
    fn binds_parameters_by_name(&self, tree: &Ps1Tree, argument: NodeId) -> bool {
        let Some(command) = tree.parent(argument) else { return false };
        let Some(commands) = self.commands.as_ref() else { return false };
        if !matches!(tree.kind(command), Ps1::CommandInvocation { .. }) {
            return false;
        }
        commands.denotation(tree, command).is_a_name()
    }

    /// `_normalize_type_name`.
    fn normalize_type_name(&mut self, tree: &mut Ps1Tree, name: &str) -> String {
        if let Some(canonical) = canonical_type_name(name) {
            if canonical != name {
                self.mark_changed(tree);
                return canonical;
            }
        }
        name.to_string()
    }

    /// `_operator_is_noise`.
    fn operator_is_noise(&self, tree: &Ps1Tree, node: NodeId) -> bool {
        if matches!(tree.kind(node), Ps1::CommandInvocation { invocation_operator, .. } if invocation_operator == "&") {
            return true;
        }
        let Some(commands) = self.commands.as_ref() else { return false };
        commands.denotation(tree, node).kind == CommandKind::Cmdlet
    }

    fn command_name(tree: &Ps1Tree, node: NodeId) -> Option<NodeId> {
        match tree.kind(node) {
            Ps1::CommandInvocation { name, .. } => *name,
            _ => None,
        }
    }

    /// `visit_Ps1CommandInvocation`.
    fn visit_command(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        let old_name = Self::command_name(tree, node);
        if let Some(name) = old_name {
            if let Ps1::ParenExpression { expression: Some(inner) } = tree.kind(name) {
                let inner = *inner;
                if matches!(tree.kind(inner), Ps1::StringLiteral { .. }) {
                    substitute_field(tree, node, "name", Some(inner));
                }
            }
        }
        if Self::command_name(tree, node) != old_name {
            self.mark_changed(tree);
        }
        if let Some(name) = Self::command_name(tree, node) {
            if let Ps1::StringLiteral { value, raw } = tree.kind(name) {
                let (value, raw) = (value.clone(), raw.clone());
                if is_bare_command_name(tree, &value) && raw.as_deref() != Some(value.as_str()) {
                    let offset = tree.offset(name);
                    let literal = tree.add_at(Ps1::StringLiteral { value: value.clone(), raw: Some(value) }, offset);
                    substitute_field(tree, node, "name", Some(literal));
                    self.mark_changed(tree);
                }
            }
        }
        let operator = match tree.kind(node) {
            Ps1::CommandInvocation { invocation_operator, .. } => invocation_operator.clone(),
            _ => return,
        };
        if operator == "&" || operator == "." {
            if let Some(name) = Self::command_name(tree, node) {
                if let Ps1::StringLiteral { value, .. } = tree.kind(name) {
                    let name_val = value.clone();
                    if (is_simple_identifier(&name_val) || name_val.contains('-'))
                        && is_bare_command_name(tree, &name_val)
                        && !has_wildcard(&name_val)
                        && self.operator_is_noise(tree, node)
                    {
                        let offset = tree.offset(name);
                        let literal =
                            tree.add_at(Ps1::StringLiteral { value: name_val.clone(), raw: Some(name_val) }, offset);
                        substitute_field(tree, node, "name", Some(literal));
                        set_invocation_operator(tree, node, "");
                        self.mark_changed(tree);
                    }
                }
            }
        }
        if let Some(c) = get_command_name(tree, node) {
            if !c.is_empty() && TYPE_ARG_COMMANDS.contains(&pystr::lower(&c).as_str()) {
                self.normalize_first_positional_type_arg(tree, node);
            }
        }
    }

    /// `_normalize_first_positional_type_arg`.
    fn normalize_first_positional_type_arg(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        let arguments = match tree.kind(node) {
            Ps1::CommandInvocation { arguments, .. } => arguments.clone(),
            _ => return,
        };
        for arg in arguments {
            match tree.kind(arg).clone() {
                Ps1::CommandArgument { kind, name, value } => {
                    if kind == ArgumentKind::Named {
                        if parameter_name(&name) == "class" {
                            if let Some(v) = value {
                                if let Ps1::StringLiteral { value: text, .. } = tree.kind(v) {
                                    let text = text.clone();
                                    let normalized = self.normalize_type_name(tree, &text);
                                    if normalized != text {
                                        let literal = tree.add_at(
                                            Ps1::StringLiteral { value: normalized.clone(), raw: Some(normalized) },
                                            tree.offset(v),
                                        );
                                        substitute_field(tree, arg, "value", Some(literal));
                                    }
                                }
                            }
                        }
                        continue;
                    }
                    if kind != ArgumentKind::Positional {
                        continue;
                    }
                    if let Some(v) = value {
                        if let Ps1::StringLiteral { value: text, .. } = tree.kind(v) {
                            let text = text.clone();
                            let normalized = self.normalize_type_name(tree, &text);
                            if normalized != text {
                                let literal = tree.add_at(
                                    Ps1::StringLiteral { value: normalized.clone(), raw: Some(normalized) },
                                    tree.offset(v),
                                );
                                substitute_field(tree, arg, "value", Some(literal));
                            }
                        }
                    }
                    return;
                }
                Ps1::StringLiteral { value: text, .. } => {
                    let normalized = self.normalize_type_name(tree, &text);
                    if normalized != text {
                        let mut arguments = match tree.kind(node) {
                            Ps1::CommandInvocation { arguments, .. } => arguments.clone(),
                            _ => return,
                        };
                        let literal = tree.add_at(
                            Ps1::StringLiteral { value: normalized.clone(), raw: Some(normalized) },
                            tree.offset(arg),
                        );
                        if let Some(index) = arguments.iter().position(|&a| a == arg) {
                            arguments[index] = literal;
                        }
                        substitute_list(tree, node, "arguments", arguments);
                    }
                    return;
                }
                _ => {}
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Handler {
    Variable,
    Definition,
    Paren,
    SubExpression,
    Expandable,
    Member,
    Operator,
    Argument,
    TypeExpression,
    Cast,
    Command,
}

impl Transformer<Ps1> for Simplifications {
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
        let (commands, flow, raises) =
            models.with(|cache| (cache.commands(tree), cache.variable_flow(tree), cache.raises(tree, true)));
        self.commands = Some(commands);
        self.flow = Some(flow);
        self.raises = Some(raises);
        let result = if tree.failed() { None } else { self.dispatch(tree, node) };
        self.entry = false;
        self.commands = None;
        self.flow = None;
        self.raises = None;
        result
    }
}
