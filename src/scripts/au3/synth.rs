//! The AutoIt3 synthesizer: a port of `refinery.lib.scripts.au3.synth`.
//!
//! Every statement starts on a line of its own, nested statements are indented by four spaces,
//! and a statement that outgrows one line is continued behind a continuation marker.

use super::lexer::encode_au3_string;
use super::limits::MAX_LINESIZE;
use super::model::*;
use super::precedence::{needs_parens, statement_needs_parens};
use crate::scripts::base::synth::{no_visit_method, unspellable};
use crate::scripts::base::{pystr, NodeId, SynthBuffer};

/// The room an atom written on a line leaves behind itself: the longest separator that may
/// follow it and the continuation marker that would end the line there.
const BREAK_RESERVE: usize = 2 + 6;

/// `Au3Synthesizer`.
pub struct Synthesizer {
    out: SynthBuffer,
    break_pending: bool,
}

impl Default for Synthesizer {
    fn default() -> Self {
        Synthesizer::new()
    }
}

impl Synthesizer {
    pub fn new() -> Synthesizer {
        Synthesizer { out: SynthBuffer::new("    ", MAX_LINESIZE), break_pending: false }
    }

    /// `convert`. The frames of the reference are entered on the tree; where they run out, or
    /// where the reference raises, the tree notes the failure and the text is of no use.
    pub fn convert(&mut self, tree: &mut Au3Tree, node: NodeId) -> String {
        self.break_pending = false;
        self.out.reset();
        // `Au3Synthesizer.convert` and `Synthesizer.convert`.
        if tree.enter(2) {
            self.visit(tree, node);
            tree.leave(2);
        }
        self.out.take()
    }

    fn write(&mut self, text: &str) {
        self.out.write(text);
    }

    /// `_write_separator`: writes a token a continuation may legally follow.
    fn write_separator(&mut self, text: &str) {
        self.out.write(text);
        self.break_pending = true;
    }

    /// `_write_atom`: writes one token, breaking the line in front of it where it would not
    /// fit.
    fn write_atom(&mut self, text: &str) {
        if self.break_pending && self.out.col() + pystr::len(text) + BREAK_RESERVE > self.out.line_length {
            self.out.write(" _");
            self.out.write("\n");
        }
        self.break_pending = false;
        self.out.write(text);
    }

    fn newline(&mut self) {
        self.break_pending = false;
        if self.out.value().is_empty() {
            return;
        }
        self.out.newline();
    }

    fn emit_leading_comments(&mut self, tree: &Au3Tree, node: NodeId) {
        for comment in &tree.node(node).leading_comments {
            self.newline();
            self.out.write(comment);
        }
    }

    fn emit_trailing_comments(&mut self, tree: &Au3Tree, node: NodeId) {
        for comment in &tree.node(node).trailing_comments {
            self.out.write(" ");
            self.out.write(comment);
        }
    }

    fn emit_statement(&mut self, tree: &mut Au3Tree, statement: NodeId) {
        if !tree.enter(1) {
            return;
        }
        self.emit_leading_comments(tree, statement);
        self.newline();
        self.visit(tree, statement);
        self.emit_trailing_comments(tree, statement);
        tree.leave(1);
    }

    fn emit_statements(&mut self, tree: &mut Au3Tree, body: &[NodeId]) {
        if !tree.enter(1) {
            return;
        }
        self.out.depth += 1;
        for statement in body {
            self.emit_statement(tree, *statement);
        }
        self.out.depth -= 1;
        tree.leave(1);
    }

    fn emit_child(&mut self, tree: &mut Au3Tree, child: Option<NodeId>, parent: NodeId) {
        let Some(child) = child else { return };
        if !tree.enter(1) {
            return;
        }
        if needs_parens(tree, child, Some(parent)) {
            self.write_separator("(");
            self.visit(tree, child);
            self.write(")");
        } else {
            self.visit(tree, child);
        }
        tree.leave(1);
    }

    /// `_required`: a child the grammar requires although the model types it as optional.
    fn required(&mut self, tree: &mut Au3Tree, child: Option<NodeId>, parent: NodeId) -> Option<NodeId> {
        if child.is_none() {
            let error = unspellable(tree, parent);
            tree.fail_with(error);
        }
        child
    }

    /// `Synthesizer.visit`, `Visitor.visit` and the handler: three frames, and one more below
    /// them for `has_spelling`.
    fn visit(&mut self, tree: &mut Au3Tree, node: NodeId) {
        if !tree.enter(3) {
            return;
        }
        self.dispatch(tree, node);
        tree.leave(3);
    }

    fn list(&mut self, tree: &mut Au3Tree, nodes: &[NodeId]) {
        for (index, node) in nodes.iter().enumerate() {
            if index > 0 {
                self.write_separator(", ");
            }
            self.visit(tree, *node);
        }
    }

    fn emit_binary(&mut self, tree: &mut Au3Tree, node: NodeId) {
        let mut spine = vec![node];
        let mut current = match tree.kind(node) {
            Au3::BinaryExpression { left, .. } => *left,
            _ => None,
        };
        while let Some(candidate) = current {
            let Au3::BinaryExpression { left, .. } = tree.kind(candidate) else { break };
            if needs_parens(tree, candidate, spine.last().copied()) {
                break;
            }
            let left = *left;
            spine.push(candidate);
            current = left;
        }
        self.emit_child(tree, current, *spine.last().unwrap());
        for parent in spine.into_iter().rev() {
            let Au3::BinaryExpression { operator, right, .. } = tree.kind(parent) else { continue };
            let (operator, right) = (*operator, *right);
            self.write_separator(&format!(" {} ", operator));
            self.emit_child(tree, right, parent);
        }
    }

    fn jump(&mut self, tree: &mut Au3Tree, node: NodeId, keyword: &str, operand: Option<NodeId>) {
        self.write(keyword);
        if operand.is_some() {
            self.write_separator(" ");
            self.emit_child(tree, operand, node);
        }
    }

    fn dispatch(&mut self, tree: &mut Au3Tree, node: NodeId) {
        let kind = tree.kind(node).clone();
        match kind {
            Au3::BinaryExpression { .. } => self.emit_binary(tree, node),
            Au3::Script { body, .. } => {
                for statement in &body {
                    self.emit_statement(tree, *statement);
                }
                for comment in tree.node(node).trailing_comments.clone() {
                    self.newline();
                    self.write(&comment);
                }
                if !self.out.value().is_empty() {
                    self.write("\n");
                }
            }
            Au3::ErrorNode { text, .. } | Au3::Directive { text } => self.write(&text),
            Au3::Include { library, path } => {
                if library {
                    self.write(&format!("#include <{}>", path));
                } else {
                    self.write(&format!("#include \"{}\"", path));
                }
            }
            Au3::IncludeOnce {} => self.write("#include-once"),
            Au3::IntLiteral { raw, .. } | Au3::FloatLiteral { raw, .. } => self.write_atom(&raw),
            Au3::StringLiteral { value, raw } => {
                if raw.is_empty() {
                    self.write_atom(&encode_au3_string(&value));
                } else {
                    self.write_atom(&raw);
                }
            }
            Au3::BooleanLiteral { value } => self.write_atom(if value { "True" } else { "False" }),
            Au3::NullLiteral {} => self.write_atom("Null"),
            Au3::DefaultLiteral {} => self.write_atom("Default"),
            Au3::Variable { raw, .. } | Au3::Macro { raw, .. } | Au3::Identifier { raw, .. } => self.write_atom(&raw),
            Au3::UnaryExpression { operator, operand } => {
                if operator == "not" {
                    self.write_separator("Not ");
                } else {
                    self.write_separator(operator);
                }
                self.emit_child(tree, operand, node);
            }
            Au3::Assignment { target, operator, value } => {
                self.emit_child(tree, target, node);
                self.write_separator(&format!(" {} ", operator));
                self.emit_child(tree, value, node);
            }
            Au3::Ternary { condition, consequent, alternate } => {
                self.emit_child(tree, condition, node);
                self.write_separator(" ? ");
                self.emit_child(tree, consequent, node);
                self.write_separator(" : ");
                self.emit_child(tree, alternate, node);
            }
            Au3::ParenExpression { expression } => {
                self.write_separator("(");
                self.emit_child(tree, expression, node);
                self.write(")");
            }
            Au3::Call { callee, arguments } => {
                self.emit_child(tree, callee, node);
                self.write_separator("(");
                self.list(tree, &arguments);
                self.write(")");
            }
            Au3::ArrayAccess { array, index } => {
                self.emit_child(tree, array, node);
                self.write_separator("[");
                if let Some(index) = index {
                    self.visit(tree, index);
                }
                self.write("]");
            }
            Au3::MemberAccess { object, member, raw } => {
                self.emit_child(tree, object, node);
                self.write(&format!(".{}", if raw.is_empty() { &member } else { &raw }));
            }
            Au3::WithMember { member, raw } => self.write(&format!(".{}", if raw.is_empty() { &member } else { &raw })),
            Au3::ArrayLiteral { elements } => {
                self.write_separator("[");
                self.list(tree, &elements);
                self.write("]");
            }
            Au3::ExpressionStatement { expression } => {
                if let Some(expression) = expression {
                    if statement_needs_parens(tree, expression) {
                        self.write_separator("(");
                        self.visit(tree, expression);
                        self.write(")");
                    } else {
                        self.visit(tree, expression);
                    }
                }
            }
            Au3::IfStatement { test, body, elseifs, else_body, has_else } => {
                self.write_separator("If ");
                self.emit_child(tree, test, node);
                self.write(" Then");
                self.emit_statements(tree, &body);
                for elseif in elseifs {
                    self.visit_elseif(tree, elseif);
                }
                if has_else {
                    self.newline();
                    self.write("Else");
                    self.emit_statements(tree, &else_body);
                }
                self.newline();
                self.write("EndIf");
            }
            Au3::WhileStatement { test, body } => {
                self.write_separator("While ");
                self.emit_child(tree, test, node);
                self.emit_statements(tree, &body);
                self.newline();
                self.write("Wend");
            }
            Au3::DoUntilStatement { body, test } => {
                self.write("Do");
                self.emit_statements(tree, &body);
                self.newline();
                self.write_separator("Until ");
                self.emit_child(tree, test, node);
            }
            Au3::ForStatement { variable, start, limit, step, body } => {
                self.write_separator("For ");
                let Some(variable) = self.required(tree, variable, node) else { return };
                self.visit(tree, variable);
                self.write_separator(" = ");
                self.emit_child(tree, start, node);
                self.write_separator(" To ");
                self.emit_child(tree, limit, node);
                if step.is_some() {
                    self.write_separator(" Step ");
                    self.emit_child(tree, step, node);
                }
                self.emit_statements(tree, &body);
                self.newline();
                self.write("Next");
            }
            Au3::ForInStatement { variable, iterable, body } => {
                self.write_separator("For ");
                let Some(variable) = self.required(tree, variable, node) else { return };
                self.visit(tree, variable);
                self.write_separator(" In ");
                self.emit_child(tree, iterable, node);
                self.emit_statements(tree, &body);
                self.newline();
                self.write("Next");
            }
            Au3::SelectStatement { cases } => {
                self.write("Select");
                for case in cases {
                    self.visit_select_case(tree, case);
                }
                self.newline();
                self.write("EndSelect");
            }
            Au3::SwitchStatement { discriminant, cases } => {
                self.write_separator("Switch ");
                self.emit_child(tree, discriminant, node);
                for case in cases {
                    self.visit_switch_case(tree, case);
                }
                self.newline();
                self.write("EndSwitch");
            }
            Au3::WithStatement { object, body } => {
                self.write_separator("With ");
                self.emit_child(tree, object, node);
                self.emit_statements(tree, &body);
                self.newline();
                self.write("EndWith");
            }
            Au3::VariableDeclaration { declarations, scope, is_const, is_static } => {
                if let Some(scope) = scope {
                    self.write_separator(&format!("{} ", scope.value()));
                }
                if is_const {
                    self.write_separator("Const ");
                }
                if is_static {
                    self.write_separator("Static ");
                }
                self.list(tree, &declarations);
            }
            Au3::VariableDeclarator { variable, dimensions, initializer } => {
                let Some(variable) = self.required(tree, variable, node) else { return };
                self.visit(tree, variable);
                for dimension in dimensions {
                    self.write_separator("[");
                    if let Some(dimension) = dimension {
                        self.visit(tree, dimension);
                    }
                    self.write("]");
                }
                if initializer.is_some() {
                    self.write_separator(" = ");
                    self.emit_child(tree, initializer, node);
                }
            }
            Au3::EnumDeclaration { declarations, scope, is_const, step_operator, step_value } => {
                if let Some(scope) = scope {
                    self.write_separator(&format!("{} ", scope.value()));
                }
                if is_const {
                    self.write_separator("Const ");
                }
                self.write("Enum");
                if !(step_operator == "+" && step_value == num_bigint::BigInt::from(1)) {
                    self.write(&format!(" Step {}{}", step_operator, step_value));
                }
                self.write_separator(" ");
                self.list(tree, &declarations);
            }
            Au3::EnumDeclarator { variable, initializer } => {
                let Some(variable) = self.required(tree, variable, node) else { return };
                self.visit(tree, variable);
                if initializer.is_some() {
                    self.write_separator(" = ");
                    self.emit_child(tree, initializer, node);
                }
            }
            Au3::ReDimStatement { targets } => {
                self.write("ReDim ");
                self.list(tree, &targets);
            }
            Au3::ReDimTarget { variable, dimensions } => {
                let Some(variable) = self.required(tree, variable, node) else { return };
                self.visit(tree, variable);
                for dimension in dimensions {
                    self.write_separator("[");
                    self.visit(tree, dimension);
                    self.write("]");
                }
            }
            Au3::FunctionDeclaration { name, params, body, is_volatile } => {
                if is_volatile {
                    self.write("Volatile ");
                }
                let Some(name) = self.required(tree, name, node) else { return };
                let raw = match tree.kind(name) {
                    Au3::Identifier { raw, .. } => raw.clone(),
                    _ => String::new(),
                };
                self.write_separator(&format!("Func {}(", raw));
                self.list(tree, &params);
                self.write(")");
                self.emit_statements(tree, &body);
                self.newline();
                self.write("EndFunc");
            }
            Au3::Parameter { variable, by_ref, is_const, default } => {
                if is_const {
                    self.write("Const ");
                }
                if by_ref {
                    self.write("ByRef ");
                }
                let Some(variable) = self.required(tree, variable, node) else { return };
                self.visit(tree, variable);
                if default.is_some() {
                    self.write_separator(" = ");
                    self.emit_child(tree, default, node);
                }
            }
            Au3::ReturnStatement { value } => self.jump(tree, node, "Return", value),
            Au3::ExitStatement { code } => self.jump(tree, node, "Exit", code),
            Au3::ExitLoopStatement { level } => self.jump(tree, node, "ExitLoop", level),
            Au3::ContinueLoopStatement { level } => self.jump(tree, node, "ContinueLoop", level),
            Au3::ContinueCaseStatement {} => self.write("ContinueCase"),
            Au3::CaseRange { .. } | Au3::ElseIf { .. } | Au3::SelectCase { .. } | Au3::SwitchCase { .. } => {
                let error = no_visit_method(tree, node);
                tree.fail_with(error);
            }
        }
    }

    fn visit_elseif(&mut self, tree: &mut Au3Tree, node: NodeId) {
        if !tree.enter(1) {
            return;
        }
        if let Au3::ElseIf { test, body } = tree.kind(node).clone() {
            self.newline();
            self.write_separator("ElseIf ");
            self.emit_child(tree, test, node);
            self.write(" Then");
            self.emit_statements(tree, &body);
            self.emit_trailing_comments(tree, node);
        }
        tree.leave(1);
    }

    fn visit_select_case(&mut self, tree: &mut Au3Tree, node: NodeId) {
        if !tree.enter(1) {
            return;
        }
        if let Au3::SelectCase { test, body } = tree.kind(node).clone() {
            self.emit_leading_comments(tree, node);
            self.newline();
            if test.is_none() {
                self.write("Case Else");
            } else {
                self.write_separator("Case ");
                self.emit_child(tree, test, node);
            }
            self.emit_statements(tree, &body);
            self.emit_trailing_comments(tree, node);
        }
        tree.leave(1);
    }

    fn visit_switch_case(&mut self, tree: &mut Au3Tree, node: NodeId) {
        if !tree.enter(1) {
            return;
        }
        if let Au3::SwitchCase { values, has_values, body } = tree.kind(node).clone() {
            self.emit_leading_comments(tree, node);
            self.newline();
            if !has_values {
                self.write("Case Else");
            } else {
                self.write_separator("Case ");
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        self.write_separator(", ");
                    }
                    self.visit_switch_value(tree, *value);
                }
            }
            self.emit_statements(tree, &body);
            self.emit_trailing_comments(tree, node);
        }
        tree.leave(1);
    }

    fn visit_switch_value(&mut self, tree: &mut Au3Tree, node: NodeId) {
        if !tree.enter(1) {
            return;
        }
        if let Au3::CaseRange { start, end } = tree.kind(node).clone() {
            self.emit_child(tree, start, node);
            self.write_separator(" To ");
            self.emit_child(tree, end, node);
        } else {
            self.visit(tree, node);
        }
        tree.leave(1);
    }
}
