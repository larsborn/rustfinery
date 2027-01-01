//! The VBA synthesizer: a port of `refinery.lib.scripts.vba.synth`.

use super::model::*;
use crate::scripts::base::{pystr, NodeId, SynthBuffer};

/// `VbaSynthesizer`.
#[derive(Default)]
pub struct Synthesizer {
    out: SynthBuffer,
}

impl Synthesizer {
    pub fn new() -> Synthesizer {
        Synthesizer::default()
    }

    /// `Synthesizer.convert`. The frames of the reference are entered on the tree; where they
    /// run out, the tree notes the failure and the text is of no use.
    pub fn convert(&mut self, tree: &mut VbaTree, node: NodeId) -> String {
        self.out.reset();
        if tree.enter(1) {
            self.visit(tree, node);
            tree.leave(1);
        }
        self.out.take()
    }

    fn write(&mut self, text: &str) {
        self.out.write(text);
    }

    /// `Synthesizer.visit`, `Visitor.visit` and the handler: three frames, and one more below
    /// them for `has_spelling`.
    fn visit(&mut self, tree: &mut VbaTree, node: NodeId) {
        if !tree.enter(3) {
            return;
        }
        self.dispatch(tree, node);
        tree.leave(3);
    }

    fn visit_opt(&mut self, tree: &mut VbaTree, node: Option<NodeId>) {
        if let Some(node) = node {
            self.visit(tree, node);
        }
    }

    fn emit_body(&mut self, tree: &mut VbaTree, body: &[NodeId]) {
        if !tree.enter(1) {
            return;
        }
        self.out.depth += 1;
        for statement in body {
            self.out.newline();
            self.visit(tree, *statement);
        }
        self.out.depth -= 1;
        tree.leave(1);
    }

    fn comma_separated(&mut self, tree: &mut VbaTree, nodes: &[Option<NodeId>]) {
        if !tree.enter(1) {
            return;
        }
        for (index, node) in nodes.iter().enumerate() {
            if index > 0 {
                self.write(", ");
            }
            self.visit_opt(tree, *node);
        }
        tree.leave(1);
    }

    fn comma_separated_nodes(&mut self, tree: &mut VbaTree, nodes: &[NodeId]) {
        let nodes: Vec<Option<NodeId>> = nodes.iter().map(|n| Some(*n)).collect();
        self.comma_separated(tree, &nodes);
    }

    fn emit_params(&mut self, tree: &mut VbaTree, params: &[NodeId]) {
        if !tree.enter(1) {
            return;
        }
        self.write("(");
        for (index, param) in params.iter().enumerate() {
            if index > 0 {
                self.write(", ");
            }
            self.visit(tree, *param);
        }
        self.write(")");
        tree.leave(1);
    }

    fn emit_scope(&mut self, scope: ScopeModifier) {
        if scope != ScopeModifier::None {
            self.write(scope.value());
            self.write(" ");
        }
    }

    fn binds_looser_than_power(tree: &VbaTree, node: NodeId) -> bool {
        match tree.kind(node) {
            Vba::UnaryExpression { operator, .. } => operator == "-",
            Vba::IntegerLiteral { raw, .. } | Vba::FloatLiteral { raw, .. } => raw.starts_with('-'),
            _ => false,
        }
    }

    fn stmt_group(tree: &VbaTree, statement: NodeId) -> &'static str {
        match tree.kind(statement) {
            kind if kind.is_procedure() => "block",
            Vba::TypeDefinition { .. } | Vba::EnumDefinition { .. } => "block",
            Vba::DeclareStatement { .. } => "declare",
            Vba::OptionStatement { .. } => "option",
            Vba::VariableDeclaration { .. } | Vba::ConstDeclaration { .. } => "variable",
            Vba::EventDeclaration { .. } => "event",
            Vba::ImplementsStatement { .. } => "implements",
            _ => "other",
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_procedure(
        &mut self,
        tree: &mut VbaTree,
        keyword: &str,
        name: &str,
        params: &[NodeId],
        return_type: &str,
        body: &[NodeId],
        scope: ScopeModifier,
        is_static: bool,
    ) {
        if !tree.enter(1) {
            return;
        }
        self.emit_scope(scope);
        if is_static {
            self.write("Static ");
        }
        self.write(&format!("{} {}", keyword, name));
        self.emit_params(tree, params);
        if !return_type.is_empty() {
            self.write(&format!(" As {}", return_type));
        }
        self.emit_body(tree, body);
        self.out.newline();
        self.write(&format!("End {}", keyword.split_whitespace().next().unwrap_or("")));
        tree.leave(1);
    }

    fn dispatch(&mut self, tree: &mut VbaTree, node: NodeId) {
        let kind = tree.kind(node).clone();
        match kind {
            Vba::IntegerLiteral { raw, .. } | Vba::FloatLiteral { raw, .. } | Vba::StringLiteral { raw, .. } | Vba::DateLiteral { raw } => {
                self.write(&raw)
            }
            Vba::BooleanLiteral { value } => self.write(if value { "True" } else { "False" }),
            Vba::NothingLiteral {} => self.write("Nothing"),
            Vba::NullLiteral {} => self.write("Null"),
            Vba::EmptyLiteral {} => self.write("Empty"),
            Vba::MeExpression {} => self.write("Me"),
            Vba::Identifier { name } => self.write(&name),
            Vba::ErrorNode { text, .. } => self.write(&text),
            Vba::BinaryExpression { left, operator, right } => {
                if let Some(left) = left {
                    if operator == "^" && Self::binds_looser_than_power(tree, left) {
                        self.write("(");
                        self.visit(tree, left);
                        self.write(")");
                    } else {
                        self.visit(tree, left);
                    }
                }
                self.write(&format!(" {} ", operator));
                self.visit_opt(tree, right);
            }
            Vba::UnaryExpression { operator, operand } => {
                self.write(&operator);
                if !operator.is_empty() && operator.chars().all(pystr::is_alpha) {
                    self.write(" ");
                }
                self.visit_opt(tree, operand);
            }
            Vba::ByValArgument { expression } => {
                self.write("ByVal ");
                self.visit_opt(tree, expression);
            }
            Vba::NamedArgument { name, expression } => {
                self.write(&format!("{}:=", name));
                self.visit_opt(tree, expression);
            }
            Vba::CallExpression { callee, arguments } => {
                self.visit_opt(tree, callee);
                self.write("(");
                self.comma_separated(tree, &arguments);
                self.write(")");
            }
            Vba::MemberAccess { object, member } => {
                self.visit_opt(tree, object);
                self.write(&format!(".{}", member));
            }
            Vba::BangAccess { object, member } => {
                self.visit_opt(tree, object);
                self.write(&format!("!{}", member));
            }
            Vba::NewExpression { class_name } => {
                self.write("New ");
                self.visit_opt(tree, class_name);
            }
            Vba::TypeOfIsExpression { operand, type_name } => {
                self.write("TypeOf ");
                self.visit_opt(tree, operand);
                self.write(" Is ");
                self.visit_opt(tree, type_name);
            }
            Vba::ParenExpression { expression } => {
                self.write("(");
                self.visit_opt(tree, expression);
                self.write(")");
            }
            Vba::RangeExpression { start, end } => {
                self.visit_opt(tree, start);
                self.write(" To ");
                self.visit_opt(tree, end);
            }
            Vba::Module { body } => {
                let mut prev_group = None;
                for (index, statement) in body.iter().enumerate() {
                    let group = Self::stmt_group(tree, *statement);
                    if index > 0 {
                        if Some(group) != prev_group || group == "block" {
                            self.write("\n");
                        }
                        self.out.newline();
                    }
                    self.visit(tree, *statement);
                    prev_group = Some(group);
                }
            }
            Vba::OptionStatement { keyword, value } => {
                self.write(&format!("Option {}", keyword));
                if !value.is_empty() {
                    self.write(&format!(" {}", value));
                }
            }
            Vba::DeclareStatement { scope, name, lib, alias, is_function, params, return_type } => {
                self.emit_scope(scope);
                self.write(&format!("Declare {} {}", if is_function { "Function" } else { "Sub" }, name));
                if !lib.is_empty() {
                    self.write(&format!(" Lib {}", lib));
                }
                if !alias.is_empty() {
                    self.write(&format!(" Alias {}", alias));
                }
                self.emit_params(tree, &params);
                if !return_type.is_empty() {
                    self.write(&format!(" As {}", return_type));
                }
            }
            Vba::TypeDefinition { scope, name, members } => {
                self.emit_scope(scope);
                self.write(&format!("Type {}", name));
                self.out.depth += 1;
                for member in members {
                    self.out.newline();
                    if let Vba::VariableDeclarator { name, type_name, bounds, .. } = tree.kind(member).clone() {
                        self.write(&name);
                        if !bounds.is_empty() {
                            self.write("(");
                            self.comma_separated_nodes(tree, &bounds);
                            self.write(")");
                        }
                        if !type_name.is_empty() {
                            self.write(&format!(" As {}", type_name));
                        }
                    }
                }
                self.out.depth -= 1;
                self.out.newline();
                self.write("End Type");
            }
            Vba::EnumDefinition { scope, name, members } => {
                self.emit_scope(scope);
                self.write(&format!("Enum {}", name));
                self.out.depth += 1;
                for member in members {
                    self.out.newline();
                    self.visit(tree, member);
                }
                self.out.depth -= 1;
                self.out.newline();
                self.write("End Enum");
            }
            Vba::EnumMember { name, value } => {
                self.write(&name);
                if let Some(value) = value {
                    self.write(" = ");
                    self.visit(tree, value);
                }
            }
            Vba::ConstDeclaration { scope, declarators } => {
                self.emit_scope(scope);
                self.write("Const ");
                self.comma_separated_nodes(tree, &declarators);
            }
            Vba::ConstDeclarator { name, type_name, value } => {
                self.write(&name);
                if !type_name.is_empty() {
                    self.write(&format!(" As {}", type_name));
                }
                self.write(" = ");
                self.visit_opt(tree, value);
            }
            Vba::VariableDeclaration { scope, declarators } => {
                self.write(&format!("{} ", scope.value()));
                self.comma_separated_nodes(tree, &declarators);
            }
            Vba::VariableDeclarator { name, type_name, is_array, bounds, is_new, with_events } => {
                if with_events {
                    self.write("WithEvents ");
                }
                self.write(&name);
                if is_array || !bounds.is_empty() {
                    self.write("(");
                    self.comma_separated_nodes(tree, &bounds);
                    self.write(")");
                }
                if !type_name.is_empty() {
                    if is_new {
                        self.write(&format!(" As New {}", type_name));
                    } else {
                        self.write(&format!(" As {}", type_name));
                    }
                }
            }
            Vba::EventDeclaration { scope, name, params } => {
                self.emit_scope(scope);
                self.write(&format!("Event {}", name));
                self.emit_params(tree, &params);
            }
            Vba::Parameter { name, passing, type_name, is_optional, is_paramarray, default, is_array } => {
                if is_optional {
                    self.write("Optional ");
                }
                if passing != ParameterPassing::None {
                    self.write(&format!("{} ", passing.value()));
                }
                if is_paramarray {
                    self.write("ParamArray ");
                }
                self.write(&name);
                if is_array {
                    self.write("()");
                }
                if !type_name.is_empty() {
                    self.write(&format!(" As {}", type_name));
                }
                if let Some(default) = default {
                    self.write(" = ");
                    self.visit(tree, default);
                }
            }
            Vba::SubDeclaration { scope, name, params, body, is_static } => {
                self.emit_procedure(tree, "Sub", &name, &params, "", &body, scope, is_static)
            }
            Vba::FunctionDeclaration { scope, name, params, body, is_static, return_type } => {
                self.emit_procedure(tree, "Function", &name, &params, &return_type, &body, scope, is_static)
            }
            Vba::PropertyDeclaration { scope, name, params, body, is_static, kind, return_type } => {
                let keyword = format!("Property {}", kind.value());
                self.emit_procedure(tree, &keyword, &name, &params, &return_type, &body, scope, is_static)
            }
            Vba::ExpressionStatement { expression, arguments } => {
                self.visit_opt(tree, expression);
                if !arguments.is_empty() {
                    self.write(" ");
                    self.comma_separated(tree, &arguments);
                }
            }
            Vba::CallStatement { callee, arguments } => {
                self.write("Call ");
                self.visit_opt(tree, callee);
                if !arguments.is_empty() {
                    self.write("(");
                    self.comma_separated(tree, &arguments);
                    self.write(")");
                }
            }
            Vba::LetStatement { target, value, explicit, keyword } => {
                if explicit {
                    self.write(&format!("{} ", if keyword.is_empty() { "Let" } else { keyword.as_str() }));
                }
                self.visit_opt(tree, target);
                self.write(" = ");
                self.visit_opt(tree, value);
            }
            Vba::SetStatement { target, value } => {
                self.write("Set ");
                self.visit_opt(tree, target);
                self.write(" = ");
                self.visit_opt(tree, value);
            }
            Vba::IfStatement { condition, body, elseif_clauses, else_body, single_line } => {
                if single_line {
                    self.write("If ");
                    self.visit_opt(tree, condition);
                    self.write(" Then ");
                    for (index, statement) in body.iter().enumerate() {
                        if index > 0 {
                            self.write(": ");
                        }
                        self.visit(tree, *statement);
                    }
                    if !else_body.is_empty() {
                        self.write(" Else ");
                        for (index, statement) in else_body.iter().enumerate() {
                            if index > 0 {
                                self.write(": ");
                            }
                            self.visit(tree, *statement);
                        }
                    }
                    return;
                }
                self.write("If ");
                self.visit_opt(tree, condition);
                self.write(" Then");
                self.emit_body(tree, &body);
                for clause in elseif_clauses {
                    self.out.newline();
                    self.visit(tree, clause);
                }
                if !else_body.is_empty() {
                    self.out.newline();
                    self.write("Else");
                    self.emit_body(tree, &else_body);
                }
                self.out.newline();
                self.write("End If");
            }
            Vba::ElseIfClause { condition, body } => {
                self.write("ElseIf ");
                self.visit_opt(tree, condition);
                self.write(" Then");
                self.emit_body(tree, &body);
            }
            Vba::ForStatement { variable, start, end, step, body } => {
                self.write("For ");
                self.visit_opt(tree, variable);
                self.write(" = ");
                self.visit_opt(tree, start);
                self.write(" To ");
                self.visit_opt(tree, end);
                if let Some(step) = step {
                    self.write(" Step ");
                    self.visit(tree, step);
                }
                self.emit_body(tree, &body);
                self.out.newline();
                self.write("Next");
            }
            Vba::ForEachStatement { variable, collection, body } => {
                self.write("For Each ");
                self.visit_opt(tree, variable);
                self.write(" In ");
                self.visit_opt(tree, collection);
                self.emit_body(tree, &body);
                self.out.newline();
                self.write("Next");
            }
            Vba::DoLoopStatement { condition, condition_type, condition_position, body } => {
                self.write("Do");
                if let (Some(LoopConditionPosition::Pre), Some(kind), Some(condition)) = (condition_position, condition_type, condition) {
                    self.write(&format!(" {} ", kind.value()));
                    self.visit(tree, condition);
                }
                self.emit_body(tree, &body);
                self.out.newline();
                self.write("Loop");
                if let (Some(LoopConditionPosition::Post), Some(kind), Some(condition)) = (condition_position, condition_type, condition) {
                    self.write(&format!(" {} ", kind.value()));
                    self.visit(tree, condition);
                }
            }
            Vba::WhileStatement { condition, body } => {
                self.write("While ");
                self.visit_opt(tree, condition);
                self.emit_body(tree, &body);
                self.out.newline();
                self.write("Wend");
            }
            Vba::SelectCaseStatement { expression, cases } => {
                self.write("Select Case ");
                self.visit_opt(tree, expression);
                self.out.depth += 1;
                for case in cases {
                    self.out.newline();
                    self.visit(tree, case);
                }
                self.out.depth -= 1;
                self.out.newline();
                self.write("End Select");
            }
            Vba::CaseClause { tests, body, is_else } => {
                if is_else {
                    self.write("Case Else");
                } else {
                    self.write("Case ");
                    self.comma_separated_nodes(tree, &tests);
                }
                self.emit_body(tree, &body);
            }
            Vba::WithStatement { object, body } => {
                self.write("With ");
                self.visit_opt(tree, object);
                self.emit_body(tree, &body);
                self.out.newline();
                self.write("End With");
            }
            Vba::GotoStatement { label } => self.write(&format!("GoTo {}", label)),
            Vba::GosubStatement { label } => self.write(&format!("GoSub {}", label)),
            Vba::OnErrorStatement { action, label } => match action {
                OnErrorAction::ResumeNext => self.write("On Error Resume Next"),
                OnErrorAction::Goto => self.write(&format!("On Error GoTo {}", label)),
                _ => self.write("On Error"),
            },
            Vba::OnBranchStatement { expression, kind, labels } => {
                self.write("On ");
                self.visit_opt(tree, expression);
                self.write(&format!(" {} {}", kind.value(), labels.join(", ")));
            }
            Vba::ExitStatement { kind } => self.write(&format!("Exit {}", kind.value())),
            Vba::ReturnStatement {} => self.write("Return"),
            Vba::RedimStatement { preserve, declarators } => {
                self.write("ReDim ");
                if preserve {
                    self.write("Preserve ");
                }
                self.comma_separated_nodes(tree, &declarators);
            }
            Vba::EraseStatement { targets } => {
                self.write("Erase ");
                self.comma_separated_nodes(tree, &targets);
            }
            Vba::RaiseEventStatement { name, arguments } => {
                self.write(&format!("RaiseEvent {}", name));
                if !arguments.is_empty() {
                    self.write("(");
                    self.comma_separated_nodes(tree, &arguments);
                    self.write(")");
                }
            }
            Vba::LabelStatement { label } => self.write(&format!("{}:", label)),
            Vba::StopStatement {} => self.write("Stop"),
            Vba::EndStatement {} => self.write("End"),
            Vba::DebugPrintStatement { method, arguments, separators } => {
                self.write(&format!("Debug.{}", method));
                if !arguments.is_empty() {
                    self.write(" ");
                    for (index, argument) in arguments.iter().enumerate() {
                        if index > 0 {
                            let separator = separators.get(index - 1).map(String::as_str).unwrap_or(";");
                            self.write(&format!("{} ", separator));
                        }
                        self.visit(tree, *argument);
                    }
                    if separators.len() >= arguments.len() {
                        if let Some(last) = separators.last() {
                            self.write(last);
                        }
                    }
                }
            }
            Vba::ResumeStatement { label } => {
                self.write("Resume");
                if !label.is_empty() {
                    self.write(&format!(" {}", label));
                }
            }
            Vba::ImplementsStatement { name } => self.write(&format!("Implements {}", name)),
        }
    }
}
