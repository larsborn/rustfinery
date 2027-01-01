//! The PHP synthesizer: a port of `refinery.lib.scripts.php.synth`.
//!
//! Every method of the reference is a method here that enters one interpreter frame of the
//! reference, and every write probes the frame of `_write`: an expression nested as deep as
//! the interpreter allows makes the unit return its input unchanged, and the place where that
//! happens is the deepest write.

use super::deobfuscation::helpers::escape_php_string;
use super::model::*;
use super::precedence::needs_parens;
use crate::scripts::base::synth::no_visit_method;
use crate::scripts::base::{pystr, NodeId, SynthBuffer};

/// `PhpSynthesizer`.
pub struct Synthesizer {
    out: SynthBuffer,
    unescape_strings: bool,
    strip_comments: bool,
    in_php: bool,
}

impl Default for Synthesizer {
    fn default() -> Self {
        Synthesizer::new()
    }
}

/// Runs the body inside one frame of the reference; nothing happens where the frames ran out.
macro_rules! framed {
    ($tree:expr, $body:block) => {{
        if $tree.enter(1) {
            $body
            $tree.leave(1);
        }
    }};
}

fn some(nodes: &[NodeId]) -> Vec<Option<NodeId>> {
    nodes.iter().map(|node| Some(*node)).collect()
}

impl Synthesizer {
    pub fn new() -> Synthesizer {
        Synthesizer::with_options("    ", 140, false, false)
    }

    pub fn with_options(indent: &str, line_length: usize, unescape_strings: bool, strip_comments: bool) -> Synthesizer {
        Synthesizer { out: SynthBuffer::new(indent, line_length), unescape_strings, strip_comments, in_php: true }
    }

    /// `Synthesizer.convert`. The frames of the reference are entered on the tree; where they
    /// run out, the tree notes the failure and the text is of no use.
    pub fn convert(&mut self, tree: &mut PhpTree, node: NodeId) -> String {
        self.out.reset();
        framed!(tree, {
            self.visit(tree, node);
        });
        self.out.take()
    }

    /// `_write`.
    fn w(&mut self, tree: &mut PhpTree, text: &str) {
        if tree.probe(1) {
            self.out.write(text);
        }
    }

    /// `_newline`.
    fn nl(&mut self, tree: &mut PhpTree) {
        if tree.probe(1) {
            self.out.newline();
        }
    }

    /// `Synthesizer.visit`, `Visitor.visit` and the handler: three frames.
    fn visit(&mut self, tree: &mut PhpTree, node: NodeId) {
        if !tree.enter(3) {
            return;
        }
        self.dispatch(tree, node);
        tree.leave(3);
    }

    fn visit_opt(&mut self, tree: &mut PhpTree, node: Option<NodeId>) {
        if let Some(node) = node {
            self.visit(tree, node);
        }
    }

    fn emit_leading_comments(&mut self, tree: &mut PhpTree, node: NodeId) {
        framed!(tree, {
            if !self.strip_comments {
                let comments = tree.node(node).leading_comments.clone();
                for comment in comments {
                    self.w(tree, &comment);
                    self.nl(tree);
                }
            }
        });
    }

    fn emit_child(&mut self, tree: &mut PhpTree, child: Option<NodeId>, parent: NodeId) {
        framed!(tree, {
            if let Some(child) = child {
                if needs_parens(tree, child, Some(parent)) {
                    self.w(tree, "(");
                    self.visit(tree, child);
                    self.w(tree, ")");
                } else {
                    self.visit(tree, child);
                }
            }
        });
    }

    fn comma_list(&mut self, tree: &mut PhpTree, nodes: &[Option<NodeId>]) {
        framed!(tree, {
            for (i, node) in nodes.iter().enumerate() {
                if i > 0 {
                    self.w(tree, ", ");
                }
                self.visit_opt(tree, *node);
            }
        });
    }

    fn comma_nodes(&mut self, tree: &mut PhpTree, nodes: &[NodeId]) {
        self.comma_list(tree, &some(nodes));
    }

    /// The loops of the reference that join names with a separator inside a handler.
    fn joined(&mut self, tree: &mut PhpTree, nodes: &[NodeId], separator: &str) {
        for (i, node) in nodes.iter().enumerate() {
            if i > 0 {
                self.w(tree, separator);
            }
            self.visit(tree, *node);
        }
    }

    fn enter_php(&mut self, tree: &mut PhpTree) {
        framed!(tree, {
            if !self.in_php {
                self.w(tree, "<?php");
                self.in_php = true;
            }
        });
    }

    fn leave_php(&mut self, tree: &mut PhpTree) {
        framed!(tree, {
            if self.in_php {
                self.w(tree, " ?>\n");
                self.in_php = false;
            }
        });
    }

    fn emit_statement(&mut self, tree: &mut PhpTree, stmt: NodeId) {
        framed!(tree, {
            if matches!(tree.kind(stmt), Php::InlineHtml { .. } | Php::EchoTagStatement { .. }) {
                self.leave_php(tree);
                self.visit(tree, stmt);
            } else {
                self.enter_php(tree);
                self.nl(tree);
                self.emit_leading_comments(tree, stmt);
                self.visit(tree, stmt);
            }
        });
    }

    fn emit_statements(&mut self, tree: &mut PhpTree, body: &[NodeId]) {
        framed!(tree, {
            self.out.depth += 1;
            for stmt in body {
                self.emit_statement(tree, *stmt);
            }
            self.out.depth -= 1;
            if !body.is_empty() {
                self.enter_php(tree);
                self.nl(tree);
            }
        });
    }

    fn emit_brace_block(&mut self, tree: &mut PhpTree, body: &[NodeId]) {
        framed!(tree, {
            self.w(tree, "{");
            self.emit_statements(tree, body);
            self.w(tree, "}");
        });
    }

    fn emit_args(&mut self, tree: &mut PhpTree, args: &[NodeId], first_class_callable: bool) {
        framed!(tree, {
            self.w(tree, "(");
            if first_class_callable {
                self.w(tree, "...");
            } else {
                self.comma_nodes(tree, args);
            }
            self.w(tree, ")");
        });
    }

    fn emit_member_name(&mut self, tree: &mut PhpTree, name: Option<NodeId>) {
        framed!(tree, {
            if let Some(name) = name {
                if matches!(tree.kind(name), Php::Identifier { .. } | Php::Variable { .. } | Php::VariableVariable { .. }) {
                    self.visit(tree, name);
                } else {
                    self.w(tree, "{");
                    self.visit(tree, name);
                    self.w(tree, "}");
                }
            }
        });
    }

    fn emit_params(&mut self, tree: &mut PhpTree, params: &[NodeId]) {
        framed!(tree, {
            self.w(tree, "(");
            self.comma_nodes(tree, params);
            self.w(tree, ")");
        });
    }

    fn emit_top_level(&mut self, tree: &mut PhpTree, body: &[NodeId]) {
        framed!(tree, {
            self.in_php = false;
            for stmt in body {
                self.emit_statement(tree, *stmt);
            }
            let halted = body.last().is_some_and(|last| matches!(tree.kind(*last), Php::HaltCompiler { .. }));
            if self.in_php && !halted {
                self.nl(tree);
            }
        });
    }

    fn emit_body_or_alt(&mut self, tree: &mut PhpTree, body: &[NodeId], alternative_syntax: bool, end_keyword: &str) {
        framed!(tree, {
            if alternative_syntax {
                self.w(tree, ":");
                self.emit_statements(tree, body);
                self.w(tree, end_keyword);
                self.w(tree, ";");
            } else {
                self.w(tree, " ");
                self.emit_brace_block(tree, body);
            }
        });
    }

    fn emit_if_body(&mut self, tree: &mut PhpTree, body: &[NodeId], alt: bool) {
        framed!(tree, {
            if alt {
                self.w(tree, ":");
                self.emit_statements(tree, body);
                if body.is_empty() {
                    self.nl(tree);
                }
            } else {
                self.w(tree, " ");
                self.emit_brace_block(tree, body);
            }
        });
    }

    fn emit_use_kind(&mut self, tree: &mut PhpTree, kind: UseKind) {
        framed!(tree, {
            match kind {
                UseKind::Function => self.w(tree, "function "),
                UseKind::Constant => self.w(tree, "const "),
                UseKind::Normal => {}
            }
        });
    }

    fn emit_attribute_groups(&mut self, tree: &mut PhpTree, groups: &[NodeId]) {
        framed!(tree, {
            for group in groups {
                self.visit(tree, *group);
                self.nl(tree);
            }
        });
    }

    fn emit_class_heritage(&mut self, tree: &mut PhpTree, extends: &[NodeId], implements: &[NodeId]) {
        framed!(tree, {
            if !extends.is_empty() {
                self.w(tree, " extends ");
                self.joined(tree, extends, ", ");
            }
            if !implements.is_empty() {
                self.w(tree, " implements ");
                self.joined(tree, implements, ", ");
            }
        });
    }

    fn emit_modifiers(&mut self, tree: &mut PhpTree, modifiers: &[String]) {
        framed!(tree, {
            for modifier in modifiers {
                self.w(tree, &format!("{} ", modifier));
            }
        });
    }

    /// The part `visit_PhpFunctionDeclaration` and `visit_PhpClassMethod` share behind the
    /// keyword `function`.
    fn emit_function(&mut self, tree: &mut PhpTree, by_ref: bool, name: &str, params: &[NodeId], return_type: Option<NodeId>, body: Option<NodeId>) {
        self.w(tree, "function ");
        if by_ref {
            self.w(tree, "&");
        }
        self.w(tree, name);
        self.emit_params(tree, params);
        if let Some(return_type) = return_type {
            self.w(tree, ": ");
            self.visit(tree, return_type);
        }
        match body {
            Some(body) => {
                self.w(tree, " ");
                let statements = block_body(tree, body);
                self.emit_brace_block(tree, &statements);
            }
            None => self.w(tree, ";"),
        }
    }

    /// The handlers `visit_...` of the reference.
    fn dispatch(&mut self, tree: &mut PhpTree, node: NodeId) {
        let kind = tree.kind(node).clone();
        match kind {
            Php::IntLiteral { raw, .. }
            | Php::FloatLiteral { raw, .. }
            | Php::InterpolatedString { raw }
            | Php::Heredoc { raw, .. }
            | Php::ShellExec { raw }
            | Php::BooleanLiteral { raw, .. }
            | Php::NullLiteral { raw } => self.w(tree, &raw),
            Php::StringLiteral { value, raw } => {
                if self.unescape_strings {
                    let quote = match pystr::slice(&raw, 0, 1) {
                        "\"" => '"',
                        _ => '\'',
                    };
                    let text = format!("{}{}{}", quote, escape_php_string(&value, quote), quote);
                    self.w(tree, &text);
                } else {
                    self.w(tree, &raw);
                }
            }
            Php::MagicConstant { name } | Php::Variable { name } | Php::Identifier { name } => self.w(tree, &name),
            Php::VariableVariable { expression } => {
                self.w(tree, "$");
                if expression.is_some_and(|e| matches!(tree.kind(e), Php::Variable { .. })) {
                    self.visit_opt(tree, expression);
                } else {
                    self.w(tree, "{");
                    self.visit_opt(tree, expression);
                    self.w(tree, "}");
                }
            }
            Php::Name { parts, kind } => {
                match kind {
                    NameKind::FullyQualified => self.w(tree, "\\"),
                    NameKind::Relative => self.w(tree, "namespace\\"),
                    _ => {}
                }
                self.w(tree, &parts.join("\\"));
            }
            Php::ConstFetch { name } => self.visit_opt(tree, name),
            Php::ErrorNode { text, .. } => self.w(tree, &text),
            Php::ParenExpression { expression } => {
                self.w(tree, "(");
                self.visit_opt(tree, expression);
                self.w(tree, ")");
            }
            Php::BinaryExpression { operator, left, right } => {
                self.emit_child(tree, left, node);
                self.w(tree, &format!(" {} ", operator));
                self.emit_child(tree, right, node);
            }
            Php::Assignment { operator, target, value, by_ref } => {
                self.emit_child(tree, target, node);
                self.w(tree, &format!(" {} ", operator));
                if by_ref {
                    self.w(tree, "&");
                }
                self.emit_child(tree, value, node);
            }
            Php::UnaryExpression { operator, operand } => {
                self.w(tree, &operator);
                self.emit_child(tree, operand, node);
            }
            Php::UpdateExpression { operator, operand, prefix } => {
                if prefix {
                    self.w(tree, &operator);
                    self.emit_child(tree, operand, node);
                } else {
                    self.emit_child(tree, operand, node);
                    self.w(tree, &operator);
                }
            }
            Php::CastExpression { cast, operand } => {
                self.w(tree, &format!("({}) ", cast));
                self.emit_child(tree, operand, node);
            }
            Php::ErrorSuppress { operand } => {
                self.w(tree, "@");
                self.emit_child(tree, operand, node);
            }
            Php::CloneExpr { operand } => {
                self.w(tree, "clone ");
                self.emit_child(tree, operand, node);
            }
            Php::Instanceof { operand, class_name } => {
                self.emit_child(tree, operand, node);
                self.w(tree, " instanceof ");
                self.emit_child(tree, class_name, node);
            }
            Php::Ternary { condition, consequent, alternate } => {
                self.emit_child(tree, condition, node);
                if consequent.is_none() {
                    self.w(tree, " ?: ");
                } else {
                    self.w(tree, " ? ");
                    self.emit_child(tree, consequent, node);
                    self.w(tree, " : ");
                }
                self.emit_child(tree, alternate, node);
            }
            Php::Print { operand } => {
                self.w(tree, "print ");
                self.emit_child(tree, operand, node);
            }
            Php::Include { kind, operand } => {
                self.w(tree, &format!("{} ", kind));
                self.emit_child(tree, operand, node);
            }
            Php::ThrowExpression { operand } => {
                self.w(tree, "throw ");
                self.emit_child(tree, operand, node);
            }
            Php::Yield { key, value } => {
                self.w(tree, "yield");
                if value.is_some() {
                    self.w(tree, " ");
                    if key.is_some() {
                        self.emit_child(tree, key, node);
                        self.w(tree, " => ");
                    }
                    self.emit_child(tree, value, node);
                }
            }
            Php::YieldFrom { operand } => {
                self.w(tree, "yield from ");
                self.emit_child(tree, operand, node);
            }
            Php::Arg { value, name, spread, by_ref } => {
                if let Some(name) = name {
                    self.w(tree, &format!("{}: ", name));
                }
                if spread {
                    self.w(tree, "...");
                }
                if by_ref {
                    self.w(tree, "&");
                }
                self.visit_opt(tree, value);
            }
            Php::FunctionCall { callee, args, first_class_callable } => {
                self.emit_child(tree, callee, node);
                self.emit_args(tree, &args, first_class_callable);
            }
            Php::MethodCall { receiver, method, args, nullsafe, first_class_callable } => {
                self.emit_child(tree, receiver, node);
                self.w(tree, if nullsafe { "?->" } else { "->" });
                self.emit_member_name(tree, method);
                self.emit_args(tree, &args, first_class_callable);
            }
            Php::StaticCall { class_name, method, args, first_class_callable } => {
                self.emit_child(tree, class_name, node);
                self.w(tree, "::");
                self.emit_member_name(tree, method);
                self.emit_args(tree, &args, first_class_callable);
            }
            Php::PropertyFetch { receiver, name, nullsafe } => {
                self.emit_child(tree, receiver, node);
                self.w(tree, if nullsafe { "?->" } else { "->" });
                self.emit_member_name(tree, name);
            }
            Php::StaticPropertyFetch { class_name, name } | Php::ClassConstFetch { class_name, name } => {
                self.emit_child(tree, class_name, node);
                self.w(tree, "::");
                self.emit_member_name(tree, name);
            }
            Php::ArrayDimFetch { receiver, index } => {
                self.emit_child(tree, receiver, node);
                self.w(tree, "[");
                self.visit_opt(tree, index);
                self.w(tree, "]");
            }
            Php::Array { items, short } => {
                self.w(tree, if short { "[" } else { "array(" });
                self.comma_list(tree, &items);
                self.w(tree, if short { "]" } else { ")" });
            }
            Php::List { items, short } => {
                self.w(tree, if short { "[" } else { "list(" });
                self.comma_list(tree, &items);
                self.w(tree, if short { "]" } else { ")" });
            }
            Php::ArrayItem { value, key, by_ref, spread } => {
                if spread {
                    self.w(tree, "...");
                }
                if key.is_some() {
                    self.emit_child(tree, key, node);
                    self.w(tree, " => ");
                }
                if by_ref {
                    self.w(tree, "&");
                }
                if value.is_some() {
                    self.emit_child(tree, value, node);
                }
            }
            Php::Match { subject, arms } => {
                self.w(tree, "match (");
                self.visit_opt(tree, subject);
                self.w(tree, ") {");
                self.out.depth += 1;
                for arm in &arms {
                    self.nl(tree);
                    self.visit(tree, *arm);
                    self.w(tree, ",");
                }
                self.out.depth -= 1;
                if !arms.is_empty() {
                    self.nl(tree);
                }
                self.w(tree, "}");
            }
            Php::MatchArm { conditions, body, is_default } => {
                if is_default {
                    self.w(tree, "default");
                } else {
                    self.comma_nodes(tree, &conditions);
                }
                self.w(tree, " => ");
                if body.is_some() {
                    self.emit_child(tree, body, node);
                }
            }
            Php::Isset { variables } => {
                self.w(tree, "isset(");
                self.comma_nodes(tree, &variables);
                self.w(tree, ")");
            }
            Php::Empty { operand } => {
                self.w(tree, "empty(");
                self.visit_opt(tree, operand);
                self.w(tree, ")");
            }
            Php::Eval { operand } => {
                self.w(tree, "eval(");
                self.visit_opt(tree, operand);
                self.w(tree, ")");
            }
            Php::Exit { operand, keyword } => {
                self.w(tree, &keyword);
                if let Some(operand) = operand {
                    self.w(tree, "(");
                    self.visit(tree, operand);
                    self.w(tree, ")");
                }
            }
            Php::Param { name, type_, default, by_ref, variadic, visibility, readonly, attributes } => {
                for group in &attributes {
                    self.visit(tree, *group);
                    self.w(tree, " ");
                }
                if let Some(visibility) = visibility {
                    // `visibility.value` is a property of the enumeration, read through two frames.
                    if tree.probe(2) {
                        self.w(tree, &format!("{} ", visibility.value()));
                    }
                }
                if readonly {
                    self.w(tree, "readonly ");
                }
                if let Some(type_) = type_ {
                    self.visit(tree, type_);
                    self.w(tree, " ");
                }
                if by_ref {
                    self.w(tree, "&");
                }
                if variadic {
                    self.w(tree, "...");
                }
                self.w(tree, &name);
                if default.is_some() {
                    self.w(tree, " = ");
                    self.emit_child(tree, default, node);
                }
            }
            Php::NullableType { type_ } => {
                self.w(tree, "?");
                self.visit_opt(tree, type_);
            }
            Php::UnionType { types } => {
                for (i, t) in types.iter().enumerate() {
                    if i > 0 {
                        self.w(tree, "|");
                    }
                    if matches!(tree.kind(*t), Php::IntersectionType { .. }) {
                        self.w(tree, "(");
                        self.visit(tree, *t);
                        self.w(tree, ")");
                    } else {
                        self.visit(tree, *t);
                    }
                }
            }
            Php::IntersectionType { types } => self.joined(tree, &types, "&"),
            Php::Closure { params, uses, return_type, body, is_static, by_ref, .. } => {
                if is_static {
                    self.w(tree, "static ");
                }
                self.w(tree, "function ");
                if by_ref {
                    self.w(tree, "&");
                }
                self.emit_params(tree, &params);
                if !uses.is_empty() {
                    self.w(tree, " use (");
                    self.comma_nodes(tree, &uses);
                    self.w(tree, ")");
                }
                if let Some(return_type) = return_type {
                    self.w(tree, ": ");
                    self.visit(tree, return_type);
                }
                self.w(tree, " ");
                if let Some(body) = body {
                    let statements = block_body(tree, body);
                    self.emit_brace_block(tree, &statements);
                }
            }
            Php::ClosureUse { variable, by_ref } => {
                if by_ref {
                    self.w(tree, "&");
                }
                self.visit_opt(tree, variable);
            }
            Php::ArrowFunction { params, return_type, body, is_static, by_ref, .. } => {
                if is_static {
                    self.w(tree, "static ");
                }
                self.w(tree, "fn");
                if by_ref {
                    self.w(tree, "&");
                }
                self.emit_params(tree, &params);
                if let Some(return_type) = return_type {
                    self.w(tree, ": ");
                    self.visit(tree, return_type);
                }
                self.w(tree, " => ");
                if body.is_some() {
                    self.emit_child(tree, body, node);
                }
            }
            Php::New { class_name, args, has_parens } => {
                self.w(tree, "new ");
                self.emit_child(tree, class_name, node);
                if has_parens || !args.is_empty() {
                    self.w(tree, "(");
                    self.comma_nodes(tree, &args);
                    self.w(tree, ")");
                }
            }
            Php::NewAnonymous { args, declaration, has_parens } => {
                let class = declaration.and_then(|d| match tree.kind(d) {
                    Php::Class { extends, implements, members, modifiers, .. } => {
                        Some((extends.clone(), implements.clone(), members.clone(), modifiers.clone()))
                    }
                    _ => None,
                });
                self.w(tree, "new ");
                if let Some((_, _, _, modifiers)) = &class {
                    for modifier in modifiers {
                        self.w(tree, &format!("{} ", modifier));
                    }
                }
                self.w(tree, "class");
                if has_parens || !args.is_empty() {
                    self.w(tree, "(");
                    self.comma_nodes(tree, &args);
                    self.w(tree, ")");
                }
                if let Some((extends, implements, members, _)) = &class {
                    self.emit_class_heritage(tree, extends, implements);
                    self.w(tree, " ");
                    self.emit_brace_block(tree, members);
                }
            }
            Php::Script { body, .. } => self.emit_top_level(tree, &body),
            Php::InlineHtml { value } => self.w(tree, &value),
            Php::EchoTagStatement { expressions } => {
                self.w(tree, "<?= ");
                self.comma_nodes(tree, &expressions);
                self.w(tree, " ?>");
            }
            Php::Nop {} => self.w(tree, ";"),
            Php::Block { body } => self.emit_brace_block(tree, &body),
            Php::ExpressionStatement { expression } => {
                self.visit_opt(tree, expression);
                self.w(tree, ";");
            }
            Php::Echo { expressions } => {
                self.w(tree, "echo ");
                self.comma_nodes(tree, &expressions);
                self.w(tree, ";");
            }
            Php::If { condition, consequent, elseifs, alternate, has_alternate, alternative_syntax: alt } => {
                self.w(tree, "if (");
                self.visit_opt(tree, condition);
                self.w(tree, ")");
                self.emit_if_body(tree, &consequent, alt);
                for elseif in elseifs {
                    let (condition, body) = match tree.kind(elseif) {
                        Php::ElseIf { condition, body } => (*condition, body.clone()),
                        _ => (None, Vec::new()),
                    };
                    self.w(tree, if alt { "elseif (" } else { " elseif (" });
                    self.visit_opt(tree, condition);
                    self.w(tree, ")");
                    self.emit_if_body(tree, &body, alt);
                }
                if has_alternate {
                    self.w(tree, if alt { "else" } else { " else" });
                    self.emit_if_body(tree, &alternate, alt);
                }
                if alt {
                    self.w(tree, "endif;");
                }
            }
            Php::While { condition, body, alternative_syntax } => {
                self.w(tree, "while (");
                self.visit_opt(tree, condition);
                self.w(tree, ")");
                self.emit_body_or_alt(tree, &body, alternative_syntax, "endwhile");
            }
            Php::DoWhile { body, condition } => {
                self.w(tree, "do ");
                self.emit_brace_block(tree, &body);
                self.w(tree, " while (");
                self.visit_opt(tree, condition);
                self.w(tree, ");");
            }
            Php::For { init, condition, update, body, alternative_syntax } => {
                self.w(tree, "for (");
                self.comma_nodes(tree, &init);
                self.w(tree, "; ");
                self.comma_nodes(tree, &condition);
                self.w(tree, "; ");
                self.comma_nodes(tree, &update);
                self.w(tree, ")");
                self.emit_body_or_alt(tree, &body, alternative_syntax, "endfor");
            }
            Php::Foreach { subject, key, value, by_ref, body, alternative_syntax } => {
                self.w(tree, "foreach (");
                self.visit_opt(tree, subject);
                self.w(tree, " as ");
                if let Some(key) = key {
                    self.visit(tree, key);
                    self.w(tree, " => ");
                }
                if by_ref {
                    self.w(tree, "&");
                }
                self.visit_opt(tree, value);
                self.w(tree, ")");
                self.emit_body_or_alt(tree, &body, alternative_syntax, "endforeach");
            }
            Php::Switch { subject, cases, alternative_syntax } => {
                self.w(tree, "switch (");
                self.visit_opt(tree, subject);
                self.w(tree, ")");
                self.w(tree, if alternative_syntax { ":" } else { " {" });
                self.out.depth += 1;
                for case in &cases {
                    self.nl(tree);
                    self.visit(tree, *case);
                }
                self.out.depth -= 1;
                if !cases.is_empty() || alternative_syntax {
                    self.nl(tree);
                }
                self.w(tree, if alternative_syntax { "endswitch;" } else { "}" });
            }
            Php::Case { test, body } => {
                if let Some(test) = test {
                    self.w(tree, "case ");
                    self.visit(tree, test);
                    self.w(tree, ":");
                } else {
                    self.w(tree, "default:");
                }
                self.out.depth += 1;
                for stmt in &body {
                    self.emit_statement(tree, *stmt);
                }
                self.out.depth -= 1;
                self.enter_php(tree);
            }
            Php::Break { level } | Php::Continue { level } => {
                self.w(tree, if matches!(tree.kind(node), Php::Break { .. }) { "break" } else { "continue" });
                if let Some(level) = level {
                    self.w(tree, " ");
                    self.visit(tree, level);
                }
                self.w(tree, ";");
            }
            Php::Return { value } => {
                self.w(tree, "return");
                if let Some(value) = value {
                    self.w(tree, " ");
                    self.visit(tree, value);
                }
                self.w(tree, ";");
            }
            Php::ThrowStatement { operand } => {
                self.w(tree, "throw ");
                self.visit_opt(tree, operand);
                self.w(tree, ";");
            }
            Php::Try { body, catches, finally_body, has_finally } => {
                self.w(tree, "try ");
                self.emit_brace_block(tree, &body);
                for catch in &catches {
                    self.w(tree, " ");
                    self.visit(tree, *catch);
                }
                if has_finally {
                    self.w(tree, " finally ");
                    self.emit_brace_block(tree, &finally_body);
                }
            }
            Php::Catch { types, variable, body } => {
                self.w(tree, "catch (");
                self.joined(tree, &types, " | ");
                if let Some(variable) = variable {
                    self.w(tree, " ");
                    self.visit(tree, variable);
                }
                self.w(tree, ") ");
                self.emit_brace_block(tree, &body);
            }
            Php::Unset { variables } => {
                self.w(tree, "unset(");
                self.comma_nodes(tree, &variables);
                self.w(tree, ");");
            }
            Php::Global { variables } => {
                self.w(tree, "global ");
                self.comma_nodes(tree, &variables);
                self.w(tree, ";");
            }
            Php::StaticVar { declarations } => {
                self.w(tree, "static ");
                self.comma_nodes(tree, &declarations);
                self.w(tree, ";");
            }
            Php::StaticVarDeclaration { variable, default } | Php::PropertyDeclaration { variable, default } => {
                self.visit_opt(tree, variable);
                if default.is_some() {
                    self.w(tree, " = ");
                    self.emit_child(tree, default, node);
                }
            }
            Php::Goto { label } => self.w(tree, &format!("goto {};", label)),
            Php::Label { name } => self.w(tree, &format!("{}:", name)),
            Php::HaltCompiler { remainder } => {
                self.w(tree, "__halt_compiler();");
                self.w(tree, &remainder);
            }
            Php::Namespace { name, body, has_body } => {
                self.w(tree, "namespace");
                if let Some(name) = name {
                    self.w(tree, " ");
                    self.visit(tree, name);
                }
                if has_body {
                    self.w(tree, " ");
                    self.emit_brace_block(tree, &body);
                } else {
                    self.w(tree, ";");
                }
            }
            Php::Use { uses, kind } => {
                self.w(tree, "use ");
                self.emit_use_kind(tree, kind);
                self.comma_nodes(tree, &uses);
                self.w(tree, ";");
            }
            Php::GroupUse { prefix, uses, kind } => {
                self.w(tree, "use ");
                self.emit_use_kind(tree, kind);
                self.visit_opt(tree, prefix);
                self.w(tree, "\\{");
                self.comma_nodes(tree, &uses);
                self.w(tree, "};");
            }
            Php::UseItem { name, alias, kind } => {
                match kind {
                    Some(UseKind::Function) => self.w(tree, "function "),
                    Some(UseKind::Constant) => self.w(tree, "const "),
                    _ => {}
                }
                self.visit_opt(tree, name);
                if let Some(alias) = alias {
                    self.w(tree, &format!(" as {}", alias));
                }
            }
            Php::Const { consts } => {
                self.w(tree, "const ");
                self.comma_nodes(tree, &consts);
                self.w(tree, ";");
            }
            Php::ConstDeclaration { name, value } => {
                self.w(tree, &name);
                self.w(tree, " = ");
                if value.is_some() {
                    self.emit_child(tree, value, node);
                }
            }
            Php::Declare { directives, body, has_body, alternative_syntax } => {
                self.w(tree, "declare(");
                self.comma_nodes(tree, &directives);
                self.w(tree, ")");
                if !has_body {
                    self.w(tree, ";");
                } else if alternative_syntax {
                    self.w(tree, ":");
                    self.emit_statements(tree, &body);
                    self.w(tree, "enddeclare;");
                } else {
                    self.w(tree, " ");
                    self.emit_brace_block(tree, &body);
                }
            }
            Php::DeclareDirective { name, value } => {
                self.w(tree, &format!("{}=", name));
                self.visit_opt(tree, value);
            }
            Php::AttributeGroup { attributes } => {
                self.w(tree, "#[");
                self.comma_nodes(tree, &attributes);
                self.w(tree, "]");
            }
            Php::Attribute { name, args } => {
                self.visit_opt(tree, name);
                if !args.is_empty() {
                    self.w(tree, "(");
                    self.comma_nodes(tree, &args);
                    self.w(tree, ")");
                }
            }
            Php::FunctionDeclaration { name, params, return_type, body, by_ref, attributes } => {
                self.emit_attribute_groups(tree, &attributes);
                self.emit_function(tree, by_ref, &name, &params, return_type, body);
            }
            Php::Class { name, kind, extends, implements, members, modifiers, enum_backing_type, attributes } => {
                self.emit_attribute_groups(tree, &attributes);
                for modifier in &modifiers {
                    self.w(tree, &format!("{} ", modifier));
                }
                // `kind.value` is a property of the enumeration, read through two frames.
                if tree.probe(2) {
                    self.w(tree, &format!("{} {}", kind.value(), name));
                }
                if let Some(backing) = enum_backing_type {
                    self.w(tree, ": ");
                    self.visit(tree, backing);
                }
                self.emit_class_heritage(tree, &extends, &implements);
                self.w(tree, " ");
                self.emit_brace_block(tree, &members);
            }
            Php::ClassMethod { name, params, return_type, body, modifiers, by_ref, attributes } => {
                self.emit_attribute_groups(tree, &attributes);
                self.emit_modifiers(tree, &modifiers);
                self.emit_function(tree, by_ref, &name, &params, return_type, body);
            }
            Php::Property { props, modifiers, type_, attributes } => {
                self.emit_attribute_groups(tree, &attributes);
                self.emit_modifiers(tree, &modifiers);
                if let Some(type_) = type_ {
                    self.visit(tree, type_);
                    self.w(tree, " ");
                }
                self.comma_nodes(tree, &props);
                self.w(tree, ";");
            }
            Php::ClassConst { consts, modifiers, type_, attributes } => {
                self.emit_attribute_groups(tree, &attributes);
                self.emit_modifiers(tree, &modifiers);
                self.w(tree, "const ");
                if let Some(type_) = type_ {
                    self.visit(tree, type_);
                    self.w(tree, " ");
                }
                self.comma_nodes(tree, &consts);
                self.w(tree, ";");
            }
            Php::EnumCase { name, value, attributes } => {
                self.emit_attribute_groups(tree, &attributes);
                self.w(tree, &format!("case {}", name));
                if let Some(value) = value {
                    self.w(tree, " = ");
                    self.visit(tree, value);
                }
                self.w(tree, ";");
            }
            Php::TraitUse { traits, adaptations } => {
                self.w(tree, "use ");
                self.joined(tree, &traits, ", ");
                if adaptations.is_empty() {
                    self.w(tree, ";");
                } else {
                    self.w(tree, " {");
                    self.out.depth += 1;
                    for adaptation in &adaptations {
                        self.nl(tree);
                        self.visit(tree, *adaptation);
                    }
                    self.out.depth -= 1;
                    self.nl(tree);
                    self.w(tree, "}");
                }
            }
            Php::TraitAdaptation { trait_, method, kind, new_name, new_modifier, insteadof } => {
                if let Some(trait_) = trait_ {
                    self.visit(tree, trait_);
                    self.w(tree, "::");
                }
                self.w(tree, &method);
                if kind == "insteadof" {
                    self.w(tree, " insteadof ");
                    self.joined(tree, &insteadof, ", ");
                } else {
                    self.w(tree, " as");
                    if let Some(new_modifier) = new_modifier {
                        self.w(tree, &format!(" {}", new_modifier));
                    }
                    if let Some(new_name) = new_name {
                        self.w(tree, &format!(" {}", new_name));
                    }
                }
                self.w(tree, ";");
            }
            // `Synthesizer.generic_visit`: no node of these classes has a handler.
            Php::FirstClassCallable {} | Php::ElseIf { .. } => tree.fail_with(no_visit_method(tree, node)),
        }
    }
}

/// `node.body.body` of a function whose body is a block.
fn block_body(tree: &PhpTree, block: NodeId) -> Vec<NodeId> {
    match tree.kind(block) {
        Php::Block { body } => body.clone(),
        _ => Vec::new(),
    }
}
