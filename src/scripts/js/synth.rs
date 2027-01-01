//! The JavaScript synthesizer: a port of `refinery.lib.scripts.js.synth`.
//!
//! [`JsSynthesizer::convert`] prints a tree. The reference runs under a recursion limit of
//! `TREE_RECURSION_DEPTH` and raises `RecursionError` on a tree nested too deeply (a chain of a
//! few thousand operators is enough); this port counts the interpreter frames of the reference on
//! the tree (`Tree::enter`, one call per Python function on the way down) and fails in the same
//! place. `_holds_unparsed_text` recurses through `any()` over a generator, which spends CPython's
//! separate C recursion budget as well; that is counted in [`C_BUDGET`] units.

use std::collections::HashMap;

use super::lexer::identifier_string_value;
use super::model::{Js, JsTree, MethodKind, PropertyKind};
use super::numbers::{exact_i64, is_negative_zero};
use super::precedence::{for_in_target_needs_parens, for_initializer_needs_parens, for_of_target_needs_parens, needs_parens, statement_needs_parens};
use super::strict::{promoted_use_strict, spelling_states};
use super::token::{is_line_terminator, spells_only_a_name};
use super::utf16::from_code_units;
use crate::error::Error;
use crate::scripts::base::pystr;
use crate::scripts::base::{Failure, NodeId, SynthBuffer};

const BYTE_GRID_COLUMNS: usize = 15;

/// The C recursion budget of the reference interpreter in units of one nested `any()` over a
/// generator (`_holds_unparsed_text`), calibrated with `temp/js/gen/calib.py`.
pub const C_BUDGET: usize = 999;

fn escape_residue(out: &mut String, c: char) {
    let cp = pystr::ord(c);
    if cp > 0xFF {
        out.push_str(&format!("\\u{:04X}", cp));
    } else {
        out.push_str(&format!("\\x{:02x}", cp));
    }
}

/// `escape_js_string`: the escaped body of a string literal, without the quotes.
pub fn escape_js_string(value: &str, quote: char) -> String {
    let value = from_code_units(value);
    let chars: Vec<char> = value.chars().collect();
    let mut out = String::with_capacity(value.len() + 8);
    for (i, &c) in chars.iter().enumerate() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => {
                if chars.get(i + 1).is_some_and(|n| n.is_ascii_digit()) {
                    out.push_str("\\x00");
                } else {
                    out.push_str("\\0");
                }
            }
            _ if c == quote => {
                out.push('\\');
                out.push(c);
            }
            '\u{1}'..='\u{1f}' => escape_residue(&mut out, c),
            _ if pystr::is_surrogate(c) => escape_residue(&mut out, c),
            _ => out.push(c),
        }
    }
    out
}

/// `escape_js_template_text`: a string escaped so that it spells itself inside a template.
pub fn escape_js_template_text(value: &str) -> String {
    let value = from_code_units(value);
    let chars: Vec<char> = value.chars().collect();
    let mut out = String::with_capacity(value.len() + 8);
    for (i, &c) in chars.iter().enumerate() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\r' => out.push_str("\\r"),
            '`' => out.push_str("\\`"),
            '$' if chars.get(i + 1) == Some(&'{') => out.push_str("\\$"),
            '\u{0}'..='\u{8}' | '\u{b}'..='\u{1f}' => escape_residue(&mut out, c),
            _ if pystr::is_surrogate(c) => escape_residue(&mut out, c),
            _ => out.push(c),
        }
    }
    out
}

/// `_is_decorator_member`.
fn is_decorator_member(tree: &mut JsTree, expr: NodeId) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let result = match tree.kind(expr).clone() {
        Js::Identifier { .. } => true,
        Js::MemberExpression { computed: false, property: Some(property), object, .. }
            if matches!(tree.kind(property), Js::Identifier { .. }) =>
        {
            match object {
                Some(object) => is_decorator_member(tree, object),
                None => false,
            }
        }
        _ => false,
    };
    tree.leave(1);
    result
}

/// `_is_bare_decorator`.
fn is_bare_decorator(tree: &mut JsTree, expr: NodeId) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let mut result = is_decorator_member(tree, expr);
    if !result {
        if let Js::CallExpression { callee: Some(callee), .. } = tree.kind(expr).clone() {
            result = is_decorator_member(tree, callee);
        }
    }
    tree.leave(1);
    result
}

/// The options of `JsSynthesizer.__init__`.
#[derive(Clone, Debug)]
pub struct SynthOptions {
    pub indent: String,
    pub line_length: usize,
    pub unescape_strings: bool,
    pub strip_comments: bool,
}

impl Default for SynthOptions {
    fn default() -> Self {
        SynthOptions { indent: "  ".into(), line_length: 140, unescape_strings: false, strip_comments: false }
    }
}

/// Which rule `_emit_bracketed_if` and `_emit_for_binding` apply.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Refuses {
    Statement,
    Decorator,
    ForInitializer,
    ForInTarget,
    ForOfTarget,
}

/// What `_emit_braced` calls for every item.
#[derive(Clone, Copy)]
enum Emit<'a> {
    Visit,
    BodyStatement(&'a [NodeId]),
}

/// `JsSynthesizer`.
pub struct JsSynthesizer {
    buf: SynthBuffer,
    unescape_strings: bool,
    strip_comments: bool,
    cut: bool,
    ends_line: bool,
    unparsed_holders: HashMap<NodeId, bool>,
    c_used: usize,
}

impl Default for JsSynthesizer {
    fn default() -> Self {
        JsSynthesizer::new(SynthOptions::default())
    }
}

impl JsSynthesizer {
    pub fn new(options: SynthOptions) -> JsSynthesizer {
        JsSynthesizer {
            buf: SynthBuffer::new(&options.indent, options.line_length),
            unescape_strings: options.unescape_strings,
            strip_comments: options.strip_comments,
            cut: false,
            ends_line: false,
            unparsed_holders: HashMap::new(),
            c_used: 0,
        }
    }

    /// `convert`: prints the tree at `node`. A failure is noted on the tree (`Tree::take_failure`):
    /// `RecursionError` where the reference runs out of frames, an error for an unspellable node.
    /// The frames the caller has set on the tree (`Tree::set_frame_limit`) are the frames in use
    /// when `JsSynthesizer.convert` is called; the two frames of `convert` are counted here.
    pub fn convert(&mut self, tree: &mut JsTree, node: NodeId) -> String {
        self.cut = false;
        self.ends_line = false;
        self.unparsed_holders.clear();
        self.c_used = 0;
        self.buf.reset();
        if tree.enter(2) {
            self.visit(tree, node);
            tree.leave(2);
        }
        self.buf.take()
    }

    /// `convert` as a result.
    pub fn synthesize(&mut self, tree: &mut JsTree, node: NodeId) -> Result<String, Failure> {
        let text = self.convert(tree, node);
        match tree.take_failure() {
            Some(failure) => Err(failure),
            None => Ok(text),
        }
    }

    // ------------------------------------------------------------------------------------------
    // Output
    // ------------------------------------------------------------------------------------------

    fn write(&mut self, tree: &mut JsTree, text: &str) {
        if self.cut || text.is_empty() {
            tree.probe(1);
            return;
        }
        if !tree.probe(2) {
            return;
        }
        self.buf.write(text);
        self.ends_line = text.chars().last().is_some_and(is_line_terminator);
    }

    fn newline(&mut self, tree: &mut JsTree) {
        if !tree.enter(1) {
            return;
        }
        if !self.cut {
            if self.ends_line {
                let indent = self.buf.indent.repeat(self.buf.depth);
                self.write(tree, &indent);
            } else if tree.probe(1) {
                self.buf.newline();
                self.ends_line = false;
            }
        }
        tree.leave(1);
    }

    fn holds_unparsed_text(&mut self, tree: &mut JsTree, node: NodeId) -> bool {
        if !tree.enter(1) {
            return false;
        }
        let answer = match self.unparsed_holders.get(&node) {
            Some(answer) => *answer,
            None => {
                let answer = if tree.kind(node).unparsed() {
                    true
                } else {
                    let children = tree.children(node);
                    if self.c_used + 1 > C_BUDGET {
                        tree.fail(Failure::Recursion);
                        tree.leave(1);
                        return false;
                    }
                    self.c_used += 1;
                    let mut found = false;
                    if tree.enter(1) {
                        for child in children {
                            if self.holds_unparsed_text(tree, child) {
                                found = true;
                                break;
                            }
                            if tree.failed() {
                                break;
                            }
                        }
                        tree.leave(1);
                    }
                    self.c_used -= 1;
                    found
                };
                if !tree.failed() {
                    self.unparsed_holders.insert(node, answer);
                }
                answer
            }
        };
        tree.leave(1);
        answer
    }

    fn carried(&self, comments: &[String]) -> Vec<String> {
        if self.strip_comments {
            Vec::new()
        } else {
            comments.to_vec()
        }
    }

    fn opens_html_close_comment(tree: &JsTree, node: NodeId) -> bool {
        matches!(tree.kind(node), Js::ErrorNode { text, .. } if text.starts_with("-->"))
    }

    fn opens_hashbang(tree: &JsTree, node: NodeId) -> bool {
        matches!(tree.kind(node), Js::ErrorNode { text, .. } if text.starts_with("#!"))
    }

    fn emit_leading_comments(&mut self, tree: &mut JsTree, node: NodeId, inline: bool) {
        if !tree.enter(1) {
            return;
        }
        let inline = inline || Self::opens_html_close_comment(tree, node);
        let comments = self.carried(&tree.node(node).leading_comments);
        for comment in comments {
            self.write(tree, &comment);
            if inline && comment.starts_with("/*") {
                self.write(tree, " ");
            } else {
                self.newline(tree);
            }
        }
        tree.leave(1);
    }

    fn separate(&mut self, tree: &mut JsTree, stmt: NodeId) {
        if !tree.enter(1) {
            return;
        }
        if Self::opens_html_close_comment(tree, stmt) {
            self.write(tree, " ");
        } else {
            self.newline(tree);
        }
        tree.leave(1);
    }

    fn emit_braced(&mut self, tree: &mut JsTree, items: &[NodeId], emit: Emit<'_>, owner: Option<NodeId>) {
        if !tree.enter(1) {
            return;
        }
        self.write(tree, "{");
        self.buf.depth += 1;
        for &item in items {
            self.separate(tree, item);
            self.emit_leading_comments(tree, item, false);
            match emit {
                Emit::Visit => self.visit(tree, item),
                Emit::BodyStatement(promoted) => {
                    // the lambda of `_emit_block`
                    if tree.enter(1) {
                        self.emit_body_statement(tree, item, promoted);
                        tree.leave(1);
                    }
                }
            }
            if tree.failed() {
                break;
            }
        }
        let trailing = match owner {
            Some(owner) => self.carried(&tree.node(owner).trailing_comments),
            None => Vec::new(),
        };
        for comment in &trailing {
            self.newline(tree);
            self.write(tree, comment);
        }
        self.buf.depth -= 1;
        if let Some(owner) = owner {
            if tree.kind(owner).terminated() == Some(false) {
                self.cut = true;
                tree.leave(1);
                return;
            }
        }
        if !items.is_empty() || !trailing.is_empty() {
            self.newline(tree);
        }
        self.write(tree, "}");
        tree.leave(1);
    }

    fn emit_block_node(&mut self, tree: &mut JsTree, block: NodeId, prologue: bool) {
        if !tree.enter(1) {
            return;
        }
        let body = match tree.kind(block) {
            Js::BlockStatement { body, .. } => body.clone(),
            _ => Vec::new(),
        };
        self.emit_block(tree, &body, prologue, Some(block));
        tree.leave(1);
    }

    fn emit_block(&mut self, tree: &mut JsTree, body: &[NodeId], prologue: bool, owner: Option<NodeId>) {
        if !tree.enter(1) {
            return;
        }
        let promoted = if prologue {
            if !tree.probe(3) {
                tree.leave(1);
                return;
            }
            promoted_use_strict(tree, body)
        } else {
            Vec::new()
        };
        self.emit_braced(tree, body, Emit::BodyStatement(&promoted), owner);
        tree.leave(1);
    }

    fn emit_body_statement(&mut self, tree: &mut JsTree, stmt: NodeId, promoted: &[NodeId]) {
        if !tree.enter(1) {
            return;
        }
        if promoted.contains(&stmt) {
            if let Js::ExpressionStatement { expression: Some(literal), .. } = tree.kind(stmt).clone() {
                if matches!(tree.kind(literal), Js::StringLiteral { .. }) {
                    self.write(tree, "(");
                    self.visit(tree, literal);
                    self.write(tree, ");");
                    tree.leave(1);
                    return;
                }
            }
        }
        self.visit(tree, stmt);
        tree.leave(1);
    }

    fn emit_child(&mut self, tree: &mut JsTree, child: Option<NodeId>, parent: NodeId) {
        let Some(child) = child else {
            tree.probe(1);
            return;
        };
        if !tree.enter(1) {
            return;
        }
        if !tree.probe(4) {
            tree.leave(1);
            return;
        }
        if needs_parens(tree, child, Some(parent)) {
            self.write(tree, "(");
            self.visit(tree, child);
            self.write(tree, ")");
        } else {
            self.visit(tree, child);
        }
        tree.leave(1);
    }

    fn emit_element(&mut self, tree: &mut JsTree, node: Option<NodeId>, wrap_sequences: bool) {
        let Some(node) = node else {
            tree.probe(1);
            return;
        };
        if !tree.enter(1) {
            return;
        }
        if wrap_sequences && matches!(tree.kind(node), Js::SequenceExpression { .. }) {
            self.write(tree, "(");
            self.visit(tree, node);
            self.write(tree, ")");
        } else {
            self.visit(tree, node);
        }
        tree.leave(1);
    }

    fn comma_separated(&mut self, tree: &mut JsTree, nodes: &[Option<NodeId>], lead_newline: bool, wrap_sequences: bool) -> bool {
        if nodes.is_empty() {
            tree.probe(1);
            return false;
        }
        if !tree.enter(1) {
            return false;
        }
        if pystr::len(&self.buf.indent) * self.buf.depth > self.buf.line_length {
            self.emit_one_to_a_line(tree, nodes, lead_newline, wrap_sequences);
            tree.leave(1);
            return true;
        }
        tree.probe(1);
        let save = self.buf.capture();
        let save_cut = self.cut;
        let save_ends_line = self.ends_line;
        let mut overflow = false;
        for (i, node) in nodes.iter().enumerate() {
            if i > 0 {
                self.write(tree, ", ");
            }
            self.emit_element(tree, *node, wrap_sequences);
            if tree.failed() {
                tree.leave(1);
                return false;
            }
            if self.buf.col() > self.buf.line_length {
                overflow = true;
                break;
            }
        }
        if !overflow {
            tree.leave(1);
            return false;
        }
        tree.probe(1);
        self.buf.rewind(save);
        self.cut = save_cut;
        self.ends_line = save_ends_line;
        self.emit_one_to_a_line(tree, nodes, lead_newline, wrap_sequences);
        tree.leave(1);
        true
    }

    fn emit_one_to_a_line(&mut self, tree: &mut JsTree, nodes: &[Option<NodeId>], lead_newline: bool, wrap_sequences: bool) {
        if !tree.enter(1) {
            return;
        }
        self.buf.depth += 1;
        for (i, node) in nodes.iter().enumerate() {
            if i > 0 || lead_newline {
                match node {
                    Some(n) => self.separate(tree, *n),
                    None => {
                        // `_separate(None)`: no error node, a plain line break.
                        if tree.enter(1) {
                            self.newline(tree);
                            tree.leave(1);
                        }
                    }
                }
            }
            self.emit_element(tree, *node, wrap_sequences);
            if i + 1 < nodes.len() {
                self.write(tree, ",");
            }
            if tree.failed() {
                break;
            }
        }
        self.buf.depth -= 1;
        tree.leave(1);
    }

    fn emit_params(&mut self, tree: &mut JsTree, params: &[NodeId]) {
        if !tree.enter(1) {
            return;
        }
        self.write(tree, "(");
        let nodes: Vec<Option<NodeId>> = params.iter().map(|p| Some(*p)).collect();
        if self.comma_separated(tree, &nodes, true, false) {
            self.newline(tree);
        }
        self.write(tree, ")");
        tree.leave(1);
    }

    fn emit_function_prefix(&mut self, tree: &mut JsTree, is_async: bool, generator: bool) {
        if !tree.enter(1) {
            return;
        }
        if is_async {
            self.write(tree, "async ");
        }
        self.write(tree, "function");
        if generator {
            self.write(tree, "*");
        }
        tree.leave(1);
    }

    fn emit_key(&mut self, tree: &mut JsTree, key: Option<NodeId>, computed: bool) {
        if !tree.enter(1) {
            return;
        }
        if computed {
            self.write(tree, "[");
            self.emit_element(tree, key, true);
            self.write(tree, "]");
        } else if let Some(key) = key {
            self.visit(tree, key);
        }
        tree.leave(1);
    }

    // ------------------------------------------------------------------------------------------
    // Dispatch
    // ------------------------------------------------------------------------------------------

    /// `visit`: `Synthesizer.visit`, `Visitor.visit` and the handler, three frames.
    pub fn visit(&mut self, tree: &mut JsTree, node: NodeId) {
        if !tree.enter(3) {
            return;
        }
        if !tree.kind(node).has_spelling() {
            tree.fail_with(Error::Key(format!("{} has no spelling", tree.name(node))));
            tree.leave(3);
            return;
        }
        self.handle(tree, node);
        tree.leave(3);
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) {
        let kind = tree.kind(node).clone();
        match kind {
            Js::NumericLiteral { raw, .. } | Js::BigIntLiteral { raw } => self.write(tree, &raw),
            Js::StringLiteral { value, raw, terminated } => {
                if self.unescape_strings && value.is_some() && terminated {
                    if tree.probe(4) {
                        let text = Self::encode_string(value.as_deref().unwrap(), &raw);
                        self.write(tree, &text);
                    }
                } else {
                    self.write(tree, &raw);
                }
                if !terminated {
                    self.cut = true;
                }
            }
            Js::RegExpLiteral { raw, terminated, .. } => {
                self.write(tree, &raw);
                if !terminated {
                    self.cut = true;
                }
            }
            Js::BooleanLiteral { value } => self.write(tree, if value { "true" } else { "false" }),
            Js::NullLiteral {} => self.write(tree, "null"),
            Js::ThisExpression {} => self.write(tree, "this"),
            Js::Identifier { name, raw } => {
                if tree.probe(Self::identifier_frames(&name, &raw)) {
                    let text = Self::encode_identifier(&name, &raw);
                    self.write(tree, &text);
                }
            }
            Js::PrivateIdentifier { name, raw } => {
                self.write(tree, "#");
                if tree.probe(Self::identifier_frames(&name, &raw)) {
                    let text = Self::encode_identifier(&name, &raw);
                    self.write(tree, &text);
                }
            }
            Js::ErrorNode { text, .. } => {
                if Self::opens_hashbang(tree, node) && self.buf.capture().0 == 0 {
                    self.newline(tree);
                }
                self.write(tree, &text);
            }
            Js::TemplateLiteral { quasis, expressions } => self.visit_template_literal(tree, &quasis, &expressions),
            Js::TemplateElement { value, raw, .. } => {
                if raw.is_empty() {
                    if tree.probe(3) {
                        let text = escape_js_template_text(value.as_deref().unwrap_or(""));
                        self.write(tree, &text);
                    }
                } else {
                    self.write(tree, &raw);
                }
            }
            Js::ArrayExpression { elements, terminated } | Js::ArrayPattern { elements, terminated } => {
                self.emit_array_like(tree, &elements, terminated)
            }
            Js::ObjectExpression { properties, terminated } => self.visit_object_expression(tree, &properties, terminated),
            Js::Property { key, value, computed, shorthand, method, kind } => {
                let accessor = matches!(kind, PropertyKind::Get | PropertyKind::Set);
                if method {
                    self.emit_method(tree, accessor, kind.value(), key, computed, value);
                    return;
                }
                if accessor {
                    self.write(tree, &format!("{} ", kind.value()));
                }
                self.emit_key(tree, key, computed);
                if shorthand {
                    if let Some(value) = value {
                        if let Js::AssignmentPattern { right, .. } = tree.kind(value).clone() {
                            self.write(tree, " = ");
                            self.emit_element(tree, right, true);
                        }
                    }
                    return;
                }
                self.write(tree, ": ");
                self.emit_element(tree, value, true);
            }
            Js::SpreadElement { argument } | Js::RestElement { argument } => {
                self.write(tree, "...");
                self.emit_element(tree, argument, true);
            }
            Js::UnaryExpression { operator, operand, prefix } => {
                if prefix {
                    self.write(tree, &operator);
                    if matches!(operator.as_str(), "typeof" | "void" | "delete") {
                        self.write(tree, " ");
                    }
                    self.emit_child(tree, operand, node);
                } else {
                    self.emit_child(tree, operand, node);
                    self.write(tree, &operator);
                }
            }
            Js::UpdateExpression { operator, argument, prefix } => {
                if prefix {
                    self.write(tree, &operator);
                    self.emit_child(tree, argument, node);
                } else {
                    self.emit_child(tree, argument, node);
                    self.write(tree, &operator);
                }
            }
            Js::BinaryExpression { left, operator, right }
            | Js::LogicalExpression { left, operator, right }
            | Js::AssignmentExpression { left, operator, right } => {
                self.emit_child(tree, left, node);
                self.write(tree, &format!(" {} ", operator));
                self.emit_child(tree, right, node);
            }
            Js::ConditionalExpression { test, consequent, alternate } => {
                self.emit_child(tree, test, node);
                self.write(tree, " ? ");
                self.emit_child(tree, consequent, node);
                self.write(tree, " : ");
                self.emit_child(tree, alternate, node);
            }
            Js::MemberExpression { object, property, computed, optional } => {
                self.emit_child(tree, object, node);
                if computed {
                    if optional {
                        self.write(tree, "?.");
                    }
                    self.write(tree, "[");
                    if let Some(property) = property {
                        self.visit(tree, property);
                    }
                    self.write(tree, "]");
                } else {
                    self.write(tree, if optional { "?." } else { "." });
                    if let Some(property) = property {
                        self.visit(tree, property);
                    }
                }
            }
            Js::CallExpression { callee, arguments, optional, terminated } => {
                self.emit_child(tree, callee, node);
                if optional {
                    self.write(tree, "?.");
                }
                self.write(tree, "(");
                self.emit_arguments(tree, &arguments, terminated);
            }
            Js::NewExpression { callee, arguments, terminated } => {
                self.write(tree, "new ");
                self.emit_child(tree, callee, node);
                self.write(tree, "(");
                self.emit_arguments(tree, &arguments, terminated);
            }
            Js::SequenceExpression { expressions } => {
                let nodes: Vec<Option<NodeId>> = expressions.iter().map(|e| Some(*e)).collect();
                self.comma_separated(tree, &nodes, false, true);
            }
            Js::YieldExpression { argument, delegate } => {
                self.write(tree, "yield");
                if delegate {
                    self.write(tree, "*");
                }
                if argument.is_some() {
                    self.write(tree, " ");
                    self.emit_element(tree, argument, true);
                }
            }
            Js::AwaitExpression { argument } => {
                self.write(tree, "await ");
                self.emit_child(tree, argument, node);
            }
            Js::TaggedTemplateExpression { tag, quasi } => {
                self.emit_child(tree, tag, node);
                if let Some(quasi) = quasi {
                    self.visit(tree, quasi);
                }
            }
            Js::ParenthesizedExpression { expression, terminated } => {
                self.write(tree, "(");
                if let Some(expression) = expression {
                    self.visit(tree, expression);
                }
                if !terminated {
                    self.cut = true;
                }
                self.write(tree, ")");
            }
            Js::FunctionExpression { id, params, body, generator, is_async, .. }
            | Js::FunctionDeclaration { id, params, body, generator, is_async, .. } => {
                self.emit_function_prefix(tree, is_async, generator);
                if let Some(id) = id {
                    self.write(tree, " ");
                    self.visit(tree, id);
                }
                self.emit_params(tree, &params);
                self.write(tree, " ");
                if let Some(body) = body {
                    self.emit_block_node(tree, body, true);
                }
            }
            Js::ArrowFunctionExpression { params, body, is_async, .. } => {
                if is_async {
                    self.write(tree, "async ");
                }
                if params.len() == 1 && matches!(tree.kind(params[0]), Js::Identifier { .. }) {
                    self.visit(tree, params[0]);
                } else {
                    self.emit_params(tree, &params);
                }
                self.write(tree, " => ");
                if let Some(body) = body {
                    if matches!(tree.kind(body), Js::BlockStatement { .. }) {
                        self.emit_block_node(tree, body, true);
                    } else {
                        let wrap = matches!(tree.kind(body), Js::SequenceExpression { .. }) || {
                            tree.probe(3) && statement_needs_parens(tree, body)
                        };
                        if wrap {
                            self.write(tree, "(");
                            self.visit(tree, body);
                            self.write(tree, ")");
                        } else {
                            self.visit(tree, body);
                        }
                    }
                }
            }
            Js::Decorator { expression } => {
                self.write(tree, "@");
                self.emit_bracketed_if(tree, expression, Refuses::Decorator);
            }
            Js::ClassExpression { id, super_class, body, decorators } | Js::ClassDeclaration { id, super_class, body, decorators } => {
                self.emit_decorators(tree, &decorators);
                self.write(tree, "class");
                if let Some(id) = id {
                    self.write(tree, " ");
                    self.visit(tree, id);
                }
                if super_class.is_some() {
                    self.write(tree, " extends ");
                    self.emit_child(tree, super_class, node);
                }
                self.write(tree, " ");
                if let Some(body) = body {
                    self.visit(tree, body);
                }
            }
            Js::ObjectPattern { properties, terminated } => {
                self.write(tree, "{");
                for (i, prop) in properties.iter().enumerate() {
                    self.write(tree, if i > 0 { ", " } else { " " });
                    self.visit(tree, *prop);
                }
                if !terminated {
                    self.cut = true;
                }
                if !properties.is_empty() {
                    self.write(tree, " ");
                }
                self.write(tree, "}");
            }
            Js::AssignmentPattern { left, right } => {
                if let Some(left) = left {
                    self.visit(tree, left);
                }
                self.write(tree, " = ");
                self.emit_element(tree, right, true);
            }
            Js::ClassBody { body, .. } => self.emit_braced(tree, &body, Emit::Visit, Some(node)),
            Js::MethodDefinition { key, value, kind, computed, is_static, decorators } => {
                self.emit_decorators(tree, &decorators);
                if is_static {
                    self.write(tree, "static ");
                }
                let accessor = matches!(kind, MethodKind::Get | MethodKind::Set);
                self.emit_method(tree, accessor, kind.value(), key, computed, value);
            }
            Js::PropertyDefinition { key, value, computed, is_static, decorators } => {
                self.emit_decorators(tree, &decorators);
                if is_static {
                    self.write(tree, "static ");
                }
                self.emit_key(tree, key, computed);
                if value.is_some() {
                    self.write(tree, " = ");
                    self.emit_element(tree, value, true);
                }
                self.write(tree, ";");
            }
            Js::StaticBlock { body, .. } => {
                self.write(tree, "static ");
                self.emit_block(tree, &body, true, Some(node));
            }
            Js::ExpressionStatement { expression, .. } => {
                self.emit_bracketed_if(tree, expression, Refuses::Statement);
                self.write(tree, ";");
            }
            Js::BlockStatement { .. } => self.emit_block_node(tree, node, false),
            Js::EmptyStatement {} => self.write(tree, ";"),
            Js::VariableDeclaration { declarations, kind } => {
                self.write(tree, &format!("{} ", kind.value()));
                let nodes: Vec<Option<NodeId>> = declarations.iter().map(|d| Some(*d)).collect();
                self.comma_separated(tree, &nodes, true, false);
                self.write(tree, ";");
            }
            Js::VariableDeclarator { id, init } => {
                if let Some(id) = id {
                    self.visit(tree, id);
                }
                if init.is_some() {
                    self.write(tree, " = ");
                    self.emit_element(tree, init, true);
                }
            }
            Js::IfStatement { test, consequent, alternate } => {
                self.write(tree, "if (");
                if let Some(test) = test {
                    self.visit(tree, test);
                }
                self.write(tree, ") ");
                if let Some(consequent) = consequent {
                    self.emit_statement_body(tree, consequent);
                }
                if let Some(alternate) = alternate {
                    self.write(tree, " else ");
                    self.emit_statement_body(tree, alternate);
                }
            }
            Js::WhileStatement { test, body } => {
                self.write(tree, "while (");
                if let Some(test) = test {
                    self.visit(tree, test);
                }
                self.write(tree, ") ");
                if let Some(body) = body {
                    self.emit_statement_body(tree, body);
                }
            }
            Js::DoWhileStatement { test, body } => {
                self.write(tree, "do ");
                if let Some(body) = body {
                    self.emit_statement_body(tree, body);
                }
                self.write(tree, " while (");
                if let Some(test) = test {
                    self.visit(tree, test);
                }
                self.write(tree, ");");
            }
            Js::ForStatement { init, test, update, body } => {
                self.write(tree, "for (");
                if let Some(init) = init {
                    self.emit_for_binding(tree, init, Refuses::ForInitializer);
                }
                self.write(tree, "; ");
                if let Some(test) = test {
                    self.visit(tree, test);
                }
                self.write(tree, "; ");
                if let Some(update) = update {
                    self.visit(tree, update);
                }
                self.write(tree, ") ");
                if let Some(body) = body {
                    self.emit_statement_body(tree, body);
                }
            }
            Js::ForInStatement { left, right, body } => {
                self.write(tree, "for (");
                if let Some(left) = left {
                    self.emit_for_binding(tree, left, Refuses::ForInTarget);
                }
                self.write(tree, " in ");
                if let Some(right) = right {
                    self.visit(tree, right);
                }
                self.write(tree, ") ");
                if let Some(body) = body {
                    self.emit_statement_body(tree, body);
                }
            }
            Js::ForOfStatement { left, right, body, is_await } => {
                self.write(tree, "for ");
                if is_await {
                    self.write(tree, "await ");
                }
                self.write(tree, "(");
                if let Some(left) = left {
                    self.emit_for_binding(tree, left, Refuses::ForOfTarget);
                }
                self.write(tree, " of ");
                if right.is_some() {
                    self.emit_element(tree, right, true);
                }
                self.write(tree, ") ");
                if let Some(body) = body {
                    self.emit_statement_body(tree, body);
                }
            }
            Js::SwitchStatement { discriminant, cases, .. } => {
                self.write(tree, "switch (");
                if let Some(discriminant) = discriminant {
                    self.visit(tree, discriminant);
                }
                self.write(tree, ") ");
                self.emit_braced(tree, &cases, Emit::Visit, Some(node));
            }
            Js::SwitchCase { test, body } => {
                if let Some(test) = test {
                    self.write(tree, "case ");
                    self.visit(tree, test);
                    self.write(tree, ":");
                } else {
                    self.write(tree, "default:");
                }
                self.buf.depth += 1;
                for stmt in body {
                    self.separate(tree, stmt);
                    self.emit_leading_comments(tree, stmt, false);
                    self.visit(tree, stmt);
                    if tree.failed() {
                        break;
                    }
                }
                self.buf.depth -= 1;
            }
            Js::TryStatement { block, handler, finalizer } => {
                self.write(tree, "try ");
                if let Some(block) = block {
                    self.emit_block_node(tree, block, false);
                }
                if let Some(handler) = handler {
                    self.write(tree, " ");
                    self.visit(tree, handler);
                }
                if let Some(finalizer) = finalizer {
                    self.write(tree, " finally ");
                    self.emit_block_node(tree, finalizer, false);
                }
            }
            Js::CatchClause { param, body } => {
                self.write(tree, "catch");
                if let Some(param) = param {
                    self.write(tree, " (");
                    self.visit(tree, param);
                    self.write(tree, ")");
                }
                self.write(tree, " ");
                if let Some(body) = body {
                    self.emit_block_node(tree, body, false);
                }
            }
            Js::ThrowStatement { argument } => {
                self.write(tree, "throw ");
                if let Some(argument) = argument {
                    self.visit(tree, argument);
                }
                self.write(tree, ";");
            }
            Js::ReturnStatement { argument } => {
                self.write(tree, "return");
                if let Some(argument) = argument {
                    self.write(tree, " ");
                    self.visit(tree, argument);
                }
                self.write(tree, ";");
            }
            Js::BreakStatement { label } => self.emit_jump(tree, "break", label),
            Js::ContinueStatement { label } => self.emit_jump(tree, "continue", label),
            Js::LabeledStatement { label, body } => {
                if let Some(label) = label {
                    self.visit(tree, label);
                }
                self.write(tree, ": ");
                if let Some(body) = body {
                    self.emit_leading_comments(tree, body, true);
                    self.visit(tree, body);
                }
            }
            Js::WithStatement { object, body } => {
                self.write(tree, "with (");
                if let Some(object) = object {
                    self.visit(tree, object);
                }
                self.write(tree, ") ");
                if let Some(body) = body {
                    self.emit_statement_body(tree, body);
                }
            }
            Js::DebuggerStatement {} => self.write(tree, "debugger;"),
            Js::ImportDeclaration { specifiers, source, attributes, attributes_keyword } => {
                self.visit_import_declaration(tree, &specifiers, source, &attributes, &attributes_keyword)
            }
            Js::ImportAttribute { key, value } => {
                if let Some(key) = key {
                    self.visit(tree, key);
                }
                self.write(tree, ": ");
                if let Some(value) = value {
                    self.visit(tree, value);
                }
            }
            Js::ImportExpression { source, options } => {
                self.write(tree, "import(");
                if source.is_some() {
                    self.emit_element(tree, source, true);
                }
                if options.is_some() {
                    self.write(tree, ", ");
                    self.emit_element(tree, options, true);
                }
                self.write(tree, ")");
            }
            Js::MetaProperty { meta, property } => {
                self.write(tree, &meta);
                self.write(tree, ".");
                self.write(tree, &property);
            }
            Js::ImportSpecifier { imported, local } => {
                if let Some(imported) = imported {
                    self.visit(tree, imported);
                }
                if let Some(l) = local {
                    if tree.probe(1) && Self::renames(tree, local, imported) {
                        self.write(tree, " as ");
                        self.visit(tree, l);
                    }
                }
            }
            Js::ImportDefaultSpecifier { local } => {
                if let Some(local) = local {
                    self.visit(tree, local);
                }
            }
            Js::ImportNamespaceSpecifier { local } => {
                self.write(tree, "* as ");
                if let Some(local) = local {
                    self.visit(tree, local);
                }
            }
            Js::ExportNamedDeclaration { declaration, specifiers, source, attributes, attributes_keyword } => {
                self.write(tree, "export ");
                if let Some(declaration) = declaration {
                    self.visit(tree, declaration);
                    return;
                }
                self.emit_braced_list(tree, &specifiers);
                if let Some(source) = source {
                    self.write(tree, " from ");
                    self.visit(tree, source);
                    self.emit_import_attributes(tree, &attributes, &attributes_keyword);
                }
                self.write(tree, ";");
            }
            Js::ExportDefaultDeclaration { declaration } => {
                self.write(tree, "export default ");
                if let Some(d) = declaration {
                    self.emit_element(tree, declaration, true);
                    if !matches!(tree.kind(d), Js::FunctionDeclaration { .. } | Js::ClassDeclaration { .. }) {
                        self.write(tree, ";");
                    }
                }
            }
            Js::ExportAllDeclaration { source, exported, attributes, attributes_keyword } => {
                self.write(tree, "export *");
                if let Some(exported) = exported {
                    self.write(tree, " as ");
                    self.visit(tree, exported);
                }
                self.write(tree, " from ");
                if let Some(source) = source {
                    self.visit(tree, source);
                    self.emit_import_attributes(tree, &attributes, &attributes_keyword);
                }
                self.write(tree, ";");
            }
            Js::ExportSpecifier { local, exported } => {
                if let Some(local) = local {
                    self.visit(tree, local);
                }
                if let Some(e) = exported {
                    if tree.probe(1) && Self::renames(tree, exported, local) {
                        self.write(tree, " as ");
                        self.visit(tree, e);
                    }
                }
            }
            Js::Script { body, .. } => self.visit_script(tree, node, &body),
        }
    }

    // ------------------------------------------------------------------------------------------
    // Handlers that need more room
    // ------------------------------------------------------------------------------------------

    /// `_encode_string`.
    pub fn encode_string(value: &str, raw: &str) -> String {
        let first = raw.chars().next();
        let quote = match first {
            Some(q @ ('"' | '\'')) => q,
            _ => '\'',
        };
        let body = escape_js_string(value, quote);
        if !raw.is_empty() {
            let chars: Vec<char> = raw.chars().collect();
            let inner: String = if chars.len() >= 2 { chars[1..chars.len() - 1].iter().collect() } else { String::new() };
            if spelling_states(&body) != spelling_states(&inner) {
                return raw.to_string();
            }
        }
        format!("{}{}{}", quote, body, quote)
    }

    /// The frames `_encode_identifier` reaches below the handler: `identifier_string_value` is
    /// only asked about a word that does not spell only a name.
    fn identifier_frames(name: &str, raw: &str) -> usize {
        if !raw.is_empty() && !spells_only_a_name(name) {
            4
        } else {
            2
        }
    }

    /// `_encode_identifier`.
    pub fn encode_identifier(name: &str, raw: &str) -> String {
        if !raw.is_empty() && !spells_only_a_name(name) && identifier_string_value(raw).as_deref() == Some(name) {
            return raw.to_string();
        }
        from_code_units(name)
    }

    fn visit_template_literal(&mut self, tree: &mut JsTree, quasis: &[NodeId], expressions: &[NodeId]) {
        self.write(tree, "`");
        let mut expressions = expressions.iter();
        for (index, quasi) in quasis.iter().enumerate() {
            let (opened, terminated) = match tree.kind(*quasi) {
                Js::TemplateElement { opened, terminated, .. } => (*opened, *terminated),
                _ => (true, true),
            };
            if !opened {
                self.cut = true;
            }
            self.visit(tree, *quasi);
            if !terminated {
                self.cut = true;
            }
            if index + 1 == quasis.len() {
                break;
            }
            self.write(tree, "${");
            if let Some(expression) = expressions.next() {
                self.visit(tree, *expression);
            }
            let next_opened = match tree.kind(quasis[index + 1]) {
                Js::TemplateElement { opened, .. } => *opened,
                _ => true,
            };
            if next_opened {
                self.write(tree, "}");
            }
            if tree.failed() {
                return;
            }
        }
        self.write(tree, "`");
    }

    fn emit_array_like(&mut self, tree: &mut JsTree, elements: &[Option<NodeId>], terminated: bool) {
        self.write(tree, "[");
        let wrapped = self.byte_grid(tree, elements) || self.comma_separated(tree, elements, true, true);
        if elements.last().is_some_and(|e| e.is_none()) {
            self.write(tree, ",");
        }
        if !terminated {
            self.cut = true;
        }
        if wrapped {
            self.newline(tree);
        }
        self.write(tree, "]");
    }

    fn byte_grid(&mut self, tree: &mut JsTree, elements: &[Option<NodeId>]) -> bool {
        if !tree.enter(1) {
            return false;
        }
        let result = self.byte_grid_inner(tree, elements);
        tree.leave(1);
        result
    }

    fn byte_grid_inner(&mut self, tree: &mut JsTree, elements: &[Option<NodeId>]) -> bool {
        if elements.len() <= BYTE_GRID_COLUMNS {
            return false;
        }
        let mut byte_values = Vec::with_capacity(elements.len());
        let mut width = 0usize;
        for element in elements {
            let Some(element) = element else { return false };
            let Js::NumericLiteral { value, raw } = tree.kind(*element) else { return false };
            if is_negative_zero(*value) {
                return false;
            }
            match exact_i64(*value) {
                Some(byte) if (0..=0xFF).contains(&byte) => byte_values.push(byte),
                _ => return false,
            }
            width += pystr::len(raw);
        }
        tree.probe(3);
        width += 2 * (elements.len() - 1);
        if self.buf.col() + width <= self.buf.line_length {
            return false;
        }
        self.buf.depth += 1;
        for (row_index, row) in byte_values.chunks(BYTE_GRID_COLUMNS).enumerate() {
            self.newline(tree);
            let text = row.iter().map(|b| format!("0x{:02X}", b)).collect::<Vec<_>>().join(", ");
            self.write(tree, &text);
            if (row_index + 1) * BYTE_GRID_COLUMNS < byte_values.len() {
                self.write(tree, ",");
            }
        }
        self.buf.depth -= 1;
        true
    }

    fn visit_object_expression(&mut self, tree: &mut JsTree, properties: &[NodeId], terminated: bool) {
        if properties.is_empty() {
            self.write(tree, "{}");
            return;
        }
        self.write(tree, "{");
        let mut breaking = false;
        for (i, prop) in properties.iter().enumerate() {
            if i > 0 {
                self.write(tree, ",");
            }
            if !breaking && self.buf.col() >= self.buf.line_length {
                breaking = true;
                self.buf.depth += 1;
            }
            if breaking {
                self.separate(tree, *prop);
            } else {
                self.write(tree, " ");
            }
            self.visit(tree, *prop);
            if tree.failed() {
                return;
            }
        }
        if !terminated {
            self.cut = true;
        }
        if breaking {
            self.buf.depth -= 1;
            self.newline(tree);
            self.write(tree, "}");
        } else {
            self.write(tree, " }");
        }
    }

    fn emit_arguments(&mut self, tree: &mut JsTree, arguments: &[NodeId], terminated: bool) {
        if !tree.enter(1) {
            return;
        }
        let nodes: Vec<Option<NodeId>> = arguments.iter().map(|a| Some(*a)).collect();
        let wrapped = self.comma_separated(tree, &nodes, true, true);
        if !terminated {
            self.cut = true;
        }
        if wrapped {
            self.newline(tree);
        }
        self.write(tree, ")");
        tree.leave(1);
    }

    fn emit_decorators(&mut self, tree: &mut JsTree, decorators: &[NodeId]) {
        if !tree.enter(1) {
            return;
        }
        for decorator in decorators {
            self.visit(tree, *decorator);
            self.write(tree, " ");
        }
        tree.leave(1);
    }

    fn emit_method(&mut self, tree: &mut JsTree, accessor: bool, kind: &str, key: Option<NodeId>, computed: bool, value: Option<NodeId>) {
        if !tree.enter(1) {
            return;
        }
        if accessor {
            self.write(tree, &format!("{} ", kind));
        }
        let function = value.and_then(|v| match tree.kind(v) {
            Js::FunctionExpression { params, body, generator, is_async, .. } => Some((params.clone(), *body, *generator, *is_async)),
            _ => None,
        });
        if let Some((_, _, generator, is_async)) = &function {
            if *is_async {
                self.write(tree, "async ");
            }
            if *generator {
                self.write(tree, "*");
            }
        }
        self.emit_key(tree, key, computed);
        if let Some((params, body, _, _)) = function {
            self.emit_params(tree, &params);
            self.write(tree, " ");
            if let Some(body) = body {
                self.emit_block_node(tree, body, true);
            }
        }
        tree.leave(1);
    }

    fn emit_statement_body(&mut self, tree: &mut JsTree, stmt: NodeId) {
        if !tree.enter(1) {
            return;
        }
        if matches!(tree.kind(stmt), Js::BlockStatement { .. }) {
            self.emit_leading_comments(tree, stmt, true);
            self.emit_block_node(tree, stmt, false);
        } else if self.holds_unparsed_text(tree, stmt) {
            self.emit_leading_comments(tree, stmt, true);
            self.visit(tree, stmt);
        } else if !tree.failed() {
            self.emit_block(tree, &[stmt], false, None);
        }
        tree.leave(1);
    }

    /// The frames a refusal predicate takes, then its answer.
    fn refuses(&mut self, tree: &mut JsTree, node: NodeId, rule: Refuses) -> bool {
        match rule {
            Refuses::Statement => tree.probe(3) && statement_needs_parens(tree, node),
            Refuses::Decorator => {
                // the lambda of `visit_JsDecorator`
                if !tree.enter(1) {
                    return false;
                }
                let bare = is_bare_decorator(tree, node);
                tree.leave(1);
                !bare
            }
            Refuses::ForInitializer => {
                if !tree.enter(1) {
                    return false;
                }
                let result = tree.probe(2) && for_initializer_needs_parens(tree, node);
                tree.leave(1);
                result
            }
            Refuses::ForInTarget => tree.probe(3) && for_in_target_needs_parens(tree, node),
            Refuses::ForOfTarget => tree.probe(4) && for_of_target_needs_parens(tree, node),
        }
    }

    fn emit_bracketed_if(&mut self, tree: &mut JsTree, node: Option<NodeId>, rule: Refuses) {
        let Some(node) = node else {
            tree.probe(1);
            return;
        };
        if !tree.enter(1) {
            return;
        }
        let refused = self.refuses(tree, node, rule);
        if tree.failed() {
            tree.leave(1);
            return;
        }
        if !refused {
            self.visit(tree, node);
        } else {
            self.write(tree, "(");
            self.visit(tree, node);
            self.write(tree, ")");
        }
        tree.leave(1);
    }

    fn emit_for_binding(&mut self, tree: &mut JsTree, node: NodeId, rule: Refuses) {
        if !tree.enter(1) {
            return;
        }
        let Js::VariableDeclaration { declarations, kind } = tree.kind(node).clone() else {
            self.emit_bracketed_if(tree, Some(node), rule);
            tree.leave(1);
            return;
        };
        self.write(tree, &format!("{} ", kind.value()));
        for (i, decl) in declarations.iter().enumerate() {
            if i > 0 {
                self.write(tree, ", ");
            }
            let (id, init) = match tree.kind(*decl) {
                Js::VariableDeclarator { id, init } => (*id, *init),
                _ => (None, None),
            };
            let keep = match init {
                None => true,
                Some(init) => !self.refuses(tree, init, rule),
            };
            if tree.failed() {
                break;
            }
            if keep {
                self.visit(tree, *decl);
                continue;
            }
            if let Some(id) = id {
                self.visit(tree, id);
            }
            self.write(tree, " = ");
            self.emit_bracketed_if(tree, init, rule);
        }
        tree.leave(1);
    }

    fn emit_jump(&mut self, tree: &mut JsTree, keyword: &str, label: Option<NodeId>) {
        if !tree.enter(1) {
            return;
        }
        self.write(tree, keyword);
        if let Some(label) = label {
            self.write(tree, " ");
            self.visit(tree, label);
        }
        self.write(tree, ";");
        tree.leave(1);
    }

    fn visit_import_declaration(&mut self, tree: &mut JsTree, specifiers: &[NodeId], source: Option<NodeId>, attributes: &[NodeId], keyword: &str) {
        self.write(tree, "import ");
        if specifiers.is_empty() {
            if let Some(source) = source {
                self.visit(tree, source);
            }
            self.emit_import_attributes(tree, attributes, keyword);
            self.write(tree, ";");
            return;
        }
        let mut default_spec = None;
        let mut namespace_spec = None;
        let mut named_specs = Vec::new();
        for spec in specifiers {
            match tree.kind(*spec) {
                Js::ImportDefaultSpecifier { .. } => default_spec = Some(*spec),
                Js::ImportNamespaceSpecifier { .. } => namespace_spec = Some(*spec),
                _ => named_specs.push(*spec),
            }
        }
        if let Some(default_spec) = default_spec {
            if let Js::ImportDefaultSpecifier { local: Some(local) } = tree.kind(default_spec) {
                let local = *local;
                self.visit(tree, local);
            }
            if namespace_spec.is_some() || !named_specs.is_empty() {
                self.write(tree, ", ");
            }
        }
        if let Some(namespace_spec) = namespace_spec {
            self.write(tree, "* as ");
            if let Js::ImportNamespaceSpecifier { local: Some(local) } = tree.kind(namespace_spec) {
                let local = *local;
                self.visit(tree, local);
            }
        }
        if !named_specs.is_empty() {
            self.emit_braced_list(tree, &named_specs);
        }
        self.write(tree, " from ");
        if let Some(source) = source {
            self.visit(tree, source);
        }
        self.emit_import_attributes(tree, attributes, keyword);
        self.write(tree, ";");
    }

    fn emit_import_attributes(&mut self, tree: &mut JsTree, attributes: &[NodeId], keyword: &str) {
        if !tree.enter(1) {
            return;
        }
        if !keyword.is_empty() {
            self.write(tree, &format!(" {} ", keyword));
            self.emit_braced_list(tree, attributes);
        }
        tree.leave(1);
    }

    fn emit_braced_list(&mut self, tree: &mut JsTree, items: &[NodeId]) {
        if !tree.enter(1) {
            return;
        }
        if items.is_empty() {
            self.write(tree, "{}");
            tree.leave(1);
            return;
        }
        self.write(tree, "{ ");
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                self.write(tree, ", ");
            }
            self.visit(tree, *item);
        }
        self.write(tree, " }");
        tree.leave(1);
    }

    /// `_renames`.
    fn renames(tree: &JsTree, written: Option<NodeId>, other: Option<NodeId>) -> bool {
        let (Some(written), Some(other)) = (written, other) else { return false };
        if written == other {
            return false;
        }
        match (tree.kind(written), tree.kind(other)) {
            (Js::Identifier { name: a, .. }, Js::Identifier { name: b, .. }) => a != b,
            _ => true,
        }
    }

    fn visit_script(&mut self, tree: &mut JsTree, node: NodeId, body: &[NodeId]) {
        if !tree.probe(3) {
            return;
        }
        let promoted = promoted_use_strict(tree, body);
        let mut lines = 0;
        let leading = self.carried(&tree.node(node).leading_comments);
        for comment in leading {
            if lines > 0 {
                self.newline(tree);
            }
            self.write(tree, &comment);
            lines += 1;
        }
        for stmt in body {
            if lines > 0 {
                self.separate(tree, *stmt);
            }
            self.emit_leading_comments(tree, *stmt, false);
            self.emit_body_statement(tree, *stmt, &promoted);
            lines += 1;
            if tree.failed() {
                return;
            }
        }
        tree.probe(2);
        let tail = self.tail_comments(tree, node);
        for comment in tail {
            self.cut = false;
            if lines > 0 {
                self.newline(tree);
            }
            self.write(tree, &comment);
            lines += 1;
        }
    }

    fn tail_comments(&self, tree: &JsTree, node: NodeId) -> Vec<String> {
        let comments = &tree.node(node).trailing_comments;
        if self.strip_comments {
            return comments.last().filter(|c| Self::ends_the_file_inside(c)).cloned().into_iter().collect();
        }
        comments.clone()
    }

    fn ends_the_file_inside(comment: &str) -> bool {
        comment.starts_with("/*") && !(pystr::len(comment) >= 4 && comment.ends_with("*/"))
    }
}

/// Parses and prints `source` with the options of `ppjscript`, without a frame limit.
pub fn pretty_print(source: &str, options: SynthOptions) -> Result<String, Error> {
    let (mut tree, script) = super::parser::parse(source).map_err(|e| e.into_error())?;
    let mut synth = JsSynthesizer::new(options);
    match synth.synthesize(&mut tree, script) {
        Ok(text) => Ok(text),
        Err(Failure::Recursion) => Err(Error::Value("maximum recursion depth exceeded".into())),
        Err(Failure::Error(error)) => Err(error),
    }
}
