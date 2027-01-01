//! The PowerShell synthesizer: a port of `refinery.lib.scripts.ps1.synth`.
//!
//! Three things decide how a node is written, all properties of the slot it goes into: how
//! tightly the slot binds (`precedence`), whether the slot reads a bare word as a value (the
//! arming `word_slot`), and how the text will be lexed back (`mode`).
//!
//! The interpreter frames of the reference are counted on the tree: four per visited node
//! (`Ps1Synthesizer.visit`, `Synthesizer.visit`, `Visitor.visit`, the handler), one per helper,
//! and a probe for every leaf call, so that a script nested too deeply fails with
//! `RecursionError` where the reference does.

use super::canonical::Canonicalizer;
use super::lexer::{reads_as_one_numeral, reads_as_one_numeral_frames, LexerMode};
use super::model::*;
use super::parser::Parser;
use super::precedence;
use super::token::{is_double_quote, is_single_quote};
use crate::scripts::base::synth::{no_visit_method, unspellable};
use crate::scripts::base::{pystr, Failure, NodeId, SynthBuffer};

/// `BACKTICK_ENCODE`: how a character that cannot stand for itself inside a double-quoted string
/// is written.
pub fn backtick_encode(c: char) -> Option<&'static str> {
    Some(match c {
        '\0' => "`0",
        '\x07' => "`a",
        '\x08' => "`b",
        '\x0C' => "`f",
        '\n' => "`n",
        '\r' => "`r",
        '\t' => "`t",
        '\x0B' => "`v",
        _ => return None,
    })
}

/// `_ESCAPED_IN_EXPANDABLE_TEXT`.
fn escaped_in_expandable_text(c: char) -> bool {
    is_double_quote(c) || c == '`' || c == '$'
}

/// `_joined_pairs`: the text with each surrogate pair written as the one character it encodes.
fn joined_pairs(value: &str) -> String {
    if value.is_ascii() {
        return value.to_string();
    }
    let chars: Vec<char> = value.chars().collect();
    let mut out = String::with_capacity(value.len());
    let mut index = 0;
    while index < chars.len() {
        let c = chars[index];
        let code = pystr::ord(c);
        if (0xD800..0xDC00).contains(&code) && index + 1 < chars.len() {
            let low = pystr::ord(chars[index + 1]);
            if (0xDC00..0xE000).contains(&low) {
                let joined = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                out.push(char::from_u32(joined).unwrap());
                index += 2;
                continue;
            }
        }
        out.push(c);
        index += 1;
    }
    out
}

/// `_is_a_lone_half`.
fn is_a_lone_half(c: char) -> bool {
    (0xD800..=0xDFFF).contains(&pystr::ord(c))
}

/// `expandable_text`: the text inside a double-quoted string that reads back as `value`.
pub fn expandable_text(value: &str) -> String {
    let mut out = String::new();
    for c in joined_pairs(value).chars() {
        if escaped_in_expandable_text(c) {
            out.push('`');
            out.push(c);
        } else if is_a_lone_half(c) {
            out.push_str(&format!("$([char]{})", pystr::ord(c)));
        } else if let Some(escape) = backtick_encode(c) {
            out.push_str(escape);
        } else {
            out.push(c);
        }
    }
    out
}

/// `string_spelling`: the quoted text that reads back as `value`.
pub fn string_spelling(value: &str) -> String {
    let value = joined_pairs(value);
    if value.chars().any(|c| backtick_encode(c).is_some() || is_a_lone_half(c)) {
        return format!("\"{}\"", expandable_text(&value));
    }
    if !value.chars().any(is_single_quote) {
        return format!("'{}'", value);
    }
    if !value.chars().any(escaped_in_expandable_text) {
        return format!("\"{}\"", value);
    }
    let mut doubled = String::with_capacity(value.len() + 2);
    doubled.push('\'');
    for c in value.chars() {
        doubled.push(c);
        if is_single_quote(c) {
            doubled.push(c);
        }
    }
    doubled.push('\'');
    doubled
}

/// The frames `string_spelling(value)` takes below its caller: `any` resumes a generator, which
/// asks `_is_a_lone_half` of a character `BACKTICK_ENCODE` does not hold, and `expandable_text`
/// calls `_joined_pairs` and `_is_a_lone_half`.
/// `_joined_pairs` of a text that is not ASCII calls the Python functions `encode` and `decode`
/// of `encodings.utf_16_le`: one more frame.
fn string_spelling_frames(value: &str) -> usize {
    if value.is_empty() {
        return 2;
    }
    let joined = joined_pairs(value);
    if joined.chars().any(|c| backtick_encode(c).is_some() || is_a_lone_half(c)) {
        if value.is_ascii() {
            3
        } else {
            4
        }
    } else {
        3
    }
}

/// The frames `expandable_text(value)` takes below its caller, its own included.
fn expandable_text_frames(value: &str) -> usize {
    if value.is_ascii() {
        2
    } else {
        3
    }
}

/// `_fuses_with_a_sign`.
fn fuses_with_a_sign(spelling: &str) -> bool {
    let mut chars = spelling.chars();
    let Some(head) = chars.next() else { return false };
    if head == '+' || head == '-' {
        return true;
    }
    if head == '.' {
        return chars.next().is_some_and(pystr::is_digit);
    }
    pystr::is_digit(head)
}

/// `_numeral_spelling`.
fn numeral_spelling(kind: &Ps1) -> Option<&str> {
    kind.numeral_raw()
}

/// `_opens_with_a_type`.
fn opens_with_a_type(tree: &Ps1Tree, mut node: NodeId) -> bool {
    if matches!(tree.kind(node), Ps1::CastExpression { .. }) {
        return true;
    }
    loop {
        match tree.kind(node) {
            Ps1::MemberAccess { object, .. } | Ps1::InvokeMember { object, .. } | Ps1::IndexExpression { object, .. } => {
                match object {
                    Some(object) => node = *object,
                    None => return false,
                }
            }
            _ => break,
        }
    }
    matches!(tree.kind(node), Ps1::TypeExpression { .. })
}

/// `_prints_as_a_bare_word`.
fn prints_as_a_bare_word(tree: &Ps1Tree, name: NodeId) -> bool {
    match tree.kind(name) {
        kind @ Ps1::StringLiteral { raw, .. } => kind.is_bare_word() && !raw.as_deref().unwrap_or("").contains('\n'),
        _ => false,
    }
}

/// `_takes_its_spelling_for_its_text`.
fn takes_its_spelling_for_its_text(kind: &Ps1) -> bool {
    match kind {
        Ps1::IntegerLiteral { as_argument, .. } | Ps1::RealLiteral { as_argument, .. } => {
            !*as_argument && !numeral_is_its_own_text(kind)
        }
        _ => false,
    }
}

/// `_hands_on_text`.
fn hands_on_text(tree: &Ps1Tree, argument: NodeId) -> bool {
    match tree.kind(argument) {
        Ps1::CommandArgument { value, .. } => value.is_some_and(|v| matches!(tree.kind(v), Ps1::VerbatimArgument { .. })),
        Ps1::VerbatimArgument { .. } => true,
        _ => false,
    }
}

/// The frames `precedence.of(node)` takes below its caller.
fn of_frames(tree: &Ps1Tree, node: NodeId) -> usize {
    if matches!(tree.kind(node), Ps1::BinaryExpression { .. }) {
        2
    } else {
        1
    }
}

/// The frames `reads_as_one_numeral` takes below its caller, its own included: the lexer it
/// builds and the scan that reads the numeral.
fn numeral_frames(spelling: &str, following: &str, mode: LexerMode) -> usize {
    reads_as_one_numeral_frames(spelling, following, mode).1
}

/// The frames an enumeration member's `value` takes: `enum.property.__get__` and the getter.
const ENUM_VALUE: usize = 2;

/// `Ps1Synthesizer`.
pub struct Synthesizer {
    out: SynthBuffer,
    word_slot_ahead: bool,
    word_slot: bool,
    mode: LexerMode,
    line_ends: bool,
}

impl Default for Synthesizer {
    fn default() -> Self {
        Synthesizer::new()
    }
}

impl Synthesizer {
    pub fn new() -> Synthesizer {
        Synthesizer {
            out: SynthBuffer::new("  ", 140),
            word_slot_ahead: false,
            word_slot: false,
            mode: LexerMode::Expression,
            line_ends: false,
        }
    }

    /// `convert`. The frames of the reference are entered on the tree; where they run out, or
    /// where the reference raises, the tree notes the failure and the text is of no use.
    pub fn convert(&mut self, tree: &mut Ps1Tree, node: NodeId) -> String {
        self.line_ends = false;
        self.out.reset();
        // `Ps1Synthesizer.convert` and `Synthesizer.convert`.
        if tree.enter(2) {
            self.visit(tree, node);
            tree.leave(2);
        }
        self.out.take()
    }

    // ------------------------------------------------------------------------------------------
    // Output
    // ------------------------------------------------------------------------------------------

    /// `_write`: on a new line where the text of the stop-parsing token was the last thing
    /// written.
    fn write(&mut self, tree: &mut Ps1Tree, text: &str) {
        let breaks = self.line_ends && !text.is_empty() && !text.starts_with('\n');
        if !tree.probe(if breaks { 3 } else { 2 }) {
            return;
        }
        if breaks {
            self.line_ends = false;
            self.out.newline();
        }
        self.out.write(text);
    }

    /// `_newline`.
    fn newline(&mut self, tree: &mut Ps1Tree) {
        if !tree.probe(2) {
            return;
        }
        self.line_ends = false;
        self.out.newline();
    }

    /// The frames `with self._reading(mode)` takes to enter: the generator context manager is
    /// built and its generator started.
    fn reading(&mut self, tree: &mut Ps1Tree, mode: LexerMode) -> Option<LexerMode> {
        if !tree.probe(2) {
            return None;
        }
        Some(std::mem::replace(&mut self.mode, mode))
    }

    // ------------------------------------------------------------------------------------------
    // Dispatch
    // ------------------------------------------------------------------------------------------

    /// `Ps1Synthesizer.visit`, `Synthesizer.visit` (which asks `has_spelling`), `Visitor.visit`
    /// and the handler.
    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        if !tree.enter(2) {
            return;
        }
        self.word_slot = self.word_slot_ahead;
        self.word_slot_ahead = false;
        let spelling_frames = match tree.kind(node) {
            Ps1::VerbatimArgument { text } if !text.is_empty() => 2,
            _ => 1,
        };
        if tree.probe(spelling_frames) {
            if !has_spelling(tree, node) {
                let error = unspellable(tree, node);
                tree.fail_with(error);
            } else if tree.enter(2) {
                self.dispatch(tree, node);
                tree.leave(2);
            }
        }
        tree.leave(2);
    }

    fn dispatch(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        let kind = tree.kind(node).clone();
        match kind {
            Ps1::Variable { name, scope, braced, splatted, drive } => {
                let prefix = if splatted { "@" } else { "$" };
                let Some(scope_prefix) = self.variable_scope_prefix(tree, scope, &drive) else { return };
                let mut body = format!("{}{}", scope_prefix, name);
                if braced {
                    body = format!("{{{}}}", body);
                }
                self.write(tree, &format!("{}{}", prefix, body));
            }
            Ps1::IntegerLiteral { raw, .. } | Ps1::RealLiteral { raw, .. } => self.write(tree, &raw),
            Ps1::StringLiteral { value, raw } => {
                let respell = match &raw {
                    None => true,
                    Some(raw) => {
                        raw.contains('\n') || {
                            // `node.is_bare_word`.
                            if !tree.probe(1) {
                                return;
                            }
                            tree.kind(node).is_bare_word() && !self.word_slot
                        }
                    }
                };
                if respell {
                    if !tree.probe(string_spelling_frames(&value)) {
                        return;
                    }
                    self.write(tree, &string_spelling(&value));
                } else {
                    self.write(tree, raw.as_deref().unwrap());
                }
            }
            Ps1::ExpandableString { parts, .. } | Ps1::ExpandableHereString { parts, .. } => {
                self.emit_expandable_parts(tree, &parts)
            }
            Ps1::HereString { value, raw } => {
                if value.contains('\n') {
                    if !tree.probe(string_spelling_frames(&value)) {
                        return;
                    }
                    self.write(tree, &string_spelling(&value));
                } else {
                    self.write(tree, &raw);
                }
            }
            Ps1::BinaryExpression { .. } => self.visit_binary(tree, node),
            Ps1::UnaryExpression { operator, operand, prefix } => {
                if !prefix {
                    if let Some(operand) = operand {
                        self.emit_operand(tree, operand, precedence::UNARY);
                    }
                    self.write(tree, &operator);
                    return;
                }
                let spelling = match operand {
                    None => String::new(),
                    Some(operand) => self.operand_to_string(tree, operand, precedence::UNARY),
                };
                self.write(tree, &operator);
                if operator.starts_with('-') && pystr::len(&operator) > 1 {
                    self.write(tree, " ");
                } else if operator == "+" || operator == "-" {
                    if !tree.probe(1) {
                        return;
                    }
                    if fuses_with_a_sign(&spelling) {
                        self.write(tree, " ");
                    }
                }
                self.write(tree, &spelling);
            }
            Ps1::TypeExpression { name } => self.write(tree, &format!("[{}]", name)),
            Ps1::CastExpression { type_name, operand } => {
                self.write(tree, &format!("[{}]", type_name));
                if let Some(operand) = operand {
                    self.emit_operand(tree, operand, precedence::UNARY);
                }
            }
            Ps1::MemberAccess { .. } => self.emit_member_prefix(tree, node),
            Ps1::IndexExpression { object, index } => {
                if let Some(object) = object {
                    self.emit_receiver(tree, object, "[");
                }
                self.write(tree, "[");
                if let Some(index) = index {
                    let Some(saved) = self.reading(tree, LexerMode::Expression) else { return };
                    self.emit_operand(tree, index, precedence::LOGICAL);
                    self.mode = saved;
                }
                self.write(tree, "]");
            }
            Ps1::InvokeMember { arguments, .. } => {
                self.emit_member_prefix(tree, node);
                self.write(tree, "(");
                let Some(saved) = self.reading(tree, LexerMode::Expression) else { return };
                for (i, &argument) in arguments.iter().enumerate() {
                    if i > 0 {
                        self.write(tree, ", ");
                    }
                    let frames = if matches!(tree.kind(argument), Ps1::ArrayLiteral { .. }) {
                        1
                    } else {
                        1 + of_frames(tree, argument)
                    };
                    if !tree.probe(frames) {
                        break;
                    }
                    if precedence::needs_brackets_between_delimiters(tree, argument) {
                        self.write(tree, "(");
                        self.visit(tree, argument);
                        self.write(tree, ")");
                    } else {
                        self.visit(tree, argument);
                    }
                }
                self.mode = saved;
                self.write(tree, ")");
            }
            Ps1::CommandInvocation { .. } => self.visit_command(tree, node),
            Ps1::CommandArgument { kind, name, value } => match kind {
                ArgumentKind::Switch => self.write(tree, &name),
                ArgumentKind::Named => {
                    self.write(tree, &format!("{}:", name));
                    if let Some(value) = value {
                        self.emit_argument_value(tree, value);
                    }
                }
                ArgumentKind::Positional => {
                    if let Some(value) = value {
                        if matches!(tree.kind(value), Ps1::VerbatimArgument { .. }) {
                            self.visit(tree, value);
                        } else {
                            self.emit_argument_value(tree, value);
                        }
                    }
                }
            },
            Ps1::VerbatimArgument { text } => {
                self.write(tree, "--%");
                if !text.is_empty() {
                    self.write(tree, &format!(" {}", text));
                }
                self.line_ends = true;
            }
            Ps1::AssignmentExpression { target, operator, value } => {
                if let Some(target) = target {
                    self.visit(tree, target);
                }
                self.write(tree, &format!(" {} ", operator));
                if let Some(value) = value {
                    self.visit(tree, value);
                }
            }
            Ps1::ArrayLiteral { elements } => {
                if elements.len() == 1 {
                    self.write(tree, ",");
                }
                let word_slot = self.word_slot;
                for (i, &element) in elements.iter().enumerate() {
                    if i > 0 {
                        self.write(tree, ", ");
                    }
                    self.word_slot_ahead = word_slot;
                    self.emit_operand(tree, element, precedence::COMMA + 1);
                }
            }
            Ps1::ArrayExpression { body } => {
                self.write(tree, "@(");
                self.emit_statement_list(tree, &body);
                self.write(tree, ")");
            }
            Ps1::HashLiteral { pairs } => {
                self.write(tree, "@{");
                if !pairs.is_empty() {
                    self.out.depth += 1;
                    for pair in &pairs {
                        self.newline(tree);
                        if let Some(key) = pair.key {
                            self.emit_word(tree, key, precedence::COMMA + 1);
                        }
                        self.write(tree, " = ");
                        let Some(saved) = self.reading(tree, LexerMode::Expression) else { break };
                        if let Some(value) = pair.value {
                            self.visit(tree, value);
                        }
                        self.mode = saved;
                    }
                    self.out.depth -= 1;
                    self.newline(tree);
                }
                self.write(tree, "}");
            }
            Ps1::SubExpression { body } => {
                self.write(tree, "$(");
                self.emit_statement_list(tree, &body);
                self.write(tree, ")");
            }
            Ps1::ParenExpression { expression } => {
                self.write(tree, "(");
                if let Some(expression) = expression {
                    let Some(saved) = self.reading(tree, LexerMode::Expression) else { return };
                    self.visit(tree, expression);
                    self.mode = saved;
                }
                self.write(tree, ")");
            }
            Ps1::ScriptBlock { param_block, begin_block, process_block, end_block, dynamicparam_block, ref body } => {
                self.write(tree, "{");
                self.out.depth += 1;
                if let Some(param_block) = param_block {
                    self.newline(tree);
                    self.visit(tree, param_block);
                }
                self.emit_script_body(tree, node, false);
                self.out.depth -= 1;
                let has_content = !body.is_empty()
                    || param_block.is_some()
                    || begin_block.is_some()
                    || process_block.is_some()
                    || end_block.is_some()
                    || dynamicparam_block.is_some();
                if has_content {
                    self.newline(tree);
                }
                self.write(tree, "}");
            }
            Ps1::RangeExpression { start, end } => {
                if let Some(start) = start {
                    self.emit_operand(tree, start, precedence::RANGE);
                }
                self.write(tree, "..");
                if let Some(end) = end {
                    self.emit_operand(tree, end, precedence::RANGE + 1);
                }
            }
            Ps1::Attribute { name, positional_args, named_args } => {
                self.write(tree, &format!("[{}(", name));
                let mut items: Vec<String> = Vec::new();
                for &argument in &positional_args {
                    let Some(text) = self.render_to_string(tree, argument) else { return };
                    items.push(text);
                }
                for named in &named_args {
                    match named.value {
                        None => items.push(named.name.clone()),
                        Some(value) => {
                            let Some(text) = self.render_to_string(tree, value) else { return };
                            items.push(format!("{}={}", named.name, text));
                        }
                    }
                }
                self.write(tree, &items.join(", "));
                self.write(tree, ")]");
            }
            Ps1::ParameterDeclaration { attributes, variable, default_value } => {
                for &attribute in &attributes {
                    self.visit(tree, attribute);
                }
                if let Some(variable) = variable {
                    self.visit(tree, variable);
                }
                if let Some(default_value) = default_value {
                    self.write(tree, " = ");
                    self.emit_operand(tree, default_value, precedence::COMMA + 1);
                }
            }
            Ps1::ParamBlock { attributes, parameters } => {
                for &attribute in &attributes {
                    self.visit(tree, attribute);
                    self.newline(tree);
                }
                // `KEYWORD_SPELLING.get('param', 'param')`.
                self.write(tree, "Param");
                self.write(tree, "(");
                for (i, &parameter) in parameters.iter().enumerate() {
                    if i > 0 {
                        self.write(tree, ", ");
                    }
                    self.visit(tree, parameter);
                }
                self.write(tree, ")");
            }
            Ps1::FileRedirection { stream, target, append } => {
                // `_emit_redirection_stream`, which reads `stream.value` for a numbered stream.
                let frames = if matches!(stream, RedirectionStream::Output | RedirectionStream::All) { 1 } else { 1 + ENUM_VALUE };
                if !tree.probe(frames) {
                    return;
                }
                let prefix = match stream {
                    RedirectionStream::Output => String::new(),
                    RedirectionStream::All => "*".to_string(),
                    other => other.value().to_string(),
                };
                let op = if append { ">>" } else { ">" };
                self.write(tree, &format!("{}{}", prefix, op));
                if let Some(target) = target {
                    self.write(tree, " ");
                    self.emit_word(tree, target, precedence::COMMA + 1);
                }
            }
            Ps1::InputRedirection { source } => {
                self.write(tree, "<");
                if let Some(source) = source {
                    self.write(tree, " ");
                    self.emit_word(tree, source, precedence::COMMA + 1);
                }
            }
            Ps1::MergingRedirection { from_stream, to_stream } => {
                if from_stream != RedirectionStream::All && !tree.probe(ENUM_VALUE) {
                    return;
                }
                let prefix = match from_stream {
                    RedirectionStream::All => "*".to_string(),
                    other => other.value().to_string(),
                };
                if !tree.probe(ENUM_VALUE) {
                    return;
                }
                self.write(tree, &format!("{}>&{}", prefix, to_stream.value()));
            }
            Ps1::PipelineElement { expression, redirections } => {
                if let Some(expression) = expression {
                    self.visit(tree, expression);
                }
                for &redirection in &redirections {
                    self.write(tree, " ");
                    self.visit(tree, redirection);
                }
            }
            Ps1::Pipeline { elements } => {
                for (i, &element) in elements.iter().enumerate() {
                    if i > 0 && self.line_ends {
                        self.line_ends = false;
                        self.write(tree, "| ");
                    } else if i > 0 {
                        self.write(tree, " | ");
                    }
                    self.visit(tree, element);
                }
            }
            Ps1::ExpressionStatement { expression } => {
                if let Some(expression) = expression {
                    self.visit(tree, expression);
                }
            }
            Ps1::IfStatement { clauses, else_block } => {
                for (i, clause) in clauses.iter().enumerate() {
                    if i == 0 {
                        self.write(tree, "if (");
                    } else {
                        self.write(tree, " elseif (");
                    }
                    if let Some(condition) = clause.condition {
                        self.visit(tree, condition);
                    }
                    self.write(tree, ") ");
                    self.emit_block(tree, clause.body);
                }
                if let Some(else_block) = else_block {
                    self.write(tree, " else ");
                    self.emit_block(tree, Some(else_block));
                }
            }
            Ps1::WhileLoop { label, condition, body } => {
                self.emit_label(tree, &label);
                self.write(tree, "while (");
                if let Some(condition) = condition {
                    self.visit(tree, condition);
                }
                self.write(tree, ") ");
                if body.is_some() {
                    self.emit_block(tree, body);
                }
            }
            Ps1::DoLoop { label, body, condition, is_until } => {
                self.emit_label(tree, &label);
                self.write(tree, "do ");
                if body.is_some() {
                    self.emit_block(tree, body);
                }
                let keyword = if is_until { "until" } else { "while" };
                self.write(tree, &format!(" {} (", keyword));
                if let Some(condition) = condition {
                    self.visit(tree, condition);
                }
                self.write(tree, ")");
            }
            Ps1::ForLoop { label, initializer, condition, iterator, body } => {
                self.emit_label(tree, &label);
                self.write(tree, "for (");
                if let Some(initializer) = initializer {
                    self.visit(tree, initializer);
                }
                self.write(tree, "; ");
                if let Some(condition) = condition {
                    self.visit(tree, condition);
                }
                self.write(tree, "; ");
                if let Some(iterator) = iterator {
                    self.visit(tree, iterator);
                }
                self.write(tree, ") ");
                if body.is_some() {
                    self.emit_block(tree, body);
                }
            }
            Ps1::ForEachLoop { label, variable, iterable, body, parallel } => {
                self.emit_label(tree, &label);
                self.write(tree, "foreach ");
                if parallel {
                    self.write(tree, "-Parallel ");
                }
                self.write(tree, "(");
                if let Some(variable) = variable {
                    self.visit(tree, variable);
                }
                self.write(tree, " in ");
                if let Some(iterable) = iterable {
                    self.visit(tree, iterable);
                }
                self.write(tree, ") ");
                if body.is_some() {
                    self.emit_block(tree, body);
                }
            }
            Ps1::SwitchStatement { value, clauses, regex, wildcard, exact, case_sensitive, file, label } => {
                self.emit_label(tree, &label);
                self.write(tree, "switch ");
                if regex {
                    self.write(tree, "-Regex ");
                }
                if wildcard {
                    self.write(tree, "-Wildcard ");
                }
                if exact {
                    self.write(tree, "-Exact ");
                }
                if case_sensitive {
                    self.write(tree, "-CaseSensitive ");
                }
                if file {
                    self.write(tree, "-File ");
                    if let Some(value) = value {
                        self.emit_word(tree, value, precedence::COMMA + 1);
                    }
                    self.write(tree, " {");
                } else {
                    self.write(tree, "(");
                    if let Some(value) = value {
                        self.visit(tree, value);
                    }
                    self.write(tree, ") {");
                }
                self.out.depth += 1;
                for clause in &clauses {
                    self.newline(tree);
                    match clause.condition {
                        None => self.write(tree, "default "),
                        Some(condition) => {
                            self.emit_word(tree, condition, precedence::COMMA + 1);
                            self.write(tree, " ");
                        }
                    }
                    self.emit_block(tree, clause.body);
                }
                self.out.depth -= 1;
                self.newline(tree);
                self.write(tree, "}");
            }
            Ps1::TryCatchFinally { try_block, catch_clauses, finally_block } => {
                self.write(tree, "try ");
                if try_block.is_some() {
                    self.emit_block(tree, try_block);
                }
                for &clause in &catch_clauses {
                    // The reference reads the fields of whatever stands in the list.
                    let Ps1::CatchClause { types, body, .. } = tree.kind(clause).clone() else {
                        tree.fail_with(crate::error::Error::Value(format!(
                            "AttributeError: '{}' object has no attribute 'types'",
                            tree.name(clause)
                        )));
                        return;
                    };
                    self.write(tree, " catch");
                    if !types.is_empty() {
                        self.write(tree, " ");
                        // The generator expression `join` resumes.
                        if !tree.probe(1) {
                            return;
                        }
                        let text: Vec<String> = types.iter().map(|t| format!("[{}]", t)).collect();
                        self.write(tree, &text.join(", "));
                    }
                    self.write(tree, " ");
                    if body.is_some() {
                        self.emit_block(tree, body);
                    }
                }
                if finally_block.is_some() {
                    self.write(tree, " finally ");
                    self.emit_block(tree, finally_block);
                }
            }
            Ps1::TrapStatement { type_name, body } => {
                self.write(tree, "trap ");
                if !type_name.is_empty() {
                    self.write(tree, &format!("[{}] ", type_name));
                }
                if body.is_some() {
                    self.emit_block(tree, body);
                }
            }
            Ps1::FunctionDefinition { name, is_filter, body } => {
                let keyword = if is_filter { "filter" } else { "function" };
                self.write(tree, &format!("{} {} ", keyword, name));
                if let Some(body) = body {
                    self.visit(tree, body);
                }
            }
            Ps1::PropertyMember { attributes, modifiers, type_constraint, variable, initial_value } => {
                for &attribute in &attributes {
                    self.visit(tree, attribute);
                }
                self.emit_member_modifiers(tree, modifiers);
                if let Some(type_constraint) = type_constraint {
                    self.visit(tree, type_constraint);
                }
                if let Some(variable) = variable {
                    self.visit(tree, variable);
                }
                if let Some(initial_value) = initial_value {
                    self.write(tree, " = ");
                    self.emit_operand(tree, initial_value, precedence::LOGICAL);
                }
            }
            Ps1::MethodMember { attributes, modifiers, return_type, definition } => {
                for &attribute in &attributes {
                    self.visit(tree, attribute);
                }
                self.emit_member_modifiers(tree, modifiers);
                if let Some(return_type) = return_type {
                    self.visit(tree, return_type);
                    self.write(tree, " ");
                }
                if let Some(definition) = definition {
                    self.emit_method_definition(tree, definition);
                }
            }
            Ps1::ClassDefinition { name, base_types, members } => {
                self.write(tree, &format!("class {}", name));
                if !base_types.is_empty() {
                    self.write(tree, " : ");
                    self.write(tree, &base_types.join(", "));
                }
                self.write(tree, " {");
                self.emit_members(tree, &members);
            }
            Ps1::EnumMember { name, value } => {
                self.write(tree, &name);
                if let Some(value) = value {
                    self.write(tree, " = ");
                    self.visit(tree, value);
                }
            }
            Ps1::EnumDefinition { name, base_type, members } => {
                self.write(tree, &format!("enum {}", name));
                if !base_type.is_empty() {
                    self.write(tree, &format!(" : {}", base_type));
                }
                self.write(tree, " {");
                self.emit_members(tree, &members);
            }
            Ps1::ReturnStatement { pipeline } => self.visit_exit(tree, pipeline, "return"),
            Ps1::ExitStatement { pipeline } => self.visit_exit(tree, pipeline, "exit"),
            Ps1::ThrowStatement { pipeline } => self.visit_exit(tree, pipeline, "throw"),
            Ps1::BreakStatement { label } => self.visit_jump(tree, label, "break"),
            Ps1::ContinueStatement { label } => self.visit_jump(tree, label, "continue"),
            Ps1::DataSection { name, commands, body } => {
                self.write(tree, "data ");
                if !name.is_empty() {
                    self.write(tree, &format!("{} ", name));
                }
                if !commands.is_empty() {
                    self.write(tree, "-SupportedCommand ");
                    for (i, &command) in commands.iter().enumerate() {
                        if i > 0 {
                            self.write(tree, ", ");
                        }
                        self.visit(tree, command);
                    }
                    self.write(tree, " ");
                }
                if body.is_some() {
                    self.emit_block(tree, body);
                }
            }
            Ps1::ErrorNode { text, .. } => self.write(tree, &text),
            Ps1::Script { param_block, .. } => {
                if let Some(param_block) = param_block {
                    self.visit(tree, param_block);
                    self.newline(tree);
                }
                self.emit_script_body(tree, node, true);
            }
            Ps1::Block { .. } => self.emit_block(tree, Some(node)),
            Ps1::CatchClause { .. } => {
                // `generic_visit`.
                let error = no_visit_method(tree, node);
                tree.fail_with(error);
            }
        }
    }

    // ------------------------------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------------------------------

    /// `_variable_scope_prefix`, `None` where the frames run out.
    fn variable_scope_prefix(&mut self, tree: &mut Ps1Tree, scope: ScopeModifier, drive: &str) -> Option<String> {
        let frames = match scope {
            ScopeModifier::None | ScopeModifier::Drive => 1,
            _ => 1 + ENUM_VALUE,
        };
        if !tree.probe(frames) {
            return None;
        }
        Some(match scope {
            ScopeModifier::None => String::new(),
            ScopeModifier::Drive => format!("{}:", drive),
            other => format!("{}:", other.value()),
        })
    }

    fn emit_label(&mut self, tree: &mut Ps1Tree, label: &Option<String>) {
        if let Some(label) = label {
            if !label.is_empty() {
                self.write(tree, &format!("{} ", label));
            }
        }
    }

    /// `_emit_word`.
    fn emit_word(&mut self, tree: &mut Ps1Tree, node: NodeId, minimum: i32) {
        if !tree.enter(1) {
            return;
        }
        self.emit_word_inner(tree, node, minimum);
        tree.leave(1);
    }

    fn emit_word_inner(&mut self, tree: &mut Ps1Tree, node: NodeId, minimum: i32) {
        // `_opens_with_a_type`.
        if !tree.probe(1) {
            return;
        }
        let mut bracket = opens_with_a_type(tree, node);
        if !bracket {
            // `_ends_elsewhere_as_a_word`, which asks `_numeral_spelling` and the lexer.
            let raw = numeral_spelling(tree.kind(node)).map(str::to_string);
            let frames = match &raw {
                Some(raw) => 1 + numeral_frames(raw, "", LexerMode::Argument),
                None => 2,
            };
            if !tree.probe(frames) {
                return;
            }
            if let Some(raw) = raw {
                bracket = !reads_as_one_numeral(&raw, "", LexerMode::Argument);
            }
        }
        if !bracket {
            // `_takes_its_spelling_for_its_text`.
            let kind = tree.kind(node);
            let asks = matches!(kind, Ps1::IntegerLiteral { as_argument: false, .. } | Ps1::RealLiteral { as_argument: false, .. });
            if !tree.probe(if asks { 2 } else { 1 }) {
                return;
            }
            bracket = takes_its_spelling_for_its_text(tree.kind(node));
        }
        if bracket {
            self.emit_bracketed(tree, node);
            return;
        }
        self.word_slot_ahead = true;
        let Some(saved) = self.reading(tree, LexerMode::Argument) else { return };
        self.emit_operand(tree, node, minimum);
        self.mode = saved;
    }

    /// `_emit_block`.
    fn emit_block(&mut self, tree: &mut Ps1Tree, block: Option<NodeId>) {
        if !tree.enter(1) {
            return;
        }
        match block.map(|b| tree.kind(b).body_list().map(<[NodeId]>::to_vec)) {
            Some(Some(body)) => {
                self.write(tree, "{");
                self.out.depth += 1;
                for &statement in &body {
                    self.newline(tree);
                    let Some(saved) = self.reading(tree, LexerMode::Expression) else { break };
                    self.visit(tree, statement);
                    self.mode = saved;
                }
                self.out.depth -= 1;
                if !body.is_empty() {
                    self.newline(tree);
                }
                self.write(tree, "}");
            }
            _ => {
                // `block.body` of `None` (or of a node that has none) raises `AttributeError`.
                self.write(tree, "{");
                let name = block.map_or("NoneType", |b| tree.name(b));
                tree.fail_with(crate::error::Error::Value(format!(
                    "AttributeError: '{}' object has no attribute 'body'",
                    name
                )));
            }
        }
        tree.leave(1);
    }

    /// `_emit_statement_list`.
    fn emit_statement_list(&mut self, tree: &mut Ps1Tree, statements: &[NodeId]) {
        if !tree.enter(1) {
            return;
        }
        for (i, &statement) in statements.iter().enumerate() {
            if i > 0 {
                self.newline(tree);
            }
            let Some(saved) = self.reading(tree, LexerMode::Expression) else { break };
            self.visit(tree, statement);
            self.mode = saved;
        }
        tree.leave(1);
    }

    /// `_emit_expandable_parts`.
    fn emit_expandable_parts(&mut self, tree: &mut Ps1Tree, parts: &[NodeId]) {
        if !tree.enter(1) {
            return;
        }
        self.write(tree, "\"");
        for &part in parts {
            match tree.kind(part).clone() {
                Ps1::StringLiteral { value, .. } => {
                    // `expandable_text` and `_joined_pairs` below it.
                    if !tree.probe(expandable_text_frames(&value)) {
                        break;
                    }
                    self.write(tree, &expandable_text(&value));
                }
                Ps1::Variable { name, scope, splatted, drive, .. } => {
                    // `_emit_variable_in_dq`.
                    if !tree.enter(1) {
                        break;
                    }
                    let prefix = if splatted { "@" } else { "$" };
                    if let Some(scope_prefix) = self.variable_scope_prefix(tree, scope, &drive) {
                        self.write(tree, &format!("{}{{{}{}}}", prefix, scope_prefix, name));
                    }
                    tree.leave(1);
                }
                _ => self.visit(tree, part),
            }
        }
        self.write(tree, "\"");
        tree.leave(1);
    }

    /// `_emit_operand`.
    fn emit_operand(&mut self, tree: &mut Ps1Tree, node: NodeId, minimum: i32) {
        if !tree.enter(1) {
            return;
        }
        // `precedence.needs_brackets` and `precedence.of` below it.
        if tree.probe(1 + of_frames(tree, node)) {
            if precedence::needs_brackets(tree, node, minimum) {
                self.emit_bracketed(tree, node);
            } else {
                self.visit(tree, node);
            }
        }
        tree.leave(1);
    }

    /// `_emit_bracketed`.
    fn emit_bracketed(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        if !tree.enter(1) {
            return;
        }
        self.word_slot_ahead = false;
        self.write(tree, "(");
        if let Some(saved) = self.reading(tree, LexerMode::Expression) {
            self.visit(tree, node);
            self.mode = saved;
            self.write(tree, ")");
        }
        tree.leave(1);
    }

    fn visit_binary(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        let mut spine: Vec<(String, Option<NodeId>, i32)> = Vec::new();
        let mut current = node;
        loop {
            let Ps1::BinaryExpression { left, operator, right } = tree.kind(current) else { break };
            let (left, operator, right) = (*left, operator.clone(), *right);
            if !tree.probe(1) {
                return;
            }
            let power = precedence::of_operator(&operator);
            spine.push((operator, right, power));
            if let Some(left) = left {
                if let Ps1::BinaryExpression { operator: inner, .. } = tree.kind(left) {
                    let inner = inner.clone();
                    if !tree.probe(1) {
                        return;
                    }
                    if precedence::of_operator(&inner) >= power {
                        current = left;
                        continue;
                    }
                }
            }
            break;
        }
        let head = match tree.kind(current) {
            Ps1::BinaryExpression { left, .. } => *left,
            _ => None,
        };
        if let Some(head) = head {
            let minimum = spine.last().unwrap().2;
            self.emit_operand(tree, head, minimum);
        }
        for (operator, right, power) in spine.into_iter().rev() {
            self.write(tree, &format!(" {} ", operator));
            if let Some(right) = right {
                self.emit_operand(tree, right, power + 1);
            }
        }
    }

    /// `_emit_receiver`.
    fn emit_receiver(&mut self, tree: &mut Ps1Tree, node: NodeId, access: &str) {
        if !tree.enter(1) {
            return;
        }
        // `_numeral_spelling`.
        if tree.probe(1) {
            let raw = numeral_spelling(tree.kind(node)).map(str::to_string);
            let mut bracket = false;
            let mut ok = true;
            if let Some(raw) = raw {
                ok = tree.probe(numeral_frames(&raw, access, self.mode));
                bracket = ok && !reads_as_one_numeral(&raw, access, self.mode);
            }
            if ok {
                if bracket {
                    self.emit_bracketed(tree, node);
                } else {
                    self.emit_operand(tree, node, precedence::ATOM);
                }
            }
        }
        tree.leave(1);
    }

    /// `_emit_member_prefix`.
    fn emit_member_prefix(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        if !tree.enter(1) {
            return;
        }
        let (object, member, member_name, access) = match tree.kind(node) {
            Ps1::MemberAccess { object, member, member_name, access, .. }
            | Ps1::InvokeMember { object, member, member_name, access, .. } => (*object, *member, member_name.clone(), *access),
            _ => unreachable!(),
        };
        if let Some(object) = object {
            if !tree.probe(ENUM_VALUE) {
                tree.leave(1);
                return;
            }
            self.emit_receiver(tree, object, access.value());
        }
        if tree.probe(ENUM_VALUE) {
            self.write(tree, access.value());
            match member {
                Some(member) => self.visit(tree, member),
                None => self.write(tree, &member_name),
            }
        }
        tree.leave(1);
    }

    /// `visit_Ps1CommandInvocation`.
    fn visit_command(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        let Ps1::CommandInvocation { name, arguments, invocation_operator, redirections } = tree.kind(node).clone() else {
            return;
        };
        let mut operator = invocation_operator;
        let mut word = None;
        if operator.is_empty() {
            if let Some(name) = name {
                // `_prints_as_a_bare_word`, and `is_bare_word` below it for a string.
                let frames = if matches!(tree.kind(name), Ps1::StringLiteral { .. }) { 2 } else { 1 };
                if !tree.probe(frames) {
                    return;
                }
                if !prints_as_a_bare_word(tree, name) {
                    word = self.the_word_it_was_read_from(tree, name);
                    if tree.failed() {
                        return;
                    }
                    if word.is_none() {
                        operator = "&".to_string();
                    }
                }
            }
        }
        if !operator.is_empty() {
            self.write(tree, &operator);
            self.write(tree, " ");
        }
        if let Some(word) = &word {
            let Some(saved) = self.reading(tree, LexerMode::Argument) else { return };
            self.write(tree, word);
            self.mode = saved;
        } else if let Some(name) = name {
            self.emit_word(tree, name, precedence::ATOM);
        }
        let mut arguments = arguments;
        let mut text = None;
        if let Some(&last) = arguments.last() {
            // `_hands_on_text`.
            if !tree.probe(1) {
                return;
            }
            if hands_on_text(tree, last) {
                text = arguments.pop();
            }
        }
        for &argument in &arguments {
            self.write(tree, " ");
            self.visit(tree, argument);
        }
        for &redirection in &redirections {
            self.write(tree, " ");
            self.visit(tree, redirection);
        }
        if let Some(text) = text {
            self.write(tree, " ");
            self.visit(tree, text);
        }
    }

    /// `_the_word_it_was_read_from`.
    fn the_word_it_was_read_from(&mut self, tree: &mut Ps1Tree, name: NodeId) -> Option<String> {
        if !tree.enter(1) {
            return None;
        }
        let result = self.the_word_inner(tree, name);
        tree.leave(1);
        result
    }

    fn the_word_inner(&mut self, tree: &mut Ps1Tree, name: NodeId) -> Option<String> {
        let Ps1::ExpandableString { raw: word, .. } = tree.kind(name) else { return None };
        let word = word.clone();
        let first = word.chars().next()?;
        if is_single_quote(first) || is_double_quote(first) || word.contains('\n') {
            return None;
        }
        // `Ps1Parser(word).parse()`, which is read into the same tree; a `RecursionError` it raises
        // is caught (`Parser::new` counts the frames of the constructor).
        let script = Parser::new(&word, tree).parse();
        match tree.take_failure() {
            None => {}
            Some(Failure::Recursion) => return None,
            Some(other) => {
                tree.fail(other);
                return None;
            }
        }
        let script = script?;
        // `script.walk()`: the generator, `children`, `_compute_children`, `_classify_fields`.
        if !tree.probe(4) {
            return None;
        }
        let commands: Vec<NodeId> =
            tree.walk(script).into_iter().filter(|&n| matches!(tree.kind(n), Ps1::CommandInvocation { .. })).collect();
        let body_len = tree.kind(script).body_list().map_or(0, |b| b.len());
        if body_len != 1 || commands.len() != 1 {
            return None;
        }
        let Ps1::CommandInvocation { name: command_name, arguments, invocation_operator, redirections } = tree.kind(commands[0]) else {
            return None;
        };
        if !arguments.is_empty() || !invocation_operator.is_empty() || !redirections.is_empty() {
            return None;
        }
        let command_name = (*command_name)?;
        let left = Canonicalizer::new().canonical(tree, command_name)?;
        let right = Canonicalizer::new().canonical(tree, name)?;
        if left != right {
            return None;
        }
        Some(word)
    }

    /// `_emit_argument_value`.
    fn emit_argument_value(&mut self, tree: &mut Ps1Tree, value: NodeId) {
        if !tree.enter(1) {
            return;
        }
        self.emit_word(tree, value, precedence::COMMA + 1);
        tree.leave(1);
    }

    /// `_emit_script_body`.
    fn emit_script_body(&mut self, tree: &mut Ps1Tree, node: NodeId, newline_after: bool) {
        if !tree.enter(1) {
            return;
        }
        let code = tree.kind(node).code().map(|c| {
            (c.begin_block, c.process_block, c.end_block, c.dynamicparam_block, c.body.to_vec())
        });
        if let Some((begin, process, end, dynamicparam, body)) = code {
            let has_named = begin.is_some() || process.is_some() || end.is_some() || dynamicparam.is_some();
            if has_named {
                for (keyword, block) in [("begin", begin), ("process", process), ("end", end), ("dynamicparam", dynamicparam)] {
                    if block.is_some() {
                        if !newline_after {
                            self.newline(tree);
                        }
                        self.write(tree, &format!("{} ", keyword));
                        self.emit_block(tree, block);
                        if newline_after {
                            self.newline(tree);
                        }
                    }
                }
            } else if newline_after {
                self.emit_statement_list(tree, &body);
            } else {
                for &statement in &body {
                    self.newline(tree);
                    self.visit(tree, statement);
                }
            }
        }
        tree.leave(1);
    }

    /// `_captured(emit)` around `_render_to_string`: `_render_to_string`, `_captured` and the
    /// lambda, then the visit.
    fn render_to_string(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<String> {
        if !tree.enter(3) {
            return None;
        }
        let start = self.out.capture();
        self.visit(tree, node);
        let text = self.out.value()[start.0..].to_string();
        self.out.rewind(start);
        tree.leave(3);
        if tree.failed() {
            None
        } else {
            Some(text)
        }
    }

    /// `_operand_to_string`: `_operand_to_string`, `_captured` and the lambda, then
    /// `_emit_operand`.
    fn operand_to_string(&mut self, tree: &mut Ps1Tree, node: NodeId, minimum: i32) -> String {
        if !tree.enter(3) {
            return String::new();
        }
        let start = self.out.capture();
        self.emit_operand(tree, node, minimum);
        let text = self.out.value()[start.0..].to_string();
        self.out.rewind(start);
        tree.leave(3);
        text
    }

    /// `_emit_member_modifiers`.
    fn emit_member_modifiers(&mut self, tree: &mut Ps1Tree, modifiers: MemberModifier) {
        if !tree.enter(1) {
            return;
        }
        // `Ps1MemberModifier.STATIC in modifiers`: `Flag.__contains__`.
        if tree.probe(1) {
            if modifiers.contains(MemberModifier::STATIC) {
                self.write(tree, "static ");
            }
            if tree.probe(1) && modifiers.contains(MemberModifier::HIDDEN) {
                self.write(tree, "hidden ");
            }
        }
        tree.leave(1);
    }

    /// The part of `visit_Ps1MethodMember` that writes the definition.
    fn emit_method_definition(&mut self, tree: &mut Ps1Tree, definition: NodeId) {
        let (name, body) = match tree.kind(definition) {
            Ps1::FunctionDefinition { name, body, .. } => (name.clone(), *body),
            _ => {
                tree.fail_with(crate::error::Error::Value(format!(
                    "AttributeError: '{}' object has no attribute 'name'",
                    tree.name(definition)
                )));
                return;
            }
        };
        self.write(tree, &format!("{}(", name));
        if let Some(body) = body {
            let param_block = tree.kind(body).code().and_then(|c| c.param_block);
            if let Some(param_block) = param_block {
                let parameters = match tree.kind(param_block) {
                    Ps1::ParamBlock { parameters, .. } => parameters.clone(),
                    _ => Vec::new(),
                };
                for (i, &parameter) in parameters.iter().enumerate() {
                    if i > 0 {
                        self.write(tree, ", ");
                    }
                    self.visit(tree, parameter);
                }
            }
        }
        self.write(tree, ") {");
        self.out.depth += 1;
        if let Some(body) = body {
            self.emit_script_body(tree, body, false);
        }
        self.out.depth -= 1;
        let has_content = body.and_then(|b| tree.kind(b).code()).is_some_and(|c| {
            !c.body.is_empty()
                || c.begin_block.is_some()
                || c.process_block.is_some()
                || c.end_block.is_some()
                || c.dynamicparam_block.is_some()
        });
        if has_content {
            self.newline(tree);
        }
        self.write(tree, "}");
    }

    fn emit_members(&mut self, tree: &mut Ps1Tree, members: &[NodeId]) {
        self.out.depth += 1;
        for &member in members {
            self.newline(tree);
            self.visit(tree, member);
        }
        self.out.depth -= 1;
        if !members.is_empty() {
            self.newline(tree);
        }
        self.write(tree, "}");
    }

    /// `_visit_jump`.
    fn visit_jump(&mut self, tree: &mut Ps1Tree, label: Option<NodeId>, name: &str) {
        if !tree.enter(1) {
            return;
        }
        self.write(tree, name);
        if let Some(label) = label {
            self.write(tree, " ");
            self.emit_word(tree, label, precedence::COMMA + 1);
        }
        tree.leave(1);
    }

    /// `_visit_exit`.
    fn visit_exit(&mut self, tree: &mut Ps1Tree, pipeline: Option<NodeId>, name: &str) {
        if !tree.enter(1) {
            return;
        }
        self.write(tree, name);
        if let Some(pipeline) = pipeline {
            self.write(tree, " ");
            self.visit(tree, pipeline);
        }
        tree.leave(1);
    }
}
