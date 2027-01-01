//! The AutoIt3 parser: a port of `refinery.lib.scripts.au3.parser`.
//!
//! A recursive-descent parser that never rejects its input: a statement it cannot read is
//! recovered verbatim into an error node. Every method mirrors the method of the same name in
//! the reference, including its error recovery, because the tree it builds for malformed input
//! is what the unit prints.
//!
//! The reference recurses, and a script nested deeper than the interpreter allows makes the
//! unit return its input unchanged. Every method here therefore enters one frame of the
//! reference ([`Parser::framed`]); see `Tree::enter`.

use std::collections::HashMap;

use num_bigint::BigInt;
use num_traits::{One, ToPrimitive};

use super::lexer::{decode_au3_string, Lexer, Tk, Token};
use super::model::*;
use crate::scripts::base::{pynum, pystr, Failure, NodeId};

/// Why a parser method gave up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Abort {
    /// `Au3ParseError`, or any other exception but a `RecursionError`: the statement is
    /// abandoned and recovered verbatim.
    Parse,
    /// `RecursionError`: the reason is noted on the tree.
    Recursion,
}

type P<T> = Result<T, Abort>;

/// The frames below a parser method at the deepest point of building a node: the constructor
/// with `__post_init__`, `_compute_children` and `_classify_fields`.
const LEAF_FRAMES: usize = 4;

const TERNARY_PRECEDENCE: i32 = 4;
const EXPRESSION_PRECEDENCE: i32 = 2;
const TERNARY_OPERAND_PRECEDENCE: i32 = 5;

fn climb_precedence(kind: Tk) -> Option<i32> {
    Some(match kind {
        Tk::Or | Tk::And => 2,
        Tk::AssignOrEq | Tk::EqStrict | Tk::Ne | Tk::Le | Tk::Ge | Tk::Lt | Tk::Gt => 6,
        Tk::Amp => 8,
        Tk::Plus | Tk::Minus => 10,
        Tk::Star | Tk::Slash => 12,
        Tk::Caret => 14,
        _ => return None,
    })
}

fn binary_operator(kind: Tk) -> &'static str {
    match kind {
        Tk::Or => "or",
        Tk::And => "and",
        other => other.value(),
    }
}

fn assign_operator(kind: Tk) -> Option<&'static str> {
    match kind {
        Tk::AssignOrEq | Tk::PlusAssign | Tk::MinusAssign | Tk::MulAssign | Tk::DivAssign | Tk::ConcatAssign => Some(kind.value()),
        _ => None,
    }
}

/// `BLOCK_OPENERS`: the keyword kinds that open a multi-line block.
pub const BLOCK_OPENERS: &[Tk] = &[Tk::If, Tk::While, Tk::Do, Tk::For, Tk::Select, Tk::Switch, Tk::With, Tk::Func];

/// `STRAY_TERMINATORS`: the keywords that close or divide the construct a statement list
/// belongs to.
pub const STRAY_TERMINATORS: &[Tk] = &[
    Tk::Else,
    Tk::ElseIf,
    Tk::EndIf,
    Tk::Wend,
    Tk::Until,
    Tk::Next,
    Tk::Case,
    Tk::EndSelect,
    Tk::EndSwitch,
    Tk::EndWith,
    Tk::EndFunc,
];

fn is_boundary(kind: Tk) -> bool {
    STRAY_TERMINATORS.contains(&kind) || kind == Tk::Newline || kind == Tk::Eof
}

fn is_space(c: char) -> bool {
    pystr::is_space(c)
}

/// The letters of `word`, matched at `at` without regard to case the way `re.IGNORECASE`
/// matches them in a string pattern; returns the position behind the match.
pub(crate) fn match_ignorecase(text: &[char], at: usize, word: &str) -> Option<usize> {
    let mut position = at;
    for expected in word.chars() {
        let actual = *text.get(position)?;
        if !ignorecase_equal(actual, expected) {
            return None;
        }
        position += 1;
    }
    Some(position)
}

/// Whether `re.IGNORECASE` lets the character `actual` of a string match the ASCII pattern
/// character `expected` (given in lowercase): the letters of either case, and the characters
/// beyond ASCII whose simple lowercase is the letter or that the engine holds equivalent.
pub(crate) fn ignorecase_equal(actual: char, expected: char) -> bool {
    if actual == expected || actual.to_ascii_lowercase() == expected {
        return true;
    }
    match expected {
        'i' => matches!(actual, '\u{130}' | '\u{131}'),
        's' => actual == '\u{17f}',
        'k' => actual == '\u{212a}',
        _ => false,
    }
}

fn skip_space(text: &[char], mut at: usize) -> usize {
    while at < text.len() && is_space(text[at]) {
        at += 1;
    }
    at
}

/// `$` of a pattern without `re.MULTILINE`: the end of the text, or before a final line feed.
fn at_end(text: &[char], at: usize) -> bool {
    at == text.len() || (at + 1 == text.len() && text[at] == '\n')
}

/// `_INCLUDE_ONCE.match(text)`: `\s*#\s*include-once\s*$`, ignoring case.
fn is_include_once(text: &[char]) -> bool {
    let at = skip_space(text, 0);
    if text.get(at) != Some(&'#') {
        return false;
    }
    let at = skip_space(text, at + 1);
    let Some(at) = match_ignorecase(text, at, "include-once") else { return false };
    // `\s*$`: the greedy run of white space backtracks to leave a final line feed to `$`; either
    // way the match succeeds exactly when only white space follows.
    let end = skip_space(text, at);
    end == text.len() || (at..=end).any(|k| at_end(text, k))
}

/// `INCLUDE_SPELLING.match(text)`: `\s*#\s*include`, ignoring case.
pub fn is_include_spelling(text: &str) -> bool {
    let text: Vec<char> = text.chars().collect();
    let at = skip_space(&text, 0);
    if text.get(at) != Some(&'#') {
        return false;
    }
    let at = skip_space(&text, at + 1);
    match_ignorecase(&text, at, "include").is_some()
}

/// `_INCLUDE.match(text)`: `\s*#\s*include\s*([<"])([^<>"\r\n]*)[>"]\s*$`, ignoring case. The
/// answer is whether the path is a library path, and the path.
fn include_path(text: &[char]) -> Option<(bool, String)> {
    let at = skip_space(text, 0);
    if text.get(at) != Some(&'#') {
        return None;
    }
    let at = skip_space(text, at + 1);
    let at = match_ignorecase(text, at, "include")?;
    let at = skip_space(text, at);
    let quote = *text.get(at)?;
    if quote != '<' && quote != '"' {
        return None;
    }
    let start = at + 1;
    let mut end = start;
    while end < text.len() && !matches!(text[end], '<' | '>' | '"' | '\r' | '\n') {
        end += 1;
    }
    // The class of the path excludes both closers, so the greedy run cannot backtrack to
    // another reading.
    if !matches!(text.get(end), Some('>') | Some('"')) {
        return None;
    }
    let rest = skip_space(text, end + 1);
    if rest != text.len() {
        return None;
    }
    Some((quote == '<', text[start..end].iter().collect()))
}

/// `_parse_int_value`: the value of an integer literal the way AutoIt reads it, saturated at
/// the bounds of a signed 64-bit integer. `None` where `int` raises.
fn parse_int_value(raw: &str) -> Option<i64> {
    let head = pystr::lower(pystr::slice(raw, 0, 2));
    let value = if head == "0x" {
        let digits = pystr::slice(raw, 2, usize::MAX);
        let mut value = BigInt::parse_bytes(digits.as_bytes(), 16)?;
        if pystr::len(raw) - 2 <= 8 {
            if value >= BigInt::from(0x8000_0000u64) {
                value -= BigInt::from(0x1_0000_0000u64);
            }
        } else if value >= (BigInt::one() << 63) {
            value -= BigInt::one() << 64;
        }
        value
    } else {
        pynum::int_from_digits(raw).ok()?
    };
    Some(saturate(&value))
}

fn saturate(value: &BigInt) -> i64 {
    match value.to_i64() {
        Some(value) => value,
        None if value.sign() == num_bigint::Sign::Minus => i64::MIN,
        None => i64::MAX,
    }
}

/// `float(text)` for the text of a float token.
fn parse_float_value(raw: &str) -> Option<f64> {
    let ascii = pynum::decimal_digits(raw)?;
    pystr::float(&ascii).ok()
}

/// `Au3Parser`. The parser builds its nodes in the tree it is given, so a snippet parsed apart
/// from a program can be grafted into it.
pub struct Parser<'t> {
    source: Vec<char>,
    tokens: Vec<Token>,
    trivia: HashMap<usize, Vec<String>>,
    trailing: HashMap<usize, Vec<String>>,
    index: usize,
    errors: Vec<NodeId>,
    with_depth: usize,
    pub tree: &'t mut Au3Tree,
}

impl<'t> Parser<'t> {
    /// `Au3Parser(source)`.
    pub fn new(source: &str, tree: &'t mut Au3Tree) -> Parser<'t> {
        let source: Vec<char> = source.chars().collect();
        let mut parser = Parser { source, tokens: Vec::new(), trivia: HashMap::new(), trailing: HashMap::new(), index: 0, errors: Vec::new(), with_depth: 0, tree };
        parser.materialize();
        parser
    }

    fn materialize(&mut self) {
        let mut pending: Vec<String> = Vec::new();
        let mut at_line_start = true;
        for token in Lexer::new(&self.source).tokenize() {
            match token.kind {
                Tk::Comment => {
                    pending.push(token.value);
                    continue;
                }
                Tk::Newline => {
                    if !(!pending.is_empty() && at_line_start) {
                        self.tokens.push(token);
                        if !pending.is_empty() {
                            self.trailing.insert(self.tokens.len() - 1, std::mem::take(&mut pending));
                        }
                    }
                    at_line_start = true;
                    continue;
                }
                _ => {}
            }
            if !pending.is_empty() {
                self.trivia.insert(self.tokens.len(), std::mem::take(&mut pending));
            }
            let end = token.kind == Tk::Eof;
            self.tokens.push(token);
            at_line_start = false;
            if end {
                break;
            }
        }
        if self.tokens.last().map(|t| t.kind) != Some(Tk::Eof) {
            self.tokens.push(Token { kind: Tk::Eof, value: String::new(), offset: self.source.len() });
        }
    }

    fn framed<T>(&mut self, body: impl FnOnce(&mut Self) -> P<T>) -> P<T> {
        if !self.tree.enter(1) {
            return Err(Abort::Recursion);
        }
        let result = body(self);
        self.tree.leave(1);
        result
    }

    fn node(&mut self, kind: Au3, offset: usize) -> P<NodeId> {
        if !self.tree.probe(LEAF_FRAMES) {
            return Err(Abort::Recursion);
        }
        Ok(self.tree.add_at(kind, offset as i64))
    }

    fn current(&self) -> &Token {
        &self.tokens[self.index]
    }

    fn kind(&self) -> Tk {
        self.tokens[self.index].kind
    }

    fn peek(&self, ahead: usize) -> &Token {
        let index = self.index + ahead;
        if index >= self.tokens.len() {
            return &self.tokens[self.tokens.len() - 1];
        }
        &self.tokens[index]
    }

    fn at(&self, kinds: &[Tk]) -> bool {
        kinds.contains(&self.kind())
    }

    fn advance(&mut self) -> Token {
        let token = self.tokens[self.index].clone();
        if self.index < self.tokens.len() - 1 {
            self.index += 1;
        }
        token
    }

    fn eat(&mut self, kind: Tk) -> bool {
        if self.kind() == kind {
            self.advance();
            return true;
        }
        false
    }

    /// `_expect`: the token of the kind, or a synthesized one where the file holds another; the
    /// repair is recorded.
    fn expect(&mut self, kind: Tk) -> P<Token> {
        if self.kind() == kind {
            return Ok(self.advance());
        }
        let token = self.current().clone();
        let spelling = kind.keyword_spelling().unwrap_or(kind.value());
        self.error(&token, format!("expected {}", spelling))?;
        Ok(Token { kind, value: token.value, offset: token.offset })
    }

    fn error(&mut self, token: &Token, message: String) -> P<NodeId> {
        if !self.tree.probe(1 + LEAF_FRAMES) {
            return Err(Abort::Recursion);
        }
        let node = self.tree.add_at(Au3::ErrorNode { text: token.value.clone(), message }, token.offset as i64);
        self.errors.push(node);
        Ok(node)
    }

    /// `parse`: the script, or `None` when the parse needed more frames than the reference
    /// has; the tree then holds the failure.
    pub fn parse(mut self) -> Option<NodeId> {
        let result = self.framed(|p| {
            let (body, comments) = p.parse_statement_list(&[])?;
            let errors = p.errors.clone();
            let script = p.node(Au3::Script { body, errors }, 0)?;
            p.tree.node_mut(script).trailing_comments.extend(comments);
            Ok(script)
        });
        match result {
            Ok(script) => Some(script),
            Err(_) => {
                self.tree.fail(Failure::Recursion);
                None
            }
        }
    }

    /// `parse_expression`: one expression spanning the whole input, or `None` when the input
    /// holds anything else. The reference answers `None` for every exception, the
    /// `RecursionError` among them, so a failure this parse notes on the tree is taken back.
    pub fn parse_expression(mut self) -> Option<NodeId> {
        if self.tree.failed() {
            return None;
        }
        let result = self.framed(|p| {
            let expression = p.parse_expr()?;
            while p.at(&[Tk::Newline]) {
                p.advance();
            }
            if !p.at(&[Tk::Eof]) || !p.errors.is_empty() {
                return Ok(None);
            }
            Ok(Some(expression))
        });
        match result {
            Ok(expression) => expression,
            Err(_) => {
                self.tree.take_failure();
                None
            }
        }
    }

    fn parse_statement_list(&mut self, stop: &[Tk]) -> P<(Vec<NodeId>, Vec<String>)> {
        self.framed(|p| {
            let mut body: Vec<NodeId> = Vec::new();
            loop {
                while p.at(&[Tk::Newline]) {
                    p.advance();
                }
                if p.at(&[Tk::Eof]) || p.at(stop) {
                    break;
                }
                let comments = p.trivia.remove(&p.index);
                let start = p.current().offset;
                let mark = p.index;
                let recorded = p.errors.len();
                let parsed = match p.parse_statement() {
                    Ok(statement) => Some(statement),
                    Err(Abort::Recursion) => return Err(Abort::Recursion),
                    Err(Abort::Parse) => None,
                };
                let statement = match parsed {
                    Some(statement) if !p.statement_is_abandoned(statement, mark, recorded) => statement,
                    _ => {
                        p.errors.truncate(recorded);
                        let error = p.recover_statement(start, mark)?;
                        if let Some(comments) = comments {
                            p.tree.node_mut(error).leading_comments.splice(0..0, comments);
                        }
                        body.push(error);
                        continue;
                    }
                };
                p.terminate_statement(statement)?;
                if let Some(comments) = comments {
                    p.tree.node_mut(statement).leading_comments.splice(0..0, comments);
                }
                body.push(statement);
            }
            let mut trailing = p.trivia.remove(&p.index).unwrap_or_default();
            if !trailing.is_empty() {
                if let Some(last) = body.last() {
                    p.tree.node_mut(*last).trailing_comments.append(&mut trailing);
                }
            }
            Ok((body, trailing))
        })
    }

    /// `_statement_is_abandoned`.
    fn statement_is_abandoned(&self, statement: NodeId, mark: usize, recorded: usize) -> bool {
        match self.tree.kind(statement) {
            Au3::ErrorNode { .. }
            | Au3::DoUntilStatement { .. }
            | Au3::ForInStatement { .. }
            | Au3::ForStatement { .. }
            | Au3::FunctionDeclaration { .. }
            | Au3::SelectStatement { .. }
            | Au3::SwitchStatement { .. }
            | Au3::WhileStatement { .. }
            | Au3::WithStatement { .. } => return false,
            Au3::IfStatement { body, .. } if body.is_empty() => return false,
            _ => {}
        }
        if self.errors.len() == recorded && self.at(&[Tk::Newline, Tk::Eof]) {
            return false;
        }
        if self.tokens[mark..self.index].iter().any(|token| token.kind == Tk::Newline) {
            return false;
        }
        let mut index = mark;
        let mut previous: Option<Tk> = None;
        loop {
            let kind = self.tokens[index].kind;
            if kind == Tk::Newline || kind == Tk::Eof {
                return true;
            }
            if STRAY_TERMINATORS.contains(&kind) && previous != Some(Tk::Dot) {
                return false;
            }
            previous = Some(kind);
            index += 1;
        }
    }

    fn terminate_statement(&mut self, statement: NodeId) -> P<()> {
        if self.at(&[Tk::Newline]) {
            let index = self.index;
            self.advance();
            if let Some(trailing) = self.trailing.remove(&index) {
                self.tree.node_mut(statement).trailing_comments.extend(trailing);
            }
        } else if !self.at(&[Tk::Eof]) {
            let token = self.current().clone();
            self.error(&token, "expected end of statement".into())?;
        }
        Ok(())
    }

    fn recover_statement(&mut self, start: usize, mark: usize) -> P<NodeId> {
        self.index = mark;
        while !self.at(&[Tk::Newline, Tk::Eof]) {
            self.advance();
        }
        // The reference reads the token before the cursor, the last token of the list where the
        // cursor did not move from the start of it.
        let last = if self.index == 0 { &self.tokens[self.tokens.len() - 1] } else { &self.tokens[self.index - 1] };
        let end = last.offset + pystr::len(&last.value);
        let trailing = if self.at(&[Tk::Newline]) {
            let index = self.index;
            self.advance();
            self.trailing.remove(&index)
        } else {
            None
        };
        let text: String = if start <= end { self.source[start.min(self.source.len())..end.min(self.source.len())].iter().collect() } else { String::new() };
        if !self.tree.probe(1 + LEAF_FRAMES) {
            return Err(Abort::Recursion);
        }
        let node = self.tree.add_at(Au3::ErrorNode { text, message: "statement could not be parsed".into() }, start as i64);
        if let Some(trailing) = trailing {
            self.tree.node_mut(node).trailing_comments.extend(trailing);
        }
        self.errors.push(node);
        Ok(node)
    }

    fn parse_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let kind = p.kind();
            if kind == Tk::Directive {
                return p.parse_directive();
            }
            if STRAY_TERMINATORS.contains(&kind) {
                let token = p.advance();
                let message = format!("unexpected {}", token.value);
                return p.error(&token, message);
            }
            match kind {
                Tk::If => p.parse_if(),
                Tk::While => p.parse_while(),
                Tk::Do => p.parse_do_until(),
                Tk::For => p.parse_for(),
                Tk::Select => p.parse_select(),
                Tk::Switch => p.parse_switch(),
                Tk::With => p.parse_with(),
                Tk::Dim | Tk::Local | Tk::Global | Tk::Const | Tk::Static | Tk::Enum => p.parse_declaration(),
                Tk::ReDim => p.parse_redim(),
                Tk::Func => p.parse_function(false),
                Tk::Volatile if p.peek(1).kind == Tk::Func => p.parse_function(true),
                Tk::Return => p.parse_jump(|value| Au3::ReturnStatement { value }),
                Tk::Exit => p.parse_jump(|code| Au3::ExitStatement { code }),
                Tk::ExitLoop => p.parse_jump(|level| Au3::ExitLoopStatement { level }),
                Tk::ContinueLoop => p.parse_jump(|level| Au3::ContinueLoopStatement { level }),
                Tk::ContinueCase => {
                    let token = p.advance();
                    p.node(Au3::ContinueCaseStatement {}, token.offset)
                }
                _ => p.parse_expression_statement(),
            }
        })
    }

    fn parse_directive(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let token = p.advance();
            let text: Vec<char> = token.value.chars().collect();
            if is_include_once(&text) {
                return p.node(Au3::IncludeOnce {}, token.offset);
            }
            if let Some((library, path)) = include_path(&text) {
                return p.node(Au3::Include { library, path }, token.offset);
            }
            p.node(Au3::Directive { text: token.value }, token.offset)
        })
    }

    fn parse_if(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current().offset;
            p.expect(Tk::If)?;
            let test = p.parse_expr()?;
            p.expect(Tk::Then)?;
            if p.at(&[Tk::Newline, Tk::Eof]) {
                let mut comments = p.expect_eol()?;
                let (body, mut orphaned) = p.parse_statement_list(&[Tk::ElseIf, Tk::Else, Tk::EndIf])?;
                let mut elseifs = Vec::new();
                while p.at(&[Tk::ElseIf]) {
                    elseifs.push(p.parse_elseif()?);
                }
                let mut else_body = Vec::new();
                let mut has_else = false;
                if p.eat(Tk::Else) {
                    comments.extend(p.expect_eol()?);
                    let (statements, else_orphaned) = p.parse_statement_list(&[Tk::EndIf])?;
                    else_body = statements;
                    has_else = true;
                    orphaned.extend(else_orphaned);
                }
                p.expect(Tk::EndIf)?;
                let node = p.node(Au3::IfStatement { test: Some(test), body, elseifs, else_body, has_else }, offset)?;
                let target = &mut p.tree.node_mut(node).trailing_comments;
                target.extend(comments);
                target.extend(orphaned);
                return Ok(node);
            }
            let statement = p.parse_inline_statement()?;
            p.node(Au3::IfStatement { test: Some(test), body: vec![statement], elseifs: Vec::new(), else_body: Vec::new(), has_else: false }, offset)
        })
    }

    fn parse_elseif(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current().offset;
            p.expect(Tk::ElseIf)?;
            let test = p.parse_expr()?;
            p.expect(Tk::Then)?;
            let comments = p.expect_eol()?;
            let (body, orphaned) = p.parse_statement_list(&[Tk::ElseIf, Tk::Else, Tk::EndIf])?;
            let node = p.node(Au3::ElseIf { test: Some(test), body }, offset)?;
            p.attach(node, comments, orphaned);
            Ok(node)
        })
    }

    fn attach(&mut self, node: NodeId, comments: Vec<String>, orphaned: Vec<String>) {
        let target = &mut self.tree.node_mut(node).trailing_comments;
        target.extend(comments);
        target.extend(orphaned);
    }

    fn parse_inline_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            if p.at(BLOCK_OPENERS) {
                return Err(Abort::Parse);
            }
            p.parse_statement()
        })
    }

    fn parse_while(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current().offset;
            p.expect(Tk::While)?;
            let test = p.parse_expr()?;
            let comments = p.expect_eol()?;
            let (body, orphaned) = p.parse_statement_list(&[Tk::Wend])?;
            p.expect(Tk::Wend)?;
            let node = p.node(Au3::WhileStatement { test: Some(test), body }, offset)?;
            p.attach(node, comments, orphaned);
            Ok(node)
        })
    }

    fn parse_do_until(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current().offset;
            p.expect(Tk::Do)?;
            let comments = p.expect_eol()?;
            let (body, orphaned) = p.parse_statement_list(&[Tk::Until])?;
            p.expect(Tk::Until)?;
            let test = p.parse_expr()?;
            let node = p.node(Au3::DoUntilStatement { body, test: Some(test) }, offset)?;
            p.attach(node, comments, orphaned);
            Ok(node)
        })
    }

    fn parse_for(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current().offset;
            p.expect(Tk::For)?;
            let variable = p.parse_variable()?;
            if p.eat(Tk::In) {
                let iterable = p.parse_expr()?;
                let comments = p.expect_eol()?;
                let (body, orphaned) = p.parse_statement_list(&[Tk::Next])?;
                p.expect(Tk::Next)?;
                let node = p.node(Au3::ForInStatement { variable: Some(variable), iterable: Some(iterable), body }, offset)?;
                p.attach(node, comments, orphaned);
                return Ok(node);
            }
            p.expect(Tk::AssignOrEq)?;
            let start = p.parse_expr()?;
            p.expect(Tk::To)?;
            let limit = p.parse_expr()?;
            let mut step = None;
            if p.eat(Tk::Step) {
                step = Some(p.parse_expr()?);
            }
            let comments = p.expect_eol()?;
            let (body, orphaned) = p.parse_statement_list(&[Tk::Next])?;
            p.expect(Tk::Next)?;
            let node = p.node(Au3::ForStatement { variable: Some(variable), start: Some(start), limit: Some(limit), step, body }, offset)?;
            p.attach(node, comments, orphaned);
            Ok(node)
        })
    }

    fn parse_select(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current().offset;
            p.expect(Tk::Select)?;
            let mut comments = p.expect_eol()?;
            let mut pending = p.trivia.remove(&p.index).unwrap_or_default();
            let mut cases = Vec::new();
            if p.at(&[Tk::Case]) {
                let first = p.parse_select_case()?;
                p.tree.node_mut(first).leading_comments.extend(pending.iter().cloned());
                cases.push(first);
                while p.at(&[Tk::Case]) {
                    cases.push(p.parse_select_case()?);
                }
            }
            p.expect(Tk::EndSelect)?;
            if cases.is_empty() {
                pending.extend(comments);
                comments = pending;
            }
            let node = p.node(Au3::SelectStatement { cases }, offset)?;
            p.tree.node_mut(node).trailing_comments.extend(comments);
            Ok(node)
        })
    }

    fn parse_select_case(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current().offset;
            p.expect(Tk::Case)?;
            let mut test = None;
            if !p.eat(Tk::Else) {
                test = Some(p.parse_expr()?);
            }
            let comments = p.expect_eol()?;
            let (body, orphaned) = p.parse_statement_list(&[Tk::Case, Tk::EndSelect])?;
            let node = p.node(Au3::SelectCase { test, body }, offset)?;
            p.attach(node, comments, orphaned);
            Ok(node)
        })
    }

    fn parse_switch(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current().offset;
            p.expect(Tk::Switch)?;
            let discriminant = p.parse_expr()?;
            let mut comments = p.expect_eol()?;
            let mut pending = p.trivia.remove(&p.index).unwrap_or_default();
            let mut cases = Vec::new();
            if p.at(&[Tk::Case]) {
                let first = p.parse_switch_case()?;
                p.tree.node_mut(first).leading_comments.extend(pending.iter().cloned());
                cases.push(first);
                while p.at(&[Tk::Case]) {
                    cases.push(p.parse_switch_case()?);
                }
            }
            p.expect(Tk::EndSwitch)?;
            if cases.is_empty() {
                pending.extend(comments);
                comments = pending;
            }
            let node = p.node(Au3::SwitchStatement { discriminant: Some(discriminant), cases }, offset)?;
            p.tree.node_mut(node).trailing_comments.extend(comments);
            Ok(node)
        })
    }

    fn parse_switch_case(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current().offset;
            p.expect(Tk::Case)?;
            let mut values = Vec::new();
            let mut has_values = false;
            if !p.eat(Tk::Else) {
                has_values = true;
                values.push(p.parse_switch_value()?);
                while p.eat(Tk::Comma) {
                    values.push(p.parse_switch_value()?);
                }
            }
            let comments = p.expect_eol()?;
            let (body, orphaned) = p.parse_statement_list(&[Tk::Case, Tk::EndSwitch])?;
            let node = p.node(Au3::SwitchCase { values, has_values, body }, offset)?;
            p.attach(node, comments, orphaned);
            Ok(node)
        })
    }

    fn parse_switch_value(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let start = p.parse_expr()?;
            if p.eat(Tk::To) {
                let end = p.parse_expr()?;
                let offset = p.tree.offset(start).max(0) as usize;
                return p.node(Au3::CaseRange { start: Some(start), end: Some(end) }, offset);
            }
            Ok(start)
        })
    }

    fn parse_with(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current().offset;
            p.expect(Tk::With)?;
            let object = p.parse_expr()?;
            let comments = p.expect_eol()?;
            p.with_depth += 1;
            let list = p.parse_statement_list(&[Tk::EndWith]);
            p.with_depth -= 1;
            let (body, orphaned) = list?;
            p.expect(Tk::EndWith)?;
            let node = p.node(Au3::WithStatement { object: Some(object), body }, offset)?;
            p.attach(node, comments, orphaned);
            Ok(node)
        })
    }

    fn parse_declaration(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current().offset;
            let mut scope = None;
            let mut is_const = false;
            let mut is_static = false;
            while p.at(&[Tk::Dim, Tk::Local, Tk::Global, Tk::Const, Tk::Static]) {
                match p.advance().kind {
                    Tk::Dim => scope = Some(ScopeKind::Dim),
                    Tk::Local => scope = Some(ScopeKind::Local),
                    Tk::Global => scope = Some(ScopeKind::Global),
                    Tk::Const => is_const = true,
                    _ => is_static = true,
                }
            }
            if p.at(&[Tk::Enum]) {
                return p.parse_enum(offset, scope, is_const);
            }
            if !p.at(&[Tk::Variable]) {
                return Err(Abort::Parse);
            }
            let mut declarations = vec![p.parse_declarator()?];
            while p.eat(Tk::Comma) {
                declarations.push(p.parse_declarator()?);
            }
            p.node(Au3::VariableDeclaration { declarations, scope, is_const, is_static }, offset)
        })
    }

    fn parse_declarator(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let variable = p.parse_variable()?;
            let mut dimensions: Vec<Option<NodeId>> = Vec::new();
            while p.eat(Tk::LBracket) {
                let mut dimension = None;
                if !p.at(&[Tk::RBracket]) {
                    dimension = Some(p.parse_expr()?);
                }
                p.expect(Tk::RBracket)?;
                dimensions.push(dimension);
            }
            let mut initializer = None;
            if p.at(&[Tk::AssignOrEq]) {
                p.advance();
                initializer = Some(p.parse_expr()?);
            }
            let offset = p.tree.offset(variable).max(0) as usize;
            p.node(Au3::VariableDeclarator { variable: Some(variable), dimensions, initializer }, offset)
        })
    }

    fn parse_enum(&mut self, offset: usize, scope: Option<ScopeKind>, is_const: bool) -> P<NodeId> {
        self.framed(|p| {
            p.expect(Tk::Enum)?;
            let mut step_operator = "+";
            let mut step_value = BigInt::one();
            if p.eat(Tk::Step) {
                if p.at(&[Tk::Plus, Tk::Minus, Tk::Star]) {
                    step_operator = p.advance().kind.value();
                }
                let token = p.expect(Tk::Integer)?;
                // `int(token.value)`: a hexadecimal literal and the text of any other token
                // raise there.
                step_value = pynum::int_from_digits(&token.value).map_err(|_| Abort::Parse)?;
            }
            if !p.at(&[Tk::Variable]) {
                return Err(Abort::Parse);
            }
            let mut declarations = vec![p.parse_enum_declarator()?];
            while p.eat(Tk::Comma) {
                declarations.push(p.parse_enum_declarator()?);
            }
            p.node(Au3::EnumDeclaration { declarations, scope, is_const, step_operator, step_value }, offset)
        })
    }

    fn parse_enum_declarator(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let variable = p.parse_variable()?;
            let mut initializer = None;
            if p.at(&[Tk::AssignOrEq]) {
                p.advance();
                initializer = Some(p.parse_expr()?);
            }
            let offset = p.tree.offset(variable).max(0) as usize;
            p.node(Au3::EnumDeclarator { variable: Some(variable), initializer }, offset)
        })
    }

    fn parse_redim(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current().offset;
            p.expect(Tk::ReDim)?;
            let mut targets = vec![p.parse_redim_target()?];
            while p.eat(Tk::Comma) {
                targets.push(p.parse_redim_target()?);
            }
            p.node(Au3::ReDimStatement { targets }, offset)
        })
    }

    fn parse_redim_target(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let variable = p.parse_variable()?;
            let mut dimensions = vec![p.parse_redim_dimension()?];
            while p.at(&[Tk::LBracket]) {
                dimensions.push(p.parse_redim_dimension()?);
            }
            let offset = p.tree.offset(variable).max(0) as usize;
            p.node(Au3::ReDimTarget { variable: Some(variable), dimensions }, offset)
        })
    }

    fn parse_redim_dimension(&mut self) -> P<NodeId> {
        self.framed(|p| {
            p.expect(Tk::LBracket)?;
            if p.at(&[Tk::RBracket]) {
                return Err(Abort::Parse);
            }
            let dimension = p.parse_expr()?;
            p.expect(Tk::RBracket)?;
            Ok(dimension)
        })
    }

    fn parse_function(&mut self, is_volatile: bool) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current().offset;
            if p.at(&[Tk::Volatile]) {
                p.advance();
            }
            p.expect(Tk::Func)?;
            let name = p.parse_identifier()?;
            p.expect(Tk::LParen)?;
            let mut params = Vec::new();
            if !p.at(&[Tk::RParen]) {
                params.push(p.parse_parameter()?);
                while p.eat(Tk::Comma) {
                    params.push(p.parse_parameter()?);
                }
            }
            p.expect(Tk::RParen)?;
            let comments = p.expect_eol()?;
            let (body, orphaned) = p.parse_statement_list(&[Tk::EndFunc])?;
            p.expect(Tk::EndFunc)?;
            let node = p.node(Au3::FunctionDeclaration { name: Some(name), params, body, is_volatile }, offset)?;
            p.attach(node, comments, orphaned);
            Ok(node)
        })
    }

    fn parse_parameter(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current().offset;
            let mut by_ref = false;
            let mut is_const = false;
            while p.at(&[Tk::Const, Tk::ByRef]) {
                if p.advance().kind == Tk::Const {
                    is_const = true;
                } else {
                    by_ref = true;
                }
            }
            let variable = p.parse_variable()?;
            let mut default = None;
            if p.at(&[Tk::AssignOrEq]) {
                p.advance();
                default = Some(p.parse_expr()?);
            }
            p.node(Au3::Parameter { variable: Some(variable), by_ref, is_const, default }, offset)
        })
    }

    /// `_parse_return`, `_parse_exit`, `_parse_exit_loop` and `_parse_continue_loop`.
    fn parse_jump(&mut self, make: fn(Option<NodeId>) -> Au3) -> P<NodeId> {
        self.framed(|p| {
            let token = p.advance();
            let mut operand = None;
            if !is_boundary(p.kind()) {
                operand = Some(p.parse_expr()?);
            }
            p.node(make(operand), token.offset)
        })
    }

    fn parse_expression_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current().offset;
            if p.at(&[Tk::Not, Tk::Plus, Tk::Minus]) {
                let expression = p.parse_expr()?;
                return p.node(Au3::ExpressionStatement { expression: Some(expression) }, offset);
            }
            let left = p.parse_postfix()?;
            if let Some(operator) = assign_operator(p.kind()) {
                if p.is_lvalue(left) {
                    p.advance();
                    let value = p.parse_expr()?;
                    let at = p.tree.offset(left).max(0) as usize;
                    let assignment = p.node(Au3::Assignment { target: Some(left), operator, value: Some(value) }, at)?;
                    return p.node(Au3::ExpressionStatement { expression: Some(assignment) }, offset);
                }
            }
            let expression = p.parse_binary_from(left, EXPRESSION_PRECEDENCE)?;
            p.node(Au3::ExpressionStatement { expression: Some(expression) }, offset)
        })
    }

    fn is_lvalue(&self, node: NodeId) -> bool {
        match self.tree.kind(node) {
            Au3::Variable { .. } | Au3::WithMember { .. } => true,
            Au3::ArrayAccess { array, .. } => array.is_some_and(|a| self.is_lvalue(a)),
            Au3::MemberAccess { object, .. } => object.is_some_and(|o| self.is_lvalue(o)),
            _ => false,
        }
    }

    /// `_parse_expression`.
    fn parse_expr(&mut self) -> P<NodeId> {
        self.framed(|p| p.parse_binary(EXPRESSION_PRECEDENCE))
    }

    fn parse_binary(&mut self, min_prec: i32) -> P<NodeId> {
        self.framed(|p| {
            let left = p.parse_unary()?;
            p.parse_binary_from(left, min_prec)
        })
    }

    fn parse_binary_from(&mut self, left: NodeId, min_prec: i32) -> P<NodeId> {
        self.framed(|p| {
            let mut left = left;
            loop {
                let kind = p.kind();
                if kind == Tk::Question && TERNARY_PRECEDENCE >= min_prec {
                    p.advance();
                    let consequent = p.parse_ternary_operand()?;
                    p.expect(Tk::Colon)?;
                    let alternate = p.parse_ternary_operand()?;
                    let offset = p.tree.offset(left).max(0) as usize;
                    left = p.node(Au3::Ternary { condition: Some(left), consequent: Some(consequent), alternate: Some(alternate) }, offset)?;
                    continue;
                }
                let precedence = match climb_precedence(kind) {
                    Some(precedence) if precedence >= min_prec => precedence,
                    _ => break,
                };
                p.advance();
                let right = p.parse_binary(precedence + 1)?;
                let offset = p.tree.offset(left).max(0) as usize;
                left = p.node(Au3::BinaryExpression { operator: binary_operator(kind), left: Some(left), right: Some(right) }, offset)?;
            }
            Ok(left)
        })
    }

    fn parse_ternary_operand(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let mut operand = p.parse_binary(TERNARY_OPERAND_PRECEDENCE)?;
            if p.at(&[Tk::Question]) {
                p.advance();
                let consequent = p.parse_ternary_operand()?;
                p.expect(Tk::Colon)?;
                let alternate = p.parse_ternary_operand()?;
                let offset = p.tree.offset(operand).max(0) as usize;
                operand = p.node(Au3::Ternary { condition: Some(operand), consequent: Some(consequent), alternate: Some(alternate) }, offset)?;
            }
            Ok(operand)
        })
    }

    fn parse_unary(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current().offset;
            let kind = p.kind();
            if kind == Tk::Not {
                p.advance();
                let operand = p.parse_unary()?;
                return p.node(Au3::UnaryExpression { operator: "not", operand: Some(operand) }, offset);
            }
            if kind == Tk::Plus || kind == Tk::Minus {
                p.advance();
                let operand = p.parse_unary()?;
                return p.node(Au3::UnaryExpression { operator: kind.value(), operand: Some(operand) }, offset);
            }
            p.parse_postfix()
        })
    }

    fn parse_postfix(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let mut expression = p.parse_primary()?;
            loop {
                let offset = p.tree.offset(expression).max(0) as usize;
                match p.kind() {
                    Tk::Dot => {
                        p.advance();
                        let (member, raw) = p.parse_member_name()?;
                        expression = p.node(Au3::MemberAccess { object: Some(expression), member, raw }, offset)?;
                    }
                    Tk::LBracket => {
                        p.advance();
                        let mut index = None;
                        if !p.at(&[Tk::RBracket]) {
                            index = Some(p.parse_expr()?);
                        }
                        p.expect(Tk::RBracket)?;
                        expression = p.node(Au3::ArrayAccess { array: Some(expression), index }, offset)?;
                    }
                    Tk::LParen => {
                        let arguments = p.parse_arguments()?;
                        expression = p.node(Au3::Call { callee: Some(expression), arguments }, offset)?;
                    }
                    _ => break,
                }
            }
            Ok(expression)
        })
    }

    fn parse_arguments(&mut self) -> P<Vec<NodeId>> {
        self.framed(|p| {
            p.expect(Tk::LParen)?;
            let mut arguments = Vec::new();
            if !p.at(&[Tk::RParen]) {
                arguments.push(p.parse_expr()?);
                while p.eat(Tk::Comma) {
                    arguments.push(p.parse_expr()?);
                }
            }
            p.expect(Tk::RParen)?;
            Ok(arguments)
        })
    }

    fn parse_member_name(&mut self) -> P<(String, String)> {
        self.framed(|p| {
            let kind = p.kind();
            if kind != Tk::Identifier && !kind.is_keyword() {
                return Err(Abort::Parse);
            }
            let token = p.advance();
            Ok((pystr::lower(&token.value), token.value))
        })
    }

    fn parse_primary(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let token = p.current().clone();
            let offset = token.offset;
            match token.kind {
                Tk::Integer => {
                    p.advance();
                    let value = parse_int_value(&token.value).ok_or(Abort::Parse)?;
                    p.node(Au3::IntLiteral { value, raw: token.value }, offset)
                }
                Tk::Float => {
                    p.advance();
                    let value = parse_float_value(&token.value).ok_or(Abort::Parse)?;
                    p.node(Au3::FloatLiteral { value, raw: token.value }, offset)
                }
                Tk::String => {
                    p.advance();
                    p.node(Au3::StringLiteral { value: decode_au3_string(&token.value), raw: token.value }, offset)
                }
                Tk::True | Tk::False => {
                    p.advance();
                    p.node(Au3::BooleanLiteral { value: token.kind == Tk::True }, offset)
                }
                Tk::Null => {
                    p.advance();
                    p.node(Au3::NullLiteral {}, offset)
                }
                Tk::Default => {
                    p.advance();
                    p.node(Au3::DefaultLiteral {}, offset)
                }
                Tk::Variable => {
                    p.advance();
                    p.node(Au3::Variable { name: pystr::lower(pystr::slice(&token.value, 1, usize::MAX)), raw: token.value }, offset)
                }
                Tk::Macro => {
                    p.advance();
                    p.node(Au3::Macro { name: pystr::lower(pystr::slice(&token.value, 1, usize::MAX)), raw: token.value }, offset)
                }
                Tk::Identifier => {
                    p.advance();
                    p.node(Au3::Identifier { name: pystr::lower(&token.value), raw: token.value }, offset)
                }
                Tk::LParen => {
                    p.advance();
                    let inner = p.parse_expr()?;
                    p.expect(Tk::RParen)?;
                    p.node(Au3::ParenExpression { expression: Some(inner) }, offset)
                }
                Tk::LBracket => p.parse_array_literal(),
                Tk::Dot if p.with_depth > 0 => {
                    p.advance();
                    let (member, raw) = p.parse_member_name()?;
                    p.node(Au3::WithMember { member, raw }, offset)
                }
                _ => Err(Abort::Parse),
            }
        })
    }

    fn parse_array_literal(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current().offset;
            p.expect(Tk::LBracket)?;
            let mut elements = Vec::new();
            if !p.at(&[Tk::RBracket]) {
                elements.push(p.parse_expr()?);
                while p.eat(Tk::Comma) {
                    elements.push(p.parse_expr()?);
                }
            }
            p.expect(Tk::RBracket)?;
            p.node(Au3::ArrayLiteral { elements }, offset)
        })
    }

    fn parse_variable(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let token = p.current().clone();
            if token.kind != Tk::Variable {
                return Err(Abort::Parse);
            }
            p.advance();
            p.node(Au3::Variable { name: pystr::lower(pystr::slice(&token.value, 1, usize::MAX)), raw: token.value }, token.offset)
        })
    }

    fn parse_identifier(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let token = p.current().clone();
            if token.kind != Tk::Identifier {
                return Err(Abort::Parse);
            }
            p.advance();
            p.node(Au3::Identifier { name: pystr::lower(&token.value), raw: token.value }, token.offset)
        })
    }

    /// `_expect_eol`: consumes the end of a header line and returns whatever comment trailed
    /// it.
    fn expect_eol(&mut self) -> P<Vec<String>> {
        if self.at(&[Tk::Newline]) {
            let index = self.index;
            self.advance();
            return Ok(self.trailing.remove(&index).unwrap_or_default());
        }
        if !self.at(&[Tk::Eof]) {
            let token = self.current().clone();
            self.error(&token, "expected end of line".into())?;
        }
        Ok(Vec::new())
    }
}
