//! The JavaScript parser: a port of `refinery.lib.scripts.js.parser`.
//!
//! The parser mirrors the reference method by method, because its error recovery is observable:
//! a statement, class element, list item or template hole it cannot read is kept as a
//! [`Js::ErrorNode`] holding the source text. `JsParseError` is [`ParseError::Refused`]; it is
//! caught exactly where the reference catches it, and one that escapes [`JsParser::parse`] fails
//! the parse as it fails the reference.
//!
//! The reference bounds the descent with its own budget (`_NESTING_LIMIT`), which refuses a level
//! long before the interpreter's recursion limit is reached, so the parser counts no interpreter
//! frames: measured against the reference, no nesting reaches its limit while parsing
//! (`temp/js/gen/maxdepth.py`).

use super::lexer::{decode_js_string_body, decode_js_template_body, identifier_string_value, JsLexer, LexerState};
use super::model::{
    arrow_body_context, class_element_context, function_context, AwaitReading, CodeContext, Js, JsTree, MethodKind, PropertyKind, VarKind,
    SCRIPT_CONTEXT,
};
use super::numbers::number_of_numeral;
use super::strict::{mark_directives, names_module_syntax};
use super::token::{is_reserved_word_name, Tk, Token};
use super::utf16::is_well_formed;
use crate::error::Error;
use crate::scripts::base::NodeId;

const PREC_EXPONENTIATION: u32 = 15;

fn binary_prec(kind: Tk) -> Option<(u32, bool)> {
    Some(match kind {
        Tk::Qq => (4, true),
        Tk::Or => (5, true),
        Tk::And => (6, true),
        Tk::Pipe => (7, false),
        Tk::Caret => (8, false),
        Tk::Amp => (9, false),
        Tk::Eq2 | Tk::BangEq | Tk::Eq3 | Tk::BangEq2 => (10, false),
        Tk::Lt | Tk::Gt | Tk::LtEq | Tk::GtEq | Tk::Instanceof | Tk::In => (11, false),
        Tk::Lt2 | Tk::Gt2 | Tk::Gt3 => (12, false),
        Tk::Plus | Tk::Minus => (13, false),
        Tk::Star | Tk::Slash | Tk::Percent => (14, false),
        Tk::Star2 => (PREC_EXPONENTIATION, false),
        _ => return None,
    })
}

/// Why reading stopped: `JsParseError` (with `JsMissingSemicolon` as a flag), or an exception of
/// another kind, which nothing in the parser catches.
#[derive(Clone, Debug)]
pub enum ParseError {
    Refused { message: String, offset: usize, missing_semicolon: bool },
    Fatal(Error),
}

impl ParseError {
    fn refused(message: impl Into<String>, offset: usize) -> ParseError {
        ParseError::Refused { message: message.into(), offset, missing_semicolon: false }
    }

    fn message(&self) -> String {
        match self {
            ParseError::Refused { message, .. } => message.clone(),
            ParseError::Fatal(error) => error.to_string(),
        }
    }

    fn is_refusal(&self) -> bool {
        matches!(self, ParseError::Refused { .. })
    }

    fn is_missing_semicolon(&self) -> bool {
        matches!(self, ParseError::Refused { missing_semicolon: true, .. })
    }

    /// The error the unit reports.
    pub fn into_error(self) -> Error {
        match self {
            ParseError::Refused { message, .. } => Error::Value(message),
            ParseError::Fatal(error) => error,
        }
    }
}

type P<T> = Result<T, ParseError>;

/// A set of token kinds.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct TkSet(u128);

impl TkSet {
    pub const EMPTY: TkSet = TkSet(0);

    pub fn of(kinds: &[Tk]) -> TkSet {
        let mut set = TkSet(0);
        for k in kinds {
            set.0 |= 1u128 << (*k as u32);
        }
        set
    }

    pub fn contains(self, kind: Tk) -> bool {
        self.0 & (1u128 << (kind as u32)) != 0
    }

    pub fn union(self, other: TkSet) -> TkSet {
        TkSet(self.0 | other.0)
    }

    pub fn without(self, other: TkSet) -> TkSet {
        TkSet(self.0 & !other.0)
    }
}

fn closer_opener(kind: Tk) -> Option<Tk> {
    match kind {
        Tk::RParen => Some(Tk::LParen),
        Tk::RBracket => Some(Tk::LBracket),
        Tk::RBrace => Some(Tk::LBrace),
        _ => None,
    }
}

fn is_opener(kind: Tk) -> bool {
    matches!(kind, Tk::LParen | Tk::LBracket | Tk::LBrace)
}

fn division_follows(kind: Tk) -> bool {
    matches!(
        kind,
        Tk::Identifier
            | Tk::PrivateIdentifier
            | Tk::Integer
            | Tk::Float
            | Tk::BigInt
            | Tk::StringSingle
            | Tk::StringDouble
            | Tk::RegExp
            | Tk::TemplateFull
            | Tk::TemplateTail
            | Tk::RParen
            | Tk::RBracket
            | Tk::RBrace
            | Tk::This
            | Tk::Super
            | Tk::Null
            | Tk::True
            | Tk::False
            | Tk::Inc
            | Tk::Dec
    )
}

const NESTING_LIMIT: usize = 600;
const STATEMENT_COST: usize = 3;
const PATTERN_COST: usize = 3;
const EXPRESSION_COST: usize = 1;

/// `_Boundary`: where the text of a list item the parser could not read ends.
#[derive(Clone, Copy, Debug)]
struct Boundary {
    stops: TkSet,
    clause_stops: TkSet,
    consumes: TkSet,
    line_bound: bool,
    continued: Option<TkSet>,
}

impl Boundary {
    const fn new() -> Boundary {
        Boundary { stops: TkSet::EMPTY, clause_stops: TkSet::EMPTY, consumes: TkSet::EMPTY, line_bound: false, continued: None }
    }
}

fn semicolon_set() -> TkSet {
    TkSet::of(&[Tk::Semicolon])
}

fn class_element_boundary() -> Boundary {
    Boundary { consumes: semicolon_set(), line_bound: true, continued: Some(TkSet::EMPTY), ..Boundary::new() }
}

fn switch_clause_boundary() -> Boundary {
    Boundary { stops: TkSet::of(&[Tk::Case, Tk::Default]), ..Boundary::new() }
}

fn comma_item_boundary() -> Boundary {
    Boundary { stops: TkSet::of(&[Tk::Comma]), ..Boundary::new() }
}

fn template_hole_boundary() -> Boundary {
    Boundary { stops: TkSet::of(&[Tk::TemplateMiddle, Tk::TemplateTail]), ..Boundary::new() }
}

/// `_BLOCK_STATEMENTS`.
fn block_statement_continuations(kind: Tk) -> Option<TkSet> {
    Some(match kind {
        Tk::If => TkSet::of(&[Tk::Else]),
        Tk::Try => TkSet::of(&[Tk::Catch, Tk::Finally]),
        Tk::Do => TkSet::of(&[Tk::While]),
        Tk::For | Tk::While | Tk::With | Tk::Switch | Tk::Function | Tk::Class | Tk::At | Tk::Export => TkSet::EMPTY,
        _ => return None,
    })
}

fn names_the_constructor(tree: &JsTree, key: NodeId, computed: bool) -> bool {
    if computed {
        return false;
    }
    match tree.kind(key) {
        Js::Identifier { name, .. } => name == "constructor",
        Js::StringLiteral { value, .. } => value.as_deref() == Some("constructor"),
        _ => false,
    }
}

fn var_kind(kind: Tk) -> VarKind {
    match kind {
        Tk::Let => VarKind::Let,
        Tk::Const => VarKind::Const,
        _ => VarKind::Var,
    }
}

type Reader<'r, 't> = &'r mut dyn FnMut(&mut JsParser<'t>) -> P<NodeId>;

/// `JsParser`.
pub struct JsParser<'t> {
    lexer: JsLexer,
    source_len: usize,
    current: Token,
    preceded_by_newline: bool,
    ahead: Option<Token>,
    ahead_newline: bool,
    ahead_state: Option<(LexerState, usize)>,
    no_in: bool,
    context: CodeContext,
    pending_comments: Vec<Token>,
    brackets: Vec<Tk>,
    recovered: bool,
    prev: Token,
    hashbang: Option<String>,
    depth: usize,
    truncated: bool,
    clause_stops: TkSet,
    pub tree: &'t mut JsTree,
}

/// Parses `source` into a new tree: the tree and its `JsScript`.
pub fn parse(source: &str) -> Result<(JsTree, NodeId), ParseError> {
    let mut tree = JsTree::new();
    let script = JsParser::new(source, &mut tree).parse()?;
    Ok((tree, script))
}

impl<'t> JsParser<'t> {
    pub fn new(source: &str, tree: &'t mut JsTree) -> JsParser<'t> {
        let lexer = JsLexer::new(source);
        let source_len = lexer.source.len();
        let eof = Token::new(Tk::Eof, "", 0);
        let mut parser = JsParser {
            lexer,
            source_len,
            current: eof.clone(),
            preceded_by_newline: false,
            ahead: None,
            ahead_newline: false,
            ahead_state: None,
            no_in: false,
            context: SCRIPT_CONTEXT,
            pending_comments: Vec::new(),
            brackets: Vec::new(),
            recovered: false,
            prev: eof,
            hashbang: None,
            depth: 0,
            truncated: false,
            clause_stops: TkSet::EMPTY,
            tree,
        };
        parser.advance();
        parser
    }

    // ------------------------------------------------------------------------------------------
    // Tokens
    // ------------------------------------------------------------------------------------------

    fn source_text(&self, start: usize, end: usize) -> String {
        let end = end.min(self.source_len);
        if start >= end {
            return String::new();
        }
        self.lexer.source[start..end].iter().collect()
    }

    fn add(&mut self, kind: Js, offset: usize) -> NodeId {
        self.tree.add_at(kind, offset as i64)
    }

    fn offset_of(&self, node: NodeId) -> usize {
        self.tree.offset(node).max(0) as usize
    }

    fn pull_token(&mut self) -> (Token, bool) {
        let mut had_newline = false;
        loop {
            let tok = self.lexer.next_token().unwrap_or_else(|| Token::new(Tk::Eof, "", self.source_len));
            match tok.kind {
                Tk::Newline => had_newline = true,
                Tk::Hashbang => self.hashbang = Some(tok.value),
                Tk::Comment => self.pending_comments.push(tok),
                _ => return (tok, had_newline),
            }
        }
    }

    fn closing_index(&self, tok: &Token) -> Option<usize> {
        let opener = closer_opener(tok.kind)?;
        if tok.kind == Tk::RBrace {
            return self.brackets.iter().rposition(|k| *k == opener);
        }
        if self.brackets.last() == Some(&opener) {
            return Some(self.brackets.len() - 1);
        }
        None
    }

    fn track_bracket(&mut self, tok: &Token) {
        if is_opener(tok.kind) {
            self.brackets.push(tok.kind);
            return;
        }
        if let Some(index) = self.closing_index(tok) {
            self.brackets.truncate(index);
        }
    }

    fn take_comments(&mut self) -> Vec<String> {
        self.pending_comments.drain(..).map(|t| t.value).collect()
    }

    fn take_comments_between(&mut self, start: usize, end: usize) -> Vec<String> {
        let mut taken = Vec::new();
        let mut kept = Vec::new();
        for tok in self.pending_comments.drain(..) {
            if start < tok.offset && tok.offset < end {
                taken.push(tok.value);
            } else {
                kept.push(tok);
            }
        }
        self.pending_comments = kept;
        taken
    }

    fn prev_end(&self) -> usize {
        self.prev.offset + self.prev.len()
    }

    fn advance(&mut self) -> Token {
        let prev = std::mem::replace(&mut self.current, Token::new(Tk::Eof, "", 0));
        self.prev = prev.clone();
        self.track_bracket(&prev);
        if let Some(ahead) = self.ahead.take() {
            self.current = ahead;
            self.preceded_by_newline = self.ahead_newline;
            self.ahead_state = None;
            return prev;
        }
        let (tok, nl) = self.pull_token();
        self.current = tok;
        self.preceded_by_newline = nl;
        prev
    }

    fn peek_next(&mut self) -> &Token {
        if self.ahead.is_none() {
            self.ahead_state = Some((self.lexer.capture(), self.pending_comments.len()));
            let (tok, nl) = self.pull_token();
            self.ahead = Some(tok);
            self.ahead_newline = nl;
        }
        self.ahead.as_ref().unwrap()
    }

    fn peek_kind(&mut self) -> Tk {
        self.peek_next().kind
    }

    fn rescan_as_regexp(&mut self) {
        let (state, comments) = match &self.ahead_state {
            None => (self.lexer.capture(), self.pending_comments.len()),
            Some((state, comments)) => (state.clone(), *comments),
        };
        let resume_pos = self.lexer.pos;
        let resume_state = self.lexer.capture();
        self.lexer.rewind(self.current.offset, &state);
        match self.lexer.scan_regexp() {
            None => {
                self.lexer.rewind(resume_pos, &resume_state);
            }
            Some(token) => {
                self.pending_comments.truncate(comments);
                self.ahead = None;
                self.ahead_newline = false;
                self.ahead_state = None;
                self.current = token;
                self.lexer.restart();
            }
        }
    }

    fn at(&self, kind: Tk) -> bool {
        self.current.kind == kind
    }

    fn at_any(&self, kinds: &[Tk]) -> bool {
        kinds.contains(&self.current.kind)
    }

    fn eat(&mut self, kind: Tk) -> Option<Token> {
        if self.current.kind == kind {
            Some(self.advance())
        } else {
            None
        }
    }

    fn expect(&mut self, kind: Tk) -> P<Token> {
        if self.current.kind == kind {
            return Ok(self.advance());
        }
        Err(ParseError::refused(format!("expected {}", kind.name()), self.current.offset))
    }

    fn line_ended_string(&self, tok: &Token) -> bool {
        tok.kind.is_string() && !tok.terminated && tok.offset + tok.len() < self.source_len
    }

    fn parse_numeral(&mut self) -> P<NodeId> {
        let tok = self.current.clone();
        if !tok.terminated {
            return Err(ParseError::refused("a numeral the language refuses", tok.offset));
        }
        self.advance();
        if tok.kind == Tk::BigInt {
            return Ok(self.add(Js::BigIntLiteral { raw: tok.value }, tok.offset));
        }
        let text: String = tok.value.chars().filter(|c| *c != '_').collect();
        let value = if tok.kind == Tk::Float {
            crate::scripts::base::pystr::float(&text).map_err(ParseError::Fatal)?
        } else {
            number_of_numeral(&text).map_err(ParseError::Fatal)?
        };
        Ok(self.add(Js::NumericLiteral { value, raw: tok.value }, tok.offset))
    }

    fn at_identifier_name(&self) -> bool {
        self.at(Tk::Identifier) || self.current.kind.is_keyword()
    }

    fn is_binding_identifier(&self, kind: Tk) -> bool {
        matches!(kind, Tk::Identifier | Tk::As | Tk::From | Tk::Of | Tk::Let | Tk::Async)
            || (kind == Tk::Await && self.context.await_reading == AwaitReading::Name)
            || (kind == Tk::Yield && !self.context.yield_is_operator)
    }

    fn at_binding_identifier(&self) -> bool {
        self.is_binding_identifier(self.current.kind)
    }

    fn at_function_name(&self) -> bool {
        self.at_binding_identifier() || self.at_any(&[Tk::Yield, Tk::Await])
    }

    fn at_variable_declaration(&mut self, single_statement: bool) -> bool {
        if self.at_any(&[Tk::Var, Tk::Const]) {
            return true;
        }
        if single_statement || !self.at(Tk::Let) {
            return false;
        }
        let ahead = self.peek_kind();
        self.is_binding_identifier(ahead) || matches!(ahead, Tk::LBracket | Tk::LBrace)
    }

    fn eat_semicolon(&mut self) -> P<bool> {
        if self.eat(Tk::Semicolon).is_some() {
            return Ok(true);
        }
        if self.at_any(&[Tk::RBrace, Tk::Eof]) {
            return Ok(true);
        }
        if self.preceded_by_newline {
            return Ok(true);
        }
        Err(ParseError::Refused { message: "expected ;".into(), offset: self.current.offset, missing_semicolon: true })
    }

    /// `_with_no_in`.
    fn with_no_in<T>(&mut self, value: bool, f: impl FnOnce(&mut Self) -> P<T>) -> P<T> {
        let saved = self.no_in;
        self.no_in = value;
        let result = f(self);
        self.no_in = saved;
        result
    }

    /// `_code_context`.
    fn with_context<T>(&mut self, context: CodeContext, f: impl FnOnce(&mut Self) -> P<T>) -> P<T> {
        let saved = self.context;
        self.context = context;
        let result = f(self);
        self.context = saved;
        result
    }

    /// `_clauses`.
    fn with_clauses<T>(&mut self, stops: TkSet, f: impl FnOnce(&mut Self) -> P<T>) -> P<T> {
        let saved = self.clause_stops;
        self.clause_stops = stops;
        let result = f(self);
        self.clause_stops = saved;
        result
    }

    /// `_Nesting`: a level of nesting that takes `cost` of the budget.
    fn nested<T>(&mut self, cost: usize, f: impl FnOnce(&mut Self) -> P<T>) -> P<T> {
        self.depth += cost;
        if self.depth > NESTING_LIMIT {
            self.depth -= cost;
            return Err(ParseError::refused("nesting too deep", self.current.offset));
        }
        let result = f(self);
        self.depth -= cost;
        result
    }

    /// `parse`: the script the source spells, or the refusal that escaped every list.
    pub fn parse(mut self) -> P<NodeId> {
        self.parse_program()
    }

    // ------------------------------------------------------------------------------------------
    // Statement lists and recovery
    // ------------------------------------------------------------------------------------------

    fn parse_statement_list(&mut self, stop: &[Tk]) -> P<Vec<NodeId>> {
        let clause_stops = TkSet::of(stop).without(TkSet::of(&[Tk::RBrace, Tk::Eof]));
        self.with_no_in(false, |p| {
            p.with_clauses(clause_stops, |p| {
                let mut body = Vec::new();
                while !p.at_any(stop) {
                    let stmt = p.parse_statement(false, false)?;
                    body.push(stmt);
                }
                Ok(body)
            })
        })
    }

    fn closes_the_enclosure(&self, tok: &Token) -> bool {
        self.closing_index(tok).is_some()
    }

    fn skip_to_boundary(&mut self, mark: usize, base: usize, boundary: &Boundary) {
        while !self.at(Tk::Eof) {
            let tok = self.current.clone();
            let opened = self.brackets.len() > base;
            if closer_opener(tok.kind).is_some() {
                let index = self.closing_index(&tok);
                if let Some(index) = index {
                    if index >= base {
                        self.advance();
                        if let Some(continued) = boundary.continued {
                            if tok.kind == Tk::RBrace && self.brackets.len() == base && !continued.contains(self.current.kind) {
                                break;
                            }
                        }
                        continue;
                    }
                    break;
                }
                self.advance();
                continue;
            }
            if !opened {
                if boundary.stops.contains(tok.kind) {
                    break;
                }
                if boundary.clause_stops.contains(tok.kind) && division_follows(self.prev.kind) {
                    break;
                }
                if boundary.line_bound && self.preceded_by_newline && self.prev_end() > mark {
                    break;
                }
                if boundary.consumes.contains(tok.kind) {
                    self.advance();
                    break;
                }
            }
            if matches!(tok.kind, Tk::Slash | Tk::SlashAssign) && !division_follows(self.prev.kind) {
                self.rescan_as_regexp();
            }
            self.advance();
        }
        self.brackets.truncate(base);
    }

    fn unread_item(&mut self, mark: usize, base: usize, error: ParseError, boundary: &Boundary) -> P<NodeId> {
        if error.is_missing_semicolon() && !self.at(Tk::Eof) {
            self.advance();
        }
        self.skip_to_boundary(mark, base, boundary);
        let mut end = self.prev_end();
        if end <= mark {
            return Err(error);
        }
        if self.line_ended_string(&self.prev.clone()) {
            let crlf = self.lexer.source.get(end) == Some(&'\r') && self.lexer.source.get(end + 1) == Some(&'\n');
            end += if crlf { 2 } else { 1 };
        }
        self.pending_comments.retain(|tok| !(mark <= tok.offset && tok.offset < end));
        let text = self.source_text(mark, end);
        Ok(self.add(Js::error_node(text, error.message()), mark))
    }

    fn read_item(&mut self, reader: Reader<'_, 't>, boundary: &Boundary, carries_comments: bool) -> P<NodeId> {
        let mark = self.current.offset;
        let base = self.brackets.len();
        let mut comments: Vec<Token> = Vec::new();
        if carries_comments {
            let count = self.pending_comments.iter().filter(|tok| tok.offset < mark).count();
            comments = self.pending_comments.iter().filter(|tok| tok.offset < mark).cloned().collect();
            self.pending_comments.drain(..count);
        }
        let item = match reader(self) {
            Ok(item) => item,
            Err(error) if error.is_refusal() => match self.unread_item(mark, base, error, boundary) {
                Ok(item) => item,
                Err(error) => {
                    let mut restored = comments;
                    restored.append(&mut self.pending_comments);
                    self.pending_comments = restored;
                    return Err(error);
                }
            },
            Err(error) => return Err(error),
        };
        if !comments.is_empty() {
            let node = self.tree.node_mut(item);
            let mut leading: Vec<String> = comments.into_iter().map(|t| t.value).collect();
            leading.append(&mut node.leading_comments);
            node.leading_comments = leading;
        }
        Ok(item)
    }

    fn comma_list(&mut self, closer: Tk, reader: Reader<'_, 't>, holes: bool) -> P<(Vec<Option<NodeId>>, bool, bool)> {
        let mut items: Vec<Option<NodeId>> = Vec::new();
        while !self.at_any(&[closer, Tk::Eof]) {
            if holes && self.at(Tk::Comma) {
                items.push(None);
                self.advance();
                continue;
            }
            let mark = self.current.offset;
            let base = self.brackets.len();
            let mut item_and_separator = |p: &mut JsParser<'t>| -> P<NodeId> {
                let item = reader(p)?;
                if matches!(p.tree.kind(item), Js::RestElement { .. }) && !p.at_any(&[closer, Tk::Eof]) {
                    return Err(ParseError::refused("a rest element must stand last", p.current.offset));
                }
                if !p.at_any(&[closer, Tk::Eof]) {
                    p.expect(Tk::Comma)?;
                }
                Ok(item)
            };
            let boundary = comma_item_boundary();
            let item = match self.read_item(&mut item_and_separator, &boundary, false) {
                Ok(item) => item,
                Err(error) if error.is_refusal() => {
                    if self.closes_the_enclosure(&self.current.clone()) {
                        return Err(error);
                    }
                    self.advance();
                    self.unread_item(mark, base, error, &boundary)?
                }
                Err(error) => return Err(error),
            };
            items.push(Some(item));
            if matches!(self.tree.kind(item), Js::ErrorNode { .. }) {
                self.eat(Tk::Comma);
            }
        }
        let trailing_comma = self.prev.kind == Tk::Comma;
        let closed = self.eat(closer).is_some();
        Ok((items, trailing_comma, closed))
    }

    fn dense(items: Vec<Option<NodeId>>) -> Vec<NodeId> {
        items.into_iter().flatten().collect()
    }

    fn parse_program(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        let body = self.parse_statement_list(&[Tk::Eof])?;
        mark_directives(self.tree, &body);
        let module = body.iter().any(|s| names_module_syntax(self.tree, *s));
        let terminated = self.lexer.open_comment.is_none() && !self.truncated;
        let script = self.add(
            Js::Script {
                body,
                module,
                recovered: self.recovered,
                html_comment: self.lexer.html_comment.map(|o| o as i64),
                terminated,
            },
            offset,
        );
        if let Some(hashbang) = self.hashbang.take() {
            self.tree.node_mut(script).leading_comments.push(hashbang);
        }
        let comments = self.take_comments();
        self.tree.node_mut(script).trailing_comments.extend(comments);
        Ok(script)
    }

    // ------------------------------------------------------------------------------------------
    // Statements
    // ------------------------------------------------------------------------------------------

    fn parse_statement(&mut self, single_statement: bool, annex_b_function: bool) -> P<NodeId> {
        let mut continued = block_statement_continuations(self.current.kind);
        if self.at_async_function() {
            continued = Some(TkSet::EMPTY);
        }
        let boundary = Boundary { clause_stops: self.clause_stops, consumes: semicolon_set(), line_bound: true, continued, ..Boundary::new() };
        let mut statement = |p: &mut JsParser<'t>| -> P<NodeId> {
            let stmt = p.nested(STATEMENT_COST, |p| p.read_statement(single_statement, annex_b_function))?;
            match stmt {
                Some(stmt) => Ok(stmt),
                None => Err(ParseError::refused("expected a statement", p.current.offset)),
            }
        };
        self.read_item(&mut statement, &boundary, true)
    }

    fn read_statement(&mut self, single_statement: bool, annex_b_function: bool) -> P<Option<NodeId>> {
        let offset = self.current.offset;
        let kind = self.current.kind;

        if kind == Tk::LBrace {
            return self.parse_block_statement().map(Some);
        }
        if kind == Tk::Semicolon {
            self.advance();
            return Ok(Some(self.add(Js::EmptyStatement {}, offset)));
        }
        if self.at_variable_declaration(single_statement) {
            if single_statement && self.at(Tk::Const) {
                self.recovered = true;
            }
            return self.parse_variable_declaration().map(Some);
        }
        match kind {
            Tk::If => return self.parse_if_statement().map(Some),
            Tk::While => return self.parse_while_statement().map(Some),
            Tk::Do => return self.parse_do_while_statement().map(Some),
            Tk::For => return self.parse_for_statement().map(Some),
            Tk::Switch => return self.parse_switch_statement().map(Some),
            Tk::Try => return self.parse_try_statement().map(Some),
            Tk::With => return self.parse_with_statement().map(Some),
            Tk::Return => return self.parse_return_statement().map(Some),
            Tk::Throw => return self.parse_throw_statement().map(Some),
            Tk::Break => return self.parse_jump_statement(Tk::Break).map(Some),
            Tk::Continue => return self.parse_jump_statement(Tk::Continue).map(Some),
            _ => {}
        }
        if kind == Tk::Function {
            if single_statement && (!annex_b_function || self.peek_kind() == Tk::Star) {
                self.recovered = true;
            }
            return self.parse_function_impl(true, false, None).map(Some);
        }
        if kind == Tk::At {
            let decorators = self.parse_decorators()?;
            if self.at(Tk::Export) {
                return self.parse_export_declaration(decorators).map(Some);
            }
            if self.at(Tk::Class) {
                return self.parse_class_impl(true, decorators).map(Some);
            }
            return Err(ParseError::refused("decorators must precede a class", self.current.offset));
        }
        if kind == Tk::Class {
            if single_statement {
                self.recovered = true;
            }
            return self.parse_class_impl(true, Vec::new()).map(Some);
        }
        if kind == Tk::Debugger {
            self.advance();
            self.eat_semicolon()?;
            return Ok(Some(self.add(Js::DebuggerStatement {}, offset)));
        }
        if kind == Tk::Import && !matches!(self.peek_kind(), Tk::LParen | Tk::Dot) {
            return self.parse_import_declaration().map(Some);
        }
        if kind == Tk::Export {
            return self.parse_export_declaration(Vec::new()).map(Some);
        }
        if self.at_async_function() {
            if single_statement {
                self.recovered = true;
            }
            self.advance();
            return self.parse_function_impl(true, true, Some(offset)).map(Some);
        }
        if single_statement && kind == Tk::Let && self.peek_kind() == Tk::LBracket {
            self.recovered = true;
        }

        let expr = self.parse_expression()?;

        if matches!(self.tree.kind(expr), Js::Identifier { .. }) && self.eat(Tk::Colon).is_some() {
            let body = self.parse_statement(true, true)?;
            return Ok(Some(self.add(Js::LabeledStatement { label: Some(expr), body: Some(body) }, offset)));
        }

        self.eat_semicolon()?;
        if matches!(self.tree.kind(expr), Js::ErrorNode { .. }) {
            return Ok(Some(expr));
        }
        Ok(Some(self.add(Js::ExpressionStatement { expression: Some(expr), directive: false }, offset)))
    }

    fn parse_block_statement(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        let opened = self.expect(Tk::LBrace)?.offset;
        let body = self.parse_statement_list(&[Tk::RBrace, Tk::Eof])?;
        let block = self.add(Js::BlockStatement { body, terminated: true }, offset);
        self.close_list(block, Tk::RBrace, opened)?;
        Ok(block)
    }

    fn close_list(&mut self, owner: NodeId, closer: Tk, opened: usize) -> P<()> {
        if self.at(closer) {
            let comments = self.take_comments_between(opened, self.current.offset);
            self.tree.node_mut(owner).trailing_comments.extend(comments);
            self.advance();
            Ok(())
        } else if self.at(Tk::Eof) {
            self.file_ends_inside(owner);
            Ok(())
        } else {
            Err(ParseError::refused(format!("expected {}", closer.name()), self.current.offset))
        }
    }

    fn file_ends_inside(&mut self, node: NodeId) {
        self.tree.kind_mut(node).set_terminated(false);
        self.truncated = true;
    }

    fn parse_variable_declaration(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        let kind = var_kind(self.advance().kind);
        let mut declarations = vec![self.parse_variable_declarator()?];
        while self.eat(Tk::Comma).is_some() {
            declarations.push(self.parse_variable_declarator()?);
        }
        self.eat_semicolon()?;
        self.require_declarator_initializers(kind, &declarations);
        Ok(self.add(Js::VariableDeclaration { declarations, kind }, offset))
    }

    fn require_declarator_initializers(&mut self, kind: VarKind, declarations: &[NodeId]) {
        for declarator in declarations {
            if let Js::VariableDeclarator { id, init } = self.tree.kind(*declarator) {
                if init.is_some() {
                    continue;
                }
                let pattern = id.is_some_and(|id| matches!(self.tree.kind(id), Js::ArrayPattern { .. } | Js::ObjectPattern { .. }));
                if kind == VarKind::Const || pattern {
                    self.recovered = true;
                }
            }
        }
    }

    fn parse_variable_declarator(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        let id = self.parse_binding_pattern()?;
        let mut init = None;
        if self.eat(Tk::Equals).is_some() {
            init = Some(self.parse_assignment_expression()?);
        }
        Ok(self.add(Js::VariableDeclarator { id: Some(id), init }, offset))
    }

    fn parse_binding_pattern(&mut self) -> P<NodeId> {
        self.nested(PATTERN_COST, |p| {
            if p.at(Tk::LBracket) {
                return p.parse_array_pattern();
            }
            if p.at(Tk::LBrace) {
                return p.parse_object_pattern();
            }
            p.parse_binding_identifier()
        })
    }

    fn parse_binding_identifier(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        if !self.at_identifier_name() {
            return Err(ParseError::refused("expected a name", offset));
        }
        let tok = self.advance();
        Ok(self.name_or_error(&tok.value, offset, false))
    }

    fn name_or_error(&mut self, text: &str, offset: usize, may_be_reserved: bool) -> NodeId {
        if text.is_empty() {
            return self.add(Js::error_node(text, "expected a name"), offset);
        }
        let Some(name) = identifier_string_value(text) else {
            return self.add(Js::error_node(text, "not a name"), offset);
        };
        if !may_be_reserved && is_reserved_word_name(&name) {
            return self.add(Js::error_node(text, "reserved word"), offset);
        }
        let raw = if name != text { text.to_string() } else { String::new() };
        self.add(Js::Identifier { name, raw }, offset)
    }

    fn identifier(&mut self, tok: &Token) -> NodeId {
        let name = identifier_string_value(&tok.value).unwrap_or_else(|| tok.value.clone());
        let raw = if name != tok.value { tok.value.clone() } else { String::new() };
        self.add(Js::Identifier { name, raw }, tok.offset)
    }

    fn private_identifier(&mut self, tok: &Token, offset: usize) -> NodeId {
        let text: String = tok.value.chars().skip(1).collect();
        match identifier_string_value(&text) {
            None => self.add(Js::error_node(tok.value.clone(), "not a name"), offset),
            Some(name) => {
                let raw = if name != text { text } else { String::new() };
                self.add(Js::PrivateIdentifier { name, raw }, offset)
            }
        }
    }

    fn parse_binding_element(&mut self) -> P<NodeId> {
        if self.at(Tk::Ellipsis) {
            return self.parse_rest_element();
        }
        let target = self.parse_binding_pattern()?;
        self.with_default(target)
    }

    fn with_default(&mut self, target: NodeId) -> P<NodeId> {
        if self.eat(Tk::Equals).is_none() {
            return Ok(target);
        }
        let right = self.parse_assignment_expression()?;
        let offset = self.offset_of(target);
        Ok(self.add(Js::AssignmentPattern { left: Some(target), right: Some(right) }, offset))
    }

    fn parse_array_pattern(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        self.expect(Tk::LBracket)?;
        let (elements, _, closed) = self.comma_list(Tk::RBracket, &mut |p| p.parse_binding_element(), true)?;
        let node = self.add(Js::ArrayPattern { elements, terminated: true }, offset);
        Ok(self.closed(node, closed))
    }

    fn closed(&mut self, node: NodeId, closed: bool) -> NodeId {
        if !closed {
            self.file_ends_inside(node);
        }
        node
    }

    fn parse_object_pattern(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        self.expect(Tk::LBrace)?;
        let mut member = |p: &mut JsParser<'t>| -> P<NodeId> {
            if p.at(Tk::Ellipsis) {
                return p.parse_rest_element();
            }
            p.parse_object_pattern_property()
        };
        let (properties, _, closed) = self.comma_list(Tk::RBrace, &mut member, false)?;
        let node = self.add(Js::ObjectPattern { properties: Self::dense(properties), terminated: true }, offset);
        Ok(self.closed(node, closed))
    }

    fn property(key: NodeId, value: NodeId, computed: bool, shorthand: bool) -> Js {
        Js::Property { key: Some(key), value: Some(value), computed, shorthand, method: false, kind: PropertyKind::Init }
    }

    fn parse_object_pattern_property(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        if self.at(Tk::LBracket) {
            self.advance();
            let key = self.parse_assignment_expression()?;
            self.expect(Tk::RBracket)?;
            self.expect(Tk::Colon)?;
            let target = self.parse_binding_pattern()?;
            let value = self.with_default(target)?;
            return Ok(self.add(Self::property(key, value, true, false), offset));
        }
        let key = self.parse_property_name(false)?;
        if self.eat(Tk::Colon).is_some() {
            let target = self.parse_binding_pattern()?;
            let value = self.with_default(target)?;
            return Ok(self.add(Self::property(key, value, false, false), offset));
        }
        let value = self.with_default(key)?;
        Ok(self.add(Self::property(key, value, false, true), offset))
    }

    fn parse_rest_element(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        self.expect(Tk::Ellipsis)?;
        let argument = self.parse_binding_pattern()?;
        Ok(self.add(Js::RestElement { argument: Some(argument) }, offset))
    }

    fn parse_head(&mut self, keyword: Tk) -> P<NodeId> {
        self.expect(keyword)?;
        self.expect(Tk::LParen)?;
        let expression = self.parse_expression()?;
        self.expect(Tk::RParen)?;
        Ok(expression)
    }

    fn parse_if_statement(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        let test = self.parse_head(Tk::If)?;
        let stops = self.clause_stops.union(TkSet::of(&[Tk::Else]));
        let consequent = self.with_clauses(stops, |p| p.parse_statement(true, true))?;
        let mut alternate = None;
        if self.eat(Tk::Else).is_some() {
            alternate = Some(self.parse_statement(true, true)?);
        }
        Ok(self.add(Js::IfStatement { test: Some(test), consequent: Some(consequent), alternate }, offset))
    }

    fn parse_while_statement(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        let test = self.parse_head(Tk::While)?;
        let body = self.parse_statement(true, false)?;
        Ok(self.add(Js::WhileStatement { test: Some(test), body: Some(body) }, offset))
    }

    fn parse_do_while_statement(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        self.expect(Tk::Do)?;
        let stops = self.clause_stops.union(TkSet::of(&[Tk::While]));
        let body = self.with_clauses(stops, |p| p.parse_statement(true, false))?;
        let test = self.parse_head(Tk::While)?;
        self.eat(Tk::Semicolon);
        Ok(self.add(Js::DoWhileStatement { test: Some(test), body: Some(body) }, offset))
    }

    fn parse_for_statement(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        self.expect(Tk::For)?;
        let mut is_await = false;
        if self.context.reads_for_await() && self.eat(Tk::Await).is_some() {
            is_await = true;
        }
        self.expect(Tk::LParen)?;
        if self.at(Tk::Semicolon) {
            self.advance();
            return self.parse_for_rest(None, offset);
        }
        if self.at_variable_declaration(false) {
            let decl_offset = self.current.offset;
            let kind = var_kind(self.advance().kind);
            let declarator = self.with_no_in(true, |p| p.parse_variable_declarator())?;
            let decl = self.add(Js::VariableDeclaration { declarations: vec![declarator], kind }, decl_offset);
            if let Some(result) = self.parse_for_in_or_of(decl, is_await, offset)? {
                return Ok(result);
            }
            while self.eat(Tk::Comma).is_some() {
                let declarator = self.with_no_in(true, |p| p.parse_variable_declarator())?;
                self.tree.adopt(decl, declarator);
                if let Js::VariableDeclaration { declarations, .. } = self.tree.kind_mut(decl) {
                    declarations.push(declarator);
                }
            }
            self.expect(Tk::Semicolon)?;
            let declarations = match self.tree.kind(decl) {
                Js::VariableDeclaration { declarations, .. } => declarations.clone(),
                _ => Vec::new(),
            };
            self.require_declarator_initializers(kind, &declarations);
            return self.parse_for_rest(Some(decl), offset);
        }
        let mut init_expr = self.with_no_in(true, |p| p.parse_expression())?;
        if self.at_any(&[Tk::In, Tk::Of]) {
            init_expr = self.to_param(init_expr);
        }
        if let Some(result) = self.parse_for_in_or_of(init_expr, is_await, offset)? {
            return Ok(result);
        }
        self.expect(Tk::Semicolon)?;
        self.parse_for_rest(Some(init_expr), offset)
    }

    fn parse_for_in_or_of(&mut self, left: NodeId, is_await: bool, offset: usize) -> P<Option<NodeId>> {
        if self.eat(Tk::In).is_some() {
            let right = self.parse_expression()?;
            self.expect(Tk::RParen)?;
            let body = self.parse_statement(true, false)?;
            return Ok(Some(self.add(Js::ForInStatement { left: Some(left), right: Some(right), body: Some(body) }, offset)));
        }
        if self.at(Tk::Of) {
            self.advance();
            let right = self.parse_assignment_expression()?;
            self.expect(Tk::RParen)?;
            let body = self.parse_statement(true, false)?;
            return Ok(Some(self.add(Js::ForOfStatement { left: Some(left), right: Some(right), body: Some(body), is_await }, offset)));
        }
        Ok(None)
    }

    fn parse_for_rest(&mut self, init: Option<NodeId>, offset: usize) -> P<NodeId> {
        let mut test = None;
        if !self.at(Tk::Semicolon) {
            test = Some(self.parse_expression()?);
        }
        self.expect(Tk::Semicolon)?;
        let mut update = None;
        if !self.at(Tk::RParen) {
            update = Some(self.parse_expression()?);
        }
        self.expect(Tk::RParen)?;
        let body = self.parse_statement(true, false)?;
        Ok(self.add(Js::ForStatement { init, test, update, body: Some(body) }, offset))
    }

    fn parse_switch_statement(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        let discriminant = self.parse_head(Tk::Switch)?;
        let opened = self.expect(Tk::LBrace)?.offset;
        let mut cases = Vec::new();
        let boundary = switch_clause_boundary();
        while !self.at_any(&[Tk::RBrace, Tk::Eof]) {
            cases.push(self.read_item(&mut |p| p.parse_switch_case(), &boundary, true)?);
        }
        let switch = self.add(Js::SwitchStatement { discriminant: Some(discriminant), cases, terminated: true }, offset);
        self.close_list(switch, Tk::RBrace, opened)?;
        Ok(switch)
    }

    fn parse_switch_case(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        let mut test = None;
        if self.eat(Tk::Case).is_some() {
            test = Some(self.parse_expression()?);
            self.expect(Tk::Colon)?;
        } else if self.eat(Tk::Default).is_some() {
            self.expect(Tk::Colon)?;
        } else {
            return Err(ParseError::refused("expected case or default", self.current.offset));
        }
        let body = self.parse_statement_list(&[Tk::Case, Tk::Default, Tk::RBrace, Tk::Eof])?;
        Ok(self.add(Js::SwitchCase { test, body }, offset))
    }

    fn parse_try_statement(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        self.expect(Tk::Try)?;
        let block = self.parse_block_statement()?;
        let mut handler = None;
        let mut finalizer = None;
        if self.eat(Tk::Catch).is_some() {
            handler = Some(self.parse_catch_clause()?);
        }
        if self.eat(Tk::Finally).is_some() {
            finalizer = Some(self.parse_block_statement()?);
        }
        if handler.is_none() && finalizer.is_none() {
            self.recovered = true;
        }
        Ok(self.add(Js::TryStatement { block: Some(block), handler, finalizer }, offset))
    }

    fn parse_catch_clause(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        let mut param = None;
        if self.eat(Tk::LParen).is_some() {
            param = Some(self.parse_binding_pattern()?);
            self.expect(Tk::RParen)?;
        }
        let body = self.parse_block_statement()?;
        Ok(self.add(Js::CatchClause { param, body: Some(body) }, offset))
    }

    fn parse_with_statement(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        let object = self.parse_head(Tk::With)?;
        let body = self.parse_statement(true, false)?;
        Ok(self.add(Js::WithStatement { object: Some(object), body: Some(body) }, offset))
    }

    fn parse_return_statement(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        self.expect(Tk::Return)?;
        let mut argument = None;
        if !self.preceded_by_newline && !self.at_any(&[Tk::Semicolon, Tk::RBrace, Tk::Eof]) {
            argument = Some(self.parse_expression()?);
        }
        self.eat_semicolon()?;
        Ok(self.add(Js::ReturnStatement { argument }, offset))
    }

    fn parse_throw_statement(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        self.expect(Tk::Throw)?;
        if self.preceded_by_newline {
            return Err(ParseError::refused("no line terminator may follow throw", self.current.offset));
        }
        let argument = self.parse_expression()?;
        self.eat_semicolon()?;
        Ok(self.add(Js::ThrowStatement { argument: Some(argument) }, offset))
    }

    fn parse_jump_statement(&mut self, keyword: Tk) -> P<NodeId> {
        let offset = self.current.offset;
        self.expect(keyword)?;
        let mut label = None;
        if !self.preceded_by_newline && self.at_binding_identifier() {
            let tok = self.advance();
            label = Some(self.identifier(&tok));
        }
        self.eat_semicolon()?;
        let kind = if keyword == Tk::Break { Js::BreakStatement { label } } else { Js::ContinueStatement { label } };
        Ok(self.add(kind, offset))
    }

    fn record_source(&mut self, node: NodeId, start: usize) {
        let text = self.source_text(start, self.prev_end());
        match self.tree.kind_mut(node) {
            Js::FunctionDeclaration { source_text, .. }
            | Js::FunctionExpression { source_text, .. }
            | Js::ArrowFunctionExpression { source_text, .. } => *source_text = Some(text),
            _ => {}
        }
    }

    /// `_parse_function_impl`: a declaration where `declaration`, else an expression.
    fn parse_function_impl(&mut self, declaration: bool, is_async: bool, start: Option<usize>) -> P<NodeId> {
        let offset = self.current.offset;
        let start = start.unwrap_or(offset);
        self.expect(Tk::Function)?;
        let generator = self.eat(Tk::Star).is_some();
        let mut id = None;
        if self.at_function_name() {
            let tok = self.advance();
            id = Some(self.identifier(&tok));
        }
        let (params, body) = self.with_context(function_context(is_async, generator), |p| {
            let params = p.parse_formal_parameters()?;
            let body = p.parse_block_statement()?;
            Ok((params, body))
        })?;
        let kind = if declaration {
            Js::FunctionDeclaration { id, params, body: Some(body), generator, is_async, source_text: None, source_name: None }
        } else {
            Js::FunctionExpression { id, params, body: Some(body), generator, is_async, source_text: None, source_name: None }
        };
        let func = self.add(kind, offset);
        self.record_source(func, start);
        Ok(func)
    }

    fn parse_formal_parameters(&mut self) -> P<Vec<NodeId>> {
        self.expect(Tk::LParen)?;
        let (params, _, closed) = self.comma_list(Tk::RParen, &mut |p| p.parse_binding_element(), false)?;
        if !closed {
            return Err(ParseError::refused("a parameter list the file ends inside", self.current.offset));
        }
        Ok(Self::dense(params))
    }

    fn parse_decorators(&mut self) -> P<Vec<NodeId>> {
        let mut decorators = Vec::new();
        while self.at(Tk::At) {
            decorators.push(self.parse_decorator()?);
        }
        Ok(decorators)
    }

    fn parse_decorator(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        self.expect(Tk::At)?;
        if self.at(Tk::LParen) {
            self.advance();
            let inner = self.parse_expression()?;
            self.expect(Tk::RParen)?;
            return Ok(self.add(Js::Decorator { expression: Some(inner) }, offset));
        }
        if !self.at_binding_identifier() {
            return Err(ParseError::refused("unexpected token", self.current.offset));
        }
        let tok = self.advance();
        let mut expr = self.name_or_error(&tok.value, tok.offset, false);
        while self.eat(Tk::Dot).is_some() {
            let prop = self.advance();
            let property = self.name_or_error(&prop.value, prop.offset, true);
            let o = self.offset_of(expr);
            expr = self.add(Js::MemberExpression { object: Some(expr), property: Some(property), computed: false, optional: false }, o);
        }
        if self.at(Tk::LParen) {
            expr = self.parse_call_arguments(expr, false)?;
        }
        Ok(self.add(Js::Decorator { expression: Some(expr) }, offset))
    }

    /// `_parse_class_impl`: a declaration where `declaration`, else an expression.
    fn parse_class_impl(&mut self, declaration: bool, decorators: Vec<NodeId>) -> P<NodeId> {
        let offset = self.current.offset;
        self.expect(Tk::Class)?;
        let mut id = None;
        if self.at_binding_identifier() {
            let tok = self.advance();
            id = Some(self.identifier(&tok));
        }
        let mut super_class = None;
        if self.eat(Tk::Extends).is_some() {
            super_class = Some(self.parse_assignment_expression()?);
        }
        let body = self.parse_class_body()?;
        let kind = if declaration {
            Js::ClassDeclaration { id, super_class, body: Some(body), decorators }
        } else {
            Js::ClassExpression { id, super_class, body: Some(body), decorators }
        };
        Ok(self.add(kind, offset))
    }

    fn parse_class_body(&mut self) -> P<NodeId> {
        self.with_no_in(false, |p| {
            let offset = p.current.offset;
            let opened = p.expect(Tk::LBrace)?.offset;
            let mut members = Vec::new();
            let boundary = class_element_boundary();
            while !p.at_any(&[Tk::RBrace, Tk::Eof]) {
                if p.eat(Tk::Semicolon).is_some() {
                    continue;
                }
                members.push(p.read_item(&mut |p| p.parse_class_element(), &boundary, true)?);
            }
            let body = p.add(Js::ClassBody { body: members, terminated: true }, offset);
            p.close_list(body, Tk::RBrace, opened)?;
            Ok(body)
        })
    }

    fn parse_class_element(&mut self) -> P<NodeId> {
        let decorators = self.parse_decorators()?;
        let member = self.parse_class_member()?;
        if !decorators.is_empty() {
            let applies = matches!(self.tree.kind(member), Js::MethodDefinition { .. } | Js::PropertyDefinition { .. });
            if applies {
                match self.tree.kind_mut(member) {
                    Js::MethodDefinition { decorators: d, .. } | Js::PropertyDefinition { decorators: d, .. } => *d = decorators.clone(),
                    _ => {}
                }
                for decorator in decorators {
                    self.tree.adopt(member, decorator);
                }
            }
        }
        Ok(member)
    }

    fn parse_static_block(&mut self, offset: usize) -> P<NodeId> {
        self.with_context(class_element_context(true), |p| {
            let opened = p.expect(Tk::LBrace)?.offset;
            let body = p.parse_statement_list(&[Tk::RBrace, Tk::Eof])?;
            let block = p.add(Js::StaticBlock { body, terminated: true }, offset);
            p.close_list(block, Tk::RBrace, opened)?;
            Ok(block)
        })
    }

    fn parse_class_member(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        let mut value_offset = offset;
        let mut is_static = false;
        if self.at(Tk::Identifier) && self.current.value == "static" {
            let saved = self.current.clone();
            self.advance();
            value_offset = self.current.offset;
            if self.at(Tk::LBrace) {
                return self.parse_static_block(offset);
            }
            if self.at(Tk::LParen) {
                let key = self.add(Js::identifier("static"), saved.offset);
                return self.finish_class_member(key, false, false, offset, value_offset, MethodKind::Method, false, false);
            }
            if self.at_class_field_terminator() {
                let key = self.add(Js::identifier("static"), saved.offset);
                return self.finish_class_field(key, false, false, offset);
            }
            is_static = true;
        }

        let mut kind = MethodKind::Method;
        let mut is_generator = self.eat(Tk::Star).is_some();
        let mut is_async = false;

        if !is_generator && self.at(Tk::Identifier) && (self.current.value == "get" || self.current.value == "set") {
            let saved = self.current.clone();
            self.advance();
            if self.at(Tk::LParen) {
                let key = self.add(Js::identifier(saved.value.clone()), saved.offset);
                return self.finish_class_member(key, is_static, false, offset, value_offset, MethodKind::Method, false, false);
            }
            if self.at_class_field_terminator() {
                let key = self.add(Js::identifier(saved.value.clone()), saved.offset);
                return self.finish_class_field(key, is_static, false, offset);
            }
            kind = if saved.value == "get" { MethodKind::Get } else { MethodKind::Set };
        } else if !is_generator && self.at(Tk::Async) {
            let saved = self.current.clone();
            self.advance();
            if self.at(Tk::LParen) {
                let key = self.add(Js::identifier("async"), saved.offset);
                return self.finish_class_member(key, is_static, false, offset, value_offset, MethodKind::Method, false, false);
            }
            if self.preceded_by_newline || self.at_class_field_terminator() {
                let key = self.add(Js::identifier("async"), saved.offset);
                return self.finish_class_field(key, is_static, false, offset);
            }
            is_async = true;
            if self.eat(Tk::Star).is_some() {
                is_generator = true;
            }
        }

        let (key, computed) = self.parse_property_key(true)?;

        if kind == MethodKind::Method && !is_generator && !self.at(Tk::LParen) {
            return self.finish_class_field(key, is_static, computed, offset);
        }
        self.finish_class_member(key, is_static, is_generator, offset, value_offset, kind, computed, is_async)
    }

    fn at_class_field_terminator(&self) -> bool {
        self.at_any(&[Tk::Equals, Tk::Semicolon, Tk::RBrace, Tk::Eof])
    }

    fn finish_class_field(&mut self, key: NodeId, is_static: bool, computed: bool, offset: usize) -> P<NodeId> {
        let mut value = None;
        if self.eat(Tk::Equals).is_some() {
            value = Some(self.with_context(class_element_context(is_static), |p| p.parse_assignment_expression())?);
        }
        self.eat_semicolon()?;
        Ok(self.add(Js::PropertyDefinition { key: Some(key), value, computed, is_static, decorators: Vec::new() }, offset))
    }

    fn parse_method_function(&mut self, is_async: bool, is_generator: bool, start: usize) -> P<NodeId> {
        let offset = self.current.offset;
        let (params, body) = self.with_context(function_context(is_async, is_generator), |p| {
            let params = p.parse_formal_parameters()?;
            let body = p.parse_block_statement()?;
            Ok((params, body))
        })?;
        let value = self.add(
            Js::FunctionExpression {
                id: None,
                params,
                body: Some(body),
                generator: is_generator,
                is_async,
                source_text: None,
                source_name: None,
            },
            offset,
        );
        self.record_source(value, start);
        Ok(value)
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_class_member(
        &mut self,
        key: NodeId,
        is_static: bool,
        is_generator: bool,
        offset: usize,
        value_offset: usize,
        kind: MethodKind,
        computed: bool,
        is_async: bool,
    ) -> P<NodeId> {
        let value = self.parse_method_function(is_async, is_generator, value_offset)?;
        let mut kind = kind;
        if kind == MethodKind::Method && !is_static && names_the_constructor(self.tree, key, computed) {
            kind = MethodKind::Constructor;
        }
        Ok(self.add(Js::MethodDefinition { key: Some(key), value: Some(value), kind, computed, is_static, decorators: Vec::new() }, offset))
    }

    // ------------------------------------------------------------------------------------------
    // Modules
    // ------------------------------------------------------------------------------------------

    fn parse_import_expression(&mut self, offset: usize) -> P<NodeId> {
        self.expect(Tk::Import)?;
        if self.eat(Tk::Dot).is_some() {
            let prop = self.advance();
            return Ok(self.add(Js::MetaProperty { meta: "import".into(), property: prop.value }, offset));
        }
        if self.at(Tk::LParen) {
            self.advance();
            let source = self.parse_assignment_expression()?;
            let mut options = None;
            if self.eat(Tk::Comma).is_some() && !self.at(Tk::RParen) {
                options = Some(self.parse_assignment_expression()?);
                self.eat(Tk::Comma);
            }
            self.expect(Tk::RParen)?;
            return Ok(self.add(Js::ImportExpression { source: Some(source), options }, offset));
        }
        Err(ParseError::refused("unexpected token", offset))
    }

    fn parse_import_attributes(&mut self) -> P<(String, Vec<NodeId>)> {
        if self.preceded_by_newline {
            return Ok((String::new(), Vec::new()));
        }
        let keyword = if self.at(Tk::With) {
            "with"
        } else if self.at(Tk::Identifier) && self.current.value == "assert" {
            "assert"
        } else {
            return Ok((String::new(), Vec::new()));
        };
        self.advance();
        self.expect(Tk::LBrace)?;
        let mut attribute = |p: &mut JsParser<'t>| -> P<NodeId> {
            let key = p.parse_property_name(false)?;
            p.expect(Tk::Colon)?;
            let value = p.parse_string_literal()?;
            let offset = p.offset_of(key);
            Ok(p.add(Js::ImportAttribute { key: Some(key), value: Some(value) }, offset))
        };
        let (attributes, _, closed) = self.comma_list(Tk::RBrace, &mut attribute, false)?;
        if !closed {
            return Err(ParseError::refused("import attributes the file ends inside", self.current.offset));
        }
        Ok((keyword.to_string(), Self::dense(attributes)))
    }

    fn module_specifier(&mut self) -> P<NodeId> {
        if !self.current.kind.is_string() {
            return Err(ParseError::refused("a module declaration with no specifier", self.current.offset));
        }
        self.parse_string_literal()
    }

    fn parse_import_declaration(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        self.expect(Tk::Import)?;
        if self.current.kind.is_string() {
            let source = self.parse_string_literal()?;
            let (keyword, attributes) = self.parse_import_attributes()?;
            self.eat_semicolon()?;
            return Ok(self.add(
                Js::ImportDeclaration { specifiers: Vec::new(), source: Some(source), attributes, attributes_keyword: keyword },
                offset,
            ));
        }
        let mut specifiers = Vec::new();
        if self.at_binding_identifier() {
            let tok = self.advance();
            let local = self.name_or_error(&tok.value, tok.offset, false);
            specifiers.push(self.add(Js::ImportDefaultSpecifier { local: Some(local) }, tok.offset));
            if self.eat(Tk::Comma).is_some() {
                if self.at(Tk::Star) {
                    specifiers.push(self.parse_namespace_import()?);
                } else if self.at(Tk::LBrace) {
                    specifiers.extend(self.parse_named_imports()?);
                } else {
                    return Err(ParseError::refused("expected an import specifier", self.current.offset));
                }
            }
        } else if self.at(Tk::Star) {
            specifiers.push(self.parse_namespace_import()?);
        } else if self.at(Tk::LBrace) {
            specifiers.extend(self.parse_named_imports()?);
        }
        self.expect_contextual("from")?;
        let source = self.module_specifier()?;
        let (keyword, attributes) = self.parse_import_attributes()?;
        self.eat_semicolon()?;
        Ok(self.add(Js::ImportDeclaration { specifiers, source: Some(source), attributes, attributes_keyword: keyword }, offset))
    }

    fn parse_module_export_name(&mut self) -> P<NodeId> {
        if self.current.kind.is_string() {
            let literal = self.parse_string_literal()?;
            let well_formed = match self.tree.kind(literal) {
                Js::StringLiteral { value: Some(v), .. } => is_well_formed(v),
                _ => false,
            };
            if !well_formed {
                self.recovered = true;
            }
            return Ok(literal);
        }
        if !self.at_identifier_name() {
            return Err(ParseError::refused("expected a module export name", self.current.offset));
        }
        let tok = self.advance();
        Ok(self.name_or_error(&tok.value, tok.offset, true))
    }

    fn parse_namespace_import(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        self.expect(Tk::Star)?;
        self.expect_contextual("as")?;
        let local = self.parse_binding_identifier()?;
        Ok(self.add(Js::ImportNamespaceSpecifier { local: Some(local) }, offset))
    }

    fn parse_named_imports(&mut self) -> P<Vec<NodeId>> {
        self.expect(Tk::LBrace)?;
        let mut specifier = |p: &mut JsParser<'t>| -> P<NodeId> {
            let spec_offset = p.current.offset;
            let imported = p.parse_module_export_name()?;
            let mut local = imported;
            if p.at(Tk::As) {
                p.advance();
                local = p.parse_binding_identifier()?;
            } else if matches!(p.tree.kind(imported), Js::StringLiteral { .. }) {
                p.recovered = true;
            }
            Ok(p.add(Js::ImportSpecifier { imported: Some(imported), local: Some(local) }, spec_offset))
        };
        let (specs, _, closed) = self.comma_list(Tk::RBrace, &mut specifier, false)?;
        if !closed {
            return Err(ParseError::refused("named imports the file ends inside", self.current.offset));
        }
        Ok(Self::dense(specs))
    }

    fn parse_export_declaration(&mut self, decorators: Vec<NodeId>) -> P<NodeId> {
        let offset = self.current.offset;
        self.expect(Tk::Export)?;
        let mut class_decorators = decorators;
        class_decorators.extend(self.parse_decorators()?);

        if self.eat(Tk::Default).is_some() {
            class_decorators.extend(self.parse_decorators()?);
            if let Some(decl) = self.parse_exported_declaration(class_decorators)? {
                return Ok(self.add(Js::ExportDefaultDeclaration { declaration: Some(decl) }, offset));
            }
            let expr = self.parse_assignment_expression()?;
            self.eat_semicolon()?;
            return Ok(self.add(Js::ExportDefaultDeclaration { declaration: Some(expr) }, offset));
        }

        if self.at(Tk::Star) {
            self.advance();
            let mut exported = None;
            if self.at(Tk::As) {
                self.advance();
                exported = Some(self.parse_module_export_name()?);
            }
            self.expect_contextual("from")?;
            let source = self.module_specifier()?;
            let (keyword, attributes) = self.parse_import_attributes()?;
            self.eat_semicolon()?;
            return Ok(self.add(Js::ExportAllDeclaration { source: Some(source), exported, attributes, attributes_keyword: keyword }, offset));
        }

        if self.at(Tk::LBrace) {
            return self.parse_export_named(offset);
        }

        if self.at_any(&[Tk::Var, Tk::Let, Tk::Const]) {
            let declaration = self.parse_variable_declaration()?;
            return Ok(self.add(
                Js::ExportNamedDeclaration {
                    declaration: Some(declaration),
                    specifiers: Vec::new(),
                    source: None,
                    attributes: Vec::new(),
                    attributes_keyword: String::new(),
                },
                offset,
            ));
        }
        if let Some(decl) = self.parse_exported_declaration(class_decorators)? {
            return Ok(self.add(
                Js::ExportNamedDeclaration {
                    declaration: Some(decl),
                    specifiers: Vec::new(),
                    source: None,
                    attributes: Vec::new(),
                    attributes_keyword: String::new(),
                },
                offset,
            ));
        }
        Err(ParseError::refused("expected an export", self.current.offset))
    }

    fn parse_exported_declaration(&mut self, decorators: Vec<NodeId>) -> P<Option<NodeId>> {
        if self.at(Tk::Function) {
            return self.parse_function_impl(true, false, None).map(Some);
        }
        if self.at(Tk::Class) {
            return self.parse_class_impl(true, decorators).map(Some);
        }
        if self.at_async_function() {
            let start = self.current.offset;
            self.advance();
            return self.parse_function_impl(true, true, Some(start)).map(Some);
        }
        Ok(None)
    }

    fn parse_export_named(&mut self, offset: usize) -> P<NodeId> {
        self.expect(Tk::LBrace)?;
        let mut specifier = |p: &mut JsParser<'t>| -> P<NodeId> {
            let spec_offset = p.current.offset;
            let local = p.parse_module_export_name()?;
            let mut exported = local;
            if p.at(Tk::As) {
                p.advance();
                exported = p.parse_module_export_name()?;
            }
            Ok(p.add(Js::ExportSpecifier { local: Some(local), exported: Some(exported) }, spec_offset))
        };
        let (specifiers, _, closed) = self.comma_list(Tk::RBrace, &mut specifier, false)?;
        if !closed {
            return Err(ParseError::refused("named exports the file ends inside", self.current.offset));
        }
        let specifiers = Self::dense(specifiers);
        let mut source = None;
        let mut keyword = String::new();
        let mut attributes = Vec::new();
        if self.at(Tk::From) {
            self.advance();
            source = Some(self.module_specifier()?);
            let (k, a) = self.parse_import_attributes()?;
            keyword = k;
            attributes = a;
        }
        if source.is_none()
            && specifiers.iter().any(|s| match self.tree.kind(*s) {
                Js::ExportSpecifier { local: Some(local), .. } => matches!(self.tree.kind(*local), Js::StringLiteral { .. }),
                _ => false,
            })
        {
            self.recovered = true;
        }
        self.eat_semicolon()?;
        Ok(self.add(Js::ExportNamedDeclaration { declaration: None, specifiers, source, attributes, attributes_keyword: keyword }, offset))
    }

    fn at_async_function(&mut self) -> bool {
        self.at(Tk::Async) && self.peek_kind() == Tk::Function && !self.ahead_newline
    }

    fn expect_contextual(&mut self, keyword: &str) -> P<()> {
        if self.at(Tk::From) && keyword == "from" {
            self.advance();
            return Ok(());
        }
        if self.at(Tk::As) && keyword == "as" {
            self.advance();
            return Ok(());
        }
        if self.at(Tk::Identifier) && self.current.value == keyword {
            self.advance();
            return Ok(());
        }
        Err(ParseError::refused(format!("expected {}", keyword), self.current.offset))
    }

    // ------------------------------------------------------------------------------------------
    // Expressions
    // ------------------------------------------------------------------------------------------

    fn parse_expression(&mut self) -> P<NodeId> {
        let expr = self.parse_assignment_expression()?;
        if self.at(Tk::Comma) {
            let mut expressions = vec![expr];
            while self.eat(Tk::Comma).is_some() {
                expressions.push(self.parse_assignment_expression()?);
            }
            let offset = self.offset_of(expr);
            return Ok(self.add(Js::SequenceExpression { expressions }, offset));
        }
        Ok(expr)
    }

    fn parse_assignment_expression(&mut self) -> P<NodeId> {
        if self.at(Tk::Yield) && self.context.yield_is_operator {
            return self.parse_yield_expression();
        }
        let mut left = self.nested(EXPRESSION_COST, |p| p.parse_conditional_expression())?;
        if self.current.kind.is_assignment() {
            let op = self.advance().value;
            let right = self.parse_assignment_expression()?;
            if op == "=" {
                left = self.to_param(left);
            }
            let offset = self.offset_of(left);
            return Ok(self.add(Js::AssignmentExpression { left: Some(left), operator: op, right: Some(right) }, offset));
        }
        Ok(left)
    }

    fn parse_conditional_expression(&mut self) -> P<NodeId> {
        let expr = self.parse_binary_expression(0)?;
        if self.eat(Tk::Question).is_some() {
            let consequent = self.with_no_in(false, |p| p.parse_assignment_expression())?;
            if self.eat(Tk::Colon).is_none() {
                return Err(ParseError::refused("expected :", self.current.offset));
            }
            let alternate = self.parse_assignment_expression()?;
            let offset = self.offset_of(expr);
            return Ok(self.add(
                Js::ConditionalExpression { test: Some(expr), consequent: Some(consequent), alternate: Some(alternate) },
                offset,
            ));
        }
        Ok(expr)
    }

    fn parse_binary_expression(&mut self, min_prec: u32) -> P<NodeId> {
        let mut left = self.parse_unary_expression()?;
        loop {
            let Some((prec, logical)) = binary_prec(self.current.kind) else { break };
            if prec < min_prec {
                break;
            }
            if self.no_in && self.at(Tk::In) {
                break;
            }
            let op = self.advance().value;
            let next_prec = if prec == PREC_EXPONENTIATION { prec } else { prec + 1 };
            let right = self.nested(EXPRESSION_COST, |p| p.parse_binary_expression(next_prec))?;
            self.no_arrow_operand(right)?;
            let offset = self.offset_of(left);
            let kind = if logical {
                Js::LogicalExpression { left: Some(left), operator: op, right: Some(right) }
            } else {
                Js::BinaryExpression { left: Some(left), operator: op, right: Some(right) }
            };
            left = self.add(kind, offset);
        }
        Ok(left)
    }

    fn no_arrow_operand(&self, operand: NodeId) -> P<()> {
        if matches!(self.tree.kind(operand), Js::ArrowFunctionExpression { .. }) {
            return Err(ParseError::refused("an arrow function as an operand", self.offset_of(operand)));
        }
        Ok(())
    }

    fn parse_unary_expression(&mut self) -> P<NodeId> {
        self.nested(EXPRESSION_COST, |p| p.read_unary_expression())
    }

    fn read_unary_expression(&mut self) -> P<NodeId> {
        if self.at_any(&[Tk::Bang, Tk::Tilde, Tk::Typeof, Tk::Void, Tk::Delete, Tk::Plus, Tk::Minus]) {
            let tok = self.advance();
            let operand = self.parse_unary_expression()?;
            self.no_arrow_operand(operand)?;
            return Ok(self.add(Js::UnaryExpression { operator: tok.value, operand: Some(operand), prefix: true }, tok.offset));
        }
        if self.at(Tk::Await) && self.context.await_reading == AwaitReading::Operator {
            let tok = self.advance();
            let operand = self.parse_unary_expression()?;
            self.no_arrow_operand(operand)?;
            return Ok(self.add(Js::AwaitExpression { argument: Some(operand) }, tok.offset));
        }
        self.parse_update_expression()
    }

    fn is_simple_reference(&self, node: NodeId) -> bool {
        let mut current = Some(node);
        while let Some(Js::ParenthesizedExpression { expression, .. }) = current.map(|c| self.tree.kind(c)) {
            current = *expression;
        }
        let Some(mut current) = current else { return false };
        match self.tree.kind(current) {
            Js::Identifier { .. } => return true,
            Js::MemberExpression { .. } | Js::CallExpression { .. } => {}
            _ => return false,
        }
        loop {
            let next = match self.tree.kind(current) {
                Js::MemberExpression { optional, object, .. } => {
                    if *optional {
                        return false;
                    }
                    *object
                }
                Js::CallExpression { optional, callee, .. } => {
                    if *optional {
                        return false;
                    }
                    *callee
                }
                _ => return true,
            };
            match next {
                Some(n) => current = n,
                None => return true,
            }
        }
    }

    fn parse_update_expression(&mut self) -> P<NodeId> {
        if self.at_any(&[Tk::Inc, Tk::Dec]) {
            let tok = self.advance();
            let argument = self.parse_call_expression()?;
            if !self.is_simple_reference(argument) {
                self.recovered = true;
            }
            return Ok(self.add(Js::UpdateExpression { operator: tok.value, argument: Some(argument), prefix: true }, tok.offset));
        }
        let expr = self.parse_call_expression()?;
        if !self.preceded_by_newline && self.at_any(&[Tk::Inc, Tk::Dec]) {
            let tok = self.advance();
            if !self.is_simple_reference(expr) {
                self.recovered = true;
            }
            let offset = self.offset_of(expr);
            return Ok(self.add(Js::UpdateExpression { operator: tok.value, argument: Some(expr), prefix: false }, offset));
        }
        Ok(expr)
    }

    fn member(&mut self, object: NodeId, property: NodeId, computed: bool, optional: bool) -> NodeId {
        let offset = self.offset_of(object);
        self.add(Js::MemberExpression { object: Some(object), property: Some(property), computed, optional }, offset)
    }

    fn parse_call_expression(&mut self) -> P<NodeId> {
        let mut expr = self.parse_new_expression()?;
        if matches!(self.tree.kind(expr), Js::ArrowFunctionExpression { .. }) {
            return Ok(expr);
        }
        loop {
            if self.at(Tk::LParen) {
                expr = self.parse_call_arguments(expr, false)?;
            } else if self.eat(Tk::Dot).is_some() {
                let prop = self.member_property()?;
                expr = self.member(expr, prop, false, false);
            } else if self.at(Tk::LBracket) {
                let key = self.parse_computed_member_key()?;
                expr = self.member(expr, key, true, false);
            } else if self.at(Tk::QuestionDot) || (self.at(Tk::Question) && self.peek_kind() == Tk::Dot) {
                if self.eat(Tk::QuestionDot).is_none() {
                    self.recovered = true;
                    self.advance();
                    self.advance();
                }
                if self.at(Tk::LParen) {
                    expr = self.parse_call_arguments(expr, true)?;
                } else if self.at(Tk::LBracket) {
                    let key = self.parse_computed_member_key()?;
                    expr = self.member(expr, key, true, true);
                } else {
                    let prop = self.member_property()?;
                    expr = self.member(expr, prop, false, true);
                }
            } else if self.at_any(&[Tk::TemplateFull, Tk::TemplateHead]) {
                let quasi = self.parse_template_literal()?;
                let offset = self.offset_of(expr);
                expr = self.add(Js::TaggedTemplateExpression { tag: Some(expr), quasi: Some(quasi) }, offset);
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn member_property(&mut self) -> P<NodeId> {
        let tok = self.current.clone();
        if tok.kind == Tk::PrivateIdentifier {
            self.advance();
            return Ok(self.private_identifier(&tok, tok.offset));
        }
        if tok.kind == Tk::Identifier || tok.kind.is_keyword() {
            self.advance();
            return Ok(self.name_or_error(&tok.value, tok.offset, true));
        }
        Err(ParseError::refused("expected a property name", tok.offset))
    }

    fn parse_computed_member_key(&mut self) -> P<NodeId> {
        self.expect(Tk::LBracket)?;
        let key = self.with_no_in(false, |p| p.parse_expression())?;
        self.expect(Tk::RBracket)?;
        Ok(key)
    }

    fn parse_argument_list(&mut self) -> P<(Vec<NodeId>, bool)> {
        let (args, _, closed) = self.with_no_in(false, |p| p.comma_list(Tk::RParen, &mut |p| p.parse_element_expression(), false))?;
        Ok((Self::dense(args), closed))
    }

    fn parse_element_expression(&mut self) -> P<NodeId> {
        if self.at(Tk::Ellipsis) {
            let offset = self.current.offset;
            self.advance();
            let argument = self.parse_assignment_expression()?;
            return Ok(self.add(Js::SpreadElement { argument: Some(argument) }, offset));
        }
        self.parse_assignment_expression()
    }

    fn parse_call_arguments(&mut self, callee: NodeId, optional: bool) -> P<NodeId> {
        self.expect(Tk::LParen)?;
        let (arguments, closed) = self.parse_argument_list()?;
        let offset = self.offset_of(callee);
        let call = self.add(Js::CallExpression { callee: Some(callee), arguments, optional, terminated: true }, offset);
        Ok(self.closed(call, closed))
    }

    fn parse_new_expression(&mut self) -> P<NodeId> {
        self.nested(EXPRESSION_COST, |p| p.read_new_expression())
    }

    fn read_new_expression(&mut self) -> P<NodeId> {
        if !self.at(Tk::New) {
            return self.parse_primary_expression();
        }
        let offset = self.current.offset;
        self.advance();
        if self.at(Tk::Dot) {
            self.advance();
            let object = self.add(Js::identifier("new"), offset);
            let property = self.member_property()?;
            return Ok(self.add(Js::MemberExpression { object: Some(object), property: Some(property), computed: false, optional: false }, offset));
        }
        let mut callee;
        if self.at(Tk::Async) && !self.at_async_function() {
            let tok = self.advance();
            callee = self.name_or_error(&tok.value, tok.offset, false);
        } else {
            callee = self.parse_new_expression()?;
            self.no_arrow_operand(callee)?;
        }
        loop {
            if self.eat(Tk::Dot).is_some() {
                let prop = self.member_property()?;
                callee = self.member(callee, prop, false, false);
            } else if self.at(Tk::LBracket) {
                let key = self.parse_computed_member_key()?;
                callee = self.member(callee, key, true, false);
            } else {
                break;
            }
        }
        let mut arguments = Vec::new();
        let mut closed = true;
        if self.at(Tk::LParen) {
            self.advance();
            let (a, c) = self.parse_argument_list()?;
            arguments = a;
            closed = c;
        }
        let new = self.add(Js::NewExpression { callee: Some(callee), arguments, terminated: true }, offset);
        Ok(self.closed(new, closed))
    }

    fn parse_primary_expression(&mut self) -> P<NodeId> {
        let mut tok = self.current.clone();
        let offset = tok.offset;

        if self.at(Tk::Async) {
            return self.parse_async_expression();
        }
        if self.at_binding_identifier() {
            self.advance();
            if self.at(Tk::Arrow) && !self.preceded_by_newline {
                self.advance();
                let param = self.name_or_error(&tok.value, offset, false);
                let body = self.parse_arrow_body(false)?;
                return Ok(self.arrow(vec![param], body, offset, false));
            }
            return Ok(self.name_or_error(&tok.value, offset, false));
        }
        if self.at(Tk::PrivateIdentifier) {
            self.advance();
            return Ok(self.private_identifier(&tok, offset));
        }
        if self.at(Tk::Import) {
            return self.parse_import_expression(offset);
        }
        if self.at_any(&[Tk::Integer, Tk::Float, Tk::BigInt]) {
            return self.parse_numeral();
        }
        if self.current.kind.is_string() {
            return self.parse_string_literal();
        }
        if self.at_any(&[Tk::Slash, Tk::SlashAssign]) {
            self.rescan_as_regexp();
            tok = self.current.clone();
        }
        if self.at(Tk::RegExp) {
            self.advance();
            let raw = tok.value.clone();
            let chars: Vec<char> = raw.chars().collect();
            if !tok.terminated {
                let pattern: String = chars[1..].iter().collect();
                let literal = self.add(Js::RegExpLiteral { pattern, flags: String::new(), raw, terminated: true }, offset);
                self.file_ends_inside(literal);
                return Ok(literal);
            }
            let last_slash = chars.iter().rposition(|c| *c == '/').unwrap_or(0);
            let pattern: String = if last_slash >= 1 { chars[1..last_slash].iter().collect() } else { String::new() };
            let flags: String = chars[last_slash + 1..].iter().collect();
            return Ok(self.add(Js::RegExpLiteral { pattern, flags, raw, terminated: true }, offset));
        }
        if self.at_any(&[Tk::TemplateFull, Tk::TemplateHead]) {
            return self.parse_template_literal();
        }
        match self.current.kind {
            Tk::True | Tk::False => {
                let value = self.at(Tk::True);
                self.advance();
                return Ok(self.add(Js::BooleanLiteral { value }, offset));
            }
            Tk::Null => {
                self.advance();
                return Ok(self.add(Js::NullLiteral {}, offset));
            }
            Tk::This => {
                self.advance();
                return Ok(self.add(Js::ThisExpression {}, offset));
            }
            Tk::Super => {
                self.advance();
                return Ok(self.add(Js::identifier("super"), offset));
            }
            Tk::LBracket => return self.parse_array_literal(),
            Tk::LBrace => return self.parse_object_literal(),
            Tk::LParen => return self.parse_paren_or_arrow(),
            Tk::Function => return self.parse_function_impl(false, false, None),
            Tk::Class => return self.parse_class_impl(false, Vec::new()),
            _ => {}
        }
        Err(ParseError::refused("unexpected token", offset))
    }

    fn parse_string_literal(&mut self) -> P<NodeId> {
        let tok = self.current.clone();
        if self.line_ended_string(&tok) {
            return Err(ParseError::refused("a string literal the line ends inside", tok.offset));
        }
        self.advance();
        let chars: Vec<char> = tok.value.chars().collect();
        let end = if tok.terminated { chars.len().saturating_sub(1) } else { chars.len() };
        let body: String = if end > 1 { chars[1..end].iter().collect() } else { String::new() };
        let literal = self.add(Js::StringLiteral { value: decode_js_string_body(&body), raw: tok.value.clone(), terminated: true }, tok.offset);
        if !tok.terminated {
            self.file_ends_inside(literal);
        }
        Ok(literal)
    }

    fn template_element(&mut self, tok: &Token, tail: bool) -> NodeId {
        let chars: Vec<char> = tok.value.chars().collect();
        let end = if tok.terminated { chars.len().saturating_sub(if tail { 1 } else { 2 }) } else { chars.len() };
        let text: String = if end > 1 { chars[1..end].iter().collect() } else { String::new() };
        let element =
            self.add(Js::TemplateElement { value: decode_js_template_body(&text), raw: text, tail, terminated: true, opened: true }, tok.offset);
        if !tok.terminated {
            self.file_ends_inside(element);
        }
        element
    }

    fn parse_template_literal(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        let mut quasis = Vec::new();
        let mut expressions = Vec::new();
        if self.at(Tk::TemplateFull) {
            let tok = self.advance();
            quasis.push(self.template_element(&tok, true));
            return Ok(self.add(Js::TemplateLiteral { quasis, expressions }, offset));
        }
        let tok = self.advance();
        quasis.push(self.template_element(&tok, false));
        let resumes = [Tk::TemplateMiddle, Tk::TemplateTail, Tk::Eof];
        loop {
            let boundary = template_hole_boundary();
            let hole = self.with_no_in(false, |p| {
                let mut hole = |p: &mut JsParser<'t>| -> P<NodeId> {
                    let expression = p.parse_expression()?;
                    if !p.at_any(&resumes) {
                        return Err(ParseError::refused("expected the template to resume", p.current.offset));
                    }
                    Ok(expression)
                };
                match p.read_item(&mut hole, &boundary, false) {
                    Ok(item) => Ok(item),
                    Err(error) if error.is_refusal() => {
                        if !p.at_any(&resumes) {
                            return Err(error);
                        }
                        let at = p.current.offset;
                        Ok(p.add(Js::error_node("", error.message()), at))
                    }
                    Err(error) => Err(error),
                }
            })?;
            expressions.push(hole);
            if self.at(Tk::TemplateTail) {
                let tok = self.advance();
                quasis.push(self.template_element(&tok, true));
                break;
            } else if self.at(Tk::TemplateMiddle) {
                let tok = self.advance();
                quasis.push(self.template_element(&tok, false));
            } else if self.at(Tk::Eof) {
                let at = self.current.offset;
                let tail =
                    self.add(Js::TemplateElement { value: Some(String::new()), raw: String::new(), tail: true, terminated: true, opened: false }, at);
                self.file_ends_inside(tail);
                quasis.push(tail);
                break;
            } else {
                return Err(ParseError::refused("expected the template to resume", self.current.offset));
            }
        }
        Ok(self.add(Js::TemplateLiteral { quasis, expressions }, offset))
    }

    fn parse_array_literal(&mut self) -> P<NodeId> {
        let (offset, elements, closed) = self.with_no_in(false, |p| {
            let offset = p.current.offset;
            p.expect(Tk::LBracket)?;
            let (elements, _, closed) = p.comma_list(Tk::RBracket, &mut |p| p.parse_element_expression(), true)?;
            Ok((offset, elements, closed))
        })?;
        let node = self.add(Js::ArrayExpression { elements, terminated: true }, offset);
        Ok(self.closed(node, closed))
    }

    fn parse_object_literal(&mut self) -> P<NodeId> {
        let (offset, properties, closed) = self.with_no_in(false, |p| {
            let offset = p.current.offset;
            p.expect(Tk::LBrace)?;
            let mut member = |p: &mut JsParser<'t>| -> P<NodeId> {
                if p.at(Tk::Ellipsis) {
                    let so = p.current.offset;
                    p.advance();
                    let argument = p.parse_assignment_expression()?;
                    return Ok(p.add(Js::SpreadElement { argument: Some(argument) }, so));
                }
                p.parse_object_property()
            };
            let (properties, _, closed) = p.comma_list(Tk::RBrace, &mut member, false)?;
            Ok((offset, properties, closed))
        })?;
        let node = self.add(Js::ObjectExpression { properties: Self::dense(properties), terminated: true }, offset);
        Ok(self.closed(node, closed))
    }

    fn parse_object_property(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        let is_generator = self.eat(Tk::Star).is_some();

        if self.at(Tk::Identifier) && (self.current.value == "get" || self.current.value == "set") && !is_generator {
            let kind_val = if self.current.value == "get" { PropertyKind::Get } else { PropertyKind::Set };
            let saved = self.current.clone();
            self.advance();
            if self.at(Tk::LParen) {
                let key = self.add(Js::identifier(saved.value.clone()), saved.offset);
                return self.make_method_property(key, PropertyKind::Init, false, offset, false, false);
            }
            if self.at_any(&[Tk::Colon, Tk::Comma, Tk::RBrace, Tk::Equals]) {
                let key = self.add(Js::identifier(saved.value.clone()), saved.offset);
                return self.finish_property_value(key, false, offset);
            }
            let (key, computed) = self.parse_property_key(false)?;
            return self.make_method_property(key, kind_val, false, offset, computed, false);
        }

        if self.at(Tk::Async) && !is_generator {
            let saved = self.current.clone();
            self.advance();
            if self.preceded_by_newline || self.at_any(&[Tk::Colon, Tk::Comma, Tk::RBrace, Tk::Equals, Tk::LParen]) {
                if self.at(Tk::LParen) {
                    let key = self.add(Js::identifier("async"), saved.offset);
                    return self.make_method_property(key, PropertyKind::Init, false, offset, false, false);
                }
                let key = self.add(Js::identifier("async"), saved.offset);
                return self.finish_property_value(key, false, offset);
            }
            let generator = self.eat(Tk::Star).is_some();
            let (key, computed) = self.parse_property_key(false)?;
            return self.make_method_property(key, PropertyKind::Init, generator, offset, computed, true);
        }

        let (key, computed) = self.parse_property_key(false)?;
        if is_generator || self.at(Tk::LParen) {
            return self.make_method_property(key, PropertyKind::Init, is_generator, offset, computed, false);
        }
        self.finish_property_value(key, computed, offset)
    }

    fn finish_property_value(&mut self, key: NodeId, computed: bool, offset: usize) -> P<NodeId> {
        if self.eat(Tk::Colon).is_some() {
            let value = self.parse_assignment_expression()?;
            return Ok(self.add(Self::property(key, value, computed, false), offset));
        }
        if !computed && self.at(Tk::Equals) {
            let value = self.with_default(key)?;
            return Ok(self.add(Self::property(key, value, computed, true), offset));
        }
        Ok(self.add(Self::property(key, key, computed, true), offset))
    }

    fn make_method_property(
        &mut self,
        key: NodeId,
        kind: PropertyKind,
        is_generator: bool,
        offset: usize,
        computed: bool,
        is_async: bool,
    ) -> P<NodeId> {
        let value = self.parse_method_function(is_async, is_generator, offset)?;
        Ok(self.add(Js::Property { key: Some(key), value: Some(value), computed, shorthand: false, method: true, kind }, offset))
    }

    fn parse_property_key(&mut self, class_element: bool) -> P<(NodeId, bool)> {
        if self.at(Tk::LBracket) {
            self.advance();
            let key = self.parse_assignment_expression()?;
            self.expect(Tk::RBracket)?;
            return Ok((key, true));
        }
        Ok((self.parse_property_name(class_element)?, false))
    }

    fn parse_property_name(&mut self, class_element: bool) -> P<NodeId> {
        let tok = self.current.clone();
        if self.at_any(&[Tk::Integer, Tk::Float, Tk::BigInt]) {
            return self.parse_numeral();
        }
        if self.current.kind.is_string() {
            return self.parse_string_literal();
        }
        if self.at(Tk::PrivateIdentifier) {
            if !class_element {
                self.recovered = true;
            }
            self.advance();
            return Ok(self.private_identifier(&tok, tok.offset));
        }
        if !self.at_identifier_name() {
            return Err(ParseError::refused("expected a property name", tok.offset));
        }
        self.advance();
        Ok(self.name_or_error(&tok.value, tok.offset, true))
    }

    fn parse_paren_or_arrow(&mut self) -> P<NodeId> {
        self.with_no_in(false, |p| {
            let offset = p.current.offset;
            p.expect(Tk::LParen)?;
            let mut item = |p: &mut JsParser<'t>| -> P<NodeId> {
                if p.at(Tk::Ellipsis) {
                    return p.parse_rest_element();
                }
                p.parse_assignment_expression()
            };
            let (items, trailing_comma, closed) = p.comma_list(Tk::RParen, &mut item, false)?;
            let items = Self::dense(items);
            let head_only = items.is_empty() || trailing_comma || matches!(p.tree.kind(*items.last().unwrap()), Js::RestElement { .. });
            let body;
            if closed && p.at(Tk::Arrow) && !p.preceded_by_newline {
                p.advance();
                body = p.parse_arrow_body(false)?;
            } else if head_only {
                return Err(ParseError::refused("a parameter list with no arrow behind it", p.current.offset));
            } else {
                let expression = if items.len() == 1 { items[0] } else { p.add(Js::SequenceExpression { expressions: items }, offset) };
                let node = p.add(Js::ParenthesizedExpression { expression: Some(expression), terminated: true }, offset);
                return Ok(p.closed(node, closed));
            }
            let params: Vec<NodeId> = items.into_iter().map(|i| p.to_param(i)).collect();
            Ok(p.arrow(params, body, offset, false))
        })
    }

    fn arrow(&mut self, params: Vec<NodeId>, body: NodeId, offset: usize, is_async: bool) -> NodeId {
        let arrow =
            self.add(Js::ArrowFunctionExpression { params, body: Some(body), is_async, source_text: None, source_name: None }, offset);
        self.record_source(arrow, offset);
        arrow
    }

    fn parse_arrow_body(&mut self, is_async: bool) -> P<NodeId> {
        let context = arrow_body_context(is_async, self.context);
        self.with_context(context, |p| {
            if p.at(Tk::LBrace) {
                return p.parse_block_statement();
            }
            p.parse_assignment_expression()
        })
    }

    #[allow(clippy::wrong_self_convention)]
    fn to_param(&mut self, expr: NodeId) -> NodeId {
        let offset = self.offset_of(expr);
        match self.tree.kind(expr).clone() {
            Js::Identifier { .. } => expr,
            Js::AssignmentExpression { left, operator, right } if operator == "=" => {
                let left = left.map(|l| self.to_param(l));
                self.add(Js::AssignmentPattern { left, right }, offset)
            }
            Js::SpreadElement { argument } => {
                let argument = argument.map(|a| self.to_param(a));
                self.add(Js::RestElement { argument }, offset)
            }
            Js::ArrayExpression { elements, .. } => {
                let elements: Vec<Option<NodeId>> = elements.into_iter().map(|e| e.map(|e| self.to_param(e))).collect();
                self.add(Js::ArrayPattern { elements, terminated: true }, offset)
            }
            Js::ObjectExpression { properties, .. } => {
                let mut props = Vec::new();
                for prop in properties {
                    match self.tree.kind(prop).clone() {
                        Js::SpreadElement { argument } => {
                            let argument = argument.map(|a| self.to_param(a));
                            let po = self.offset_of(prop);
                            props.push(self.add(Js::RestElement { argument }, po));
                            continue;
                        }
                        Js::Property { kind: PropertyKind::Init, method: false, value: Some(value), .. } => {
                            let converted = self.to_param(value);
                            if let Js::Property { value, .. } = self.tree.kind_mut(prop) {
                                *value = Some(converted);
                            }
                            self.tree.adopt(prop, converted);
                        }
                        _ => {}
                    }
                    props.push(prop);
                }
                self.add(Js::ObjectPattern { properties: props, terminated: true }, offset)
            }
            _ => expr,
        }
    }

    fn parse_async_expression(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        self.advance();
        self.parse_expression_starting_with_async(offset)
    }

    fn parse_expression_starting_with_async(&mut self, offset: usize) -> P<NodeId> {
        if !self.preceded_by_newline {
            if self.at(Tk::Function) {
                return self.parse_function_impl(false, true, Some(offset));
            }
            if self.at(Tk::Arrow) {
                self.advance();
                let param = self.add(Js::identifier("async"), offset);
                let body = self.parse_arrow_body(false)?;
                return Ok(self.arrow(vec![param], body, offset, false));
            }
            if self.at_binding_identifier() && self.peek_kind() == Tk::Arrow && !self.ahead_newline {
                let tok = self.advance();
                self.advance();
                let param = self.name_or_error(&tok.value, tok.offset, false);
                let body = self.parse_arrow_body(true)?;
                return Ok(self.arrow(vec![param], body, offset, true));
            }
            if self.at(Tk::LParen) {
                self.advance();
                let (args, closed) = self.parse_argument_list()?;
                if closed && self.at(Tk::Arrow) && !self.preceded_by_newline {
                    self.advance();
                    let params: Vec<NodeId> = args.into_iter().map(|a| self.to_param(a)).collect();
                    let body = self.parse_arrow_body(true)?;
                    return Ok(self.arrow(params, body, offset, true));
                }
                let callee = self.add(Js::identifier("async"), offset);
                let call = self.add(Js::CallExpression { callee: Some(callee), arguments: args, optional: false, terminated: true }, offset);
                return Ok(self.closed(call, closed));
            }
        }
        Ok(self.add(Js::identifier("async"), offset))
    }

    fn parse_yield_expression(&mut self) -> P<NodeId> {
        let offset = self.current.offset;
        self.advance();
        if self.preceded_by_newline {
            return Ok(self.add(Js::YieldExpression { argument: None, delegate: false }, offset));
        }
        let delegate = self.eat(Tk::Star).is_some();
        let mut argument = None;
        if !self.at_any(&[
            Tk::Semicolon,
            Tk::RBrace,
            Tk::RParen,
            Tk::RBracket,
            Tk::Comma,
            Tk::Colon,
            Tk::TemplateMiddle,
            Tk::TemplateTail,
            Tk::Eof,
        ]) {
            argument = Some(self.parse_assignment_expression()?);
        }
        Ok(self.add(Js::YieldExpression { argument, delegate }, offset))
    }
}
