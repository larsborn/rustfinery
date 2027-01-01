//! The PHP parser: a port of `refinery.lib.scripts.php.parser`.
//!
//! A recursive descent parser that never rejects its input. Every method mirrors the method of
//! the same name in the reference, including what it does with tokens it does not expect,
//! because the tree it builds for malformed input is what the unit prints.
//!
//! Three ways out of a method exist in the reference, and all of them are visible:
//!
//! - It returns.
//! - It raises `RecursionError`, and the unit returns its input unchanged. Every method here
//!   enters one frame of the reference ([`Parser::framed`]), and every helper probes the frames
//!   below it, so a script nested too deeply takes the same way out ([`Halt::Abandoned`]).
//! - It raises another exception (a number literal that `int` or `float` refuses).
//!   `_parse_statement_list` catches it and drops the statement ([`Halt::Raised`]).

use std::collections::HashMap;

use num_bigint::BigInt;
use num_traits::{Num, Zero};

use super::lexer::{decode_php_double_quoted, decode_php_single_quoted, Lexer};
use super::model::*;
use super::token::{Tk, Token};
use crate::scripts::base::{pynum, pystr, NodeId};

/// Why a parser method did not return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Halt {
    /// `RecursionError`: the parse is over; the tree has noted the failure.
    Abandoned,
    /// Any other exception: the statement list that is being read drops its statement.
    Raised,
}

type P<T> = Result<T, Halt>;

/// The frames of building a node: `__init__`, `__post_init__`, `_compute_children` and
/// `_classify_fields`.
const NODE_FRAMES: usize = 4;

/// The C recursion budget of the reference interpreter (CPython 3.13) that is left when the
/// parser runs below `Unit.act`. A call of a bound method with star arguments
/// (`self._parse_statement_list(*terminators)`, `self._at(*stop)`) is not inlined by the
/// interpreter: it enters the evaluation loop again through C and takes one unit of this
/// budget besides its frame. Only the alternative syntax (`if (1): ... endif;`) nests such
/// calls, so a deep nest of it raises `RecursionError` far below the frame limit. Calibrated
/// with `temp/php/calib.py` (`if_alt`, `while_alt`, `for_alt`): 1497 nested `if (1):` pass,
/// 1498 do not.
const C_BUDGET: usize = 1498;

/// `_BINARY_PREC`: precedence, right associative, non associative.
fn binary_prec(kind: Tk) -> Option<(u32, bool, bool)> {
    Some(match kind {
        Tk::Coalesce => (11, true, false),
        Tk::BooleanOr => (12, false, false),
        Tk::BooleanAnd => (13, false, false),
        Tk::Pipe => (14, false, false),
        Tk::Caret => (15, false, false),
        Tk::Amp => (16, false, false),
        Tk::IsEqual | Tk::IsNotEqual | Tk::IsIdentical | Tk::IsNotIdentical | Tk::Spaceship => (17, false, true),
        Tk::Lt | Tk::IsSmallerOrEqual | Tk::Gt | Tk::IsGreaterOrEqual => (18, false, true),
        Tk::Dot => (20, false, false),
        Tk::Sl | Tk::Sr => (21, false, false),
        Tk::Plus | Tk::Minus => (22, false, false),
        Tk::Star | Tk::Slash | Tk::Percent => (23, false, false),
        Tk::Pow => (27, true, false),
        _ => return None,
    })
}

/// `_LOGICAL_PREC`.
fn logical_prec(kind: Tk) -> Option<u32> {
    match kind {
        Tk::LogicalOr => Some(1),
        Tk::LogicalXor => Some(2),
        Tk::LogicalAnd => Some(3),
        _ => None,
    }
}

/// `_ASSIGN_OPS`.
fn assign_op(kind: Tk) -> Option<&'static str> {
    match kind {
        Tk::Equals
        | Tk::PlusEqual
        | Tk::MinusEqual
        | Tk::MulEqual
        | Tk::DivEqual
        | Tk::ModEqual
        | Tk::PowEqual
        | Tk::ConcatEqual
        | Tk::AndEqual
        | Tk::OrEqual
        | Tk::XorEqual
        | Tk::SlEqual
        | Tk::SrEqual
        | Tk::CoalesceEqual => Some(kind.value()),
        _ => None,
    }
}

/// `_CAST_TEXT`.
fn cast_text(kind: Tk) -> Option<&'static str> {
    Some(match kind {
        Tk::IntCast => "int",
        Tk::FloatCast => "float",
        Tk::StringCast => "string",
        Tk::ArrayCast => "array",
        Tk::ObjectCast => "object",
        Tk::BoolCast => "bool",
        Tk::UnsetCast => "unset",
        _ => return None,
    })
}

/// `_MODIFIER_KINDS`.
fn is_modifier(kind: Tk) -> bool {
    matches!(kind, Tk::Public | Tk::Protected | Tk::Private | Tk::Static | Tk::Abstract | Tk::Final | Tk::Readonly | Tk::Var)
}

/// `_INCLUDE_KEYWORDS`.
fn include_keyword(kind: Tk) -> Option<&'static str> {
    match kind {
        Tk::Include | Tk::IncludeOnce | Tk::Require | Tk::RequireOnce => Some(kind.value()),
        _ => None,
    }
}

/// `_SEMI_RESERVED`: every keyword except the magic constants.
fn is_semi_reserved(kind: Tk) -> bool {
    kind.is_keyword() && !kind.is_magic_constant()
}

fn is_name_start(kind: Tk) -> bool {
    kind == Tk::Identifier || is_semi_reserved(kind)
}

const CLASS_MODIFIERS: [Tk; 3] = [Tk::Abstract, Tk::Final, Tk::Readonly];

/// `_parse_int_text`; `None` where the reference raises `ValueError`.
fn parse_int_text(text: &str) -> Option<BigInt> {
    let text: String = text.chars().filter(|c| *c != '_').collect();
    if text.is_empty() {
        return Some(BigInt::zero());
    }
    let head = pystr::slice(&text, 0, 2);
    let radix = match head {
        "0x" | "0X" => Some(16),
        "0b" | "0B" => Some(2),
        "0o" | "0O" => Some(8),
        _ => None,
    };
    if let Some(radix) = radix {
        // The lexer only hands over ASCII digits of the base behind a prefix.
        return if text.len() > 2 { BigInt::from_str_radix(&text[2..], radix).ok() } else { Some(BigInt::zero()) };
    }
    if pystr::len(&text) > 1 && text.starts_with('0') {
        // `int(text, 8)` reads the decimal digits of any script and has no limit on the number
        // of digits; where it fails, `int(text, 10)` is asked.
        if let Some(ascii) = pynum::decimal_digits(&text) {
            if let Ok(value) = BigInt::from_str_radix(&ascii, 8) {
                return Some(value);
            }
        }
    }
    pynum::int_from_digits(&text).ok()
}

/// `float(text.replace('_', ''))`; `None` where the reference raises `ValueError`.
fn parse_float_text(text: &str) -> Option<f64> {
    let text: String = text.chars().filter(|c| *c != '_').collect();
    let ascii = pynum::decimal_digits(&text)?;
    ascii.parse::<f64>().ok()
}

/// `_has_interpolation`: whether a double-quoted string body contains an unescaped
/// interpolation trigger.
fn has_interpolation(body: &[char]) -> bool {
    let length = body.len();
    let mut i = 0;
    while i < length {
        let c = body[i];
        if c == '\\' {
            i += 2;
            continue;
        }
        if c == '$' && i + 1 < length && (pystr::is_alpha(body[i + 1]) || body[i + 1] == '_' || body[i + 1] == '{') {
            return true;
        }
        if c == '{' && i + 1 < length && body[i + 1] == '$' {
            return true;
        }
        i += 1;
    }
    false
}

/// `text[1:-1]`.
fn strip_quotes(text: &str) -> Vec<char> {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() < 2 {
        return Vec::new();
    }
    chars[1..chars.len() - 1].to_vec()
}

/// `PhpParser`.
pub struct Parser {
    src: Vec<char>,
    tokens: Vec<Token>,
    trivia: HashMap<usize, Vec<String>>,
    index: usize,
    errors: Vec<NodeId>,
    /// The units of [`C_BUDGET`] in use.
    c_used: usize,
    pub tree: PhpTree,
}

impl Parser {
    /// `PhpParser(source)`. The tree bounds the parse with its frame limit.
    pub fn new(source: &str, tree: PhpTree) -> Parser {
        let src: Vec<char> = source.chars().collect();
        let mut parser = Parser { src, tokens: Vec::new(), trivia: HashMap::new(), index: 0, errors: Vec::new(), c_used: 0, tree };
        parser.materialize();
        parser
    }

    fn materialize(&mut self) {
        let mut pending: Vec<String> = Vec::new();
        for tok in Lexer::new(&self.src).tokenize() {
            if matches!(tok.kind, Tk::Comment | Tk::DocComment) {
                pending.push(tok.value.to_string());
                continue;
            }
            if !pending.is_empty() {
                self.trivia.insert(self.tokens.len(), std::mem::take(&mut pending));
            }
            let end = tok.kind == Tk::Eof;
            self.tokens.push(tok);
            if end {
                break;
            }
        }
        if self.tokens.last().is_none_or(|tok| tok.kind != Tk::Eof) {
            self.tokens.push(Token::new(Tk::Eof, "", self.src.len()));
        }
    }

    /// `PhpParser.parse`: the script, or `None` when the parse was abandoned.
    pub fn parse(mut self) -> (PhpTree, Option<NodeId>) {
        let script = self
            .framed(|p| {
                let offset = p.offset()?;
                let body = p.parse_statement_list(&[Tk::Eof])?;
                let errors = p.errors.clone();
                p.node(Php::Script { body, errors }, offset)
            })
            .ok();
        (self.tree, script)
    }

    // ------------------------------------------------------------------------------------------
    // Frames
    // ------------------------------------------------------------------------------------------

    fn framed<T>(&mut self, body: impl FnOnce(&mut Parser) -> P<T>) -> P<T> {
        if !self.tree.enter(1) {
            return Err(Halt::Abandoned);
        }
        let result = body(self);
        self.tree.leave(1);
        result
    }

    /// Enters a call with star arguments, which takes a unit of [`C_BUDGET`]; answered by
    /// [`Parser::c_leave`].
    fn c_enter(&mut self) -> P<()> {
        if self.tree.failed() {
            return Err(Halt::Abandoned);
        }
        if self.c_used + 1 > C_BUDGET {
            self.tree.fail(crate::scripts::base::Failure::Recursion);
            return Err(Halt::Abandoned);
        }
        self.c_used += 1;
        Ok(())
    }

    fn c_leave(&mut self) {
        self.c_used -= 1;
    }

    /// `self._at(*stop)`: a leaf call with star arguments.
    fn at_star(&mut self, kinds: &[Tk]) -> P<bool> {
        self.c_enter()?;
        let result = self.at(kinds);
        self.c_leave();
        result
    }

    /// A call of the reference that is `frames` frames deep and returns.
    fn probe(&mut self, frames: usize) -> P<()> {
        if self.tree.probe(frames) {
            Ok(())
        } else {
            Err(Halt::Abandoned)
        }
    }

    fn node(&mut self, kind: Php, offset: usize) -> P<NodeId> {
        self.probe(NODE_FRAMES)?;
        Ok(self.tree.add_at(kind, offset as i64))
    }

    /// `node.offset` of a node this parser built.
    fn offset_of(&self, node: NodeId) -> usize {
        self.tree.offset(node).max(0) as usize
    }

    // ------------------------------------------------------------------------------------------
    // Tokens
    // ------------------------------------------------------------------------------------------

    /// `self._current.kind`.
    fn kind(&mut self) -> P<Tk> {
        self.probe(1)?;
        Ok(self.tokens[self.index].kind)
    }

    /// `self._current.offset`.
    fn offset(&mut self) -> P<usize> {
        self.probe(1)?;
        Ok(self.tokens[self.index].offset)
    }

    /// `self._current`.
    fn current(&mut self) -> P<Token> {
        self.probe(1)?;
        Ok(self.tokens[self.index].clone())
    }

    /// `self._peek(ahead).kind`.
    fn peek(&mut self, ahead: usize) -> P<Tk> {
        self.probe(1)?;
        let i = (self.index + ahead).min(self.tokens.len() - 1);
        Ok(self.tokens[i].kind)
    }

    fn at(&mut self, kinds: &[Tk]) -> P<bool> {
        self.probe(2)?;
        Ok(kinds.contains(&self.tokens[self.index].kind))
    }

    fn advance(&mut self) -> P<Token> {
        self.probe(1)?;
        let tok = self.tokens[self.index].clone();
        if self.index < self.tokens.len() - 1 {
            self.index += 1;
        }
        Ok(tok)
    }

    fn eat(&mut self, kind: Tk) -> P<bool> {
        self.probe(2)?;
        if self.tokens[self.index].kind == kind {
            if self.index < self.tokens.len() - 1 {
                self.index += 1;
            }
            return Ok(true);
        }
        Ok(false)
    }

    fn expect(&mut self, kind: Tk) -> P<Token> {
        self.framed(|p| {
            if p.kind()? == kind {
                return p.advance();
            }
            let tok = p.current()?;
            p.error(&tok, &format!("expected {}", kind.name()))?;
            Ok(Token { kind, value: tok.value, offset: tok.offset })
        })
    }

    fn error(&mut self, tok: &Token, message: &str) -> P<NodeId> {
        self.framed(|p| {
            let node = p.node(Php::ErrorNode { text: tok.value.to_string(), message: message.to_string() }, tok.offset)?;
            p.errors.push(node);
            Ok(node)
        })
    }

    fn prepend_comments(&mut self, node: NodeId, comments: Vec<String>) {
        self.tree.node_mut(node).leading_comments.splice(0..0, comments);
    }

    // ------------------------------------------------------------------------------------------
    // Statements
    // ------------------------------------------------------------------------------------------

    fn parse_statement_list(&mut self, stop: &[Tk]) -> P<Vec<NodeId>> {
        self.framed(|p| {
            let mut body: Vec<NodeId> = Vec::new();
            while !p.at_star(stop)? && !p.at(&[Tk::Eof])? {
                let mark = p.index;
                let comments = p.trivia.remove(&p.index).filter(|c| !c.is_empty());
                let stmt = match p.parse_statement() {
                    Ok(stmt) => stmt,
                    Err(Halt::Raised) => None,
                    Err(Halt::Abandoned) => return Err(Halt::Abandoned),
                };
                if let Some(stmt) = stmt {
                    if let Some(comments) = comments {
                        p.prepend_comments(stmt, comments);
                    }
                    body.push(stmt);
                } else if p.index == mark {
                    let tok = p.advance()?;
                    let error = p.error(&tok, "unexpected token")?;
                    if let Some(comments) = comments {
                        p.prepend_comments(error, comments);
                    }
                    body.push(error);
                }
                // Otherwise the comments return to a token the parser has passed: they are lost.
            }
            let trailing = p.trivia.remove(&p.index).filter(|c| !c.is_empty());
            if let (Some(trailing), Some(last)) = (trailing, body.last()) {
                p.tree.node_mut(*last).leading_comments.extend(trailing);
            }
            Ok(body)
        })
    }

    fn parse_statement(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            let offset = p.offset()?;
            let kind = p.kind()?;
            match kind {
                Tk::InlineHtml => {
                    let tok = p.advance()?;
                    return p.node(Php::InlineHtml { value: tok.value.to_string() }, offset).map(Some);
                }
                Tk::OpenTag | Tk::CloseTag => {
                    p.advance()?;
                    return Ok(None);
                }
                Tk::OpenTagEcho => return p.parse_echo_tag().map(Some),
                Tk::Semicolon => {
                    p.advance()?;
                    return p.node(Php::Nop {}, offset).map(Some);
                }
                Tk::LBrace => return p.parse_block().map(Some),
                Tk::Attribute => return p.parse_attributed_declaration().map(Some),
                Tk::Namespace if p.peek(1)? != Tk::NsSeparator => return p.parse_namespace().map(Some),
                Tk::Use => return p.parse_use().map(Some),
                Tk::Const => return p.parse_const().map(Some),
                Tk::If => return p.parse_if().map(Some),
                Tk::While => return p.parse_while().map(Some),
                Tk::Do => return p.parse_do_while().map(Some),
                Tk::For => return p.parse_for().map(Some),
                Tk::Foreach => return p.parse_foreach().map(Some),
                Tk::Switch => return p.parse_switch().map(Some),
                Tk::Break => return p.parse_break_or_continue(true).map(Some),
                Tk::Continue => return p.parse_break_or_continue(false).map(Some),
                Tk::Return => return p.parse_return().map(Some),
                Tk::Throw => return p.parse_throw_statement().map(Some),
                Tk::Try => return p.parse_try().map(Some),
                Tk::Echo => return p.parse_echo().map(Some),
                Tk::Unset => return p.parse_unset().map(Some),
                Tk::Global => return p.parse_global().map(Some),
                Tk::Goto => return p.parse_goto().map(Some),
                Tk::Declare => return p.parse_declare().map(Some),
                Tk::HaltCompiler => return p.parse_halt_compiler().map(Some),
                _ => {}
            }
            if kind == Tk::Function && p.starts_function_declaration()? {
                return p.parse_function_declaration().map(Some);
            }
            if kind == Tk::Static && matches!(p.peek(1)?, Tk::Variable | Tk::Dollar) {
                return p.parse_static_var().map(Some);
            }
            if p.starts_class_like()? {
                return p.parse_class_like(Vec::new(), None).map(Some);
            }
            if kind == Tk::Identifier && p.peek(1)? == Tk::Colon && p.peek(2)? != Tk::Colon {
                let tok = p.advance()?;
                p.advance()?;
                return p.node(Php::Label { name: tok.value.to_string() }, offset).map(Some);
            }
            let expr = p.parse_expression()?;
            p.eat(Tk::Semicolon)?;
            p.node(Php::ExpressionStatement { expression: Some(expr) }, offset).map(Some)
        })
    }

    fn starts_function_declaration(&mut self) -> P<bool> {
        self.framed(|p| {
            let mut nxt = p.peek(1)?;
            if nxt == Tk::Amp {
                nxt = p.peek(2)?;
            }
            Ok(is_name_start(nxt))
        })
    }

    fn starts_class_like(&mut self) -> P<bool> {
        self.framed(|p| {
            let kind = p.kind()?;
            if matches!(kind, Tk::Class | Tk::Interface | Tk::Trait) {
                return Ok(true);
            }
            if kind == Tk::Enum && p.peek(1)? == Tk::Identifier {
                return Ok(true);
            }
            if CLASS_MODIFIERS.contains(&kind) {
                let mut i = 0;
                while CLASS_MODIFIERS.contains(&p.peek(i)?) {
                    i += 1;
                }
                return Ok(p.peek(i)? == Tk::Class);
            }
            Ok(false)
        })
    }

    fn parse_echo_tag(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.advance()?;
            let mut expressions = vec![p.parse_expression()?];
            while p.eat(Tk::Comma)? {
                expressions.push(p.parse_expression()?);
            }
            p.eat(Tk::Semicolon)?;
            p.eat(Tk::CloseTag)?;
            p.node(Php::EchoTagStatement { expressions }, offset)
        })
    }

    fn parse_block(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::LBrace)?;
            let body = p.parse_statement_list(&[Tk::RBrace])?;
            p.expect(Tk::RBrace)?;
            p.node(Php::Block { body }, offset)
        })
    }

    /// `self._parse_block().body`.
    fn parse_block_body(&mut self) -> P<Vec<NodeId>> {
        let block = self.parse_block()?;
        Ok(self.block_body(block))
    }

    fn block_body(&self, block: NodeId) -> Vec<NodeId> {
        match self.tree.kind(block) {
            Php::Block { body } => body.clone(),
            _ => Vec::new(),
        }
    }

    /// Parses either a single statement or, when the alternative colon syntax is in force, a
    /// run of statements terminated by one of `terminators`.
    fn parse_statement_body(&mut self, terminators: &[Tk]) -> P<Vec<NodeId>> {
        self.framed(|p| {
            if p.eat(Tk::Colon)? {
                p.c_enter()?;
                let body = p.parse_statement_list(terminators);
                p.c_leave();
                return body;
            }
            let stmt = p.parse_statement()?;
            Ok(match stmt {
                Some(stmt) if matches!(p.tree.kind(stmt), Php::Block { .. }) => p.block_body(stmt),
                Some(stmt) => vec![stmt],
                None => Vec::new(),
            })
        })
    }

    fn parse_if(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::If)?;
            p.expect(Tk::LParen)?;
            let condition = p.parse_expression()?;
            p.expect(Tk::RParen)?;
            let alt = p.at(&[Tk::Colon])?;
            let branch: &[Tk] = if alt { &[Tk::Elseif, Tk::Else, Tk::Endif] } else { &[] };
            let consequent = p.parse_statement_body(branch)?;
            let mut elseifs = Vec::new();
            let mut alternate = Vec::new();
            let mut has_alternate = false;
            while p.at(&[Tk::Elseif])? {
                let ei_offset = p.offset()?;
                p.advance()?;
                p.expect(Tk::LParen)?;
                let ei_cond = p.parse_expression()?;
                p.expect(Tk::RParen)?;
                let ei_body = p.parse_statement_body(branch)?;
                elseifs.push(p.node(Php::ElseIf { condition: Some(ei_cond), body: ei_body }, ei_offset)?);
            }
            if p.eat(Tk::Else)? {
                has_alternate = true;
                alternate = p.parse_statement_body(if alt { &[Tk::Endif] } else { &[] })?;
            }
            if alt {
                p.expect(Tk::Endif)?;
                p.eat(Tk::Semicolon)?;
            }
            p.node(Php::If { condition: Some(condition), consequent, elseifs, alternate, has_alternate, alternative_syntax: alt }, offset)
        })
    }

    fn parse_while(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::While)?;
            p.expect(Tk::LParen)?;
            let condition = p.parse_expression()?;
            p.expect(Tk::RParen)?;
            let alt = p.at(&[Tk::Colon])?;
            let body = p.parse_statement_body(&[Tk::Endwhile])?;
            if alt {
                p.expect(Tk::Endwhile)?;
                p.eat(Tk::Semicolon)?;
            }
            p.node(Php::While { condition: Some(condition), body, alternative_syntax: alt }, offset)
        })
    }

    fn parse_do_while(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Do)?;
            let body = p.parse_statement_body(&[])?;
            p.expect(Tk::While)?;
            p.expect(Tk::LParen)?;
            let condition = p.parse_expression()?;
            p.expect(Tk::RParen)?;
            p.eat(Tk::Semicolon)?;
            p.node(Php::DoWhile { body, condition: Some(condition) }, offset)
        })
    }

    fn parse_expression_list(&mut self, stop: &[Tk]) -> P<Vec<NodeId>> {
        self.framed(|p| {
            let mut exprs = Vec::new();
            if p.at_star(stop)? {
                return Ok(exprs);
            }
            exprs.push(p.parse_expression()?);
            while p.eat(Tk::Comma)? {
                exprs.push(p.parse_expression()?);
            }
            Ok(exprs)
        })
    }

    fn parse_for(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::For)?;
            p.expect(Tk::LParen)?;
            let init = p.parse_expression_list(&[Tk::Semicolon])?;
            p.expect(Tk::Semicolon)?;
            let condition = p.parse_expression_list(&[Tk::Semicolon])?;
            p.expect(Tk::Semicolon)?;
            let update = p.parse_expression_list(&[Tk::RParen])?;
            p.expect(Tk::RParen)?;
            let alt = p.at(&[Tk::Colon])?;
            let body = p.parse_statement_body(&[Tk::Endfor])?;
            if alt {
                p.expect(Tk::Endfor)?;
                p.eat(Tk::Semicolon)?;
            }
            p.node(Php::For { init, condition, update, body, alternative_syntax: alt }, offset)
        })
    }

    fn parse_foreach(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Foreach)?;
            p.expect(Tk::LParen)?;
            let subject = p.parse_expression()?;
            p.expect(Tk::As)?;
            let mut by_ref = p.eat(Tk::Amp)?;
            let first = p.parse_expression()?;
            let mut key = None;
            let mut value = first;
            if p.eat(Tk::DoubleArrow)? {
                key = Some(first);
                by_ref = p.eat(Tk::Amp)?;
                value = p.parse_expression()?;
            }
            p.expect(Tk::RParen)?;
            let alt = p.at(&[Tk::Colon])?;
            let body = p.parse_statement_body(&[Tk::Endforeach])?;
            if alt {
                p.expect(Tk::Endforeach)?;
                p.eat(Tk::Semicolon)?;
            }
            p.node(Php::Foreach { subject: Some(subject), key, value: Some(value), by_ref, body, alternative_syntax: alt }, offset)
        })
    }

    fn parse_switch(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Switch)?;
            p.expect(Tk::LParen)?;
            let subject = p.parse_expression()?;
            p.expect(Tk::RParen)?;
            let alt = p.eat(Tk::Colon)?;
            if !alt {
                p.expect(Tk::LBrace)?;
            }
            let mut cases = Vec::new();
            while !p.at(&[Tk::RBrace, Tk::Endswitch, Tk::Eof])? {
                let case_offset = p.offset()?;
                let mut test = None;
                if p.eat(Tk::Case)? {
                    test = Some(p.parse_expression()?);
                } else if p.eat(Tk::Default)? {
                } else {
                    break;
                }
                if !p.eat(Tk::Colon)? {
                    p.eat(Tk::Semicolon)?;
                }
                let body = p.parse_statement_list(&[Tk::Case, Tk::Default, Tk::RBrace, Tk::Endswitch])?;
                cases.push(p.node(Php::Case { test, body }, case_offset)?);
            }
            if alt {
                p.expect(Tk::Endswitch)?;
                p.eat(Tk::Semicolon)?;
            } else {
                p.expect(Tk::RBrace)?;
            }
            p.node(Php::Switch { subject: Some(subject), cases, alternative_syntax: alt }, offset)
        })
    }

    /// `_parse_break` and `_parse_continue`.
    fn parse_break_or_continue(&mut self, is_break: bool) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(if is_break { Tk::Break } else { Tk::Continue })?;
            let mut level = None;
            if !p.at(&[Tk::Semicolon, Tk::CloseTag, Tk::Eof])? {
                level = Some(p.parse_expression()?);
            }
            p.eat(Tk::Semicolon)?;
            p.node(if is_break { Php::Break { level } } else { Php::Continue { level } }, offset)
        })
    }

    fn parse_return(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Return)?;
            let mut value = None;
            if !p.at(&[Tk::Semicolon, Tk::CloseTag, Tk::Eof])? {
                value = Some(p.parse_expression()?);
            }
            p.eat(Tk::Semicolon)?;
            p.node(Php::Return { value }, offset)
        })
    }

    fn parse_throw_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Throw)?;
            let operand = p.parse_expression()?;
            p.eat(Tk::Semicolon)?;
            p.node(Php::ThrowStatement { operand: Some(operand) }, offset)
        })
    }

    fn variable(&mut self, tok: &Token) -> P<NodeId> {
        self.node(Php::Variable { name: tok.value.to_string() }, tok.offset)
    }

    fn parse_try(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Try)?;
            let body = p.parse_block_body()?;
            let mut catches = Vec::new();
            while p.at(&[Tk::Catch])? {
                let catch_offset = p.offset()?;
                p.advance()?;
                p.expect(Tk::LParen)?;
                let mut types = vec![p.parse_name()?];
                while p.eat(Tk::Pipe)? {
                    types.push(p.parse_name()?);
                }
                let mut variable = None;
                if p.at(&[Tk::Variable])? {
                    let var_tok = p.advance()?;
                    variable = Some(p.variable(&var_tok)?);
                }
                p.expect(Tk::RParen)?;
                let catch_body = p.parse_block_body()?;
                catches.push(p.node(Php::Catch { types, variable, body: catch_body }, catch_offset)?);
            }
            let mut finally_body = Vec::new();
            let mut has_finally = false;
            if p.eat(Tk::Finally)? {
                has_finally = true;
                finally_body = p.parse_block_body()?;
            }
            p.node(Php::Try { body, catches, finally_body, has_finally }, offset)
        })
    }

    fn parse_echo(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Echo)?;
            let mut expressions = vec![p.parse_expression()?];
            while p.eat(Tk::Comma)? {
                expressions.push(p.parse_expression()?);
            }
            p.eat(Tk::Semicolon)?;
            p.node(Php::Echo { expressions }, offset)
        })
    }

    fn parse_unset(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Unset)?;
            p.expect(Tk::LParen)?;
            let variables = p.parse_expression_list(&[Tk::RParen])?;
            p.expect(Tk::RParen)?;
            p.eat(Tk::Semicolon)?;
            p.node(Php::Unset { variables }, offset)
        })
    }

    fn parse_global(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Global)?;
            let mut variables = Vec::new();
            while p.at(&[Tk::Variable, Tk::Dollar])? {
                if p.at(&[Tk::Dollar])? {
                    variables.push(p.parse_variable_variable()?);
                } else {
                    let tok = p.advance()?;
                    variables.push(p.variable(&tok)?);
                }
                if !p.eat(Tk::Comma)? {
                    break;
                }
            }
            p.eat(Tk::Semicolon)?;
            p.node(Php::Global { variables }, offset)
        })
    }

    fn parse_static_var(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Static)?;
            let mut declarations = Vec::new();
            while p.at(&[Tk::Variable, Tk::Dollar])? {
                let decl_offset = p.offset()?;
                let variable = if p.at(&[Tk::Dollar])? {
                    p.parse_variable_variable()?
                } else {
                    let tok = p.advance()?;
                    p.variable(&tok)?
                };
                let mut default = None;
                if p.eat(Tk::Equals)? {
                    default = Some(p.parse_expression()?);
                }
                declarations.push(p.node(Php::StaticVarDeclaration { variable: Some(variable), default }, decl_offset)?);
                if !p.eat(Tk::Comma)? {
                    break;
                }
            }
            p.eat(Tk::Semicolon)?;
            p.node(Php::StaticVar { declarations }, offset)
        })
    }

    fn parse_goto(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Goto)?;
            let tok = p.expect(Tk::Identifier)?;
            p.eat(Tk::Semicolon)?;
            p.node(Php::Goto { label: tok.value.to_string() }, offset)
        })
    }

    fn parse_declare(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Declare)?;
            p.expect(Tk::LParen)?;
            let mut directives = Vec::new();
            while !p.at(&[Tk::RParen, Tk::Eof])? {
                let dir_offset = p.offset()?;
                let name_tok = p.advance()?;
                p.expect(Tk::Equals)?;
                let value = p.parse_expression()?;
                directives.push(p.node(Php::DeclareDirective { name: name_tok.value.to_string(), value: Some(value) }, dir_offset)?);
                if !p.eat(Tk::Comma)? {
                    break;
                }
            }
            p.expect(Tk::RParen)?;
            let mut body = Vec::new();
            let mut has_body = false;
            let mut alternative_syntax = false;
            if p.at(&[Tk::LBrace])? {
                has_body = true;
                body = p.parse_block_body()?;
            } else if p.eat(Tk::Colon)? {
                alternative_syntax = true;
                has_body = true;
                body = p.parse_statement_list(&[Tk::Enddeclare])?;
                p.expect(Tk::Enddeclare)?;
                p.eat(Tk::Semicolon)?;
            } else {
                p.eat(Tk::Semicolon)?;
            }
            p.node(Php::Declare { directives, body, has_body, alternative_syntax }, offset)
        })
    }

    fn parse_halt_compiler(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::HaltCompiler)?;
            p.eat(Tk::LParen)?;
            p.eat(Tk::RParen)?;
            p.eat(Tk::Semicolon)?;
            let start = p.offset()?.min(p.src.len());
            let remainder: String = p.src[start..].iter().collect();
            p.index = p.tokens.len() - 1;
            p.node(Php::HaltCompiler { remainder }, offset)
        })
    }

    fn parse_name(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            let mut kind = NameKind::Unqualified;
            let mut parts = Vec::new();
            if p.eat(Tk::NsSeparator)? {
                kind = NameKind::FullyQualified;
            } else if p.at(&[Tk::Namespace])? {
                p.advance()?;
                p.eat(Tk::NsSeparator)?;
                kind = NameKind::Relative;
            }
            if p.at(&[Tk::Identifier])? || is_semi_reserved(p.kind()?) {
                parts.push(p.advance()?.value.to_string());
            }
            while p.at(&[Tk::NsSeparator])? && is_name_start(p.peek(1)?) {
                p.advance()?;
                parts.push(p.advance()?.value.to_string());
                if kind == NameKind::Unqualified {
                    kind = NameKind::Qualified;
                }
            }
            p.node(Php::Name { parts, kind }, offset)
        })
    }

    fn parse_namespace(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Namespace)?;
            let mut name = None;
            if p.at(&[Tk::Identifier, Tk::NsSeparator])? {
                name = Some(p.parse_name()?);
            }
            let mut body = Vec::new();
            let mut has_body = false;
            if p.at(&[Tk::LBrace])? {
                has_body = true;
                body = p.parse_block_body()?;
            } else {
                p.eat(Tk::Semicolon)?;
            }
            p.node(Php::Namespace { name, body, has_body }, offset)
        })
    }

    fn parse_use_kind(&mut self) -> P<UseKind> {
        self.framed(|p| {
            if p.eat(Tk::Function)? {
                return Ok(UseKind::Function);
            }
            if p.eat(Tk::Const)? {
                return Ok(UseKind::Constant);
            }
            Ok(UseKind::Normal)
        })
    }

    /// `alias = self._expect(K.IDENTIFIER).value` behind an eaten `as`.
    fn parse_alias(&mut self) -> P<Option<String>> {
        if self.eat(Tk::As)? {
            return Ok(Some(self.expect(Tk::Identifier)?.value.to_string()));
        }
        Ok(None)
    }

    fn parse_use(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Use)?;
            let kind = p.parse_use_kind()?;
            let first = p.parse_name()?;
            if p.eat(Tk::NsSeparator)? {
                p.expect(Tk::LBrace)?;
                let uses = p.parse_group_use_items()?;
                p.expect(Tk::RBrace)?;
                p.eat(Tk::Semicolon)?;
                return p.node(Php::GroupUse { prefix: Some(first), uses, kind }, offset);
            }
            let alias = p.parse_alias()?;
            let first_offset = p.offset_of(first);
            let mut uses = vec![p.node(Php::UseItem { name: Some(first), alias, kind: None }, first_offset)?];
            while p.eat(Tk::Comma)? {
                let name = p.parse_name()?;
                let alias = p.parse_alias()?;
                let name_offset = p.offset_of(name);
                uses.push(p.node(Php::UseItem { name: Some(name), alias, kind: None }, name_offset)?);
            }
            p.eat(Tk::Semicolon)?;
            p.node(Php::Use { uses, kind }, offset)
        })
    }

    fn parse_group_use_items(&mut self) -> P<Vec<NodeId>> {
        self.framed(|p| {
            let mut items = Vec::new();
            while !p.at(&[Tk::RBrace, Tk::Eof])? {
                let item_offset = p.offset()?;
                let mut item_kind = None;
                if p.at(&[Tk::Function])? {
                    p.advance()?;
                    item_kind = Some(UseKind::Function);
                } else if p.at(&[Tk::Const])? {
                    p.advance()?;
                    item_kind = Some(UseKind::Constant);
                }
                let name = p.parse_name()?;
                let alias = p.parse_alias()?;
                items.push(p.node(Php::UseItem { name: Some(name), alias, kind: item_kind }, item_offset)?);
                if !p.eat(Tk::Comma)? {
                    break;
                }
            }
            Ok(items)
        })
    }

    fn parse_const(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Const)?;
            let consts = p.parse_const_declarations()?;
            p.eat(Tk::Semicolon)?;
            p.node(Php::Const { consts }, offset)
        })
    }

    fn parse_const_declarations(&mut self) -> P<Vec<NodeId>> {
        self.framed(|p| {
            let mut consts = Vec::new();
            loop {
                let decl_offset = p.offset()?;
                let name_tok = p.advance()?;
                p.expect(Tk::Equals)?;
                let value = p.parse_expression()?;
                consts.push(p.node(Php::ConstDeclaration { name: name_tok.value.to_string(), value: Some(value) }, decl_offset)?);
                if !p.eat(Tk::Comma)? {
                    break;
                }
            }
            Ok(consts)
        })
    }

    fn parse_attribute_groups(&mut self) -> P<Vec<NodeId>> {
        self.framed(|p| {
            let mut groups = Vec::new();
            while p.at(&[Tk::Attribute])? {
                let group_offset = p.offset()?;
                p.advance()?;
                let mut attributes = Vec::new();
                while !p.at(&[Tk::RBracket, Tk::Eof])? {
                    let attr_offset = p.offset()?;
                    let name = p.parse_name()?;
                    let mut args = Vec::new();
                    if p.at(&[Tk::LParen])? {
                        args = p.parse_arguments()?;
                    }
                    attributes.push(p.node(Php::Attribute { name: Some(name), args }, attr_offset)?);
                    if !p.eat(Tk::Comma)? {
                        break;
                    }
                }
                p.expect(Tk::RBracket)?;
                groups.push(p.node(Php::AttributeGroup { attributes }, group_offset)?);
            }
            Ok(groups)
        })
    }

    fn parse_attributed_declaration(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            let groups = p.parse_attribute_groups()?;
            if p.at(&[Tk::Function])? && p.starts_function_declaration()? {
                let node = p.parse_function_declaration()?;
                if let Php::FunctionDeclaration { attributes, .. } = p.tree.kind_mut(node) {
                    *attributes = groups.clone();
                }
                p.tree.node_mut(node).offset = offset as i64;
                for group in groups {
                    // `node._adopt(group)`.
                    p.probe(1)?;
                    p.tree.adopt(node, group);
                }
                return Ok(node);
            }
            if p.starts_class_like()? {
                return p.parse_class_like(groups, Some(offset));
            }
            // The attributes of anything else are dropped.
            let expr = p.parse_expression()?;
            p.eat(Tk::Semicolon)?;
            p.node(Php::ExpressionStatement { expression: Some(expr) }, offset)
        })
    }

    /// The part that `_parse_function_declaration`, `_parse_class_method` and `_parse_closure`
    /// share: an optional return type behind a colon.
    fn parse_return_type(&mut self) -> P<Option<NodeId>> {
        if self.eat(Tk::Colon)? {
            return Ok(Some(self.parse_type()?));
        }
        Ok(None)
    }

    /// `body = self._parse_block()` at a brace, otherwise an optional semicolon and no body.
    fn parse_function_body(&mut self) -> P<Option<NodeId>> {
        if self.at(&[Tk::LBrace])? {
            return Ok(Some(self.parse_block()?));
        }
        self.eat(Tk::Semicolon)?;
        Ok(None)
    }

    fn parse_function_declaration(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Function)?;
            let by_ref = p.eat(Tk::Amp)?;
            let name_tok = p.advance()?;
            let params = p.parse_parameters()?;
            let return_type = p.parse_return_type()?;
            let body = p.parse_function_body()?;
            p.node(Php::FunctionDeclaration { name: name_tok.value.to_string(), params, return_type, body, by_ref, attributes: Vec::new() }, offset)
        })
    }

    fn parse_parameters(&mut self) -> P<Vec<NodeId>> {
        self.framed(|p| {
            let mut params = Vec::new();
            p.expect(Tk::LParen)?;
            while !p.at(&[Tk::RParen, Tk::Eof])? {
                params.push(p.parse_parameter()?);
                if !p.eat(Tk::Comma)? {
                    break;
                }
            }
            p.expect(Tk::RParen)?;
            Ok(params)
        })
    }

    fn parse_parameter(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            let attributes = p.parse_attribute_groups()?;
            let mut modifiers = Vec::new();
            while is_modifier(p.kind()?) {
                modifiers.push(p.advance()?.kind);
            }
            let mut param_type = None;
            if !p.at(&[Tk::Variable, Tk::Amp, Tk::Ellipsis])? {
                param_type = Some(p.parse_type()?);
            }
            let by_ref = p.eat(Tk::Amp)?;
            let variadic = p.eat(Tk::Ellipsis)?;
            let name_tok = p.expect(Tk::Variable)?;
            let mut default = None;
            if p.eat(Tk::Equals)? {
                default = Some(p.parse_expression()?);
            }
            let mut visibility = None;
            for modifier in &modifiers {
                match modifier {
                    Tk::Public => visibility = Some(Visibility::Public),
                    Tk::Protected => visibility = Some(Visibility::Protected),
                    Tk::Private => visibility = Some(Visibility::Private),
                    _ => {}
                }
            }
            let readonly = modifiers.contains(&Tk::Readonly);
            p.node(
                Php::Param { name: name_tok.value.to_string(), type_: param_type, default, by_ref, variadic, visibility, readonly, attributes },
                offset,
            )
        })
    }

    fn parse_type(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            let nullable = p.eat(Tk::Question)?;
            let first = p.parse_type_atom()?;
            let result = if p.at(&[Tk::Pipe])? {
                let mut types = vec![first];
                while p.eat(Tk::Pipe)? {
                    types.push(p.parse_type_atom()?);
                }
                p.node(Php::UnionType { types }, offset)?
            } else if p.at(&[Tk::Amp])? && matches!(p.peek(1)?, Tk::Identifier | Tk::NsSeparator) {
                let mut types = vec![first];
                while p.at(&[Tk::Amp])? && matches!(p.peek(1)?, Tk::Identifier | Tk::NsSeparator) {
                    p.advance()?;
                    types.push(p.parse_type_atom()?);
                }
                p.node(Php::IntersectionType { types }, offset)?
            } else {
                first
            };
            if nullable {
                return p.node(Php::NullableType { type_: Some(result) }, offset);
            }
            Ok(result)
        })
    }

    fn parse_type_atom(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            if p.eat(Tk::LParen)? {
                let inner = p.parse_type()?;
                p.expect(Tk::RParen)?;
                return Ok(inner);
            }
            if matches!(p.kind()?, Tk::Array | Tk::Callable | Tk::Static) {
                let tok = p.advance()?;
                return p.node(Php::Name { parts: vec![tok.value.to_string()], kind: NameKind::Unqualified }, offset);
            }
            p.parse_name()
        })
    }

    fn parse_class_like(&mut self, attributes: Vec<NodeId>, offset: Option<usize>) -> P<NodeId> {
        self.framed(|p| {
            let offset = match offset {
                Some(offset) => offset,
                None => p.offset()?,
            };
            let mut modifiers = Vec::new();
            while CLASS_MODIFIERS.contains(&p.kind()?) {
                modifiers.push(p.advance()?.value.to_string());
            }
            let kind_tok = p.advance()?;
            let kind = match kind_tok.kind {
                Tk::Interface => ClassKind::Interface,
                Tk::Trait => ClassKind::Trait,
                Tk::Enum => ClassKind::Enum,
                _ => ClassKind::Class,
            };
            let name_tok = p.expect(Tk::Identifier)?;
            let mut enum_backing_type = None;
            if kind == ClassKind::Enum && p.eat(Tk::Colon)? {
                enum_backing_type = Some(p.parse_type()?);
            }
            let mut extends = Vec::new();
            let mut implements = Vec::new();
            if p.eat(Tk::Extends)? {
                extends.push(p.parse_name()?);
                while p.eat(Tk::Comma)? {
                    extends.push(p.parse_name()?);
                }
            }
            if p.eat(Tk::Implements)? {
                implements.push(p.parse_name()?);
                while p.eat(Tk::Comma)? {
                    implements.push(p.parse_name()?);
                }
            }
            let members = p.parse_class_body()?;
            p.node(
                Php::Class { name: name_tok.value.to_string(), kind, extends, implements, members, modifiers, enum_backing_type, attributes },
                offset,
            )
        })
    }

    fn parse_class_body(&mut self) -> P<Vec<NodeId>> {
        self.framed(|p| {
            let mut members: Vec<NodeId> = Vec::new();
            p.expect(Tk::LBrace)?;
            while !p.at(&[Tk::RBrace, Tk::Eof])? {
                let mark = p.index;
                let comments = p.trivia.remove(&p.index).filter(|c| !c.is_empty());
                let member = p.parse_class_member()?;
                if let Some(member) = member {
                    if let Some(comments) = comments {
                        p.prepend_comments(member, comments);
                    }
                    members.push(member);
                    if p.index == mark {
                        // The reference never leaves this loop: a member that read no token
                        // is read again and again until memory runs out (scripting-php.md, 1).
                        // The `MemoryError` that ends it is an exception like any other.
                        return Err(Halt::Raised);
                    }
                } else if p.index == mark {
                    let tok = p.advance()?;
                    p.error(&tok, "unexpected token")?;
                }
            }
            let trailing = p.trivia.remove(&p.index).filter(|c| !c.is_empty());
            if let (Some(trailing), Some(last)) = (trailing, members.last()) {
                p.tree.node_mut(*last).leading_comments.extend(trailing);
            }
            p.expect(Tk::RBrace)?;
            Ok(members)
        })
    }

    fn parse_class_member(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            let offset = p.offset()?;
            if p.at(&[Tk::Semicolon])? {
                p.advance()?;
                return Ok(None);
            }
            let attributes = p.parse_attribute_groups()?;
            if p.at(&[Tk::Use])? {
                return p.parse_trait_use().map(Some);
            }
            if p.at(&[Tk::Case])? {
                return p.parse_enum_case(attributes, offset).map(Some);
            }
            let mut modifiers = Vec::new();
            while is_modifier(p.kind()?) {
                modifiers.push(p.advance()?.value.to_string());
            }
            if p.at(&[Tk::Const])? {
                return p.parse_class_const(attributes, modifiers, offset).map(Some);
            }
            if p.at(&[Tk::Function])? {
                return p.parse_class_method(attributes, modifiers, offset).map(Some);
            }
            p.parse_property(attributes, modifiers, offset).map(Some)
        })
    }

    fn parse_trait_use(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Use)?;
            let mut traits = vec![p.parse_name()?];
            while p.eat(Tk::Comma)? {
                traits.push(p.parse_name()?);
            }
            let mut adaptations = Vec::new();
            if p.at(&[Tk::LBrace])? {
                p.advance()?;
                while !p.at(&[Tk::RBrace, Tk::Eof])? {
                    let mark = p.index;
                    adaptations.push(p.parse_trait_adaptation()?);
                    if p.index == mark {
                        // The reference never leaves this loop either (scripting-php.md, 1).
                        return Err(Halt::Raised);
                    }
                }
                p.expect(Tk::RBrace)?;
            } else {
                p.eat(Tk::Semicolon)?;
            }
            p.node(Php::TraitUse { traits, adaptations }, offset)
        })
    }

    fn parse_trait_adaptation(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            let mut trait_ = None;
            let method;
            let first = p.parse_name()?;
            if p.eat(Tk::DoubleColon)? {
                trait_ = Some(first);
                method = p.advance()?.value.to_string();
            } else {
                method = match p.tree.kind(first) {
                    Php::Name { parts, .. } => parts.first().cloned().unwrap_or_default(),
                    _ => String::new(),
                };
            }
            if p.at(&[Tk::Insteadof])? {
                p.advance()?;
                let mut insteadof = vec![p.parse_name()?];
                while p.eat(Tk::Comma)? {
                    insteadof.push(p.parse_name()?);
                }
                p.eat(Tk::Semicolon)?;
                return p.node(
                    Php::TraitAdaptation { trait_, method, kind: "insteadof".to_string(), new_name: None, new_modifier: None, insteadof },
                    offset,
                );
            }
            p.expect(Tk::As)?;
            let mut new_modifier = None;
            let mut new_name = None;
            if is_modifier(p.kind()?) {
                new_modifier = Some(p.advance()?.value.to_string());
            }
            if p.at(&[Tk::Identifier])? || is_semi_reserved(p.kind()?) {
                new_name = Some(p.advance()?.value.to_string());
            }
            p.eat(Tk::Semicolon)?;
            p.node(Php::TraitAdaptation { trait_, method, kind: "alias".to_string(), new_name, new_modifier, insteadof: Vec::new() }, offset)
        })
    }

    fn parse_enum_case(&mut self, attributes: Vec<NodeId>, offset: usize) -> P<NodeId> {
        self.framed(|p| {
            p.expect(Tk::Case)?;
            let name_tok = p.advance()?;
            let mut value = None;
            if p.eat(Tk::Equals)? {
                value = Some(p.parse_expression()?);
            }
            p.eat(Tk::Semicolon)?;
            p.node(Php::EnumCase { name: name_tok.value.to_string(), value, attributes }, offset)
        })
    }

    fn parse_class_const(&mut self, attributes: Vec<NodeId>, modifiers: Vec<String>, offset: usize) -> P<NodeId> {
        self.framed(|p| {
            p.expect(Tk::Const)?;
            let mut const_type = None;
            if !matches!(p.peek(1)?, Tk::Equals | Tk::Comma | Tk::Semicolon) {
                const_type = Some(p.parse_type()?);
            }
            let consts = p.parse_const_declarations()?;
            p.eat(Tk::Semicolon)?;
            p.node(Php::ClassConst { consts, modifiers, type_: const_type, attributes }, offset)
        })
    }

    fn parse_class_method(&mut self, attributes: Vec<NodeId>, modifiers: Vec<String>, offset: usize) -> P<NodeId> {
        self.framed(|p| {
            p.expect(Tk::Function)?;
            let by_ref = p.eat(Tk::Amp)?;
            let name_tok = p.advance()?;
            let params = p.parse_parameters()?;
            let return_type = p.parse_return_type()?;
            let body = p.parse_function_body()?;
            p.node(Php::ClassMethod { name: name_tok.value.to_string(), params, return_type, body, modifiers, by_ref, attributes }, offset)
        })
    }

    fn parse_property(&mut self, attributes: Vec<NodeId>, modifiers: Vec<String>, offset: usize) -> P<NodeId> {
        self.framed(|p| {
            let mut prop_type = None;
            if !p.at(&[Tk::Variable])? {
                prop_type = Some(p.parse_type()?);
            }
            let mut props = Vec::new();
            while p.at(&[Tk::Variable])? {
                let decl_offset = p.offset()?;
                let var_tok = p.advance()?;
                let variable = p.variable(&var_tok)?;
                let mut default = None;
                if p.eat(Tk::Equals)? {
                    default = Some(p.parse_expression()?);
                }
                props.push(p.node(Php::PropertyDeclaration { variable: Some(variable), default }, decl_offset)?);
                if !p.eat(Tk::Comma)? {
                    break;
                }
            }
            p.eat(Tk::Semicolon)?;
            p.node(Php::Property { props, modifiers, type_: prop_type, attributes }, offset)
        })
    }

    // ------------------------------------------------------------------------------------------
    // Expressions
    // ------------------------------------------------------------------------------------------

    fn parse_expression(&mut self) -> P<NodeId> {
        self.framed(|p| p.parse_logical(1))
    }

    fn binary(&mut self, operator: &str, left: NodeId, right: NodeId) -> P<NodeId> {
        let offset = self.offset_of(left);
        self.node(Php::BinaryExpression { operator: operator.to_string(), left: Some(left), right: Some(right) }, offset)
    }

    fn parse_logical(&mut self, min_prec: u32) -> P<NodeId> {
        self.framed(|p| {
            let mut left = p.parse_assignment()?;
            loop {
                let Some(prec) = logical_prec(p.kind()?) else {
                    break;
                };
                if prec < min_prec {
                    break;
                }
                let op = p.advance()?.value;
                let right = p.parse_logical(prec + 1)?;
                left = p.binary(&op, left, right)?;
            }
            Ok(left)
        })
    }

    fn parse_assignment(&mut self) -> P<NodeId> {
        self.framed(|p| {
            if p.at(&[Tk::Throw])? {
                let offset = p.offset()?;
                p.advance()?;
                let operand = p.parse_assignment()?;
                return p.node(Php::ThrowExpression { operand: Some(operand) }, offset);
            }
            if p.at(&[Tk::Yield])? {
                return p.parse_yield();
            }
            if p.at(&[Tk::Print])? {
                let offset = p.offset()?;
                p.advance()?;
                let operand = p.parse_assignment()?;
                return p.node(Php::Print { operand: Some(operand) }, offset);
            }
            if include_keyword(p.kind()?).is_some() {
                let offset = p.offset()?;
                let kind = p.advance()?.kind;
                let operand = p.parse_assignment()?;
                return p.node(Php::Include { kind: include_keyword(kind).unwrap_or_default().to_string(), operand: Some(operand) }, offset);
            }
            let left = p.parse_ternary()?;
            if let Some(op) = assign_op(p.kind()?) {
                p.advance()?;
                let by_ref = op == "=" && p.eat(Tk::Amp)?;
                let value = p.parse_assignment()?;
                let offset = p.offset_of(left);
                return p.node(Php::Assignment { operator: op.to_string(), target: Some(left), value: Some(value), by_ref }, offset);
            }
            Ok(left)
        })
    }

    fn parse_yield(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Yield)?;
            if p.at(&[Tk::Identifier])? && pystr::lower(&p.current()?.value) == "from" {
                p.advance()?;
                let operand = p.parse_assignment()?;
                return p.node(Php::YieldFrom { operand: Some(operand) }, offset);
            }
            if p.at(&[Tk::Semicolon, Tk::RParen, Tk::RBracket, Tk::RBrace, Tk::Comma, Tk::CloseTag, Tk::Eof])? {
                return p.node(Php::Yield { key: None, value: None }, offset);
            }
            let first = p.parse_ternary()?;
            if p.eat(Tk::DoubleArrow)? {
                let value = p.parse_ternary()?;
                return p.node(Php::Yield { key: Some(first), value: Some(value) }, offset);
            }
            p.node(Php::Yield { key: None, value: Some(first) }, offset)
        })
    }

    fn parse_ternary(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let condition = p.parse_binary(0)?;
            if p.eat(Tk::Question)? {
                let mut consequent = None;
                if !p.at(&[Tk::Colon])? {
                    consequent = Some(p.parse_assignment()?);
                }
                p.expect(Tk::Colon)?;
                let alternate = p.parse_assignment()?;
                let offset = p.offset_of(condition);
                return p.node(Php::Ternary { condition: Some(condition), consequent, alternate: Some(alternate) }, offset);
            }
            Ok(condition)
        })
    }

    fn parse_binary(&mut self, min_prec: u32) -> P<NodeId> {
        self.framed(|p| {
            let mut left = p.parse_not()?;
            loop {
                let Some((prec, right_assoc, non_assoc)) = binary_prec(p.kind()?) else {
                    break;
                };
                if prec < min_prec {
                    break;
                }
                let op = p.advance()?.value;
                let next_prec = if right_assoc { prec } else { prec + 1 };
                let right = p.parse_binary(next_prec)?;
                left = p.binary(&op, left, right)?;
                if non_assoc && binary_prec(p.kind()?).is_some_and(|following| following.0 == prec) {
                    break;
                }
            }
            Ok(left)
        })
    }

    fn parse_not(&mut self) -> P<NodeId> {
        self.framed(|p| {
            if p.at(&[Tk::Bang])? {
                let offset = p.offset()?;
                p.advance()?;
                let operand = p.parse_not()?;
                return p.node(Php::UnaryExpression { operator: "!".to_string(), operand: Some(operand) }, offset);
            }
            p.parse_instanceof()
        })
    }

    fn parse_instanceof(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let mut left = p.parse_prefix()?;
            if p.at(&[Tk::Instanceof])? {
                p.advance()?;
                let class_name = p.parse_instanceof_target()?;
                let offset = p.offset_of(left);
                left = p.node(Php::Instanceof { operand: Some(left), class_name: Some(class_name) }, offset)?;
            }
            Ok(left)
        })
    }

    fn parse_instanceof_target(&mut self) -> P<NodeId> {
        self.framed(|p| {
            if p.at(&[Tk::Variable, Tk::Dollar, Tk::LParen, Tk::Static])? {
                return p.parse_prefix();
            }
            p.parse_name()
        })
    }

    fn parse_prefix(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            let kind = p.kind()?;
            if matches!(kind, Tk::Plus | Tk::Minus | Tk::Tilde) {
                p.advance()?;
                let operand = p.parse_prefix()?;
                // `kind.value` is a property of the enumeration, read through two frames.
                p.probe(2)?;
                return p.node(Php::UnaryExpression { operator: kind.value().to_string(), operand: Some(operand) }, offset);
            }
            if kind == Tk::At {
                p.advance()?;
                let operand = p.parse_prefix()?;
                return p.node(Php::ErrorSuppress { operand: Some(operand) }, offset);
            }
            if let Some(cast) = cast_text(kind) {
                p.advance()?;
                let operand = p.parse_prefix()?;
                return p.node(Php::CastExpression { cast: cast.to_string(), operand: Some(operand) }, offset);
            }
            if matches!(kind, Tk::Inc | Tk::Dec) {
                p.advance()?;
                let operand = p.parse_prefix()?;
                return p.node(Php::UpdateExpression { operator: kind.value().to_string(), operand: Some(operand), prefix: true }, offset);
            }
            if kind == Tk::Clone {
                p.advance()?;
                let operand = p.parse_prefix()?;
                return p.node(Php::CloneExpr { operand: Some(operand) }, offset);
            }
            p.parse_pow()
        })
    }

    fn parse_pow(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let base = p.parse_postfix()?;
            if p.at(&[Tk::Pow])? {
                p.advance()?;
                let exponent = p.parse_prefix()?;
                return p.binary("**", base, exponent);
            }
            Ok(base)
        })
    }

    fn parse_postfix(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let mut expr = p.parse_primary()?;
            loop {
                let kind = p.kind()?;
                let offset = p.offset_of(expr);
                match kind {
                    Tk::ObjectOperator | Tk::NullsafeOperator => {
                        let nullsafe = kind == Tk::NullsafeOperator;
                        p.advance()?;
                        let name = p.parse_member_name()?;
                        if p.at(&[Tk::LParen])? {
                            let (args, first_class_callable) = p.parse_call_or_fcc()?;
                            expr = p.node(Php::MethodCall { receiver: Some(expr), method: Some(name), args, nullsafe, first_class_callable }, offset)?;
                        } else {
                            expr = p.node(Php::PropertyFetch { receiver: Some(expr), name: Some(name), nullsafe }, offset)?;
                        }
                    }
                    Tk::DoubleColon => {
                        p.advance()?;
                        expr = p.parse_static_access(expr)?;
                    }
                    Tk::LBracket => {
                        p.advance()?;
                        let mut index = None;
                        if !p.at(&[Tk::RBracket])? {
                            index = Some(p.parse_expression()?);
                        }
                        p.expect(Tk::RBracket)?;
                        expr = p.node(Php::ArrayDimFetch { receiver: Some(expr), index }, offset)?;
                    }
                    Tk::LBrace => {
                        p.advance()?;
                        let index = p.parse_expression()?;
                        p.expect(Tk::RBrace)?;
                        expr = p.node(Php::ArrayDimFetch { receiver: Some(expr), index: Some(index) }, offset)?;
                    }
                    Tk::LParen => {
                        let (args, first_class_callable) = p.parse_call_or_fcc()?;
                        expr = p.node(Php::FunctionCall { callee: Some(expr), args, first_class_callable }, offset)?;
                    }
                    Tk::Inc | Tk::Dec => {
                        p.advance()?;
                        expr = p.node(Php::UpdateExpression { operator: kind.value().to_string(), operand: Some(expr), prefix: false }, offset)?;
                    }
                    _ => break,
                }
            }
            Ok(expr)
        })
    }

    fn parse_member_name(&mut self) -> P<NodeId> {
        self.framed(|p| {
            if p.at(&[Tk::Variable])? {
                let tok = p.advance()?;
                return p.variable(&tok);
            }
            if p.at(&[Tk::Dollar])? {
                return p.parse_variable_variable();
            }
            if p.at(&[Tk::LBrace])? {
                p.advance()?;
                let expr = p.parse_expression()?;
                p.expect(Tk::RBrace)?;
                return Ok(expr);
            }
            let tok = p.advance()?;
            p.node(Php::Identifier { name: tok.value.to_string() }, tok.offset)
        })
    }

    fn parse_static_access(&mut self, class_name: NodeId) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset_of(class_name);
            let class_name = Some(class_name);
            if p.at(&[Tk::Variable])? {
                let tok = p.advance()?;
                let prop = p.variable(&tok)?;
                if p.at(&[Tk::LParen])? {
                    let (args, first_class_callable) = p.parse_call_or_fcc()?;
                    return p.node(Php::StaticCall { class_name, method: Some(prop), args, first_class_callable }, offset);
                }
                return p.node(Php::StaticPropertyFetch { class_name, name: Some(prop) }, offset);
            }
            if p.at(&[Tk::LBrace])? {
                p.advance()?;
                let member = p.parse_expression()?;
                p.expect(Tk::RBrace)?;
                if p.at(&[Tk::LParen])? {
                    let (args, first_class_callable) = p.parse_call_or_fcc()?;
                    return p.node(Php::StaticCall { class_name, method: Some(member), args, first_class_callable }, offset);
                }
                return p.node(Php::ClassConstFetch { class_name, name: Some(member) }, offset);
            }
            if p.at(&[Tk::Dollar])? {
                let member = p.parse_variable_variable()?;
                return p.node(Php::StaticPropertyFetch { class_name, name: Some(member) }, offset);
            }
            let name_tok = p.advance()?;
            let member = p.node(Php::Identifier { name: name_tok.value.to_string() }, name_tok.offset)?;
            if p.at(&[Tk::LParen])? {
                let (args, first_class_callable) = p.parse_call_or_fcc()?;
                return p.node(Php::StaticCall { class_name, method: Some(member), args, first_class_callable }, offset);
            }
            p.node(Php::ClassConstFetch { class_name, name: Some(member) }, offset)
        })
    }

    fn parse_call_or_fcc(&mut self) -> P<(Vec<NodeId>, bool)> {
        self.framed(|p| {
            if p.at(&[Tk::LParen])? && p.peek(1)? == Tk::Ellipsis && p.peek(2)? == Tk::RParen {
                p.advance()?;
                p.advance()?;
                p.advance()?;
                return Ok((Vec::new(), true));
            }
            Ok((p.parse_arguments()?, false))
        })
    }

    fn parse_arguments(&mut self) -> P<Vec<NodeId>> {
        self.framed(|p| {
            let mut args = Vec::new();
            p.expect(Tk::LParen)?;
            while !p.at(&[Tk::RParen, Tk::Eof])? {
                let arg_offset = p.offset()?;
                let mut name = None;
                if (p.at(&[Tk::Identifier])? || is_semi_reserved(p.kind()?)) && p.peek(1)? == Tk::Colon && p.peek(2)? != Tk::Colon {
                    name = Some(p.advance()?.value.to_string());
                    p.advance()?;
                }
                let spread = p.eat(Tk::Ellipsis)?;
                let value = p.parse_expression()?;
                args.push(p.node(Php::Arg { value: Some(value), name, spread, by_ref: false }, arg_offset)?);
                if !p.eat(Tk::Comma)? {
                    break;
                }
            }
            p.expect(Tk::RParen)?;
            Ok(args)
        })
    }

    fn parse_variable_variable(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Dollar)?;
            if p.at(&[Tk::LBrace])? {
                p.advance()?;
                let expr = p.parse_expression()?;
                p.expect(Tk::RBrace)?;
                return p.node(Php::VariableVariable { expression: Some(expr) }, offset);
            }
            let inner = p.parse_primary()?;
            p.node(Php::VariableVariable { expression: Some(inner) }, offset)
        })
    }

    fn parse_primary(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let tok = p.current()?;
            let offset = tok.offset;
            let kind = tok.kind;
            let raw = || tok.value.to_string();
            match kind {
                Tk::Variable => {
                    p.advance()?;
                    return p.node(Php::Variable { name: raw() }, offset);
                }
                Tk::Dollar => return p.parse_variable_variable(),
                Tk::Integer => {
                    p.advance()?;
                    // `_parse_int_text`.
                    p.probe(1)?;
                    let value = parse_int_text(&tok.value).ok_or(Halt::Raised)?;
                    return p.node(Php::IntLiteral { value, raw: raw() }, offset);
                }
                Tk::Float => {
                    p.advance()?;
                    let value = parse_float_text(&tok.value).ok_or(Halt::Raised)?;
                    return p.node(Php::FloatLiteral { value, raw: raw() }, offset);
                }
                Tk::StringSingle => {
                    p.advance()?;
                    // `decode_php_single_quoted`.
                    p.probe(1)?;
                    let body: String = strip_quotes(&tok.value).into_iter().collect();
                    return p.node(Php::StringLiteral { value: decode_php_single_quoted(&body), raw: raw() }, offset);
                }
                Tk::StringDouble => {
                    p.advance()?;
                    return p.make_double_quoted(&tok.value, offset);
                }
                Tk::ShellExec => {
                    p.advance()?;
                    return p.node(Php::ShellExec { raw: raw() }, offset);
                }
                Tk::Heredoc | Tk::Nowdoc => {
                    p.advance()?;
                    return p.node(Php::Heredoc { raw: raw(), nowdoc: kind == Tk::Nowdoc }, offset);
                }
                _ if kind.is_magic_constant() => {
                    p.advance()?;
                    return p.node(Php::MagicConstant { name: raw() }, offset);
                }
                Tk::LParen => {
                    p.advance()?;
                    let expr = p.parse_expression()?;
                    p.expect(Tk::RParen)?;
                    return p.node(Php::ParenExpression { expression: Some(expr) }, offset);
                }
                Tk::LBracket => return p.parse_array(true),
                Tk::Array if p.peek(1)? == Tk::LParen => return p.parse_array(false),
                Tk::List => return p.parse_list(),
                Tk::Match if p.peek(1)? == Tk::LParen => return p.parse_match(),
                Tk::Function => return p.parse_closure(false, None),
                Tk::Fn => return p.parse_arrow_function(false, None),
                Tk::Static if matches!(p.peek(1)?, Tk::Function | Tk::Fn) => {
                    p.advance()?;
                    if p.at(&[Tk::Function])? {
                        return p.parse_closure(true, Some(offset));
                    }
                    return p.parse_arrow_function(true, Some(offset));
                }
                Tk::Static => {
                    let tok = p.advance()?;
                    return p.node(Php::Name { parts: vec![tok.value.to_string()], kind: NameKind::Unqualified }, offset);
                }
                Tk::New => return p.parse_new(),
                Tk::Isset => {
                    p.advance()?;
                    p.expect(Tk::LParen)?;
                    let variables = p.parse_expression_list(&[Tk::RParen])?;
                    p.expect(Tk::RParen)?;
                    return p.node(Php::Isset { variables }, offset);
                }
                Tk::Empty | Tk::Eval => {
                    p.advance()?;
                    p.expect(Tk::LParen)?;
                    let operand = Some(p.parse_expression()?);
                    p.expect(Tk::RParen)?;
                    return p.node(if kind == Tk::Empty { Php::Empty { operand } } else { Php::Eval { operand } }, offset);
                }
                Tk::Exit => {
                    p.advance()?;
                    let mut operand = None;
                    if p.eat(Tk::LParen)? {
                        if !p.at(&[Tk::RParen])? {
                            operand = Some(p.parse_expression()?);
                        }
                        p.expect(Tk::RParen)?;
                    }
                    return p.node(Php::Exit { operand, keyword: raw() }, offset);
                }
                Tk::Identifier | Tk::NsSeparator | Tk::Namespace => return p.parse_name_or_const(offset),
                _ => {}
            }
            p.advance()?;
            p.error(&tok, "unexpected token")
        })
    }

    fn parse_name_or_const(&mut self, offset: usize) -> P<NodeId> {
        self.framed(|p| {
            let name = p.parse_name()?;
            let (parts, kind) = match p.tree.kind(name) {
                Php::Name { parts, kind } => (parts.clone(), *kind),
                _ => (Vec::new(), NameKind::Unqualified),
            };
            if kind == NameKind::Unqualified && parts.len() == 1 {
                let raw = parts[0].clone();
                match pystr::lower(&raw).as_str() {
                    "true" => return p.node(Php::BooleanLiteral { value: true, raw }, offset),
                    "false" => return p.node(Php::BooleanLiteral { value: false, raw }, offset),
                    "null" => return p.node(Php::NullLiteral { raw }, offset),
                    _ => {}
                }
            }
            p.node(Php::ConstFetch { name: Some(name) }, offset)
        })
    }

    fn make_double_quoted(&mut self, raw: &str, offset: usize) -> P<NodeId> {
        self.framed(|p| {
            let body = strip_quotes(raw);
            // `_has_interpolation` and `decode_php_double_quoted`.
            p.probe(1)?;
            if has_interpolation(&body) {
                return p.node(Php::InterpolatedString { raw: raw.to_string() }, offset);
            }
            let body: String = body.into_iter().collect();
            p.node(Php::StringLiteral { value: decode_php_double_quoted(&body), raw: raw.to_string() }, offset)
        })
    }

    fn parse_array(&mut self, short: bool) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            let close = if short {
                p.expect(Tk::LBracket)?;
                Tk::RBracket
            } else {
                p.expect(Tk::Array)?;
                p.expect(Tk::LParen)?;
                Tk::RParen
            };
            let items = p.parse_array_items(close)?;
            p.expect(close)?;
            p.node(Php::Array { items, short }, offset)
        })
    }

    fn parse_array_items(&mut self, close: Tk) -> P<Vec<Option<NodeId>>> {
        self.framed(|p| {
            let mut items = Vec::new();
            while !p.at(&[close, Tk::Eof])? {
                if p.at(&[Tk::Comma])? {
                    items.push(None);
                    p.advance()?;
                    continue;
                }
                items.push(Some(p.parse_array_item()?));
                if !p.eat(Tk::Comma)? {
                    break;
                }
            }
            Ok(items)
        })
    }

    fn parse_array_item(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            if p.eat(Tk::Ellipsis)? {
                let value = p.parse_expression()?;
                return p.node(Php::ArrayItem { value: Some(value), key: None, by_ref: false, spread: true }, offset);
            }
            let by_ref = p.eat(Tk::Amp)?;
            let first = p.parse_expression()?;
            if !by_ref && p.eat(Tk::DoubleArrow)? {
                let value_by_ref = p.eat(Tk::Amp)?;
                let value = p.parse_expression()?;
                return p.node(Php::ArrayItem { value: Some(value), key: Some(first), by_ref: value_by_ref, spread: false }, offset);
            }
            p.node(Php::ArrayItem { value: Some(first), key: None, by_ref, spread: false }, offset)
        })
    }

    fn parse_list(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::List)?;
            p.expect(Tk::LParen)?;
            let items = p.parse_array_items(Tk::RParen)?;
            p.expect(Tk::RParen)?;
            p.node(Php::List { items, short: false }, offset)
        })
    }

    fn parse_match(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::Match)?;
            p.expect(Tk::LParen)?;
            let subject = p.parse_expression()?;
            p.expect(Tk::RParen)?;
            p.expect(Tk::LBrace)?;
            let mut arms = Vec::new();
            while !p.at(&[Tk::RBrace, Tk::Eof])? {
                let arm_offset = p.offset()?;
                let mut conditions = Vec::new();
                let mut is_default = false;
                if p.eat(Tk::Default)? {
                    is_default = true;
                } else {
                    conditions.push(p.parse_expression()?);
                    while p.eat(Tk::Comma)? {
                        if p.at(&[Tk::DoubleArrow])? {
                            break;
                        }
                        conditions.push(p.parse_expression()?);
                    }
                }
                p.expect(Tk::DoubleArrow)?;
                let body = p.parse_expression()?;
                arms.push(p.node(Php::MatchArm { conditions, body: Some(body), is_default }, arm_offset)?);
                if !p.eat(Tk::Comma)? {
                    break;
                }
            }
            p.expect(Tk::RBrace)?;
            p.node(Php::Match { subject: Some(subject), arms }, offset)
        })
    }

    fn parse_closure(&mut self, is_static: bool, offset: Option<usize>) -> P<NodeId> {
        self.framed(|p| {
            let offset = match offset {
                Some(offset) => offset,
                None => p.offset()?,
            };
            p.expect(Tk::Function)?;
            let by_ref = p.eat(Tk::Amp)?;
            let params = p.parse_parameters()?;
            let mut uses = Vec::new();
            if p.eat(Tk::Use)? {
                p.expect(Tk::LParen)?;
                while !p.at(&[Tk::RParen, Tk::Eof])? {
                    let use_offset = p.offset()?;
                    let use_ref = p.eat(Tk::Amp)?;
                    let var_tok = p.expect(Tk::Variable)?;
                    let variable = p.variable(&var_tok)?;
                    uses.push(p.node(Php::ClosureUse { variable: Some(variable), by_ref: use_ref }, use_offset)?);
                    if !p.eat(Tk::Comma)? {
                        break;
                    }
                }
                p.expect(Tk::RParen)?;
            }
            let return_type = p.parse_return_type()?;
            let body = p.parse_block()?;
            p.node(Php::Closure { params, uses, return_type, body: Some(body), is_static, by_ref, attributes: Vec::new() }, offset)
        })
    }

    fn parse_arrow_function(&mut self, is_static: bool, offset: Option<usize>) -> P<NodeId> {
        self.framed(|p| {
            let offset = match offset {
                Some(offset) => offset,
                None => p.offset()?,
            };
            p.expect(Tk::Fn)?;
            let by_ref = p.eat(Tk::Amp)?;
            let params = p.parse_parameters()?;
            let return_type = p.parse_return_type()?;
            p.expect(Tk::DoubleArrow)?;
            let body = p.parse_assignment()?;
            p.node(Php::ArrowFunction { params, return_type, body: Some(body), is_static, by_ref, attributes: Vec::new() }, offset)
        })
    }

    fn parse_new(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(Tk::New)?;
            let mut modifiers = Vec::new();
            while CLASS_MODIFIERS.contains(&p.kind()?) {
                modifiers.push(p.advance()?.value.to_string());
            }
            if p.at(&[Tk::Class])? {
                p.advance()?;
                let has_parens = p.at(&[Tk::LParen])?;
                let mut args = Vec::new();
                if has_parens {
                    args = p.parse_arguments()?;
                }
                let declaration = p.parse_anonymous_class(offset, modifiers)?;
                return p.node(Php::NewAnonymous { args, declaration: Some(declaration), has_parens }, offset);
            }
            // Modifiers in front of anything but `class` are dropped.
            let class_name = p.parse_new_target()?;
            let has_parens = p.at(&[Tk::LParen])?;
            let mut args = Vec::new();
            if has_parens {
                args = p.parse_arguments()?;
            }
            p.node(Php::New { class_name: Some(class_name), args, has_parens }, offset)
        })
    }

    fn parse_new_target(&mut self) -> P<NodeId> {
        self.framed(|p| {
            if p.at(&[Tk::Variable])? {
                return p.parse_postfix();
            }
            if p.at(&[Tk::Dollar])? {
                return p.parse_postfix();
            }
            if p.at(&[Tk::Static])? && p.peek(1)? != Tk::DoubleColon {
                let tok = p.advance()?;
                return p.node(Php::Name { parts: vec![tok.value.to_string()], kind: NameKind::Unqualified }, tok.offset);
            }
            if p.at(&[Tk::LParen])? {
                p.advance()?;
                let expr = p.parse_expression()?;
                p.expect(Tk::RParen)?;
                let offset = p.offset_of(expr);
                return p.node(Php::ParenExpression { expression: Some(expr) }, offset);
            }
            let name = p.parse_name()?;
            let offset = p.offset_of(name);
            if p.at(&[Tk::DoubleColon])? {
                p.advance()?;
                let fetch = p.node(Php::ConstFetch { name: Some(name) }, offset)?;
                return p.parse_static_access(fetch);
            }
            p.node(Php::ConstFetch { name: Some(name) }, offset)
        })
    }

    fn parse_anonymous_class(&mut self, offset: usize, modifiers: Vec<String>) -> P<NodeId> {
        self.framed(|p| {
            let mut extends = Vec::new();
            let mut implements = Vec::new();
            if p.eat(Tk::Extends)? {
                extends.push(p.parse_name()?);
            }
            if p.eat(Tk::Implements)? {
                implements.push(p.parse_name()?);
                while p.eat(Tk::Comma)? {
                    implements.push(p.parse_name()?);
                }
            }
            let members = p.parse_class_body()?;
            p.node(
                Php::Class {
                    name: String::new(),
                    kind: ClassKind::Class,
                    extends,
                    implements,
                    members,
                    modifiers,
                    enum_backing_type: None,
                    attributes: Vec::new(),
                },
                offset,
            )
        })
    }
}
