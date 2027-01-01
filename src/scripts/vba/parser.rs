//! The VBA parser: a port of `refinery.lib.scripts.vba.parser`.
//!
//! A best-effort recursive descent parser that never rejects its input. Every method mirrors
//! the method of the same name in the reference, including what it does with tokens it does
//! not expect, because the tree it builds for malformed input is what the unit prints.
//!
//! The reference recurses, and a script nested deeper than the interpreter allows makes the
//! unit return its input unchanged. Every method here therefore enters one frame of the
//! reference ([`Parser::framed`]); see `Tree::enter`.

use num_bigint::BigInt;
use num_traits::{One, Zero};

use super::lexer::{Lexer, Tk, Token};
use super::model::*;
use crate::error::Error;
use crate::scripts::base::{pynum, pystr, NodeId};

/// The parse was abandoned; the reason is noted on the tree (`Tree::take_failure`).
#[derive(Debug)]
pub struct Abandoned;

type P<T> = Result<T, Abandoned>;

/// The frames below a parser method at the deepest point of reading a token or building a
/// node: `_advance`, the generator `tokenize`, the method reading the token and the
/// constructor of the token; or the constructor of a node with `__post_init__`,
/// `_compute_children` and `_classify_fields`.
const LEAF_FRAMES: usize = 4;

fn radix_literal_value(mut magnitude: BigInt, suffix: Option<char>) -> BigInt {
    let bits = match suffix {
        Some('%') => 16,
        Some('&') => 32,
        _ if magnitude <= BigInt::from(0xFFFF) => 16,
        _ if magnitude <= BigInt::from(0xFFFF_FFFFu32) => 32,
        _ => return magnitude,
    };
    if magnitude >= (BigInt::one() << (bits - 1)) {
        magnitude -= BigInt::one() << bits;
    }
    magnitude
}

fn parse_integer_literal(raw: &str) -> Result<BigInt, Error> {
    let suffix = raw.chars().last().filter(|c| "%&!#@".contains(*c));
    let core = match suffix {
        Some(_) => &raw[..raw.len() - 1],
        None => raw,
    };
    let head = pystr::lower(pystr::slice(core, 0, 2));
    if head == "&h" || head == "&o" {
        let radix = if head == "&h" { 16 } else { 8 };
        let digits = &core[2..];
        if digits.is_empty() {
            return Ok(BigInt::zero());
        }
        let magnitude = BigInt::parse_bytes(digits.as_bytes(), radix)
            .ok_or_else(|| Error::Value(format!("invalid literal for int() with base {}: '{}'", radix, digits)))?;
        return Ok(radix_literal_value(magnitude, suffix));
    }
    if core.is_empty() {
        return Ok(BigInt::zero());
    }
    pynum::int_from_digits(core)
}

pub struct Parser {
    src: Vec<char>,
    tokens: Vec<Token>,
    next: usize,
    current: Token,
    in_single_line_if: bool,
    pending_next: usize,
    pub tree: VbaTree,
}

impl Parser {
    /// `VbaParser(source)`. The tree bounds the parse with its frame limit.
    pub fn new(source: &str, tree: VbaTree) -> Parser {
        let src: Vec<char> = source.chars().collect();
        let tokens = Lexer::new(&src).tokenize();
        let mut parser = Parser {
            src,
            tokens,
            next: 0,
            current: Token { kind: Tk::Eof, value: String::new(), offset: 0 },
            in_single_line_if: false,
            pending_next: 0,
            tree,
        };
        let _ = parser.advance();
        parser
    }

    /// `VbaParser.parse`: the module, or `None` when the parse was abandoned.
    pub fn parse(mut self) -> (VbaTree, Option<NodeId>) {
        let module = self.framed(|p| p.parse_module()).ok();
        (self.tree, module)
    }

    fn framed<T>(&mut self, body: impl FnOnce(&mut Parser) -> P<T>) -> P<T> {
        if !self.tree.enter(1) {
            return Err(Abandoned);
        }
        let result = body(self);
        self.tree.leave(1);
        result
    }

    fn fail<T>(&mut self, error: Error) -> P<T> {
        self.tree.fail_with(error);
        Err(Abandoned)
    }

    fn node(&mut self, kind: Vba, offset: usize) -> P<NodeId> {
        if !self.tree.probe(LEAF_FRAMES) {
            return Err(Abandoned);
        }
        Ok(self.tree.add_at(kind, offset as i64))
    }

    fn advance(&mut self) -> P<Token> {
        if !self.tree.probe(LEAF_FRAMES) {
            return Err(Abandoned);
        }
        let token = match self.tokens.get(self.next) {
            Some(token) => {
                self.next += 1;
                token.clone()
            }
            None => Token { kind: Tk::Eof, value: String::new(), offset: self.src.len() },
        };
        Ok(std::mem::replace(&mut self.current, token))
    }

    fn at(&self, kinds: &[Tk]) -> bool {
        kinds.contains(&self.current.kind)
    }

    fn at_keyword(&self, words: &[&str]) -> bool {
        if self.current.kind == Tk::Identifier || self.current.kind.is_keyword() {
            let lowered = pystr::lower(&self.current.value);
            return words.contains(&lowered.as_str());
        }
        false
    }

    fn eat(&mut self, kind: Tk) -> P<Option<Token>> {
        if self.current.kind == kind {
            return Ok(Some(self.advance()?));
        }
        Ok(None)
    }

    fn eat_keyword(&mut self, words: &[&str]) -> P<bool> {
        if self.at_keyword(words) {
            self.advance()?;
            return Ok(true);
        }
        Ok(false)
    }

    fn expect(&mut self, _kind: Tk) -> P<()> {
        self.advance()?;
        Ok(())
    }

    fn eat_eos(&mut self) -> P<()> {
        while self.at(&[Tk::Newline, Tk::Colon]) {
            self.advance()?;
        }
        Ok(())
    }

    fn at_eos(&self) -> bool {
        self.at(&[Tk::Newline, Tk::Colon, Tk::Eof])
    }

    /// `_eat_end`. Where `End` is followed by something else, the token after it is lost: the
    /// reference puts the `End` token back, but not the token it read behind it.
    fn eat_end(&mut self, keyword: &str) -> P<bool> {
        if self.at(&[Tk::End]) {
            let saved = self.current.clone();
            self.advance()?;
            if self.at_keyword(&[keyword]) {
                self.advance()?;
                return Ok(true);
            }
            self.current = saved;
        }
        let merged = format!("end{}", keyword);
        if self.at_keyword(&[merged.as_str()]) {
            self.advance()?;
            return Ok(true);
        }
        Ok(false)
    }

    fn eat_go_keyword(&mut self) -> P<&'static str> {
        if self.at(&[Tk::Goto]) {
            self.advance()?;
            return Ok("goto");
        }
        if self.at(&[Tk::Gosub]) {
            self.advance()?;
            return Ok("gosub");
        }
        if self.at_keyword(&["go"]) {
            self.advance()?;
            if self.at(&[Tk::To]) {
                self.advance()?;
                return Ok("goto");
            }
            if self.at(&[Tk::Sub]) {
                self.advance()?;
                return Ok("gosub");
            }
        }
        Ok("")
    }

    fn peek_after_current(&self, limit: usize) -> String {
        let mut pos = self.current.offset + pystr::len(&self.current.value);
        let length = self.src.len();
        while pos < length && matches!(self.src[pos], ' ' | '\t') {
            pos += 1;
        }
        let pos = pos.min(length);
        let end = (pos + limit).min(length);
        self.src[pos..end].iter().collect()
    }

    fn comma_list(&mut self, parse_element: fn(&mut Parser) -> P<NodeId>) -> P<Vec<NodeId>> {
        self.framed(|p| {
            let mut items = vec![parse_element(p)?];
            while p.eat(Tk::Comma)?.is_some() {
                items.push(parse_element(p)?);
            }
            Ok(items)
        })
    }

    fn scope_of_current(&self) -> ScopeModifier {
        ScopeModifier::from_value(&pystr::capitalize(&self.current.value)).unwrap_or(ScopeModifier::None)
    }

    fn parse_module(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            let mut body = Vec::new();
            p.eat_eos()?;
            while !p.at(&[Tk::Eof]) {
                if let Some(statement) = p.parse_module_element()? {
                    body.push(statement);
                }
                p.eat_eos()?;
            }
            p.node(Vba::Module { body }, offset)
        })
    }

    fn parse_module_element(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            if p.at_keyword(&["option"]) {
                return p.parse_option_statement().map(Some);
            }
            let mut scope = ScopeModifier::None;
            let mut is_static = false;
            if p.at_keyword(&["public", "private", "friend"]) {
                scope = p.scope_of_current();
                p.advance()?;
            }
            if p.at_keyword(&["static"]) {
                is_static = true;
                p.advance()?;
            }
            if p.at_keyword(&["sub"]) {
                return p.parse_sub_declaration(scope, is_static).map(Some);
            }
            if p.at_keyword(&["function"]) {
                return p.parse_function_declaration(scope, is_static).map(Some);
            }
            if p.at_keyword(&["property"]) {
                return p.parse_property_declaration(scope, is_static).map(Some);
            }
            if p.at_keyword(&["declare"]) {
                return p.parse_declare_statement(scope).map(Some);
            }
            if p.at_keyword(&["type"]) {
                return p.parse_type_definition(scope).map(Some);
            }
            if p.at_keyword(&["enum"]) {
                return p.parse_enum_definition(scope).map(Some);
            }
            if p.at_keyword(&["const"]) {
                return p.parse_const_declaration(scope).map(Some);
            }
            if p.at_keyword(&["dim", "global"]) {
                let dim_scope = if scope != ScopeModifier::None { scope } else { p.scope_of_current() };
                return p.parse_variable_declaration(dim_scope).map(Some);
            }
            if p.at_keyword(&["event"]) {
                return p.parse_event_declaration(scope).map(Some);
            }
            if p.at_keyword(&["implements"]) {
                return p.parse_implements_statement().map(Some);
            }
            if scope != ScopeModifier::None && !is_static {
                return p.parse_variable_declaration(scope).map(Some);
            }
            if p.at_keyword(&["withevents"]) {
                let we_scope = if scope != ScopeModifier::None { scope } else { ScopeModifier::Private };
                return p.parse_variable_declaration(we_scope).map(Some);
            }
            if p.at_keyword(&["attribute"]) {
                return p.skip_to_eos().map(Some);
            }
            p.parse_statement()
        })
    }

    fn parse_option_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let keyword = p.current.value.clone();
            p.advance()?;
            let mut value = String::new();
            if !p.at_eos() {
                value = p.current.value.clone();
                p.advance()?;
            }
            p.eat_eos()?;
            p.node(Vba::OptionStatement { keyword, value }, offset)
        })
    }

    fn parse_declare_statement(&mut self, scope: ScopeModifier) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            p.eat_keyword(&["ptrsafe"])?;
            let is_function = p.at_keyword(&["function"]);
            p.advance()?;
            let name = p.current.value.clone();
            p.advance()?;
            let mut lib = String::new();
            if p.at_keyword(&["lib"]) {
                p.advance()?;
                lib = p.current.value.clone();
                p.advance()?;
            }
            let mut alias = String::new();
            if p.at_keyword(&["alias"]) {
                p.advance()?;
                alias = p.current.value.clone();
                p.advance()?;
            }
            let mut params = Vec::new();
            if p.at(&[Tk::LParen]) {
                params = p.parse_parameter_list()?;
            }
            let mut return_type = String::new();
            if p.eat(Tk::As)?.is_some() {
                return_type = p.parse_type_name()?;
            }
            p.eat_eos()?;
            p.node(Vba::DeclareStatement { scope, name, lib, alias, is_function, params, return_type }, offset)
        })
    }

    fn parse_type_definition(&mut self, scope: ScopeModifier) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let name = p.current.value.clone();
            p.advance()?;
            p.eat_eos()?;
            let mut members = Vec::new();
            while !p.at(&[Tk::Eof]) {
                if p.eat_end("type")? {
                    break;
                }
                let m_offset = p.current.offset;
                let m_name = p.current.value.clone();
                p.advance()?;
                let mut bounds = Vec::new();
                if p.at(&[Tk::LParen]) {
                    p.advance()?;
                    if !p.at(&[Tk::RParen]) {
                        bounds = p.parse_bounds_list()?;
                    }
                    p.expect(Tk::RParen)?;
                }
                let mut type_name = String::new();
                if p.eat(Tk::As)?.is_some() {
                    type_name = p.parse_type_name()?;
                }
                let member = p.node(
                    Vba::VariableDeclarator { name: m_name, type_name, is_array: false, bounds, is_new: false, with_events: false },
                    m_offset,
                )?;
                members.push(member);
                p.eat_eos()?;
            }
            p.eat_eos()?;
            p.node(Vba::TypeDefinition { scope, name, members }, offset)
        })
    }

    fn parse_enum_definition(&mut self, scope: ScopeModifier) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let name = p.current.value.clone();
            p.advance()?;
            p.eat_eos()?;
            let mut members = Vec::new();
            while !p.at(&[Tk::Eof]) {
                if p.eat_end("enum")? {
                    break;
                }
                let m_offset = p.current.offset;
                let m_name = p.current.value.clone();
                p.advance()?;
                let mut value = None;
                if p.eat(Tk::Eq)?.is_some() {
                    value = Some(p.parse_expression()?);
                }
                let member = p.node(Vba::EnumMember { name: m_name, value }, m_offset)?;
                members.push(member);
                p.eat_eos()?;
            }
            p.eat_eos()?;
            p.node(Vba::EnumDefinition { scope, name, members }, offset)
        })
    }

    fn parse_const_declarator(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            let name = p.current.value.clone();
            p.advance()?;
            let mut type_name = String::new();
            if p.eat(Tk::As)?.is_some() {
                type_name = p.parse_type_name()?;
            }
            p.expect(Tk::Eq)?;
            let value = Some(p.parse_expression()?);
            p.node(Vba::ConstDeclarator { name, type_name, value }, offset)
        })
    }

    fn parse_const_declaration(&mut self, scope: ScopeModifier) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let declarators = p.comma_list(Parser::parse_const_declarator)?;
            p.eat_eos()?;
            p.node(Vba::ConstDeclaration { scope, declarators }, offset)
        })
    }

    fn parse_variable_declaration(&mut self, scope: ScopeModifier) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.eat_keyword(&["dim", "global", "static"])?;
            p.eat_keyword(&["shared"])?;
            let declarators = p.comma_list(Parser::parse_variable_declarator)?;
            p.eat_eos()?;
            p.node(Vba::VariableDeclaration { scope, declarators }, offset)
        })
    }

    fn parse_declarator_suffix(&mut self, allow_new: bool) -> P<(bool, Vec<NodeId>, String, bool)> {
        self.framed(|p| {
            let mut bounds = Vec::new();
            let mut is_array = false;
            if p.at(&[Tk::LParen]) {
                is_array = true;
                p.advance()?;
                if !p.at(&[Tk::RParen]) {
                    bounds = p.parse_bounds_list()?;
                }
                p.expect(Tk::RParen)?;
            }
            let mut type_name = String::new();
            let mut is_new = false;
            if p.eat(Tk::As)?.is_some() {
                if allow_new && p.eat(Tk::New)?.is_some() {
                    is_new = true;
                }
                type_name = p.parse_type_name()?;
            }
            Ok((is_array, bounds, type_name, is_new))
        })
    }

    fn parse_variable_declarator(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            let with_events = p.eat(Tk::WithEvents)?.is_some();
            let name = p.current.value.clone();
            p.advance()?;
            let (is_array, bounds, type_name, is_new) = p.parse_declarator_suffix(true)?;
            p.node(Vba::VariableDeclarator { name, type_name, is_array, bounds, is_new, with_events }, offset)
        })
    }

    fn parse_event_declaration(&mut self, scope: ScopeModifier) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let name = p.current.value.clone();
            p.advance()?;
            let mut params = Vec::new();
            if p.at(&[Tk::LParen]) {
                params = p.parse_parameter_list()?;
            }
            p.eat_eos()?;
            p.node(Vba::EventDeclaration { scope, name, params }, offset)
        })
    }

    fn parse_implements_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let name = p.parse_type_name()?;
            p.eat_eos()?;
            p.node(Vba::ImplementsStatement { name }, offset)
        })
    }

    fn parse_procedure_body(&mut self, end_keyword: &str, has_return_type: bool) -> P<(String, Vec<NodeId>, String, Vec<NodeId>)> {
        self.framed(|p| {
            let name = p.current.value.clone();
            p.advance()?;
            let mut params = Vec::new();
            if p.at(&[Tk::LParen]) {
                params = p.parse_parameter_list()?;
            }
            let mut return_type = String::new();
            if has_return_type && p.eat(Tk::As)?.is_some() {
                return_type = p.parse_type_name()?;
            }
            p.eat_eos()?;
            let body = p.parse_block_until(end_keyword)?;
            Ok((name, params, return_type, body))
        })
    }

    fn parse_sub_declaration(&mut self, scope: ScopeModifier, is_static: bool) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let (name, params, _, body) = p.parse_procedure_body("sub", false)?;
            p.node(Vba::SubDeclaration { scope, name, params, body, is_static }, offset)
        })
    }

    fn parse_function_declaration(&mut self, scope: ScopeModifier, is_static: bool) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let (name, params, return_type, body) = p.parse_procedure_body("function", true)?;
            p.node(Vba::FunctionDeclaration { scope, name, params, body, is_static, return_type }, offset)
        })
    }

    fn parse_property_declaration(&mut self, scope: ScopeModifier, is_static: bool) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let kind = match PropertyKind::from_value(&pystr::capitalize(&p.current.value)) {
                Some(kind) => {
                    p.advance()?;
                    kind
                }
                None => PropertyKind::Get,
            };
            let (name, params, return_type, body) = p.parse_procedure_body("property", true)?;
            p.node(Vba::PropertyDeclaration { scope, name, params, body, is_static, kind, return_type }, offset)
        })
    }

    fn parse_parameter_list(&mut self) -> P<Vec<NodeId>> {
        self.framed(|p| {
            p.expect(Tk::LParen)?;
            let mut params = Vec::new();
            while !p.at(&[Tk::RParen, Tk::Eof]) {
                params.push(p.parse_parameter()?);
                if !p.at(&[Tk::RParen]) {
                    p.expect(Tk::Comma)?;
                }
            }
            p.expect(Tk::RParen)?;
            Ok(params)
        })
    }

    fn parse_parameter(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            let mut is_optional = false;
            let mut passing = ParameterPassing::None;
            loop {
                if p.at_keyword(&["optional"]) {
                    is_optional = true;
                    p.advance()?;
                } else if p.at(&[Tk::ByVal]) {
                    passing = ParameterPassing::ByVal;
                    p.advance()?;
                } else if p.at(&[Tk::ByRef]) {
                    passing = ParameterPassing::ByRef;
                    p.advance()?;
                } else {
                    break;
                }
            }
            let is_paramarray = p.eat_keyword(&["paramarray"])?;
            let name = p.current.value.clone();
            p.advance()?;
            let mut is_array = false;
            if p.at(&[Tk::LParen]) {
                p.advance()?;
                p.expect(Tk::RParen)?;
                is_array = true;
            }
            let mut type_name = String::new();
            if p.eat(Tk::As)?.is_some() {
                type_name = p.parse_type_name()?;
            }
            let mut default = None;
            if p.eat(Tk::Eq)?.is_some() {
                default = Some(p.parse_expression()?);
            }
            p.node(Vba::Parameter { name, passing, type_name, is_optional, is_paramarray, default, is_array }, offset)
        })
    }

    fn parse_type_name(&mut self) -> P<String> {
        self.framed(|p| {
            let mut parts = vec![p.current.value.clone()];
            p.advance()?;
            while p.eat(Tk::Dot)?.is_some() {
                parts.push(p.current.value.clone());
                p.advance()?;
            }
            let name = parts.join(".");
            if pystr::lower(&name) == "string" && p.eat(Tk::Star)?.is_some() {
                let length = p.current.value.clone();
                p.advance()?;
                return Ok(format!("{} * {}", name, length));
            }
            Ok(name)
        })
    }

    fn parse_block_until(&mut self, end_keyword: &str) -> P<Vec<NodeId>> {
        self.framed(|p| {
            let merged = format!("end{}", end_keyword);
            let mut body = Vec::new();
            while !p.at(&[Tk::Eof]) {
                p.eat_eos()?;
                if p.at(&[Tk::Eof]) {
                    break;
                }
                if p.at(&[Tk::End]) {
                    let saved = p.current.clone();
                    p.advance()?;
                    if p.at_keyword(&[end_keyword]) {
                        p.advance()?;
                        return Ok(body);
                    }
                    p.current = saved;
                } else if p.at_keyword(&[merged.as_str()]) {
                    p.advance()?;
                    return Ok(body);
                }
                if let Some(statement) = p.parse_statement()? {
                    body.push(statement);
                }
            }
            Ok(body)
        })
    }

    fn parse_statement(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            let offset = p.current.offset;
            let kind = p.current.kind;
            if kind.is_end_of_statement() {
                p.advance()?;
                return Ok(None);
            }
            if kind == Tk::Integer {
                let label = p.current.value.clone();
                p.advance()?;
                if p.in_single_line_if {
                    return p.node(Vba::GotoStatement { label }, offset).map(Some);
                }
                return p.node(Vba::LabelStatement { label }, offset).map(Some);
            }
            if kind == Tk::Identifier {
                let next_peek = p.peek_after_current(2);
                if next_peek.starts_with(':') && !next_peek.starts_with(":=") {
                    let label = p.current.value.clone();
                    p.advance()?;
                    p.eat(Tk::Colon)?;
                    return p.node(Vba::LabelStatement { label }, offset).map(Some);
                }
            }
            if p.at_keyword(&["if"]) {
                return p.parse_if_statement().map(Some);
            }
            if p.at_keyword(&["for"]) {
                return p.parse_for_statement().map(Some);
            }
            if p.at_keyword(&["do"]) {
                return p.parse_do_loop_statement().map(Some);
            }
            if p.at_keyword(&["while"]) {
                return p.parse_while_statement().map(Some);
            }
            if p.at_keyword(&["select"]) {
                return p.parse_select_case_statement().map(Some);
            }
            if p.at_keyword(&["with"]) {
                return p.parse_with_statement().map(Some);
            }
            if p.at_keyword(&["set"]) {
                return p.parse_set_statement().map(Some);
            }
            if p.at_keyword(&["let"]) {
                return p.parse_let_statement().map(Some);
            }
            if p.at_keyword(&["call"]) {
                return p.parse_call_statement().map(Some);
            }
            if p.at_keyword(&["dim", "static"]) {
                let scope = p.scope_of_current();
                return p.parse_variable_declaration(scope).map(Some);
            }
            if p.at_keyword(&["redim"]) {
                return p.parse_redim_statement().map(Some);
            }
            if p.at_keyword(&["const"]) {
                return p.parse_const_declaration(ScopeModifier::None).map(Some);
            }
            if p.at_keyword(&["goto"]) {
                return p.parse_go_statement(true).map(Some);
            }
            if p.at_keyword(&["gosub"]) {
                return p.parse_go_statement(false).map(Some);
            }
            if p.at_keyword(&["on"]) {
                return p.parse_on_statement().map(Some);
            }
            if p.at_keyword(&["exit"]) {
                return p.parse_exit_statement().map(Some);
            }
            if p.at_keyword(&["return"]) {
                p.advance()?;
                return p.node(Vba::ReturnStatement {}, offset).map(Some);
            }
            if p.at_keyword(&["resume"]) {
                return p.parse_resume_statement().map(Some);
            }
            if p.at_keyword(&["stop"]) {
                p.advance()?;
                return p.node(Vba::StopStatement {}, offset).map(Some);
            }
            if p.at_keyword(&["end"]) {
                return p.parse_end_statement().map(Some);
            }
            if p.at_keyword(&["erase"]) {
                return p.parse_erase_statement().map(Some);
            }
            if p.at_keyword(&["raiseevent"]) {
                return p.parse_raiseevent_statement().map(Some);
            }
            if p.at_keyword(&["debug"]) {
                return p.parse_debug_print_statement().map(Some);
            }
            if p.at_keyword(&["lset", "rset"]) {
                return p.parse_let_statement().map(Some);
            }
            if p.at_keyword(&["go"]) {
                let after = p.peek_after_current(4);
                let word = after.split(pystr::is_space).find(|part| !part.is_empty()).map(pystr::lower).unwrap_or_default();
                if word == "to" || word == "sub" {
                    let branch = p.eat_go_keyword()?;
                    if branch == "goto" {
                        let label = p.current.value.clone();
                        p.advance()?;
                        return p.node(Vba::GotoStatement { label }, offset).map(Some);
                    }
                    if branch == "gosub" {
                        let label = p.current.value.clone();
                        p.advance()?;
                        return p.node(Vba::GosubStatement { label }, offset).map(Some);
                    }
                }
            }
            if p.at_keyword(&["open"]) {
                return p.skip_to_eos().map(Some);
            }
            if p.at_keyword(&["line"]) {
                let peek = p.peek_after_current(5);
                if pystr::lower(&peek).starts_with("input") {
                    return p.skip_to_eos().map(Some);
                }
            }
            p.parse_implicit_call_or_assignment().map(Some)
        })
    }

    fn skip_to_eos(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            while !p.at_eos() {
                p.advance()?;
            }
            let end = p.current.offset.max(offset).min(p.src.len());
            let raw: String = p.src[offset.min(end)..end].iter().collect();
            let expression = p.node(Vba::Identifier { name: pystr::strip(&raw).to_string() }, offset)?;
            p.node(Vba::ExpressionStatement { expression: Some(expression), arguments: Vec::new() }, offset)
        })
    }

    fn parse_if_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let condition = p.parse_expression()?;
            p.expect(Tk::Then)?;
            while p.at(&[Tk::Colon]) {
                p.advance()?;
            }
            if !p.at(&[Tk::Newline, Tk::Eof]) {
                return p.parse_single_line_if(condition, offset);
            }
            p.eat_eos()?;
            let mut body = Vec::new();
            let mut elseif_clauses: Vec<NodeId> = Vec::new();
            let mut else_body = Vec::new();
            let mut found_else = false;
            while !p.at(&[Tk::Eof]) {
                if p.eat_end("if")? {
                    break;
                }
                if p.at(&[Tk::ElseIf]) {
                    let ei_offset = p.current.offset;
                    p.advance()?;
                    let ei_cond = p.parse_expression()?;
                    p.expect(Tk::Then)?;
                    p.eat_eos()?;
                    let clause = p.node(Vba::ElseIfClause { condition: Some(ei_cond), body: Vec::new() }, ei_offset)?;
                    elseif_clauses.push(clause);
                    continue;
                }
                if p.at(&[Tk::Else]) {
                    let ei_offset = p.current.offset;
                    p.advance()?;
                    if p.at(&[Tk::If]) {
                        p.advance()?;
                        let ei_cond = p.parse_expression()?;
                        p.expect(Tk::Then)?;
                        p.eat_eos()?;
                        let clause = p.node(Vba::ElseIfClause { condition: Some(ei_cond), body: Vec::new() }, ei_offset)?;
                        elseif_clauses.push(clause);
                        continue;
                    }
                    p.eat_eos()?;
                    found_else = true;
                    break;
                }
                if let Some(statement) = p.parse_statement()? {
                    match elseif_clauses.last() {
                        Some(clause) => p.append_to_clause(*clause, statement),
                        None => body.push(statement),
                    }
                }
                p.eat_eos()?;
            }
            if found_else {
                else_body = p.collect_body(&mut |p| p.eat_end("if"))?;
            }
            p.node(Vba::IfStatement { condition: Some(condition), body, elseif_clauses, else_body, single_line: false }, offset)
        })
    }

    /// `clause._adopt(stmt); clause.body.append(stmt)`: a write that is no edit.
    fn append_to_clause(&mut self, clause: NodeId, statement: NodeId) {
        self.tree.adopt(clause, statement);
        match self.tree.kind_mut(clause) {
            Vba::ElseIfClause { body, .. } | Vba::CaseClause { body, .. } => body.push(statement),
            _ => {}
        }
    }

    fn parse_single_line_if(&mut self, condition: NodeId, offset: usize) -> P<NodeId> {
        self.framed(|p| {
            let saved = p.in_single_line_if;
            p.in_single_line_if = true;
            let result = (|| {
                let body = p.collect_single_line_body()?;
                let else_body = if p.eat(Tk::Else)?.is_some() { p.collect_single_line_body()? } else { Vec::new() };
                p.node(
                    Vba::IfStatement { condition: Some(condition), body, elseif_clauses: Vec::new(), else_body, single_line: true },
                    offset,
                )
            })();
            p.in_single_line_if = saved;
            result
        })
    }

    fn collect_single_line_body(&mut self) -> P<Vec<NodeId>> {
        self.framed(|p| {
            let mut body = Vec::new();
            while !p.at(&[Tk::Else, Tk::Eof, Tk::Newline]) {
                if p.at(&[Tk::Colon]) {
                    p.advance()?;
                    continue;
                }
                if let Some(statement) = p.parse_statement()? {
                    body.push(statement);
                }
            }
            Ok(body)
        })
    }

    fn consume_next_variable(&mut self) -> P<()> {
        self.framed(|p| {
            if !p.at_eos() {
                p.parse_expression()?;
            }
            while p.eat(Tk::Comma)?.is_some() {
                p.pending_next += 1;
            }
            Ok(())
        })
    }

    fn parse_for_body(&mut self) -> P<Vec<NodeId>> {
        self.framed(|p| {
            p.eat_eos()?;
            p.collect_body(&mut |p| {
                if p.pending_next > 0 {
                    p.pending_next -= 1;
                    p.consume_next_variable()?;
                    return Ok(true);
                }
                if p.at(&[Tk::Next]) {
                    p.advance()?;
                    p.consume_next_variable()?;
                    return Ok(true);
                }
                Ok(false)
            })
        })
    }

    fn parse_for_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            if p.eat(Tk::Each)?.is_some() {
                let variable = p.parse_postfix_expression()?;
                p.expect(Tk::In)?;
                let collection = p.parse_expression()?;
                let body = p.parse_for_body()?;
                return p.node(Vba::ForEachStatement { variable: Some(variable), collection: Some(collection), body }, offset);
            }
            let variable = p.parse_postfix_expression()?;
            p.expect(Tk::Eq)?;
            let start = p.parse_expression()?;
            p.expect(Tk::To)?;
            let end = p.parse_expression()?;
            let mut step = None;
            if p.eat(Tk::Step)?.is_some() {
                step = Some(p.parse_expression()?);
            }
            let body = p.parse_for_body()?;
            p.node(Vba::ForStatement { variable: Some(variable), start: Some(start), end: Some(end), step, body }, offset)
        })
    }

    fn collect_body(&mut self, is_done: &mut dyn FnMut(&mut Parser) -> P<bool>) -> P<Vec<NodeId>> {
        self.framed(|p| {
            let mut body = Vec::new();
            while !p.at(&[Tk::Eof]) {
                p.eat_eos()?;
                if p.at(&[Tk::Eof]) || is_done(p)? {
                    break;
                }
                if let Some(statement) = p.parse_statement()? {
                    body.push(statement);
                }
            }
            Ok(body)
        })
    }

    fn parse_loop_condition(&mut self) -> P<Option<(LoopConditionType, NodeId)>> {
        self.framed(|p| {
            let kind = if p.at(&[Tk::While]) {
                LoopConditionType::While
            } else if p.at(&[Tk::Until]) {
                LoopConditionType::Until
            } else {
                return Ok(None);
            };
            p.advance()?;
            Ok(Some((kind, p.parse_expression()?)))
        })
    }

    fn parse_do_loop_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let mut condition = None;
            let mut condition_type = None;
            let mut condition_position = None;
            if let Some((kind, expression)) = p.parse_loop_condition()? {
                condition_type = Some(kind);
                condition_position = Some(LoopConditionPosition::Pre);
                condition = Some(expression);
            }
            p.eat_eos()?;
            let body = p.collect_body(&mut |p| {
                if p.at(&[Tk::Loop]) {
                    p.advance()?;
                    if let Some((kind, expression)) = p.parse_loop_condition()? {
                        condition_type = Some(kind);
                        condition_position = Some(LoopConditionPosition::Post);
                        condition = Some(expression);
                    }
                    return Ok(true);
                }
                Ok(false)
            })?;
            p.node(Vba::DoLoopStatement { condition, condition_type, condition_position, body }, offset)
        })
    }

    fn parse_while_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let condition = p.parse_expression()?;
            p.eat_eos()?;
            let body = p.collect_body(&mut |p| {
                if p.at(&[Tk::Wend]) {
                    p.advance()?;
                    return Ok(true);
                }
                Ok(false)
            })?;
            p.node(Vba::WhileStatement { condition: Some(condition), body }, offset)
        })
    }

    fn parse_select_case_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            p.expect(Tk::Case)?;
            let expression = p.parse_expression()?;
            p.eat_eos()?;
            let mut cases: Vec<NodeId> = Vec::new();
            while !p.at(&[Tk::Eof]) {
                p.eat_eos()?;
                if p.eat_end("select")? {
                    break;
                }
                if p.at(&[Tk::Case]) {
                    cases.push(p.parse_case_clause()?);
                } else if p.at(&[Tk::Eof]) {
                    break;
                } else if let Some(clause) = cases.last().copied() {
                    if let Some(statement) = p.parse_statement()? {
                        p.append_to_clause(clause, statement);
                    }
                } else {
                    p.advance()?;
                }
            }
            p.node(Vba::SelectCaseStatement { expression: Some(expression), cases }, offset)
        })
    }

    fn parse_case_body(&mut self) -> P<Vec<NodeId>> {
        self.framed(|p| {
            p.collect_body(&mut |p| {
                if p.at(&[Tk::Case]) {
                    return Ok(true);
                }
                if p.at(&[Tk::End]) {
                    let after: Vec<char> = p.peek_after_current(7).chars().collect();
                    let head: String = after.iter().take(6).collect();
                    let tail_is_alnum = after.get(6).is_some_and(|c| pystr::is_alnum(*c));
                    if pystr::lower(&head) == "select" && !tail_is_alnum {
                        return Ok(true);
                    }
                }
                Ok(p.at_keyword(&["endselect"]))
            })
        })
    }

    fn parse_case_clause(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            if p.eat_keyword(&["else"])? {
                p.eat_eos()?;
                let body = p.parse_case_body()?;
                return p.node(Vba::CaseClause { tests: Vec::new(), body, is_else: true }, offset);
            }
            let mut tests = vec![p.parse_case_test()?];
            while p.eat(Tk::Comma)?.is_some() {
                tests.push(p.parse_case_test()?);
            }
            p.eat_eos()?;
            let body = p.parse_case_body()?;
            p.node(Vba::CaseClause { tests, body, is_else: false }, offset)
        })
    }

    fn parse_with_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let object = p.parse_expression()?;
            p.eat_eos()?;
            let body = p.parse_block_until("with")?;
            p.node(Vba::WithStatement { object: Some(object), body }, offset)
        })
    }

    fn parse_set_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let target = p.parse_postfix_expression()?;
            p.expect(Tk::Eq)?;
            let value = p.parse_expression()?;
            p.node(Vba::SetStatement { target: Some(target), value: Some(value) }, offset)
        })
    }

    fn parse_let_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            let keyword = p.current.value.clone();
            p.advance()?;
            let target = p.parse_postfix_expression()?;
            p.expect(Tk::Eq)?;
            let value = p.parse_expression()?;
            p.node(Vba::LetStatement { target: Some(target), value: Some(value), explicit: true, keyword }, offset)
        })
    }

    fn parse_call_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let callee = p.parse_postfix_expression()?;
            let mut arguments = Vec::new();
            if p.at(&[Tk::LParen]) {
                p.advance()?;
                if !p.at(&[Tk::RParen]) {
                    arguments = p.parse_argument_list(false)?;
                }
                p.expect(Tk::RParen)?;
            }
            p.node(Vba::CallStatement { callee: Some(callee), arguments }, offset)
        })
    }

    fn parse_redim_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let preserve = p.eat_keyword(&["preserve"])?;
            let declarators = p.comma_list(Parser::parse_redim_declarator)?;
            p.node(Vba::RedimStatement { preserve, declarators }, offset)
        })
    }

    fn parse_redim_declarator(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            let mut parts: Vec<String> = Vec::new();
            if p.at(&[Tk::Dot]) {
                parts.push(String::new());
                p.advance()?;
                parts.push(p.current.value.clone());
                p.advance()?;
            } else {
                parts.push(p.current.value.clone());
                p.advance()?;
            }
            while p.eat(Tk::Dot)?.is_some() {
                parts.push(p.current.value.clone());
                p.advance()?;
            }
            let name = parts.join(".");
            let (is_array, bounds, type_name, _) = p.parse_declarator_suffix(false)?;
            p.node(Vba::VariableDeclarator { name, type_name, is_array, bounds, is_new: false, with_events: false }, offset)
        })
    }

    fn parse_erase_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let targets = p.comma_list(Parser::parse_expression)?;
            p.node(Vba::EraseStatement { targets }, offset)
        })
    }

    fn parse_raiseevent_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let name = p.current.value.clone();
            p.advance()?;
            let mut arguments = Vec::new();
            if p.at(&[Tk::LParen]) {
                p.advance()?;
                if !p.at(&[Tk::RParen]) {
                    arguments = p.framed(|p| p.comma_list(Parser::parse_expression))?;
                }
                p.expect(Tk::RParen)?;
            }
            p.node(Vba::RaiseEventStatement { name, arguments }, offset)
        })
    }

    fn parse_go_statement(&mut self, is_goto: bool) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let label = p.current.value.clone();
            p.advance()?;
            if is_goto {
                return p.node(Vba::GotoStatement { label }, offset);
            }
            p.node(Vba::GosubStatement { label }, offset)
        })
    }

    fn parse_on_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            if p.at(&[Tk::Error]) {
                p.advance()?;
                if p.at_keyword(&["resume"]) {
                    p.advance()?;
                    if p.at_keyword(&["next"]) {
                        p.advance()?;
                        return p.node(Vba::OnErrorStatement { action: OnErrorAction::ResumeNext, label: String::new() }, offset);
                    }
                    return p.node(Vba::OnErrorStatement { action: OnErrorAction::Resume, label: String::new() }, offset);
                }
                if p.eat_go_keyword()? == "goto" {
                    let label = if p.at(&[Tk::Minus]) {
                        p.advance()?;
                        format!("-{}", p.current.value)
                    } else {
                        p.current.value.clone()
                    };
                    p.advance()?;
                    return p.node(Vba::OnErrorStatement { action: OnErrorAction::Goto, label }, offset);
                }
                return p.node(Vba::OnErrorStatement { action: OnErrorAction::None, label: String::new() }, offset);
            }
            let expression = p.parse_expression()?;
            let kind = match p.eat_go_keyword()? {
                "goto" => OnBranchKind::Goto,
                "gosub" => OnBranchKind::Gosub,
                _ => return p.node(Vba::OnErrorStatement { action: OnErrorAction::None, label: String::new() }, offset),
            };
            let mut labels = vec![p.current.value.clone()];
            p.advance()?;
            while p.eat(Tk::Comma)?.is_some() {
                labels.push(p.current.value.clone());
                p.advance()?;
            }
            p.node(Vba::OnBranchStatement { expression: Some(expression), kind, labels }, offset)
        })
    }

    fn parse_exit_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let kind = ExitKind::from_value(&pystr::capitalize(&p.current.value));
            p.advance()?;
            match kind {
                Some(kind) => p.node(Vba::ExitStatement { kind }, offset),
                None => p.node(Vba::ErrorNode { text: String::new(), message: String::new() }, offset),
            }
        })
    }

    fn parse_resume_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            let mut label = String::new();
            if p.at_keyword(&["next"]) {
                label = "Next".into();
                p.advance()?;
            } else if !p.at_eos() {
                label = p.current.value.clone();
                p.advance()?;
            }
            p.node(Vba::ResumeStatement { label }, offset)
        })
    }

    fn parse_end_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            p.node(Vba::EndStatement {}, offset)
        })
    }

    fn parse_debug_print_statement(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            p.advance()?;
            p.eat(Tk::Dot)?;
            let method = p.current.value.clone();
            p.advance()?;
            let mut arguments = Vec::new();
            let mut separators = Vec::new();
            if !p.at_eos() {
                (arguments, separators) = p.parse_print_argument_list()?;
            }
            p.node(Vba::DebugPrintStatement { method, arguments, separators }, offset)
        })
    }

    fn parse_print_argument_list(&mut self) -> P<(Vec<NodeId>, Vec<String>)> {
        self.framed(|p| {
            let mut arguments = vec![p.parse_expression()?];
            let mut separators = Vec::new();
            while p.at(&[Tk::Semicolon, Tk::Comma]) {
                separators.push(if p.at(&[Tk::Semicolon]) { ";".to_string() } else { ",".to_string() });
                p.advance()?;
                if p.at_eos() {
                    break;
                }
                arguments.push(p.parse_expression()?);
            }
            Ok((arguments, separators))
        })
    }

    fn parse_implicit_call_or_assignment(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            let expression = p.parse_postfix_expression()?;
            if p.eat(Tk::Eq)?.is_some() {
                let value = p.parse_expression()?;
                return p.node(
                    Vba::LetStatement { target: Some(expression), value: Some(value), explicit: false, keyword: String::new() },
                    offset,
                );
            }
            if !p.at(&[Tk::Newline, Tk::Colon, Tk::Eof, Tk::Else]) {
                let arguments = p.parse_argument_list(false)?;
                return p.node(Vba::ExpressionStatement { expression: Some(expression), arguments }, offset);
            }
            p.node(Vba::ExpressionStatement { expression: Some(expression), arguments: Vec::new() }, offset)
        })
    }

    /// `_parse_argument_list`; `in_parentheses` selects the stop set of a parenthesized list.
    fn parse_argument_list(&mut self, in_parentheses: bool) -> P<Vec<Option<NodeId>>> {
        self.framed(|p| {
            let mut arguments = Vec::new();
            loop {
                let stop = if in_parentheses {
                    p.at(&[Tk::RParen])
                } else {
                    p.at(&[Tk::Newline, Tk::Colon, Tk::Eof, Tk::RParen, Tk::Else])
                };
                if stop {
                    break;
                }
                if p.at(&[Tk::Comma]) {
                    arguments.push(None);
                    p.advance()?;
                    continue;
                }
                arguments.push(Some(p.parse_argument_expression()?));
                if p.eat(Tk::Comma)?.is_none() {
                    break;
                }
            }
            Ok(arguments)
        })
    }

    fn parse_argument_expression(&mut self) -> P<NodeId> {
        self.framed(|p| {
            if p.at(&[Tk::ByVal]) {
                let offset = p.current.offset;
                p.advance()?;
                let expression = p.parse_expression()?;
                return p.node(Vba::ByValArgument { expression: Some(expression) }, offset);
            }
            let expression = p.parse_expression()?;
            if p.at(&[Tk::Assign]) {
                p.advance()?;
                let name = p.tree.kind(expression).identifier().unwrap_or("").to_string();
                let offset = p.tree.offset(expression);
                let value = p.parse_expression()?;
                if !p.tree.probe(LEAF_FRAMES) {
                    return Err(Abandoned);
                }
                return Ok(p.tree.add_at(Vba::NamedArgument { name, expression: Some(value) }, offset));
            }
            Ok(expression)
        })
    }

    fn parse_bounds_list(&mut self) -> P<Vec<NodeId>> {
        self.framed(|p| p.comma_list(Parser::parse_bound_expression))
    }

    fn at_comparison(&self) -> bool {
        self.at(&[Tk::Eq, Tk::Neq, Tk::Lt, Tk::Gt, Tk::Lte, Tk::Gte])
    }

    fn binary(&mut self, left: NodeId, operator: String, right: NodeId) -> P<NodeId> {
        if !self.tree.probe(LEAF_FRAMES) {
            return Err(Abandoned);
        }
        let offset = self.tree.offset(left);
        Ok(self.tree.add_at(Vba::BinaryExpression { left: Some(left), operator, right: Some(right) }, offset))
    }

    fn parse_case_test(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.current.offset;
            if p.at(&[Tk::Is]) {
                p.advance()?;
                if p.at_comparison() {
                    let operator = p.advance()?.value;
                    let right = p.parse_expression()?;
                    let left = p.node(Vba::Identifier { name: "Is".into() }, offset)?;
                    return p.node(Vba::BinaryExpression { left: Some(left), operator, right: Some(right) }, offset);
                }
                return p.reparse_is_as_expression(offset);
            }
            if p.at_comparison() {
                let operator = p.advance()?.value;
                let right = p.parse_expression()?;
                let left = p.node(Vba::Identifier { name: "Is".into() }, offset)?;
                return p.node(Vba::BinaryExpression { left: Some(left), operator, right: Some(right) }, offset);
            }
            p.parse_bound_expression()
        })
    }

    fn reparse_is_as_expression(&mut self, offset: usize) -> P<NodeId> {
        self.framed(|p| {
            let is = p.node(Vba::Identifier { name: "Is".into() }, offset)?;
            let expression = p.parse_postfix_chain(is)?;
            if p.eat(Tk::To)?.is_some() {
                let upper = p.parse_expression()?;
                return p.node(Vba::RangeExpression { start: Some(expression), end: Some(upper) }, offset);
            }
            Ok(expression)
        })
    }

    fn parse_bound_expression(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let mut expression = p.parse_expression()?;
            if p.eat(Tk::To)?.is_some() {
                let upper = p.parse_expression()?;
                let offset = p.tree.offset(expression);
                if !p.tree.probe(LEAF_FRAMES) {
                    return Err(Abandoned);
                }
                expression = p.tree.add_at(Vba::RangeExpression { start: Some(expression), end: Some(upper) }, offset);
            }
            Ok(expression)
        })
    }

    fn parse_expression(&mut self) -> P<NodeId> {
        self.framed(|p| p.parse_imp_expression())
    }

    /// `_binary_left`: the method of the level and the helper are two frames.
    fn binary_left(&mut self, next_parser: fn(&mut Parser) -> P<NodeId>, ops: &[(Tk, &str)]) -> P<NodeId> {
        self.framed(|p| {
            p.framed(|p| {
                let mut left = next_parser(p)?;
                'outer: loop {
                    for (kind, operator) in ops {
                        if p.eat(*kind)?.is_some() {
                            let right = next_parser(p)?;
                            left = p.binary(left, operator.to_string(), right)?;
                            continue 'outer;
                        }
                    }
                    break;
                }
                Ok(left)
            })
        })
    }

    fn parse_imp_expression(&mut self) -> P<NodeId> {
        self.binary_left(Parser::parse_eqv_expression, &[(Tk::Imp, "Imp")])
    }

    fn parse_eqv_expression(&mut self) -> P<NodeId> {
        self.binary_left(Parser::parse_xor_expression, &[(Tk::Eqv, "Eqv")])
    }

    fn parse_xor_expression(&mut self) -> P<NodeId> {
        self.binary_left(Parser::parse_or_expression, &[(Tk::Xor, "Xor")])
    }

    fn parse_or_expression(&mut self) -> P<NodeId> {
        self.binary_left(Parser::parse_and_expression, &[(Tk::Or, "Or")])
    }

    fn parse_and_expression(&mut self) -> P<NodeId> {
        self.binary_left(Parser::parse_not_expression, &[(Tk::And, "And")])
    }

    fn parse_not_expression(&mut self) -> P<NodeId> {
        self.framed(|p| {
            if let Some(token) = p.eat(Tk::Not)? {
                let operand = p.parse_not_expression()?;
                return p.node(Vba::UnaryExpression { operator: "Not".into(), operand: Some(operand) }, token.offset);
            }
            p.parse_comparison_expression()
        })
    }

    fn parse_comparison_expression(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let mut left = p.parse_concat_expression()?;
            while p.at(&[Tk::Eq, Tk::Neq, Tk::Lt, Tk::Gt, Tk::Lte, Tk::Gte, Tk::Is, Tk::Like]) {
                let operator = p.advance()?.value;
                let right = p.parse_concat_expression()?;
                left = p.binary(left, operator, right)?;
            }
            Ok(left)
        })
    }

    fn parse_concat_expression(&mut self) -> P<NodeId> {
        self.binary_left(Parser::parse_additive_expression, &[(Tk::Ampersand, "&")])
    }

    fn parse_additive_expression(&mut self) -> P<NodeId> {
        self.binary_left(Parser::parse_mod_expression, &[(Tk::Plus, "+"), (Tk::Minus, "-")])
    }

    fn parse_mod_expression(&mut self) -> P<NodeId> {
        self.binary_left(Parser::parse_integer_div_expression, &[(Tk::Mod, "Mod")])
    }

    fn parse_integer_div_expression(&mut self) -> P<NodeId> {
        self.binary_left(Parser::parse_multiplicative_expression, &[(Tk::Backslash, "\\")])
    }

    fn parse_multiplicative_expression(&mut self) -> P<NodeId> {
        self.binary_left(Parser::parse_unary_expression, &[(Tk::Star, "*"), (Tk::Slash, "/")])
    }

    fn parse_exponentiation_expression(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let mut left = p.parse_postfix_expression()?;
            while p.eat(Tk::Caret)?.is_some() {
                let right = p.parse_exponentiation_rhs()?;
                left = p.binary(left, "^".into(), right)?;
            }
            Ok(left)
        })
    }

    fn parse_exponentiation_rhs(&mut self) -> P<NodeId> {
        self.framed(|p| {
            if p.at(&[Tk::Minus]) {
                let token = p.advance()?;
                let operand = p.parse_exponentiation_rhs()?;
                return p.node(Vba::UnaryExpression { operator: "-".into(), operand: Some(operand) }, token.offset);
            }
            if p.at(&[Tk::Plus]) {
                p.advance()?;
                return p.parse_exponentiation_rhs();
            }
            p.parse_postfix_expression()
        })
    }

    fn parse_unary_expression(&mut self) -> P<NodeId> {
        self.framed(|p| {
            if p.at(&[Tk::Minus]) {
                let token = p.advance()?;
                let operand = p.parse_unary_expression()?;
                return p.node(Vba::UnaryExpression { operator: "-".into(), operand: Some(operand) }, token.offset);
            }
            if p.at(&[Tk::Plus]) {
                p.advance()?;
                return p.parse_unary_expression();
            }
            p.parse_exponentiation_expression()
        })
    }

    fn parse_postfix_chain(&mut self, start: NodeId) -> P<NodeId> {
        self.framed(|p| {
            let mut expression = start;
            loop {
                if p.eat(Tk::Dot)?.is_some() {
                    let member = p.current.value.clone();
                    p.advance()?;
                    let offset = p.tree.offset(expression);
                    if !p.tree.probe(LEAF_FRAMES) {
                        return Err(Abandoned);
                    }
                    expression = p.tree.add_at(Vba::MemberAccess { object: Some(expression), member }, offset);
                } else if p.eat(Tk::Bang)?.is_some() {
                    let member = p.current.value.clone();
                    p.advance()?;
                    let offset = p.tree.offset(expression);
                    if !p.tree.probe(LEAF_FRAMES) {
                        return Err(Abandoned);
                    }
                    expression = p.tree.add_at(Vba::BangAccess { object: Some(expression), member }, offset);
                } else if p.at(&[Tk::LParen]) {
                    p.advance()?;
                    let mut arguments = Vec::new();
                    if !p.at(&[Tk::RParen]) {
                        arguments = p.parse_argument_list(true)?;
                    }
                    p.expect(Tk::RParen)?;
                    let offset = p.tree.offset(expression);
                    if !p.tree.probe(LEAF_FRAMES) {
                        return Err(Abandoned);
                    }
                    expression = p.tree.add_at(Vba::CallExpression { callee: Some(expression), arguments }, offset);
                } else {
                    break;
                }
            }
            Ok(expression)
        })
    }

    fn parse_postfix_expression(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let primary = p.parse_primary_expression()?;
            p.parse_postfix_chain(primary)
        })
    }

    fn parse_primary_expression(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let token = p.current.clone();
            let offset = token.offset;
            match token.kind {
                Tk::Integer => {
                    p.advance()?;
                    match parse_integer_literal(&token.value) {
                        Ok(value) => p.node(Vba::IntegerLiteral { value: Number::Int(value), raw: token.value }, offset),
                        Err(error) => p.fail(error),
                    }
                }
                Tk::Float => {
                    p.advance()?;
                    let text = token.value.trim_end_matches(['%', '&', '!', '#', '@']).replace('d', "e").replace('D', "E");
                    let parsed = pynum::decimal_digits(&text).ok_or(()).and_then(|ascii| pystr::float(&ascii).map_err(|_| ()));
                    match parsed {
                        Ok(value) => p.node(Vba::FloatLiteral { value, raw: token.value }, offset),
                        Err(()) => p.fail(Error::Value(format!("could not convert string to float: '{}'", text))),
                    }
                }
                Tk::String => {
                    p.advance()?;
                    let mut body = &token.value[1..];
                    if body.ends_with('"') {
                        body = &body[..body.len() - 1];
                    }
                    let value = body.replace("\"\"", "\"");
                    p.node(Vba::StringLiteral { value, raw: token.value }, offset)
                }
                Tk::DateLiteral => {
                    p.advance()?;
                    p.node(Vba::DateLiteral { raw: token.value }, offset)
                }
                Tk::BooleanTrue => {
                    p.advance()?;
                    p.node(Vba::BooleanLiteral { value: true }, offset)
                }
                Tk::BooleanFalse => {
                    p.advance()?;
                    p.node(Vba::BooleanLiteral { value: false }, offset)
                }
                Tk::Nothing => {
                    p.advance()?;
                    p.node(Vba::NothingLiteral {}, offset)
                }
                Tk::Null => {
                    p.advance()?;
                    p.node(Vba::NullLiteral {}, offset)
                }
                Tk::Empty => {
                    p.advance()?;
                    p.node(Vba::EmptyLiteral {}, offset)
                }
                Tk::Me => {
                    p.advance()?;
                    p.node(Vba::MeExpression {}, offset)
                }
                Tk::New => {
                    p.advance()?;
                    let class_name = p.parse_postfix_expression()?;
                    p.node(Vba::NewExpression { class_name: Some(class_name) }, offset)
                }
                Tk::TypeOf => {
                    p.advance()?;
                    let operand = p.parse_postfix_expression()?;
                    p.expect(Tk::Is)?;
                    let type_name = p.parse_postfix_expression()?;
                    p.node(Vba::TypeOfIsExpression { operand: Some(operand), type_name: Some(type_name) }, offset)
                }
                Tk::LParen => {
                    p.advance()?;
                    let inner = p.parse_expression()?;
                    p.expect(Tk::RParen)?;
                    p.node(Vba::ParenExpression { expression: Some(inner) }, offset)
                }
                Tk::Dot => {
                    p.advance()?;
                    let member = p.current.value.clone();
                    p.advance()?;
                    p.node(Vba::MemberAccess { object: None, member }, offset)
                }
                kind if kind == Tk::Identifier || kind.is_keyword() => {
                    p.advance()?;
                    p.node(Vba::Identifier { name: token.value }, offset)
                }
                _ => {
                    p.advance()?;
                    p.node(Vba::ErrorNode { text: token.value, message: "unexpected token".into() }, offset)
                }
            }
        })
    }
}
