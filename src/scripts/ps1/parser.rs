//! A port of `refinery.lib.scripts.ps1.parser`: the recursive-descent parser for PowerShell.
//!
//! Every method mirrors the method of the same name in the reference, including its error
//! recovery (`Ps1ErrorNode`), because the tree it builds for malformed input is what the unit
//! prints.
//!
//! The reference runs under a recursion limit and the unit returns its input unchanged where a
//! script nests too deeply, so the parser counts the interpreter frames of the reference: every
//! method enters one frame (`framed`), and every call the reference makes below a method that
//! does not recurse (a property, a constructor, `Enum.__hash__` behind a set lookup, the
//! context managers `_mode` and `_comma_mode`, the lexer) is probed with the frames it takes.

use super::lexer::{Lexer, LexerMode};
use super::model::{
    numeral_is_its_own_text, AccessKind, ArgumentKind, Clause, MemberModifier, NamedArg, Pair, Ps1, Ps1Tree,
    RedirectionStream, ScopeModifier,
};
use super::precedence;
use super::token::{
    backtick_escape, is_double_quote, is_single_quote, match_variable_core, normalize_quotes, parameter_name,
    strip_backtick_noop, Token, TokenKind,
};
use crate::scripts::base::{pystr, NodeId};

/// A `RecursionError` of the reference: the failure is noted on the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Halt;

type P<T> = Result<T, Halt>;

use TokenKind as K;

/// The frames below a method that builds a node: the dataclass `__init__` (called with keyword
/// arguments, so not specialized), `__post_init__`, `_compute_children`, `_classify_fields`.
const NODE_FRAMES: usize = 4;

/// The frames of `Ps1Token(...)` called with its three positional arguments: the shim frame of
/// the specialized call and `__init__`.
const TOKEN_FRAMES: usize = 2;

/// The frames of `Ps1Parser(source)`: the shim frame, `__init__`, and `Ps1Lexer(source)`.
const PARSER_FRAMES: usize = 3;

/// The frames of creating a context manager of `contextlib.contextmanager`: the helper, the shim
/// frame and `_GeneratorContextManager.__init__`.
const CONTEXT_FRAMES: usize = 3;

/// The frames of `__enter__` / `__exit__` and the generator they resume.
const CONTEXT_STEP_FRAMES: usize = 2;

/// The frames of a property that reads a set of token kinds (`is_keyword`, `is_assignment`,
/// `mode_invariant`): the getter and `Enum.__hash__`.
const KIND_PROPERTY_FRAMES: usize = 2;

/// The frames of a set or dict lookup keyed by a token kind: `Enum.__hash__`.
const HASH_FRAMES: usize = 1;

/// The frames of calling an enumeration with a value it holds: `EnumType.__call__` and
/// `Enum.__new__`; one more for `_missing_` where it holds none.
const ENUM_CALL_FRAMES: usize = 2;

/// The frames of `Flag.__or__`: the method and the enumeration call it makes.
const FLAG_OR_FRAMES: usize = 3;

/// `_STATEMENT_TERMINATORS`.
fn statement_terminator(k: TokenKind) -> bool {
    matches!(k, K::Newline | K::Semicolon | K::RBrace | K::RParen | K::Eof | K::Pipe)
}

/// `_PIPELINE_TERMINATORS`.
fn pipeline_terminator(k: TokenKind) -> bool {
    statement_terminator(k) || matches!(k, K::DoubleAmpersand | K::DoublePipe)
}

/// `_ARGUMENT_FORBIDDEN_KINDS`.
fn argument_forbidden(k: TokenKind) -> bool {
    pipeline_terminator(k) || matches!(k, K::Ampersand | K::Comma | K::Decrement | K::Redirection | K::RedirectIn)
}

/// `_END_OF_PARAMETERS_WORD_KINDS`.
fn end_of_parameters_word(k: TokenKind) -> bool {
    matches!(k, K::Parameter | K::Operator | K::Decrement | K::Increment)
}

/// `_FUNCTION_NAME_FORBIDDEN_KINDS`.
fn function_name_forbidden(k: TokenKind) -> bool {
    matches!(
        k,
        K::Pipe
            | K::LParen
            | K::LBrace
            | K::AtLParen
            | K::AtLBrace
            | K::RBrace
            | K::RParen
            | K::Eof
            | K::Semicolon
            | K::Redirection
            | K::RedirectIn
            | K::DoubleAmpersand
            | K::DoublePipe
            | K::Ampersand
            | K::Variable
            | K::SplatVariable
            | K::HstringExpand
            | K::HstringVerbatim
            | K::StringVerbatim
            | K::StringExpand
    )
}

/// The keys of `_ATOM_RULES`.
pub fn atom_start(k: TokenKind) -> bool {
    matches!(
        k,
        K::AtLBrace
            | K::AtLParen
            | K::DollarLParen
            | K::GenericExpand
            | K::GenericToken
            | K::HstringExpand
            | K::HstringVerbatim
            | K::Integer
            | K::LBrace
            | K::LBracket
            | K::LParen
            | K::Real
            | K::SplatVariable
            | K::StringExpand
            | K::StringVerbatim
            | K::Variable
    )
}

/// `_UNARY_START_KINDS`.
pub fn unary_start(k: TokenKind) -> bool {
    (atom_start(k) && !matches!(k, K::GenericExpand | K::GenericToken))
        || matches!(k, K::Comma | K::Dash | K::Decrement | K::Exclaim | K::Increment | K::Operator | K::Plus)
}

/// `_ARGUMENT_PRIMARY_KINDS`.
pub fn argument_primary(k: TokenKind) -> bool {
    unary_start(k) && !matches!(k, K::LBracket | K::Operator)
}

/// `_SWITCH_FLAGS`.
const SWITCH_FLAGS: [&str; 5] = ["regex", "wildcard", "exact", "casesensitive", "file"];

fn chars_of(text: &str) -> Vec<char> {
    text.chars().collect()
}

fn string_of(chars: &[char]) -> String {
    chars.iter().collect()
}

/// `text[a:b]` of a Python string, with the clamping of slices.
fn py_slice(chars: &[char], a: usize, b: usize) -> &[char] {
    let b = b.min(chars.len());
    if a >= b {
        &[]
    } else {
        &chars[a..b]
    }
}

/// `text[1:-1]`.
fn inner(text: &str) -> String {
    let chars = chars_of(text);
    if chars.len() < 2 {
        return String::new();
    }
    string_of(&chars[1..chars.len() - 1])
}

/// `_PLAIN_NAME.fullmatch(text)`: `[\w.:-]+`.
fn is_plain_name(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| pystr::is_alnum(c) || c == '_' || c == '.' || c == ':' || c == '-')
}

/// `_BLOCK_COMMENT.sub('', gap)` is empty: the gap is nothing but block comments.
fn only_block_comments(gap: &[char]) -> bool {
    let mut pos = 0;
    while pos < gap.len() {
        if gap[pos] == '<' && gap.get(pos + 1) == Some(&'#') {
            let mut j = pos + 2;
            let mut found = None;
            while j + 1 < gap.len() {
                if gap[j] == '#' && gap[j + 1] == '>' {
                    found = Some(j);
                    break;
                }
                j += 1;
            }
            match found {
                Some(j) => pos = j + 2,
                None => return false,
            }
        } else {
            return false;
        }
    }
    true
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Quotes {
    Single,
    Double,
}

impl Quotes {
    fn contains(self, c: char) -> bool {
        match self {
            Quotes::Single => is_single_quote(c),
            Quotes::Double => is_double_quote(c),
        }
    }
}

/// The dict `_parse_code_body` returns.
#[derive(Default)]
struct CodeFields {
    param_block: Option<NodeId>,
    begin_block: Option<NodeId>,
    process_block: Option<NodeId>,
    end_block: Option<NodeId>,
    dynamicparam_block: Option<NodeId>,
    body: Vec<NodeId>,
}

/// `Ps1MemberAccess.member`: a name or an expression.
enum Member {
    Name(String),
    Node(NodeId),
}

impl Member {
    fn split(self) -> (Option<NodeId>, String) {
        match self {
            Member::Name(name) => (None, name),
            Member::Node(node) => (Some(node), String::new()),
        }
    }
}

/// `Ps1Parser`. The parser builds its nodes in the tree it is given, so a snippet parsed apart
/// from a program can be grafted into it.
pub struct Parser<'t> {
    lexer: Lexer,
    pending: Option<Token>,
    previous_end: usize,
    disable_comma: bool,
    argument_head: bool,
    ran_out: bool,
    pub tree: &'t mut Ps1Tree,
}

impl<'t> Parser<'t> {
    /// `Ps1Parser(source)`.
    pub fn new(source: &str, tree: &'t mut Ps1Tree) -> Parser<'t> {
        // A failure noted here is seen by the first frame `parse` enters.
        let _ = tree.probe(PARSER_FRAMES);
        Parser::bare(chars_of(source), tree)
    }

    fn bare(source: Vec<char>, tree: &'t mut Ps1Tree) -> Parser<'t> {
        Parser {
            lexer: Lexer::from_chars(source, LexerMode::Argument),
            pending: None,
            previous_end: 0,
            disable_comma: false,
            argument_head: false,
            ran_out: false,
            tree,
        }
    }

    /// `Ps1Parser.incomplete`: whether the source ended inside a construct it never closed.
    pub fn incomplete(&self) -> bool {
        self.ran_out || self.lexer.ran_out
    }

    /// `parse`: the `Ps1Script`, or `None` when the parse needed more frames than the reference
    /// has; the tree then holds the failure.
    pub fn parse(&mut self) -> Option<NodeId> {
        self.framed(|p| p.parse_script()).ok()
    }

    // ------------------------------------------------------------------------------------------
    // Frames
    // ------------------------------------------------------------------------------------------

    fn framed<T>(&mut self, body: impl FnOnce(&mut Self) -> P<T>) -> P<T> {
        if !self.tree.enter(1) {
            return Err(Halt);
        }
        let result = body(self);
        self.tree.leave(1);
        result
    }

    fn probe(&mut self, frames: usize) -> P<()> {
        if self.tree.probe(frames) {
            Ok(())
        } else {
            Err(Halt)
        }
    }

    fn steps<T>(&mut self, frames: usize, body: impl FnOnce(&mut Self) -> P<T>) -> P<T> {
        if !self.tree.enter(frames) {
            return Err(Halt);
        }
        let result = body(self);
        self.tree.leave(frames);
        result
    }

    fn node(&mut self, kind: Ps1, offset: i64) -> P<NodeId> {
        self.probe(NODE_FRAMES)?;
        Ok(self.tree.add_at(kind, offset))
    }

    fn off(&self, node: NodeId) -> i64 {
        self.tree.offset(node)
    }

    // ------------------------------------------------------------------------------------------
    // Tokens
    // ------------------------------------------------------------------------------------------

    /// `_current`.
    fn current(&mut self) -> P<&Token> {
        if !self.tree.enter(1) {
            return Err(Halt);
        }
        if self.pending.is_none() {
            self.lexer.reset_frames();
            let token = self.lexer.scan();
            let peak = self.lexer.peak();
            if !self.tree.probe(peak) {
                self.tree.leave(1);
                return Err(Halt);
            }
            self.pending = Some(token);
        }
        self.tree.leave(1);
        Ok(self.pending.as_ref().unwrap())
    }

    fn kind(&mut self) -> P<TokenKind> {
        Ok(self.current()?.kind)
    }

    fn offset(&mut self) -> P<usize> {
        Ok(self.current()?.offset)
    }

    fn value(&mut self) -> P<String> {
        Ok(self.current()?.value.clone())
    }

    /// `self._current.kind.is_keyword`.
    fn kind_is_keyword(&mut self) -> P<bool> {
        let kind = self.kind()?;
        self.probe(KIND_PROPERTY_FRAMES)?;
        Ok(kind.is_keyword())
    }

    /// `self._current.kind in <set>`.
    fn kind_in(&mut self, set: fn(TokenKind) -> bool) -> P<bool> {
        let kind = self.kind()?;
        self.probe(HASH_FRAMES)?;
        Ok(set(kind))
    }

    fn advance(&mut self) -> P<Token> {
        self.framed(|p| {
            p.current()?;
            let token = p.pending.take().unwrap();
            p.previous_end = p.lexer.pos;
            Ok(token)
        })
    }

    fn adjacent(&mut self) -> P<bool> {
        self.framed(|p| {
            let gap_start = p.previous_end;
            let gap_end = p.offset()?;
            if gap_start == gap_end {
                return Ok(true);
            }
            let gap = py_slice(&p.lexer.source, gap_start, gap_end);
            if !gap.windows(2).any(|w| w[0] == '<' && w[1] == '#') {
                return Ok(false);
            }
            Ok(only_block_comments(gap))
        })
    }

    fn error_since(&mut self, offset: usize, message: &str) -> P<NodeId> {
        self.framed(|p| {
            let text = string_of(py_slice(&p.lexer.source, offset, p.previous_end));
            let text = pystr::rstrip(&text).to_string();
            p.node(Ps1::ErrorNode { text, message: message.to_string() }, offset as i64)
        })
    }

    fn resync(&mut self, offset: usize) -> P<()> {
        self.framed(|p| {
            p.lexer.pos = offset;
            p.previous_end = p.previous_end.min(offset);
            p.pending = None;
            Ok(())
        })
    }

    fn switch_mode(&mut self, mode: LexerMode) -> P<()> {
        self.framed(|p| {
            if mode == p.lexer.mode {
                return Ok(());
            }
            p.lexer.mode = mode;
            if let Some(token) = &p.pending {
                let (kind, offset) = (token.kind, token.offset);
                p.probe(KIND_PROPERTY_FRAMES)?;
                if !kind.mode_invariant() {
                    p.resync(offset)?;
                }
            }
            Ok(())
        })
    }

    /// `with self._mode(mode): body`.
    fn with_mode<T>(&mut self, mode: LexerMode, body: impl FnOnce(&mut Self) -> P<T>) -> P<T> {
        self.probe(CONTEXT_FRAMES)?;
        let previous = self.lexer.mode;
        let previous_head = self.argument_head;
        self.steps(CONTEXT_STEP_FRAMES, |p| {
            p.argument_head = false;
            p.switch_mode(mode)
        })?;
        let result = body(self)?;
        self.steps(CONTEXT_STEP_FRAMES, |p| p.switch_mode(previous))?;
        self.argument_head = previous_head;
        Ok(result)
    }

    /// `with self._comma_mode(disabled): body`.
    fn comma_mode<T>(&mut self, disabled: bool, body: impl FnOnce(&mut Self) -> P<T>) -> P<T> {
        self.probe(CONTEXT_FRAMES)?;
        let old = self.disable_comma;
        self.disable_comma = disabled;
        let result = body(self)?;
        self.probe(CONTEXT_STEP_FRAMES)?;
        self.disable_comma = old;
        Ok(result)
    }

    fn attempt<T>(&mut self, mode: LexerMode, rule: impl FnOnce(&mut Self) -> P<Option<T>>) -> P<Option<T>> {
        self.framed(|p| {
            let offset = p.offset()?;
            let result = p.with_mode(mode, rule)?;
            if result.is_none() {
                p.resync(offset)?;
            }
            Ok(result)
        })
    }

    fn at(&mut self, kinds: &[TokenKind]) -> P<bool> {
        self.framed(|p| {
            let kind = p.kind()?;
            Ok(kinds.contains(&kind))
        })
    }

    fn eat(&mut self, kind: TokenKind) -> P<Option<Token>> {
        self.framed(|p| {
            if p.kind()? == kind {
                return Ok(Some(p.advance()?));
            }
            Ok(None)
        })
    }

    fn eat_colon(&mut self) -> P<bool> {
        self.framed(|p| {
            if p.kind()? == K::DoubleColon {
                p.advance()?;
                return Ok(true);
            }
            if p.kind()? == K::GenericToken && p.current()?.value == ":" {
                p.advance()?;
                return Ok(true);
            }
            Ok(false)
        })
    }

    fn expect(&mut self, kind: TokenKind) -> P<Token> {
        self.framed(|p| {
            if p.kind()? == kind {
                return p.advance();
            }
            if p.kind()? == K::Eof {
                p.ran_out = true;
            }
            let offset = p.offset()?;
            p.probe(TOKEN_FRAMES)?;
            Ok(Token::new(kind, "", offset))
        })
    }

    fn skip_newlines(&mut self) -> P<()> {
        self.framed(|p| {
            while p.kind()? == K::Newline {
                p.advance()?;
            }
            Ok(())
        })
    }

    fn parse_parenthesized_condition(&mut self) -> P<NodeId> {
        self.framed(|p| {
            p.expect(K::LParen)?;
            p.skip_newlines()?;
            let expr = p.parse_pipeline_expression(true)?;
            p.skip_newlines()?;
            p.expect(K::RParen)?;
            match expr {
                Some(expr) => Ok(expr),
                None => {
                    let offset = p.offset()?;
                    p.node(Ps1::ErrorNode { text: String::new(), message: "missing condition".into() }, offset as i64)
                }
            }
        })
    }

    fn skip_separators(&mut self) -> P<()> {
        self.framed(|p| {
            while matches!(p.kind()?, K::Comma | K::Newline | K::Semicolon) {
                p.advance()?;
            }
            Ok(())
        })
    }

    fn bare_string(&mut self, tok: &Token) -> P<NodeId> {
        self.framed(|p| {
            p.node(Ps1::StringLiteral { value: tok.value.clone(), raw: Some(tok.value.clone()) }, tok.offset as i64)
        })
    }

    fn parse_redirection(&mut self, tok: &Token) -> P<NodeId> {
        self.framed(|p| {
            let op = chars_of(&tok.value);
            // `_MERGING_PATTERN.fullmatch(op)`: `(\d|\*)?>&(\d)`.
            let merging = if op.len() == 4
                && (op[0].is_ascii_digit() || op[0] == '*')
                && op[1] == '>'
                && op[2] == '&'
                && op[3].is_ascii_digit()
            {
                Some((Some(op[0]), op[3]))
            } else if op.len() == 3 && op[0] == '>' && op[1] == '&' && op[2].is_ascii_digit() {
                Some((None, op[2]))
            } else {
                None
            };
            if let Some((prefix, to_digit)) = merging {
                let from_stream = match prefix {
                    None => RedirectionStream::Output,
                    Some('*') => RedirectionStream::All,
                    Some(d) => {
                        p.probe(ENUM_CALL_FRAMES)?;
                        RedirectionStream::from_value(d as i64 - '0' as i64).unwrap_or(RedirectionStream::Output)
                    }
                };
                p.probe(ENUM_CALL_FRAMES)?;
                let to_stream = RedirectionStream::from_value(to_digit as i64 - '0' as i64).unwrap_or(RedirectionStream::Output);
                return p.node(Ps1::MergingRedirection { from_stream, to_stream }, tok.offset as i64);
            }
            let (stream, rest): (RedirectionStream, &[char]) = if op[0] == '*' {
                (RedirectionStream::All, &op[1..])
            } else if pystr::is_digit(op[0]) {
                p.probe(ENUM_CALL_FRAMES)?;
                let value = op[0].to_digit(10).unwrap_or(1) as i64;
                (RedirectionStream::from_value(value).unwrap_or(RedirectionStream::Output), &op[1..])
            } else {
                (RedirectionStream::Output, &op[..])
            };
            let append = rest == ['>', '>'];
            let target = p.parse_redirection_target()?;
            p.node(Ps1::FileRedirection { stream, target, append }, tok.offset as i64)
        })
    }

    fn parse_input_redirection(&mut self, tok: &Token) -> P<NodeId> {
        self.framed(|p| {
            let source = p.parse_redirection_target()?;
            p.node(Ps1::InputRedirection { source }, tok.offset as i64)
        })
    }

    fn parse_redirection_target(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            p.with_mode(LexerMode::Argument, |p| {
                if p.is_pipeline_terminator()? {
                    return Ok(None);
                }
                p.parse_single_argument_value()
            })
        })
    }

    fn try_parse_redirection(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            if p.at(&[K::Redirection])? {
                let tok = p.advance()?;
                return Ok(Some(p.parse_redirection(&tok)?));
            }
            if p.at(&[K::RedirectIn])? {
                let tok = p.advance()?;
                return Ok(Some(p.parse_input_redirection(&tok)?));
            }
            Ok(None)
        })
    }

    fn parse_redirections(&mut self) -> P<Vec<NodeId>> {
        self.framed(|p| {
            let mut redirections = Vec::new();
            while let Some(redirection) = p.try_parse_redirection()? {
                redirections.push(redirection);
            }
            Ok(redirections)
        })
    }

    /// `_skip_quoted_raw`. The reference passes `backtick` by keyword or not at all; without it,
    /// the call takes the unchecked call path of the interpreter (a keyword-only parameter), and
    /// a leaf call on that path never raises.
    fn skip_quoted_raw(&mut self, src: &[char], mut pos: usize, end: usize, quotes: Quotes, backtick: bool) -> P<usize> {
        if backtick {
            self.probe(1)?;
        }
        while pos < end {
            let ch = src[pos];
            if backtick && ch == '`' && pos + 1 < end {
                pos += 2;
                continue;
            }
            if quotes.contains(ch) {
                pos += 1;
                if pos < end && quotes.contains(src[pos]) {
                    pos += 1;
                    continue;
                }
                return Ok(pos);
            }
            pos += 1;
        }
        Ok(pos)
    }

    fn is_statement_terminator(&mut self) -> P<bool> {
        self.framed(|p| p.kind_in(statement_terminator))
    }

    // ------------------------------------------------------------------------------------------
    // Bodies and statements
    // ------------------------------------------------------------------------------------------

    fn parse_code_body(&mut self, until: Option<TokenKind>) -> P<CodeFields> {
        self.framed(|p| p.with_mode(LexerMode::Argument, |p| p.read_code_body(until)))
    }

    fn read_code_body(&mut self, until: Option<TokenKind>) -> P<CodeFields> {
        self.framed(|p| {
            p.skip_newlines()?;
            let mut fields = CodeFields::default();
            if let Some(param_block) = p.parse_param_block()? {
                fields.param_block = Some(param_block);
                p.skip_newlines()?;
            }
            match p.try_parse_named_blocks()? {
                Some((begin, process, end, dynamicparam)) => {
                    fields.begin_block = begin;
                    fields.process_block = process;
                    fields.end_block = end;
                    fields.dynamicparam_block = dynamicparam;
                }
                None => fields.body = p.parse_statement_list(until)?,
            }
            Ok(fields)
        })
    }

    fn parse_script(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            let f = p.parse_code_body(None)?;
            p.node(
                Ps1::Script {
                    param_block: f.param_block,
                    begin_block: f.begin_block,
                    process_block: f.process_block,
                    end_block: f.end_block,
                    dynamicparam_block: f.dynamicparam_block,
                    body: f.body,
                },
                offset as i64,
            )
        })
    }

    #[allow(clippy::type_complexity)]
    fn try_parse_named_blocks(
        &mut self,
    ) -> P<Option<(Option<NodeId>, Option<NodeId>, Option<NodeId>, Option<NodeId>)>> {
        self.framed(|p| {
            const NAMED: [TokenKind; 4] = [K::Begin, K::Process, K::End, K::DynamicParam];
            if !p.at(&NAMED)? {
                return Ok(None);
            }
            let (mut begin, mut process, mut end, mut dynamicparam) = (None, None, None, None);
            while p.at(&NAMED)? {
                let kw = p.advance()?;
                p.skip_newlines()?;
                let block = p.parse_block()?;
                match kw.kind {
                    K::Begin => begin = Some(block),
                    K::Process => process = Some(block),
                    K::End => end = Some(block),
                    _ => dynamicparam = Some(block),
                }
                p.skip_newlines()?;
            }
            Ok(Some((begin, process, end, dynamicparam)))
        })
    }

    fn parse_block(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(K::LBrace)?;
            p.skip_newlines()?;
            let stmts = p.parse_statement_list(Some(K::RBrace))?;
            p.expect(K::RBrace)?;
            p.node(Ps1::Block { body: stmts }, offset as i64)
        })
    }

    fn parse_statement_list(&mut self, until: Option<TokenKind>) -> P<Vec<NodeId>> {
        self.framed(|p| {
            let mut stmts = Vec::new();
            while !p.at(&[K::Eof])? {
                while p.at(&[K::Newline, K::Semicolon])? {
                    p.advance()?;
                }
                if let Some(until) = until {
                    if p.at(&[until])? {
                        break;
                    }
                }
                if p.at(&[K::Eof])? {
                    break;
                }
                let mark = p.offset()?;
                let stmt = p.parse_statement()?;
                if let Some(stmt) = stmt {
                    stmts.push(stmt);
                } else if p.offset()? == mark {
                    let tok = p.advance()?;
                    let error = p.node(Ps1::ErrorNode { text: tok.value.clone(), message: String::new() }, tok.offset as i64)?;
                    stmts.push(p.node(Ps1::ExpressionStatement { expression: Some(error) }, tok.offset as i64)?);
                }
                while p.at(&[K::Newline, K::Semicolon])? {
                    p.advance()?;
                }
            }
            Ok(stmts)
        })
    }

    fn parse_statement(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            p.skip_newlines()?;
            let tok = p.current()?;
            let mut kind = tok.kind;
            let tok_value = tok.value.clone();
            let mut label = None;
            if kind == K::Label {
                label = Some(tok_value);
                p.advance()?;
                p.skip_newlines()?;
                kind = p.kind()?;
            }
            Ok(Some(match kind {
                K::If => p.parse_if()?,
                K::While => p.parse_while(label)?,
                K::Do => p.parse_do(label)?,
                K::For => p.parse_for(label)?,
                K::ForEach => p.parse_foreach(label)?,
                K::Switch => p.parse_switch(label)?,
                K::Try => p.parse_try()?,
                K::Trap => p.parse_trap()?,
                K::Function | K::Filter => p.parse_function_definition()?,
                K::Class => p.parse_class_definition()?,
                K::Enum => p.parse_enum_definition()?,
                K::Return => p.parse_flow_frame(K::Return)?,
                K::Throw => p.parse_flow_frame(K::Throw)?,
                K::Break => p.parse_flow_frame(K::Break)?,
                K::Continue => p.parse_flow_frame(K::Continue)?,
                K::Exit => p.parse_flow_frame(K::Exit)?,
                K::Data => p.parse_data()?,
                _ => return p.parse_pipeline_or_assignment(),
            }))
        })
    }

    fn parse_pipeline_or_assignment(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            let expr = p.parse_pipeline_expression(true)?;
            match expr {
                None => {
                    if p.at(&[K::Eof, K::RBrace, K::RParen])? {
                        return Ok(None);
                    }
                    let tok = p.advance()?;
                    let error = p.node(Ps1::ErrorNode { text: tok.value.clone(), message: String::new() }, tok.offset as i64)?;
                    Ok(Some(p.node(Ps1::ExpressionStatement { expression: Some(error) }, tok.offset as i64)?))
                }
                Some(expr) => {
                    let offset = p.off(expr);
                    Ok(Some(p.node(Ps1::ExpressionStatement { expression: Some(expr) }, offset)?))
                }
            }
        })
    }

    fn starts_command(&mut self, keyword_names_a_command: bool) -> P<bool> {
        self.framed(|p| {
            let kind = p.with_mode(LexerMode::Expression, |p| p.kind())?;
            p.probe(KIND_PROPERTY_FRAMES)?;
            if kind.is_keyword() {
                return Ok(keyword_names_a_command);
            }
            p.probe(HASH_FRAMES)?;
            Ok(!unary_start(kind))
        })
    }

    fn parse_pipeline_expression(&mut self, keyword_names_a_command: bool) -> P<Option<NodeId>> {
        self.framed(|p| {
            if p.starts_command(keyword_names_a_command)? {
                let first = match p.parse_command()? {
                    None => return Ok(None),
                    Some(first) => first,
                };
                return Ok(Some(p.parse_pipeline_tail(first)?));
            }
            let read = p.with_mode(LexerMode::Expression, |p| {
                let expr = match p.parse_binary_expression(0)? {
                    None => return Ok(None),
                    Some(expr) => expr,
                };
                let operator = p.eat_assignment()?;
                Ok(Some((expr, operator)))
            })?;
            let (mut expr, operator) = match read {
                None => return Ok(None),
                Some(read) => read,
            };
            if let Some(operator) = operator {
                p.skip_newlines()?;
                let value = p.parse_assigned_value()?;
                let offset = p.off(expr);
                expr = p.node(Ps1::AssignmentExpression { target: Some(expr), operator: operator.value, value }, offset)?;
            }
            Ok(Some(p.parse_pipeline_tail(expr)?))
        })
    }

    fn eat_assignment(&mut self) -> P<Option<Token>> {
        self.framed(|p| {
            let kind = p.kind()?;
            p.probe(KIND_PROPERTY_FRAMES)?;
            if kind.is_assignment() {
                return Ok(Some(p.advance()?));
            }
            Ok(None)
        })
    }

    fn parse_assigned_value(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            if p.is_statement_terminator()? {
                return Ok(None);
            }
            if !(p.kind_is_keyword()? || p.at(&[K::Label])?) {
                return p.parse_pipeline_expression(false);
            }
            let statement = p.parse_statement()?;
            if let Some(statement) = statement {
                if let Ps1::ExpressionStatement { expression } = p.tree.kind(statement) {
                    return Ok(*expression);
                }
            }
            Ok(statement)
        })
    }

    fn parse_pipeline_tail(&mut self, expr: NodeId) -> P<NodeId> {
        self.framed(|p| {
            let redirections = p.parse_redirections()?;
            if redirections.is_empty() && !p.at(&[K::Pipe])? {
                return Ok(expr);
            }
            let no_redirections = redirections.is_empty();
            let offset = p.off(expr);
            let first = p.node(Ps1::PipelineElement { expression: Some(expr), redirections }, offset)?;
            let mut elements = vec![first];
            while p.eat(K::Pipe)?.is_some() {
                p.skip_newlines()?;
                if let Some(element) = p.parse_pipeline_element()? {
                    elements.push(element);
                }
            }
            if elements.len() == 1 && no_redirections {
                return Ok(expr);
            }
            let offset = p.off(first);
            p.node(Ps1::Pipeline { elements }, offset)
        })
    }

    fn parse_pipeline_element(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            if p.starts_command(true)? {
                let command = match p.parse_command()? {
                    None => return Ok(None),
                    Some(command) => command,
                };
                let offset = p.off(command);
                return Ok(Some(p.node(Ps1::PipelineElement { expression: Some(command), redirections: Vec::new() }, offset)?));
            }
            let expr = match p.parse_expression()? {
                None => return Ok(None),
                Some(expr) => expr,
            };
            let redirections = p.parse_redirections()?;
            let offset = p.off(expr);
            Ok(Some(p.node(Ps1::PipelineElement { expression: Some(expr), redirections }, offset)?))
        })
    }

    fn parse_command_name(&mut self) -> P<NodeId> {
        self.framed(|p| {
            if p.kind_in(unary_start)? {
                let name = p.with_mode(LexerMode::Expression, |p| p.parse_primary_expression())?;
                if let Some(name) = name {
                    return Ok(name);
                }
            }
            if p.at(&[K::GenericToken])? {
                let tok = p.advance()?;
                return p.parse_generic_as_string(&tok);
            }
            let tok = p.advance()?;
            p.bare_string(&tok)
        })
    }

    fn parse_command(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| p.with_mode(LexerMode::Argument, |p| p.read_command()))
    }

    /// The body of `_parse_command` inside its `with` block.
    fn read_command(&mut self) -> P<Option<NodeId>> {
        let offset = self.offset()? as i64;
        let mut invocation_operator = String::new();
        if self.at(&[K::Ampersand, K::Dot])? {
            invocation_operator = self.advance()?.value;
            self.skip_newlines()?;
        }
        let mut name_expr: Option<NodeId>;
        if self.at(&[K::Variable, K::SplatVariable])? {
            name_expr = Some(self.parse_variable()?);
        } else if self.at(&[K::LBrace])? {
            name_expr = Some(self.parse_script_block()?);
        } else if self.at(&[K::LParen])? {
            name_expr = Some(self.parse_paren_expression()?);
        } else if self.at(&[K::StringExpand, K::StringVerbatim])? {
            name_expr = Some(self.parse_string()?);
        } else if self.kind_in(argument_forbidden)? {
            if !invocation_operator.is_empty() {
                return Ok(Some(self.node(
                    Ps1::CommandInvocation { name: None, arguments: Vec::new(), invocation_operator, redirections: Vec::new() },
                    offset,
                )?));
            }
            return Ok(None);
        } else {
            name_expr = Some(self.parse_command_name()?);
        }

        if !invocation_operator.is_empty() {
            if let Some(name) = name_expr {
                name_expr = Some(self.with_mode(LexerMode::Expression, |p| p.parse_primary_postfix(name))?);
            }
        }

        let mut arguments = Vec::new();
        let mut redirections = Vec::new();
        let mut parameters_ended = false;
        while !self.is_pipeline_terminator()? {
            if self.at(&[K::GenericToken])? && self.current()?.value == "--%" {
                let tok = self.advance()?;
                self.lexer.reset_frames();
                let text = self.lexer.read_verbatim_argument();
                let peak = self.lexer.peak();
                self.probe(peak)?;
                let verbatim = self.node(Ps1::VerbatimArgument { text }, tok.offset as i64)?;
                arguments.push(self.node(
                    Ps1::CommandArgument { kind: ArgumentKind::Positional, name: String::new(), value: Some(verbatim) },
                    tok.offset as i64,
                )?);
            } else if !parameters_ended && self.at(&[K::Decrement])? {
                let tok = self.advance()?;
                arguments.push(self.node(
                    Ps1::CommandArgument { kind: ArgumentKind::Switch, name: tok.value, value: None },
                    tok.offset as i64,
                )?);
                parameters_ended = true;
            } else if !parameters_ended && self.at(&[K::Parameter])? {
                let tok = self.advance()?;
                let mut name = tok.value.clone();
                if name.ends_with(':') {
                    name.pop();
                    if !self.is_pipeline_terminator()? {
                        let value = self.parse_argument_value()?;
                        arguments.push(self.node(
                            Ps1::CommandArgument { kind: ArgumentKind::Named, name, value },
                            tok.offset as i64,
                        )?);
                    } else {
                        arguments.push(self.node(
                            Ps1::CommandArgument { kind: ArgumentKind::Switch, name, value: None },
                            tok.offset as i64,
                        )?);
                    }
                } else {
                    arguments.push(self.node(
                        Ps1::CommandArgument { kind: ArgumentKind::Switch, name, value: None },
                        tok.offset as i64,
                    )?);
                }
            } else if self.at(&[K::Comma])? {
                self.advance()?;
            } else if let Some(redirection) = self.try_parse_redirection()? {
                redirections.push(redirection);
            } else if !parameters_ended && self.at(&[K::Operator])? {
                let tok = self.advance()?;
                arguments.push(self.node(
                    Ps1::CommandArgument { kind: ArgumentKind::Switch, name: tok.value, value: None },
                    tok.offset as i64,
                )?);
            } else if parameters_ended && self.kind_in(end_of_parameters_word)? {
                let tok = self.advance()?;
                let value = self.bare_string(&tok)?;
                arguments.push(self.node(
                    Ps1::CommandArgument { kind: ArgumentKind::Positional, name: String::new(), value: Some(value) },
                    tok.offset as i64,
                )?);
            } else {
                let value = match self.parse_argument_value()? {
                    None => break,
                    Some(value) => value,
                };
                let offset = self.off(value);
                arguments.push(self.node(
                    Ps1::CommandArgument { kind: ArgumentKind::Positional, name: String::new(), value: Some(value) },
                    offset,
                )?);
            }
        }
        Ok(Some(self.node(Ps1::CommandInvocation { name: name_expr, arguments, invocation_operator, redirections }, offset)?))
    }

    fn is_pipeline_terminator(&mut self) -> P<bool> {
        self.framed(|p| p.kind_in(pipeline_terminator))
    }

    fn parse_argument_value(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            let first = match p.parse_single_argument_value()? {
                None => return Ok(None),
                Some(first) => first,
            };
            if !p.at(&[K::Comma])? {
                return Ok(Some(first));
            }
            let mut elements = vec![first];
            while p.eat(K::Comma)?.is_some() {
                p.skip_newlines()?;
                match p.parse_single_argument_value()? {
                    None => break,
                    Some(element) => elements.push(element),
                }
            }
            if elements.len() == 1 {
                return Ok(Some(elements[0]));
            }
            let offset = p.off(first);
            Ok(Some(p.node(Ps1::ArrayLiteral { elements }, offset)?))
        })
    }

    fn parse_generic_as_string(&mut self, tok: &Token) -> P<NodeId> {
        self.framed(|p| {
            let parts = p.split_generic_expandable(&chars_of(&tok.value))?;
            // `all(...)` over a generator expression.
            p.probe(1)?;
            let all_literal = parts.iter().all(|&part| matches!(p.tree.kind(part), Ps1::StringLiteral { .. }));
            if all_literal {
                // `''.join(...)` over a generator expression.
                p.probe(1)?;
                let mut value = String::new();
                for &part in &parts {
                    if let Ps1::StringLiteral { value: v, .. } = p.tree.kind(part) {
                        value.push_str(v);
                    }
                }
                return p.node(Ps1::StringLiteral { value, raw: Some(tok.value.clone()) }, tok.offset as i64);
            }
            p.node(Ps1::ExpandableString { parts, raw: tok.value.clone() }, tok.offset as i64)
        })
    }

    fn parse_single_argument_value(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            if p.at(&[K::GenericToken, K::GenericExpand])? {
                let tok = p.advance()?;
                return Ok(Some(p.parse_generic_as_string(&tok)?));
            }
            if p.kind_in(argument_forbidden)? {
                return Ok(None);
            }
            let value = p.with_mode(LexerMode::Expression, |p| {
                if p.kind_in(argument_primary)? {
                    p.argument_head = true;
                    let value = p.parse_unary_expression()?;
                    if let Some(value) = value {
                        if p.tree.kind(value).is_numeral() {
                            p.probe(1)?;
                            let own = numeral_is_its_own_text(p.tree.kind(value));
                            match p.tree.kind_mut(value) {
                                Ps1::IntegerLiteral { as_argument, .. } | Ps1::RealLiteral { as_argument, .. } => *as_argument = !own,
                                _ => {}
                            }
                        }
                        return Ok(Some(value));
                    }
                }
                Ok(None)
            })?;
            if value.is_some() {
                return Ok(value);
            }
            let tok = p.advance()?;
            Ok(Some(p.bare_string(&tok)?))
        })
    }

    fn parse_expression(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| p.with_mode(LexerMode::Expression, |p| p.parse_binary_expression(0)))
    }

    fn current_binary_precedence(&mut self) -> P<Option<i32>> {
        self.framed(|p| {
            let kind = p.kind()?;
            Ok(match kind {
                K::DotDot => Some(precedence::RANGE),
                K::Star | K::Slash | K::Percent => Some(precedence::MULTIPLICATIVE),
                K::Plus | K::Dash => Some(precedence::ADDITIVE),
                K::Operator => {
                    let value = p.value()?;
                    precedence::binary(&value)
                }
                _ => None,
            })
        })
    }

    fn parse_binary_expression(&mut self, min_prec: i32) -> P<Option<NodeId>> {
        self.framed(|p| {
            let mut left = match p.parse_array_literal_expression()? {
                None => return Ok(None),
                Some(left) => left,
            };
            loop {
                let prec = match p.current_binary_precedence()? {
                    Some(prec) if prec >= min_prec => prec,
                    _ => break,
                };
                let op = p.advance()?;
                p.skip_newlines()?;
                let right = match p.parse_binary_expression(prec + 1)? {
                    None => break,
                    Some(right) => right,
                };
                let offset = p.off(left);
                left = if op.kind == K::DotDot {
                    p.node(Ps1::RangeExpression { start: Some(left), end: Some(right) }, offset)?
                } else {
                    p.node(Ps1::BinaryExpression { left: Some(left), operator: op.value, right: Some(right) }, offset)?
                };
            }
            Ok(Some(left))
        })
    }

    fn parse_array_literal_expression(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            let first = match p.parse_unary_expression()? {
                None => return Ok(None),
                Some(first) => first,
            };
            if p.disable_comma || !p.at(&[K::Comma])? {
                return Ok(Some(first));
            }
            let mut elements = vec![first];
            while p.eat(K::Comma)?.is_some() {
                p.skip_newlines()?;
                match p.parse_unary_expression()? {
                    None => break,
                    Some(element) => elements.push(element),
                }
            }
            if elements.len() == 1 {
                return Ok(Some(elements[0]));
            }
            let offset = p.off(first);
            Ok(Some(p.node(Ps1::ArrayLiteral { elements }, offset)?))
        })
    }

    fn parse_argument_expression(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| p.comma_mode(true, |p| p.parse_expression()))
    }

    fn parse_unary_expression(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            let tok = p.current()?.clone();

            if tok.kind == K::Comma {
                if p.disable_comma {
                    return Ok(None);
                }
                p.advance()?;
                p.skip_newlines()?;
                let operand = p.parse_unary_expression()?;
                return Ok(Some(match operand {
                    None => p.node(
                        Ps1::ErrorNode { text: tok.value.clone(), message: "comma operator without operand".into() },
                        tok.offset as i64,
                    )?,
                    Some(operand) => p.node(Ps1::ArrayLiteral { elements: vec![operand] }, tok.offset as i64)?,
                }));
            }

            if matches!(tok.kind, K::Increment | K::Decrement | K::Exclaim)
                || (tok.kind == K::Operator && matches!(tok.value.as_str(), "-not" | "-bnot" | "-split" | "-csplit" | "-isplit" | "-join"))
            {
                let op = p.advance()?;
                p.skip_newlines()?;
                return Ok(Some(p.prefixed(tok.offset, &op.value)?));
            }

            if matches!(tok.kind, K::Plus | K::Dash) {
                let op = p.advance()?;
                if let Some(signed) = p.parse_signed_numeral(&op)? {
                    return Ok(Some(p.parse_primary_postfix(signed)?));
                }
                p.skip_newlines()?;
                return Ok(Some(p.prefixed(tok.offset, &op.value)?));
            }

            if tok.kind == K::LBracket {
                if let Some(type_expr) = p.try_parse_type_literal()? {
                    if p.at(&[K::DoubleColon])? {
                        return Ok(Some(p.parse_primary_postfix(type_expr)?));
                    }
                    if !p.at(&[K::Newline, K::Comma])? {
                        if let Some(operand) = p.parse_unary_expression()? {
                            let type_name = match p.tree.kind(type_expr) {
                                Ps1::TypeExpression { name } => name.clone(),
                                _ => String::new(),
                            };
                            return Ok(Some(p.node(Ps1::CastExpression { type_name, operand: Some(operand) }, tok.offset as i64)?));
                        }
                    }
                    return Ok(Some(p.parse_primary_postfix(type_expr)?));
                }
            }

            p.parse_primary_expression()
        })
    }

    fn prefixed(&mut self, offset: usize, operator: &str) -> P<NodeId> {
        self.framed(|p| match p.parse_unary_expression()? {
            None => p.error_since(offset, "missing expression after operator"),
            Some(operand) => p.node(
                Ps1::UnaryExpression { operator: operator.to_string(), operand: Some(operand), prefix: true },
                offset as i64,
            ),
        })
    }

    fn try_parse_type_literal(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| p.attempt(LexerMode::Expression, |p| p.read_type_literal()))
    }

    fn read_type_literal(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            if !p.at(&[K::LBracket])? {
                return Ok(None);
            }
            let offset = p.offset()?;
            p.advance()?;
            p.skip_newlines()?;
            let mut name = String::new();
            let mut depth = 1;
            while depth > 0 {
                if p.at(&[K::RBracket])? {
                    depth -= 1;
                    if depth == 0 {
                        p.advance()?;
                        break;
                    }
                    name.push(']');
                    p.advance()?;
                } else if p.at(&[K::LBracket])? {
                    depth += 1;
                    name.push('[');
                    p.advance()?;
                } else if p.at(&[K::Newline, K::Semicolon, K::RBrace])? || p.at(&[K::Eof])? {
                    return Ok(None);
                } else {
                    let value = p.value()?;
                    name.push_str(&value);
                    p.advance()?;
                }
            }
            let name = pystr::strip(&name).to_string();
            if name.is_empty() {
                return Ok(None);
            }
            Ok(Some(p.node(Ps1::TypeExpression { name }, offset as i64)?))
        })
    }

    fn parse_primary_expression(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            let expr = match p.parse_primary_atom()? {
                None => return Ok(None),
                Some(expr) => expr,
            };
            Ok(Some(p.parse_primary_postfix(expr)?))
        })
    }

    fn parse_primary_postfix(&mut self, expr: NodeId) -> P<NodeId> {
        self.framed(|p| {
            let mut expr = expr;
            while p.adjacent()? {
                let access = p.member_access()?;
                if access == Some(K::LBracket) {
                    expr = p.parse_index_expression(expr)?;
                } else if access.is_some() {
                    expr = p.parse_member_access(expr)?;
                } else if p.at(&[K::Increment, K::Decrement])? {
                    let op = p.advance()?;
                    expr = p.node(Ps1::UnaryExpression { operator: op.value, operand: Some(expr), prefix: false }, op.offset as i64)?;
                } else {
                    break;
                }
            }
            Ok(expr)
        })
    }

    fn scan_member_access(&mut self) -> P<Option<Token>> {
        self.lexer.reset_frames();
        let token = self.lexer.scan_member_access();
        let peak = self.lexer.peak();
        self.probe(peak)?;
        Ok(token)
    }

    fn member_access(&mut self) -> P<Option<TokenKind>> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.resync(offset)?;
            let token = if p.argument_head {
                p.with_mode(LexerMode::Argument, |p| p.scan_member_access())?
            } else {
                p.scan_member_access()?
            };
            match token {
                None => {
                    p.resync(offset)?;
                    Ok(None)
                }
                Some(token) => {
                    let kind = token.kind;
                    p.pending = Some(token);
                    Ok(Some(kind))
                }
            }
        })
    }

    fn parse_primary_atom(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            let kind = p.kind()?;
            p.probe(HASH_FRAMES)?;
            Ok(Some(match kind {
                K::AtLBrace => p.parse_hash_literal()?,
                K::AtLParen => p.parse_array_expression()?,
                K::DollarLParen => p.parse_sub_expression()?,
                K::GenericExpand | K::GenericToken => p.parse_bare_word()?,
                K::HstringExpand | K::HstringVerbatim => p.parse_here_string()?,
                K::Integer => p.parse_integer("")?,
                K::LBrace => p.parse_script_block()?,
                K::LBracket => return p.try_parse_type_literal(),
                K::LParen => p.parse_paren_expression()?,
                K::Real => p.parse_real("")?,
                K::SplatVariable | K::Variable => p.parse_variable()?,
                K::StringExpand | K::StringVerbatim => p.parse_string()?,
                _ => return Ok(None),
            }))
        })
    }

    fn parse_bare_word(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let tok = p.advance()?;
            p.parse_generic_as_string(&tok)
        })
    }

    fn parse_signed_numeral(&mut self, sign: &Token) -> P<Option<NodeId>> {
        self.framed(|p| {
            if !p.adjacent()? {
                return Ok(None);
            }
            if p.at(&[K::Integer])? {
                return Ok(Some(p.parse_integer(&sign.value)?));
            }
            if p.at(&[K::Real])? {
                return Ok(Some(p.parse_real(&sign.value)?));
            }
            Ok(None)
        })
    }

    fn parse_integer(&mut self, sign: &str) -> P<NodeId> {
        self.framed(|p| {
            let tok = p.advance()?;
            let offset = tok.offset as i64 - sign.chars().count() as i64;
            p.node(Ps1::IntegerLiteral { raw: format!("{}{}", sign, tok.value), as_argument: false }, offset)
        })
    }

    fn parse_real(&mut self, sign: &str) -> P<NodeId> {
        self.framed(|p| {
            let tok = p.advance()?;
            let offset = tok.offset as i64 - sign.chars().count() as i64;
            p.node(Ps1::RealLiteral { raw: format!("{}{}", sign, tok.value), as_argument: false }, offset)
        })
    }

    /// `_normalize_string_delimiters`.
    fn normalize_string_delimiters(&mut self, text: &str, width: usize) -> P<String> {
        self.probe(1)?;
        let chars = chars_of(text);
        if chars.len() <= 2 * width {
            return Ok(normalize_quotes(text));
        }
        let head = normalize_quotes(&string_of(&chars[..width]));
        let tail = normalize_quotes(&string_of(&chars[chars.len() - width..]));
        Ok(format!("{}{}{}", head, string_of(&chars[width..chars.len() - width]), tail))
    }

    fn parse_string(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let tok = p.advance()?;
            let raw = p.normalize_string_delimiters(&tok.value, 1)?;
            if tok.kind == K::StringVerbatim {
                let content = p.unescape_verbatim_string(&inner(&tok.value))?;
                return p.node(Ps1::StringLiteral { value: content, raw: Some(raw) }, tok.offset as i64);
            }
            let inner_text = chars_of(&inner(&raw));
            let parts = p.split_expandable_string(&inner_text, false)?;
            if parts.len() == 1 {
                if let Ps1::StringLiteral { value, .. } = p.tree.kind(parts[0]) {
                    let value = value.clone();
                    return p.node(Ps1::StringLiteral { value, raw: Some(raw) }, tok.offset as i64);
                }
            }
            p.node(Ps1::ExpandableString { parts, raw }, tok.offset as i64)
        })
    }

    fn try_parse_dollar_expansion(&mut self, text: &[char], pos: usize) -> P<(Option<NodeId>, usize)> {
        self.framed(|p| {
            let length = text.len();
            if pos + 1 < length && text[pos + 1] == '(' {
                let (node, new_pos) = p.parse_embedded_subexpression(text, pos)?;
                return Ok((Some(node), new_pos));
            }
            if text.get(pos) == Some(&'$') {
                if let Some(end) = match_variable_core(text, pos + 1) {
                    let variable = p.make_variable_from_text(&string_of(&text[pos..end]))?;
                    return Ok((Some(variable), end));
                }
            }
            Ok((None, pos))
        })
    }

    /// `flush_text` of `_split_expandable_string`.
    fn flush_dq_text(&mut self, buf: &mut String, parts: &mut Vec<NodeId>, here_string: bool) -> P<()> {
        self.framed(|p| {
            if !buf.is_empty() {
                let raw_text = std::mem::take(buf);
                let decoded = p.decode_dq_escapes(&chars_of(&raw_text), here_string)?;
                parts.push(p.node(Ps1::StringLiteral { value: decoded, raw: Some(raw_text) }, -1)?);
            }
            Ok(())
        })
    }

    fn split_expandable_string(&mut self, text: &[char], here_string: bool) -> P<Vec<NodeId>> {
        self.framed(|p| {
            let mut parts = Vec::new();
            let mut pos = 0;
            let length = text.len();
            let mut buf = String::new();
            while pos < length {
                let c = text[pos];
                if c == '`' && pos + 1 < length {
                    buf.push(c);
                    buf.push(text[pos + 1]);
                    pos += 2;
                    continue;
                }
                if is_double_quote(c) && pos + 1 < length && is_double_quote(text[pos + 1]) {
                    buf.push(c);
                    buf.push(text[pos + 1]);
                    pos += 2;
                    continue;
                }
                if c == '$' {
                    let (node, new_pos) = p.try_parse_dollar_expansion(text, pos)?;
                    if let Some(node) = node {
                        p.flush_dq_text(&mut buf, &mut parts, here_string)?;
                        parts.push(node);
                        pos = new_pos;
                        continue;
                    }
                }
                buf.push(c);
                pos += 1;
            }
            p.flush_dq_text(&mut buf, &mut parts, here_string)?;
            Ok(parts)
        })
    }

    /// `flush_text` of `_split_generic_expandable`.
    fn flush_generic_text(&mut self, buf: &mut String, parts: &mut Vec<NodeId>) -> P<()> {
        self.framed(|p| {
            if !buf.is_empty() {
                let value = std::mem::take(buf);
                parts.push(p.node(Ps1::StringLiteral { value: value.clone(), raw: Some(value) }, -1)?);
            }
            Ok(())
        })
    }

    fn split_generic_expandable(&mut self, text: &[char]) -> P<Vec<NodeId>> {
        self.framed(|p| {
            let mut parts = Vec::new();
            let mut pos = 0;
            let length = text.len();
            let mut buf = String::new();
            while pos < length {
                let c = text[pos];
                if c == '`' && pos + 1 < length {
                    let (decoded, next) = p.decode_backtick(text, pos)?;
                    buf.push(decoded);
                    pos = next;
                    continue;
                }
                if is_single_quote(c) {
                    pos += 1;
                    while pos < length {
                        if is_single_quote(text[pos]) {
                            pos += 1;
                            if pos < length && is_single_quote(text[pos]) {
                                buf.push(text[pos]);
                                pos += 1;
                                continue;
                            }
                            break;
                        }
                        buf.push(text[pos]);
                        pos += 1;
                    }
                    continue;
                }
                if is_double_quote(c) {
                    p.flush_generic_text(&mut buf, &mut parts)?;
                    pos += 1;
                    let inner_start = pos;
                    let mut inner_end = None;
                    while pos < length {
                        if text[pos] == '`' && pos + 1 < length {
                            pos += 2;
                            continue;
                        }
                        if is_double_quote(text[pos]) {
                            if pos + 1 < length && is_double_quote(text[pos + 1]) {
                                pos += 2;
                                continue;
                            }
                            inner_end = Some(pos);
                            pos += 1;
                            break;
                        }
                        pos += 1;
                    }
                    let inner_end = inner_end.unwrap_or(pos);
                    let sub_parts = p.split_expandable_string(py_slice(text, inner_start, inner_end), false)?;
                    parts.extend(sub_parts);
                    continue;
                }
                if c == '$' {
                    let (node, new_pos) = p.try_parse_dollar_expansion(text, pos)?;
                    if let Some(node) = node {
                        p.flush_generic_text(&mut buf, &mut parts)?;
                        parts.push(node);
                        pos = new_pos;
                        continue;
                    }
                }
                buf.push(c);
                pos += 1;
            }
            p.flush_generic_text(&mut buf, &mut parts)?;
            Ok(parts)
        })
    }

    /// `_scan_subexpression_extent`.
    fn scan_subexpression_extent(&mut self, text: &[char], pos: usize) -> P<(usize, bool)> {
        self.framed(|p| {
            let length = text.len();
            let mut depth = 1;
            let mut pos = pos + 2;
            while pos < length && depth > 0 {
                let sc = text[pos];
                if sc == '`' && pos + 1 < length {
                    pos += 2;
                    continue;
                }
                if is_single_quote(sc) {
                    pos = p.skip_quoted_raw(text, pos + 1, length, Quotes::Single, false)?;
                    continue;
                }
                if is_double_quote(sc) {
                    pos = p.skip_quoted_raw(text, pos + 1, length, Quotes::Double, true)?;
                    continue;
                }
                if sc == '(' {
                    depth += 1;
                } else if sc == ')' {
                    depth -= 1;
                }
                pos += 1;
            }
            Ok((pos, depth == 0))
        })
    }

    fn parse_embedded_subexpression(&mut self, text: &[char], start: usize) -> P<(NodeId, usize)> {
        self.framed(|p| {
            let (end, closed) = p.scan_subexpression_extent(text, start)?;
            if !closed {
                p.ran_out = true;
            }
            let sub_text = py_slice(text, start + 2, end - 1).to_vec();
            p.probe(PARSER_FRAMES)?;
            let (stmts, incomplete) = {
                let mut sub = Parser::bare(sub_text, &mut *p.tree);
                let stmts = sub.parse_statement_list(None)?;
                (stmts, sub.incomplete())
            };
            // `sub_parser.incomplete`, a property.
            p.probe(1)?;
            p.ran_out = p.ran_out || incomplete;
            Ok((p.node(Ps1::SubExpression { body: stmts }, -1)?, end))
        })
    }

    /// `_decode_backtick`.
    fn decode_backtick(&mut self, text: &[char], i: usize) -> P<(char, usize)> {
        self.probe(1)?;
        let nc = text[i + 1];
        Ok((backtick_escape(nc).unwrap_or(nc), i + 2))
    }

    fn decode_dq_escapes(&mut self, text: &[char], here_string: bool) -> P<String> {
        self.framed(|p| {
            let mut result = String::new();
            let mut i = 0;
            let length = text.len();
            while i < length {
                let c = text[i];
                if c == '`' && i + 1 < length {
                    let (decoded, next) = p.decode_backtick(text, i)?;
                    result.push(decoded);
                    i = next;
                } else if !here_string && is_double_quote(c) && i + 1 < length && is_double_quote(text[i + 1]) {
                    result.push(text[i + 1]);
                    i += 2;
                } else {
                    result.push(c);
                    i += 1;
                }
            }
            Ok(result)
        })
    }

    fn unescape_verbatim_string(&mut self, text: &str) -> P<String> {
        self.probe(1)?;
        let text = chars_of(text);
        let mut result = String::new();
        let mut i = 0;
        while i < text.len() {
            let c = text[i];
            if is_single_quote(c) && i + 1 < text.len() && is_single_quote(text[i + 1]) {
                result.push(text[i + 1]);
                i += 2;
            } else {
                result.push(c);
                i += 1;
            }
        }
        Ok(result)
    }

    fn make_variable_from_text(&mut self, text: &str) -> P<NodeId> {
        self.framed(|p| {
            let mut name: Vec<char> = chars_of(text);
            let splatted = name.first() == Some(&'@');
            if matches!(name.first(), Some('$' | '@')) {
                name.remove(0);
            }
            let mut braced = false;
            if name.first() == Some(&'{') && name.last() == Some(&'}') {
                braced = true;
                name = py_slice(&name, 1, name.len().saturating_sub(1)).to_vec();
            }
            if name.contains(&'`') {
                p.probe(1)?;
                name = chars_of(&strip_backtick_noop(&string_of(&name)));
            }
            let mut scope = ScopeModifier::None;
            let mut drive = String::new();
            if let Some(colon) = name.iter().position(|&c| c == ':') {
                let prefix = string_of(&name[..colon]);
                let rest = name[colon + 1..].to_vec();
                let prefix_lower = pystr::lower(&prefix);
                match ScopeModifier::from_value(&prefix_lower) {
                    Some(modifier) => {
                        p.probe(ENUM_CALL_FRAMES)?;
                        scope = modifier;
                    }
                    None => {
                        p.probe(ENUM_CALL_FRAMES + 1)?;
                        scope = ScopeModifier::Drive;
                        drive = prefix;
                    }
                }
                name = rest;
            }
            if !braced && name.first() == Some(&'{') && name.last() == Some(&'}') {
                braced = true;
                name = py_slice(&name, 1, name.len().saturating_sub(1)).to_vec();
            }
            p.node(Ps1::Variable { name: string_of(&name), scope, braced, splatted, drive }, -1)
        })
    }

    fn parse_here_string(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let tok = p.advance()?;
            let raw = p.normalize_string_delimiters(&tok.value, 2)?;
            if tok.kind == K::HstringVerbatim {
                let inner = p.strip_here_string(&raw, "@'", "'@")?;
                return p.node(Ps1::HereString { value: inner, raw }, tok.offset as i64);
            }
            let inner = p.strip_here_string(&raw, "@\"", "\"@")?;
            let parts = p.split_expandable_string(&chars_of(&inner), true)?;
            if parts.len() == 1 {
                if let Ps1::StringLiteral { value, .. } = p.tree.kind(parts[0]) {
                    let value = value.clone();
                    return p.node(Ps1::HereString { value, raw }, tok.offset as i64);
                }
            }
            p.node(Ps1::ExpandableHereString { parts, raw }, tok.offset as i64)
        })
    }

    /// `_strip_here_string`.
    fn strip_here_string(&mut self, raw: &str, open: &str, close: &str) -> P<String> {
        self.probe(1)?;
        let chars = chars_of(raw);
        let mut inner: &[char] = py_slice(&chars, open.chars().count(), chars.len());
        let close: Vec<char> = chars_of(close);
        if inner.ends_with(&close) {
            inner = &inner[..inner.len() - close.len()];
        }
        while let Some(&c) = inner.first() {
            if c == ' ' || c == '\t' {
                inner = &inner[1..];
            } else {
                break;
            }
        }
        if inner.starts_with(&['\r', '\n']) {
            inner = &inner[2..];
        } else if matches!(inner.first(), Some('\n' | '\r')) {
            inner = &inner[1..];
        }
        if inner.ends_with(&['\r', '\n']) {
            inner = &inner[..inner.len() - 2];
        } else if matches!(inner.last(), Some('\n' | '\r')) {
            inner = &inner[..inner.len() - 1];
        }
        Ok(string_of(inner))
    }

    fn parse_variable(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let tok = p.advance()?;
            p.make_variable_from_text(&tok.value)
        })
    }

    fn parse_paren_expression(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(K::LParen)?;
            p.skip_newlines()?;
            let expr = p.with_mode(LexerMode::Argument, |p| {
                let expr = p.comma_mode(false, |p| p.parse_pipeline_expression(true))?;
                p.skip_newlines()?;
                p.expect(K::RParen)?;
                Ok(expr)
            })?;
            p.node(Ps1::ParenExpression { expression: expr }, offset as i64)
        })
    }

    fn parse_delimited_statement_block(&mut self, open_kind: TokenKind, array: bool) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(open_kind)?;
            p.skip_newlines()?;
            let stmts = p.with_mode(LexerMode::Argument, |p| {
                let stmts = p.comma_mode(false, |p| p.parse_statement_list(Some(K::RParen)))?;
                p.skip_newlines()?;
                p.expect(K::RParen)?;
                Ok(stmts)
            })?;
            let kind = if array { Ps1::ArrayExpression { body: stmts } } else { Ps1::SubExpression { body: stmts } };
            p.node(kind, offset as i64)
        })
    }

    fn parse_sub_expression(&mut self) -> P<NodeId> {
        self.framed(|p| p.parse_delimited_statement_block(K::DollarLParen, false))
    }

    fn parse_array_expression(&mut self) -> P<NodeId> {
        self.framed(|p| p.parse_delimited_statement_block(K::AtLParen, true))
    }

    fn parse_label_or_key(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            if p.at(&[K::GenericToken, K::GenericExpand, K::Label])? || p.kind_is_keyword()? {
                let tok = p.advance()?;
                return Ok(Some(p.bare_string(&tok)?));
            }
            if p.is_statement_terminator()? {
                return Ok(None);
            }
            p.comma_mode(true, |p| p.parse_unary_expression())
        })
    }

    fn parse_hash_literal(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(K::AtLBrace)?;
            p.skip_newlines()?;
            let mut pairs = Vec::new();
            while !p.at(&[K::RBrace, K::Eof])? {
                p.skip_newlines()?;
                if p.at(&[K::RBrace])? {
                    break;
                }
                let key = p.with_mode(LexerMode::Expression, |p| {
                    let key = match p.parse_label_or_key()? {
                        None => return Ok(None),
                        Some(key) => key,
                    };
                    p.skip_newlines()?;
                    p.expect(K::Equals)?;
                    Ok(Some(key))
                })?;
                let key = match key {
                    None => break,
                    Some(key) => key,
                };
                let value = p.with_mode(LexerMode::Argument, |p| {
                    p.skip_newlines()?;
                    p.parse_assigned_value()
                })?;
                let value = match value {
                    Some(value) => value,
                    None => {
                        let offset = p.offset()?;
                        p.node(Ps1::StringLiteral { value: String::new(), raw: Some(String::new()) }, offset as i64)?
                    }
                };
                pairs.push(Pair { key: Some(key), value: Some(value) });
                while matches!(p.kind()?, K::Newline | K::Semicolon) {
                    p.advance()?;
                }
            }
            p.skip_newlines()?;
            p.expect(K::RBrace)?;
            p.node(Ps1::HashLiteral { pairs }, offset as i64)
        })
    }

    fn parse_script_block(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(K::LBrace)?;
            let f = p.comma_mode(false, |p| {
                let f = p.parse_code_body(Some(K::RBrace))?;
                p.skip_newlines()?;
                p.expect(K::RBrace)?;
                Ok(f)
            })?;
            p.node(
                Ps1::ScriptBlock {
                    param_block: f.param_block,
                    begin_block: f.begin_block,
                    process_block: f.process_block,
                    end_block: f.end_block,
                    dynamicparam_block: f.dynamicparam_block,
                    body: f.body,
                },
                offset as i64,
            )
        })
    }

    fn parse_member_access(&mut self, obj: NodeId) -> P<NodeId> {
        self.framed(|p| {
            let access_tok = p.advance()?;
            let access = if access_tok.kind == K::DoubleColon { AccessKind::Static } else { AccessKind::Instance };
            p.skip_newlines()?;

            let member = if p.at(&[K::GenericToken])? {
                Member::Name(p.advance()?.value)
            } else if p.at(&[K::Variable])? {
                Member::Node(p.parse_variable()?)
            } else if p.at(&[K::StringExpand, K::StringVerbatim])? {
                Member::Node(p.parse_string()?)
            } else if p.at(&[K::LParen])? {
                Member::Node(p.parse_paren_expression()?)
            } else if p.at(&[K::DollarLParen])? {
                Member::Node(p.parse_sub_expression()?)
            } else {
                Member::Name(p.advance()?.value)
            };
            let (member, member_name) = member.split();
            let offset = p.off(obj);

            if p.at(&[K::LParen])? && p.adjacent()? {
                p.advance()?;
                p.skip_newlines()?;
                let mut args = Vec::new();
                while !p.at(&[K::RParen, K::Eof])? {
                    if let Some(arg) = p.parse_argument_expression()? {
                        args.push(arg);
                    }
                    p.skip_newlines()?;
                    if p.eat(K::Comma)?.is_none() {
                        break;
                    }
                    p.skip_newlines()?;
                }
                p.expect(K::RParen)?;
                return p.node(Ps1::InvokeMember { object: Some(obj), member, member_name, arguments: args, access }, offset);
            }
            p.node(Ps1::MemberAccess { object: Some(obj), member, member_name, access }, offset)
        })
    }

    fn parse_index_expression(&mut self, obj: NodeId) -> P<NodeId> {
        self.framed(|p| {
            p.advance()?;
            p.skip_newlines()?;
            let index = p.with_mode(LexerMode::Expression, |p| p.comma_mode(false, |p| p.parse_expression()))?;
            p.skip_newlines()?;
            p.expect(K::RBracket)?;
            let offset = p.off(obj);
            p.node(Ps1::IndexExpression { object: Some(obj), index }, offset)
        })
    }

    fn parse_if(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            let mut clauses = Vec::new();
            p.expect(K::If)?;
            p.skip_newlines()?;
            let cond = p.parse_parenthesized_condition()?;
            p.skip_newlines()?;
            let body = p.parse_block()?;
            clauses.push(Clause { condition: Some(cond), body: Some(body) });
            p.skip_newlines()?;
            while p.at(&[K::ElseIf])? {
                p.advance()?;
                p.skip_newlines()?;
                let cond = p.parse_parenthesized_condition()?;
                p.skip_newlines()?;
                let body = p.parse_block()?;
                clauses.push(Clause { condition: Some(cond), body: Some(body) });
                p.skip_newlines()?;
            }
            let mut else_block = None;
            if p.at(&[K::Else])? {
                p.advance()?;
                p.skip_newlines()?;
                else_block = Some(p.parse_block()?);
            }
            p.node(Ps1::IfStatement { clauses, else_block }, offset as i64)
        })
    }

    fn parse_while(&mut self, label: Option<String>) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(K::While)?;
            p.skip_newlines()?;
            let cond = p.parse_parenthesized_condition()?;
            p.skip_newlines()?;
            let body = p.parse_block()?;
            p.node(Ps1::WhileLoop { label, condition: Some(cond), body: Some(body) }, offset as i64)
        })
    }

    fn parse_do(&mut self, label: Option<String>) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(K::Do)?;
            p.skip_newlines()?;
            let body = p.parse_block()?;
            p.skip_newlines()?;
            let is_until = p.at(&[K::Until])?;
            if is_until || p.at(&[K::While])? {
                p.advance()?;
                p.skip_newlines()?;
                let cond = p.parse_parenthesized_condition()?;
                return p.node(Ps1::DoLoop { label, body: Some(body), condition: Some(cond), is_until }, offset as i64);
            }
            let error = p.error_since(offset, "do loop without while or until")?;
            p.node(Ps1::ExpressionStatement { expression: Some(error) }, offset as i64)
        })
    }

    fn parse_for(&mut self, label: Option<String>) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(K::For)?;
            p.skip_newlines()?;
            p.expect(K::LParen)?;
            p.skip_newlines()?;
            let mut init = None;
            if !p.at(&[K::Semicolon])? {
                init = p.parse_pipeline_expression(false)?;
            }
            p.eat(K::Semicolon)?;
            p.skip_newlines()?;
            let mut cond = None;
            if !p.at(&[K::Semicolon])? {
                cond = p.parse_pipeline_expression(false)?;
            }
            p.eat(K::Semicolon)?;
            p.skip_newlines()?;
            let mut iter_expr = None;
            if !p.at(&[K::RParen])? {
                iter_expr = p.parse_pipeline_expression(false)?;
            }
            p.skip_newlines()?;
            p.expect(K::RParen)?;
            p.skip_newlines()?;
            let body = p.parse_block()?;
            p.node(
                Ps1::ForLoop { label, initializer: init, condition: cond, iterator: iter_expr, body: Some(body) },
                offset as i64,
            )
        })
    }

    fn parse_foreach(&mut self, label: Option<String>) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(K::ForEach)?;
            p.skip_newlines()?;
            let mut parallel = false;
            if p.at(&[K::Parameter])? && pystr::lower(&p.value()?).starts_with("-parallel") {
                p.advance()?;
                parallel = true;
            }
            p.expect(K::LParen)?;
            p.skip_newlines()?;
            let var = if p.at(&[K::Variable, K::SplatVariable])? { Some(p.parse_variable()?) } else { None };
            p.skip_newlines()?;
            p.expect(K::In)?;
            p.skip_newlines()?;
            let iterable = p.parse_pipeline_expression(false)?;
            p.skip_newlines()?;
            p.expect(K::RParen)?;
            p.skip_newlines()?;
            let body = p.parse_block()?;
            p.node(Ps1::ForEachLoop { label, variable: var, iterable, body: Some(body), parallel }, offset as i64)
        })
    }

    fn parse_switch_clause_condition(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| p.with_mode(LexerMode::Argument, |p| p.parse_argument_value()))
    }

    fn parse_switch(&mut self, label: Option<String>) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(K::Switch)?;
            p.skip_newlines()?;
            let mut flags = [false; 5];
            let mut value = p.with_mode(LexerMode::Argument, |p| {
                while p.at(&[K::Parameter])? {
                    let written = p.value()?;
                    p.probe(1)?;
                    let name = parameter_name(&written);
                    let name = name.trim_end_matches(':').to_string();
                    p.advance()?;
                    p.skip_newlines()?;
                    // `next(...)` over a generator expression.
                    p.probe(1)?;
                    if !name.is_empty() {
                        if let Some(index) = SWITCH_FLAGS.iter().position(|flag| flag.starts_with(name.as_str())) {
                            flags[index] = true;
                        }
                    }
                }
                if flags[4] {
                    return p.parse_argument_value();
                }
                Ok(None)
            })?;
            if !flags[4] {
                value = Some(p.parse_parenthesized_condition()?);
            }
            p.skip_newlines()?;
            p.expect(K::LBrace)?;
            p.skip_newlines()?;
            let mut clauses = Vec::new();
            while !p.at(&[K::RBrace, K::Eof])? {
                p.skip_separators()?;
                if p.at(&[K::RBrace])? {
                    break;
                }
                if p.at(&[K::GenericToken, K::GenericExpand])? && pystr::lower(&p.value()?) == "default" {
                    p.advance()?;
                    p.skip_newlines()?;
                    let block = p.parse_block()?;
                    clauses.push(Clause { condition: None, body: Some(block) });
                } else {
                    let cond = p.parse_switch_clause_condition()?;
                    p.skip_newlines()?;
                    let block = p.parse_block()?;
                    clauses.push(Clause { condition: cond, body: Some(block) });
                }
                p.skip_separators()?;
            }
            p.expect(K::RBrace)?;
            p.node(
                Ps1::SwitchStatement {
                    value,
                    clauses,
                    regex: flags[0],
                    wildcard: flags[1],
                    exact: flags[2],
                    case_sensitive: flags[3],
                    file: flags[4],
                    label,
                },
                offset as i64,
            )
        })
    }

    fn parse_try(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(K::Try)?;
            p.skip_newlines()?;
            let try_block = p.parse_block()?;
            p.skip_newlines()?;
            let mut catch_clauses = Vec::new();
            while p.at(&[K::Catch])? {
                p.advance()?;
                p.skip_newlines()?;
                let filtered = p.with_mode(LexerMode::Expression, |p| p.at(&[K::LBracket]))?;
                let mut types = Vec::new();
                loop {
                    let te = match p.try_parse_type_literal()? {
                        None => break,
                        Some(te) => te,
                    };
                    if let Ps1::TypeExpression { name } = p.tree.kind(te) {
                        types.push(name.clone());
                    }
                    p.skip_newlines()?;
                    if p.eat(K::Comma)?.is_none() {
                        break;
                    }
                    p.skip_newlines()?;
                }
                let body = p.parse_block()?;
                let offset = p.off(body);
                catch_clauses.push(p.node(Ps1::CatchClause { types, body: Some(body), filtered }, offset)?);
                p.skip_newlines()?;
            }
            let mut finally_block = None;
            if p.at(&[K::Finally])? {
                p.advance()?;
                p.skip_newlines()?;
                finally_block = Some(p.parse_block()?);
            }
            if catch_clauses.is_empty() && finally_block.is_none() {
                let error = p.error_since(offset, "try without catch or finally")?;
                return p.node(Ps1::ExpressionStatement { expression: Some(error) }, offset as i64);
            }
            p.node(Ps1::TryCatchFinally { try_block: Some(try_block), catch_clauses, finally_block }, offset as i64)
        })
    }

    fn parse_trap(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(K::Trap)?;
            p.skip_newlines()?;
            let mut type_name = String::new();
            if let Some(te) = p.try_parse_type_literal()? {
                if let Ps1::TypeExpression { name } = p.tree.kind(te) {
                    type_name = name.clone();
                }
                p.skip_newlines()?;
            }
            let body = p.parse_block()?;
            p.node(Ps1::TrapStatement { type_name, body: Some(body) }, offset as i64)
        })
    }

    fn function_name(&mut self, token: &Token) -> P<String> {
        self.framed(|p| {
            let word = token.value.clone();
            if token.kind != K::GenericToken {
                return Ok(word);
            }
            // `any(...)` over a generator expression.
            p.probe(1)?;
            if !word.chars().any(|c| is_single_quote(c) || is_double_quote(c) || c == '`') {
                return Ok(word);
            }
            let spelled = p.parse_generic_as_string(token)?;
            if let Ps1::StringLiteral { value, .. } = p.tree.kind(spelled) {
                if is_plain_name(value) {
                    return Ok(value.clone());
                }
            }
            Ok(word)
        })
    }

    fn set_param_block(&mut self, script_body: NodeId, param_block: NodeId) {
        if let Ps1::ScriptBlock { param_block: slot, .. } = self.tree.kind_mut(script_body) {
            *slot = Some(param_block);
        }
        self.tree.node_mut(param_block).parent = Some(script_body);
    }

    fn parse_function_definition(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            let kw = p.advance()?;
            let is_filter = kw.kind == K::Filter;
            let name = p.with_mode(LexerMode::Argument, |p| {
                p.skip_newlines()?;
                if !p.kind_in(function_name_forbidden)? {
                    let tok = p.advance()?;
                    return p.function_name(&tok);
                }
                Ok(String::new())
            })?;
            enum Read {
                Done(NodeId),
                Body(NodeId),
            }
            let read = p.with_mode(LexerMode::Expression, |p| {
                p.skip_newlines()?;
                if p.at(&[K::LParen])? {
                    p.advance()?;
                    p.skip_newlines()?;
                    let params = p.parse_parameter_list()?;
                    p.skip_newlines()?;
                    p.expect(K::RParen)?;
                    p.skip_newlines()?;
                    p.expect(K::LBrace)?;
                    p.skip_newlines()?;
                    let script_body = p.parse_script_block_body(true)?;
                    let param_block = p.node(Ps1::ParamBlock { attributes: Vec::new(), parameters: params }, offset as i64)?;
                    p.set_param_block(script_body, param_block);
                    let definition = p.node(
                        Ps1::FunctionDefinition { name: name.clone(), is_filter, body: Some(script_body) },
                        offset as i64,
                    )?;
                    return Ok(Read::Done(definition));
                }
                Ok(Read::Body(p.parse_script_block()?))
            })?;
            match read {
                Read::Done(definition) => Ok(definition),
                Read::Body(body) => p.node(Ps1::FunctionDefinition { name, is_filter, body: Some(body) }, offset as i64),
            }
        })
    }

    fn generic_or_keyword(&mut self) -> P<bool> {
        Ok(self.at(&[K::GenericToken])? || self.kind_is_keyword()?)
    }

    fn parse_class_definition(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.advance()?;
            let (name, base_types) = p.with_mode(LexerMode::Argument, |p| {
                let mut name = String::new();
                let mut base_types = Vec::new();
                p.skip_newlines()?;
                if p.generic_or_keyword()? {
                    name = p.advance()?.value;
                }
                p.skip_newlines()?;
                if p.eat_colon()? {
                    p.skip_newlines()?;
                    while !p.at(&[K::LBrace, K::Eof])? {
                        if let Some(type_lit) = p.try_parse_type_literal()? {
                            if let Ps1::TypeExpression { name } = p.tree.kind(type_lit) {
                                base_types.push(name.clone());
                            }
                        } else if p.generic_or_keyword()? {
                            base_types.push(p.advance()?.value);
                        } else if p.eat(K::Comma)?.is_some() {
                            p.skip_newlines()?;
                            continue;
                        } else {
                            break;
                        }
                        p.skip_newlines()?;
                    }
                }
                p.skip_newlines()?;
                p.expect(K::LBrace)?;
                Ok((name, base_types))
            })?;
            let members = p.with_mode(LexerMode::Expression, |p| {
                let mut members = Vec::new();
                p.skip_newlines()?;
                while !p.at(&[K::RBrace, K::Eof])? {
                    while p.at(&[K::Newline, K::Semicolon])? {
                        p.advance()?;
                    }
                    if p.at(&[K::RBrace, K::Eof])? {
                        break;
                    }
                    match p.parse_class_member()? {
                        Some(member) => members.push(member),
                        None => break,
                    }
                }
                p.expect(K::RBrace)?;
                Ok(members)
            })?;
            p.node(Ps1::ClassDefinition { name, base_types, members }, offset as i64)
        })
    }

    fn parse_class_member(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            p.skip_newlines()?;
            if p.at(&[K::RBrace, K::Eof])? {
                return Ok(None);
            }
            let offset = p.offset()? as i64;
            let mut attributes = Vec::new();
            let mut type_constraint: Option<NodeId> = None;
            let mut modifiers = MemberModifier::NONE;
            loop {
                p.skip_newlines()?;
                if p.at(&[K::LBracket])? {
                    let attr = p.parse_attribute()?;
                    if matches!(p.tree.kind(attr), Ps1::Attribute { .. }) {
                        attributes.push(attr);
                    } else if type_constraint.is_none() {
                        type_constraint = Some(attr);
                    }
                    p.skip_newlines()?;
                    continue;
                }
                if p.kind()? == K::GenericToken && pystr::lower(&p.value()?) == "static" {
                    p.probe(FLAG_OR_FRAMES)?;
                    modifiers = modifiers.union(MemberModifier::STATIC);
                    p.advance()?;
                    continue;
                }
                if p.kind()? == K::GenericToken && pystr::lower(&p.value()?) == "hidden" {
                    p.probe(FLAG_OR_FRAMES)?;
                    modifiers = modifiers.union(MemberModifier::HIDDEN);
                    p.advance()?;
                    continue;
                }
                break;
            }
            if p.at(&[K::Variable])? {
                let var_tok = p.advance()?;
                let var = p.make_variable_from_text(&var_tok.value)?;
                let mut initial_value = None;
                if p.eat(K::Equals)?.is_some() {
                    p.skip_newlines()?;
                    initial_value = p.parse_expression()?;
                }
                while p.at(&[K::Newline, K::Semicolon])? {
                    p.advance()?;
                }
                return Ok(Some(p.node(
                    Ps1::PropertyMember { attributes, modifiers, type_constraint, variable: Some(var), initial_value },
                    offset,
                )?));
            }
            if p.generic_or_keyword()? {
                let method_name = p.advance()?.value;
                p.skip_newlines()?;
                let mut params = Vec::new();
                if p.at(&[K::LParen])? {
                    p.advance()?;
                    p.skip_newlines()?;
                    params = p.parse_parameter_list()?;
                    p.skip_newlines()?;
                    p.expect(K::RParen)?;
                }
                p.skip_newlines()?;
                p.expect(K::LBrace)?;
                p.skip_newlines()?;
                let script_body = p.parse_script_block_body(true)?;
                if !params.is_empty() {
                    let param_block = p.node(Ps1::ParamBlock { attributes: Vec::new(), parameters: params }, offset)?;
                    p.set_param_block(script_body, param_block);
                }
                let definition = p.node(
                    Ps1::FunctionDefinition { name: method_name, is_filter: false, body: Some(script_body) },
                    offset,
                )?;
                return Ok(Some(p.node(
                    Ps1::MethodMember { attributes, modifiers, return_type: type_constraint, definition: Some(definition) },
                    offset,
                )?));
            }
            Ok(None)
        })
    }

    fn parse_enum_definition(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.advance()?;
            let (name, base_type) = p.with_mode(LexerMode::Argument, |p| {
                let mut name = String::new();
                let mut base_type = String::new();
                p.skip_newlines()?;
                if p.generic_or_keyword()? {
                    name = p.advance()?.value;
                }
                p.skip_newlines()?;
                if p.eat_colon()? {
                    p.skip_newlines()?;
                    if let Some(type_lit) = p.try_parse_type_literal()? {
                        if let Ps1::TypeExpression { name } = p.tree.kind(type_lit) {
                            base_type = name.clone();
                        }
                    } else if p.generic_or_keyword()? {
                        base_type = p.advance()?.value;
                    }
                    p.skip_newlines()?;
                }
                p.expect(K::LBrace)?;
                Ok((name, base_type))
            })?;
            let members = p.with_mode(LexerMode::Expression, |p| {
                let mut members = Vec::new();
                p.skip_newlines()?;
                while !p.at(&[K::RBrace, K::Eof])? {
                    match p.parse_enum_member()? {
                        Some(member) => members.push(member),
                        None => break,
                    }
                }
                p.expect(K::RBrace)?;
                Ok(members)
            })?;
            p.node(Ps1::EnumDefinition { name, base_type, members }, offset as i64)
        })
    }

    fn parse_enum_member(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            p.skip_newlines()?;
            if p.at(&[K::RBrace, K::Eof])? {
                return Ok(None);
            }
            let offset = p.offset()?;
            if !p.generic_or_keyword()? {
                return Ok(None);
            }
            let name = p.advance()?.value;
            let value = p.with_mode(LexerMode::Expression, |p| {
                let mut value = None;
                if p.eat(K::Equals)?.is_some() {
                    p.skip_newlines()?;
                    value = p.parse_expression()?;
                }
                while p.at(&[K::Newline, K::Semicolon])? {
                    p.advance()?;
                }
                Ok(value)
            })?;
            Ok(Some(p.node(Ps1::EnumMember { name, value }, offset as i64)?))
        })
    }

    fn parse_script_block_body(&mut self, expect_close: bool) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            let f = p.parse_code_body(Some(K::RBrace))?;
            p.skip_newlines()?;
            if expect_close {
                p.expect(K::RBrace)?;
            }
            p.node(
                Ps1::ScriptBlock {
                    param_block: f.param_block,
                    begin_block: f.begin_block,
                    process_block: f.process_block,
                    end_block: f.end_block,
                    dynamicparam_block: f.dynamicparam_block,
                    body: f.body,
                },
                offset as i64,
            )
        })
    }

    fn parse_param_block(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| p.attempt(LexerMode::Expression, |p| p.read_param_block()))
    }

    fn read_param_block(&mut self) -> P<Option<NodeId>> {
        self.framed(|p| {
            let offset = p.offset()?;
            let mut attrs = Vec::new();
            while p.at(&[K::LBracket])? {
                let attr = p.parse_attribute()?;
                if matches!(p.tree.kind(attr), Ps1::Attribute { .. }) {
                    attrs.push(attr);
                }
                p.skip_newlines()?;
            }
            if p.eat(K::Param)?.is_none() {
                return Ok(None);
            }
            p.skip_newlines()?;
            if !p.at(&[K::LParen])? {
                return Ok(None);
            }
            p.advance()?;
            p.skip_newlines()?;
            let params = p.parse_parameter_list()?;
            p.skip_newlines()?;
            p.expect(K::RParen)?;
            Ok(Some(p.node(Ps1::ParamBlock { attributes: attrs, parameters: params }, offset as i64)?))
        })
    }

    fn parse_parameter_list(&mut self) -> P<Vec<NodeId>> {
        self.framed(|p| {
            let mut params = Vec::new();
            while !p.at(&[K::RParen, K::Eof])? {
                p.skip_newlines()?;
                if p.at(&[K::RParen])? {
                    break;
                }
                params.push(p.parse_parameter_declaration()?);
                p.skip_newlines()?;
                if p.eat(K::Comma)?.is_none() {
                    break;
                }
                p.skip_newlines()?;
            }
            Ok(params)
        })
    }

    fn parse_parameter_declaration(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            let mut attrs = Vec::new();
            while p.at(&[K::LBracket])? {
                attrs.push(p.parse_attribute()?);
                p.skip_newlines()?;
            }
            let mut var = None;
            if p.at(&[K::Variable, K::SplatVariable])? {
                var = Some(p.parse_variable()?);
            }
            let mut default = None;
            if p.eat(K::Equals)?.is_some() {
                p.skip_newlines()?;
                default = p.comma_mode(true, |p| p.parse_expression())?;
            }
            p.node(Ps1::ParameterDeclaration { attributes: attrs, variable: var, default_value: default }, offset as i64)
        })
    }

    fn parse_attribute(&mut self) -> P<NodeId> {
        self.framed(|p| p.with_mode(LexerMode::Expression, |p| p.read_attribute()))
    }

    fn read_attribute(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()? as i64;
            p.expect(K::LBracket)?;
            p.skip_newlines()?;
            let mut name = String::new();
            let mut depth = 0;
            while !p.at(&[K::LParen, K::Eof])? {
                if p.at(&[K::LBracket])? {
                    depth += 1;
                    name.push('[');
                    p.advance()?;
                } else if p.at(&[K::RBracket])? {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                    name.push(']');
                    p.advance()?;
                } else {
                    let value = p.value()?;
                    name.push_str(&value);
                    p.advance()?;
                }
            }
            let name = pystr::strip(&name).to_string();
            if p.at(&[K::LParen])? {
                p.advance()?;
                p.skip_newlines()?;
                let mut positional = Vec::new();
                let mut named = Vec::new();
                p.comma_mode(true, |p| {
                    while !p.at(&[K::RParen, K::Eof])? {
                        p.skip_newlines()?;
                        if p.at(&[K::RParen])? {
                            break;
                        }
                        if p.at(&[K::GenericToken, K::GenericExpand])? {
                            let key_tok = p.advance()?;
                            p.skip_newlines()?;
                            if p.eat(K::Equals)?.is_some() {
                                p.skip_newlines()?;
                                if let Some(val) = p.parse_expression()? {
                                    named.push(NamedArg { name: key_tok.value.clone(), value: Some(val) });
                                    p.skip_newlines()?;
                                    p.eat(K::Comma)?;
                                    continue;
                                }
                            } else if key_tok.kind == K::GenericToken && p.at(&[K::Comma, K::RParen])? {
                                named.push(NamedArg { name: key_tok.value.clone(), value: None });
                                p.eat(K::Comma)?;
                                continue;
                            }
                            p.resync(key_tok.offset)?;
                        }
                        if let Some(expr) = p.parse_expression()? {
                            positional.push(expr);
                        }
                        p.skip_newlines()?;
                        if p.eat(K::Comma)?.is_none() {
                            break;
                        }
                    }
                    Ok(())
                })?;
                p.expect(K::RParen)?;
                p.skip_newlines()?;
                p.expect(K::RBracket)?;
                return p.node(Ps1::Attribute { name, positional_args: positional, named_args: named }, offset);
            }
            p.expect(K::RBracket)?;
            p.node(Ps1::TypeExpression { name }, offset)
        })
    }

    /// `_parse_return`, `_parse_throw`, `_parse_break`, `_parse_continue`, `_parse_exit`: each
    /// one frame above `_parse_flow_with_pipeline` / `_parse_flow_with_label`.
    fn parse_flow_frame(&mut self, kind: TokenKind) -> P<NodeId> {
        self.framed(|p| match kind {
            K::Break | K::Continue => p.parse_flow_with_label(kind),
            _ => p.parse_flow_with_pipeline(kind),
        })
    }

    fn parse_flow_with_pipeline(&mut self, kind: TokenKind) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(kind)?;
            let mut pipeline = None;
            if !p.is_statement_terminator()? {
                pipeline = p.parse_pipeline_expression(false)?;
            }
            let node = match kind {
                K::Return => Ps1::ReturnStatement { pipeline },
                K::Throw => Ps1::ThrowStatement { pipeline },
                _ => Ps1::ExitStatement { pipeline },
            };
            p.node(node, offset as i64)
        })
    }

    fn parse_flow_with_label(&mut self, kind: TokenKind) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(kind)?;
            let mut label = None;
            if !p.is_statement_terminator()? {
                label = p.parse_label_or_key()?;
            }
            let node = match kind {
                K::Break => Ps1::BreakStatement { label },
                _ => Ps1::ContinueStatement { label },
            };
            p.node(node, offset as i64)
        })
    }

    fn parse_data(&mut self) -> P<NodeId> {
        self.framed(|p| {
            let offset = p.offset()?;
            p.expect(K::Data)?;
            p.skip_newlines()?;
            let (name, commands) = p.with_mode(LexerMode::Argument, |p| {
                let mut name = String::new();
                let mut commands = Vec::new();
                if p.at(&[K::GenericToken])? {
                    name = p.advance()?.value;
                    p.skip_newlines()?;
                }
                if p.at(&[K::Parameter])? {
                    let written = p.value()?;
                    p.probe(1)?;
                    let param = parameter_name(&written);
                    let param = param.trim_end_matches(':');
                    let supported = param == "supportedcommand";
                    p.advance()?;
                    p.skip_newlines()?;
                    if supported {
                        loop {
                            p.skip_newlines()?;
                            let arg = match p.parse_single_argument_value()? {
                                None => break,
                                Some(arg) => arg,
                            };
                            commands.push(arg);
                            if p.eat(K::Comma)?.is_none() {
                                break;
                            }
                        }
                    }
                }
                Ok((name, commands))
            })?;
            let body = p.with_mode(LexerMode::Expression, |p| p.parse_block())?;
            p.node(Ps1::DataSection { name, commands, body: Some(body) }, offset as i64)
        })
    }
}
