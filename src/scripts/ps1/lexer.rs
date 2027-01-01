//! A port of `refinery.lib.scripts.ps1.lexer`: the tokenizer of PowerShell source.
//!
//! The lexer recurses where strings nest inside `$( )` inside strings, and the reference counts
//! every call against the recursion limit. The lexer therefore counts the interpreter frames of
//! the reference the way the parser does, but on a counter of its own: `depth` is the frame
//! depth relative to whoever called into the lexer, `peak` the deepest point reached since
//! [`Lexer::reset_frames`]. The parser charges the peak to its tree after each call.

use super::token::{
    forces_new_token, forces_new_token_after_number, is_dash, is_double_quote, is_name_character, is_single_quote,
    is_whitespace, keyword, match_variable_core, verbatim_text_end, Token, TokenKind,
};
use crate::scripts::base::pystr;

/// `Ps1LexerMode`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum LexerMode {
    Expression,
    Argument,
}

impl LexerMode {
    pub fn value(self) -> &'static str {
        match self {
            LexerMode::Expression => "expression",
            LexerMode::Argument => "argument",
        }
    }
}

/// `_TWO_CHAR_OPS.get(c2)`.
fn two_char_op(c2: &str) -> Option<TokenKind> {
    Some(match c2 {
        "+=" => TokenKind::PlusAssign,
        "-=" => TokenKind::DashAssign,
        "*=" => TokenKind::StarAssign,
        "/=" => TokenKind::SlashAssign,
        "%=" => TokenKind::PercentAssign,
        "++" => TokenKind::Increment,
        "--" => TokenKind::Decrement,
        ".." => TokenKind::DotDot,
        "::" => TokenKind::DoubleColon,
        "&&" => TokenKind::DoubleAmpersand,
        "||" => TokenKind::DoublePipe,
        "@(" => TokenKind::AtLParen,
        "@{" => TokenKind::AtLBrace,
        "$(" => TokenKind::DollarLParen,
        _ => return None,
    })
}

/// `_ONE_CHAR_OPS.get(c)`.
fn one_char_op(c: char) -> Option<TokenKind> {
    Some(match c {
        '+' => TokenKind::Plus,
        '-' => TokenKind::Dash,
        '*' => TokenKind::Star,
        '/' => TokenKind::Slash,
        '%' => TokenKind::Percent,
        '.' => TokenKind::Dot,
        ',' => TokenKind::Comma,
        ';' => TokenKind::Semicolon,
        '!' => TokenKind::Exclaim,
        '(' => TokenKind::LParen,
        ')' => TokenKind::RParen,
        '{' => TokenKind::LBrace,
        '}' => TokenKind::RBrace,
        '[' => TokenKind::LBracket,
        ']' => TokenKind::RBracket,
        '|' => TokenKind::Pipe,
        '&' => TokenKind::Ampersand,
        '=' => TokenKind::Equals,
        '<' => TokenKind::RedirectIn,
        _ => return None,
    })
}

/// The names of `_DASH_OPERATORS`, in the order of the dict; the operator is the name behind a
/// dash.
pub const DASH_OPERATORS: [&str; 63] = [
    "and", "as", "band", "bnot", "bor", "bxor", "ccontains", "ceq", "cge", "cgt", "cin", "cle", "clike", "clt",
    "cmatch", "cne", "cnotcontains", "cnotin", "cnotlike", "cnotmatch", "contains", "creplace", "csplit", "eq", "f",
    "ge", "gt", "icontains", "ieq", "ige", "igt", "iin", "ile", "ilike", "ilt", "imatch", "in", "ine", "inotcontains",
    "inotin", "inotlike", "inotmatch", "ireplace", "is", "isnot", "isplit", "join", "le", "like", "lt", "match", "ne",
    "not", "notcontains", "notin", "notlike", "notmatch", "or", "replace", "shl", "shr", "split", "xor",
];

/// `_DASH_OPERATORS.get(word)`: the operator `-word`.
pub fn dash_operator(word: &str) -> Option<String> {
    if DASH_OPERATORS.contains(&word) {
        Some(format!("-{}", word))
    } else {
        None
    }
}

fn is_decimal_digit(c: Option<char>) -> bool {
    matches!(c, Some('0'..='9'))
}

fn is_hex_digit(c: Option<char>) -> bool {
    matches!(c, Some('0'..='9' | 'a'..='f' | 'A'..='F'))
}

/// `_PARAMETER_TERMINATORS`.
fn is_parameter_terminator(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n' | '{' | '}' | '(' | ')' | ';' | ',' | '|' | '&' | '.' | '[')
}

/// `_VARIABLE_START_CHARS`.
fn is_variable_start(c: char) -> bool {
    matches!(c, '_' | '?' | '{' | '$' | '^')
}

fn is_quote(c: char) -> bool {
    is_single_quote(c) || is_double_quote(c)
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

/// `_REDIRECTION_PATTERN.match(source, pos)`: the end of the match.
fn match_redirection(source: &[char], pos: usize) -> Option<usize> {
    let at = |k: usize| source.get(pos + k).copied();
    if matches!(at(0), Some('1'..='6' | '*')) {
        if at(1) == Some('>') {
            if at(2) == Some('>') {
                return Some(pos + 3);
            }
            if at(2) == Some('&') && matches!(at(3), Some('1' | '2')) {
                return Some(pos + 4);
            }
            return Some(pos + 2);
        }
    }
    if at(0) == Some('>') {
        if at(1) == Some('>') {
            return Some(pos + 2);
        }
        if at(1) == Some('&') && at(2) == Some('1') {
            return Some(pos + 3);
        }
        return Some(pos + 1);
    }
    None
}

/// The frames a dataclass constructor called with exactly its positional arguments takes: the
/// shim frame of the specialized call and `__init__`.
const TOKEN_FRAMES: usize = 2;

/// `Ps1Lexer`.
#[derive(Clone)]
pub struct Lexer {
    pub source: Vec<char>,
    pub pos: usize,
    pub mode: LexerMode,
    pub ran_out: bool,
    depth: usize,
    peak: usize,
}

impl Lexer {
    /// `Ps1Lexer(source)`: argument mode.
    pub fn new(source: &str) -> Lexer {
        Lexer::from_chars(source.chars().collect(), LexerMode::Argument)
    }

    pub fn from_chars(source: Vec<char>, mode: LexerMode) -> Lexer {
        Lexer { source, pos: 0, mode, ran_out: false, depth: 0, peak: 0 }
    }

    /// Starts counting frames anew, relative to the caller of the next public method.
    pub fn reset_frames(&mut self) {
        self.depth = 0;
        self.peak = 0;
    }

    /// The deepest frame reached since [`Lexer::reset_frames`], relative to the caller.
    pub fn peak(&self) -> usize {
        self.peak
    }

    fn fr<T>(&mut self, body: impl FnOnce(&mut Self) -> T) -> T {
        self.depth += 1;
        if self.depth > self.peak {
            self.peak = self.depth;
        }
        let result = body(self);
        self.depth -= 1;
        result
    }

    fn leaf(&mut self, frames: usize) {
        if self.depth + frames > self.peak {
            self.peak = self.depth + frames;
        }
    }

    fn token(&mut self, kind: TokenKind, start: usize) -> Token {
        self.leaf(TOKEN_FRAMES);
        let value: String = self.source[start..self.pos].iter().collect();
        Token { kind, value, offset: start }
    }

    fn token_text(&mut self, kind: TokenKind, value: String, offset: usize) -> Token {
        self.leaf(TOKEN_FRAMES);
        Token { kind, value, offset }
    }

    fn text(&self, start: usize, end: usize) -> String {
        self.source[start..end].iter().collect()
    }

    // The character classes of `token`, each one frame, `is_whitespace` one more where it is
    // asked of a character beyond ASCII.

    fn ws(&mut self, c: char) -> bool {
        self.leaf(1);
        is_whitespace(c)
    }

    fn fnt(&mut self, c: Option<char>) -> bool {
        self.leaf(if matches!(c, Some(ch) if ch as u32 >= 0x80) { 2 } else { 1 });
        forces_new_token(c)
    }

    fn fnt_number(&mut self, c: Option<char>) -> bool {
        self.leaf(1);
        forces_new_token_after_number(c)
    }

    fn name_char(&mut self, c: char) -> bool {
        self.leaf(1);
        is_name_character(c)
    }

    fn at_end(&mut self) -> bool {
        self.leaf(1);
        self.pos >= self.source.len()
    }

    /// `_peek(ahead)`. Called without an argument, the call relies on the default and goes
    /// through the general (unchecked) call path of the interpreter, so a leaf call of it never
    /// raises; called with one it is checked like every exact call.
    fn peek(&mut self, ahead: usize) -> Option<char> {
        if ahead > 0 {
            self.leaf(1);
        }
        self.source.get(self.pos + ahead).copied()
    }

    fn skip_whitespace(&mut self) -> bool {
        self.fr(|s| {
            let start = s.pos;
            let length = s.source.len();
            while s.pos < length {
                let c = s.source[s.pos];
                if s.ws(c) {
                    s.pos += 1;
                } else if c == '`' && s.pos + 2 < length && s.source[s.pos + 1] == '\r' && s.source[s.pos + 2] == '\n' {
                    s.pos += 3;
                } else if c == '`' && s.pos + 1 < length && matches!(s.source[s.pos + 1], '\r' | '\n') {
                    s.pos += 2;
                } else {
                    break;
                }
            }
            s.pos > start
        })
    }

    fn read_line_comment(&mut self) {
        self.leaf(1);
        while self.pos < self.source.len() && !matches!(self.source[self.pos], '\r' | '\n') {
            self.pos += 1;
        }
    }

    fn read_block_comment(&mut self) {
        self.leaf(1);
        let length = self.source.len();
        self.pos += 2;
        while self.pos + 1 < length {
            if self.source[self.pos] == '#' && self.source[self.pos + 1] == '>' {
                self.pos += 2;
                return;
            }
            self.pos += 1;
        }
        self.pos = length;
        self.ran_out = true;
    }

    fn try_skip_expandable(&mut self) -> bool {
        self.fr(|s| {
            let length = s.source.len();
            let c = s.source[s.pos];
            if c == '`' && s.pos + 1 < length {
                s.pos += 2;
                return true;
            }
            if c == '$' && s.pos + 1 < length && s.source[s.pos + 1] == '(' {
                s.pos += 2;
                s.skip_subexpression_content();
                return true;
            }
            false
        })
    }

    fn read_string(&mut self, quotes: Quotes, expandable: bool) -> String {
        if !expandable {
            // `_read_string(SINGLE_QUOTES)` relies on a default and goes through the unchecked call
            // path; it calls nothing, so its frame never raises.
            return self.read_string_body(quotes, expandable);
        }
        self.fr(|s| s.read_string_body(quotes, expandable))
    }

    fn read_string_body(&mut self, quotes: Quotes, expandable: bool) -> String {
        {
            let s = self;
            let start = s.pos;
            let length = s.source.len();
            s.pos += 1;
            while s.pos < length {
                let c = s.source[s.pos];
                if expandable && s.try_skip_expandable() {
                    continue;
                }
                if quotes.contains(c) {
                    s.pos += 1;
                    if s.pos < length && quotes.contains(s.source[s.pos]) {
                        s.pos += 1;
                        continue;
                    }
                    return s.text(start, s.pos);
                }
                s.pos += 1;
            }
            s.ran_out = true;
            s.text(start, s.pos)
        }
    }

    fn skip_subexpression_content(&mut self) {
        self.fr(|s| {
            let length = s.source.len();
            let mut depth = 1;
            while s.pos < length {
                let c = s.source[s.pos];
                if c == '`' && s.pos + 1 < length {
                    s.pos += 2;
                    continue;
                }
                if c == '(' {
                    depth += 1;
                    s.pos += 1;
                    continue;
                }
                if c == ')' {
                    depth -= 1;
                    s.pos += 1;
                    if depth == 0 {
                        return;
                    }
                    continue;
                }
                if c == '@' && s.pos + 1 < length {
                    let nc = s.source[s.pos + 1];
                    if s.pos + 2 < length && matches!(s.source[s.pos + 2], '\r' | '\n') {
                        if is_single_quote(nc) {
                            s.read_here_string(Quotes::Single, false);
                            continue;
                        }
                        if is_double_quote(nc) {
                            s.read_here_string(Quotes::Double, true);
                            continue;
                        }
                    }
                }
                if is_single_quote(c) {
                    s.read_string(Quotes::Single, false);
                    continue;
                }
                if is_double_quote(c) {
                    s.read_string(Quotes::Double, true);
                    continue;
                }
                s.pos += 1;
            }
            s.ran_out = true;
        })
    }

    fn skip_here_string_header(&mut self) {
        self.leaf(1);
        let length = self.source.len();
        self.pos += 2;
        if self.pos < length && self.source[self.pos] == '\r' {
            self.pos += 1;
        }
        if self.pos < length && self.source[self.pos] == '\n' {
            self.pos += 1;
        }
    }

    fn check_here_string_terminator(&mut self, quotes: Quotes) -> bool {
        self.leaf(1);
        let length = self.source.len();
        let nl_end = if self.source[self.pos] == '\r' && self.pos + 1 < length && self.source[self.pos + 1] == '\n' {
            self.pos + 2
        } else {
            self.pos + 1
        };
        if nl_end + 1 < length && quotes.contains(self.source[nl_end]) && self.source[nl_end + 1] == '@' {
            self.pos = nl_end + 2;
            return true;
        }
        false
    }

    fn read_here_string(&mut self, quotes: Quotes, expandable: bool) -> String {
        self.fr(|s| {
            let start = s.pos;
            let length = s.source.len();
            s.skip_here_string_header();
            if s.pos + 1 < length && quotes.contains(s.source[s.pos]) && s.source[s.pos + 1] == '@' {
                s.pos += 2;
                return s.text(start, s.pos);
            }
            while s.pos < length {
                let c = s.source[s.pos];
                if (c == '\r' || c == '\n') && s.check_here_string_terminator(quotes) {
                    return s.text(start, s.pos);
                }
                if expandable && s.try_skip_expandable() {
                    continue;
                }
                s.pos += 1;
            }
            s.ran_out = true;
            s.text(start, s.pos)
        })
    }

    fn read_variable(&mut self, prefix: char) -> Token {
        self.fr(|s| {
            let start = s.pos;
            s.pos += 1;
            if let Some(end) = match_variable_core(&s.source, s.pos) {
                s.pos = end;
            }
            let kind = if prefix == '@' { TokenKind::SplatVariable } else { TokenKind::Variable };
            s.token(kind, start)
        })
    }

    fn read_digits(&mut self, hex: bool) -> usize {
        self.fr(|s| {
            let start = s.pos;
            loop {
                let c = s.peek(0);
                let ok = if hex { is_hex_digit(c) } else { is_decimal_digit(c) };
                if !ok {
                    break;
                }
                s.pos += 1;
            }
            s.pos - start
        })
    }

    fn read_exponent(&mut self) -> bool {
        self.fr(|s| {
            if matches!(s.peek(0), Some('+' | '-')) {
                s.pos += 1;
            }
            s.read_digits(false) > 0
        })
    }

    fn read_fraction(&mut self) -> bool {
        self.fr(|s| {
            s.read_digits(false);
            if !matches!(s.peek(0), Some('e' | 'E')) {
                return true;
            }
            s.pos += 1;
            s.read_exponent()
        })
    }

    fn read_number(&mut self) -> Option<Token> {
        self.fr(|s| {
            let start = s.pos;
            let mut real = false;
            if s.peek(0) == Some('.') {
                s.pos += 1;
                if !s.read_fraction() {
                    s.pos = start;
                    return None;
                }
                real = true;
            } else if s.peek(0) == Some('0') && matches!(s.peek(1), Some('x' | 'X')) {
                s.pos += 2;
                if s.read_digits(true) == 0 {
                    s.pos = start;
                    return None;
                }
            } else {
                s.read_digits(false);
                if s.peek(0) == Some('.') && s.peek(1) != Some('.') {
                    s.pos += 1;
                    if !s.read_fraction() {
                        s.pos = start;
                        return None;
                    }
                    real = true;
                } else if matches!(s.peek(0), Some('e' | 'E')) {
                    s.pos += 1;
                    if !s.read_exponent() {
                        s.pos = start;
                        return None;
                    }
                    real = true;
                }
            }
            let suffix = s.peek(0);
            if matches!(suffix, Some('l' | 'L' | 'd' | 'D')) {
                s.pos += 1;
                real = real || matches!(suffix, Some('d' | 'D'));
            }
            if matches!(s.peek(0), Some('k' | 'K' | 'm' | 'M' | 'g' | 'G' | 't' | 'T' | 'p' | 'P')) {
                s.pos += 1;
                if !matches!(s.peek(0), Some('b' | 'B')) {
                    s.pos = start;
                    return None;
                }
                s.pos += 1;
                real = true;
            }
            let kind = if real { TokenKind::Real } else { TokenKind::Integer };
            Some(s.token(kind, start))
        })
    }

    fn numeral_ends_here(&mut self) -> bool {
        self.fr(|s| {
            let c = s.peek(0);
            if s.fnt(c) {
                return true;
            }
            s.mode == LexerMode::Expression && s.fnt_number(c)
        })
    }

    fn try_dash_operator(&mut self) -> Option<Token> {
        self.fr(|s| {
            let start = s.pos;
            s.pos += 1;
            let mut end = s.pos;
            while end < s.source.len() && s.source[end].is_ascii_alphabetic() {
                end += 1;
            }
            if end == s.pos {
                s.pos = start;
                return None;
            }
            let word = pystr::lower(&s.text(s.pos, end));
            if let Some(op) = dash_operator(&word) {
                s.pos = end;
                return Some(s.token_text(TokenKind::Operator, op, start));
            }
            s.pos = start;
            None
        })
    }

    fn try_parameter(&mut self) -> Option<Token> {
        self.fr(|s| {
            let length = s.source.len();
            let start = s.pos;
            s.pos += 1;
            if s.pos >= length {
                s.pos = start;
                return None;
            }
            let c = s.source[s.pos];
            if !(pystr::is_alpha(c) || c == '_' || c == '?') {
                s.pos = start;
                return None;
            }
            s.pos += 1;
            while s.pos < length {
                let c = s.source[s.pos];
                if is_parameter_terminator(c) || pystr::is_space(c) {
                    break;
                }
                if is_quote(c) {
                    s.pos = start;
                    return Some(s.read_generic_token());
                }
                if c == ':' {
                    s.pos += 1;
                    break;
                }
                s.pos += 1;
            }
            Some(s.token(TokenKind::Parameter, start))
        })
    }

    fn read_argument_dash(&mut self) -> Token {
        self.fr(|s| match s.try_parameter() {
            Some(token) => token,
            None => s.read_generic_token(),
        })
    }

    fn try_redirection(&mut self) -> Option<Token> {
        self.fr(|s| {
            let end = match_redirection(&s.source, s.pos)?;
            let start = s.pos;
            s.pos = end;
            Some(s.token(TokenKind::Redirection, start))
        })
    }

    fn read_identifier(&mut self) -> Token {
        self.fr(|s| {
            let length = s.source.len();
            let start = s.pos;
            let c = s.source[s.pos];
            if c == '`' && s.pos + 1 < length {
                s.pos += 2;
            } else {
                s.pos += 1;
            }
            while s.pos < length {
                let ch = s.source[s.pos];
                if ch == '`' && s.pos + 1 < length {
                    s.pos += 2;
                } else if pystr::is_alnum(ch) || ch == '_' {
                    s.pos += 1;
                } else if is_dash(ch) && s.mode != LexerMode::Expression {
                    s.pos += 1;
                } else {
                    break;
                }
            }
            s.token(TokenKind::GenericToken, start)
        })
    }

    fn read_generic_token(&mut self) -> Token {
        self.fr(|s| {
            let start = s.pos;
            let length = s.source.len();
            let mut has_expansion = false;
            while s.pos < length {
                let c = s.source[s.pos];
                if c == '`' && s.pos + 1 < length {
                    s.pos += 2;
                    continue;
                }
                if is_single_quote(c) {
                    s.read_string(Quotes::Single, false);
                    continue;
                }
                if is_double_quote(c) {
                    s.read_string(Quotes::Double, true);
                    continue;
                }
                if c == '$' && s.pos + 1 < length {
                    let nc = s.source[s.pos + 1];
                    if nc == '(' {
                        has_expansion = true;
                        s.pos += 2;
                        s.skip_subexpression_content();
                        continue;
                    }
                    if s.name_char(nc) || is_variable_start(nc) {
                        if let Some(end) = match_variable_core(&s.source, s.pos + 1) {
                            has_expansion = true;
                            s.pos = end;
                            continue;
                        }
                    }
                    s.pos += 1;
                    continue;
                }
                if s.fnt(Some(c)) {
                    break;
                }
                s.pos += 1;
            }
            let kind = if has_expansion { TokenKind::GenericExpand } else { TokenKind::GenericToken };
            s.token(kind, start)
        })
    }

    /// `read_verbatim_argument`: the text the stop-parsing token `--%` hands a command.
    pub fn read_verbatim_argument(&mut self) -> String {
        self.fr(|s| {
            let length = s.source.len();
            while s.pos < length && s.ws(s.source[s.pos]) {
                s.pos += 1;
            }
            let start = s.pos;
            s.leaf(1);
            s.pos = verbatim_text_end(&s.source, start);
            s.text(start, s.pos)
        })
    }

    /// `scan_member_access`: the member access operator written at `pos`, or `None`.
    pub fn scan_member_access(&mut self) -> Option<Token> {
        self.fr(|s| {
            let spelling = s.member_access_spelling()?;
            let offset = s.pos;
            s.pos += spelling.len();
            if spelling != "[" && s.mode == LexerMode::Argument && s.nothing_to_reach() {
                s.pos = offset;
                return None;
            }
            let kind = match spelling {
                "." => TokenKind::Dot,
                "::" => TokenKind::DoubleColon,
                _ => TokenKind::LBracket,
            };
            Some(s.token_text(kind, spelling.to_string(), offset))
        })
    }

    fn nothing_to_reach(&mut self) -> bool {
        self.fr(|s| match s.peek(0) {
            None => true,
            Some('\r' | '\n') => true,
            Some(c) => s.ws(c),
        })
    }

    fn member_access_spelling(&mut self) -> Option<&'static str> {
        self.fr(|s| {
            if s.peek(0) == Some('[') {
                return Some("[");
            }
            if s.peek(0) == Some(':') && s.peek(1) == Some(':') {
                return Some("::");
            }
            if s.peek(0) == Some('.') && s.peek(1) != Some('.') {
                return Some(".");
            }
            None
        })
    }

    fn keyword_or_token(&mut self, token: Token) -> Token {
        self.fr(|s| match keyword(&pystr::lower(&token.value)) {
            None => token,
            Some(kw) => s.token_text(kw, token.value, token.offset),
        })
    }

    /// `tokenize`: every token up to and including the end of the source.
    pub fn tokenize(&mut self) -> Vec<Token> {
        let mut tokens = Vec::new();
        loop {
            let token = self.scan();
            let end = token.kind == TokenKind::Eof;
            tokens.push(token);
            if end {
                return tokens;
            }
        }
    }

    /// `scan`: one token at `pos` in the current mode.
    pub fn scan(&mut self) -> Token {
        self.fr(|s| s.scan_body())
    }

    fn scan_body(&mut self) -> Token {
        let length = self.source.len();
        loop {
            self.skip_whitespace();
            if self.at_end() {
                let pos = self.pos;
                return self.token_text(TokenKind::Eof, String::new(), pos);
            }
            let start = self.pos;
            let c = self.source[start];

            if c == '\r' && start + 1 < length && self.source[start + 1] == '\n' {
                self.pos += 2;
                return self.token(TokenKind::Newline, start);
            }
            if c == '\r' || c == '\n' {
                self.pos += 1;
                return self.token(TokenKind::Newline, start);
            }

            let c2: Option<String> = if start + 1 < length {
                let d0 = if is_dash(c) { '-' } else { c };
                let n = self.source[start + 1];
                let d1 = if is_dash(n) { '-' } else { n };
                Some([d0, d1].iter().collect())
            } else {
                None
            };
            let c2s = c2.as_deref().unwrap_or("");

            if c2s == "<#" {
                self.read_block_comment();
                continue;
            }
            if c == '#' {
                self.read_line_comment();
                continue;
            }

            if c == '@' && start + 1 < length {
                let nc = self.source[start + 1];
                if is_single_quote(nc) {
                    let text = self.read_here_string(Quotes::Single, false);
                    return self.token_text(TokenKind::HstringVerbatim, text, start);
                }
                if is_double_quote(nc) {
                    let text = self.read_here_string(Quotes::Double, true);
                    return self.token_text(TokenKind::HstringExpand, text, start);
                }
            }

            if matches!(c2s, ".." | "--" | "++" | "::" | "+=" | "-=" | "*=" | "/=" | "%=") && self.mode == LexerMode::Argument {
                let next = self.peek(2);
                if !self.fnt(next) {
                    let token = self.read_generic_token();
                    if !token.value.is_empty() {
                        return token;
                    }
                }
            }

            if let Some(kind) = two_char_op(c2s) {
                self.pos += 2;
                return self.token_text(kind, c2s.to_string(), start);
            }

            if c == ':' && start + 1 < length && (pystr::is_alpha(self.source[start + 1]) || self.source[start + 1] == '_') {
                self.pos += 1;
                while self.pos < length && (pystr::is_alnum(self.source[self.pos]) || self.source[self.pos] == '_') {
                    self.pos += 1;
                }
                return self.token(TokenKind::Label, start);
            }

            if c == '$' || (c == '@' && start + 1 < length && !matches!(self.source[start + 1], '(' | '{')) {
                let nc = self.source.get(start + 1).copied();
                if let Some(nc) = nc {
                    if self.name_char(nc) || is_variable_start(nc) {
                        let mut token = self.read_variable(c);
                        if self.mode == LexerMode::Argument {
                            let fc = self.peek(0);
                            if !self.fnt(fc) && !matches!(fc, Some('.' | '[' | '=')) {
                                self.pos = start;
                                token = self.read_generic_token();
                            }
                        }
                        return token;
                    }
                }
            }

            if is_single_quote(c) {
                let text = self.read_string(Quotes::Single, false);
                return self.token_text(TokenKind::StringVerbatim, text, start);
            }
            if is_double_quote(c) {
                let text = self.read_string(Quotes::Double, true);
                return self.token_text(TokenKind::StringExpand, text, start);
            }

            if matches!(c, '1'..='6') && start + 1 < length && self.source[start + 1] == '>' && self.mode == LexerMode::Argument {
                if let Some(redirection) = self.try_redirection() {
                    return redirection;
                }
            }

            if c.is_ascii_digit() || (c == '.' && {
                let next = self.peek(1);
                is_decimal_digit(next)
            }) {
                let token = self.read_number();
                if let Some(token) = token {
                    if self.numeral_ends_here() {
                        return token;
                    }
                }
                self.pos = start;
                return self.read_generic_token();
            }

            if is_dash(c) {
                if self.mode == LexerMode::Expression {
                    if let Some(op) = self.try_dash_operator() {
                        return op;
                    }
                } else {
                    return self.read_argument_dash();
                }
            }

            if let Some(redirection) = self.try_redirection() {
                return redirection;
            }

            if self.mode == LexerMode::Argument && c == '.' {
                let nc = self.peek(1);
                if !self.fnt(nc) && nc != Some('$') && !matches!(nc, Some(q) if is_quote(q)) {
                    let token = self.read_generic_token();
                    if !token.value.is_empty() {
                        return token;
                    }
                }
            }

            if self.mode == LexerMode::Argument && matches!(c, '*' | '/' | '%' | '=' | '!' | '+' | '?' | '[') {
                let next = self.peek(1);
                if !self.fnt(next) {
                    let token = self.read_generic_token();
                    if !token.value.is_empty() {
                        return token;
                    }
                }
            }

            if one_char_op(c).is_some() || is_dash(c) {
                self.pos += 1;
                let kind = one_char_op(c).unwrap_or(TokenKind::Dash);
                return self.token(kind, start);
            }

            if self.mode == LexerMode::Argument && (pystr::is_alpha(c) || c == '_' || c == '\\' || c == '`') {
                let token = self.read_generic_token();
                if !token.value.is_empty() {
                    return self.keyword_or_token(token);
                }
            }

            if pystr::is_alpha(c) || c == '_' || c == '`' {
                let mut token = self.read_identifier();
                let next = self.peek(0);
                if !self.fnt(next) {
                    let here = self.source[self.pos];
                    if self.mode == LexerMode::Argument || is_quote(here) || here == '$' {
                        self.pos = start;
                        token = self.read_generic_token();
                    }
                }
                if !token.value.is_empty() {
                    return self.keyword_or_token(token);
                }
            }

            if self.mode == LexerMode::Argument {
                let token = self.read_generic_token();
                if !token.value.is_empty() {
                    return token;
                }
            }

            self.pos += 1;
            return self.token(TokenKind::GenericToken, start);
        }
    }
}

/// `reads_as_one_numeral`: whether a numeral written as `spelling` is still read as that numeral
/// once `following` is written straight against it.
pub fn reads_as_one_numeral(spelling: &str, following: &str, mode: LexerMode) -> bool {
    reads_as_one_numeral_frames(spelling, following, mode).0
}

/// [`reads_as_one_numeral`], and the frames of the reference the call takes at its deepest,
/// counting its own.
pub fn reads_as_one_numeral_frames(spelling: &str, following: &str, mode: LexerMode) -> (bool, usize) {
    let signed = mode == LexerMode::Expression && (spelling.starts_with('+') || spelling.starts_with('-'));
    let numeral = if signed { &spelling[1..] } else { spelling };
    let mut source: Vec<char> = numeral.chars().collect();
    let length = source.len();
    source.extend(following.chars());
    let mut lexer = Lexer::from_chars(source, mode);
    lexer.reset_frames();
    let token = lexer.scan();
    // The function's own frame, and the constructor of the lexer (one frame, not specialized).
    let frames = 1 + lexer.peak().max(1);
    if !matches!(token.kind, TokenKind::Integer | TokenKind::Real) {
        return (false, frames);
    }
    (lexer.pos == length, frames)
}
