//! The JavaScript lexer: a port of `refinery.lib.scripts.js.lexer`.
//!
//! The scan works on the code points of the source, and every offset counts code points, as the
//! reference does. `JsLexer.tokenize` is a generator in the reference that reads its state from
//! the lexer whenever it is resumed; here [`JsLexer::next_token`] is that generator's `next`, and
//! [`JsLexer::restart`] stands for creating a fresh generator.

use super::token::{is_line_terminator, is_whitespace, keyword, punctuator, Tk, Token};
use super::unitables;
use super::utf16::{code_units, push_code_units, to_code_units};
use crate::scripts::base::pystr;

fn in_table(table: &[(u32, u32)], code: u32) -> bool {
    table
        .binary_search_by(|(a, b)| {
            if code < *a {
                std::cmp::Ordering::Greater
            } else if code > *b {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

fn is_hex(c: char) -> bool {
    c.is_ascii_hexdigit()
}

fn is_octal(c: char) -> bool {
    ('0'..='7').contains(&c)
}

fn is_decimal(c: char) -> bool {
    c.is_ascii_digit()
}

fn is_ascii_name_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || c == '$'
}

fn is_other_id_start(c: char) -> bool {
    matches!(c, '\u{1885}' | '\u{1886}' | '\u{2118}' | '\u{212e}' | '\u{309b}' | '\u{309c}')
}

fn is_other_id_continue(c: char) -> bool {
    matches!(c, '\u{00b7}' | '\u{0387}' | '\u{1369}'..='\u{1371}' | '\u{19da}' | '\u{30fb}' | '\u{ff65}')
}

/// `_opens_a_name`.
pub fn opens_a_name(c: char) -> bool {
    if is_ascii_name_start(c) {
        return true;
    }
    if c.is_ascii() || pystr::is_surrogate(c) {
        return false;
    }
    in_table(unitables::ID_START, c as u32) || is_other_id_start(c)
}

/// `_continues_a_name`.
pub fn continues_a_name(c: char) -> bool {
    if is_ascii_name_start(c) || is_decimal(c) {
        return true;
    }
    if c.is_ascii() || pystr::is_surrogate(c) {
        return false;
    }
    in_table(unitables::ID_CONTINUE, c as u32)
        || matches!(c, '\u{200c}' | '\u{200d}')
        || is_other_id_start(c)
        || is_other_id_continue(c)
}

/// `is_identifier_name`: an IdentifierName written without an escape.
pub fn is_identifier_name(text: &str) -> bool {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => opens_a_name(first) && chars.all(continues_a_name),
        None => false,
    }
}

fn begins_unicode_escape(src: &[char], pos: usize) -> bool {
    pos + 1 < src.len() && src[pos] == '\\' && src[pos + 1] == 'u'
}

fn at_identifier_start(src: &[char], pos: usize) -> bool {
    match src.get(pos) {
        Some(&c) => opens_a_name(c) || begins_unicode_escape(src, pos),
        None => false,
    }
}

/// `_EscapeUse`: which literals accept an escape.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EscapeUse {
    Either,
    String,
    Neither,
}

const MAX_CODE_POINT: u64 = 0x10FFFF;

fn escape_map(c: char) -> Option<char> {
    Some(match c {
        'b' => '\u{8}',
        'f' => '\u{c}',
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'v' => '\u{b}',
        '\\' => '\\',
        '\'' => '\'',
        '"' => '"',
        '`' => '`',
        _ => return None,
    })
}

/// `_decode_one_escape`: what the escape whose backslash stands before `pos` denotes, where it
/// ends, and which literals accept it.
pub fn decode_one_escape(src: &[char], pos: usize, length: usize) -> (String, usize, EscapeUse) {
    if pos >= length {
        return (String::new(), pos, EscapeUse::Neither);
    }
    let c = src[pos];
    let mut pos = pos + 1;
    if let Some(mapped) = escape_map(c) {
        return (mapped.to_string(), pos, EscapeUse::Either);
    }
    if is_octal(c) {
        let mut value = c as u32 - '0' as u32;
        let mut remaining = if ('0'..='3').contains(&c) { 2 } else { 1 };
        let mut legacy = c != '0';
        while remaining > 0 && pos < length && is_octal(src[pos]) {
            value = value * 8 + (src[pos] as u32 - '0' as u32);
            pos += 1;
            remaining -= 1;
            legacy = true;
        }
        if !legacy && pos < length && is_decimal(src[pos]) {
            legacy = true;
        }
        let text = pystr::chr(value).unwrap().to_string();
        return (text, pos, if legacy { EscapeUse::String } else { EscapeUse::Either });
    }
    if c == '8' || c == '9' {
        return (c.to_string(), pos, EscapeUse::String);
    }
    if c == 'x' {
        if pos + 2 <= src.len() && is_hex(src[pos]) && is_hex(src[pos + 1]) {
            let value = src[pos].to_digit(16).unwrap() * 16 + src[pos + 1].to_digit(16).unwrap();
            return (pystr::chr(value).unwrap().to_string(), pos + 2, EscapeUse::Either);
        }
        return ("x".into(), pos, EscapeUse::Neither);
    }
    if c == 'u' {
        let Some((value, end)) = scan_unicode_escape(src, pos) else {
            return ("u".into(), pos, EscapeUse::Neither);
        };
        if value > MAX_CODE_POINT {
            return ("u".into(), end, EscapeUse::Neither);
        }
        return (code_units(value as u32), end, EscapeUse::Either);
    }
    if is_line_terminator(c) {
        if c == '\r' && pos < length && src[pos] == '\n' {
            pos += 1;
        }
        return (String::new(), pos, EscapeUse::Either);
    }
    (c.to_string(), pos, EscapeUse::Either)
}

/// `_scan_unicode_escape`: the code point of the escape whose `u` stands just before `pos`, and
/// where it ends. A braced code point is read however large (saturated far past the range).
fn scan_unicode_escape(text: &[char], pos: usize) -> Option<(u64, usize)> {
    if text.get(pos) == Some(&'{') {
        let mut end = pos + 1;
        while end < text.len() && is_hex(text[end]) {
            end += 1;
        }
        if end == pos + 1 || text.get(end) != Some(&'}') {
            return None;
        }
        let mut value: u64 = 0;
        for c in &text[pos + 1..end] {
            value = value.saturating_mul(16).saturating_add(c.to_digit(16).unwrap() as u64);
        }
        return Some((value, end + 1));
    }
    if pos + 4 > text.len() || !text[pos..pos + 4].iter().all(|c| is_hex(*c)) {
        return None;
    }
    let mut value: u64 = 0;
    for c in &text[pos..pos + 4] {
        value = value * 16 + c.to_digit(16).unwrap() as u64;
    }
    Some((value, pos + 4))
}

/// `_read_unicode_escape`.
fn read_unicode_escape(text: &[char], pos: usize) -> Option<(u64, usize)> {
    if text.get(pos) != Some(&'u') {
        return None;
    }
    match scan_unicode_escape(text, pos + 1) {
        Some((value, end)) if value <= MAX_CODE_POINT => Some((value, end)),
        _ => None,
    }
}

pub const HTML_OPEN_COMMENT: &str = "<!--";
pub const HTML_CLOSE_COMMENT: &str = "-->";

/// `JsLexerState`: what a rewind has to put back.
#[derive(Clone, Debug, PartialEq)]
pub struct LexerState {
    pub template_depth: i64,
    pub brace_stack: Vec<i64>,
    pub line_head: bool,
    pub html_comment: Option<usize>,
    pub open_comment: Option<usize>,
}

/// `JsLexer`.
pub struct JsLexer {
    pub source: Vec<char>,
    pub pos: usize,
    /// The offset of the first HTML-like comment delimiter the scan has read.
    pub html_comment: Option<usize>,
    /// The offset of the block comment the file ends inside.
    pub open_comment: Option<usize>,
    template_depth: i64,
    brace_stack: Vec<i64>,
    line_head: bool,
    started: bool,
    finished: bool,
    pending_newline: bool,
}

impl JsLexer {
    pub fn new(source: &str) -> JsLexer {
        JsLexer::from_chars(source.chars().collect())
    }

    pub fn from_chars(source: Vec<char>) -> JsLexer {
        JsLexer {
            source,
            pos: 0,
            html_comment: None,
            open_comment: None,
            template_depth: 0,
            brace_stack: Vec::new(),
            line_head: true,
            started: false,
            finished: false,
            pending_newline: false,
        }
    }

    pub fn capture(&self) -> LexerState {
        LexerState {
            template_depth: self.template_depth,
            brace_stack: self.brace_stack.clone(),
            line_head: self.line_head,
            html_comment: self.html_comment,
            open_comment: self.open_comment,
        }
    }

    pub fn rewind(&mut self, pos: usize, state: &LexerState) {
        self.pos = pos;
        self.template_depth = state.template_depth;
        self.brace_stack = state.brace_stack.clone();
        self.line_head = state.line_head;
        self.html_comment = state.html_comment;
        self.open_comment = state.open_comment;
    }

    /// A fresh `tokenize()` generator.
    pub fn restart(&mut self) {
        self.started = false;
        self.finished = false;
        self.pending_newline = false;
    }

    fn text(&self, start: usize, end: usize) -> String {
        self.source[start..end].iter().collect()
    }

    fn starts_with(&self, pos: usize, text: &str) -> bool {
        let mut k = pos;
        for c in text.chars() {
            if self.source.get(k) != Some(&c) {
                return false;
            }
            k += 1;
        }
        true
    }

    /// `scan_regexp`: a regular expression literal where scanning stands, or `None`.
    pub fn scan_regexp(&mut self) -> Option<Token> {
        let start = self.pos;
        if self.source.get(self.pos) != Some(&'/') {
            return None;
        }
        let (text, terminated) = self.read_regexp()?;
        self.line_head = false;
        Some(Token::with_terminated(Tk::RegExp, text, start, terminated))
    }

    fn skip_whitespace(&mut self) -> bool {
        let start = self.pos;
        while self.pos < self.source.len() && is_whitespace(self.source[self.pos]) {
            self.pos += 1;
        }
        self.pos > start
    }

    fn read_line_comment(&mut self) -> String {
        let start = self.pos;
        let mut end = start;
        while end < self.source.len() && !is_line_terminator(self.source[end]) {
            end += 1;
        }
        self.pos = end;
        self.text(start, end)
    }

    fn read_html_comment(&mut self) -> Token {
        let start = self.pos;
        if self.html_comment.is_none() {
            self.html_comment = Some(start);
        }
        let text = self.read_line_comment();
        Token::new(Tk::Comment, text, start)
    }

    fn read_block_comment(&mut self) -> (String, bool, bool) {
        let start = self.pos;
        let length = self.source.len();
        self.pos += 2;
        let mut has_newline = false;
        while self.pos + 1 < length {
            if self.source[self.pos] == '*' && self.source[self.pos + 1] == '/' {
                self.pos += 2;
                return (self.text(start, self.pos), has_newline, true);
            }
            if is_line_terminator(self.source[self.pos]) {
                has_newline = true;
            }
            self.pos += 1;
        }
        self.pos = length;
        (self.text(start, self.pos), has_newline, false)
    }

    fn read_string_escape(&mut self) {
        self.pos += 1;
        let (_, pos, _) = decode_one_escape(&self.source, self.pos, self.source.len());
        self.pos = pos;
    }

    fn read_string(&mut self, quote: char) -> (String, bool) {
        let start = self.pos;
        let length = self.source.len();
        self.pos += 1;
        while self.pos < length {
            let c = self.source[self.pos];
            if c == '\\' {
                self.read_string_escape();
                continue;
            }
            if c == '\r' || c == '\n' {
                break;
            }
            self.pos += 1;
            if c == quote {
                return (self.text(start, self.pos), true);
            }
        }
        (self.text(start, self.pos), false)
    }

    fn scan_template_content(&mut self, start: usize, close_kind: Tk, interp_kind: Tk, depth_delta: i64) -> Token {
        let length = self.source.len();
        while self.pos < length {
            let c = self.source[self.pos];
            if c == '\\' {
                self.read_string_escape();
                continue;
            }
            if c == '`' {
                self.pos += 1;
                self.template_depth += depth_delta;
                return Token::new(close_kind, self.text(start, self.pos), start);
            }
            if c == '$' && self.pos + 1 < length && self.source[self.pos + 1] == '{' {
                self.pos += 2;
                if depth_delta == 0 {
                    self.template_depth += 1;
                }
                self.brace_stack.push(0);
                return Token::new(interp_kind, self.text(start, self.pos), start);
            }
            self.pos += 1;
        }
        self.template_depth += depth_delta;
        Token::with_terminated(close_kind, self.text(start, self.pos), start, false)
    }

    fn read_template(&mut self) -> Token {
        let start = self.pos;
        self.pos += 1;
        self.scan_template_content(start, Tk::TemplateFull, Tk::TemplateHead, 0)
    }

    fn resume_template(&mut self) -> Token {
        let start = self.pos;
        self.pos += 1;
        self.scan_template_content(start, Tk::TemplateTail, Tk::TemplateMiddle, -1)
    }

    fn read_regexp(&mut self) -> Option<(String, bool)> {
        let start = self.pos;
        let length = self.source.len();
        self.pos += 1;
        if matches!(self.source.get(self.pos), Some('*') | Some('/')) {
            self.pos = start;
            return None;
        }
        let mut in_class = false;
        while self.pos < length {
            let c = self.source[self.pos];
            if c == '\\' && self.pos + 1 < length && !is_line_terminator(self.source[self.pos + 1]) {
                self.pos += 2;
                continue;
            }
            if c == '[' {
                in_class = true;
                self.pos += 1;
                continue;
            }
            if c == ']' && in_class {
                in_class = false;
                self.pos += 1;
                continue;
            }
            if c == '/' && !in_class {
                self.pos += 1;
                while self.pos < length && pystr::is_alpha(self.source[self.pos]) {
                    self.pos += 1;
                }
                return Some((self.text(start, self.pos), true));
            }
            if is_line_terminator(c) {
                self.pos = start;
                return None;
            }
            self.pos += 1;
        }
        if self.pos == start + 1 {
            self.pos = start;
            return None;
        }
        Some((self.text(start, self.pos), false))
    }

    fn read_digits(&mut self, digits: fn(char) -> bool, separators: bool) -> bool {
        let length = self.source.len();
        let start = self.pos;
        while self.pos < length {
            let c = self.source[self.pos];
            let separator = separators && c == '_' && self.pos > start && self.pos + 1 < length && digits(self.source[self.pos + 1]);
            if digits(c) || separator {
                self.pos += 1;
            } else {
                break;
            }
        }
        self.pos > start
    }

    fn numeral(&self, kind: Tk, start: usize) -> Token {
        let terminated = !(self.pos < self.source.len() && {
            let c = self.source[self.pos];
            is_decimal(c) || opens_a_name(c) || c == '\\'
        });
        Token::with_terminated(kind, self.text(start, self.pos), start, terminated)
    }

    fn read_prefixed_int(&mut self, start: usize, digits: fn(char) -> bool) -> Token {
        self.pos += 2;
        if !self.read_digits(digits, true) {
            return Token::with_terminated(Tk::Integer, self.text(start, self.pos), start, false);
        }
        if self.source.get(self.pos) == Some(&'n') {
            self.pos += 1;
            return self.numeral(Tk::BigInt, start);
        }
        self.numeral(Tk::Integer, start)
    }

    fn read_number(&mut self) -> Token {
        let start = self.pos;
        let length = self.source.len();
        if self.source[self.pos] == '0' && self.pos + 1 < length {
            let nc = self.source[self.pos + 1];
            if nc == 'x' || nc == 'X' {
                return self.read_prefixed_int(start, is_hex);
            }
            if nc == 'o' || nc == 'O' {
                return self.read_prefixed_int(start, is_octal);
            }
            if nc == 'b' || nc == 'B' {
                return self.read_prefixed_int(start, |c| c == '0' || c == '1');
            }
            if is_decimal(nc) {
                self.pos += 1;
                self.read_digits(is_decimal, false);
                let legacy_octal = self.source[start..self.pos].iter().all(|c| is_octal(*c));
                if legacy_octal {
                    return self.numeral(Tk::Integer, start);
                }
                return self.read_fraction_and_exponent(start);
            }
        }
        if self.source[self.pos] == '0' {
            self.pos += 1;
        } else {
            self.read_digits(is_decimal, true);
        }
        let has_integer_part = self.pos > start;
        if self.pos < length && self.source[self.pos] == 'n' && has_integer_part {
            self.pos += 1;
            return self.numeral(Tk::BigInt, start);
        }
        self.read_fraction_and_exponent(start)
    }

    fn read_fraction_and_exponent(&mut self, start: usize) -> Token {
        let length = self.source.len();
        let has_integer_part = self.pos > start;
        let mut is_float = false;
        if self.pos < length && self.source[self.pos] == '.' {
            let next = self.pos + 1;
            if next < length && is_decimal(self.source[next]) {
                is_float = true;
                self.pos += 1;
                self.read_digits(is_decimal, true);
            } else if has_integer_part {
                is_float = true;
                self.pos += 1;
            }
        }
        if self.pos < length && (self.source[self.pos] == 'e' || self.source[self.pos] == 'E') {
            let mut exponent = self.pos + 1;
            if exponent < length && (self.source[exponent] == '+' || self.source[exponent] == '-') {
                exponent += 1;
            }
            if exponent < length && is_decimal(self.source[exponent]) {
                is_float = true;
                self.pos = exponent;
                self.read_digits(is_decimal, true);
            }
        }
        self.numeral(if is_float { Tk::Float } else { Tk::Integer }, start)
    }

    fn read_identifier_or_keyword(&mut self) -> Token {
        let start = self.pos;
        let length = self.source.len();
        while self.pos < length {
            let c = self.source[self.pos];
            if continues_a_name(c) {
                self.pos += 1;
            } else if begins_unicode_escape(&self.source, self.pos) {
                self.read_string_escape();
            } else {
                break;
            }
        }
        let word = self.text(start, self.pos);
        match keyword(&word) {
            Some(kind) => Token::new(kind, word, start),
            None => Token::new(Tk::Identifier, word, start),
        }
    }

    fn punctuator_at(&self, width: usize) -> Option<Tk> {
        if self.pos + width > self.source.len() {
            return None;
        }
        let text: String = self.source[self.pos..self.pos + width].iter().collect();
        punctuator(&text)
    }

    /// Every token of the source in order, ending in `EOF`: one step of `tokenize`. `None` once the
    /// generator is exhausted.
    pub fn next_token(&mut self) -> Option<Token> {
        if self.pending_newline {
            self.pending_newline = false;
            self.line_head = true;
            return Some(Token::new(Tk::Newline, "", self.pos));
        }
        if self.finished {
            return None;
        }
        let length = self.source.len();
        if !self.started {
            self.started = true;
            if self.pos == 0 && self.starts_with(0, "#!") {
                let text = self.read_line_comment();
                return Some(Token::new(Tk::Hashbang, text, 0));
            }
        }
        {
            self.skip_whitespace();
            if self.pos >= length {
                self.finished = true;
                return Some(Token::new(Tk::Eof, "", self.pos));
            }
            let start = self.pos;
            let c = self.source[self.pos];
            let c1 = self.source.get(self.pos + 1).copied();

            if c == '\r' && c1 == Some('\n') {
                self.pos += 2;
                self.line_head = true;
                return Some(Token::new(Tk::Newline, "\r\n", start));
            }
            if is_line_terminator(c) {
                self.pos += 1;
                self.line_head = true;
                return Some(Token::new(Tk::Newline, c.to_string(), start));
            }
            if c == '/' && c1 == Some('/') {
                let text = self.read_line_comment();
                return Some(Token::new(Tk::Comment, text, start));
            }
            if c == '<' && c1 == Some('!') && self.starts_with(start, HTML_OPEN_COMMENT) {
                return Some(self.read_html_comment());
            }
            if c == '-' && c1 == Some('-') && self.line_head && self.starts_with(start, HTML_CLOSE_COMMENT) {
                return Some(self.read_html_comment());
            }
            if c == '/' && c1 == Some('*') {
                let (text, has_newline, terminated) = self.read_block_comment();
                if !terminated {
                    self.open_comment = Some(start);
                }
                if has_newline {
                    self.pending_newline = true;
                }
                return Some(Token::with_terminated(Tk::Comment, text, start, terminated));
            }

            self.line_head = false;

            if c == '\'' || c == '"' {
                let (text, terminated) = self.read_string(c);
                let kind = if c == '\'' { Tk::StringSingle } else { Tk::StringDouble };
                return Some(Token::with_terminated(kind, text, start, terminated));
            }
            if c == '`' {
                return Some(self.read_template());
            }
            if c == '}' && self.template_depth > 0 && !self.brace_stack.is_empty() {
                let top = self.brace_stack.last_mut().unwrap();
                if *top == 0 {
                    self.brace_stack.pop();
                    return Some(self.resume_template());
                }
                *top -= 1;
            }
            if is_decimal(c) || (c == '.' && c1.is_some_and(is_decimal)) {
                return Some(self.read_number());
            }
            if at_identifier_start(&self.source, self.pos) {
                return Some(self.read_identifier_or_keyword());
            }
            if c == '#' && at_identifier_start(&self.source, self.pos + 1) {
                self.pos += 1;
                let name = self.read_identifier_or_keyword();
                return Some(Token::new(Tk::PrivateIdentifier, format!("#{}", name.value), start));
            }
            if let Some(kind) = self.punctuator_at(4) {
                self.pos += 4;
                return Some(Token::new(kind, kind.value(), start));
            }
            if let Some(kind) = self.punctuator_at(3) {
                self.pos += 3;
                return Some(Token::new(kind, kind.value(), start));
            }
            if let Some(kind) = self.punctuator_at(2) {
                let fraction = c == '?' && c1 == Some('.') && self.source.get(self.pos + 2).is_some_and(|c| is_decimal(*c));
                if !fraction {
                    self.pos += 2;
                    return Some(Token::new(kind, kind.value(), start));
                }
            }
            if let Some(kind) = self.punctuator_at(1) {
                self.pos += 1;
                if kind == Tk::LBrace {
                    if let Some(top) = self.brace_stack.last_mut() {
                        *top += 1;
                    }
                }
                return Some(Token::new(kind, kind.value(), start));
            }
            self.pos += 1;
            return Some(Token::new(Tk::Error, c.to_string(), start));
        }
    }

    /// The whole token stream (`list(tokenize())`).
    pub fn tokenize(&mut self) -> Vec<Token> {
        let mut out = Vec::new();
        while let Some(token) = self.next_token() {
            out.push(token);
        }
        out
    }
}

/// `_decode_body`: the text a literal body denotes, whether a string may carry it, and whether a
/// template may.
pub fn decode_body(text: &str) -> (String, bool, bool) {
    if !text.contains('\\') {
        return (to_code_units(text), true, true);
    }
    let chars: Vec<char> = text.chars().collect();
    let mut parts = String::new();
    let mut string_valid = true;
    let mut template_valid = true;
    let length = chars.len();
    let mut i = 0;
    while i < length {
        let c = chars[i];
        if c != '\\' || i + 1 >= length {
            parts.push(c);
            i += 1;
            continue;
        }
        let (decoded, next, use_) = decode_one_escape(&chars, i + 1, length);
        i = next;
        string_valid = string_valid && use_ != EscapeUse::Neither;
        template_valid = template_valid && use_ == EscapeUse::Either;
        parts.push_str(&decoded);
    }
    (to_code_units(&parts), string_valid, template_valid)
}

/// `identifier_string_value`: the name `text` spells, or `None` where it spells none.
pub fn identifier_string_value(text: &str) -> Option<String> {
    if !text.contains('\\') {
        let units = to_code_units(text);
        return if units.is_empty() { None } else { Some(units) };
    }
    let chars: Vec<char> = text.chars().collect();
    let mut parts = String::new();
    let mut any = false;
    let length = chars.len();
    let mut i = 0;
    while i < length {
        let mut c = chars[i];
        if c == '\\' {
            let (value, next) = read_unicode_escape(&chars, i + 1)?;
            i = next;
            c = pystr::chr(value as u32)?;
        } else {
            i += 1;
        }
        let ok = if !any { opens_a_name(c) } else { continues_a_name(c) };
        if !ok {
            return None;
        }
        push_code_units(&mut parts, pystr::ord(c));
        any = true;
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts)
    }
}

/// `decode_js_string_body`.
pub fn decode_js_string_body(text: &str) -> Option<String> {
    let (value, string_valid, _) = decode_body(text);
    if string_valid {
        Some(value)
    } else {
        None
    }
}

/// `has_legacy_numeric_escape`.
pub fn has_legacy_numeric_escape(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0;
    while i < n {
        if chars[i] != '\\' {
            i += 1;
            continue;
        }
        if i + 1 >= n {
            return false;
        }
        let next = chars[i + 1];
        if ('1'..='9').contains(&next) {
            return true;
        }
        if next == '0' && i + 2 < n && is_decimal(chars[i + 2]) {
            return true;
        }
        i += 2;
    }
    false
}

/// `decode_js_template_body`.
pub fn decode_js_template_body(text: &str) -> Option<String> {
    let normalized;
    let text = if text.contains('\r') {
        normalized = text.replace("\r\n", "\n").replace('\r', "\n");
        normalized.as_str()
    } else {
        text
    };
    let (decoded, _, template_valid) = decode_body(text);
    if template_valid {
        Some(decoded)
    } else {
        None
    }
}
