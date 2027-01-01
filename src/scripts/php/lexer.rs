//! The PHP lexer: a port of `refinery.lib.scripts.php.lexer`.
//!
//! The lexer works on code points with offsets in code points, like the reference. The cursor
//! may run past the end of the source (an escape at the very end skips two characters); every
//! read is clamped like a slice of the reference, and the offset of the end token is the
//! cursor as it stands.

use super::token::{cast_keyword, keyword, Tk, Token};
use crate::scripts::base::pystr;

/// `PhpLexerMode`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    InlineHtml,
    Scripting,
}

fn is_hex(c: char) -> bool {
    c.is_ascii_hexdigit()
}

/// `_is_ident_start`.
pub fn is_ident_start(c: char) -> bool {
    pystr::is_alpha(c) || c == '_' || pystr::ord(c) >= 0x80
}

/// `_is_ident_part`.
pub fn is_ident_part(c: char) -> bool {
    pystr::is_alnum(c) || c == '_' || pystr::ord(c) >= 0x80
}

fn three_char_op(text: &str) -> Option<Tk> {
    Some(match text {
        "===" => Tk::IsIdentical,
        "!==" => Tk::IsNotIdentical,
        "<=>" => Tk::Spaceship,
        "**=" => Tk::PowEqual,
        "<<=" => Tk::SlEqual,
        ">>=" => Tk::SrEqual,
        "??=" => Tk::CoalesceEqual,
        "?->" => Tk::NullsafeOperator,
        "..." => Tk::Ellipsis,
        _ => return None,
    })
}

fn two_char_op(text: &str) -> Option<Tk> {
    Some(match text {
        "**" => Tk::Pow,
        "++" => Tk::Inc,
        "--" => Tk::Dec,
        "->" => Tk::ObjectOperator,
        "=>" => Tk::DoubleArrow,
        "::" => Tk::DoubleColon,
        "==" => Tk::IsEqual,
        "!=" => Tk::IsNotEqual,
        "<>" => Tk::IsNotEqual,
        "<=" => Tk::IsSmallerOrEqual,
        ">=" => Tk::IsGreaterOrEqual,
        "+=" => Tk::PlusEqual,
        "-=" => Tk::MinusEqual,
        "*=" => Tk::MulEqual,
        "/=" => Tk::DivEqual,
        "%=" => Tk::ModEqual,
        ".=" => Tk::ConcatEqual,
        "&=" => Tk::AndEqual,
        "|=" => Tk::OrEqual,
        "^=" => Tk::XorEqual,
        "&&" => Tk::BooleanAnd,
        "||" => Tk::BooleanOr,
        "??" => Tk::Coalesce,
        "<<" => Tk::Sl,
        ">>" => Tk::Sr,
        _ => return None,
    })
}

fn one_char_op(c: char) -> Option<Tk> {
    Some(match c {
        '+' => Tk::Plus,
        '-' => Tk::Minus,
        '*' => Tk::Star,
        '/' => Tk::Slash,
        '%' => Tk::Percent,
        '.' => Tk::Dot,
        '=' => Tk::Equals,
        '<' => Tk::Lt,
        '>' => Tk::Gt,
        '&' => Tk::Amp,
        '|' => Tk::Pipe,
        '^' => Tk::Caret,
        '~' => Tk::Tilde,
        '!' => Tk::Bang,
        '@' => Tk::At,
        '?' => Tk::Question,
        ':' => Tk::Colon,
        '(' => Tk::LParen,
        ')' => Tk::RParen,
        '{' => Tk::LBrace,
        '}' => Tk::RBrace,
        '[' => Tk::LBracket,
        ']' => Tk::RBracket,
        ';' => Tk::Semicolon,
        ',' => Tk::Comma,
        '$' => Tk::Dollar,
        '\\' => Tk::NsSeparator,
        _ => return None,
    })
}

/// `PhpLexer`.
pub struct Lexer<'a> {
    src: &'a [char],
    pub pos: usize,
    pub mode: Mode,
}

impl<'a> Lexer<'a> {
    pub fn new(src: &'a [char]) -> Lexer<'a> {
        Lexer { src, pos: 0, mode: Mode::InlineHtml }
    }

    /// `src[a:b]`.
    fn slice(&self, a: usize, b: usize) -> String {
        let b = b.min(self.src.len());
        if a >= b {
            return String::new();
        }
        self.src[a..b].iter().collect()
    }

    /// `src[i:i + 1]`, which is empty behind the end.
    fn at(&self, i: usize) -> Option<char> {
        self.src.get(i).copied()
    }

    fn starts(&self, at: usize, text: &str) -> bool {
        let mut i = at;
        for c in text.chars() {
            if self.at(i) != Some(c) {
                return false;
            }
            i += 1;
        }
        true
    }

    fn token(&self, kind: Tk, start: usize) -> Token {
        Token::new(kind, &self.slice(start, self.pos), start)
    }

    fn at_end(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn read_inline_html(&mut self) -> Token {
        let length = self.src.len();
        let start = self.pos;
        while self.pos < length {
            if self.src[self.pos] == '<' && self.at(self.pos + 1) == Some('?') {
                break;
            }
            self.pos += 1;
        }
        self.token(Tk::InlineHtml, start)
    }

    fn read_open_tag(&mut self) -> Token {
        let start = self.pos;
        if self.starts(self.pos, "<?=") {
            self.pos += 3;
            return Token::new(Tk::OpenTagEcho, "<?=", start);
        }
        if pystr::lower(&self.slice(self.pos, self.pos + 5)) == "<?php" {
            let after = self.at(self.pos + 5);
            if after.is_none_or(pystr::is_space) {
                self.pos += 5;
                return self.token(Tk::OpenTag, start);
            }
        }
        self.pos += 2;
        Token::new(Tk::OpenTag, "<?", start)
    }

    fn read_line_comment(&mut self) -> Token {
        let length = self.src.len();
        let start = self.pos;
        while self.pos < length && !matches!(self.src[self.pos], '\r' | '\n') {
            if self.src[self.pos] == '?' && self.at(self.pos + 1) == Some('>') {
                break;
            }
            self.pos += 1;
        }
        self.token(Tk::Comment, start)
    }

    fn read_block_comment(&mut self) -> Token {
        let length = self.src.len();
        let start = self.pos;
        let mut kind = Tk::Comment;
        if self.starts(self.pos, "/**") && self.at(self.pos + 3) != Some('/') {
            kind = Tk::DocComment;
        }
        self.pos += 2;
        while self.pos + 1 < length {
            if self.src[self.pos] == '*' && self.src[self.pos + 1] == '/' {
                self.pos += 2;
                return self.token(kind, start);
            }
            self.pos += 1;
        }
        self.pos = length;
        self.token(kind, start)
    }

    /// Advances the cursor over a balanced `{ ... }` interpolation region inside a
    /// double-quoted string or heredoc body.
    fn skip_string_interpolation(&mut self) {
        let length = self.src.len();
        let mut depth: i64 = 0;
        while self.pos < length {
            let c = self.src[self.pos];
            if c == '\\' {
                self.pos += 2;
                continue;
            }
            if c == '\'' || c == '"' {
                self.skip_nested_string(c);
                continue;
            }
            if c == '{' {
                depth += 1;
            } else if c == '}' {
                depth -= 1;
                self.pos += 1;
                if depth == 0 {
                    return;
                }
                continue;
            }
            self.pos += 1;
        }
    }

    fn skip_nested_string(&mut self, quote: char) {
        let length = self.src.len();
        self.pos += 1;
        while self.pos < length {
            let c = self.src[self.pos];
            if c == '\\' {
                self.pos += 2;
                continue;
            }
            self.pos += 1;
            if c == quote {
                return;
            }
        }
    }

    fn read_single_quoted(&mut self) -> Token {
        let length = self.src.len();
        let start = self.pos;
        self.pos += 1;
        while self.pos < length {
            let c = self.src[self.pos];
            if c == '\\' {
                self.pos += 2;
                continue;
            }
            self.pos += 1;
            if c == '\'' {
                break;
            }
        }
        self.token(Tk::StringSingle, start)
    }

    fn read_interpolated(&mut self, quote: char, kind: Tk) -> Token {
        let length = self.src.len();
        let start = self.pos;
        self.pos += 1;
        while self.pos < length {
            let c = self.src[self.pos];
            if c == '\\' {
                self.pos += 2;
                continue;
            }
            if c == quote {
                self.pos += 1;
                break;
            }
            if c == '{' && self.at(self.pos + 1) == Some('$') {
                self.skip_string_interpolation();
                continue;
            }
            if c == '$' && self.at(self.pos + 1) == Some('{') {
                self.pos += 1;
                self.skip_string_interpolation();
                continue;
            }
            self.pos += 1;
        }
        self.token(kind, start)
    }

    fn read_heredoc(&mut self) -> Token {
        let length = self.src.len();
        let start = self.pos;
        self.pos += 3;
        while self.pos < length && matches!(self.src[self.pos], ' ' | '\t') {
            self.pos += 1;
        }
        let mut nowdoc = false;
        let mut quoted = false;
        if self.pos < length && matches!(self.src[self.pos], '\'' | '"') {
            quoted = true;
            nowdoc = self.src[self.pos] == '\'';
            self.pos += 1;
        }
        let label_start = self.pos;
        while self.pos < length && is_ident_part(self.src[self.pos]) {
            self.pos += 1;
        }
        let label: Vec<char> = self.src[label_start.min(length)..self.pos.min(length)].to_vec();
        if quoted {
            self.pos += 1;
        }
        while self.pos < length && !matches!(self.src[self.pos], '\r' | '\n') {
            self.pos += 1;
        }
        let kind = if nowdoc { Tk::Nowdoc } else { Tk::Heredoc };
        if label.is_empty() {
            return self.token(Tk::Error, start);
        }
        while self.pos < length {
            let line_start = self.pos;
            while self.pos < length && matches!(self.src[self.pos], '\r' | '\n') {
                self.pos += 1;
            }
            let content_start = self.pos;
            while self.pos < length && matches!(self.src[self.pos], ' ' | '\t') {
                self.pos += 1;
            }
            if self.pos + label.len() <= length && self.src[self.pos..self.pos + label.len()] == label[..] {
                let after_start = self.pos + label.len();
                let after = self.at(after_start);
                if !after.is_some_and(is_ident_part) {
                    self.pos = after_start;
                    return self.token(kind, start);
                }
            }
            self.pos = content_start;
            if self.pos == line_start {
                self.pos += 1;
            }
            while self.pos < length && !matches!(self.src[self.pos], '\r' | '\n') {
                if !nowdoc && self.src[self.pos] == '\\' && !matches!(self.at(self.pos + 1), None | Some('\r') | Some('\n')) {
                    self.pos += 2;
                    continue;
                }
                self.pos += 1;
            }
        }
        self.token(kind, start)
    }

    fn digit_or_underscore(&self) -> bool {
        self.at(self.pos).is_some_and(|c| pystr::is_digit(c) || c == '_')
    }

    fn read_number(&mut self) -> Token {
        let length = self.src.len();
        let start = self.pos;
        if self.src[self.pos] == '0' && self.pos + 1 < length {
            let nc = self.src[self.pos + 1];
            if nc == 'x' || nc == 'X' {
                self.pos += 2;
                return self.read_prefixed_int("0123456789abcdefABCDEF_", start);
            }
            if nc == 'o' || nc == 'O' {
                self.pos += 2;
                return self.read_prefixed_int("01234567_", start);
            }
            if nc == 'b' || nc == 'B' {
                self.pos += 2;
                return self.read_prefixed_int("01_", start);
            }
        }
        while self.digit_or_underscore() {
            self.pos += 1;
        }
        let mut is_float = false;
        if self.at(self.pos) == Some('.') && self.at(self.pos + 1) != Some('.') {
            is_float = true;
            self.pos += 1;
            while self.digit_or_underscore() {
                self.pos += 1;
            }
        }
        if matches!(self.at(self.pos), Some('e') | Some('E')) {
            let mut peek = self.pos + 1;
            if matches!(self.at(peek), Some('+') | Some('-')) {
                peek += 1;
            }
            if self.at(peek).is_some_and(pystr::is_digit) {
                is_float = true;
                self.pos = peek;
                while self.digit_or_underscore() {
                    self.pos += 1;
                }
            }
        }
        self.token(if is_float { Tk::Float } else { Tk::Integer }, start)
    }

    fn read_prefixed_int(&mut self, valid_digits: &str, start: usize) -> Token {
        let length = self.src.len();
        if self.pos >= length || !valid_digits.contains(self.src[self.pos]) || self.src[self.pos] == '_' {
            return self.token(Tk::Error, start);
        }
        while self.pos < length && valid_digits.contains(self.src[self.pos]) {
            self.pos += 1;
        }
        if self.src[self.pos - 1] == '_' {
            return self.token(Tk::Error, start);
        }
        self.token(Tk::Integer, start)
    }

    fn read_variable(&mut self) -> Token {
        let length = self.src.len();
        let start = self.pos;
        self.pos += 1;
        while self.pos < length && is_ident_part(self.src[self.pos]) {
            self.pos += 1;
        }
        self.token(Tk::Variable, start)
    }

    fn read_identifier(&mut self) -> Token {
        let length = self.src.len();
        let start = self.pos;
        while self.pos < length && is_ident_part(self.src[self.pos]) {
            self.pos += 1;
        }
        let word = self.slice(start, self.pos);
        match keyword(&pystr::lower(&word)) {
            Some(kind) => Token::new(kind, &word, start),
            None => Token::new(Tk::Identifier, &word, start),
        }
    }

    fn try_read_cast(&mut self) -> Option<Token> {
        let length = self.src.len();
        let start = self.pos;
        let mut pos = self.pos + 1;
        while pos < length && matches!(self.src[pos], ' ' | '\t') {
            pos += 1;
        }
        let word_start = pos;
        while pos < length && pystr::is_alpha(self.src[pos]) {
            pos += 1;
        }
        let word = self.slice(word_start, pos);
        if word.is_empty() {
            return None;
        }
        while pos < length && matches!(self.src[pos], ' ' | '\t') {
            pos += 1;
        }
        if pos >= length || self.src[pos] != ')' {
            return None;
        }
        let kind = cast_keyword(&pystr::lower(&word))?;
        self.pos = pos + 1;
        Some(self.token(kind, start))
    }

    /// `tokenize`: all tokens up to and including the end token.
    pub fn tokenize(&mut self) -> Vec<Token> {
        let length = self.src.len();
        let mut out = Vec::new();
        loop {
            if self.mode == Mode::InlineHtml {
                if self.at_end() {
                    out.push(Token::new(Tk::Eof, "", self.pos));
                    return out;
                }
                if self.src[self.pos] == '<' && self.at(self.pos + 1) == Some('?') {
                    let tok = self.read_open_tag();
                    self.mode = Mode::Scripting;
                    out.push(tok);
                    continue;
                }
                let html = self.read_inline_html();
                if !html.value.is_empty() {
                    out.push(html);
                }
                continue;
            }

            while self.pos < length && matches!(self.src[self.pos], ' ' | '\t' | '\r' | '\n' | '\x0c' | '\x0b') {
                self.pos += 1;
            }
            if self.at_end() {
                out.push(Token::new(Tk::Eof, "", self.pos));
                return out;
            }

            let start = self.pos;
            let c = self.src[self.pos];
            let n = self.at(self.pos + 1);

            if c == '?' && n == Some('>') {
                self.pos += 2;
                if self.at(self.pos) == Some('\n') {
                    self.pos += 1;
                } else if self.starts(self.pos, "\r\n") {
                    self.pos += 2;
                }
                self.mode = Mode::InlineHtml;
                out.push(Token::new(Tk::CloseTag, "?>", start));
                continue;
            }

            if (c == '/' && n == Some('/')) || (c == '#' && n != Some('[')) {
                out.push(self.read_line_comment());
                continue;
            }
            if c == '/' && n == Some('*') {
                out.push(self.read_block_comment());
                continue;
            }
            if c == '#' && n == Some('[') {
                self.pos += 2;
                out.push(Token::new(Tk::Attribute, "#[", start));
                continue;
            }

            if c == '\'' {
                out.push(self.read_single_quoted());
                continue;
            }
            if c == '"' {
                out.push(self.read_interpolated('"', Tk::StringDouble));
                continue;
            }
            if c == '`' {
                out.push(self.read_interpolated('`', Tk::ShellExec));
                continue;
            }
            if self.starts(self.pos, "<<<") {
                out.push(self.read_heredoc());
                continue;
            }

            if c == '$' && n.is_some_and(is_ident_start) {
                out.push(self.read_variable());
                continue;
            }

            if pystr::is_digit(c) || (c == '.' && n.is_some_and(pystr::is_digit)) {
                out.push(self.read_number());
                continue;
            }

            if is_ident_start(c) {
                out.push(self.read_identifier());
                continue;
            }

            if c == '(' {
                if let Some(cast) = self.try_read_cast() {
                    out.push(cast);
                    continue;
                }
            }

            let c3 = self.slice(self.pos, self.pos + 3);
            if let Some(kind) = three_char_op(&c3) {
                self.pos += 3;
                out.push(Token::new(kind, &c3, start));
                continue;
            }
            let c2 = self.slice(self.pos, self.pos + 2);
            if let Some(kind) = two_char_op(&c2) {
                self.pos += 2;
                out.push(Token::new(kind, &c2, start));
                continue;
            }
            if let Some(kind) = one_char_op(c) {
                self.pos += 1;
                out.push(Token::new(kind, &c.to_string(), start));
                continue;
            }

            self.pos += 1;
            out.push(Token::new(Tk::Error, &c.to_string(), start));
        }
    }
}

/// `decode_php_single_quoted`: only `\'` and `\\` are escape sequences.
pub fn decode_php_single_quoted(text: &str) -> String {
    if !text.contains('\\') {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut parts = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() && matches!(chars[i + 1], '\\' | '\'') {
            parts.push(chars[i + 1]);
            i += 2;
            continue;
        }
        parts.push(c);
        i += 1;
    }
    parts
}

/// `decode_php_double_quoted`: the escape sequences of a double-quoted string body;
/// interpolation is not resolved.
pub fn decode_php_double_quoted(text: &str) -> String {
    if !text.contains('\\') {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let length = chars.len();
    let mut parts = String::with_capacity(text.len());
    let push_code = |parts: &mut String, code: u32| {
        // A code point below 0x110000 always has a character in the string model.
        if let Some(c) = pystr::chr(code) {
            parts.push(c);
        }
    };
    let mut i = 0;
    while i < length {
        let c = chars[i];
        if c != '\\' || i + 1 >= length {
            parts.push(c);
            i += 1;
            continue;
        }
        let n = chars[i + 1];
        let mapped = match n {
            'n' => Some('\n'),
            'r' => Some('\r'),
            't' => Some('\t'),
            'v' => Some('\x0b'),
            'f' => Some('\x0c'),
            'e' => Some('\x1b'),
            '\\' => Some('\\'),
            '$' => Some('$'),
            '"' => Some('"'),
            _ => None,
        };
        if let Some(mapped) = mapped {
            parts.push(mapped);
            i += 2;
            continue;
        }
        if n == 'x' && i + 2 < length && is_hex(chars[i + 2]) {
            let mut j = i + 2;
            let mut code = 0u32;
            while j < length && j < i + 4 && is_hex(chars[j]) {
                code = code * 16 + chars[j].to_digit(16).unwrap_or(0);
                j += 1;
            }
            push_code(&mut parts, code);
            i = j;
            continue;
        }
        if n == 'u' && chars.get(i + 2) == Some(&'{') {
            if let Some(end) = (i + 3..length).find(|k| chars[*k] == '}') {
                if end > i + 3 && chars[i + 3..end].iter().all(|h| is_hex(*h)) {
                    // More than six significant digits are above 0x10FFFF in any case.
                    let mut code: u64 = 0;
                    for h in &chars[i + 3..end] {
                        code = (code * 16 + u64::from(h.to_digit(16).unwrap_or(0))).min(0x1000_0000);
                    }
                    if code <= 0x10FFFF {
                        push_code(&mut parts, code as u32);
                        i = end + 1;
                        continue;
                    }
                    parts.extend(&chars[i..=end]);
                    i = end + 1;
                    continue;
                }
            }
        }
        if ('0'..='7').contains(&n) {
            let mut j = i + 1;
            let mut code = 0u32;
            while j < length && j < i + 4 && ('0'..='7').contains(&chars[j]) {
                code = code * 8 + chars[j].to_digit(8).unwrap_or(0);
                j += 1;
            }
            push_code(&mut parts, code & 0xFF);
            i = j;
            continue;
        }
        parts.push(c);
        i += 1;
    }
    parts
}
