//! The AutoIt3 tokens and lexer: a port of `refinery.lib.scripts.au3.token` and
//! `refinery.lib.scripts.au3.lexer`.
//!
//! The lexer works on code points, and the offset of a token is a count of code points, as in
//! the reference.

use crate::scripts::base::pystr;

/// `Au3TokenKind`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Tk {
    Integer,
    Float,
    String,
    Variable,
    Macro,
    Identifier,

    And,
    Or,
    Not,
    If,
    Then,
    Else,
    ElseIf,
    EndIf,
    While,
    Wend,
    Do,
    Until,
    For,
    Next,
    To,
    Step,
    In,
    ExitLoop,
    ContinueLoop,
    Select,
    Case,
    EndSelect,
    Switch,
    EndSwitch,
    ContinueCase,
    Dim,
    ReDim,
    Local,
    Global,
    Const,
    Static,
    Func,
    EndFunc,
    Return,
    Exit,
    ByRef,
    With,
    EndWith,
    True,
    False,
    Default,
    Null,
    Volatile,
    Enum,

    AssignOrEq,
    EqStrict,
    Ne,
    Le,
    Ge,
    PlusAssign,
    MinusAssign,
    MulAssign,
    DivAssign,
    ConcatAssign,
    Plus,
    Minus,
    Star,
    Slash,
    Caret,
    Amp,
    Lt,
    Gt,
    Question,
    Colon,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Dot,

    Directive,
    Comment,
    Newline,
    Error,
    Eof,
}

/// `KEYWORD_SPELLINGS`, in the order of the reference.
pub const KEYWORD_SPELLINGS: &[(Tk, &str)] = &[
    (Tk::And, "And"),
    (Tk::Or, "Or"),
    (Tk::Not, "Not"),
    (Tk::If, "If"),
    (Tk::Then, "Then"),
    (Tk::Else, "Else"),
    (Tk::ElseIf, "ElseIf"),
    (Tk::EndIf, "EndIf"),
    (Tk::While, "While"),
    (Tk::Wend, "Wend"),
    (Tk::Do, "Do"),
    (Tk::Until, "Until"),
    (Tk::For, "For"),
    (Tk::Next, "Next"),
    (Tk::To, "To"),
    (Tk::Step, "Step"),
    (Tk::In, "In"),
    (Tk::ExitLoop, "ExitLoop"),
    (Tk::ContinueLoop, "ContinueLoop"),
    (Tk::Select, "Select"),
    (Tk::Case, "Case"),
    (Tk::EndSelect, "EndSelect"),
    (Tk::Switch, "Switch"),
    (Tk::EndSwitch, "EndSwitch"),
    (Tk::ContinueCase, "ContinueCase"),
    (Tk::Dim, "Dim"),
    (Tk::ReDim, "ReDim"),
    (Tk::Local, "Local"),
    (Tk::Global, "Global"),
    (Tk::Const, "Const"),
    (Tk::Static, "Static"),
    (Tk::Func, "Func"),
    (Tk::EndFunc, "EndFunc"),
    (Tk::Return, "Return"),
    (Tk::Exit, "Exit"),
    (Tk::ByRef, "ByRef"),
    (Tk::With, "With"),
    (Tk::EndWith, "EndWith"),
    (Tk::True, "True"),
    (Tk::False, "False"),
    (Tk::Default, "Default"),
    (Tk::Null, "Null"),
    (Tk::Volatile, "Volatile"),
    (Tk::Enum, "Enum"),
];

impl Tk {
    /// `Au3TokenKind.is_keyword`.
    pub fn is_keyword(self) -> bool {
        self.keyword_spelling().is_some()
    }

    /// `KEYWORD_SPELLINGS.get(kind)`.
    pub fn keyword_spelling(self) -> Option<&'static str> {
        KEYWORD_SPELLINGS.iter().find(|(kind, _)| *kind == self).map(|(_, spelling)| *spelling)
    }

    /// The value of the enumeration member in the reference.
    pub fn value(self) -> &'static str {
        if let Some(spelling) = self.keyword_spelling() {
            // The value of a keyword kind is its lowercase spelling; every spelling is ASCII.
            return match self {
                Tk::And => "and",
                Tk::Or => "or",
                Tk::Not => "not",
                Tk::If => "if",
                Tk::Then => "then",
                Tk::Else => "else",
                Tk::ElseIf => "elseif",
                Tk::EndIf => "endif",
                Tk::While => "while",
                Tk::Wend => "wend",
                Tk::Do => "do",
                Tk::Until => "until",
                Tk::For => "for",
                Tk::Next => "next",
                Tk::To => "to",
                Tk::Step => "step",
                Tk::In => "in",
                Tk::ExitLoop => "exitloop",
                Tk::ContinueLoop => "continueloop",
                Tk::Select => "select",
                Tk::Case => "case",
                Tk::EndSelect => "endselect",
                Tk::Switch => "switch",
                Tk::EndSwitch => "endswitch",
                Tk::ContinueCase => "continuecase",
                Tk::Dim => "dim",
                Tk::ReDim => "redim",
                Tk::Local => "local",
                Tk::Global => "global",
                Tk::Const => "const",
                Tk::Static => "static",
                Tk::Func => "func",
                Tk::EndFunc => "endfunc",
                Tk::Return => "return",
                Tk::Exit => "exit",
                Tk::ByRef => "byref",
                Tk::With => "with",
                Tk::EndWith => "endwith",
                Tk::True => "true",
                Tk::False => "false",
                Tk::Default => "default",
                Tk::Null => "null",
                Tk::Volatile => "volatile",
                Tk::Enum => "enum",
                _ => spelling,
            };
        }
        match self {
            Tk::Integer => "integer",
            Tk::Float => "float",
            Tk::String => "string",
            Tk::Variable => "variable",
            Tk::Macro => "macro",
            Tk::Identifier => "identifier",
            Tk::AssignOrEq => "=",
            Tk::EqStrict => "==",
            Tk::Ne => "<>",
            Tk::Le => "<=",
            Tk::Ge => ">=",
            Tk::PlusAssign => "+=",
            Tk::MinusAssign => "-=",
            Tk::MulAssign => "*=",
            Tk::DivAssign => "/=",
            Tk::ConcatAssign => "&=",
            Tk::Plus => "+",
            Tk::Minus => "-",
            Tk::Star => "*",
            Tk::Slash => "/",
            Tk::Caret => "^",
            Tk::Amp => "&",
            Tk::Lt => "<",
            Tk::Gt => ">",
            Tk::Question => "?",
            Tk::Colon => ":",
            Tk::LParen => "(",
            Tk::RParen => ")",
            Tk::LBracket => "[",
            Tk::RBracket => "]",
            Tk::Comma => ",",
            Tk::Dot => ".",
            Tk::Directive => "directive",
            Tk::Comment => "comment",
            Tk::Newline => "newline",
            Tk::Error => "error",
            _ => "eof",
        }
    }
}

/// `KEYWORDS.get(word.lower())`.
pub fn keyword(word: &str) -> Option<Tk> {
    let lowered = pystr::lower(word);
    KEYWORD_SPELLINGS.iter().find(|(kind, _)| kind.value() == lowered).map(|(kind, _)| *kind)
}

/// `Au3Token`.
#[derive(Clone, Debug)]
pub struct Token {
    pub kind: Tk,
    pub value: String,
    pub offset: usize,
}

/// `LINE_BREAKS`: every character the lexer ends a line on.
pub fn is_line_break(c: char) -> bool {
    matches!(c, '\r' | '\n' | '\u{2028}' | '\u{2029}')
}

fn is_hex(c: char) -> bool {
    c.is_ascii_hexdigit()
}

pub(crate) fn is_ident_start(c: char) -> bool {
    pystr::is_alpha(c) || c == '_' || pystr::ord(c) >= 0x80
}

pub(crate) fn is_ident_part(c: char) -> bool {
    pystr::is_alnum(c) || c == '_' || pystr::ord(c) >= 0x80
}

/// `is_au3_identifier`: whether the text is a shape the lexer reads as exactly one name.
pub fn is_au3_identifier(text: &str) -> bool {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => is_ident_start(first) && chars.all(is_ident_part),
        None => false,
    }
}

/// `ascii_lower`: the lowercase spelling of the text with ASCII letters only.
pub fn ascii_lower(text: &str) -> String {
    text.to_ascii_lowercase()
}

/// `decode_au3_string`: decodes a string literal including its delimiting quotes.
pub fn decode_au3_string(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let quote = chars[0];
    let body: &[char] = if chars.len() > 1 && chars[chars.len() - 1] == quote { &chars[1..chars.len() - 1] } else { &chars[1..] };
    let mut out = String::with_capacity(text.len());
    let mut index = 0;
    while index < body.len() {
        out.push(body[index]);
        if body[index] == quote && index + 1 < body.len() && body[index + 1] == quote {
            index += 2;
        } else {
            index += 1;
        }
    }
    out
}

/// `encode_au3_string` with the quote `"`.
pub fn encode_au3_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        if c == '"' {
            out.push('"');
        }
        out.push(c);
    }
    out.push('"');
    out
}

const BLOCK_COMMENT_START: &[&str] = &["#cs", "#comments-start"];
const BLOCK_COMMENT_END: &[&str] = &["#ce", "#comments-end"];

/// `Au3Lexer`.
pub struct Lexer<'s> {
    src: &'s [char],
    pos: usize,
}

impl<'s> Lexer<'s> {
    pub fn new(src: &'s [char]) -> Lexer<'s> {
        Lexer { src, pos: 0 }
    }

    fn text(&self, start: usize, end: usize) -> String {
        self.src[start..end].iter().collect()
    }

    fn token(&self, kind: Tk, start: usize, end: usize) -> Token {
        Token { kind, value: self.text(start, end), offset: start }
    }

    fn read_line(&mut self, kind: Tk) -> Token {
        let start = self.pos;
        while self.pos < self.src.len() && !is_line_break(self.src[self.pos]) {
            self.pos += 1;
        }
        self.token(kind, start, self.pos)
    }

    /// `_match_word`: the length of the first of the words that starts at the cursor and is no
    /// prefix of a longer identifier.
    fn match_word(&self, words: &[&str]) -> Option<usize> {
        for word in words {
            let length = word.len();
            let end = (self.pos + length).min(self.src.len());
            let slice: String = self.src[self.pos..end].iter().collect();
            if pystr::lower(&slice) == *word {
                match self.src.get(self.pos + length) {
                    Some(after) if is_ident_part(*after) => {}
                    _ => return Some(length),
                }
            }
        }
        None
    }

    fn read_block_comment(&mut self) -> Token {
        let src = self.src;
        let length = src.len();
        let start = self.pos;
        let mut depth: i64 = 0;
        while self.pos < length {
            if let Some(n) = self.match_word(BLOCK_COMMENT_END) {
                self.pos += n;
                depth -= 1;
            } else if let Some(n) = self.match_word(BLOCK_COMMENT_START) {
                self.pos += n;
                depth += 1;
            } else {
                self.pos += 1;
                continue;
            }
            if depth == 0 {
                break;
            }
        }
        let mut end = self.pos;
        if depth != 0 && end > start && is_line_break(src[end - 1]) {
            if end - 1 > start && src[end - 1] == '\n' && src[end - 2] == '\r' {
                end -= 2;
            } else {
                end -= 1;
            }
            self.pos = end;
        }
        self.token(Tk::Comment, start, end)
    }

    fn read_string(&mut self) -> Token {
        let src = self.src;
        let length = src.len();
        let start = self.pos;
        let quote = src[self.pos];
        self.pos += 1;
        while self.pos < length {
            let c = src[self.pos];
            if is_line_break(c) {
                break;
            }
            if c == quote {
                self.pos += 1;
                if self.pos < length && src[self.pos] == quote {
                    self.pos += 1;
                    continue;
                }
                break;
            }
            self.pos += 1;
        }
        self.token(Tk::String, start, self.pos)
    }

    fn read_number(&mut self) -> Token {
        let src = self.src;
        let length = src.len();
        let start = self.pos;
        if src[self.pos] == '0' && matches!(src.get(self.pos + 1), Some('x') | Some('X')) && src.get(self.pos + 2).is_some_and(|c| is_hex(*c)) {
            self.pos += 2;
            while self.pos < length && is_hex(src[self.pos]) {
                self.pos += 1;
            }
            return self.token(Tk::Integer, start, self.pos);
        }
        let mut is_float = false;
        while self.pos < length && pystr::is_digit(src[self.pos]) {
            self.pos += 1;
        }
        if self.pos < length && src[self.pos] == '.' && self.pos + 1 < length && pystr::is_digit(src[self.pos + 1]) {
            is_float = true;
            self.pos += 1;
            while self.pos < length && pystr::is_digit(src[self.pos]) {
                self.pos += 1;
            }
        }
        if self.pos < length && matches!(src[self.pos], 'e' | 'E') {
            let mut peek = self.pos + 1;
            if peek < length && matches!(src[peek], '+' | '-') {
                peek += 1;
            }
            if peek < length && pystr::is_digit(src[peek]) {
                is_float = true;
                self.pos = peek;
                while self.pos < length && pystr::is_digit(src[self.pos]) {
                    self.pos += 1;
                }
            }
        }
        let kind = if is_float { Tk::Float } else { Tk::Integer };
        self.token(kind, start, self.pos)
    }

    fn read_prefixed_name(&mut self, kind: Tk) -> Token {
        let start = self.pos;
        self.pos += 1;
        while self.pos < self.src.len() && is_ident_part(self.src[self.pos]) {
            self.pos += 1;
        }
        self.token(kind, start, self.pos)
    }

    fn read_identifier(&mut self) -> Token {
        let start = self.pos;
        while self.pos < self.src.len() && is_ident_part(self.src[self.pos]) {
            self.pos += 1;
        }
        let word = self.text(start, self.pos);
        let kind = keyword(&word).unwrap_or(Tk::Identifier);
        Token { kind, value: word, offset: start }
    }

    /// `_consume_continuation`: the cursor is on a line-continuation underscore.
    fn consume_continuation(&mut self) {
        let src = self.src;
        let length = src.len();
        while self.pos < length && !is_line_break(src[self.pos]) {
            self.pos += 1;
        }
        while self.pos < length && is_line_break(src[self.pos]) {
            self.pos += 1;
            while self.pos < length && matches!(src[self.pos], ' ' | '\t') {
                self.pos += 1;
            }
            if self.pos < length && !is_line_break(src[self.pos]) {
                return;
            }
        }
    }

    /// `_is_blank_rest_of_line`.
    fn is_blank_rest_of_line(&self) -> bool {
        let src = self.src;
        let length = src.len();
        let mut pos = self.pos + 1;
        while pos < length && matches!(src[pos], ' ' | '\t') {
            pos += 1;
        }
        if pos < length && src[pos] == ';' {
            while pos < length && !is_line_break(src[pos]) {
                pos += 1;
            }
        }
        pos >= length || is_line_break(src[pos])
    }

    fn read_newline(&mut self) -> Token {
        let start = self.pos;
        while self.pos < self.src.len() {
            let c = self.src[self.pos];
            if is_line_break(c) || matches!(c, ' ' | '\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
        Token { kind: Tk::Newline, value: String::new(), offset: start }
    }

    /// `tokenize`: every token of the source, the end of the file last.
    pub fn tokenize(mut self) -> Vec<Token> {
        let src = self.src;
        let length = src.len();
        let mut out = Vec::new();
        loop {
            while self.pos < length && matches!(src[self.pos], ' ' | '\t' | '\x0c' | '\x0b') {
                self.pos += 1;
            }
            if self.pos >= length {
                out.push(Token { kind: Tk::Eof, value: String::new(), offset: self.pos });
                return out;
            }
            let start = self.pos;
            let c = src[self.pos];
            if is_line_break(c) {
                out.push(self.read_newline());
                continue;
            }
            if c == ';' {
                out.push(self.read_line(Tk::Comment));
                continue;
            }
            if c == '#' {
                if self.match_word(BLOCK_COMMENT_START).is_some() {
                    out.push(self.read_block_comment());
                    continue;
                }
                out.push(self.read_line(Tk::Directive));
                continue;
            }
            if c == '"' || c == '\'' {
                out.push(self.read_string());
                continue;
            }
            if c == '$' && self.pos + 1 < length && is_ident_start(src[self.pos + 1]) {
                out.push(self.read_prefixed_name(Tk::Variable));
                continue;
            }
            if c == '@' && self.pos + 1 < length && is_ident_start(src[self.pos + 1]) {
                out.push(self.read_prefixed_name(Tk::Macro));
                continue;
            }
            if pystr::is_digit(c) || c == '.' && self.pos + 1 < length && pystr::is_digit(src[self.pos + 1]) {
                out.push(self.read_number());
                continue;
            }
            if c == '_' && (self.pos + 1 >= length || !is_ident_part(src[self.pos + 1])) {
                if self.is_blank_rest_of_line() {
                    self.consume_continuation();
                    continue;
                }
                self.pos += 1;
                out.push(Token { kind: Tk::Error, value: "_".into(), offset: start });
                continue;
            }
            if is_ident_start(c) {
                out.push(self.read_identifier());
                continue;
            }
            let two = match src.get(self.pos + 1) {
                Some(next) => match (c, *next) {
                    ('=', '=') => Some(Tk::EqStrict),
                    ('<', '>') => Some(Tk::Ne),
                    ('<', '=') => Some(Tk::Le),
                    ('>', '=') => Some(Tk::Ge),
                    ('+', '=') => Some(Tk::PlusAssign),
                    ('-', '=') => Some(Tk::MinusAssign),
                    ('*', '=') => Some(Tk::MulAssign),
                    ('/', '=') => Some(Tk::DivAssign),
                    ('&', '=') => Some(Tk::ConcatAssign),
                    _ => None,
                },
                None => None,
            };
            if let Some(kind) = two {
                self.pos += 2;
                out.push(Token { kind, value: kind.value().into(), offset: start });
                continue;
            }
            let one = match c {
                '=' => Some(Tk::AssignOrEq),
                '+' => Some(Tk::Plus),
                '-' => Some(Tk::Minus),
                '*' => Some(Tk::Star),
                '/' => Some(Tk::Slash),
                '^' => Some(Tk::Caret),
                '&' => Some(Tk::Amp),
                '<' => Some(Tk::Lt),
                '>' => Some(Tk::Gt),
                '?' => Some(Tk::Question),
                ':' => Some(Tk::Colon),
                '(' => Some(Tk::LParen),
                ')' => Some(Tk::RParen),
                '[' => Some(Tk::LBracket),
                ']' => Some(Tk::RBracket),
                ',' => Some(Tk::Comma),
                '.' => Some(Tk::Dot),
                _ => None,
            };
            self.pos += 1;
            match one {
                Some(kind) => out.push(Token { kind, value: kind.value().into(), offset: start }),
                None => out.push(Token { kind: Tk::Error, value: c.to_string(), offset: start }),
            }
        }
    }
}
