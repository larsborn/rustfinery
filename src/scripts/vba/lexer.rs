//! The VBA lexer: a port of `refinery.lib.scripts.vba.token` and `refinery.lib.scripts.vba.lexer`.
//!
//! The source is a sequence of code points and offsets count code points, as in the reference:
//! the parser reads the source at offsets it computes from tokens.

use crate::scripts::base::pystr;

macro_rules! token_kinds {
    ($( $variant:ident = $text:literal ),* $(,)?) => {
        /// `VbaTokenKind`.
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
        pub enum Tk {
            $( $variant ),*
        }

        impl Tk {
            /// The value of the member in the reference.
            pub fn value(self) -> &'static str {
                match self {
                    $( Tk::$variant => $text ),*
                }
            }

            fn all() -> &'static [Tk] {
                &[ $( Tk::$variant ),* ]
            }
        }
    };
}

token_kinds! {
    Integer = "integer",
    Float = "float",
    String = "string",
    DateLiteral = "date",
    BooleanTrue = "true",
    BooleanFalse = "false",
    Identifier = "identifier",
    Sub = "sub",
    Function = "function",
    End = "end",
    If = "if",
    Then = "then",
    Else = "else",
    ElseIf = "elseif",
    For = "for",
    To = "to",
    Step = "step",
    Next = "next",
    Do = "do",
    Loop = "loop",
    While = "while",
    Wend = "wend",
    Until = "until",
    Select = "select",
    Case = "case",
    With = "with",
    Set = "set",
    Let = "let",
    Dim = "dim",
    Redim = "redim",
    Public = "public",
    Private = "private",
    Static = "static",
    Const = "const",
    As = "as",
    New = "new",
    ByVal = "byval",
    ByRef = "byref",
    Optional = "optional",
    ParamArray = "paramarray",
    Call = "call",
    Goto = "goto",
    Gosub = "gosub",
    Return = "return",
    Exit = "exit",
    On = "on",
    Error = "error",
    Resume = "resume",
    Option = "option",
    Declare = "declare",
    Type = "type",
    Enum = "enum",
    Class = "class",
    Module = "module",
    Property = "property",
    Get = "get",
    Nothing = "nothing",
    Null = "null",
    Empty = "empty",
    Me = "me",
    And = "and",
    Or = "or",
    Not = "not",
    Xor = "xor",
    Eqv = "eqv",
    Imp = "imp",
    Mod = "mod",
    Like = "like",
    Is = "is",
    Each = "each",
    In = "in",
    Preserve = "preserve",
    Explicit = "explicit",
    Compare = "compare",
    Base = "base",
    Erase = "erase",
    Stop = "stop",
    Debug = "debug",
    Print = "print",
    Event = "event",
    RaiseEvent = "raiseevent",
    Implements = "implements",
    Lib = "lib",
    Alias = "alias",
    WithEvents = "withevents",
    TypeOf = "typeof",
    Plus = "+",
    Minus = "-",
    Star = "*",
    Slash = "/",
    Backslash = "\\",
    Caret = "^",
    Ampersand = "&",
    Eq = "=",
    Neq = "<>",
    Assign = ":=",
    Lt = "<",
    Gt = ">",
    Lte = "<=",
    Gte = ">=",
    Dot = ".",
    Bang = "!",
    LParen = "(",
    RParen = ")",
    Comma = ",",
    Semicolon = ";",
    Colon = ":",
    Newline = "newline",
    Comment = "comment",
    Eof = "eof",
}

impl Tk {
    /// `VbaTokenKind.is_keyword`: the kinds whose value is a word, but for the kinds of
    /// literals, identifiers and layout.
    pub fn is_keyword(self) -> bool {
        !matches!(
            self,
            Tk::Integer | Tk::Float | Tk::String | Tk::DateLiteral | Tk::Identifier | Tk::Newline | Tk::Comment | Tk::Eof
        ) && self.value().bytes().all(|b| b.is_ascii_alphabetic())
    }

    pub fn is_end_of_statement(self) -> bool {
        matches!(self, Tk::Newline | Tk::Colon | Tk::Eof)
    }

    /// The keyword a lowercased word names (`_KEYWORDS`).
    pub fn keyword(word: &str) -> Option<Tk> {
        Tk::all().iter().copied().find(|kind| kind.is_keyword() && kind.value() == word)
    }
}

/// `VbaToken`.
#[derive(Clone, Debug)]
pub struct Token {
    pub kind: Tk,
    pub value: String,
    pub offset: usize,
}

const TYPE_SUFFIXES: &str = "%&!#@$";
const TYPE_SUFFIXES_NO_DOLLAR: &str = "%&!#@";
const AMPERSAND_STOP_CHARS: &str = " \t\r\n)],;:\x00(.!";

/// `VbaLexer`.
pub struct Lexer<'a> {
    src: &'a [char],
    pos: usize,
}

impl<'a> Lexer<'a> {
    pub fn new(src: &'a [char]) -> Lexer<'a> {
        Lexer { src, pos: 0 }
    }

    fn text(&self, start: usize, end: usize) -> String {
        self.src[start..end].iter().collect()
    }

    fn skip_whitespace(&mut self) {
        while self.pos < self.src.len() && matches!(self.src[self.pos], ' ' | '\t') {
            self.pos += 1;
        }
    }

    fn read_delimited(&mut self, terminator: char, allow_doubling: bool) -> String {
        let start = self.pos;
        let src = self.src;
        let length = src.len();
        self.pos += 1;
        while self.pos < length {
            let stop = (self.pos..length).find(|k| src[*k] == terminator || src[*k] == '\r' || src[*k] == '\n').unwrap_or(length);
            if stop >= length {
                self.pos = length;
                break;
            }
            if src[stop] == terminator {
                self.pos = stop + 1;
                if allow_doubling && self.pos < length && src[self.pos] == terminator {
                    self.pos += 1;
                    continue;
                }
                return self.text(start, self.pos);
            }
            self.pos = stop;
            return self.text(start, self.pos);
        }
        self.text(start, self.pos)
    }

    fn read_number(&mut self) -> Token {
        let start = self.pos;
        let src = self.src;
        let length = src.len();
        if src[self.pos] == '&' && self.pos + 1 < length {
            let digits = match pystr::lower(&src[self.pos + 1].to_string()).as_str() {
                "h" => "0123456789abcdefABCDEF",
                "o" => "01234567",
                _ => "",
            };
            if !digits.is_empty() {
                self.pos += 2;
                while self.pos < length && digits.contains(src[self.pos]) {
                    self.pos += 1;
                }
                if self.pos < length && matches!(src[self.pos], '&' | '%') {
                    self.pos += 1;
                }
                return Token { kind: Tk::Integer, value: self.text(start, self.pos), offset: start };
            }
        }
        while self.pos < length && pystr::is_digit(src[self.pos]) {
            self.pos += 1;
        }
        let mut is_float = false;
        if self.pos < length && src[self.pos] == '.' {
            let next = self.pos + 1;
            if next < length && pystr::is_digit(src[next]) {
                is_float = true;
                self.pos += 1;
                while self.pos < length && pystr::is_digit(src[self.pos]) {
                    self.pos += 1;
                }
            }
        }
        if self.pos < length && matches!(src[self.pos], 'e' | 'E' | 'd' | 'D') {
            is_float = true;
            self.pos += 1;
            if self.pos < length && matches!(src[self.pos], '+' | '-') {
                self.pos += 1;
            }
            while self.pos < length && pystr::is_digit(src[self.pos]) {
                self.pos += 1;
            }
        }
        if self.pos < length && TYPE_SUFFIXES_NO_DOLLAR.contains(src[self.pos]) {
            self.pos += 1;
        }
        let kind = if is_float { Tk::Float } else { Tk::Integer };
        Token { kind, value: self.text(start, self.pos), offset: start }
    }

    fn read_identifier_or_keyword(&mut self) -> Token {
        let start = self.pos;
        let src = self.src;
        let length = src.len();
        while self.pos < length {
            let c = src[self.pos];
            if pystr::is_alnum(c) || c == '_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let mut word = self.text(start, self.pos);
        let mut suffix = None;
        if self.pos < length && TYPE_SUFFIXES.contains(src[self.pos]) {
            let candidate = src[self.pos];
            let mut consume = true;
            if candidate == '&' && !(self.pos + 1 >= length || AMPERSAND_STOP_CHARS.contains(src[self.pos + 1])) {
                consume = false;
            } else if candidate == '!' && self.pos + 1 < length && (pystr::is_alpha(src[self.pos + 1]) || matches!(src[self.pos + 1], '_' | '[')) {
                consume = false;
            }
            if consume {
                suffix = Some(candidate);
                self.pos += 1;
            }
        }
        if suffix.is_none() {
            if let Some(kind) = Tk::keyword(&pystr::lower(&word)) {
                return Token { kind, value: word, offset: start };
            }
        }
        word.extend(suffix);
        Token { kind: Tk::Identifier, value: word, offset: start }
    }

    fn read_comment(&mut self) -> String {
        let start = self.pos;
        while self.pos < self.src.len() && !matches!(self.src[self.pos], '\r' | '\n') {
            self.pos += 1;
        }
        self.text(start, self.pos)
    }

    /// `VbaLexer.tokenize`, without the comments, which the parser skips. The reference yields
    /// the tokens one by one while the parser asks for them; nothing the parser does changes
    /// what the lexer reads, so all of them are read here.
    pub fn tokenize(mut self) -> Vec<Token> {
        let src = self.src;
        let length = src.len();
        let mut tokens = Vec::new();
        let mut last_was_newline = true;
        loop {
            self.skip_whitespace();
            if self.pos >= length {
                tokens.push(Token { kind: Tk::Eof, value: String::new(), offset: self.pos });
                return tokens;
            }
            let start = self.pos;
            let c = src[self.pos];
            if c == '_' {
                let mut p = self.pos + 1;
                while p < length && matches!(src[p], ' ' | '\t') {
                    p += 1;
                }
                if p >= length || matches!(src[p], '\r' | '\n') {
                    self.pos = p;
                    if self.pos < length && src[self.pos] == '\r' {
                        self.pos += 1;
                    }
                    if self.pos < length && src[self.pos] == '\n' {
                        self.pos += 1;
                    }
                    continue;
                }
            }
            if c == '\r' || c == '\n' {
                if c == '\r' && self.pos + 1 < length && src[self.pos + 1] == '\n' {
                    self.pos += 2;
                } else {
                    self.pos += 1;
                }
                if !last_was_newline {
                    tokens.push(Token { kind: Tk::Newline, value: "\n".into(), offset: start });
                    last_was_newline = true;
                }
                continue;
            }
            if c == '\'' {
                self.read_comment();
                continue;
            }
            if c == '"' {
                let text = self.read_delimited('"', true);
                last_was_newline = false;
                tokens.push(Token { kind: Tk::String, value: text, offset: start });
                continue;
            }
            if c == '#' {
                if last_was_newline && self.pos + 1 < length && pystr::is_alpha(src[self.pos + 1]) {
                    let mut peek = self.pos + 1;
                    while peek < length && pystr::is_alpha(src[peek]) {
                        peek += 1;
                    }
                    let word = pystr::lower(&self.text(self.pos + 1, peek));
                    if matches!(word.as_str(), "if" | "elseif" | "else" | "end" | "endif" | "const") {
                        while self.pos < length && !matches!(src[self.pos], '\r' | '\n') {
                            self.pos += 1;
                        }
                        continue;
                    }
                }
                if self.pos + 1 < length && !pystr::is_space(src[self.pos + 1]) {
                    let text = self.read_delimited('#', false);
                    last_was_newline = false;
                    tokens.push(Token { kind: Tk::DateLiteral, value: text, offset: start });
                    continue;
                }
                self.pos += 1;
                last_was_newline = false;
                tokens.push(Token { kind: Tk::Identifier, value: "#".into(), offset: start });
                continue;
            }
            if c == '&' && self.pos + 1 < length && matches!(pystr::lower(&src[self.pos + 1].to_string()).as_str(), "h" | "o") {
                let token = self.read_number();
                last_was_newline = false;
                tokens.push(token);
                continue;
            }
            if pystr::is_digit(c) || (c == '.' && self.pos + 1 < length && pystr::is_digit(src[self.pos + 1])) {
                let token = self.read_number();
                last_was_newline = false;
                tokens.push(token);
                continue;
            }
            if pystr::is_alpha(c) || c == '_' {
                let token = self.read_identifier_or_keyword();
                if pystr::lower(&token.value) == "rem" {
                    self.read_comment();
                    continue;
                }
                last_was_newline = false;
                tokens.push(token);
                continue;
            }
            if c == '[' {
                let text = self.read_delimited(']', false);
                last_was_newline = false;
                tokens.push(Token { kind: Tk::Identifier, value: text, offset: start });
                continue;
            }
            let two = if self.pos + 1 < length {
                match (c, src[self.pos + 1]) {
                    ('<', '>') => Some(Tk::Neq),
                    ('<', '=') => Some(Tk::Lte),
                    ('>', '=') => Some(Tk::Gte),
                    (':', '=') => Some(Tk::Assign),
                    _ => None,
                }
            } else {
                None
            };
            if let Some(kind) = two {
                self.pos += 2;
                last_was_newline = false;
                tokens.push(Token { kind, value: kind.value().into(), offset: start });
                continue;
            }
            let one = match c {
                '+' => Some(Tk::Plus),
                '-' => Some(Tk::Minus),
                '*' => Some(Tk::Star),
                '/' => Some(Tk::Slash),
                '\\' => Some(Tk::Backslash),
                '^' => Some(Tk::Caret),
                '&' => Some(Tk::Ampersand),
                '=' => Some(Tk::Eq),
                '<' => Some(Tk::Lt),
                '>' => Some(Tk::Gt),
                '.' => Some(Tk::Dot),
                '!' => Some(Tk::Bang),
                '(' => Some(Tk::LParen),
                ')' => Some(Tk::RParen),
                ',' => Some(Tk::Comma),
                ';' => Some(Tk::Semicolon),
                ':' => Some(Tk::Colon),
                _ => None,
            };
            self.pos += 1;
            last_was_newline = false;
            match one {
                Some(kind) => tokens.push(Token { kind, value: c.to_string(), offset: start }),
                None => tokens.push(Token { kind: Tk::Identifier, value: c.to_string(), offset: start }),
            }
        }
    }
}
