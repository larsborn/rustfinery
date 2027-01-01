//! A port of `refinery.lib.scripts.ps1.token`: the token kinds of the PowerShell lexer and the
//! character classes it reads by.
//!
//! The empty string with which the reference stands for the end of the source is `None` here
//! (`forces_new_token`, `forces_new_token_after_number`).

use crate::scripts::base::pystr;

/// `BACKTICK_ESCAPE`, in the order of the dict: the character a backtick before the key stands for.
pub const BACKTICK_ESCAPE: [(char, char); 8] = [
    ('0', '\0'),
    ('a', '\x07'),
    ('b', '\x08'),
    ('f', '\x0C'),
    ('n', '\n'),
    ('r', '\r'),
    ('t', '\t'),
    ('v', '\x0B'),
];

/// `BACKTICK_ESCAPE.get(c)`.
pub fn backtick_escape(c: char) -> Option<char> {
    BACKTICK_ESCAPE.iter().find(|(k, _)| *k == c).map(|(_, v)| *v)
}

/// `BACKTICK_ENCODE`, in the order of the dict: how a character that cannot stand for itself in a
/// double-quoted string is written.
pub const BACKTICK_ENCODE: [(char, &str); 8] = [
    ('\0', "`0"),
    ('\x07', "`a"),
    ('\x08', "`b"),
    ('\x0C', "`f"),
    ('\n', "`n"),
    ('\r', "`r"),
    ('\t', "`t"),
    ('\x0B', "`v"),
];

/// `BACKTICK_ENCODE.get(c)`.
pub fn backtick_encode(c: char) -> Option<&'static str> {
    BACKTICK_ENCODE.iter().find(|(k, _)| *k == c).map(|(_, v)| *v)
}

/// `SINGLE_QUOTES`.
pub const SINGLE_QUOTES: [char; 5] = ['\'', '\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'];
/// `DOUBLE_QUOTES`.
pub const DOUBLE_QUOTES: [char; 4] = ['"', '\u{201C}', '\u{201D}', '\u{201E}'];
/// `DASHES`.
pub const DASHES: [char; 4] = ['-', '\u{2013}', '\u{2014}', '\u{2015}'];

/// `c in DOUBLE_QUOTES`.
pub fn is_double_quote(c: char) -> bool {
    matches!(c, '"' | '\u{201C}' | '\u{201D}' | '\u{201E}')
}

/// `c in SINGLE_QUOTES`.
pub fn is_single_quote(c: char) -> bool {
    matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}')
}

/// `c in DASHES`.
pub fn is_dash(c: char) -> bool {
    matches!(c, '-' | '\u{2013}' | '\u{2014}' | '\u{2015}')
}

/// `unicodedata.category(c) in ('Zl', 'Zp', 'Zs')` (Unicode 15.1, as in the reference
/// interpreter).
pub fn is_separator(c: char) -> bool {
    matches!(
        c,
        ' ' | '\u{00A0}' | '\u{1680}' | '\u{2000}'..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}' | '\u{3000}'
    )
}

/// `is_whitespace`: whether `c` stands between two tokens without being one.
pub fn is_whitespace(c: char) -> bool {
    if (c as u32) < 0x80 {
        return matches!(c, ' ' | '\t' | '\x0B' | '\x0C');
    }
    if (c as u32) <= 0x100 {
        return matches!(c, '\u{00A0}' | '\u{0085}');
    }
    is_separator(c)
}

/// `verbatim_text_end`: where the text the stop-parsing token `--%` hands on ends, read from
/// `start`.
pub fn verbatim_text_end(source: &[char], start: usize) -> usize {
    let mut quoted = false;
    let mut end = start;
    while end < source.len() {
        let c = source[end];
        if c == '\r' || c == '\n' {
            break;
        }
        if is_double_quote(c) {
            quoted = !quoted;
        } else if c == '|' && !quoted {
            break;
        }
        end += 1;
    }
    end
}

/// `forces_new_token`: whether `c` ends the token being read; `None` is the end of the source.
pub fn forces_new_token(c: Option<char>) -> bool {
    match c {
        None => true,
        Some(c) if (c as u32) < 0x80 => matches!(c, ' ' | '\t' | '\n' | '\x0B' | '\x0C' | '\r' | '&' | '(' | ')' | ',' | ';' | '{' | '|' | '}'),
        Some(c) => is_whitespace(c),
    }
}

/// `forces_new_token_after_number`: whether `c` ends a token that began with a digit. The end of
/// the source (`None`) is not among them.
pub fn forces_new_token_after_number(c: Option<char>) -> bool {
    match c {
        None => false,
        Some(c) if (c as u32) < 0x80 => matches!(c, '!' | '#' | '%' | '*' | '+' | '-' | '.' | '/' | '<' | '=' | '>' | ']'),
        Some(c) => is_dash(c),
    }
}

/// `parameter_name`: the name a parameter written as `written` binds, lowercased and without its
/// dash.
pub fn parameter_name(written: &str) -> String {
    pystr::lower(written.trim_start_matches(is_dash))
}

/// `NORMALIZE_QUOTES`: the ASCII quote a typographic quote stands for.
pub fn normalize_quote(c: char) -> char {
    match c {
        '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' => '\'',
        '\u{201C}' | '\u{201D}' | '\u{201E}' => '"',
        other => other,
    }
}

/// `text.translate(NORMALIZE_QUOTES)`.
pub fn normalize_quotes(text: &str) -> String {
    text.chars().map(normalize_quote).collect()
}

/// `is_name_character`: whether 5.1 reads `c` as part of a variable name.
pub fn is_name_character(c: char) -> bool {
    if c == '_' {
        return true;
    }
    (c as u32) < 0x10000 && (pystr::is_alpha(c) || pystr::is_decimal(c))
}

/// `_VARIABLE_PATTERN_CORE` matched at `pos` of `source` (with `re.IGNORECASE`, which changes
/// nothing for this pattern): the position behind the match, or `None`. The pattern is
/// `(?:N+:(?!:))?(?:\{[^}]+\}|N(?:N|\?)*)|[$?^]`, `N` a name character (`is_name_character`).
pub fn match_variable_core(source: &[char], pos: usize) -> Option<usize> {
    let len = source.len();
    let mut q = pos;
    while q < len && is_name_character(source[q]) {
        q += 1;
    }
    // The greedy run of name characters cannot backtrack to another colon: every shorter run is
    // followed by a name character.
    if q > pos && q < len && source[q] == ':' && source.get(q + 1) != Some(&':') {
        if let Some(end) = variable_name_end(source, q + 1) {
            return Some(end);
        }
    }
    if let Some(end) = variable_name_end(source, pos) {
        return Some(end);
    }
    if pos < len && matches!(source[pos], '$' | '?' | '^') {
        return Some(pos + 1);
    }
    None
}

/// `\{[^}]+\}|N(?:N|\?)*` at `pos`.
fn variable_name_end(source: &[char], pos: usize) -> Option<usize> {
    let len = source.len();
    let c = *source.get(pos)?;
    if c == '{' {
        let mut j = pos + 1;
        while j < len && source[j] != '}' {
            j += 1;
        }
        if j > pos + 1 && j < len {
            return Some(j + 1);
        }
        return None;
    }
    if is_name_character(c) {
        let mut q = pos + 1;
        while q < len && (is_name_character(source[q]) || source[q] == '?') {
            q += 1;
        }
        return Some(q);
    }
    None
}

/// `_strip_backtick_noop`: each backtick that has a character behind it removed.
pub fn strip_backtick_noop(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    let mut result = String::with_capacity(name.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '`' && i + 1 < chars.len() {
            result.push(chars[i + 1]);
            i += 2;
            continue;
        }
        result.push(chars[i]);
        i += 1;
    }
    result
}

macro_rules! token_kinds {
    ($($name:ident = $value:literal / $pyname:literal,)*) => {
        /// `Ps1TokenKind`.
        #[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
        pub enum TokenKind {
            $($name,)*
        }

        impl TokenKind {
            pub const ALL: &'static [TokenKind] = &[$(TokenKind::$name,)*];

            /// The value of the enumeration member in the reference.
            pub fn value(self) -> &'static str {
                match self {
                    $(TokenKind::$name => $value,)*
                }
            }

            /// The name of the enumeration member in the reference.
            pub fn name(self) -> &'static str {
                match self {
                    $(TokenKind::$name => $pyname,)*
                }
            }
        }
    };
}

token_kinds! {
    Integer = "integer" / "INTEGER",
    Real = "real" / "REAL",
    StringVerbatim = "sq-string" / "STRING_VERBATIM",
    StringExpand = "dq-string" / "STRING_EXPAND",
    HstringVerbatim = "sq-hstring" / "HSTRING_VERBATIM",
    HstringExpand = "dq-hstring" / "HSTRING_EXPAND",
    Variable = "variable" / "VARIABLE",
    SplatVariable = "splat-variable" / "SPLAT_VARIABLE",
    Label = "label" / "LABEL",
    Plus = "+" / "PLUS",
    Dash = "-" / "DASH",
    Star = "*" / "STAR",
    Slash = "/" / "SLASH",
    Percent = "%" / "PERCENT",
    Dot = "." / "DOT",
    DotDot = ".." / "DOTDOT",
    Comma = "," / "COMMA",
    Semicolon = ";" / "SEMICOLON",
    Increment = "++" / "INCREMENT",
    Decrement = "--" / "DECREMENT",
    Exclaim = "!" / "EXCLAIM",
    DoubleColon = "::" / "DOUBLE_COLON",
    DoubleAmpersand = "&&" / "DOUBLE_AMPERSAND",
    DoublePipe = "||" / "DOUBLE_PIPE",
    Equals = "=" / "EQUALS",
    PlusAssign = "+=" / "PLUS_ASSIGN",
    DashAssign = "-=" / "DASH_ASSIGN",
    StarAssign = "*=" / "STAR_ASSIGN",
    SlashAssign = "/=" / "SLASH_ASSIGN",
    PercentAssign = "%=" / "PERCENT_ASSIGN",
    Operator = "operator" / "OPERATOR",
    Parameter = "parameter" / "PARAMETER",
    GenericToken = "generic-token" / "GENERIC_TOKEN",
    GenericExpand = "generic-expand" / "GENERIC_EXPAND",
    LParen = "(" / "LPAREN",
    RParen = ")" / "RPAREN",
    LBrace = "{" / "LBRACE",
    RBrace = "}" / "RBRACE",
    LBracket = "[" / "LBRACKET",
    RBracket = "]" / "RBRACKET",
    AtLParen = "@(" / "AT_LPAREN",
    AtLBrace = "@{" / "AT_LBRACE",
    DollarLParen = "$(" / "DOLLAR_LPAREN",
    Pipe = "|" / "PIPE",
    Ampersand = "&" / "AMPERSAND",
    Redirection = "redirection" / "REDIRECTION",
    RedirectIn = "<" / "REDIRECT_IN",
    If = "if" / "IF",
    ElseIf = "elseif" / "ELSEIF",
    Else = "else" / "ELSE",
    Switch = "switch" / "SWITCH",
    While = "while" / "WHILE",
    For = "for" / "FOR",
    ForEach = "foreach" / "FOREACH",
    Do = "do" / "DO",
    Until = "until" / "UNTIL",
    Function = "function" / "FUNCTION",
    Filter = "filter" / "FILTER",
    Return = "return" / "RETURN",
    Break = "break" / "BREAK",
    Continue = "continue" / "CONTINUE",
    Throw = "throw" / "THROW",
    Exit = "exit" / "EXIT",
    Try = "try" / "TRY",
    Catch = "catch" / "CATCH",
    Finally = "finally" / "FINALLY",
    Trap = "trap" / "TRAP",
    Data = "data" / "DATA",
    Begin = "begin" / "BEGIN",
    Process = "process" / "PROCESS",
    End = "end" / "END",
    Param = "param" / "PARAM",
    In = "in" / "IN",
    Class = "class" / "CLASS",
    Using = "using" / "USING",
    Enum = "enum" / "ENUM",
    DynamicParam = "dynamicparam" / "DYNAMICPARAM",
    Newline = "newline" / "NEWLINE",
    Eof = "eof" / "EOF",
}

/// `_KEYWORDS`, in the order of the dict.
pub const KEYWORDS: [(&str, TokenKind); 30] = [
    ("if", TokenKind::If),
    ("elseif", TokenKind::ElseIf),
    ("else", TokenKind::Else),
    ("switch", TokenKind::Switch),
    ("while", TokenKind::While),
    ("for", TokenKind::For),
    ("foreach", TokenKind::ForEach),
    ("do", TokenKind::Do),
    ("until", TokenKind::Until),
    ("function", TokenKind::Function),
    ("filter", TokenKind::Filter),
    ("return", TokenKind::Return),
    ("break", TokenKind::Break),
    ("continue", TokenKind::Continue),
    ("throw", TokenKind::Throw),
    ("exit", TokenKind::Exit),
    ("try", TokenKind::Try),
    ("catch", TokenKind::Catch),
    ("finally", TokenKind::Finally),
    ("trap", TokenKind::Trap),
    ("data", TokenKind::Data),
    ("begin", TokenKind::Begin),
    ("process", TokenKind::Process),
    ("end", TokenKind::End),
    ("param", TokenKind::Param),
    ("in", TokenKind::In),
    ("class", TokenKind::Class),
    ("using", TokenKind::Using),
    ("enum", TokenKind::Enum),
    ("dynamicparam", TokenKind::DynamicParam),
];

/// `_KEYWORDS.get(word)`: `word` is expected in lowercase already.
pub fn keyword(word: &str) -> Option<TokenKind> {
    KEYWORDS.iter().find(|(k, _)| *k == word).map(|(_, v)| *v)
}

/// `KEYWORD_SPELLING.get(word)`.
pub fn keyword_spelling(word: &str) -> Option<&'static str> {
    match word {
        "param" => Some("Param"),
        _ => None,
    }
}

impl TokenKind {
    /// `Ps1TokenKind.is_keyword`.
    pub fn is_keyword(self) -> bool {
        KEYWORDS.iter().any(|(_, k)| *k == self)
    }

    /// `Ps1TokenKind.is_assignment`.
    pub fn is_assignment(self) -> bool {
        matches!(
            self,
            TokenKind::Equals
                | TokenKind::PlusAssign
                | TokenKind::DashAssign
                | TokenKind::StarAssign
                | TokenKind::SlashAssign
                | TokenKind::PercentAssign
        )
    }

    /// `Ps1TokenKind.mode_invariant`.
    pub fn mode_invariant(self) -> bool {
        matches!(
            self,
            TokenKind::Ampersand
                | TokenKind::AtLBrace
                | TokenKind::AtLParen
                | TokenKind::Comma
                | TokenKind::DollarLParen
                | TokenKind::Eof
                | TokenKind::HstringVerbatim
                | TokenKind::LBrace
                | TokenKind::LParen
                | TokenKind::Newline
                | TokenKind::Pipe
                | TokenKind::RBrace
                | TokenKind::RBracket
                | TokenKind::RParen
                | TokenKind::Semicolon
                | TokenKind::StringExpand
                | TokenKind::StringVerbatim
        )
    }
}

/// `Ps1Token`. The offset counts code points.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub value: String,
    pub offset: usize,
}

impl Token {
    pub fn new(kind: TokenKind, value: impl Into<String>, offset: usize) -> Token {
        Token { kind, value: value.into(), offset }
    }
}
