//! The tokens of the JavaScript lexer: a port of `refinery.lib.scripts.js.token`.

/// The ECMA-262 WhiteSpace production (`WHITESPACE`).
pub const WHITESPACE: &str = "\u{0009}\u{000b}\u{000c}\u{0020}\u{00a0}\u{1680}\u{2000}\u{2001}\u{2002}\u{2003}\u{2004}\u{2005}\u{2006}\u{2007}\u{2008}\u{2009}\u{200a}\u{202f}\u{205f}\u{3000}\u{feff}";

/// The WHATWG definition of ASCII whitespace (`ASCII_WHITESPACE`).
pub const ASCII_WHITESPACE: &str = "\u{0009}\u{000a}\u{000c}\u{000d}\u{0020}";

/// The ECMA-262 LineTerminator production (`LINE_TERMINATORS`).
pub const LINE_TERMINATORS: &str = "\u{000a}\u{000d}\u{2028}\u{2029}";

/// Whether `c` is one of [`WHITESPACE`].
pub fn is_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{0009}'
            | '\u{000b}'
            | '\u{000c}'
            | '\u{0020}'
            | '\u{00a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
            | '\u{feff}'
    )
}

/// Whether `c` is one of [`LINE_TERMINATORS`].
pub fn is_line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

macro_rules! token_kinds {
    ($( $variant:ident = $name:literal $value:literal ),* $(,)?) => {
        /// `JsTokenKind`.
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
        pub enum Tk {
            $( $variant ),*
        }

        impl Tk {
            /// Every kind, in the order of the enumeration.
            pub const ALL: &'static [Tk] = &[$( Tk::$variant ),*];

            /// The value of the member (`kind.value`).
            pub fn value(self) -> &'static str {
                match self {
                    $( Tk::$variant => $value ),*
                }
            }

            /// The name of the member (`kind.name`).
            pub fn name(self) -> &'static str {
                match self {
                    $( Tk::$variant => $name ),*
                }
            }
        }
    };
}

token_kinds! {
    Integer = "INTEGER" "integer",
    Float = "FLOAT" "float",
    BigInt = "BIGINT" "bigint",
    StringSingle = "STRING_SINGLE" "sq-string",
    StringDouble = "STRING_DOUBLE" "dq-string",
    TemplateFull = "TEMPLATE_FULL" "template-full",
    TemplateHead = "TEMPLATE_HEAD" "template-head",
    TemplateMiddle = "TEMPLATE_MIDDLE" "template-middle",
    TemplateTail = "TEMPLATE_TAIL" "template-tail",
    RegExp = "REGEXP" "regexp",
    Identifier = "IDENTIFIER" "identifier",
    PrivateIdentifier = "PRIVATE_IDENTIFIER" "private-identifier",
    Var = "VAR" "var",
    Let = "LET" "let",
    Const = "CONST" "const",
    Function = "FUNCTION" "function",
    Class = "CLASS" "class",
    If = "IF" "if",
    Else = "ELSE" "else",
    For = "FOR" "for",
    While = "WHILE" "while",
    Do = "DO" "do",
    Switch = "SWITCH" "switch",
    Case = "CASE" "case",
    Default = "DEFAULT" "default",
    Break = "BREAK" "break",
    Continue = "CONTINUE" "continue",
    Return = "RETURN" "return",
    Throw = "THROW" "throw",
    Try = "TRY" "try",
    Catch = "CATCH" "catch",
    Finally = "FINALLY" "finally",
    New = "NEW" "new",
    Delete = "DELETE" "delete",
    Typeof = "TYPEOF" "typeof",
    Void = "VOID" "void",
    Instanceof = "INSTANCEOF" "instanceof",
    In = "IN" "in",
    Of = "OF" "of",
    Import = "IMPORT" "import",
    Export = "EXPORT" "export",
    From = "FROM" "from",
    As = "AS" "as",
    Yield = "YIELD" "yield",
    Await = "AWAIT" "await",
    Async = "ASYNC" "async",
    Extends = "EXTENDS" "extends",
    Super = "SUPER" "super",
    This = "THIS" "this",
    Null = "NULL" "null",
    True = "TRUE" "true",
    False = "FALSE" "false",
    Debugger = "DEBUGGER" "debugger",
    With = "WITH" "with",
    Plus = "PLUS" "+",
    Minus = "MINUS" "-",
    Star = "STAR" "*",
    Slash = "SLASH" "/",
    Percent = "PERCENT" "%",
    Star2 = "STAR2" "**",
    Equals = "EQUALS" "=",
    PlusAssign = "PLUS_ASSIGN" "+=",
    MinusAssign = "MINUS_ASSIGN" "-=",
    StarAssign = "STAR_ASSIGN" "*=",
    SlashAssign = "SLASH_ASSIGN" "/=",
    PercentAssign = "PERCENT_ASSIGN" "%=",
    Star2Assign = "STAR2_ASSIGN" "**=",
    AmpAssign = "AMP_ASSIGN" "&=",
    PipeAssign = "PIPE_ASSIGN" "|=",
    CaretAssign = "CARET_ASSIGN" "^=",
    Lt2Assign = "LT2_ASSIGN" "<<=",
    Gt2Assign = "GT2_ASSIGN" ">>=",
    Gt3Assign = "GT3_ASSIGN" ">>>=",
    AndAssign = "AND_ASSIGN" "&&=",
    OrAssign = "OR_ASSIGN" "||=",
    NullishAssign = "NULLISH_ASSIGN" "??=",
    Eq2 = "EQ2" "==",
    Eq3 = "EQ3" "===",
    BangEq = "BANG_EQ" "!=",
    BangEq2 = "BANG_EQ2" "!==",
    Lt = "LT" "<",
    Gt = "GT" ">",
    LtEq = "LT_EQ" "<=",
    GtEq = "GT_EQ" ">=",
    And = "AND" "&&",
    Or = "OR" "||",
    Qq = "QQ" "??",
    Bang = "BANG" "!",
    Amp = "AMP" "&",
    Pipe = "PIPE" "|",
    Caret = "CARET" "^",
    Tilde = "TILDE" "~",
    Lt2 = "LT2" "<<",
    Gt2 = "GT2" ">>",
    Gt3 = "GT3" ">>>",
    Inc = "INC" "++",
    Dec = "DEC" "--",
    Dot = "DOT" ".",
    Ellipsis = "ELLIPSIS" "...",
    QuestionDot = "QUESTION_DOT" "?.",
    Arrow = "ARROW" "=>",
    Question = "QUESTION" "?",
    Colon = "COLON" ":",
    LParen = "LPAREN" "(",
    RParen = "RPAREN" ")",
    LBrace = "LBRACE" "{",
    RBrace = "RBRACE" "}",
    LBracket = "LBRACKET" "[",
    RBracket = "RBRACKET" "]",
    Semicolon = "SEMICOLON" ";",
    Comma = "COMMA" ",",
    At = "AT" "@",
    Newline = "NEWLINE" "newline",
    Comment = "COMMENT" "comment",
    Hashbang = "HASHBANG" "hashbang",
    Error = "ERROR" "error",
    Eof = "EOF" "eof",
}

impl Tk {
    /// `is_keyword`: one of the kinds in [`KEYWORDS`].
    pub fn is_keyword(self) -> bool {
        (Tk::Var as usize..=Tk::With as usize).contains(&(self as usize))
    }

    /// `is_assignment`.
    pub fn is_assignment(self) -> bool {
        (Tk::Equals as usize..=Tk::NullishAssign as usize).contains(&(self as usize))
    }

    /// `is_string`: a single or double quoted string.
    pub fn is_string(self) -> bool {
        matches!(self, Tk::StringSingle | Tk::StringDouble)
    }

    /// Whether the kind is a punctuator: spelled without an ASCII letter (`PUNCTUATORS`).
    pub fn is_punctuator(self) -> bool {
        (Tk::Plus as usize..=Tk::At as usize).contains(&(self as usize))
    }
}

/// `KEYWORDS`: the kind of a word that the scan gives a kind of its own.
pub fn keyword(word: &str) -> Option<Tk> {
    Some(match word {
        "var" => Tk::Var,
        "let" => Tk::Let,
        "const" => Tk::Const,
        "function" => Tk::Function,
        "class" => Tk::Class,
        "if" => Tk::If,
        "else" => Tk::Else,
        "for" => Tk::For,
        "while" => Tk::While,
        "do" => Tk::Do,
        "switch" => Tk::Switch,
        "case" => Tk::Case,
        "default" => Tk::Default,
        "break" => Tk::Break,
        "continue" => Tk::Continue,
        "return" => Tk::Return,
        "throw" => Tk::Throw,
        "try" => Tk::Try,
        "catch" => Tk::Catch,
        "finally" => Tk::Finally,
        "new" => Tk::New,
        "delete" => Tk::Delete,
        "typeof" => Tk::Typeof,
        "void" => Tk::Void,
        "instanceof" => Tk::Instanceof,
        "in" => Tk::In,
        "of" => Tk::Of,
        "import" => Tk::Import,
        "export" => Tk::Export,
        "from" => Tk::From,
        "as" => Tk::As,
        "yield" => Tk::Yield,
        "await" => Tk::Await,
        "async" => Tk::Async,
        "extends" => Tk::Extends,
        "super" => Tk::Super,
        "this" => Tk::This,
        "null" => Tk::Null,
        "true" => Tk::True,
        "false" => Tk::False,
        "debugger" => Tk::Debugger,
        "with" => Tk::With,
        _ => return None,
    })
}

/// `KEYWORDS`: whether the word has a kind of its own.
pub fn is_keyword_word(word: &str) -> bool {
    keyword(word).is_some()
}

/// `FUTURE_RESERVED`.
pub const FUTURE_RESERVED: &[&str] = &["enum", "implements", "interface", "package", "private", "protected", "public", "static"];

/// `RESERVED_WORD_NAMES`: the words no name may be.
pub fn is_reserved_word_name(name: &str) -> bool {
    if name == "enum" {
        return true;
    }
    match keyword(name) {
        Some(_) => !matches!(name, "let" | "of" | "from" | "as" | "async" | "await" | "yield"),
        None => false,
    }
}

/// `TERMINAL_IDENTIFIERS`.
pub const TERMINAL_IDENTIFIERS: &[&str] = &["get", "set", "static", "target", "meta", "assert"];

/// `SPELLING_REFUSED_NAMES`.
pub const SPELLING_REFUSED_NAMES: &[&str] = &["eval", "arguments"];

/// `spells_only_a_name`: whether `name` written as itself is read as that name and nothing else.
pub fn spells_only_a_name(name: &str) -> bool {
    !is_keyword_word(name) && !TERMINAL_IDENTIFIERS.contains(&name) && !SPELLING_REFUSED_NAMES.contains(&name)
}

/// `PUNCTUATORS`: the punctuator spelled `text`.
pub fn punctuator(text: &str) -> Option<Tk> {
    Some(match text {
        "+" => Tk::Plus,
        "-" => Tk::Minus,
        "*" => Tk::Star,
        "/" => Tk::Slash,
        "%" => Tk::Percent,
        "**" => Tk::Star2,
        "=" => Tk::Equals,
        "+=" => Tk::PlusAssign,
        "-=" => Tk::MinusAssign,
        "*=" => Tk::StarAssign,
        "/=" => Tk::SlashAssign,
        "%=" => Tk::PercentAssign,
        "**=" => Tk::Star2Assign,
        "&=" => Tk::AmpAssign,
        "|=" => Tk::PipeAssign,
        "^=" => Tk::CaretAssign,
        "<<=" => Tk::Lt2Assign,
        ">>=" => Tk::Gt2Assign,
        ">>>=" => Tk::Gt3Assign,
        "&&=" => Tk::AndAssign,
        "||=" => Tk::OrAssign,
        "??=" => Tk::NullishAssign,
        "==" => Tk::Eq2,
        "===" => Tk::Eq3,
        "!=" => Tk::BangEq,
        "!==" => Tk::BangEq2,
        "<" => Tk::Lt,
        ">" => Tk::Gt,
        "<=" => Tk::LtEq,
        ">=" => Tk::GtEq,
        "&&" => Tk::And,
        "||" => Tk::Or,
        "??" => Tk::Qq,
        "!" => Tk::Bang,
        "&" => Tk::Amp,
        "|" => Tk::Pipe,
        "^" => Tk::Caret,
        "~" => Tk::Tilde,
        "<<" => Tk::Lt2,
        ">>" => Tk::Gt2,
        ">>>" => Tk::Gt3,
        "++" => Tk::Inc,
        "--" => Tk::Dec,
        "." => Tk::Dot,
        "..." => Tk::Ellipsis,
        "?." => Tk::QuestionDot,
        "=>" => Tk::Arrow,
        "?" => Tk::Question,
        ":" => Tk::Colon,
        "(" => Tk::LParen,
        ")" => Tk::RParen,
        "{" => Tk::LBrace,
        "}" => Tk::RBrace,
        "[" => Tk::LBracket,
        "]" => Tk::RBracket,
        ";" => Tk::Semicolon,
        "," => Tk::Comma,
        "@" => Tk::At,
        _ => return None,
    })
}

/// `JsToken`: one token; `value` is the text the source spelled it with, `offset` counts code
/// points.
#[derive(Clone, Debug, PartialEq)]
pub struct Token {
    pub kind: Tk,
    pub value: String,
    pub offset: usize,
    pub terminated: bool,
}

impl Token {
    pub fn new(kind: Tk, value: impl Into<String>, offset: usize) -> Token {
        Token { kind, value: value.into(), offset, terminated: true }
    }

    pub fn with_terminated(kind: Tk, value: impl Into<String>, offset: usize, terminated: bool) -> Token {
        Token { kind, value: value.into(), offset, terminated }
    }

    /// The length of the value in code points.
    pub fn len(&self) -> usize {
        self.value.chars().count()
    }

    pub fn is_empty(&self) -> bool {
        self.value.is_empty()
    }
}
