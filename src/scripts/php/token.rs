//! PHP tokens: a port of `refinery.lib.scripts.php.token`.

use std::rc::Rc;

macro_rules! token_kinds {
    ($( $variant:ident = $name:literal, $value:literal; )*) => {
        /// `PhpTokenKind`.
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
        pub enum Tk {
            $( $variant ),*
        }

        impl Tk {
            /// The name of the enumeration member in the reference (`OPEN_TAG`).
            pub fn name(self) -> &'static str {
                match self {
                    $( Tk::$variant => $name ),*
                }
            }

            /// The value of the enumeration member in the reference.
            pub fn value(self) -> &'static str {
                match self {
                    $( Tk::$variant => $value ),*
                }
            }
        }
    };
}

token_kinds! {
    InlineHtml = "INLINE_HTML", "inline-html";
    OpenTag = "OPEN_TAG", "open-tag";
    OpenTagEcho = "OPEN_TAG_ECHO", "open-tag-echo";
    CloseTag = "CLOSE_TAG", "close-tag";

    Integer = "INTEGER", "integer";
    Float = "FLOAT", "float";
    StringSingle = "STRING_SINGLE", "sq-string";
    StringDouble = "STRING_DOUBLE", "dq-string";
    ShellExec = "SHELL_EXEC", "backtick-string";
    Heredoc = "HEREDOC", "heredoc";
    Nowdoc = "NOWDOC", "nowdoc";

    Variable = "VARIABLE", "variable";
    Identifier = "IDENTIFIER", "identifier";

    Include = "INCLUDE", "include";
    IncludeOnce = "INCLUDE_ONCE", "include_once";
    Require = "REQUIRE", "require";
    RequireOnce = "REQUIRE_ONCE", "require_once";
    Eval = "EVAL", "eval";
    Print = "PRINT", "print";
    Echo = "ECHO", "echo";
    Exit = "EXIT", "exit";

    LogicalOr = "LOGICAL_OR", "or";
    LogicalXor = "LOGICAL_XOR", "xor";
    LogicalAnd = "LOGICAL_AND", "and";
    Instanceof = "INSTANCEOF", "instanceof";
    New = "NEW", "new";
    Clone = "CLONE", "clone";
    Yield = "YIELD", "yield";

    If = "IF", "if";
    Elseif = "ELSEIF", "elseif";
    Else = "ELSE", "else";
    Endif = "ENDIF", "endif";
    Do = "DO", "do";
    While = "WHILE", "while";
    Endwhile = "ENDWHILE", "endwhile";
    For = "FOR", "for";
    Endfor = "ENDFOR", "endfor";
    Foreach = "FOREACH", "foreach";
    Endforeach = "ENDFOREACH", "endforeach";
    Switch = "SWITCH", "switch";
    Endswitch = "ENDSWITCH", "endswitch";
    Case = "CASE", "case";
    Default = "DEFAULT", "default";
    Match = "MATCH", "match";
    Break = "BREAK", "break";
    Continue = "CONTINUE", "continue";
    Goto = "GOTO", "goto";
    Return = "RETURN", "return";
    Throw = "THROW", "throw";
    Try = "TRY", "try";
    Catch = "CATCH", "catch";
    Finally = "FINALLY", "finally";
    Declare = "DECLARE", "declare";
    Enddeclare = "ENDDECLARE", "enddeclare";
    As = "AS", "as";

    Function = "FUNCTION", "function";
    Fn = "FN", "fn";
    Const = "CONST", "const";
    Use = "USE", "use";
    Insteadof = "INSTEADOF", "insteadof";
    Global = "GLOBAL", "global";
    Static = "STATIC", "static";
    Abstract = "ABSTRACT", "abstract";
    Final = "FINAL", "final";
    Private = "PRIVATE", "private";
    Protected = "PROTECTED", "protected";
    Public = "PUBLIC", "public";
    Readonly = "READONLY", "readonly";
    Var = "VAR", "var";
    Unset = "UNSET", "unset";
    Isset = "ISSET", "isset";
    Empty = "EMPTY", "empty";
    HaltCompiler = "HALT_COMPILER", "__halt_compiler";
    List = "LIST", "list";
    Array = "ARRAY", "array";
    Callable = "CALLABLE", "callable";

    Class = "CLASS", "class";
    Trait = "TRAIT", "trait";
    Interface = "INTERFACE", "interface";
    Enum = "ENUM", "enum";
    Extends = "EXTENDS", "extends";
    Implements = "IMPLEMENTS", "implements";
    Namespace = "NAMESPACE", "namespace";

    Line = "LINE", "__LINE__";
    File = "FILE", "__FILE__";
    Dir = "DIR", "__DIR__";
    ClassC = "CLASS_C", "__CLASS__";
    TraitC = "TRAIT_C", "__TRAIT__";
    MethodC = "METHOD_C", "__METHOD__";
    FuncC = "FUNC_C", "__FUNCTION__";
    NsC = "NS_C", "__NAMESPACE__";

    Plus = "PLUS", "+";
    Minus = "MINUS", "-";
    Star = "STAR", "*";
    Slash = "SLASH", "/";
    Percent = "PERCENT", "%";
    Pow = "POW", "**";
    Dot = "DOT", ".";
    Equals = "EQUALS", "=";
    PlusEqual = "PLUS_EQUAL", "+=";
    MinusEqual = "MINUS_EQUAL", "-=";
    MulEqual = "MUL_EQUAL", "*=";
    DivEqual = "DIV_EQUAL", "/=";
    ModEqual = "MOD_EQUAL", "%=";
    PowEqual = "POW_EQUAL", "**=";
    ConcatEqual = "CONCAT_EQUAL", ".=";
    AndEqual = "AND_EQUAL", "&=";
    OrEqual = "OR_EQUAL", "|=";
    XorEqual = "XOR_EQUAL", "^=";
    SlEqual = "SL_EQUAL", "<<=";
    SrEqual = "SR_EQUAL", ">>=";
    CoalesceEqual = "COALESCE_EQUAL", "??=";
    BooleanOr = "BOOLEAN_OR", "||";
    BooleanAnd = "BOOLEAN_AND", "&&";
    IsEqual = "IS_EQUAL", "==";
    IsNotEqual = "IS_NOT_EQUAL", "!=";
    IsIdentical = "IS_IDENTICAL", "===";
    IsNotIdentical = "IS_NOT_IDENTICAL", "!==";
    Lt = "LT", "<";
    Gt = "GT", ">";
    IsSmallerOrEqual = "IS_SMALLER_OR_EQUAL", "<=";
    IsGreaterOrEqual = "IS_GREATER_OR_EQUAL", ">=";
    Spaceship = "SPACESHIP", "<=>";
    Sl = "SL", "<<";
    Sr = "SR", ">>";
    Coalesce = "COALESCE", "??";
    Amp = "AMP", "&";
    Pipe = "PIPE", "|";
    Caret = "CARET", "^";
    Tilde = "TILDE", "~";
    Bang = "BANG", "!";
    Inc = "INC", "++";
    Dec = "DEC", "--";
    At = "AT", "@";
    Question = "QUESTION", "?";
    Colon = "COLON", ":";
    DoubleArrow = "DOUBLE_ARROW", "=>";
    ObjectOperator = "OBJECT_OPERATOR", "->";
    NullsafeOperator = "NULLSAFE_OPERATOR", "?->";
    DoubleColon = "DOUBLE_COLON", "::";
    NsSeparator = "NS_SEPARATOR", "\\";
    Ellipsis = "ELLIPSIS", "...";
    Attribute = "ATTRIBUTE", "#[";

    IntCast = "INT_CAST", "(int)";
    FloatCast = "FLOAT_CAST", "(float)";
    StringCast = "STRING_CAST", "(string)";
    ArrayCast = "ARRAY_CAST", "(array)";
    ObjectCast = "OBJECT_CAST", "(object)";
    BoolCast = "BOOL_CAST", "(bool)";
    UnsetCast = "UNSET_CAST", "(unset)";

    LParen = "LPAREN", "(";
    RParen = "RPAREN", ")";
    LBrace = "LBRACE", "{";
    RBrace = "RBRACE", "}";
    LBracket = "LBRACKET", "[";
    RBracket = "RBRACKET", "]";
    Semicolon = "SEMICOLON", ";";
    Comma = "COMMA", ",";
    Dollar = "DOLLAR", "$";

    Comment = "COMMENT", "comment";
    DocComment = "DOC_COMMENT", "doc-comment";
    Newline = "NEWLINE", "newline";
    Error = "ERROR", "error";
    Eof = "EOF", "eof";
}

/// The members of `KEYWORDS`, in the order of the reference.
const KEYWORD_KINDS: &[Tk] = &[
    Tk::Include,
    Tk::IncludeOnce,
    Tk::Require,
    Tk::RequireOnce,
    Tk::Eval,
    Tk::Print,
    Tk::Echo,
    Tk::Exit,
    Tk::LogicalOr,
    Tk::LogicalXor,
    Tk::LogicalAnd,
    Tk::Instanceof,
    Tk::New,
    Tk::Clone,
    Tk::Yield,
    Tk::If,
    Tk::Elseif,
    Tk::Else,
    Tk::Endif,
    Tk::Do,
    Tk::While,
    Tk::Endwhile,
    Tk::For,
    Tk::Endfor,
    Tk::Foreach,
    Tk::Endforeach,
    Tk::Switch,
    Tk::Endswitch,
    Tk::Case,
    Tk::Default,
    Tk::Match,
    Tk::Break,
    Tk::Continue,
    Tk::Goto,
    Tk::Return,
    Tk::Throw,
    Tk::Try,
    Tk::Catch,
    Tk::Finally,
    Tk::Declare,
    Tk::Enddeclare,
    Tk::As,
    Tk::Function,
    Tk::Fn,
    Tk::Const,
    Tk::Use,
    Tk::Insteadof,
    Tk::Global,
    Tk::Static,
    Tk::Abstract,
    Tk::Final,
    Tk::Private,
    Tk::Protected,
    Tk::Public,
    Tk::Readonly,
    Tk::Var,
    Tk::Unset,
    Tk::Isset,
    Tk::Empty,
    Tk::HaltCompiler,
    Tk::List,
    Tk::Array,
    Tk::Callable,
    Tk::Class,
    Tk::Trait,
    Tk::Interface,
    Tk::Enum,
    Tk::Extends,
    Tk::Implements,
    Tk::Namespace,
    Tk::Line,
    Tk::File,
    Tk::Dir,
    Tk::ClassC,
    Tk::TraitC,
    Tk::MethodC,
    Tk::FuncC,
    Tk::NsC,
];

/// `KEYWORDS.get(word)` for a word that was lowered already. The keys of the reference are
/// the lowered values of the members, so `__line__` is the key of `__LINE__`.
pub fn keyword(lowered: &str) -> Option<Tk> {
    KEYWORD_KINDS.iter().copied().find(|kind| kind.value().eq_ignore_ascii_case(lowered) && lowered.bytes().all(|b| !b.is_ascii_uppercase()))
}

/// `CAST_KEYWORDS.get(word)` for a word that was lowered already.
pub fn cast_keyword(lowered: &str) -> Option<Tk> {
    Some(match lowered {
        "int" | "integer" => Tk::IntCast,
        "float" | "double" | "real" => Tk::FloatCast,
        "string" => Tk::StringCast,
        "array" => Tk::ArrayCast,
        "object" => Tk::ObjectCast,
        "bool" | "boolean" => Tk::BoolCast,
        "unset" => Tk::UnsetCast,
        _ => return None,
    })
}

impl Tk {
    /// `PhpTokenKind.is_keyword`.
    pub fn is_keyword(self) -> bool {
        KEYWORD_KINDS.contains(&self)
    }

    /// `PhpTokenKind.is_cast`.
    pub fn is_cast(self) -> bool {
        matches!(self, Tk::IntCast | Tk::FloatCast | Tk::StringCast | Tk::ArrayCast | Tk::ObjectCast | Tk::BoolCast | Tk::UnsetCast)
    }

    /// Membership in `MAGIC_CONSTANTS`.
    pub fn is_magic_constant(self) -> bool {
        matches!(self, Tk::Line | Tk::File | Tk::Dir | Tk::ClassC | Tk::TraitC | Tk::MethodC | Tk::FuncC | Tk::NsC)
    }
}

/// `PhpToken`. The value is shared, because the tokens of long string literals are handed
/// around a lot.
#[derive(Clone, Debug)]
pub struct Token {
    pub kind: Tk,
    pub value: Rc<str>,
    pub offset: usize,
}

impl Token {
    pub fn new(kind: Tk, value: &str, offset: usize) -> Token {
        Token { kind, value: Rc::from(value), offset }
    }
}
