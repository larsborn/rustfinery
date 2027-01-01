//! A port of `refinery.lib.scripts.bat.model`: tokens, the syntax tree, and the exceptions of
//! the emulator.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use indexmap::IndexMap;
use num_bigint::BigInt;

use super::pystr;
use super::util::BatchRange;

/// The control tokens. In the reference these are strings, and a word with the same text
/// compares equal to them; see `Token::is`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Ctrl {
    At,
    Semicolon,
    Comma,
    Label,
    Comment,
    Equals,
    NewGroup,
    EndGroup,
    NewLine,
    Ampersand,
    Pipe,
    EndOfFile,
}

impl Ctrl {
    pub fn as_str(self) -> &'static str {
        match self {
            Ctrl::At => "@",
            Ctrl::Semicolon => ";",
            Ctrl::Comma => ",",
            Ctrl::Label => ":",
            Ctrl::Comment => "::",
            Ctrl::Equals => "=",
            Ctrl::NewGroup => "(",
            Ctrl::EndGroup => ")",
            Ctrl::NewLine => "\n",
            Ctrl::Ampersand => "&",
            Ctrl::Pipe => "|",
            Ctrl::EndOfFile => "",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Redirect {
    OutCreate,
    OutAppend,
    In,
}

impl Redirect {
    pub fn as_str(self) -> &'static str {
        match self {
            Redirect::OutCreate => ">",
            Redirect::OutAppend => ">>",
            Redirect::In => "<",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Handle(i32),
    File(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectIO {
    pub kind: Redirect,
    pub source: u32,
    pub target: Target,
}

impl RedirectIO {
    pub fn new(kind: Redirect, source: u32) -> RedirectIO {
        RedirectIO { kind, source, target: Target::Handle(-1) }
    }

    pub fn is_out_append(&self) -> bool {
        self.kind == Redirect::OutAppend
    }

    pub fn is_input(&self) -> bool {
        self.kind == Redirect::In
    }
}

impl std::fmt::Display for RedirectIO {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}{}", self.source, self.kind.as_str())?;
        match &self.target {
            Target::Handle(k) => write!(f, "&{}", k),
            Target::File(t) if t.chars().any(|c| ";,= \t\x0b".contains(c)) => write!(f, "\"{}\"", t),
            Target::File(t) => f.write_str(t),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Token {
    Word(String),
    Ctrl(Ctrl),
    Redirect(RedirectIO),
}

impl Token {
    pub const EOF: Token = Token::Ctrl(Ctrl::EndOfFile);

    /// The text of a word or control token; a redirect has none.
    pub fn text(&self) -> &str {
        match self {
            Token::Word(w) => w,
            Token::Ctrl(c) => c.as_str(),
            Token::Redirect(_) => "",
        }
    }

    /// Equality with a control token as the reference has it: by text.
    pub fn is(&self, ctrl: Ctrl) -> bool {
        !matches!(self, Token::Redirect(_)) && self.text() == ctrl.as_str()
    }

    pub fn is_ctrl(&self) -> bool {
        matches!(self, Token::Ctrl(_))
    }

    pub fn is_redirect(&self) -> bool {
        matches!(self, Token::Redirect(_))
    }

    pub fn isspace(&self) -> bool {
        match self {
            Token::Redirect(_) => false,
            other => pystr::isspace(other.text()),
        }
    }

    /// The upper case text; control tokens are not changed.
    pub fn upper(&self) -> String {
        match self {
            Token::Word(w) => pystr::upper(w),
            Token::Ctrl(c) => c.as_str().to_string(),
            Token::Redirect(_) => String::new(),
        }
    }
}

/// The modifiers of an argument variable such as `%~dp0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ArgVarFlags(pub u32);

impl ArgVarFlags {
    pub const Q: u32 = 0b0000_00001;
    pub const D: u32 = 0b0000_00010;
    pub const P: u32 = 0b0000_00100;
    pub const N: u32 = 0b0000_01000;
    pub const X: u32 = 0b0000_10000;
    pub const S: u32 = 0b0001_00000;
    pub const A: u32 = 0b0010_00000;
    pub const T: u32 = 0b0100_00000;
    pub const Z: u32 = 0b1000_00000;
    pub const F: u32 = Self::D | Self::P | Self::N | Self::X;

    /// The flag that a character stands for; `None` is the `KeyError` of the reference.
    pub fn from_token(c: u32) -> Option<u32> {
        match char::from_u32(c)? {
            '~' => Some(Self::Q),
            'd' => Some(Self::D),
            'p' => Some(Self::P),
            'n' => Some(Self::N),
            'x' => Some(Self::X),
            's' => Some(Self::S),
            'a' => Some(Self::A),
            't' => Some(Self::T),
            'z' => Some(Self::Z),
            'f' => Some(Self::F),
            _ => None,
        }
    }

    pub fn has(self, flag: u32) -> bool {
        self.0 & flag != 0
    }
}

/// An argument variable while it is being read: `%~dp$PATH:1`.
#[derive(Clone, Debug, Default)]
pub struct ArgVar {
    /// The number of the argument; `None` stands for `%*`.
    pub offset: Option<u32>,
    pub path: Option<String>,
    pub flags: ArgVarFlags,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AstCondition {
    NoCheck,
    Success,
    Failure,
}

impl AstCondition {
    pub fn as_str(self) -> &'static str {
        match self {
            AstCondition::NoCheck => "&",
            AstCondition::Success => "&&",
            AstCondition::Failure => "||",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Label,
    Command,
    Group,
    Pipeline,
    Conditional,
    Sequence,
    For,
    If,
}

/// The identity of a node of the syntax tree and its place in it. The reference compares
/// nodes by identity and walks from a node to its ancestors.
#[derive(Debug)]
pub struct Link {
    pub id: u64,
    pub kind: Kind,
    pub parent: RefCell<Option<Rc<Link>>>,
}

static NEXT_NODE: AtomicU64 = AtomicU64::new(1);

impl Link {
    pub fn new(kind: Kind, parent: Option<&Rc<Link>>) -> Rc<Link> {
        Rc::new(Link { id: NEXT_NODE.fetch_add(1, Ordering::Relaxed), kind, parent: RefCell::new(parent.cloned()) })
    }

    /// The link of a copy of this node: a new identity with the same parent.
    pub fn copy(&self) -> Rc<Link> {
        Rc::new(Link {
            id: NEXT_NODE.fetch_add(1, Ordering::Relaxed),
            kind: self.kind,
            parent: RefCell::new(self.parent.borrow().clone()),
        })
    }

    pub fn set_parent(&self, parent: &Rc<Link>) {
        *self.parent.borrow_mut() = Some(parent.clone());
    }

    pub fn parent(&self) -> Option<Rc<Link>> {
        self.parent.borrow().clone()
    }

    pub fn is_descendant_of(&self, ast: &Link) -> bool {
        let mut parent = self.parent();
        while let Some(p) = parent {
            if p.id == ast.id {
                return true;
            }
            parent = p.parent();
        }
        false
    }
}

/// A fragment of a command: text, and whether it is a control token rather than a word.
#[derive(Clone, Debug, PartialEq)]
pub struct Frag {
    pub text: String,
    pub ctrl: bool,
}

impl Frag {
    pub fn word(text: impl Into<String>) -> Frag {
        Frag { text: text.into(), ctrl: false }
    }

    pub fn of(token: &Token) -> Frag {
        Frag { text: token.text().to_string(), ctrl: token.is_ctrl() }
    }

    pub fn isspace(&self) -> bool {
        pystr::isspace(&self.text)
    }

    /// `str.upper` of the fragment; control tokens are not changed.
    pub fn upper(&self) -> String {
        if self.ctrl {
            self.text.clone()
        } else {
            pystr::upper(&self.text)
        }
    }
}

#[derive(Debug)]
pub struct AstLabel {
    pub link: Rc<Link>,
    pub offset: usize,
    pub silenced: bool,
    pub line: String,
    pub label: String,
    pub comment: bool,
}

#[derive(Debug)]
pub struct AstCommand {
    pub link: Rc<Link>,
    pub offset: usize,
    pub silenced: bool,
    pub redirects: IndexMap<u32, RedirectIO>,
    pub fragments: Vec<Frag>,
    /// True when the verb of this command was produced by variable substitution.
    pub substituted: bool,
}

#[derive(Debug)]
pub struct AstGroup {
    pub link: Rc<Link>,
    pub offset: usize,
    pub silenced: bool,
    pub redirects: IndexMap<u32, RedirectIO>,
    pub fragments: Vec<Rc<AstSequence>>,
}

#[derive(Clone, Debug)]
pub enum Part {
    Command(Rc<AstCommand>),
    Group(Rc<AstGroup>),
}

#[derive(Debug)]
pub struct AstPipeline {
    pub link: Rc<Link>,
    pub offset: usize,
    pub silenced: bool,
    pub parts: Vec<Part>,
}

#[derive(Debug)]
pub struct AstConditionalStatement {
    pub link: Rc<Link>,
    pub offset: usize,
    pub condition: AstCondition,
    pub statement: Statement,
}

#[derive(Debug)]
pub struct AstSequence {
    pub link: Rc<Link>,
    pub offset: usize,
    pub head: Statement,
    pub tail: Vec<AstConditionalStatement>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AstForVariant {
    D,
    R,
    L,
    F,
    Default,
}

impl AstForVariant {
    pub fn as_str(self) -> &'static str {
        match self {
            AstForVariant::D => "D",
            AstForVariant::R => "R",
            AstForVariant::L => "L",
            AstForVariant::F => "F",
            AstForVariant::Default => "",
        }
    }

    pub fn from_letter(letter: &str) -> Option<AstForVariant> {
        match letter {
            "D" => Some(AstForVariant::D),
            "R" => Some(AstForVariant::R),
            "L" => Some(AstForVariant::L),
            "F" => Some(AstForVariant::F),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AstForParserMode {
    FileSet,
    Literal,
    Command,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AstForOptions {
    pub comment: Option<String>,
    pub skip: BigInt,
    pub tokens: Vec<usize>,
    pub asterisk: bool,
    pub delims: String,
    pub usebackq: bool,
}

impl Default for AstForOptions {
    fn default() -> AstForOptions {
        AstForOptions {
            comment: None,
            skip: BigInt::from(0),
            tokens: vec![0],
            asterisk: false,
            delims: " \t".to_string(),
            usebackq: false,
        }
    }
}

#[derive(Clone, Debug)]
pub enum ForSpec {
    List(Vec<String>),
    Range(BatchRange),
}

#[derive(Debug)]
pub struct AstFor {
    pub link: Rc<Link>,
    pub offset: usize,
    pub silenced: bool,
    pub variant: AstForVariant,
    pub variable: String,
    pub options: Rc<AstForOptions>,
    pub body: Rc<AstSequence>,
    pub spec: ForSpec,
    pub spec_string: String,
    pub path: Option<String>,
    pub mode: AstForParserMode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AstIfVariant {
    Defined,
    CmdExtVersion,
    Exist,
    ErrorLevel,
}

impl AstIfVariant {
    pub fn as_str(self) -> &'static str {
        match self {
            AstIfVariant::Defined => "DEFINED",
            AstIfVariant::CmdExtVersion => "CMDEXTVERSION",
            AstIfVariant::Exist => "EXIST",
            AstIfVariant::ErrorLevel => "ERRORLEVEL",
        }
    }

    pub fn parse(text: &str) -> Option<AstIfVariant> {
        match text {
            "DEFINED" => Some(AstIfVariant::Defined),
            "CMDEXTVERSION" => Some(AstIfVariant::CmdExtVersion),
            "EXIST" => Some(AstIfVariant::Exist),
            "ERRORLEVEL" => Some(AstIfVariant::ErrorLevel),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AstIfCmp {
    Str,
    Equ,
    Neq,
    Lss,
    Leq,
    Gtr,
    Geq,
}

impl AstIfCmp {
    pub fn as_str(self) -> &'static str {
        match self {
            AstIfCmp::Str => "==",
            AstIfCmp::Equ => "EQU",
            AstIfCmp::Neq => "NEQ",
            AstIfCmp::Lss => "LSS",
            AstIfCmp::Leq => "LEQ",
            AstIfCmp::Gtr => "GTR",
            AstIfCmp::Geq => "GEQ",
        }
    }

    pub fn parse(text: &str) -> Option<AstIfCmp> {
        match text {
            "==" => Some(AstIfCmp::Str),
            "EQU" => Some(AstIfCmp::Equ),
            "NEQ" => Some(AstIfCmp::Neq),
            "LSS" => Some(AstIfCmp::Lss),
            "LEQ" => Some(AstIfCmp::Leq),
            "GTR" => Some(AstIfCmp::Gtr),
            "GEQ" => Some(AstIfCmp::Geq),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub struct AstIf {
    pub link: Rc<Link>,
    pub offset: usize,
    pub silenced: bool,
    pub then_do: Rc<AstSequence>,
    pub else_do: Option<Rc<AstSequence>>,
    pub variant: Option<AstIfVariant>,
    pub casefold: bool,
    pub negated: bool,
    pub cmp: Option<AstIfCmp>,
    pub lhs: String,
    pub rhs: Option<String>,
}

#[derive(Clone, Debug)]
pub enum Statement {
    Label(Rc<AstLabel>),
    Pipeline(Rc<AstPipeline>),
    If(Rc<AstIf>),
    For(Rc<AstFor>),
}

impl Statement {
    pub fn link(&self) -> &Rc<Link> {
        match self {
            Statement::Label(n) => &n.link,
            Statement::Pipeline(n) => &n.link,
            Statement::If(n) => &n.link,
            Statement::For(n) => &n.link,
        }
    }

    pub fn offset(&self) -> usize {
        match self {
            Statement::Label(n) => n.offset,
            Statement::Pipeline(n) => n.offset,
            Statement::If(n) => n.offset,
            Statement::For(n) => n.offset,
        }
    }
}

/// What the parser yields: a sequence, or the error that a line could not be parsed.
#[derive(Debug)]
pub enum Parsed {
    Sequence(Rc<AstSequence>),
    Error { offset: usize, token: String, error: Option<String> },
}

/// The exceptions of the emulator, and the Python exceptions that escape from it.
#[derive(Clone, Debug)]
pub enum BatError {
    /// `MissingVariable`, a `LookupError`.
    MissingVariable,
    /// `EmulatorException` with a message, including `UnexpectedEOF`.
    Emulator(String),
    InputLocked,
    AbortExecution,
    Goto(String),
    Exit { code: BigInt, exit: bool },
    UnexpectedToken { offset: usize, token: String, error: Option<String> },
    InvalidLabel(String),
    /// An exception that is no `EmulatorException` and therefore ends the emulation with an
    /// error: the name of the exception class and its message.
    Python(&'static str, String),
}

impl BatError {
    pub fn unexpected(offset: usize, token: impl Into<String>) -> BatError {
        BatError::UnexpectedToken { offset, token: token.into(), error: None }
    }

    pub fn stop_iteration() -> BatError {
        // A parser function ran out of tokens inside a generator of the reference.
        BatError::Python("RuntimeError", "generator raised StopIteration".into())
    }

    pub fn index() -> BatError {
        // The lexer of the reference reads past the end of the script.
        BatError::Python("IndexError", "index out of bounds on dimension 1".into())
    }

    /// Whether the reference handles this as an `EmulatorException`.
    pub fn is_emulator_exception(&self) -> bool {
        !matches!(self, BatError::MissingVariable | BatError::Python(..))
    }

    /// `str(exception)`.
    pub fn message(&self) -> String {
        match self {
            BatError::MissingVariable => String::new(),
            BatError::Emulator(m) => m.clone(),
            BatError::InputLocked => "The emulation could not continue because a command is waiting for input.".into(),
            BatError::AbortExecution => String::new(),
            BatError::Goto(label) => label.clone(),
            BatError::Exit { code, exit } => format!("({}, {})", code, if *exit { "True" } else { "False" }),
            BatError::UnexpectedToken { token, error, .. } => match error {
                Some(e) if !e.is_empty() => format!("The token \"{}\" was unexpected: {}", token, e),
                _ => format!("The token \"{}\" was unexpected.", token),
            },
            BatError::InvalidLabel(label) => format!("The following label was not found: {}", label),
            BatError::Python(_, m) => m.clone(),
        }
    }
}

impl From<BatError> for crate::error::Error {
    fn from(e: BatError) -> crate::error::Error {
        use crate::error::Error;
        match &e {
            BatError::Python("IndexError", m) => Error::Index(m.clone()),
            BatError::Python("KeyError", m) => Error::Key(m.clone()),
            BatError::Python("TypeError", m) => Error::Type(m.clone()),
            BatError::MissingVariable => Error::Key(String::new()),
            _ => Error::Value(e.message()),
        }
    }
}

pub type BatResult<T> = Result<T, BatError>;
