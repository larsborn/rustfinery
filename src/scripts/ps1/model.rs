//! The PowerShell syntax tree: a port of `refinery.lib.scripts.ps1.model`.
//!
//! Every node class of the reference is a variant of [`Ps1`]; its fields stand in the order of
//! the dataclass, inherited fields first. Deviations from the reference forced by the arena:
//!
//! - `Ps1MemberAccess.member` and `Ps1InvokeMember.member` are `str | Expression`. Here they are a
//!   child slot `member` (the expression form) and a value field `member_name` (the string form);
//!   exactly one of them is in use: `member` is `Some` for the expression form, and `None` means the
//!   member is the string `member_name`.
//! - A tuple list (`list[tuple[Expression, Block]]`, ...) is a `Vec` of a small struct
//!   implementing [`TupleItem`].
//! - The generic `refinery.lib.scripts.Block` is the variant [`Ps1::Block`].
//! - `has_spelling` needs the tree (`Ps1CommandInvocation` looks at its arguments), so it is the
//!   free function [`has_spelling`], not part of [`Kind`].

use num_bigint::BigInt;
use num_traits::{ToPrimitive, Zero};

use crate::scripts::base::{pynum, pystr, Kind, NodeId, Tree, TupleItem};

use super::token::{is_whitespace, verbatim_text_end};

pub type Ps1Tree = Tree<Ps1>;

/// `Ps1ScopeModifier`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
pub enum ScopeModifier {
    #[default]
    None,
    Global,
    Local,
    Script,
    Private,
    Using,
    Env,
    Variable,
    Function,
    Alias,
    Drive,
}

impl ScopeModifier {
    pub const ALL: [ScopeModifier; 11] = [
        ScopeModifier::None,
        ScopeModifier::Global,
        ScopeModifier::Local,
        ScopeModifier::Script,
        ScopeModifier::Private,
        ScopeModifier::Using,
        ScopeModifier::Env,
        ScopeModifier::Variable,
        ScopeModifier::Function,
        ScopeModifier::Alias,
        ScopeModifier::Drive,
    ];

    /// The value of the enumeration member in the reference.
    pub fn value(self) -> &'static str {
        match self {
            ScopeModifier::None => "",
            ScopeModifier::Global => "global",
            ScopeModifier::Local => "local",
            ScopeModifier::Script => "script",
            ScopeModifier::Private => "private",
            ScopeModifier::Using => "using",
            ScopeModifier::Env => "env",
            ScopeModifier::Variable => "variable",
            ScopeModifier::Function => "function",
            ScopeModifier::Alias => "alias",
            ScopeModifier::Drive => "drive",
        }
    }

    /// The name of the enumeration member in the reference.
    pub fn name(self) -> &'static str {
        match self {
            ScopeModifier::None => "NONE",
            ScopeModifier::Global => "GLOBAL",
            ScopeModifier::Local => "LOCAL",
            ScopeModifier::Script => "SCRIPT",
            ScopeModifier::Private => "PRIVATE",
            ScopeModifier::Using => "USING",
            ScopeModifier::Env => "ENV",
            ScopeModifier::Variable => "VARIABLE",
            ScopeModifier::Function => "FUNCTION",
            ScopeModifier::Alias => "ALIAS",
            ScopeModifier::Drive => "DRIVE",
        }
    }

    /// `Ps1ScopeModifier(value)`; `None` where the reference raises `ValueError`.
    pub fn from_value(value: &str) -> Option<ScopeModifier> {
        ScopeModifier::ALL.into_iter().find(|m| m.value() == value)
    }
}

/// `Ps1CommandArgumentKind`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
pub enum ArgumentKind {
    #[default]
    Positional,
    Named,
    Switch,
}

impl ArgumentKind {
    pub fn value(self) -> &'static str {
        match self {
            ArgumentKind::Positional => "positional",
            ArgumentKind::Named => "named",
            ArgumentKind::Switch => "switch",
        }
    }
}

/// `Ps1AccessKind`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
pub enum AccessKind {
    #[default]
    Instance,
    Static,
}

impl AccessKind {
    pub fn value(self) -> &'static str {
        match self {
            AccessKind::Instance => ".",
            AccessKind::Static => "::",
        }
    }
}

/// `Ps1RedirectionStream` (an `IntEnum`; the discriminant is the value).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub enum RedirectionStream {
    All = 0,
    Output = 1,
    Error = 2,
    Warning = 3,
    Verbose = 4,
    Debug = 5,
    Information = 6,
}

impl RedirectionStream {
    pub fn value(self) -> i64 {
        self as i64
    }

    pub fn from_value(value: i64) -> Option<RedirectionStream> {
        Some(match value {
            0 => RedirectionStream::All,
            1 => RedirectionStream::Output,
            2 => RedirectionStream::Error,
            3 => RedirectionStream::Warning,
            4 => RedirectionStream::Verbose,
            5 => RedirectionStream::Debug,
            6 => RedirectionStream::Information,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            RedirectionStream::All => "ALL",
            RedirectionStream::Output => "OUTPUT",
            RedirectionStream::Error => "ERROR",
            RedirectionStream::Warning => "WARNING",
            RedirectionStream::Verbose => "VERBOSE",
            RedirectionStream::Debug => "DEBUG",
            RedirectionStream::Information => "INFORMATION",
        }
    }
}

/// `Ps1MemberModifier` (an `enum.Flag`): a bit set of [`MemberModifier::STATIC`] and
/// [`MemberModifier::HIDDEN`].
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
pub struct MemberModifier(pub u8);

impl MemberModifier {
    pub const NONE: MemberModifier = MemberModifier(0);
    pub const STATIC: MemberModifier = MemberModifier(1);
    pub const HIDDEN: MemberModifier = MemberModifier(2);

    pub fn contains(self, other: MemberModifier) -> bool {
        self.0 & other.0 == other.0 && other.0 != 0
    }

    pub fn union(self, other: MemberModifier) -> MemberModifier {
        MemberModifier(self.0 | other.0)
    }
}

/// One item of `Ps1IfStatement.clauses` (`tuple[Expression, Block]`) and of
/// `Ps1SwitchStatement.clauses` (`tuple[Expression | None, Block]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clause {
    pub condition: Option<NodeId>,
    pub body: Option<NodeId>,
}

impl TupleItem for Clause {
    fn slots(&self, out: &mut Vec<Option<NodeId>>) {
        out.push(self.condition);
        out.push(self.body);
    }

    fn slots_mut(&mut self, f: &mut dyn FnMut(&mut Option<NodeId>)) {
        f(&mut self.condition);
        f(&mut self.body);
    }
}

/// One item of `Ps1HashLiteral.pairs` (`tuple[Expression, Node]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pair {
    pub key: Option<NodeId>,
    pub value: Option<NodeId>,
}

impl TupleItem for Pair {
    fn slots(&self, out: &mut Vec<Option<NodeId>>) {
        out.push(self.key);
        out.push(self.value);
    }

    fn slots_mut(&mut self, f: &mut dyn FnMut(&mut Option<NodeId>)) {
        f(&mut self.key);
        f(&mut self.value);
    }
}

/// One item of `Ps1Attribute.named_args` (`tuple[str, Expression | None]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedArg {
    pub name: String,
    pub value: Option<NodeId>,
}

impl TupleItem for NamedArg {
    fn slots(&self, out: &mut Vec<Option<NodeId>>) {
        out.push(self.value);
    }

    fn slots_mut(&mut self, f: &mut dyn FnMut(&mut Option<NodeId>)) {
        f(&mut self.value);
    }
}

crate::script_nodes! {
    pub enum Ps1 {
        /// `refinery.lib.scripts.Block`.
        Block = "Block" { #[child] body: Vec<NodeId> },
        Variable = "Ps1Variable" {
            name: String,
            scope: ScopeModifier,
            braced: bool,
            splatted: bool,
            drive: String,
        },
        IntegerLiteral = "Ps1IntegerLiteral" { raw: String, as_argument: bool },
        RealLiteral = "Ps1RealLiteral" { raw: String, as_argument: bool },
        StringLiteral = "Ps1StringLiteral" { value: String, raw: Option<String> },
        ExpandableString = "Ps1ExpandableString" { #[child] parts: Vec<NodeId>, raw: String },
        HereString = "Ps1HereString" { value: String, raw: String },
        ExpandableHereString = "Ps1ExpandableHereString" { #[child] parts: Vec<NodeId>, raw: String },
        BinaryExpression = "Ps1BinaryExpression" {
            #[child] left: Option<NodeId>,
            operator: String,
            #[child] right: Option<NodeId>,
        },
        UnaryExpression = "Ps1UnaryExpression" { operator: String, #[child] operand: Option<NodeId>, prefix: bool },
        TypeExpression = "Ps1TypeExpression" { name: String },
        CastExpression = "Ps1CastExpression" { type_name: String, #[child] operand: Option<NodeId> },
        MemberAccess = "Ps1MemberAccess" {
            #[child] object: Option<NodeId>,
            #[child] member: Option<NodeId>,
            member_name: String,
            access: AccessKind,
        },
        IndexExpression = "Ps1IndexExpression" { #[child] object: Option<NodeId>, #[child] index: Option<NodeId> },
        InvokeMember = "Ps1InvokeMember" {
            #[child] object: Option<NodeId>,
            #[child] member: Option<NodeId>,
            member_name: String,
            #[child] arguments: Vec<NodeId>,
            access: AccessKind,
        },
        CommandArgument = "Ps1CommandArgument" { kind: ArgumentKind, name: String, #[child] value: Option<NodeId> },
        VerbatimArgument = "Ps1VerbatimArgument" { text: String },
        CommandInvocation = "Ps1CommandInvocation" {
            #[child] name: Option<NodeId>,
            #[child] arguments: Vec<NodeId>,
            invocation_operator: String,
            #[child] redirections: Vec<NodeId>,
        },
        AssignmentExpression = "Ps1AssignmentExpression" {
            #[child] target: Option<NodeId>,
            operator: String,
            #[child] value: Option<NodeId>,
        },
        ArrayLiteral = "Ps1ArrayLiteral" { #[child] elements: Vec<NodeId> },
        ArrayExpression = "Ps1ArrayExpression" { #[child] body: Vec<NodeId> },
        HashLiteral = "Ps1HashLiteral" { #[child] pairs: Vec<Pair> },
        SubExpression = "Ps1SubExpression" { #[child] body: Vec<NodeId> },
        ParenExpression = "Ps1ParenExpression" { #[child] expression: Option<NodeId> },
        ScriptBlock = "Ps1ScriptBlock" {
            #[child] param_block: Option<NodeId>,
            #[child] begin_block: Option<NodeId>,
            #[child] process_block: Option<NodeId>,
            #[child] end_block: Option<NodeId>,
            #[child] dynamicparam_block: Option<NodeId>,
            #[child] body: Vec<NodeId>,
        },
        RangeExpression = "Ps1RangeExpression" { #[child] start: Option<NodeId>, #[child] end: Option<NodeId> },
        Attribute = "Ps1Attribute" {
            name: String,
            #[child] positional_args: Vec<NodeId>,
            #[child] named_args: Vec<NamedArg>,
        },
        ParameterDeclaration = "Ps1ParameterDeclaration" {
            #[child] attributes: Vec<NodeId>,
            #[child] variable: Option<NodeId>,
            #[child] default_value: Option<NodeId>,
        },
        ParamBlock = "Ps1ParamBlock" { #[child] attributes: Vec<NodeId>, #[child] parameters: Vec<NodeId> },
        FileRedirection = "Ps1FileRedirection" { stream: RedirectionStream, #[child] target: Option<NodeId>, append: bool },
        MergingRedirection = "Ps1MergingRedirection" { from_stream: RedirectionStream, to_stream: RedirectionStream },
        InputRedirection = "Ps1InputRedirection" { #[child] source: Option<NodeId> },
        PipelineElement = "Ps1PipelineElement" { #[child] expression: Option<NodeId>, #[child] redirections: Vec<NodeId> },
        Pipeline = "Ps1Pipeline" { #[child] elements: Vec<NodeId> },
        ExpressionStatement = "Ps1ExpressionStatement" { #[child] expression: Option<NodeId> },
        IfStatement = "Ps1IfStatement" { #[child] clauses: Vec<Clause>, #[child] else_block: Option<NodeId> },
        WhileLoop = "Ps1WhileLoop" { label: Option<String>, #[child] condition: Option<NodeId>, #[child] body: Option<NodeId> },
        DoLoop = "Ps1DoLoop" {
            label: Option<String>,
            #[child] body: Option<NodeId>,
            #[child] condition: Option<NodeId>,
            is_until: bool,
        },
        ForLoop = "Ps1ForLoop" {
            label: Option<String>,
            #[child] initializer: Option<NodeId>,
            #[child] condition: Option<NodeId>,
            #[child] iterator: Option<NodeId>,
            #[child] body: Option<NodeId>,
        },
        ForEachLoop = "Ps1ForEachLoop" {
            label: Option<String>,
            #[child] variable: Option<NodeId>,
            #[child] iterable: Option<NodeId>,
            #[child] body: Option<NodeId>,
            parallel: bool,
        },
        SwitchStatement = "Ps1SwitchStatement" {
            #[child] value: Option<NodeId>,
            #[child] clauses: Vec<Clause>,
            regex: bool,
            wildcard: bool,
            exact: bool,
            case_sensitive: bool,
            file: bool,
            label: Option<String>,
        },
        CatchClause = "Ps1CatchClause" { types: Vec<String>, #[child] body: Option<NodeId>, filtered: bool },
        TryCatchFinally = "Ps1TryCatchFinally" {
            #[child] try_block: Option<NodeId>,
            #[child] catch_clauses: Vec<NodeId>,
            #[child] finally_block: Option<NodeId>,
        },
        TrapStatement = "Ps1TrapStatement" { type_name: String, #[child] body: Option<NodeId> },
        FunctionDefinition = "Ps1FunctionDefinition" { name: String, is_filter: bool, #[child] body: Option<NodeId> },
        PropertyMember = "Ps1PropertyMember" {
            #[child] attributes: Vec<NodeId>,
            modifiers: MemberModifier,
            #[child] type_constraint: Option<NodeId>,
            #[child] variable: Option<NodeId>,
            #[child] initial_value: Option<NodeId>,
        },
        MethodMember = "Ps1MethodMember" {
            #[child] attributes: Vec<NodeId>,
            modifiers: MemberModifier,
            #[child] return_type: Option<NodeId>,
            #[child] definition: Option<NodeId>,
        },
        ClassDefinition = "Ps1ClassDefinition" { name: String, base_types: Vec<String>, #[child] members: Vec<NodeId> },
        EnumMember = "Ps1EnumMember" { name: String, #[child] value: Option<NodeId> },
        EnumDefinition = "Ps1EnumDefinition" { name: String, base_type: String, #[child] members: Vec<NodeId> },
        ReturnStatement = "Ps1ReturnStatement" { #[child] pipeline: Option<NodeId> },
        ThrowStatement = "Ps1ThrowStatement" { #[child] pipeline: Option<NodeId> },
        ExitStatement = "Ps1ExitStatement" { #[child] pipeline: Option<NodeId> },
        BreakStatement = "Ps1BreakStatement" { #[child] label: Option<NodeId> },
        ContinueStatement = "Ps1ContinueStatement" { #[child] label: Option<NodeId> },
        DataSection = "Ps1DataSection" { name: String, #[child] commands: Vec<NodeId>, #[child] body: Option<NodeId> },
        ErrorNode = "Ps1ErrorNode" { text: String, message: String },
        Script = "Ps1Script" (program) {
            #[child] param_block: Option<NodeId>,
            #[child] begin_block: Option<NodeId>,
            #[child] process_block: Option<NodeId>,
            #[child] end_block: Option<NodeId>,
            #[child] dynamicparam_block: Option<NodeId>,
            #[child] body: Vec<NodeId>,
        },
    }
}

/// `MULTIPLIERS`: what a numeric literal's multiplier suffix multiplies by, in the order of the
/// reference dict.
pub const MULTIPLIERS: [(&str, u64); 5] = [
    ("kb", 1 << 10),
    ("mb", 1 << 20),
    ("gb", 1 << 30),
    ("tb", 1 << 40),
    ("pb", 1 << 50),
];

impl Ps1 {
    /// `isinstance(node, Expression)`.
    pub fn is_expression(&self) -> bool {
        matches!(
            self,
            Ps1::Variable { .. }
                | Ps1::IntegerLiteral { .. }
                | Ps1::RealLiteral { .. }
                | Ps1::StringLiteral { .. }
                | Ps1::ExpandableString { .. }
                | Ps1::HereString { .. }
                | Ps1::ExpandableHereString { .. }
                | Ps1::BinaryExpression { .. }
                | Ps1::UnaryExpression { .. }
                | Ps1::TypeExpression { .. }
                | Ps1::CastExpression { .. }
                | Ps1::MemberAccess { .. }
                | Ps1::IndexExpression { .. }
                | Ps1::InvokeMember { .. }
                | Ps1::VerbatimArgument { .. }
                | Ps1::CommandInvocation { .. }
                | Ps1::AssignmentExpression { .. }
                | Ps1::ArrayLiteral { .. }
                | Ps1::ArrayExpression { .. }
                | Ps1::HashLiteral { .. }
                | Ps1::SubExpression { .. }
                | Ps1::ParenExpression { .. }
                | Ps1::ScriptBlock { .. }
                | Ps1::RangeExpression { .. }
                | Ps1::Pipeline { .. }
                | Ps1::ErrorNode { .. }
        )
    }

    /// `isinstance(node, Statement)`.
    pub fn is_statement(&self) -> bool {
        matches!(
            self,
            Ps1::Pipeline { .. }
                | Ps1::ExpressionStatement { .. }
                | Ps1::IfStatement { .. }
                | Ps1::WhileLoop { .. }
                | Ps1::DoLoop { .. }
                | Ps1::ForLoop { .. }
                | Ps1::ForEachLoop { .. }
                | Ps1::SwitchStatement { .. }
                | Ps1::TryCatchFinally { .. }
                | Ps1::TrapStatement { .. }
                | Ps1::FunctionDefinition { .. }
                | Ps1::ClassDefinition { .. }
                | Ps1::EnumDefinition { .. }
                | Ps1::ReturnStatement { .. }
                | Ps1::ThrowStatement { .. }
                | Ps1::ExitStatement { .. }
                | Ps1::BreakStatement { .. }
                | Ps1::ContinueStatement { .. }
                | Ps1::DataSection { .. }
                | Ps1::Script { .. }
        )
    }

    /// `isinstance(node, Ps1Code)`: a script block or a script.
    pub fn is_code(&self) -> bool {
        matches!(self, Ps1::ScriptBlock { .. } | Ps1::Script { .. })
    }

    /// `isinstance(node, _Ps1Loop)`.
    pub fn is_loop(&self) -> bool {
        matches!(self, Ps1::WhileLoop { .. } | Ps1::DoLoop { .. } | Ps1::ForLoop { .. } | Ps1::ForEachLoop { .. })
    }

    /// `isinstance(node, Ps1Exit)`: `return`, `throw`, `exit`.
    pub fn is_exit(&self) -> bool {
        matches!(self, Ps1::ReturnStatement { .. } | Ps1::ThrowStatement { .. } | Ps1::ExitStatement { .. })
    }

    /// `isinstance(node, Ps1Jump)`: `break`, `continue`.
    pub fn is_jump(&self) -> bool {
        matches!(self, Ps1::BreakStatement { .. } | Ps1::ContinueStatement { .. })
    }

    /// `isinstance(node, _Ps1Expandable)`.
    pub fn is_expandable(&self) -> bool {
        matches!(self, Ps1::ExpandableString { .. } | Ps1::ExpandableHereString { .. })
    }

    /// `isinstance(node, (Ps1IntegerLiteral, Ps1RealLiteral))`.
    pub fn is_numeral(&self) -> bool {
        matches!(self, Ps1::IntegerLiteral { .. } | Ps1::RealLiteral { .. })
    }

    /// The `Ps1Code` fields of a script block or a script.
    pub fn code(&self) -> Option<Code<'_>> {
        match self {
            Ps1::ScriptBlock { param_block, begin_block, process_block, end_block, dynamicparam_block, body }
            | Ps1::Script { param_block, begin_block, process_block, end_block, dynamicparam_block, body } => Some(Code {
                param_block: *param_block,
                begin_block: *begin_block,
                process_block: *process_block,
                end_block: *end_block,
                dynamicparam_block: *dynamicparam_block,
                body,
            }),
            _ => None,
        }
    }

    /// The `label` of a loop or a switch (`str | None`).
    pub fn loop_label(&self) -> Option<&str> {
        match self {
            Ps1::WhileLoop { label, .. }
            | Ps1::DoLoop { label, .. }
            | Ps1::ForLoop { label, .. }
            | Ps1::ForEachLoop { label, .. }
            | Ps1::SwitchStatement { label, .. } => label.as_deref(),
            _ => None,
        }
    }

    /// The field `body` of a node that holds a statement list in it: a block, a script, a script
    /// block, `@()` and `$()`.
    pub fn body_list(&self) -> Option<&[NodeId]> {
        match self {
            Ps1::Block { body }
            | Ps1::ArrayExpression { body }
            | Ps1::SubExpression { body }
            | Ps1::ScriptBlock { body, .. }
            | Ps1::Script { body, .. } => Some(body),
            _ => None,
        }
    }

    /// The field `pipeline` of `return`, `throw` and `exit`.
    pub fn exit_pipeline(&self) -> Option<Option<NodeId>> {
        match self {
            Ps1::ReturnStatement { pipeline } | Ps1::ThrowStatement { pipeline } | Ps1::ExitStatement { pipeline } => {
                Some(*pipeline)
            }
            _ => None,
        }
    }

    /// The field `label` of `break` and `continue`.
    pub fn jump_label(&self) -> Option<Option<NodeId>> {
        match self {
            Ps1::BreakStatement { label } | Ps1::ContinueStatement { label } => Some(*label),
            _ => None,
        }
    }

    /// The fields `parts` and `raw` of an expandable string.
    pub fn expandable_parts(&self) -> Option<&[NodeId]> {
        match self {
            Ps1::ExpandableString { parts, .. } | Ps1::ExpandableHereString { parts, .. } => Some(parts),
            _ => None,
        }
    }

    /// The field `raw` of a numeral.
    pub fn numeral_raw(&self) -> Option<&str> {
        match self {
            Ps1::IntegerLiteral { raw, .. } | Ps1::RealLiteral { raw, .. } => Some(raw),
            _ => None,
        }
    }

    /// `node.value` of a string literal or a here-string.
    pub fn string_value(&self) -> Option<&str> {
        match self {
            Ps1::StringLiteral { value, .. } | Ps1::HereString { value, .. } => Some(value),
            _ => None,
        }
    }

    /// `Ps1StringLiteral.is_bare_word`.
    pub fn is_bare_word(&self) -> bool {
        match self {
            Ps1::StringLiteral { raw: Some(raw), .. } => !(raw.starts_with('\'') || raw.starts_with('"')),
            _ => false,
        }
    }

    /// The class names of the reference that `isinstance` matches for this node, base classes
    /// included, as far as passes test them by name.
    pub fn class_name(&self) -> &'static str {
        Kind::name(self)
    }

    /// A fresh `Ps1StringLiteral(value=value)` without a recorded spelling.
    pub fn string(value: impl Into<String>) -> Ps1 {
        Ps1::StringLiteral { value: value.into(), raw: None }
    }

    /// A fresh `Ps1Variable(name=name)`.
    pub fn variable(name: impl Into<String>) -> Ps1 {
        Ps1::Variable { name: name.into(), scope: ScopeModifier::None, braced: false, splatted: false, drive: String::new() }
    }

    /// A fresh `Ps1IntegerLiteral(raw=raw)`.
    pub fn integer(raw: impl Into<String>) -> Ps1 {
        Ps1::IntegerLiteral { raw: raw.into(), as_argument: false }
    }

    /// A fresh `Ps1Block(body=body)`.
    pub fn block(body: Vec<NodeId>) -> Ps1 {
        Ps1::Block { body }
    }

    /// A fresh `Ps1ScriptBlock(body=body)` without named blocks.
    pub fn script_block(body: Vec<NodeId>) -> Ps1 {
        Ps1::ScriptBlock {
            param_block: None,
            begin_block: None,
            process_block: None,
            end_block: None,
            dynamicparam_block: None,
            body,
        }
    }

    /// A fresh empty `Ps1Script`.
    pub fn script(body: Vec<NodeId>) -> Ps1 {
        Ps1::Script {
            param_block: None,
            begin_block: None,
            process_block: None,
            end_block: None,
            dynamicparam_block: None,
            body,
        }
    }
}

/// The `Ps1Code` fields of a script block or a script.
#[derive(Clone, Copy, Debug)]
pub struct Code<'a> {
    pub param_block: Option<NodeId>,
    pub begin_block: Option<NodeId>,
    pub process_block: Option<NodeId>,
    pub end_block: Option<NodeId>,
    pub dynamicparam_block: Option<NodeId>,
    pub body: &'a [NodeId],
}

/// `Ps1IntegerLiteral.value`: the magnitude the digits of `raw` spell.
pub fn integer_value(raw: &str) -> BigInt {
    let text: String = raw.chars().filter(|&c| c != '_').collect();
    let text = text.trim_end_matches(['l', 'L']);
    let unsigned = text.trim_start_matches(['+', '-']);
    let prefix: String = unsigned.chars().take(2).collect::<String>().to_lowercase();
    let result = if prefix == "0x" || prefix == "0b" {
        python_int_base0(text)
    } else {
        python_int_base10(text)
    };
    result.unwrap_or_else(BigInt::zero)
}

/// `Ps1RealLiteral.value`.
pub fn real_value(raw: &str) -> f64 {
    let text: String = raw.chars().filter(|&c| c != '_').collect();
    let lower = text.to_lowercase();
    for (suffix, multiplier) in MULTIPLIERS {
        if lower.ends_with(suffix) {
            let head: String = text.chars().take(text.chars().count() - suffix.len()).collect();
            let head = head.trim_end_matches(['l', 'L']);
            return as_float(head) * multiplier as f64;
        }
    }
    if text.ends_with(['d', 'D']) {
        let head: String = text.chars().take(text.chars().count() - 1).collect();
        as_float(&head)
    } else {
        as_float(&text)
    }
}

/// `_as_float`: the number `text` spells, read first as an integer so that a hexadecimal or
/// binary form is accepted, and `0.0` for text that spells no number at all.
pub fn as_float(text: &str) -> f64 {
    if let Some(value) = python_int_base0(text) {
        if let Some(f) = bigint_to_f64(&value) {
            return f;
        }
    }
    python_float(text).unwrap_or(0.0)
}

/// `float(int)`, `None` where Python raises `OverflowError`.
pub fn bigint_to_f64(value: &BigInt) -> Option<f64> {
    let f = value.to_f64()?;
    if f.is_finite() {
        Some(f)
    } else {
        None
    }
}

fn strip_py_space(text: &str) -> &str {
    pystr::strip(text)
}

/// Python's `int(text, 10)`; `None` where it raises `ValueError` (including the 4300 digit limit).
pub fn python_int_base10(text: &str) -> Option<BigInt> {
    let text = strip_py_space(text);
    let (negative, digits) = split_sign(text);
    let digits = check_underscores(digits)?;
    let ascii = pynum::decimal_digits(&digits)?;
    if ascii.is_empty() || !ascii.bytes().all(|b| b.is_ascii_digit()) || ascii.len() > pynum::MAX_STR_DIGITS {
        return None;
    }
    let value = BigInt::parse_bytes(ascii.as_bytes(), 10)?;
    Some(if negative { -value } else { value })
}

/// Python's `int(text, 0)`; `None` where it raises `ValueError`.
pub fn python_int_base0(text: &str) -> Option<BigInt> {
    let text = strip_py_space(text);
    let (negative, rest) = split_sign(text);
    let lower: String = rest.chars().take(2).collect::<String>().to_lowercase();
    let (radix, body, prefixed) = match lower.as_str() {
        "0x" => (16, &rest[2..], true),
        "0o" => (8, &rest[2..], true),
        "0b" => (2, &rest[2..], true),
        _ => (10, rest, false),
    };
    // A prefix may be followed by one underscore: `0x_ff`.
    let body = if prefixed { body.strip_prefix('_').unwrap_or(body) } else { body };
    let digits = check_underscores(body)?;
    let ascii = if radix == 10 { pynum::decimal_digits(&digits)? } else { digits };
    if ascii.is_empty() || !ascii.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    if radix == 10 {
        if ascii.len() > 1 && ascii.starts_with('0') && ascii.bytes().any(|c| c != b'0') {
            // Base 0 refuses a decimal with a leading zero.
            return None;
        }
        if ascii.len() > pynum::MAX_STR_DIGITS {
            return None;
        }
    }
    let value = BigInt::parse_bytes(ascii.as_bytes(), radix)?;
    Some(if negative { -value } else { value })
}

fn split_sign(text: &str) -> (bool, &str) {
    if let Some(rest) = text.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = text.strip_prefix('+') {
        (false, rest)
    } else {
        (false, text)
    }
}

/// The digits with single underscores between them removed; `None` for an underscore at either
/// end or two in a row.
fn check_underscores(text: &str) -> Option<String> {
    if text.starts_with('_') || text.ends_with('_') || text.contains("__") {
        return None;
    }
    Some(text.chars().filter(|&c| c != '_').collect())
}

/// Python's `float(text)`; `None` where it raises `ValueError`.
pub fn python_float(text: &str) -> Option<f64> {
    let ascii = pynum::decimal_digits(text)?;
    pystr::float(&ascii).ok()
}

/// `numeral_is_its_own_text`: whether *numeral* is written as the text its value converts to.
pub fn numeral_is_its_own_text(kind: &Ps1) -> bool {
    match kind {
        Ps1::IntegerLiteral { raw, .. } => {
            !raw.is_empty()
                && raw.is_ascii()
                && raw.bytes().all(|b| b.is_ascii_digit())
                && (raw == "0" || !raw.starts_with('0'))
        }
        _ => false,
    }
}

/// `Ps1VerbatimArgument.has_spelling`.
pub fn verbatim_has_spelling(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    if let Some(&first) = chars.first() {
        if is_whitespace(first) {
            return false;
        }
    }
    verbatim_text_end(&chars, 0) == chars.len()
}

/// `node.has_spelling()`.
pub fn has_spelling(tree: &Ps1Tree, node: NodeId) -> bool {
    match tree.kind(node) {
        Ps1::VerbatimArgument { text } => verbatim_has_spelling(text),
        Ps1::CommandInvocation { arguments, .. } => {
            let n = arguments.len();
            for &argument in arguments.iter().take(n.saturating_sub(1)) {
                let mut argument = Some(argument);
                if let Ps1::CommandArgument { value, .. } = tree.kind(argument.unwrap()) {
                    argument = *value;
                }
                if let Some(a) = argument {
                    if matches!(tree.kind(a), Ps1::VerbatimArgument { .. }) {
                        return false;
                    }
                }
            }
            true
        }
        Ps1::ArrayLiteral { elements } => !elements.is_empty(),
        Ps1::Pipeline { elements } => !elements.is_empty(),
        Ps1::IfStatement { clauses, .. } => !clauses.is_empty(),
        Ps1::DoLoop { body, condition, .. } => condition.is_some() && body.is_some(),
        Ps1::TryCatchFinally { catch_clauses, finally_block, .. } => !catch_clauses.is_empty() || finally_block.is_some(),
        _ => true,
    }
}

/// The marker that keeps [`Kind`] in use where only the macro refers to it.
#[allow(dead_code)]
fn _kind_is_implemented<K: Kind>() {}
#[allow(dead_code)]
fn _ps1_is_a_kind() {
    _kind_is_implemented::<Ps1>()
}
