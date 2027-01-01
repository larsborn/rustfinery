//! The VBA syntax tree: a port of `refinery.lib.scripts.vba.model`.
//!
//! Every node class of the reference is a variant of [`Vba`]; its fields stand in the order of
//! the dataclass, the inherited fields of a procedure first.

use num_bigint::BigInt;

use crate::scripts::base::{Kind, NodeId, Tree};

pub type VbaTree = Tree<Vba>;

macro_rules! string_enum {
    ($(#[$meta:meta])* $name:ident { $( $variant:ident = $text:literal ),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum $name {
            $( $variant ),*
        }

        impl $name {
            /// The value of the enumeration member in the reference.
            pub fn value(self) -> &'static str {
                match self {
                    $( Self::$variant => $text ),*
                }
            }

            /// The member with the given value, as the call of the enumeration class finds it.
            pub fn from_value(text: &str) -> Option<Self> {
                match text {
                    $( $text => Some(Self::$variant), )*
                    _ => None,
                }
            }
        }
    };
}

string_enum!(LoopConditionType { While = "While", Until = "Until" });
string_enum!(LoopConditionPosition { Pre = "pre", Post = "post" });
string_enum!(ScopeModifier {
    None = "",
    Public = "Public",
    Private = "Private",
    Friend = "Friend",
    Dim = "Dim",
    Global = "Global",
    Static = "Static",
});
string_enum!(PropertyKind { Get = "Get", Let = "Let", Set = "Set" });
string_enum!(ExitKind { Sub = "Sub", Function = "Function", Do = "Do", For = "For", Property = "Property" });
string_enum!(OnErrorAction { None = "", Goto = "GoTo", Resume = "Resume", ResumeNext = "ResumeNext" });
string_enum!(OnBranchKind { Goto = "GoTo", Gosub = "GoSub" });
string_enum!(ParameterPassing { None = "", ByVal = "ByVal", ByRef = "ByRef" });

crate::script_nodes! {
    pub enum Vba {
        ErrorNode = "VbaErrorNode" { text: String, message: String },
        Identifier = "VbaIdentifier" { name: String },
        MeExpression = "VbaMeExpression" {},
        IntegerLiteral = "VbaIntegerLiteral" { value: Number, raw: String },
        FloatLiteral = "VbaFloatLiteral" { value: f64, raw: String },
        StringLiteral = "VbaStringLiteral" { value: String, raw: String },
        DateLiteral = "VbaDateLiteral" { raw: String },
        BooleanLiteral = "VbaBooleanLiteral" { value: bool },
        NothingLiteral = "VbaNothingLiteral" {},
        NullLiteral = "VbaNullLiteral" {},
        EmptyLiteral = "VbaEmptyLiteral" {},
        BinaryExpression = "VbaBinaryExpression" {
            #[child] left: Option<NodeId>,
            operator: String,
            #[child] right: Option<NodeId>,
        },
        UnaryExpression = "VbaUnaryExpression" { operator: String, #[child] operand: Option<NodeId> },
        NamedArgument = "VbaNamedArgument" { name: String, #[child] expression: Option<NodeId> },
        ByValArgument = "VbaByValArgument" { #[child] expression: Option<NodeId> },
        CallExpression = "VbaCallExpression" {
            #[child] callee: Option<NodeId>,
            #[child] arguments: Vec<Option<NodeId>>,
        },
        MemberAccess = "VbaMemberAccess" { #[child] object: Option<NodeId>, member: String },
        BangAccess = "VbaBangAccess" { #[child] object: Option<NodeId>, member: String },
        NewExpression = "VbaNewExpression" { #[child] class_name: Option<NodeId> },
        TypeOfIsExpression = "VbaTypeOfIsExpression" {
            #[child] operand: Option<NodeId>,
            #[child] type_name: Option<NodeId>,
        },
        ParenExpression = "VbaParenExpression" { #[child] expression: Option<NodeId> },
        RangeExpression = "VbaRangeExpression" { #[child] start: Option<NodeId>, #[child] end: Option<NodeId> },
        Module = "VbaModule" (program) { #[child] body: Vec<NodeId> },
        OptionStatement = "VbaOptionStatement" { keyword: String, value: String },
        DeclareStatement = "VbaDeclareStatement" {
            scope: ScopeModifier,
            name: String,
            lib: String,
            alias: String,
            is_function: bool,
            #[child] params: Vec<NodeId>,
            return_type: String,
        },
        TypeDefinition = "VbaTypeDefinition" { scope: ScopeModifier, name: String, #[child] members: Vec<NodeId> },
        EnumDefinition = "VbaEnumDefinition" { scope: ScopeModifier, name: String, #[child] members: Vec<NodeId> },
        EnumMember = "VbaEnumMember" { name: String, #[child] value: Option<NodeId> },
        ConstDeclarator = "VbaConstDeclarator" { name: String, type_name: String, #[child] value: Option<NodeId> },
        ConstDeclaration = "VbaConstDeclaration" { scope: ScopeModifier, #[child] declarators: Vec<NodeId> },
        VariableDeclarator = "VbaVariableDeclarator" {
            name: String,
            type_name: String,
            is_array: bool,
            #[child] bounds: Vec<NodeId>,
            is_new: bool,
            with_events: bool,
        },
        VariableDeclaration = "VbaVariableDeclaration" { scope: ScopeModifier, #[child] declarators: Vec<NodeId> },
        EventDeclaration = "VbaEventDeclaration" { scope: ScopeModifier, name: String, #[child] params: Vec<NodeId> },
        Parameter = "VbaParameter" {
            name: String,
            passing: ParameterPassing,
            type_name: String,
            is_optional: bool,
            is_paramarray: bool,
            #[child] default: Option<NodeId>,
            is_array: bool,
        },
        SubDeclaration = "VbaSubDeclaration" {
            scope: ScopeModifier,
            name: String,
            #[child] params: Vec<NodeId>,
            #[child] body: Vec<NodeId>,
            is_static: bool,
        },
        FunctionDeclaration = "VbaFunctionDeclaration" {
            scope: ScopeModifier,
            name: String,
            #[child] params: Vec<NodeId>,
            #[child] body: Vec<NodeId>,
            is_static: bool,
            return_type: String,
        },
        PropertyDeclaration = "VbaPropertyDeclaration" {
            scope: ScopeModifier,
            name: String,
            #[child] params: Vec<NodeId>,
            #[child] body: Vec<NodeId>,
            is_static: bool,
            kind: PropertyKind,
            return_type: String,
        },
        ExpressionStatement = "VbaExpressionStatement" {
            #[child] expression: Option<NodeId>,
            #[child] arguments: Vec<Option<NodeId>>,
        },
        CallStatement = "VbaCallStatement" { #[child] callee: Option<NodeId>, #[child] arguments: Vec<Option<NodeId>> },
        LetStatement = "VbaLetStatement" {
            #[child] target: Option<NodeId>,
            #[child] value: Option<NodeId>,
            explicit: bool,
            keyword: String,
        },
        SetStatement = "VbaSetStatement" { #[child] target: Option<NodeId>, #[child] value: Option<NodeId> },
        ElseIfClause = "VbaElseIfClause" { #[child] condition: Option<NodeId>, #[child] body: Vec<NodeId> },
        IfStatement = "VbaIfStatement" {
            #[child] condition: Option<NodeId>,
            #[child] body: Vec<NodeId>,
            #[child] elseif_clauses: Vec<NodeId>,
            #[child] else_body: Vec<NodeId>,
            single_line: bool,
        },
        ForStatement = "VbaForStatement" {
            #[child] variable: Option<NodeId>,
            #[child] start: Option<NodeId>,
            #[child] end: Option<NodeId>,
            #[child] step: Option<NodeId>,
            #[child] body: Vec<NodeId>,
        },
        ForEachStatement = "VbaForEachStatement" {
            #[child] variable: Option<NodeId>,
            #[child] collection: Option<NodeId>,
            #[child] body: Vec<NodeId>,
        },
        DoLoopStatement = "VbaDoLoopStatement" {
            #[child] condition: Option<NodeId>,
            condition_type: Option<LoopConditionType>,
            condition_position: Option<LoopConditionPosition>,
            #[child] body: Vec<NodeId>,
        },
        WhileStatement = "VbaWhileStatement" { #[child] condition: Option<NodeId>, #[child] body: Vec<NodeId> },
        CaseClause = "VbaCaseClause" { #[child] tests: Vec<NodeId>, #[child] body: Vec<NodeId>, is_else: bool },
        SelectCaseStatement = "VbaSelectCaseStatement" { #[child] expression: Option<NodeId>, #[child] cases: Vec<NodeId> },
        WithStatement = "VbaWithStatement" { #[child] object: Option<NodeId>, #[child] body: Vec<NodeId> },
        GotoStatement = "VbaGotoStatement" { label: String },
        GosubStatement = "VbaGosubStatement" { label: String },
        OnErrorStatement = "VbaOnErrorStatement" { action: OnErrorAction, label: String },
        OnBranchStatement = "VbaOnBranchStatement" {
            #[child] expression: Option<NodeId>,
            kind: OnBranchKind,
            labels: Vec<String>,
        },
        ExitStatement = "VbaExitStatement" { kind: ExitKind },
        ReturnStatement = "VbaReturnStatement" {},
        RedimStatement = "VbaRedimStatement" { preserve: bool, #[child] declarators: Vec<NodeId> },
        EraseStatement = "VbaEraseStatement" { #[child] targets: Vec<NodeId> },
        RaiseEventStatement = "VbaRaiseEventStatement" { name: String, #[child] arguments: Vec<NodeId> },
        LabelStatement = "VbaLabelStatement" { label: String },
        StopStatement = "VbaStopStatement" {},
        EndStatement = "VbaEndStatement" {},
        DebugPrintStatement = "VbaDebugPrintStatement" {
            method: String,
            #[child] arguments: Vec<NodeId>,
            separators: Vec<String>,
        },
        ResumeStatement = "VbaResumeStatement" { label: String },
        ImplementsStatement = "VbaImplementsStatement" { name: String },
    }
}

/// The value of an integer literal node. The parser stores an integer; a transform of the
/// reference can store a complex number there (see `make_numeric_literal`), which only its text
/// shows.
#[derive(Clone, Debug, PartialEq)]
pub enum Number {
    Int(BigInt),
    Complex(f64, f64),
}

impl Vba {
    /// `isinstance(node, VbaProcedureDeclaration)`.
    pub fn is_procedure(&self) -> bool {
        matches!(self, Vba::SubDeclaration { .. } | Vba::FunctionDeclaration { .. } | Vba::PropertyDeclaration { .. })
    }

    /// The name of a procedure declaration.
    pub fn procedure_name(&self) -> Option<&str> {
        match self {
            Vba::SubDeclaration { name, .. } | Vba::FunctionDeclaration { name, .. } | Vba::PropertyDeclaration { name, .. } => Some(name),
            _ => None,
        }
    }

    /// The parameters of a procedure declaration.
    pub fn procedure_params(&self) -> Option<&[NodeId]> {
        match self {
            Vba::SubDeclaration { params, .. } | Vba::FunctionDeclaration { params, .. } | Vba::PropertyDeclaration { params, .. } => {
                Some(params)
            }
            _ => None,
        }
    }

    /// The body of a procedure declaration.
    pub fn procedure_body(&self) -> Option<&[NodeId]> {
        match self {
            Vba::SubDeclaration { body, .. } | Vba::FunctionDeclaration { body, .. } | Vba::PropertyDeclaration { body, .. } => Some(body),
            _ => None,
        }
    }

    /// The name of an identifier node.
    pub fn identifier(&self) -> Option<&str> {
        match self {
            Vba::Identifier { name } => Some(name),
            _ => None,
        }
    }

    /// Whether the node class derives from `Statement` in the reference.
    pub fn is_statement(&self) -> bool {
        matches!(
            self,
            Vba::ErrorNode { .. }
                | Vba::OptionStatement { .. }
                | Vba::DeclareStatement { .. }
                | Vba::TypeDefinition { .. }
                | Vba::EnumDefinition { .. }
                | Vba::ConstDeclaration { .. }
                | Vba::VariableDeclaration { .. }
                | Vba::EventDeclaration { .. }
                | Vba::SubDeclaration { .. }
                | Vba::FunctionDeclaration { .. }
                | Vba::PropertyDeclaration { .. }
                | Vba::ExpressionStatement { .. }
                | Vba::CallStatement { .. }
                | Vba::LetStatement { .. }
                | Vba::SetStatement { .. }
                | Vba::IfStatement { .. }
                | Vba::ForStatement { .. }
                | Vba::ForEachStatement { .. }
                | Vba::DoLoopStatement { .. }
                | Vba::WhileStatement { .. }
                | Vba::SelectCaseStatement { .. }
                | Vba::WithStatement { .. }
                | Vba::GotoStatement { .. }
                | Vba::GosubStatement { .. }
                | Vba::OnErrorStatement { .. }
                | Vba::OnBranchStatement { .. }
                | Vba::ExitStatement { .. }
                | Vba::ReturnStatement { .. }
                | Vba::RedimStatement { .. }
                | Vba::EraseStatement { .. }
                | Vba::RaiseEventStatement { .. }
                | Vba::LabelStatement { .. }
                | Vba::StopStatement { .. }
                | Vba::EndStatement { .. }
                | Vba::DebugPrintStatement { .. }
                | Vba::ResumeStatement { .. }
                | Vba::ImplementsStatement { .. }
        )
    }
}

/// The name of the kind of a node, for messages.
pub fn kind_name(tree: &VbaTree, node: NodeId) -> &'static str {
    tree.kind(node).name()
}
