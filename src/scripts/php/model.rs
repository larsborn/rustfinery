//! The PHP syntax tree: a port of `refinery.lib.scripts.php.model`.
//!
//! Every node class of the reference is a variant of [`Php`]; its fields stand in the order of
//! the dataclass. Three things are spelled differently than in the reference:
//!
//! - The fields `type` and `trait` are keywords here and are called `type_` and `trait_`.
//! - A child list that may be `None` in the reference (`PhpIf.alternate`, `PhpTry.finally_body`,
//!   `PhpNamespace.body`, `PhpDeclare.body`) is a list and a flag `has_...` next to it, because
//!   the tree has no slot for an optional list. The flag is false exactly when the reference
//!   holds `None`, and the list is empty then.
//! - `PhpClone` is the variant `CloneExpr`.

use num_bigint::BigInt;

use crate::scripts::base::{NodeId, Tree};

pub type PhpTree = Tree<Php>;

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
        }
    };
}

string_enum!(
    /// `PhpNameKind`.
    NameKind { Unqualified = "unqualified", Qualified = "qualified", FullyQualified = "fully-qualified", Relative = "relative" }
);
string_enum!(
    /// `PhpUseKind`.
    UseKind { Normal = "normal", Function = "function", Constant = "const" }
);
string_enum!(
    /// `PhpVisibility`.
    Visibility { Public = "public", Protected = "protected", Private = "private" }
);
string_enum!(
    /// `PhpClassKind`.
    ClassKind { Class = "class", Interface = "interface", Trait = "trait", Enum = "enum" }
);

crate::script_nodes! {
    pub enum Php {
        Script = "PhpScript" (program) { #[child] body: Vec<NodeId>, #[child] errors: Vec<NodeId> },
        ErrorNode = "PhpErrorNode" { text: String, message: String },
        Name = "PhpName" { parts: Vec<String>, kind: NameKind },
        Identifier = "PhpIdentifier" { name: String },
        Variable = "PhpVariable" { name: String },
        VariableVariable = "PhpVariableVariable" { #[child] expression: Option<NodeId> },
        IntLiteral = "PhpIntLiteral" { value: BigInt, raw: String },
        FloatLiteral = "PhpFloatLiteral" { value: f64, raw: String },
        StringLiteral = "PhpStringLiteral" { value: String, raw: String },
        InterpolatedString = "PhpInterpolatedString" { raw: String },
        Heredoc = "PhpHeredoc" { raw: String, nowdoc: bool },
        ShellExec = "PhpShellExec" { raw: String },
        BooleanLiteral = "PhpBooleanLiteral" { value: bool, raw: String },
        NullLiteral = "PhpNullLiteral" { raw: String },
        MagicConstant = "PhpMagicConstant" { name: String },
        Array = "PhpArray" { #[child] items: Vec<Option<NodeId>>, short: bool },
        ArrayItem = "PhpArrayItem" { #[child] value: Option<NodeId>, #[child] key: Option<NodeId>, by_ref: bool, spread: bool },
        BinaryExpression = "PhpBinaryExpression" { operator: String, #[child] left: Option<NodeId>, #[child] right: Option<NodeId> },
        UnaryExpression = "PhpUnaryExpression" { operator: String, #[child] operand: Option<NodeId> },
        UpdateExpression = "PhpUpdateExpression" { operator: String, #[child] operand: Option<NodeId>, prefix: bool },
        CastExpression = "PhpCastExpression" { cast: String, #[child] operand: Option<NodeId> },
        ErrorSuppress = "PhpErrorSuppress" { #[child] operand: Option<NodeId> },
        Assignment = "PhpAssignment" { operator: String, #[child] target: Option<NodeId>, #[child] value: Option<NodeId>, by_ref: bool },
        Ternary = "PhpTernary" { #[child] condition: Option<NodeId>, #[child] consequent: Option<NodeId>, #[child] alternate: Option<NodeId> },
        ParenExpression = "PhpParenExpression" { #[child] expression: Option<NodeId> },
        Instanceof = "PhpInstanceof" { #[child] operand: Option<NodeId>, #[child] class_name: Option<NodeId> },
        Arg = "PhpArg" { #[child] value: Option<NodeId>, name: Option<String>, spread: bool, by_ref: bool },
        FirstClassCallable = "PhpFirstClassCallable" {},
        FunctionCall = "PhpFunctionCall" { #[child] callee: Option<NodeId>, #[child] args: Vec<NodeId>, first_class_callable: bool },
        MethodCall = "PhpMethodCall" {
            #[child] receiver: Option<NodeId>,
            #[child] method: Option<NodeId>,
            #[child] args: Vec<NodeId>,
            nullsafe: bool,
            first_class_callable: bool,
        },
        StaticCall = "PhpStaticCall" {
            #[child] class_name: Option<NodeId>,
            #[child] method: Option<NodeId>,
            #[child] args: Vec<NodeId>,
            first_class_callable: bool,
        },
        New = "PhpNew" { #[child] class_name: Option<NodeId>, #[child] args: Vec<NodeId>, has_parens: bool },
        NewAnonymous = "PhpNewAnonymous" { #[child] args: Vec<NodeId>, #[child] declaration: Option<NodeId>, has_parens: bool },
        CloneExpr = "PhpClone" { #[child] operand: Option<NodeId> },
        PropertyFetch = "PhpPropertyFetch" { #[child] receiver: Option<NodeId>, #[child] name: Option<NodeId>, nullsafe: bool },
        StaticPropertyFetch = "PhpStaticPropertyFetch" { #[child] class_name: Option<NodeId>, #[child] name: Option<NodeId> },
        ClassConstFetch = "PhpClassConstFetch" { #[child] class_name: Option<NodeId>, #[child] name: Option<NodeId> },
        ArrayDimFetch = "PhpArrayDimFetch" { #[child] receiver: Option<NodeId>, #[child] index: Option<NodeId> },
        Closure = "PhpClosure" {
            #[child] params: Vec<NodeId>,
            #[child] uses: Vec<NodeId>,
            #[child] return_type: Option<NodeId>,
            #[child] body: Option<NodeId>,
            is_static: bool,
            by_ref: bool,
            #[child] attributes: Vec<NodeId>,
        },
        ClosureUse = "PhpClosureUse" { #[child] variable: Option<NodeId>, by_ref: bool },
        ArrowFunction = "PhpArrowFunction" {
            #[child] params: Vec<NodeId>,
            #[child] return_type: Option<NodeId>,
            #[child] body: Option<NodeId>,
            is_static: bool,
            by_ref: bool,
            #[child] attributes: Vec<NodeId>,
        },
        Match = "PhpMatch" { #[child] subject: Option<NodeId>, #[child] arms: Vec<NodeId> },
        MatchArm = "PhpMatchArm" { #[child] conditions: Vec<NodeId>, #[child] body: Option<NodeId>, is_default: bool },
        List = "PhpList" { #[child] items: Vec<Option<NodeId>>, short: bool },
        Isset = "PhpIsset" { #[child] variables: Vec<NodeId> },
        Empty = "PhpEmpty" { #[child] operand: Option<NodeId> },
        Eval = "PhpEval" { #[child] operand: Option<NodeId> },
        Include = "PhpInclude" { kind: String, #[child] operand: Option<NodeId> },
        Exit = "PhpExit" { #[child] operand: Option<NodeId>, keyword: String },
        Print = "PhpPrint" { #[child] operand: Option<NodeId> },
        ThrowExpression = "PhpThrowExpression" { #[child] operand: Option<NodeId> },
        Yield = "PhpYield" { #[child] key: Option<NodeId>, #[child] value: Option<NodeId> },
        YieldFrom = "PhpYieldFrom" { #[child] operand: Option<NodeId> },
        ConstFetch = "PhpConstFetch" { #[child] name: Option<NodeId> },
        NullableType = "PhpNullableType" { #[child] type_: Option<NodeId> },
        UnionType = "PhpUnionType" { #[child] types: Vec<NodeId> },
        IntersectionType = "PhpIntersectionType" { #[child] types: Vec<NodeId> },
        Param = "PhpParam" {
            name: String,
            #[child] type_: Option<NodeId>,
            #[child] default: Option<NodeId>,
            by_ref: bool,
            variadic: bool,
            visibility: Option<Visibility>,
            readonly: bool,
            #[child] attributes: Vec<NodeId>,
        },
        Attribute = "PhpAttribute" { #[child] name: Option<NodeId>, #[child] args: Vec<NodeId> },
        AttributeGroup = "PhpAttributeGroup" { #[child] attributes: Vec<NodeId> },
        ExpressionStatement = "PhpExpressionStatement" { #[child] expression: Option<NodeId> },
        InlineHtml = "PhpInlineHTML" { value: String },
        EchoTagStatement = "PhpEchoTagStatement" { #[child] expressions: Vec<NodeId> },
        Echo = "PhpEcho" { #[child] expressions: Vec<NodeId> },
        Block = "PhpBlock" { #[child] body: Vec<NodeId> },
        If = "PhpIf" {
            #[child] condition: Option<NodeId>,
            #[child] consequent: Vec<NodeId>,
            #[child] elseifs: Vec<NodeId>,
            #[child] alternate: Vec<NodeId>,
            has_alternate: bool,
            alternative_syntax: bool,
        },
        ElseIf = "PhpElseIf" { #[child] condition: Option<NodeId>, #[child] body: Vec<NodeId> },
        While = "PhpWhile" { #[child] condition: Option<NodeId>, #[child] body: Vec<NodeId>, alternative_syntax: bool },
        DoWhile = "PhpDoWhile" { #[child] body: Vec<NodeId>, #[child] condition: Option<NodeId> },
        For = "PhpFor" {
            #[child] init: Vec<NodeId>,
            #[child] condition: Vec<NodeId>,
            #[child] update: Vec<NodeId>,
            #[child] body: Vec<NodeId>,
            alternative_syntax: bool,
        },
        Foreach = "PhpForeach" {
            #[child] subject: Option<NodeId>,
            #[child] key: Option<NodeId>,
            #[child] value: Option<NodeId>,
            by_ref: bool,
            #[child] body: Vec<NodeId>,
            alternative_syntax: bool,
        },
        Switch = "PhpSwitch" { #[child] subject: Option<NodeId>, #[child] cases: Vec<NodeId>, alternative_syntax: bool },
        Case = "PhpCase" { #[child] test: Option<NodeId>, #[child] body: Vec<NodeId> },
        Break = "PhpBreak" { #[child] level: Option<NodeId> },
        Continue = "PhpContinue" { #[child] level: Option<NodeId> },
        Return = "PhpReturn" { #[child] value: Option<NodeId> },
        Goto = "PhpGoto" { label: String },
        Label = "PhpLabel" { name: String },
        ThrowStatement = "PhpThrowStatement" { #[child] operand: Option<NodeId> },
        Try = "PhpTry" { #[child] body: Vec<NodeId>, #[child] catches: Vec<NodeId>, #[child] finally_body: Vec<NodeId>, has_finally: bool },
        Catch = "PhpCatch" { #[child] types: Vec<NodeId>, #[child] variable: Option<NodeId>, #[child] body: Vec<NodeId> },
        Unset = "PhpUnset" { #[child] variables: Vec<NodeId> },
        Global = "PhpGlobal" { #[child] variables: Vec<NodeId> },
        StaticVar = "PhpStaticVar" { #[child] declarations: Vec<NodeId> },
        StaticVarDeclaration = "PhpStaticVarDeclaration" { #[child] variable: Option<NodeId>, #[child] default: Option<NodeId> },
        Nop = "PhpNop" {},
        HaltCompiler = "PhpHaltCompiler" { remainder: String },
        FunctionDeclaration = "PhpFunctionDeclaration" {
            name: String,
            #[child] params: Vec<NodeId>,
            #[child] return_type: Option<NodeId>,
            #[child] body: Option<NodeId>,
            by_ref: bool,
            #[child] attributes: Vec<NodeId>,
        },
        Class = "PhpClass" {
            name: String,
            kind: ClassKind,
            #[child] extends: Vec<NodeId>,
            #[child] implements: Vec<NodeId>,
            #[child] members: Vec<NodeId>,
            modifiers: Vec<String>,
            #[child] enum_backing_type: Option<NodeId>,
            #[child] attributes: Vec<NodeId>,
        },
        ClassConst = "PhpClassConst" {
            #[child] consts: Vec<NodeId>,
            modifiers: Vec<String>,
            #[child] type_: Option<NodeId>,
            #[child] attributes: Vec<NodeId>,
        },
        ConstDeclaration = "PhpConstDeclaration" { name: String, #[child] value: Option<NodeId> },
        Property = "PhpProperty" {
            #[child] props: Vec<NodeId>,
            modifiers: Vec<String>,
            #[child] type_: Option<NodeId>,
            #[child] attributes: Vec<NodeId>,
        },
        PropertyDeclaration = "PhpPropertyDeclaration" { #[child] variable: Option<NodeId>, #[child] default: Option<NodeId> },
        ClassMethod = "PhpClassMethod" {
            name: String,
            #[child] params: Vec<NodeId>,
            #[child] return_type: Option<NodeId>,
            #[child] body: Option<NodeId>,
            modifiers: Vec<String>,
            by_ref: bool,
            #[child] attributes: Vec<NodeId>,
        },
        EnumCase = "PhpEnumCase" { name: String, #[child] value: Option<NodeId>, #[child] attributes: Vec<NodeId> },
        TraitUse = "PhpTraitUse" { #[child] traits: Vec<NodeId>, #[child] adaptations: Vec<NodeId> },
        TraitAdaptation = "PhpTraitAdaptation" {
            #[child] trait_: Option<NodeId>,
            method: String,
            kind: String,
            new_name: Option<String>,
            new_modifier: Option<String>,
            #[child] insteadof: Vec<NodeId>,
        },
        Namespace = "PhpNamespace" { #[child] name: Option<NodeId>, #[child] body: Vec<NodeId>, has_body: bool },
        Use = "PhpUse" { #[child] uses: Vec<NodeId>, kind: UseKind },
        UseItem = "PhpUseItem" { #[child] name: Option<NodeId>, alias: Option<String>, kind: Option<UseKind> },
        GroupUse = "PhpGroupUse" { #[child] prefix: Option<NodeId>, #[child] uses: Vec<NodeId>, kind: UseKind },
        Const = "PhpConst" { #[child] consts: Vec<NodeId> },
        Declare = "PhpDeclare" { #[child] directives: Vec<NodeId>, #[child] body: Vec<NodeId>, has_body: bool, alternative_syntax: bool },
        DeclareDirective = "PhpDeclareDirective" { name: String, #[child] value: Option<NodeId> },
    }
}
