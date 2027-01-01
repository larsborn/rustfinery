//! The AutoIt3 syntax tree: a port of `refinery.lib.scripts.au3.model`.
//!
//! Every node class of the reference is a variant of [`Au3`]; its fields stand in the order of
//! the dataclass. Two fields of the reference are a list or `None`; they are a list and a flag
//! here (`else_body`/`has_else`, `values`/`has_values`), because a child list of the tree is
//! always a list.

use num_bigint::BigInt;

use crate::scripts::base::{Kind, NodeId, Tree};

pub type Au3Tree = Tree<Au3>;

/// `Au3ScopeKind`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum ScopeKind {
    Dim,
    Local,
    Global,
}

impl ScopeKind {
    /// The value of the enumeration member in the reference.
    pub fn value(self) -> &'static str {
        match self {
            ScopeKind::Dim => "Dim",
            ScopeKind::Local => "Local",
            ScopeKind::Global => "Global",
        }
    }
}

crate::script_nodes! {
    pub enum Au3 {
        /// `errors` is not a child field in the reference: `_classify_fields(Au3Script)` names
        /// `body` alone (the annotation names a class defined later), so no walk meets the
        /// records of the parser and a repair record has no parent.
        Script = "Au3Script" (program) { #[child] body: Vec<NodeId>, errors: Vec<NodeId> },
        ErrorNode = "Au3ErrorNode" { text: String, message: String },
        Directive = "Au3Directive" { text: String },
        Include = "Au3Include" { library: bool, path: String },
        IncludeOnce = "Au3IncludeOnce" {},
        /// `value` is the value of the literal, saturated at the bounds of a signed 64-bit
        /// integer: nothing reads more of it.
        IntLiteral = "Au3IntLiteral" { value: i64, raw: String },
        FloatLiteral = "Au3FloatLiteral" { value: f64, raw: String },
        StringLiteral = "Au3StringLiteral" { value: String, raw: String },
        BooleanLiteral = "Au3BooleanLiteral" { value: bool },
        NullLiteral = "Au3NullLiteral" {},
        DefaultLiteral = "Au3DefaultLiteral" {},
        Variable = "Au3Variable" { name: String, raw: String },
        Macro = "Au3Macro" { name: String, raw: String },
        Identifier = "Au3Identifier" { name: String, raw: String },
        BinaryExpression = "Au3BinaryExpression" {
            operator: &'static str,
            #[child] left: Option<NodeId>,
            #[child] right: Option<NodeId>,
        },
        UnaryExpression = "Au3UnaryExpression" { operator: &'static str, #[child] operand: Option<NodeId> },
        Assignment = "Au3Assignment" {
            #[child] target: Option<NodeId>,
            operator: &'static str,
            #[child] value: Option<NodeId>,
        },
        Ternary = "Au3Ternary" {
            #[child] condition: Option<NodeId>,
            #[child] consequent: Option<NodeId>,
            #[child] alternate: Option<NodeId>,
        },
        ParenExpression = "Au3ParenExpression" { #[child] expression: Option<NodeId> },
        Call = "Au3Call" { #[child] callee: Option<NodeId>, #[child] arguments: Vec<NodeId> },
        ArrayAccess = "Au3ArrayAccess" { #[child] array: Option<NodeId>, #[child] index: Option<NodeId> },
        MemberAccess = "Au3MemberAccess" { #[child] object: Option<NodeId>, member: String, raw: String },
        WithMember = "Au3WithMember" { member: String, raw: String },
        ArrayLiteral = "Au3ArrayLiteral" { #[child] elements: Vec<NodeId> },
        CaseRange = "Au3CaseRange" { #[child] start: Option<NodeId>, #[child] end: Option<NodeId> },
        ExpressionStatement = "Au3ExpressionStatement" { #[child] expression: Option<NodeId> },
        IfStatement = "Au3IfStatement" {
            #[child] test: Option<NodeId>,
            #[child] body: Vec<NodeId>,
            #[child] elseifs: Vec<NodeId>,
            #[child] else_body: Vec<NodeId>,
            has_else: bool,
        },
        ElseIf = "Au3ElseIf" { #[child] test: Option<NodeId>, #[child] body: Vec<NodeId> },
        WhileStatement = "Au3WhileStatement" { #[child] test: Option<NodeId>, #[child] body: Vec<NodeId> },
        DoUntilStatement = "Au3DoUntilStatement" { #[child] body: Vec<NodeId>, #[child] test: Option<NodeId> },
        ForStatement = "Au3ForStatement" {
            #[child] variable: Option<NodeId>,
            #[child] start: Option<NodeId>,
            #[child] limit: Option<NodeId>,
            #[child] step: Option<NodeId>,
            #[child] body: Vec<NodeId>,
        },
        ForInStatement = "Au3ForInStatement" {
            #[child] variable: Option<NodeId>,
            #[child] iterable: Option<NodeId>,
            #[child] body: Vec<NodeId>,
        },
        SelectStatement = "Au3SelectStatement" { #[child] cases: Vec<NodeId> },
        SelectCase = "Au3SelectCase" { #[child] test: Option<NodeId>, #[child] body: Vec<NodeId> },
        SwitchStatement = "Au3SwitchStatement" { #[child] discriminant: Option<NodeId>, #[child] cases: Vec<NodeId> },
        SwitchCase = "Au3SwitchCase" { #[child] values: Vec<NodeId>, has_values: bool, #[child] body: Vec<NodeId> },
        WithStatement = "Au3WithStatement" { #[child] object: Option<NodeId>, #[child] body: Vec<NodeId> },
        VariableDeclaration = "Au3VariableDeclaration" {
            #[child] declarations: Vec<NodeId>,
            scope: Option<ScopeKind>,
            is_const: bool,
            is_static: bool,
        },
        VariableDeclarator = "Au3VariableDeclarator" {
            #[child] variable: Option<NodeId>,
            #[child] dimensions: Vec<Option<NodeId>>,
            #[child] initializer: Option<NodeId>,
        },
        EnumDeclaration = "Au3EnumDeclaration" {
            #[child] declarations: Vec<NodeId>,
            scope: Option<ScopeKind>,
            is_const: bool,
            step_operator: &'static str,
            step_value: BigInt,
        },
        EnumDeclarator = "Au3EnumDeclarator" { #[child] variable: Option<NodeId>, #[child] initializer: Option<NodeId> },
        ReDimStatement = "Au3ReDimStatement" { #[child] targets: Vec<NodeId> },
        ReDimTarget = "Au3ReDimTarget" { #[child] variable: Option<NodeId>, #[child] dimensions: Vec<NodeId> },
        FunctionDeclaration = "Au3FunctionDeclaration" {
            #[child] name: Option<NodeId>,
            #[child] params: Vec<NodeId>,
            #[child] body: Vec<NodeId>,
            is_volatile: bool,
        },
        Parameter = "Au3Parameter" {
            #[child] variable: Option<NodeId>,
            by_ref: bool,
            is_const: bool,
            #[child] default: Option<NodeId>,
        },
        ReturnStatement = "Au3ReturnStatement" { #[child] value: Option<NodeId> },
        ExitStatement = "Au3ExitStatement" { #[child] code: Option<NodeId> },
        ExitLoopStatement = "Au3ExitLoopStatement" { #[child] level: Option<NodeId> },
        ContinueLoopStatement = "Au3ContinueLoopStatement" { #[child] level: Option<NodeId> },
        ContinueCaseStatement = "Au3ContinueCaseStatement" {},
    }
}

impl Au3 {
    /// `isinstance(node, Expression)`.
    pub fn is_expression(&self) -> bool {
        matches!(
            self,
            Au3::ErrorNode { .. }
                | Au3::IntLiteral { .. }
                | Au3::FloatLiteral { .. }
                | Au3::StringLiteral { .. }
                | Au3::BooleanLiteral { .. }
                | Au3::NullLiteral {}
                | Au3::DefaultLiteral {}
                | Au3::Variable { .. }
                | Au3::Macro { .. }
                | Au3::Identifier { .. }
                | Au3::BinaryExpression { .. }
                | Au3::UnaryExpression { .. }
                | Au3::Assignment { .. }
                | Au3::Ternary { .. }
                | Au3::ParenExpression { .. }
                | Au3::Call { .. }
                | Au3::ArrayAccess { .. }
                | Au3::MemberAccess { .. }
                | Au3::WithMember { .. }
                | Au3::ArrayLiteral { .. }
        )
    }

    /// `isinstance(node, Statement)`.
    pub fn is_statement(&self) -> bool {
        matches!(
            self,
            Au3::ErrorNode { .. }
                | Au3::Directive { .. }
                | Au3::Include { .. }
                | Au3::IncludeOnce {}
                | Au3::ExpressionStatement { .. }
                | Au3::IfStatement { .. }
                | Au3::WhileStatement { .. }
                | Au3::DoUntilStatement { .. }
                | Au3::ForStatement { .. }
                | Au3::ForInStatement { .. }
                | Au3::SelectStatement { .. }
                | Au3::SwitchStatement { .. }
                | Au3::WithStatement { .. }
                | Au3::VariableDeclaration { .. }
                | Au3::EnumDeclaration { .. }
                | Au3::ReDimStatement { .. }
                | Au3::FunctionDeclaration { .. }
                | Au3::ReturnStatement { .. }
                | Au3::ExitStatement { .. }
                | Au3::ExitLoopStatement { .. }
                | Au3::ContinueLoopStatement { .. }
                | Au3::ContinueCaseStatement {}
        )
    }
}

/// Reads of the tree that the ports of the analysis and of the transforms share.
pub trait Au3Read {
    /// The name of a variable node.
    fn variable_name(&self, node: NodeId) -> Option<&str>;
    /// The name of the variable in the field `variable` of a declarator, an enum entry, a
    /// parameter, a `ReDim` target or a loop.
    fn declared_name(&self, node: NodeId) -> Option<&str>;
    /// The variable node in the field `variable` of such a node.
    fn declared_variable(&self, node: NodeId) -> Option<NodeId>;
    /// The lowercase name of a function declaration.
    fn function_name(&self, function: NodeId) -> Option<&str>;
    fn is_variable(&self, node: NodeId) -> bool;
    fn is_call(&self, node: NodeId) -> bool;
    fn is_function(&self, node: NodeId) -> bool;
    /// The value of a string literal node.
    fn string_value(&self, node: NodeId) -> Option<&str>;
    /// The body of a script, a function or any other node with a field `body`.
    fn body(&self, node: NodeId) -> &[NodeId];
    fn params(&self, function: NodeId) -> &[NodeId];
    fn arguments(&self, call: NodeId) -> &[NodeId];
}

impl Au3Read for Au3Tree {
    fn variable_name(&self, node: NodeId) -> Option<&str> {
        match self.kind(node) {
            Au3::Variable { name, .. } => Some(name),
            _ => None,
        }
    }

    fn declared_variable(&self, node: NodeId) -> Option<NodeId> {
        match self.kind(node) {
            Au3::VariableDeclarator { variable, .. }
            | Au3::EnumDeclarator { variable, .. }
            | Au3::Parameter { variable, .. }
            | Au3::ReDimTarget { variable, .. }
            | Au3::ForStatement { variable, .. }
            | Au3::ForInStatement { variable, .. } => *variable,
            _ => None,
        }
    }

    fn declared_name(&self, node: NodeId) -> Option<&str> {
        self.declared_variable(node).and_then(|v| self.variable_name(v))
    }

    fn function_name(&self, function: NodeId) -> Option<&str> {
        match self.kind(function) {
            Au3::FunctionDeclaration { name: Some(name), .. } => match self.kind(*name) {
                Au3::Identifier { name, .. } => Some(name),
                _ => None,
            },
            _ => None,
        }
    }

    fn is_variable(&self, node: NodeId) -> bool {
        matches!(self.kind(node), Au3::Variable { .. })
    }

    fn is_call(&self, node: NodeId) -> bool {
        matches!(self.kind(node), Au3::Call { .. })
    }

    fn is_function(&self, node: NodeId) -> bool {
        matches!(self.kind(node), Au3::FunctionDeclaration { .. })
    }

    fn string_value(&self, node: NodeId) -> Option<&str> {
        match self.kind(node) {
            Au3::StringLiteral { value, .. } => Some(value),
            _ => None,
        }
    }

    fn body(&self, node: NodeId) -> &[NodeId] {
        match self.kind(node) {
            Au3::Script { body, .. }
            | Au3::IfStatement { body, .. }
            | Au3::ElseIf { body, .. }
            | Au3::WhileStatement { body, .. }
            | Au3::DoUntilStatement { body, .. }
            | Au3::ForStatement { body, .. }
            | Au3::ForInStatement { body, .. }
            | Au3::SelectCase { body, .. }
            | Au3::SwitchCase { body, .. }
            | Au3::WithStatement { body, .. }
            | Au3::FunctionDeclaration { body, .. } => body,
            _ => &[],
        }
    }

    fn params(&self, function: NodeId) -> &[NodeId] {
        match self.kind(function) {
            Au3::FunctionDeclaration { params, .. } => params,
            _ => &[],
        }
    }

    fn arguments(&self, call: NodeId) -> &[NodeId] {
        match self.kind(call) {
            Au3::Call { arguments, .. } => arguments,
            _ => &[],
        }
    }
}

/// The marker that keeps [`Kind`] in use where only the macro refers to it.
#[allow(dead_code)]
fn _kind_is_implemented<K: Kind>() {}
#[allow(dead_code)]
fn _au3_is_a_kind() {
    _kind_is_implemented::<Au3>()
}
