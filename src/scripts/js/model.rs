//! The JavaScript syntax tree: a port of `refinery.lib.scripts.js.model`.
//!
//! Every node class of the reference is a variant of [`Js`] named after the class without its
//! `Js` prefix (`JsBinaryExpression` is [`Js::BinaryExpression`]); child fields stand in the order
//! of the dataclass and value fields keep their names (`async` is `is_async` as in the reference,
//! `static` is `is_static`). A single child is an `Option<NodeId>`; a list that may hold holes
//! (`elements` of an array) is `Vec<Option<NodeId>>`.
//!
//! The base classes `Expression` and `Statement` are the predicates [`Js::is_expression`] and
//! [`Js::is_statement`]; `JsErrorNode` is both. The module-level helpers of the reference
//! (`strip_parens`, `code_context_within`, `names_a_property`, `static_string`, ...) are free
//! functions over a [`JsTree`].

use num_bigint::BigInt;

use super::numbers::{integer_of_numeral, js_number_to_string};
use crate::error::Result;
use crate::scripts::base::{NodeId, Tree};

pub type JsTree = Tree<Js>;

/// `JsPropertyKind`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum PropertyKind {
    Init,
    Get,
    Set,
}

impl PropertyKind {
    pub fn value(self) -> &'static str {
        match self {
            PropertyKind::Init => "init",
            PropertyKind::Get => "get",
            PropertyKind::Set => "set",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            PropertyKind::Init => "INIT",
            PropertyKind::Get => "GET",
            PropertyKind::Set => "SET",
        }
    }
}

/// `JsMethodKind`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum MethodKind {
    Method,
    Get,
    Set,
    Constructor,
}

impl MethodKind {
    pub fn value(self) -> &'static str {
        match self {
            MethodKind::Method => "method",
            MethodKind::Get => "get",
            MethodKind::Set => "set",
            MethodKind::Constructor => "constructor",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            MethodKind::Method => "METHOD",
            MethodKind::Get => "GET",
            MethodKind::Set => "SET",
            MethodKind::Constructor => "CONSTRUCTOR",
        }
    }
}

/// `JsVarKind`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum VarKind {
    Var,
    Let,
    Const,
}

impl VarKind {
    pub fn value(self) -> &'static str {
        match self {
            VarKind::Var => "var",
            VarKind::Let => "let",
            VarKind::Const => "const",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            VarKind::Var => "VAR",
            VarKind::Let => "LET",
            VarKind::Const => "CONST",
        }
    }
}

crate::script_nodes! {
    pub enum Js {
        /// A span of source the parser could not read, kept verbatim. It is both an expression and
        /// a statement, and the one `unparsed` node class.
        ErrorNode = "JsErrorNode" { text: String, message: String },
        /// A name; `raw` is the spelling where it differs from `name`, else empty.
        Identifier = "JsIdentifier" { name: String, raw: String },
        PrivateIdentifier = "JsPrivateIdentifier" { name: String, raw: String },
        NumericLiteral = "JsNumericLiteral" { value: f64, raw: String },
        BigIntLiteral = "JsBigIntLiteral" { raw: String },
        /// `value` is `None` where the literal denotes nothing.
        StringLiteral = "JsStringLiteral" { value: Option<String>, raw: String, terminated: bool },
        RegExpLiteral = "JsRegExpLiteral" { pattern: String, flags: String, raw: String, terminated: bool },
        TemplateLiteral = "JsTemplateLiteral" { #[child] quasis: Vec<NodeId>, #[child] expressions: Vec<NodeId> },
        TemplateElement = "JsTemplateElement" {
            value: Option<String>,
            raw: String,
            tail: bool,
            terminated: bool,
            opened: bool,
        },
        BooleanLiteral = "JsBooleanLiteral" { value: bool },
        NullLiteral = "JsNullLiteral" {},
        ThisExpression = "JsThisExpression" {},
        ArrayExpression = "JsArrayExpression" { #[child] elements: Vec<Option<NodeId>>, terminated: bool },
        ObjectExpression = "JsObjectExpression" { #[child] properties: Vec<NodeId>, terminated: bool },
        Property = "JsProperty" {
            #[child] key: Option<NodeId>,
            #[child] value: Option<NodeId>,
            computed: bool,
            shorthand: bool,
            method: bool,
            kind: PropertyKind,
        },
        SpreadElement = "JsSpreadElement" { #[child] argument: Option<NodeId> },
        FunctionExpression = "JsFunctionExpression" {
            #[child] id: Option<NodeId>,
            #[child] params: Vec<NodeId>,
            #[child] body: Option<NodeId>,
            generator: bool,
            is_async: bool,
            source_text: Option<String>,
            source_name: Option<String>,
        },
        ArrowFunctionExpression = "JsArrowFunctionExpression" {
            #[child] params: Vec<NodeId>,
            #[child] body: Option<NodeId>,
            is_async: bool,
            source_text: Option<String>,
            source_name: Option<String>,
        },
        Decorator = "JsDecorator" { #[child] expression: Option<NodeId> },
        ClassExpression = "JsClassExpression" {
            #[child] id: Option<NodeId>,
            #[child] super_class: Option<NodeId>,
            #[child] body: Option<NodeId>,
            #[child] decorators: Vec<NodeId>,
        },
        UnaryExpression = "JsUnaryExpression" { operator: String, #[child] operand: Option<NodeId>, prefix: bool },
        UpdateExpression = "JsUpdateExpression" { operator: String, #[child] argument: Option<NodeId>, prefix: bool },
        BinaryExpression = "JsBinaryExpression" {
            #[child] left: Option<NodeId>,
            operator: String,
            #[child] right: Option<NodeId>,
        },
        LogicalExpression = "JsLogicalExpression" {
            #[child] left: Option<NodeId>,
            operator: String,
            #[child] right: Option<NodeId>,
        },
        AssignmentExpression = "JsAssignmentExpression" {
            #[child] left: Option<NodeId>,
            operator: String,
            #[child] right: Option<NodeId>,
        },
        ConditionalExpression = "JsConditionalExpression" {
            #[child] test: Option<NodeId>,
            #[child] consequent: Option<NodeId>,
            #[child] alternate: Option<NodeId>,
        },
        MemberExpression = "JsMemberExpression" {
            #[child] object: Option<NodeId>,
            #[child] property: Option<NodeId>,
            computed: bool,
            optional: bool,
        },
        CallExpression = "JsCallExpression" {
            #[child] callee: Option<NodeId>,
            #[child] arguments: Vec<NodeId>,
            optional: bool,
            terminated: bool,
        },
        NewExpression = "JsNewExpression" { #[child] callee: Option<NodeId>, #[child] arguments: Vec<NodeId>, terminated: bool },
        SequenceExpression = "JsSequenceExpression" { #[child] expressions: Vec<NodeId> },
        YieldExpression = "JsYieldExpression" { #[child] argument: Option<NodeId>, delegate: bool },
        AwaitExpression = "JsAwaitExpression" { #[child] argument: Option<NodeId> },
        TaggedTemplateExpression = "JsTaggedTemplateExpression" { #[child] tag: Option<NodeId>, #[child] quasi: Option<NodeId> },
        ParenthesizedExpression = "JsParenthesizedExpression" { #[child] expression: Option<NodeId>, terminated: bool },
        ArrayPattern = "JsArrayPattern" { #[child] elements: Vec<Option<NodeId>>, terminated: bool },
        ObjectPattern = "JsObjectPattern" { #[child] properties: Vec<NodeId>, terminated: bool },
        AssignmentPattern = "JsAssignmentPattern" { #[child] left: Option<NodeId>, #[child] right: Option<NodeId> },
        RestElement = "JsRestElement" { #[child] argument: Option<NodeId> },
        ClassBody = "JsClassBody" { #[child] body: Vec<NodeId>, terminated: bool },
        MethodDefinition = "JsMethodDefinition" {
            #[child] key: Option<NodeId>,
            #[child] value: Option<NodeId>,
            kind: MethodKind,
            computed: bool,
            is_static: bool,
            #[child] decorators: Vec<NodeId>,
        },
        PropertyDefinition = "JsPropertyDefinition" {
            #[child] key: Option<NodeId>,
            #[child] value: Option<NodeId>,
            computed: bool,
            is_static: bool,
            #[child] decorators: Vec<NodeId>,
        },
        StaticBlock = "JsStaticBlock" { #[child] body: Vec<NodeId>, terminated: bool },
        /// `directive` records that the source wrote this statement into a Directive Prologue.
        ExpressionStatement = "JsExpressionStatement" { #[child] expression: Option<NodeId>, directive: bool },
        BlockStatement = "JsBlockStatement" { #[child] body: Vec<NodeId>, terminated: bool },
        EmptyStatement = "JsEmptyStatement" {},
        VariableDeclaration = "JsVariableDeclaration" { #[child] declarations: Vec<NodeId>, kind: VarKind },
        VariableDeclarator = "JsVariableDeclarator" { #[child] id: Option<NodeId>, #[child] init: Option<NodeId> },
        IfStatement = "JsIfStatement" {
            #[child] test: Option<NodeId>,
            #[child] consequent: Option<NodeId>,
            #[child] alternate: Option<NodeId>,
        },
        WhileStatement = "JsWhileStatement" { #[child] test: Option<NodeId>, #[child] body: Option<NodeId> },
        DoWhileStatement = "JsDoWhileStatement" { #[child] test: Option<NodeId>, #[child] body: Option<NodeId> },
        ForStatement = "JsForStatement" {
            #[child] init: Option<NodeId>,
            #[child] test: Option<NodeId>,
            #[child] update: Option<NodeId>,
            #[child] body: Option<NodeId>,
        },
        ForInStatement = "JsForInStatement" {
            #[child] left: Option<NodeId>,
            #[child] right: Option<NodeId>,
            #[child] body: Option<NodeId>,
        },
        ForOfStatement = "JsForOfStatement" {
            #[child] left: Option<NodeId>,
            #[child] right: Option<NodeId>,
            #[child] body: Option<NodeId>,
            is_await: bool,
        },
        SwitchStatement = "JsSwitchStatement" { #[child] discriminant: Option<NodeId>, #[child] cases: Vec<NodeId>, terminated: bool },
        SwitchCase = "JsSwitchCase" { #[child] test: Option<NodeId>, #[child] body: Vec<NodeId> },
        TryStatement = "JsTryStatement" {
            #[child] block: Option<NodeId>,
            #[child] handler: Option<NodeId>,
            #[child] finalizer: Option<NodeId>,
        },
        CatchClause = "JsCatchClause" { #[child] param: Option<NodeId>, #[child] body: Option<NodeId> },
        ThrowStatement = "JsThrowStatement" { #[child] argument: Option<NodeId> },
        ReturnStatement = "JsReturnStatement" { #[child] argument: Option<NodeId> },
        BreakStatement = "JsBreakStatement" { #[child] label: Option<NodeId> },
        ContinueStatement = "JsContinueStatement" { #[child] label: Option<NodeId> },
        LabeledStatement = "JsLabeledStatement" { #[child] label: Option<NodeId>, #[child] body: Option<NodeId> },
        WithStatement = "JsWithStatement" { #[child] object: Option<NodeId>, #[child] body: Option<NodeId> },
        DebuggerStatement = "JsDebuggerStatement" {},
        FunctionDeclaration = "JsFunctionDeclaration" {
            #[child] id: Option<NodeId>,
            #[child] params: Vec<NodeId>,
            #[child] body: Option<NodeId>,
            generator: bool,
            is_async: bool,
            source_text: Option<String>,
            source_name: Option<String>,
        },
        ClassDeclaration = "JsClassDeclaration" {
            #[child] id: Option<NodeId>,
            #[child] super_class: Option<NodeId>,
            #[child] body: Option<NodeId>,
            #[child] decorators: Vec<NodeId>,
        },
        ImportSpecifier = "JsImportSpecifier" { #[child] imported: Option<NodeId>, #[child] local: Option<NodeId> },
        ImportDefaultSpecifier = "JsImportDefaultSpecifier" { #[child] local: Option<NodeId> },
        ImportNamespaceSpecifier = "JsImportNamespaceSpecifier" { #[child] local: Option<NodeId> },
        ImportAttribute = "JsImportAttribute" { #[child] key: Option<NodeId>, #[child] value: Option<NodeId> },
        ImportDeclaration = "JsImportDeclaration" {
            #[child] specifiers: Vec<NodeId>,
            #[child] source: Option<NodeId>,
            #[child] attributes: Vec<NodeId>,
            attributes_keyword: String,
        },
        ImportExpression = "JsImportExpression" { #[child] source: Option<NodeId>, #[child] options: Option<NodeId> },
        MetaProperty = "JsMetaProperty" { meta: String, property: String },
        ExportSpecifier = "JsExportSpecifier" { #[child] local: Option<NodeId>, #[child] exported: Option<NodeId> },
        ExportNamedDeclaration = "JsExportNamedDeclaration" {
            #[child] declaration: Option<NodeId>,
            #[child] specifiers: Vec<NodeId>,
            #[child] source: Option<NodeId>,
            #[child] attributes: Vec<NodeId>,
            attributes_keyword: String,
        },
        ExportDefaultDeclaration = "JsExportDefaultDeclaration" { #[child] declaration: Option<NodeId> },
        ExportAllDeclaration = "JsExportAllDeclaration" {
            #[child] source: Option<NodeId>,
            #[child] exported: Option<NodeId>,
            #[child] attributes: Vec<NodeId>,
            attributes_keyword: String,
        },
        /// The root of a file. `html_comment` is the offset of the first HTML-like comment
        /// delimiter, `terminated` whether the file ended outside every comment and construct.
        Script = "JsScript" (program) {
            #[child] body: Vec<NodeId>,
            module: bool,
            recovered: bool,
            html_comment: Option<i64>,
            terminated: bool,
        },
    }
}

impl Js {
    /// A node of the given kind with the defaults of the dataclass.
    pub fn identifier(name: impl Into<String>) -> Js {
        Js::Identifier { name: name.into(), raw: String::new() }
    }

    pub fn error_node(text: impl Into<String>, message: impl Into<String>) -> Js {
        Js::ErrorNode { text: text.into(), message: message.into() }
    }

    /// `Node.has_spelling`: an identifier with no name and a `throw` without an argument have
    /// none.
    pub fn has_spelling(&self) -> bool {
        match self {
            Js::Identifier { name, .. } => !name.is_empty(),
            Js::ThrowStatement { argument } => argument.is_some(),
            _ => true,
        }
    }

    /// `Node.unparsed`: only the error node.
    pub fn unparsed(&self) -> bool {
        matches!(self, Js::ErrorNode { .. })
    }

    /// `JsScript.is_recovered`.
    pub fn is_recovered(&self) -> bool {
        matches!(self, Js::Script { recovered: true, .. })
    }

    /// Whether the node class derives from `Expression`.
    pub fn is_expression(&self) -> bool {
        matches!(
            self,
            Js::ErrorNode { .. }
                | Js::Identifier { .. }
                | Js::PrivateIdentifier { .. }
                | Js::NumericLiteral { .. }
                | Js::BigIntLiteral { .. }
                | Js::StringLiteral { .. }
                | Js::RegExpLiteral { .. }
                | Js::TemplateLiteral { .. }
                | Js::BooleanLiteral { .. }
                | Js::NullLiteral { .. }
                | Js::ThisExpression { .. }
                | Js::ArrayExpression { .. }
                | Js::ObjectExpression { .. }
                | Js::SpreadElement { .. }
                | Js::FunctionExpression { .. }
                | Js::ArrowFunctionExpression { .. }
                | Js::ClassExpression { .. }
                | Js::UnaryExpression { .. }
                | Js::UpdateExpression { .. }
                | Js::BinaryExpression { .. }
                | Js::LogicalExpression { .. }
                | Js::AssignmentExpression { .. }
                | Js::ConditionalExpression { .. }
                | Js::MemberExpression { .. }
                | Js::CallExpression { .. }
                | Js::NewExpression { .. }
                | Js::SequenceExpression { .. }
                | Js::YieldExpression { .. }
                | Js::AwaitExpression { .. }
                | Js::TaggedTemplateExpression { .. }
                | Js::ParenthesizedExpression { .. }
                | Js::ArrayPattern { .. }
                | Js::ObjectPattern { .. }
                | Js::AssignmentPattern { .. }
                | Js::RestElement { .. }
                | Js::ImportExpression { .. }
                | Js::MetaProperty { .. }
        )
    }

    /// Whether the node class derives from `Statement`.
    pub fn is_statement(&self) -> bool {
        matches!(
            self,
            Js::ErrorNode { .. }
                | Js::ExpressionStatement { .. }
                | Js::BlockStatement { .. }
                | Js::EmptyStatement { .. }
                | Js::VariableDeclaration { .. }
                | Js::IfStatement { .. }
                | Js::WhileStatement { .. }
                | Js::DoWhileStatement { .. }
                | Js::ForStatement { .. }
                | Js::ForInStatement { .. }
                | Js::ForOfStatement { .. }
                | Js::SwitchStatement { .. }
                | Js::TryStatement { .. }
                | Js::ThrowStatement { .. }
                | Js::ReturnStatement { .. }
                | Js::BreakStatement { .. }
                | Js::ContinueStatement { .. }
                | Js::LabeledStatement { .. }
                | Js::WithStatement { .. }
                | Js::DebuggerStatement { .. }
                | Js::FunctionDeclaration { .. }
                | Js::ClassDeclaration { .. }
                | Js::ImportDeclaration { .. }
                | Js::ExportNamedDeclaration { .. }
                | Js::ExportDefaultDeclaration { .. }
                | Js::ExportAllDeclaration { .. }
                | Js::Script { .. }
        )
    }

    /// One of `FUNCTION_NODES`: a declaration, an expression or an arrow.
    pub fn is_function(&self) -> bool {
        matches!(self, Js::FunctionDeclaration { .. } | Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. })
    }

    /// One of `LOOP_NODES`.
    pub fn is_loop(&self) -> bool {
        matches!(
            self,
            Js::WhileStatement { .. } | Js::DoWhileStatement { .. } | Js::ForStatement { .. } | Js::ForInStatement { .. } | Js::ForOfStatement { .. }
        )
    }

    /// A class declaration or expression.
    pub fn is_class(&self) -> bool {
        matches!(self, Js::ClassDeclaration { .. } | Js::ClassExpression { .. })
    }

    /// One of the kinds in `Closable`: a construct that carries `terminated`.
    pub fn is_closable(&self) -> bool {
        self.terminated().is_some()
    }

    /// The `terminated` field of a node kind that carries one.
    pub fn terminated(&self) -> Option<bool> {
        match self {
            Js::StringLiteral { terminated, .. }
            | Js::RegExpLiteral { terminated, .. }
            | Js::TemplateElement { terminated, .. }
            | Js::ArrayExpression { terminated, .. }
            | Js::ObjectExpression { terminated, .. }
            | Js::ParenthesizedExpression { terminated, .. }
            | Js::CallExpression { terminated, .. }
            | Js::NewExpression { terminated, .. }
            | Js::ArrayPattern { terminated, .. }
            | Js::ObjectPattern { terminated, .. }
            | Js::ClassBody { terminated, .. }
            | Js::StaticBlock { terminated, .. }
            | Js::BlockStatement { terminated, .. }
            | Js::SwitchStatement { terminated, .. }
            | Js::Script { terminated, .. } => Some(*terminated),
            _ => None,
        }
    }

    /// Sets `terminated` on a node kind that carries it.
    pub fn set_terminated(&mut self, value: bool) {
        match self {
            Js::StringLiteral { terminated, .. }
            | Js::RegExpLiteral { terminated, .. }
            | Js::TemplateElement { terminated, .. }
            | Js::ArrayExpression { terminated, .. }
            | Js::ObjectExpression { terminated, .. }
            | Js::ParenthesizedExpression { terminated, .. }
            | Js::CallExpression { terminated, .. }
            | Js::NewExpression { terminated, .. }
            | Js::ArrayPattern { terminated, .. }
            | Js::ObjectPattern { terminated, .. }
            | Js::ClassBody { terminated, .. }
            | Js::StaticBlock { terminated, .. }
            | Js::BlockStatement { terminated, .. }
            | Js::SwitchStatement { terminated, .. }
            | Js::Script { terminated, .. } => *terminated = value,
            _ => {}
        }
    }

    /// The `body` of a function node.
    pub fn function_body(&self) -> Option<NodeId> {
        match self {
            Js::FunctionDeclaration { body, .. } | Js::FunctionExpression { body, .. } | Js::ArrowFunctionExpression { body, .. } => *body,
            _ => None,
        }
    }

    /// The `params` of a function node.
    pub fn function_params(&self) -> Option<&[NodeId]> {
        match self {
            Js::FunctionDeclaration { params, .. } | Js::FunctionExpression { params, .. } | Js::ArrowFunctionExpression { params, .. } => {
                Some(params)
            }
            _ => None,
        }
    }

    /// `is_async_function`.
    pub fn function_is_async(&self) -> bool {
        match self {
            Js::FunctionDeclaration { is_async, .. } | Js::FunctionExpression { is_async, .. } | Js::ArrowFunctionExpression { is_async, .. } => {
                *is_async
            }
            _ => false,
        }
    }

    /// `is_generator_function`: an arrow answers false.
    pub fn function_is_generator(&self) -> bool {
        match self {
            Js::FunctionDeclaration { generator, .. } | Js::FunctionExpression { generator, .. } => *generator,
            _ => false,
        }
    }

    /// `source_text` of a function node.
    pub fn source_text(&self) -> Option<&str> {
        match self {
            Js::FunctionDeclaration { source_text, .. }
            | Js::FunctionExpression { source_text, .. }
            | Js::ArrowFunctionExpression { source_text, .. } => source_text.as_deref(),
            _ => None,
        }
    }

    /// The `name` of an identifier.
    pub fn identifier_name(&self) -> Option<&str> {
        match self {
            Js::Identifier { name, .. } => Some(name),
            _ => None,
        }
    }

    /// `JsBigIntLiteral.value`: the integer the spelling denotes.
    pub fn bigint_value(&self) -> Option<Result<BigInt>> {
        match self {
            Js::BigIntLiteral { raw } => {
                let body: String = raw.chars().take(raw.chars().count().saturating_sub(1)).filter(|c| *c != '_').collect();
                Some(integer_of_numeral(&body))
            }
            _ => None,
        }
    }

    /// `JsStringLiteral.body`: the source text between the quotes.
    pub fn string_body(&self) -> Option<String> {
        match self {
            Js::StringLiteral { raw, terminated, .. } => Some(string_body(raw, *terminated)),
            _ => None,
        }
    }
}

/// `JsStringLiteral.body` for a spelling.
pub fn string_body(raw: &str, terminated: bool) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if terminated {
        if chars.len() < 2 {
            return String::new();
        }
        chars[1..chars.len() - 1].iter().collect()
    } else {
        chars.iter().skip(1).collect()
    }
}

/// `LOGICAL_ASSIGNMENT_OPERATORS`.
pub fn is_logical_assignment_operator(op: &str) -> bool {
    matches!(op, "&&=" | "||=" | "??=")
}

/// `AwaitReading`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum AwaitReading {
    Name,
    Operator,
    Reserved,
}

/// `CodeContext`: the grammar parameters a piece of code is read under.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct CodeContext {
    pub await_reading: AwaitReading,
    pub yield_is_operator: bool,
    pub arguments_reserved: bool,
    pub top_level: bool,
}

impl CodeContext {
    /// `reads_for_await`.
    pub fn reads_for_await(&self) -> bool {
        self.await_reading == AwaitReading::Operator || self.top_level
    }
}

/// `SCRIPT_CONTEXT`.
pub const SCRIPT_CONTEXT: CodeContext =
    CodeContext { await_reading: AwaitReading::Name, yield_is_operator: false, arguments_reserved: false, top_level: true };

/// `function_context`.
pub fn function_context(is_async: bool, is_generator: bool) -> CodeContext {
    CodeContext {
        await_reading: if is_async { AwaitReading::Operator } else { AwaitReading::Name },
        yield_is_operator: is_generator,
        arguments_reserved: false,
        top_level: false,
    }
}

/// `class_element_context`.
pub fn class_element_context(is_static: bool) -> CodeContext {
    CodeContext {
        await_reading: if is_static { AwaitReading::Reserved } else { AwaitReading::Name },
        yield_is_operator: false,
        arguments_reserved: true,
        top_level: false,
    }
}

/// `arrow_body_context`.
pub fn arrow_body_context(is_async: bool, enclosing: CodeContext) -> CodeContext {
    CodeContext { arguments_reserved: enclosing.arguments_reserved, ..function_context(is_async, false) }
}

/// `code_context_within`: the context `child` is read under, given that `parent` is read under
/// `enclosing`.
pub fn code_context_within(tree: &JsTree, parent: NodeId, child: NodeId, enclosing: CodeContext) -> CodeContext {
    match tree.kind(parent) {
        Js::StaticBlock { .. } => class_element_context(true),
        Js::PropertyDefinition { value, is_static, .. } => {
            if *value == Some(child) {
                class_element_context(*is_static)
            } else {
                enclosing
            }
        }
        Js::ArrowFunctionExpression { params, is_async, .. } => {
            if params.contains(&child) {
                if *is_async && enclosing.await_reading != AwaitReading::Operator {
                    return CodeContext { await_reading: AwaitReading::Operator, ..enclosing };
                }
                return enclosing;
            }
            arrow_body_context(*is_async, enclosing)
        }
        Js::FunctionDeclaration { id, is_async, generator, .. } => {
            if *id == Some(child) {
                enclosing
            } else {
                function_context(*is_async, *generator)
            }
        }
        Js::FunctionExpression { is_async, generator, .. } => function_context(*is_async, *generator),
        _ => enclosing,
    }
}

/// `code_context_at`: the context `node` is read under, folded from the root of its tree.
pub fn code_context_at(tree: &JsTree, node: NodeId, root_context: CodeContext) -> CodeContext {
    let mut chain = Vec::new();
    let mut cursor = Some(node);
    while let Some(c) = cursor {
        chain.push(c);
        cursor = tree.parent(c);
    }
    chain.reverse();
    let mut context = root_context;
    for pair in chain.windows(2) {
        context = code_context_within(tree, pair[0], pair[1], context);
    }
    context
}

/// `wraps_return`.
pub fn wraps_return(tree: &JsTree, func: NodeId) -> bool {
    let kind = tree.kind(func);
    kind.function_is_async() || kind.function_is_generator()
}

/// `strip_parens`: the expression `node` denotes once enclosing parentheses are removed.
pub fn strip_parens(tree: &JsTree, node: Option<NodeId>) -> Option<NodeId> {
    let mut node = node;
    while let Some(n) = node {
        match tree.kind(n) {
            Js::ParenthesizedExpression { expression, .. } => node = *expression,
            _ => break,
        }
    }
    node
}

/// `is_anonymous_definition`.
pub fn is_anonymous_definition(tree: &JsTree, node: Option<NodeId>) -> bool {
    match strip_parens(tree, node).map(|n| tree.kind(n)) {
        Some(Js::ArrowFunctionExpression { .. }) => true,
        Some(Js::FunctionExpression { id, .. }) | Some(Js::ClassExpression { id, .. }) => id.is_none(),
        _ => false,
    }
}

/// `evaluated_expression`.
pub fn evaluated_expression(tree: &JsTree, statement: NodeId) -> Option<NodeId> {
    match tree.kind(statement) {
        Js::ExpressionStatement { expression, .. } => *expression,
        Js::ReturnStatement { argument } | Js::ThrowStatement { argument } => *argument,
        _ => None,
    }
}

/// `sole_statement`.
pub fn sole_statement(tree: &JsTree, node: Option<NodeId>) -> Option<NodeId> {
    if let Some(n) = node {
        if let Js::BlockStatement { body, .. } = tree.kind(n) {
            if body.len() == 1 {
                return Some(body[0]);
            }
        }
    }
    node
}

/// `stands_in_a_with_body`.
pub fn stands_in_a_with_body(tree: &JsTree, node: NodeId) -> bool {
    let mut child = node;
    let mut parent = tree.parent(node);
    while let Some(p) = parent {
        if let Js::WithStatement { body, .. } = tree.kind(p) {
            if *body == Some(child) {
                return true;
            }
        }
        child = p;
        parent = tree.parent(p);
    }
    false
}

/// `callee_form_sensitive`.
pub fn callee_form_sensitive(
    tree: &JsTree,
    callee: Option<NodeId>,
    position: NodeId,
    in_a_with_body: &mut dyn FnMut(&JsTree, NodeId) -> bool,
) -> bool {
    match strip_parens(tree, callee).map(|n| tree.kind(n)) {
        Some(Js::MemberExpression { .. }) => true,
        Some(Js::Identifier { name, .. }) => name == "eval" || in_a_with_body(tree, position),
        _ => false,
    }
}

/// `names_a_property`: whether `node` spells the name of a property and reads nothing.
pub fn names_a_property(tree: &JsTree, node: NodeId) -> bool {
    let Some(parent) = tree.parent(node) else { return false };
    match tree.kind(parent) {
        Js::MemberExpression { property, computed, .. } => *property == Some(node) && !computed,
        Js::Property { key, computed, shorthand, .. } => *key == Some(node) && !computed && !shorthand,
        Js::MethodDefinition { key, computed, .. } | Js::PropertyDefinition { key, computed, .. } => *key == Some(node) && !computed,
        Js::ImportAttribute { key, .. } => *key == Some(node),
        Js::ImportSpecifier { imported, local } => *imported == Some(node) && *local != Some(node),
        Js::ExportSpecifier { local, exported } => {
            if let Some(declaration) = tree.parent(parent) {
                if let Js::ExportNamedDeclaration { source: Some(_), .. } = tree.kind(declaration) {
                    return true;
                }
            }
            *exported == Some(node) && *local != Some(node)
        }
        Js::ExportAllDeclaration { exported, .. } => *exported == Some(node),
        _ => false,
    }
}

/// `ACCESSOR_INSTALL_METHODS`.
pub const ACCESSOR_INSTALL_METHODS: &[&str] = &["defineProperty", "defineProperties", "__defineGetter__", "__defineSetter__"];

/// `RECEIVER_INSTALL_METHODS`.
pub const RECEIVER_INSTALL_METHODS: &[&str] = &["__defineGetter__", "__defineSetter__"];

/// `CONVERSION_INSTALL_METHODS`.
pub const CONVERSION_INSTALL_METHODS: &[&str] =
    &["defineProperty", "defineProperties", "__defineGetter__", "__defineSetter__", "assign", "setPrototypeOf"];

/// `static_string`: the string `node` certainly evaluates to. Recursive over `+` like the
/// reference; the caller bounds the depth.
pub fn static_string(tree: &JsTree, node: Option<NodeId>) -> Option<String> {
    let node = strip_parens(tree, node)?;
    match tree.kind(node) {
        Js::StringLiteral { value, .. } => value.clone(),
        Js::TemplateLiteral { quasis, expressions } => {
            if !expressions.is_empty() {
                return None;
            }
            let mut out = String::new();
            for quasi in quasis {
                match tree.kind(*quasi) {
                    Js::TemplateElement { value: Some(v), .. } => out.push_str(v),
                    Js::TemplateElement { value: None, .. } => return None,
                    _ => {}
                }
            }
            Some(out)
        }
        Js::BinaryExpression { left, operator, right } if operator == "+" => {
            let (left, right) = (*left, *right);
            let l = static_string(tree, left);
            let r = static_string(tree, right);
            static_concatenation(tree, node, l, r)
        }
        _ => None,
    }
}

/// `static_concatenation`.
pub fn static_concatenation(tree: &JsTree, node: NodeId, left: Option<String>, right: Option<String>) -> Option<String> {
    if left.is_none() && right.is_none() {
        return None;
    }
    let (l_node, r_node) = match tree.kind(node) {
        Js::BinaryExpression { left, right, .. } => (*left, *right),
        _ => (None, None),
    };
    let left = left.or_else(|| primitive_literal_text(tree, l_node))?;
    let right = right.or_else(|| primitive_literal_text(tree, r_node))?;
    Some(left + &right)
}

/// `_primitive_literal_text`: the string a number, boolean or `null` literal converts to.
pub fn primitive_literal_text(tree: &JsTree, node: Option<NodeId>) -> Option<String> {
    let node = strip_parens(tree, node)?;
    match tree.kind(node) {
        Js::NumericLiteral { value, .. } => Some(js_number_to_string(*value)),
        Js::BooleanLiteral { value } => Some(if *value { "true" } else { "false" }.into()),
        Js::NullLiteral {} => Some("null".into()),
        _ => None,
    }
}

/// `static_property_key`.
pub fn static_property_key(tree: &JsTree, node: NodeId) -> Option<String> {
    match tree.kind(node) {
        Js::MemberExpression { property, computed, .. } => {
            if *computed {
                return static_string(tree, *property);
            }
            property.and_then(|p| tree.kind(p).identifier_name().map(str::to_string))
        }
        _ => None,
    }
}

fn object_has_own_accessor(tree: &JsTree, obj: NodeId) -> bool {
    match tree.kind(obj) {
        Js::ObjectExpression { properties, .. } => properties
            .iter()
            .any(|p| matches!(tree.kind(*p), Js::Property { kind: PropertyKind::Get | PropertyKind::Set, .. })),
        _ => false,
    }
}

/// `object_sets_prototype`.
pub fn object_sets_prototype(tree: &JsTree, obj: NodeId) -> bool {
    let Js::ObjectExpression { properties, .. } = tree.kind(obj) else { return false };
    for prop in properties {
        let Js::Property { key, computed, shorthand, method, kind, .. } = tree.kind(*prop) else { continue };
        if *kind != PropertyKind::Init || *computed || *shorthand || *method {
            continue;
        }
        let Some(key) = key else { continue };
        match tree.kind(*key) {
            Js::Identifier { name, .. } if name == "__proto__" => return true,
            Js::StringLiteral { value: Some(v), .. } if v == "__proto__" => return true,
            _ => {}
        }
    }
    false
}

/// `object_member_access_runs_accessor`.
pub fn object_member_access_runs_accessor(tree: &JsTree, obj: NodeId) -> bool {
    object_has_own_accessor(tree, obj) || object_sets_prototype(tree, obj)
}

/// `value_is_discarded`.
pub fn value_is_discarded(tree: &JsTree, node: NodeId) -> bool {
    let mut cur = node;
    let mut parent = tree.parent(cur);
    while let Some(p) = parent {
        if let Js::ParenthesizedExpression { .. } = tree.kind(p) {
            cur = p;
            parent = tree.parent(p);
        } else {
            break;
        }
    }
    match parent.map(|p| tree.kind(p)) {
        Some(Js::ExpressionStatement { .. }) => true,
        Some(Js::SequenceExpression { expressions }) => !expressions.is_empty() && *expressions.last().unwrap() != cur,
        _ => false,
    }
}

/// `file_ended_inside`: whether `node` is a construct the file ended inside.
pub fn file_ended_inside(tree: &JsTree, node: NodeId) -> bool {
    tree.kind(node).terminated() == Some(false)
}
