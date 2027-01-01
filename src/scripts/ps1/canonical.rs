//! The canonical form of a PowerShell tree: a port of `canonical`, `_canonical` and
//! `_canonical_value` of `refinery.lib.scripts` together with what `refinery.lib.scripts.ps1.model`
//! declares for them: the class keywords `spelling=` (fields compared away; they accumulate down
//! the class hierarchy), `identity=` (`Ps1HereString` is a `Ps1StringLiteral`,
//! `Ps1ExpandableHereString` a `Ps1ExpandableString`) and the `canonical_form` overrides
//! (parenthesis, pipeline element without redirections, pipeline of one element, expandable
//! string that interpolates nothing).
//!
//! [`canonical`] returns a value that compares equal for two nodes exactly where the reference's
//! tuples compare equal. It counts the interpreter frames of the reference on the tree, and the
//! units of CPython's separate C recursion budget that its generator expressions take, so that it
//! fails with `RecursionError` where the reference does.

use super::model::{Ps1, Ps1Tree};
use crate::scripts::base::{Failure, NodeId};

/// `_IDENTIFICATION_LIMIT`.
const IDENTIFICATION_LIMIT: usize = 64;

/// The units of CPython's C recursion budget left when `canonical` runs: every generator
/// expression the reference resumes from C (`*(... for ...)`, `tuple(... for ...)`) takes one.
/// The reference runs out of this budget before it runs out of frames on a deep enough tree.
pub const C_BUDGET: usize = 1498;

/// A value of the reference's canonical tuples.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Canon {
    None,
    Bool(bool),
    Str(String),
    /// `(enum.Enum, type(value).__name__, value.name, value.value)`; the name is determined by
    /// the value, so the value (or the flag bits) stands for both.
    Enum(&'static str, i64),
    /// A list or a tuple.
    Seq(Vec<Canon>),
    /// The tuple of a node: its `canonical_type` and its value fields.
    Node(&'static str, Vec<Canon>),
}

/// One value field of a node, before it is made canonical.
enum Field<'a> {
    Child(Option<NodeId>),
    Children(&'a [NodeId]),
    Seq(Vec<Field<'a>>),
    Scalar(Canon),
}

/// What `canonical_form` returns.
enum Form {
    Itself,
    Node(NodeId),
    /// The fresh `Ps1StringLiteral(value=...)` an expandable string of only text is.
    Literal(String),
}

fn s(value: &str) -> Field<'static> {
    Field::Scalar(Canon::Str(value.to_string()))
}

fn b(value: bool) -> Field<'static> {
    Field::Scalar(Canon::Bool(value))
}

fn opt(value: &Option<String>) -> Field<'static> {
    Field::Scalar(match value {
        Some(text) => Canon::Str(text.clone()),
        None => Canon::None,
    })
}

fn strings(values: &[String]) -> Field<'static> {
    Field::Seq(values.iter().map(|v| s(v)).collect())
}

fn member<'a>(node: Option<NodeId>, name: &str) -> Field<'a> {
    match node {
        Some(_) => Field::Child(node),
        None => s(name),
    }
}

/// `type(node).canonical_type`.
pub fn canonical_type(kind: &Ps1) -> &'static str {
    match kind {
        Ps1::HereString { .. } => "Ps1StringLiteral",
        Ps1::ExpandableHereString { .. } => "Ps1ExpandableString",
        other => crate::scripts::base::Kind::name(other),
    }
}

/// `_value_fields(type(node))` read off the node: every dataclass field but the bookkeeping
/// fields and the spelling fields, in dataclass order.
fn value_fields(kind: &Ps1) -> Vec<Field<'_>> {
    use Ps1::*;
    match kind {
        Block { body } => vec![Field::Children(body)],
        // `braced` is a spelling field.
        Variable { name, scope, braced: _, splatted, drive } => vec![
            s(name),
            Field::Scalar(Canon::Enum("Ps1ScopeModifier", *scope as i64)),
            b(*splatted),
            s(drive),
        ],
        IntegerLiteral { raw, as_argument } | RealLiteral { raw, as_argument } => vec![s(raw), b(*as_argument)],
        // `raw` is a spelling field of all four string classes.
        StringLiteral { value, .. } | HereString { value, .. } => vec![s(value)],
        ExpandableString { parts, .. } | ExpandableHereString { parts, .. } => vec![Field::Children(parts)],
        BinaryExpression { left, operator, right } => vec![Field::Child(*left), s(operator), Field::Child(*right)],
        UnaryExpression { operator, operand, prefix } => vec![s(operator), Field::Child(*operand), b(*prefix)],
        TypeExpression { name } => vec![s(name)],
        CastExpression { type_name, operand } => vec![s(type_name), Field::Child(*operand)],
        MemberAccess { object, member: m, member_name, access } => vec![
            Field::Child(*object),
            member(*m, member_name),
            Field::Scalar(Canon::Enum("Ps1AccessKind", *access as i64)),
        ],
        IndexExpression { object, index } => vec![Field::Child(*object), Field::Child(*index)],
        InvokeMember { object, member: m, member_name, arguments, access } => vec![
            Field::Child(*object),
            member(*m, member_name),
            Field::Children(arguments),
            Field::Scalar(Canon::Enum("Ps1AccessKind", *access as i64)),
        ],
        CommandArgument { kind, name, value } => vec![
            Field::Scalar(Canon::Enum("Ps1CommandArgumentKind", *kind as i64)),
            s(name),
            Field::Child(*value),
        ],
        VerbatimArgument { text } => vec![s(text)],
        CommandInvocation { name, arguments, invocation_operator, redirections } => vec![
            Field::Child(*name),
            Field::Children(arguments),
            s(invocation_operator),
            Field::Children(redirections),
        ],
        AssignmentExpression { target, operator, value } => vec![Field::Child(*target), s(operator), Field::Child(*value)],
        ArrayLiteral { elements } => vec![Field::Children(elements)],
        ArrayExpression { body } | SubExpression { body } => vec![Field::Children(body)],
        HashLiteral { pairs } => vec![Field::Seq(
            pairs.iter().map(|p| Field::Seq(vec![Field::Child(p.key), Field::Child(p.value)])).collect(),
        )],
        ParenExpression { expression } => vec![Field::Child(*expression)],
        ScriptBlock { param_block, begin_block, process_block, end_block, dynamicparam_block, body }
        | Script { param_block, begin_block, process_block, end_block, dynamicparam_block, body } => vec![
            Field::Child(*param_block),
            Field::Child(*begin_block),
            Field::Child(*process_block),
            Field::Child(*end_block),
            Field::Child(*dynamicparam_block),
            Field::Children(body),
        ],
        RangeExpression { start, end } => vec![Field::Child(*start), Field::Child(*end)],
        Attribute { name, positional_args, named_args } => vec![
            s(name),
            Field::Children(positional_args),
            Field::Seq(named_args.iter().map(|a| Field::Seq(vec![s(&a.name), Field::Child(a.value)])).collect()),
        ],
        ParameterDeclaration { attributes, variable, default_value } => {
            vec![Field::Children(attributes), Field::Child(*variable), Field::Child(*default_value)]
        }
        ParamBlock { attributes, parameters } => vec![Field::Children(attributes), Field::Children(parameters)],
        FileRedirection { stream, target, append } => vec![
            Field::Scalar(Canon::Enum("Ps1RedirectionStream", stream.value())),
            Field::Child(*target),
            b(*append),
        ],
        MergingRedirection { from_stream, to_stream } => vec![
            Field::Scalar(Canon::Enum("Ps1RedirectionStream", from_stream.value())),
            Field::Scalar(Canon::Enum("Ps1RedirectionStream", to_stream.value())),
        ],
        InputRedirection { source } => vec![Field::Child(*source)],
        PipelineElement { expression, redirections } => vec![Field::Child(*expression), Field::Children(redirections)],
        Pipeline { elements } => vec![Field::Children(elements)],
        ExpressionStatement { expression } => vec![Field::Child(*expression)],
        IfStatement { clauses, else_block } => vec![
            Field::Seq(clauses.iter().map(|c| Field::Seq(vec![Field::Child(c.condition), Field::Child(c.body)])).collect()),
            Field::Child(*else_block),
        ],
        WhileLoop { label, condition, body } => vec![opt(label), Field::Child(*condition), Field::Child(*body)],
        DoLoop { label, body, condition, is_until } => {
            vec![opt(label), Field::Child(*body), Field::Child(*condition), b(*is_until)]
        }
        ForLoop { label, initializer, condition, iterator, body } => vec![
            opt(label),
            Field::Child(*initializer),
            Field::Child(*condition),
            Field::Child(*iterator),
            Field::Child(*body),
        ],
        ForEachLoop { label, variable, iterable, body, parallel } => vec![
            opt(label),
            Field::Child(*variable),
            Field::Child(*iterable),
            Field::Child(*body),
            b(*parallel),
        ],
        SwitchStatement { value, clauses, regex, wildcard, exact, case_sensitive, file, label } => vec![
            Field::Child(*value),
            Field::Seq(clauses.iter().map(|c| Field::Seq(vec![Field::Child(c.condition), Field::Child(c.body)])).collect()),
            b(*regex),
            b(*wildcard),
            b(*exact),
            b(*case_sensitive),
            b(*file),
            opt(label),
        ],
        CatchClause { types, body, filtered } => vec![strings(types), Field::Child(*body), b(*filtered)],
        TryCatchFinally { try_block, catch_clauses, finally_block } => {
            vec![Field::Child(*try_block), Field::Children(catch_clauses), Field::Child(*finally_block)]
        }
        TrapStatement { type_name, body } => vec![s(type_name), Field::Child(*body)],
        FunctionDefinition { name, is_filter, body } => vec![s(name), b(*is_filter), Field::Child(*body)],
        PropertyMember { attributes, modifiers, type_constraint, variable, initial_value } => vec![
            Field::Children(attributes),
            Field::Scalar(Canon::Enum("Ps1MemberModifier", modifiers.0 as i64)),
            Field::Child(*type_constraint),
            Field::Child(*variable),
            Field::Child(*initial_value),
        ],
        MethodMember { attributes, modifiers, return_type, definition } => vec![
            Field::Children(attributes),
            Field::Scalar(Canon::Enum("Ps1MemberModifier", modifiers.0 as i64)),
            Field::Child(*return_type),
            Field::Child(*definition),
        ],
        ClassDefinition { name, base_types, members } => vec![s(name), strings(base_types), Field::Children(members)],
        EnumMember { name, value } => vec![s(name), Field::Child(*value)],
        EnumDefinition { name, base_type, members } => vec![s(name), s(base_type), Field::Children(members)],
        ReturnStatement { pipeline } | ThrowStatement { pipeline } | ExitStatement { pipeline } => {
            vec![Field::Child(*pipeline)]
        }
        BreakStatement { label } | ContinueStatement { label } => vec![Field::Child(*label)],
        DataSection { name, commands, body } => vec![s(name), Field::Children(commands), Field::Child(*body)],
        ErrorNode { text, message } => vec![s(text), s(message)],
    }
}

/// The frames `node.canonical_form()` takes below the caller, and what it returns.
fn canonical_form(tree: &Ps1Tree, node: NodeId) -> (usize, Form) {
    match tree.kind(node) {
        Ps1::ParenExpression { expression } => (1, expression.map_or(Form::Itself, Form::Node)),
        Ps1::PipelineElement { expression, redirections } => {
            if !redirections.is_empty() {
                (1, Form::Itself)
            } else {
                (1, expression.map_or(Form::Itself, Form::Node))
            }
        }
        Ps1::Pipeline { elements } => {
            if elements.len() != 1 {
                (1, Form::Itself)
            } else {
                (1, Form::Node(elements[0]))
            }
        }
        Ps1::ExpandableString { parts, .. } | Ps1::ExpandableHereString { parts, .. } => {
            let mut text = String::new();
            for &part in parts {
                match tree.kind(part) {
                    Ps1::StringLiteral { value, .. } => text.push_str(value),
                    _ => return (1, Form::Itself),
                }
            }
            // `Ps1StringLiteral(value=...)`: `__init__`, `__post_init__`, `_compute_children`
            // and `_classify_fields` below the method.
            (5, Form::Literal(text))
        }
        _ => (1, Form::Itself),
    }
}

/// The state of one comparison: the C recursion budget in use.
pub struct Canonicalizer {
    c_used: usize,
    c_budget: usize,
}

impl Default for Canonicalizer {
    fn default() -> Self {
        Canonicalizer::new()
    }
}

impl Canonicalizer {
    pub fn new() -> Canonicalizer {
        Canonicalizer { c_used: 0, c_budget: C_BUDGET }
    }

    /// A canonicalizer with no C budget, for a comparison that runs outside the unit.
    pub fn unbounded() -> Canonicalizer {
        Canonicalizer { c_used: 0, c_budget: usize::MAX }
    }

    /// A canonicalizer that finds `used` units of the C budget taken already.
    pub fn with_c_used(used: usize) -> Canonicalizer {
        Canonicalizer { c_used: used, c_budget: C_BUDGET }
    }

    fn enter_c(&mut self, tree: &mut Ps1Tree) -> bool {
        if tree.failed() {
            return false;
        }
        if self.c_used + 1 > self.c_budget {
            tree.fail(Failure::Recursion);
            return false;
        }
        self.c_used += 1;
        true
    }

    fn leave_c(&mut self) {
        self.c_used -= 1;
    }

    /// `canonical(node)`: one frame for itself, then `_canonical`. `RecursionDepth` raises the
    /// limit to `TREE_RECURSION_DEPTH` only where the ambient limit is lower, which it never is
    /// below a unit.
    pub fn canonical(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<Canon> {
        if !tree.enter(1) {
            return None;
        }
        // `RecursionDepth.__init__` and `__enter__`.
        let result = if tree.probe(1) { self.node(tree, node) } else { None };
        tree.leave(1);
        if tree.failed() {
            None
        } else {
            result
        }
    }

    /// `_canonical`.
    fn node(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<Canon> {
        if !tree.enter(1) {
            return None;
        }
        let result = self.node_inner(tree, node);
        tree.leave(1);
        result
    }

    fn node_inner(&mut self, tree: &mut Ps1Tree, mut node: NodeId) -> Option<Canon> {
        let mut literal: Option<String> = None;
        let mut steps = 0;
        loop {
            if literal.is_some() {
                // `Ps1StringLiteral.canonical_form` is the base method and returns `None`.
                if !tree.probe(1) {
                    return None;
                }
                break;
            }
            if steps == IDENTIFICATION_LIMIT {
                // `RecursionError('cyclic canonical form at ...')`.
                tree.fail(Failure::Recursion);
                return None;
            }
            let (frames, form) = canonical_form(tree, node);
            if !tree.probe(frames) {
                return None;
            }
            match form {
                Form::Itself => break,
                Form::Node(next) => node = next,
                Form::Literal(text) => literal = Some(text),
            }
            steps += 1;
        }
        // `_value_fields(type(node))`.
        if !tree.probe(1) {
            return None;
        }
        // The generator expression the star unpacks, resumed from C.
        if !tree.enter(1) {
            return None;
        }
        if !self.enter_c(tree) {
            tree.leave(1);
            return None;
        }
        let result = match literal {
            Some(text) => {
                let value = self.value(tree, Field::Scalar(Canon::Str(text)));
                value.map(|v| Canon::Node("Ps1StringLiteral", vec![v]))
            }
            None => {
                let kind = tree.kind(node).clone();
                let name = canonical_type(&kind);
                let mut values = Vec::new();
                let mut ok = true;
                for field in value_fields(&kind) {
                    match self.value(tree, field) {
                        Some(v) => values.push(v),
                        None => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    Some(Canon::Node(name, values))
                } else {
                    None
                }
            }
        };
        self.leave_c();
        tree.leave(1);
        result
    }

    /// `_canonical_value`.
    fn value(&mut self, tree: &mut Ps1Tree, field: Field<'_>) -> Option<Canon> {
        if !tree.enter(1) {
            return None;
        }
        let result = match field {
            Field::Scalar(value) => Some(value),
            Field::Child(None) => Some(Canon::None),
            Field::Child(Some(node)) => self.node(tree, node),
            Field::Children(nodes) => {
                let items: Vec<Field<'_>> = nodes.iter().map(|&n| Field::Child(Some(n))).collect();
                self.sequence(tree, items)
            }
            Field::Seq(items) => self.sequence(tree, items),
        };
        tree.leave(1);
        result
    }

    /// `tuple(_canonical_value(item) for item in value)`: a generator frame, resumed from C.
    fn sequence(&mut self, tree: &mut Ps1Tree, items: Vec<Field<'_>>) -> Option<Canon> {
        if !tree.enter(1) {
            return None;
        }
        if !self.enter_c(tree) {
            tree.leave(1);
            return None;
        }
        let mut values = Vec::with_capacity(items.len());
        let mut ok = true;
        for item in items {
            match self.value(tree, item) {
                Some(v) => values.push(v),
                None => {
                    ok = false;
                    break;
                }
            }
        }
        self.leave_c();
        tree.leave(1);
        if ok {
            Some(Canon::Seq(values))
        } else {
            None
        }
    }
}

/// `canonical(node)`; `None` where the reference raises, which the tree then notes.
pub fn canonical(tree: &mut Ps1Tree, node: NodeId) -> Option<Canon> {
    Canonicalizer::new().canonical(tree, node)
}
