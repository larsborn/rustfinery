//! Shared tree utilities for the VBA deobfuscation transforms: a port of
//! `refinery.lib.scripts.vba.deobfuscation.helpers`.

use num_bigint::BigInt;
use num_traits::{Signed, Zero};

use super::names::{is_chr_name, CompareMode, Value};
use crate::error::Error;
use crate::scripts::base::pynum::{self, Num};
use crate::scripts::base::{pystr, BodyEdit, NodeId, SlotKind, Walk};
use crate::scripts::vba::model::*;

/// A statement list the tree holds: the node and the name of its field. The reference hands
/// the list object around; the list a node holds is spliced in place and never replaced, so
/// the pair names the same thing.
pub type Body = (NodeId, &'static str);

pub fn make_string_literal(tree: &mut VbaTree, value: &str) -> NodeId {
    let raw = format!("\"{}\"", value.replace('"', "\"\""));
    tree.add(Vba::StringLiteral { value: value.to_string(), raw })
}

/// `module_compare_mode`: the `Option Compare` mode of the module.
pub fn module_compare_mode(tree: &VbaTree, module: NodeId) -> CompareMode {
    if let Vba::Module { body } = tree.kind(module) {
        for statement in body {
            if let Vba::OptionStatement { keyword, value } = tree.kind(*statement) {
                if pystr::lower(keyword) == "compare" {
                    return match pystr::lower(value).as_str() {
                        "text" => CompareMode::Text,
                        "database" => CompareMode::Database,
                        _ => CompareMode::Binary,
                    };
                }
            }
        }
    }
    CompareMode::Binary
}

/// `round(n)` of Python for a number.
fn py_round(n: &Num) -> Result<BigInt, Error> {
    match n {
        Num::Int(i) => Ok(i.clone()),
        Num::Float(f) => pystr::round(*f),
        // `round` of a complex number is a `TypeError`, which no caller catches.
        Num::Complex(..) => Err(Error::Critical("type complex doesn't define __round__ method".into())),
    }
}

fn zero_division() -> Error {
    Error::ZeroDivision("division by zero".into())
}

/// `vba_int_div`: the operator `\`. Both operands are rounded to integers and the quotient is
/// truncated toward zero.
pub fn vba_int_div(a: &Num, b: &Num) -> Result<BigInt, Error> {
    let (a, b) = (py_round(a)?, py_round(b)?);
    if b.is_zero() {
        return Err(zero_division());
    }
    let quotient = a.abs() / b.abs();
    Ok(if a.is_negative() != b.is_negative() { -quotient } else { quotient })
}

/// `vba_mod`: the operator `Mod`. The remainder takes the sign of the dividend.
pub fn vba_mod(a: &Num, b: &Num) -> Result<BigInt, Error> {
    let (a, b) = (py_round(a)?, py_round(b)?);
    if b.is_zero() {
        return Err(zero_division());
    }
    let remainder = a.abs() % b.abs();
    Ok(if a.is_negative() { -remainder } else { remainder })
}

pub fn make_integer_literal(tree: &mut VbaTree, value: BigInt) -> Result<NodeId, Error> {
    let raw = pynum::int_str(&value)?;
    Ok(tree.add(Vba::IntegerLiteral { value: Number::Int(value), raw }))
}

pub fn make_float_literal(tree: &mut VbaTree, value: f64) -> NodeId {
    tree.add(Vba::FloatLiteral { value, raw: pystr::float_str(value) })
}

/// `make_numeric_literal`. A float that is whole and below 2**53 becomes an integer literal;
/// one that is infinite or NaN raises, as `int(value)` does. A complex number is no float and
/// so becomes an "integer" literal that prints as Python prints the number.
pub fn make_numeric_literal(tree: &mut VbaTree, value: &Num) -> Result<NodeId, Error> {
    match value {
        Num::Float(f) => {
            let whole = pystr::trunc(*f)?;
            if *f == f.trunc() && f.abs() < 9007199254740992.0 {
                return make_integer_literal(tree, whole);
            }
            Ok(make_float_literal(tree, *f))
        }
        Num::Int(i) => make_integer_literal(tree, i.clone()),
        Num::Complex(re, im) => Ok(tree.add(Vba::IntegerLiteral { value: Number::Complex(*re, *im), raw: pynum::complex_str(*re, *im) })),
    }
}

/// `is_literal`.
pub fn is_literal(tree: &VbaTree, node: NodeId) -> bool {
    matches!(
        tree.kind(node),
        Vba::StringLiteral { .. } | Vba::IntegerLiteral { .. } | Vba::FloatLiteral { .. } | Vba::BooleanLiteral { .. } | Vba::EmptyLiteral {}
    )
}

/// `is_constant_expr`: literals, Chr/ChrW calls with a literal integer argument, and
/// concatenations of such expressions.
pub fn is_constant_expr(tree: &mut VbaTree, node: NodeId) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let result = constant_expr(tree, node);
    tree.leave(1);
    result
}

fn constant_expr(tree: &mut VbaTree, node: NodeId) -> bool {
    if is_literal(tree, node) {
        return true;
    }
    match tree.kind(node).clone() {
        Vba::CallExpression { callee, arguments } => {
            let named = callee.and_then(|c| tree.kind(c).identifier()).is_some_and(|name| is_chr_name(&pystr::lower(name)));
            named && arguments.len() == 1 && arguments[0].is_some_and(|a| matches!(tree.kind(a), Vba::IntegerLiteral { .. }))
        }
        Vba::BinaryExpression { left, operator, right } => {
            if operator == "&" || operator == "+" {
                return match (left, right) {
                    (Some(left), Some(right)) => is_constant_expr(tree, left) && is_constant_expr(tree, right),
                    _ => false,
                };
            }
            false
        }
        Vba::UnaryExpression { operator, operand } => {
            if operator == "-" || operator == "Not" {
                if let Some(operand) = operand {
                    return is_constant_expr(tree, operand);
                }
            }
            false
        }
        _ => false,
    }
}

/// `is_identifier_read`: whether an identifier node is in a read position.
pub fn is_identifier_read(tree: &VbaTree, node: NodeId) -> bool {
    let Some(parent) = tree.parent(node) else { return true };
    match tree.kind(parent) {
        Vba::LetStatement { target, .. } => *target != Some(node),
        Vba::ConstDeclaration { .. } | Vba::ConstDeclarator { .. } => false,
        Vba::CallExpression { callee, .. } => *callee != Some(node),
        Vba::ExpressionStatement { expression, .. } => *expression != Some(node),
        Vba::ForStatement { variable, .. } | Vba::ForEachStatement { variable, .. } => *variable != Some(node),
        _ => true,
    }
}

/// The value of an integer literal node as a number.
pub fn number(value: &Number) -> Num {
    match value {
        Number::Int(i) => Num::Int(i.clone()),
        Number::Complex(re, im) => Num::Complex(*re, *im),
    }
}

/// `literal_value`: the value of a literal node; `Empty` for any other node.
pub fn literal_value(tree: &VbaTree, node: NodeId) -> Value {
    match tree.kind(node) {
        Vba::StringLiteral { value, .. } => Value::Str(value.clone()),
        Vba::IntegerLiteral { value, .. } => Value::from_num(number(value)),
        Vba::FloatLiteral { value, .. } => Value::Float(*value),
        Vba::BooleanLiteral { value } => Value::Bool(*value),
        _ => Value::Empty,
    }
}

/// `constant_args`: the constant values of the arguments of a call, an omitted argument as
/// `Empty`; `None` if any argument is no literal.
pub fn constant_args(tree: &VbaTree, arguments: &[Option<NodeId>]) -> Option<Vec<Value>> {
    let mut values = Vec::with_capacity(arguments.len());
    for argument in arguments {
        match argument {
            None => values.push(Value::Empty),
            Some(node) if is_literal(tree, *node) => values.push(literal_value(tree, *node)),
            Some(_) => return None,
        }
    }
    Some(values)
}

pub fn string_value(tree: &VbaTree, node: Option<NodeId>) -> Option<String> {
    match tree.kind(node?) {
        Vba::StringLiteral { value, .. } => Some(value.clone()),
        _ => None,
    }
}

pub fn numeric_value(tree: &VbaTree, node: Option<NodeId>) -> Option<Num> {
    match tree.kind(node?) {
        Vba::IntegerLiteral { value, .. } => Some(number(value)),
        Vba::FloatLiteral { value, .. } => Some(Num::Float(*value)),
        _ => None,
    }
}

pub fn make_chr_call(tree: &mut VbaTree, code_point: u32) -> NodeId {
    let callee = tree.add(Vba::Identifier { name: "Chr".into() });
    let argument = tree.add(Vba::IntegerLiteral { value: Number::Int(BigInt::from(code_point)), raw: code_point.to_string() });
    tree.add(Vba::CallExpression { callee: Some(callee), arguments: vec![Some(argument)] })
}

/// `string_to_expr`: a string literal for a printable string, and a concatenation with `Chr`
/// calls for one with characters that are not printable.
pub fn string_to_expr(tree: &mut VbaTree, value: &str) -> NodeId {
    if value.is_empty() {
        return make_string_literal(tree, "");
    }
    if pystr::all_printable(value) {
        return make_string_literal(tree, value);
    }
    let mut parts = Vec::new();
    let mut run = String::new();
    for c in value.chars() {
        if pystr::is_printable(c) {
            run.push(c);
        } else {
            if !run.is_empty() {
                parts.push(make_string_literal(tree, &run));
                run.clear();
            }
            parts.push(make_chr_call(tree, pystr::ord(c)));
        }
    }
    if !run.is_empty() {
        parts.push(make_string_literal(tree, &run));
    }
    let mut result = parts[0];
    for part in &parts[1..] {
        result = tree.add(Vba::BinaryExpression { left: Some(result), operator: "&".into(), right: Some(*part) });
    }
    result
}

/// `value_to_node`.
pub fn value_to_node(tree: &mut VbaTree, value: &Value) -> Result<NodeId, Error> {
    match value {
        Value::Empty => Ok(tree.add(Vba::EmptyLiteral {})),
        Value::Bool(b) => Ok(tree.add(Vba::BooleanLiteral { value: *b })),
        Value::Str(s) => Ok(string_to_expr(tree, s)),
        Value::Int(i) => make_integer_literal(tree, i.clone()),
        Value::Float(f) => make_numeric_literal(tree, &Num::Float(*f)),
        Value::Complex(re, im) => make_numeric_literal(tree, &Num::Complex(*re, *im)),
    }
}

/// `body_lists`: every statement list reachable from the module, in the order of `walk`. Like
/// the generator of the reference, it reads the tree while it is asked, so the tree may be
/// edited between two answers.
pub struct BodyLists {
    walk: Walk,
    pending: Vec<Body>,
}

impl BodyLists {
    pub fn new(module: NodeId) -> BodyLists {
        BodyLists { walk: Walk::new(module), pending: Vec::new() }
    }

    pub fn next(&mut self, tree: &VbaTree) -> Option<Body> {
        loop {
            if !self.pending.is_empty() {
                let (node, field) = self.pending.remove(0);
                // The list is looked at when its turn comes.
                let first = tree.list(node, field).and_then(|items| items.first().copied());
                match first {
                    Some(Some(item)) if tree.kind(item).is_statement() => return Some((node, field)),
                    _ => continue,
                }
            }
            let node = self.walk.next(tree)?;
            for (field, kind) in tree.child_fields(node) {
                if matches!(kind, SlotKind::List | SlotKind::Sparse) {
                    self.pending.push((node, field));
                }
            }
        }
    }

    pub fn collect(tree: &VbaTree, module: NodeId) -> Vec<Body> {
        let mut lists = BodyLists::new(module);
        let mut out = Vec::new();
        while let Some(body) = lists.next(tree) {
            out.push(body);
        }
        out
    }
}

/// The statements of a body as they stand.
pub fn body_items(tree: &VbaTree, body: Body) -> Vec<Option<NodeId>> {
    tree.list(body.0, body.1).unwrap_or_default()
}

/// `apply_removals`: deletes the statements at the given positions of the given bodies, the
/// highest position first. Returns whether any removal occurred; an `IndexError` where a
/// position lies behind the end of its body, as in the reference.
pub fn apply_removals(tree: &mut VbaTree, mut removals: Vec<(usize, Body)>) -> Result<bool, Error> {
    if removals.is_empty() {
        return Ok(false);
    }
    removals.sort_by(|a, b| b.0.cmp(&a.0));
    let mut changed = false;
    for (position, body) in removals {
        if position >= tree.list_len(body.0, body.1) {
            return Err(Error::Index("list index out of range".into()));
        }
        let Some(node) = tree.list_item(body.0, body.1, position) else {
            // `owning_list(None)` reads `None.parent`.
            return Err(Error::Critical("'NoneType' object has no attribute 'parent'".into()));
        };
        let Some((parent, field)) = tree.owning_list(node) else { continue };
        let mut edit = BodyEdit::new(parent, field);
        edit.splice(node, Vec::new());
        if edit.apply(tree) {
            changed = true;
        }
    }
    Ok(changed)
}
