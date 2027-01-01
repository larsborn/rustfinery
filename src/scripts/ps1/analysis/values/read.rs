//! What the source pins an expression to (`values.py`, `read`, `read_operand`,
//! `survives_being_written`, `_folded_numeral`, `fact_of`, `_quoted`, `_pinned`, `_array`,
//! `_subexpression`, `_stream`, `_collected`, `_cast_spelling`, `collect_*`,
//! `unwrap_to_array_literal`).

use num_bigint::BigInt;

use super::convert::*;
use super::decimal::Decimal;
use super::fact::*;
use super::kernel::*;
use crate::scripts::base::NodeId;
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data;
use crate::scripts::ps1::dotnet::TypeName;
use crate::scripts::ps1::model::{Ps1, Ps1Tree};

/// `read(node)`: what the source pins this expression to, or `UNKNOWN`.
pub fn read(tree: &Ps1Tree, node: Option<NodeId>) -> Fact {
    let Some(node) = node else {
        return Fact::Unknown;
    };
    match tree.kind(node) {
        Ps1::ParenExpression { expression } => match expression {
            None => Fact::Unknown,
            Some(inner) => read(tree, Some(*inner)),
        },
        Ps1::StringLiteral { value, .. } | Ps1::HereString { value, .. } => Fact::string(value.clone()),
        Ps1::ExpandableString { parts, .. } | Ps1::ExpandableHereString { parts, .. } => quoted(tree, parts),
        Ps1::IntegerLiteral { raw, .. } | Ps1::RealLiteral { raw, .. } => numeral(raw),
        Ps1::Variable { .. } => {
            if ast::is_builtin_variable_in(tree, Some(node), &["true"]) {
                Fact::boolean(true)
            } else if ast::is_builtin_variable_in(tree, Some(node), &["false"]) {
                Fact::boolean(false)
            } else if ast::is_builtin_variable_in(tree, Some(node), &["null"]) {
                Fact::Null
            } else {
                Fact::Unknown
            }
        }
        Ps1::ArrayLiteral { .. } | Ps1::ArrayExpression { .. } => array(tree, node, &mut |t, e| pinned(t, Some(e))).value,
        Ps1::SubExpression { .. } => subexpression(tree, node, &mut |t, e| pinned(t, Some(e))).value,
        Ps1::CastExpression { .. } => cast_spelling(tree, node),
        _ => Fact::Unknown,
    }
}

/// `read_operand(node)`: `read`, except that a whole `Decimal` numeral loses its places.
pub fn read_operand(tree: &Ps1Tree, node: Option<NodeId>) -> Fact {
    match folded_numeral(tree, node) {
        Some(numeral) => numeral,
        None => read(tree, node),
    }
}

fn whole_decimal(fact: &Fact) -> Option<Decimal> {
    let c = fact.as_constant()?;
    if c.ty != *DECIMAL {
        return None;
    }
    let Payload::Decimal(payload) = &c.payload else {
        return None;
    };
    if payload.exponent == 0 {
        return None;
    }
    Some(payload.clone())
}

/// `survives_being_written(fact)`.
pub fn survives_being_written(fact: &Fact) -> bool {
    match whole_decimal(fact) {
        None => true,
        Some(payload) => payload.to_integral_value(DECIMAL_ARITHMETIC.rounding) != payload,
    }
}

/// `_folded_numeral(node)`.
pub fn folded_numeral(tree: &Ps1Tree, node: Option<NodeId>) -> Option<Fact> {
    let node = ast::unwrap_parens(tree, node?);
    if !tree.kind(node).is_numeral() {
        return None;
    }
    let fact = read(tree, Some(node));
    let payload = whole_decimal(&fact)?;
    let whole = payload.to_integral_value(DECIMAL_ARITHMETIC.rounding);
    if whole != payload {
        None
    } else {
        Some(Fact::decimal(whole))
    }
}

/// A Python object handed to `fact_of`.
#[derive(Clone, Debug)]
pub enum PyValue {
    None,
    Bool(bool),
    Int(BigInt),
    Float(f64),
    Str(String),
    /// A `list` or a `tuple`.
    Seq(Vec<PyValue>),
    /// Anything else.
    Other,
}

/// `fact_of(payload)`: the value a Python object denotes where nothing has narrowed it.
pub fn fact_of(payload: &PyValue) -> Fact {
    match payload {
        PyValue::None => Fact::Null,
        PyValue::Bool(b) => Fact::boolean(*b),
        PyValue::Int(i) => widest_needed(i),
        PyValue::Float(f) => {
            if f.is_finite() {
                Fact::double(*f)
            } else {
                Fact::Unknown
            }
        }
        PyValue::Str(s) => Fact::string(s.clone()),
        PyValue::Seq(items) => collected(items.iter().map(|one| Outcome::never(fact_of(one))).collect()).value,
        PyValue::Other => Fact::Unknown,
    }
}

/// `_quoted(parts)`.
fn quoted(tree: &Ps1Tree, parts: &[NodeId]) -> Fact {
    let mut text = String::new();
    for &part in parts {
        match tree.kind(part) {
            Ps1::StringLiteral { value, .. } => text.push_str(value),
            _ => return Fact::Unknown,
        }
    }
    Fact::string(text)
}

/// `_pinned(node)`.
fn pinned(tree: &Ps1Tree, node: Option<NodeId>) -> Outcome {
    let fact = read(tree, node);
    if fact.is_unknown() {
        NOTHING()
    } else {
        Outcome::never(fact)
    }
}

/// How one element of an array or a statement of a subexpression is answered.
pub type Of<'a> = &'a mut dyn FnMut(&Ps1Tree, NodeId) -> Outcome;

/// `_array(node, of)`.
pub fn array(tree: &Ps1Tree, node: NodeId, of: Of) -> Outcome {
    match tree.kind(node) {
        Ps1::ArrayLiteral { elements } => {
            let elements = elements.clone();
            let outcomes: Vec<Outcome> = elements.iter().map(|&e| of(tree, e)).collect();
            collected(outcomes)
        }
        Ps1::ArrayExpression { body } => {
            let body = body.clone();
            match stream(tree, &body, of) {
                None => NOTHING(),
                Some(s) => collected(s),
            }
        }
        _ => NOTHING(),
    }
}

/// `_subexpression(node, of)`.
pub fn subexpression(tree: &Ps1Tree, node: NodeId, of: Of) -> Outcome {
    let body = match tree.kind(node) {
        Ps1::SubExpression { body } => body.clone(),
        _ => return NOTHING(),
    };
    let Some(mut s) = stream(tree, &body, of) else {
        return NOTHING();
    };
    if s.is_empty() {
        return Outcome::never(Fact::Null);
    }
    if s.len() == 1 {
        return s.pop().unwrap();
    }
    collected(s)
}

/// `_stream(body, of)`.
fn stream(tree: &Ps1Tree, body: &[NodeId], of: Of) -> Option<Vec<Outcome>> {
    let mut outcomes = Vec::new();
    for &statement in body {
        let Ps1::ExpressionStatement { expression: Some(expression) } = tree.kind(statement) else {
            return None;
        };
        let outcome = of(tree, *expression);
        match elements_of(&outcome.value) {
            Some(inner) => outcomes.extend(inner.into_iter().map(|one| Outcome::new(outcome.throws, one))),
            None => outcomes.push(outcome),
        }
    }
    Some(outcomes)
}

/// `_collected(outcomes)`.
pub fn collected(outcomes: Vec<Outcome>) -> Outcome {
    if !outcomes.iter().all(|o| is_value(&o.value)) {
        return NOTHING();
    }
    let throws: Vec<Throws> = outcomes.iter().map(|o| o.throws).collect();
    Outcome::new(throw_join(&throws), Fact::tuple(OBJECT_ARRAY.clone(), outcomes.into_iter().map(|o| o.value).collect()))
}

/// `_CAST_SPELLING`: the cast a value of a type without a literal is written under.
pub fn cast_spelling_name(ty: &TypeName) -> Option<&'static str> {
    if ty.ranks.is_empty() {
        if *ty == *BYTE {
            return Some("byte");
        }
        if *ty == *SBYTE {
            return Some("sbyte");
        }
        if *ty == *INT16 {
            return Some("int16");
        }
        if *ty == *UINT16 {
            return Some("uint16");
        }
        if *ty == *UINT32 {
            return Some("uint32");
        }
        if *ty == *UINT64 {
            return Some("uint64");
        }
    }
    None
}

/// `_ARRAY_CAST_SPELLING.get(element)`.
pub fn array_cast_spelling_name(element: &TypeName) -> Option<&'static str> {
    if let Some(name) = cast_spelling_name(element) {
        return Some(name);
    }
    if *element == *INT32 {
        return Some("int");
    }
    if *element == *INT64 {
        return Some("long");
    }
    if *element == *CHAR {
        return Some("char");
    }
    if *element == *STRING {
        return Some("string");
    }
    None
}

/// `target in _SPELLED_BY_A_CAST`.
pub fn is_spelled_by_a_cast(target: &TypeName) -> bool {
    if cast_spelling_name(target).is_some() || *target == *CHAR || is_foldable_enum(target) {
        return true;
    }
    match array_element(target) {
        Some(element) => array_cast_spelling_name(&element).is_some(),
        None => false,
    }
}

/// `_cast_spelling(node)`: the value a cast spells.
fn cast_spelling(tree: &Ps1Tree, node: NodeId) -> Fact {
    let Ps1::CastExpression { type_name, operand } = tree.kind(node) else {
        return Fact::Unknown;
    };
    let Some(target) = data::resolve_type(type_name.as_str()) else {
        return Fact::Unknown;
    };
    if !is_spelled_by_a_cast(&target) {
        return Fact::Unknown;
    }
    let outcome = convert(&read(tree, *operand), &target);
    if outcome.may_throw() {
        Fact::Unknown
    } else {
        outcome.value
    }
}

/// `unwrap_to_array_literal(node)`.
pub fn unwrap_to_array_literal(tree: &Ps1Tree, node: NodeId) -> Option<NodeId> {
    let node = ast::unwrap_parens(tree, node);
    match tree.kind(node) {
        Ps1::ArrayLiteral { .. } => Some(node),
        Ps1::ArrayExpression { body } if body.len() == 1 => match tree.kind(body[0]) {
            Ps1::ExpressionStatement { expression: Some(e) } if matches!(tree.kind(*e), Ps1::ArrayLiteral { .. }) => Some(*e),
            _ => None,
        },
        _ => None,
    }
}

/// `collect_facts(node)`: the values an expression names (a scalar is a list of one).
pub fn collect_facts(tree: &Ps1Tree, node: Option<NodeId>) -> Option<Vec<Fact>> {
    let fact = read(tree, node);
    if let Some(elements) = elements_of(&fact) {
        return Some(elements);
    }
    if fact.is_unknown() {
        None
    } else {
        Some(vec![fact])
    }
}

/// `_each(facts, of)`.
fn each<T>(facts: Option<Vec<Fact>>, of: impl Fn(&Fact) -> Option<T>) -> Option<Vec<T>> {
    facts?.iter().map(of).collect()
}

/// `collect_integers(node)`.
pub fn collect_integers(tree: &Ps1Tree, node: Option<NodeId>) -> Option<Vec<BigInt>> {
    each(collect_facts(tree, node), integer_of)
}

/// `collect_texts(node)`.
pub fn collect_texts(tree: &Ps1Tree, node: Option<NodeId>) -> Option<Vec<String>> {
    each(collect_facts(tree, node), coerced_text)
}

/// `collect_byte_array(node)`.
pub fn collect_byte_array(tree: &Ps1Tree, node: Option<NodeId>) -> Option<Vec<u8>> {
    byte_array_of(&collect_facts(tree, node)?)
}
