//! The way back from a value to an expression (`values.py`, `render`, `null_expression`,
//! `make_string_literal`, `_rendered_character`, `_rendered_enum`, `_rendered_array`,
//! `_rendered_typed_array`, `_rendered_double`).

use super::fact::*;
use super::kernel::payload_str;
use super::read::{array_cast_spelling_name, cast_spelling_name, is_spelled_by_a_cast};
use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::data;
use crate::scripts::ps1::model::{Ps1, Ps1Tree};

/// `null_expression()`: the expression that spells `$null`.
pub fn null_expression(tree: &mut Ps1Tree) -> NodeId {
    tree.add(Ps1::variable("Null"))
}

/// `make_string_literal(value)`.
pub fn make_string_literal(tree: &mut Ps1Tree, value: &str) -> NodeId {
    tree.add(Ps1::string(value))
}

fn integer_literal(tree: &mut Ps1Tree, raw: String) -> NodeId {
    tree.add(Ps1::integer(raw))
}

fn cast(tree: &mut Ps1Tree, type_name: String, operand: NodeId) -> NodeId {
    tree.add(Ps1::CastExpression { type_name, operand: Some(operand) })
}

/// `render(fact)`: the expression that spells this value, or `None` for a fact that names none.
pub fn render(tree: &mut Ps1Tree, fact: &Fact) -> Option<NodeId> {
    if fact.is_null() {
        return Some(null_expression(tree));
    }
    let c = fact.as_constant()?;
    let payload = &c.payload;
    if c.ty == *BOOLEAN {
        let truth = super::kernel::payload_truthy(payload);
        return Some(tree.add(Ps1::variable(if truth { "True" } else { "False" })));
    }
    if c.ty == *STRING {
        return match payload {
            Payload::Str(s) => Some(make_string_literal(tree, s)),
            _ => None,
        };
    }
    if c.ty == *CHAR {
        return rendered_character(tree, payload);
    }
    if is_foldable_enum(&c.ty) {
        return rendered_enum(tree, fact);
    }
    if c.ty == *OBJECT_ARRAY {
        return match payload {
            Payload::Tuple(items) => rendered_array(tree, items),
            _ => None,
        };
    }
    if is_spelled_by_a_cast(&c.ty) && !c.ty.ranks.is_empty() {
        return match payload {
            Payload::Tuple(items) => rendered_typed_array(tree, c, items),
            _ => None,
        };
    }
    if c.ty == *DOUBLE {
        return rendered_double(tree, payload);
    }
    if !matches!(payload, Payload::Int(_) | Payload::Decimal(_)) {
        return None;
    }
    let suffix = if c.ty == *INT32 {
        Some("")
    } else if c.ty == *INT64 {
        Some("L")
    } else if c.ty == *DECIMAL {
        Some("d")
    } else {
        None
    };
    if let Some(suffix) = suffix {
        let raw = format!("{}{}", payload_str(payload), suffix);
        if c.ty == *DECIMAL {
            return Some(tree.add(Ps1::RealLiteral { raw, as_argument: false }));
        }
        return Some(integer_literal(tree, raw));
    }
    let target = cast_spelling_name(&c.ty)?;
    let operand = integer_literal(tree, payload_str(payload));
    Some(cast(tree, target.to_string(), operand))
}

/// `_rendered_character(payload)`.
fn rendered_character(tree: &mut Ps1Tree, payload: &Payload) -> Option<NodeId> {
    let Payload::Str(s) = payload else {
        return None;
    };
    let mut chars = s.chars();
    let (Some(ch), None) = (chars.next(), chars.next()) else {
        return None;
    };
    let operand = integer_literal(tree, pystr::ord(ch).to_string());
    Some(cast(tree, "char".to_string(), operand))
}

/// `_rendered_enum(fact)`.
fn rendered_enum(tree: &mut Ps1Tree, fact: &Fact) -> Option<NodeId> {
    let c = fact.as_constant()?;
    let ordinal = ordinal_of(fact)?;
    let name = num_traits::ToPrimitive::to_i128(&ordinal).and_then(|o| data::enum_name(&c.ty, o))?;
    let operand = make_string_literal(tree, name);
    Some(cast(tree, c.ty.to_string(), operand))
}

/// `_rendered_array(elements)`.
fn rendered_array(tree: &mut Ps1Tree, elements: &[Fact]) -> Option<NodeId> {
    if elements.is_empty() {
        return Some(tree.add(Ps1::ArrayExpression { body: Vec::new() }));
    }
    let mut spelled = Vec::with_capacity(elements.len());
    for element in elements {
        spelled.push(render(tree, element)?);
    }
    Some(tree.add(Ps1::ArrayLiteral { elements: spelled }))
}

/// `_rendered_typed_array(fact)`.
fn rendered_typed_array(tree: &mut Ps1Tree, c: &Constant, items: &[Fact]) -> Option<NodeId> {
    let element = array_element(&c.ty)?;
    let mut payloads: Vec<&Payload> = Vec::with_capacity(items.len());
    for one in items {
        match one.as_constant() {
            Some(e) if e.ty == element => payloads.push(&e.payload),
            _ => return None,
        }
    }
    let type_name = format!("{}[]", array_cast_spelling_name(&element)?);
    let spelled: Vec<NodeId> = if element == *CHAR || element == *STRING {
        let mut texts = Vec::with_capacity(payloads.len());
        for p in &payloads {
            match p {
                Payload::Str(s) => texts.push(s.clone()),
                _ => return None,
            }
        }
        if element == *CHAR {
            let operand = make_string_literal(tree, &texts.concat());
            return Some(cast(tree, type_name, operand));
        }
        texts.iter().map(|t| make_string_literal(tree, t)).collect()
    } else {
        let mut numbers = Vec::with_capacity(payloads.len());
        for p in &payloads {
            match p {
                Payload::Int(i) => numbers.push(i.clone()),
                _ => return None,
            }
        }
        let byte = element == *BYTE;
        numbers
            .iter()
            .map(|n| {
                let raw = if byte { format!("0x{:02X}", n) } else { n.to_string() };
                integer_literal(tree, raw)
            })
            .collect()
    };
    if spelled.is_empty() {
        let operand = tree.add(Ps1::ArrayExpression { body: Vec::new() });
        return Some(cast(tree, type_name, operand));
    }
    let inner = if spelled.len() == 1 { spelled[0] } else { tree.add(Ps1::ArrayLiteral { elements: spelled }) };
    let operand = tree.add(Ps1::ParenExpression { expression: Some(inner) });
    Some(cast(tree, type_name, operand))
}

/// `_rendered_double(payload)`.
fn rendered_double(tree: &mut Ps1Tree, payload: &Payload) -> Option<NodeId> {
    let Payload::Float(f) = payload else {
        return None;
    };
    if !f.is_finite() {
        return None;
    }
    Some(tree.add(Ps1::RealLiteral { raw: crate::value::float_repr(*f), as_argument: false }))
}
