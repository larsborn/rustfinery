//! Operators: what `left <operator> right` and `<operator> operand` produce (`values.py`, `apply`
//! .. `_typed_result`, `apply_unary`, `_kernel`, the comparisons, `switch_matches`).

use std::cmp::Ordering;

use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::{Signed, ToPrimitive, Zero};

use super::convert::*;
use super::decimal::Number;
use super::fact::*;
use super::kernel::*;
use crate::scripts::base::pystr;
use crate::scripts::ps1::data;
use crate::scripts::ps1::dotnet::TypeName;

fn throw_outcome(throw: Throw) -> Outcome {
    Outcome::new(if throw.certain { ALWAYS } else { MAYBE }, Fact::Unknown)
}

/// `apply(operator, left, right)` with the default settings.
pub fn apply(operator: &str, left: &Fact, right: &Fact) -> Outcome {
    apply_with(operator, left, right, &DEFAULT_SETTINGS)
}

/// `apply(operator, left, right, settings)`.
pub fn apply_with(operator: &str, left: &Fact, right: &Fact, settings: &ValueSettings) -> Outcome {
    let operator = pystr::lower(operator);
    if let Some(shortcut) = int32_shortcut(&operator, left, right) {
        return shortcut;
    }
    apply_by_the_grid(&operator, left, right, settings)
}

/// `apply_by_the_grid(operator, left, right, settings)`.
pub fn apply_by_the_grid(operator: &str, left: &Fact, right: &Fact, settings: &ValueSettings) -> Outcome {
    let operator = pystr::lower(operator);
    let operator = operator.as_str();
    let (Some(left_type), Some(right_type)) = (grid_type(left), grid_type(right)) else {
        return NOTHING();
    };
    let Some(cell) = data::binary_outcome(operator, &left_type, &right_type) else {
        return NOTHING();
    };
    if !cell.may_throw || throws_are_modelled(operator, left, right) {
        let computed = (|| -> K<Result<Fact, Option<Num>>> {
            if let Some(kept) = kept_operand(operator, left, right)? {
                return Ok(Ok(kept));
            }
            Ok(Err(kernel(operator, left, right, settings)?))
        })();
        match computed {
            Err(throw) => return throw_outcome(throw),
            Ok(Ok(kept)) => return Outcome::never(kept),
            Ok(Err(Some(value))) => {
                let s = typed_result(operator, &value, left, right, &cell.types);
                if !s.is_unknown() {
                    return Outcome::never(s);
                }
            }
            Ok(Err(None)) => {}
        }
    }
    from_binary_cell(cell, spans(&[left, right]))
}

/// `_kept_operand(operator, left, right)`.
fn kept_operand(operator: &str, left: &Fact, right: &Fact) -> K<Option<Fact>> {
    if operator == "+" && left.is_null() && is_array(right) {
        return Ok(Some(right.clone()));
    }
    if operator == "*" && is_array(left) && repeat_count(right)? == Some(BigInt::from(1)) {
        return Ok(Some(left.clone()));
    }
    Ok(None)
}

/// `_repeat_count(fact)`.
fn repeat_count(fact: &Fact) -> K<Option<BigInt>> {
    if matches!(fact, Fact::Constant(c) if c.ty == *STRING) {
        return Ok(None);
    }
    let converted = convert(fact, &INT32);
    if converted.certainly_throws() {
        return Err(THROW);
    }
    if converted.may_throw() {
        return Ok(None);
    }
    Ok(integer_of(&converted.value))
}

fn is_promoted_operator(operator: &str) -> bool {
    matches!(operator, "+" | "-" | "*" | "/" | "%")
}

/// `_typed_result(operator, computed, left, right, candidates)`.
fn typed_result(operator: &str, computed: &Num, left: &Fact, right: &Fact, candidates: &[TypeName]) -> Fact {
    if operator == "*" {
        if let Num::Tuple(items) = computed {
            if candidates.contains(&OBJECT_ARRAY) {
                if let Some(repeated) = type_of(left) {
                    if is_array(left) {
                        return Fact::tuple(repeated, items.clone());
                    }
                }
            }
        }
    }
    if is_promoted_operator(operator) && !matches!(computed, Num::Str(_) | Num::Tuple(_)) {
        if let Some(p) = promotion(left, right) {
            let value = promoted(computed, p);
            if !value.is_unknown() {
                return value;
            }
        }
    }
    stamped(computed, candidates)
}

/// `_BNOT_WIDTH.get(source)`.
fn bnot_width(source: &TypeName) -> Option<&'static TypeName> {
    let int32 = [&*BOOLEAN, &*BYTE, &*CHAR, &*DECIMAL, &*DOUBLE, &*INT16, &*INT32, &*SBYTE, &*STRING, &*UINT16, &*VOID];
    if int32.contains(&source) {
        return Some(&INT32);
    }
    if *source == *INT64 {
        return Some(&INT64);
    }
    if *source == *UINT32 {
        return Some(&UINT32);
    }
    if *source == *UINT64 {
        return Some(&UINT64);
    }
    None
}

/// `_unary_arithmetic(operand, operator)`.
fn unary_arithmetic(operand: &Fact, operator: &str) -> Outcome {
    let mut operand = operand.clone();
    if let Some(coerced) = coerced_numeral(&operand) {
        if coerced.as_constant().is_none() {
            return Outcome::new(if coercion_is_certain_reject(&operand) { ALWAYS } else { MAYBE }, Fact::Unknown);
        }
        operand = coerced;
    }
    let cell = grid_type(&operand).and_then(|source| data::unary_outcome(operator, &source));
    let Some(cell) = cell else {
        return NOTHING();
    };
    let Some(number) = unary_number(&operand) else {
        return NOTHING();
    };
    let op = if operator == "-" { Arith::Sub } else { Arith::Add };
    match computed(op, &Num::Int(BigInt::zero()), &Num::from_number(number)) {
        Err(throw) => throw_outcome(throw),
        Ok(None) => NOTHING(),
        Ok(Some(value)) => {
            let s = stamped(&value, &cell.types);
            if s.is_unknown() {
                NOTHING()
            } else {
                Outcome::never(s)
            }
        }
    }
}

/// `_unary_number(operand)`.
fn unary_number(operand: &Fact) -> Option<Number> {
    if operand.is_null() {
        return Some(Number::Int(BigInt::zero()));
    }
    operand.as_constant().and_then(numeric_source)
}

/// `apply_unary(operator, operand)`.
pub fn apply_unary(operator: &str, operand: &Fact) -> Outcome {
    let operator = pystr::lower(operator);
    let operator = operator.as_str();
    if operator == "-" || operator == "+" {
        return unary_arithmetic(operand, operator);
    }
    if operator == "-not" || operator == "!" {
        let converted = convert(operand, &BOOLEAN);
        return match truth_of(operand) {
            None => Outcome::new(converted.throws, Fact::Typed(BOOLEAN.clone())),
            Some(truth) => Outcome::never(Fact::boolean(!truth)),
        };
    }
    if operator != "-bnot" {
        return NOTHING();
    }
    let Some(width) = grid_type(operand).and_then(|s| bnot_width(&s)) else {
        return NOTHING();
    };
    let converted = convert(operand, width);
    let number = integer_of(&converted.value);
    let (false, Some(number)) = (converted.may_throw(), number) else {
        return NOTHING();
    };
    let (low, high) = integer_range(width).unwrap();
    let complement: BigInt = -number - 1;
    let value = if low == 0 { complement.mod_floor(&(BigInt::from(high) + 1)) } else { complement };
    Outcome::never(Fact::int(width, value))
}

// ------------------------------------------------------------------------------------------------
// The kernel
// ------------------------------------------------------------------------------------------------

fn is_bitwise(operator: &str) -> bool {
    matches!(operator, "-band" | "-bor" | "-bxor")
}

fn bitwise(operator: &str, a: &BigInt, b: &BigInt) -> BigInt {
    match operator {
        "-band" => a & b,
        "-bor" => a | b,
        _ => a ^ b,
    }
}

fn is_logical(operator: &str) -> bool {
    matches!(operator, "-and" | "-or" | "-xor")
}

fn is_numeric_binary(operator: &str) -> bool {
    matches!(operator, "+" | "-" | "*" | "/" | "%")
}

/// `_SHIFT_WIDTHS.get(ty)`.
fn shift_width(ty: &TypeName) -> Option<u32> {
    if *ty == *INT64 || *ty == *UINT64 {
        return Some(64);
    }
    if is_integer_type(ty) {
        return Some(32);
    }
    None
}

/// `_kernel(operator, left, right, settings)`.
fn kernel(operator: &str, left: &Fact, right: &Fact, settings: &ValueSettings) -> K<Option<Num>> {
    if operator == "-shl" || operator == "-shr" {
        let count = shift_count(right);
        let (true, Some(count)) = (is_domain_integer(left), count) else {
            return Ok(None);
        };
        let Some(left_type) = type_of(left) else {
            return Ok(None);
        };
        let Some(width) = shift_width(&left_type) else {
            return Ok(None);
        };
        let masked = count.mod_floor(&BigInt::from(width)).to_u32().unwrap();
        let value = shifted(&integer_payload(left), masked, width, operator == "-shl");
        return Ok(Some(Num::Int(truncated_at_width(integer_range(&left_type).unwrap(), &value))));
    }
    if is_bitwise(operator) {
        let a = bitwise_operand(left)?;
        let b = bitwise_operand(right)?;
        let (Some(a), Some(b)) = (a, b) else {
            return Ok(None);
        };
        return Ok(Some(Num::Int(bitwise(operator, &a, &b))));
    }
    if is_logical(operator) {
        let (Some(a), Some(b)) = (truth_of(left), truth_of(right)) else {
            return Ok(None);
        };
        return Ok(Some(Num::Bool(match operator {
            "-and" => a & b,
            "-or" => a | b,
            _ => a ^ b,
        })));
    }
    if operator == "+" {
        if let Fact::Constant(c) = left {
            if is_text(left) {
                return Ok(concatenated(c, right, settings).map(Num::Str));
            }
        }
        if left.is_null() {
            if let Fact::Constant(c) = right {
                return Ok(Some(num_of_payload(&c.payload)));
            }
        }
    }
    if is_array(left) && (operator == "+" || operator == "*") {
        return collected_operand(operator, left, right, settings);
    }
    if operator == "*" && replicated(left) {
        return repeated_text(left, right, settings);
    }
    if comparison(operator).is_some() {
        if let Some(elements) = elements_of(left) {
            return Ok(filtered(operator, &elements, right)?.map(Num::Tuple));
        }
        return Ok(compared(operator, left, right)?.map(Num::Bool));
    }
    if !is_numeric_binary(operator) {
        return Ok(None);
    }
    let Some((a, b)) = numeric_pair(left, right)? else {
        return Ok(None);
    };
    let b_is_zero = b.number().is_some_and(|n| n.is_zero());
    if operator == "/" {
        if b_is_zero {
            return divided_by_zero(&b);
        }
        if let (Num::Int(x), Num::Int(y)) = (&a, &b) {
            if (x % y).is_zero() {
                return Ok(Some(Num::Int(x.div_floor(y))));
            }
        }
        if let (Num::Decimal(x), Num::Decimal(y)) = (&a, &b) {
            return match decimal_quotient(x, y)? {
                None => Ok(None),
                Some(q) => decimal_result(Num::Decimal(q)),
            };
        }
        return match truediv(&a, &b) {
            Some(q) => decimal_result(q),
            None => Ok(None),
        };
    }
    if operator == "%" {
        if b_is_zero {
            return divided_by_zero(&b);
        }
        if let (Num::Int(x), Num::Int(y)) = (&a, &b) {
            let remainder = x.abs() % y.abs();
            return Ok(Some(Num::Int(if x.is_negative() { -remainder } else { remainder })));
        }
        if let (Num::Decimal(x), Num::Decimal(y)) = (&a, &b) {
            return match decimal_remainder(x, y) {
                Some(r) => decimal_result(Num::Decimal(r)),
                None => Ok(None),
            };
        }
        if let (Num::Float(x), Num::Float(y)) = (&a, &b) {
            if x.is_infinite() && !y.is_nan() {
                // `math.fmod` raises `ValueError` for an infinite dividend: the reference fails
                // (temp/bugs/scripting-ps1.md).
                note_raise("ValueError: math domain error");
                return Ok(None);
            }
            return Ok(finite(Num::Float(x % y)));
        }
        return Ok(None);
    }
    match Arith::of(operator) {
        Some(op) => computed(op, &a, &b),
        None => Ok(None),
    }
}

/// `_divided_by_zero(divisor)`.
fn divided_by_zero(divisor: &Num) -> K<Option<Num>> {
    if matches!(divisor, Num::Float(_)) {
        return Ok(None);
    }
    Err(THROW)
}

/// `_collected_operand(operator, left, right, settings)`.
fn collected_operand(operator: &str, left: &Fact, right: &Fact, settings: &ValueSettings) -> K<Option<Num>> {
    let Some(elements) = elements_of(left) else {
        return Ok(None);
    };
    if operator == "+" {
        let tail = elements_of(right);
        let size = elements.len() + tail.as_ref().map_or(1, Vec::len);
        if size > settings.max_size {
            return Ok(None);
        }
        let mut out = elements;
        match tail {
            Some(tail) => out.extend(tail),
            None => out.push(right.clone()),
        }
        return Ok(Some(Num::Tuple(out)));
    }
    let Some(count) = repeat_count(right)? else {
        return Ok(None);
    };
    if count.is_negative() {
        return Ok(None);
    }
    let total = BigInt::from(elements.len()) * &count;
    if total > BigInt::from(settings.max_size) {
        return Ok(None);
    }
    let count = count.to_usize().unwrap_or(0);
    let mut out = Vec::with_capacity(elements.len() * count);
    for _ in 0..count {
        out.extend(elements.iter().cloned());
    }
    Ok(Some(Num::Tuple(out)))
}

/// `_repeated_text(left, right, settings)`.
fn repeated_text(left: &Fact, right: &Fact, settings: &ValueSettings) -> K<Option<Num>> {
    let text = match left.as_constant() {
        Some(Constant { payload: Payload::Str(s), .. }) => s.clone(),
        _ => return Ok(None),
    };
    let Some(count) = repeat_count(right)? else {
        return Ok(None);
    };
    if count.is_negative() {
        return Err(THROW);
    }
    let length = BigInt::from(pystr::len(&text)) * &count;
    if length > BigInt::from(settings.max_size) {
        return Ok(None);
    }
    Ok(Some(Num::Str(text.repeat(count.to_usize().unwrap_or(0)))))
}

/// `_throws_are_modelled(operator, left, right)`.
fn throws_are_modelled(operator: &str, left: &Fact, right: &Fact) -> bool {
    if throws_for_what_the_operands_are(operator, left, right) {
        return false;
    }
    if operator == "/" || operator == "%" {
        return true;
    }
    if operator == "*" && is_array(left) {
        return true;
    }
    if has_type(left, &STRING) || has_type(right, &STRING) {
        return Arith::of(operator).is_some() || is_bitwise(operator);
    }
    if Arith::of(operator).is_some() {
        return has_type(left, &DECIMAL) || has_type(right, &DECIMAL);
    }
    false
}

/// `_throws_for_what_the_operands_are(operator, left, right)`.
fn throws_for_what_the_operands_are(operator: &str, left: &Fact, right: &Fact) -> bool {
    if operator == "*" {
        return has_type(left, &BOOLEAN) || has_type(left, &CHAR);
    }
    has_type(left, &BOOLEAN) && has_type(right, &DECIMAL)
}

// ------------------------------------------------------------------------------------------------
// Comparisons
// ------------------------------------------------------------------------------------------------

/// The six orderings a comparison operator decides by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decides {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Decides {
    /// `decides(a, b)` over an ordering of the two operands (`None`: a NaN is among them).
    pub fn decide(self, order: Option<Ordering>) -> bool {
        match order {
            None => self == Decides::Ne,
            Some(o) => match self {
                Decides::Eq => o == Ordering::Equal,
                Decides::Ne => o != Ordering::Equal,
                Decides::Lt => o == Ordering::Less,
                Decides::Le => o != Ordering::Greater,
                Decides::Gt => o == Ordering::Greater,
                Decides::Ge => o != Ordering::Less,
            },
        }
    }
}

/// `_Comparison`: how one spelling of a comparison operator compares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Comparison {
    pub decides: Decides,
    pub equality: bool,
    pub negated: bool,
    pub cased: bool,
}

/// `_COMPARISON_SPELLINGS.get(operator)`.
pub fn comparison(operator: &str) -> Option<Comparison> {
    let body = operator.strip_prefix('-')?;
    let (prefix, base) = match body.len() {
        2 => ("", body),
        3 if body.starts_with('c') || body.starts_with('i') => (&body[..1], &body[1..]),
        _ => return None,
    };
    let decides = match base {
        "eq" => Decides::Eq,
        "ne" => Decides::Ne,
        "lt" => Decides::Lt,
        "le" => Decides::Le,
        "gt" => Decides::Gt,
        "ge" => Decides::Ge,
        _ => return None,
    };
    Some(Comparison { decides, equality: base == "eq" || base == "ne", negated: base == "ne", cased: prefix == "c" })
}

/// `operator in COMPARISON_OPERATORS`.
pub fn is_comparison_operator(operator: &str) -> bool {
    comparison(operator).is_some()
}

/// `COMPARISON_OPERATORS`: every spelling of the six comparison operators.
pub fn comparison_operators() -> Vec<String> {
    let mut out = Vec::new();
    for base in ["eq", "ne", "lt", "le", "gt", "ge"] {
        for prefix in ["", "c", "i"] {
            out.push(format!("-{}{}", prefix, base));
        }
    }
    out
}

fn num_order(a: &Num, b: &Num) -> Option<Ordering> {
    a.number()?.py_cmp(&b.number()?)
}

/// `_int32_shortcut(operator, left, right)`.
fn int32_shortcut(operator: &str, left: &Fact, right: &Fact) -> Option<Outcome> {
    let (Fact::Constant(l), Fact::Constant(r)) = (left, right) else {
        return None;
    };
    if l.ty != *INT32 || r.ty != *INT32 {
        return None;
    }
    let (Payload::Int(a), Payload::Int(b)) = (&l.payload, &r.payload) else {
        return None;
    };
    if let Some(c) = comparison(operator) {
        return Some(Outcome::never(Fact::boolean(c.decides.decide(Some(a.cmp(b))))));
    }
    let value = match operator {
        "+" => a + b,
        "-" => a - b,
        "*" => a * b,
        "-band" | "-bor" | "-bxor" => bitwise(operator, a, b),
        _ => return None,
    };
    if !within(&value, (-0x8000_0000, 0x7FFF_FFFF)) {
        return None;
    }
    Some(Outcome::never(Fact::int(&INT32, value)))
}

/// `_compared(operator, left, right)`.
fn compared(operator: &str, left: &Fact, right: &Fact) -> K<Option<bool>> {
    let comparison = comparison(operator).expect("a comparison operator");
    if left.is_null() || right.is_null() {
        return Ok(compared_to_absent(comparison, left, right));
    }
    if compares_as_text(comparison, left, right) {
        return Ok(compared_as_text(comparison, left, right));
    }
    if has_type(left, &BOOLEAN) {
        return Ok(compared_as_truth(comparison, left, right));
    }
    match numeric_pair(left, right) {
        Err(throw) => {
            if !comparison.equality {
                return Err(throw);
            }
            if cast_certainly_rejects(right, left) {
                return Ok(Some(comparison.negated));
            }
            Err(Throw { certain: false })
        }
        Ok(None) => Ok(None),
        Ok(Some((a, b))) => Ok(Some(comparison.decides.decide(num_order(&a, &b)))),
    }
}

/// `_cast_certainly_rejects(text, number)`.
fn cast_certainly_rejects(text: &Fact, number: &Fact) -> bool {
    match type_of(number) {
        Some(target) => string_cast_certainly_throws(text, &target),
        None => false,
    }
}

/// `_filtered(operator, elements, right)`.
fn filtered(operator: &str, elements: &[Fact], right: &Fact) -> K<Option<Vec<Fact>>> {
    let mut kept = Vec::new();
    for element in elements {
        match compared(operator, element, right)? {
            None => return Ok(None),
            Some(true) => kept.push(element.clone()),
            Some(false) => {}
        }
    }
    Ok(Some(kept))
}

/// `_compared_to_absent(comparison, left, right)`.
fn compared_to_absent(comparison: Comparison, left: &Fact, right: &Fact) -> Option<bool> {
    if !is_scalar_value(left) || !is_scalar_value(right) {
        return None;
    }
    let order: i32 = if left.is_null() && right.is_null() {
        0
    } else if left.is_null() {
        if sorts_below_absent(right) {
            1
        } else {
            -1
        }
    } else if sorts_below_absent(left) {
        -1
    } else {
        1
    };
    Some(comparison.decides.decide(Some(order.cmp(&0))))
}

/// `_sorts_below_absent(fact)`.
fn sorts_below_absent(fact: &Fact) -> bool {
    match fact.as_constant() {
        Some(c) => c.payload.number().is_some_and(|n| n.is_negative()),
        None => false,
    }
}

/// `_is_scalar_value(fact)`.
fn is_scalar_value(fact: &Fact) -> bool {
    fact.is_null() || (fact.as_constant().is_some() && !is_array(fact))
}

/// `_compared_as_truth(comparison, left, right)`.
fn compared_as_truth(comparison: Comparison, left: &Fact, right: &Fact) -> Option<bool> {
    let here = truth_value(left)?;
    right.as_constant()?;
    let there = match cast(&BOOLEAN, right, &DEFAULT_SETTINGS) {
        Ok(Some(Num::Bool(b))) => b,
        _ => return None,
    };
    Some(comparison.decides.decide(Some(here.cmp(&BigInt::from(there as u8)))))
}

/// `_compares_as_text(comparison, left, right)`.
fn compares_as_text(comparison: Comparison, left: &Fact, right: &Fact) -> bool {
    if !is_text(left) {
        return false;
    }
    if has_type(left, &STRING) {
        return true;
    }
    comparison.equality && is_text(right)
}

fn is_ascii(text: &str) -> bool {
    text.is_ascii()
}

/// `_compared_as_text(comparison, left, right)`.
fn compared_as_text(comparison: Comparison, left: &Fact, right: &Fact) -> Option<bool> {
    if !comparison.equality {
        return None;
    }
    let (head, tail) = (rendered(left.as_constant()?)?, rendered(right.as_constant()?)?);
    let same = if comparison.cased { head == tail } else { pystr::lower(&head) == pystr::lower(&tail) };
    if !same && !(is_ascii(&head) && is_ascii(&tail)) {
        return None;
    }
    Some(same != comparison.negated)
}

/// `switch_matches(value, condition, case_sensitive)`.
pub fn switch_matches(value: &Fact, condition: &Fact, case_sensitive: bool) -> Option<bool> {
    if let (Some(a), Some(b)) = (switch_number(value), switch_number(condition)) {
        let mixed = matches!((&a, &b), (Number::Decimal(_), Number::Float(_)) | (Number::Float(_), Number::Decimal(_)));
        if mixed {
            return None;
        }
        return Some(a.py_eq(&b));
    }
    let left = switch_text(value)?;
    let right = switch_text(condition)?;
    if !is_ascii(&left) || !is_ascii(&right) {
        return None;
    }
    Some(if case_sensitive { left == right } else { pystr::lower(&left) == pystr::lower(&right) })
}

/// `_switch_number(fact)`.
fn switch_number(fact: &Fact) -> Option<Number> {
    let c = fact.as_constant()?;
    if c.ty == *BOOLEAN || c.ty == *CHAR {
        return None;
    }
    numeric_source(c)
}

/// `_switch_text(fact)`.
fn switch_text(fact: &Fact) -> Option<String> {
    if fact.is_null() {
        return Some(String::new());
    }
    invariant_text(fact)
}
