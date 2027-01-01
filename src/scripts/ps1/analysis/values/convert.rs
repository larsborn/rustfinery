//! Conversions: what `[target] fact` produces (`values.py`, `convert` .. `_from_enum`, `_cast`,
//! `_cast_names`, the grid cells, `coerced_text`, `invariant_text`, `truth_of`, `type_test`).

use std::cell::RefCell;
use std::collections::HashMap;

use num_bigint::BigInt;
use num_traits::{ToPrimitive, Zero};

use super::decimal::{Decimal, Number};
use super::fact::*;
use super::kernel::*;
use crate::scripts::ps1::data::{self, OperatorOutcome, TypeArg};
use crate::scripts::ps1::dotnet::TypeName;

/// `_GRID_TYPES`: every type the grid has a row for, in the order of the capture.
pub fn grid_types() -> &'static [TypeName] {
    static TYPES: std::sync::OnceLock<Vec<TypeName>> = std::sync::OnceLock::new();
    TYPES.get_or_init(|| {
        let mut out: Vec<TypeName> = Vec::new();
        for name in data::operand_witnesses().keys() {
            if let Some(resolved) = data::resolve_type(name.as_str()) {
                if !out.contains(&resolved) {
                    out.push(resolved);
                }
            }
        }
        out
    })
}

/// `_SPANNED`: the operand types whose witnesses reach every outcome of a cell over them.
pub fn is_spanned(ty: &TypeName) -> bool {
    [&*BOOLEAN, &*BYTE, &*DOUBLE, &*INT16, &*INT32, &*SBYTE, &*UINT16, &*UINT32, &*UINT64, &*VOID].into_iter().any(|t| t == ty)
}

/// `_grid_type(fact)`: the type a fact is looked up under in the grid.
pub fn grid_type(fact: &Fact) -> Option<TypeName> {
    if fact.is_null() {
        return Some(VOID.clone());
    }
    if is_array(fact) {
        return Some(OBJECT_ARRAY.clone());
    }
    type_of(fact)
}

/// `_spans(*facts)`.
pub fn spans(facts: &[&Fact]) -> bool {
    facts.iter().all(|f| grid_type(f).is_some_and(|t| is_spanned(&t)))
}

fn distinct_types(cell: &OperatorOutcome) -> Vec<TypeName> {
    let mut out: Vec<TypeName> = Vec::new();
    for ty in &cell.types {
        if !out.contains(ty) {
            out.push(ty.clone());
        }
    }
    out
}

/// `_cell_value(cell)`.
pub fn cell_value(cell: &OperatorOutcome) -> Fact {
    let types = distinct_types(cell);
    if types.is_empty() && cell.may_be_null {
        return Fact::Null;
    }
    if types.len() == 1 && !cell.may_be_null {
        return Fact::Typed(types[0].clone());
    }
    Fact::Unknown
}

/// `_from_binary_cell(cell, spanned)`.
pub fn from_binary_cell(cell: &OperatorOutcome, spanned: bool) -> Outcome {
    if !spanned {
        return NOTHING();
    }
    Outcome::new(throws_from_cell(cell.may_throw), cell_value(cell))
}

/// `_from_conversion_cell(cell, spanned)`.
pub fn from_conversion_cell(cell: &OperatorOutcome, spanned: bool) -> Outcome {
    let named = cell_value(cell);
    if spanned {
        return Outcome::new(throws_from_cell(cell.may_throw), named);
    }
    let value = if matches!(named, Fact::Typed(_)) { named } else { Fact::Unknown };
    Outcome::new(MAYBE, value)
}

fn throw_outcome(throw: Throw) -> Outcome {
    Outcome::new(if throw.certain { ALWAYS } else { MAYBE }, Fact::Unknown)
}

/// `convert(fact, target)` with the default settings.
pub fn convert(fact: &Fact, target: &TypeName) -> Outcome {
    convert_with(fact, target, &DEFAULT_SETTINGS)
}

/// `convert(fact, target, settings)`: what `[target] fact` produces.
pub fn convert_with(fact: &Fact, target: &TypeName, settings: &ValueSettings) -> Outcome {
    if let Some(shortcut) = integer_conversion_shortcut(fact, target) {
        return shortcut;
    }
    convert_by_the_grid(fact, target, settings)
}

/// `_integer_conversion_shortcut(fact, target)`.
fn integer_conversion_shortcut(fact: &Fact, target: &TypeName) -> Option<Outcome> {
    let Fact::Constant(c) = fact else {
        return None;
    };
    let Payload::Int(value) = &c.payload else {
        return None;
    };
    let bounds = integer_range(target)?;
    if !is_integer_type(&c.ty) || !within(value, bounds) {
        return None;
    }
    if c.ty == *target {
        return Some(Outcome::never(fact.clone()));
    }
    Some(Outcome::never(Fact::int(target, value.clone())))
}

/// `convert_by_the_grid(fact, target, settings)`.
pub fn convert_by_the_grid(fact: &Fact, target: &TypeName, settings: &ValueSettings) -> Outcome {
    if is_array(fact) && has_type(fact, target) {
        return Outcome::never(fact.clone());
    }
    if *target == *CHAR_ARRAY {
        return to_char_array(fact);
    }
    if *target == *BYTE_ARRAY {
        return to_element_array(fact, &BYTE_ARRAY, &BYTE);
    }
    if let Some(element) = array_element(target) {
        if is_integer_type(&element) || element == *STRING {
            return to_element_array(fact, target, &element);
        }
    }
    if is_foldable_enum(target) {
        return to_enum(fact, target);
    }
    if let Fact::Constant(c) = fact {
        if is_foldable_enum(&c.ty) {
            return from_enum(fact, target);
        }
    }
    let Some(source) = grid_type(fact) else {
        return NOTHING();
    };
    let Some(cell) = data::conversion_outcome(target, &source) else {
        return NOTHING();
    };
    if !cell.may_throw || cast_throws_are_modelled(target) {
        match cast(target, fact, settings) {
            Err(throw) => return throw_outcome(throw),
            Ok(Some(computed)) => {
                let s = stamped(&computed, &cell.types);
                if !s.is_unknown() {
                    return Outcome::never(s);
                }
            }
            Ok(None) => {}
        }
    }
    let outcome = from_conversion_cell(cell, spans(&[fact]));
    if string_cast_certainly_throws(fact, target) {
        return Outcome::new(ALWAYS, outcome.value);
    }
    outcome
}

/// `convert_as(fact, target, settings)`: what `fact -as [target]` produces.
pub fn convert_as(fact: &Fact, target: &TypeName, settings: &ValueSettings) -> Outcome {
    let outcome = convert_with(fact, target, settings);
    if outcome.certainly_throws() {
        return Outcome::never(Fact::Null);
    }
    if outcome.may_throw() {
        return NOTHING();
    }
    outcome
}

/// `_to_char_array(fact)`.
fn to_char_array(fact: &Fact) -> Outcome {
    if let Some(text) = text_ref(fact) {
        let characters: Vec<Fact> = text.chars().map(|c| Fact::char(c.to_string())).collect();
        return Outcome::never(Fact::tuple(CHAR_ARRAY.clone(), characters));
    }
    to_element_array(fact, &CHAR_ARRAY, &CHAR)
}

/// `_to_element_array(fact, array, element)`.
fn to_element_array(fact: &Fact, array: &TypeName, element: &TypeName) -> Outcome {
    if fact.is_null() {
        return Outcome::never(Fact::Null);
    }
    if let Some(elements) = elements_of(fact) {
        let mut converted = Vec::with_capacity(elements.len());
        for one in &elements {
            let outcome = convert(one, element);
            if outcome.may_throw() || outcome.value.is_unknown() {
                return Outcome::new(if outcome.certainly_throws() { ALWAYS } else { MAYBE }, Fact::Unknown);
            }
            converted.push(outcome.value);
        }
        return Outcome::never(Fact::tuple(array.clone(), converted));
    }
    if fact.as_constant().is_some() {
        let outcome = convert(fact, element);
        if !outcome.may_throw() && !outcome.value.is_unknown() {
            return Outcome::never(Fact::tuple(array.clone(), vec![outcome.value]));
        }
        if outcome.certainly_throws() {
            return Outcome::new(ALWAYS, Fact::Unknown);
        }
    }
    from_grid(fact, array)
}

/// `_from_grid(fact, target)`.
fn from_grid(fact: &Fact, target: &TypeName) -> Outcome {
    let cell = grid_type(fact).and_then(|source| data::conversion_outcome(target, &source));
    match cell {
        Some(cell) => from_conversion_cell(cell, spans(&[fact])),
        None => NOTHING(),
    }
}

/// `_enum_storage(enum)`.
fn enum_storage(ty: &TypeName) -> Option<TypeName> {
    let storage = data::enum_storage(ty)?;
    let width = data::resolve_type(storage)?;
    if is_integer_type(&width) {
        Some(width)
    } else {
        None
    }
}

/// `_to_enum(fact, target)`.
fn to_enum(fact: &Fact, target: &TypeName) -> Outcome {
    if let Some(text) = text_ref(fact) {
        return match data::enum_ordinal(target, text) {
            Some(ordinal) => Outcome::never(Fact::int(target, ordinal)),
            None => NOTHING(),
        };
    }
    let (Some(number), Some(storage)) = (integer_of(fact), enum_storage(target)) else {
        return NOTHING();
    };
    let ordinal = truncated_at_width(integer_range(&storage).unwrap(), &number);
    let Some(small) = ordinal.to_i128() else {
        return Outcome::new(ALWAYS, Fact::Unknown);
    };
    if data::enum_name(target, small).is_none() {
        return Outcome::new(ALWAYS, Fact::Unknown);
    }
    Outcome::never(Fact::int(target, ordinal))
}

/// `_from_enum(fact, target)`.
fn from_enum(fact: &Fact, target: &TypeName) -> Outcome {
    let c = fact.as_constant().unwrap();
    let (Some(ordinal), Some(storage)) = (ordinal_of(fact), enum_storage(&c.ty)) else {
        return NOTHING();
    };
    if *target == *STRING {
        let name = ordinal.to_i128().and_then(|o| data::enum_name(&c.ty, o));
        return match name {
            Some(name) => Outcome::never(Fact::string(name)),
            None => NOTHING(),
        };
    }
    convert(&Fact::int(&storage, ordinal), target)
}

/// `_cast_names(target)`: the type a cast to `target` produces whatever it is given.
pub fn cast_names(target: &TypeName) -> Option<Fact> {
    thread_local! {
        static MEMO: RefCell<HashMap<TypeName, Option<Fact>>> = RefCell::new(HashMap::new());
    }
    if let Some(found) = MEMO.with(|m| m.borrow().get(target).cloned()) {
        return found;
    }
    let compute = || {
        let mut named: Vec<TypeName> = Vec::new();
        for source in grid_types() {
            let cell = data::conversion_outcome(target, source)?;
            if cell.may_be_null {
                return None;
            }
            for ty in &cell.types {
                if !named.contains(ty) {
                    named.push(ty.clone());
                }
            }
        }
        if named.len() == 1 {
            Some(Fact::Typed(named.pop().unwrap()))
        } else {
            None
        }
    };
    let result = compute();
    MEMO.with(|m| m.borrow_mut().insert(target.clone(), result.clone()));
    result
}

/// `_cast_throws_are_modelled(target)`.
pub fn cast_throws_are_modelled(target: &TypeName) -> bool {
    is_integer_type(target) || *target == *CHAR
}

/// `_collection_is_true(elements)`.
pub fn collection_is_true(elements: &[Fact]) -> Option<bool> {
    if elements.len() != 1 {
        return Some(!elements.is_empty());
    }
    element_is_true(&elements[0])
}

/// `_element_is_true(fact)`.
fn element_is_true(fact: &Fact) -> Option<bool> {
    if fact.is_null() {
        return Some(false);
    }
    if let Some(n) = element_count(fact) {
        return Some(n >= 1);
    }
    let c = fact.as_constant()?;
    if c.ty == *CHAR {
        return Some(true);
    }
    let truth = convert(fact, &BOOLEAN);
    if truth.may_throw() {
        return None;
    }
    match truth.value.as_constant() {
        Some(Constant { payload: Payload::Bool(b), .. }) => Some(*b),
        _ => None,
    }
}

/// `_cast(target, fact, settings)`: the value a cast produces.
pub fn cast(target: &TypeName, fact: &Fact, settings: &ValueSettings) -> K<Option<Num>> {
    if fact.is_null() {
        if *target == *STRING {
            return Ok(Some(Num::Str(String::new())));
        }
        return cast(target, &Fact::int(&INT32, 0), settings);
    }
    if let Some(elements) = elements_of(fact) {
        if *target == *BOOLEAN {
            return Ok(collection_is_true(&elements).map(Num::Bool));
        }
        if *target == *STRING {
            return Ok(joined(&elements, settings.separator.as_deref()).map(Num::Str));
        }
    }
    let Some(c) = fact.as_constant() else {
        return Ok(None);
    };
    if *target == *STRING {
        return Ok(rendered(c).map(Num::Str));
    }
    if c.ty == *STRING {
        if let Payload::Str(text) = &c.payload {
            return from_string(target, text);
        }
    }
    let Some(number) = numeric_source(c) else {
        return Ok(None);
    };
    if *target == *BOOLEAN {
        return Ok(Some(Num::Bool(!number.py_eq(&Number::Int(BigInt::zero())))));
    }
    if *target == *CHAR {
        return match rounded(&number) {
            None => Ok(None),
            Some(r) => character(&r).map(|s| Some(Num::Str(s))),
        };
    }
    if let Some(bounds) = integer_range(target) {
        return match rounded(&number) {
            None => Ok(None),
            Some(r) => within_or_throw(bounds, r).map(|v| Some(Num::Int(v))),
        };
    }
    if c.ty == *CHAR {
        return Ok(None);
    }
    if *target == *DOUBLE {
        return Ok(number.to_f64().map(Num::Float));
    }
    if *target == *DECIMAL {
        return Ok(match number {
            Number::Float(_) => None,
            Number::Int(i) => Some(Num::Decimal(Decimal::from_int(&i))),
            Number::Decimal(d) => Some(Num::Decimal(d)),
        });
    }
    Ok(None)
}

/// `_truth(fact)` / `truth_of(fact)`: the truth a value converts to, or `None`.
pub fn truth_of(fact: &Fact) -> Option<bool> {
    let converted = convert(fact, &BOOLEAN);
    if converted.may_throw() {
        return None;
    }
    match converted.value.as_constant() {
        Some(Constant { payload: Payload::Bool(b), .. }) => Some(*b),
        _ => None,
    }
}

/// `coerced_text(fact)`: the text a value contributes where PowerShell coerces it to a String.
pub fn coerced_text(fact: &Fact) -> Option<String> {
    if is_array(fact) {
        return None;
    }
    let outcome = convert(fact, &STRING);
    if outcome.may_throw() {
        None
    } else {
        text_of(&outcome.value)
    }
}

/// `invariant_text(fact)`: the text a value writes where no culture spells it differently.
pub fn invariant_text(fact: &Fact) -> Option<String> {
    let found = type_of(fact)?;
    let culture_free = found == *BOOLEAN || found == *CHAR || found == *STRING || is_foldable_enum(&found);
    if !culture_free && !is_integer_type(&found) {
        return None;
    }
    coerced_text(fact)
}

/// `type_test(fact, target)`: whether `value -is target` holds.
pub fn type_test<T: TypeArg + ?Sized>(fact: &Fact, target: &T) -> Option<bool> {
    if fact.is_null() {
        return Some(false);
    }
    let runtime = type_of(fact)?;
    data::is_assignable_to(&runtime, target)
}

/// `sort_key(fact)`: the number a value sorts by under `[Array]::Sort`, or `None`.
pub fn sort_key(fact: &Fact) -> Option<Number> {
    let c = fact.as_constant()?;
    let number = numeric_source(c)?;
    if number.is_nan() {
        return None;
    }
    Some(number)
}

/// `collect_byte_array` over facts already collected.
pub fn byte_array_of(facts: &[Fact]) -> Option<Vec<u8>> {
    let mut numbers = Vec::with_capacity(facts.len());
    for fact in facts {
        if fact.is_null() {
            return None;
        }
        let outcome = convert(fact, &BYTE);
        if outcome.may_throw() {
            return None;
        }
        let number = integer_of(&outcome.value)?;
        numbers.push(number.to_u8()?);
    }
    Some(numbers)
}
