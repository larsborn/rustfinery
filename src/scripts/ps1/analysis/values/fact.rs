//! The elements of the value domain: [`Fact`], [`Outcome`] and [`Throws`], the types the domain
//! names, and the accessors that read a fact without reaching for its payload
//! (`values.py`, `Ps1Fact` .. `CONVERT_PATTERN`, `text_of`, `integer_of`, ...).

use std::cell::RefCell;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::rc::Rc;
use std::sync::LazyLock;

use num_bigint::BigInt;
use num_traits::{ToPrimitive, Zero};

use super::decimal::{Decimal, Number};
use crate::scripts::base::pystr;
use crate::scripts::ps1::dotnet::TypeName;

fn type_named(name: &str) -> TypeName {
    TypeName::new(name)
}

fn array_of(name: &str) -> TypeName {
    TypeName { ranks: vec![1], ..TypeName::new(name) }
}

macro_rules! types {
    ($($(#[$meta:meta])* $id:ident = $make:expr;)*) => {
        $($(#[$meta])* pub static $id: LazyLock<TypeName> = LazyLock::new(|| $make);)*
    };
}

types! {
    /// `_STRING`.
    STRING = type_named("System.String");
    /// `_INT32`.
    INT32 = type_named("System.Int32");
    /// `_OBJECT_ARRAY`: what an array literal builds.
    OBJECT_ARRAY = array_of("System.Object");
    /// `_CHAR_ARRAY`.
    CHAR_ARRAY = array_of("System.Char");
    /// `_BYTE_ARRAY`.
    BYTE_ARRAY = array_of("System.Byte");
    /// `_BYTE`.
    BYTE = type_named("System.Byte");
    /// `_BOOLEAN`.
    BOOLEAN = type_named("System.Boolean");
    /// `_CHAR`.
    CHAR = type_named("System.Char");
    /// `_DECIMAL`.
    DECIMAL = type_named("System.Decimal");
    /// `_DOUBLE`.
    DOUBLE = type_named("System.Double");
    /// `_INT16`.
    INT16 = type_named("System.Int16");
    /// `_INT64`.
    INT64 = type_named("System.Int64");
    /// `_SBYTE`.
    SBYTE = type_named("System.SByte");
    /// `_UINT16`.
    UINT16 = type_named("System.UInt16");
    /// `_UINT32`.
    UINT32 = type_named("System.UInt32");
    /// `_UINT64`.
    UINT64 = type_named("System.UInt64");
    /// `_VOID`: the grid's row for `$null`.
    VOID = type_named("System.Void");
    /// `System.Management.Automation.ActionPreference`.
    ACTION_PREFERENCE = type_named("System.Management.Automation.ActionPreference");
    /// `System.Management.Automation.ConfirmImpact`.
    CONFIRM_IMPACT = type_named("System.Management.Automation.ConfirmImpact");
}

/// `_FOLDABLE_ENUMS`: the enums whose values the domain computes.
pub fn is_foldable_enum(ty: &TypeName) -> bool {
    *ty == *ACTION_PREFERENCE || *ty == *CONFIRM_IMPACT
}

/// `_INTEGER_WIDTHS`: the integer types, narrowest first, with the range each holds.
pub fn integer_widths() -> [(&'static TypeName, i128, i128); 8] {
    [
        (&BYTE, 0, 0xFF),
        (&SBYTE, -0x80, 0x7F),
        (&INT16, -0x8000, 0x7FFF),
        (&UINT16, 0, 0xFFFF),
        (&INT32, -0x8000_0000, 0x7FFF_FFFF),
        (&UINT32, 0, 0xFFFF_FFFF),
        (&INT64, i64::MIN as i128, i64::MAX as i128),
        (&UINT64, 0, u64::MAX as i128),
    ]
}

/// `_INTEGER_RANGE.get(ty)`: the bounds an integer type holds, or `None` for any other type.
pub fn integer_range(ty: &TypeName) -> Option<(i128, i128)> {
    if !ty.ranks.is_empty() || !ty.arguments.is_empty() || ty.arity != 0 || ty.pointers != 0 || ty.byref || ty.assembly.is_some() {
        return None;
    }
    Some(match ty.name.as_str() {
        "System.Byte" => (0, 0xFF),
        "System.SByte" => (-0x80, 0x7F),
        "System.Int16" => (-0x8000, 0x7FFF),
        "System.UInt16" => (0, 0xFFFF),
        "System.Int32" => (-0x8000_0000, 0x7FFF_FFFF),
        "System.UInt32" => (0, 0xFFFF_FFFF),
        "System.Int64" => (i64::MIN as i128, i64::MAX as i128),
        "System.UInt64" => (0, u64::MAX as i128),
        _ => return None,
    })
}

/// `ty in _INTEGER_RANGE`.
pub fn is_integer_type(ty: &TypeName) -> bool {
    integer_range(ty).is_some()
}

/// Whether `low <= value <= high`.
pub fn within(value: &BigInt, bounds: (i128, i128)) -> bool {
    match value.to_i128() {
        Some(v) => bounds.0 <= v && v <= bounds.1,
        None => false,
    }
}

/// `_DECIMAL_MAX`.
pub static DECIMAL_MAX: LazyLock<BigInt> = LazyLock::new(|| "79228162514264337593543950335".parse().unwrap());

/// `_DECIMAL_MIN <= value <= _DECIMAL_MAX` for an integer.
pub fn in_decimal_range(value: &BigInt) -> bool {
    let max = &*DECIMAL_MAX;
    -max <= *value && value <= max
}

/// `_DECIMAL_MIN <= value <= _DECIMAL_MAX` for a decimal.
pub fn decimal_in_range(value: &Decimal) -> bool {
    let max = Decimal::from_int(&DECIMAL_MAX);
    value.cmp_value(&max).is_le() && value.cmp_value(&max.copy_negate()).is_ge()
}

/// A payload: the Python object a `Ps1Constant` carries. Its kind is an implementation of the
/// .NET type beside it and never decides anything on its own.
#[derive(Clone, Debug)]
pub enum Payload {
    Int(BigInt),
    Float(f64),
    Decimal(Decimal),
    Str(String),
    Bool(bool),
    /// An array value: a tuple of facts.
    Tuple(Vec<Fact>),
}

impl Payload {
    /// The payload as a Python number (`bool` counts as `int`, as in Python), if it is one.
    pub fn number(&self) -> Option<Number> {
        match self {
            Payload::Int(i) => Some(Number::Int(i.clone())),
            Payload::Bool(b) => Some(Number::Int(BigInt::from(*b as u8))),
            Payload::Float(f) => Some(Number::Float(*f)),
            Payload::Decimal(d) => Some(Number::Decimal(d.clone())),
            _ => None,
        }
    }

    /// Python's `here == there` for two payloads of possibly different kinds.
    fn py_eq(&self, other: &Payload) -> bool {
        match (self, other) {
            (Payload::Str(a), Payload::Str(b)) => a == b,
            (Payload::Tuple(a), Payload::Tuple(b)) => a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x == y),
            (a, b) => match (a.number(), b.number()) {
                (Some(x), Some(y)) => x.py_eq(&y),
                _ => false,
            },
        }
    }

    /// `repr(payload)`.
    pub fn repr(&self) -> String {
        match self {
            Payload::Int(i) => i.to_string(),
            Payload::Float(f) => crate::value::float_repr(*f),
            Payload::Decimal(d) => d.repr(),
            Payload::Str(s) => crate::value::str_repr(s),
            Payload::Bool(b) => (if *b { "True" } else { "False" }).to_string(),
            Payload::Tuple(items) => {
                let parts: Vec<String> = items.iter().map(|f| f.repr()).collect();
                if parts.len() == 1 {
                    format!("({},)", parts[0])
                } else {
                    format!("({})", parts.join(", "))
                }
            }
        }
    }
}

/// `Ps1Constant`: the value is exactly `payload`, and its type is `ty`.
#[derive(Clone, Debug)]
pub struct Constant {
    pub ty: TypeName,
    pub payload: Payload,
}

/// `Ps1Array`: an array with identity. Two of them are one value only if they are one object.
#[derive(Debug)]
pub struct ArrayData {
    pub ty: TypeName,
    pub elements: Vec<Fact>,
}

/// A shared handle on a `Ps1Array`; equality is identity.
#[derive(Clone, Debug)]
pub struct ArrayRef(pub Rc<RefCell<ArrayData>>);

impl ArrayRef {
    pub fn new(ty: TypeName, elements: Vec<Fact>) -> ArrayRef {
        ArrayRef(Rc::new(RefCell::new(ArrayData { ty, elements })))
    }

    pub fn ty(&self) -> TypeName {
        self.0.borrow().ty.clone()
    }

    pub fn elements(&self) -> Vec<Fact> {
        self.0.borrow().elements.clone()
    }

    pub fn len(&self) -> usize {
        self.0.borrow().elements.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The identity of the array (`id(array)`).
    pub fn id(&self) -> usize {
        Rc::as_ptr(&self.0) as *const () as usize
    }
}

impl PartialEq for ArrayRef {
    fn eq(&self, other: &ArrayRef) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
}

/// `Ps1Fact`: what is known about one PowerShell value.
#[derive(Clone, Debug)]
pub enum Fact {
    /// `UNKNOWN`: nothing is known.
    Unknown,
    /// `NULL`: the value is `$null`.
    Null,
    /// `Ps1Typed`: the value has this type and no more is known.
    Typed(TypeName),
    /// `Ps1Constant`.
    Constant(Rc<Constant>),
    /// `Ps1Array`.
    Array(ArrayRef),
}

pub use Fact::{Null as NULL, Unknown as UNKNOWN};

impl Fact {
    /// `Ps1Constant(ty, payload)`.
    pub fn constant(ty: TypeName, payload: Payload) -> Fact {
        Fact::Constant(Rc::new(Constant { ty, payload }))
    }

    /// A constant of an integer type.
    pub fn int(ty: &TypeName, value: impl Into<BigInt>) -> Fact {
        Fact::constant(ty.clone(), Payload::Int(value.into()))
    }

    /// `Ps1Constant(System.String, text)`.
    pub fn string(text: impl Into<String>) -> Fact {
        Fact::constant(STRING.clone(), Payload::Str(text.into()))
    }

    /// `Ps1Constant(System.Char, text)` (the caller vouches for one character).
    pub fn char(text: impl Into<String>) -> Fact {
        Fact::constant(CHAR.clone(), Payload::Str(text.into()))
    }

    /// `Ps1Constant(System.Boolean, value)`.
    pub fn boolean(value: bool) -> Fact {
        Fact::constant(BOOLEAN.clone(), Payload::Bool(value))
    }

    /// `Ps1Constant(System.Double, value)`.
    pub fn double(value: f64) -> Fact {
        Fact::constant(DOUBLE.clone(), Payload::Float(value))
    }

    /// `Ps1Constant(System.Decimal, value)`.
    pub fn decimal(value: Decimal) -> Fact {
        Fact::constant(DECIMAL.clone(), Payload::Decimal(value))
    }

    /// `Ps1Constant(ty, tuple(elements))`.
    pub fn tuple(ty: TypeName, elements: Vec<Fact>) -> Fact {
        Fact::constant(ty, Payload::Tuple(elements))
    }

    pub fn is_unknown(&self) -> bool {
        matches!(self, Fact::Unknown)
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Fact::Null)
    }

    /// The constant, if this is a `Ps1Constant`.
    pub fn as_constant(&self) -> Option<&Constant> {
        match self {
            Fact::Constant(c) => Some(c),
            _ => None,
        }
    }

    /// `fact is other` for the singleton and identity-carrying elements, `==` otherwise.
    pub fn same(&self, other: &Fact) -> bool {
        match (self, other) {
            (Fact::Constant(a), Fact::Constant(b)) => Rc::ptr_eq(a, b),
            _ => self == other,
        }
    }

    /// `repr(fact)` (an array with identity prints no address).
    pub fn repr(&self) -> String {
        match self {
            Fact::Unknown => "UNKNOWN".into(),
            Fact::Null => "NULL".into(),
            Fact::Typed(ty) => format!("Typed({})", ty),
            Fact::Constant(c) => format!("Constant({}, {})", c.ty, c.payload.repr()),
            Fact::Array(a) => format!("Array({}, {} elements)", a.ty(), a.len()),
        }
    }
}

impl fmt::Display for Fact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.repr())
    }
}

/// The equality of the reference: `Ps1Constant.__eq__` (a `Decimal` by its tuple, a `Double` zero
/// by its sign), identity for `Ps1Array`, and the dataclass equality for the rest.
impl PartialEq for Fact {
    fn eq(&self, other: &Fact) -> bool {
        match (self, other) {
            (Fact::Unknown, Fact::Unknown) | (Fact::Null, Fact::Null) => true,
            (Fact::Typed(a), Fact::Typed(b)) => a == b,
            (Fact::Array(a), Fact::Array(b)) => a == b,
            (Fact::Constant(a), Fact::Constant(b)) => {
                if Rc::ptr_eq(a, b) {
                    return true;
                }
                if a.ty != b.ty {
                    return false;
                }
                match (&a.payload, &b.payload) {
                    (Payload::Decimal(x), Payload::Decimal(y)) => x.identical(y),
                    (Payload::Float(x), Payload::Float(y)) => x == y && x.is_sign_negative() == y.is_sign_negative(),
                    (x, y) => x.py_eq(y),
                }
            }
            _ => false,
        }
    }
}

impl Eq for Fact {}

impl Hash for Fact {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Fact::Unknown => 0u8.hash(state),
            Fact::Null => 1u8.hash(state),
            Fact::Typed(ty) => {
                2u8.hash(state);
                ty.hash(state);
            }
            Fact::Array(a) => {
                3u8.hash(state);
                a.id().hash(state);
            }
            Fact::Constant(c) => {
                4u8.hash(state);
                c.ty.hash(state);
                match &c.payload {
                    Payload::Str(s) => s.hash(state),
                    Payload::Tuple(items) => items.len().hash(state),
                    other => {
                        // Numbers that compare equal hash alike: by their value as a float.
                        let value = other.number().and_then(|n| n.to_f64()).unwrap_or(0.0);
                        let value = if value == 0.0 { 0.0 } else { value };
                        value.to_bits().hash(state);
                    }
                }
            }
        }
    }
}

/// `Ps1Throws`: how an operation stands with respect to throwing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Throws {
    Never,
    Maybe,
    Always,
}

pub use Throws::{Always as ALWAYS, Maybe as MAYBE, Never as NEVER};

impl Throws {
    /// The value of the enumeration member in the reference.
    pub fn value(self) -> &'static str {
        match self {
            Throws::Never => "never",
            Throws::Maybe => "maybe",
            Throws::Always => "always",
        }
    }
}

/// `Ps1Outcome`: the fact an operation produces and how it stands with respect to throwing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub throws: Throws,
    pub value: Fact,
}

impl Outcome {
    pub fn new(throws: Throws, value: Fact) -> Outcome {
        Outcome { throws, value }
    }

    /// `Ps1Outcome(NEVER, value)`.
    pub fn never(value: Fact) -> Outcome {
        Outcome { throws: Throws::Never, value }
    }

    /// `may_throw`: `false` only where this module claims the operation cannot throw.
    pub fn may_throw(&self) -> bool {
        self.throws != Throws::Never
    }

    /// `certainly_throws`.
    pub fn certainly_throws(&self) -> bool {
        self.throws == Throws::Always
    }

    /// `outcome is NOTHING` (equality: `NOTHING` is a value of a named tuple).
    pub fn is_nothing(&self) -> bool {
        self.throws == Throws::Maybe && self.value.is_unknown()
    }
}

/// `NOTHING`: the refusal, `Ps1Outcome(MAYBE, UNKNOWN)`.
#[allow(non_snake_case)]
pub fn NOTHING() -> Outcome {
    Outcome { throws: Throws::Maybe, value: Fact::Unknown }
}

/// `throw_join(*axes)`.
pub fn throw_join(axes: &[Throws]) -> Throws {
    if axes.iter().any(|a| *a == Throws::Always) {
        Throws::Always
    } else if axes.iter().all(|a| *a == Throws::Never) {
        Throws::Never
    } else {
        Throws::Maybe
    }
}

/// `_demoted_throw`.
pub fn demoted_throw(axis: Throws) -> Throws {
    if axis == Throws::Always {
        Throws::Maybe
    } else {
        axis
    }
}

/// `_throws_from_cell`.
pub fn throws_from_cell(may: bool) -> Throws {
    if may {
        Throws::Maybe
    } else {
        Throws::Never
    }
}

/// `Ps1ValueSettings`: what a caller decides about the values an operation may build.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ValueSettings {
    pub max_size: usize,
    pub separator: Option<String>,
}

impl Default for ValueSettings {
    fn default() -> ValueSettings {
        ValueSettings { max_size: 0x100_0000, separator: None }
    }
}

/// `DEFAULT_SETTINGS`.
pub static DEFAULT_SETTINGS: LazyLock<ValueSettings> = LazyLock::new(ValueSettings::default);

/// `type_of(fact)`: the .NET type a fact carries, or `None` for `UNKNOWN` and `NULL`.
pub fn type_of(fact: &Fact) -> Option<TypeName> {
    match fact {
        Fact::Typed(ty) => Some(ty.clone()),
        Fact::Constant(c) => Some(c.ty.clone()),
        Fact::Array(a) => Some(a.ty()),
        _ => None,
    }
}

/// Whether `type_of(fact) == ty`, without building the type.
pub fn has_type(fact: &Fact, ty: &TypeName) -> bool {
    match fact {
        Fact::Typed(t) => t == ty,
        Fact::Constant(c) => c.ty == *ty,
        Fact::Array(a) => a.0.borrow().ty == *ty,
        _ => false,
    }
}

/// `array_element(array)`: the element type of a one-dimensional array type.
pub fn array_element(array: &TypeName) -> Option<TypeName> {
    if array.ranks == [1] {
        Some(TypeName { ranks: Vec::new(), ..array.clone() })
    } else {
        None
    }
}

/// `_elements(fact)` / `elements_of(fact)`: the facts an array holds, in order.
pub fn elements_of(fact: &Fact) -> Option<Vec<Fact>> {
    match fact {
        Fact::Array(a) => Some(a.elements()),
        Fact::Constant(c) if c.ty.ranks == [1] => match &c.payload {
            Payload::Tuple(items) => Some(items.clone()),
            _ => None,
        },
        _ => None,
    }
}

/// The number of elements `_elements(fact)` would hand back, without copying them.
pub fn element_count(fact: &Fact) -> Option<usize> {
    match fact {
        Fact::Array(a) => Some(a.len()),
        Fact::Constant(c) if c.ty.ranks == [1] => match &c.payload {
            Payload::Tuple(items) => Some(items.len()),
            _ => None,
        },
        _ => None,
    }
}

/// `_is_array(fact)`.
pub fn is_array(fact: &Fact) -> bool {
    element_count(fact).is_some()
}

/// `is_value(fact)`: whether a fact names a value rather than a bound on one.
pub fn is_value(fact: &Fact) -> bool {
    matches!(fact, Fact::Null | Fact::Constant(_) | Fact::Array(_))
}

/// `frozen(fact)`: the value an array with identity holds right now, as a `Ps1Constant`.
pub fn frozen(fact: &Fact) -> Fact {
    frozen_holding(fact, &mut Vec::new())
}

fn frozen_holding(fact: &Fact, holding: &mut Vec<usize>) -> Fact {
    let Some(elements) = elements_of(fact) else {
        return fact.clone();
    };
    let id = match fact {
        Fact::Array(a) => a.id(),
        Fact::Constant(c) => Rc::as_ptr(c) as *const () as usize,
        _ => 0,
    };
    if holding.contains(&id) {
        return Fact::Unknown;
    }
    holding.push(id);
    let mut copied = Vec::with_capacity(elements.len());
    for one in &elements {
        copied.push(frozen_holding(one, holding));
    }
    holding.pop();
    if copied.iter().any(Fact::is_unknown) {
        return Fact::Unknown;
    }
    Fact::tuple(type_of(fact).unwrap(), copied)
}

/// `integer_of(fact)`: the integer a fact names (a constant of an integer width), or `None`.
pub fn integer_of(fact: &Fact) -> Option<BigInt> {
    let c = fact.as_constant()?;
    if !is_integer_type(&c.ty) {
        return None;
    }
    match &c.payload {
        Payload::Int(i) => Some(i.clone()),
        _ => None,
    }
}

/// `integer_of_digits(text)`: `int(text)`, or `None` where Python raises `ValueError`.
pub fn integer_of_digits(text: &str) -> Option<BigInt> {
    crate::scripts::ps1::model::python_int_base10(text)
}

/// `ordinal_of(fact)`: the ordinal an enum value of the foldable enums carries.
pub fn ordinal_of(fact: &Fact) -> Option<BigInt> {
    let c = fact.as_constant()?;
    if !is_foldable_enum(&c.ty) {
        return None;
    }
    match &c.payload {
        Payload::Int(i) => Some(i.clone()),
        _ => None,
    }
}

/// `integer_at(target, value)`: `value` as a value of the integer type `target`, or `UNKNOWN`.
pub fn integer_at(target: &TypeName, value: &BigInt) -> Fact {
    match integer_range(target) {
        Some(bounds) if within(value, bounds) => Fact::int(target, value.clone()),
        _ => Fact::Unknown,
    }
}

/// `pattern_at(target, magnitude)`: the value a bit pattern denotes at the width of `target`.
pub fn pattern_at(target: &TypeName, magnitude: &BigInt) -> Fact {
    let Some(bounds) = integer_range(target) else {
        return Fact::Unknown;
    };
    match pattern_at_width(bounds, magnitude) {
        Some(value) => Fact::int(target, value),
        None => Fact::Unknown,
    }
}

/// `_pattern_at_width(bounds, magnitude)`; `None` where the reference raises `_Throws`.
pub fn pattern_at_width(bounds: (i128, i128), magnitude: &BigInt) -> Option<BigInt> {
    let (low, high) = bounds;
    let span = if low == 0 { BigInt::from(high) + 1 } else { (BigInt::from(high) + 1) * 2 };
    if *magnitude >= span {
        return None;
    }
    Some(if *magnitude <= BigInt::from(high) { magnitude.clone() } else { magnitude - span })
}

/// `_truncated_at_width(bounds, number)`.
pub fn truncated_at_width(bounds: (i128, i128), number: &BigInt) -> BigInt {
    let (low, high) = bounds;
    let span = if low == 0 { BigInt::from(high) + 1 } else { (BigInt::from(high) + 1) * 2 };
    let mut rem = number % &span;
    if rem < BigInt::zero() {
        rem += &span;
    }
    pattern_at_width(bounds, &rem).expect("a residue fits its width")
}

/// `CONVERT_SIGNED.match(text)`: `[+-]?[0-9]+\Z`.
pub fn convert_signed(text: &str) -> bool {
    let body = text.strip_prefix(['+', '-']).unwrap_or(text);
    !body.is_empty() && body.bytes().all(|b| b.is_ascii_digit())
}

/// `CONVERT_PATTERN[base].match(text)`; `None` for a base the table has no pattern for.
pub fn convert_pattern(base: u32, text: &str) -> Option<bool> {
    let ok = match base {
        2 => !text.is_empty() && text.bytes().all(|b| b == b'0' || b == b'1'),
        8 => !text.is_empty() && text.bytes().all(|b| (b'0'..=b'7').contains(&b)),
        16 => {
            let body = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")).unwrap_or(text);
            !body.is_empty() && body.bytes().all(|b| b.is_ascii_hexdigit())
        }
        _ => return None,
    };
    Some(ok)
}

/// `text_of(fact)`: the `String` a fact names (and not a `Char`), or `None`.
pub fn text_of(fact: &Fact) -> Option<String> {
    let c = fact.as_constant()?;
    if c.ty != *STRING {
        return None;
    }
    match &c.payload {
        Payload::Str(s) => Some(s.clone()),
        _ => None,
    }
}

/// The `String` payload of a fact, borrowed.
pub fn text_ref(fact: &Fact) -> Option<&str> {
    let c = fact.as_constant()?;
    if c.ty != *STRING {
        return None;
    }
    match &c.payload {
        Payload::Str(s) => Some(s),
        _ => None,
    }
}

/// `char_fact(text)`: the `System.Char` a one-character text spells, or `UNKNOWN`.
pub fn char_fact(text: &str) -> Fact {
    if pystr::len(text) == 1 {
        Fact::char(text)
    } else {
        Fact::Unknown
    }
}

/// `collection_fact(facts)`: the `Object[]` of these facts, or `UNKNOWN` if one names no value.
pub fn collection_fact(facts: impl IntoIterator<Item = Fact>) -> Fact {
    let gathered: Vec<Fact> = facts.into_iter().collect();
    if !gathered.iter().all(is_value) {
        return Fact::Unknown;
    }
    Fact::tuple(OBJECT_ARRAY.clone(), gathered)
}
