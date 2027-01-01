//! Port of `refinery.lib.inno.delphi.variants`: Delphi's Variants, the conversions of a Variant
//! to the types of Delphi, and the operators and comparisons of Variants.
//!
//! A [`Variant`] has the integer type code `vtype` (Python: `type`) and a [`VariantValue`]: an
//! integer type holds `Int`, Single and Double `Float`, Currency `Currency` (a fraction with at
//! most four decimals), a string type `Str`, Boolean `Bool`, Dispatch an `Object`, an array
//! `Array`, and Empty and Null `None`.

use std::any::Any;
use std::fmt;
use std::rc::Rc;

use num_bigint::BigInt;
use num_traits::ToPrimitive;

use super::errors::{DResult, DelphiError};
use super::fraction::Fraction;
use super::numbers::{float_to_str, ole_number, val_integer, val_unsigned, FormatSettings, OleNumber};
use super::runtime::{units, Runtime};
use super::x87::{self, Format, Real};

/// The type codes of Delphi's Variants, as the function `VarType` returns them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum VarType {
    Empty = 0x0000,
    Null = 0x0001,
    SmallInt = 0x0002,
    Integer = 0x0003,
    Single = 0x0004,
    Double = 0x0005,
    Currency = 0x0006,
    Date = 0x0007,
    OleStr = 0x0008,
    Dispatch = 0x0009,
    Error = 0x000A,
    Boolean = 0x000B,
    Variant = 0x000C,
    Unknown = 0x000D,
    ShortInt = 0x0010,
    Byte = 0x0011,
    Word = 0x0012,
    LongWord = 0x0013,
    Int64 = 0x0014,
    UInt64 = 0x0015,
    String = 0x0100,
    UString = 0x0102,
    Array = 0x2000,
}

const ALL_TYPES: [VarType; 23] = [
    VarType::Empty,
    VarType::Null,
    VarType::SmallInt,
    VarType::Integer,
    VarType::Single,
    VarType::Double,
    VarType::Currency,
    VarType::Date,
    VarType::OleStr,
    VarType::Dispatch,
    VarType::Error,
    VarType::Boolean,
    VarType::Variant,
    VarType::Unknown,
    VarType::ShortInt,
    VarType::Byte,
    VarType::Word,
    VarType::LongWord,
    VarType::Int64,
    VarType::UInt64,
    VarType::String,
    VarType::UString,
    VarType::Array,
];

impl VarType {
    pub fn code(self) -> u32 {
        self as u32
    }

    pub fn from_code(code: u32) -> Option<VarType> {
        ALL_TYPES.iter().copied().find(|t| t.code() == code)
    }

    pub fn name(self) -> &'static str {
        match self {
            VarType::Empty => "Empty",
            VarType::Null => "Null",
            VarType::SmallInt => "SmallInt",
            VarType::Integer => "Integer",
            VarType::Single => "Single",
            VarType::Double => "Double",
            VarType::Currency => "Currency",
            VarType::Date => "Date",
            VarType::OleStr => "OleStr",
            VarType::Dispatch => "Dispatch",
            VarType::Error => "Error",
            VarType::Boolean => "Boolean",
            VarType::Variant => "Variant",
            VarType::Unknown => "Unknown",
            VarType::ShortInt => "ShortInt",
            VarType::Byte => "Byte",
            VarType::Word => "Word",
            VarType::LongWord => "LongWord",
            VarType::Int64 => "Int64",
            VarType::UInt64 => "UInt64",
            VarType::String => "String",
            VarType::UString => "UString",
            VarType::Array => "Array",
        }
    }

    /// The name that Delphi's messages give the type.
    pub fn text(self) -> &'static str {
        match self {
            VarType::SmallInt => "Smallint",
            VarType::UString => "UnicodeString",
            other => other.name(),
        }
    }
}

/// An object that a Dispatch Variant holds.
pub type Object = Rc<dyn Any>;

#[derive(Clone)]
pub enum VariantValue {
    None,
    Int(i128),
    Float(f64),
    Currency(Fraction),
    Str(String),
    Bool(bool),
    Array(Vec<Variant>),
    Object(Object),
}

impl PartialEq for VariantValue {
    fn eq(&self, other: &Self) -> bool {
        use VariantValue::*;
        match (self, other) {
            (None, None) => true,
            (Int(a), Int(b)) => a == b,
            (Float(a), Float(b)) => a == b,
            (Currency(a), Currency(b)) => a == b,
            (Str(a), Str(b)) => a == b,
            (Bool(a), Bool(b)) => a == b,
            (Array(a), Array(b)) => a == b,
            (Object(a), Object(b)) => Rc::ptr_eq(a, b),
            _ => false,
        }
    }
}

fn py_str_repr(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') { '"' } else { '\'' };
    let mut out = String::new();
    out.push(quote);
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7F => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

impl VariantValue {
    /// Python's `repr` of the value.
    pub fn repr(&self) -> String {
        match self {
            VariantValue::None => "None".into(),
            VariantValue::Int(i) => i.to_string(),
            VariantValue::Float(f) => crate::value::float_repr(*f),
            VariantValue::Currency(c) => format!("Fraction({}, {})", c.numerator(), c.denominator()),
            VariantValue::Str(s) => py_str_repr(s),
            VariantValue::Bool(b) => if *b { "True" } else { "False" }.into(),
            VariantValue::Array(items) => {
                format!("[{}]", items.iter().map(|v| v.repr()).collect::<Vec<_>>().join(", "))
            }
            VariantValue::Object(_) => "<object>".into(),
        }
    }
}

impl fmt::Debug for VariantValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.repr())
    }
}

/// A Delphi Variant: its type and its value.
#[derive(Clone, PartialEq)]
pub struct Variant {
    pub vtype: u32,
    pub value: VariantValue,
}

impl fmt::Debug for Variant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.repr())
    }
}

impl Variant {
    pub fn new(vtype: impl Into<u32>, value: VariantValue) -> Variant {
        Variant { vtype: vtype.into(), value }
    }

    /// Python's `repr`: `Variant(Name, value)`.
    pub fn repr(&self) -> String {
        let name = match VarType::from_code(self.vtype) {
            Some(t) => t.name().to_string(),
            None => format!("0x{:04X}", self.vtype),
        };
        format!("Variant({name}, {})", self.value.repr())
    }

    fn int(&self) -> i128 {
        match &self.value {
            VariantValue::Int(i) => *i,
            VariantValue::Bool(b) => *b as i128,
            _ => 0,
        }
    }

    fn float(&self) -> f64 {
        match &self.value {
            VariantValue::Float(f) => *f,
            VariantValue::Int(i) => *i as f64,
            _ => 0.0,
        }
    }

    fn real(&self) -> Real {
        Real::Float(self.float())
    }

    fn currency_value(&self) -> Fraction {
        match &self.value {
            VariantValue::Currency(c) => c.clone(),
            VariantValue::Int(i) => Fraction::from(*i),
            _ => Fraction::zero(),
        }
    }

    fn text(&self) -> &str {
        match &self.value {
            VariantValue::Str(s) => s,
            _ => "",
        }
    }

    fn truth(&self) -> bool {
        match &self.value {
            VariantValue::Bool(b) => *b,
            VariantValue::Int(i) => *i != 0,
            _ => false,
        }
    }
}

impl From<VarType> for u32 {
    fn from(value: VarType) -> u32 {
        value.code()
    }
}

pub const EMPTY: Variant = Variant { vtype: 0, value: VariantValue::None };
pub const NULL: Variant = Variant { vtype: 1, value: VariantValue::None };

const CURRENCY_UNITS: i128 = 0x8000_0000_0000_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Empty,
    Null,
    Integer,
    Int64,
    UInt64,
    Float,
    Currency,
    String,
    Boolean,
    Other,
}

fn kind(v: &Variant) -> Kind {
    match VarType::from_code(v.vtype) {
        Some(VarType::Empty) => Kind::Empty,
        Some(VarType::Null) => Kind::Null,
        Some(VarType::SmallInt | VarType::Integer | VarType::ShortInt | VarType::Byte | VarType::Word) => Kind::Integer,
        Some(VarType::LongWord | VarType::Int64) => Kind::Int64,
        Some(VarType::UInt64) => Kind::UInt64,
        Some(VarType::Single | VarType::Double) => Kind::Float,
        Some(VarType::Currency) => Kind::Currency,
        Some(VarType::OleStr | VarType::String | VarType::UString) => Kind::String,
        Some(VarType::Boolean) => Kind::Boolean,
        _ => Kind::Other,
    }
}

fn is_integer_kind(k: Kind) -> bool {
    matches!(k, Kind::Integer | Kind::Int64 | Kind::UInt64)
}

fn integer_width(t: u32) -> Option<(u32, bool)> {
    Some(match VarType::from_code(t)? {
        VarType::ShortInt => (8, true),
        VarType::Byte => (8, false),
        VarType::SmallInt => (16, true),
        VarType::Word => (16, false),
        VarType::Integer => (32, true),
        VarType::LongWord => (32, false),
        VarType::Int64 => (64, true),
        VarType::UInt64 => (64, false),
        _ => return None,
    })
}

#[allow(clippy::manual_range_contains)]
fn in_currency_range(value: &Fraction) -> bool {
    let scaled = value * &Fraction::from_int(10000);
    scaled >= -CURRENCY_UNITS && scaled < CURRENCY_UNITS
}

/// The name of the Variant's type in Delphi's messages.
pub fn type_text(v: &Variant) -> String {
    if v.vtype & VarType::Array.code() != 0 {
        return "Array Variant".into();
    }
    match VarType::from_code(v.vtype) {
        Some(t) => t.text().into(),
        None => format!("${:04X}", v.vtype),
    }
}

fn wrap(value: i128, bits: u32, signed: bool) -> i128 {
    let mask: i128 = if bits >= 127 { -1 } else { (1i128 << bits) - 1 };
    let mut v = value & mask;
    if signed && (v >> (bits - 1)) & 1 != 0 {
        v -= 1i128 << bits;
    }
    v
}

fn in_int32(v: i128) -> bool {
    (-0x8000_0000..0x8000_0000).contains(&v)
}

fn in_signed(v: i128, bits: u32) -> bool {
    let half = 1i128 << (bits - 1);
    (-half..half).contains(&v)
}

/// `from_python(None)`.
pub fn from_none() -> Variant {
    EMPTY
}

pub fn from_bool(value: bool) -> Variant {
    Variant::new(VarType::Boolean, VariantValue::Bool(value))
}

/// An integer: Integer in the range of 32 bits, otherwise Int64 with wraparound.
pub fn from_int(value: i128) -> Variant {
    if in_int32(value) {
        Variant::new(VarType::Integer, VariantValue::Int(value))
    } else {
        Variant::new(VarType::Int64, VariantValue::Int(wrap(value, 64, true)))
    }
}

pub fn from_bigint(value: &BigInt) -> Variant {
    let mask = (BigInt::from(1) << 64) - 1;
    let low: BigInt = value & mask;
    let low = low.to_u64().unwrap();
    match value.to_i128() {
        Some(v) => from_int(v),
        None => Variant::new(VarType::Int64, VariantValue::Int(low as i64 as i128)),
    }
}

pub fn from_float(value: f64) -> Variant {
    Variant::new(VarType::Double, VariantValue::Float(value))
}

/// A float or an Extended, which becomes a Double rounded to the nearest.
pub fn from_real(value: &Real) -> Variant {
    from_float(real_to_double(value))
}

pub fn from_currency(value: Fraction) -> Variant {
    Variant::new(VarType::Currency, VariantValue::Currency(value))
}

pub fn from_str(value: impl Into<String>) -> Variant {
    Variant::new(VarType::UString, VariantValue::Str(value.into()))
}

pub fn from_list(items: Vec<Variant>) -> Variant {
    Variant::new(VarType::Array.code() | VarType::Variant.code(), VariantValue::Array(items))
}

pub fn from_object(value: Object) -> Variant {
    Variant::new(VarType::Dispatch, VariantValue::Object(value))
}

/// A value as a Double, rounding an Extended to the nearest.
fn real_to_double(value: &Real) -> f64 {
    match value {
        Real::Float(f) => *f,
        Real::Extended(_) => x87::nearest().store(value, Format::Double).unwrap().as_float().unwrap(),
    }
}

fn string_to_integer(v: &Variant, runtime: &Runtime, bits: u32, target: &str) -> DResult<i128> {
    let text = v.text();
    let (value, error) = val_integer(text, bits);
    if error == 0 {
        return Ok(value);
    }
    if let Some(number) = ole_number(text, &runtime.settings) {
        let double = ole_double(&number, v, target, runtime)?;
        if x87::is_special(&double) {
            return Err(DelphiError::overflow(type_text(v), target));
        }
        let integer = runtime.fpu.integer(&double, None)? as i128;
        if !in_signed(integer, bits) {
            return Err(DelphiError::overflow(type_text(v), target));
        }
        return Ok(integer);
    }
    if let Some(truth) = text_truth(text) {
        return Ok(truth as i128);
    }
    Err(DelphiError::type_cast(type_text(v), target))
}

fn ole_double(number: &OleNumber, v: &Variant, target: &str, runtime: &Runtime) -> DResult<Real> {
    let value = x87::nearest().fraction(&number.value, Some(Format::Double))?;
    if x87::is_special(&value) {
        if runtime.parses_long_digits_as_infinity() && !number.exponent {
            return Ok(value);
        }
        return Err(DelphiError::overflow(type_text(v), target));
    }
    Ok(value)
}

fn text_truth(text: &str) -> Option<bool> {
    let lowered = text.to_lowercase();
    match lowered.as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn integer(v: &Variant, runtime: &Runtime, bits: u32, target: &str) -> DResult<i128> {
    let k = kind(v);
    let value = match k {
        Kind::Empty => return Ok(0),
        Kind::UInt64 if bits == 64 => wrap(v.int(), 64, true),
        _ if is_integer_kind(k) => v.int(),
        Kind::Boolean => return Ok(if v.truth() { -1 } else { 0 }),
        Kind::Float => runtime.fpu.integer(&v.real(), None)? as i128,
        Kind::Currency => runtime.fpu.integer(&runtime.currency_to_real(&v.currency_value())?, None)? as i128,
        Kind::String => return string_to_integer(v, runtime, bits, target),
        _ => return Err(DelphiError::type_cast(type_text(v), target)),
    };
    if !in_signed(value, bits) {
        return Err(DelphiError::overflow(type_text(v), target));
    }
    Ok(value)
}

/// Delphi's conversion of a Variant to an Integer.
pub fn to_integer(v: &Variant, runtime: &Runtime) -> DResult<i128> {
    integer(v, runtime, 32, "Integer")
}

/// Delphi's conversion of a Variant to an Int64.
pub fn to_int64(v: &Variant, runtime: &Runtime) -> DResult<i128> {
    integer(v, runtime, 64, "Int64")
}

/// Delphi's conversion of a Variant to a UInt64.
pub fn to_uint64(v: &Variant, runtime: &Runtime) -> DResult<u64> {
    let k = kind(v);
    if k == Kind::UInt64 {
        return Ok(v.int() as u64);
    }
    if k == Kind::Null {
        return Err(DelphiError::type_cast(type_text(v), "Cardinal"));
    }
    if k == Kind::String {
        let (value, error) = val_unsigned(v.text());
        if error == 0 {
            return Ok(value);
        }
    }
    if k == Kind::Float {
        let real = v.real();
        let value = runtime.fpu.integer(&real, None)?;
        if x87::is_special(&real) || {
            let e = x87::exact(&real);
            !(e >= Fraction::zero() && e < Fraction::from_int(BigInt::from(1) << 64))
        } {
            return Err(DelphiError::overflow(type_text(v), "UInt64"));
        }
        return Ok(value as u64);
    }
    let value = to_int64(v, runtime)?;
    if value < 0 && matches!(k, Kind::Integer | Kind::Int64) {
        return Err(DelphiError::overflow(type_text(v), "UInt64"));
    }
    Ok(value as u64)
}

/// Delphi's conversion of a Variant to a Cardinal: an Int64, keeping the low 32 bits.
pub fn to_cardinal(v: &Variant, runtime: &Runtime) -> DResult<u32> {
    Ok(to_int64(v, runtime)? as u32)
}

/// Delphi's conversion of a Variant to a float.
pub fn to_real(v: &Variant, runtime: &Runtime) -> DResult<Real> {
    let k = kind(v);
    match k {
        Kind::Empty => Ok(Real::Float(0.0)),
        _ if is_integer_kind(k) => Ok(runtime.fpu.load(v.int())),
        Kind::Boolean => Ok(Real::Float(if v.truth() { -1.0 } else { 0.0 })),
        Kind::Float => Ok(v.real()),
        Kind::Currency => runtime.currency_to_real(&v.currency_value()),
        Kind::String => match ole_number(v.text(), &runtime.settings) {
            Some(number) => ole_double(&number, v, "Double", runtime),
            None => Err(DelphiError::type_cast(type_text(v), "Double")),
        },
        _ => Err(DelphiError::type_cast(type_text(v), "Double")),
    }
}

/// Delphi's conversion of a Variant to a Currency.
pub fn to_currency(v: &Variant, runtime: &Runtime) -> DResult<Fraction> {
    let k = kind(v);
    let value = match k {
        Kind::Empty => return Ok(Fraction::zero()),
        _ if is_integer_kind(k) => Fraction::from(v.int()),
        Kind::Boolean => Fraction::from(if v.truth() { -1 } else { 0 }),
        Kind::Currency => return Ok(v.currency_value()),
        Kind::Float => {
            let real = v.real();
            if x87::is_special(&real) || !in_currency_range(&x87::exact(&real)) {
                return Err(DelphiError::overflow(type_text(v), "Currency"));
            }
            return runtime.variant_currency(&real);
        }
        Kind::String => match ole_number(v.text(), &runtime.settings) {
            Some(number) => Fraction::new((&number.value * &Fraction::from_int(10000)).round(), 10000),
            None => return Err(DelphiError::type_cast(type_text(v), "Currency")),
        },
        _ => return Err(DelphiError::type_cast(type_text(v), "Currency")),
    };
    if !in_currency_range(&value) {
        return Err(DelphiError::overflow(type_text(v), "Currency"));
    }
    Ok(value)
}

/// Delphi's `CurrToStr`: all digits of a Currency without trailing zeros, with the regional
/// decimal separator.
pub fn currency_text(value: &Fraction, settings: &FormatSettings) -> String {
    let count = units(value);
    let magnitude: BigInt = num_traits::Signed::abs(&count);
    let whole: BigInt = &magnitude / 10000;
    let fraction: BigInt = &magnitude % 10000;
    let fraction = fraction.to_u32().unwrap();
    let mut text = whole.to_string();
    let decimals = format!("{fraction:04}");
    let decimals = decimals.trim_end_matches('0');
    if !decimals.is_empty() {
        text = format!("{text}{}{decimals}", settings.decimal_separator);
    }
    if num_traits::Signed::is_negative(&count) {
        format!("-{text}")
    } else {
        text
    }
}

/// Delphi's conversion of a Variant to a string; the target names the string type in the
/// message for a Variant that cannot be converted (Python's default is `OleStr`).
pub fn to_string(v: &Variant, runtime: &Runtime, target: &str) -> DResult<String> {
    let k = kind(v);
    match k {
        Kind::Empty => Ok(String::new()),
        _ if is_integer_kind(k) => Ok(v.int().to_string()),
        Kind::Float => float_to_str(&v.real(), runtime),
        Kind::Currency => Ok(currency_text(&v.currency_value(), &runtime.settings)),
        Kind::String => Ok(v.text().to_string()),
        Kind::Boolean => Ok(if v.truth() { "True" } else { "False" }.into()),
        _ => Err(DelphiError::type_cast(type_text(v), target)),
    }
}

/// The text of a Variant in `Format`: Null is empty.
pub fn to_text(v: &Variant, runtime: &Runtime) -> DResult<String> {
    if kind(v) == Kind::Null {
        return Ok(String::new());
    }
    to_string(v, runtime, "OleStr")
}

/// Delphi's conversion of a Variant to an IDispatch: the value that it holds, and `None` (nil)
/// for Empty.
pub fn to_dispatch(v: &Variant, _runtime: &Runtime) -> DResult<Option<VariantValue>> {
    if v.vtype == VarType::Dispatch.code() {
        return Ok(Some(v.value.clone()));
    }
    if v.vtype == VarType::Empty.code() {
        return Ok(None);
    }
    Err(DelphiError::type_cast(type_text(v), "Dispatch"))
}

/// Delphi's conversion of a Variant to a Boolean.
pub fn to_boolean(v: &Variant, runtime: &Runtime) -> DResult<bool> {
    let k = kind(v);
    match k {
        Kind::Empty => Ok(false),
        Kind::Boolean => Ok(v.truth()),
        Kind::Float => Ok(v.float() != 0.0),
        Kind::Currency => Ok(!v.currency_value().is_zero()),
        _ if is_integer_kind(k) => Ok(v.int() != 0),
        Kind::String => {
            if let Some(truth) = text_truth(v.text()) {
                return Ok(truth);
            }
            if ole_number(v.text(), &runtime.settings).is_some() {
                return Ok(string_to_integer(v, runtime, 64, "Int64")? & 0xFFFF_FFFF != 0);
            }
            Err(DelphiError::type_cast(type_text(v), "Boolean"))
        }
        _ => Err(DelphiError::type_cast(type_text(v), "Boolean")),
    }
}

/// The binary operators of Variants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Operator {
    Add,
    Subtract,
    Multiply,
    Divide,
    IntDivide,
    Modulus,
    ShiftLeft,
    ShiftRight,
    And,
    Or,
    Xor,
}

impl Operator {
    pub fn value(self) -> &'static str {
        match self {
            Operator::Add => "+",
            Operator::Subtract => "-",
            Operator::Multiply => "*",
            Operator::Divide => "/",
            Operator::IntDivide => "div",
            Operator::Modulus => "mod",
            Operator::ShiftLeft => "shl",
            Operator::ShiftRight => "shr",
            Operator::And => "and",
            Operator::Or => "or",
            Operator::Xor => "xor",
        }
    }

    pub fn from_value(value: &str) -> Option<Operator> {
        [
            Operator::Add,
            Operator::Subtract,
            Operator::Multiply,
            Operator::Divide,
            Operator::IntDivide,
            Operator::Modulus,
            Operator::ShiftLeft,
            Operator::ShiftRight,
            Operator::And,
            Operator::Or,
            Operator::Xor,
        ]
        .into_iter()
        .find(|o| o.value() == value)
    }
}

/// Whether the Variant holds a Single, a Double, or a Currency.
pub fn is_float(v: &Variant) -> bool {
    [VarType::Single, VarType::Double, VarType::Currency].iter().any(|t| t.code() == v.vtype)
}

fn is_logical_kind(k: Kind) -> bool {
    matches!(k, Kind::Boolean | Kind::String | Kind::Empty)
}

fn is_int64_operand(k: Kind) -> bool {
    matches!(k, Kind::Empty | Kind::Integer | Kind::Int64 | Kind::UInt64 | Kind::Boolean)
}

fn is_logical(ka: Kind, kb: Kind) -> bool {
    (ka == Kind::Boolean && is_logical_kind(kb)) || (kb == Kind::Boolean && is_logical_kind(ka))
}

/// Delphi's binary operator on two Variants.
pub fn operate(op: Operator, a: &Variant, b: &Variant, runtime: &Runtime) -> DResult<Variant> {
    let ka = kind(a);
    let kb = kind(b);
    if ka == Kind::Other || kb == Kind::Other {
        return Err(DelphiError::EVariantInvalidOpError);
    }
    if op == Operator::And || op == Operator::Or {
        return logic(op, a, b, ka, kb, runtime);
    }
    if ka == Kind::Null || kb == Kind::Null {
        return Ok(NULL);
    }
    if ka == Kind::Empty && kb == Kind::Empty {
        if op == Operator::IntDivide || op == Operator::Modulus {
            return Err(DelphiError::EDivByZero);
        }
        return Ok(EMPTY);
    }
    if op == Operator::Xor && is_logical(ka, kb) {
        return Ok(from_bool(to_boolean(a, runtime)? != to_boolean(b, runtime)?));
    }
    if op == Operator::Add && (ka == Kind::String || kb == Kind::String) {
        if ka == Kind::String && kb == Kind::String {
            return Ok(Variant::new(a.vtype, VariantValue::Str(format!("{}{}", a.text(), b.text()))));
        }
        if ka == Kind::Empty {
            return Ok(Variant::new(VarType::OleStr, b.value.clone()));
        }
        if kb == Kind::Empty {
            return Ok(a.clone());
        }
    }
    if is_unsigned(ka, kb) {
        return unsigned(op, a, b, runtime);
    }
    if matches!(op, Operator::Add | Operator::Subtract | Operator::Multiply) {
        return arithmetic(op, a, b, ka, kb, runtime);
    }
    if op == Operator::Divide {
        return divide(a, b, runtime);
    }
    integral(op, a, b, ka, kb, runtime)
}

fn logic(op: Operator, a: &Variant, b: &Variant, ka: Kind, kb: Kind, runtime: &Runtime) -> DResult<Variant> {
    let conjunction = op == Operator::And;
    if ka == Kind::Null || kb == Kind::Null {
        if ka == kb {
            return Ok(NULL);
        }
        let other = if ka == Kind::Null { b } else { a };
        if to_boolean(other, runtime)? == conjunction {
            return Ok(NULL);
        }
        return Ok(other.clone());
    }
    if ka == Kind::Empty && kb == Kind::Empty {
        return Ok(EMPTY);
    }
    if is_logical(ka, kb) {
        let left = to_boolean(a, runtime)?;
        if left != conjunction {
            return Ok(from_bool(left));
        }
        return Ok(from_bool(to_boolean(b, runtime)?));
    }
    if is_unsigned(ka, kb) {
        return unsigned(op, a, b, runtime);
    }
    integral(op, a, b, ka, kb, runtime)
}

fn double_variant(value: &Real) -> Variant {
    from_float(real_to_double(value))
}

fn arithmetic(op: Operator, a: &Variant, b: &Variant, ka: Kind, kb: Kind, runtime: &Runtime) -> DResult<Variant> {
    let has = |k: Kind| ka == k || kb == k;
    let fpu = &runtime.fpu;
    if has(Kind::Currency) {
        if op == Operator::Multiply {
            let x = to_real(a, runtime)?;
            let y = to_real(b, runtime)?;
            return Ok(from_currency(runtime.currency(&fpu.multiply(&x, &y)?)?));
        }
        let x = to_currency(a, runtime)?;
        let y = to_currency(b, runtime)?;
        let result = if op == Operator::Add { x + y } else { x - y };
        if !in_currency_range(&result) {
            return Err(DelphiError::overflow("Currency", "Currency"));
        }
        return Ok(from_currency(result));
    }
    let only_boolean_empty = matches!(ka, Kind::Boolean | Kind::Empty) && matches!(kb, Kind::Boolean | Kind::Empty);
    if has(Kind::Float) || has(Kind::String) || only_boolean_empty {
        let x = to_real(a, runtime)?;
        let y = to_real(b, runtime)?;
        let result = match op {
            Operator::Add => fpu.add(&x, &y)?,
            Operator::Subtract => fpu.subtract(&x, &y)?,
            _ => fpu.multiply(&x, &y)?,
        };
        return Ok(double_variant(&fpu.store(&result, Format::Double)?));
    }
    let apply = |x: i128, y: i128| match op {
        Operator::Add => x + y,
        Operator::Subtract => x - y,
        _ => x * y,
    };
    if has(Kind::Int64) {
        let x = to_int64(a, runtime)?;
        let y = to_int64(b, runtime)?;
        return Ok(Variant::new(VarType::Int64, VariantValue::Int(wrap(apply(x, y), 64, true))));
    }
    let x = to_integer(a, runtime)?;
    let y = to_integer(b, runtime)?;
    let result = apply(x, y);
    if in_int32(result) {
        return Ok(Variant::new(VarType::Integer, VariantValue::Int(result)));
    }
    Ok(from_float(result as f64))
}

fn divide(a: &Variant, b: &Variant, runtime: &Runtime) -> DResult<Variant> {
    let fpu = &runtime.fpu;
    let mut x = to_real(a, runtime)?;
    if b.vtype == VarType::Currency.code() {
        if kind(a) == Kind::Float {
            x = runtime.currency_to_real(&to_currency(a, runtime)?)?;
        }
        if matches!(kind(a), Kind::Float | Kind::Currency) {
            runtime.check_currency_divisor(&b.currency_value())?;
        }
    }
    let quotient = fpu.divide(&x, &to_real(b, runtime)?)?;
    if a.vtype == VarType::Currency.code() {
        return Ok(from_currency(runtime.currency(&quotient)?));
    }
    Ok(double_variant(&fpu.store(&quotient, Format::Double)?))
}

fn is_unsigned(ka: Kind, kb: Kind) -> bool {
    (ka == Kind::UInt64 || kb == Kind::UInt64) && is_int64_operand(ka) && is_int64_operand(kb)
}

fn unsigned(op: Operator, a: &Variant, b: &Variant, runtime: &Runtime) -> DResult<Variant> {
    let x = to_uint64(a, runtime)?;
    let y = to_uint64(b, runtime)?;
    let result = match op {
        Operator::Add => x.wrapping_add(y),
        Operator::Subtract => x.wrapping_sub(y),
        Operator::Multiply => x.wrapping_mul(y),
        Operator::Divide | Operator::IntDivide | Operator::Modulus => {
            if y == 0 {
                return Err(DelphiError::EDivByZero);
            }
            if op == Operator::Modulus {
                x % y
            } else {
                x / y
            }
        }
        Operator::ShiftLeft => x << (y & 63),
        Operator::ShiftRight => x >> (y & 63),
        Operator::And => x & y,
        Operator::Or => x | y,
        Operator::Xor => x ^ y,
    };
    Ok(Variant::new(VarType::UInt64, VariantValue::Int(result as i128)))
}

fn integral(op: Operator, a: &Variant, b: &Variant, ka: Kind, kb: Kind, runtime: &Runtime) -> DResult<Variant> {
    let (bits, vtype, x, y) = if (ka == Kind::Int64 || kb == Kind::Int64) && is_int64_operand(ka) && is_int64_operand(kb) {
        (64u32, VarType::Int64, to_int64(a, runtime)?, to_int64(b, runtime)?)
    } else {
        (32u32, VarType::Integer, to_integer(a, runtime)?, to_integer(b, runtime)?)
    };
    let result = match op {
        Operator::IntDivide | Operator::Modulus => {
            if y == 0 {
                return Err(DelphiError::EDivByZero);
            }
            if x == -(1i128 << (bits - 1)) && y == -1 {
                return Err(DelphiError::EIntOverflow);
            }
            let mut quotient = x.abs() / y.abs();
            if (x < 0) != (y < 0) {
                quotient = -quotient;
            }
            if op == Operator::IntDivide {
                quotient
            } else {
                x - quotient * y
            }
        }
        Operator::ShiftLeft => x << (y & (bits as i128 - 1)),
        Operator::ShiftRight => (x & ((1i128 << bits) - 1)) >> (y & (bits as i128 - 1)),
        Operator::And => x & y,
        Operator::Or => x | y,
        _ => x ^ y,
    };
    Ok(Variant::new(vtype, VariantValue::Int(wrap(result, bits, true))))
}

fn order<T: PartialOrd>(x: T, y: T) -> i32 {
    (x > y) as i32 - (x < y) as i32
}

/// Delphi's comparison of two Variants: negative, zero, or positive.
pub fn compare(a: &Variant, b: &Variant, runtime: &Runtime) -> DResult<i32> {
    let ka = kind(a);
    let kb = kind(b);
    if ka == Kind::Other || kb == Kind::Other {
        return Err(DelphiError::EVariantInvalidOpError);
    }
    for low in [Kind::Null, Kind::Empty] {
        if ka == low || kb == low {
            if ka == kb {
                return Ok(0);
            }
            return Ok(if ka == low { -1 } else { 1 });
        }
    }
    if ka == Kind::String && kb == Kind::String {
        return Ok(order(a.text(), b.text()));
    }
    if (ka == Kind::Boolean || kb == Kind::Boolean) && is_logical_kind(ka) && is_logical_kind(kb) {
        let x = if to_boolean(a, runtime)? { -1 } else { 0 };
        let y = if to_boolean(b, runtime)? { -1 } else { 0 };
        return Ok(order(x, y));
    }
    if (ka == Kind::Currency || kb == Kind::Currency) && (ka == Kind::String || kb == Kind::String) {
        let x = to_currency(a, runtime)?;
        let y = to_currency(b, runtime)?;
        return Ok(order(x, y));
    }
    if is_integer_kind(ka) && is_integer_kind(kb) {
        return Ok(order(a.int(), b.int()));
    }
    let result = runtime.fpu.compare(&to_real(a, runtime)?, &to_real(b, runtime)?)?;
    Ok(result.unwrap_or(0))
}

/// Delphi's negation of a Variant.
pub fn negate(v: &Variant, runtime: &Runtime) -> DResult<Variant> {
    match kind(v) {
        Kind::Empty => Ok(Variant::new(VarType::SmallInt, VariantValue::Int(0))),
        Kind::Null => Ok(NULL),
        Kind::Integer => Ok(Variant::new(VarType::Integer, VariantValue::Int(wrap(-v.int(), 32, true)))),
        Kind::Int64 | Kind::UInt64 => Ok(Variant::new(VarType::Int64, VariantValue::Int(wrap(-v.int(), 64, true)))),
        Kind::Float => Ok(Variant::new(v.vtype, VariantValue::Float(-v.float()))),
        Kind::Currency => Ok(Variant::new(v.vtype, VariantValue::Currency(-v.currency_value()))),
        Kind::Boolean => Ok(Variant::new(VarType::SmallInt, VariantValue::Int(if v.truth() { -1 } else { 0 }))),
        Kind::String => Ok(double_variant(&runtime.fpu.negate(&to_real(v, runtime)?))),
        Kind::Other => Err(DelphiError::EVariantInvalidOpError),
    }
}

/// Delphi's `not` of a Variant: logical for a Boolean, bitwise otherwise.
pub fn invert(v: &Variant, runtime: &Runtime) -> DResult<Variant> {
    let k = kind(v);
    match k {
        Kind::Empty => Ok(Variant::new(VarType::ShortInt, VariantValue::Int(-1))),
        Kind::Null => Ok(NULL),
        Kind::Boolean => Ok(from_bool(!v.truth())),
        _ if is_integer_kind(k) => {
            let (bits, signed) = integer_width(v.vtype).unwrap();
            Ok(Variant::new(v.vtype, VariantValue::Int(wrap(!v.int(), bits, signed))))
        }
        _ => Ok(Variant::new(VarType::Integer, VariantValue::Int(!to_integer(v, runtime)?))),
    }
}
