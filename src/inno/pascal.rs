//! Port of `refinery.lib.inno.pascal`: Pascal Script's rules for the values of its types: how it
//! reads a value of one type as another, stores a value into a variable, computes with two
//! values, and compares them. Integers, sets, and strings follow Pascal Script's own code; floats,
//! Currency, and Variants are left to the Delphi run-time library of `crate::inno::delphi`.
//!
//! Python keeps the values of variables as Python objects; here they are a [`Val`]:
//! - integers (also enumerations and Booleans) are `Int(i128)`, a set is `Set(BigInt)`;
//! - Single and Double hold `Real(Real::Float)`, Extended any `Real`, Currency a `Currency`;
//! - strings and characters are `Str` (a character is a string of one character; a lone UTF-16
//!   surrogate, which Python can hold, becomes U+FFFD);
//! - a Variant is `Variant`, nil `Nil`, objects of Setup's stand-ins `Obj`, a procedure pointer
//!   `Func`, a type `Type`; `List` is the Python list that `Variable.get` gives for a container
//!   and that emulated functions return; `Bool` is a Python `bool` returned by an emulated function.
//!
//! The functions return `InnoResult`: an error of the script is `InnoError::Ifps`, a Python
//! `TypeError` is `InnoError::Other { class: "TypeError" }`, and Delphi's `Undefined` stays
//! `InnoError::Delphi`.

use std::any::Any;
use std::fmt;
use std::rc::Rc;

use num_bigint::BigInt;
use num_traits::{ToPrimitive, Zero};

use crate::inno::delphi::errors::DelphiError;
use crate::inno::delphi::fraction::Fraction;
use crate::inno::delphi::runtime::{truncated_division, units, CurrencyOperand, Operation, Runtime};
use crate::inno::delphi::variants::{self, Operator, VarType, Variant, VariantValue};
use crate::inno::delphi::x87::{self, Format, Real};
use crate::inno::emulation::{InnoError, InnoResult};
pub use crate::inno::emulation::{IFPSException, PSError};
use crate::inno::ifps::{AOp, COp, Dialect, FunctionRef, IFPSType, TypeKind, TypeRef, TC};
use crate::inno::installation::TextBoxId;
use crate::inno::wizard::ChoiceControl;

/// `Machine`: the version of the rules and the state of the Delphi run-time library.
#[derive(Clone, Debug)]
pub struct Machine {
    pub dialect: Dialect,
    pub runtime: Runtime,
}

/// An object that a variable of a class or interface type holds: the stand-ins of Setup's
/// objects that the emulator models, an `OleObject`, or an object of a Dispatch Variant.
#[derive(Clone)]
pub enum Obj {
    WizardForm,
    MainForm,
    TextBox(TextBoxId),
    Page(i64),
    /// A control of the wizard that holds choices (`CheckList` or `Control` in Python).
    Choice(ChoiceControl),
    /// `OleObject(name)`; identity is that of the `Rc`.
    Ole(Rc<String>),
    /// Any other object, as a Dispatch Variant holds it.
    Any(Rc<dyn Any>),
}

impl PartialEq for Obj {
    fn eq(&self, other: &Obj) -> bool {
        match (self, other) {
            (Obj::WizardForm, Obj::WizardForm) | (Obj::MainForm, Obj::MainForm) => true,
            (Obj::TextBox(a), Obj::TextBox(b)) => a == b,
            (Obj::Page(a), Obj::Page(b)) => a == b,
            (Obj::Choice(a), Obj::Choice(b)) => a == b,
            (Obj::Ole(a), Obj::Ole(b)) => Rc::ptr_eq(a, b),
            (Obj::Any(a), Obj::Any(b)) => Rc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl fmt::Debug for Obj {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.repr())
    }
}

impl Obj {
    /// Python's `repr` of the object, as far as the emulator shows it.
    pub fn repr(&self) -> String {
        match self {
            Obj::WizardForm => "WizardForm".into(),
            Obj::MainForm => "MainForm".into(),
            Obj::TextBox(b) => format!("TextBox({b:?})"),
            Obj::Page(id) => format!("WizardPage({id})"),
            Obj::Choice(c) => format!("{c:?}"),
            Obj::Ole(name) => format!("OleObject({})", crate::value::str_repr(name)),
            Obj::Any(_) => "<object>".into(),
        }
    }

    /// The object as a Dispatch Variant holds it.
    pub fn to_object(&self) -> variants::Object {
        match self {
            Obj::Any(a) => a.clone(),
            other => Rc::new(other.clone()),
        }
    }

    /// The object that a Dispatch Variant holds.
    pub fn of_object(object: &variants::Object) -> Obj {
        match object.downcast_ref::<Obj>() {
            Some(obj) => obj.clone(),
            None => Obj::Any(object.clone()),
        }
    }
}

/// A value that a variable holds or that an emulated function returns; see the module docs.
#[derive(Clone, Debug)]
pub enum Val {
    Nil,
    Bool(bool),
    Int(i128),
    Set(BigInt),
    Real(Real),
    Currency(Fraction),
    Str(String),
    Variant(Variant),
    Obj(Obj),
    Func(FunctionRef),
    Type(TypeRef),
    List(Vec<Val>),
}

impl PartialEq for Val {
    /// Python's `==` between two values of the same kind (`is` for functions and types).
    fn eq(&self, other: &Val) -> bool {
        match (self, other) {
            (Val::Nil, Val::Nil) => true,
            (Val::Bool(a), Val::Bool(b)) => a == b,
            (Val::Int(a), Val::Int(b)) => a == b,
            (Val::Bool(a), Val::Int(b)) | (Val::Int(b), Val::Bool(a)) => *a as i128 == *b,
            (Val::Set(a), Val::Set(b)) => a == b,
            (Val::Real(a), Val::Real(b)) => a == b,
            (Val::Currency(a), Val::Currency(b)) => a == b,
            (Val::Str(a), Val::Str(b)) => a == b,
            (Val::Variant(a), Val::Variant(b)) => a == b,
            (Val::Obj(a), Val::Obj(b)) => a == b,
            (Val::Func(a), Val::Func(b)) => Rc::ptr_eq(a, b),
            (Val::Type(a), Val::Type(b)) => Rc::ptr_eq(a, b),
            (Val::List(a), Val::List(b)) => a == b,
            _ => false,
        }
    }
}

impl Val {
    pub fn str(s: impl Into<String>) -> Val {
        Val::Str(s.into())
    }

    pub fn as_int(&self) -> Option<i128> {
        match self {
            Val::Int(i) => Some(*i),
            Val::Bool(b) => Some(*b as i128),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Val::Str(s) => Some(s),
            _ => None,
        }
    }

    /// Python's truth value.
    pub fn truthy(&self) -> bool {
        match self {
            Val::Nil => false,
            Val::Bool(b) => *b,
            Val::Int(i) => *i != 0,
            Val::Set(s) => !s.is_zero(),
            Val::Real(r) => !r.is_zero(),
            Val::Currency(c) => !c.is_zero(),
            Val::Str(s) => !s.is_empty(),
            Val::List(l) => !l.is_empty(),
            _ => true,
        }
    }

    /// Python's `repr` of the value.
    pub fn repr(&self) -> String {
        match self {
            Val::Nil => "None".into(),
            Val::Bool(b) => if *b { "True" } else { "False" }.into(),
            Val::Int(i) => i.to_string(),
            Val::Set(s) => s.to_string(),
            Val::Real(r) => r.repr(),
            Val::Currency(c) => format!("Fraction({}, {})", c.numerator(), c.denominator()),
            Val::Str(s) => crate::inno::ifps::text::repr_str(s),
            Val::Variant(v) => v.repr(),
            Val::Obj(o) => o.repr(),
            Val::Func(f) => f.borrow().repr(),
            Val::Type(t) => t.borrow().to_string(),
            Val::List(l) => format!("[{}]", l.iter().map(|v| v.repr()).collect::<Vec<_>>().join(", ")),
        }
    }
}

/// The first character of a string as its code point (`ord`), 0 for an empty string.
pub fn ord(s: &str) -> u32 {
    s.chars().next().map(|c| c as u32).unwrap_or(0)
}

/// `chr`: a lone surrogate, which a Rust string cannot hold, becomes U+FFFD.
pub fn chr(code: i128) -> String {
    let c = u32::try_from(code).ok().and_then(char::from_u32).unwrap_or('\u{FFFD}');
    c.to_string()
}

pub fn type_mismatch() -> InnoError {
    InnoError::type_mismatch()
}

fn ifps(e: IFPSException) -> InnoError {
    InnoError::Ifps(e)
}

/// `delphi_error`: the error of the script that Pascal Script makes of an exception of Delphi.
pub fn delphi_error(error: &DelphiError) -> IFPSException {
    let kind = match error {
        DelphiError::EZeroDivide | DelphiError::EDivByZero => PSError::DivideByZero,
        e if e.is_math_error() => PSError::MathError,
        _ => PSError::Exception,
    };
    IFPSException::new(Some(error.message()), kind, None, false)
}

/// `_delphi`: an exception of Delphi becomes the error of the script; `Undefined` stays.
pub fn delphi<T>(result: Result<T, DelphiError>) -> InnoResult<T> {
    result.map_err(|e| if e.is_delphi_exception() { ifps(delphi_error(&e)) } else { InnoError::Delphi(e) })
}

pub fn signed32(value: i128) -> i128 {
    ((value + 0x8000_0000) & 0xFFFF_FFFF) - 0x8000_0000
}

pub fn signed(value: i128, bits: u32) -> i128 {
    let mask = if bits >= 128 { -1 } else { (1i128 << bits) - 1 };
    let v = value & mask;
    if (v >> (bits - 1)) & 1 != 0 {
        v - (1i128 << bits)
    } else {
        v
    }
}

fn float_format(code: TC) -> Option<Format> {
    match code {
        TC::Single => Some(Format::Single),
        TC::Double => Some(Format::Double),
        TC::Extended => Some(Format::Extended),
        _ => None,
    }
}

fn is_string(code: TC) -> bool {
    matches!(code, TC::AnsiString | TC::PChar | TC::WideString | TC::UnicodeString)
}

fn is_text(code: TC) -> bool {
    is_string(code) || code.character()
}

fn is_tset(t: &IFPSType) -> bool {
    matches!(t.kind, TypeKind::TSet { .. })
}

fn in_range(code: TC, value: i128) -> i128 {
    let (start, stop) = code.integer_range().expect("integer type");
    start + (value - start).rem_euclid(stop - start)
}

fn int(v: &Val) -> InnoResult<i128> {
    v.as_int().ok_or_else(|| InnoError::type_error(format!("expected an integer, got {}", v.repr())))
}

fn text(v: &Val) -> InnoResult<&str> {
    v.as_str().ok_or_else(|| InnoError::type_error(format!("expected a string, got {}", v.repr())))
}

fn real(v: &Val) -> InnoResult<Real> {
    match v {
        Val::Real(r) => Ok(r.clone()),
        _ => Err(InnoError::type_error(format!("expected a float, got {}", v.repr()))),
    }
}

fn currency(v: &Val) -> InnoResult<Fraction> {
    match v {
        Val::Currency(c) => Ok(c.clone()),
        _ => Err(InnoError::type_error(format!("expected a Currency, got {}", v.repr()))),
    }
}

fn variant(v: &Val) -> InnoResult<&Variant> {
    match v {
        Val::Variant(x) => Ok(x),
        _ => Err(InnoError::type_error(format!("expected a Variant, got {}", v.repr()))),
    }
}

fn set(v: &Val) -> InnoResult<BigInt> {
    match v {
        Val::Set(s) => Ok(s.clone()),
        Val::Int(i) => Ok(BigInt::from(*i)),
        _ => Err(InnoError::type_error(format!("expected a set, got {}", v.repr()))),
    }
}

/// `x87.real(int)`.
pub fn real_of_int(value: i128) -> Real {
    x87::real(BigInt::from(value), 0)
}

fn mismatch_text(t: &IFPSType, value: &Val) -> InnoError {
    InnoError::type_error(format!("Assigning value {} to variable of type {}.", value.repr(), t))
}

/// The Variant that holds a value of Python code (`variants.from_python`).
pub fn from_python(value: &Val) -> Variant {
    match value {
        Val::Variant(v) => v.clone(),
        Val::Nil => variants::EMPTY,
        Val::Bool(b) => variants::from_bool(*b),
        Val::Int(i) => variants::from_int(*i),
        Val::Set(s) => variants::from_bigint(s),
        Val::Real(r) => variants::from_real(r),
        Val::Currency(c) => variants::from_currency(c.clone()),
        Val::Str(s) => variants::from_str(s.clone()),
        Val::List(l) => variants::from_list(l.iter().map(from_python).collect()),
        Val::Obj(o) => variants::from_object(o.to_object()),
        Val::Func(f) => variants::from_object(Rc::new(f.clone())),
        Val::Type(t) => variants::from_object(Rc::new(t.clone())),
    }
}

/// `representation`: the value that a variable of the given primitive type holds for a value of
/// Python code.
pub fn representation(t: &IFPSType, value: &Val) -> InnoResult<Val> {
    let code = t.code;
    if let Some((start, stop)) = code.integer_range() {
        let v = match value {
            Val::Int(i) => *i,
            Val::Bool(b) => *b as i128,
            Val::Str(s) if s.chars().count() == 1 => ord(s) as i128,
            Val::Real(Real::Float(f)) if f.is_finite() => f.trunc() as i128,
            _ => return Err(mismatch_text(t, value)),
        };
        return Ok(Val::Int(start + (v - start).rem_euclid(stop - start)));
    }
    if is_text(code) {
        let s = match value {
            Val::Str(s) => s.clone(),
            Val::Int(i) => chr(*i),
            _ => return Err(mismatch_text(t, value)),
        };
        if code.character() && s.chars().count() != 1 {
            return Ok(Val::Str(s.chars().next().map(String::from).unwrap_or_else(|| "\0".into())));
        }
        return Ok(Val::Str(s));
    }
    if code == TC::Variant {
        return Ok(Val::Variant(from_python(value)));
    }
    if let Some(fmt) = float_format(code) {
        let r = match value {
            Val::Int(i) => real_of_int(*i),
            Val::Real(r) => r.clone(),
            _ => return Err(mismatch_text(t, value)),
        };
        return Ok(Val::Real(delphi(x87::nearest().store(&r, fmt))?));
    }
    if code == TC::Currency {
        let f = match value {
            Val::Int(i) => Fraction::from_int(*i),
            Val::Currency(c) => c.clone(),
            _ => return Err(mismatch_text(t, value)),
        };
        let scaled = (&f * &Fraction::from_int(10000)).round();
        return Ok(Val::Currency(Fraction::new(scaled, 10000)));
    }
    if code == TC::Set {
        return match value {
            Val::Int(i) => Ok(Val::Set(BigInt::from(*i))),
            Val::Set(_) => Ok(value.clone()),
            _ => Err(mismatch_text(t, value)),
        };
    }
    if matches!(code, TC::Enum) {
        if let Val::Bool(b) = value {
            return Ok(Val::Int(*b as i128));
        }
    }
    Ok(value.clone())
}

/// `default`: the value of a new variable of a type that holds no other variables.
pub fn default(t: &IFPSType) -> InnoResult<Val> {
    let code = t.code;
    if code.integer() || code == TC::Enum || code == TC::ReturnAddress {
        return Ok(Val::Int(0));
    }
    if code == TC::Set {
        return Ok(Val::Set(BigInt::zero()));
    }
    if float_format(code).is_some() {
        return Ok(Val::Real(Real::Float(0.0)));
    }
    if code == TC::Currency {
        return Ok(Val::Currency(Fraction::zero()));
    }
    if code.character() {
        return Ok(Val::Str("\0".into()));
    }
    if is_string(code) {
        return Ok(Val::Str(String::new()));
    }
    if code == TC::Variant {
        return Ok(Val::Variant(variants::EMPTY));
    }
    if matches!(code, TC::Class | TC::Interface | TC::ProcPtr | TC::ResourcePointer | TC::Type) {
        return Ok(Val::Nil);
    }
    Err(InnoError::type_error(format!("The type {t} has no default value.")))
}

/// `read_cardinal` (`PSGetUInt`).
pub fn read_cardinal(t: &IFPSType, value: &Val, runtime: &Runtime) -> InnoResult<i128> {
    let code = t.code;
    if code.integer() {
        return Ok(int(value)? & 0xFFFF_FFFF);
    }
    if code.character() {
        return Ok(ord(text(value)?) as i128);
    }
    if code == TC::Variant {
        let v = variant(value)?;
        if v.vtype == VarType::String.code() || v.vtype == VarType::OleStr.code() {
            if let VariantValue::Str(s) = &v.value {
                if s.chars().count() != 1 {
                    return Err(type_mismatch());
                }
                return Ok(ord(s) as i128);
            }
        }
        return Ok(delphi(variants::to_cardinal(v, runtime))? as i128);
    }
    Err(type_mismatch())
}

/// `read_integer` (`PSGetInt`).
pub fn read_integer(t: &IFPSType, value: &Val, runtime: &Runtime) -> InnoResult<i128> {
    let code = t.code;
    if code.integer() {
        return Ok(signed32(int(value)?));
    }
    if code.character() {
        return Ok(ord(text(value)?) as i128);
    }
    if code == TC::Variant {
        return delphi(variants::to_integer(variant(value)?, runtime));
    }
    Err(type_mismatch())
}

/// `read_int64` (`PSGetInt64`).
pub fn read_int64(t: &IFPSType, value: &Val, runtime: &Runtime) -> InnoResult<i128> {
    let code = t.code;
    if code.integer() {
        let v = int(value)?;
        return Ok(if code == TC::U64 { signed(v, 64) } else { v });
    }
    if code.character() {
        return Ok(ord(text(value)?) as i128);
    }
    if code == TC::Variant {
        return delphi(variants::to_int64(variant(value)?, runtime));
    }
    Err(type_mismatch())
}

/// `read_uint64` (`PSGetUInt64` of Inno Setup 7).
pub fn read_uint64(t: &IFPSType, value: &Val, runtime: &Runtime) -> InnoResult<i128> {
    let code = t.code;
    if code.integer() {
        return Ok(int(value)? & 0xFFFF_FFFF_FFFF_FFFF);
    }
    if code.character() {
        return Ok(ord(text(value)?) as i128);
    }
    if code == TC::Variant {
        return Ok(delphi(variants::to_uint64(variant(value)?, runtime))? as i128);
    }
    Err(type_mismatch())
}

/// `read_real` (`PSGetReal`).
pub fn read_real(t: &IFPSType, value: &Val, runtime: &Runtime) -> InnoResult<Real> {
    let code = t.code;
    if code.integer() {
        return Ok(runtime.fpu.load(BigInt::from(int(value)?)));
    }
    if float_format(code).is_some() {
        return real(value);
    }
    if code == TC::Currency {
        return delphi(runtime.currency_to_real(&currency(value)?));
    }
    if code == TC::Variant {
        return delphi(variants::to_real(variant(value)?, runtime));
    }
    Err(type_mismatch())
}

/// `read_currency` (`PSGetCurrency`).
pub fn read_currency(t: &IFPSType, value: &Val, runtime: &Runtime) -> InnoResult<Fraction> {
    let code = t.code;
    if code.integer() {
        return delphi(runtime.currency_of_integer(&BigInt::from(int(value)?)));
    }
    if float_format(code).is_some() {
        return delphi(runtime.currency(&real(value)?));
    }
    if code == TC::Currency {
        return currency(value);
    }
    if code == TC::Variant {
        return delphi(variants::to_currency(variant(value)?, runtime));
    }
    Err(type_mismatch())
}

/// `read_string`: a value read as a string of the given type.
pub fn read_string(t: &IFPSType, value: &Val, runtime: &Runtime, target: TC) -> InnoResult<String> {
    let code = t.code;
    if code == TC::U08 {
        return Ok(chr(int(value)?));
    }
    if code == TC::U16 && target != TC::AnsiString {
        return Ok(chr(int(value)?));
    }
    if code.character() || is_string(code) {
        return Ok(text(value)?.to_string());
    }
    if code == TC::Variant {
        let name = if target == TC::AnsiString { "String" } else { "OleStr" };
        return delphi(variants::to_string(variant(value)?, runtime, name));
    }
    Err(type_mismatch())
}

fn variant_type_of(code: TC) -> Option<VarType> {
    Some(match code {
        TC::S08 => VarType::ShortInt,
        TC::U16 => VarType::Word,
        TC::S16 => VarType::SmallInt,
        TC::U32 => VarType::LongWord,
        TC::S32 => VarType::Integer,
        TC::S64 => VarType::Int64,
        TC::U64 => VarType::UInt64,
        TC::Single | TC::Double | TC::Extended => VarType::Double,
        TC::Currency => VarType::Currency,
        TC::AnsiString | TC::PChar | TC::Char => VarType::String,
        TC::WideString | TC::WideChar => VarType::OleStr,
        TC::UnicodeString => VarType::UString,
        _ => return None,
    })
}

fn value_of(v: &Val) -> VariantValue {
    match v {
        Val::Int(i) => VariantValue::Int(*i),
        Val::Bool(b) => VariantValue::Bool(*b),
        Val::Real(Real::Float(f)) => VariantValue::Float(*f),
        Val::Real(r) => VariantValue::Float(x87::nearest().store(r, Format::Double).ok().and_then(|r| r.as_float()).unwrap_or(f64::NAN)),
        Val::Currency(c) => VariantValue::Currency(c.clone()),
        Val::Str(s) => VariantValue::Str(s.clone()),
        Val::Nil => VariantValue::None,
        Val::Obj(o) => VariantValue::Object(o.to_object()),
        other => VariantValue::Object(Rc::new(other.clone())),
    }
}

/// `to_variant` (`IntPIFVariantToVariant`). The elements of an array value are given with it.
pub fn to_variant(t: &IFPSType, value: &Val, machine: &Machine) -> InnoResult<Variant> {
    let runtime = &machine.runtime;
    let code = t.code;
    if code == TC::Variant {
        return Ok(variant(value)?.clone());
    }
    if code == TC::U08 {
        let v = int(value)?;
        if t.boolean() {
            return Ok(Variant::new(VarType::Boolean, VariantValue::Bool(v != 0)));
        }
        return Ok(Variant::new(VarType::Byte, VariantValue::Int(v)));
    }
    if let Some(vtype) = variant_type_of(code) {
        if code == TC::Extended {
            let d = delphi(runtime.fpu.store(&real(value)?, Format::Double))?;
            return Ok(Variant::new(vtype, value_of(&Val::Real(d))));
        }
        return Ok(Variant::new(vtype, value_of(value)));
    }
    match &t.kind {
        TypeKind::TStaticArray { .. } if machine.dialect == Dialect::Inno6 => {
            return Err(ifps(IFPSException::msg("Invalid array")));
        }
        TypeKind::TArray { type_: element } | TypeKind::TStaticArray { type_: element, .. } => {
            let Val::List(items) = value else {
                return Err(InnoError::type_error("expected a list"));
            };
            let element = element.borrow();
            let items = items.iter().map(|v| to_variant(&element, v, machine)).collect::<InnoResult<Vec<_>>>()?;
            return Ok(Variant::new(VarType::Array.code() | VarType::Variant.code(), VariantValue::Array(items)));
        }
        _ => {}
    }
    if code == TC::Interface {
        return Ok(Variant::new(VarType::Dispatch, value_of(value)));
    }
    Err(type_mismatch())
}

/// `store` (`SetVariantValue` for a primitive destination).
pub fn store(target: &IFPSType, source: &IFPSType, value: &Val, machine: &Machine) -> InnoResult<Val> {
    let runtime = &machine.runtime;
    let code = target.code;
    let sc = source.code;
    Ok(match code {
        TC::U08 => Val::Int(read_cardinal(source, value, runtime)? & 0xFF),
        TC::S08 => Val::Int(signed(read_integer(source, value, runtime)?, 8)),
        TC::U16 => Val::Int(read_cardinal(source, value, runtime)? & 0xFFFF),
        TC::S16 => Val::Int(signed(read_integer(source, value, runtime)?, 16)),
        TC::U32 => {
            if sc.integer() {
                Val::Int(int(value)? & 0xFFFF_FFFF)
            } else if sc.character() {
                Val::Int(ord(text(value)?) as i128)
            } else if sc == TC::Variant {
                Val::Int(delphi(variants::to_cardinal(variant(value)?, runtime))? as i128)
            } else {
                return Err(type_mismatch());
            }
        }
        TC::S32 => {
            if sc.integer() {
                Val::Int(signed32(int(value)?))
            } else if sc.character() {
                Val::Int(ord(text(value)?) as i128)
            } else if sc == TC::Variant {
                Val::Int(delphi(variants::to_integer(variant(value)?, runtime))?)
            } else if sc == TC::Class {
                value.clone()
            } else {
                return Err(type_mismatch());
            }
        }
        TC::S64 => Val::Int(read_int64(source, value, runtime)?),
        TC::U64 => Val::Int(read_uint64(source, value, runtime)?),
        TC::Single | TC::Double | TC::Extended => {
            let fmt = float_format(code).unwrap();
            let r = if sc.integer() {
                real_of_int(int(value)?)
            } else if float_format(sc).is_some() || sc == TC::Currency || sc == TC::Variant {
                read_real(source, value, runtime)?
            } else {
                return Err(type_mismatch());
            };
            Val::Real(delphi(runtime.fpu.store(&r, fmt))?)
        }
        TC::Currency => Val::Currency(read_currency(source, value, runtime)?),
        TC::AnsiString | TC::PChar => Val::Str(read_string(source, value, runtime, TC::AnsiString)?),
        TC::WideString => Val::Str(read_string(source, value, runtime, TC::WideString)?),
        TC::UnicodeString => Val::Str(read_string(source, value, runtime, TC::UnicodeString)?),
        TC::Char => Val::Str(chr(read_cardinal(source, value, runtime)? & 0xFF)),
        TC::WideChar => Val::Str(chr(read_cardinal(source, value, runtime)? & 0xFFFF)),
        TC::Variant => {
            if sc == TC::Interface {
                Val::Variant(Variant::new(VarType::Dispatch, value_of(value)))
            } else {
                Val::Variant(to_variant(source, value, machine)?)
            }
        }
        TC::Interface => {
            if sc == TC::Variant {
                match delphi(variants::to_dispatch(variant(value)?, runtime))? {
                    None | Some(VariantValue::None) => Val::Nil,
                    Some(VariantValue::Object(o)) => object_value(&o),
                    Some(_) => Val::Nil,
                }
            } else if sc == TC::Interface || sc == TC::Class {
                value.clone()
            } else {
                return Err(type_mismatch());
            }
        }
        TC::Set => {
            if !type_eq(target, source) {
                return Err(type_mismatch());
            }
            value.clone()
        }
        TC::Class | TC::ProcPtr => value.clone(),
        _ => return Err(type_mismatch()),
    })
}

/// The value of an object that a Dispatch Variant holds.
pub fn object_value(o: &variants::Object) -> Val {
    if let Some(v) = o.downcast_ref::<Val>() {
        return v.clone();
    }
    if let Some(f) = o.downcast_ref::<FunctionRef>() {
        return Val::Func(f.clone());
    }
    Val::Obj(Obj::of_object(o))
}

/// Dataclass equality of two types: the same code, symbol and fields (attributes are not
/// compared).
pub fn type_eq(a: &IFPSType, b: &IFPSType) -> bool {
    if std::ptr::eq(a, b) {
        return true;
    }
    if a.code != b.code || a.symbol != b.symbol {
        return false;
    }
    let refeq = |x: &TypeRef, y: &TypeRef| Rc::ptr_eq(x, y) || type_eq(&x.borrow(), &y.borrow());
    match (&a.kind, &b.kind) {
        (TypeKind::TPrimitive, TypeKind::TPrimitive) => true,
        (TypeKind::TProcPtr { void: v1, args: a1 }, TypeKind::TProcPtr { void: v2, args: a2 }) => {
            v1 == v2
                && a1.len() == a2.len()
                && a1.iter().zip(a2).all(|(p, q)| {
                    p.const_ == q.const_
                        && p.name == q.name
                        && match (&p.type_, &q.type_) {
                            (None, None) => true,
                            (Some(x), Some(y)) => refeq(x, y),
                            _ => false,
                        }
                })
        }
        (TypeKind::TInterface { uuid: u1 }, TypeKind::TInterface { uuid: u2 }) => u1 == u2,
        (TypeKind::TClass { name: n1 }, TypeKind::TClass { name: n2 }) => n1 == n2,
        (TypeKind::TSet { size: s1 }, TypeKind::TSet { size: s2 }) => s1 == s2,
        (TypeKind::TArray { type_: t1 }, TypeKind::TArray { type_: t2 }) => refeq(t1, t2),
        (
            TypeKind::TStaticArray { type_: t1, size: s1, offset: o1 },
            TypeKind::TStaticArray { type_: t2, size: s2, offset: o2 },
        ) => s1 == s2 && o1 == o2 && refeq(t1, t2),
        (TypeKind::TRecord { members: m1 }, TypeKind::TRecord { members: m2 }) => {
            m1.len() == m2.len() && m1.iter().zip(m2).all(|(x, y)| refeq(x, y))
        }
        _ => false,
    }
}

fn is_container_code(code: TC) -> bool {
    matches!(code, TC::Record | TC::Set | TC::StaticArray | TC::Array)
}

/// `assignable`: whether a value of the source type is assigned to a container of the target type.
pub fn assignable(target: &IFPSType, source: &IFPSType, machine: &Machine) -> bool {
    if let (TypeKind::TArray { type_: te }, TypeKind::TArray { type_: se }) = (&target.kind, &source.kind) {
        if target.code == TC::Array && source.code == TC::Array {
            if Rc::ptr_eq(te, se) {
                return true;
            }
            if machine.dialect == Dialect::Inno6 {
                return false;
            }
            let code = te.borrow().code;
            return code == se.borrow().code && !is_container_code(code);
        }
    }
    true
}

/// `ordinal`: an integer as its value and a character as its code point.
pub fn ordinal(code: TC, value: &Val) -> InnoResult<i128> {
    if code.integer() {
        return int(value);
    }
    if code.character() {
        return Ok(ord(text(value)?) as i128);
    }
    Err(type_mismatch())
}

fn width(code: TC) -> usize {
    code.width()
}

fn integer_arithmetic(aop: AOp, target: TC, a: i128, source: TC, b: i128, runtime: &Runtime) -> InnoResult<i128> {
    match aop {
        AOp::Add => return Ok(a.wrapping_add(b)),
        AOp::Sub => return Ok(a.wrapping_sub(b)),
        AOp::Mul => return Ok(a.wrapping_mul(b)),
        AOp::And => return Ok(a & b),
        AOp::BOr => return Ok(a | b),
        AOp::Xor => return Ok(a ^ b),
        _ => {}
    }
    let wide = width(target) > 4;
    if aop == AOp::Shl {
        return Ok(a.wrapping_shl((b & if wide { 63 } else { 31 }) as u32));
    }
    if aop == AOp::Shr {
        if wide {
            return Ok((a & 0xFFFF_FFFF_FFFF_FFFF) >> (b & 63));
        }
        return Ok((a & 0xFFFF_FFFF) >> (b & 31));
    }
    if aop != AOp::Div && aop != AOp::Mod {
        return Err(type_mismatch());
    }
    let (mut a, mut b) = (a, b);
    if target == TC::S64 {
        let (q, r) = delphi(runtime.int64_division(a, signed(b, 64)))?;
        return Ok(if aop == AOp::Div { q } else { r });
    }
    if target == TC::U64 {
        b &= 0xFFFF_FFFF_FFFF_FFFF;
    } else if !wide && (width(target) < 4 || width(source) <= 4) {
        if target.signed() {
            b = signed32(b);
            if a == -0x8000_0000 && b == -1 {
                return Err(ifps(delphi_error(&DelphiError::EIntOverflow)));
            }
        } else {
            b &= 0xFFFF_FFFF;
        }
    } else if source == TC::U64 {
        a &= 0xFFFF_FFFF_FFFF_FFFF;
    }
    let (q, r) = delphi(truncated_division(a, b))?;
    Ok(if aop == AOp::Div { q } else { r })
}

fn variant_operator(aop: AOp, left: &Variant) -> InnoResult<Operator> {
    Ok(match aop {
        AOp::Div => {
            if variants::is_float(left) {
                Operator::Divide
            } else {
                Operator::IntDivide
            }
        }
        AOp::Add => Operator::Add,
        AOp::Sub => Operator::Subtract,
        AOp::Mul => Operator::Multiply,
        AOp::Mod => Operator::Modulus,
        AOp::Shl => Operator::ShiftLeft,
        AOp::Shr => Operator::ShiftRight,
        AOp::And => Operator::And,
        AOp::BOr => Operator::Or,
        AOp::Xor => Operator::Xor,
        AOp::As => return Err(InnoError::other("KeyError", "<AOp.As: 10>")),
    })
}

fn operate(aop: AOp, left: &Variant, right: &Variant, runtime: &Runtime, divide: bool) -> InnoResult<Variant> {
    let op = if divide && aop == AOp::Div { Operator::Divide } else { variant_operator(aop, left)? };
    delphi(variants::operate(op, left, right, runtime))
}

fn operation(aop: AOp) -> Operation {
    match aop {
        AOp::Add => Operation::Add,
        AOp::Sub => Operation::Subtract,
        AOp::Mul => Operation::Multiply,
        _ => Operation::Divide,
    }
}

/// `calculate` (`DoCalc`): the value that a variable of the target type holds after computing
/// with the source operand.
pub fn calculate(aop: AOp, target: &IFPSType, a: &Val, source: &IFPSType, b: &Val, machine: &Machine) -> InnoResult<Val> {
    let runtime = &machine.runtime;
    let code = target.code;
    let mut sc = source.code;
    if aop == AOp::As {
        if machine.dialect == Dialect::Inno6 {
            return Err(ifps(IFPSException::of_kind(PSError::InvalidOpcodeParameter)));
        }
        return Ok(a.clone());
    }
    let basic = matches!(aop, AOp::Add | AOp::Sub | AOp::Mul | AOp::Div);
    if code.integer() {
        let av = int(a)?;
        let mut bv = b.clone();
        if sc == TC::Variant {
            if matches!(code, TC::U32 | TC::S32) && matches!(aop, AOp::Add | AOp::Sub | AOp::Mul | AOp::Div | AOp::Mod) {
                let long = code == TC::U32 && aop != AOp::Mod;
                let left = if long {
                    Variant::new(VarType::LongWord, VariantValue::Int(av))
                } else {
                    Variant::new(VarType::Integer, VariantValue::Int(signed32(av)))
                };
                let result = operate(aop, &left, variant(b)?, runtime, false)?;
                if code == TC::U32 {
                    return Ok(Val::Int(delphi(variants::to_cardinal(&result, runtime))? as i128));
                }
                return Ok(Val::Int(delphi(variants::to_integer(&result, runtime))?));
            }
            if code == TC::S64 {
                bv = Val::Int(read_int64(source, b, runtime)?);
                sc = TC::S64;
            } else if code == TC::U64 {
                bv = Val::Int(read_uint64(source, b, runtime)?);
                sc = TC::U64;
            } else if code.signed() {
                bv = Val::Int(read_integer(source, b, runtime)?);
                sc = TC::S32;
            } else {
                bv = Val::Int(read_cardinal(source, b, runtime)?);
                sc = TC::U32;
            }
        }
        let o = ordinal(sc, &bv)?;
        return Ok(Val::Int(in_range(code, integer_arithmetic(aop, code, av, sc, o, runtime)?)));
    }
    if code == TC::Set {
        if !is_tset(source) || !matches!(aop, AOp::Add | AOp::Sub | AOp::Mul) {
            return Err(type_mismatch());
        }
        let (x, y) = (set(a)?, set(b)?);
        return Ok(Val::Set(match aop {
            AOp::Add => x | y,
            AOp::Sub => x & !y,
            _ => x & y,
        }));
    }
    if let Some(fmt) = float_format(code) {
        if !basic {
            return Err(type_mismatch());
        }
        let av = real(a)?;
        if sc == TC::Variant {
            let double = if code != TC::Extended { av } else { delphi(runtime.fpu.store(&av, Format::Double))? };
            let left = Variant::new(VarType::Double, value_of(&Val::Real(double)));
            let result = operate(aop, &left, variant(b)?, runtime, true)?;
            let r = delphi(variants::to_real(&result, runtime))?;
            return Ok(Val::Real(delphi(runtime.fpu.store(&r, fmt))?));
        }
        if !(sc.integer() || float_format(sc).is_some() || sc == TC::Currency) {
            return Err(type_mismatch());
        }
        if sc == TC::Currency && aop == AOp::Div {
            return Ok(Val::Real(delphi(runtime.real_divided_by_currency(&av, &currency(b)?, fmt))?));
        }
        let other = read_real(source, b, runtime)?;
        return Ok(Val::Real(delphi(runtime.real_arithmetic(operation(aop), &av, &other, fmt))?));
    }
    if code == TC::Currency {
        if !basic {
            return Err(type_mismatch());
        }
        let av = currency(a)?;
        if sc == TC::Variant {
            let left = Variant::new(VarType::Currency, VariantValue::Currency(av));
            let result = operate(aop, &left, variant(b)?, runtime, true)?;
            return Ok(Val::Currency(delphi(variants::to_currency(&result, runtime))?));
        }
        if !(sc.integer() || float_format(sc).is_some() || sc == TC::Currency) {
            return Err(type_mismatch());
        }
        if machine.dialect == Dialect::Inno6 && (sc == TC::U32 || sc == TC::S64) {
            return Ok(Val::Currency(delphi(currency_read_as_double(runtime, aop, &av, int(b)?))?));
        }
        let operand = match b {
            Val::Currency(c) => CurrencyOperand::Currency(c.clone()),
            Val::Int(i) => CurrencyOperand::Integer(BigInt::from(*i)),
            Val::Real(r) => CurrencyOperand::Real(r.clone()),
            _ => return Err(InnoError::type_error("unsupported Currency operand")),
        };
        return Ok(Val::Currency(delphi(runtime.currency_arithmetic(operation(aop), &av, &operand))?));
    }
    if is_string(code) {
        if aop != AOp::Add {
            return Err(type_mismatch());
        }
        let target_code = if code == TC::PChar { TC::AnsiString } else { code };
        let mut s = text(a)?.to_string();
        s.push_str(&read_string(source, b, runtime, target_code)?);
        return Ok(Val::Str(s));
    }
    if code == TC::Char || code == TC::WideChar {
        if aop != AOp::Add {
            return Err(type_mismatch());
        }
        let mask = if code == TC::Char { 0xFF } else { 0xFFFF };
        return Ok(Val::Str(chr((ord(text(a)?) as i128 + read_cardinal(source, b, runtime)?) & mask)));
    }
    if code == TC::Variant {
        let right = to_variant(source, b, machine)?;
        return Ok(Val::Variant(operate(aop, variant(a)?, &right, runtime, false)?));
    }
    Err(type_mismatch())
}

/// Before Inno Setup 7, a Currency computes with a Cardinal or an Int64 from its eight bytes read
/// as a Double.
fn currency_read_as_double(runtime: &Runtime, aop: AOp, a: &Fraction, b: i128) -> Result<Fraction, DelphiError> {
    let u = units(a);
    let bits = signed(u.to_i128().unwrap_or(0), 64) as i64;
    let double = f64::from_bits(bits as u64);
    let r = runtime.real_arithmetic(operation(aop), &Real::Float(double), &runtime.fpu.load(BigInt::from(b)), Format::Extended)?;
    runtime.currency(&r)
}

/// An operand of a comparison as Python compares it: an integer or a string.
#[derive(PartialEq, PartialOrd)]
enum Comparand {
    Int(i128),
    Str(String),
}

fn integer_comparands(left: TC, a: i128, right: TC, b: &Val) -> InnoResult<(Comparand, Comparand)> {
    use Comparand::Int as I;
    if left == TC::S32 {
        if right == TC::U32 {
            return Ok((I(a), I(signed32(int(b)?))));
        }
        if right.integer() {
            return Ok((I(a), I(int(b)?)));
        }
        if float_format(right).is_some() {
            return Err(InnoError::other("NotComparable", "float"));
        }
        if right.character() {
            return Ok((I(a), I(ord(text(b)?) as i128)));
        }
        return Err(type_mismatch());
    }
    if left == TC::U64 {
        if right.integer() {
            return Ok((I(a), I(int(b)? & 0xFFFF_FFFF_FFFF_FFFF)));
        }
        return Ok((I(a), I(ordinal(right, b)?)));
    }
    if left == TC::S64 && right == TC::U64 {
        return Ok((I(a), I(signed(int(b)?, 64))));
    }
    if left == TC::U08 && matches!(right, TC::AnsiString | TC::PChar) {
        return Ok((Comparand::Str(chr(a)), Comparand::Str(text(b)?.to_string())));
    }
    let b = ordinal(right, b)?;
    if width(left) > 4 {
        return Ok((I(a), I(b)));
    }
    if left.signed() {
        return Ok((I(a), I(signed32(b))));
    }
    Ok((I(a), I(b & 0xFFFF_FFFF)))
}

fn test<T: PartialOrd>(cop: COp, a: &T, b: &T) -> bool {
    match cop {
        COp::GE => a >= b,
        COp::LE => a <= b,
        COp::GT => a > b,
        COp::LT => a < b,
        COp::NE => a != b,
        _ => a == b,
    }
}

fn real_test(cop: COp, a: &Real, b: &Real, runtime: &Runtime) -> InnoResult<bool> {
    match delphi(runtime.fpu.compare(a, b))? {
        None => Ok(cop == COp::NE),
        Some(order) => Ok(test(cop, &order, &0)),
    }
}

/// A Python comparison of an integer with a float (`int < float` is exact in Python).
fn int_float_test(cop: COp, a: i128, b: &Real) -> bool {
    match b {
        Real::Float(f) if f.is_nan() => cop == COp::NE,
        Real::Float(f) if f.is_infinite() => test(cop, &0.0, f),
        _ => {
            let fa = Fraction::from_int(a);
            let fb = x87::exact(b);
            test(cop, &fa, &fb)
        }
    }
}

fn set_contains(members: &BigInt, size: u32, ordinal_value: i128) -> InnoResult<bool> {
    let ordinal_value = ordinal_value & 0xFFFF_FFFF;
    if ordinal_value >= size as i128 {
        return Err(ifps(IFPSException::of_kind(PSError::OutOfRecordRange)));
    }
    Ok(((members >> (ordinal_value as usize)) & BigInt::from(1)) == BigInt::from(1))
}

/// `compare` (`DoBooleanCalc`): compares `a` of type `left` with `b` of type `right`.
pub fn compare(cop: COp, left: &IFPSType, a: &Val, right: &IFPSType, b: &Val, machine: &Machine) -> InnoResult<bool> {
    let runtime = &machine.runtime;
    let lc = left.code;
    let rc = right.code;
    if cop == COp::IN {
        if let TypeKind::TSet { size } = right.kind {
            return set_contains(&set(b)?, size, read_cardinal(left, a, runtime)?);
        }
        return Ok(match b {
            Val::List(items) => items.contains(a),
            Val::Str(s) => match a {
                Val::Str(x) => s.contains(x.as_str()),
                _ => return Err(InnoError::type_error("'in <string>' requires string as left operand")),
            },
            _ => return Err(InnoError::type_error(format!("argument of type '{}' is not iterable", b.repr()))),
        });
    }
    if cop == COp::IS {
        return Ok(match (a, b) {
            (Val::Nil, Val::Nil) => true,
            (Val::Obj(x), Val::Obj(y)) => x == y,
            (Val::Func(x), Val::Func(y)) => Rc::ptr_eq(x, y),
            (Val::Type(x), Val::Type(y)) => Rc::ptr_eq(x, y),
            (Val::Int(x), Val::Int(y)) => x == y && (-5..=256).contains(x),
            _ => false,
        });
    }
    if lc.integer() {
        let av = int(a)?;
        if rc == TC::Variant {
            if lc == TC::S32 {
                let order = delphi(variants::compare(&Variant::new(VarType::Integer, VariantValue::Int(av)), variant(b)?, runtime))?;
                return Ok(test(cop, &order, &0));
            }
            let bv = if lc == TC::S64 {
                read_int64(right, b, runtime)?
            } else if lc == TC::U64 {
                read_uint64(right, b, runtime)?
            } else if lc.signed() {
                read_integer(right, b, runtime)?
            } else {
                read_cardinal(right, b, runtime)?
            };
            return Ok(test(cop, &av, &bv));
        }
        if lc == TC::S32 && (float_format(rc).is_some() || rc == TC::Currency && machine.dialect == Dialect::Inno7) {
            return real_test(cop, &read_real(left, a, runtime)?, &read_real(right, b, runtime)?, runtime);
        }
        if left.code != TC::S32 && float_format(rc).is_some() && (lc == TC::U64 || lc == TC::S64 || width(lc) > 4) {
            // `ordinal` of a float operand is a type mismatch for these
        }
        let (x, y) = match integer_comparands(lc, av, rc, b) {
            Err(InnoError::Other { class, .. }) if class == "NotComparable" => {
                return Ok(int_float_test(cop, av, &real(b)?));
            }
            other => other?,
        };
        return Ok(test(cop, &x, &y));
    }
    if lc == TC::Set {
        if !is_tset(right) || !type_eq(right, left) {
            return Err(type_mismatch());
        }
        let (x, y) = (set(a)?, set(b)?);
        return match cop {
            COp::GE => Ok((&y & !&x).is_zero()),
            COp::LE => Ok((&x & !&y).is_zero()),
            COp::EQ => Ok(x == y),
            COp::NE => Ok(x != y),
            _ => Err(type_mismatch()),
        };
    }
    if float_format(lc).is_some() {
        return real_test(cop, &real(a)?, &read_real(right, b, runtime)?, runtime);
    }
    if lc == TC::Currency {
        return Ok(test(cop, &currency(a)?, &read_currency(right, b, runtime)?));
    }
    if matches!(lc, TC::AnsiString | TC::PChar | TC::Char) {
        return Ok(test(cop, &text(a)?.to_string(), &read_string(right, b, runtime, TC::AnsiString)?));
    }
    if matches!(lc, TC::WideChar | TC::WideString) {
        return Ok(test(cop, &text(a)?.to_string(), &read_string(right, b, runtime, TC::WideString)?));
    }
    if lc == TC::UnicodeString {
        return Ok(test(cop, &text(a)?.to_string(), &read_string(right, b, runtime, TC::UnicodeString)?));
    }
    if lc == TC::Variant {
        let order = delphi(variants::compare(variant(a)?, &to_variant(right, b, machine)?, runtime))?;
        return Ok(test(cop, &order, &0));
    }
    if matches!(lc, TC::Class | TC::Interface | TC::ProcPtr) && matches!(cop, COp::EQ | COp::NE) {
        if rc != lc {
            return Err(type_mismatch());
        }
        let same = if a == b { 0 } else { 1 };
        return Ok(test(cop, &same, &0));
    }
    if lc == TC::Record && matches!(cop, COp::EQ | COp::NE) && type_eq(right, left) {
        let same = if a == b { 0 } else { 1 };
        return Ok(test(cop, &same, &0));
    }
    Err(type_mismatch())
}

/// `boolean`: the value that a comparison writes into a destination of the given type.
pub fn boolean(t: &IFPSType, value: bool, machine: &Machine) -> InnoResult<Val> {
    let code = t.code;
    if code.integer() && (width(code) <= 4 || machine.dialect == Dialect::Inno7) {
        return Ok(Val::Int(value as i128));
    }
    if code == TC::Variant {
        return Ok(Val::Variant(Variant::new(VarType::Boolean, VariantValue::Bool(value))));
    }
    Err(type_mismatch())
}

/// `negate` (`DoMinus`).
pub fn negate(t: &IFPSType, value: &Val, runtime: &Runtime) -> InnoResult<Val> {
    let code = t.code;
    if float_format(code).is_some() {
        return Ok(Val::Real(runtime.fpu.negate(&real(value)?)));
    }
    if code.integer() {
        return Ok(Val::Int(in_range(code, int(value)?.wrapping_neg())));
    }
    if code == TC::Currency {
        let u = -units(&currency(value)?);
        let mask = (BigInt::from(1) << 64) - 1;
        let mut w: BigInt = u & mask;
        if w >= BigInt::from(1) << 63 {
            w -= BigInt::from(1) << 64;
        }
        return Ok(Val::Currency(Fraction::new(w, 10000)));
    }
    if code == TC::Variant {
        return variants::negate(variant(value)?, runtime).map(Val::Variant).map_err(|_| type_mismatch());
    }
    Err(type_mismatch())
}

/// `invert` (`DoIntegerNot`).
pub fn invert(t: &IFPSType, value: &Val, runtime: &Runtime) -> InnoResult<Val> {
    let code = t.code;
    if code.integer() {
        return Ok(Val::Int(in_range(code, !int(value)?)));
    }
    if code == TC::Variant {
        return variants::invert(variant(value)?, runtime).map(Val::Variant).map_err(|_| type_mismatch());
    }
    Err(type_mismatch())
}

/// `logical_not` (`DoBooleanNot`).
pub fn logical_not(t: &IFPSType, value: &Val, runtime: &Runtime) -> InnoResult<Val> {
    let code = t.code;
    if code.integer() {
        return Ok(Val::Int((int(value)? == 0) as i128));
    }
    if code == TC::Variant {
        let zero = Variant::new(VarType::Integer, VariantValue::Int(0));
        return match variants::compare(variant(value)?, &zero, runtime) {
            Ok(order) => Ok(Val::Variant(Variant::new(VarType::Boolean, VariantValue::Bool(order == 0)))),
            Err(_) => Err(type_mismatch()),
        };
    }
    Err(type_mismatch())
}

/// `size_of` (`SizeOf`).
pub fn size_of(t: &IFPSType, runtime: &Runtime) -> usize {
    let code = t.code;
    let pointer = runtime.pointer_size();
    match &t.kind {
        TypeKind::TStaticArray { type_, size, .. } => return *size as usize * size_of(&type_.borrow(), runtime),
        TypeKind::TRecord { members } => return members.iter().map(|m| size_of(&m.borrow(), runtime)).sum(),
        TypeKind::TSet { .. } => return t.size_in_bytes(),
        _ => {}
    }
    match code {
        TC::AnsiString | TC::WideString | TC::UnicodeString | TC::PChar | TC::Class | TC::Interface | TC::Array => pointer,
        TC::Variant => runtime.variant_size(),
        TC::Extended => runtime.extended_size(),
        TC::ProcPtr | TC::Pointer => 3 * pointer,
        _ => width(code),
    }
}

/// `step`: the increment or decrement of the counter of a for loop.
pub fn step(t: &IFPSType, value: &Val, up: bool, machine: &Machine) -> InnoResult<Val> {
    let code = t.code;
    if code.integer() {
        let v = int(value)?;
        return Ok(Val::Int(in_range(code, if up { v + 1 } else { v - 1 })));
    }
    if code == TC::Variant && machine.dialect == Dialect::Inno7 {
        let op = if up { Operator::Add } else { Operator::Subtract };
        let one = Variant::new(VarType::Integer, VariantValue::Int(1));
        return Ok(Val::Variant(delphi(variants::operate(op, variant(value)?, &one, &machine.runtime))?));
    }
    Err(type_mismatch())
}

/// `truth`: the condition of a jump; Pascal Script accepts integers up to 32 bits.
pub fn truth(t: &IFPSType, value: &Val) -> InnoResult<bool> {
    if t.code.integer() && width(t.code) <= 4 {
        return Ok(int(value)? != 0);
    }
    Err(ifps(IFPSException::of_kind(PSError::InvalidType)))
}
