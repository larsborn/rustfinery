//! Port of `refinery.lib.inno.ifps`: the file format of compiled RemObjects Pascal Script (IFPS),
//! its types, values, functions and instructions, and the disassembler. The code is based on the
//! logic implemented in IFPSTools (<https://github.com/Wack0/IFPSTools>).
//!
//! Types and functions are shared and mutated while the file is loaded (a type gets its name from
//! the declaration of a function that uses it), so they are held as [`TypeRef`] and
//! [`FunctionRef`] (`Rc<RefCell<..>>`), the Python object identity. After [`IFPSFile::parse`]
//! returns, nothing mutates them except [`Function::get_basic_blocks`], which fills in the stack
//! depth of the instructions.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::rc::Rc;

use indexmap::{IndexMap, IndexSet};
use num_bigint::BigInt;

use crate::error::{Error, Result};
use crate::structures::StructReader;

use super::delphi::fraction::Fraction;
use super::delphi::runtime::Platform;
use super::delphi::{numbers, variants, x87};
use super::symbols::{self, IFPSSignature};
use super::{casefold, CaseInsensitiveDict};

pub mod text;

use text::{py_index, py_int, repr_code_points, repr_str};

/// `_TAB`: the indentation of the disassembly.
pub const TAB: &str = "\x20\x20";

/// `extended`: the exact value of the 10 bytes of an x87 extended-precision float.
pub fn extended(data: &[u8]) -> Result<x87::Real> {
    if data.len() != 10 {
        return Err(Error::Value(String::new()));
    }
    let mut low = [0u8; 8];
    low.copy_from_slice(&data[..8]);
    let mantissa = u64::from_le_bytes(low);
    let high = u16::from_le_bytes([data[8], data[9]]);
    let negative = high >> 15 != 0;
    let exponent = (high & 0x7FFF) as i64;
    if exponent == 0x7FFF {
        if mantissa & 0x7FFF_FFFF_FFFF_FFFF == 0 {
            return Ok(x87::Real::Float(if negative { f64::NEG_INFINITY } else { f64::INFINITY }));
        }
        return Ok(x87::Real::Float(f64::NAN));
    }
    if mantissa == 0 {
        return Ok(x87::Real::Float(if negative { -0.0 } else { 0.0 }));
    }
    let m = BigInt::from(mantissa);
    Ok(x87::real(if negative { -m } else { m }, exponent.max(1) - 16383 - 63))
}

// ------------------------------------------------------------------------------------------------
// Enumerations
// ------------------------------------------------------------------------------------------------

/// An enumeration of all known IFPS opcodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Op {
    Assign = 0x00,
    Calculate = 0x01,
    Push = 0x02,
    PushVar = 0x03,
    Pop = 0x04,
    Call = 0x05,
    Jump = 0x06,
    JumpTrue = 0x07,
    JumpFalse = 0x08,
    Ret = 0x09,
    StackType = 0x0A,
    PushType = 0x0B,
    Compare = 0x0C,
    CallVar = 0x0D,
    SetPtr = 0x0E,
    BooleanNot = 0x0F,
    Neg = 0x10,
    SetFlag = 0x11,
    JumpFlag = 0x12,
    PushEH = 0x13,
    PopEH = 0x14,
    IntegerNot = 0x15,
    SetPtrToCopy = 0x16,
    Inc = 0x17,
    Dec = 0x18,
    JumpPop1 = 0x19,
    JumpPop2 = 0x1A,
    Nop = 0xFF,
    /// `Op._INVALID`.
    Invalid = 0xDD,
}

impl Op {
    /// The members in definition order.
    pub const ALL: [Op; 29] = [
        Op::Assign, Op::Calculate, Op::Push, Op::PushVar, Op::Pop, Op::Call, Op::Jump, Op::JumpTrue,
        Op::JumpFalse, Op::Ret, Op::StackType, Op::PushType, Op::Compare, Op::CallVar, Op::SetPtr,
        Op::BooleanNot, Op::Neg, Op::SetFlag, Op::JumpFlag, Op::PushEH, Op::PopEH, Op::IntegerNot,
        Op::SetPtrToCopy, Op::Inc, Op::Dec, Op::JumpPop1, Op::JumpPop2, Op::Nop, Op::Invalid,
    ];

    /// `Op.FromInt`: unknown codes are `Op::Invalid`.
    pub fn from_int(code: u8) -> Op {
        Op::ALL.iter().copied().find(|op| *op as u8 == code).unwrap_or(Op::Invalid)
    }

    pub fn name(self) -> &'static str {
        match self {
            Op::Assign => "Assign",
            Op::Calculate => "Calculate",
            Op::Push => "Push",
            Op::PushVar => "PushVar",
            Op::Pop => "Pop",
            Op::Call => "Call",
            Op::Jump => "Jump",
            Op::JumpTrue => "JumpTrue",
            Op::JumpFalse => "JumpFalse",
            Op::Ret => "Ret",
            Op::StackType => "StackType",
            Op::PushType => "PushType",
            Op::Compare => "Compare",
            Op::CallVar => "CallVar",
            Op::SetPtr => "SetPtr",
            Op::BooleanNot => "BooleanNot",
            Op::Neg => "Neg",
            Op::SetFlag => "SetFlag",
            Op::JumpFlag => "JumpFlag",
            Op::PushEH => "PushEH",
            Op::PopEH => "PopEH",
            Op::IntegerNot => "IntegerNot",
            Op::SetPtrToCopy => "SetPtrToCopy",
            Op::Inc => "Inc",
            Op::Dec => "Dec",
            Op::JumpPop1 => "JumpPop1",
            Op::JumpPop2 => "JumpPop2",
            Op::Nop => "Nop",
            Op::Invalid => "_INVALID",
        }
    }
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// `_Op_Maxlen`.
const OP_MAXLEN: usize = 12;

/// The versions of Pascal Script whose rules for values differ, named by the Inno Setup that ships
/// them: the same rules from 5.5.3 to 6.7, and new ones from 7.0 on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Dialect {
    Inno6 = 6,
    Inno7 = 7,
}

/// An enumeration of all known IFPS arithmetic opcodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AOp {
    Add = 0,
    Sub = 1,
    Mul = 2,
    Div = 3,
    Mod = 4,
    Shl = 5,
    Shr = 6,
    And = 7,
    BOr = 8,
    Xor = 9,
    As = 10,
}

impl AOp {
    pub fn from_int(code: u8) -> Option<AOp> {
        use AOp::*;
        [Add, Sub, Mul, Div, Mod, Shl, Shr, And, BOr, Xor, As].get(code as usize).copied()
    }
}

impl fmt::Display for AOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if *self == AOp::As {
            return f.write_str("as");
        }
        let glyph = ["+", "-", "*", "/", "%", "<<", ">>", "&", "|", "^"][*self as usize];
        write!(f, "{}=", glyph)
    }
}

/// An enumeration of all known IFPS comparison opcodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum COp {
    GE = 0,
    LE = 1,
    GT = 2,
    LT = 3,
    NE = 4,
    EQ = 5,
    IN = 6,
    IS = 7,
}

impl COp {
    pub fn from_int(code: u8) -> Option<COp> {
        use COp::*;
        [GE, LE, GT, LT, NE, EQ, IN, IS].get(code as usize).copied()
    }
}

impl fmt::Display for COp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str([">=", "<=", ">", "<", "!=", "==", "in", "is"][*self as usize])
    }
}

/// An enumeration of all known IFPS type codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum TC {
    ReturnAddress = 0x00,
    U08 = 0x01,
    S08 = 0x02,
    U16 = 0x03,
    S16 = 0x04,
    U32 = 0x05,
    S32 = 0x06,
    Single = 0x07,
    Double = 0x08,
    Extended = 0x09,
    AnsiString = 0x0A,
    Record = 0x0B,
    Array = 0x0C,
    Pointer = 0x0D,
    PChar = 0x0E,
    ResourcePointer = 0x0F,
    Variant = 0x10,
    S64 = 0x11,
    Char = 0x12,
    WideString = 0x13,
    WideChar = 0x14,
    ProcPtr = 0x15,
    StaticArray = 0x16,
    Set = 0x17,
    Currency = 0x18,
    Class = 0x19,
    Interface = 0x1A,
    NotificationVariant = 0x1B,
    UnicodeString = 0x1C,
    U64 = 0x1D,
    Enum = 0x81,
    Type = 0x82,
    ExtClass = 0x83,
}

impl TC {
    /// The members in definition order.
    pub const ALL: [TC; 33] = [
        TC::ReturnAddress, TC::U08, TC::S08, TC::U16, TC::S16, TC::U32, TC::S32, TC::Single,
        TC::Double, TC::Extended, TC::AnsiString, TC::Record, TC::Array, TC::Pointer, TC::PChar,
        TC::ResourcePointer, TC::Variant, TC::S64, TC::Char, TC::WideString, TC::WideChar,
        TC::ProcPtr, TC::StaticArray, TC::Set, TC::Currency, TC::Class, TC::Interface,
        TC::NotificationVariant, TC::UnicodeString, TC::U64, TC::Enum, TC::Type, TC::ExtClass,
    ];

    /// `TC(code)`.
    pub fn from_int(code: u8) -> Option<TC> {
        TC::ALL.iter().copied().find(|tc| *tc as u8 == code)
    }

    pub fn name(self) -> &'static str {
        match self {
            TC::ReturnAddress => "ReturnAddress",
            TC::U08 => "U08",
            TC::S08 => "S08",
            TC::U16 => "U16",
            TC::S16 => "S16",
            TC::U32 => "U32",
            TC::S32 => "S32",
            TC::Single => "Single",
            TC::Double => "Double",
            TC::Extended => "Extended",
            TC::AnsiString => "AnsiString",
            TC::Record => "Record",
            TC::Array => "Array",
            TC::Pointer => "Pointer",
            TC::PChar => "PChar",
            TC::ResourcePointer => "ResourcePointer",
            TC::Variant => "Variant",
            TC::S64 => "S64",
            TC::Char => "Char",
            TC::WideString => "WideString",
            TC::WideChar => "WideChar",
            TC::ProcPtr => "ProcPtr",
            TC::StaticArray => "StaticArray",
            TC::Set => "Set",
            TC::Currency => "Currency",
            TC::Class => "Class",
            TC::Interface => "Interface",
            TC::NotificationVariant => "NotificationVariant",
            TC::UnicodeString => "UnicodeString",
            TC::U64 => "U64",
            TC::Enum => "Enum",
            TC::Type => "Type",
            TC::ExtClass => "ExtClass",
        }
    }

    /// Indicates whether the code represents a primitive type.
    pub fn primitive(self) -> bool {
        !matches!(self, TC::Class | TC::ProcPtr | TC::Interface | TC::Set | TC::StaticArray | TC::Array | TC::Record)
    }

    /// Indicates whether the code represents a container type.
    pub fn container(self) -> bool {
        matches!(self, TC::StaticArray | TC::Array | TC::Record)
    }

    /// For primitive types, the size of an immediate of this type in bytes.
    pub fn width(self) -> usize {
        match self {
            TC::Variant => 0x10,
            TC::Char | TC::S08 | TC::U08 => 1,
            TC::WideChar | TC::S16 | TC::U16 => 2,
            TC::WideString | TC::UnicodeString | TC::Interface | TC::Class | TC::PChar | TC::AnsiString
            | TC::Single | TC::S32 | TC::U32 => 4,
            TC::ProcPtr | TC::Pointer => 0x0C,
            TC::Currency | TC::Double | TC::S64 | TC::U64 => 8,
            TC::Extended => 0x0A,
            TC::ReturnAddress => 0x1C,
            _ => 0,
        }
    }

    /// For integer types, the range `start..stop` of values that an immediate can hold.
    pub fn integer_range(self) -> Option<(i128, i128)> {
        if !matches!(self, TC::U08 | TC::U16 | TC::U32 | TC::U64 | TC::S08 | TC::S16 | TC::S32 | TC::S64) {
            return None;
        }
        let size: i128 = 1 << (self.width() * 8);
        if self.signed() {
            Some((-(size >> 1), size >> 1))
        } else {
            Some((0, size))
        }
    }

    /// Indicates whether the code represents an integer type.
    pub fn integer(self) -> bool {
        matches!(self, TC::U08 | TC::U16 | TC::U32 | TC::U64 | TC::S08 | TC::S16 | TC::S32 | TC::S64)
    }

    /// Indicates whether the code represents a signed integer type.
    pub fn signed(self) -> bool {
        matches!(self, TC::S08 | TC::S16 | TC::S32 | TC::S64)
    }

    /// Indicates whether the code represents a character type.
    pub fn character(self) -> bool {
        matches!(self, TC::Char | TC::WideChar)
    }
}

impl fmt::Display for TC {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

// ------------------------------------------------------------------------------------------------
// Types
// ------------------------------------------------------------------------------------------------

pub type TypeRef = Rc<RefCell<IFPSType>>;
pub type FunctionRef = Rc<RefCell<Function>>;

/// The subclass of `IFPSTypeBase` and its own fields.
#[derive(Clone, Debug)]
pub enum TypeKind {
    TPrimitive,
    /// The procedure pointer type.
    TProcPtr { void: bool, args: Vec<DeclSpecParam> },
    /// A COM interface; the 16 bytes of `UUID(bytes=...)`.
    TInterface { uuid: [u8; 16] },
    /// An IFPS class.
    TClass { name: String },
    /// A bit vector of `size` bits.
    TSet { size: u32 },
    /// A dynamic array.
    TArray { type_: TypeRef },
    /// A static array (a tuple).
    TStaticArray { type_: TypeRef, size: u32, offset: Option<u32> },
    /// A structure.
    TRecord { members: Vec<TypeRef> },
}

/// Any IFPS type (`IFPSType`, the union of the subclasses of `IFPSTypeBase`).
#[derive(Clone, Debug)]
pub struct IFPSType {
    pub code: TC,
    pub symbol: Option<String>,
    pub attributes: Option<Vec<FunctionAttribute>>,
    pub kind: TypeKind,
}

fn uuid_text(b: &[u8; 16]) -> String {
    let h: String = b.iter().map(|x| format!("{:02x}", x)).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

impl IFPSType {
    pub fn new(code: TC, kind: TypeKind) -> IFPSType {
        IFPSType { code, symbol: None, attributes: None, kind }
    }

    pub fn with_symbol(code: TC, kind: TypeKind, symbol: &str) -> IFPSType {
        IFPSType { code, symbol: Some(symbol.to_string()), attributes: None, kind }
    }

    pub fn into_ref(self) -> TypeRef {
        Rc::new(RefCell::new(self))
    }

    /// Indicate whether the type requires more than one line to pretty print.
    pub fn simple(&self, nested: bool) -> bool {
        match &self.kind {
            TypeKind::TArray { type_ } | TypeKind::TStaticArray { type_, .. } => type_.borrow().simple(nested),
            TypeKind::TRecord { members } => {
                if nested || members.len() > 10 {
                    return false;
                }
                members.iter().all(|m| m.borrow().simple(true))
            }
            _ => true,
        }
    }

    /// Compute a display string that can be used to represent the type in disassembly.
    pub fn display(&self, indent: usize) -> String {
        let base = || format!("{}{}", TAB.repeat(indent), self.code.name());
        match &self.kind {
            TypeKind::TPrimitive | TypeKind::TClass { .. } => base(),
            TypeKind::TProcPtr { args, .. } => {
                let args: Vec<String> = args
                    .iter()
                    .enumerate()
                    .map(|(k, spec)| {
                        let mut arg = format!("Arg{}", k + 1);
                        if !spec.const_ {
                            arg = format!("*{}", arg);
                        }
                        if let Some(t) = &spec.type_ {
                            arg = format!("{} {}", t.borrow(), arg);
                        }
                        arg
                    })
                    .collect();
                format!("{}({})", base(), args.join(", "))
            }
            TypeKind::TInterface { uuid } => format!("{}({})", base(), uuid_text(uuid)),
            TypeKind::TSet { size } => format!("{}({})", base(), size),
            TypeKind::TArray { type_ } => format!("array of {}{}", TAB.repeat(indent), type_.borrow()),
            TypeKind::TStaticArray { type_, size, .. } => format!("{}{}[{}]", TAB.repeat(indent), type_.borrow(), size),
            TypeKind::TRecord { members } => {
                let mut out = String::new();
                out.push_str(&TAB.repeat(indent));
                out.push_str("struct {");
                if self.simple(false) {
                    let parts: Vec<String> = members.iter().map(|m| m.borrow().to_string()).collect();
                    out.push_str(&parts.join(", "));
                } else {
                    for (k, member) in members.iter().enumerate() {
                        if k > 0 {
                            out.push(',');
                        }
                        out.push('\n');
                        out.push_str(&member.borrow().display(indent + 1));
                    }
                    if !members.is_empty() {
                        out.push('\n');
                        out.push_str(&TAB.repeat(indent));
                    }
                }
                out.push('}');
                out
            }
        }
    }

    /// Indicates whether the type is primitive.
    pub fn primitive(&self) -> bool {
        self.code.primitive()
    }

    /// Indicates whether the type is a container.
    pub fn container(&self) -> bool {
        self.code.container()
    }

    /// Indicates whether the type is the Boolean type of Pascal Script: a byte that the runtime
    /// recognizes by its exported name and converts into a truth value for a Variant.
    pub fn boolean(&self) -> bool {
        self.code == TC::U08 && self.symbol.as_deref().map(|s| s.to_uppercase() == "BOOLEAN").unwrap_or(false)
    }

    /// `TSet.size_in_bytes`.
    pub fn size_in_bytes(&self) -> usize {
        match &self.kind {
            TypeKind::TSet { size } => (*size as usize).div_ceil(8),
            _ => 0,
        }
    }

    /// The name of a class type (`TClass.name`).
    pub fn class_name(&self) -> Option<&str> {
        match &self.kind {
            TypeKind::TClass { name } => Some(name),
            _ => None,
        }
    }

    pub fn is_class(&self) -> bool {
        matches!(self.kind, TypeKind::TClass { .. })
    }
}

impl fmt::Display for IFPSType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.symbol {
            Some(s) => f.write_str(s),
            None => f.write_str(&self.display(0)),
        }
    }
}

// ------------------------------------------------------------------------------------------------
// Values
// ------------------------------------------------------------------------------------------------

/// The Python value of a `Value`.
#[derive(Clone, Debug)]
pub enum ValueData {
    /// The integer types.
    Int(i128),
    /// A `Set`: the bits as an integer.
    Set(BigInt),
    /// `Single` and `Double`.
    Float(f64),
    /// `Extended`: a float, or an `x87.Extended` that no float holds.
    Extended(x87::Real),
    /// `Currency`: the number of units divided by 10000.
    Currency(Fraction),
    /// The string types.
    Str(String),
    /// `Char` and `WideChar`: a string of one code point, which may be a lone surrogate.
    Char(u32),
    /// The types that have a width and no other reader.
    Bytes(Vec<u8>),
    /// A `ProcPtr`.
    Function(FunctionRef),
}

/// A value of the given type within the IFPS runtime.
#[derive(Clone, Debug)]
pub struct Value {
    pub type_: TypeRef,
    pub value: ValueData,
}

impl Value {
    /// `repr(value)`.
    pub fn repr(&self) -> String {
        let inner = match &self.value {
            ValueData::Int(i) => i.to_string(),
            ValueData::Set(i) => i.to_string(),
            ValueData::Float(f) => crate::value::float_repr(*f),
            ValueData::Extended(r) => r.repr(),
            ValueData::Currency(c) => format!("Fraction({}, {})", c.numerator(), c.denominator()),
            ValueData::Str(s) => repr_str(s),
            ValueData::Char(c) => repr_code_points(&[*c]),
            ValueData::Bytes(b) => {
                let h: String = b.iter().map(|x| format!("{:02x}", x)).collect();
                repr_str(&h)
            }
            ValueData::Function(f) => f.borrow().repr(),
        };
        format!("{}({})", self.type_.borrow().code.name(), inner)
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match &self.value {
            ValueData::Function(func) => format!("&{}", func.borrow().reference(false)),
            ValueData::Extended(r) => numbers::shortest(r),
            ValueData::Currency(c) => variants::currency_text(c, &numbers::FormatSettings::default()),
            ValueData::Int(i) => i.to_string(),
            ValueData::Set(i) => i.to_string(),
            ValueData::Float(x) => crate::value::float_repr(*x),
            ValueData::Str(s) => repr_str(s),
            ValueData::Char(c) => repr_code_points(&[*c]),
            ValueData::Bytes(b) => crate::value::bytes_repr(b),
        };
        f.write_str(&s)
    }
}

/// A function attribute.
#[derive(Clone, Debug)]
pub struct FunctionAttribute {
    pub name: String,
    pub fields: Vec<Value>,
}

impl FunctionAttribute {
    /// `repr(attribute)`.
    pub fn repr(&self) -> String {
        if self.fields.is_empty() {
            return self.name.clone();
        }
        let fields: Vec<String> = self.fields.iter().map(Value::repr).collect();
        format!("{}[{}]", self.name, fields.join(","))
    }
}

/// A function parameter specification.
#[derive(Clone, Debug)]
pub struct DeclSpecParam {
    /// True if this parameter is passed by value, not by reference.
    pub const_: bool,
    /// The type of this parameter.
    pub type_: Option<TypeRef>,
    /// The name of this parameter.
    pub name: Option<String>,
}

impl DeclSpecParam {
    pub fn new(const_: bool) -> DeclSpecParam {
        DeclSpecParam { const_, type_: None, name: None }
    }
}

/// This enumeration classifies the different call types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CallType {
    Symbol,
    Procedure,
    Function,
}

impl fmt::Display for CallType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CallType::Symbol => "symbol",
            CallType::Procedure => "procedure",
            CallType::Function => "function",
        })
    }
}

/// This class captures the declaration info of a function symbol.
#[derive(Clone, Debug, Default)]
pub struct DeclSpec {
    pub void: bool,
    pub parameters: Vec<DeclSpecParam>,
    /// `None` only for the declaration of a class import that names no member.
    pub name: Option<String>,
    pub calling_convention: Option<String>,
    pub return_type: Option<TypeRef>,
    pub module: Option<String>,
    pub classname: Option<String>,
    /// True for a method of a class, which Pascal Script calls with its object before the
    /// parameters that the declaration lists.
    pub method: bool,
    pub delay_load: bool,
    pub vtable_index: Option<u32>,
    pub load_with_altered_search_path: bool,
}

fn latin1(data: &[u8]) -> String {
    data.iter().map(|b| *b as char).collect()
}

impl DeclSpec {
    pub fn new(void: bool, parameters: Vec<DeclSpecParam>) -> DeclSpec {
        DeclSpec { void, parameters, name: Some(String::new()), ..Default::default() }
    }

    pub fn argc(&self) -> usize {
        self.parameters.len()
    }

    pub fn type_(&self) -> CallType {
        if self.void {
            CallType::Procedure
        } else {
            CallType::Function
        }
    }

    fn name_str(&self) -> String {
        self.name.clone().unwrap_or_else(|| "None".to_string())
    }

    pub fn represent(&self, name: &str, ref_: bool, rel: bool) -> String {
        let mut name = name.to_string();
        if let Some(own) = self.name.as_deref().filter(|n| !n.is_empty()) {
            if own.contains(name.as_str()) {
                name = own.to_string();
            }
        }
        let mut spec = name;
        if let Some(vt) = self.vtable_index {
            spec = format!("{}[{}]", self.name_str(), vt);
        }
        if !rel {
            if let Some(c) = self.classname.as_deref().filter(|c| !c.is_empty()) {
                spec = format!("{}.{}", c, spec);
            }
            if let Some(m) = self.module.as_deref().filter(|m| !m.is_empty()) {
                spec = format!("{}::{}", m, spec);
            }
        }
        if !ref_ {
            if self.delay_load {
                spec = format!("__delay_load {}", spec);
            }
            if let Some(cc) = self.calling_convention.as_deref().filter(|c| !c.is_empty()) {
                spec = format!("__{} {}", cc, spec);
            }
            spec = format!("{} {}", self.type_(), spec);
            let args: Vec<String> = self
                .parameters
                .iter()
                .enumerate()
                .map(|(k, p)| {
                    let mut name = match p.name.as_deref().filter(|n| !n.is_empty()) {
                        Some(n) => n.to_string(),
                        None => format!("Argument{}", k + 1),
                    };
                    if let Some(t) = &p.type_ {
                        name = format!("{}: {}", name, t.borrow());
                    }
                    if !p.const_ {
                        name = format!("*{}", name);
                    }
                    name
                })
                .collect();
            spec = format!("{}({})", spec, args.join(", "));
            if let Some(rt) = &self.return_type {
                spec = format!("{}: {}", spec, rt.borrow());
            }
        }
        spec
    }

    /// `repr(decl)`.
    pub fn repr(&self) -> String {
        let name = match self.name.as_deref().filter(|n| !n.is_empty()) {
            Some(n) => n.to_string(),
            None => "(*)".to_string(),
        };
        self.represent(&name, false, false)
    }

    /// `DeclSpec.ParseF`: parses the declaration of an import. Pascal Script writes `load_flags`
    /// flag bytes into the declaration of a DLL import. The parameter count of a property is a
    /// number that no other data backs; a count above `max_argc` is refused.
    pub fn parse_f(reader: &mut StructReader, load_flags: u32, max_argc: usize) -> Result<DeclSpec> {
        fn cc(reader: &mut StructReader) -> Result<Option<String>> {
            Ok(match reader.u8()? {
                0 => Some("register".into()),
                1 => Some("pascal".into()),
                2 => Some("cdecl".into()),
                3 => Some("stdcall".into()),
                _ => None,
            })
        }
        fn read_parameters(reader: &mut StructReader, void: &mut bool, parameters: &mut Vec<DeclSpecParam>) -> Result<()> {
            *void = reader.u8()? == 0;
            parameters.extend(reader.read(None).iter().map(|b| DeclSpecParam::new(*b == 0)));
            Ok(())
        }
        let mut d = DeclSpec::default();
        let mut void = true;
        let mut name: Option<String> = None;
        let mut parameters = Vec::new();

        if reader.readif(b"dll:") {
            reader.readif(b"files:");
            let mut module = latin1(reader.read_c_string()?);
            if module.to_lowercase().ends_with(".dll") {
                module = module.chars().take(module.chars().count() - 4).collect();
            }
            d.module = Some(module);
            name = Some(latin1(reader.read_c_string()?));
            d.calling_convention = cc(reader)?;
            if load_flags > 0 {
                d.delay_load = reader.u8()? != 0;
            }
            if load_flags > 1 {
                d.load_with_altered_search_path = reader.u8()? != 0;
            }
            read_parameters(reader, &mut void, &mut parameters)?;
        } else if reader.readif(b"class:") {
            if reader.remaining_bytes() == 1 {
                let spec = reader.peek(Some(1));
                void = false;
                parameters.push(DeclSpecParam::new(false));
                name = match spec {
                    b"+" => Some("CastToType".into()),
                    b"-" => Some("SetNil".into()),
                    _ => None,
                };
                d.classname = Some("Class".into());
                d.calling_convention = Some("pascal".into());
            } else {
                d.classname = Some(latin1(reader.read_terminated_array(b"|", 1)?));
                let mut n = latin1(reader.read_terminated_array(b"|", 1)?);
                let write = n.ends_with('@');
                if write {
                    n.pop();
                }
                if write || reader.peek(Some(1)) != b"\0" {
                    void = write;
                    let argc = reader.u32()? as u64 + write as u64;
                    if argc > max_argc as u64 {
                        return Err(Error::Value(format!(
                            "The property {} takes {} arguments, more than any call can pass.",
                            n, argc
                        )));
                    }
                    parameters.extend((0..argc).map(|_| DeclSpecParam::new(true)));
                    n = if write { format!("Set{}", n) } else { format!("Get{}", n) };
                } else {
                    d.calling_convention = cc(reader)?;
                    d.method = true;
                    read_parameters(reader, &mut void, &mut parameters)?;
                }
                name = Some(n);
            }
        } else if reader.readif(b"intf:.") {
            name = Some("CoInterface".into());
            d.vtable_index = Some(reader.u32()?);
            d.calling_convention = cc(reader)?;
            read_parameters(reader, &mut void, &mut parameters)?;
        } else {
            read_parameters(reader, &mut void, &mut parameters)?;
        }
        d.void = void;
        d.parameters = parameters;
        d.name = name;
        Ok(d)
    }

    /// `DeclSpec.ParseE`: parses the declaration of an exported function of the script.
    pub fn parse_e(data: &[u8], types: &[TypeRef]) -> Result<DeclSpec> {
        let mut decl = data.split(|b| *b == b' ');
        let first = decl.next().unwrap_or(b"");
        let (void, return_type) = match py_int(first) {
            None => (true, None),
            Some(rt) if rt < 0 => (true, None),
            Some(rt) => {
                let k = py_index(types.len(), rt)
                    .ok_or_else(|| Error::Index("list index out of range".into()))?;
                (false, Some(types[k].clone()))
            }
        };
        let mut parameters = Vec::new();
        for param in decl {
            let tv = match py_int(param.get(1..).unwrap_or(b"")) {
                None => None,
                Some(i) => {
                    let k = py_index(types.len(), i).ok_or_else(|| Error::Index("list index out of range".into()))?;
                    Some(types[k].clone())
                }
            };
            parameters.push(DeclSpecParam { const_: param.first() == Some(&b'@'), type_: tv, name: None });
        }
        let mut d = DeclSpec::new(void, parameters);
        d.return_type = return_type;
        Ok(d)
    }
}

// ------------------------------------------------------------------------------------------------
// Variables and operands
// ------------------------------------------------------------------------------------------------

/// The specification of a global variable: its `VariableSpec`, or the name that the script
/// exports for it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Spec {
    Variable(VariableSpec),
    Name(String),
}

impl fmt::Display for Spec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Spec::Variable(v) => write!(f, "{}", v),
            Spec::Name(n) => f.write_str(n),
        }
    }
}

/// This class represents a variable within the IFPS runtime.
#[derive(Clone, Debug)]
pub struct VariableBase {
    pub type_: TypeRef,
    /// `None` for an unbound variable, which `SetPtrToCopy` can create.
    pub spec: Option<Spec>,
}

impl fmt::Display for VariableBase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.spec {
            Some(s) => write!(f, "{}: {}", s, self.type_.borrow()),
            None => write!(f, "None: {}", self.type_.borrow()),
        }
    }
}

/// Classifies the type of an `Operand`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OperandType {
    Variable = 0,
    Value = 1,
    IndexedByInt = 2,
    IndexedByVar = 3,
}

impl OperandType {
    pub fn from_int(code: u8) -> Option<OperandType> {
        use OperandType::*;
        [Variable, Value, IndexedByInt, IndexedByVar].get(code as usize).copied()
    }
}

/// The types of code region covered by an exception handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EHType {
    Try = 0,
    Finally = 1,
    Catch = 2,
    SecondFinally = 3,
}

impl EHType {
    pub fn from_int(code: i64) -> Option<EHType> {
        use EHType::*;
        usize::try_from(code).ok().and_then(|k| [Try, Finally, Catch, SecondFinally].get(k).copied())
    }

    pub fn name(self) -> &'static str {
        ["Try", "Finally", "Catch", "SecondFinally"][self as usize]
    }
}

/// The 4 arguments of the opcode that registers a new exception handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NewEH {
    Finally = 0,
    CatchAt = 1,
    SecondFinally = 2,
    End = 3,
}

impl NewEH {
    pub const ALL: [NewEH; 4] = [NewEH::Finally, NewEH::CatchAt, NewEH::SecondFinally, NewEH::End];

    pub fn name(self) -> &'static str {
        ["Finally", "CatchAt", "SecondFinally", "End"][self as usize]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VariableType {
    Global,
    Local,
    Argument,
}

impl VariableType {
    /// The value of the Python enumeration member.
    pub fn value(self) -> &'static str {
        match self {
            VariableType::Global => "GlobalVar",
            VariableType::Local => "LocalVar",
            VariableType::Argument => "Argument",
        }
    }
}

impl fmt::Display for VariableType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.value())
    }
}

/// A reference to a variable: its type and index within the (localized) list of such
/// variables. The function argument of index zero is the return value of a function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VariableSpec {
    pub index: i64,
    pub type_: VariableType,
}

impl VariableSpec {
    pub fn new(index: i64, type_: VariableType) -> VariableSpec {
        VariableSpec { index, type_ }
    }
}

impl fmt::Display for VariableSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.index == 0 && self.type_ == VariableType::Argument {
            return f.write_str("ReturnValue");
        }
        write!(f, "{}{}", self.type_, self.index)
    }
}

/// The index of an indexed operand: an immediate or a variable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OperandIndex {
    Int(u32),
    Var(VariableSpec),
}

/// An operand of an IFPS opcode: an immediate value, or a variable that may be indexed by an
/// immediate or by another variable.
#[derive(Clone, Debug)]
pub struct Operand {
    pub type_: OperandType,
    pub variable: Option<VariableSpec>,
    pub value: Option<Value>,
    pub index: Option<OperandIndex>,
}

impl Operand {
    pub fn immediate(&self) -> bool {
        self.type_ == OperandType::Value
    }

    fn tostring(&self, repr: bool) -> String {
        let var = || self.variable.map(|v| v.to_string()).unwrap_or_else(|| "None".into());
        match self.type_ {
            OperandType::Value => match &self.value {
                Some(v) if repr => v.repr(),
                Some(v) => v.to_string(),
                None => "None".into(),
            },
            OperandType::Variable => var(),
            OperandType::IndexedByInt => match self.index {
                Some(OperandIndex::Int(i)) => format!("{}[0x{:02X}]", var(), i),
                Some(OperandIndex::Var(v)) => format!("{}[{}]", var(), v),
                None => format!("{}[None]", var()),
            },
            OperandType::IndexedByVar => match self.index {
                Some(OperandIndex::Int(i)) => format!("{}[{}]", var(), i),
                Some(OperandIndex::Var(v)) => format!("{}[{}]", var(), v),
                None => format!("{}[None]", var()),
            },
        }
    }

    /// `repr(operand)`.
    pub fn repr(&self) -> String {
        self.tostring(true)
    }
}

impl fmt::Display for Operand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.tostring(false))
    }
}

// ------------------------------------------------------------------------------------------------
// Instructions
// ------------------------------------------------------------------------------------------------

/// The operator of a `Calculate` or `Compare` instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Operator {
    A(AOp),
    C(COp),
}

impl fmt::Display for Operator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Operator::A(a) => write!(f, "{}", a),
            Operator::C(c) => write!(f, "{}", c),
        }
    }
}

/// An element of `Instruction.operands`.
#[derive(Clone, Debug)]
pub enum Arg {
    /// Jump targets (absolute offsets), the second argument of `StackType`, the code of `PopEH`,
    /// the targets of `PushEH`, and the function index of a `Call` until it is resolved.
    Int(i64),
    /// A `PushEH` target that is not given.
    None,
    /// The negation flag of `SetFlag`.
    Bool(bool),
    Operand(Operand),
    /// The type of `PushType`.
    Type(TypeRef),
    /// The callee of `Call`.
    Function(FunctionRef),
    /// The variable of `StackType`.
    Variable(VariableSpec),
}

impl Arg {
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Arg::Int(i) => Some(*i),
            _ => None,
        }
    }
}

impl fmt::Display for Arg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Arg::Int(i) => write!(f, "{}", i),
            Arg::None => f.write_str("None"),
            Arg::Bool(b) => f.write_str(if *b { "True" } else { "False" }),
            Arg::Operand(o) => write!(f, "{}", o),
            Arg::Type(t) => write!(f, "{}", t.borrow()),
            Arg::Function(func) => f.write_str(&func.borrow().reference(false)),
            Arg::Variable(v) => write!(f, "{}", v),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Instruction {
    pub offset: usize,
    pub opcode: Op,
    pub encoded: Vec<u8>,
    pub stack: Option<i64>,
    pub operands: Vec<Arg>,
    pub operator: Option<Operator>,
    pub jumptarget: bool,
}

impl Instruction {
    pub fn new(offset: usize, opcode: Op) -> Instruction {
        Instruction { offset, opcode, encoded: Vec::new(), stack: None, operands: Vec::new(), operator: None, jumptarget: false }
    }

    /// The function that this instruction calls; it must be a `Call`.
    pub fn callee(&self) -> Result<FunctionRef> {
        match self.operands.first() {
            Some(Arg::Function(f)) => Ok(f.clone()),
            _ => Err(Error::Type(format!("The instruction at offset 0x{:X} calls no function.", self.offset))),
        }
    }

    pub fn op(&self, index: usize) -> Result<&Operand> {
        match self.operands.get(index) {
            Some(Arg::Operand(o)) => Ok(o),
            Some(_) => Err(Error::Type(String::new())),
            None => Err(Error::Index("list index out of range".into())),
        }
    }

    pub fn size(&self) -> usize {
        self.encoded.len()
    }

    pub fn branches(&self) -> bool {
        matches!(self.opcode, Op::Jump | Op::JumpFalse | Op::JumpTrue | Op::JumpFlag | Op::JumpPop1 | Op::JumpPop2)
    }

    pub fn jumps(&self) -> bool {
        matches!(self.opcode, Op::Jump | Op::JumpPop1 | Op::JumpPop2)
    }

    pub fn stack_delta(&self) -> i64 {
        match self.opcode {
            Op::Push | Op::PushVar | Op::PushType => 1,
            Op::Pop | Op::JumpPop1 => -1,
            Op::JumpPop2 => -2,
            _ => 0,
        }
    }

    /// The jump target of a branch.
    pub fn target(&self) -> Option<i64> {
        self.operands.first().and_then(Arg::as_int)
    }

    pub fn oprep(&self, labels: Option<&HashMap<i64, String>>) -> Result<String> {
        let ops = &self.operands;
        let get = |k: usize| ops.get(k).ok_or_else(|| Error::Value("not enough values to unpack".into()));
        if self.branches() {
            let dst = self.target().unwrap_or(0);
            let label = match labels.and_then(|l| l.get(&dst)) {
                Some(l) if !l.is_empty() => l.clone(),
                _ => {
                    if dst < 0 {
                        format!("0x-{:X}", -dst)
                    } else {
                        format!("0x{:X}", dst)
                    }
                }
            };
            let mut parts = vec![label];
            parts.extend(ops.iter().skip(1).map(|o| o.to_string()));
            return Ok(parts.join(", "));
        }
        Ok(match self.opcode {
            Op::PushEH => {
                let mut parts = Vec::new();
                let pairs: Vec<(&Arg, NewEH)> = ops.iter().zip(NewEH::ALL).collect();
                for (op, name) in pairs.into_iter().rev() {
                    match op {
                        Arg::None => continue,
                        Arg::Int(i) => parts.push(format!("{}:0x{:X}", name.name(), i)),
                        other => parts.push(format!("{}:{}", name.name(), other)),
                    }
                }
                parts.join("\x20")
            }
            Op::PopEH => {
                let code = get(0)?.as_int().unwrap_or(-1);
                let eh = EHType::from_int(code)
                    .ok_or_else(|| Error::Value(format!("{} is not a valid EHType", code)))?;
                format!("End{}", eh.name())
            }
            Op::SetFlag => {
                let rep = get(0)?;
                let negated = matches!(get(1)?, Arg::Bool(true));
                if negated {
                    format!("!{}", rep)
                } else {
                    rep.to_string()
                }
            }
            Op::Compare => {
                let op = self.operator.map(|o| o.to_string()).unwrap_or_else(|| "None".into());
                format!("{} := {} {} {}", get(0)?, get(1)?, op, get(2)?)
            }
            Op::Calculate => {
                let op = self.operator.map(|o| o.to_string()).unwrap_or_else(|| "None".into());
                format!("{} {} {}", get(0)?, op, get(1)?)
            }
            Op::Assign | Op::SetPtr | Op::SetPtrToCopy => format!("{} := {}", get(0)?, get(1)?),
            _ => ops.iter().map(|o| o.to_string()).collect::<Vec<_>>().join(", "),
        })
    }

    pub fn pretty(&self, labels: Option<&HashMap<i64, String>>) -> Result<String> {
        let line = format!("{:<width$}{}{}", self.opcode.name(), TAB, self.oprep(labels)?, width = OP_MAXLEN);
        Ok(text::strip(&line).to_string())
    }

    /// `repr(instruction)`.
    pub fn repr(&self) -> Result<String> {
        Ok(format!("{}({})", self.opcode.name(), self.oprep(None)?))
    }
}

/// A basic block of a function; the instructions are indices into the body of the function, the
/// sources and targets are the offsets of other blocks.
#[derive(Clone, Debug)]
pub struct BasicBlock {
    pub offset: usize,
    pub stack: Option<i64>,
    pub body: Vec<usize>,
    pub sources: IndexSet<usize>,
    pub targets: IndexSet<usize>,
}

impl BasicBlock {
    pub fn new(offset: usize) -> BasicBlock {
        BasicBlock { offset, stack: None, body: Vec::new(), sources: IndexSet::new(), targets: IndexSet::new() }
    }

    pub fn stack_delta(&self, code: &[Instruction]) -> i64 {
        self.body.iter().map(|k| code[*k].stack_delta()).sum()
    }

    pub fn size(&self, code: &[Instruction]) -> usize {
        self.body.iter().map(|k| code[*k].size()).sum()
    }
}

/// `_trace_stack`: traces the stack depth from the entry block through every block that is
/// reachable from it, in depth-first order. A block that is reached with two different depths
/// has no known depth.
fn trace_stack(bbs: &mut IndexMap<usize, BasicBlock>, code: &mut [Instruction]) -> Result<()> {
    let mut visited: HashSet<usize> = HashSet::new();
    let mut errored: HashSet<usize> = HashSet::new();
    let mut pending: Vec<(usize, Option<i64>)> = vec![(0, Some(0))];
    while let Some((offset, stack)) = pending.pop() {
        if errored.contains(&offset) {
            continue;
        }
        let bb = bbs.get_mut(&offset).ok_or_else(|| Error::Key(offset.to_string()))?;
        let mut stack = stack;
        if bb.stack.is_some() && stack != bb.stack {
            stack = None;
        }
        if stack.is_none() {
            errored.insert(offset);
        } else if visited.contains(&offset) {
            continue;
        } else {
            visited.insert(offset);
        }
        bb.stack = stack;
        if let Some(mut s) = stack {
            for k in &bb.body {
                code[*k].stack = Some(s);
                s += code[*k].stack_delta();
            }
            stack = Some(s);
        }
        for target in bb.targets.iter().rev() {
            pending.push((*target, stack));
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// Functions
// ------------------------------------------------------------------------------------------------

/// Represents a function in the IFPS runtime.
#[derive(Clone, Debug, Default)]
pub struct Function {
    pub symbol: String,
    pub decl: Option<DeclSpec>,
    pub body: Option<Vec<Instruction>>,
    pub attributes: Option<Vec<FunctionAttribute>>,
    bbs: Option<IndexMap<usize, BasicBlock>>,
}

impl Function {
    pub fn new(symbol: String, decl: Option<DeclSpec>) -> Function {
        Function { symbol, decl, ..Default::default() }
    }

    pub fn name(&self) -> String {
        if let Some(name) = self.decl.as_ref().and_then(|d| d.name.as_deref()) {
            if !name.is_empty() && name.contains(self.symbol.as_str()) {
                return name.to_string();
            }
        }
        self.symbol.clone()
    }

    /// `Function.code`: the index of the instruction at each offset of the body.
    pub fn code(&self) -> IndexMap<usize, usize> {
        self.body.iter().flatten().enumerate().map(|(k, i)| (i.offset, k)).collect()
    }

    /// The index of the instruction at the given offset.
    pub fn index_of(&self, offset: usize) -> Option<usize> {
        let body = self.body.as_ref()?;
        body.binary_search_by_key(&offset, |i| i.offset).ok()
    }

    pub fn reference(&self, rel: bool) -> String {
        match &self.decl {
            None => self.symbol.clone(),
            Some(d) => d.represent(&self.symbol, true, rel),
        }
    }

    /// `repr(function)`.
    pub fn repr(&self) -> String {
        match &self.decl {
            None => format!("symbol {}", self.symbol),
            Some(d) => d.represent(&self.symbol, false, false),
        }
    }

    pub fn type_(&self) -> CallType {
        match &self.decl {
            None => CallType::Symbol,
            Some(d) => d.type_(),
        }
    }

    /// The basic blocks if [`Function::get_basic_blocks`] has computed them.
    pub fn basic_blocks(&self) -> Option<&IndexMap<usize, BasicBlock>> {
        self.bbs.as_ref()
    }

    /// The basic blocks, computed once; computing them sets the stack depth of the instructions.
    /// As in Python, the blocks are cached before the checks that can fail, so that only the
    /// first call reports an error.
    pub fn get_basic_blocks(&mut self) -> Result<&IndexMap<usize, BasicBlock>> {
        if self.bbs.is_some() {
            return Ok(self.bbs.as_ref().unwrap());
        }
        let name = self.name();
        let Some(body) = self.body.as_mut() else {
            self.bbs = Some(IndexMap::new());
            return Ok(self.bbs.as_ref().unwrap());
        };
        let mut bbs: IndexMap<usize, BasicBlock> = IndexMap::new();
        bbs.insert(0, BasicBlock::new(0));
        let mut cur = 0usize;
        let mut jump = false;
        for k in 0..body.len() {
            let insn = &body[k];
            let offset = insn.offset;
            if bbs.contains_key(&offset) {
                cur = offset;
            } else if jump || insn.jumptarget {
                bbs.insert(offset, BasicBlock::new(offset));
                if !jump {
                    bbs.get_mut(&offset).unwrap().sources.insert(cur);
                    bbs.get_mut(&cur).unwrap().targets.insert(offset);
                }
                cur = offset;
            }
            bbs.get_mut(&cur).unwrap().body.push(k);
            if !insn.branches() {
                jump = false;
                continue;
            }
            let mut targets = vec![insn.target().unwrap_or(0).max(0) as usize];
            let sequence = offset + insn.size();
            jump = insn.jumps();
            if !jump && insn.opcode != Op::Ret {
                targets.push(sequence);
            }
            for t in targets {
                bbs.entry(t).or_insert_with(|| BasicBlock::new(t));
                bbs.get_mut(&cur).unwrap().targets.insert(t);
                bbs.get_mut(&t).unwrap().sources.insert(cur);
            }
        }
        let empty: Vec<usize> = bbs.iter().filter(|(_, b)| b.body.is_empty()).map(|(o, _)| *o).collect();
        for offset in empty {
            let bb = bbs.shift_remove(&offset).unwrap();
            for source in bb.sources {
                if let Some(s) = bbs.get_mut(&source) {
                    s.targets.shift_remove(&offset);
                }
            }
        }
        let traced = trace_stack(&mut bbs, body);
        self.bbs = Some(bbs);
        traced?;
        let body = self.body.as_ref().unwrap();
        for insn in body {
            let Some(stack) = insn.stack else { continue };
            for (k, op) in insn.operands.iter().enumerate() {
                let Arg::Operand(op) = op else { continue };
                let Some(v) = op.variable else { continue };
                if v.type_ != VariableType::Local || v.index <= stack {
                    continue;
                }
                return Err(Error::Index(format!(
                    "Instruction {} at offset 0x{:X} in function {} has variable operand {} whose index {} exceeds the stack depth {}.",
                    op, insn.offset, name, k, v.index, stack
                )));
            }
        }
        Ok(self.bbs.as_ref().unwrap())
    }
}

// ------------------------------------------------------------------------------------------------
// The file
// ------------------------------------------------------------------------------------------------

/// The flags of a function in the function table.
pub mod ftag {
    pub const EXTERNAL: u8 = 0b0001;
    pub const EXPORTED: u8 = 0b0010;
    pub const HAS_ATTRS: u8 = 0b0100;
}

/// `_BUILTIN_PARAMETERS`: the built-in functions of Pascal Script that get their parameters after
/// their declaration was compiled, so that their compiled declaration has none; with the
/// parameters they get (name and whether it is passed by value).
pub fn builtin_parameters(name: &str) -> Option<&'static [(&'static str, bool)]> {
    Some(match name {
        "getarraylength" => &[("Arr", true)],
        "setarraylength" => &[("arr", false), ("count", true)],
        "length" => &[("S", true)],
        "setlength" => &[("s", false), ("NewLength", true)],
        "low" => &[("X", true)],
        "high" => &[("X", true)],
        "dec" => &[("x", false)],
        "inc" => &[("x", false)],
        "include" => &[("s", false), ("m", true)],
        "exclude" => &[("s", false), ("m", true)],
        "sizeof" => &[("Data", true)],
        _ => return None,
    })
}

/// `_ARGUMENT_SIZE`: the fewest bytes of code that an argument of a call takes.
const ARGUMENT_SIZE: usize = 6;

/// `_CallSite`: what a call of a function shows about its declaration.
#[derive(Clone, Copy, Debug)]
struct CallSite {
    result: bool,
    pops: usize,
}

impl CallSite {
    fn contradicts(&self, decl: &DeclSpec) -> bool {
        self.result == decl.void || self.pops < decl.argc() + self.result as usize
    }

    fn slack(&self, decl: &DeclSpec) -> i64 {
        self.pops as i64 - decl.argc() as i64 - self.result as i64
    }
}

fn shapes_agree(decl: &DeclSpec, signature: &IFPSSignature) -> bool {
    decl.void == signature.void
        && decl.argc() == signature.argc()
        && decl.parameters.iter().zip(signature.parameters).all(|(old, new)| old.const_ == new.const_)
}

/// A string of the script: its text, or the single lone surrogate that a `WideChar` constant can
/// hold and a Rust string cannot.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum IFPSString {
    Text(String),
    Surrogate(u32),
}

/// A compiled Pascal Script.
#[derive(Debug)]
pub struct IFPSFile {
    pub codec: String,
    pub load_flags: Option<u32>,
    pub types: Vec<TypeRef>,
    pub functions: Vec<FunctionRef>,
    pub globals: Vec<VariableBase>,
    /// The string constants of the script, without duplicates, in order of appearance.
    pub strings: Vec<IFPSString>,
    pub version: u32,
    pub count_types: u32,
    pub count_functions: u32,
    pub count_variables: u32,
    pub entry: u32,
    pub import_size: u32,
    pub unicode: bool,
    pub dialect: Dialect,
    pub platform: Platform,
    pub types_by_name: CaseInsensitiveDict<TypeRef>,
}

struct Loader<'a> {
    file: IFPSFile,
    data: &'a [u8],
    strings: IndexSet<IFPSString>,
    known_type_names: IndexMap<TC, IndexSet<String>>,
}

impl IFPSFile {
    pub const MIN_VER: u32 = 12;
    pub const MAX_VER: u32 = 23;
    pub const MAGIC: &'static [u8] = b"IFPS";

    /// `IFPSFile.Parse(data, codec, unicode, load_flags)`. The setup that compiled the script
    /// decides whether `String` is a Unicode string and how many load flags a DLL import has.
    /// When the caller does not know them, they are read from the script: it is Unicode unless
    /// its only string type is `AnsiString`, and the load flags are decided by the calls of the
    /// DLL imports.
    pub fn parse(data: &[u8], codec: &str, unicode: Option<bool>, load_flags: Option<u32>) -> Result<IFPSFile> {
        let mut reader = StructReader::new(data);
        let file = IFPSFile {
            codec: codec.to_string(),
            load_flags,
            types: Vec::new(),
            functions: Vec::new(),
            globals: Vec::new(),
            strings: Vec::new(),
            version: 0,
            count_types: 0,
            count_functions: 0,
            count_variables: 0,
            entry: 0,
            import_size: 0,
            unicode: false,
            dialect: Dialect::Inno6,
            platform: Platform::Win32,
            types_by_name: CaseInsensitiveDict::new(),
        };
        let mut known = IndexMap::new();
        let names: [(TC, &[&str]); 11] = [
            (TC::U08, &["Byte", "Boolean"]),
            (TC::S08, &["ShortInt"]),
            (TC::U16, &["Word"]),
            (TC::S16, &["SmallInt"]),
            (TC::S32, &["Integer", "LongInt"]),
            (TC::U32, &["LongWord", "Cardinal", "HWND", "TSetupProcessorArchitecture"]),
            (TC::Char, &["AnsiChar"]),
            (TC::PChar, &["PAnsiChar"]),
            (TC::AnsiString, &["AnyString"]),
            (TC::S64, &["Int64", "NativeInt"]),
            (TC::U64, &["UInt64", "NativeUInt"]),
        ];
        for (code, list) in names {
            known.insert(code, list.iter().map(|s| s.to_string()).collect());
        }
        let mut loader = Loader { file, data, strings: IndexSet::new(), known_type_names: known };
        let f = &mut loader.file;
        if reader.remaining_bytes() < 28 {
            return Err(Error::Value("Less than 28 bytes in file, not enough data to parse.".into()));
        }
        let magic = reader.read(Some(4));
        if magic != Self::MAGIC {
            let h: String = magic.iter().map(|b| format!("{:02x}", b)).collect();
            return Err(Error::Value(format!("Invalid magic sequence: {}", h)));
        }
        f.version = reader.u32()?;
        f.count_types = reader.u32()?;
        f.count_functions = reader.u32()?;
        f.count_variables = reader.u32()?;
        f.entry = reader.u32()?;
        f.import_size = reader.u32()?;
        if !(Self::MIN_VER..=Self::MAX_VER).contains(&f.version) {
            // NotImplementedError in Python; `Error::NotImplemented` means "not ported" here.
            return Err(Error::Value(format!(
                "This IFPS file has version {}, which is not in the supported range [{},{}].",
                f.version,
                Self::MIN_VER,
                Self::MAX_VER
            )));
        }
        loader.load_types(&mut reader)?;
        let unicode = match unicode {
            Some(u) => u,
            None => {
                let codes: HashSet<TC> = loader.file.types.iter().map(|t| t.borrow().code).collect();
                codes.contains(&TC::UnicodeString) || !codes.contains(&TC::AnsiString)
            }
        };
        loader.file.unicode = unicode;
        loader.file.dialect = loader.file.dialect_of_types();
        loader.file.platform = loader.file.platform_of_types();
        loader.name_types(None)?;
        loader.load_functions(&mut reader)?;
        loader.load_variables(&mut reader)?;
        let mut file = loader.file;
        file.strings = loader.strings.into_iter().collect();
        Ok(file)
    }

    /// `_dialect`: the Pascal Script that compiled the script. The compiler of Inno Setup 7
    /// declares the type `UInt64` in every script, and Pascal Script has no such type before.
    pub fn dialect_of_types(&self) -> Dialect {
        if self.types.iter().any(|t| t.borrow().code == TC::U64) {
            Dialect::Inno7
        } else {
            Dialect::Inno6
        }
    }

    /// `_platform`: the platform of the Setup that the script was compiled for, decided by the
    /// type that follows the first `Single` among the types read so far.
    pub fn platform_of_types(&self) -> Platform {
        let types = &self.types;
        for (k, t) in types.iter().enumerate() {
            if t.borrow().code == TC::Single {
                if k + 1 < types.len() && types[k + 1].borrow().code == TC::U64 {
                    return Platform::Win64;
                }
                break;
            }
        }
        Platform::Win32
    }

    /// `_read_variable_spec`.
    pub fn read_variable_spec(index: u32, void: bool) -> VariableSpec {
        if index < 0x4000_0000 {
            return VariableSpec::new(index as i64, VariableType::Global);
        }
        let index = index as i64 - 0x6000_0000;
        if index >= 0 {
            return VariableSpec::new(index, VariableType::Local);
        }
        let index = if void { -index } else { !index };
        VariableSpec::new(index, VariableType::Argument)
    }

    /// The disassembly of the script.
    pub fn disassembly(&self, print_bytes: bool, print_bytes_count: usize) -> Result<String> {
        for function in &self.functions {
            function.borrow_mut().get_basic_blocks()?;
        }
        let mut classes: IndexMap<String, IndexMap<Option<String>, FunctionRef>> = IndexMap::new();
        let mut external: Vec<FunctionRef> = Vec::new();
        let mut internal: Vec<FunctionRef> = Vec::new();

        for t in &self.types {
            if let Some(name) = t.borrow().class_name() {
                classes.insert(name.to_string(), IndexMap::new());
            }
        }
        for function in &self.functions {
            let fb = function.borrow();
            if let Some(decl) = &fb.decl {
                if let Some(cn) = decl.classname.as_deref().filter(|c| !c.is_empty()) {
                    classes.entry(cn.to_string()).or_default().insert(decl.name.clone(), function.clone());
                    continue;
                }
            }
            if fb.body.as_ref().map(|b| !b.is_empty()).unwrap_or(false) {
                internal.push(function.clone());
            } else {
                external.push(function.clone());
            }
        }
        let sortkey = |f: &FunctionRef| {
            let f = f.borrow();
            let (m, c, v) = match &f.decl {
                Some(d) => (d.module.clone().unwrap_or_default(), d.classname.clone().unwrap_or_default(), d.void),
                None => (String::new(), String::new(), true),
            };
            (m, c, v, f.name())
        };
        external.sort_by_cached_key(sortkey);

        let mut output = String::new();
        let mut omax: i64 = 0;
        let mut smax: Option<i64> = None;
        for function in &self.functions {
            let fb = function.borrow();
            let Some(body) = fb.body.as_ref().filter(|b| !b.is_empty()) else { continue };
            omax = omax.max(body.iter().map(|i| i.offset as i64).max().unwrap_or(0));
            let s = body.iter().filter_map(|i| i.stack).max().unwrap_or(1);
            smax = Some(smax.map_or(s, |m: i64| m.max(s)));
        }
        let omax = omax.max(self.types.len() as i64).max(self.globals.len() as i64);
        let omax = format!("{:X}", omax).len();
        let smax = smax.unwrap_or(0).to_string().len();

        if !classes.is_empty() {
            for (name, members) in &classes {
                if members.is_empty() {
                    output.push_str(&format!("external class {};\n", name));
                }
            }
            output.push('\n');
            for (name, members) in &classes {
                if members.is_empty() {
                    continue;
                }
                output.push_str(&format!("external class {}", name));
                for spec in members.values() {
                    let spec = spec.borrow();
                    let rep = spec.decl.as_ref().map(|d| d.represent(&spec.symbol, false, true)).unwrap_or_default();
                    output.push_str(&format!("\n{}{}", TAB, rep));
                }
                output.push_str("\nend");
                output.push_str(";\n\n");
            }
        }

        if !self.types.is_empty() {
            let mut typedefs: Vec<(String, String)> = Vec::new();
            for t in &self.types {
                let t = t.borrow();
                let unnamed = match &t.symbol {
                    None => true,
                    Some(s) => s == t.code.name(),
                };
                if t.code != TC::Record && unnamed {
                    continue;
                }
                if t.is_class() {
                    continue;
                }
                typedefs.push((t.symbol.clone().unwrap_or_else(|| "None".into()), t.display(0)));
            }
            typedefs.sort();
            for (symbol, display) in typedefs {
                output.push_str(&format!("typedef {} = {}\n", symbol, display));
            }
            output.push('\n');
        }

        if !self.globals.is_empty() {
            for variable in &self.globals {
                output.push_str(&format!("global {}\n", variable));
            }
            output.push('\n');
        }

        if !external.is_empty() {
            for function in &external {
                output.push_str(&format!("external {}\n", function.borrow().repr()));
            }
            output.push('\n');
        }

        for function in &internal {
            let fb = function.borrow();
            let body = fb.body.as_ref().unwrap();
            let labels: Vec<i64> = body.iter().filter(|i| i.jumptarget).map(|i| i.offset as i64).collect();
            let labelw = labels.len().to_string().len().max(2);
            let labeld: HashMap<i64, String> = labels
                .iter()
                .enumerate()
                .map(|(k, v)| (*v, format!("JumpDestination{:0w$}", k + 1, w = labelw)))
                .collect();
            output.push_str(&format!("{}\nbegin\n", fb.repr()));
            let mut labelc = 0;
            for insn in body {
                let stack = match insn.stack {
                    None => "?".repeat(smax),
                    Some(s) => format!("{:>w$}", s, w = smax),
                };
                let mut prefix = format!("{}0x{:0w$X}{}{}{}", TAB, insn.offset, TAB, stack, TAB, w = omax);
                if insn.jumptarget {
                    output.push_str(&format!("{}:\n", labeld[&labels[labelc]]));
                    labelc += 1;
                }
                let hexbytes: Vec<String> = if print_bytes {
                    insn.encoded.iter().map(|b| format!("{:02x}", b)).collect()
                } else {
                    vec![String::new()]
                };
                let prefix_length = prefix.chars().count();
                let ic = insn.pretty(Some(&labeld))?;
                let mut written = false;
                for line in hexbytes.chunks(print_bytes_count.max(1)) {
                    output.push_str(&prefix);
                    if print_bytes {
                        prefix = "\x20".repeat(prefix_length);
                        let joined = line.join("\x20");
                        output.push_str(&format!("{:<w$}", joined, w = 3 * print_bytes_count - 1));
                    }
                    if !written {
                        output.push_str(&ic);
                        written = true;
                    }
                    output.push('\n');
                }
            }
            output.push_str("end;\n\n");
        }

        Ok(text::strip(&output).to_string())
    }
}

impl<'a> Loader<'a> {
    fn types(&self) -> &[TypeRef] {
        &self.file.types
    }

    fn get_type(&self, index: u32) -> Result<TypeRef> {
        self.file
            .types
            .get(index as usize)
            .cloned()
            .ok_or_else(|| Error::Index("list index out of range".into()))
    }

    fn add_string(&mut self, s: IFPSString) {
        self.strings.insert(s);
    }

    fn load_types(&mut self, reader: &mut StructReader) -> Result<()> {
        let version = self.file.version;
        for k in 0..self.file.count_types {
            let typecode = reader.u8()?;
            let exported = typecode & 0x80 != 0;
            let typecode = typecode & 0x7F;
            let code = TC::from_int(typecode)
                .ok_or_else(|| Error::Value(format!("Unknown type code value 0x{:02X}.", typecode)))?;
            let mut t = match code {
                TC::Class | TC::ExtClass => {
                    let name = symbols::normalize_type_name(&reader.read_length_prefixed_ascii(32)?);
                    IFPSType::new(code, TypeKind::TClass { name })
                }
                TC::ProcPtr => {
                    let spec = reader.read_length_prefixed(32, 1)?;
                    let Some((&first, rest)) = spec.split_first() else {
                        return Err(Error::Index("index out of range".into()));
                    };
                    let args = rest.iter().map(|b| DeclSpecParam::new(*b == 0)).collect();
                    IFPSType::new(code, TypeKind::TProcPtr { void: first != 0, args })
                }
                TC::Interface => {
                    let guid = reader.read(Some(16));
                    let uuid: [u8; 16] = guid
                        .try_into()
                        .map_err(|_| Error::Value("bytes is not a 16-char string".into()))?;
                    IFPSType::new(code, TypeKind::TInterface { uuid })
                }
                TC::Set => IFPSType::new(code, TypeKind::TSet { size: reader.u32()? }),
                TC::StaticArray => {
                    let type_ = self.get_type(reader.u32()?)?;
                    let size = reader.u32()?;
                    let offset = if version <= 22 { None } else { Some(reader.u32()?) };
                    IFPSType::new(code, TypeKind::TStaticArray { type_, size, offset })
                }
                TC::Array => IFPSType::new(code, TypeKind::TArray { type_: self.get_type(reader.u32()?)? }),
                TC::Record => {
                    let length = reader.u32()?;
                    let mut members = Vec::new();
                    for _ in 0..length {
                        members.push(self.get_type(reader.u32()?)?);
                    }
                    IFPSType::with_symbol(code, TypeKind::TRecord { members }, &format!("RECORD{}", k))
                }
                _ => IFPSType::with_symbol(code, TypeKind::TPrimitive, code.name()),
            };
            if exported {
                t.symbol = Some(symbols::normalize_type_name(&reader.read_length_prefixed_ascii(32)?));
                if version <= 21 {
                    let name = symbols::normalize_type_name(&reader.read_length_prefixed_ascii(32)?);
                    if let TypeKind::TClass { name: n } = &mut t.kind {
                        *n = name;
                    }
                }
            }
            let t = t.into_ref();
            self.file.types.push(t.clone());
            if version >= 21 {
                let attributes = self.read_attributes(reader)?;
                t.borrow_mut().attributes = Some(attributes);
            }
        }
        Ok(())
    }

    fn read_value(&mut self, reader: &mut StructReader) -> Result<Value> {
        let type_ = self.get_type(reader.u32()?)?;
        let (code, set_bytes) = {
            let t = type_.borrow();
            (t.code, t.size_in_bytes())
        };
        let size = code.width();
        let data = match code {
            TC::U08 => ValueData::Int(reader.u8()? as i128),
            TC::S08 => ValueData::Int(reader.i8()? as i128),
            TC::U16 => ValueData::Int(reader.u16()? as i128),
            TC::S16 => ValueData::Int(reader.i16()? as i128),
            TC::U32 => ValueData::Int(reader.u32()? as i128),
            TC::S32 => ValueData::Int(reader.i32()? as i128),
            TC::S64 => ValueData::Int(reader.i64()? as i128),
            TC::U64 => ValueData::Int(reader.u64()? as i128),
            TC::Single => ValueData::Float(reader.f32()? as f64),
            TC::Double => ValueData::Float(reader.f64()?),
            TC::Extended => {
                if self.file.platform_of_types() == Platform::Win64 {
                    ValueData::Extended(x87::Real::Float(reader.f64()?))
                } else {
                    ValueData::Extended(extended(reader.read(Some(10)))?)
                }
            }
            TC::AnsiString | TC::PChar => {
                let raw = reader.read_length_prefixed(32, 1)?;
                ValueData::Str(text::decode(raw, &self.file.codec)?)
            }
            TC::WideString | TC::UnicodeString => ValueData::Str(reader.read_length_prefixed_utf16(32, false)?),
            TC::Char => ValueData::Char(reader.u8()? as u32),
            TC::WideChar => ValueData::Char(reader.u16()? as u32),
            TC::ProcPtr => {
                let index = reader.u32()? as usize;
                let f = self
                    .file
                    .functions
                    .get(index)
                    .cloned()
                    .ok_or_else(|| Error::Index("list index out of range".into()))?;
                ValueData::Function(f)
            }
            TC::Set => ValueData::Set(BigInt::from_bytes_le(num_bigint::Sign::Plus, reader.read(Some(set_bytes)))),
            TC::Currency => ValueData::Currency(Fraction::new(reader.i64()?, 10_000)),
            _ if size > 0 => ValueData::Bytes(reader.read(Some(size)).to_vec()),
            _ => {
                return Err(Error::Value(format!("Unable to read attribute of type {}.", type_.borrow())));
            }
        };
        match &data {
            ValueData::Str(s) => self.add_string(IFPSString::Text(s.clone())),
            ValueData::Char(c) => match char::from_u32(*c) {
                Some(ch) => self.add_string(IFPSString::Text(ch.to_string())),
                None => self.add_string(IFPSString::Surrogate(*c)),
            },
            _ => {}
        }
        Ok(Value { type_, value: data })
    }

    fn read_attributes(&mut self, reader: &mut StructReader) -> Result<Vec<FunctionAttribute>> {
        let count = reader.u32()?;
        let mut out = Vec::new();
        for _ in 0..count {
            let name = reader.read_length_prefixed_ascii(32)?;
            let n = reader.u32()?;
            let mut fields = Vec::new();
            for _ in 0..n {
                fields.push(self.read_value(reader)?);
            }
            out.push(FunctionAttribute { name, fields });
        }
        Ok(out)
    }

    fn name_types(&mut self, missing_types: Option<&mut IndexSet<String>>) -> Result<()> {
        let mut tbn: CaseInsensitiveDict<TypeRef> = CaseInsensitiveDict::new();
        for t in &self.file.types {
            let (name, code) = {
                let b = t.borrow();
                (b.to_string(), b.code)
            };
            if let Some(known) = self.known_type_names.get_mut(&code) {
                known.shift_remove(&name);
            }
            tbn.insert(&name, t.clone());
        }
        let Some(missing) = missing_types else {
            self.file.types_by_name = tbn;
            return Ok(());
        };
        if missing.is_empty() {
            self.file.types_by_name = tbn;
            return Ok(());
        }
        let types = &mut self.file.types;
        let add_type = |tbn: &mut CaseInsensitiveDict<TypeRef>, types: &mut Vec<TypeRef>, name: &str, t: IFPSType| -> TypeRef {
            let t = t.into_ref();
            tbn.insert(name, t.clone());
            types.push(t.clone());
            t
        };
        let unicode = self.file.unicode;
        let make_string = |tbn: &mut CaseInsensitiveDict<TypeRef>, types: &mut Vec<TypeRef>, name: &str| -> TypeRef {
            if let Some(t) = tbn.get(name) {
                return t.clone();
            }
            let code = if unicode { TC::UnicodeString } else { TC::AnsiString };
            // `tbn.values()` of Python resolves every key through the case-folded map, so a stale
            // spelling yields the current value; `CaseInsensitiveDict::values` would not.
            let found = tbn.keys().filter_map(|k| tbn.get(k)).find(|t| t.borrow().code == code).cloned();
            match found {
                None => add_type(tbn, types, name, IFPSType::with_symbol(code, TypeKind::TPrimitive, name)),
                Some(t) => {
                    tbn.insert(name, t.clone());
                    t
                }
            }
        };
        let names: Vec<String> = tbn.keys().cloned().collect();
        for name in names {
            missing.shift_remove(&name);
        }
        if missing.contains("TGUID") {
            for n in ["LongWord", "Word", "Byte"] {
                missing.insert(n.to_string());
            }
        }
        for code in TC::ALL {
            let name = code.name();
            if !missing.contains(name) {
                continue;
            }
            missing.shift_remove(name);
            add_type(&mut tbn, types, name, IFPSType::with_symbol(code, TypeKind::TPrimitive, name));
        }
        for (code, names) in &self.known_type_names {
            for name in names {
                if !missing.contains(name.as_str()) {
                    continue;
                }
                missing.shift_remove(name.as_str());
                add_type(&mut tbn, types, name, IFPSType::with_symbol(*code, TypeKind::TPrimitive, name));
            }
        }
        for name in [
            "TVarType",
            "TInputQueryWizardPage",
            "TInputOptionWizardPage",
            "TInputDirWizardPage",
            "TInputFileWizardPage",
            "TOutputMsgWizardPage",
            "TOutputMsgMemoWizardPage",
            "TOutputProgressWizardPage",
            "TOutputMarqueeProgressWizardPage",
            "TDownloadWizardPage",
            "ExtractionWizardPage",
            "TWizardPage",
            "TSetupForm",
            "TComponent",
            "TNewNotebookPage",
        ] {
            if !missing.contains(name) {
                continue;
            }
            add_type(&mut tbn, types, name, IFPSType::with_symbol(TC::Class, TypeKind::TClass { name: name.into() }, name));
        }
        if missing.contains("String") {
            make_string(&mut tbn, types, "String");
        }
        if missing.contains("TArrayOfString") {
            let s = make_string(&mut tbn, types, "String");
            add_type(&mut tbn, types, "TArrayOfString", IFPSType::new(TC::Array, TypeKind::TArray { type_: s }));
        }
        if missing.contains("IUnknown") {
            let uuid = [0, 0, 0, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
            add_type(&mut tbn, types, "IUnknown", IFPSType::new(TC::Interface, TypeKind::TInterface { uuid }));
        }
        if missing.contains("TGUID") {
            let get = |tbn: &CaseInsensitiveDict<TypeRef>, n: &str| tbn.get(n).cloned().ok_or_else(|| Error::Key(n.into()));
            let byte = get(&tbn, "Byte")?;
            let members = vec![
                get(&tbn, "LongWord")?,
                get(&tbn, "Word")?,
                get(&tbn, "Word")?,
                IFPSType::new(TC::StaticArray, TypeKind::TStaticArray { type_: byte, size: 8, offset: None }).into_ref(),
            ];
            add_type(&mut tbn, types, "TGUID", IFPSType::with_symbol(TC::Record, TypeKind::TRecord { members }, "TGUID"));
        }
        self.file.types_by_name = tbn;
        Ok(())
    }

    fn load_functions(&mut self, reader: &mut StructReader) -> Result<()> {
        let count = self.file.count_functions;
        let width = format!("{:X}", count).len();
        let max_argc = self.data.len() / ARGUMENT_SIZE;
        let mut dll_imports: Vec<(usize, &[u8])> = Vec::new();
        let mut raw_bodies: Vec<Option<&[u8]>> = Vec::new();

        for k in 0..count {
            let mut decl = None;
            let mut body = None;
            let mut name = format!("F{:0w$X}", k, w = width);
            let tags = reader.u8()?;
            let mut attributes = None;
            let exported = tags & ftag::EXPORTED != 0;
            let mut spec: Option<&[u8]> = None;
            if tags & ftag::EXTERNAL != 0 {
                name = reader.read_length_prefixed_ascii(8)?;
                if exported {
                    let s = reader.read_length_prefixed(32, 1)?;
                    spec = Some(s);
                    if !s.starts_with(b"dll:") {
                        decl = Some(DeclSpec::parse_f(&mut StructReader::new(s), 0, max_argc)?);
                    }
                }
            } else {
                let offset = reader.u32()? as usize;
                let length = reader.u32()? as usize;
                if exported {
                    name = reader.read_length_prefixed_ascii(32)?;
                    let e = reader.read_length_prefixed(32, 1)?;
                    decl = Some(DeclSpec::parse_e(e, self.types())?);
                }
                let start = offset.min(self.data.len());
                let end = start.saturating_add(length).min(self.data.len());
                body = Some(&self.data[start..end]);
            }
            if tags & ftag::HAS_ATTRS != 0 {
                attributes = Some(self.read_attributes(reader)?);
            }
            let has_decl = decl.is_some();
            let mut f = Function::new(name, decl);
            f.attributes = attributes;
            let index = self.file.functions.len();
            self.file.functions.push(Rc::new(RefCell::new(f)));
            raw_bodies.push(body);
            if !has_decl {
                if let Some(s) = spec {
                    dll_imports.push((index, s));
                }
            }
        }

        for (index, body) in raw_bodies.iter().enumerate() {
            let Some(body) = body else { continue };
            if body.is_empty() {
                self.file.functions[index].borrow_mut().body = Some(Vec::new());
                continue;
            }
            let void = self.file.functions[index].borrow().decl.as_ref().map(|d| d.void).unwrap_or(false);
            let code = self.parse_bytecode(body, void)?;
            self.file.functions[index].borrow_mut().body = Some(code);
        }

        let mut calls: HashMap<usize, Vec<CallSite>> = HashMap::new();
        let functions = self.file.functions.clone();
        for function in &functions {
            let mut fb = function.borrow_mut();
            let Some(body) = fb.body.as_mut() else { continue };
            for k in 0..body.len() {
                if body[k].opcode != Op::Call {
                    continue;
                }
                let index = body[k].operands.first().and_then(Arg::as_int).unwrap_or(-1);
                let callee = usize::try_from(index)
                    .ok()
                    .and_then(|i| functions.get(i))
                    .ok_or_else(|| Error::Index("list index out of range".into()))?;
                body[k].operands[0] = Arg::Function(callee.clone());
                let pops = body[k + 1..].iter().take_while(|a| a.opcode == Op::Pop).count();
                let result = k > 0 && body[k - 1].opcode == Op::PushVar;
                calls.entry(index as usize).or_default().push(CallSite { result, pops });
            }
        }

        self.load_dll_imports(&dll_imports, &calls, max_argc)?;

        let mut missing_types: IndexSet<String> = IndexSet::new();
        let mut signatures: Vec<(usize, &'static IFPSSignature)> = Vec::new();

        for (index, function) in functions.iter().enumerate() {
            {
                let mut fb = function.borrow_mut();
                let is_external = fb.body.is_none();
                let name = fb.name();
                if let Some(decl) = fb.decl.as_mut() {
                    if decl.parameters.is_empty()
                        && decl.module.as_deref().map(|m| m.is_empty()).unwrap_or(true)
                        && decl.classname.as_deref().map(|m| m.is_empty()).unwrap_or(true)
                        && is_external
                    {
                        if let Some(builtin) = builtin_parameters(&casefold(&name)) {
                            decl.parameters = builtin
                                .iter()
                                .map(|(n, c)| DeclSpecParam { const_: *c, type_: None, name: Some(n.to_string()) })
                                .collect();
                        }
                    }
                }
            }
            let Some(signature) = self.signature(function, &mut missing_types)? else { continue };
            let mut fb = function.borrow_mut();
            if fb.decl.is_none() {
                let void = signature.void || calls.get(&index).map(|c| c.iter().any(|call| !call.result)).unwrap_or(false);
                fb.decl = Some(DeclSpec::new(void, signature.parameters.iter().map(|p| DeclSpecParam::new(p.const_)).collect()));
            }
            fb.symbol = signature.name.to_string();
            let decl = fb.decl.as_mut().unwrap();
            decl.name = Some(signature.name.to_string());
            if !shapes_agree(decl, signature) {
                continue;
            }
            signatures.push((index, signature));
            for (old, new) in decl.parameters.iter().zip(signature.parameters) {
                if let Some(t) = &old.type_ {
                    t.borrow_mut().symbol = new.type_.map(str::to_string);
                } else {
                    let Some(nt) = new.type_ else {
                        // Python looks up None in a CaseInsensitiveDict here and fails with an
                        // AttributeError (see bugs/inno_I.md).
                        return Err(Error::Value("'NoneType' object has no attribute 'casefold'".into()));
                    };
                    if let Some(t) = self.file.types_by_name.get(nt) {
                        t.borrow_mut().symbol = Some(nt.to_string());
                    } else {
                        missing_types.insert(nt.to_string());
                    }
                }
            }
            if let Some(sr) = signature.return_type {
                let dr = decl.return_type.clone().or_else(|| self.file.types_by_name.get(sr).cloned());
                match dr {
                    Some(dr) => dr.borrow_mut().symbol = Some(sr.to_string()),
                    None => {
                        missing_types.insert(sr.to_string());
                    }
                }
            }
        }

        self.name_types(Some(&mut missing_types))?;

        for (index, signature) in signatures {
            let mut fb = functions[index].borrow_mut();
            let decl = fb.decl.as_mut().unwrap();
            for (old, new) in decl.parameters.iter_mut().zip(signature.parameters) {
                if old.type_.is_none() {
                    let Some(nt) = new.type_ else {
                        return Err(Error::Value("'NoneType' object has no attribute 'casefold'".into()));
                    };
                    old.type_ = self.file.types_by_name.get(nt).cloned();
                }
                if !new.name.is_empty() {
                    old.name = Some(new.name.to_string());
                }
            }
            if let Some(rt) = signature.return_type {
                if decl.return_type.is_none() {
                    decl.return_type = self.file.types_by_name.get(rt).cloned();
                }
            }
        }
        Ok(())
    }

    /// `_load_dll_imports`: parses the declarations of the DLL imports. Unless the caller gave the
    /// count of load flags, it is the one that the calls of the imports contradict least, then
    /// the one that leaves the fewest extra pops after the calls, then the larger one.
    fn load_dll_imports(&mut self, imports: &[(usize, &[u8])], calls: &HashMap<usize, Vec<CallSite>>, max_argc: usize) -> Result<()> {
        let parse = |load_flags: u32| -> Result<Vec<DeclSpec>> {
            imports.iter().map(|(_, spec)| DeclSpec::parse_f(&mut StructReader::new(spec), load_flags, max_argc)).collect()
        };
        let decls = match self.file.load_flags {
            Some(lf) => parse(lf)?,
            None => {
                let mut best: Option<((usize, i64, i64), Vec<DeclSpec>)> = None;
                for count in 0..3u32 {
                    let Ok(candidate) = parse(count) else { continue };
                    let mut contradictions = 0usize;
                    let mut slack = 0i64;
                    for ((index, _), decl) in imports.iter().zip(&candidate) {
                        for call in calls.get(index).map(Vec::as_slice).unwrap_or(&[]) {
                            if call.contradicts(decl) {
                                contradictions += 1;
                            } else {
                                slack += call.slack(decl);
                            }
                        }
                    }
                    let key = (contradictions, slack, -(count as i64));
                    if best.as_ref().map(|(k, _)| key < *k).unwrap_or(true) {
                        best = Some((key, candidate));
                    }
                }
                match best {
                    Some((_, d)) => d,
                    None => {
                        return Err(Error::Value(
                            "The declarations of the DLL imports do not parse with any count of load flags.".into(),
                        ))
                    }
                }
            }
        };
        for ((index, _), decl) in imports.iter().zip(decls) {
            self.file.functions[*index].borrow_mut().decl = Some(decl);
        }
        Ok(())
    }

    /// `_signature`: the declaration that Inno Setup documents for the given function.
    fn signature(&self, function: &FunctionRef, missing_types: &mut IndexSet<String>) -> Result<Option<&'static IFPSSignature>> {
        let mut fb = function.borrow_mut();
        let name = fb.name();
        if fb.body.is_some() {
            return Ok(symbols::ifps_events().get(&name).copied());
        }
        if let Some(decl) = fb.decl.as_mut() {
            if decl.module.is_some() {
                return Ok(None);
            }
            if let Some(cn) = decl.classname.as_deref().filter(|c| !c.is_empty()) {
                let Some(info) = symbols::ifps_classes().classes.get(cn) else { return Ok(None) };
                if !self.file.types_by_name.contains_key(info.name) {
                    missing_types.insert(info.name.to_string());
                }
                decl.classname = Some(info.name.to_string());
                let Some(member) = decl.name.as_deref() else {
                    return Err(Error::Value("'NoneType' object has no attribute 'casefold'".into()));
                };
                return Ok(info.members.get(member).copied());
            }
        }
        Ok(symbols::ifps_api().get(&name).copied())
    }

    fn load_variables(&mut self, reader: &mut StructReader) -> Result<()> {
        for index in 0..self.file.count_variables {
            let code = reader.u32()?;
            let mut spec = Spec::Variable(VariableSpec::new(index as i64, VariableType::Global));
            if reader.u8()? & 1 != 0 {
                spec = Spec::Name(reader.read_length_prefixed_ascii(32)?);
            }
            let type_ = self.get_type(code)?;
            self.file.globals.push(VariableBase { type_, spec: Some(spec) });
        }
        Ok(())
    }

    fn read_operand(&mut self, reader: &mut StructReader, void: bool) -> Result<Operand> {
        let code = reader.u8()?;
        let ot = OperandType::from_int(code).ok_or_else(|| Error::Value(format!("{} is not a valid OperandType", code)))?;
        let mut operand = Operand { type_: ot, variable: None, value: None, index: None };
        match ot {
            OperandType::Variable => operand.variable = Some(IFPSFile::read_variable_spec(reader.u32()?, void)),
            OperandType::Value => operand.value = Some(self.read_value(reader)?),
            OperandType::IndexedByInt | OperandType::IndexedByVar => {
                operand.variable = Some(IFPSFile::read_variable_spec(reader.u32()?, void));
                let index = reader.u32()?;
                operand.index = Some(if ot == OperandType::IndexedByVar {
                    OperandIndex::Var(IFPSFile::read_variable_spec(index, void))
                } else {
                    OperandIndex::Int(index)
                });
            }
        }
        Ok(operand)
    }

    fn parse_bytecode(&mut self, data: &[u8], void: bool) -> Result<Vec<Instruction>> {
        let mut disassembly: Vec<Instruction> = Vec::new();
        let mut by_offset: HashMap<i64, usize> = HashMap::new();
        let mut reader = StructReader::new(data);
        while !reader.eof() {
            let addr = reader.tell();
            let cval = reader.u8()?;
            let code = Op::from_int(cval);
            let mut insn = Instruction::new(addr, code);
            let aryness = match code {
                Op::Assign => Some(2),
                Op::CallVar | Op::Dec | Op::Inc | Op::BooleanNot | Op::Neg | Op::IntegerNot => Some(1),
                Op::SetPtrToCopy | Op::SetPtr => Some(2),
                _ => None,
            };
            if let Some(n) = aryness {
                for _ in 0..n {
                    let op = self.read_operand(&mut reader, void)?;
                    insn.operands.push(Arg::Operand(op));
                }
            } else {
                match code {
                    Op::Ret | Op::Nop | Op::Pop => {}
                    Op::Calculate => {
                        let c = reader.u8()?;
                        insn.operator = Some(Operator::A(
                            AOp::from_int(c).ok_or_else(|| Error::Value(format!("{} is not a valid AOp", c)))?,
                        ));
                        for _ in 0..2 {
                            let op = self.read_operand(&mut reader, void)?;
                            insn.operands.push(Arg::Operand(op));
                        }
                    }
                    Op::Push | Op::PushVar => {
                        let op = self.read_operand(&mut reader, void)?;
                        insn.operands.push(Arg::Operand(op));
                    }
                    Op::Jump | Op::JumpFlag | Op::JumpPop1 | Op::JumpPop2 => {
                        let target = reader.i32()? as i64;
                        insn.operands.push(Arg::Int(reader.tell() as i64 + target));
                    }
                    Op::Call => insn.operands.push(Arg::Int(reader.u32()? as i64)),
                    Op::JumpTrue | Op::JumpFalse => {
                        let target = reader.i32()? as i64;
                        let val = self.read_operand(&mut reader, void)?;
                        insn.operands.push(Arg::Int(reader.tell() as i64 + target));
                        insn.operands.push(Arg::Operand(val));
                    }
                    Op::StackType => {
                        insn.operands.push(Arg::Variable(IFPSFile::read_variable_spec(reader.u32()?, void)));
                        insn.operands.push(Arg::Int(reader.u32()? as i64));
                    }
                    Op::PushType => insn.operands.push(Arg::Type(self.get_type(reader.u32()?)?)),
                    Op::Compare => {
                        let c = reader.u8()?;
                        insn.operator = Some(Operator::C(
                            COp::from_int(c).ok_or_else(|| Error::Value(format!("{} is not a valid COp", c)))?,
                        ));
                        for _ in 0..3 {
                            let op = self.read_operand(&mut reader, void)?;
                            insn.operands.push(Arg::Operand(op));
                        }
                    }
                    Op::SetFlag => {
                        let op = self.read_operand(&mut reader, void)?;
                        insn.operands.push(Arg::Operand(op));
                        insn.operands.push(Arg::Bool(reader.u8()? != 0));
                    }
                    Op::PushEH => {
                        let mut raw = [0i64; 4];
                        for r in raw.iter_mut() {
                            *r = reader.i32()? as i64;
                        }
                        let here = reader.tell() as i64;
                        for r in raw {
                            insn.operands.push(if r >= 0 { Arg::Int(r + here) } else { Arg::None });
                        }
                    }
                    Op::PopEH => insn.operands.push(Arg::Int(reader.u8()? as i64)),
                    Op::Invalid => return Err(Error::Value(format!("Unsupported opcode: 0x{:02X}", cval))),
                    _ => return Err(Error::Value(format!("Unhandled opcode: {}", code.name()))),
                }
            }
            let end = reader.tell();
            insn.encoded = data[addr..end].to_vec();
            by_offset.insert(addr as i64, disassembly.len());
            disassembly.push(insn);
        }
        for k in 0..disassembly.len() {
            if !disassembly[k].branches() {
                continue;
            }
            let target = disassembly[k].target().unwrap_or(-1);
            match by_offset.get(&target) {
                Some(&j) => disassembly[j].jumptarget = true,
                None => {
                    return Err(Error::Value(format!(
                        "The jump target of instruction {} at 0x{:X} is invalid; the invalid instruction is a {} to 0x{:X}.",
                        k,
                        disassembly[k].offset,
                        disassembly[k].opcode.name(),
                        target
                    )))
                }
            }
        }
        Ok(disassembly)
    }
}

impl fmt::Display for IFPSFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.disassembly(false, 12) {
            Ok(s) => f.write_str(&s),
            Err(_) => Err(fmt::Error),
        }
    }
}
