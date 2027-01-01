//! Parser for the signature blobs of .NET metadata (ECMA-335 II.23.2).
//!
//! A port of `refinery.lib.dotnet.signatures`.

use crate::dotnet::error::{DnError, DnResult};
use crate::dotnet::reader::DnReader;

pub mod element {
    pub const VOID: u8 = 0x01;
    pub const BOOLEAN: u8 = 0x02;
    pub const CHAR: u8 = 0x03;
    pub const I1: u8 = 0x04;
    pub const U1: u8 = 0x05;
    pub const I2: u8 = 0x06;
    pub const U2: u8 = 0x07;
    pub const I4: u8 = 0x08;
    pub const U4: u8 = 0x09;
    pub const I8: u8 = 0x0A;
    pub const U8: u8 = 0x0B;
    pub const R4: u8 = 0x0C;
    pub const R8: u8 = 0x0D;
    pub const STRING: u8 = 0x0E;
    pub const PTR: u8 = 0x0F;
    pub const BY_REF: u8 = 0x10;
    pub const VALUE_TYPE: u8 = 0x11;
    pub const CLASS: u8 = 0x12;
    pub const VAR: u8 = 0x13;
    pub const ARRAY: u8 = 0x14;
    pub const GENERIC_INST: u8 = 0x15;
    pub const TYPED_BY_REF: u8 = 0x16;
    pub const I: u8 = 0x18;
    pub const U: u8 = 0x19;
    pub const FN_PTR: u8 = 0x1B;
    pub const OBJECT: u8 = 0x1C;
    pub const SZ_ARRAY: u8 = 0x1D;
    pub const MVAR: u8 = 0x1E;
    pub const CMOD_REQD: u8 = 0x1F;
    pub const CMOD_OPT: u8 = 0x20;
    pub const INTERNAL: u8 = 0x21;
    pub const SENTINEL: u8 = 0x41;
    pub const PINNED: u8 = 0x45;
}

use element::*;

/// The name of a member of `ElementType`, or `None` for a value that is no member.
pub fn element_type_name(et: u8) -> Option<&'static str> {
    Some(match et {
        VOID => "Void",
        BOOLEAN => "Boolean",
        CHAR => "Char",
        I1 => "I1",
        U1 => "U1",
        I2 => "I2",
        U2 => "U2",
        I4 => "I4",
        U4 => "U4",
        I8 => "I8",
        U8 => "U8",
        R4 => "R4",
        R8 => "R8",
        STRING => "String",
        PTR => "Ptr",
        BY_REF => "ByRef",
        VALUE_TYPE => "ValueType",
        CLASS => "Class",
        VAR => "Var",
        ARRAY => "Array",
        GENERIC_INST => "GenericInst",
        TYPED_BY_REF => "TypedByRef",
        I => "I",
        U => "U",
        FN_PTR => "FnPtr",
        OBJECT => "Object",
        SZ_ARRAY => "SzArray",
        MVAR => "MVar",
        CMOD_REQD => "CModReqD",
        CMOD_OPT => "CModOpt",
        INTERNAL => "Internal",
        SENTINEL => "Sentinel",
        PINNED => "Pinned",
        _ => return None,
    })
}

/// `_PRIMITIVE_INFO`: the name and the size in bytes of a primitive type.
fn primitive_info(et: u8) -> Option<(&'static str, Option<u32>)> {
    Some(match et {
        VOID => ("Void", Some(0)),
        BOOLEAN => ("Boolean", Some(1)),
        CHAR => ("Char", Some(2)),
        I1 => ("SByte", Some(1)),
        U1 => ("Byte", Some(1)),
        I2 => ("Int16", Some(2)),
        U2 => ("UInt16", Some(2)),
        I4 => ("Int32", Some(4)),
        U4 => ("UInt32", Some(4)),
        I8 => ("Int64", Some(8)),
        U8 => ("UInt64", Some(8)),
        R4 => ("Single", Some(4)),
        R8 => ("Double", Some(8)),
        STRING => ("String", None),
        TYPED_BY_REF => ("TypedByRef", None),
        I => ("IntPtr", None),
        U => ("UIntPtr", None),
        OBJECT => ("Object", None),
        _ => return None,
    })
}

pub const SIGNATURE_KIND_FIELD: u8 = 0x6;
pub const SIGNATURE_KIND_LOCAL: u8 = 0x7;
pub const SIGNATURE_KIND_PROPERTY: u8 = 0x8;
pub const SIGNATURE_KIND_GENERIC_INST: u8 = 0xA;
pub const GENERIC_FLAG: u8 = 0x10;
pub const HAS_THIS_FLAG: u8 = 0x20;
pub const EXPLICIT_THIS: u8 = 0x40;

/// The signature of a type: the classes that derive from `TypeSig`.
#[derive(Clone, Debug, PartialEq)]
pub enum TypeSig {
    Primitive { element_type: u8 },
    TypeDefOrRef { element_type: u8, table_id: u32, row_index: u32 },
    SzArray(Box<TypeSig>),
    Array { element: Box<TypeSig>, rank: u32, sizes: Vec<u32>, lower_bounds: Vec<i64> },
    GenericInst { generic_type: Box<TypeSig>, type_arguments: Vec<TypeSig> },
    Pointer(Box<TypeSig>),
    ByRef(Box<TypeSig>),
    GenericVar(u32),
    GenericMVar(u32),
    CustomMod { modifier: Box<TypeSig>, required: bool, inner: Box<TypeSig> },
    Pinned(Box<TypeSig>),
    FnPtr(Box<MethodSig>),
    Sentinel,
}

impl TypeSig {
    /// The name of the Python class.
    pub fn class_name(&self) -> &'static str {
        match self {
            TypeSig::Primitive { .. } => "PrimitiveTypeSig",
            TypeSig::TypeDefOrRef { .. } => "TypeDefOrRefSig",
            TypeSig::SzArray(_) => "SzArrayTypeSig",
            TypeSig::Array { .. } => "ArrayTypeSig",
            TypeSig::GenericInst { .. } => "GenericInstTypeSig",
            TypeSig::Pointer(_) => "PointerTypeSig",
            TypeSig::ByRef(_) => "ByRefTypeSig",
            TypeSig::GenericVar(_) => "GenericVarSig",
            TypeSig::GenericMVar(_) => "GenericMVarSig",
            TypeSig::CustomMod { .. } => "CustomModTypeSig",
            TypeSig::Pinned(_) => "PinnedTypeSig",
            TypeSig::FnPtr(_) => "FnPtrTypeSig",
            TypeSig::Sentinel => "SentinelTypeSig",
        }
    }

    pub fn element_type(&self) -> u8 {
        match self {
            TypeSig::Primitive { element_type } | TypeSig::TypeDefOrRef { element_type, .. } => *element_type,
            TypeSig::SzArray(_) => SZ_ARRAY,
            TypeSig::Array { .. } => ARRAY,
            TypeSig::GenericInst { .. } => GENERIC_INST,
            TypeSig::Pointer(_) => PTR,
            TypeSig::ByRef(_) => BY_REF,
            TypeSig::GenericVar(_) => VAR,
            TypeSig::GenericMVar(_) => MVAR,
            TypeSig::CustomMod { required: true, .. } => CMOD_REQD,
            TypeSig::CustomMod { required: false, .. } => CMOD_OPT,
            TypeSig::Pinned(_) => PINNED,
            TypeSig::FnPtr(_) => FN_PTR,
            TypeSig::Sentinel => SENTINEL,
        }
    }

    pub fn name(&self) -> String {
        match self {
            TypeSig::Primitive { element_type } => match primitive_info(*element_type) {
                Some((name, _)) => name.to_string(),
                None => element_type_name(*element_type).unwrap_or("").to_string(),
            },
            TypeSig::TypeDefOrRef { element_type, table_id, row_index } => {
                let prefix = if *element_type == VALUE_TYPE { "valuetype" } else { "class" };
                format!("{}({}:{})", prefix, table_id, row_index)
            }
            TypeSig::SzArray(element) => format!("{}[]", element.name()),
            // The reference writes one comma less than the rank asks for, see bugs/dotnet.md.
            TypeSig::Array { element, rank, .. } => {
                format!("{}[{}]", element.name(), ",".repeat((*rank as usize).saturating_sub(2)))
            }
            TypeSig::GenericInst { generic_type, type_arguments } => {
                let arguments: Vec<String> = type_arguments.iter().map(TypeSig::name).collect();
                format!("{}<{}>", generic_type.name(), arguments.join(", "))
            }
            TypeSig::Pointer(element) => format!("{}*", element.name()),
            TypeSig::ByRef(element) => format!("{}&", element.name()),
            TypeSig::GenericVar(index) => format!("!{}", index),
            TypeSig::GenericMVar(index) => format!("!!{}", index),
            TypeSig::CustomMod { inner, .. } => inner.name(),
            TypeSig::Pinned(element) => element.name(),
            TypeSig::FnPtr(_) => "method_ptr".to_string(),
            TypeSig::Sentinel => "...".to_string(),
        }
    }

    /// The size of a value of the type in bytes, if the type alone tells.
    pub fn byte_size(&self) -> Option<u32> {
        match self {
            TypeSig::Primitive { element_type } => primitive_info(*element_type).and_then(|(_, size)| size),
            TypeSig::CustomMod { inner, .. } => inner.byte_size(),
            TypeSig::Pinned(element) => element.byte_size(),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MethodSig {
    pub attributes: u8,
    pub return_type: TypeSig,
    pub param_types: Vec<TypeSig>,
    pub generic_param_count: u32,
}

/// A signature: the classes that derive from `CallingConventionSig`.
#[derive(Clone, Debug, PartialEq)]
pub enum Signature {
    Field { attributes: u8, field_type: TypeSig },
    Method(MethodSig),
    Property { attributes: u8, property_type: TypeSig, param_types: Vec<TypeSig> },
    LocalVar { attributes: u8, variable_types: Vec<TypeSig> },
    GenericInstMethod { attributes: u8, type_arguments: Vec<TypeSig> },
}

/// The depth at which the reference implementation runs into the recursion limit of Python.
const RECURSION_LIMIT: usize = 960;

fn read_type_def_or_ref_coded(reader: &mut DnReader) -> DnResult<(u32, u32)> {
    let coded = reader.read_dn_length_prefix()?;
    Ok((coded & 3, coded >> 2))
}

fn read_types(reader: &mut DnReader, count: u32, depth: usize) -> DnResult<Vec<TypeSig>> {
    let mut types = Vec::new();
    for _ in 0..count {
        types.push(read_type(reader, depth)?);
    }
    Ok(types)
}

fn read_type(reader: &mut DnReader, depth: usize) -> DnResult<TypeSig> {
    if depth > RECURSION_LIMIT {
        return Err(DnError::Recursion("maximum recursion depth exceeded".into()));
    }
    let depth = depth + 1;
    let et = reader.u8fast()?;
    Ok(match et {
        CMOD_REQD | CMOD_OPT => {
            let (table_id, row_index) = read_type_def_or_ref_coded(reader)?;
            let modifier = TypeSig::TypeDefOrRef { element_type: et, table_id, row_index };
            let inner = read_type(reader, depth)?;
            TypeSig::CustomMod { modifier: Box::new(modifier), required: et == CMOD_REQD, inner: Box::new(inner) }
        }
        PINNED => TypeSig::Pinned(Box::new(read_type(reader, depth)?)),
        et if primitive_info(et).is_some() => TypeSig::Primitive { element_type: et },
        VALUE_TYPE | CLASS => {
            let (table_id, row_index) = read_type_def_or_ref_coded(reader)?;
            TypeSig::TypeDefOrRef { element_type: et, table_id, row_index }
        }
        SZ_ARRAY => TypeSig::SzArray(Box::new(read_type(reader, depth)?)),
        ARRAY => {
            let element = read_type(reader, depth)?;
            let rank = reader.read_dn_length_prefix()?;
            let num_sizes = reader.read_dn_length_prefix()?;
            let mut sizes = Vec::new();
            for _ in 0..num_sizes {
                sizes.push(reader.read_dn_length_prefix()?);
            }
            let num_lo = reader.read_dn_length_prefix()?;
            let mut lower_bounds = Vec::new();
            for _ in 0..num_lo {
                lower_bounds.push(reader.read_dn_signed_compressed()?);
            }
            TypeSig::Array { element: Box::new(element), rank, sizes, lower_bounds }
        }
        GENERIC_INST => {
            let generic_type = read_type(reader, depth)?;
            let count = reader.read_dn_length_prefix()?;
            let type_arguments = read_types(reader, count, depth)?;
            TypeSig::GenericInst { generic_type: Box::new(generic_type), type_arguments }
        }
        PTR => TypeSig::Pointer(Box::new(read_type(reader, depth)?)),
        BY_REF => TypeSig::ByRef(Box::new(read_type(reader, depth)?)),
        VAR => TypeSig::GenericVar(reader.read_dn_length_prefix()?),
        MVAR => TypeSig::GenericMVar(reader.read_dn_length_prefix()?),
        FN_PTR => TypeSig::FnPtr(Box::new(read_method_sig(reader, depth)?)),
        SENTINEL => TypeSig::Sentinel,
        et if element_type_name(et).is_some() => TypeSig::Primitive { element_type: et },
        et => return Err(DnError::Value(format!("{} is not a valid ElementType", et))),
    })
}

fn read_method_sig(reader: &mut DnReader, depth: usize) -> DnResult<MethodSig> {
    let attributes = reader.u8fast()?;
    let mut generic_param_count = 0;
    if attributes & GENERIC_FLAG != 0 {
        generic_param_count = reader.read_dn_length_prefix()?;
    }
    let param_count = reader.read_dn_length_prefix()?;
    let return_type = read_type(reader, depth)?;
    let mut param_types = Vec::new();
    let mut params_read = 0;
    while params_read < param_count {
        let param = read_type(reader, depth)?;
        if param != TypeSig::Sentinel {
            params_read += 1;
        }
        param_types.push(param);
    }
    Ok(MethodSig { attributes, return_type, param_types, generic_param_count })
}

/// Parses a signature blob. The first byte decides the kind of the signature.
pub fn parse_signature(data: &[u8]) -> DnResult<Signature> {
    let Some(first) = data.first() else {
        return Err(DnError::Parser("Cannot parse an empty signature blob.".into()));
    };
    let mut reader = DnReader::new(data);
    let reader = &mut reader;
    match first & 0x0F {
        SIGNATURE_KIND_FIELD => {
            let attributes = reader.u8fast()?;
            Ok(Signature::Field { attributes, field_type: read_type(reader, 0)? })
        }
        SIGNATURE_KIND_LOCAL => {
            let attributes = reader.u8fast()?;
            let count = reader.read_dn_length_prefix()?;
            Ok(Signature::LocalVar { attributes, variable_types: read_types(reader, count, 0)? })
        }
        SIGNATURE_KIND_PROPERTY => {
            let attributes = reader.u8fast()?;
            let param_count = reader.read_dn_length_prefix()?;
            let property_type = read_type(reader, 0)?;
            let param_types = read_types(reader, param_count, 0)?;
            Ok(Signature::Property { attributes, property_type, param_types })
        }
        SIGNATURE_KIND_GENERIC_INST => {
            let attributes = reader.u8fast()?;
            let count = reader.read_dn_length_prefix()?;
            Ok(Signature::GenericInstMethod { attributes, type_arguments: read_types(reader, count, 0)? })
        }
        _ => Ok(Signature::Method(read_method_sig(reader, 0)?)),
    }
}
