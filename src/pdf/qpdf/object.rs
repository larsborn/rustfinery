//! The objects of qpdf: `QPDFObjectHandle` with the value types that a document can contain.
//!
//! An indirect object is referred to by [`Obj::Ref`]; its value lives in the object cache of
//! the document. Dictionaries keep their keys sorted, as the `std::map` of qpdf does, and keep
//! entries whose value is null, which most accessors treat as absent.

use std::collections::BTreeMap;

pub type ObjGen = (i32, i32);

pub type Dict = BTreeMap<Vec<u8>, Obj>;

#[derive(Clone, Debug, PartialEq)]
pub enum Obj {
    Null,
    Bool(bool),
    Int(i64),
    /// A real number as the text of its token.
    Real(Vec<u8>),
    /// A name with its leading slash, after the decoding of `#xx` escapes.
    Name(Vec<u8>),
    Str(Vec<u8>),
    Array(Vec<Obj>),
    Dict(Dict),
    Ref(i32, i32),
    Stream(Box<Stream>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Stream {
    pub og: ObjGen,
    pub dict: Dict,
    /// Where the data of the stream begins in the input, and its length.
    pub offset: usize,
    pub length: usize,
}

impl Obj {
    pub fn name(text: &str) -> Obj {
        Obj::Name(text.as_bytes().to_vec())
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Obj::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub fn is_name(&self, text: &str) -> bool {
        matches!(self, Obj::Name(n) if n == text.as_bytes())
    }

    pub fn is_scalar(&self) -> bool {
        !matches!(self, Obj::Array(_) | Obj::Dict(_) | Obj::Stream(_) | Obj::Ref(..))
    }
}
