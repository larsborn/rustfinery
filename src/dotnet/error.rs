//! The failures of the .NET parsers.
//!
//! The variants are the exception classes that the reference implementation raises: its code
//! catches some of them selectively (`except (EOFError, IndexError, ParserException)`), so the
//! kind of a failure decides how parsing continues.

use std::fmt;

use crate::structures::ReadError;

#[derive(Clone, Debug, PartialEq)]
pub enum DnError {
    /// `refinery.lib.structures.EOF`: fewer bytes were available than requested.
    Eof { size: usize, rest: Vec<u8> },
    /// `IndexError`: the unchecked single byte read at the end of the data, among others.
    Index(String),
    /// `ParserException`, a `RuntimeError`.
    Parser(String),
    /// `ValueError`.
    Value(String),
    /// `UnicodeDecodeError`.
    Decode(String),
    /// `OverflowError`.
    Overflow(String),
    /// `KeyError`.
    Key(String),
    /// `AttributeError`: a part of the header that was not parsed is accessed.
    Attribute(String),
    /// `TypeError`.
    Type(String),
    /// `AssertionError`.
    Assertion(String),
    /// `RuntimeError`.
    Runtime(String),
    /// `RecursionError`.
    Recursion(String),
    /// `InvalidDotNetHeader`, a `ValueError`.
    InvalidHeader(String),
    /// `NoManagedResource`, an `AssertionError`.
    NoManagedResource,
    /// `UnknownInstruction` of the disassembler.
    UnknownInstruction(String),
    /// `DisassemblerException`.
    Disassembler(String),
    /// `struct.error`.
    Struct(String),
}

pub type DnResult<T> = std::result::Result<T, DnError>;

impl DnError {
    pub fn eof(size: usize, rest: &[u8]) -> DnError {
        DnError::Eof { size, rest: rest.to_vec() }
    }

    /// The error that `u8fast` raises at the end of the data.
    pub fn index() -> DnError {
        DnError::Index("index out of bounds on dimension 1".into())
    }

    pub fn invalid_header() -> DnError {
        DnError::InvalidHeader(".NET parsing failed: Corrupt header.".into())
    }

    pub fn is_eof(&self) -> bool {
        matches!(self, DnError::Eof { .. })
    }

    /// The name of the Python exception class.
    pub fn python_name(&self) -> &'static str {
        match self {
            DnError::Eof { .. } => "EOF",
            DnError::Index(_) => "IndexError",
            DnError::Parser(_) => "ParserException",
            DnError::Value(_) => "ValueError",
            DnError::Decode(_) => "UnicodeDecodeError",
            DnError::Overflow(_) => "OverflowError",
            DnError::Key(_) => "KeyError",
            DnError::Attribute(_) => "AttributeError",
            DnError::Type(_) => "TypeError",
            DnError::Assertion(_) => "AssertionError",
            DnError::Runtime(_) => "RuntimeError",
            DnError::Recursion(_) => "RecursionError",
            DnError::InvalidHeader(_) => "InvalidDotNetHeader",
            DnError::NoManagedResource => "NoManagedResource",
            DnError::UnknownInstruction(_) => "UnknownInstruction",
            DnError::Disassembler(_) => "DisassemblerException",
            DnError::Struct(_) => "error",
        }
    }
}

impl fmt::Display for DnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DnError::Eof { size, rest } => write!(
                f,
                "Unexpected end of buffer; attempted to read {} bytes, but got only {}.",
                size,
                rest.len()
            ),
            DnError::NoManagedResource => Ok(()),
            DnError::Index(m)
            | DnError::Parser(m)
            | DnError::Value(m)
            | DnError::Decode(m)
            | DnError::Overflow(m)
            | DnError::Key(m)
            | DnError::Attribute(m)
            | DnError::Type(m)
            | DnError::Assertion(m)
            | DnError::Runtime(m)
            | DnError::Recursion(m)
            | DnError::InvalidHeader(m)
            | DnError::UnknownInstruction(m)
            | DnError::Disassembler(m)
            | DnError::Struct(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for DnError {}

impl From<ReadError> for DnError {
    fn from(error: ReadError) -> DnError {
        match error {
            ReadError::Eof { size, rest } => DnError::Eof { size, rest },
            ReadError::Overflow(m) => DnError::Overflow(m),
            ReadError::Decode(m) => DnError::Decode(m),
            ReadError::Value(m) => DnError::Value(m),
            other => DnError::Runtime(other.to_string()),
        }
    }
}

impl From<DnError> for crate::Error {
    fn from(error: DnError) -> crate::Error {
        let message = error.to_string();
        match error {
            DnError::Index(_) => crate::Error::Index(message),
            DnError::Key(_) => crate::Error::Key(message),
            DnError::Type(_) => crate::Error::Type(message),
            DnError::Overflow(_) => crate::Error::Overflow(message),
            _ => crate::Error::Value(message),
        }
    }
}
