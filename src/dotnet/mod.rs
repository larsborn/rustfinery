//! .NET metadata, resources, signatures and CIL.
//!
//! A port of `refinery.lib.dotnet`.

pub mod codepath;
pub mod deserialize;
pub mod disassembler;
pub mod error;
pub mod header;
pub mod pe;
pub mod reader;
pub mod resources;
pub mod signatures;

/// `integer_from_ldc`: the integer that the bytes of an `ldc.i4` instruction load.
pub fn integer_from_ldc(ins: &[u8]) -> i64 {
    match ins {
        [b] => *b as i64 - 0x16,
        [0x1F, b, ..] => *b as i64,
        [_, rest @ ..] => rest.iter().rev().fold(0i64, |acc, b| acc << 8 | *b as i64),
        [] => 0,
    }
}
