//! Rustfinery: a re-implementation of Binary Refinery in Rust.

pub mod args;
pub mod asn1;
pub mod chunk;
pub mod chunks;
pub mod digest;
#[cfg(feature = "decompile")]
pub mod decompile;
// Port of capstone; implied by `formats-exe` and `sinks`, the groups of the units `opc` and `asm`.
#[cfg(feature = "disasm")]
pub mod disasm;
pub mod error;
#[cfg(feature = "formats-office")]
pub mod excel;
#[cfg(feature = "formats-office")]
pub mod ole;
pub mod dotnet;
// Port of refinery.lib.emulator with an x86 interpreter in place of unicorn; implied by `formats-exe`.
#[cfg(feature = "emulator")]
pub mod emulator;
pub mod executable;
pub mod extract;
pub mod format;
pub mod frame;
pub mod generated;
pub mod id;
#[cfg(feature = "formats")]
pub mod idb;
pub mod image;
#[cfg(any(feature = "formats", feature = "formats-archive"))]
pub mod inno;
pub mod json;
pub mod log;
pub mod meta;
pub mod nsis;
pub mod patterns;
pub mod pdf;
pub mod pipeline;
pub mod pycodecs;
pub mod pyexpr;
pub mod pylib;
pub mod pyre;
pub mod pyset;
pub mod random;
pub mod regex;
pub mod scripts;
#[cfg(feature = "smda")]
pub mod smda;
pub mod structures;
pub mod unit;
pub mod units;
pub mod value;
pub mod wire;
pub mod xml;

pub use chunk::Chunk;
pub use error::{Error, Result};
pub use value::Value;
