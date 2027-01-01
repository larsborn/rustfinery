//! The language `ps1`: a port of `refinery.lib.scripts.ps1`.

pub mod analysis;
pub mod ast;
pub mod canonical;
pub mod data;
pub mod deobfuscation;
pub mod dotnet;
pub mod lexer;
pub mod model;
pub mod options;
pub mod parser;
pub mod patterns;
pub mod precedence;
pub mod synth;
pub mod token;
