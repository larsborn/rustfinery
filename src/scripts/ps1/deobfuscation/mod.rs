//! PowerShell AST deobfuscation transforms: a port of `refinery.lib.scripts.ps1.deobfuscation`.

pub mod aliases;
pub mod constants;
pub mod deadcode;
pub mod emulator;
pub mod expandable;
pub mod folding;
pub mod helpers;
pub mod iexinline;
pub mod pipeline;
pub mod reflection;
pub mod removal;
pub mod rename;
pub mod securestring;
pub mod simplify;
pub mod substitution;
pub mod typecast;
pub mod unflatten;
pub mod unused;
pub mod typenames;
pub mod wildcards;

pub use pipeline::deobfuscate;
