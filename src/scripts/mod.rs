//! Lexers, parsers, models and deobfuscators for scripting languages.
//!
//! A port of `refinery.lib.scripts`. Each language is compiled with the Cargo feature of the
//! units that use it.

#[cfg(any(
    feature = "scripting-vba",
    feature = "scripting-php",
    feature = "scripting-au3",
    feature = "scripting-ps1",
    feature = "scripting-js",
    feature = "formats-office"
))]
pub mod base;
#[cfg(feature = "scripting-bat")]
pub mod bat;
#[cfg(all(feature = "scripting-ps1", feature = "scripting-vba", feature = "scripting-js"))]
pub mod guess;
#[cfg(feature = "scripting-vba")]
pub mod vba;
#[cfg(feature = "scripting-php")]
pub mod php;
#[cfg(feature = "scripting-au3")]
pub mod au3;
#[cfg(feature = "scripting-ps1")]
pub mod ps1;
#[cfg(feature = "scripting-js")]
pub mod js;
#[cfg(feature = "formats-office")]
pub mod xlm;
