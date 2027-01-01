//! Port of `refinery.lib.inno.delphi`: behaviour of the Delphi run-time library that Inno Setup
//! scripts reach. The exceptions and messages are in [`errors`], the floating-point unit in
//! [`x87`], the text and parsing of numbers in [`numbers`], the platform differences in
//! [`runtime`], Delphi's Variants in [`variants`], the function `Format` in [`formatting`], and
//! the trimming of texts in [`strings`]. [`fraction::Fraction`] stands for Python's
//! `fractions.Fraction`.

pub mod decimal;
pub mod errors;
pub mod formatting;
pub mod fraction;
pub mod numbers;
pub mod runtime;
pub mod strings;
pub mod variants;
pub mod x87;

pub use errors::{DResult, DelphiError};
pub use fraction::Fraction;
