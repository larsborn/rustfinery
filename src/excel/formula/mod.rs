//! Port of `refinery.lib.excel.formula`: the AST model for formulas ([`model`]), the text parser
//! for OOXML formula sources ([`parse`]), the synthesizer that prints the model back as formula
//! text ([`synth`]), and the decoders that turn the RPN token streams of BIFF ([`biff`]) and XLSB
//! ([`xlsb`]) cells into the same model, on the shared stack machine of [`ptg`].
#![cfg(any(not(office_only), office_formula))]

pub mod biff;
pub mod functions;
pub mod model;
pub mod parse;
pub mod ptg;
pub mod synth;
pub mod xlsb;

pub use biff::{BiffRpnContext, BiffRpnDecoder};
pub use model::{FormulaKind, Xl, XlBinaryOperator, XlRow, XlTree, XlUnaryOperator};
pub use parse::{parse_formula, parse_formula_framed, parse_formula_tree, International};
pub use ptg::{RpnContext, RpnError};
pub use synth::{synthesize_formula, FormulaSynthesizer};
pub use xlsb::XlsbRpnDecoder;
