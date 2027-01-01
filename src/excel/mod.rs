//! Excel workbooks and formulas: a port of `refinery.lib.excel`.
//!
//! Every module file starts with `#![cfg(any(not(office_only), office_<area>))]`; see
//! `crate::ole` for what that is for. What `refinery/lib/excel/__init__.py` re-exports is
//! re-exported at the end of this file by the owners of the modules.
#![allow(unexpected_cfgs)]

pub mod biff;
pub mod common;
pub mod formula;
pub mod ooxml;
pub mod workbook;
pub mod xlsb;

#[cfg(any(not(office_only), office_formula))]
pub use common::{datetime_to_serial, rc2ref, ref2rc, serial_to_datetime, Cell, CellKind, ExcelFormatError, SheetKind};
#[cfg(any(not(office_only), office_formula))]
pub use formula::{parse_formula, synthesize_formula, FormulaSynthesizer, International, Xl, XlBinaryOperator, XlUnaryOperator};
#[cfg(any(not(office_only), office_xls))]
pub use workbook::{detect_format, open_workbook, ExcelFormat, ExcelSheet, ExcelWorkbook, XlError};
