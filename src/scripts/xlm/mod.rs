//! Port of `refinery.lib.scripts.xlm`: the Excel 4 macro (XLM) interpreter.
//!
//! The interpreter is strictly in-process: the "system" commands (files, `CALL`, `REGISTER`,
//! the Kernel32 pseudo-commands) only change emulated state ([`memory`]).
//!
//! Layout: [`values`] (value algebra), [`references`], [`names`], [`memory`], [`environment`],
//! [`blocks`], [`commands`], [`trace`], [`model`] and [`view`] (the workbook the interpreter
//! reads), [`evaluate`] and [`engine`] (the interpreter), [`handlers`] (one file per handler
//! family), [`guess`] (the day guess), [`deobfuscation`] (static folding and dead code removal),
//! and [`pyops`] (Python semantics the reference relies on).
#![cfg(any(not(office_only), office_xlm))]

pub mod blocks;
pub mod commands;
pub mod deobfuscation;
pub mod engine;
pub mod environment;
pub mod evaluate;
pub mod guess;
pub mod handlers;
pub mod memory;
pub mod model;
pub mod names;
pub mod pyops;
pub mod references;
pub mod trace;
pub mod values;
pub mod view;
pub mod workbook;

pub use commands::{severity, XlmSeverity};
pub use engine::XlmEngine;
pub use environment::XlmEnvironment;
pub use model::{XlmCell, XlmMacrosheet};
pub use names::{XlmNameEntry, XlmNameTable};
pub use references::{expand_range, resolve_reference, XlmArrival, XlmCursor};
pub use trace::{visible_steps, XlmStatus, XlmStep};
pub use values::{apply_binary, concat, condition, unwrap_literal, wrap_literal, XlmData, XlmOutcome, XlmReference, XlmValue};
pub use view::XlmView;
