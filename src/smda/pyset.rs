//! The iteration order of a CPython 3.13 `set` of integer pairs.
//!
//! smda iterates over the set `FunctionAnalysisState.code_refs` of `(from, to)` tuples when it
//! backtracks register calls, and the first path that resolves a register wins. The model of the
//! set is shared with other ports in `crate::pyset`.

pub use crate::pyset::PairSet;
