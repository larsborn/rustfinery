//! A port of `refinery.lib.scripts.js.analysis.model`: the lexical semantic model of a script
//! (scopes, resolved bindings, def/use sets, and the facts of the whole program).
//!
//! The module of the reference is split into part files; everything is re-exported here, so a
//! Python name `refinery.lib.scripts.js.analysis.model.X` is `crate::scripts::js::analysis::model::X`.
//!
//! - [`binding`]: the enums, `Binding`, `AnnexBCopy`, `FunctionNames`, `Scope`, and the [`Arena`]
//!   that holds them (lines 291-781).
//! - [`free`], [`free_b`]: the module-level functions (lines 783-2290 and 3546-5232).
//! - [`units`]: the private helper classes kept across updates (lines 2290-3545).
//! - [`facts`]: `ModelOptions`, `GlobalInstalls`, `ProgramFacts`, `ProgramLayers`, `StoredAnswers`.
//! - [`semantic`]: the struct `SemanticModel`, `__init__` and its properties (to line 5332).
//! - `queries_a`, `queries_b`, `update`: the methods of `SemanticModel` (wave 2), each an
//!   `impl SemanticModel` block.
//!
//! Design (also in `temp/djs/API.md`, "analysis.model core"): the model holds no tree; queries
//! take `&self` plus the tree, memoize in `StoredAnswers` (interior mutability); the build and the
//! update take `&mut self`. Scopes, bindings and copies are arena indices.

pub mod binding;
pub mod facts;
pub mod free;
pub mod free_b;
mod queries_a;
mod queries_b;
pub mod semantic;
pub mod units;
mod update;
#[cfg(test)]
mod tests;

pub use binding::*;
pub use facts::*;
pub use free::*;
pub use free_b::*;
pub use semantic::SemanticModel;
pub use units::*;
