//! A port of `refinery.lib.scripts.js.deobfuscation.helpers`: the shared utilities of the
//! JavaScript deobfuscation passes. The two bridges between the tree and the value domain
//! ([`extract_literal_value`], [`value_to_node`]), the own-property read on values
//! ([`read_data_property`]), the questions about a value only the program can answer
//! ([`coerces_uninterceptably`]), the inliner of trivial functions, and the transformer bases of
//! the batched and pinned regimes.
//!
//! Parts: [`values`] (value domain, literals, `denoted_value`), [`syntax`] (shapes, bodies, edits,
//! landings), [`inline`] (inlining, substitution, renames, references), [`passes`] (transformer
//! bases). Everything is re-exported here.
//!
//! Port notes:
//! - `(bool, value)` answers are `Option<Value>`; a Python `type` is passed as its name
//!   ([`value_type_name`]).
//! - A `ModelCache` is a `Shared<ModelCache>`; an error a cache accessor answers is noted on the
//!   tree ([`fail_on`]) where the reference would raise it.
//! - The frames of the recursive functions are counted (`denoted_value`, `extract_literal_value`,
//!   `value_to_node`, `is_closed_expression`, the walk of `coerces_uninterceptably`); the leaf
//!   calls are not yet calibrated.

pub mod inline;
pub mod passes;
pub mod syntax;
pub mod values;

#[cfg(test)]
mod tests;

pub use inline::*;
pub use passes::*;
pub use syntax::*;
pub use values::*;

use crate::error::Result;
use crate::scripts::js::model::JsTree;

/// Runs `body` inside `frames` frames of the reference; `fallback` where the budget is spent.
pub(crate) fn framed<R>(tree: &mut JsTree, frames: usize, fallback: R, body: impl FnOnce(&mut JsTree) -> R) -> R {
    if !tree.enter(frames) {
        return fallback;
    }
    let result = body(tree);
    tree.leave(frames);
    result
}

/// A model of the shared cache (`cache.model`, `cache.effects`, ...), or `None` with the error
/// noted on the tree.
pub(crate) fn cached<T>(
    tree: &mut JsTree,
    cache: &crate::scripts::base::modelcache::Shared<crate::scripts::js::analysis::cache::ModelCache>,
    get: impl FnOnce(&mut crate::scripts::js::analysis::cache::ModelCache, &mut JsTree) -> Result<T>,
) -> Option<T> {
    let result = cache.with(|c| get(c, tree));
    fail_on(tree, result)
}

/// The value of a cache accessor, or `None` with the error noted on the tree (the reference
/// raises it).
pub(crate) fn fail_on<T>(tree: &mut JsTree, result: Result<T>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            tree.fail_with(error);
            None
        }
    }
}
