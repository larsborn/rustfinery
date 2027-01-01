//! Frame counting where only `&JsTree` is at hand.
//!
//! The reference counts every Python frame against one recursion limit; the port counts them on
//! the tree (`Tree::enter/leave/probe`, see `src/scripts/base/README.md`), which needs
//! `&mut JsTree`. Most queries of the JS analysis (every `&self` method of `SemanticModel`, the
//! free functions of `analysis::model`) only read the tree and take `&JsTree`. They count their
//! frames here instead:
//!
//! - [`set_limit`] replaces `tree.set_frame_limit` in JS code: it sets the limit on the tree and
//!   remembers it for this thread (the tree has no getter for it).
//! - [`enter`] / [`leave`] / [`probe`] count frames on top of `tree.frame_depth()` in a
//!   per-thread shadow depth. While a `&JsTree` query runs, nobody holds `&mut JsTree`, so the
//!   shadow depth is zero whenever the tree counts frames itself, and the sum is the depth of the
//!   reference.
//! - A query that runs out of frames cannot note the failure on the tree; it is kept here as
//!   pending. [`failed`] answers for both, and [`settle`] moves a pending failure onto the tree.
//!   Code that holds `&mut JsTree` after calling a `&JsTree` query that may recurse calls
//!   `settle` (the transformers, the pipeline at every pass boundary, the unit at its end) before
//!   it reads `tree.failed()`; code that only has `&JsTree` reads [`failed`].
//!
//! Proposed for the base (needs outside `js/**`): `Tree::frame_limit()`, or `Cell`-based
//! `&self` versions of `enter/leave/probe/fail`, which would make this module a thin alias.

use std::cell::Cell;

use crate::scripts::base::tree::Failure;
use crate::scripts::js::model::JsTree;

thread_local! {
    static LIMIT: Cell<usize> = const { Cell::new(usize::MAX) };
    static SHADOW: Cell<usize> = const { Cell::new(0) };
    static PENDING: Cell<bool> = const { Cell::new(false) };
}

/// `tree.set_frame_limit(limit, used)`, remembering the limit for [`enter`]. Also clears the
/// shadow depth and a pending failure of an earlier run on this thread.
pub fn set_limit(tree: &mut JsTree, limit: usize, used: usize) {
    tree.set_frame_limit(limit, used);
    LIMIT.with(|l| l.set(limit));
    SHADOW.with(|s| s.set(0));
    PENDING.with(|p| p.set(false));
}

/// The limit set last with [`set_limit`] on this thread (`usize::MAX` if none).
pub fn limit() -> usize {
    LIMIT.with(|l| l.get())
}

/// The depth of the reference: the tree's depth plus the shadow depth.
pub fn depth(tree: &JsTree) -> usize {
    tree.frame_depth() + SHADOW.with(|s| s.get())
}

/// Whether the work failed: on the tree, or pending here.
pub fn failed(tree: &JsTree) -> bool {
    tree.failed() || PENDING.with(|p| p.get())
}

/// Enters `frames` frames of the reference from a `&JsTree` query. `false` when the reference
/// raises `RecursionError` here (noted as pending) or the work failed already; every `true` is
/// answered by one [`leave`].
#[must_use]
pub fn enter(tree: &JsTree, frames: usize) -> bool {
    if failed(tree) {
        return false;
    }
    if depth(tree) + frames > limit() {
        PENDING.with(|p| p.set(true));
        return false;
    }
    SHADOW.with(|s| s.set(s.get() + frames));
    true
}

pub fn leave(frames: usize) {
    SHADOW.with(|s| s.set(s.get() - frames));
}

/// Whether a leaf call `frames` deep fits below the limit; notes the failure as pending where
/// it does not.
pub fn probe(tree: &JsTree, frames: usize) -> bool {
    if enter(tree, frames) {
        leave(frames);
        true
    } else {
        false
    }
}

/// Moves a pending failure onto the tree. Returns whether the tree has failed.
pub fn settle(tree: &mut JsTree) -> bool {
    if PENDING.with(|p| p.replace(false)) {
        tree.fail(Failure::Recursion);
    }
    tree.failed()
}
