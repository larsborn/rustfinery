//! Port of `deobfuscation/`: the static passes that clean the macrosheet model for a listing:
//! constant folding ([`fold`]) and the removal of cells no formula leads to ([`deadcode`]).

pub mod deadcode;
pub mod fold;
pub mod program;

use super::view::XlmView;

/// `deobfuscate`: fold, then sweep.
pub fn deobfuscate(view: &mut XlmView, start_point: &str) {
    fold::fold(view);
    deadcode::sweep(view, start_point);
}
