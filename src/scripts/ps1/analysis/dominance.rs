//! Dominance over the per-body control-flow graphs of one PowerShell script: a port of
//! `refinery.lib.scripts.ps1.analysis.dominance`. The relation itself is language-neutral and
//! lives in [`crate::scripts::base::analysis::dominance`]; this only builds it over the script's
//! control-flow model.

use std::rc::Rc;

use crate::scripts::base::analysis::cfg::Flow;
use crate::scripts::base::analysis::dominance::DominatorModel;
use crate::scripts::ps1::model::Ps1;

/// `build_dominance`: the dominator relations for a script's per-body control-flow graphs, over
/// its cached `control_flow` model.
pub fn build_dominance<F: Flow<Ps1>>(control_flow: Rc<F>) -> DominatorModel<Ps1, F> {
    DominatorModel::new(control_flow)
}
