//! What a collection is written with between its elements where PowerShell coerces one to a
//! String: a port of `refinery.lib.scripts.ps1.analysis.separator`.

use crate::scripts::base::analysis::cfg::Flow;
use crate::scripts::base::NodeId;
use crate::scripts::ps1::model::{Ps1, Ps1Tree};

use super::dataflow::{FlowGraphs, ObservedWrite, VariableFlow};
use super::values::{collect_texts, invariant_text, read, Fact};

/// `OFS_NAME`: the key `$OFS` is filed under.
pub const OFS_NAME: &str = "ofs";

/// `OFS_FALLBACK`: what a join writes between two elements where nothing has written `$OFS`, or
/// where it was written `$null`.
pub const OFS_FALLBACK: &str = " ";

/// `output_field_separator_at`: the text a collection coerced to a String at `site` is written
/// with between its elements, or `None` where no single text is.
pub fn output_field_separator_at<F: Flow<Ps1> + FlowGraphs>(tree: &Ps1Tree, site: NodeId, flow: &VariableFlow<F>) -> Option<String> {
    match flow.write_observed_at(tree, OFS_NAME, site) {
        ObservedWrite::Unknown => None,
        ObservedWrite::Nothing => Some(OFS_FALLBACK.to_string()),
        ObservedWrite::Write(write) => separator_written_by(tree, write),
    }
}

/// `coerced_text_at`: the text an expression contributes where PowerShell coerces its value to a
/// String at `site`, or `None` where this names none.
pub fn coerced_text_at<F: Flow<Ps1> + FlowGraphs>(tree: &Ps1Tree, node: Option<NodeId>, site: NodeId, flow: &VariableFlow<F>) -> Option<String> {
    let parts = collect_texts(tree, node)?;
    if parts.len() < 2 {
        return Some(parts.concat());
    }
    let separator = output_field_separator_at(tree, site, flow)?;
    Some(parts.join(&separator))
}

/// `_separator_written_by`: the separator a write of `$OFS` establishes.
fn separator_written_by(tree: &Ps1Tree, write: NodeId) -> Option<String> {
    if !matches!(tree.kind(write), Ps1::Variable { .. }) {
        return None;
    }
    let assignment = tree.parent(write)?;
    let Ps1::AssignmentExpression { target, operator, value } = tree.kind(assignment) else {
        return None;
    };
    if *target != Some(write) || operator != "=" {
        return None;
    }
    let fact = read(tree, *value);
    if matches!(fact, Fact::Null) {
        return Some(OFS_FALLBACK.to_string());
    }
    invariant_text(&fact)
}
