//! Port of `trace.py`: one step per executed cell, with its status and output level.

use super::commands::XlmSeverity;

/// `XlmStatus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum XlmStatus {
    FullEvaluation,
    PartialEvaluation,
    Error,
    NotImplemented,
    End,
    Branching,
    FullBranching,
    Ignored,
}

impl XlmStatus {
    /// The member name (`status.name`).
    pub fn name(self) -> &'static str {
        match self {
            XlmStatus::FullEvaluation => "FullEvaluation",
            XlmStatus::PartialEvaluation => "PartialEvaluation",
            XlmStatus::Error => "Error",
            XlmStatus::NotImplemented => "NotImplemented",
            XlmStatus::End => "End",
            XlmStatus::Branching => "Branching",
            XlmStatus::FullBranching => "FullBranching",
            XlmStatus::Ignored => "Ignored",
        }
    }
}

/// `XlmStep`.
#[derive(Clone, Debug, PartialEq)]
pub struct XlmStep {
    pub sheet: String,
    pub row: i64,
    pub col: i64,
    pub status: XlmStatus,
    pub text: String,
    pub indent: i64,
    pub severity: XlmSeverity,
}

/// `visible_steps` as a predicate over one step, for the given output level.
pub fn step_visible(step: &XlmStep, level: i64) -> bool {
    let level = level.min(XlmSeverity::Important.value());
    step.status != XlmStatus::Ignored && step.severity.value() >= level
}

/// `visible_steps`.
pub fn visible_steps(steps: impl IntoIterator<Item = XlmStep>, level: i64) -> Vec<XlmStep> {
    steps.into_iter().filter(|s| step_visible(s, level)).collect()
}
