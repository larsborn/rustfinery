//! Port of `model.py`: one `XlmMacrosheet` per macrosheet and one `XlmCell` per cell. The cells
//! live in an arena of the view (`CellId`), their formulas in the formula tree of the view.

use crate::excel::common::{column_letters, CellKind, SheetKind};
use crate::scripts::base::NodeId;

use super::values::XlmData;

/// The index of a cell in the arena of its view (`id(cell)` in the reference).
pub type CellId = usize;

/// `_ROW_FALL_THROUGH_LIMIT`.
pub const ROW_FALL_THROUGH_LIMIT: i64 = 10000;

/// `XlmCell`.
#[derive(Clone, Debug)]
pub struct XlmCell {
    pub row: i64,
    pub col: i64,
    pub kind: CellKind,
    pub assignment: bool,
    pub formula: Option<NodeId>,
    pub value: XlmData,
}

impl XlmCell {
    pub fn new(row: i64, col: i64) -> XlmCell {
        XlmCell { row, col, kind: CellKind::Blank, assignment: false, formula: None, value: XlmData::None }
    }
}

/// `XlmMacrosheet`: the body holds the cells in document order.
#[derive(Clone, Debug)]
pub struct XlmMacrosheet {
    pub name: String,
    pub kind: SheetKind,
    pub body: Vec<CellId>,
}

impl XlmMacrosheet {
    /// `cell`.
    pub fn cell(&self, cells: &[XlmCell], row: i64, col: i64) -> Option<CellId> {
        self.body.iter().copied().find(|id| cells[*id].row == row && cells[*id].col == col)
    }

    /// `listing`.
    pub fn listing(&self, cells: &[XlmCell], sort_formulas: bool) -> Vec<CellId> {
        let mut formulas: Vec<CellId> = self.body.iter().copied().filter(|id| cells[*id].formula.is_some()).collect();
        if sort_formulas {
            formulas.sort_by(|a, b| {
                let ka = (column_letters(cells[*a].col), cells[*a].row);
                let kb = (column_letters(cells[*b].col), cells[*b].row);
                ka.cmp(&kb)
            });
        }
        formulas.extend(self.body.iter().copied().filter(|id| cells[*id].formula.is_none()));
        formulas
    }

    /// `next_formula_cell`.
    pub fn next_formula_cell(&self, cells: &[XlmCell], row: i64, col: i64) -> Option<CellId> {
        let mut result: Option<CellId> = None;
        for id in &self.body {
            let item = &cells[*id];
            if item.col != col || item.formula.is_none() {
                continue;
            }
            if !(row <= item.row && item.row <= row + ROW_FALL_THROUGH_LIMIT) {
                continue;
            }
            if result.is_none_or(|r| item.row < cells[r].row) {
                result = Some(*id);
            }
        }
        result
    }
}
