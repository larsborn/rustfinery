//! Port of `references.py`: references resolved against the cursor, and the pending positions
//! of a run (branch frames, loops, return slots, snapshots).

use std::cell::RefCell;
use std::rc::Rc;

use crate::excel::formula::Xl;
use crate::scripts::base::{NodeId, Tree};

use super::pyops::{PyRandom, R};
pub use super::values::{XlmReference, XlmValue};

/// `XlmArrival`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XlmArrival {
    Jump,
    Fall,
    Resume,
    Replay,
}

/// `XlmCursor`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct XlmCursor {
    pub sheet: String,
    pub row: i64,
    pub col: i64,
}

impl XlmCursor {
    pub fn new(sheet: impl Into<String>, row: i64, col: i64) -> XlmCursor {
        XlmCursor { sheet: sheet.into(), row, col }
    }

    pub fn reference(&self) -> XlmReference {
        XlmReference::new(None, self.row, self.col)
    }
}

/// `XlmReturnSlot`: shared by the call stack and the subroutine that waits for it.
pub type XlmReturnSlot = Rc<RefCell<Option<XlmValue>>>;

/// An entry of the call stack: `XlmCursor | XlmReturnSlot`.
#[derive(Clone, Debug)]
pub enum CallEntry {
    Cursor(XlmCursor),
    Slot(XlmReturnSlot),
}

/// `XlmFrame`.
#[derive(Clone, Debug)]
pub struct XlmFrame {
    pub cursor: XlmCursor,
    pub branch: Option<NodeId>,
    pub snapshot: Option<Rc<XlmSnapshot>>,
    pub indent: i64,
    pub desc: &'static str,
}

impl XlmFrame {
    pub fn replays(&self) -> bool {
        self.snapshot.is_some() && self.branch.is_none()
    }
}

/// `XlmLoop`.
#[derive(Clone, Debug)]
pub struct XlmLoop {
    pub cursor: XlmCursor,
    pub holds: bool,
    pub cells: Option<Rc<Vec<XlmReference>>>,
    pub base: i64,
    pub position: usize,
}

impl XlmLoop {
    pub fn new(cursor: XlmCursor, holds: bool, cells: Option<Rc<Vec<XlmReference>>>, base: i64) -> XlmLoop {
        XlmLoop { cursor, holds, cells, base, position: 0 }
    }

    pub fn advance(&mut self) -> Option<XlmReference> {
        let cells = self.cells.as_ref()?;
        if self.position >= cells.len() {
            return None;
        }
        let r = cells[self.position].clone();
        self.position += 1;
        Some(r)
    }
}

/// `XlmSnapshot`.
#[derive(Clone, Debug)]
pub struct XlmSnapshot {
    pub journal: usize,
    pub call_stack: Vec<CallEntry>,
    pub loops: Vec<XlmLoop>,
    pub active_cell: Option<XlmReference>,
    pub random_state: PyRandom,
}

/// `resolve_reference` for an `XlA1Reference` or `XlR1C1Reference` node.
pub fn resolve_reference(tree: &Tree<Xl>, node: NodeId, cursor: &XlmCursor) -> Option<XlmReference> {
    match tree.kind(node) {
        Xl::R1C1Reference { sheets, row, col, relative_row, relative_col } => Some(XlmReference::new(
            sheets.as_ref().and_then(|s| s.first().cloned()),
            if *relative_row { cursor.row + row } else { *row },
            if *relative_col { cursor.col + col } else { *col },
        )),
        Xl::A1Reference { sheets, row, col, .. } => {
            Some(XlmReference::new(sheets.as_ref().and_then(|s| s.first().cloned()), *row, *col))
        }
        _ => None,
    }
}

/// Whether the node is an `XlA1Reference` or `XlR1C1Reference`.
pub fn is_reference(tree: &Tree<Xl>, node: NodeId) -> bool {
    matches!(tree.kind(node), Xl::A1Reference { .. } | Xl::R1C1Reference { .. })
}

const GUARD_YIELDS: u64 = 4096;

/// `expand_range`: every address of the rectangle in row-major order; `each` returns an error
/// to stop, and `guard` runs every 4096 addresses.
pub fn expand_range(
    top_left: &XlmReference,
    bottom_right: &XlmReference,
    guard: &mut dyn FnMut() -> R<()>,
    each: &mut dyn FnMut(XlmReference) -> R<()>,
) -> R<()> {
    let row_min = top_left.row.min(bottom_right.row);
    let row_max = top_left.row.max(bottom_right.row);
    let col_min = top_left.col.min(bottom_right.col);
    let col_max = top_left.col.max(bottom_right.col);
    let mut walked: u64 = 0;
    for row in row_min..=row_max {
        for col in col_min..=col_max {
            walked += 1;
            if walked % GUARD_YIELDS == 0 {
                guard()?;
            }
            each(XlmReference::new(top_left.sheet.clone(), row, col))?;
        }
    }
    Ok(())
}
