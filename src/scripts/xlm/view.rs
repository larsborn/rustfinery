//! Port of `view.py`: the workbook view the interpreter is handed. It owns the formula tree of
//! the workbook, the arena of cells, the macrosheets, the worksheet data, and the name table.
//! A view is built from parts ([`XlmView::new`], [`XlmView::add_macrosheet`], ...), and from a
//! workbook by [`XlmView::from_bytes`].

use std::collections::HashMap;

use indexmap::IndexMap;

use crate::excel::common::SheetKind;
use crate::excel::formula::{parse_formula, International, Xl};
use crate::scripts::base::pystr;
use crate::scripts::base::{NodeId, Tree};

use super::engine::CellIndex;
use super::model::{CellId, XlmCell, XlmMacrosheet};
use super::names::XlmNameTable;
use super::references::{is_reference, resolve_reference, XlmCursor, XlmReference};

/// `XlmView`.
pub struct XlmView {
    /// The formula nodes of every cell and name, and the nodes the run creates.
    pub tree: Tree<Xl>,
    /// Every cell of every sheet (`id(cell)` is the index).
    pub cells: Vec<XlmCell>,
    pub(crate) macrosheets: IndexMap<String, XlmMacrosheet>,
    worksheets: IndexMap<String, IndexMap<(i64, i64), CellId>>,
    sheet_names: Vec<String>,
    pub names: XlmNameTable,
    pub workbook_name: String,
    pub international: International,
    pub(crate) index: Option<CellIndex>,
    parsed: HashMap<String, NodeId>,
}

impl XlmView {
    /// An empty view of a workbook with the given generic name (`workbook.xls`, ...).
    pub fn new(workbook_name: &str) -> XlmView {
        XlmView {
            tree: Tree::new(),
            cells: Vec::new(),
            macrosheets: IndexMap::new(),
            worksheets: IndexMap::new(),
            sheet_names: Vec::new(),
            names: XlmNameTable::default(),
            workbook_name: workbook_name.to_string(),
            international: International::default(),
            index: None,
            parsed: HashMap::new(),
        }
    }

    /// Adds a sheet of any kind to the sheet table (which the scopes of names count); the
    /// cells of a macrosheet become its body, those of a worksheet its data, and the cells of
    /// any other kind are dropped.
    pub fn add_sheet(&mut self, name: &str, kind: SheetKind, cells: Vec<XlmCell>) {
        self.sheet_names.push(name.to_string());
        let key = pystr::lower(name);
        match kind {
            SheetKind::Macrosheet => {
                let body = self.add_cells(cells);
                if !self.macrosheets.contains_key(&key) {
                    self.macrosheets.insert(key, XlmMacrosheet { name: name.to_string(), kind, body });
                }
            }
            SheetKind::Worksheet => {
                let ids = self.add_cells(cells);
                if !self.worksheets.contains_key(&key) {
                    let mut map = IndexMap::new();
                    for id in ids {
                        let c = &self.cells[id];
                        map.insert((c.row, c.col), id);
                    }
                    self.worksheets.insert(key, map);
                }
            }
            _ => {}
        }
    }

    fn add_cells(&mut self, cells: Vec<XlmCell>) -> Vec<CellId> {
        let mut ids = Vec::with_capacity(cells.len());
        for cell in cells {
            ids.push(self.cells.len());
            self.cells.push(cell);
        }
        ids
    }

    /// Parses formula text into the tree of the view (`parse_formula`). The node of a text is
    /// parsed once and shared, because nothing edits a formula node during a run.
    pub fn parse(&mut self, text: &str) -> NodeId {
        if let Some(node) = self.parsed.get(text) {
            return *node;
        }
        let node = parse_formula(&mut self.tree, text, None);
        self.parsed.insert(text.to_string(), node);
        node
    }

    /// `macrosheets`: every macrosheet in document order.
    pub fn macrosheets(&self) -> Vec<&XlmMacrosheet> {
        self.macrosheets.values().collect()
    }

    /// `macrosheet`.
    pub fn macrosheet(&self, name: &str) -> Option<&XlmMacrosheet> {
        self.macrosheets.get(&pystr::lower(name))
    }

    pub(crate) fn macrosheet_mut(&mut self, name: &str) -> Option<&mut XlmMacrosheet> {
        self.macrosheets.get_mut(&pystr::lower(name))
    }

    pub fn is_macrosheet(&self, name: &str) -> bool {
        self.macrosheets.contains_key(&pystr::lower(name))
    }

    /// `worksheet`.
    pub fn worksheet(&self, name: &str) -> Option<&IndexMap<(i64, i64), CellId>> {
        self.worksheets.get(&pystr::lower(name))
    }

    /// `sheet_index`.
    pub fn sheet_index(&self, name: &str) -> Option<i64> {
        let key = pystr::lower(name);
        self.sheet_names.iter().position(|s| pystr::lower(s) == key).map(|i| i as i64)
    }

    /// `cell`.
    pub fn cell(&self, sheet: &str, row: i64, col: i64) -> Option<CellId> {
        if let Some(m) = self.macrosheet(sheet) {
            return m.cell(&self.cells, row, col);
        }
        if let Some(w) = self.worksheet(sheet) {
            return w.get(&(row, col)).copied();
        }
        None
    }

    /// `entry_points`.
    pub fn entry_points(&mut self, start_point: &str) -> Vec<XlmReference> {
        let origin = XlmCursor::new("", 0, 0);
        let mut result = Vec::new();
        for pattern in ["auto_open", "auto_close"] {
            for entry in self.names.fuzzy(pattern) {
                let Some(formula) = entry.formula else { continue };
                if !is_reference(&self.tree, formula) {
                    continue;
                }
                if let Some(reference) = resolve_reference(&self.tree, formula, &origin) {
                    if reference.sheet.is_some() {
                        result.push(reference);
                    }
                }
            }
        }
        if result.is_empty() && !start_point.is_empty() {
            let parsed = self.parse(start_point);
            if is_reference(&self.tree, parsed) {
                if let Some(reference) = resolve_reference(&self.tree, parsed, &origin) {
                    if reference.sheet.is_some() {
                        result.push(reference);
                    }
                }
            }
        }
        result
    }
}

impl XlmView {
    /// Replaces the sheet table the scopes of names count (the full table of the workbook).
    pub fn set_sheet_table(&mut self, names: Vec<String>) {
        self.sheet_names = names;
    }

    /// The value a run left in a cell (`engine._index.held`), if any.
    pub fn held_value(&self, cell: CellId) -> Option<&super::values::XlmValue> {
        self.index.as_ref()?.held.get(&cell)
    }
}
