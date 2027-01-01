//! The parts of `model.py` and `view.py` that read a workbook: `sheet_cells`, `build_xlm_model`,
//! `_decode_formula`, `XlmNameTable(workbook)` and `XlmView(data)`.
#![cfg(any(not(office_only), office_xls))]

use indexmap::IndexMap;

use crate::error::{Error, Result};
use crate::excel::common::{Cell, CellValue, SheetKind};
use crate::excel::formula::{Xl, XlBinaryOperator};
use crate::excel::workbook::{open_workbook, ExcelFormat, ExcelWorkbook, XlError};
use crate::scripts::base::{NodeId, Tree};

use super::model::XlmCell;
use super::names::{XlmNameEntry, XlmNameTable};
use super::values::XlmData;
use super::view::XlmView;

fn data_of(value: &CellValue) -> XlmData {
    match value {
        CellValue::Text(s) => XlmData::Str(s.clone()),
        CellValue::Int(i) => XlmData::Int(i.clone()),
        CellValue::Float(f) => XlmData::Float(*f),
        CellValue::Bool(b) => XlmData::Bool(*b),
        CellValue::None => XlmData::None,
    }
}

/// `_decode_formula`.
fn decode_formula(workbook: &ExcelWorkbook, tree: &mut Tree<Xl>, record: &Cell) -> Option<NodeId> {
    let formula = workbook.formula(tree, &record.formula);
    if !record.assignment {
        return formula;
    }
    let mut chain: Vec<NodeId> = Vec::new();
    let mut node = formula;
    while let Some(n) = node {
        match tree.kind(n) {
            Xl::BinaryExpression { left, operator, .. } if operator.is_comparison() => {
                chain.push(n);
                node = *left;
            }
            _ => break,
        }
    }
    let Some(assignment) = chain.pop() else {
        return formula;
    };
    let Xl::BinaryExpression { left: name, operator, right: value } = tree.kind(assignment).clone() else {
        return formula;
    };
    let name_text = match name.map(|n| tree.kind(n).clone()) {
        Some(Xl::DefinedName { name, sheet: None }) => name,
        _ => return formula,
    };
    let (true, Some(mut value)) = (operator == XlBinaryOperator::Eq, value) else {
        return formula;
    };
    if let Some(last) = chain.last() {
        if let Xl::BinaryExpression { left, .. } = tree.kind_mut(*last) {
            *left = Some(value);
        }
        value = chain[0];
    }
    let label = tree.add(Xl::String { value: name_text });
    Some(tree.add(Xl::call("SET.NAME", vec![label, value])))
}

/// `sheet_cells`: `Err` only for an exception the reference does not catch.
fn sheet_cells(workbook: &ExcelWorkbook, index: usize, tree: &mut Tree<Xl>) -> Result<Vec<XlmCell>> {
    let (cells, error) = workbook.cells(index);
    let mut records: IndexMap<(i64, i64), Cell> = IndexMap::new();
    for record in cells {
        let key = (record.row, record.col);
        if record.value == CellValue::None && matches!(record.formula, crate::excel::common::FormulaSource::None) {
            records.shift_remove(&key);
        } else {
            records.insert(key, record);
        }
    }
    if let Some(XlError::Other(e)) = error {
        return Err(e);
    }
    Ok(records
        .values()
        .map(|record| {
            let formula = decode_formula(workbook, tree, record);
            XlmCell {
                row: record.row,
                col: record.col,
                kind: record.kind,
                assignment: record.assignment,
                formula,
                value: data_of(&record.value),
            }
        })
        .collect())
}

impl XlmView {
    /// `XlmView(data)`: opens the workbook and builds the view.
    pub fn from_bytes(data: &[u8]) -> Result<XlmView> {
        let workbook = match open_workbook(data) {
            Ok(w) => w,
            Err(XlError::Format(m)) => return Err(Error::Value(m)),
            Err(XlError::Other(e)) => return Err(e),
        };
        let name = match workbook.format() {
            ExcelFormat::Biff => "workbook.xls",
            ExcelFormat::Ooxml => "workbook.xlsm",
            ExcelFormat::Xlsb => "workbook.xlsb",
        };
        let mut view = XlmView::new(name);
        let sheets: Vec<(usize, String, SheetKind)> =
            workbook.sheets().iter().map(|s| (s.index, s.name.to_string(), s.kind)).collect();
        let table: Vec<String> = match &workbook {
            ExcelWorkbook::Biff(w) => w.all_sheet_names().to_vec(),
            _ => sheets.iter().map(|s| s.1.clone()).collect(),
        };
        for (index, name, kind) in &sheets {
            let cells = match kind {
                SheetKind::Macrosheet => sheet_cells(&workbook, *index, &mut view.tree)?,
                // read when first asked for in the reference; a defect there ends the data
                SheetKind::Worksheet => sheet_cells(&workbook, *index, &mut view.tree).unwrap_or_default(),
                _ => Vec::new(),
            };
            view.add_sheet(name, *kind, cells);
        }
        view.set_sheet_table(table);
        let mut entries = Vec::new();
        for record in workbook.defined_names() {
            let formula = workbook.formula(&mut view.tree, &record.formula);
            entries.push(XlmNameEntry { name: record.name.clone(), sheet: record.sheet.map(|s| s as i64), formula });
        }
        view.names = XlmNameTable::new(entries);
        Ok(view)
    }
}
