//! Port of `refinery.lib.excel.ooxml`: a reader for workbooks in the Office Open XML format
//! (XLSX, XLSM). The parts are located through the relationships of the workbook part.
#![cfg(any(not(office_only), office_xls))]

use std::cell::RefCell;

use chrono::{Datelike, NaiveDate, NaiveDateTime, NaiveTime};
use indexmap::IndexMap;
use num_bigint::BigInt;

use crate::excel::common::{
    datetime_to_serial, decode_xstring, is_builtin_date_format, is_date_format_string, local_name, rc2ref, ref2rc, Cell,
    CellKind, CellValue, DefinedName, FormulaSource, SerialDate, SheetKind,
};
use crate::excel::formula::model::FormulaKind;
use crate::excel::formula::parse_formula;
use crate::excel::workbook::xml::{self, Builder, Tree};
use crate::excel::workbook::{dirname, basename, hex, join, normpath, unparsed, Cells, Package, XlError, XlResult};
use crate::scripts::base::pystr;
use crate::scripts::base::{NodeId, Tree as ModelTree};
use crate::value::str_repr;

const REL_WORKSHEET: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet";
const REL_CHARTSHEET: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/chartsheet";
const REL_MACROSHEET: &str = "http://schemas.microsoft.com/office/2006/relationships/xlMacrosheet";
const REL_INTL_MACROSHEET: &str = "http://schemas.microsoft.com/office/2006/relationships/xlIntlMacrosheet";
const REL_SHARED_STRINGS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings";
const REL_STYLES: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles";
const RELATIONSHIP_ID: &str = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id";

pub(crate) fn sheet_kind_of_relationship(rel_type: &str) -> SheetKind {
    match rel_type {
        REL_WORKSHEET => SheetKind::Worksheet,
        REL_CHARTSHEET => SheetKind::Chart,
        REL_MACROSHEET | REL_INTL_MACROSHEET => SheetKind::Macrosheet,
        _ => SheetKind::Other,
    }
}

/// `_resolve_part(base, target)`
pub(crate) fn resolve_part(base: &str, target: &str) -> String {
    let target = target.replace('\\', "/");
    if target.starts_with('/') {
        return target.trim_start_matches('/').to_string();
    }
    normpath(&join(base, &target))
}

/// Python `int(text)` for a string; `None` where it raises `ValueError`.
pub(crate) fn py_int(text: &str) -> Option<BigInt> {
    crate::excel::common::py_int(text)
}

/// Python `float(text)`; `None` where it raises `ValueError`.
fn py_float(text: &str) -> Option<f64> {
    let digits = crate::scripts::base::pynum::decimal_digits(pystr::strip(text))?;
    pystr::float(&digits).ok()
}

fn collect_text(tree: &Tree, element: usize) -> String {
    let mut parts = String::new();
    for &child in tree.children(element) {
        let local = local_name(tree.tag(child));
        if local == "t" {
            parts.push_str(tree.text(child).unwrap_or(""));
        } else if local == "r" {
            for &run in tree.children(child) {
                if local_name(tree.tag(run)) == "t" {
                    parts.push_str(tree.text(run).unwrap_or(""));
                }
            }
        }
    }
    parts
}

/// A number as `_cast_number` returns it.
pub(crate) enum Number {
    Int(BigInt),
    Float(f64),
}

fn cast_number(text: &str) -> Option<Number> {
    if text.contains(['.', 'e', 'E']) {
        let number = py_float(text)?;
        if number.is_finite() && number.fract() == 0.0 {
            return crate::scripts::base::pynum::whole(number).map(Number::Int);
        }
        Some(Number::Float(number))
    } else {
        py_int(text).map(Number::Int)
    }
}

fn number_date_cell(row: i64, col: i64, number: Number, mode_1904: bool, formula: FormulaSource, assignment: bool) -> Cell {
    use crate::excel::common::{date_cell, Serial};
    let (serial, value) = match number {
        Number::Int(i) => match i64::try_from(&i) {
            Ok(v) => (Serial::Int(v), CellValue::Int(i)),
            Err(_) => (Serial::Float(f64::INFINITY), CellValue::Int(i)),
        },
        Number::Float(f) => (Serial::Float(f), CellValue::Float(f)),
    };
    let mut cell = date_cell(row, col, serial, mode_1904, formula, assignment);
    if cell.kind == CellKind::Date {
        cell.value = value;
    }
    cell
}

fn digits(s: &str, n: usize) -> Option<u32> {
    if s.len() != n || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// `datetime.datetime.fromisoformat(text)` of Python 3.13, without the time zone (which
/// `datetime_to_serial` drops anyway).
pub(crate) fn fromisoformat(text: &str) -> Option<NaiveDateTime> {
    if !text.is_ascii() || text.len() < 7 {
        return None;
    }
    let b = text.as_bytes();
    let (date, rest) = if b[4] == b'-' {
        if b[5] == b'W' {
            if text.len() >= 10 && b[8] == b'-' {
                (&text[..10], &text[10..])
            } else {
                (&text[..8.min(text.len())], &text[8.min(text.len())..])
            }
        } else {
            (&text[..10.min(text.len())], &text[10.min(text.len())..])
        }
    } else if b[4] == b'W' {
        if text.len() >= 8 && b[7].is_ascii_digit() {
            (&text[..8], &text[8..])
        } else {
            (&text[..7], &text[7..])
        }
    } else {
        (&text[..8.min(text.len())], &text[8.min(text.len())..])
    };
    let year = digits(&date[..4], 4)? as i32;
    let day = if date.as_bytes()[4] == b'W' || date.get(4..6) == Some("-W") {
        let compact: String = date.chars().filter(|c| *c != '-').collect();
        let week = digits(compact.get(5..7)?, 2)?;
        let weekday = if compact.len() == 8 { digits(&compact[7..8], 1)? } else if compact.len() == 7 { 1 } else { return None };
        if !(1..=7).contains(&weekday) {
            return None;
        }
        NaiveDate::from_isoywd_opt(year, week, chrono::Weekday::try_from((weekday - 1) as u8).ok()?)?
    } else if date.len() == 10 && date.as_bytes()[7] == b'-' {
        NaiveDate::from_ymd_opt(year, digits(&date[5..7], 2)?, digits(&date[8..10], 2)?)?
    } else if date.len() == 8 && !date.contains('-') {
        NaiveDate::from_ymd_opt(year, digits(&date[4..6], 2)?, digits(&date[6..8], 2)?)?
    } else {
        return None;
    };
    if year < 1 || day.year() < 1 {
        return None;
    }
    if rest.is_empty() {
        return day.and_hms_opt(0, 0, 0);
    }
    let time = parse_isotime(&rest[1..])?;
    Some(day.and_time(time))
}

fn parse_isotime(text: &str) -> Option<NaiveTime> {
    let cut = text.find(['+', '-', 'Z']).unwrap_or(text.len());
    let (clock, zone) = (&text[..cut], &text[cut..]);
    if !zone.is_empty() && zone != "Z" {
        let z = &zone[1..];
        let z: String = z.chars().filter(|c| *c != ':').collect();
        let main = z.split(['.']).next().unwrap_or("");
        if !(main.len() == 2 || main.len() == 4 || main.len() == 6) || !main.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    let (main, fraction) = match clock.find(['.', ',']) {
        Some(k) => (&clock[..k], Some(&clock[k + 1..])),
        None => (clock, None),
    };
    let parts: Vec<u32> = if main.contains(':') {
        let pieces: Vec<&str> = main.split(':').collect();
        if pieces.len() > 3 {
            return None;
        }
        pieces.iter().map(|p| digits(p, 2)).collect::<Option<Vec<_>>>()?
    } else {
        if main.len() % 2 != 0 || main.is_empty() || main.len() > 6 {
            return None;
        }
        (0..main.len() / 2).map(|k| digits(&main[2 * k..2 * k + 2], 2)).collect::<Option<Vec<_>>>()?
    };
    let (h, m, s) = (parts[0], *parts.get(1).unwrap_or(&0), *parts.get(2).unwrap_or(&0));
    let mut micro = 0;
    if let Some(f) = fraction {
        if parts.len() != 3 || f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let f6: String = f.chars().chain(std::iter::repeat('0')).take(6).collect();
        micro = f6.parse().ok()?;
    }
    NaiveTime::from_hms_micro_opt(h, m, s, micro)
}

/// A worksheet, macrosheet, or chart sheet of an [`OoxmlWorkbook`] (`OoxmlSheet`).
pub struct OoxmlSheet {
    pub name: String,
    pub kind: SheetKind,
    pub part: Option<String>,
}

/// A reader for workbooks in the Office Open XML format (`OoxmlWorkbook`).
pub struct OoxmlWorkbook {
    package: Package,
    base: String,
    rels: IndexMap<String, (String, String)>,
    pub date_mode_1904: bool,
    sheets: Vec<OoxmlSheet>,
    names: Vec<DefinedName>,
    shared_strings: RefCell<Option<Vec<String>>>,
    formats: RefCell<std::collections::HashMap<BigInt, String>>,
    style_formats: RefCell<Option<Vec<BigInt>>>,
}

fn malformed(what: &str, part: &str) -> XlError {
    XlError::format(format!("{} {} is malformed", what, str_repr(part)))
}

impl OoxmlWorkbook {
    /// `OoxmlWorkbook(data)`
    pub fn new(data: &[u8]) -> XlResult<OoxmlWorkbook> {
        let package = Package::new(data).map_err(|e| XlError::Other(crate::error::Error::Value(e.message().to_string())))?;
        let mut workbook = OoxmlWorkbook {
            package,
            base: String::new(),
            rels: IndexMap::new(),
            date_mode_1904: false,
            sheets: Vec::new(),
            names: Vec::new(),
            shared_strings: RefCell::new(None),
            formats: RefCell::new(Default::default()),
            style_formats: RefCell::new(None),
        };
        let workbook_part = workbook.workbook_part()?;
        workbook.base = dirname(&workbook_part).to_string();
        workbook.rels = workbook.read_rels(&workbook_part)?;
        let tree = workbook.parse_part(&workbook_part, "workbook part")?;
        let root = tree.root.unwrap();
        for element in tree.iter(root) {
            let local = local_name(tree.tag(element));
            if local == "workbookPr" {
                let mode = tree.get(element, "date1904").unwrap_or("");
                workbook.date_mode_1904 = matches!(mode.to_lowercase().as_str(), "true" | "1");
            } else if local == "sheet" {
                let name = tree.get(element, "name").unwrap_or("").to_string();
                let rid = tree.get(element, RELATIONSHIP_ID).unwrap_or("");
                let (part, kind) = match workbook.rels.get(rid) {
                    Some((target, rel_type)) => (Some(resolve_part(&workbook.base, target)), sheet_kind_of_relationship(rel_type)),
                    None => (None, SheetKind::Other),
                };
                workbook.sheets.push(OoxmlSheet { name, kind, part });
            } else if local == "definedName" {
                workbook.names.push(defined_name(&tree, element));
            }
        }
        Ok(workbook)
    }

    pub fn sheets(&self) -> &[OoxmlSheet] {
        &self.sheets
    }

    pub(crate) fn sheet_list(&self) -> Vec<(&str, SheetKind)> {
        self.sheets.iter().map(|s| (s.name.as_str(), s.kind)).collect()
    }

    pub fn defined_names(&self) -> &[DefinedName] {
        &self.names
    }

    /// `formula(source)`: formula text through the parser.
    pub fn formula<K: FormulaKind>(&self, tree: &mut ModelTree<K>, source: &FormulaSource) -> Option<NodeId> {
        match source {
            FormulaSource::None => None,
            FormulaSource::Text(text) => Some(parse_formula(tree, text, None)),
            FormulaSource::Bytes(bytes) => Some(unparsed(tree, hex(bytes))),
        }
    }

    fn workbook_part(&self) -> XlResult<String> {
        let mut part = "xl/workbook.xml".to_string();
        if let Some(content) = self.package.read("[Content_Types].xml")? {
            let Ok(tree) = xml::fromstring(&content) else { return Ok(part) };
            let root = tree.root.unwrap();
            for element in tree.iter(root) {
                if local_name(tree.tag(element)) != "Override" {
                    continue;
                }
                if !tree.get(element, "ContentType").unwrap_or("").contains("sheet.main+xml") {
                    continue;
                }
                if let Some(name) = tree.get(element, "PartName").filter(|n| !n.is_empty()) {
                    part = name.replace('\\', "/").trim_start_matches('/').to_string();
                    break;
                }
            }
        }
        Ok(part)
    }

    fn read_rels(&self, workbook_part: &str) -> XlResult<IndexMap<String, (String, String)>> {
        let base = dirname(workbook_part);
        let name = basename(workbook_part);
        let rels = join(&join(base, "_rels"), &format!("{}.rels", name));
        let mut result = IndexMap::new();
        let Some(content) = self.package.read(&rels)? else { return Ok(result) };
        let Ok(tree) = xml::fromstring(&content) else { return Ok(result) };
        let root = tree.root.unwrap();
        for element in tree.iter(root) {
            if local_name(tree.tag(element)) != "Relationship" {
                continue;
            }
            if let Some(rid) = tree.get(element, "Id").filter(|r| !r.is_empty()) {
                let target = tree.get(element, "Target").unwrap_or("").to_string();
                let rel_type = tree.get(element, "Type").unwrap_or("").to_string();
                result.insert(rid.to_string(), (target, rel_type));
            }
        }
        Ok(result)
    }

    fn parse_part(&self, part: &str, what: &str) -> XlResult<Tree> {
        let Some(content) = self.package.read(part)? else {
            return Err(XlError::format(format!("{} {} is missing from the archive", what, str_repr(part))));
        };
        xml::fromstring(&content).map_err(|_| malformed(what, part))
    }

    fn part_for(&self, rel_type: &str) -> Option<String> {
        self.rels.values().find(|(_, t)| t == rel_type).map(|(target, _)| resolve_part(&self.base, target))
    }

    fn ensure_shared_strings(&self) -> XlResult<std::cell::Ref<'_, Vec<String>>> {
        if self.shared_strings.borrow().is_none() {
            let strings = self.load_shared_strings()?;
            *self.shared_strings.borrow_mut() = Some(strings);
        }
        Ok(std::cell::Ref::map(self.shared_strings.borrow(), |s| s.as_ref().unwrap()))
    }

    fn load_shared_strings(&self) -> XlResult<Vec<String>> {
        let Some(part) = self.part_for(REL_SHARED_STRINGS) else { return Ok(Vec::new()) };
        let Some((data, read_error)) = self.package.read_chunked(&part)? else {
            return Err(XlError::format(format!("shared string part {} is missing from the archive", str_repr(&part))));
        };
        let (events, xml_error) = xml::positioned_events(&data, read_error.is_some());
        let mut strings = Vec::new();
        replay(events, |tree, closed| {
            if local_name(tree.tag(closed)) == "si" {
                strings.push(decode_xstring(&collect_text(tree, closed)));
                tree.clear(closed);
                let root = tree.root.unwrap();
                tree.clear(root);
            }
            Ok(())
        })?;
        if xml_error.is_some() {
            return Err(malformed("shared string part", &part));
        }
        if let Some(e) = read_error {
            return Err(e);
        }
        Ok(strings)
    }

    fn load_styles(&self) -> XlResult<()> {
        let part = self.part_for(REL_STYLES);
        *self.style_formats.borrow_mut() = Some(Vec::new());
        let Some(part) = part else { return Ok(()) };
        let Some(content) = self.package.read(&part)? else { return Ok(()) };
        let Ok(tree) = xml::fromstring(&content) else { return Ok(()) };
        let root = tree.root.unwrap();
        let mut formats = self.formats.borrow_mut();
        let mut style_formats = self.style_formats.borrow_mut();
        let style_formats = style_formats.as_mut().unwrap();
        for element in tree.iter(root) {
            let local = local_name(tree.tag(element));
            if local == "numFmt" {
                let id = match tree.get(element, "numFmtId").filter(|v| !v.is_empty()) {
                    Some(v) => py_int(v),
                    None => Some(BigInt::from(0)),
                };
                if let Some(id) = id {
                    formats.insert(id, tree.get(element, "formatCode").unwrap_or("").to_string());
                }
            } else if local == "cellXfs" {
                for &xf in tree.children(element) {
                    let id = match tree.get(xf, "numFmtId").filter(|v| !v.is_empty()) {
                        Some(v) => py_int(v).unwrap_or_default(),
                        None => BigInt::from(0),
                    };
                    style_formats.push(id);
                }
            }
        }
        Ok(())
    }

    fn style_is_date(&self, style: Option<&str>) -> XlResult<bool> {
        if self.style_formats.borrow().is_none() {
            self.load_styles()?;
        }
        let Some(style) = style else { return Ok(false) };
        let Some(index) = py_int(style) else { return Ok(false) };
        let style_formats = self.style_formats.borrow();
        let style_formats = style_formats.as_ref().unwrap();
        let Ok(index) = usize::try_from(&index) else { return Ok(false) };
        if index >= style_formats.len() {
            return Ok(false);
        }
        let fmt_id = &style_formats[index];
        match self.formats.borrow().get(fmt_id) {
            None => Ok(i64::try_from(fmt_id).is_ok_and(is_builtin_date_format)),
            Some(code) => Ok(is_date_format_string(code)),
        }
    }

    /// `cells()` of the sheet at the given position.
    pub fn cells(&self, index: usize) -> Cells {
        let mut cells = Vec::new();
        let error = self.read_cells(&self.sheets[index], &mut cells).err();
        (cells, error)
    }

    fn read_cells(&self, sheet: &OoxmlSheet, cells: &mut Vec<Cell>) -> XlResult<()> {
        let Some(part) = &sheet.part else {
            return Err(XlError::format(format!("sheet {} is not attached to a cell part", str_repr(&sheet.name))));
        };
        let Some((data, read_error)) = self.package.read_chunked(part)? else {
            return Err(XlError::format(format!("part {} of sheet {} is missing", str_repr(part), str_repr(&sheet.name))));
        };
        let (events, xml_error) = xml::positioned_events(&data, read_error.is_some());
        let mut row_number: i64 = 0;
        replay(events, |tree, closed| {
            if local_name(tree.tag(closed)) != "row" {
                return Ok(());
            }
            match tree.get(closed, "r") {
                Some(r) if !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()) && r.trim_start_matches('0') != "" => {
                    row_number = r.parse().unwrap_or(i64::MAX);
                }
                _ => row_number = row_number.saturating_add(1),
            }
            let mut next_col = 1;
            for &element in tree.children(closed) {
                if local_name(tree.tag(element)) != "c" {
                    continue;
                }
                let (mut row, mut col) = (row_number, next_col);
                if let Some(reference) = tree.get(element, "r") {
                    if let Ok((r, c)) = ref2rc(reference) {
                        row = r;
                        col = c;
                    }
                }
                next_col = col.saturating_add(1);
                cells.push(self.build_cell(sheet, tree, element, row, col)?);
            }
            tree.clear(closed);
            let root = tree.root.unwrap();
            tree.clear(root);
            Ok(())
        })?;
        if xml_error.is_some() {
            return Err(XlError::format(format!("sheet {} is malformed", str_repr(&sheet.name))));
        }
        if let Some(e) = read_error {
            return Err(e);
        }
        Ok(())
    }

    fn build_cell(&self, sheet: &OoxmlSheet, tree: &Tree, element: usize, row: i64, col: i64) -> XlResult<Cell> {
        let mut formula: Option<String> = None;
        let mut assignment = false;
        let mut value_text: Option<String> = None;
        let mut value_present = false;
        let mut inline: Option<String> = None;
        for &child in tree.children(element) {
            let local = local_name(tree.tag(child));
            if local == "f" {
                formula = tree.text(child).filter(|t| !t.is_empty()).map(str::to_string);
                assignment = matches!(tree.get(child, "bx").unwrap_or("").to_lowercase().as_str(), "1" | "true");
            } else if local == "v" {
                value_text = tree.text(child).map(str::to_string);
                value_present = true;
            } else if local == "is" {
                inline = Some(decode_xstring(&collect_text(tree, child)));
            }
        }
        let source = match &formula {
            Some(f) => FormulaSource::Text(f.clone()),
            None => FormulaSource::None,
        };
        let make = |kind, value| Cell { row, col, kind, value, formula: source.clone(), assignment };
        let kind_hint = tree.get(element, "t");
        let reference = || rc2ref(row, col).unwrap_or_default();
        if kind_hint == Some("s") {
            if let Some(text) = &value_text {
                let index = py_int(text).unwrap_or(BigInt::from(-1));
                let strings = self.ensure_shared_strings()?;
                return match usize::try_from(&index).ok().filter(|i| *i < strings.len()) {
                    Some(i) => Ok(make(CellKind::Text, CellValue::Text(strings[i].clone()))),
                    None => Err(XlError::format(format!(
                        "cell {} of sheet {} references shared string {} outside the table of {} entries",
                        reference(),
                        str_repr(&sheet.name),
                        text,
                        strings.len()
                    ))),
                };
            }
        }
        if kind_hint == Some("inlineStr") {
            if let Some(inline) = inline {
                return Ok(make(CellKind::Text, CellValue::Text(inline)));
            }
        }
        let Some(value_text) = value_text else {
            if value_present && kind_hint == Some("str") {
                return Ok(make(CellKind::Text, CellValue::Text(String::new())));
            }
            if formula.is_some() {
                return Ok(make(CellKind::Formula, CellValue::None));
            }
            return Ok(Cell::new(row, col, CellKind::Blank, CellValue::None, FormulaSource::None));
        };
        let malformed_value = || {
            XlError::format(format!(
                "cell {} of sheet {} has the malformed value {}",
                reference(),
                str_repr(&sheet.name),
                str_repr(&value_text)
            ))
        };
        match kind_hint {
            Some("str") => return Ok(make(CellKind::Text, CellValue::Text(decode_xstring(&value_text)))),
            Some("b") => {
                let truth = matches!(pystr::strip(&value_text).to_lowercase().as_str(), "1" | "true");
                return Ok(make(CellKind::Boolean, CellValue::Bool(truth)));
            }
            Some("e") => return Ok(make(CellKind::Error, CellValue::Text(value_text))),
            Some("d") => {
                let value = fromisoformat(&value_text).ok_or_else(malformed_value)?;
                let serial = datetime_to_serial(SerialDate::DateTime(value), self.date_mode_1904);
                return Ok(crate::excel::common::date_cell(row, col, serial, self.date_mode_1904, source.clone(), assignment));
            }
            _ => {}
        }
        let number = cast_number(&value_text).ok_or_else(malformed_value)?;
        if self.style_is_date(tree.get(element, "s"))? {
            return Ok(number_date_cell(row, col, number, self.date_mode_1904, source.clone(), assignment));
        }
        let value = match number {
            Number::Int(i) => CellValue::Int(i),
            Number::Float(f) => CellValue::Float(f),
        };
        Ok(make(CellKind::Number, value))
    }
}

/// Hands the elements that end events close to `handle`, the way the loop over `iterparse` sees
/// them: the parser is fed 16 KiB at a time and the events of a feed are read after the whole
/// feed was parsed, so the tree is built to the end of the chunk when the handler runs (which
/// matters where the handler clears elements that the parser has already added to).
fn replay(events: Vec<(xml::Event, usize)>, mut handle: impl FnMut(&mut Tree, usize) -> XlResult<()>) -> XlResult<()> {
    let mut builder = Builder::default();
    let mut events = events.into_iter().peekable();
    while let Some(&(_, chunk)) = events.peek() {
        let mut closed = Vec::new();
        while let Some((event, _)) = events.next_if(|(_, c)| *c == chunk) {
            if let Some(id) = builder.feed(event) {
                closed.push(id);
            }
        }
        for id in closed {
            handle(&mut builder.tree, id)?;
        }
    }
    Ok(())
}

/// `_defined_name(element)`
fn defined_name(tree: &Tree, element: usize) -> DefinedName {
    let mut name = tree.get(element, "name").unwrap_or("").to_string();
    if let Some(rest) = name.strip_prefix("_xlnm.") {
        name = rest.to_lowercase();
    }
    // deviation: a negative scope (which Python keeps) is no scope here
    let sheet = tree.get(element, "localSheetId").and_then(py_int).and_then(|v| usize::try_from(&v).ok());
    DefinedName { name, formula: FormulaSource::Text(tree.text(element).unwrap_or("").to_string()), sheet }
}
