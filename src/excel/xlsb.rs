//! Port of `refinery.lib.excel.xlsb`: a reader for the cell values of workbooks in the MS-XLSB
//! format, a zip package of binary record streams.
#![cfg(any(not(office_only), office_xls))]

use std::cell::RefCell;
use std::collections::HashMap;

use indexmap::IndexMap;

use crate::excel::common::{
    date_cell, error_text, is_builtin_date_format, is_date_format_string, local_name, Cell, CellKind, CellValue,
    DefinedName, FormulaSource, Serial, SheetKind,
};
use crate::excel::formula::model::FormulaKind;
use crate::excel::formula::ptg::{RpnContext, RpnError, RpnResult};
use crate::excel::formula::XlsbRpnDecoder;
use crate::excel::ooxml::sheet_kind_of_relationship;
use crate::excel::workbook::codecs;
use crate::excel::workbook::xml;
use crate::excel::workbook::{hex, join, normpath, unparsed, Cells, Package, XlError, XlResult};
use crate::scripts::base::{NodeId, Tree};
use crate::value::str_repr;

mod rec {
    pub const ROW_HDR: u32 = 0;
    pub const CELL_BLANK: u32 = 1;
    pub const CELL_RK: u32 = 2;
    pub const CELL_ERROR: u32 = 3;
    pub const CELL_BOOL: u32 = 4;
    pub const CELL_REAL: u32 = 5;
    pub const CELL_ST: u32 = 6;
    pub const CELL_ISST: u32 = 7;
    pub const FMLA_STRING: u32 = 8;
    pub const FMLA_NUM: u32 = 9;
    pub const FMLA_BOOL: u32 = 10;
    pub const FMLA_ERROR: u32 = 11;
    pub const SST_ITEM: u32 = 19;
    pub const FMT: u32 = 44;
    pub const XF: u32 = 47;
    pub const END_BOOK: u32 = 132;
    pub const BEGIN_SHEET_DATA: u32 = 145;
    pub const END_SHEET_DATA: u32 = 146;
    pub const WB_PROP: u32 = 153;
    pub const BUNDLE_SH: u32 = 156;
    pub const END_SST: u32 = 160;
    pub const END_STYLE_SHEET: u32 = 279;
    pub const NAME: u32 = 39;
    pub const SUP_BOOK_SRC: u32 = 355;
    pub const SUP_SELF: u32 = 357;
    pub const SUP_SAME: u32 = 358;
    pub const EXTERN_SHEET: u32 = 362;
    pub const BEGIN_CELL_XFS: u32 = 617;
    pub const END_CELL_XFS: u32 = 618;
    pub const SUP_ADDIN: u32 = 667;
}

fn is_cell_record(rtype: u32) -> bool {
    (rec::CELL_BLANK..=rec::FMLA_ERROR).contains(&rtype)
}

fn is_formula_record(rtype: u32) -> bool {
    (rec::FMLA_STRING..=rec::FMLA_ERROR).contains(&rtype)
}

fn is_supporting_link(rtype: u32) -> bool {
    matches!(rtype, rec::SUP_BOOK_SRC | rec::SUP_SELF | rec::SUP_SAME | rec::SUP_ADDIN)
}

const GLOBAL_NAME: u32 = 0xFFFF_FFFF;

/// An `ExcelFormatError`, or an exception of `_DEFECTS` (here only `UnicodeDecodeError`).
#[derive(Clone, Debug)]
pub enum Defect {
    Format(String),
    Py(String),
}

type R<T> = Result<T, Defect>;

/// `_records(view)`: the records of the stream up to a defect of the framing, and the defect.
pub fn records(view: &[u8]) -> (Vec<(u32, &[u8])>, Option<String>) {
    let mut out = Vec::new();
    let mut position = 0usize;
    let size = view.len();
    let header = "the record stream ends inside a record header";
    while position < size {
        let mut rtype = u32::from(view[position]);
        position += 1;
        if rtype & 0x80 != 0 {
            if position >= size {
                return (out, Some(header.into()));
            }
            rtype = (rtype & 0x7F) | (u32::from(view[position] & 0x7F) << 7);
            position += 1;
        }
        let mut length: usize = 0;
        for index in 0..4 {
            if position >= size {
                return (out, Some(header.into()));
            }
            let byte = view[position];
            position += 1;
            length |= usize::from(byte & 0x7F) << (7 * index);
            if byte & 0x80 == 0 {
                break;
            }
        }
        if size - position < length {
            return (out, Some("the record stream ends inside a record body".into()));
        }
        out.push((rtype, &view[position..position + length]));
        position += length;
    }
    (out, None)
}

/// A cursor over the body of a record (`_Body`).
struct Body<'a> {
    view: &'a [u8],
    position: usize,
}

impl<'a> Body<'a> {
    fn new(view: &'a [u8]) -> Body<'a> {
        Body { view, position: 0 }
    }

    fn take(&mut self, count: u64) -> R<&'a [u8]> {
        let available = (self.view.len() - self.position) as u64;
        if available < count {
            return Err(Defect::Format("the record body ends inside a value".into()));
        }
        let start = self.position;
        self.position += count as usize;
        Ok(&self.view[start..self.position])
    }

    fn u8(&mut self) -> R<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> R<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> R<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn i32(&mut self) -> R<i32> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn double(&mut self) -> R<f64> {
        Ok(f64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn rk(&mut self) -> R<f64> {
        Ok(crate::excel::common::decode_rk(self.take(4)?))
    }

    fn string(&mut self) -> R<String> {
        let count = self.u32()?;
        if count == 0 {
            return Ok(String::new());
        }
        let raw = self.take(2 * u64::from(count))?;
        codecs::utf16le(raw).map_err(|e| Defect::Py(e.to_string()))
    }
}

/// A worksheet or macrosheet of an [`XlsbWorkbook`] (`XlsbSheet`).
pub struct XlsbSheet {
    pub name: String,
    pub kind: SheetKind,
    pub part: Option<String>,
}

/// A reader for workbooks in the MS-XLSB format (`XlsbWorkbook`).
pub struct XlsbWorkbook {
    package: Package,
    pub date_mode_1904: bool,
    shared_strings: Vec<String>,
    formats: RefCell<HashMap<u16, String>>,
    style_formats: RefCell<Option<Vec<u16>>>,
    sheets: Vec<XlsbSheet>,
    names: Vec<DefinedName>,
    supporting_links: Vec<u32>,
    externsheet: Vec<(u32, i32, i32)>,
}

fn resolve(target: &str) -> String {
    let target = target.replace('\\', "/");
    if target.starts_with('/') {
        return target.trim_start_matches('/').to_string();
    }
    normpath(&join("xl", &target))
}

impl XlsbWorkbook {
    /// `XlsbWorkbook(data)`
    pub fn new(data: &[u8]) -> XlResult<XlsbWorkbook> {
        let package = Package::new(data).map_err(|e| XlError::Other(crate::error::Error::Value(e.message().to_string())))?;
        let mut workbook = XlsbWorkbook {
            package,
            date_mode_1904: false,
            shared_strings: Vec::new(),
            formats: RefCell::new(HashMap::new()),
            style_formats: RefCell::new(None),
            sheets: Vec::new(),
            names: Vec::new(),
            supporting_links: Vec::new(),
            externsheet: Vec::new(),
        };
        let Some(part) = workbook.package.read("xl/workbook.bin")? else {
            return Err(XlError::format("the package has no workbook part"));
        };
        let rels = workbook.relationships()?;
        let (records, framing) = records(&part);
        let mut stopped = false;
        for (rtype, record) in records {
            let step = (|| -> R<bool> {
                match rtype {
                    rec::END_BOOK => return Ok(true),
                    rec::WB_PROP => {
                        let flags = Body::new(record).u32()?;
                        workbook.date_mode_1904 = flags & 1 != 0;
                    }
                    rec::BUNDLE_SH => {
                        let mut body = Body::new(record);
                        body.u32()?;
                        body.u32()?;
                        let rid = body.string()?;
                        let name = body.string()?;
                        let (part, kind) = match rels.get(&rid) {
                            Some((target, rel_type)) => (Some(resolve(target)), sheet_kind_of_relationship(rel_type)),
                            None => (None, SheetKind::Other),
                        };
                        workbook.sheets.push(XlsbSheet { name, kind, part });
                    }
                    rec::NAME => {
                        let name = name_record(record)?;
                        workbook.names.push(name);
                    }
                    rec::EXTERN_SHEET => {
                        let mut body = Body::new(record);
                        for _ in 0..body.u32()? {
                            let entry = (body.u32()?, body.i32()?, body.i32()?);
                            workbook.externsheet.push(entry);
                        }
                    }
                    t if is_supporting_link(t) => workbook.supporting_links.push(t),
                    _ => {}
                }
                Ok(false)
            })();
            match step {
                Ok(false) => {}
                Ok(true) => {
                    stopped = true;
                    break;
                }
                Err(Defect::Format(m)) => return Err(XlError::Format(m)),
                Err(Defect::Py(_)) => return Err(XlError::format("the workbook part is malformed")),
            }
        }
        if !stopped {
            if let Some(m) = framing {
                return Err(XlError::Format(m));
            }
        }
        workbook.load_shared_strings()?;
        Ok(workbook)
    }

    pub fn sheets(&self) -> &[XlsbSheet] {
        &self.sheets
    }

    pub(crate) fn sheet_list(&self) -> Vec<(&str, SheetKind)> {
        self.sheets.iter().map(|s| (s.name.as_str(), s.kind)).collect()
    }

    pub fn defined_names(&self) -> &[DefinedName] {
        &self.names
    }

    /// `formula(source)`
    pub fn formula<K: FormulaKind>(&self, tree: &mut Tree<K>, source: &FormulaSource) -> Option<NodeId> {
        match source {
            FormulaSource::None => None,
            FormulaSource::Text(text) => Some(unparsed(tree, text.clone())),
            FormulaSource::Bytes(bytes) => {
                let decoder = XlsbRpnDecoder::new(bytes, Some(self as &dyn RpnContext));
                Some(match decoder.decode(tree) {
                    Ok(node) => node,
                    Err(_) => unparsed(tree, hex(bytes)),
                })
            }
        }
    }

    fn relationships(&self) -> XlResult<IndexMap<String, (String, String)>> {
        let mut result = IndexMap::new();
        let Some(part) = self.package.read("xl/_rels/workbook.bin.rels")? else { return Ok(result) };
        let Ok(tree) = xml::fromstring(&part) else { return Ok(result) };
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

    fn load_shared_strings(&mut self) -> XlResult<()> {
        let Some(part) = self.package.read("xl/sharedStrings.bin")? else { return Ok(()) };
        let (records, framing) = records(&part);
        for (rtype, record) in records {
            if rtype == rec::SST_ITEM {
                let mut body = Body::new(record);
                let item = body.u8().and_then(|_| body.string());
                match item {
                    Ok(text) => self.shared_strings.push(text),
                    Err(Defect::Format(m)) => return Err(XlError::Format(m)),
                    Err(Defect::Py(_)) => return Err(XlError::format("the shared string part is malformed")),
                }
            } else if rtype == rec::END_SST {
                return Ok(());
            }
        }
        match framing {
            Some(m) => Err(XlError::Format(m)),
            None => Ok(()),
        }
    }

    fn load_styles(&self) -> R<()> {
        *self.style_formats.borrow_mut() = Some(Vec::new());
        let part = match self.package.read("xl/styles.bin") {
            Ok(Some(part)) => part,
            Ok(None) => return Ok(()),
            Err(XlError::Format(m)) => return Err(Defect::Format(m)),
            Err(XlError::Other(e)) => return Err(Defect::Format(e.to_string())),
        };
        let (records, framing) = records(&part);
        let mut reading_xfs = false;
        for (rtype, record) in records {
            match rtype {
                rec::FMT => {
                    let mut body = Body::new(record);
                    let key = body.u16()?;
                    let text = body.string()?;
                    self.formats.borrow_mut().insert(key, text);
                }
                rec::BEGIN_CELL_XFS => reading_xfs = true,
                rec::END_CELL_XFS => reading_xfs = false,
                rec::XF if reading_xfs => {
                    let mut body = Body::new(record);
                    body.u16()?;
                    let id = body.u16()?;
                    self.style_formats.borrow_mut().as_mut().unwrap().push(id);
                }
                rec::END_STYLE_SHEET => return Ok(()),
                _ => {}
            }
        }
        match framing {
            Some(m) => Err(Defect::Format(m)),
            None => Ok(()),
        }
    }

    fn style_is_date(&self, style: u32) -> R<bool> {
        if self.style_formats.borrow().is_none() {
            self.load_styles()?;
        }
        let style_formats = self.style_formats.borrow();
        let style_formats = style_formats.as_ref().unwrap();
        let Some(&fmt_id) = style_formats.get(style as usize) else { return Ok(false) };
        match self.formats.borrow().get(&fmt_id) {
            Some(code) => Ok(is_date_format_string(code)),
            None => Ok(is_builtin_date_format(i64::from(fmt_id))),
        }
    }

    /// `cells()` of the sheet at the given position.
    pub fn cells(&self, index: usize) -> Cells {
        let sheet = &self.sheets[index];
        let mut cells = Vec::new();
        let error = match self.read_cells(sheet, &mut cells) {
            Ok(()) => None,
            Err(Ok(e)) => Some(e),
            Err(Err(Defect::Format(m))) => Some(XlError::Format(m)),
            Err(Err(Defect::Py(m))) => Some(XlError::format(format!("sheet {} is malformed: {}", str_repr(&sheet.name), m))),
        };
        (cells, error)
    }

    fn read_cells(&self, sheet: &XlsbSheet, cells: &mut Vec<Cell>) -> Result<(), Result<XlError, Defect>> {
        let Some(part) = &sheet.part else {
            return Err(Ok(XlError::format(format!("sheet {} is not attached to a sheet part", str_repr(&sheet.name)))));
        };
        let body = match self.package.read(part) {
            Ok(Some(body)) => body,
            Ok(None) => {
                return Err(Ok(XlError::format(format!(
                    "part {} of sheet {} is missing",
                    str_repr(part),
                    str_repr(&sheet.name)
                ))))
            }
            Err(e) => return Err(Ok(e)),
        };
        let (records, framing) = records(&body);
        let mut row: i64 = -1;
        let mut in_data = false;
        for (rtype, record) in records {
            if rtype == rec::ROW_HDR {
                row = i64::from(Body::new(record).u32().map_err(Err)?);
            } else if rtype == rec::BEGIN_SHEET_DATA {
                in_data = true;
            } else if rtype == rec::END_SHEET_DATA {
                return Ok(());
            } else if in_data && is_cell_record(rtype) {
                if row < 0 {
                    return Err(Ok(XlError::format(format!(
                        "sheet {} has a cell record before any row header",
                        str_repr(&sheet.name)
                    ))));
                }
                let cell = self.cell(sheet, rtype, record, row).map_err(Err)?;
                cells.push(cell);
            }
        }
        match framing {
            Some(m) => Err(Ok(XlError::Format(m))),
            None => Ok(()),
        }
    }

    fn cell(&self, sheet: &XlsbSheet, rtype: u32, record: &[u8], row: i64) -> R<Cell> {
        let mut body = Body::new(record);
        let col = i64::from(body.u32()?);
        let style = body.u32()?;
        let (r, c) = (row + 1, col + 1);
        if rtype == rec::CELL_BLANK {
            return Ok(Cell::new(r, c, CellKind::Blank, CellValue::None, FormulaSource::None));
        }
        if rtype == rec::CELL_ISST {
            let index = body.u32()?;
            let strings = &self.shared_strings;
            if index as usize >= strings.len() {
                return Err(Defect::Format(format!(
                    "sheet {} references shared string {} outside the table of {} entries",
                    str_repr(&sheet.name),
                    index,
                    strings.len()
                )));
            }
            return Ok(Cell::new(r, c, CellKind::Text, CellValue::Text(strings[index as usize].clone()), FormulaSource::None));
        }
        enum V {
            Text(String),
            Number(f64),
            Bool(bool),
            Error(String),
        }
        let value = match rtype {
            rec::CELL_ST | rec::FMLA_STRING => V::Text(body.string()?),
            rec::CELL_RK => V::Number(body.rk()?),
            rec::CELL_REAL | rec::FMLA_NUM => V::Number(body.double()?),
            rec::CELL_BOOL | rec::FMLA_BOOL => V::Bool(body.u8()? != 0),
            rec::CELL_ERROR | rec::FMLA_ERROR => {
                let code = body.u8()?;
                V::Error(error_text(code).map(str::to_string).unwrap_or_else(|| format!("#{:02X}", code)))
            }
            _ => return Ok(Cell::new(r, c, CellKind::Blank, CellValue::None, FormulaSource::None)),
        };
        let mut formula = FormulaSource::None;
        if is_formula_record(rtype) {
            body.u16()?;
            let size = body.u32()?;
            if size > 0 {
                formula = FormulaSource::Bytes(body.take(u64::from(size))?.to_vec());
            }
        }
        Ok(match value {
            V::Text(text) => Cell::new(r, c, CellKind::Text, CellValue::Text(text), formula),
            V::Bool(b) => Cell::new(r, c, CellKind::Boolean, CellValue::Bool(b), formula),
            V::Error(e) => Cell::new(r, c, CellKind::Error, CellValue::Text(e), formula),
            V::Number(number) => {
                let whole = if number.is_finite() && number.fract() == 0.0 {
                    crate::scripts::base::pynum::whole(number)
                } else {
                    None
                };
                if self.style_is_date(style)? {
                    let serial = match &whole {
                        Some(i) => match i64::try_from(i) {
                            Ok(v) => Serial::Int(v),
                            Err(_) => Serial::Float(number),
                        },
                        None => Serial::Float(number),
                    };
                    let mut cell = date_cell(r, c, serial, self.date_mode_1904, formula, false);
                    if cell.kind == CellKind::Date {
                        if let Some(i) = whole {
                            cell.value = CellValue::Int(i);
                        }
                    }
                    cell
                } else {
                    let value = match whole {
                        Some(i) => CellValue::Int(i),
                        None => CellValue::Float(number),
                    };
                    Cell::new(r, c, CellKind::Number, value, formula)
                }
            }
        })
    }
}

fn name_record(record: &[u8]) -> R<DefinedName> {
    let mut body = Body::new(record);
    body.u32()?;
    body.u8()?;
    let scope = body.u32()?;
    let name = body.string()?;
    let size = body.u32()?;
    let formula = body.take(u64::from(size))?.to_vec();
    Ok(DefinedName {
        name,
        formula: FormulaSource::Bytes(formula),
        sheet: if scope == GLOBAL_NAME { None } else { Some(scope as usize) },
    })
}

impl RpnContext for XlsbWorkbook {
    fn defined_name(&self, index: u32) -> RpnResult<(String, Option<String>)> {
        if !(1 <= index && index as usize <= self.names.len()) {
            return Err(RpnError(format!("the name index {} does not exist", index)));
        }
        let record = &self.names[index as usize - 1];
        let mut sheet = None;
        if let Some(scope) = record.sheet {
            if scope >= self.sheets.len() {
                return Err(RpnError(format!("the name {} is scoped to a missing sheet", record.name)));
            }
            sheet = Some(self.sheets[scope].name.clone());
        }
        Ok((record.name.clone(), sheet))
    }

    fn extern_sheets(&self, ixti: u32) -> RpnResult<Vec<String>> {
        if ixti as usize >= self.externsheet.len() {
            return Err(RpnError(format!("the extern-sheet index {} does not exist", ixti)));
        }
        let (link, first, last) = self.externsheet[ixti as usize];
        if link as usize >= self.supporting_links.len() {
            return Err(RpnError(format!("the extern-sheet index {} names a missing supporting link", ixti)));
        }
        if self.supporting_links[link as usize] != rec::SUP_SELF {
            return Err(RpnError(format!("the extern-sheet index {} names a sheet of another document", ixti)));
        }
        if (first == -1 && last == -1) || (first == -2 && last == -2) {
            return Err(RpnError("a 3-D reference names a deleted or unspecified sheet".into()));
        }
        let count = self.sheets.len() as i64;
        let (f, l) = (i64::from(first), i64::from(last));
        if f > l || !(0..count).contains(&f) || !(0..count).contains(&l) {
            return Err(RpnError(format!("the extern-sheet index {} does not span sheets of this workbook", ixti)));
        }
        if f == l {
            return Ok(vec![self.sheets[f as usize].name.clone()]);
        }
        Ok(vec![self.sheets[f as usize].name.clone(), self.sheets[l as usize].name.clone()])
    }
}

