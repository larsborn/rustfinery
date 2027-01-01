//! Port of `refinery.lib.excel.biff`: a reader for the cell values of workbooks in the BIFF
//! record format (XLS), every version from BIFF2 to BIFF8, including raw BIFF2-4 streams that
//! are not wrapped in an OLE container.
//!
//! The Python reader slices `memoryview`s and unpacks with `struct`, so a record that is too
//! short raises `struct.error` or `IndexError` while some reads (`int.from_bytes` of a slice)
//! quietly read fewer bytes. Both behaviours are reproduced: [`Defect::Py`] stands for the
//! exceptions in `_DEFECTS`, the lenient reads are [`u16_at`] and [`py_slice`].
#![cfg(any(not(office_only), office_xls))]

use std::cell::RefCell;
use std::collections::HashMap;

use crate::excel::common::{
    date_cell, error_text, is_builtin_date_format, is_date_format_string, BiffVersion, Cell, CellKind, CellValue,
    DefinedName, FormulaSource, Serial, SheetKind,
};
use crate::excel::formula::model::FormulaKind;
use crate::excel::formula::ptg::{RpnContext, RpnError, RpnResult};
use crate::excel::formula::BiffRpnDecoder;
use crate::excel::workbook::codecs::{self, encoding_of_codepage};
use crate::excel::workbook::{hex, unparsed, Cells, XlError, XlResult};
use crate::ole::file::{is_ole_file, OleError, OleFile, OleFileLike};
use crate::scripts::base::{NodeId, Tree};
use crate::value::str_repr;
use num_bigint::BigInt;

mod rec {
    pub const BLANK_B2: u16 = 0x0001;
    pub const INTEGER_B2: u16 = 0x0002;
    pub const NUMBER_B2: u16 = 0x0003;
    pub const LABEL_B2: u16 = 0x0004;
    pub const BOOLERR_B2: u16 = 0x0005;
    pub const FORMULA: u16 = 0x0006;
    pub const STRING_B2: u16 = 0x0007;
    pub const EXTERNSHEET: u16 = 0x0017;
    pub const NAME: u16 = 0x0018;
    pub const ARRAY_B2: u16 = 0x0021;
    pub const TABLEOP_B2: u16 = 0x0036;
    pub const TABLEOP2: u16 = 0x0037;
    pub const CONTINUE: u16 = 0x003C;
    pub const XF2: u16 = 0x0043;
    pub const IXFE: u16 = 0x0044;
    pub const CODEPAGE: u16 = 0x0042;
    pub const DATEMODE: u16 = 0x0022;
    pub const FILEPASS: u16 = 0x002F;
    pub const FORMULA4: u16 = 0x0406;
    pub const MULRK: u16 = 0x00BD;
    pub const MULBLANK: u16 = 0x00BE;
    pub const ARRAY: u16 = 0x0221;
    pub const RSTRING: u16 = 0x00D6;
    pub const SST: u16 = 0x00FC;
    pub const LABELSST: u16 = 0x00FD;
    pub const BLANK: u16 = 0x0201;
    pub const NUMBER: u16 = 0x0203;
    pub const LABEL: u16 = 0x0204;
    pub const BOOLERR: u16 = 0x0205;
    pub const FORMULA3: u16 = 0x0206;
    pub const STRING: u16 = 0x0207;
    pub const TABLEOP: u16 = 0x0236;
    pub const XF: u16 = 0x00E0;
    pub const FORMAT: u16 = 0x041E;
    pub const FORMAT2: u16 = 0x001E;
    pub const RK: u16 = 0x027E;
    pub const SHRFMLA: u16 = 0x04BC;
    pub const SUPBOOK: u16 = 0x01AE;
    pub const BOUNDSHEET: u16 = 0x0085;
    pub const SHEETHDR: u16 = 0x008F;
    pub const XF3: u16 = 0x0243;
    pub const XF4: u16 = 0x0443;
    pub const EOF: u16 = 0x000A;
}

fn is_formula_record(op: u16) -> bool {
    matches!(op, rec::FORMULA | rec::FORMULA3 | rec::FORMULA4)
}

fn is_string_record(op: u16) -> bool {
    matches!(op, rec::STRING | rec::STRING_B2)
}

fn is_formula_intermediate(op: u16) -> bool {
    matches!(op, rec::SHRFMLA | rec::ARRAY | rec::ARRAY_B2 | rec::TABLEOP | rec::TABLEOP2 | rec::TABLEOP_B2)
}

fn is_biff2_cell(op: u16) -> bool {
    matches!(op, rec::BLANK_B2 | rec::INTEGER_B2 | rec::NUMBER_B2 | rec::LABEL_B2 | rec::BOOLERR_B2)
}

fn is_bof(op: u16) -> bool {
    matches!(op, 0x0009 | 0x0209 | 0x0409 | 0x0809)
}

const STREAM_GLOBALS: u16 = 0x0005;
const STREAM_GLOBALS_4W: u16 = 0x0100;
const STREAM_WORKSHEET: u16 = 0x0010;
const STREAM_MACROSHEET: u16 = 0x0040;

fn sheet_kind(code: u8) -> SheetKind {
    match code {
        0x00 => SheetKind::Worksheet,
        0x01 => SheetKind::Macrosheet,
        0x02 => SheetKind::Chart,
        0x06 => SheetKind::Module,
        _ => SheetKind::Other,
    }
}

fn builtin_defined_name(code: u32) -> Option<&'static str> {
    Some(match code {
        0x00 => "consolidate_area",
        0x01 => "auto_open",
        0x02 => "auto_close",
        0x03 => "extract",
        0x04 => "database",
        0x05 => "criteria",
        0x06 => "print_area",
        0x07 => "print_titles",
        0x08 => "recorder",
        0x09 => "data_form",
        0x0A => "auto_activate",
        0x0B => "auto_deactivate",
        0x0C => "sheet_title",
        0x0D => "_filterdatabase",
        _ => return None,
    })
}

const NAME_BUILTIN: u16 = 0x20;

/// Why reading stopped: an `ExcelFormatError` with its message, or one of the exceptions of
/// `_DEFECTS` (`struct.error`, `UnicodeDecodeError`, `IndexError`) with its message.
#[derive(Clone, Debug)]
pub enum Defect {
    Format(String),
    Py(String),
}

type R<T> = Result<T, Defect>;

fn format<T>(message: impl Into<String>) -> R<T> {
    Err(Defect::Format(message.into()))
}

fn index_error<T>() -> R<T> {
    Err(Defect::Py("index out of range".into()))
}

/// `struct.unpack_from` needs `size` bytes at `offset`.
fn need(body: &[u8], offset: usize, size: usize) -> R<()> {
    if offset + size > body.len() {
        return Err(Defect::Py(format!(
            "unpack_from requires a buffer of at least {} bytes for unpacking {} bytes at offset {} (actual buffer size is {})",
            offset + size,
            size,
            offset,
            body.len()
        )));
    }
    Ok(())
}

fn h(body: &[u8], offset: usize) -> R<u16> {
    need(body, offset, 2)?;
    Ok(u16::from_le_bytes([body[offset], body[offset + 1]]))
}

fn i(body: &[u8], offset: usize) -> R<i32> {
    need(body, offset, 4)?;
    Ok(i32::from_le_bytes(body[offset..offset + 4].try_into().unwrap()))
}

fn d(body: &[u8], offset: usize) -> R<f64> {
    need(body, offset, 8)?;
    Ok(f64::from_le_bytes(body[offset..offset + 8].try_into().unwrap()))
}

/// `body[index]`
fn byte(body: &[u8], index: usize) -> R<u8> {
    match body.get(index) {
        Some(b) => Ok(*b),
        None => index_error(),
    }
}

/// `int.from_bytes(body[offset:offset + size], 'little')`: reads what is there.
fn uint_at(body: &[u8], offset: usize, size: usize) -> u64 {
    let start = offset.min(body.len());
    let end = (offset + size).min(body.len());
    body[start..end].iter().rev().fold(0u64, |acc, b| acc << 8 | u64::from(*b))
}

/// `_u16(body, offset)`
fn u16_at(body: &[u8], offset: usize) -> u64 {
    uint_at(body, offset, 2)
}

/// `body[start:end]` with the clamping of Python slices, for non-negative bounds.
fn py_slice(body: &[u8], start: i64, end: i64) -> &[u8] {
    let len = body.len() as i64;
    let norm = |x: i64| if x < 0 { (x + len).max(0) } else { x.min(len) };
    let (s, e) = (norm(start), norm(end));
    if s >= e {
        return &[];
    }
    &body[s as usize..e as usize]
}

fn decode(data: &[u8], encoding: &str) -> R<String> {
    codecs::decode(data, encoding).map_err(|e| Defect::Py(e.to_string()))
}

/// `decode_rk` of the reference for a slice that can be shorter than four bytes.
fn decode_rk(rk: &[u8]) -> R<f64> {
    let first = byte(rk, 0)?;
    let flags = first & 0x03;
    let number = if flags & 0x02 != 0 {
        let size = rk.len().min(4);
        let raw = uint_at(rk, 0, size) as i64;
        let bits = 8 * size as u32;
        let signed = if size > 0 && raw & (1 << (bits - 1)) != 0 { raw - (1i64 << bits) } else { raw };
        (signed >> 2) as f64
    } else {
        if rk.len() < 4 {
            return index_error();
        }
        f64::from_le_bytes([0, 0, 0, 0, first & 0xFC, rk[1], rk[2], rk[3]])
    };
    if flags & 0x01 != 0 {
        return Ok(number / 100.0);
    }
    Ok(number)
}

/// The record framing of a BIFF stream (`_RecordStream`).
struct RecordStream<'v> {
    view: &'v [u8],
    position: usize,
    pending: Option<(u16, &'v [u8])>,
}

impl<'v> RecordStream<'v> {
    fn new(view: &'v [u8], position: usize) -> RecordStream<'v> {
        RecordStream { view, position, pending: None }
    }

    /// `next(stream)`: `Ok(None)` is `StopIteration`.
    fn next(&mut self) -> R<Option<(u16, &'v [u8])>> {
        if let Some(pending) = self.pending.take() {
            return Ok(Some(pending));
        }
        let view = self.view;
        if view.len() < self.position || view.len() - self.position < 4 {
            return Ok(None);
        }
        let p = self.position;
        let opcode = u16::from_le_bytes([view[p], view[p + 1]]);
        let length = u16::from_le_bytes([view[p + 2], view[p + 3]]) as usize;
        if view.len() - (p + 4) < length {
            return format("the BIFF stream ends inside a record body");
        }
        self.position += 4 + length;
        Ok(Some((opcode, &view[p + 4..p + 4 + length])))
    }

    fn peek(&mut self) -> R<Option<(u16, &'v [u8])>> {
        if self.pending.is_none() {
            self.pending = self.next()?;
        }
        Ok(self.pending)
    }

    fn next_record(&mut self) -> R<(u16, &'v [u8])> {
        match self.next()? {
            Some(record) => Ok(record),
            None => format("the BIFF stream ends where a record was required"),
        }
    }
}

struct Bof {
    version: BiffVersion,
    stream_type: u16,
}

fn read_bof(stream: &mut RecordStream<'_>) -> R<Bof> {
    let (opcode, body) = stream.next_record()?;
    if !is_bof(opcode) {
        return format("the BIFF stream does not start with a BOF record");
    }
    if body.len() < 4 {
        return format("the BOF record is truncated");
    }
    let version_word = u16_at(body, 0) as u16;
    let stream_type = u16_at(body, 2) as u16;
    let family = opcode >> 8;
    let version = if family == 0x08 {
        match version_word {
            0x0600 => Some(BiffVersion::Biff8),
            0x0500 => Some(BiffVersion::Biff5),
            0x0000 | 0x0007 | 0x0200 => Some(BiffVersion::Biff2_1),
            0x0300 => Some(BiffVersion::Biff3),
            0x0400 => Some(BiffVersion::Biff4),
            _ => None,
        }
    } else {
        match family {
            0x00 => Some(BiffVersion::Biff2_1),
            0x02 => Some(BiffVersion::Biff3),
            0x04 => Some(BiffVersion::Biff4),
            _ => None,
        }
    };
    let Some(mut version) = version else {
        return format(format!("the BOF record has the unknown version word {:#06x}", version_word));
    };
    if version == BiffVersion::Biff4 && stream_type == STREAM_GLOBALS_4W {
        version = BiffVersion::Biff4W;
    }
    Ok(Bof { version, stream_type })
}

/// A number as Python holds it after `int(value)` of an integral float.
#[derive(Clone, Debug)]
enum Number {
    Int(BigInt),
    Float(f64),
}

impl Number {
    fn from_f64(value: f64) -> Number {
        if value.is_finite() && value.fract() == 0.0 {
            if let Some(i) = crate::scripts::base::pynum::whole(value) {
                return Number::Int(i);
            }
        }
        Number::Float(value)
    }

    fn serial(&self) -> Serial {
        match self {
            Number::Int(i) => match i64::try_from(i) {
                Ok(v) => Serial::Int(v),
                Err(_) => Serial::Float(crate::scripts::base::pynum::int_to_float(i).unwrap_or(f64::INFINITY)),
            },
            Number::Float(f) => Serial::Float(*f),
        }
    }

    fn value(self) -> CellValue {
        match self {
            Number::Int(i) => CellValue::Int(i),
            Number::Float(f) => CellValue::Float(f),
        }
    }
}

/// `date_cell` for a number that may not fit a 64-bit serial.
fn number_date_cell(row: i64, col: i64, value: Number, mode_1904: bool, formula: FormulaSource, assignment: bool) -> Cell {
    let mut cell = date_cell(row, col, value.serial(), mode_1904, formula, assignment);
    if cell.kind == CellKind::Date {
        cell.value = value.value();
    }
    cell
}

#[derive(Clone, Debug)]
struct Supbook {
    internal: bool,
    #[allow(dead_code)]
    sheets: Vec<String>,
}

/// The workbook-level state that records of the globals (and, up to BIFF4W, of the sheets) set.
#[derive(Default)]
struct State {
    encoding: Option<&'static str>,
    date_mode_1904: bool,
    shared_strings: Vec<String>,
    formats: HashMap<i64, String>,
    format_count: i64,
    xf_format_keys: Vec<i64>,
    ixfe: Option<i64>,
    names: Vec<DefinedName>,
    externsheet: Vec<(u16, u16, u16)>,
    supbooks: Vec<Supbook>,
}

/// A worksheet or macrosheet of a [`BiffWorkbook`] (`BiffSheet`).
pub struct BiffSheet {
    pub name: String,
    pub kind: SheetKind,
    offset: i64,
    cells: RefCell<Option<(Vec<Cell>, Option<String>)>>,
    shared: RefCell<Vec<(u16, u16, u8, u8, Vec<u8>)>>,
}

impl BiffSheet {
    fn new(name: String, kind: SheetKind, offset: i64) -> BiffSheet {
        BiffSheet { name, kind, offset, cells: RefCell::new(None), shared: RefCell::new(Vec::new()) }
    }
}

/// A reader for workbooks in the BIFF record format (`BiffWorkbook`).
pub struct BiffWorkbook {
    view: Vec<u8>,
    pub version: BiffVersion,
    state: RefCell<State>,
    sheets: Vec<BiffSheet>,
    all_sheet_names: Vec<String>,
    whole_stream_sheet: bool,
}

fn ole_error(e: OleError) -> XlError {
    if e.is_ole_file_error() || matches!(e, OleError::Eof(_)) {
        XlError::format("the OLE container of the workbook is defective")
    } else {
        XlError::Other(e.into())
    }
}

impl BiffWorkbook {
    /// `BiffWorkbook(data)`
    pub fn new(data: &[u8]) -> XlResult<BiffWorkbook> {
        let view = BiffWorkbook::locate_stream(data)?;
        let to_xl = |d: Defect| match d {
            Defect::Format(m) => XlError::Format(m),
            Defect::Py(_) => XlError::format("the workbook stream is malformed"),
        };
        let mut workbook = BiffWorkbook {
            view,
            version: BiffVersion::Biff8,
            state: RefCell::new(State::default()),
            sheets: Vec::new(),
            all_sheet_names: Vec::new(),
            whole_stream_sheet: false,
        };
        let view = std::mem::take(&mut workbook.view);
        let result = (|| -> R<()> {
            let mut stream = RecordStream::new(&view, 0);
            let bof = read_bof(&mut stream)?;
            if !(bof.stream_type == STREAM_GLOBALS
                || bof.stream_type == STREAM_GLOBALS_4W && bof.version == BiffVersion::Biff4W
                || bof.version < BiffVersion::Biff5 && bof.stream_type == STREAM_WORKSHEET
                || bof.stream_type == STREAM_MACROSHEET && bof.version == BiffVersion::Biff8)
            {
                return format("the BIFF stream is not a workbook substream");
            }
            workbook.version = bof.version;
            if workbook.version < BiffVersion::Biff4W {
                workbook.whole_stream_sheet = true;
                workbook.sheets = vec![BiffSheet::new("Sheet 1".into(), SheetKind::Worksheet, 0)];
            } else {
                workbook.parse_globals(&mut stream)?;
            }
            Ok(())
        })();
        workbook.view = view;
        result.map_err(to_xl)?;
        Ok(workbook)
    }

    fn locate_stream(data: &[u8]) -> XlResult<Vec<u8>> {
        if !is_ole_file(data) {
            return Ok(data.to_vec());
        }
        let ole = OleFile::new(data).map_err(ole_error)?;
        for name in ["Workbook", "Book"] {
            if ole.exists(name) {
                return ole.openstream(name).map_err(ole_error);
            }
        }
        Err(XlError::format("the OLE container has no workbook stream"))
    }

    pub fn date_mode_1904(&self) -> bool {
        self.state.borrow().date_mode_1904
    }

    pub(crate) fn sheet_list(&self) -> Vec<(&str, SheetKind)> {
        self.sheets.iter().map(|s| (s.name.as_str(), s.kind)).collect()
    }

    /// The sheets of the workbook: only worksheets and macrosheets.
    pub fn sheets(&self) -> &[BiffSheet] {
        &self.sheets
    }

    /// The names of the boundsheet table, chartsheets included.
    pub fn all_sheet_names(&self) -> &[String] {
        &self.all_sheet_names
    }

    /// The position of a sheet in the boundsheet table (first part of `sheet_index`).
    pub(crate) fn boundsheet_index(&self, name: &str) -> Option<usize> {
        let key = name.to_lowercase();
        self.all_sheet_names.iter().position(|n| n.to_lowercase() == key)
    }

    pub fn defined_names(&self) -> Vec<DefinedName> {
        self.state.borrow().names.clone()
    }

    /// The codec name of the workbook (`_codepage`).
    pub fn codepage(&self) -> &'static str {
        let mut state = self.state.borrow_mut();
        *state.encoding.get_or_insert(if self.version >= BiffVersion::Biff8 { "utf_16_le" } else { "iso-8859-1" })
    }

    /// `formula(source)`
    pub fn formula<K: FormulaKind>(&self, tree: &mut Tree<K>, source: &FormulaSource) -> Option<NodeId> {
        match source {
            FormulaSource::None => None,
            FormulaSource::Text(text) => Some(unparsed(tree, text.clone())),
            FormulaSource::Bytes(bytes) => {
                let codepage = self.codepage();
                let decoder = BiffRpnDecoder::new(bytes, self.version, Some(self as &dyn RpnContext), codepage);
                Some(match decoder.decode(tree) {
                    Ok(node) => node,
                    Err(_) => unparsed(tree, hex(bytes)),
                })
            }
        }
    }

    /// `cells()` of the sheet at the given position.
    pub fn cells(&self, index: usize) -> Cells {
        let sheet = &self.sheets[index];
        if sheet.cells.borrow().is_none() {
            let mut cells = Vec::new();
            let defect = match self.read(index, &mut cells) {
                Ok(()) => None,
                Err(Defect::Format(m)) => Some(m),
                Err(Defect::Py(m)) => Some(format!("sheet {} is malformed: {}", str_repr(&sheet.name), m)),
            };
            self.apply_shared_formulas(sheet, &mut cells);
            *sheet.cells.borrow_mut() = Some((cells, defect));
        }
        let cached = sheet.cells.borrow();
        let (cells, defect) = cached.as_ref().unwrap();
        (cells.clone(), defect.clone().map(XlError::Format))
    }

    fn apply_shared_formulas(&self, sheet: &BiffSheet, cells: &mut [Cell]) {
        let shared = sheet.shared.borrow();
        for cell in cells.iter_mut() {
            let FormulaSource::Bytes(formula) = &cell.formula else { continue };
            if !formula.starts_with(b"\x01") {
                continue;
            }
            let (row, col) = (cell.row - 1, cell.col - 1);
            for (first_row, last_row, first_col, last_col, template) in shared.iter() {
                if i64::from(*first_row) <= row && row <= i64::from(*last_row) && i64::from(*first_col) <= col && col <= i64::from(*last_col) {
                    cell.formula = FormulaSource::Bytes(template.clone());
                    break;
                }
            }
        }
    }

    fn read(&self, index: usize, cells: &mut Vec<Cell>) -> R<()> {
        let sheet = &self.sheets[index];
        let view = &self.view[..];
        if !(0 <= sheet.offset && sheet.offset < view.len() as i64) {
            return format(format!("sheet {} starts outside the stream", str_repr(&sheet.name)));
        }
        let mut stream = RecordStream::new(view, sheet.offset as usize);
        if self.whole_stream_sheet && index == 0 {
            stream.next_record()?;
        } else {
            let bof = read_bof(&mut stream)?;
            if !(bof.stream_type == STREAM_WORKSHEET || bof.stream_type == STREAM_MACROSHEET && bof.version == BiffVersion::Biff8) {
                return format(format!("sheet {} is not a worksheet substream", str_repr(&sheet.name)));
            }
        }
        if self.version == BiffVersion::Biff4W {
            let mut state = self.state.borrow_mut();
            state.formats = HashMap::new();
            state.format_count = 0;
            state.xf_format_keys = Vec::new();
        }
        let reads_workbook_state = self.version <= BiffVersion::Biff4W;
        let mut eof_found = false;
        while !eof_found {
            let Some((opcode, body)) = stream.next()? else { break };
            if opcode == rec::EOF {
                eof_found = true;
            } else if is_bof(opcode) {
                while let Some((opcode, _)) = stream.next()? {
                    if opcode == rec::EOF {
                        break;
                    }
                }
            } else if is_biff2_cell(opcode) && self.version < BiffVersion::Biff3 {
                self.biff2_record(opcode, body, cells)?;
            } else {
                if reads_workbook_state {
                    self.state_record(opcode, body, &mut stream)?;
                }
                self.cell_record(sheet, opcode, body, &mut stream, cells)?;
            }
        }
        if !eof_found {
            return format(format!("sheet {} has no EOF record", str_repr(&sheet.name)));
        }
        Ok(())
    }

    fn shared_formula(&self, sheet: &BiffSheet, body: &[u8]) -> R<()> {
        need(body, 0, 6)?;
        let first_row = u16::from_le_bytes([body[0], body[1]]);
        let last_row = u16::from_le_bytes([body[2], body[3]]);
        let (first_col, last_col) = (body[4], body[5]);
        let cce = u16_at(body, 8) as i64;
        let template = py_slice(body, 10, 10 + cce).to_vec();
        sheet.shared.borrow_mut().push((first_row, last_row, first_col, last_col, template));
        Ok(())
    }

    fn cell_record(&self, sheet: &BiffSheet, opcode: u16, body: &[u8], stream: &mut RecordStream<'_>, cells: &mut Vec<Cell>) -> R<()> {
        if is_formula_record(opcode) {
            let cell = self.formula_cell(sheet, body, stream)?;
            cells.push(cell);
        } else if opcode == rec::NUMBER {
            need(body, 0, 14)?;
            let (row, col, xf) = (h(body, 0)?, h(body, 2)?, h(body, 4)?);
            let number = d(body, 6)?;
            cells.push(self.number(row, col, Number::from_f64(number), Some(xf), None, FormulaSource::None));
        } else if opcode == rec::RK {
            need(body, 0, 6)?;
            let (row, col, xf) = (h(body, 0)?, h(body, 2)?, h(body, 4)?);
            let value = decode_rk(py_slice(body, 6, 10))?;
            cells.push(self.number(row, col, Number::from_f64(value), Some(xf), None, FormulaSource::None));
        } else if opcode == rec::MULRK {
            need(body, 0, 4)?;
            let (row, first) = (h(body, 0)?, h(body, 2)?);
            let last = u16_at(body, body.len() - 2) as i64;
            let mut pos: i64 = 4;
            let mut col = i64::from(first);
            while col <= last {
                let value = decode_rk(py_slice(body, pos + 2, pos + 6))?;
                let xf = u16_at(body, pos as usize) as u16;
                cells.push(self.number(row, col as u16, Number::from_f64(value), Some(xf), None, FormulaSource::None));
                pos += 6;
                col += 1;
            }
        } else if opcode == rec::LABELSST {
            need(body, 0, 10)?;
            let (row, col) = (h(body, 0)?, h(body, 2)?);
            let index = i(body, 6)?;
            let state = self.state.borrow();
            let strings = &state.shared_strings;
            if !(0 <= index && (index as usize) < strings.len()) {
                return format(format!(
                    "sheet {} references shared string {} outside the table of {} entries",
                    str_repr(&sheet.name),
                    index,
                    strings.len()
                ));
            }
            let text = strings[index as usize].clone();
            drop(state);
            cells.push(Cell::new(i64::from(row) + 1, i64::from(col) + 1, CellKind::Text, CellValue::Text(text), FormulaSource::None));
        } else if opcode == rec::LABEL || opcode == rec::RSTRING {
            need(body, 0, 4)?;
            let (row, col) = (h(body, 0)?, h(body, 2)?);
            let text = self.decode_cell_string(body, 6)?;
            cells.push(Cell::new(i64::from(row) + 1, i64::from(col) + 1, CellKind::Text, CellValue::Text(text), FormulaSource::None));
        } else if opcode == rec::BOOLERR {
            need(body, 0, 8)?;
            let (row, col) = (h(body, 0)?, h(body, 2)?);
            cells.push(boolean_or_error(row, col, body[6], body[7]));
        } else if opcode == rec::BLANK {
            need(body, 0, 4)?;
            let (row, col) = (h(body, 0)?, h(body, 2)?);
            cells.push(Cell::new(i64::from(row) + 1, i64::from(col) + 1, CellKind::Blank, CellValue::None, FormulaSource::None));
        } else if opcode == rec::MULBLANK {
            need(body, 0, 4)?;
            let (row, first) = (h(body, 0)?, h(body, 2)?);
            let last = u16_at(body, body.len() - 2) as i64;
            let mut col = i64::from(first);
            while col <= last {
                cells.push(Cell::new(i64::from(row) + 1, col + 1, CellKind::Blank, CellValue::None, FormulaSource::None));
                col += 1;
            }
        } else if opcode == rec::SHRFMLA {
            self.shared_formula(sheet, body)?;
        }
        Ok(())
    }

    fn biff2_record(&self, opcode: u16, body: &[u8], cells: &mut Vec<Cell>) -> R<()> {
        if opcode == rec::NUMBER_B2 || opcode == rec::INTEGER_B2 {
            need(body, 0, 4)?;
            let (row, col) = (h(body, 0)?, h(body, 2)?);
            let format_key = self.biff2_format_key(py_slice(body, 4, 7))?;
            let number = if opcode == rec::INTEGER_B2 {
                Number::Int(BigInt::from(h(body, 7)?))
            } else {
                Number::from_f64(d(body, 7)?)
            };
            cells.push(self.number(row, col, number, None, Some(format_key), FormulaSource::None));
        } else if opcode == rec::LABEL_B2 {
            need(body, 0, 4)?;
            let (row, col) = (h(body, 0)?, h(body, 2)?);
            let text = self.decode_short_string(body, 7)?;
            cells.push(Cell::new(i64::from(row) + 1, i64::from(col) + 1, CellKind::Text, CellValue::Text(text), FormulaSource::None));
        } else if opcode == rec::BOOLERR_B2 {
            need(body, 0, 4)?;
            let (row, col) = (h(body, 0)?, h(body, 2)?);
            cells.push(boolean_or_error(row, col, byte(body, 7)?, byte(body, 8)?));
        } else if opcode == rec::BLANK_B2 {
            need(body, 0, 4)?;
            let (row, col) = (h(body, 0)?, h(body, 2)?);
            cells.push(Cell::new(i64::from(row) + 1, i64::from(col) + 1, CellKind::Blank, CellValue::None, FormulaSource::None));
        }
        Ok(())
    }

    fn formula_cell(&self, sheet: &BiffSheet, body: &[u8], stream: &mut RecordStream<'_>) -> R<Cell> {
        let (row, col, result, formula, xf, format_key);
        if self.version < BiffVersion::Biff3 {
            need(body, 0, 4)?;
            row = h(body, 0)?;
            col = h(body, 2)?;
            result = py_slice(body, 7, 15);
            let size = byte(body, 19)? as i64;
            formula = py_slice(body, 20, 20 + size).to_vec();
            xf = None;
            format_key = Some(self.biff2_format_key(py_slice(body, 4, 7))?);
        } else {
            need(body, 0, 6)?;
            row = h(body, 0)?;
            col = h(body, 2)?;
            xf = Some(h(body, 4)?);
            result = py_slice(body, 6, 14);
            formula = py_slice(body, 22, 22 + u16_at(body, 20) as i64).to_vec();
            format_key = None;
        }
        let (r, c) = (i64::from(row) + 1, i64::from(col) + 1);
        let source = FormulaSource::Bytes(formula);
        if py_slice(result, 6, 8) == b"\xff\xff" {
            let code = result[0];
            return match code {
                0 => {
                    let text = self.string_after_formula(sheet, stream)?;
                    Ok(Cell::new(r, c, CellKind::Text, CellValue::Text(text), source))
                }
                1 => Ok(Cell::new(r, c, CellKind::Boolean, CellValue::Bool(result[2] != 0), source)),
                2 => Ok(Cell::new(r, c, CellKind::Error, CellValue::Text(error_string(result[2])), source)),
                3 => Ok(Cell::new(r, c, CellKind::Text, CellValue::Text(String::new()), source)),
                _ => format(format!("a formula cell has the unknown result code {}", code)),
            };
        }
        if result.len() != 8 {
            return Err(Defect::Py(format!("unpack requires a buffer of 8 bytes")));
        }
        let number = f64::from_le_bytes(result.try_into().unwrap());
        Ok(self.number(row, col, Number::from_f64(number), xf, format_key, source))
    }

    fn string_after_formula(&self, sheet: &BiffSheet, stream: &mut RecordStream<'_>) -> R<String> {
        let (mut opcode, mut body) = stream.next_record()?;
        if !is_string_record(opcode) {
            if !is_formula_intermediate(opcode) {
                return format(format!("a string formula result is followed by record {:#06x}", opcode));
            }
            if opcode == rec::SHRFMLA {
                self.shared_formula(sheet, body)?;
            }
            (opcode, body) = stream.next_record()?;
            if !is_string_record(opcode) {
                return format(format!("a string formula result is followed by record {:#06x}", opcode));
            }
        }
        self.decode_string_record(body, stream)
    }

    fn number(&self, row: u16, col: u16, value: Number, xf: Option<u16>, format_key: Option<i64>, formula: FormulaSource) -> Cell {
        let format_key = match format_key {
            Some(key) => Some(key),
            None => self.format_key_of_xf(xf.map(i64::from)),
        };
        let (r, c) = (i64::from(row) + 1, i64::from(col) + 1);
        if let Some(key) = format_key {
            if self.format_is_date(key) {
                let mode = self.state.borrow().date_mode_1904;
                return number_date_cell(r, c, value, mode, formula, false);
            }
        }
        Cell::new(r, c, CellKind::Number, value.value(), formula)
    }

    fn parse_globals(&mut self, stream: &mut RecordStream<'_>) -> R<()> {
        let mut sheets: Vec<BiffSheet> = Vec::new();
        let mut names: Vec<String> = Vec::new();
        let mut headers = 0usize;
        let mut result = Ok(());
        loop {
            let record = match stream.next() {
                Ok(Some(record)) => record,
                Ok(None) => break,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            };
            let (opcode, body) = record;
            if opcode == rec::EOF {
                break;
            }
            let step = if opcode == rec::BOUNDSHEET {
                self.boundsheet(body, &mut sheets, &mut names)
            } else if opcode == rec::SHEETHDR {
                let r = self.sheethdr(body, stream, &mut sheets, headers);
                headers += 1;
                r
            } else {
                self.state_record(opcode, body, stream)
            };
            if let Err(e) = step {
                result = Err(e);
                break;
            }
        }
        result?;
        self.sheets = sheets;
        self.all_sheet_names = names;
        Ok(())
    }

    fn state_record(&self, opcode: u16, body: &[u8], stream: &mut RecordStream<'_>) -> R<()> {
        match opcode {
            rec::SST => {
                let strings = self.shared_string_table(body, stream)?;
                self.state.borrow_mut().shared_strings = strings;
            }
            rec::CODEPAGE => {
                self.state.borrow_mut().encoding = Some(encoding_of_codepage(u16_at(body, 0) as u32));
            }
            rec::DATEMODE => {
                let mode = byte(body, 0)? == 1;
                self.state.borrow_mut().date_mode_1904 = mode;
            }
            rec::FILEPASS => return format("the workbook is encrypted"),
            rec::FORMAT | rec::FORMAT2 => self.format_record(body, opcode == rec::FORMAT2)?,
            rec::XF => self.state.borrow_mut().xf_format_keys.push(u16_at(body, 2) as i64),
            rec::XF2 => {
                let key = byte(body, 2)? & 0x3F;
                self.state.borrow_mut().xf_format_keys.push(i64::from(key));
            }
            rec::XF3 | rec::XF4 => {
                let key = byte(body, 1)?;
                self.state.borrow_mut().xf_format_keys.push(i64::from(key));
            }
            rec::IXFE => self.state.borrow_mut().ixfe = Some(u16_at(body, 0) as i64),
            rec::NAME if self.version >= BiffVersion::Biff5 => {
                let name = self.name_record(body)?;
                self.state.borrow_mut().names.push(name);
            }
            rec::EXTERNSHEET if self.version >= BiffVersion::Biff8 => {
                let count = h(body, 0)?;
                for index in 0..count as usize {
                    let at = 2 + 6 * index;
                    need(body, at, 6)?;
                    let entry = (h(body, at)?, h(body, at + 2)?, h(body, at + 4)?);
                    self.state.borrow_mut().externsheet.push(entry);
                }
            }
            rec::SUPBOOK if self.version >= BiffVersion::Biff8 => self.supbook_record(body)?,
            _ => {}
        }
        Ok(())
    }

    fn boundsheet(&self, body: &[u8], sheets: &mut Vec<BiffSheet>, names: &mut Vec<String>) -> R<()> {
        if self.version == BiffVersion::Biff4W {
            let name = self.decode_short_string(body, 0)?;
            sheets.push(BiffSheet::new(name, SheetKind::Worksheet, -1));
        } else {
            let offset = i(body, 0)?;
            let kind = sheet_kind(byte(body, 5)?);
            let name = if self.version >= BiffVersion::Biff8 {
                self.decode_unicode_string(body, 6, 1)?
            } else {
                self.decode_short_string(body, 6)?
            };
            names.push(name.clone());
            if matches!(kind, SheetKind::Worksheet | SheetKind::Macrosheet) {
                sheets.push(BiffSheet::new(name, kind, i64::from(offset)));
            }
        }
        Ok(())
    }

    fn name_record(&self, body: &[u8]) -> R<DefinedName> {
        need(body, 0, 10)?;
        let grbit = h(body, 0)?;
        let name_len = body[3] as usize;
        let formula_len = h(body, 4)? as i64;
        let scope = h(body, 8)?;
        let (mut name, end);
        if self.version >= BiffVersion::Biff8 {
            let mut position = 14usize;
            let (encoding, width) = if name_len > 0 || position < body.len() {
                let options = byte(body, position)?;
                position += 1;
                if options & 0x08 != 0 {
                    position += 2;
                }
                if options & 0x04 != 0 {
                    position += 4;
                }
                if options & 0x01 != 0 {
                    ("utf_16_le", 2)
                } else {
                    ("latin_1", 1)
                }
            } else {
                ("latin_1", 1)
            };
            name = decode(py_slice(body, position as i64, (position + width * name_len) as i64), encoding)?;
            end = position + width * name_len;
        } else {
            let codepage = self.codepage();
            name = decode(py_slice(body, 14, 14 + name_len as i64), codepage)?;
            end = 14 + name_len;
        }
        if grbit & NAME_BUILTIN != 0 && !name.is_empty() {
            let first = name.chars().next().unwrap();
            let code = first as u32;
            if let Some(spelled) = builtin_defined_name(code) {
                name = format!("{}{}", spelled, &name[first.len_utf8()..]);
            } else if name.chars().count() == 1 {
                name = format!("__builtin_{:#04x}", code);
            }
        }
        Ok(DefinedName {
            name,
            formula: FormulaSource::Bytes(py_slice(body, end as i64, end as i64 + formula_len).to_vec()),
            sheet: if scope == 0 { None } else { Some(usize::from(scope) - 1) },
        })
    }

    fn supbook_record(&self, body: &[u8]) -> R<()> {
        let count = h(body, 0)?;
        let internal = py_slice(body, 2, 4) == b"\x01\x04";
        if internal || py_slice(body, 0, 4) == b"\x01\x00\x01\x3A" {
            self.state.borrow_mut().supbooks.push(Supbook { internal, sheets: Vec::new() });
            return Ok(());
        }
        let (_url, mut position) = self.decode_counted_string(body, 2, 2)?;
        let mut sheets = Vec::new();
        for _ in 0..count {
            let (name, next) = self.decode_counted_string(body, position, 2)?;
            position = next;
            sheets.push(name);
        }
        self.state.borrow_mut().supbooks.push(Supbook { internal: false, sheets });
        Ok(())
    }

    fn sheethdr(&self, body: &[u8], stream: &mut RecordStream<'_>, sheets: &mut Vec<BiffSheet>, index: usize) -> R<()> {
        let length = i(body, 0)?;
        if length < 0 {
            return format("a sheet header announces a negative substream length");
        }
        let name = self.decode_short_string(body, 4)?;
        let position = stream.position;
        if index < sheets.len() && sheets[index].name == name {
            sheets[index].offset = position as i64;
        } else {
            sheets.push(BiffSheet::new(name, SheetKind::Worksheet, position as i64));
        }
        stream.position = position + length as usize;
        Ok(())
    }

    fn shared_string_table(&self, body: &[u8], stream: &mut RecordStream<'_>) -> R<Vec<String>> {
        if body.len() < 8 {
            return format("the shared string table is truncated");
        }
        let mut chunks: Vec<&[u8]> = vec![body];
        while let Some((opcode, _)) = stream.peek()? {
            if opcode != rec::CONTINUE {
                break;
            }
            chunks.push(stream.next()?.unwrap().1);
        }
        let truncated = || Defect::Format("the shared string table is truncated".into());
        let count = i(body, 4)?;
        let mut strings = Vec::new();
        let mut index = 0usize;
        let mut pos: i64 = 8;
        for _ in 0..count.max(0) {
            while pos >= chunks[index].len() as i64 {
                index += 1;
                if index >= chunks.len() {
                    return Err(truncated());
                }
                pos = 0;
            }
            let nchars = u16_at(chunks[index], pos as usize) as i64;
            pos += 2;
            let mut options = byte(chunks[index], pos as usize)?;
            pos += 1;
            let runs = if options & 0x08 != 0 { u16_at(chunks[index], pos as usize) as i64 } else { 0 };
            if options & 0x08 != 0 {
                pos += 2;
            }
            let phonetic = if options & 0x04 != 0 { i64::from(i(chunks[index], pos as usize)?) } else { 0 };
            if options & 0x04 != 0 {
                pos += 4;
            }
            let mut parts = String::new();
            let mut collected: i64 = 0;
            while collected < nchars {
                let need = nchars - collected;
                let available = chunks[index].len() as i64 - pos;
                let wide = options & 0x01 != 0;
                let take = if wide { (available >> 1).min(need) } else { available.min(need) };
                let size = if wide { 2 * take } else { take };
                let raw = py_slice(chunks[index], pos, pos + size);
                parts.push_str(&if wide { decode(raw, "utf_16_le")? } else { codecs::latin1(raw) });
                pos += size;
                collected += take;
                if collected < nchars {
                    index += 1;
                    if index >= chunks.len() {
                        return Err(truncated());
                    }
                    options = byte(chunks[index], 0)?;
                    pos = 1;
                }
            }
            for _ in 0..runs {
                (pos, index) = advance_chunks(&chunks, index, pos, 4)?;
            }
            (pos, index) = advance_chunks(&chunks, index, pos, phonetic)?;
            strings.push(parts);
        }
        Ok(strings)
    }

    fn format_record(&self, body: &[u8], format2: bool) -> R<()> {
        let version = if format2 { BiffVersion::Biff3 } else { self.version };
        let (key, text);
        if version >= BiffVersion::Biff8 {
            key = u16_at(body, 0) as i64;
            text = self.decode_unicode_string(body, 2, 2)?;
        } else if version >= BiffVersion::Biff5 {
            key = u16_at(body, 0) as i64;
            text = self.decode_short_string(body, 2)?;
        } else {
            key = self.state.borrow().format_count;
            text = self.decode_short_string(body, if format2 { 0 } else { 2 })?;
        }
        let mut state = self.state.borrow_mut();
        state.format_count += 1;
        state.formats.insert(key, text);
        Ok(())
    }

    fn format_key_of_xf(&self, xf: Option<i64>) -> Option<i64> {
        let state = self.state.borrow();
        let xf = xf?;
        if !(0 <= xf && (xf as usize) < state.xf_format_keys.len()) {
            return None;
        }
        Some(state.xf_format_keys[xf as usize])
    }

    fn format_is_date(&self, key: i64) -> bool {
        let state = self.state.borrow();
        if let Some(text) = state.formats.get(&key) {
            return is_date_format_string(text);
        }
        self.version >= BiffVersion::Biff5 && is_builtin_date_format(key)
    }

    fn biff2_format_key(&self, attributes: &[u8]) -> R<i64> {
        let has_xfs = !self.state.borrow().xf_format_keys.is_empty();
        if self.version == BiffVersion::Biff2_1 && has_xfs {
            let mut index = i64::from(byte(attributes, 0)? & 0x3F);
            if index == 0x3F {
                match self.state.borrow().ixfe {
                    Some(ixfe) => index = ixfe,
                    None => return format("a BIFF2 cell references XF index 63 with no IXFE record"),
                }
            }
            return Ok(self.format_key_of_xf(Some(index)).unwrap_or(0));
        }
        Ok(i64::from(byte(attributes, 1)? & 0x3F))
    }

    fn decode_short_string(&self, body: &[u8], offset: usize) -> R<String> {
        let length = byte(body, offset)? as usize;
        if offset + 1 + length > body.len() {
            return format("the BIFF stream ends inside a string record");
        }
        let codepage = self.codepage();
        decode(&body[offset + 1..offset + 1 + length], codepage)
    }

    fn decode_cell_string(&self, body: &[u8], offset: usize) -> R<String> {
        let nchars = u16_at(body, offset) as usize;
        let mut pos = offset + 2;
        let (encoding, width) = if self.version >= BiffVersion::Biff8 {
            let options = byte(body, pos)?;
            pos += 1;
            if options & 0x08 != 0 {
                pos += 2;
            }
            if options & 0x04 != 0 {
                pos += 4;
            }
            if options & 0x01 != 0 {
                ("utf_16_le", 2)
            } else {
                ("latin_1", 1)
            }
        } else {
            (self.codepage(), 1)
        };
        if pos + width * nchars > body.len() {
            return format("the BIFF stream ends inside a string record");
        }
        decode(&body[pos..pos + width * nchars], encoding)
    }

    fn decode_unicode_string(&self, body: &[u8], offset: usize, count_size: usize) -> R<String> {
        let nchars = uint_at(body, offset, count_size) as usize;
        let options = byte(body, offset + count_size)?;
        let mut pos = offset + count_size + 1;
        if options & 0x08 != 0 {
            pos += 2;
        }
        if options & 0x04 != 0 {
            pos += 4;
        }
        let (encoding, width) = if options & 0x01 != 0 { ("utf_16_le", 2) } else { ("latin_1", 1) };
        if pos + width * nchars > body.len() {
            return format("the BIFF stream ends inside a string record");
        }
        decode(&body[pos..pos + width * nchars], encoding)
    }

    fn decode_counted_string(&self, body: &[u8], position: usize, count_size: usize) -> R<(String, usize)> {
        let nchars = uint_at(body, position, count_size) as usize;
        let mut position = position + count_size;
        let options = byte(body, position)?;
        position += 1;
        if options & 0x08 != 0 {
            position += 2;
        }
        if options & 0x04 != 0 {
            position += 4;
        }
        let (encoding, width) = if options & 0x01 != 0 { ("utf_16_le", 2) } else { ("latin_1", 1) };
        let text = decode(py_slice(body, position as i64, (position + width * nchars) as i64), encoding)?;
        Ok((text, position + width * nchars))
    }

    fn decode_string_record(&self, body: &[u8], stream: &mut RecordStream<'_>) -> R<String> {
        let count_size = if self.version >= BiffVersion::Biff3 { 2 } else { 1 };
        let nchars = uint_at(body, 0, count_size) as usize;
        let mut body = body;
        let mut pos = count_size;
        let mut parts = String::new();
        let mut collected = 0usize;
        loop {
            let encoding = if self.version >= BiffVersion::Biff8 {
                let flag = byte(body, pos)?;
                pos += 1;
                if flag & 1 != 0 {
                    "utf_16_le"
                } else {
                    "latin_1"
                }
            } else {
                self.codepage()
            };
            let chunk = decode(py_slice(body, pos as i64, body.len() as i64), encoding)?;
            collected += chunk.chars().count();
            parts.push_str(&chunk);
            if collected >= nchars {
                if collected > nchars {
                    return format("a string formula result is longer than its length field");
                }
                return Ok(parts);
            }
            let (opcode, next) = stream.next_record()?;
            if opcode != rec::CONTINUE {
                return format(format!("a string formula result is followed by record {:#06x}", opcode));
            }
            body = next;
            pos = 0;
        }
    }
}

fn advance_chunks(chunks: &[&[u8]], index: usize, pos: i64, count: i64) -> R<(i64, usize)> {
    if count < 0 {
        return format("the shared string table announces a negative section size");
    }
    let (mut index, mut pos, mut count) = (index, pos, count);
    while count != 0 {
        let available = chunks[index].len() as i64 - pos;
        if available == 0 {
            index += 1;
            if index >= chunks.len() {
                return format("the shared string table is truncated");
            }
            pos = 0;
            continue;
        }
        let take = available.min(count);
        pos += take;
        count -= take;
    }
    Ok((pos, index))
}

fn error_string(code: u8) -> String {
    match error_text(code) {
        Some(text) => text.to_string(),
        None => format!("#{:02X}", code),
    }
}

fn boolean_or_error(row: u16, col: u16, value: u8, is_error: u8) -> Cell {
    let (kind, rendered) = if is_error != 0 {
        (CellKind::Error, CellValue::Text(error_string(value)))
    } else {
        (CellKind::Boolean, CellValue::Bool(value != 0))
    };
    Cell::new(i64::from(row) + 1, i64::from(col) + 1, kind, rendered, FormulaSource::None)
}

impl RpnContext for BiffWorkbook {
    fn defined_name(&self, index: u32) -> RpnResult<(String, Option<String>)> {
        let state = self.state.borrow();
        if !(1 <= index && index as usize <= state.names.len()) {
            return Err(RpnError(format!("the name index {} does not exist", index)));
        }
        let record = &state.names[index as usize - 1];
        let mut sheet = None;
        if let Some(scope) = record.sheet {
            if scope >= self.all_sheet_names.len() {
                return Err(RpnError(format!("the name {} is scoped to a missing sheet", record.name)));
            }
            sheet = Some(self.all_sheet_names[scope].clone());
        }
        Ok((record.name.clone(), sheet))
    }

    fn extern_sheets(&self, ixti: u32) -> RpnResult<Vec<String>> {
        let state = self.state.borrow();
        if ixti as usize >= state.externsheet.len() {
            return Err(RpnError(format!("the extern-sheet index {} does not exist", ixti)));
        }
        let (supbook_index, first, last) = state.externsheet[ixti as usize];
        if supbook_index as usize >= state.supbooks.len() {
            return Err(RpnError(format!("the extern-sheet index {} names a missing supbook", ixti)));
        }
        if !state.supbooks[supbook_index as usize].internal {
            return Err(RpnError(format!("the extern-sheet index {} names a sheet of another document", ixti)));
        }
        let sheets = &self.all_sheet_names;
        let (first, last) = (first as usize, last as usize);
        if first > last || first >= sheets.len() || last >= sheets.len() {
            return Err(RpnError(format!("the extern-sheet index {} does not span sheets of this workbook", ixti)));
        }
        if first == last {
            return Ok(vec![sheets[first].clone()]);
        }
        Ok(vec![sheets[first].clone(), sheets[last].clone()])
    }

    fn sheet_span(&self, first: u32, last: u32) -> RpnResult<Vec<String>> {
        let names = &self.all_sheet_names;
        if !(first <= last && (last as usize) < names.len()) {
            return Err(RpnError(format!("the sheet span {}..{} does not exist", first, last)));
        }
        if first == last {
            return Ok(vec![names[first as usize].clone()]);
        }
        Ok(vec![names[first as usize].clone(), names[last as usize].clone()])
    }
}
