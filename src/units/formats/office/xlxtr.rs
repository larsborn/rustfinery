//! Unit `xlxtr`: extracts the cell values of Excel workbooks (OOXML, XLSB, BIFF).
#![cfg(any(not(office_only), office_xls))]

use num_bigint::{BigInt, Sign};
use num_traits::ToPrimitive;

use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::excel::common::{ref2rc, rc2ref, serial_to_datetime, Cell, CellKind, CellValue, Serial, SerialDate, SheetKind};
use crate::excel::workbook::{detect_format, open_workbook, ExcelWorkbook, XlError};
use crate::pyre::{Flags, Regex};
use crate::scripts::base::{pynum, pystr};
use crate::unit::{Out, Unit};
use crate::value::Value;
use chrono::{Datelike, Timelike};

/// Extract data from Microsoft Excel documents, both legacy and XML type.
#[derive(Default)]
pub struct XlXtr;

fn isoformat_time(t: chrono::NaiveTime) -> String {
    format!("{:02}:{:02}:{:02}", t.hour(), t.minute(), t.second())
}

/// `_render_cell`: the text of a cell, `None` for blank and formula cells.
fn render_cell(cell: &Cell, workbook: &ExcelWorkbook) -> Result<Option<String>> {
    match cell.kind {
        CellKind::Blank | CellKind::Formula => return Ok(None),
        CellKind::Date => {
            let serial = match &cell.value {
                CellValue::Int(i) => match i.to_i64() {
                    Some(v) => Serial::Int(v),
                    None => Serial::Float(pynum::int_to_float(i)?),
                },
                CellValue::Float(f) => Serial::Float(*f),
                _ => return Err(Error::Value("a date cell without a serial".into())),
            };
            return Ok(Some(match serial_to_datetime(serial, workbook.date_mode_1904())? {
                SerialDate::DateTime(dt) => {
                    format!("{:04}-{:02}-{:02} {}", dt.year(), dt.month(), dt.day(), isoformat_time(dt.time()))
                }
                SerialDate::Time(t) => isoformat_time(t),
            }));
        }
        _ => {}
    }
    Ok(Some(match &cell.value {
        CellValue::Text(text) => text.clone(),
        CellValue::Int(i) => pynum::int_str(i)?,
        CellValue::Float(f) => pystr::float_str(*f),
        CellValue::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        CellValue::None => "None".to_string(),
    }))
}

/// Python `int(text, 0)`; `None` where it raises `ValueError`.
fn int_base0(text: &str) -> Option<BigInt> {
    let t = pystr::strip(text);
    let (negative, body) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let lower = body.to_ascii_lowercase();
    let (radix, digits) = if lower.starts_with("0x") {
        (16, &body[2..])
    } else if lower.starts_with("0o") {
        (8, &body[2..])
    } else if lower.starts_with("0b") {
        (2, &body[2..])
    } else {
        (10, body)
    };
    let digits = if radix != 10 {
        digits.strip_prefix('_').unwrap_or(digits).to_string()
    } else {
        pynum::decimal_digits(digits)?
    };
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') || digits.contains("__") {
        return None;
    }
    let clean: String = digits.chars().filter(|c| *c != '_').collect();
    if !clean.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    if radix == 10 && clean.len() > 1 && clean.starts_with('0') && clean.chars().any(|c| c != '0') {
        return None;
    }
    if radix == 10 && clean.len() > pynum::MAX_STR_DIGITS {
        return None;
    }
    let value = BigInt::parse_bytes(clean.as_bytes(), radix)?;
    Some(if negative { -value } else { value })
}

fn clamp(value: &BigInt) -> i128 {
    value.to_i128().unwrap_or(if value.sign() == Sign::Minus { i128::MIN } else { i128::MAX })
}

#[derive(Clone, Debug)]
enum SheetSel {
    None,
    Index(BigInt),
    Name(String),
}

/// `SheetReference`
struct SheetReference {
    sheet: SheetSel,
    lbound: (i128, i128),
    ubound: Option<(i128, i128)>,
}

impl SheetReference {
    fn parse_token(token: &str, cell: &Regex) -> Result<(i128, i128)> {
        let bad = || Error::Value(String::new());
        let (row, col) = if cell.match_at(token.as_bytes(), 0, usize::MAX).is_some() {
            let (r, c) = ref2rc(token)?;
            (i128::from(r), i128::from(c))
        } else {
            let parts: Vec<&str> = token.split('.').collect();
            if parts.len() != 2 {
                return Err(bad());
            }
            let row = int_base0(parts[0]).ok_or_else(bad)?;
            let col = int_base0(parts[1]).ok_or_else(bad)?;
            (clamp(&row), clamp(&col))
        };
        if row <= 0 || col <= 0 {
            return Err(bad());
        }
        Ok((row, col))
    }

    fn new(reference: &str, cell: &Regex) -> Result<SheetReference> {
        let mut this = SheetReference { sheet: SheetSel::None, lbound: (1, 1), ubound: None };
        let token = match reference.rsplit_once('!') {
            None => reference,
            Some((sheet, token)) => {
                this.sheet = match int_base0(sheet) {
                    Some(index) => SheetSel::Index(index - 1),
                    None => {
                        let chars: Vec<char> = sheet.chars().collect();
                        let Some(&first) = chars.first() else {
                            return Err(Error::Index("string index out of range".into()));
                        };
                        if (first == '"' || first == '\'') && chars[chars.len() - 1] == first && chars.len() > 2 {
                            SheetSel::Name(chars[1..chars.len() - 1].iter().collect())
                        } else {
                            SheetSel::Name(sheet.to_string())
                        }
                    }
                };
                token
            }
        };
        if token.is_empty() {
            return Ok(this);
        }
        let (start, stop) = match token.split(':').collect::<Vec<_>>().as_slice() {
            [a, b] => (a.to_string(), b.to_string()),
            _ => (token.to_string(), token.to_string()),
        };
        match (Self::parse_token(&start, cell), Self::parse_token(&stop, cell)) {
            (Ok(start), Ok(stop)) => {
                this.lbound = (start.0.min(stop.0), start.1.min(stop.1));
                this.ubound = Some((start.0.max(stop.0), start.1.max(stop.1)));
            }
            _ => this.sheet = SheetSel::Name(reference.to_string()),
        }
        Ok(this)
    }

    fn matches(&self, index: usize, name: &str) -> Result<bool> {
        Ok(match &self.sheet {
            SheetSel::None => true,
            SheetSel::Index(i) => *i == BigInt::from(index),
            SheetSel::Name(pattern) => pattern == name || fnmatch_windows(name, pattern)?,
        })
    }

    fn contains(&self, row: i64, col: i64) -> bool {
        let Some(ubound) = self.ubound else { return true };
        let (row, col) = (i128::from(row), i128::from(col));
        (self.lbound.0..=ubound.0).contains(&row) && (self.lbound.1..=ubound.1).contains(&col)
    }
}

/// `fnmatch.fnmatch` on Windows: both sides go through `os.path.normcase`, which lowers the
/// case and turns forward slashes into backslashes.
fn fnmatch_windows(name: &str, pattern: &str) -> Result<bool> {
    let normcase = |s: &str| s.to_lowercase().replace('/', "\\");
    let translated = crate::extract::fnmatch::translate(&normcase(pattern));
    let regex = Regex::new(translated.as_bytes(), Flags::NONE)?;
    Ok(regex.fullmatch(normcase(name).as_bytes(), 0, usize::MAX).is_some())
}

impl Unit for XlXtr {
    fn handles(&self, data: &[u8]) -> Option<bool> {
        match detect_format(data) {
            Ok(format) => Some(format.is_some()),
            Err(_) => None,
        }
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let workbook = match open_workbook(&data.data) {
            Ok(workbook) => workbook,
            Err(XlError::Format(_)) => return Err(Error::Value("Input not recognized as Excel document.".into())),
            Err(XlError::Other(e)) => return Err(e),
        };
        let cell_pattern = Regex::new(br"^[A-Z]+\d+$", Flags::NONE)?;
        let mut raw: Vec<Vec<u8>> = Vec::new();
        for arg in args.list("references") {
            match arg {
                Arg::Bytes(b) => raw.push(b.clone()),
                Arg::Str(s) => raw.push(s.clone().into_bytes()),
                _ => {}
            }
        }
        if raw.is_empty() {
            raw.push(b"*".to_vec());
        }
        let mut references = Vec::new();
        for r in raw {
            let text = pystr::decode(&r, "utf-8", pystr::Errors::Strict)?;
            references.push(SheetReference::new(&text, &cell_pattern)?);
        }
        for reference in &references {
            for sheet in workbook.sheets() {
                if !reference.matches(sheet.index, sheet.name)? {
                    continue;
                }
                if !matches!(sheet.kind, SheetKind::Worksheet | SheetKind::Macrosheet) {
                    continue;
                }
                let (cells, error) = sheet.cells();
                for cell in &cells {
                    if !reference.contains(cell.row, cell.col) {
                        continue;
                    }
                    let Some(value) = render_cell(cell, &workbook)? else { continue };
                    if value.chars().any(pystr::is_surrogate) {
                        return Err(Error::Value("'utf-8' codec can't encode a surrogate".into()));
                    }
                    out.emit_labelled(
                        value.into_bytes(),
                        [
                            ("row", Value::Int(BigInt::from(cell.row))),
                            ("col", Value::Int(BigInt::from(cell.col))),
                            ("ref", Value::Str(rc2ref(cell.row, cell.col)?)),
                            ("sheet", Value::Str(sheet.name.to_string())),
                        ],
                    );
                }
                match error {
                    None => {}
                    Some(XlError::Format(message)) => {
                        args.log_info(format!("error reading sheet {}: {}", sheet.name, message));
                    }
                    Some(XlError::Other(e)) => return Err(e),
                }
            }
        }
        Ok(())
    }
}
