//! Port of `refinery.lib.excel.common`: the cell model shared by every workbook reader, cell
//! reference helpers, serial dates, RK numbers, number format classification and the
//! `ST_Xstring` escape of OOXML.
#![cfg(any(not(office_only), office_formula))]

use chrono::{Datelike, Duration, NaiveDate, NaiveDateTime, NaiveTime, Timelike};
use num_bigint::BigInt;

use crate::error::{Error, Result};
use crate::scripts::base::pynum::{self, Num};
use crate::scripts::base::pystr;

/// `ExcelFormatError`: the structure of a workbook is defective; the cells that were read before
/// the defect are still available to the caller while anything after it is not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExcelFormatError(pub String);

impl std::fmt::Display for ExcelFormatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ExcelFormatError {}

impl From<ExcelFormatError> for Error {
    fn from(e: ExcelFormatError) -> Error {
        Error::Value(e.0)
    }
}

/// The kind of value a spreadsheet cell holds (`CellKind`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum CellKind {
    Text,
    Number,
    Date,
    Boolean,
    Error,
    Blank,
    Formula,
}

impl CellKind {
    /// The member name in the reference (`CellKind.TEXT.name`).
    pub fn name(self) -> &'static str {
        match self {
            CellKind::Text => "TEXT",
            CellKind::Number => "NUMBER",
            CellKind::Date => "DATE",
            CellKind::Boolean => "BOOLEAN",
            CellKind::Error => "ERROR",
            CellKind::Blank => "BLANK",
            CellKind::Formula => "FORMULA",
        }
    }
}

/// The purpose of a sheet inside a workbook (`SheetKind`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum SheetKind {
    Worksheet,
    Macrosheet,
    Chart,
    Module,
    Other,
}

impl SheetKind {
    pub fn name(self) -> &'static str {
        match self {
            SheetKind::Worksheet => "WORKSHEET",
            SheetKind::Macrosheet => "MACROSHEET",
            SheetKind::Chart => "CHART",
            SheetKind::Module => "MODULE",
            SheetKind::Other => "OTHER",
        }
    }
}

/// `CellValue = str | int | float | bool | None`.
#[derive(Clone, Debug, PartialEq)]
pub enum CellValue {
    Text(String),
    Int(BigInt),
    Float(f64),
    Bool(bool),
    None,
}

/// `FormulaSource = str | bytes | None`: the formula as stored by the format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FormulaSource {
    Text(String),
    Bytes(Vec<u8>),
    None,
}

impl FormulaSource {
    pub fn is_none(&self) -> bool {
        matches!(self, FormulaSource::None)
    }
}

/// A single spreadsheet cell at a one-based `row` and `col` (`Cell`).
#[derive(Clone, Debug, PartialEq)]
pub struct Cell {
    pub row: i64,
    pub col: i64,
    pub kind: CellKind,
    pub value: CellValue,
    pub formula: FormulaSource,
    pub assignment: bool,
}

impl Cell {
    pub fn new(row: i64, col: i64, kind: CellKind, value: CellValue, formula: FormulaSource) -> Cell {
        Cell { row, col, kind, value, formula, assignment: false }
    }
}

/// The BIFF version of a stream (`BiffVersion`); the discriminant is the value in the reference.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[repr(u8)]
pub enum BiffVersion {
    Biff2_1 = 21,
    Biff3 = 30,
    Biff4 = 40,
    Biff4W = 45,
    Biff5 = 50,
    Biff8 = 80,
}

impl BiffVersion {
    pub fn from_value(value: u32) -> Option<BiffVersion> {
        Some(match value {
            21 => BiffVersion::Biff2_1,
            30 => BiffVersion::Biff3,
            40 => BiffVersion::Biff4,
            45 => BiffVersion::Biff4W,
            50 => BiffVersion::Biff5,
            80 => BiffVersion::Biff8,
            _ => return None,
        })
    }
}

/// A defined name of a workbook (`DefinedName`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefinedName {
    pub name: String,
    pub formula: FormulaSource,
    pub sheet: Option<usize>,
}

/// `local_name`: the part of an XML tag that follows its namespace.
pub fn local_name(tag: &str) -> &str {
    match tag.rfind('}') {
        Some(at) => &tag[at + 1..],
        None => tag,
    }
}

/// Python `int(text)` for a string that the reference matched with `\d+`: digits of any script,
/// at most 4300 of them. `None` where Python raises.
pub(crate) fn py_int(text: &str) -> Option<BigInt> {
    let digits = pynum::decimal_digits(pystr::strip(text))?;
    if digits.trim_start_matches(['+', '-']).len() > pynum::MAX_STR_DIGITS {
        return None;
    }
    pystr::int(&digits).ok()
}

/// The length of the run of `\d` characters (Unicode decimal digits) at the start of `chars`.
pub(crate) fn decimal_run(chars: &[char]) -> usize {
    chars.iter().take_while(|c| c.is_ascii_digit() || (!c.is_ascii() && pystr::is_decimal(**c))).count()
}

fn bigint_i64(value: &BigInt) -> Result<i64> {
    i64::try_from(value).map_err(|_| Error::Overflow("cell coordinate beyond 64 bits".into()))
}

/// `ref2rc`: a cell reference like `B12` as one-based row and column. `ValueError` where the
/// reference raises; a coordinate beyond 64 bits is an `OverflowError` here, where Python
/// computes the big integer.
pub fn ref2rc(reference: &str) -> Result<(i64, i64)> {
    let bad = || Error::Value(String::new());
    let chars: Vec<char> = reference.chars().collect();
    let letters = chars.iter().take_while(|c| c.is_ascii_alphabetic()).count();
    if letters == 0 {
        return Err(bad());
    }
    let digits = decimal_run(&chars[letters..]);
    let end = letters + digits;
    // `$` also matches in front of a newline that ends the string
    if digits == 0 || !(end == chars.len() || (end + 1 == chars.len() && chars[end] == '\n')) {
        return Err(bad());
    }
    let mut col = BigInt::from(0);
    for c in &chars[..letters] {
        col = col * 26 + (c.to_ascii_uppercase() as u32 - 0x40);
    }
    let digits: String = chars[letters..end].iter().collect();
    let row = py_int(&digits).ok_or_else(bad)?;
    if row <= BigInt::from(0) {
        return Err(bad());
    }
    Ok((bigint_i64(&row)?, bigint_i64(&col)?))
}

/// `column_letters`: the A1 letters of a one-based column number. The reference loops forever
/// on a negative number (see `bugs/office-formula.md`); here it is the empty string.
pub fn column_letters(col: i64) -> String {
    let mut letters = Vec::new();
    let mut col = col;
    while col > 0 {
        let letter = (col - 1) % 26;
        col = (col - 1) / 26;
        letters.push((0x41 + letter as u8) as char);
    }
    letters.iter().rev().collect()
}

/// `rc2ref`: one-based row and column numbers as a cell reference like `B12`.
pub fn rc2ref(row: i64, col: i64) -> Result<String> {
    if row <= 0 || col <= 0 {
        return Err(Error::Value(String::new()));
    }
    Ok(format!("{}{}", column_letters(col), row))
}

/// `ERROR_TEXT`: the text of a cell error code.
pub fn error_text(code: u8) -> Option<&'static str> {
    Some(match code {
        0x00 => "#NULL!",
        0x07 => "#DIV/0!",
        0x0F => "#VALUE!",
        0x17 => "#REF!",
        0x1D => "#NAME?",
        0x24 => "#NUM!",
        0x2A => "#N/A",
        0x2B => "#GETTING_DATA",
        _ => return None,
    })
}

/// `ERROR_TEXT` as a table, in the insertion order of the reference.
pub static ERROR_TEXT: &[(u8, &str)] = &[
    (0x00, "#NULL!"),
    (0x07, "#DIV/0!"),
    (0x0F, "#VALUE!"),
    (0x17, "#REF!"),
    (0x1D, "#NAME?"),
    (0x24, "#NUM!"),
    (0x2A, "#N/A"),
    (0x2B, "#GETTING_DATA"),
];

/// What `serial_to_datetime` returns: a datetime, or a time for a serial below one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SerialDate {
    DateTime(NaiveDateTime),
    Time(NaiveTime),
}

impl SerialDate {
    /// Python `str()` of the value.
    pub fn python_str(&self) -> String {
        match self {
            SerialDate::DateTime(dt) => {
                format!("{:04}-{:02}-{:02} {}", dt.year(), dt.month(), dt.day(), time_str(dt.time()))
            }
            SerialDate::Time(t) => time_str(*t),
        }
    }
}

fn time_str(t: NaiveTime) -> String {
    let micro = t.nanosecond() / 1000;
    if micro != 0 {
        format!("{:02}:{:02}:{:02}.{:06}", t.hour(), t.minute(), t.second(), micro)
    } else {
        format!("{:02}:{:02}:{:02}", t.hour(), t.minute(), t.second())
    }
}

/// A serial number: `int | float`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Serial {
    Int(i64),
    Float(f64),
}

impl Serial {
    pub fn as_f64(self) -> f64 {
        match self {
            Serial::Int(i) => i as f64,
            Serial::Float(f) => f,
        }
    }
}

const MILLISECONDS_PER_DAY: f64 = 86400000.0;

fn date(y: i32, m: u32, d: u32) -> NaiveDateTime {
    NaiveDate::from_ymd_opt(y, m, d).unwrap().and_hms_opt(0, 0, 0).unwrap()
}

/// Python `divmod(x, 1.0)` for floats.
fn float_divmod_one(x: f64) -> (f64, f64) {
    let w = 1.0f64;
    let mut m = x % w;
    let mut div = (x - m) / w;
    if m != 0.0 {
        if (w < 0.0) != (m < 0.0) {
            m += w;
            div -= 1.0;
        }
    } else {
        m = 0.0f64.copysign(w);
    }
    let floordiv = if div != 0.0 {
        let mut f = div.floor();
        if div - f > 0.5 {
            f += 1.0;
        }
        f
    } else {
        0.0f64.copysign(x / w)
    };
    (floordiv, m)
}

fn python_min_year_ok(dt: &NaiveDateTime) -> bool {
    (1..=9999).contains(&dt.year())
}

/// `serial_to_datetime`. The errors are those of the reference: `ValueError` for NaN and
/// infinities, `OverflowError` for a date outside of the years 1 to 9999.
pub fn serial_to_datetime(serial: Serial, date_mode_1904: bool) -> Result<SerialDate> {
    let value = serial.as_f64();
    let (days, fraction) = float_divmod_one(value);
    let milliseconds = pystr::round(fraction * MILLISECONDS_PER_DAY)?;
    // fraction is in [0, 1), so this is at most 86400000
    let milliseconds: i64 = i64::try_from(&milliseconds).map_err(|_| Error::Overflow("milliseconds".into()))?;
    let in_unit = match serial {
        Serial::Int(i) => i == 0,
        Serial::Float(f) => (0.0..1.0).contains(&f),
    };
    if in_unit && (milliseconds as f64) < MILLISECONDS_PER_DAY {
        let t = NaiveTime::from_hms_opt(0, 0, 0).unwrap() + Duration::milliseconds(milliseconds);
        return Ok(SerialDate::Time(t));
    }
    let epoch = if date_mode_1904 {
        date(1904, 1, 1)
    } else if value > 0.0 && value < 60.0 {
        date(1899, 12, 31)
    } else {
        date(1899, 12, 30)
    };
    // timedelta(days=days, milliseconds=milliseconds)
    let overflow = || Error::Overflow("date value out of range".into());
    if !days.is_finite() || days.abs() > 1e10 {
        return Err(overflow());
    }
    let total_days = days as i64 + milliseconds.div_euclid(86400000);
    if total_days.abs() > 999999999 {
        return Err(overflow());
    }
    let delta = Duration::days(total_days) + Duration::milliseconds(milliseconds.rem_euclid(86400000));
    let result = epoch.checked_add_signed(delta).ok_or_else(overflow)?;
    if !python_min_year_ok(&result) {
        return Err(overflow());
    }
    Ok(SerialDate::DateTime(result))
}

/// `datetime_to_serial`.
pub fn datetime_to_serial(value: SerialDate, date_mode_1904: bool) -> Serial {
    let serial = match value {
        SerialDate::Time(t) => {
            let mut ms = ((t.hour() as i64) * 60 + t.minute() as i64) * 60000 + (t.second() as i64) * 1000;
            ms += (t.nanosecond() / 1000) as i64 / 1000;
            ms as f64 / MILLISECONDS_PER_DAY
        }
        SerialDate::DateTime(dt) => {
            let epoch = if date_mode_1904 {
                date(1904, 1, 1)
            } else if dt < date(1900, 3, 1) {
                date(1899, 12, 31)
            } else {
                date(1899, 12, 30)
            };
            let delta = dt - epoch;
            let micros = delta.num_microseconds().unwrap_or(0);
            let days = micros.div_euclid(86_400_000_000);
            let rest = micros.rem_euclid(86_400_000_000);
            let seconds = rest / 1_000_000;
            let microseconds = rest % 1_000_000;
            let ms = seconds * 1000 + microseconds / 1000;
            days as f64 + ms as f64 / MILLISECONDS_PER_DAY
        }
    };
    if serial.fract() == 0.0 && serial.is_finite() {
        return Serial::Int(serial as i64);
    }
    Serial::Float(serial)
}

/// `date_cell`: the cell of a number whose format marks it as a date; a serial that no datetime
/// can represent degrades to `#VALUE!`.
pub fn date_cell(row: i64, col: i64, serial: Serial, date_mode_1904: bool, formula: FormulaSource, assignment: bool) -> Cell {
    if serial_to_datetime(serial, date_mode_1904).is_err() {
        return Cell { row, col, kind: CellKind::Error, value: CellValue::Text("#VALUE!".into()), formula, assignment };
    }
    let value = match serial {
        Serial::Int(i) => CellValue::Int(BigInt::from(i)),
        Serial::Float(f) => CellValue::Float(f),
    };
    Cell { row, col, kind: CellKind::Date, value, formula, assignment }
}

/// `decode_rk`: the four-byte RK number encoding of BIFF and XLSB.
pub fn decode_rk(rk: &[u8]) -> f64 {
    let flags = rk[0] & 0x03;
    let number = if flags & 0x02 != 0 {
        (i32::from_le_bytes([rk[0], rk[1], rk[2], rk[3]]) >> 2) as f64
    } else {
        let high = [rk[0] & 0xFC, rk[1], rk[2], rk[3]];
        f64::from_le_bytes([0, 0, 0, 0, high[0], high[1], high[2], high[3]])
    };
    if flags & 0x01 != 0 {
        return number / 100.0;
    }
    number
}

/// `is_date_format_string`: whether a number format string describes a date or time.
pub fn is_date_format_string(fmt: &str) -> bool {
    let mut literal = Vec::new();
    let mut escaped = false;
    let mut quoted = false;
    for c in fmt.chars() {
        if escaped {
            escaped = false;
        } else if quoted {
            if c == '"' {
                quoted = false;
            }
        } else if c == '"' {
            quoted = true;
        } else if matches!(c, '\\' | '_' | '*') {
            escaped = true;
        } else if !"$-+/(): ".contains(c) {
            literal.push(c);
        }
    }
    // _BRACKETED_FORMAT.sub('', literal) with the pattern \[[^\]]*\]
    let mut reduced = String::new();
    let mut k = 0;
    while k < literal.len() {
        if literal[k] == '[' {
            if let Some(close) = literal[k + 1..].iter().position(|c| *c == ']') {
                k += close + 2;
                continue;
            }
        }
        reduced.push(literal[k]);
        k += 1;
    }
    if matches!(reduced.as_str(), "0.00E+00" | "##0.0E+0" | "General" | "GENERAL" | "general" | "@") {
        return false;
    }
    let mut date_count = 0usize;
    let mut num_count = 0usize;
    for c in reduced.chars() {
        if "ymdhsYMDHS".contains(c) {
            date_count += 1;
        } else if "0#?".contains(c) {
            num_count += 1;
        }
    }
    if date_count > 0 && num_count == 0 {
        return true;
    }
    if num_count > 0 && date_count == 0 {
        return false;
    }
    date_count > num_count
}

/// `is_builtin_date_format`.
pub fn is_builtin_date_format(fmt_id: i64) -> bool {
    matches!(fmt_id, 14..=22 | 27..=36 | 45..=47 | 50..=58 | 71..=81)
}

/// `decode_xstring`: the `_xHHHH_` escapes of `ST_Xstring`.
pub fn decode_xstring(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let mut out = String::with_capacity(value.len());
    let mut k = 0;
    while k < chars.len() {
        if k + 7 <= chars.len()
            && chars[k] == '_'
            && chars[k + 1] == 'x'
            && chars[k + 2..k + 6].iter().all(|c| c.is_ascii_hexdigit())
            && chars[k + 6] == '_'
        {
            let hex: String = chars[k + 2..k + 6].iter().collect();
            let code = u32::from_str_radix(&hex, 16).unwrap();
            out.push(pystr::chr(code).unwrap());
            k += 7;
            continue;
        }
        out.push(chars[k]);
        k += 1;
    }
    out
}

/// A number as the reference holds it (`int | float`), for callers that keep cell values.
pub fn num_from_f64_integral(f: f64) -> Num {
    match pynum::whole(f) {
        Some(i) if f.fract() == 0.0 && f.is_finite() => Num::Int(i),
        _ => Num::Float(f),
    }
}
