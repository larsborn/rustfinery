//! Port of `refinery.lib.excel.workbook`: the container families of Excel workbooks, their
//! detection, and a workbook of any family as one type.
//!
//! The Python classes `ExcelWorkbook` and `ExcelSheet` are abstract bases of the three readers;
//! here [`ExcelWorkbook`] is an enumeration of the readers and [`ExcelSheet`] a handle on one
//! sheet of it. A sheet streams its cells in Python and raises an `ExcelFormatError` after the
//! cells that precede a defect; [`ExcelSheet::cells`] returns these cells together with the
//! error.
#![cfg(any(not(office_only), office_xls))]

pub mod codecs;
pub mod xml;
pub mod zipfile;

use std::collections::HashMap;

use crate::excel::biff::BiffWorkbook;
use crate::excel::common::{local_name, Cell, DefinedName, ExcelFormatError, FormulaSource, SheetKind};
use crate::excel::formula::model::{self, FormulaKind, Xl};
use crate::excel::ooxml::OoxmlWorkbook;
use crate::excel::xlsb::XlsbWorkbook;
use crate::scripts::base::{NodeId, Tree};

/// An error of a workbook reader: the `ExcelFormatError` of the reference, which callers catch,
/// or another exception that escapes the reader in Python (`NotImplementedError` from `zipfile`
/// for an unknown compression method, `struct.error` from the OLE reader, ...).
#[derive(Clone, Debug)]
pub enum XlError {
    Format(String),
    Other(crate::error::Error),
}

impl XlError {
    pub fn format(message: impl Into<String>) -> XlError {
        XlError::Format(message.into())
    }

    pub fn is_format_error(&self) -> bool {
        matches!(self, XlError::Format(_))
    }
}

impl std::fmt::Display for XlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            XlError::Format(m) => f.write_str(m),
            XlError::Other(e) => write!(f, "{}", e),
        }
    }
}

impl From<ExcelFormatError> for XlError {
    fn from(e: ExcelFormatError) -> XlError {
        XlError::Format(e.0)
    }
}

impl From<XlError> for crate::error::Error {
    fn from(e: XlError) -> crate::error::Error {
        match e {
            XlError::Format(m) => crate::error::Error::Value(m),
            XlError::Other(e) => e,
        }
    }
}

pub type XlResult<T> = Result<T, XlError>;

/// The cells of a sheet up to a defect, and the defect.
pub type Cells = (Vec<Cell>, Option<XlError>);

/// The container family of an Excel workbook (`ExcelFormat`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExcelFormat {
    Ooxml,
    Xlsb,
    Biff,
}

impl ExcelFormat {
    pub fn name(self) -> &'static str {
        match self {
            ExcelFormat::Ooxml => "OOXML",
            ExcelFormat::Xlsb => "XLSB",
            ExcelFormat::Biff => "BIFF",
        }
    }
}

/// A workbook of arbitrary Excel format (`ExcelWorkbook`).
pub enum ExcelWorkbook {
    Ooxml(OoxmlWorkbook),
    Biff(BiffWorkbook),
    Xlsb(XlsbWorkbook),
}

/// One sheet of an [`ExcelWorkbook`] (`ExcelSheet`): its position in `sheets()`, name and kind.
#[derive(Clone, Copy)]
pub struct ExcelSheet<'w> {
    pub workbook: &'w ExcelWorkbook,
    pub index: usize,
    pub name: &'w str,
    pub kind: SheetKind,
}

impl<'w> ExcelSheet<'w> {
    /// `ExcelSheet.cells()`: every cell of the sheet in document order, up to a defect.
    pub fn cells(&self) -> Cells {
        self.workbook.cells(self.index)
    }
}

impl ExcelWorkbook {
    pub fn format(&self) -> ExcelFormat {
        match self {
            ExcelWorkbook::Ooxml(_) => ExcelFormat::Ooxml,
            ExcelWorkbook::Biff(_) => ExcelFormat::Biff,
            ExcelWorkbook::Xlsb(_) => ExcelFormat::Xlsb,
        }
    }

    /// `date_mode_1904`. For BIFF4W and earlier, reading the cells of a sheet can change it.
    pub fn date_mode_1904(&self) -> bool {
        match self {
            ExcelWorkbook::Ooxml(w) => w.date_mode_1904,
            ExcelWorkbook::Biff(w) => w.date_mode_1904(),
            ExcelWorkbook::Xlsb(w) => w.date_mode_1904,
        }
    }

    /// `sheets()`: all sheets of the workbook in document order. The BIFF reader lists only
    /// worksheets and macrosheets.
    pub fn sheets(&self) -> Vec<ExcelSheet<'_>> {
        let list: Vec<(&str, SheetKind)> = match self {
            ExcelWorkbook::Ooxml(w) => w.sheet_list(),
            ExcelWorkbook::Biff(w) => w.sheet_list(),
            ExcelWorkbook::Xlsb(w) => w.sheet_list(),
        };
        list.into_iter()
            .enumerate()
            .map(|(index, (name, kind))| ExcelSheet { workbook: self, index, name, kind })
            .collect()
    }

    /// The cells of the sheet at the given position of `sheets()`.
    pub fn cells(&self, index: usize) -> Cells {
        match self {
            ExcelWorkbook::Ooxml(w) => w.cells(index),
            ExcelWorkbook::Biff(w) => w.cells(index),
            ExcelWorkbook::Xlsb(w) => w.cells(index),
        }
    }

    /// `sheet_index(name)`: the position of a sheet in the sequence that the scopes of defined
    /// names count, matched case-insensitively.
    pub fn sheet_index(&self, name: &str) -> Option<usize> {
        if let ExcelWorkbook::Biff(w) = self {
            if let Some(index) = w.boundsheet_index(name) {
                return Some(index);
            }
        }
        let key = name.to_lowercase();
        self.sheets().iter().position(|s| s.name.to_lowercase() == key)
    }

    /// `defined_names()`: the defined names in the order of their records.
    pub fn defined_names(&self) -> Vec<DefinedName> {
        match self {
            ExcelWorkbook::Ooxml(w) => w.defined_names().to_vec(),
            ExcelWorkbook::Biff(w) => w.defined_names(),
            ExcelWorkbook::Xlsb(w) => w.defined_names().to_vec(),
        }
    }

    /// `formula(source)`: decodes the formula source of a cell or defined name into the formula
    /// model, adding the nodes to `tree`; `None` for `FormulaSource::None`. A source that does
    /// not decode becomes `XlUnparsedFormula` (the hex digits of a token stream).
    pub fn formula<K: FormulaKind>(&self, tree: &mut Tree<K>, source: &FormulaSource) -> Option<NodeId> {
        match self {
            ExcelWorkbook::Ooxml(w) => w.formula(tree, source),
            ExcelWorkbook::Biff(w) => w.formula(tree, source),
            ExcelWorkbook::Xlsb(w) => w.formula(tree, source),
        }
    }
}

/// The node for a source that a format cannot decode.
pub(crate) fn unparsed<K: FormulaKind>(tree: &mut Tree<K>, text: String) -> NodeId {
    model::add(tree, Xl::unparsed(text))
}

/// Lower-case hex digits of bytes (`bytes.hex()`).
pub(crate) fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

const RAW_BIFF_VERSIONS: &[u8] = b"\x00\x02\x04\x08";
const RAW_BIFF_LENGTHS: [u16; 4] = [0x0004, 0x0006, 0x0008, 0x0010];

const DEFECTIVE_PART: &str = "the package contains a defective part";

/// The zip container of an OOXML or XLSB workbook (`_Package`): parts are looked up
/// case-insensitively and with normalized slashes; a name stored more than once resolves to its
/// last entry.
pub struct Package {
    data: Vec<u8>,
    infos: Vec<zipfile::Info>,
    entries: HashMap<String, usize>,
}

/// The read size of `iterparse`.
const ITERPARSE_CHUNK: usize = 16 * 1024;

fn package_error(exc: zipfile::Exc) -> XlError {
    if exc.is_package_defect() {
        XlError::format(DEFECTIVE_PART)
    } else {
        XlError::Other(crate::error::Error::Value(exc.message().to_string()))
    }
}

impl Package {
    /// `_Package(data)`; the error is the exception of `zipfile.ZipFile`.
    pub fn new(data: &[u8]) -> Result<Package, zipfile::Exc> {
        let infos = zipfile::infolist(data)?;
        let mut entries = HashMap::new();
        for (k, info) in infos.iter().enumerate() {
            if !info.is_dir() {
                entries.insert(Package::key(&info.filename), k);
            }
        }
        Ok(Package { data: data.to_vec(), infos, entries })
    }

    fn key(name: &str) -> String {
        name.replace('\\', "/").to_lowercase()
    }

    /// `part in package`
    pub fn contains(&self, part: &str) -> bool {
        self.entries.contains_key(&Package::key(part))
    }

    fn open(&self, part: &str) -> XlResult<Option<(&zipfile::Info, i128)>> {
        let Some(&index) = self.entries.get(&Package::key(part)) else { return Ok(None) };
        let info = &self.infos[index];
        let position = zipfile::open(&self.data, info).map_err(package_error)?;
        Ok(Some((info, position)))
    }

    /// `package.open(part).read()`: `None` for a missing part.
    pub fn read(&self, part: &str) -> XlResult<Option<Vec<u8>>> {
        let Some((info, position)) = self.open(part)? else { return Ok(None) };
        match zipfile::read_open(&self.data, info, position) {
            (data, None) => Ok(Some(data)),
            (_, Some(exc)) => Err(package_error(exc)),
        }
    }

    /// The part as `iterparse` reads it, in chunks of 16 KiB: the data of the chunks that were
    /// read before a defect of the archive, and the defect. Opening the part fails as a whole.
    pub fn read_chunked(&self, part: &str) -> XlResult<Option<(Vec<u8>, Option<XlError>)>> {
        let Some((info, position)) = self.open(part)? else { return Ok(None) };
        match zipfile::read_open(&self.data, info, position) {
            (data, None) => Ok(Some((data, None))),
            (mut data, Some(exc)) => {
                let good = if data.is_empty() { 0 } else { (data.len() - 1) / ITERPARSE_CHUNK * ITERPARSE_CHUNK };
                data.truncate(good);
                Ok(Some((data, Some(package_error(exc)))))
            }
        }
    }
}

/// `posixpath.dirname`
pub(crate) fn dirname(path: &str) -> &str {
    let at = path.rfind('/').map_or(0, |k| k + 1);
    let head = &path[..at];
    if !head.is_empty() && head.chars().any(|c| c != '/') {
        head.trim_end_matches('/')
    } else {
        head
    }
}

/// `posixpath.basename`
pub(crate) fn basename(path: &str) -> &str {
    path.rfind('/').map_or(path, |k| &path[k + 1..])
}

/// `posixpath.join` of two parts.
pub(crate) fn join(base: &str, part: &str) -> String {
    if part.starts_with('/') {
        return part.to_string();
    }
    if base.is_empty() || base.ends_with('/') {
        return format!("{}{}", base, part);
    }
    format!("{}/{}", base, part)
}

/// `posixpath.normpath`
pub(crate) fn normpath(path: &str) -> String {
    if path.is_empty() {
        return ".".into();
    }
    let initial = if path.starts_with('/') {
        if path.starts_with("//") && !path.starts_with("///") {
            2
        } else {
            1
        }
    } else {
        0
    };
    let mut parts: Vec<&str> = Vec::new();
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp != ".." || (initial == 0 && parts.is_empty()) || parts.last() == Some(&"..") {
            parts.push(comp);
        } else if !parts.is_empty() {
            parts.pop();
        }
    }
    let joined = parts.join("/");
    let result = format!("{}{}", "/".repeat(initial), joined);
    if result.is_empty() {
        ".".into()
    } else {
        result
    }
}

/// `detect_format(data)`. The error is an exception other than `BadZipFile` that `zipfile`
/// raises for the archive and that escapes the function in Python.
pub fn detect_format(data: &[u8]) -> XlResult<Option<ExcelFormat>> {
    if data.starts_with(b"PK") {
        let package = match Package::new(data) {
            Ok(package) => package,
            Err(zipfile::Exc::BadZip(_)) => return Ok(None),
            Err(other) => return Err(XlError::Other(crate::error::Error::Value(other.message().to_string()))),
        };
        if package.contains("xl/workbook.xml") {
            return Ok(Some(ExcelFormat::Ooxml));
        }
        if package.contains("xl/workbook.bin") {
            return Ok(Some(ExcelFormat::Xlsb));
        }
        let content_types = match package.read("[Content_Types].xml") {
            Ok(content) => content,
            Err(XlError::Format(_)) => return Ok(None),
            Err(other) => return Err(other),
        };
        if let Some(content) = content_types {
            let Ok(tree) = xml::fromstring(&content) else { return Ok(None) };
            let Some(root) = tree.root else { return Ok(None) };
            for element in tree.iter(root) {
                if local_name(tree.tag(element)) == "Override"
                    && tree.get(element, "ContentType").unwrap_or("").contains("sheet.main+xml")
                {
                    return Ok(Some(ExcelFormat::Ooxml));
                }
            }
        }
        return Ok(None);
    }
    if crate::id::get_microsoft_format(data) == Some(crate::id::Fmt::XLS) {
        return Ok(Some(ExcelFormat::Biff));
    }
    if data.first() == Some(&0x09)
        && data.get(1).is_some_and(|v| RAW_BIFF_VERSIONS.contains(v))
        && data.len() >= 4
        && RAW_BIFF_LENGTHS.contains(&u16::from_le_bytes([data[2], data[3]]))
    {
        return Ok(Some(ExcelFormat::Biff));
    }
    Ok(None)
}

/// `open_workbook(data)`: a workbook of any supported format; `ExcelFormatError` when the input
/// is not a workbook.
pub fn open_workbook(data: &[u8]) -> XlResult<ExcelWorkbook> {
    match detect_format(data)? {
        Some(ExcelFormat::Ooxml) => Ok(ExcelWorkbook::Ooxml(OoxmlWorkbook::new(data)?)),
        Some(ExcelFormat::Biff) => Ok(ExcelWorkbook::Biff(BiffWorkbook::new(data)?)),
        Some(ExcelFormat::Xlsb) => Ok(ExcelWorkbook::Xlsb(XlsbWorkbook::new(data)?)),
        None => Err(XlError::format("Input not recognized as Excel workbook.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(dirname("xl/workbook.xml"), "xl");
        assert_eq!(dirname("workbook.xml"), "");
        assert_eq!(dirname("/a"), "/");
        assert_eq!(normpath("xl/../../a"), "../a");
        assert_eq!(normpath("xl/./worksheets/../a.xml"), "xl/a.xml");
        assert_eq!(normpath("xl/.."), ".");
        assert_eq!(join("", "_rels"), "_rels");
    }
}
