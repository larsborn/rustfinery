//! A port of `refinery.lib.nsis.archive`: the NSIS first header, the decompression of the header
//! and of the items, the parsing of the script header (instructions, strings, sections) and the
//! list of items that the script extracts.

use std::cell::RefCell;
use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::structures::StructReader;

use super::lzma;
use super::pyflate::{self, Source};

fn err<T>(message: impl Into<String>) -> Result<T> {
    Err(Error::Value(message.into()))
}

/// The opcodes of `Op`, with the values of the Python enumeration.
pub mod op {
    pub const INVALID_OPCODE: u8 = 0;
    pub const RET: u8 = 1;
    pub const NOP: u8 = 2;
    pub const ABORT: u8 = 3;
    pub const QUIT: u8 = 4;
    pub const CALL: u8 = 5;
    pub const DETAIL_PRINT: u8 = 6;
    pub const SLEEP: u8 = 7;
    pub const BRING_TO_FRONT: u8 = 8;
    pub const SET_DETAILS_VIEW: u8 = 9;
    pub const SET_FILE_ATTRIBUTES: u8 = 10;
    pub const CREATE_DIRECTORY: u8 = 11;
    pub const IF_FILE_EXISTS: u8 = 12;
    pub const SET_FLAG: u8 = 13;
    pub const IF_FLAG: u8 = 14;
    pub const GET_FLAG: u8 = 15;
    pub const RENAME: u8 = 16;
    pub const GET_FULL_PATH_NAME: u8 = 17;
    pub const SEARCH_PATH: u8 = 18;
    pub const GET_TEMP_FILE_NAME: u8 = 19;
    pub const EXTRACT_FILE: u8 = 20;
    pub const DELETE: u8 = 21;
    pub const MESSAGE_BOX: u8 = 22;
    pub const RMDIR: u8 = 23;
    pub const STR_LEN: u8 = 24;
    pub const ASSIGN_VAR: u8 = 25;
    pub const STR_CMP: u8 = 26;
    pub const READ_ENV_STR: u8 = 27;
    pub const INT_CMP: u8 = 28;
    pub const INT_OP: u8 = 29;
    pub const INT_FMT: u8 = 30;
    pub const PUSH_POP: u8 = 31;
    pub const FIND_WINDOW: u8 = 32;
    pub const SEND_MESSAGE: u8 = 33;
    pub const IS_WINDOW: u8 = 34;
    pub const GET_DLG_ITEM: u8 = 35;
    pub const SET_CTL_COLORS: u8 = 36;
    pub const SET_BRANDING_IMAGE: u8 = 37;
    pub const CREATE_FONT: u8 = 38;
    pub const SHOW_WINDOW: u8 = 39;
    pub const EXEC_SHELL: u8 = 40;
    pub const EXEC: u8 = 41;
    pub const GET_FILE_TIME: u8 = 42;
    pub const GET_DLL_VERSION: u8 = 43;
    pub const REGISTER_DLL: u8 = 44;
    pub const CREATE_SHORTCUT: u8 = 45;
    pub const COPY_FILES: u8 = 46;
    pub const REBOOT: u8 = 47;
    pub const WRITE_INI: u8 = 48;
    pub const READ_INI_STR: u8 = 49;
    pub const DELETE_REG: u8 = 50;
    pub const WRITE_REG: u8 = 51;
    pub const READ_REG: u8 = 52;
    pub const ENUM_REG: u8 = 53;
    pub const FILE_CLOSE: u8 = 54;
    pub const FILE_OPEN: u8 = 55;
    pub const FILE_WRITE: u8 = 56;
    pub const FILE_READ: u8 = 57;
    pub const FILE_SEEK: u8 = 58;
    pub const FIND_CLOSE: u8 = 59;
    pub const FIND_NEXT: u8 = 60;
    pub const FIND_FIRST: u8 = 61;
    pub const WRITE_UNINSTALLER: u8 = 62;
    pub const SECTION_SET: u8 = 63;
    pub const INST_TYPE_SET: u8 = 64;
    pub const GET_OS_INFO: u8 = 65;
    pub const RESERVED_OPCODE: u8 = 66;
    pub const LOCK_WINDOW: u8 = 67;
    pub const FILE_WRITE_W: u8 = 68;
    pub const FILE_READ_W: u8 = 69;
    pub const LOG: u8 = 70;
    pub const FIND_PROC: u8 = 71;
    pub const GET_FONT_VERSION: u8 = 72;
    pub const GET_FONT_NAME: u8 = 73;

    pub const NAMES: [&str; 74] = [
        "INVALID_OPCODE", "Ret", "Nop", "Abort", "Quit", "Call", "DetailPrint", "Sleep", "BringToFront",
        "SetDetailsView", "SetFileAttributes", "CreateDirectory", "IfFileExists", "SetFlag", "IfFlag", "GetFlag",
        "Rename", "GetFullPathName", "SearchPath", "GetTempFileName", "ExtractFile", "Delete", "MessageBox",
        "RMDir", "StrLen", "AssignVar", "StrCmp", "ReadEnvStr", "IntCmp", "IntOp", "IntFmt", "PushPop",
        "FindWindow", "SendMessage", "IsWindow", "GetDlgItem", "SetCtlColors", "SetBrandingImage", "CreateFont",
        "ShowWindow", "ExecShell", "Exec", "GetFileTime", "GetDLLVersion", "RegisterDll", "CreateShortCut",
        "CopyFiles", "Reboot", "WriteINI", "ReadINIStr", "DeleteReg", "WriteReg", "ReadReg", "EnumReg",
        "FileClose", "FileOpen", "FileWrite", "FileRead", "FileSeek", "FindClose", "FindNext", "FindFirst",
        "WriteUninstaller", "SectionSet", "InstTypeSet", "GetOSInfo", "ReservedOpcode", "LockWindow",
        "FileWriteW", "FileReadW", "Log", "FindProc", "GetFontVersion", "GetFontName",
    ];

    /// `OP_PARAMETER_COUNT`.
    pub const PARAMETER_COUNT: [u8; 74] = [
        0, 0, 1, 1, 0, 2, 6, 1, 0, 2, 2, 3, 3, 3, 4, 2, 4, 3, 2, 2, 6, 2, 6, 2, 2, 4, 5, 3, 6, 4, 4, 6, 5, 6, 3,
        3, 2, 4, 5, 4, 6, 3, 3, 4, 6, 6, 4, 1, 5, 4, 5, 6, 5, 5, 1, 4, 3, 4, 4, 1, 2, 3, 4, 5, 4, 6, 2, 1, 4, 4,
        2, 2, 2, 2,
    ];

    /// `Op.FromInt`.
    pub fn from_int(value: i64) -> u8 {
        if (0..74).contains(&value) {
            value as u8
        } else {
            INVALID_OPCODE
        }
    }
}

const NS_SHELL_STRINGS: [(u32, &str); 57] = [
    (0x00, "DESKTOP"), (0x01, "INTERNET"), (0x02, "SMPROGRAMS"), (0x03, "CONTROLS"), (0x04, "PRINTERS"),
    (0x05, "DOCUMENTS"), (0x06, "FAVORITES"), (0x07, "SMSTARTUP"), (0x08, "RECENT"), (0x09, "SENDTO"),
    (0x0A, "BITBUCKET"), (0x0B, "STARTMENU"), (0x0D, "MUSIC"), (0x0E, "VIDEOS"), (0x10, "DESKTOP"),
    (0x11, "DRIVES"), (0x12, "NETWORK"), (0x13, "NETHOOD"), (0x14, "FONTS"), (0x15, "TEMPLATES"),
    (0x16, "STARTMENU"), (0x17, "SMPROGRAMS"), (0x18, "SMSTARTUP"), (0x19, "DESKTOP"), (0x1A, "APPDATA"),
    (0x1B, "PRINTHOOD"), (0x1C, "LOCALAPPDATA"), (0x1D, "ALTSTARTUP"), (0x1E, "ALTSTARTUP"),
    (0x1F, "FAVORITES"), (0x20, "INTERNET_CACHE"), (0x21, "COOKIES"), (0x22, "HISTORY"), (0x23, "APPDATA"),
    (0x24, "WINDIR"), (0x25, "SYSDIR"), (0x26, "PROGRAM_FILES"), (0x27, "PICTURES"), (0x28, "PROFILE"),
    (0x29, "SYSTEMX86"), (0x2A, "PROGRAM_FILESX86"), (0x2B, "PROGRAM_FILES_COMMON"),
    (0x2C, "PROGRAM_FILES_COMMONX8"), (0x2D, "TEMPLATES"), (0x2E, "DOCUMENTS"), (0x2F, "ADMINTOOLS"),
    (0x30, "ADMINTOOLS"), (0x31, "CONNECTIONS"), (0x35, "MUSIC"), (0x36, "PICTURES"), (0x37, "VIDEOS"),
    (0x38, "RESOURCES"), (0x39, "RESOURCES_LOCALIZED"), (0x3A, "COMMON_OEM_LINKS"), (0x3B, "CDBURN_AREA"),
    (0x3D, "COMPUTERSNEARME"), (0xFFFF_FFFF, ""),
];

fn shell_string(index: u32) -> Option<&'static str> {
    NS_SHELL_STRINGS.iter().find(|(k, v)| *k == index && !v.is_empty()).map(|(_, v)| *v)
}

const NS_VARIABLE_STRINGS: [&str; 12] = [
    "CMDLINE", "INSTDIR", "OUTDIR", "EXEDIR", "LANGUAGE", "TEMP", "PLUGINSDIR", "EXEPATH", "EXEFILE",
    "HWNDPARENT", "CLICK", "OUTDIR",
];

pub const NS_CMDLINE: i64 = 20;
pub const NS_INSTDIR: i64 = 21;
pub const NS_OUTDIR: i64 = 22;
pub const NS_EXEDIR: i64 = 23;
pub const NS_LANGUAGE: i64 = 24;
pub const NS_TEMP: i64 = 25;
pub const NS_PLUGINSDIR: i64 = 26;
pub const NS_EXEPATH: i64 = 27;
pub const NS_EXEFILE: i64 = 28;
pub const NS_HWNDPARENT_225: i64 = 27;
pub const NS_HWNDPARENT_226: i64 = 29;
pub const NS_CLICK: i64 = 30;
pub const NS_OUTDIR_225: i64 = 29;
pub const NS_OUTDIR_226: i64 = 31;
const BACKSLASH: u32 = b'\\' as u32;

/// `NSType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NsType {
    Nsis2 = 0,
    Nsis3 = 1,
    Park1 = 2,
    Park2 = 3,
    Park3 = 4,
}

impl NsType {
    pub fn name(&self) -> &'static str {
        match self {
            NsType::Nsis2 => "Nsis2",
            NsType::Nsis3 => "Nsis3",
            NsType::Park1 => "Park1",
            NsType::Park2 => "Park2",
            NsType::Park3 => "Park3",
        }
    }
}

/// `NSMethod`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Copy,
    Lzma,
    BZip2,
    Deflate,
    NsGzip,
}

impl Method {
    pub fn value(&self) -> &'static str {
        match self {
            Method::Copy => "COPY",
            Method::Lzma => "LZMA",
            Method::BZip2 => "BZIP2",
            Method::Deflate => "DEFLATE",
            Method::NsGzip => "NsisGzip",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CharCode {
    None,
    Char,
    Skip,
    Shell,
    Var,
    Lang,
}

impl CharCode {
    fn special(&self) -> bool {
        matches!(self, CharCode::Skip | CharCode::Shell | CharCode::Var | CharCode::Lang)
    }
}

/// A Python `chr` of one code unit. Lone surrogates, which a Rust string cannot hold, are kept
/// as characters of the private use plane 16 so that they can be told apart.
pub fn pychr(unit: u32) -> char {
    if (0xD800..=0xDFFF).contains(&unit) {
        char::from_u32(0x10_0000 + unit).unwrap()
    } else {
        char::from_u32(unit).unwrap_or('\u{FFFD}')
    }
}

/// The inverse of [`pychr`]: Python's `ord`.
pub fn pyord(c: char) -> u32 {
    let v = c as u32;
    if (0x10_D800..=0x10_DFFF).contains(&v) {
        v - 0x10_0000
    } else {
        v
    }
}

/// Python's `str.encode('utf8')`, which fails for lone surrogates.
pub fn encode_utf8(text: &str) -> Result<Vec<u8>> {
    if text.chars().any(|c| (0x10_D800..=0x10_DFFF).contains(&(c as u32))) {
        return Err(Error::Value("'utf-8' codec can't encode character: surrogates not allowed".into()));
    }
    Ok(text.as_bytes().to_vec())
}

/// Compares two strings like Python compares `str` objects: by code points.
pub fn pycmp(a: &str, b: &str) -> std::cmp::Ordering {
    a.chars().map(pyord).cmp(b.chars().map(pyord))
}

/// `NSBlockHeaderOffset`.
#[derive(Clone, Copy, Debug, Default)]
pub struct BlockHeader {
    pub offset: u64,
    pub count: u32,
}

/// `NSScriptInstruction` and `NSScriptExtendedInstruction`.
#[derive(Clone, Debug)]
pub struct Insn {
    pub opcode: u32,
    pub args: Vec<u32>,
}

/// `NSSection`.
#[derive(Clone, Debug)]
pub struct Section {
    pub install_types: u32,
    pub flags: u32,
    pub start_cmd_index: u32,
    pub num_commands: u32,
    pub size_kb: u32,
    pub name: u32,
}

/// `NSItem`, with the fields that the extractor uses.
#[derive(Clone, Debug)]
pub struct NsItem {
    pub offset: u32,
    pub name: Option<String>,
    pub mtime: Option<String>,
    pub prefix: Option<String>,
}

impl NsItem {
    fn new(offset: u32) -> NsItem {
        NsItem { offset, name: None, mtime: None, prefix: None }
    }

    /// The property `path`; `None` where Python has `None`.
    pub fn path(&self) -> Option<String> {
        let name = self.name.clone();
        match &self.prefix {
            Some(prefix) if !prefix.is_empty() => {
                Some(format!("{}\\{}", prefix, name.as_deref().unwrap_or("None")))
            }
            _ => name,
        }
    }

    /// `str(item)`.
    pub fn describe(&self) -> String {
        self.name.clone().unwrap_or_else(|| "<UNKNOWN>".into())
    }
}

/// `refinery.lib.dt.filetime` followed by `isoformat(' ', 'seconds')` of the aware result.
fn filetime(value: u64) -> Option<String> {
    if value == 0 {
        return None;
    }
    let micros = value / 10;
    let seconds = (micros / 1_000_000) as i64;
    // 1601-01-01 is 11644473600 seconds before the UNIX epoch.
    let unix = seconds - 11_644_473_600;
    let date = crate::extract::date::DateTime::from_timestamp_utc(unix)?;
    Some(format!("{}+00:00", date.isoformat()))
}

/// The maximal depth of nested shell strings; Python fails with a `RecursionError` long before
/// a cycle of nested strings ends, and a nesting without a cycle is at most 64 levels deep.
const MAX_STRING_DEPTH: usize = 100;

/// `NSHeader`.
pub struct NsHeader {
    pub is64bit: bool,
    pub unknown_value: u32,
    pub block_header_offsets: [BlockHeader; 8],
    pub ty: NsType,
    pub instructions: Vec<Insn>,
    pub string_data: Vec<u8>,
    pub unicode: bool,
    pub log_cmd_is_enabled: bool,
    pub is_nsis225: bool,
    pub is_nsis200: bool,
    pub bad_cmd: i32,
    pub strong_nsis: bool,
    pub strong_park: bool,
    pub raw_data: Vec<u8>,
    pub raw_size: u32,
    pub sections: Vec<Section>,
    pub items: Vec<NsItem>,
}

/// Moves a reader to an offset that may lie beyond its end, like Python's `seekset`.
fn seek_to(reader: &mut StructReader, offset: u64) {
    let target = offset.min(reader.len() as u64);
    reader.seekset(target as i64);
}

impl NsHeader {
    pub fn bh_pages(&self) -> BlockHeader {
        self.block_header_offsets[0]
    }
    pub fn bh_sections(&self) -> BlockHeader {
        self.block_header_offsets[1]
    }
    pub fn bh_entries(&self) -> BlockHeader {
        self.block_header_offsets[2]
    }
    pub fn bh_strings(&self) -> BlockHeader {
        self.block_header_offsets[3]
    }
    pub fn bh_langtbl(&self) -> BlockHeader {
        self.block_header_offsets[4]
    }
    pub fn bh_ctlcolors(&self) -> BlockHeader {
        self.block_header_offsets[5]
    }
    pub fn bh_font(&self) -> BlockHeader {
        self.block_header_offsets[6]
    }
    pub fn bh_data(&self) -> BlockHeader {
        self.block_header_offsets[7]
    }

    pub fn nsis_deflate(&self) -> bool {
        self.ty != NsType::Nsis3
    }

    pub fn charsize(&self) -> usize {
        if self.unicode {
            2
        } else {
            1
        }
    }

    pub fn parse(data: Vec<u8>, size: u32, extended: bool) -> Result<NsHeader> {
        let mut reader = StructReader::new(&data);
        let mut is64bit = false;
        if size as u64 >= 4 + 12 * 8 {
            let peek = reader.peek(Some(12 * 8));
            if peek.len() < 96 {
                return err("unpack requires a buffer of 96 bytes");
            }
            is64bit = (0..8).all(|k| peek[12 * k + 8..12 * k + 12] == [0, 0, 0, 0]);
        }
        let bho_size: usize = if is64bit { 12 } else { 8 };
        let required = 4 + bho_size * 8;
        if (size as usize) < required {
            return err(format!(
                "Invalid size {} was specified for NSIS main header, needs to be at least {}.",
                size, required
            ));
        }
        let unknown_value = reader.u32()?;
        let mut block_header_offsets = [BlockHeader::default(); 8];
        for slot in block_header_offsets.iter_mut() {
            let chunk = reader.read(Some(bho_size));
            let mut sub = StructReader::new(chunk);
            let offset = if is64bit { sub.u64()? } else { sub.u32()? as u64 };
            let count = sub.u32()?;
            *slot = BlockHeader { offset, count };
        }
        let bh_entries = block_header_offsets[2];
        let bh_strings = block_header_offsets[3];
        let bh_langtbl = block_header_offsets[4];

        seek_to(&mut reader, bh_entries.offset);
        let nargs = if extended { 8 } else { 6 };
        let mut instructions = Vec::new();
        for _ in 0..bh_entries.count {
            let opcode = reader.u32()?;
            let mut args = Vec::with_capacity(nargs);
            for _ in 0..nargs {
                args.push(reader.u32()?);
            }
            instructions.push(Insn { opcode, args });
        }
        let size64 = size as u64;
        if bh_entries.offset > size64 {
            return err(format!(
                "Invalid NSIS header: Size is 0x{:08X}, but entries block header offset is 0x{:08X}.",
                size, bh_entries.offset
            ));
        }
        if bh_strings.offset > size64 {
            return err("Invalid NSIS header: strings block header offset out of range.");
        }
        if bh_langtbl.offset > size64 {
            return err("Invalid NSIS header: language list header offset out of range.");
        }
        if bh_langtbl.offset < bh_strings.offset {
            return err("Invalid NSIS header: Language table lies before string table.");
        }
        let string_table_size = bh_langtbl.offset - bh_strings.offset;
        if string_table_size < 2 {
            return err(format!("The calculated string table size is {}, too small to parse.", string_table_size));
        }
        seek_to(&mut reader, bh_strings.offset);
        let strings = reader.read(Some(string_table_size as usize)).to_vec();
        let unicode = strings.len() >= 2 && strings[..2] == [0, 0];
        let Some(last) = strings.last() else {
            return err("bytearray index out of range");
        };
        if *last != 0 || (unicode && strings[strings.len() - 2] != 0) {
            return err("The last string table character was unexpectedly nonzero.");
        }
        if unicode && string_table_size % 2 != 0 {
            return err("Unicode strings detected, but string table length was odd.");
        }
        if bh_entries.count > (1 << 25) {
            return err("Entries num was out of bounds.");
        }
        let mut header = NsHeader {
            is64bit,
            unknown_value,
            block_header_offsets,
            ty: NsType::Nsis2,
            instructions,
            string_data: strings,
            unicode,
            log_cmd_is_enabled: false,
            is_nsis225: false,
            is_nsis200: false,
            bad_cmd: -1,
            strong_nsis: false,
            strong_park: false,
            raw_data: Vec::new(),
            raw_size: size,
            sections: Vec::new(),
            items: Vec::new(),
        };
        header.guess_nsis_version()?;
        header.raw_data = data;
        header.sections = header.parse_sections()?;
        let mut items: BTreeMap<ItemKey, NsItem> = BTreeMap::new();
        for item in header.read_items()? {
            let key = ItemKey(item.path(), item.offset);
            items.entry(key).or_insert(item);
        }
        let keys: Vec<&ItemKey> = items.keys().collect();
        if keys.iter().any(|k| k.0.is_none()) && keys.len() > 1 {
            // Python cannot sort keys whose paths are partly `None`.
            let none = keys.iter().filter(|k| k.0.is_none()).count();
            if none != keys.len() {
                return Err(Error::Type("'<' not supported between instances of 'str' and 'NoneType'".into()));
            }
        }
        header.items = items.into_values().collect();
        Ok(header)
    }

    // ---------------------------------------------------------------------------------------
    // strings
    // ---------------------------------------------------------------------------------------

    fn string_args_to_single_arg(&self, n: u32, m: Option<u32>) -> i64 {
        if self.ty >= NsType::Park1 {
            return (n & 0x7FFF) as i64;
        }
        let m = m.unwrap_or(n >> 8);
        let n = n & 0x7F;
        let m = m & 0x7F;
        (n | (m << 7)) as i64
    }

    fn char_code(&self, c: u32) -> CharCode {
        match self.ty {
            NsType::Park1 | NsType::Park2 | NsType::Park3 => {
                if c < 0x80 {
                    return CharCode::Char;
                }
                match c {
                    0xE000 => CharCode::Skip,
                    0xE001 => CharCode::Var,
                    0xE002 => CharCode::Shell,
                    0xE003 => CharCode::Lang,
                    _ => CharCode::None,
                }
            }
            NsType::Nsis3 => {
                if c > 4 {
                    return CharCode::Char;
                }
                match c {
                    2 => CharCode::Shell,
                    3 => CharCode::Var,
                    4 => CharCode::Skip,
                    _ => CharCode::None,
                }
            }
            NsType::Nsis2 => match c {
                0xFC => CharCode::Skip,
                0xFD => CharCode::Var,
                0xFE => CharCode::Shell,
                _ => CharCode::None,
            },
        }
    }

    /// `_read_chr` at a byte position of the string table.
    fn read_chr(&self, pos: &mut usize) -> Result<u32> {
        let data = &self.string_data;
        if self.unicode {
            if *pos + 2 > data.len() {
                *pos = data.len();
                return Err(Error::Value("end of data reading a character".into()));
            }
            let v = u16::from_le_bytes([data[*pos], data[*pos + 1]]) as u32;
            *pos += 2;
            Ok(v)
        } else {
            let Some(b) = data.get(*pos) else {
                return Err(Error::Value("end of data reading a character".into()));
            };
            *pos += 1;
            Ok(*b as u32)
        }
    }

    fn string_code_shell(&self, index1: u32, index2: Option<u32>, depth: usize) -> Result<String> {
        let (index1, index2) = match index2 {
            Some(i2) => (index1, i2),
            None => (index1 & 0xFF, index1 >> 8),
        };
        if index1 & 0x80 != 0 {
            let offset = (index1 & 0x3F) as usize;
            if offset > self.string_data.len() {
                return Ok("<ERROR>".into());
            }
            if depth >= MAX_STRING_DEPTH {
                return Err(Error::Value("maximum recursion depth exceeded".into()));
            }
            let (path, _) = self.read_current_string(offset, depth + 1)?;
            if path.starts_with("ProgramFilesDir") {
                return Ok("$PROGRAMFILES".into());
            }
            if path.starts_with("CommonFilesDir") {
                return Ok("$COMMONFILES".into());
            }
            let suffix = 32 * ((index1 >> 5) & 2);
            return Ok(format!("$REG{}({})", suffix, path));
        }
        for index in [index1, index2] {
            if let Some(shell) = shell_string(index) {
                return Ok(format!("${}", shell));
            }
        }
        Ok(format!("<ERROR:SHELL[{},{}]>", index1, index2))
    }

    /// `_string_code_variable`.
    pub fn string_code_variable(&self, index: i64) -> String {
        let mut varcount = 20 + NS_VARIABLE_STRINGS.len() as i64;
        if self.is_nsis200 {
            varcount -= 3;
        } else if self.is_nsis225 {
            varcount -= 2;
        }
        if index < 20 {
            if index >= 10 {
                return format!("$R{}", index - 10);
            }
            return format!("$V{}", index);
        }
        if index < varcount {
            let mut index = index;
            if self.is_nsis225 && index >= NS_EXEPATH {
                index += 2;
            }
            if let Some(variable) = NS_VARIABLE_STRINGS.get((index - 20) as usize) {
                return format!("${}", variable);
            }
        }
        format!("$var{}", index)
    }

    pub fn string_code_language(index: i64) -> String {
        if index < 0 {
            format!("$LSTR_-{:04X}", -index)
        } else {
            format!("$LSTR_{:04X}", index)
        }
    }

    /// `_read_current_string` from a byte position; returns the string and the position after it.
    fn read_current_string(&self, start: usize, depth: usize) -> Result<(String, usize)> {
        let mut pos = start;
        let mut out = String::new();
        loop {
            let mut letter = self.read_chr(&mut pos)?;
            if letter == 0 {
                break;
            }
            let code = self.char_code(letter);
            if code == CharCode::Char {
                out.push(pychr(letter));
                continue;
            }
            if code.special() {
                let var1 = self.read_chr(&mut pos)?;
                if var1 == 0 {
                    break;
                }
                if code == CharCode::Skip {
                    letter = var1;
                } else {
                    let var2 = if !self.unicode {
                        let var2 = self.read_chr(&mut pos)?;
                        if var2 == 0 {
                            break;
                        }
                        Some(var2)
                    } else {
                        None
                    };
                    if code == CharCode::Shell {
                        out.push_str(&self.string_code_shell(var1, var2, depth)?);
                        continue;
                    }
                    let var = self.string_args_to_single_arg(var1, var2);
                    if code == CharCode::Var {
                        out.push_str(&self.string_code_variable(var));
                    }
                    if code == CharCode::Lang {
                        out.push_str(&Self::string_code_language(var));
                    }
                    continue;
                }
            }
            out.push(pychr(letter));
        }
        Ok((out, pos))
    }

    /// `_seek_to_string`: the byte position of a string, if the table reaches it.
    fn seek_to_string(&self, position: u64) -> Option<usize> {
        let pos = (position as u128) * self.charsize() as u128;
        if pos <= self.string_data.len() as u128 {
            Some(pos as usize)
        } else {
            None
        }
    }

    /// `_read_string`.
    pub fn read_string(&self, position: u32) -> Result<Option<String>> {
        let Some(pos) = self.seek_to_string(position as u64) else {
            return Ok(None);
        };
        Ok(Some(self.read_current_string(pos, 0)?.0))
    }

    /// `_read_string_raw`.
    fn read_string_raw(&self, position: u64) -> Result<Option<Vec<u8>>> {
        let Some(pos) = self.seek_to_string(position) else {
            return Ok(None);
        };
        let data = &self.string_data;
        if self.unicode {
            let mut end = pos;
            loop {
                match crate::structures::find(data, b"\0\0", end) {
                    Some(k) if (k - pos) % 2 != 0 => end = k + 1,
                    Some(k) => return Ok(Some(data[pos..k].to_vec())),
                    None => return err("end of data reading a wide string"),
                }
            }
        } else {
            match crate::structures::find(data, b"\0", pos) {
                Some(k) => Ok(Some(data[pos..k].to_vec())),
                None => err("end of data reading a string"),
            }
        }
    }

    fn is_var_absolute_path(&self, position: u32) -> Result<bool> {
        let Some(var) = self.get_var_index(position as u64)? else {
            return Ok(false);
        };
        Ok([NS_INSTDIR, NS_EXEDIR, NS_TEMP, NS_PLUGINSDIR].contains(&var))
    }

    /// `_is_good_string`.
    pub fn is_good_string(&self, position: u32) -> Result<bool> {
        if position == 0 {
            return Ok(false);
        }
        let Some(mut pos) = self.seek_to_string(position as u64 - 1) else {
            return Ok(false);
        };
        let prefix = self.read_chr(&mut pos)?;
        Ok(prefix == 0 || prefix == BACKSLASH)
    }

    fn is_var_str(&self, position: u32, index: i64) -> Result<bool> {
        if index > 0x7FFF {
            return Ok(false);
        }
        let Some(var_index) = self.get_var_index(position as u64)? else {
            return Ok(false);
        };
        if self.get_res_finished(position as u64, 0)?.is_none() {
            return Ok(false);
        }
        Ok(var_index == index)
    }

    /// `_get_var_index`; an invalid position is a `LookupError`.
    fn get_var_index(&self, position: u64) -> Result<Option<i64>> {
        let Some(mut pos) = self.seek_to_string(position) else {
            return Err(Error::Key(format!("Invalid string offset 0x{:08X}", position)));
        };
        let Ok(code) = self.read_chr(&mut pos) else { return Ok(None) };
        if self.char_code(code) != CharCode::Var {
            return Ok(None);
        }
        let Ok(arg1) = self.read_chr(&mut pos) else { return Ok(None) };
        if arg1 == 0 {
            return Ok(None);
        }
        let arg2 = if self.unicode {
            None
        } else {
            let Ok(arg2) = self.read_chr(&mut pos) else { return Ok(None) };
            if arg2 == 0 {
                return Ok(None);
            }
            Some(arg2)
        };
        Ok(Some(self.string_args_to_single_arg(arg1, arg2)))
    }

    fn get_res(&self, position: u64) -> Option<u64> {
        let length = self.string_data.len() as i128;
        let position = position as i128;
        if self.unicode {
            if length - position >= 4 {
                return Some(2);
            }
        } else if length - position >= 3 {
            return Some(3);
        }
        None
    }

    fn get_res_finished(&self, position: u64, terminator: u32) -> Result<Option<u64>> {
        let Some(pos) = self.seek_to_string(position) else {
            return Ok(None);
        };
        let len = self.string_data.len();
        let mut pos = (pos + 3).min(len);
        if self.unicode {
            pos = (pos + 1).min(len);
        }
        if (len - pos) < self.charsize() {
            return Ok(None);
        }
        if self.read_chr(&mut pos)? != terminator {
            return Ok(None);
        }
        Ok(Some(if self.unicode { 3 } else { 4 }))
    }

    // ---------------------------------------------------------------------------------------
    // opcodes
    // ---------------------------------------------------------------------------------------

    /// `opcode`: the opcode of an instruction in the layout of `Op`.
    pub fn opcode(&self, insn: &Insn) -> u8 {
        let code = insn.opcode as i64;
        if self.ty < NsType::Park1 {
            if self.log_cmd_is_enabled {
                return op::from_int(code);
            }
            if code < op::SECTION_SET as i64 {
                return op::from_int(code);
            }
            // Python compares `code is Op.SectionSet`, which is never true for an integer.
            return op::from_int(code - 1);
        }
        if code < op::REGISTER_DLL as i64 {
            return op::from_int(code);
        }
        let mut code = code;
        if self.ty >= NsType::Park2 {
            if code == op::REGISTER_DLL as i64 {
                return op::GET_FONT_VERSION;
            }
            code -= 1;
        }
        if self.ty >= NsType::Park3 {
            if code == op::REGISTER_DLL as i64 {
                return op::GET_FONT_NAME;
            }
            code -= 1;
        }
        if code >= op::FILE_SEEK as i64 {
            if self.unicode {
                if code == op::FILE_SEEK as i64 {
                    return op::FILE_WRITE_W;
                }
                if code == op::FILE_SEEK as i64 + 1 {
                    return op::FILE_READ_W;
                }
                code -= 2;
            }
            if code >= op::SECTION_SET as i64 && self.log_cmd_is_enabled {
                if code == op::SECTION_SET as i64 {
                    return op::LOG;
                }
                return op::from_int(code - 1);
            }
            if code == op::FILE_WRITE_W as i64 {
                return op::FIND_PROC;
            }
        }
        op::from_int(code)
    }

    fn find_bad_cmd(&mut self) {
        self.bad_cmd = -1;
        for insn in &self.instructions {
            let cmd = self.opcode(insn) as i32;
            if cmd == op::INVALID_OPCODE as i32 {
                continue;
            }
            if self.bad_cmd >= 0 && cmd >= self.bad_cmd {
                continue;
            }
            if self.ty == NsType::Nsis3 {
                if cmd == op::RESERVED_OPCODE as i32 {
                    self.bad_cmd = cmd;
                    continue;
                }
            } else if cmd == op::RESERVED_OPCODE as i32 || cmd == op::GET_OS_INFO as i32 {
                self.bad_cmd = cmd;
                continue;
            }
            let u = insn.args.iter().enumerate().filter(|(_, a)| **a != 0).map(|(k, _)| k + 1).max().unwrap_or(0);
            if cmd == op::FIND_PROC as i32 && u == 0 {
                self.bad_cmd = cmd;
                continue;
            }
            if (op::PARAMETER_COUNT[cmd as usize] as usize) < u {
                self.bad_cmd = cmd;
            }
        }
    }

    fn guess_nsis_version(&mut self) -> Result<()> {
        self.strong_nsis = false;
        self.strong_park = false;
        let char_mask: u32 = if self.unicode { 0x8080 } else { 0x80 };
        let mut pos = 0usize;
        while pos < self.string_data.len() {
            let (string, next) = self.read_current_string(pos, 0)?;
            pos = next;
            let mut chars = string.chars();
            let (Some(c0), Some(c1)) = (chars.next(), chars.next()) else { continue };
            if pyord(c0) != 3 {
                continue;
            }
            if pyord(c1) & char_mask == char_mask {
                self.ty = NsType::Nsis3;
                self.strong_nsis = true;
                break;
            }
        }
        if self.unicode {
            if !self.strong_nsis {
                self.ty = NsType::Park1;
                self.strong_park = true;
            }
        } else if self.ty == NsType::Nsis2 {
            for k in 0..self.instructions.len() {
                let insn = &self.instructions[k];
                let cmd = self.opcode(insn);
                let arg = insn.args.clone();
                if cmd == op::GET_DLG_ITEM && self.is_var_str(arg[1], NS_HWNDPARENT_225)? {
                    self.is_nsis225 = true;
                    if arg[0] as i64 == NS_OUTDIR_225 {
                        self.is_nsis200 = true;
                        break;
                    }
                }
                if cmd == op::ASSIGN_VAR && arg[0] as i64 == NS_OUTDIR_225 && arg[2] == 0 && arg[3] == 0 {
                    self.is_nsis225 = self.is_var_str(arg[1], NS_OUTDIR)?;
                }
            }
        }
        let mut got_park_version = false;
        let mut mask: u32 = 0;
        let inserts_max: u32 = if self.unicode { 4 } else { 2 };
        if !self.strong_nsis && !self.is_nsis225 && !self.is_nsis200 {
            for insn in &self.instructions {
                let cmd = insn.opcode;
                let arg = &insn.args;
                let alt = arg[3];
                let wu = op::WRITE_UNINSTALLER as u32;
                if cmd < wu || cmd > wu + inserts_max {
                    continue;
                }
                if arg[4] != 0 || arg[5] != 0 || arg[0] <= 1 || alt <= 1 {
                    continue;
                }
                if !self.is_good_string(arg[0])? || !self.is_good_string(alt)? {
                    continue;
                }
                let Some(index) = self.get_var_index(alt as u64)? else { continue };
                let additional = self.get_res_finished(alt as u64, BACKSLASH)?;
                if index != NS_INSTDIR {
                    continue;
                }
                let Some(additional) = additional else {
                    return Err(Error::Type("unsupported operand type(s) for +: 'int' and 'NoneType'".into()));
                };
                if self.read_string_raw(alt as u64 + additional)? == self.read_string_raw(arg[0] as u64)? {
                    let inserts = cmd - wu;
                    mask |= 1 << inserts;
                }
            }
            if mask == 1 {
                got_park_version = true;
            } else if mask != 0 {
                let shift = if self.unicode { 2 } else { 0 };
                let mut nt = self.ty;
                if mask == 1 << (shift + 1) {
                    nt = NsType::Park2;
                }
                if mask == 1 << (shift + 2) {
                    nt = NsType::Park3;
                }
                if nt != self.ty {
                    got_park_version = true;
                    self.ty = nt;
                }
            }
        }
        self.find_bad_cmd();
        if self.bad_cmd < op::REGISTER_DLL as i32 {
            return Ok(());
        }
        let section_set = op::SECTION_SET as i32;
        if self.strong_park && !got_park_version && self.bad_cmd < section_set {
            self.ty = NsType::Park3;
            self.log_cmd_is_enabled = true;
            self.find_bad_cmd();
            if (0..section_set).contains(&self.bad_cmd) {
                self.ty = NsType::Park2;
                self.log_cmd_is_enabled = false;
                self.find_bad_cmd();
                if (0..section_set).contains(&self.bad_cmd) {
                    self.ty = NsType::Park1;
                    self.find_bad_cmd();
                }
            }
        }
        if self.bad_cmd >= section_set {
            self.log_cmd_is_enabled = !self.log_cmd_is_enabled;
            self.find_bad_cmd();
            if self.bad_cmd >= section_set && self.log_cmd_is_enabled {
                self.log_cmd_is_enabled = false;
                self.find_bad_cmd();
            }
        }
        Ok(())
    }

    fn parse_sections(&self) -> Result<Vec<Section>> {
        let mut sections = Vec::new();
        let bh = self.bh_sections();
        let entries = self.bh_entries();
        if bh.count == 0 || entries.offset <= bh.offset {
            return Ok(sections);
        }
        let section_size = (entries.offset - bh.offset) / bh.count as u64;
        if section_size < 24 {
            return Ok(sections);
        }
        let mut reader = StructReader::new(&self.raw_data);
        for i in 0..bh.count as u64 {
            let at = (bh.offset as u128) + (i as u128) * (section_size as u128);
            seek_to(&mut reader, at.min(u64::MAX as u128) as u64);
            let name = reader.u32()?;
            let install_types = reader.u32()?;
            let flags = reader.u32()?;
            let start_cmd_index = reader.u32()?;
            let num_commands = reader.u32()?;
            let size_kb = reader.u32()?;
            sections.push(Section { install_types, flags, start_cmd_index, num_commands, size_kb, name });
        }
        Ok(sections)
    }

    fn read_items(&self) -> Result<Vec<NsItem>> {
        let mut prefixes: Vec<Option<String>> = vec![Some("$INSTDIR".into())];
        let mut out_dir: Option<String> = Some(String::new());
        let out_dir_index = if self.is_nsis225 { NS_OUTDIR_225 } else { NS_OUTDIR_226 };
        let mut items: Vec<NsItem> = Vec::new();
        let type_error = || Error::Type("unsupported operand type(s) for +".into());

        let setpath = |item: &mut NsItem, index: u32, prefixes: &Vec<Option<String>>| -> Result<()> {
            item.prefix = None;
            item.name = self.read_string(index)?;
            if !self.is_var_absolute_path(index)? {
                item.prefix = prefixes.last().cloned().flatten();
            }
            Ok(())
        };

        for (cmd_index, insn) in self.instructions.iter().enumerate() {
            let cmd = self.opcode(insn);
            let arg = &insn.args;
            match cmd {
                op::INVALID_OPCODE => continue,
                op::CREATE_DIRECTORY => {
                    if arg[1] == 0 {
                        continue;
                    }
                    let mut path_index = arg[0] as u64;
                    let index = self.get_var_index(path_index)?;
                    if index == Some(out_dir_index) || index == Some(NS_OUTDIR) {
                        path_index += self.get_res(path_index).ok_or_else(type_error)?;
                    }
                    let path = match self.seek_to_string(path_index) {
                        None => None,
                        Some(pos) => Some(self.read_current_string(pos, 0)?.0),
                    };
                    let path = if index == Some(out_dir_index) {
                        match (&out_dir, path) {
                            (Some(d), Some(p)) => Some(format!("{}{}", d, p)),
                            _ => return Err(type_error()),
                        }
                    } else if index == Some(NS_OUTDIR) {
                        match (prefixes.last().cloned().flatten(), path) {
                            (Some(d), Some(p)) => Some(format!("{}{}", d, p)),
                            _ => return Err(type_error()),
                        }
                    } else {
                        path
                    };
                    prefixes.push(path);
                }
                op::ASSIGN_VAR => {
                    if arg[0] as i64 != out_dir_index {
                        continue;
                    }
                    if self.is_var_str(arg[1], NS_OUTDIR)? && arg[2] == 0 && arg[3] == 0 {
                        out_dir = prefixes.last().cloned().flatten();
                    }
                }
                op::EXTRACT_FILE => {
                    let mut item = NsItem::new(arg[2]);
                    item.mtime = filetime(((arg[4] as u64) << 32) | arg[3] as u64);
                    setpath(&mut item, arg[1], &prefixes)?;
                    items.push(item);
                    if !self.is_var_str(arg[1], 10)? {
                        continue;
                    }
                    let mut back = 28usize;
                    if cmd_index > 1 && self.opcode(&self.instructions[cmd_index - 1]) == op::NOP {
                        back -= 2;
                    }
                    if cmd_index <= back {
                        continue;
                    }
                    let previous = &self.instructions[cmd_index - back];
                    if self.opcode(previous) == op::ASSIGN_VAR {
                        let pa = &previous.args;
                        if pa[0] == 14 && pa[2] == 0 && pa[3] == 0 {
                            let item = items.last_mut().unwrap();
                            setpath(item, pa[1], &prefixes)?;
                        }
                    }
                }
                op::WRITE_UNINSTALLER => {
                    if arg[4] != 0 || arg[5] != 0 || arg[0] <= 1 || arg[3] <= 1 {
                        continue;
                    }
                    if !self.is_good_string(arg[0])? {
                        continue;
                    }
                    if (0..op::WRITE_UNINSTALLER as i32).contains(&self.bad_cmd) {
                        continue;
                    }
                    let mut item = NsItem::new(arg[1]);
                    setpath(&mut item, arg[0], &prefixes)?;
                    items.push(item);
                }
                _ => {}
            }
        }
        Ok(items)
    }
}

/// The sort key of an item: `(item.path, item.offset)` with Python's ordering of strings.
#[derive(PartialEq, Eq)]
struct ItemKey(Option<String>, u32);

impl PartialOrd for ItemKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ItemKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let first = match (&self.0, &other.0) {
            (Some(a), Some(b)) => pycmp(a, b),
            (None, None) => std::cmp::Ordering::Equal,
            (None, Some(_)) => std::cmp::Ordering::Less,
            (Some(_), None) => std::cmp::Ordering::Greater,
        };
        first.then(self.1.cmp(&other.1))
    }
}

// -------------------------------------------------------------------------------------------
// decompression streams
// -------------------------------------------------------------------------------------------

/// The decompressed stream of a solid archive, read like the Python file object that
/// `_decompress_items` wraps: `read(n)` returns fewer than `n` bytes only at the end of the
/// stream and fails when the stream breaks off before.
enum Stream<'a> {
    /// A stream that was decoded at once; `clean` tells whether it ended properly.
    Decoded { data: Vec<u8>, available: usize, pos: usize, clean: bool },
    /// The decoders of pyflate, which decode block by block.
    Pyflate(pyflate::Decoder<'a>),
    /// An LZMA stream behind Python's buffered readers.
    Lzma(Box<lzma::Reader>),
}

impl Stream<'_> {
    fn read(&mut self, size: usize) -> Result<Vec<u8>> {
        match self {
            Stream::Decoded { data, available, pos, clean } => {
                let start = (*pos).min(*available);
                let end = start.saturating_add(size).min(*available);
                if end - start < size && !*clean {
                    *pos = end;
                    return err("the compressed stream is damaged or ends unexpectedly");
                }
                *pos = end;
                Ok(data[start..end].to_vec())
            }
            Stream::Pyflate(decoder) => decoder.read(Some(size)).map_err(|e| Error::Value(e.0)),
            Stream::Lzma(reader) => reader.read(size).map_err(|e| match e {
                lzma::ReadError::Truncated => {
                    Error::Value("Compressed file ended before the end-of-stream marker was reached".into())
                }
                lzma::ReadError::Corrupt => Error::Value("Corrupt input data".into()),
            }),
        }
    }
}

/// `zlib.decompressobj(-15)` on all of the data: the output and whether it is undamaged.
fn inflate_all(data: &[u8], chunked: bool) -> (Vec<u8>, bool) {
    use crate::units::compression::zl::{Inflater, Outcome};
    let mut inflater = Inflater::new(data, -15);
    let step = if chunked { 0x2000 } else { data.len().max(1) };
    let mut fed = 0usize;
    loop {
        let next = (fed + step).min(data.len());
        match inflater.feed(next) {
            Err(_) => {
                let out = std::mem::take(&mut inflater.out);
                return (out, false);
            }
            Ok(Outcome::Eof) => return (std::mem::take(&mut inflater.out), true),
            Ok(Outcome::More) => {
                if next >= data.len() {
                    return (std::mem::take(&mut inflater.out), true);
                }
                fed = next;
            }
        }
    }
}

/// `parse_lzma_properties(data, 1)`.
fn lzma_properties(data: &[u8]) -> Result<(u32, u32, u32, u64)> {
    let Some(pv) = data.first() else {
        return Err(Error::Index("index out of range".into()));
    };
    let mut ds: u64 = 0;
    for (k, b) in data[1..data.len().min(5)].iter().enumerate() {
        ds |= (*b as u64) << (8 * k);
    }
    let pv = *pv as u32;
    let lc = pv % 9;
    let pv = pv / 9;
    let lp = pv % 5;
    let pb = pv / 5;
    if !(lc <= 8 && lp <= 4 && pb <= 4) {
        return err(format!("Invalid LZMA1 properties lc={} lp={} pb={}.", lc, lp, pb));
    }
    Ok((lc, lp, pb, ds))
}

/// `NSISLZMAFile`: the decoded stream, the size of its compressed data and the number of bytes
/// of it in the first block that Python gives to the decompressor. `Err` is an error that
/// happens before any data could be read.
fn nsis_lzma(data: &[u8], filter_flag: bool) -> Result<(lzma::Decoded, usize, usize)> {
    let mut d = data;
    let mut use_filter = 0u8;
    if filter_flag {
        let Some(b) = d.first() else {
            return err("end of data reading the filter flag");
        };
        use_filter = *b;
        d = &d[1..];
    }
    if use_filter > 1 {
        return err(format!("LZMA/BCJ chunk with invalid filter indicator byte 0x{:X}", use_filter));
    }
    if use_filter == 0 {
        let fix = &d[..d.len().min(5)];
        let mut header = fix.to_vec();
        header.extend_from_slice(&[0xFF; 8]);
        let rest = &d[fix.len()..];
        let first = 8192usize.saturating_sub(header.len());
        Ok((lzma::alone(&header, rest), rest.len(), first))
    } else {
        let props = &d[..d.len().min(5)];
        let (lc, lp, pb, dict_size) = lzma_properties(props)?;
        if lc + lp > 4 {
            return err("Invalid or unsupported options");
        }
        let rest = &d[props.len()..];
        Ok((lzma::raw_bcj(lc, lp, pb, dict_size, rest), rest.len(), 8192))
    }
}

/// The decompressed solid stream from the given compressed data, as `decompressor(reader)`.
fn solid_stream<'a>(data: &'a [u8], method: Method, filter_flag: bool) -> Result<Stream<'a>> {
    Ok(match method {
        Method::Copy => return Err(Error::Type("'NoneType' object is not callable".into())),
        Method::Deflate => {
            let (data, clean) = inflate_all(data, true);
            let available = data.len();
            Stream::Decoded { data, available, pos: 0, clean }
        }
        Method::NsGzip => Stream::Pyflate(pyflate::Decoder::gzip(Source::new(data))),
        Method::BZip2 => Stream::Pyflate(pyflate::Decoder::bzip2(Source::new(data))),
        Method::Lzma => {
            let (decoded, input, first) = nsis_lzma(data, filter_flag)?;
            Stream::Lzma(Box::new(lzma::Reader::new(decoded, input, first)))
        }
    })
}

/// The decompression of one item of a non-solid archive: `dc(MemoryFile(data)).read()`.
fn decompress_part(data: &[u8], method: Method, filter_flag: bool) -> Result<Vec<u8>> {
    match method {
        Method::Copy => Err(Error::Type("'NoneType' object is not callable".into())),
        Method::Deflate => {
            let (out, clean) = inflate_all(data, false);
            if clean {
                Ok(out)
            } else {
                err("Error -3 while decompressing data")
            }
        }
        Method::NsGzip => pyflate::Decoder::gzip(Source::new(data)).read(None).map_err(|e| Error::Value(e.0)),
        Method::BZip2 => pyflate::Decoder::bzip2(Source::new(data)).read(None).map_err(|e| Error::Value(e.0)),
        Method::Lzma => {
            if filter_flag {
                // Python reads the filter flag with `MemoryFile.u8`, which does not exist; see
                // bugs/installers.md (xtnsis).
                return Err(Error::Value("'MemoryFile' object has no attribute 'u8'".into()));
            }
            let (decoded, _, _) = nsis_lzma(data, filter_flag)?;
            match decoded.status {
                lzma::Status::End => Ok(decoded.data),
                lzma::Status::Truncated => {
                    Err(Error::Value("Compressed file ended before the end-of-stream marker was reached".into()))
                }
                lzma::Status::Corrupt => err("Corrupt input data"),
            }
        }
    }
}

/// `NSArchive.Entry`.
pub struct Entry {
    pub offset: u64,
    pub data: Vec<u8>,
    pub size: u64,
    pub decompression_error: Option<String>,
}

/// `SolidReader`: the entries of a decompressed solid stream.
struct SolidReader<'a> {
    src: Stream<'a>,
    pos: u64,
    prefix_length: usize,
}

impl SolidReader<'_> {
    fn next(&mut self) -> Result<Option<Entry>> {
        let offset = self.pos;
        let mask: u64 = (1u64 << (self.prefix_length * 8 - 1)) - 1;
        let size = self.src.read(self.prefix_length)?;
        if size.len() != self.prefix_length {
            return Ok(None);
        }
        let mut value: u64 = 0;
        for (k, b) in size.iter().enumerate() {
            value |= (*b as u64) << (8 * k);
        }
        let read = value & mask;
        let data = self.src.read(read.min(usize::MAX as u64) as usize)?;
        if data.len() as u64 != read {
            return err("Unexpected end of stream while decompressing archive entries.");
        }
        self.pos = offset + read + 4;
        Ok(Some(Entry { offset, data, size: value, decompression_error: None }))
    }
}

/// `PartsReader` for one entry at the given position of the data.
fn read_part(data: &[u8], at: usize, method: Method, filter_flag: bool, prefix_length: usize) -> Result<Option<Entry>> {
    let start = at.min(data.len());
    let rest = &data[start..];
    if rest.len() < prefix_length {
        return Ok(None);
    }
    let mut value: u64 = 0;
    for (k, b) in rest[..prefix_length].iter().enumerate() {
        value |= (*b as u64) << (8 * k);
    }
    let mask: u64 = (1u64 << (prefix_length * 8 - 1)) - 1;
    let read = value & mask;
    let body = &rest[prefix_length..];
    if (body.len() as u64) < read {
        return err("Unexpected end of stream while decompressing archive entries.");
    }
    let body = &body[..read as usize];
    let compressed = value & 0x8000_0000 != 0;
    let size = value & 0x7FFF_FFFF;
    let mut entry = Entry { offset: 0, data: body.to_vec(), size, decompression_error: None };
    if compressed {
        match decompress_part(body, method, filter_flag) {
            Ok(out) => entry.data = out,
            Err(e) => entry.decompression_error = Some(e.message().to_string()),
        }
    }
    Ok(Some(entry))
}

/// The decoded pieces of a solid archive: the data of every entry by its offset, and whether
/// decoding failed after the last one.
struct Pieces {
    entries: BTreeMap<i128, Vec<u8>>,
}

/// `NSArchive`.
pub struct NsArchive<'a> {
    data: &'a [u8],
    pub flags: u32,
    pub archive_offset: usize,
    pub solid: bool,
    pub extended: bool,
    pub method: Method,
    solid_method: Method,
    pub lzma_options: Option<(bool, u32)>,
    pub entry_offset_delta: i128,
    pub header_data: Vec<u8>,
    pub header: NsHeader,
    solid_iter: RefCell<Option<SolidReader<'a>>>,
    pieces: RefCell<Option<Pieces>>,
}

pub const MAGICS: [&[u8; 16]; 4] = [
    b"\xEF\xBE\xAD\xDENullsoftInst",
    b"\xEF\xBE\xAD\xDENullSoftInst",
    b"\xED\xBE\xAD\xDENullSoftInst",
    b"\xEF\xBE\xAD\xDEnsisinstall\0",
];

impl<'a> NsArchive<'a> {
    pub fn parse(data: &'a [u8], log: &mut dyn FnMut(String)) -> Result<NsArchive<'a>> {
        let mut reader = StructReader::new(data);
        let flags = reader.u32()?;
        let signature = reader.read(Some(0x10));
        let errors = MAGICS
            .iter()
            .map(|sig| signature.iter().zip(sig.iter()).filter(|(a, b)| a != b).count())
            .min()
            .unwrap();
        if errors > 3 {
            return err(format!("Out of 16 bytes, there were {} errors in the signature.", errors));
        }
        let header_size = reader.u32()?;
        let archive_size = reader.u32()?;
        let archive_offset = reader.tell();
        let body_size = archive_size as i64 - archive_offset as i64;
        log(format!("size of headers: {}", header_size));
        log(format!("size of archive: {}", archive_size));
        if body_size < 0 {
            return err("Header indicates that the archive size is less than the header size.");
        }
        if (header_size as usize) < archive_offset {
            return err(format!(
                "Header indicates that the header size is {}, but at least {} bytes must be in header.",
                header_size, archive_offset
            ));
        }
        if (reader.remaining_bytes() as i64) < body_size {
            return err(format!(
                "Header indicates archive size 0x{:08X}, but only 0x{:08X} bytes remain.",
                archive_size,
                reader.remaining_bytes()
            ));
        }

        let mut preview: Vec<u8> = reader.peek(Some(16)).to_vec();
        let needle = header_size.to_le_bytes();
        let preview_check = crate::structures::find(&preview, &needle, 0);
        let mut solid = true;
        let mut extended = false;
        let mut lzma_options: Option<(bool, u32)> = None;
        let mut method = Method::Deflate;
        let mut entry_offset_delta: i128 = 4;
        let mut header_data: Option<Vec<u8>> = None;

        let index_error = || Error::Index("index out of range".into());
        let lzmacheck = |preview: &[u8], reader: &mut StructReader, options: &mut Option<(bool, u32)>| -> Result<bool> {
            let window = &preview[..preview.len().min(4)];
            if crate::structures::find(window, b"\x5D\0\0", 0).is_none() {
                return Ok(false);
            }
            let filter_flag = *preview.first().ok_or_else(index_error)? <= 1;
            reader.seekrel(3 + filter_flag as i64);
            *options = Some((filter_flag, reader.u32()?));
            Ok(true)
        };
        let bzipcheck = |p: &[u8]| -> Result<bool> {
            let p0 = *p.first().ok_or_else(index_error)?;
            if p0 != 0x31 {
                return Ok(false);
            }
            let p1 = *p.get(1).ok_or_else(index_error)?;
            Ok(p1 < 14)
        };

        if let Some(check) = preview_check {
            method = Method::Copy;
            solid = false;
            let prefix = match check {
                0 => 4,
                8 => {
                    extended = true;
                    0x10
                }
                _ => {
                    return err(format!(
                        "Found header length at unexpected offset {}; unknown NSIS format.",
                        check
                    ))
                }
            };
            reader.seekrel(prefix as i64);
            entry_offset_delta = prefix as i128;
            header_data = Some(reader.read_exactly(header_size as usize)?.to_vec());
        } else if lzmacheck(&preview, &mut reader, &mut lzma_options)? {
            method = Method::Lzma;
        } else if *preview.get(3).ok_or_else(index_error)? == 0x80 {
            solid = false;
            reader.seekrel(4);
            preview = reader.peek(Some(4)).to_vec();
            if lzmacheck(&preview, &mut reader, &mut lzma_options)? {
                method = Method::Lzma;
            } else if bzipcheck(&preview)? {
                method = Method::BZip2;
            }
        } else if bzipcheck(&preview)? {
            method = Method::BZip2;
        }

        let mut dbg = method.value().to_string();
        if method == Method::Lzma && lzma_options.map(|o| o.0) == Some(true) {
            dbg.push_str("/BCJ");
        }
        log(format!("compression: {}", dbg));
        log(format!("archive is solid: {}", if solid { "True" } else { "False" }));

        let filter_flag = lzma_options.map(|o| o.0).unwrap_or(false);
        let body = &data[archive_offset.min(data.len())..];
        let prefix_length = if extended { 8 } else { 4 };
        let mut solid_iter = None;
        let header_data = match header_data {
            Some(h) => {
                entry_offset_delta += h.len() as i128;
                h
            }
            None => {
                let entry = if solid {
                    let stream = solid_stream(body, method, filter_flag)?;
                    let mut it = SolidReader { src: stream, pos: 0, prefix_length };
                    let entry = it.next()?;
                    solid_iter = Some(it);
                    entry
                } else {
                    read_part(body, 0, method, filter_flag, prefix_length)?
                };
                let Some(entry) = entry else {
                    return err("StopIteration");
                };
                if let Some(e) = &entry.decompression_error {
                    return err(format!(
                        "This archive seems to use an NSIS-specific deflate algorithm which has not been implemented yet. Original error: {}",
                        e
                    ));
                }
                entry_offset_delta += entry.size as i128;
                entry.data
            }
        };
        if header_data.is_empty() {
            return err("header data had length zero");
        }
        log(format!("read header of length {}", header_data.len()));
        let header = NsHeader::parse(header_data.clone(), header_size, extended)?;
        let solid_method = method;
        if method == Method::Deflate && header.nsis_deflate() {
            method = Method::NsGzip;
        }
        Ok(NsArchive {
            data,
            flags,
            archive_offset,
            solid,
            extended,
            method,
            solid_method,
            lzma_options,
            entry_offset_delta,
            header_data,
            header,
            solid_iter: RefCell::new(solid_iter),
            pieces: RefCell::new(None),
        })
    }

    fn filter_flag(&self) -> bool {
        self.lzma_options.map(|o| o.0).unwrap_or(false)
    }

    /// The data of an item: what the function returns that `extractor` returns in Python.
    pub fn extract(&self, item: &NsItem) -> Result<Vec<u8>> {
        if !self.solid {
            return self.extract_part(item);
        }
        self.decode_solid();
        let pieces = self.pieces.borrow();
        let pieces = pieces.as_ref().unwrap();
        match pieces.entries.get(&(item.offset as i128)) {
            Some(data) => Ok(data.clone()),
            None => Err(Error::Key(format!("The solid stream has no data for item {}.", item.describe()))),
        }
    }

    /// Decodes all entries of the solid stream that precede the end or the first failure.
    fn decode_solid(&self) {
        if self.pieces.borrow().is_some() {
            return;
        }
        let mut entries = BTreeMap::new();
        let mut iter = self.solid_iter.borrow_mut().take();
        if iter.is_none() {
            let body = &self.data[self.archive_offset.min(self.data.len())..];
            let prefix_length = if self.extended { 8 } else { 4 };
            if let Ok(stream) = solid_stream(body, self.solid_method, self.filter_flag()) {
                let mut it = SolidReader { src: stream, pos: 0, prefix_length };
                if let Ok(Some(_)) = it.next() {
                    iter = Some(it);
                }
            }
        }
        if let Some(mut it) = iter {
            let delta = self.entry_offset_delta;
            while let Ok(Some(entry)) = it.next() {
                entries.entry(entry.offset as i128 - delta).or_insert(entry.data);
            }
        }
        *self.pieces.borrow_mut() = Some(Pieces { entries });
    }

    fn extract_part(&self, item: &NsItem) -> Result<Vec<u8>> {
        let position = self.archive_offset as i128 + self.entry_offset_delta + item.offset as i128;
        let position = position.clamp(0, self.data.len() as i128) as usize;
        let prefix_length = if self.extended { 8 } else { 4 };
        let entry = read_part(self.data, position, self.method, self.filter_flag(), prefix_length)?;
        let Some(entry) = entry else {
            return err("StopIteration");
        };
        if let Some(e) = entry.decompression_error {
            return Err(Error::Partial {
                message: format!("decompression failed ({}); the item is still compressed", e),
                partial: entry.data,
            });
        }
        Ok(entry.data)
    }

    /// The decompiled script.
    pub fn script(&self) -> Result<String> {
        super::decompiler::decompile(&self.header, Some(self))
    }
}
