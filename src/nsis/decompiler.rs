//! A port of `refinery.lib.nsis.decompiler`: the NSIS script that `xtnsis` emits as `setup.nsis`.

use crate::error::{Error, Result};

use super::archive::{op, pyord, Insn, Method, NsArchive, NsHeader, NsType, Section};
use super::controlflow;

const PAGE_LICENSE: u32 = 0;
const PAGE_SELCOM: u32 = 1;
const PAGE_DIR: u32 = 2;
const PAGE_INSTFILES: u32 = 3;
const PAGE_UNINST: u32 = 4;
const PAGE_COMPLETED: u32 = 5;
const PAGE_CUSTOM: u32 = 6;

const PAGE_TYPES: [&str; 7] = ["license", "components", "directory", "instfiles", "uninstConfirm", "COMPLETED", "custom"];

const PAGE_SIZE: usize = 64;

const PF_CANCEL_ENABLE: u32 = 4;
const PF_LICENSE_FORCE_SELECTION: u32 = 32;
const PF_LICENSE_NO_FORCE_SELECTION: u32 = 64;
const PF_PAGE_EX: u32 = 512;
const PF_DIR_NO_BTN_DISABLE: u32 = 1024;

const IDD_LICENSE_FSRB: u32 = 108;
const IDD_LICENSE_FSCB: u32 = 109;

const DEL_RECURSE: u32 = 2;
const DEL_REBOOT: u32 = 4;

const ON_FUNCS: [&str; 10] = [
    "Init", "InstSuccess", "InstFailed", "UserAbort", "GUIInit", "GUIEnd", "MouseOverSection", "VerifyInstDir",
    "SelChange", "RebootFailed",
];

pub const CMD_REF_GOTO: u32 = 1 << 0;
pub const CMD_REF_CALL: u32 = 1 << 1;
pub const CMD_REF_PRE: u32 = 1 << 2;
pub const CMD_REF_SHOW: u32 = 1 << 3;
pub const CMD_REF_LEAVE: u32 = 1 << 4;
pub const CMD_REF_ON_FUNC: u32 = 1 << 5;
pub const CMD_REF_SECTION: u32 = 1 << 6;
pub const CMD_REF_INIT_PLUGIN_DIR: u32 = 1 << 7;
const CMD_REF_ON_FUNC_NUM_SHIFTS: u32 = 28;
const CMD_REF_ON_FUNC_MASK: u32 = 0xF000_0000;
const CMD_REF_PAGE_NUM_SHIFTS: u32 = 16;
const CMD_REF_PAGE_MASK: u32 = 0x0FFF_0000;

const INITPLUGINDIR_OPCODES: [u8; 14] = [13, 26, 31, 13, 19, 21, 11, 14, 25, 31, 1, 22, 4, 1];

const MB_BUTTONS: [&str; 7] = ["OK", "OKCANCEL", "ABORTRETRYIGNORE", "YESNOCANCEL", "YESNO", "RETRYCANCEL", "CANCELTRYCONTINUE"];
const MB_ICONS: [Option<&str>; 5] = [None, Some("ICONSTOP"), Some("ICONQUESTION"), Some("ICONEXCLAMATION"), Some("ICONINFORMATION")];
const MB_FLAGS: [&str; 7] = ["HELP", "NOFOCUS", "SETFOREGROUND", "DEFAULT_DESKTOP_ONLY", "TOPMOST", "RIGHT", "RTLREADING"];
const BUTTON_IDS: [&str; 12] = [
    "0", "IDOK", "IDCANCEL", "IDABORT", "IDRETRY", "IDIGNORE", "IDYES", "IDNO", "IDCLOSE", "IDHELP", "IDTRYAGAIN",
    "IDCONTINUE",
];
const SHOWWINDOW_COMMANDS: [&str; 12] = [
    "HIDE", "SHOWNORMAL", "SHOWMINIMIZED", "SHOWMAXIMIZED", "SHOWNOACTIVATE", "SHOW", "MINIMIZE", "SHOWMINNOACTIVE",
    "SHOWNA", "RESTORE", "SHOWDEFAULT", "FORCEMINIMIZE",
];

const EXEC_FLAGS: [&str; 14] = [
    "AutoClose", "ShellVarContext", "Errors", "Abort", "RebootFlag", "reboot_called", "cur_insttype",
    "plugin_api_version", "Silent", "InstDirError", "rtl", "ErrorLevel", "RegView", "DetailsPrint",
];

const SECTION_VARS: [&str; 6] = ["Text", "InstTypes", "Flags", "Code", "CodeSize", "Size"];

const WIN_ATTRIBS: [Option<&str>; 17] = [
    Some("READONLY"), Some("HIDDEN"), Some("SYSTEM"), None, Some("DIRECTORY"), Some("ARCHIVE"), Some("DEVICE"),
    Some("NORMAL"), Some("TEMPORARY"), Some("SPARSE_FILE"), Some("REPARSE_POINT"), Some("COMPRESSED"),
    Some("OFFLINE"), Some("NOT_CONTENT_INDEXED"), Some("ENCRYPTED"), None, Some("VIRTUAL"),
];

const OVERWRITE_MODES: [&str; 5] = ["on", "off", "try", "ifnewer", "ifdiff"];

const VK_F1: u32 = 0x70;
const NSIS_MAX_INST_TYPES: usize = 32;
const POST_STRINGS: [&str; 4] = ["install_directory_auto_append", "uninstchild", "uninstcmd", "wininit"];

fn signed(v: u32) -> i64 {
    v as i32 as i64
}

fn index_error() -> Error {
    Error::Index("list index out of range".into())
}

/// `int(s, 0)` for the values of `_decode_flag_value`.
fn py_int0(s: &str) -> Option<i128> {
    crate::pyexpr::parse_int(s, 0).ok().and_then(|v| i128::try_from(v).ok())
}

fn decode_flag_value(flag_id: u32, s: &str) -> Option<&'static str> {
    let table: &[(i128, &str)] = match flag_id {
        0 | 4 => &[(0, "false"), (1, "true")],
        1 => &[(0, "current"), (1, "all")],
        8 => &[(0, "normal"), (1, "silent")],
        12 => &[(0, "32"), (256, "64")],
        13 => &[(0, "both"), (2, "textonly"), (4, "listonly"), (6, "none")],
        _ => return None,
    };
    let v = py_int0(s)?;
    table.iter().find(|(k, _)| *k == v).map(|(_, n)| *n)
}

pub fn decode_messagebox(param: u32) -> String {
    let mut parts: Vec<String> = Vec::new();
    let v = (param & 0xF) as usize;
    if v < MB_BUTTONS.len() {
        parts.push(format!("MB_{}", MB_BUTTONS[v]));
    } else {
        parts.push(format!("MB_Buttons_{}", v));
    }
    let icon = ((param >> 4) & 7) as usize;
    if icon != 0 {
        match MB_ICONS.get(icon).copied().flatten() {
            Some(name) => parts.push(format!("MB_{}", name)),
            None => parts.push(format!("MB_Icon_{}", icon)),
        }
    }
    if param & 0x80 != 0 {
        parts.push("MB_USERICON".into());
    }
    let def_button = (param >> 8) & 0xF;
    if def_button != 0 {
        parts.push(format!("MB_DEFBUTTON{}", def_button + 1));
    }
    match (param >> 12) & 3 {
        1 => parts.push("MB_SYSTEMMODAL".into()),
        2 => parts.push("MB_TASKMODAL".into()),
        3 => parts.push("0x3000".into()),
        _ => {}
    }
    let flags = param >> 14;
    for (i, name) in MB_FLAGS.iter().enumerate() {
        if flags & (1 << i) != 0 {
            parts.push(format!("MB_{}", name));
        }
    }
    parts.join("|")
}

pub fn decode_button_id(button_id: u32) -> String {
    match BUTTON_IDS.get(button_id as usize) {
        Some(name) => name.to_string(),
        None => format!("Button_{}", button_id),
    }
}

pub fn decode_showwindow(cmd: u32) -> String {
    match SHOWWINDOW_COMMANDS.get(cmd as usize) {
        Some(name) => format!("SW_{}", name),
        None => cmd.to_string(),
    }
}

pub fn decode_reg_root(val: u32) -> String {
    let name = match val {
        0x0000_0000 => "SHCTX",
        0x8000_0000 => "HKCR",
        0x8000_0001 => "HKCU",
        0x8000_0002 => "HKLM",
        0x8000_0003 => "HKU",
        0x8000_0004 => "HKPD",
        0x8000_0005 => "HKCC",
        0x8000_0006 => "HKDD",
        0x8000_0050 => "HKPT",
        0x8000_0060 => "HKPN",
        _ => return format!("0x{:08X}", val),
    };
    name.to_string()
}

pub fn decode_exec_flags(flags_type: u32) -> String {
    match EXEC_FLAGS.get(flags_type as usize) {
        Some(name) => name.to_string(),
        None => format!("_{}", flags_type),
    }
}

fn decode_sect_op(op_type: i64) -> String {
    if op_type < SECTION_VARS.len() as i64 && op_type >= 0 {
        return SECTION_VARS[op_type as usize].to_string();
    }
    if op_type < 0 {
        // Python indexes from the end for negative values below the length.
        let k = SECTION_VARS.len() as i64 + op_type;
        if k >= 0 {
            return SECTION_VARS[k as usize].to_string();
        }
    }
    format!("_{}", op_type)
}

fn decode_file_attributes(flags: u32) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut remaining = flags;
    for (i, name) in WIN_ATTRIBS.iter().enumerate() {
        let bit = 1u32 << i;
        if remaining & bit != 0 {
            if let Some(name) = name {
                parts.push(name.to_string());
                remaining &= !bit;
            }
        }
    }
    if remaining != 0 {
        parts.push(format!("0x{:X}", remaining));
    }
    parts.join("|")
}

fn decode_setoverwrite(mode: u32) -> String {
    match OVERWRITE_MODES.get(mode as usize) {
        Some(name) => name.to_string(),
        None => mode.to_string(),
    }
}

fn decode_shortcut_hotkey(spec: u32) -> String {
    let mod_key = (spec >> 24) & 0xFF;
    let key = (spec >> 16) & 0xFF;
    if mod_key == 0 && key == 0 {
        return String::new();
    }
    let mut parts: Vec<String> = Vec::new();
    if mod_key & 1 != 0 {
        parts.push("SHIFT".into());
    }
    if mod_key & 2 != 0 {
        parts.push("CONTROL".into());
    }
    if mod_key & 4 != 0 {
        parts.push("ALT".into());
    }
    if mod_key & 8 != 0 {
        parts.push("EXT".into());
    }
    if (VK_F1..=VK_F1 + 23).contains(&key) {
        parts.push(format!("F{}", key - VK_F1 + 1));
    } else if (0x41..=0x5A).contains(&key) || (0x30..=0x39).contains(&key) {
        parts.push((key as u8 as char).to_string());
    } else {
        parts.push(format!("Char_{}", key));
    }
    parts.join("|")
}

/// `NSScriptWriter`.
pub struct Writer {
    buf: String,
    indent: usize,
    block_comment: bool,
    line_start: bool,
}

impl Writer {
    pub fn new() -> Writer {
        Writer { buf: String::new(), indent: 0, block_comment: false, line_start: true }
    }

    fn emit_line_prefix(&mut self) {
        if self.line_start && self.block_comment {
            self.buf.push_str("; ");
        }
        self.line_start = false;
    }

    pub fn indent(&mut self) {
        self.indent += 1;
    }

    pub fn dedent(&mut self) {
        if self.indent > 0 {
            self.indent -= 1;
        }
    }

    pub fn write(&mut self, s: &str) {
        self.emit_line_prefix();
        self.buf.push_str(s);
    }

    pub fn newline(&mut self) {
        self.buf.push('\n');
        self.line_start = true;
    }

    pub fn space(&mut self) {
        self.buf.push(' ');
    }

    pub fn tab(&mut self, commented: bool) {
        self.emit_line_prefix();
        if commented && !self.block_comment {
            self.buf.push_str("    ; ");
        } else {
            self.buf.push_str("  ");
            for _ in 0..self.indent {
                self.buf.push_str("  ");
            }
        }
    }

    pub fn big_space_comment(&mut self) {
        self.buf.push_str("    ; ");
    }

    pub fn small_space_comment(&mut self) {
        self.buf.push_str(" ; ");
    }

    pub fn comment(&mut self, s: &str) {
        self.emit_line_prefix();
        self.buf.push_str("; ");
        self.buf.push_str(s);
    }

    pub fn separator(&mut self) {
        self.newline();
        self.comment(&"-".repeat(72));
        self.newline();
    }

    pub fn comment_open(&mut self) {
        self.block_comment = true;
        self.line_start = true;
    }

    pub fn comment_close(&mut self) {
        self.block_comment = false;
    }

    pub fn add_uint(&mut self, v: impl std::fmt::Display) {
        self.buf.push_str(&v.to_string());
    }

    pub fn add_color(&mut self, v: u32) {
        let v = ((v & 0xFF) << 16) | (v & 0xFF00) | ((v >> 16) & 0xFF);
        self.buf.push_str(&format!("0x{:06X}", v));
    }

    pub fn add_quoted(&mut self, s: &str) {
        self.emit_line_prefix();
        if is_bare_identifier(s) || is_numeric(s) {
            self.buf.push_str(s);
        } else {
            self.buf.push('"');
            self.buf.push_str(s);
            self.buf.push('"');
        }
    }

    pub fn space_quoted(&mut self, s: &str) {
        self.space();
        self.add_quoted(s);
    }

    pub fn add_string_lf(&mut self, s: &str) {
        self.emit_line_prefix();
        self.buf.push_str(s);
        self.newline();
    }

    pub fn tab_string(&mut self, s: &str) {
        self.tab(false);
        self.buf.push_str(s);
    }

    pub fn add_quotes(&mut self) {
        self.buf.push_str("\"\"");
    }

    pub fn getvalue(self) -> String {
        self.buf
    }
}

impl Default for Writer {
    fn default() -> Self {
        Writer::new()
    }
}

/// `nsis_escape`.
pub fn nsis_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\t' => out.push_str("$\\t"),
            '\n' => out.push_str("$\\n"),
            '\r' => out.push_str("$\\r"),
            '"' => out.push_str("$\\\""),
            _ => out.push(c),
        }
    }
    out
}

pub fn is_bare_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    if s.chars().count() < 2 || chars.next() != Some('$') {
        return false;
    }
    chars.all(|c| c.is_ascii() && (c.is_ascii_alphanumeric() || c == '_'))
}

/// The characters of the basic multilingual plane for which Python's `str.isdigit` holds; the
/// strings of an NSIS script consist of such characters only.
const DIGITS: &[(u32, u32)] = &[
    (0x30, 0x39), (0xB2, 0xB3), (0xB9, 0xB9), (0x660, 0x669), (0x6F0, 0x6F9), (0x7C0, 0x7C9),
    (0x966, 0x96F), (0x9E6, 0x9EF), (0xA66, 0xA6F), (0xAE6, 0xAEF), (0xB66, 0xB6F), (0xBE6, 0xBEF),
    (0xC66, 0xC6F), (0xCE6, 0xCEF), (0xD66, 0xD6F), (0xDE6, 0xDEF), (0xE50, 0xE59), (0xED0, 0xED9),
    (0xF20, 0xF29), (0x1040, 0x1049), (0x1090, 0x1099), (0x1369, 0x1371), (0x17E0, 0x17E9), (0x1810, 0x1819),
    (0x1946, 0x194F), (0x19D0, 0x19DA), (0x1A80, 0x1A89), (0x1A90, 0x1A99), (0x1B50, 0x1B59), (0x1BB0, 0x1BB9),
    (0x1C40, 0x1C49), (0x1C50, 0x1C59), (0x2070, 0x2070), (0x2074, 0x2079), (0x2080, 0x2089), (0x2460, 0x2468),
    (0x2474, 0x247C), (0x2488, 0x2490), (0x24EA, 0x24EA), (0x24F5, 0x24FD), (0x24FF, 0x24FF), (0x2776, 0x277E),
    (0x2780, 0x2788), (0x278A, 0x2792), (0xA620, 0xA629), (0xA8D0, 0xA8D9), (0xA900, 0xA909), (0xA9D0, 0xA9D9),
    (0xA9F0, 0xA9F9), (0xAA50, 0xAA59), (0xABF0, 0xABF9), (0xFF10, 0xFF19),
];

fn py_isdigit(c: char) -> bool {
    let v = pyord(c);
    if v != c as u32 {
        return false;
    }
    DIGITS.iter().any(|(a, b)| (*a..=*b).contains(&v))
}

pub fn is_numeric(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let mut t = s;
    if t.starts_with('+') || t.starts_with('-') {
        t = &t[1..];
    }
    if t.is_empty() {
        return false;
    }
    if t.starts_with("0x") || t.starts_with("0X") {
        let t = &t[2..];
        return !t.is_empty() && t.chars().all(|c| c.is_ascii_hexdigit());
    }
    t.chars().all(py_isdigit)
}

fn format_section_begin(writer: &mut Writer, section: &Section, index: usize, header: &NsHeader, is_installer: bool) -> Result<bool> {
    let flags = section.flags;
    let mut name = header.read_string(section.name)?.unwrap_or_default();
    if !is_installer && name.to_lowercase() != "uninstall" {
        name = format!("un.{}", name);
    }
    if flags & (1 << 3) != 0 {
        name = format!("!{}", name);
    }
    if flags & (1 << 2) != 0 {
        writer.add_string_lf("SectionGroupEnd");
        return Ok(true);
    }
    if flags & (1 << 1) != 0 {
        writer.write("SectionGroup");
        if flags & (1 << 5) != 0 {
            writer.write(" /e");
        }
        writer.space_quoted(&name);
        writer.small_space_comment();
        writer.write(&format!("Section_{}", index));
        writer.newline();
        return Ok(true);
    }
    writer.write("Section");
    if flags & 1 == 0 {
        writer.write(" /o");
    }
    if !name.is_empty() {
        writer.space_quoted(&name);
    }
    writer.small_space_comment();
    writer.write(&format!("Section_{}", index));
    writer.newline();
    if section.size_kb != 0 {
        writer.tab(false);
        writer.comment(&format!("AddSize {}", section.size_kb));
        writer.newline();
    }
    let need_section_in = (section.name != 0 && section.install_types != 0)
        || (section.name == 0 && section.install_types != 0xFFFF_FFFF);
    if need_section_in || flags & (1 << 4) != 0 {
        writer.tab_string("SectionIn");
        for i in 0..32 {
            if section.install_types & (1 << i) != 0 {
                writer.write(&format!(" {}", i + 1));
            }
        }
        if flags & (1 << 4) != 0 {
            writer.write(" RO");
        }
        writer.newline();
    }
    Ok(false)
}

fn format_section_end(writer: &mut Writer) {
    writer.add_string_lf("SectionEnd");
    writer.newline();
}

/// `_func_name`.
pub fn func_name(labels: &[u32], index: usize) -> Result<String> {
    let mask = *labels.get(index).ok_or_else(index_error)?;
    if mask & CMD_REF_ON_FUNC != 0 {
        let func_id = ((mask >> CMD_REF_ON_FUNC_NUM_SHIFTS) & 0xF) as usize;
        if func_id < ON_FUNCS.len() {
            return Ok(format!(".on{}", ON_FUNCS[func_id]));
        }
        return Ok(format!(".onFunc_{}", func_id));
    }
    if mask & CMD_REF_INIT_PLUGIN_DIR != 0 {
        return Ok("Initialize_____Plugins".into());
    }
    Ok(format!("func_{}", index))
}

fn add_param_func(writer: &mut Writer, labels: &[u32], index: u32) -> Result<()> {
    writer.space();
    if signed(index) >= 0 && (index as usize) < labels.len() {
        let name = func_name(labels, index as usize)?;
        writer.write(&name);
    } else {
        writer.add_quotes();
    }
    Ok(())
}

fn u32_at(raw: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
}

fn get32(raw: &[u8], off: i128) -> Result<u32> {
    if off < 0 || off + 4 > raw.len() as i128 {
        return Err(Error::Value("unpack_from requires a buffer of at least 4 bytes".into()));
    }
    Ok(u32_at(raw, off as usize))
}

fn read_str_or_empty(header: &NsHeader, position: u32) -> Result<String> {
    Ok(header.read_string(position)?.unwrap_or_default())
}

fn emit_pages(writer: &mut Writer, header: &NsHeader, labels: &mut [u32], is_installer: bool) -> Result<()> {
    let bh = header.bh_pages();
    if bh.count == 0 {
        return Ok(());
    }
    writer.separator();
    writer.comment(&format!("PAGES: {}", bh.count));
    writer.newline();
    let raw = &header.raw_data;
    let num_instructions = labels.len();
    if bh.count > (1 << 12)
        || bh.offset > raw.len() as u64
        || (bh.count as i128) * (PAGE_SIZE as i128) > raw.len() as i128 - bh.offset as i128
    {
        writer.big_space_comment();
        writer.write("!!! ERROR: Pages error");
        writer.newline();
        return Ok(());
    }
    writer.newline();
    for page_index in 0..bh.count as usize {
        let base = bh.offset as usize + page_index * PAGE_SIZE;
        if base + PAGE_SIZE > raw.len() {
            break;
        }
        let p = &raw[base..base + PAGE_SIZE];
        let dlg_id = u32_at(p, 0);
        let wnd_proc_id = u32_at(p, 4);
        let pre_func = u32_at(p, 8);
        let show_func = u32_at(p, 12);
        let leave_func = u32_at(p, 16);
        let flags = u32_at(p, 20);
        let caption = u32_at(p, 24);
        let next_param = u32_at(p, 32);
        let params: Vec<u32> = (0..5).map(|i| u32_at(p, 44 + 4 * i)).collect();

        let mut set_func_ref = |func_index: u32, flag: u32| {
            if signed(func_index) >= 0 && (func_index as usize) < num_instructions {
                let k = func_index as usize;
                labels[k] = (labels[k] & !CMD_REF_PAGE_MASK) | flag | ((page_index as u32) << CMD_REF_PAGE_NUM_SHIFTS);
            }
        };
        set_func_ref(pre_func, CMD_REF_PRE);
        set_func_ref(show_func, CMD_REF_SHOW);
        set_func_ref(leave_func, CMD_REF_LEAVE);

        if wnd_proc_id == PAGE_COMPLETED {
            writer.comment_open();
        }
        writer.comment(&format!("Page {}", page_index));
        writer.newline();
        if flags & PF_PAGE_EX != 0 {
            writer.write("PageEx ");
            if !is_installer {
                writer.write("un.");
            }
        } else {
            writer.write(if is_installer { "Page " } else { "UninstPage " });
        }
        match PAGE_TYPES.get(wnd_proc_id as usize) {
            Some(name) => writer.write(name),
            None => writer.add_uint(wnd_proc_id),
        }
        let need_callbacks = signed(pre_func) >= 0 || signed(show_func) >= 0 || signed(leave_func) >= 0;
        if flags & PF_PAGE_EX != 0 {
            writer.newline();
            if need_callbacks {
                writer.tab_string("PageCallbacks");
            }
        }
        if need_callbacks {
            add_param_func(writer, labels, pre_func)?;
            if wnd_proc_id != PAGE_CUSTOM {
                add_param_func(writer, labels, show_func)?;
            }
            add_param_func(writer, labels, leave_func)?;
        }
        if flags & PF_PAGE_EX == 0 {
            if flags & PF_CANCEL_ENABLE != 0 {
                writer.write(" /ENABLECANCEL");
            }
            writer.newline();
        } else {
            writer.newline();
            if caption != 0 {
                writer.tab_string("Caption");
                writer.space_quoted(&read_str_or_empty(header, caption)?);
                writer.newline();
            }
        }
        match wnd_proc_id {
            PAGE_LICENSE => emit_license_page(writer, header, flags, dlg_id, &params, next_param)?,
            PAGE_SELCOM => emit_page_option(writer, header, &params, 3, "ComponentsText")?,
            PAGE_DIR => {
                emit_page_option(writer, header, &params, 4, "DirText")?;
                if params[4] != 0 {
                    writer.tab_string("DirVar");
                    writer.space();
                    writer.write(&header.string_code_variable(params[4] as i64 - 1));
                    writer.newline();
                }
                if flags & PF_DIR_NO_BTN_DISABLE != 0 {
                    writer.tab_string("DirVerify leave");
                    writer.newline();
                }
            }
            PAGE_INSTFILES => {
                if params[2] != 0 {
                    writer.tab_string("CompletedText");
                    writer.space_quoted(&read_str_or_empty(header, params[2])?);
                    writer.newline();
                }
                if params[1] != 0 {
                    writer.tab_string("DetailsButtonText");
                    writer.space_quoted(&read_str_or_empty(header, params[1])?);
                    writer.newline();
                }
            }
            PAGE_UNINST => {
                if params[4] != 0 {
                    writer.tab_string("DirVar");
                    writer.space();
                    writer.write(&header.string_code_variable(params[4] as i64 - 1));
                    writer.newline();
                }
                emit_page_option(writer, header, &params, 2, "UninstallText")?;
            }
            _ => {}
        }
        if flags & PF_PAGE_EX != 0 {
            writer.write("PageExEnd");
            writer.newline();
        }
        if wnd_proc_id == PAGE_COMPLETED {
            writer.comment_close();
        }
        writer.newline();
    }
    Ok(())
}

fn emit_license_page(writer: &mut Writer, header: &NsHeader, flags: u32, dlg_id: u32, params: &[u32], next_param: u32) -> Result<()> {
    if flags & PF_LICENSE_NO_FORCE_SELECTION != 0 || flags & PF_LICENSE_FORCE_SELECTION != 0 {
        writer.tab_string("LicenseForceSelection ");
        if flags & PF_LICENSE_NO_FORCE_SELECTION != 0 {
            writer.write("off");
        } else {
            if dlg_id == IDD_LICENSE_FSCB {
                writer.write("checkbox");
            } else if dlg_id == IDD_LICENSE_FSRB {
                writer.write("radiobuttons");
            } else {
                writer.add_uint(dlg_id);
            }
            for i in 2..4 {
                if params[i] != 0 {
                    writer.space_quoted(&read_str_or_empty(header, params[i])?);
                }
            }
        }
        writer.newline();
    }
    if params[0] != 0 || next_param != 0 {
        writer.tab_string("LicenseText");
        writer.space_quoted(&read_str_or_empty(header, params[0])?);
        if next_param != 0 {
            writer.space_quoted(&read_str_or_empty(header, next_param)?);
        }
        writer.newline();
    }
    if params[1] != 0 {
        writer.tab_string("LicenseData");
        if signed(params[1]) < 0 {
            writer.space_quoted(&read_str_or_empty(header, params[1])?);
        } else {
            writer.write(&format!(" #{}", params[1]));
        }
        writer.newline();
    }
    Ok(())
}

fn emit_page_option(writer: &mut Writer, header: &NsHeader, params: &[u32], num: usize, name: &str) -> Result<()> {
    let mut actual = num;
    while actual > 0 && params[actual - 1] == 0 {
        actual -= 1;
    }
    if actual == 0 {
        return Ok(());
    }
    writer.tab_string(name);
    for param in params.iter().take(actual) {
        writer.space_quoted(&read_str_or_empty(header, *param)?);
    }
    writer.newline();
    Ok(())
}

fn format_description(header: &NsHeader) -> String {
    let mut s = if header.ty >= NsType::Park1 {
        let suffix = match header.ty {
            NsType::Park2 => "2",
            NsType::Park3 => "3",
            _ => "1",
        };
        format!("NSIS-Park-{}", suffix)
    } else if header.ty == NsType::Nsis2 {
        "NSIS-2".to_string()
    } else {
        "NSIS-3".to_string()
    };
    if header.is_nsis200 {
        s.push_str(".00");
    } else if header.is_nsis225 {
        s.push_str(".25");
    }
    if header.unicode {
        s.push_str(" Unicode");
    }
    if header.log_cmd_is_enabled {
        s.push_str(" log");
    }
    if header.bad_cmd >= 0 {
        s.push_str(&format!(" BadCmd={}", header.bad_cmd));
    }
    s
}

fn emit_header_info(writer: &mut Writer, header: &NsHeader, archive: Option<&NsArchive>, is_installer: bool) -> Result<()> {
    writer.comment("NSIS script");
    if header.unicode {
        writer.write(" (UTF-8)");
    }
    writer.space();
    writer.write(&format_description(header));
    writer.newline();
    writer.comment(if is_installer { "Install" } else { "Uninstall" });
    writer.newline();
    writer.newline();
    if header.unicode {
        writer.add_string_lf("Unicode true");
    }
    if let Some(archive) = archive {
        if archive.method != Method::Copy {
            writer.write("SetCompressor");
            if archive.solid {
                writer.write(" /SOLID");
            }
            let name = match archive.method {
                Method::Deflate | Method::NsGzip => "zlib",
                Method::BZip2 => "bzip2",
                Method::Lzma => "lzma",
                Method::Copy => "",
            };
            writer.space();
            writer.write(name);
            writer.newline();
        }
        if archive.method == Method::Lzma {
            if let Some((_, dictionary_size)) = archive.lzma_options {
                writer.write("SetCompressorDictSize ");
                writer.add_uint(dictionary_size >> 20);
                writer.newline();
            }
        }
    }
    writer.separator();
    writer.comment(&format!("HEADER SIZE: {}", header.raw_size));
    writer.newline();
    let bh_pages = header.bh_pages();
    if bh_pages.offset != 0 {
        writer.comment(&format!("START HEADER SIZE: {}", bh_pages.offset));
        writer.newline();
    }
    let bh_sections = header.bh_sections();
    let bh_entries = header.bh_entries();
    if bh_sections.count > 0 && bh_entries.offset > bh_sections.offset {
        let section_size = (bh_entries.offset - bh_sections.offset) / bh_sections.count as u64;
        if section_size >= 24 {
            let mut max_string_len = section_size - 24;
            if header.unicode {
                max_string_len >>= 1;
            }
            if max_string_len == 0 {
                writer.comment(&format!("SECTION SIZE: {}", section_size));
            } else {
                writer.comment(&format!("MAX STRING LENGTH: {}", max_string_len));
            }
            writer.newline();
        }
    }
    let mut num_string_chars = header.bh_langtbl().offset as i128 - header.bh_strings().offset as i128;
    if header.unicode {
        num_string_chars >>= 1;
    }
    writer.comment(&format!("STRING CHARS: {}", num_string_chars));
    writer.newline();
    if header.bh_ctlcolors().offset > header.raw_size as u64 {
        writer.big_space_comment();
        writer.add_string_lf("Bad COLORS TABLE");
    }
    if header.bh_ctlcolors().count != 0 {
        writer.comment(&format!("COLORS Num: {}", header.bh_ctlcolors().count));
        writer.newline();
    }
    if header.bh_font().count != 0 {
        writer.comment(&format!("FONTS Num: {}", header.bh_font().count));
        writer.newline();
    }
    if header.bh_data().count != 0 {
        writer.comment(&format!("DATA NUM: {}", header.bh_data().count));
        writer.newline();
    }
    writer.newline();
    writer.add_string_lf("OutFile [NSIS].exe");
    writer.add_string_lf("!include WinMessages.nsh");
    writer.newline();

    let raw = &header.raw_data;
    if raw.len() < 4 {
        return Ok(());
    }
    let eh_flags = u32_at(raw, 0);
    let show_details = eh_flags & 3;
    if (1..=2).contains(&show_details) {
        writer.write(if is_installer { "ShowInstDetails" } else { "ShowUninstDetails" });
        writer.add_string_lf(if show_details == 1 { " show" } else { " nevershow" });
    }
    if eh_flags & 0x0004 != 0 {
        writer.add_string_lf("InstProgressFlags colored");
    }
    if eh_flags & (0x0008 | 0x0010) != 0 {
        writer.write(if is_installer { "SilentInstall " } else { "SilentUnInstall " });
        writer.add_string_lf(if eh_flags & 0x0010 != 0 { "silentlog" } else { "silent" });
    }
    if eh_flags & 0x0020 != 0 {
        writer.add_string_lf("AutoCloseWindow true");
    }
    if eh_flags & 0x0080 == 0 {
        writer.add_string_lf("AllowRootDirInstall true");
    }
    if eh_flags & 0x0200 != 0 {
        writer.add_string_lf("InstType /NOCUSTOM");
    }
    if eh_flags & 0x0100 != 0 {
        writer.add_string_lf("InstType /COMPONENTSONLYONCUSTOM");
    }

    let bho_size: i128 = if header.is64bit { 12 } else { 8 };
    let mut params_offset: i128 = 4 + bho_size * 8;
    if bh_pages.offset == 276 {
        params_offset -= bho_size;
    }
    if params_offset + 40 > raw.len() as i128 {
        return Ok(());
    }
    let p2 = params_offset;
    let root_key = get32(raw, p2)?;
    let sub_key = get32(raw, p2 + 4)?;
    let value = get32(raw, p2 + 8)?;
    if (root_key != 0 && root_key != 0xFFFF_FFFF) || sub_key != 0 || value != 0 {
        writer.write("InstallDirRegKey");
        writer.space();
        writer.write(&decode_reg_root(root_key));
        if let Some(s) = header.read_string(sub_key)? {
            if !s.is_empty() {
                writer.space_quoted(&s);
            }
        }
        if let Some(s) = header.read_string(value)? {
            if !s.is_empty() {
                writer.space_quoted(&s);
            }
        }
        writer.newline();
    }
    let bg_color1 = get32(raw, p2 + 12)?;
    let bg_color2 = get32(raw, p2 + 16)?;
    let bg_textcolor = get32(raw, p2 + 20)?;
    if bg_color1 != 0xFFFF_FFFF || bg_color2 != 0xFFFF_FFFF || bg_textcolor != 0xFFFF_FFFF {
        writer.write("BGGradient");
        if bg_color1 != 0 || bg_color2 != 0xFF0000 || bg_textcolor != 0xFFFF_FFFF {
            writer.space();
            writer.add_color(bg_color1);
            writer.space();
            writer.add_color(bg_color2);
            if bg_textcolor != 0xFFFF_FFFF {
                writer.space();
                writer.add_color(bg_textcolor);
            }
        }
        writer.newline();
    }
    let lb_bg = get32(raw, p2 + 24)?;
    let lb_fg = get32(raw, p2 + 28)?;
    if (lb_bg != 0xFFFF_FFFF || lb_fg != 0xFFFF_FFFF) && (lb_bg != 0 || lb_fg != 0xFF00) {
        writer.write("InstallColors");
        writer.space();
        writer.add_color(lb_fg);
        writer.space();
        writer.add_color(lb_bg);
        writer.newline();
    }
    let license_bg = get32(raw, p2 + 36)?;
    let signed_license_bg = signed(license_bg);
    if license_bg != 0xFFFF_FFFF && signed_license_bg != -15 {
        writer.write("LicenseBkColor");
        if signed_license_bg == -5 {
            writer.write(" /windows");
        } else {
            writer.space();
            writer.add_color(license_bg);
        }
        writer.newline();
    }
    let langtable_size = get32(raw, p2 + 32)? as i128;
    let bh_langtbl = header.bh_langtbl();
    let rawlen = raw.len() as i128;
    if bh_langtbl.count > 0 && langtable_size != 0xFFFF_FFFF {
        let num_strings: i128 = if langtable_size >= 10 { (langtable_size - 10) / 4 } else { 0 };
        writer.newline();
        writer.separator();
        writer.comment(&format!("LANG TABLES: {}", bh_langtbl.count));
        writer.newline();
        writer.comment(&format!("LANG STRINGS: {}", num_strings));
        writer.newline();
        writer.newline();

        let mut license_lang_index: i128 = -1;
        if bh_pages.count > 0 {
            for page_i in 0..bh_pages.count as i128 {
                let page_base = bh_pages.offset as i128 + page_i * PAGE_SIZE as i128;
                if page_base + PAGE_SIZE as i128 > rawlen {
                    break;
                }
                let wnd_proc_id = get32(raw, page_base + 4)?;
                let param1 = get32(raw, page_base + 48)?;
                if wnd_proc_id != PAGE_LICENSE || param1 == 0 {
                    continue;
                }
                if signed(param1) < 0 {
                    license_lang_index = -(signed(param1) as i128 + 1);
                }
            }
        }
        let lbase = |i: i128| bh_langtbl.offset as i128 + langtable_size * i;
        if license_lang_index >= 0 {
            for i in 0..bh_langtbl.count as i128 {
                let lang_base = lbase(i);
                if lang_base + 10 + (license_lang_index + 1) * 4 > rawlen {
                    break;
                }
                let lang_id = u16_at(raw, lang_base)?;
                let val = get32(raw, lang_base + 10 + license_lang_index * 4)?;
                if val != 0 {
                    writer.write(&format!("LicenseLangString LSTR_{}", license_lang_index));
                    writer.write(&format!(" {}", lang_id));
                    if let Some(s) = header.read_string(val)? {
                        if !s.is_empty() {
                            writer.space_quoted(&nsis_escape(&s));
                        }
                    }
                    writer.newline();
                }
            }
            writer.newline();
        }
        let mut branding_text = 0u32;
        let mut name_val = 0u32;
        for i in 0..bh_langtbl.count as i128 {
            let lang_base = lbase(i);
            if lang_base + 10 + 12 > rawlen {
                break;
            }
            let lang_id = u16_at(raw, lang_base)?;
            let v0 = get32(raw, lang_base + 10)?;
            let v2 = get32(raw, lang_base + 18)?;
            if v0 != 0 && (lang_id == 1033 || branding_text == 0) {
                branding_text = v0;
            }
            if v2 != 0 && (lang_id == 1033 || name_val == 0) {
                name_val = v2;
            }
        }
        if name_val != 0 {
            writer.write("Name");
            if let Some(s) = header.read_string(name_val)? {
                if !s.is_empty() {
                    writer.space_quoted(&s);
                }
            }
            writer.newline();
        }
        if branding_text != 0 {
            writer.write("BrandingText");
            if let Some(s) = header.read_string(branding_text)? {
                if !s.is_empty() {
                    writer.space_quoted(&s);
                }
            }
            writer.newline();
        }
        for i in 0..bh_langtbl.count as i128 {
            let lang_base = lbase(i);
            if lang_base + 10 > rawlen {
                break;
            }
            let lang_id = u16_at(raw, lang_base)?;
            writer.newline();
            writer.comment(&format!("LANG: {}", lang_id));
            writer.newline();
            let mut j: i128 = 0;
            while j < num_strings {
                let str_off = lang_base + 10 + j * 4;
                if str_off + 4 > rawlen {
                    break;
                }
                let val = get32(raw, str_off)?;
                if val != 0 && j != license_lang_index {
                    writer.write(&format!("LangString LSTR_{} {}", j, lang_id));
                    if let Some(s) = header.read_string(val)? {
                        if !s.is_empty() {
                            writer.space_quoted(&nsis_escape(&s));
                        }
                    }
                    writer.newline();
                }
                j += 1;
            }
            writer.newline();
        }
    }
    let mut on_func_count = ON_FUNCS.len() as i128;
    if bh_pages.offset == 276 {
        on_func_count -= 1;
    }
    let p2_after = params_offset + 40 + on_func_count * 4;
    writer.newline();
    for i in 0..=(NSIS_MAX_INST_TYPES as i128) {
        let off = p2_after + i * 4;
        if off + 4 > rawlen {
            break;
        }
        let inst_type = get32(raw, off)?;
        if inst_type != 0 {
            writer.write("InstType");
            let mut s = String::new();
            if !is_installer {
                s.push_str("un.");
            }
            if let Some(resolved) = header.read_string(inst_type)? {
                s.push_str(&resolved);
            }
            writer.space_quoted(&s);
            writer.newline();
        }
    }
    let install_dir_off = p2_after + (NSIS_MAX_INST_TYPES as i128 + 1) * 4;
    if install_dir_off + 4 <= rawlen {
        let install_dir = get32(raw, install_dir_off)?;
        if install_dir != 0 {
            writer.write("InstallDir");
            if let Some(s) = header.read_string(install_dir)? {
                if !s.is_empty() {
                    writer.space_quoted(&nsis_escape(&s));
                }
            }
            writer.newline();
        }
    }
    if bh_pages.offset >= 288 {
        let post_off = install_dir_off + 4;
        for i in 0..4i128 {
            if i != 0 && bh_pages.offset < 300 {
                break;
            }
            if post_off + 4 > rawlen {
                break;
            }
            let param = get32(raw, post_off + 4 * i)?;
            if param == 0 || param == 0xFFFF_FFFF {
                continue;
            }
            writer.comment(&format!("{} =", POST_STRINGS[i as usize]));
            if let Some(s) = header.read_string(param)? {
                if !s.is_empty() {
                    writer.space_quoted(&nsis_escape(&s));
                }
            }
            writer.newline();
        }
    }
    writer.newline();
    Ok(())
}

fn u16_at(raw: &[u8], off: i128) -> Result<u16> {
    if off < 0 || off + 2 > raw.len() as i128 {
        return Err(Error::Value("unpack_from requires a buffer of at least 2 bytes".into()));
    }
    let off = off as usize;
    Ok(u16::from_le_bytes([raw[off], raw[off + 1]]))
}

const SW_HIDE: u32 = 0;
const SW_SHOWNORMAL: u32 = 1;
const SW_SHOWMINIMIZED: u32 = 2;
const SW_SHOWMINNOACTIVE: u32 = 7;
const SW_SHOWNA: u32 = 8;

const GENERIC_READ: u32 = 1 << 31;
const GENERIC_WRITE: u32 = 1 << 30;
const GENERIC_EXECUTE: u32 = 1 << 29;
const GENERIC_ALL: u32 = 1 << 28;

const CREATE_NEW: u32 = 1;
const CREATE_ALWAYS: u32 = 2;
const OPEN_EXISTING: u32 = 3;
const OPEN_ALWAYS: u32 = 4;
const TRUNCATE_EXISTING: u32 = 5;

const TRANSPARENT: i32 = 1;
const COLORS_TEXT: i32 = 1;
const COLORS_TEXT_SYS: i32 = 2;
const COLORS_BK: i32 = 4;
const COLORS_BK_SYS: i32 = 8;
const COLORS_BKB: i32 = 16;
const CTL_COLORS_SIZE: i128 = 24;

const K_EXEC_FLAGS_ERRORS: u32 = 2;
const K_INTOP_OPS: &[u8; 13] = b"+-*/|&^!|&%<>";

/// `_add_goto_var`.
pub fn add_goto_var(writer: &mut Writer, header: &NsHeader, param: u32) {
    writer.space();
    let s = signed(param);
    if s < 0 {
        writer.write(&header.string_code_variable(-(s + 1)));
    } else {
        writer.write(&format!("label_{}", param as i64 - 1));
    }
}

fn add_goto_var1(writer: &mut Writer, header: &NsHeader, param: u32) {
    if param == 0 {
        writer.write(" 0");
    } else {
        add_goto_var(writer, header, param);
    }
}

fn add_goto_vars2(writer: &mut Writer, header: &NsHeader, p0: u32, p1: u32) {
    add_goto_var1(writer, header, p0);
    if p1 != 0 {
        add_goto_var(writer, header, p1);
    }
}

fn add_param(writer: &mut Writer, header: &NsHeader, param: u32) -> Result<()> {
    writer.space();
    match header.read_string(param)? {
        Some(s) => writer.add_quoted(&nsis_escape(&s)),
        None => writer.add_uint(param),
    }
    Ok(())
}

fn add_param_var(writer: &mut Writer, header: &NsHeader, param: u32) {
    writer.space();
    writer.write(&header.string_code_variable(param as i64));
}

fn add_params(writer: &mut Writer, header: &NsHeader, params: &[u32], num: usize) -> Result<()> {
    for i in 0..num {
        add_param(writer, header, params[i])?;
    }
    Ok(())
}

fn add_optional_param(writer: &mut Writer, header: &NsHeader, param: u32) -> Result<()> {
    if param != 0 {
        add_param(writer, header, param)?;
    }
    Ok(())
}

fn add_optional_params(writer: &mut Writer, header: &NsHeader, params: &[u32], num: usize) -> Result<()> {
    let mut actual = num;
    while actual > 0 && params[actual - 1] == 0 {
        actual -= 1;
    }
    add_params(writer, header, params, actual)
}

/// `render_opcode`.
#[allow(clippy::too_many_arguments)]
pub fn render_opcode(
    writer: &mut Writer,
    header: &NsHeader,
    insn: &Insn,
    opcode: u8,
    labels: &[u32],
    raw: &[u8],
    overwrite_state: &mut u32,
    commented: bool,
) -> Result<()> {
    let params = &insn.args;
    let name = op::NAMES[opcode as usize];
    match opcode {
        op::NOP => {
            if params[0] == 0 {
                writer.write("Nop");
            } else {
                writer.write("Goto");
                add_goto_var(writer, header, params[0]);
            }
        }
        op::ABORT => {
            writer.write(name);
            add_optional_param(writer, header, params[0])?;
        }
        op::QUIT => writer.write(name),
        op::CALL => {
            writer.write("Call ");
            let s = signed(params[0]);
            if s < 0 {
                writer.write(&header.string_code_variable(-(s + 1)));
            } else if params[0] == 0 {
                writer.write("0");
            } else {
                let val = params[0] as usize - 1;
                if params[1] == 1 {
                    writer.write(&format!(":label_{}", val));
                } else {
                    writer.write(&func_name(labels, val)?);
                }
            }
        }
        op::DETAIL_PRINT | op::SLEEP => {
            writer.write(name);
            add_param(writer, header, params[0])?;
        }
        op::BRING_TO_FRONT => writer.write(name),
        op::SET_DETAILS_VIEW => {
            writer.write(name);
            if params[0] == SW_SHOWNA && params[1] == SW_HIDE {
                writer.write(" show");
            } else if params[1] == SW_SHOWNA && params[0] == SW_HIDE {
                writer.write(" hide");
            } else {
                for param in params.iter().take(2) {
                    writer.space();
                    writer.write(&decode_showwindow(*param));
                }
            }
        }
        op::SET_FILE_ATTRIBUTES => {
            writer.write(name);
            add_param(writer, header, params[0])?;
            writer.space();
            writer.write(&decode_file_attributes(params[1]));
        }
        op::CREATE_DIRECTORY => {
            writer.write(if params[1] != 0 { "SetOutPath" } else { "CreateDirectory" });
            add_param(writer, header, params[0])?;
            if params[2] != 0 {
                writer.small_space_comment();
                writer.write("CreateRestrictedDirectory");
            }
        }
        op::IF_FILE_EXISTS => {
            writer.write(name);
            add_param(writer, header, params[0])?;
            add_goto_vars2(writer, header, params[1], params[2]);
        }
        op::SET_FLAG => {
            let s_val = read_str_or_empty(header, params[1])?;
            if params[0] == K_EXEC_FLAGS_ERRORS && params[2] == 0 {
                writer.write(if s_val == "0" { "ClearErrors" } else { "SetErrors" });
            } else {
                writer.write("Set");
                writer.write(&decode_exec_flags(params[0]));
                if params[2] != 0 {
                    writer.write(" lastused");
                } else {
                    match decode_flag_value(params[0], &s_val) {
                        Some(decoded) => {
                            writer.space();
                            writer.write(decoded);
                        }
                        None => writer.space_quoted(&nsis_escape(&s_val)),
                    }
                }
            }
        }
        op::IF_FLAG => {
            writer.write("If");
            writer.write(&decode_exec_flags(params[2]));
            add_goto_vars2(writer, header, params[0], params[1]);
        }
        op::GET_FLAG => {
            writer.write("Get");
            writer.write(&decode_exec_flags(params[1]));
            add_param_var(writer, header, params[0]);
        }
        op::RENAME => {
            writer.write(name);
            if params[2] != 0 {
                writer.write(" /REBOOTOK");
            }
            add_params(writer, header, params, 2)?;
            if params[3] != 0 {
                writer.small_space_comment();
                add_param(writer, header, params[3])?;
            }
        }
        op::GET_FULL_PATH_NAME => {
            writer.write(name);
            if params[2] == 0 {
                writer.write(" /SHORT");
            }
            add_param_var(writer, header, params[1]);
            add_param(writer, header, params[0])?;
        }
        op::SEARCH_PATH | op::STR_LEN => {
            writer.write(name);
            add_param_var(writer, header, params[0]);
            add_param(writer, header, params[1])?;
        }
        op::GET_TEMP_FILE_NAME => {
            writer.write(name);
            add_param_var(writer, header, params[0]);
            if let Some(s) = header.read_string(params[1])? {
                if !s.is_empty() && s != "$TEMP" {
                    writer.space_quoted(&nsis_escape(&s));
                }
            }
        }
        op::EXTRACT_FILE => {
            let overwrite = params[0] & 7;
            if overwrite != *overwrite_state {
                writer.write("SetOverwrite ");
                writer.write(&decode_setoverwrite(overwrite));
                *overwrite_state = overwrite;
                writer.newline();
                writer.tab(commented);
            }
            writer.write("File");
            add_param(writer, header, params[1])?;
        }
        op::DELETE => {
            writer.write(name);
            if params[1] & DEL_REBOOT != 0 {
                writer.write(" /REBOOTOK");
            }
            add_param(writer, header, params[0])?;
        }
        op::MESSAGE_BOX => {
            writer.write(name);
            writer.space();
            writer.write(&decode_messagebox(params[0]));
            add_param(writer, header, params[1])?;
            let button_id = params[0] >> 21;
            if button_id != 0 {
                writer.write(" /SD");
                writer.write(&decode_button_id(button_id));
            }
            for i in [2usize, 4] {
                if params[i] != 0 {
                    writer.space();
                    writer.write(&decode_button_id(params[i]));
                    add_goto_var1(writer, header, params[i + 1]);
                }
            }
        }
        op::RMDIR => {
            writer.write(name);
            if params[1] & DEL_RECURSE != 0 {
                writer.write(" /r");
            }
            if params[1] & DEL_REBOOT != 0 {
                writer.write(" /REBOOTOK");
            }
            add_param(writer, header, params[0])?;
        }
        op::ASSIGN_VAR => {
            writer.write("StrCpy");
            add_param_var(writer, header, params[0]);
            add_param(writer, header, params[1])?;
            add_optional_params(writer, header, &params[2..4], 2)?;
        }
        op::STR_CMP => {
            writer.write(if params[4] != 0 { "StrCmpS" } else { "StrCmp" });
            add_params(writer, header, params, 2)?;
            add_goto_vars2(writer, header, params[2], params[3]);
        }
        op::READ_ENV_STR => {
            writer.write(if params[2] != 0 { "ReadEnvStr" } else { "ExpandEnvStrings" });
            add_param_var(writer, header, params[0]);
            add_param(writer, header, params[1])?;
        }
        op::INT_CMP => {
            writer.write(if params[5] != 0 { "IntCmpU" } else { "IntCmp" });
            add_params(writer, header, params, 2)?;
            add_goto_var1(writer, header, params[2]);
            if params[3] != 0 || params[4] != 0 {
                add_goto_vars2(writer, header, params[3], params[4]);
            }
        }
        op::INT_OP => {
            writer.write(name);
            add_param_var(writer, header, params[0]);
            let op_index = params[3];
            let c = if op_index < 13 { (K_INTOP_OPS[op_index as usize] as char).to_string() } else { "?".into() };
            let c2 = if op_index < 8 || op_index == 10 { String::new() } else { c.clone() };
            let num_ops = if op_index == 7 { 1 } else { 2 };
            add_param(writer, header, params[1])?;
            writer.space();
            writer.write(&c);
            if num_ops != 1 {
                if !c2.is_empty() {
                    writer.write(&c2);
                }
                add_param(writer, header, params[2])?;
            }
        }
        op::INT_FMT => {
            writer.write(name);
            add_param_var(writer, header, params[0]);
            add_params(writer, header, &params[1..3], 2)?;
        }
        op::PUSH_POP => {
            if params[2] != 0 {
                writer.write("Exch");
                if params[2] != 1 {
                    writer.write(&format!(" {}", params[2]));
                }
            } else if params[1] != 0 {
                writer.write("Pop");
                add_param_var(writer, header, params[0]);
            } else {
                writer.write("Push");
                add_param(writer, header, params[0])?;
            }
        }
        op::FIND_WINDOW => {
            writer.write(name);
            add_param_var(writer, header, params[0]);
            add_param(writer, header, params[1])?;
            add_optional_params(writer, header, &params[2..5], 3)?;
        }
        op::SEND_MESSAGE => {
            writer.write(name);
            add_param(writer, header, params[1])?;
            add_param(writer, header, params[2])?;
            let spec = params[5];
            for i in 0..2 {
                let prefix = if spec & (1 << i) != 0 { "STR:" } else { "" };
                let s = read_str_or_empty(header, params[3 + i])?;
                writer.space_quoted(&format!("{}{}", prefix, nsis_escape(&s)));
            }
            if signed(params[0]) >= 0 {
                add_param_var(writer, header, params[0]);
            }
            let timeout = spec >> 2;
            if timeout != 0 {
                writer.write(&format!(" /TIMEOUT={}", timeout));
            }
        }
        op::IS_WINDOW => {
            writer.write(name);
            add_param(writer, header, params[0])?;
            add_goto_vars2(writer, header, params[1], params[2]);
        }
        op::GET_DLG_ITEM => {
            writer.write(name);
            add_param_var(writer, header, params[0]);
            add_params(writer, header, &params[1..3], 2)?;
        }
        op::SET_CTL_COLORS => {
            writer.write(name);
            add_param(writer, header, params[0])?;
            let offset = params[1] as i128;
            let bh_cc = header.bh_ctlcolors();
            let raw_size = header.raw_size as i128;
            let cc_offset = bh_cc.offset as i128;
            if raw_size < cc_offset || raw_size - cc_offset < offset || raw_size - cc_offset - offset < CTL_COLORS_SIZE {
                writer.write(" ; bad offset");
            } else {
                let p2 = cc_offset + offset;
                let cc_text = get32(raw, p2)?;
                let cc_bkc = get32(raw, p2 + 4)?;
                let cc_bkmode = get32(raw, p2 + 16)? as i32;
                let cc_flags = get32(raw, p2 + 20)? as i32;
                if cc_flags & COLORS_BK_SYS != 0 || cc_flags & COLORS_TEXT_SYS != 0 {
                    writer.write(" /BRANDING");
                }
                let mut bk = "";
                let mut bkc_print = false;
                if cc_bkmode == TRANSPARENT {
                    bk = " transparent";
                } else if cc_flags & COLORS_BKB != 0 && cc_flags & COLORS_BK_SYS == 0 && cc_flags & COLORS_BK != 0 {
                    bkc_print = true;
                }
                if cc_flags & COLORS_TEXT != 0 || !bk.is_empty() || bkc_print {
                    writer.space();
                    if cc_flags & COLORS_TEXT_SYS != 0 || cc_flags & COLORS_TEXT == 0 {
                        writer.add_quotes();
                    } else {
                        writer.add_color(cc_text);
                    }
                }
                writer.write(bk);
                if bkc_print {
                    writer.space();
                    writer.add_color(cc_bkc);
                }
            }
        }
        op::SET_BRANDING_IMAGE => {
            writer.write(name);
            writer.write(&format!(" /IMGID={}", params[1]));
            if params[2] == 1 {
                writer.write(" /RESIZETOFIT");
            }
            add_param(writer, header, params[0])?;
        }
        op::CREATE_FONT => {
            writer.write(name);
            add_param_var(writer, header, params[0]);
            add_param(writer, header, params[1])?;
            add_optional_params(writer, header, &params[2..4], 2)?;
            if params[4] & 1 != 0 {
                writer.write(" /ITALIC");
            }
            if params[4] & 2 != 0 {
                writer.write(" /UNDERLINE");
            }
            if params[4] & 4 != 0 {
                writer.write(" /STRIKE");
            }
        }
        op::SHOW_WINDOW => {
            writer.write(if params[3] != 0 { "EnableWindow" } else { "ShowWindow" });
            add_param(writer, header, params[0])?;
            add_param(writer, header, params[1])?;
        }
        op::EXEC_SHELL => {
            writer.write(name);
            add_params(writer, header, params, 2)?;
            if params[2] != 0 || params[3] != SW_SHOWNORMAL {
                add_param(writer, header, params[2])?;
                if params[3] != SW_SHOWNORMAL {
                    writer.space();
                    writer.write(&decode_showwindow(params[3]));
                }
            }
            if params[5] != 0 {
                writer.write("    ;");
                add_param(writer, header, params[5])?;
            }
        }
        op::EXEC => {
            writer.write(if params[2] != 0 { "ExecWait" } else { "Exec" });
            add_param(writer, header, params[0])?;
            if params[2] != 0 && signed(params[1]) >= 0 {
                add_param_var(writer, header, params[1]);
            }
        }
        op::GET_FILE_TIME | op::GET_DLL_VERSION => {
            writer.write(name);
            add_param(writer, header, params[2])?;
            add_param_var(writer, header, params[0]);
            add_param_var(writer, header, params[1]);
        }
        op::REGISTER_DLL => {
            let func_str = read_str_or_empty(header, params[1])?;
            let mut print_func = true;
            if params[2] == 0 {
                writer.write("CallInstDLL");
                add_param(writer, header, params[0])?;
                if params[3] == 1 {
                    writer.write(" /NOUNLOAD");
                }
            } else {
                if func_str == "DllUnregisterServer" {
                    writer.write("UnRegDLL");
                    print_func = false;
                } else {
                    writer.write("RegDLL");
                    if func_str == "DllRegisterServer" {
                        print_func = false;
                    }
                }
                add_param(writer, header, params[0])?;
            }
            if print_func {
                writer.space_quoted(&nsis_escape(&func_str));
            }
        }
        op::CREATE_SHORTCUT => {
            writer.write(name);
            let mut num_params = 6usize;
            while num_params > 2 && params[num_params - 1] == 0 {
                num_params -= 1;
            }
            let spec = params[4];
            if spec & 0x8000 != 0 {
                writer.write(" /NoWorkingDir");
            }
            add_params(writer, header, params, num_params.min(4))?;
            if num_params > 4 {
                let icon = spec & 0xFF;
                writer.space();
                if icon != 0 {
                    writer.add_uint(icon);
                } else {
                    writer.add_quotes();
                }
                let mut sw = (spec >> 8) & 0x7F;
                if !((spec >> 8) == 0 && num_params < 6) {
                    if sw == SW_SHOWMINNOACTIVE {
                        sw = SW_SHOWMINIMIZED;
                    }
                    writer.space();
                    if sw == 0 {
                        writer.add_quotes();
                    } else {
                        writer.write(&decode_showwindow(sw));
                    }
                    let hotkey = decode_shortcut_hotkey(spec);
                    if !hotkey.is_empty() {
                        writer.space();
                        writer.write(&hotkey);
                    } else if num_params >= 6 {
                        writer.space();
                        writer.add_quotes();
                    }
                    add_optional_param(writer, header, params[5])?;
                }
            }
        }
        op::COPY_FILES => {
            writer.write(name);
            if params[2] & 0x04 != 0 {
                writer.write(" /SILENT");
            }
            if params[2] & 0x80 != 0 {
                writer.write(" /FILESONLY");
            }
            add_params(writer, header, params, 2)?;
            if params[3] != 0 {
                writer.write("    ;");
                add_param(writer, header, params[3])?;
            }
        }
        op::REBOOT => {
            writer.write(name);
            if params[0] != 0xBADF00D {
                writer.write(" ; Corrupted ???");
            }
        }
        op::WRITE_INI => {
            let mut num_always = 0usize;
            if params[0] == 0 {
                writer.write("FlushINI");
            } else if params[4] != 0 {
                writer.write("WriteINIStr");
                num_always = 3;
            } else {
                writer.write("DeleteINI");
                writer.write(if params[1] == 0 { "Sec" } else { "Str" });
                num_always = 1;
            }
            add_param(writer, header, params[3])?;
            add_params(writer, header, params, num_always)?;
            add_optional_params(writer, header, &params[num_always..3], 3 - num_always)?;
        }
        op::READ_INI_STR => {
            writer.write(name);
            add_param_var(writer, header, params[0]);
            add_param(writer, header, params[3])?;
            add_params(writer, header, &params[1..3], 2)?;
        }
        op::DELETE_REG => {
            writer.write(name);
            if params[4] == 0 {
                writer.write("Value");
            } else {
                writer.write("Key");
                if params[4] & 2 != 0 {
                    writer.write(" /ifempty");
                }
            }
            writer.space();
            writer.write(&decode_reg_root(params[1]));
            add_param(writer, header, params[2])?;
            add_optional_param(writer, header, params[3])?;
        }
        op::WRITE_REG => {
            writer.write(name);
            let mut type_name = match params[4] {
                1 => Some("Str"),
                2 => Some("ExpandStr"),
                3 => Some("Bin"),
                4 => Some("DWORD"),
                _ => None,
            };
            if params[4] == 1 && params[5] == 2 {
                type_name = Some("ExpandStr");
            }
            match type_name {
                Some(t) => writer.write(t),
                None => writer.write(&format!("?{}", params[4])),
            }
            writer.space();
            writer.write(&decode_reg_root(params[0]));
            add_params(writer, header, &params[1..3], 2)?;
            if params[4] != 3 {
                add_param(writer, header, params[3])?;
            } else {
                writer.write(&format!(" data[{} ... ]", params[3]));
            }
        }
        op::READ_REG => {
            writer.write(name);
            writer.write(if params[4] == 1 { "DWORD" } else { "Str" });
            add_param_var(writer, header, params[0]);
            writer.space();
            writer.write(&decode_reg_root(params[1]));
            add_params(writer, header, &params[2..4], 2)?;
        }
        op::ENUM_REG => {
            writer.write(name);
            writer.write(if params[4] != 0 { "Key" } else { "Value" });
            add_param_var(writer, header, params[0]);
            writer.space();
            writer.write(&decode_reg_root(params[1]));
            add_params(writer, header, &params[2..4], 2)?;
        }
        op::FILE_CLOSE | op::FIND_CLOSE => {
            writer.write(name);
            add_param_var(writer, header, params[0]);
        }
        op::FILE_OPEN => {
            writer.write(name);
            add_param_var(writer, header, params[0]);
            add_param(writer, header, params[3])?;
            let acc = params[1];
            let creat = params[2];
            if acc != 0 || creat != 0 {
                let cc = if acc == GENERIC_READ && creat == OPEN_EXISTING {
                    "r"
                } else if creat == CREATE_ALWAYS && acc == GENERIC_WRITE {
                    "w"
                } else if creat == OPEN_ALWAYS && acc == (GENERIC_WRITE | GENERIC_READ) {
                    "a"
                } else {
                    ""
                };
                if !cc.is_empty() {
                    writer.write(&format!(" {}", cc));
                } else {
                    if acc & GENERIC_READ != 0 {
                        writer.write(" GENERIC_READ");
                    }
                    if acc & GENERIC_WRITE != 0 {
                        writer.write(" GENERIC_WRITE");
                    }
                    if acc & GENERIC_EXECUTE != 0 {
                        writer.write(" GENERIC_EXECUTE");
                    }
                    if acc & GENERIC_ALL != 0 {
                        writer.write(" GENERIC_ALL");
                    }
                    let creat_name = match creat {
                        CREATE_NEW => "CREATE_NEW".to_string(),
                        CREATE_ALWAYS => "CREATE_ALWAYS".to_string(),
                        OPEN_EXISTING => "OPEN_EXISTING".to_string(),
                        OPEN_ALWAYS => "OPEN_ALWAYS".to_string(),
                        TRUNCATE_EXISTING => "TRUNCATE_EXISTING".to_string(),
                        other => other.to_string(),
                    };
                    writer.space();
                    writer.write(&creat_name);
                }
            }
        }
        op::FILE_WRITE | op::FILE_WRITE_W => {
            writer.write("FileWrite");
            if opcode == op::FILE_WRITE_W {
                writer.write(if params[2] == 0 { "UTF16LE" } else { "Word" });
            } else if params[2] != 0 {
                writer.write("Byte");
            }
            add_param_var(writer, header, params[0]);
            add_param(writer, header, params[1])?;
        }
        op::FILE_READ | op::FILE_READ_W => {
            writer.write("FileRead");
            if opcode == op::FILE_READ_W {
                writer.write(if params[3] == 0 { "UTF16LE" } else { "Word" });
            } else if params[3] != 0 {
                writer.write("Byte");
            }
            add_param_var(writer, header, params[0]);
            add_param_var(writer, header, params[1]);
            add_optional_param(writer, header, params[2])?;
        }
        op::FILE_SEEK => {
            writer.write(name);
            add_param_var(writer, header, params[0]);
            add_param(writer, header, params[2])?;
            if params[3] == 1 {
                writer.write(" CUR");
            }
            if params[3] == 2 {
                writer.write(" END");
            }
            if signed(params[1]) >= 0 {
                if params[3] == 0 {
                    writer.write(" SET");
                }
                add_param_var(writer, header, params[1]);
            }
        }
        op::FIND_NEXT => {
            writer.write(name);
            add_param_var(writer, header, params[1]);
            add_param_var(writer, header, params[0]);
        }
        op::FIND_FIRST => {
            writer.write(name);
            add_param_var(writer, header, params[1]);
            add_param_var(writer, header, params[0]);
            add_param(writer, header, params[2])?;
        }
        op::WRITE_UNINSTALLER => {
            writer.write(name);
            add_param(writer, header, params[0])?;
            if params[3] != 0 {
                writer.small_space_comment();
                add_param(writer, header, params[3])?;
            }
        }
        op::SECTION_SET => {
            writer.write("Section");
            let p2 = signed(params[2]);
            if p2 >= 0 {
                writer.write("Get");
                writer.write(&decode_sect_op(params[2] as i64));
                add_param(writer, header, params[0])?;
                add_param_var(writer, header, params[1]);
            } else {
                writer.write("Set");
                let t = -p2 - 1;
                writer.write(&decode_sect_op(t));
                add_param(writer, header, params[0])?;
                add_param(writer, header, if t == 0 { params[4] } else { params[1] })?;
            }
        }
        op::INST_TYPE_SET => {
            if params[3] == 0 {
                if params[2] == 0 {
                    writer.write("InstTypeGetText");
                    add_param(writer, header, params[0])?;
                    add_param_var(writer, header, params[1]);
                } else {
                    writer.write("InstTypeSetText");
                    add_params(writer, header, params, 2)?;
                }
            } else if params[2] == 0 {
                writer.write("GetCurInstType");
                add_param_var(writer, header, params[1]);
            } else {
                writer.write("SetCurInstType");
                add_param(writer, header, params[0])?;
            }
        }
        op::LOCK_WINDOW => {
            writer.write(name);
            writer.write(if params[0] == 0 { " on" } else { " off" });
        }
        op::LOG => {
            if params[0] != 0 {
                writer.write("LogSet ");
                writer.write(if params[1] == 0 { "off" } else { "on" });
            } else {
                writer.write("LogText");
                add_param(writer, header, params[1])?;
            }
        }
        op::FIND_PROC | op::GET_FONT_VERSION | op::GET_FONT_NAME => {
            writer.write(name);
            add_param_var(writer, header, params[0]);
            add_param(writer, header, params[1])?;
        }
        op::GET_OS_INFO => writer.write(name),
        op::RESERVED_OPCODE => writer.write("GetFunctionAddress"),
        _ => writer.write(&format!("Command{}", opcode)),
    }
    let _ = raw;
    Ok(())
}

/// `is_func`.
pub fn is_func(flag: u32) -> bool {
    flag & (CMD_REF_CALL | CMD_REF_PRE | CMD_REF_SHOW | CMD_REF_LEAVE | CMD_REF_ON_FUNC) != 0
}

fn is_page_func(flag: u32) -> bool {
    flag & (CMD_REF_PRE | CMD_REF_SHOW | CMD_REF_LEAVE) != 0
}

fn is_probably_end_of_func(flag: u32) -> bool {
    flag != 0 && flag != CMD_REF_GOTO
}

/// The goto parameters of the branching opcodes: `_GOTO_MASKS`.
pub fn goto_mask(opcode: u8) -> Option<u32> {
    match opcode {
        op::NOP => Some(1),
        op::IF_FILE_EXISTS => Some(3 << 1),
        op::IF_FLAG => Some(3),
        op::MESSAGE_BOX => Some(5 << 3),
        op::STR_CMP => Some(3 << 2),
        op::INT_CMP => Some(7 << 2),
        op::IS_WINDOW => Some(3 << 1),
        _ => None,
    }
}

struct LabelInfo {
    labels: Vec<u32>,
    init_plugins_dir_start: i64,
    init_plugins_dir_end: i64,
}

fn build_labels(header: &NsHeader, sections: &[Section]) -> LabelInfo {
    let num_instructions = header.instructions.len();
    let mut labels = vec![0u32; num_instructions];
    let raw = &header.raw_data;
    let bho_size = if header.is64bit { 12 } else { 8 };
    let mut params_offset = 4 + bho_size * 8;
    if header.bh_pages().offset == 276 {
        params_offset -= bho_size;
    }
    let on_func_offset = params_offset + 40;
    let mut num_on_func = ON_FUNCS.len();
    if header.bh_pages().offset == 276 {
        num_on_func -= 1;
    }
    for i in 0..num_on_func {
        let off = on_func_offset + 4 * i;
        if off + 4 <= raw.len() {
            let func = u32_at(raw, off) as usize;
            if func < num_instructions {
                labels[func] = (labels[func] & !CMD_REF_ON_FUNC_MASK) | (CMD_REF_ON_FUNC | ((i as u32) << CMD_REF_ON_FUNC_NUM_SHIFTS));
            }
        }
    }
    for section in sections {
        if (section.start_cmd_index as usize) < num_instructions {
            labels[section.start_cmd_index as usize] |= CMD_REF_SECTION;
        }
    }
    for insn in &header.instructions {
        let opcode = header.opcode(insn);
        let args = &insn.args;
        if opcode == op::CALL {
            let param0 = args[0] as usize;
            if args[1] == 1 {
                if 0 < param0 && param0 <= num_instructions {
                    labels[param0 - 1] |= CMD_REF_GOTO;
                }
            } else if param0 > 0 && param0 <= num_instructions {
                labels[param0 - 1] |= CMD_REF_CALL;
            }
            continue;
        }
        let Some(mut mask) = goto_mask(opcode) else { continue };
        for i in 0..6 {
            if mask == 0 {
                break;
            }
            if mask & 1 != 0 {
                let param = args[i];
                if signed(param) > 0 && (param as usize) <= num_instructions {
                    labels[param as usize - 1] |= CMD_REF_GOTO;
                }
            }
            mask >>= 1;
        }
    }
    let mut init_start: i64 = -1;
    let mut init_end: i64 = -1;
    let ipd_len = INITPLUGINDIR_OPCODES.len();
    for k in 0..num_instructions {
        if !is_func(labels[k]) {
            continue;
        }
        if num_instructions - k < ipd_len {
            continue;
        }
        let matched = (0..ipd_len).all(|j| header.opcode(&header.instructions[k + j]) == INITPLUGINDIR_OPCODES[j]);
        if matched {
            init_start = k as i64;
            init_end = (k + ipd_len) as i64;
            labels[k] |= CMD_REF_INIT_PLUGIN_DIR;
            break;
        }
    }
    LabelInfo { labels, init_plugins_dir_start: init_start, init_plugins_dir_end: init_end }
}

fn emit_commands(writer: &mut Writer, header: &NsHeader, info: &LabelInfo, sections: &[Section], is_installer: bool) -> Result<()> {
    let labels = &info.labels;
    let num_instructions = header.instructions.len();
    let num_sections = sections.len();
    let mut overwrite_state = 0u32;
    let mut cur_section_index = 0usize;
    let mut section_is_open = false;
    let mut on_func_is_open = false;
    let end_comment_index = 0usize;
    let raw = &header.raw_data;

    let mut func_ranges: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
    let mut k = 0usize;
    while k < num_instructions {
        if !is_func(labels[k]) {
            k += 1;
            continue;
        }
        let func_start = k;
        k += 1;
        let mut broke = false;
        while k < num_instructions {
            let opcode = header.opcode(&header.instructions[k]);
            if opcode == op::RET && (k + 1 >= num_instructions || is_probably_end_of_func(labels[k + 1])) {
                func_ranges.insert(func_start, k + 1);
                k += 1;
                broke = true;
                break;
            }
            k += 1;
        }
        if !broke {
            func_ranges.insert(func_start, k);
        }
    }

    writer.separator();
    let mut kkk = 0usize;
    while kkk < num_instructions {
        let insn = &header.instructions[kkk];
        let opcode = header.opcode(insn);
        let mut is_section_group = false;
        while cur_section_index < num_sections {
            let sect = &sections[cur_section_index];
            if section_is_open {
                if sect.start_cmd_index as i64 + sect.num_commands as i64 + 1 != kkk as i64 {
                    break;
                }
                format_section_end(writer);
                section_is_open = false;
                cur_section_index += 1;
                continue;
            }
            if sect.start_cmd_index as usize != kkk {
                break;
            }
            if format_section_begin(writer, sect, cur_section_index, header, is_installer)? {
                is_section_group = true;
                cur_section_index += 1;
            } else {
                section_is_open = true;
            }
        }
        let flg = labels[kkk];
        if flg != 0 && flg != CMD_REF_SECTION {
            if is_func(flg) {
                if kkk as i64 == info.init_plugins_dir_start {
                    writer.comment_open();
                }
                on_func_is_open = true;
                writer.write("Function ");
                writer.write(&func_name(labels, kkk)?);
                if is_page_func(flg) {
                    writer.big_space_comment();
                    writer.write("Page ");
                    writer.add_uint((flg & CMD_REF_PAGE_MASK) >> CMD_REF_PAGE_NUM_SHIFTS);
                    if flg & CMD_REF_LEAVE != 0 {
                        writer.write(", Leave");
                    }
                    if flg & CMD_REF_PRE != 0 {
                        writer.write(", Pre");
                    }
                    if flg & CMD_REF_SHOW != 0 {
                        writer.write(", Show");
                    }
                }
                writer.newline();
                if let Some(&func_end) = func_ranges.get(&kkk) {
                    let body_end = func_end - 1;
                    let root = controlflow::linearize(header, labels, kkk, body_end);
                    let reduced = controlflow::reduce_loops(root, header);
                    let reduced = controlflow::reduce_if_else(reduced, header);
                    let reduced = controlflow::eliminate_dead_code(&reduced);
                    controlflow::render_node(&reduced, writer, header, labels, raw, &mut overwrite_state, end_comment_index)?;
                    if labels[body_end] & CMD_REF_GOTO != 0 {
                        writer.write(&format!("label_{}:", body_end));
                        writer.newline();
                    }
                    writer.add_string_lf("FunctionEnd");
                    if func_end as i64 == info.init_plugins_dir_end {
                        writer.comment_close();
                    }
                    writer.newline();
                    on_func_is_open = false;
                    kkk = func_end;
                    continue;
                }
            }
            if flg & CMD_REF_GOTO != 0 {
                writer.write(&format!("label_{}:", kkk));
                writer.newline();
            }
        }
        let commented = kkk < end_comment_index;
        if opcode == op::INVALID_OPCODE {
            writer.tab(commented);
            writer.write(&format!("Command{}", insn.opcode));
            writer.newline();
        } else if opcode == op::RET {
            if on_func_is_open && (kkk == num_instructions - 1 || is_probably_end_of_func(labels[kkk + 1])) {
                writer.add_string_lf("FunctionEnd");
                if kkk as i64 + 1 == info.init_plugins_dir_end {
                    writer.comment_close();
                }
                writer.newline();
                on_func_is_open = false;
                kkk += 1;
                continue;
            }
            if is_section_group {
                kkk += 1;
                continue;
            }
            if section_is_open {
                let sect = &sections[cur_section_index];
                if sect.start_cmd_index as i64 + sect.num_commands as i64 == kkk as i64 {
                    format_section_end(writer);
                    section_is_open = false;
                    cur_section_index += 1;
                    kkk += 1;
                    continue;
                }
            }
            writer.tab_string("Return");
            writer.newline();
        } else {
            writer.tab(commented);
            render_opcode(writer, header, insn, opcode, labels, raw, &mut overwrite_state, commented)?;
            writer.newline();
        }
        kkk += 1;
    }
    if section_is_open && cur_section_index < num_sections {
        let sect = &sections[cur_section_index];
        if sect.start_cmd_index as i64 + sect.num_commands as i64 + 1 == num_instructions as i64 {
            format_section_end(writer);
            cur_section_index += 1;
        }
    }
    while cur_section_index < num_sections {
        let sect = &sections[cur_section_index];
        if section_is_open {
            if sect.start_cmd_index as i64 + sect.num_commands as i64 != num_instructions as i64 {
                break;
            }
            format_section_end(writer);
            section_is_open = false;
            cur_section_index += 1;
            continue;
        }
        if sect.start_cmd_index as usize != num_instructions {
            break;
        }
        format_section_begin(writer, sect, cur_section_index, header, is_installer)?;
        cur_section_index += 1;
    }
    Ok(())
}

/// `NSDecompiler(header, archive).decompile()`.
pub fn decompile(header: &NsHeader, archive: Option<&NsArchive>) -> Result<String> {
    let is_installer = match archive {
        Some(archive) => archive.flags & 1 == 0,
        None => true,
    };
    let mut writer = Writer::new();
    let sections = &header.sections;
    let mut info = build_labels(header, sections);
    emit_header_info(&mut writer, header, archive, is_installer)?;
    emit_pages(&mut writer, header, &mut info.labels, is_installer)?;
    emit_commands(&mut writer, header, &info, sections, is_installer)?;
    Ok(writer.getvalue())
}
