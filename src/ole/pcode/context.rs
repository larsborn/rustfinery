//! `DisassemblyContext`: the state for the disassembly of one VBA module, and the decoding of
//! the operands of the instructions.

use std::collections::{HashMap, HashSet};

use super::repr::rstrip;
use super::tables::{Operand, DIM_TYPES, INTERNAL_NAMES, OPCODES};
use super::{decode, encode, ArgInfo, FuncInfo, OpcodeArg, TypeRef, VarInfo};

/// A Python exception that aborts the disassembly of a module (`struct.error`, `IndexError`,
/// `OverflowError`, ...). The message is only logged.
#[derive(Debug, Clone)]
pub struct Fault(pub String);

pub type R<T> = std::result::Result<T, Fault>;

pub(crate) fn fault<T>(what: &str) -> R<T> {
    Err(Fault(what.to_string()))
}

/// Reads of `struct.unpack_from` and indexing of a buffer.
pub(crate) fn word(buf: &[u8], offset: usize, be: bool) -> R<u16> {
    match offset.checked_add(2).and_then(|end| buf.get(offset..end)) {
        Some(b) => Ok(if be { u16::from_be_bytes([b[0], b[1]]) } else { u16::from_le_bytes([b[0], b[1]]) }),
        None => fault("unpack_from requires a buffer of at least 2 bytes"),
    }
}

pub(crate) fn dword(buf: &[u8], offset: usize, be: bool) -> R<u32> {
    match offset.checked_add(4).and_then(|end| buf.get(offset..end)) {
        Some(b) => {
            let a = [b[0], b[1], b[2], b[3]];
            Ok(if be { u32::from_be_bytes(a) } else { u32::from_le_bytes(a) })
        }
        None => fault("unpack_from requires a buffer of at least 4 bytes"),
    }
}

pub(crate) fn byte(buf: &[u8], offset: usize) -> R<u8> {
    buf.get(offset).copied().ok_or_else(|| Fault("index out of range".into()))
}

/// Python's slice `buf[start:end]`.
pub(crate) fn slice(buf: &[u8], start: usize, end: usize) -> &[u8] {
    let end = end.min(buf.len());
    if start >= end {
        return &[];
    }
    &buf[start..end]
}

pub(crate) fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > hay.len() {
        return None;
    }
    if needle.is_empty() {
        return Some(from);
    }
    hay[from..].windows(needle.len()).position(|w| w == needle).map(|p| p + from)
}

const VAR_TYPES_LONG: &[&str] = &["Var", "?", "Int", "Lng", "Sng", "Dbl", "Cur", "Date", "Str", "Obj", "Err", "Bool", "Var"];
const SPECIALS: &[&str] = &["False", "True", "Null", "Empty"];
const OPTIONS: &[&str] = &["Base 0", "Base 1", "Compare Text", "Compare Binary", "Explicit", "Private Module"];
const SUFFIX_TYPES: &[&str] = &["Integer", "Long", "Single", "Double", "Currency", "String"];
const SUFFIX_TYPE_IDS: &[u32] = &[2, 3, 4, 5, 6, 8];
const VALID_INTERNAL_TYPE_NAMES: &[&str] = &["Boolean", "Name"];

fn is_suffix_id(id: u32) -> bool {
    SUFFIX_TYPE_IDS.contains(&id)
}

fn is_suffix_type(name: &str) -> bool {
    SUFFIX_TYPES.contains(&name)
}

/// Translates the opcode of an older VBA version into VBA7 numbering.
pub fn translate_opcode(opcode: u32, vba_ver: u32, is_64bit: bool) -> u32 {
    if vba_ver == 3 {
        match opcode {
            0..=67 => opcode,
            68..=70 => opcode + 2,
            71..=111 => opcode + 4,
            112..=150 => opcode + 8,
            151..=164 => opcode + 9,
            165..=166 => opcode + 10,
            167..=169 => opcode + 11,
            170..=238 => opcode + 12,
            _ => opcode + 24,
        }
    } else if vba_ver == 5 {
        match opcode {
            0..=68 => opcode,
            69..=71 => opcode + 1,
            72..=112 => opcode + 3,
            113..=151 => opcode + 7,
            152..=165 => opcode + 8,
            166..=167 => opcode + 9,
            168..=170 => opcode + 10,
            _ => opcode + 11,
        }
    } else if !is_64bit {
        match opcode {
            0..=173 => opcode,
            174..=175 => opcode + 1,
            176..=178 => opcode + 2,
            _ => opcode + 3,
        }
    } else {
        opcode
    }
}

/// `_get_id`: the name of an identifier code.
pub fn get_id(id_code: u32, identifiers: &[String], vba_ver: u32, is_64bit: bool) -> String {
    let orig = id_code;
    let mut id = (id_code >> 1) as i64;
    let found: Option<String> = if id >= 0x100 {
        id -= 0x100;
        if vba_ver >= 7 {
            id -= 4;
            if is_64bit {
                id -= 3;
            }
        }
        // Python list indexing: a negative index counts from the end (bugs/office-pcode.md #7).
        let n = identifiers.len() as i64;
        let k = if id < 0 { id + n } else { id };
        if k >= 0 && k < n {
            Some(identifiers[k as usize].clone())
        } else {
            None
        }
    } else {
        if vba_ver >= 7 {
            if id == 0xE9 {
                return "PtrSafe".into();
            }
            if id > 0xE9 {
                id -= 1;
            }
        }
        if vba_ver >= 6 && id >= 0xC3 {
            id -= 1;
        }
        INTERNAL_NAMES.get(id as usize).map(|s| s.to_string())
    };
    found.unwrap_or_else(|| format!("id_{:04X}", orig))
}

/// `_get_type_name`
pub fn get_type_name(type_id: u32) -> String {
    let flags = type_id & 0xE0;
    let id = type_id & !0xE0;
    let mut name = DIM_TYPES.get(id as usize).copied().unwrap_or("").to_string();
    if flags & 0x80 != 0 {
        if name == "LongLong" {
            name = "Long".into();
        }
        name.push_str("Ptr");
    }
    name
}

fn disasm_type(ind: &[u8], dword: usize) -> R<String> {
    let id = byte(ind, dword + 6)? as u32;
    let name = get_type_name(id);
    Ok(if name.is_empty() { format!("type_{:08X}", dword) } else { name })
}

fn dim_type_nonempty(id: u32) -> bool {
    (id as usize) < DIM_TYPES.len() && !DIM_TYPES[id as usize].is_empty()
}

pub struct DisassemblyContext<'a> {
    pub indirect_table: &'a [u8],
    pub object_table: &'a [u8],
    pub declaration_table: &'a [u8],
    pub identifiers: &'a [String],
    pub be: bool,
    pub vba_ver: u32,
    pub is_64bit: bool,
    pub codec: &'a str,
    pub version: u32,
    pub module_data: Option<&'a [u8]>,
    pub external_types: HashMap<usize, String>,
    has_pa_bit: bool,
}

impl<'a> DisassemblyContext<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        indirect_table: &'a [u8],
        object_table: &'a [u8],
        declaration_table: &'a [u8],
        identifiers: &'a [String],
        be: bool,
        vba_ver: u32,
        is_64bit: bool,
        codec: &'a str,
        version: u32,
        module_data: Option<&'a [u8]>,
        external_types: HashMap<usize, String>,
    ) -> Self {
        DisassemblyContext {
            indirect_table,
            object_table,
            declaration_table,
            identifiers,
            be,
            vba_ver,
            is_64bit,
            codec,
            version,
            module_data,
            external_types,
            has_pa_bit: false,
        }
    }

    fn id(&self, code: u32) -> String {
        get_id(code, self.identifiers, self.vba_ver, self.is_64bit)
    }

    fn name_at(&self, buf: &[u8], offset: usize) -> R<String> {
        Ok(self.id(word(buf, offset, self.be)? as u32))
    }

    fn ext(&self, offs: usize) -> String {
        self.external_types.get(&offs).cloned().unwrap_or_default()
    }

    pub fn disasm_name(&self, w: u32, mnemonic: &str, op_type: u32) -> String {
        const VAR_TYPES: &[&str] = &["", "?", "%", "&", "!", "#", "@", "?", "$", "?", "?", "?", "?", "?"];
        let mut var_name = self.id(w);
        let mut str_type = "";
        if (op_type as usize) < VAR_TYPES.len() {
            str_type = VAR_TYPES[op_type as usize];
        } else if op_type == 32 {
            var_name = format!("[{}]", var_name);
        }
        if mnemonic == "OnError" {
            str_type = "";
            if op_type == 1 {
                var_name = "(Resume Next)".into();
            } else if op_type == 2 {
                var_name = "(GoTo 0)".into();
            }
        } else if mnemonic == "Resume" {
            str_type = "";
            if op_type == 1 {
                var_name = "(Next)".into();
            } else if op_type != 0 {
                var_name = String::new();
            }
        }
        rstrip(&(var_name + str_type)).to_string()
    }

    pub fn disasm_imp(&self, arg: Operand, w: u32, mnemonic: &str) -> String {
        if mnemonic != "Open" {
            if arg == Operand::Imp {
                let shift = if self.is_64bit { 3 } else { 2 };
                let offs = ((w >> shift) * 10) as usize;
                if offs + 8 <= self.object_table.len() {
                    let hl = word(self.object_table, offs + 6, self.be).unwrap_or(0) as u32;
                    if hl == 0 {
                        return self.ext(offs);
                    }
                    let name = self.id(hl);
                    if (hl >> 1) < 0x100 && !VALID_INTERNAL_TYPE_NAMES.contains(&name.as_str()) {
                        return self.ext(offs);
                    }
                    return name;
                }
                return format!("imp_{:04X}", w);
            }
            return format!("0x{:04X}", w);
        }
        const ACCESS: &[&str] = &["Read", "Write", "Read Write"];
        const LOCK: &[&str] = &["Read Write", "Write", "Read"];
        let mode = w & 0xFF;
        let access = (w & 0x0F00) >> 8;
        let lock = (w & 0xF000) >> 12;
        let mut s = String::from("(For ");
        if mode & 0x01 != 0 {
            s.push_str("Input");
        } else if mode & 0x02 != 0 {
            s.push_str("Output");
        } else if mode & 0x04 != 0 {
            s.push_str("Random");
        } else if mode & 0x08 != 0 {
            s.push_str("Append");
        } else if mode == 0x20 {
            s.push_str("Binary");
        }
        if access != 0 && access as usize <= ACCESS.len() {
            s.push_str(&format!(" Access {}", ACCESS[access as usize - 1]));
        }
        if lock != 0 {
            if lock & 0x04 != 0 {
                s.push_str(" Shared");
            } else if lock as usize <= LOCK.len() {
                s.push_str(&format!(" Lock {}", LOCK[lock as usize - 1]));
            }
        }
        s.push(')');
        s
    }

    pub fn disasm_rec(&self, dw: usize) -> R<String> {
        let name = self.name_at(self.indirect_table, dw + 2)?;
        let options = word(self.indirect_table, dw + 18, self.be)?;
        Ok(if options & 1 == 0 { format!("(Private) {}", name) } else { format!("(Public) {}", name) })
    }

    fn resolve_udt_name(&self, type_desc: usize) -> R<String> {
        let ind = self.indirect_table;
        if type_desc + 10 > ind.len() {
            return Ok(String::new());
        }
        let w = word(ind, type_desc + 8, self.be)? as usize;
        let (offs, required) = if self.is_64bit {
            let o = (w >> 3) * 10;
            (o, o + 8)
        } else {
            let o = (w >> 2) * 10;
            (o, o + 4)
        };
        if required > self.object_table.len() {
            return Ok(String::new());
        }
        let hl = word(self.object_table, offs + 6, self.be)? as u32;
        if hl == 0 {
            return Ok(self.ext(offs));
        }
        Ok(self.id(hl))
    }

    pub fn disasm_object(&self, offset: usize) -> R<(String, bool)> {
        let ind = self.indirect_table;
        let type_desc = dword(ind, offset, self.be)? as usize;
        if self.is_64bit && type_desc + 4 > ind.len() {
            return Ok((String::new(), false));
        }
        let flags = word(ind, type_desc, self.be)?;
        let is_array = flags & 0x0800 != 0;
        if flags & 0x02 != 0 {
            let type_id = byte(ind, type_desc + 6)?;
            if type_id == 0x1D {
                let name = self.resolve_udt_name(type_desc)?;
                if !name.is_empty() {
                    return Ok((name, is_array));
                }
            }
            return Ok((disasm_type(ind, type_desc)?, is_array));
        }
        let w = word(ind, type_desc + 2, self.be)? as usize;
        let offs;
        if self.is_64bit {
            offs = (w >> 3) * 10;
            if offs + 8 > self.object_table.len() {
                return Ok((String::new(), false));
            }
        } else {
            offs = (w >> 2) * 10;
            if offs + 4 > self.object_table.len() {
                return Ok((String::new(), false));
            }
        }
        let hl = word(self.object_table, offs + 6, self.be)? as u32;
        if hl == 0 {
            return Ok((self.ext(offs), is_array));
        }
        if hl == 0xFFFF {
            let mut name = get_type_name(byte(ind, type_desc + 6)? as u32);
            if name.is_empty() && type_desc + 17 <= ind.len() {
                name = get_type_name(ind[type_desc + 16] as u32);
            }
            return Ok((name, is_array));
        }
        let name = self.id(hl);
        if (hl >> 1) < 0x100 && !VALID_INTERNAL_TYPE_NAMES.contains(&name.as_str()) {
            return Ok((self.ext(offs), is_array));
        }
        Ok((name, is_array))
    }

    pub fn disasm_var(&self, dw: usize) -> R<VarInfo> {
        let ind = self.indirect_table;
        let flag1 = byte(ind, dw)?;
        let flag2 = byte(ind, dw + 1)?;
        let has_as = flag1 & 0x20 != 0;
        let has_new = flag2 & 0x20 != 0;
        let mut var_name = self.name_at(ind, dw + 2)?;
        let mut type_ref = None;
        let offs = if self.is_64bit { 16 } else { 12 };
        if has_new || has_as {
            let mut type_name = String::new();
            let mut is_array = false;
            if has_as {
                let w = word(ind, dw + offs + 2, self.be)?;
                if w == 0xFFFF {
                    type_name = get_type_name(byte(ind, dw + offs)? as u32);
                } else {
                    (type_name, is_array) = self.disasm_object(dw + offs)?;
                }
            }
            if !type_name.is_empty() {
                type_ref = Some(TypeRef::new(type_name, is_array));
            }
        } else if ind.len() >= dw + offs + 4 {
            let w = word(ind, dw + offs + 2, self.be)?;
            if w == 0xFFFF {
                let mut type_id = byte(ind, dw + offs)? as u32;
                if type_id & 0x40 != 0 && flag1 & 0x10 != 0 {
                    type_id &= !0x40;
                }
                if is_suffix_id(type_id) {
                    let name = get_type_name(type_id);
                    if !name.is_empty() {
                        type_ref = Some(TypeRef::suffix(name, false));
                    }
                }
            } else {
                let (type_name, is_array) = self.disasm_object(dw + offs).unwrap_or_default();
                if is_suffix_type(&type_name) {
                    type_ref = Some(TypeRef::suffix(type_name, is_array));
                } else if is_array {
                    var_name.push_str("()");
                }
            }
        }
        Ok(VarInfo { name: var_name, type_: type_ref, has_new, has_withevents: false })
    }

    pub fn disasm_arg(&mut self, arg_offset: usize) -> R<Option<ArgInfo>> {
        let ind = self.indirect_table;
        let be = self.be;
        let flags = word(ind, arg_offset, be)?;
        let offs = if self.is_64bit { 4 } else { 0 };
        let name_word = word(ind, arg_offset + 2, be)?;
        if name_word >= 0xFFFE {
            return Ok(None);
        }
        let mut arg_name = self.name_at(ind, arg_offset + 2)?;
        let arg_type = dword(ind, arg_offset + offs + 12, be)?;
        let arg_opts = word(ind, arg_offset + offs + 24, be)?;
        let is_paramarray = arg_opts & 0x0001 != 0;
        if is_paramarray {
            self.has_pa_bit = true;
        }
        let is_byval = arg_opts & 0x0004 != 0;
        let is_byref = arg_opts & 0x0002 != 0;
        let is_optional = arg_opts & 0x0200 != 0;
        let mut type_ref = None;
        if flags & 0x0020 != 0 {
            let mut type_name;
            let mut is_array = false;
            if arg_type & 0xFFFF0000 == 0xFFFF0000 {
                type_name = get_type_name(arg_type & 0xFF);
            } else if self.is_64bit && dim_type_nonempty(arg_type) {
                type_name = get_type_name(arg_type);
            } else {
                (type_name, is_array) = self.disasm_object(arg_offset + offs + 12)?;
                if type_name.starts_with("type_") && self.is_64bit {
                    let id = arg_type & 0xFF;
                    if dim_type_nonempty(id) {
                        type_name = get_type_name(id);
                        is_array = false;
                    }
                }
            }
            if !type_name.is_empty() {
                type_ref = Some(TypeRef::new(type_name, is_array));
            }
        } else if arg_type & 0xFFFF0000 == 0xFFFF0000 {
            let id = arg_type & 0xFF;
            if is_suffix_id(id) {
                let name = get_type_name(id);
                if !name.is_empty() {
                    type_ref = Some(TypeRef::suffix(name, false));
                }
            }
        } else if self.is_64bit && dim_type_nonempty(arg_type) {
            if is_suffix_id(arg_type) {
                let name = get_type_name(arg_type);
                if !name.is_empty() {
                    type_ref = Some(TypeRef::suffix(name, false));
                }
            }
        } else {
            let (type_name, is_array) = self.disasm_object(arg_offset + offs + 12).unwrap_or_default();
            if is_suffix_type(&type_name) {
                type_ref = Some(TypeRef::suffix(type_name, is_array));
            } else if (type_name.is_empty() || type_name.starts_with("type_")) && self.is_64bit {
                let id = arg_type & 0xFF;
                if dim_type_nonempty(id) {
                    let name = get_type_name(id);
                    if is_suffix_type(&name) {
                        type_ref = Some(TypeRef::suffix(name, false));
                    }
                } else if is_array {
                    arg_name.push_str("()");
                }
            } else if is_array {
                arg_name.push_str("()");
            }
        }
        let mut default_value = None;
        if is_optional {
            let tag_off = arg_offset + offs + 28;
            let val_off = arg_offset + offs + 32;
            if tag_off + 2 <= ind.len() && val_off + 4 <= ind.len() {
                let tag = word(ind, tag_off, be)?;
                let value = dword(ind, val_off, be)?;
                default_value = self.format_default_value(tag, value)?;
            }
        }
        Ok(Some(ArgInfo {
            name: arg_name,
            type_: type_ref,
            is_byval,
            is_byref,
            is_optional,
            is_paramarray,
            default_value,
        }))
    }

    fn format_default_value(&self, tag: u16, value: u32) -> R<Option<String>> {
        let ind = self.indirect_table;
        let float_text = |val: f64| -> R<String> {
            float_or_int(val)
        };
        Ok(match tag {
            0 => None,
            2 => Some(((value & 0xFFFF) as u16 as i16).to_string()),
            3 => Some((value as i32).to_string()),
            4 => Some(float_text(f32::from_bits(value) as f64)?),
            5 => {
                let v = value as usize;
                if v + 8 <= ind.len() {
                    let mut b = [0u8; 8];
                    b.copy_from_slice(&ind[v..v + 8]);
                    Some(float_text(f64::from_le_bytes(b))?)
                } else {
                    None
                }
            }
            6 => {
                let val = value as f64 / 10000.0;
                Some(if val == val.trunc() { format!("{}", val as i64) } else { crate::value::float_repr(val) })
            }
            8 => {
                let v = value as usize;
                if v + 4 <= ind.len() {
                    let len = dword(ind, v, self.be)? as usize;
                    if len == 0 {
                        Some("\"\"".into())
                    } else if len < 0x10000 && v + 4 + len <= ind.len() {
                        Some(format!("\"{}\"", decode(&ind[v + 4..v + 4 + len], self.codec)))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            11 => Some(if value & 0xFFFF != 0 { "True".into() } else { "False".into() }),
            17 => Some((value & 0xFF).to_string()),
            _ => None,
        })
    }

    fn patch_64bit_defaults(&self, args: &mut [ArgInfo], func_name: &str) {
        let Some(raw) = self.module_data else {
            return;
        };
        let need = args.iter().filter(|a| a.is_optional && a.default_value.is_none()).count();
        if need == 0 {
            return;
        }
        let mut blocks: Vec<(usize, Vec<String>)> = Vec::new();
        let mut pos = 0;
        while let Some(idx) = find(raw, b"\xfa\x00\xb9\x00", pos) {
            let mut defaults = Vec::new();
            let mut cur = idx + 2;
            while cur + 4 <= raw.len() && &raw[cur..cur + 2] == b"\xb9\x00" {
                let len = u16::from_le_bytes([raw[cur + 2], raw[cur + 3]]) as usize;
                if len == 0 || len > 0x1000 || cur + 4 + len > raw.len() {
                    break;
                }
                let data = &raw[cur + 4..cur + 4 + len];
                if !data.iter().all(|&b| (32..127).contains(&b) || b == 9 || b == 10 || b == 13) {
                    break;
                }
                defaults.push(decode(data, self.codec));
                cur = cur + 4 + len;
            }
            if !defaults.is_empty() {
                blocks.push((idx, defaults));
            }
            pos = idx + 4;
        }
        if blocks.is_empty() {
            return;
        }
        let func_bytes = encode(func_name, self.codec);
        let defaults = if let Some(fpos) = find(raw, &func_bytes, 0) {
            let mut best = &blocks[0];
            for b in &blocks[1..] {
                if b.0.abs_diff(fpos) < best.0.abs_diff(fpos) {
                    best = b;
                }
            }
            best.1.clone()
        } else if blocks.len() == 1 {
            blocks[0].1.clone()
        } else {
            return;
        };
        let defaults: Vec<String> = defaults.into_iter().rev().collect();
        let mut di = 0;
        for arg in args.iter_mut() {
            if !arg.is_optional || arg.default_value.is_some() {
                continue;
            }
            if di >= defaults.len() {
                break;
            }
            arg.default_value = Some(format!("\"{}\"", defaults[di]));
            di += 1;
        }
    }

    fn declare64(&self, decl_offset: usize, func_name: &str) -> R<(Option<String>, Option<String>)> {
        let decl = self.declaration_table;
        let be = self.be;
        let mut lib_name: Option<String> = None;
        let mut alias_name: Option<String> = None;
        // Strategy 1: the source text in the declaration table. The text is decoded as ASCII with
        // replacement, so every byte above 0x7F stands for one U+FFFD; the regular expressions
        // run on the bytes, where such a byte is not a word character and not whitespace, as
        // U+FFFD in Python.
        let text: Vec<u8> = decl.iter().copied().filter(|&b| b != 0).collect();
        let mut matched = false;
        if let Some(name_pattern) = escape_name(func_name) {
            let pattern = format!(
                "(?:Function|Sub){WS}+{name_pattern}\\b.*?Lib{WS}+\"([^\"]+)\"",
                WS = WS
            );
            if let Ok(re) = crate::pyre::Regex::new(pattern.as_bytes(), crate::pyre::Flags::NONE) {
                if let Some(m) = re.search(&text, 0, text.len()) {
                    matched = true;
                    lib_name = m.group(1).map(ascii_replace);
                    let end = m.end();
                    let after = &text[end..];
                    let alias_pattern = format!("{WS}*Alias{WS}*\"([^\"]+)\"", WS = WS);
                    if let Ok(re) = crate::pyre::Regex::new(alias_pattern.as_bytes(), crate::pyre::Flags::NONE) {
                        if let Some(am) = re.match_at(after, 0, after.len()) {
                            alias_name = am.group(1).map(ascii_replace);
                        }
                    }
                }
            }
        }
        let alias_off = if self.version <= 0x97 { 0x20 } else { 0x1C };
        if lib_name.is_none() && self.version > 0x97 && decl_offset >= 2 {
            let w = word(decl, decl_offset - 2, be)?;
            if w != 0 && w != 0xFFFF {
                lib_name = Some(self.id(w as u32));
            }
        }
        if lib_name.is_none() {
            let alias_start = decl_offset + alias_off;
            if alias_start < decl.len() {
                let rest = &decl[alias_start..];
                if let Some(null_pos) = rest.iter().position(|&b| b == 0) {
                    if null_pos > 0 && rest[..null_pos].iter().all(|&b| (32..127).contains(&b)) {
                        let abs_null = alias_start + null_pos;
                        let aligned = (abs_null + 1 + 3) & !3;
                        let lib_word_offset = aligned + 2;
                        if lib_word_offset + 2 <= decl.len() {
                            let w = word(decl, lib_word_offset, be)?;
                            if w != 0 && w != 0xFFFF {
                                lib_name = Some(self.id(w as u32));
                            }
                        }
                    }
                }
            }
        }
        if lib_name.is_none() {
            let w = word(decl, decl_offset + 2, be)?;
            if w != 0 {
                lib_name = Some(self.id(w as u32));
            }
        }
        if alias_name.is_none() && !matched {
            let alias_start = decl_offset + alias_off;
            if alias_start < decl.len() {
                let rest = &decl[alias_start..];
                if let Some(null_pos) = rest.iter().position(|&b| b == 0) {
                    if null_pos > 0 {
                        alias_name = Some(decode(&rest[..null_pos], self.codec));
                    }
                }
            }
        }
        Ok((lib_name, alias_name))
    }

    pub fn disasm_func(&mut self, dw: usize, op_type: u32) -> R<FuncInfo> {
        let ind = self.indirect_table;
        let be = self.be;
        let flags = word(ind, dw, be)?;
        let name_word = word(ind, dw + 2, be)?;
        let mut offs2 = if self.vba_ver > 5 { 4 } else { 0 };
        if self.is_64bit {
            offs2 += 16;
        }
        let sub_name = self.id(name_word as u32);
        let mut arg_offset = dword(ind, dw + offs2 + 36, be)?;
        let ret_type = dword(ind, dw + offs2 + 40, be)?;
        let decl_offset = word(ind, dw + offs2 + 44, be)?;
        let late = self.is_64bit && self.version > 0x97;
        let c_options = byte(ind, dw + offs2 + if late { 60 } else { 54 })?;
        let new_flags = byte(ind, dw + offs2 + if late { 63 } else { 57 })?;
        let mut scope = String::new();
        let mut is_friend = false;
        if self.vba_ver > 5 {
            if new_flags & 0x0002 == 0 {
                scope = "Private".into();
            } else if op_type & 0x04 != 0 {
                scope = "Public".into();
            }
            if new_flags & 0x0004 != 0 {
                is_friend = true;
            }
        } else if flags & 0x0008 == 0 {
            scope = "Private".into();
        } else if op_type & 0x04 != 0 {
            scope = "Public".into();
        }
        let is_static = flags & 0x0080 != 0;
        let has_declare = c_options & 0x90 == 0 && decl_offset != 0xFFFF;
        let is_ptrsafe = self.vba_ver > 5 && new_flags & 0x20 != 0;
        let has_as = flags & 0x0020 != 0;
        let kind = if flags & 0x1000 != 0 {
            if op_type == 2 || op_type == 6 {
                "Function"
            } else {
                "Sub"
            }
        } else if flags & 0x2000 != 0 {
            "Property Get"
        } else if flags & 0x4000 != 0 {
            "Property Let"
        } else if flags & 0x8000 != 0 {
            "Property Set"
        } else {
            "Sub"
        };
        let mut return_type = None;
        if has_as {
            let (type_name, is_array) = if ret_type & 0xFFFF0000 == 0xFFFF0000 {
                (get_type_name(ret_type & 0xFF), false)
            } else {
                self.disasm_object(dw + offs2 + 40)?
            };
            if !type_name.is_empty() {
                return_type = Some(TypeRef::new(type_name, is_array));
            }
        } else if ret_type & 0xFFFF0000 == 0xFFFF0000 {
            let id = ret_type & 0xFF;
            if is_suffix_id(id) {
                let name = get_type_name(id);
                if !name.is_empty() {
                    return_type = Some(TypeRef::suffix(name, false));
                }
            }
        }
        let mut lib_name = None;
        let mut alias_name = None;
        if has_declare {
            let decl_offset = decl_offset as usize;
            if self.is_64bit {
                (lib_name, alias_name) = self.declare64(decl_offset, &sub_name)?;
            } else {
                let decl = self.declaration_table;
                lib_name = Some(self.name_at(decl, decl_offset + 2)?);
                let alias_offset = word(decl, decl_offset + 4, be)? as usize;
                if alias_offset < decl.len() {
                    let rest = &decl[alias_offset..];
                    if let Some(null_pos) = rest.iter().position(|&b| b == 0) {
                        if null_pos > 0 {
                            alias_name = Some(decode(&rest[..null_pos], self.codec));
                        }
                    }
                }
            }
            if alias_name.as_deref() == Some(sub_name.as_str()) {
                alias_name = None;
            }
        }
        let mut arg_list: Vec<ArgInfo> = Vec::new();
        let mut read: HashSet<u32> = HashSet::new();
        while arg_offset != 0xFFFFFFFF
            && arg_offset != 0
            && !read.contains(&arg_offset)
            && (arg_offset as usize) + 26 < self.indirect_table.len()
        {
            read.insert(arg_offset);
            if let Some(arg) = self.disasm_arg(arg_offset as usize)? {
                arg_list.push(arg);
            }
            arg_offset = dword(
                self.indirect_table,
                arg_offset as usize + if self.is_64bit { 24 } else { 20 },
                be,
            )?;
        }
        if self.is_64bit && arg_list.iter().any(|a| a.is_optional && a.default_value.is_none()) {
            self.patch_64bit_defaults(&mut arg_list, &sub_name);
        }
        if !arg_list.is_empty() && !self.has_pa_bit && !arg_list.iter().any(|a| a.is_paramarray) {
            let last = arg_list.last_mut().unwrap();
            let candidate = match &last.type_ {
                Some(t) => t.is_array && (t.name == "Variant" || t.name.is_empty()),
                None => last.name.ends_with("()"),
            };
            let no_modifiers = !last.is_byval && !last.is_byref && !last.is_optional;
            if candidate && no_modifiers {
                last.is_paramarray = true;
            }
        }
        if is_friend {
            scope = if scope.is_empty() { "Friend".into() } else { format!("{} Friend", scope) };
        }
        Ok(FuncInfo {
            scope,
            is_static,
            kind: kind.into(),
            name: sub_name,
            args: arg_list,
            return_type,
            is_declare: has_declare,
            is_ptrsafe,
            lib_name,
            alias_name,
        })
    }

    fn disasm_var_arg(&self, module: &[u8], offset: usize, w_length: usize, mnemonic: &str) -> R<Vec<String>> {
        let sub = slice(module, offset, offset + w_length);
        let length_str = format!("0x{:04X}", w_length);
        match mnemonic {
            "LitStr" | "QuoteRem" | "Rem" | "Reparse" => {
                Ok(vec![length_str, format!("\"{}\"", decode(sub, self.codec))])
            }
            "OnGosub" | "OnGoto" => {
                let mut names = Vec::new();
                let mut o = offset;
                for _ in 0..w_length / 2 {
                    let w = word(module, o, self.be)?;
                    o += 2;
                    names.push(self.id(w as u32));
                }
                Ok(vec![length_str, names.join(", ")])
            }
            _ => {
                let hex: Vec<String> = sub.iter().map(|b| format!("{:02X}", b)).collect();
                Ok(vec![length_str, hex.join(" ")])
            }
        }
    }

    /// Disassemble one p-code line into `(mnemonic, operands)` pairs.
    pub fn dump_line(&mut self, module: &[u8], line_start: usize, line_length: usize) -> R<Vec<(String, Vec<OpcodeArg>)>> {
        let mut result = Vec::new();
        if line_length == 0 {
            return Ok(result);
        }
        let be = self.be;
        let mut offset = line_start;
        let end = line_start + line_length;
        while offset < end {
            let raw = word(module, offset, be)? as u32;
            offset += 2;
            let mut op_type = (raw & !0x03FF) >> 10;
            let opcode = raw & 0x03FF;
            let translated = translate_opcode(opcode, self.vba_ver, self.is_64bit) as usize;
            let Some(instruction) = OPCODES.get(translated) else {
                return Ok(result);
            };
            let mut mnemonic = instruction.mnem.to_string();
            if op_type == 8 && matches!(mnemonic.as_str(), "FnMid" | "FnMidB" | "FnCurDir" | "FnError" | "Mid" | "MidB") {
                mnemonic.push('$');
            }
            let mut parts: Vec<OpcodeArg> = Vec::new();
            match mnemonic.as_str() {
                "Coerce" | "CoerceVar" | "DefType" => {
                    let t = if (op_type as usize) < VAR_TYPES_LONG.len() {
                        VAR_TYPES_LONG[op_type as usize].to_string()
                    } else if op_type == 17 {
                        "Byte".into()
                    } else {
                        op_type.to_string()
                    };
                    parts.push(OpcodeArg::Coerce(t));
                }
                "Dim" | "DimImplicit" | "Type" => {
                    let mut dim = Vec::new();
                    if op_type & 0x04 != 0 {
                        dim.push("Global".to_string());
                    } else if op_type & 0x08 != 0 {
                        dim.push("Public".to_string());
                    } else if op_type & 0x10 != 0 {
                        dim.push("Private".to_string());
                    } else if op_type & 0x20 != 0 {
                        dim.push("Static".to_string());
                    }
                    if op_type & 0x01 != 0 && mnemonic != "Type" {
                        dim.push("Const".to_string());
                    }
                    if !dim.is_empty() {
                        parts.push(OpcodeArg::Dim(dim));
                    }
                }
                "LitVarSpecial" => match SPECIALS.get(op_type as usize) {
                    Some(s) => parts.push((*s).into()),
                    None => return fault("tuple index out of range"),
                },
                "ArgsCall" | "ArgsMemCall" | "ArgsMemCallWith" => {
                    if op_type < 16 {
                        parts.push("(Call)".into());
                    } else {
                        op_type -= 16;
                    }
                }
                "Option" => {
                    if (op_type as usize) < OPTIONS.len() {
                        parts.push(OPTIONS[op_type as usize].into());
                    } else if op_type == 7 {
                        parts.push("Compare Database".into());
                    } else {
                        parts.push(op_type.to_string().into());
                    }
                }
                "Redim" | "RedimAs" => {
                    if op_type & 16 != 0 {
                        parts.push("(Preserve)".into());
                    }
                }
                "FnDir" | "FnFormat" | "FnStringVar" | "FnStringStr" => {
                    parts.push(format!("0x{:04X}", op_type).into());
                }
                "LitSmallI2" => parts.push(op_type.to_string().into()),
                _ => {}
            }
            for &arg in instruction.args {
                match arg {
                    Operand::Name => {
                        let w = word(module, offset, be)? as u32;
                        offset += 2;
                        let name = self.disasm_name(w, &mnemonic, op_type);
                        if !name.is_empty() {
                            parts.push(name.into());
                        }
                    }
                    Operand::Hex | Operand::Imp => {
                        let w = word(module, offset, be)? as u32;
                        offset += 2;
                        let imp = self.disasm_imp(arg, w, &mnemonic);
                        if !imp.is_empty() {
                            parts.push(imp.into());
                        }
                    }
                    Operand::Func | Operand::Var | Operand::Rec | Operand::Type | Operand::Context => {
                        let dw = dword(module, offset, be)? as usize;
                        offset += 4;
                        let ind_len = self.indirect_table.len();
                        if arg == Operand::Rec && ind_len >= dw + 20 {
                            parts.push(OpcodeArg::Rec(self.disasm_rec(dw)?));
                        } else if arg == Operand::Type && ind_len >= dw + 7 {
                            let type_id = self.indirect_table[dw + 6];
                            let mut the_type =
                                if type_id == 0x1D { self.resolve_udt_name(dw)? } else { String::new() };
                            if the_type.is_empty() {
                                the_type = disasm_type(self.indirect_table, dw)?;
                            }
                            parts.push(OpcodeArg::Type(TypeRef::new(the_type, false)));
                        } else if arg == Operand::Var && ind_len >= dw + 16 {
                            let mut info = self.disasm_var(dw)?;
                            if op_type & 0x20 != 0 {
                                info.has_withevents = true;
                            }
                            parts.push(OpcodeArg::Var(info));
                            if op_type & 0x10 != 0 {
                                let w = word(module, offset, be)?;
                                offset += 2;
                                parts.push(format!("0x{:04X}", w).into());
                            }
                        } else if arg == Operand::Func && ind_len >= dw + 61 {
                            parts.push(OpcodeArg::Func(self.disasm_func(dw, op_type)?));
                        } else {
                            let prefix = match arg {
                                Operand::Func => "func_",
                                Operand::Var => "var_",
                                Operand::Rec => "rec_",
                                Operand::Type => "type_",
                                _ => "context_",
                            };
                            parts.push(format!("{}{:08X}", prefix, dw).into());
                        }
                        if self.is_64bit && arg == Operand::Context {
                            let dw = dword(module, offset, be)?;
                            offset += 4;
                            parts.push(format!("{:08X}", dw).into());
                        }
                    }
                }
            }
            if instruction.varg {
                let w_length = word(module, offset, be)? as usize;
                offset += 2;
                for p in self.disasm_var_arg(module, offset, w_length, &mnemonic)? {
                    parts.push(p.into());
                }
                offset += w_length;
                if w_length & 1 != 0 {
                    offset += 1;
                }
            }
            result.push((mnemonic, parts));
        }
        Ok(result)
    }
}

/// The text of a float default value: an integer when it has no fraction and is small,
/// otherwise Python's `str`; infinity and NaN raise in Python (bugs/office-pcode.md #6).
fn float_or_int(val: f64) -> R<String> {
    if val.is_nan() {
        return fault("cannot convert float NaN to integer");
    }
    if val.is_infinite() {
        return fault("cannot convert float infinity to integer");
    }
    if val == val.trunc() && val.abs() < 1e15 {
        Ok(format!("{}", val as i64))
    } else {
        Ok(crate::value::float_repr(val))
    }
}

/// `\s` of a Python `str` pattern, for the text of the declaration table.
const WS: &str = "[\\t\\n\\x0b\\x0c\\r\\x1c-\\x1f ]";

/// `re.escape(name)` for a pattern that runs on the bytes of ASCII text decoded with
/// replacement; `None` if the name holds a character that cannot occur in such text.
fn escape_name(name: &str) -> Option<String> {
    let mut out = String::new();
    for c in name.chars() {
        if c == '\u{FFFD}' {
            out.push_str("[\\x80-\\xff]");
        } else if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c);
        } else if c.is_ascii() {
            out.push_str(&format!("\\x{:02x}", c as u32));
        } else {
            return None;
        }
    }
    Some(out)
}

/// Bytes of ASCII text decoded with replacement.
fn ascii_replace(b: &[u8]) -> String {
    b.iter().map(|&b| if b < 0x80 { b as char } else { '\u{FFFD}' }).collect()
}
