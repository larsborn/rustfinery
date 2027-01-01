//! Port of `refinery.lib.ole.pcode`: VBA p-code disassembler.
#![cfg(any(not(office_only), office_pcode))]
//!
//! The disassembler reads the p-code performance cache of a VBA module stream and produces
//! structured lines of `(mnemonic, operands)`, which `crate::ole::decompiler` turns back into
//! VBA source, or `format_pcode_text` renders in the text format of pcodedmp.
//!
//! - `tables`: the opcode table (VBA7 numbering), the internal identifier names, the dim types.
//! - `context`: `DisassemblyContext`, which decodes the operands of one module.
//! - `dump`: the layout of the module stream (`pcode_dump`) and of the `_VBA_PROJECT` stream
//!   (`get_identifiers`).
//! - `repr`: Python's `str` and `repr` of the operand values.

pub mod context;
pub mod dump;
#[rustfmt::skip]
pub mod printable;
pub mod repr;
#[rustfmt::skip]
pub mod tables;


#[cfg(any(not(office_only), office_vba))]
mod disassembler;
#[cfg(any(not(office_only), office_vba))]
pub use disassembler::PCodeDisassembler;

pub use dump::{get_identifiers, pcode_dump};

use repr::{bool_str, opt_repr, str_repr};

/// A type reference of a declaration.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct TypeRef {
    pub name: String,
    pub is_array: bool,
    pub from_suffix: bool,
}

impl TypeRef {
    pub fn new(name: impl Into<String>, is_array: bool) -> Self {
        TypeRef { name: name.into(), is_array, from_suffix: false }
    }
    pub fn suffix(name: impl Into<String>, is_array: bool) -> Self {
        TypeRef { name: name.into(), is_array, from_suffix: true }
    }
    pub fn repr(&self) -> String {
        format!(
            "TypeRef(name={}, is_array={}, from_suffix={})",
            str_repr(&self.name),
            bool_str(self.is_array),
            bool_str(self.from_suffix)
        )
    }
}

fn opt_type_repr(t: &Option<TypeRef>) -> String {
    match t {
        Some(t) => t.repr(),
        None => "None".into(),
    }
}

/// A variable of a `VarDefn`.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct VarInfo {
    pub name: String,
    pub type_: Option<TypeRef>,
    pub has_new: bool,
    pub has_withevents: bool,
}

impl VarInfo {
    pub fn repr(&self) -> String {
        format!(
            "VarInfo(name={}, type={}, has_new={}, has_withevents={})",
            str_repr(&self.name),
            opt_type_repr(&self.type_),
            bool_str(self.has_new),
            bool_str(self.has_withevents)
        )
    }
}

/// An argument of a procedure.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct ArgInfo {
    pub name: String,
    pub type_: Option<TypeRef>,
    pub is_byval: bool,
    pub is_byref: bool,
    pub is_optional: bool,
    pub is_paramarray: bool,
    pub default_value: Option<String>,
}

impl ArgInfo {
    pub fn repr(&self) -> String {
        format!(
            "ArgInfo(name={}, type={}, is_byval={}, is_byref={}, is_optional={}, is_paramarray={}, default_value={})",
            str_repr(&self.name),
            opt_type_repr(&self.type_),
            bool_str(self.is_byval),
            bool_str(self.is_byref),
            bool_str(self.is_optional),
            bool_str(self.is_paramarray),
            opt_repr(&self.default_value)
        )
    }
}

/// A procedure definition.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct FuncInfo {
    pub scope: String,
    pub is_static: bool,
    pub kind: String,
    pub name: String,
    pub args: Vec<ArgInfo>,
    pub return_type: Option<TypeRef>,
    pub is_declare: bool,
    pub is_ptrsafe: bool,
    pub lib_name: Option<String>,
    pub alias_name: Option<String>,
}

impl FuncInfo {
    pub fn repr(&self) -> String {
        let args: Vec<String> = self.args.iter().map(ArgInfo::repr).collect();
        format!(
            "FuncInfo(scope={}, is_static={}, kind={}, name={}, args=[{}], return_type={}, is_declare={}, is_ptrsafe={}, lib_name={}, alias_name={})",
            str_repr(&self.scope),
            bool_str(self.is_static),
            str_repr(&self.kind),
            str_repr(&self.name),
            args.join(", "),
            opt_type_repr(&self.return_type),
            bool_str(self.is_declare),
            bool_str(self.is_ptrsafe),
            opt_repr(&self.lib_name),
            opt_repr(&self.alias_name)
        )
    }
}

/// An operand of a p-code instruction.
#[derive(Clone, Debug, PartialEq)]
pub enum OpcodeArg {
    Str(String),
    Type(TypeRef),
    Var(VarInfo),
    Func(FuncInfo),
    /// `DimScope`: the declaration keywords of a `Dim`.
    Dim(Vec<String>),
    /// `CoerceType`: the short type name of a coercion.
    Coerce(String),
    /// `RecordInfo`: the text of a record (`Type`) definition.
    Rec(String),
}

impl OpcodeArg {
    /// Python's `str` of the operand.
    pub fn py_str(&self) -> String {
        match self {
            OpcodeArg::Str(s) => s.clone(),
            OpcodeArg::Type(t) => t.repr(),
            OpcodeArg::Var(v) => v.repr(),
            OpcodeArg::Func(f) => f.repr(),
            OpcodeArg::Dim(k) => {
                let items: Vec<String> = k.iter().map(|s| str_repr(s)).collect();
                format!("DimScope(keywords=[{}])", items.join(", "))
            }
            OpcodeArg::Coerce(t) => format!("CoerceType(type_short={})", str_repr(t)),
            OpcodeArg::Rec(t) => format!("RecordInfo(text={})", str_repr(t)),
        }
    }

    /// The string, if the operand is a string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            OpcodeArg::Str(s) => Some(s),
            _ => None,
        }
    }
}

impl From<&str> for OpcodeArg {
    fn from(s: &str) -> Self {
        OpcodeArg::Str(s.to_string())
    }
}

impl From<String> for OpcodeArg {
    fn from(s: String) -> Self {
        OpcodeArg::Str(s)
    }
}

/// One disassembled p-code line: its instructions with their operands.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct PCodeLine {
    pub opcodes: Vec<(String, Vec<OpcodeArg>)>,
}

/// Structured representation of a disassembled VBA module.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct PCodeModule {
    pub path: String,
    pub lines: Vec<PCodeLine>,
    pub identifiers_stripped: bool,
}

/// Render structured lines in the text format of pcodedmp.
pub fn format_pcode_text(module_path: &str, module_data_size: usize, lines: &[PCodeLine]) -> String {
    let mut out = String::new();
    out.push_str(&format!("{} - {} bytes", module_path, module_data_size));
    for (n, line) in lines.iter().enumerate() {
        out.push_str(&format!("\nLine #{}:", n));
        for (mnemonic, args) in &line.opcodes {
            let args: Vec<String> = args.iter().map(OpcodeArg::py_str).collect();
            out.push_str(&format!("\n\t{} {}", mnemonic, args.join(" ")));
        }
    }
    out.push('\n');
    out
}

/// Python's `codecs.decode(data, codec, 'replace')`. Codecs that are not available here
/// (multi-byte code pages) fall back to cp1252, which is a deviation.
pub fn decode(data: &[u8], codec: &str) -> String {
    crate::ole::text::decode(data, codec)
        .or_else(|| crate::ole::text::decode(data, "cp1252"))
        .unwrap_or_else(|| crate::ole::text::latin1(data))
}

/// Python's `text.encode(codec, errors='replace')` for the codecs that `decode` knows.
pub fn encode(text: &str, codec: &str) -> Vec<u8> {
    let name = crate::ole::text::canonical(codec).unwrap_or("cp1252");
    if name == "utf-8" {
        return text.as_bytes().to_vec();
    }
    if name == "utf-16-le" {
        return text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    }
    let mut table: Vec<(char, u8)> = Vec::new();
    for b in 0..=255u8 {
        if name == "ascii" && b >= 0x80 {
            continue;
        }
        let d = decode(&[b], name);
        let mut chars = d.chars();
        if let (Some(c), None) = (chars.next(), chars.next()) {
            if c != '\u{FFFD}' && !table.iter().any(|(k, _)| *k == c) {
                table.push((c, b));
            }
        }
    }
    text.chars()
        .map(|c| table.iter().find(|(k, _)| *k == c).map(|(_, b)| *b).unwrap_or(b'?'))
        .collect()
}
