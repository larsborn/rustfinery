//! A disassembler for CIL, the bytecode of .NET.
//!
//! A port of `refinery.lib.dotnet.disassembler`: the model of instructions, the factory that
//! reads them, and the factory that formats them as text.

pub mod repository;

use std::collections::HashMap;
use std::sync::OnceLock;

use crate::dotnet::error::{DnError, DnResult};

pub use repository::INSTRUCTIONS;

/// The class of an instruction argument in the reference implementation, which decides how
/// its value is unpacked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgKind {
    Int8,
    Int32,
    Int64,
    UInt8,
    UInt16,
    UInt32,
    Float32,
    Float64,
    String,
    TypeTok,
    Field,
    Class,
    Method,
    ValueType,
    ThisType,
    CallSiteDescr,
    Token,
    Etype,
    Ctor,
    Type,
}

impl ArgKind {
    /// The name of the class: `type(argument).__name__`.
    pub fn name(self) -> &'static str {
        match self {
            ArgKind::Int8 => "Int8",
            ArgKind::Int32 => "Int32",
            ArgKind::Int64 => "Int64",
            ArgKind::UInt8 => "UInt8",
            ArgKind::UInt16 => "UInt16",
            ArgKind::UInt32 => "UInt32",
            ArgKind::Float32 => "Float32",
            ArgKind::Float64 => "Float64",
            ArgKind::String => "String",
            ArgKind::TypeTok => "TypeTok",
            ArgKind::Field => "Field",
            ArgKind::Class => "Class",
            ArgKind::Method => "Method",
            ArgKind::ValueType => "ValueType",
            ArgKind::ThisType => "ThisType",
            ArgKind::CallSiteDescr => "CallSiteDescr",
            ArgKind::Token => "Token",
            ArgKind::Etype => "Etype",
            ArgKind::Ctor => "Ctor",
            ArgKind::Type => "Type",
        }
    }

    /// `OpArgument.unpack`: the value of an argument with the given bytes.
    pub fn unpack(self, data: &[u8]) -> DnResult<i64> {
        fn fixed<const N: usize>(data: &[u8]) -> DnResult<[u8; N]> {
            <[u8; N]>::try_from(data)
                .map_err(|_| DnError::Struct(format!("unpack requires a buffer of {} bytes", N)))
        }
        Ok(match self {
            ArgKind::Int8 => i8::from_le_bytes(fixed(data)?) as i64,
            ArgKind::Int32 => i32::from_le_bytes(fixed(data)?) as i64,
            ArgKind::Int64 => i64::from_le_bytes(fixed(data)?),
            ArgKind::UInt8 => u8::from_le_bytes(fixed(data)?) as i64,
            ArgKind::UInt16 => u16::from_le_bytes(fixed(data)?) as i64,
            ArgKind::String => {
                // The last byte is the table of the token and is replaced by zero.
                let mut bytes = data[..data.len().saturating_sub(1)].to_vec();
                bytes.push(0);
                u32::from_le_bytes(fixed(&bytes)?) as i64
            }
            // Every other class reads four bytes as an unsigned integer. An argument of eight
            // bytes (Float64) therefore has no value: see bugs/dotnet.md.
            _ => u32::from_le_bytes(fixed(data)?) as i64,
        })
    }
}

/// An argument of an instruction specifier: `OpArgument`, or the ellipsis of `switch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpArg {
    /// The class, the size in bytes, and whether the value is a branch target.
    Arg(ArgKind, usize, bool),
    Ellipsis,
}

impl OpArg {
    pub fn len(&self) -> usize {
        match self {
            OpArg::Arg(_, size, _) => *size,
            OpArg::Ellipsis => 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn kind(&self) -> Option<ArgKind> {
        match self {
            OpArg::Arg(kind, _, _) => Some(*kind),
            OpArg::Ellipsis => None,
        }
    }

    pub fn has_target(&self) -> bool {
        matches!(self, OpArg::Arg(_, _, true))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpType {
    Base,
    ObjectModel,
    PrefixTo,
}

/// The specifier of a CIL instruction: `Op`.
#[derive(Debug)]
pub struct Op {
    pub op_type: OpType,
    pub code: &'static [u8],
    pub mnemonic: &'static str,
    pub arguments: &'static [OpArg],
    pub description: &'static str,
    pub is_switch: bool,
    pub is_alias: bool,
}

impl Op {
    /// The length of the instruction: the code and the arguments.
    pub fn len(&self) -> usize {
        self.code.len() + self.arguments.iter().map(OpArg::len).sum::<usize>()
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    pub fn fixed_length(&self) -> bool {
        !self.is_switch
    }
}

/// `OpRepository.lookup`: the first instruction in the table whose code the data starts with.
pub fn lookup(data: &[u8], include_alias: bool) -> Option<&'static Op> {
    // The first instruction of the table for every code, without aliases.
    static INDEX: OnceLock<HashMap<&'static [u8], &'static Op>> = OnceLock::new();
    if include_alias {
        return INSTRUCTIONS.iter().find(|op| data.starts_with(op.code));
    }
    let index = INDEX.get_or_init(|| {
        let mut index = HashMap::new();
        for op in INSTRUCTIONS.iter().filter(|op| !op.is_alias) {
            index.entry(op.code).or_insert(op);
        }
        index
    });
    // A code has one or two bytes; the table order decides between a code and its prefix.
    let one = data.get(..1).and_then(|code| index.get(code));
    let two = data.get(..2).and_then(|code| index.get(code));
    match (one, two) {
        (Some(a), Some(b)) => {
            let position = |op: &&'static Op| INSTRUCTIONS.iter().position(|o| std::ptr::eq(o, *op));
            if position(a) <= position(b) {
                Some(a)
            } else {
                Some(b)
            }
        }
        (Some(op), None) | (None, Some(op)) => Some(op),
        (None, None) => None,
    }
}

/// An argument of an instruction in memory: `Argument`.
#[derive(Clone, Copy, Debug)]
pub struct Argument<'a> {
    pub data: &'a [u8],
    pub kind: ArgKind,
    pub has_target: bool,
}

impl Argument<'_> {
    pub fn value(&self) -> DnResult<i64> {
        self.kind.unpack(self.data)
    }
}

/// An instruction in memory: `Instruction`.
#[derive(Clone, Debug)]
pub struct Instruction<'a> {
    pub data: &'a [u8],
    pub offset: usize,
    pub op: &'static Op,
    pub arguments: Vec<Argument<'a>>,
}

impl Instruction<'_> {
    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn argument<'a>(data: &'a [u8], spec: &OpArg) -> Argument<'a> {
    match spec {
        OpArg::Arg(kind, _, has_target) => Argument { data, kind: *kind, has_target: *has_target },
        OpArg::Ellipsis => Argument { data, kind: ArgKind::UInt32, has_target: false },
    }
}

/// `InstructionFactory.create`.
fn create<'a>(data: &'a [u8], offset: usize, op: &'static Op) -> DnResult<Instruction<'a>> {
    let code = op.code.len();
    let argument_data = data.get(code..).unwrap_or(b"");
    if op.len() - code != argument_data.len() {
        return Err(DnError::Disassembler(format!(
            "Mismatching argument length for \"{}\" {} - {} != {}: {}",
            op.mnemonic,
            op.len(),
            code,
            argument_data.len(),
            hex(argument_data)
        )));
    }
    let mut arguments = Vec::with_capacity(op.arguments.len());
    let mut k = 0;
    for spec in op.arguments {
        arguments.push(argument(&argument_data[k..k + spec.len()], spec));
        k += spec.len();
    }
    Ok(Instruction { data, offset, op, arguments })
}

/// `InstructionFactory.switch`.
fn switch<'a>(data: &'a [u8], offset: usize, op: &'static Op) -> DnResult<Instruction<'a>> {
    if data.len() < 5 {
        return Err(DnError::Disassembler(format!(
            "Switch instruction truncated: {} < 5 bytes for case count.",
            data.len()
        )));
    }
    let case_data = &data[1..5];
    let cases = u32::from_le_bytes([case_data[0], case_data[1], case_data[2], case_data[3]]) as u64;
    let end_offset = (cases + 1) * 4;
    if (data.len() as u64) < 1 + end_offset {
        return Err(DnError::Disassembler(format!(
            "Check failed during switch disassembly: {} < 1 + ({} + 1) * 4",
            data.len(),
            cases
        )));
    }
    let end_offset = end_offset as usize;
    let mut arguments = vec![argument(case_data, &op.arguments[0])];
    for k in (4..end_offset).step_by(4) {
        arguments.push(argument(&data[1 + k..1 + k + 4], &op.arguments[1]));
    }
    Ok(Instruction { data: &data[..1 + end_offset], offset, op, arguments })
}

/// The instructions of a piece of CIL code: `Disassembler.disasm`. The iterator ends with the
/// error of the first instruction that cannot be read.
pub struct Disassembly<'a> {
    data: &'a [u8],
    position: usize,
    /// The number of bytes after which the disassembly stops; negative values stop it at once.
    max_byte_count: Option<i64>,
    failed: bool,
}

pub fn disasm(data: &[u8], max_byte_count: Option<i64>) -> Disassembly<'_> {
    Disassembly { data, position: 0, max_byte_count, failed: false }
}

impl<'a> Iterator for Disassembly<'a> {
    type Item = DnResult<Instruction<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        let i = self.position;
        if self.failed || i >= self.data.len() {
            return None;
        }
        if let Some(max) = self.max_byte_count {
            if i as i64 >= max {
                return None;
            }
        }
        let rest = &self.data[i..];
        let result = match lookup(rest, false) {
            None => Err(DnError::UnknownInstruction(format!(
                "Found at {}: {}...",
                i,
                hex(&rest[..rest.len().min(8)])
            ))),
            Some(op) if op.is_switch => switch(rest, i, op),
            Some(op) => create(&rest[..rest.len().min(op.len())], i, op),
        };
        match &result {
            Ok(instruction) => self.position += instruction.len(),
            Err(_) => self.failed = true,
        }
        Some(result)
    }
}

/// Python's `format(value, '04X')`.
fn hex4(value: i64) -> String {
    if value < 0 {
        format!("-{:03X}", value.unsigned_abs())
    } else {
        format!("{:04X}", value)
    }
}

/// Python's `format(value, 'X')`.
fn hex_signed(value: i64) -> String {
    if value < 0 {
        format!("-{:X}", value.unsigned_abs())
    } else {
        format!("{:X}", value)
    }
}

/// Formats instructions as text: `OutputFactory`.
#[derive(Clone, Debug)]
pub struct OutputFactory {
    pub il_refs: bool,
    pub address: bool,
    pub hexdump: bool,
    pub arguments: bool,
    /// The texts that are shown for the tokens of methods and strings.
    pub token_labels: HashMap<i64, String>,
}

impl Default for OutputFactory {
    fn default() -> OutputFactory {
        OutputFactory { il_refs: false, address: true, hexdump: true, arguments: true, token_labels: HashMap::new() }
    }
}

impl OutputFactory {
    fn il(instruction: &Instruction, offset: i64) -> String {
        format!("IL_{}", hex4(instruction.offset as i64 + offset + instruction.len() as i64))
    }

    /// The line of the listing for one instruction.
    pub fn instruction(&self, instruction: &Instruction) -> DnResult<String> {
        let op = instruction.op;
        let args = if !self.arguments || op.arguments.is_empty() {
            String::new()
        } else if op.is_switch {
            let mut targets = Vec::new();
            for argument in &instruction.arguments[1..] {
                targets.push(Self::il(instruction, argument.value()?));
            }
            format!(" -> {}", targets.join(", "))
        } else {
            let argument = &instruction.arguments[0];
            let value = argument.value()?;
            let mut args = format!("(0x{}", hex_signed(value));
            if self.il_refs && argument.has_target {
                args.push_str(&format!(" -> {}", Self::il(instruction, value)));
            } else if let Some(label) = self.token_labels.get(&value) {
                match argument.kind {
                    ArgKind::Method => args.push_str(&format!(" -> {}", label)),
                    ArgKind::String => args.push_str(&format!(" -> \"{}\"", label)),
                    _ => {}
                }
            }
            args.push(')');
            args
        };
        let mut parts = Vec::new();
        if self.hexdump {
            parts.push(format!("/* {:<12} */", hex(instruction.data)));
        }
        if self.address {
            parts.push(format!("IL_{}", hex4(instruction.offset as i64)));
        }
        let mut line = if parts.is_empty() { String::new() } else { format!("{}: ", parts.join(" ")) };
        line.push_str(op.mnemonic);
        line.push_str(&args);
        Ok(line)
    }
}
