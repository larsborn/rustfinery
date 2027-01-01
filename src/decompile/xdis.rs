//! `xdis` instruction decoding as the scanners use it: `Bytecode`, `get_instructions_bytes`,
//! `get_logical_instruction_at_offset`, `findlinestarts` (cross_dis, lnotab based), `findlabels`
//! (wordcode and cross_dis), `instruction_size`, `next_offset`, `get_jump_val`, `get_optype` and
//! the opcode classification sets of the opcode modules.
//!
//! The decoding of the argument values (`argval`, `argrepr`) and the exceptions that xdis raises
//! for malformed code are those of [`crate::pylib::dis::disassemble`], which runs first; this
//! module adds the fields of `xdis.instruction.Instruction` that the disassembler of `pylib`
//! does not compute.

use std::collections::HashMap;

use crate::error::{Error, Result};
use crate::pylib::code::Code;
use crate::pylib::dis::{disassemble, LabelFinder, LineFinder, OpModule};
use crate::pylib::obj::{repr, small_int, Obj};

use super::scan::Inst;
use super::xdis_tables;

const CONST: u16 = 1;
const NAME: u16 = 2;
const JREL: u16 = 4;
const JABS: u16 = 8;
const LOCAL: u16 = 16;
const FREE: u16 = 32;
const COMPARE: u16 = 64;
const NARGS: u16 = 128;
const VARGS: u16 = 256;
const ENCODED_ARG: u16 = 512;

fn cat(opc: &OpModule, op: u32) -> u16 {
    opc.categories.get(op as usize).copied().unwrap_or(0)
}

/// `op in opc.CONST_OPS` (`hasconst`)
pub fn is_const(opc: &OpModule, op: u32) -> bool {
    cat(opc, op) & CONST != 0
}

/// `op in opc.NAME_OPS` (`hasname`)
pub fn is_name(opc: &OpModule, op: u32) -> bool {
    cat(opc, op) & NAME != 0
}

/// `op in opc.JREL_OPS` (`hasjrel`)
pub fn is_jrel(opc: &OpModule, op: u32) -> bool {
    cat(opc, op) & JREL != 0
}

/// `op in opc.JABS_OPS` (`hasjabs`)
pub fn is_jabs(opc: &OpModule, op: u32) -> bool {
    cat(opc, op) & JABS != 0
}

/// `op in opc.JUMP_OPs`: `hasjrel + hasjabs`
pub fn is_jump_op(opc: &OpModule, op: u32) -> bool {
    cat(opc, op) & (JREL | JABS) != 0
}

/// `op in opc.LOCAL_OPS` (`haslocal`)
pub fn is_local(opc: &OpModule, op: u32) -> bool {
    cat(opc, op) & LOCAL != 0
}

/// `op in opc.FREE_OPS` (`hasfree`)
pub fn is_free(opc: &OpModule, op: u32) -> bool {
    cat(opc, op) & FREE != 0
}

/// `op in opc.COMPARE_OPS` (`hascompare`)
pub fn is_compare(opc: &OpModule, op: u32) -> bool {
    cat(opc, op) & COMPARE != 0
}

/// `op in opc.NARGS_OPS` (`hasnargs`)
pub fn is_nargs(opc: &OpModule, op: u32) -> bool {
    cat(opc, op) & NARGS != 0
}

/// `op in opc.VARGS_OPS` (`hasvargs`)
pub fn is_vargs(opc: &OpModule, op: u32) -> bool {
    cat(opc, op) & VARGS != 0
}

/// `op in opc.ENCODED_ARG_OPS`
pub fn is_encoded_arg(opc: &OpModule, op: u32) -> bool {
    cat(opc, op) & ENCODED_ARG != 0
}

/// `opc.oppop[op]`
pub fn oppop(opc: &OpModule, op: u32) -> Result<i64> {
    let t = xdis_tables::tables(opc.name)
        .ok_or_else(|| Error::NotImplemented(format!("xdis tables of {}", opc.name)))?;
    t.oppop
        .get(op as usize)
        .map(|&x| x as i64)
        .ok_or_else(|| Error::Index("list index out of range".into()))
}

/// `opc.opmap.get(name)`; the names in `opmap` have `+` replaced by `_` (`fix_opcode_names`).
pub fn opmap(opc: &OpModule, name: &str) -> Option<u32> {
    let mut found = None;
    for (k, n) in opc.opname.iter().enumerate() {
        if n.starts_with('<') && n.ends_with('>') {
            continue;
        }
        if *n == name || (n.contains('+') && n.replace('+', "_") == name) {
            found = Some(k as u32);
        }
    }
    found
}

/// `opc.EXTENDED_ARG_SHIFT`
pub fn extended_arg_shift(opc: &OpModule) -> u32 {
    if opc.version < (3, 6) {
        16
    } else {
        8
    }
}

/// `xdis.cross_dis.instruction_size`
pub fn instruction_size(op: u32, opc: &OpModule) -> i64 {
    if op < opc.have_argument {
        if opc.version >= (3, 6) {
            2
        } else {
            1
        }
    } else if opc.version >= (3, 6) {
        2
    } else {
        3
    }
}

/// `xdis.cross_dis.op_has_argument`
pub fn op_has_argument(op: u32, opc: &OpModule) -> bool {
    op >= opc.have_argument
}

/// `xdis.bytecode.next_offset`
pub fn next_offset(op: u32, opc: &OpModule, offset: i64) -> i64 {
    offset + instruction_size(op, opc)
}

/// `xdis.bytecode.get_jump_val`
pub fn get_jump_val(jump_arg: i64, version: (u32, u32)) -> i64 {
    if version >= (3, 10) {
        jump_arg * 2
    } else {
        jump_arg
    }
}

/// `xdis.cross_dis.extended_arg_val`
pub fn extended_arg_val(opc: &OpModule, val: i64) -> i64 {
    val << extended_arg_shift(opc)
}

/// `xdis.bytecode.get_optype`
pub fn get_optype(op: u32, opc: &OpModule) -> &'static str {
    if is_compare(opc, op) {
        "compare"
    } else if is_const(opc, op) {
        "const"
    } else if is_free(opc, op) {
        "free"
    } else if is_jabs(opc, op) {
        "jabs"
    } else if is_jrel(opc, op) {
        "jrel"
    } else if is_local(opc, op) {
        "local"
    } else if is_name(opc, op) {
        "name"
    } else if is_nargs(opc, op) {
        "nargs"
    } else if is_vargs(opc, op) {
        "vargs"
    } else if is_encoded_arg(opc, op) {
        "encoded_arg"
    } else {
        "??"
    }
}

/// The code units of `co_code`: `code2num(code, i)` for every index.
pub fn code_units(code: &Obj) -> Result<Vec<u32>> {
    match code {
        Obj::Bytes(b) => Ok(b.iter().map(|&x| x as u32).collect()),
        Obj::Str(s) => Ok(s.chars().map(|c| c as u32).collect()),
        Obj::Unicode2(_) => Ok(code.str_data().unwrap().chars().map(|c| c as u32).collect()),
        _ => Err(Error::NotImplemented(format!("disassembly of co_code of type {}", code.type_name()))),
    }
}

fn index_error() -> Error {
    Error::Index("index out of range".into())
}

/// `opc.findlabels(code, opc)`: `xdis.wordcode.findlabels` or `xdis.cross_dis.findlabels`.
pub fn findlabels(code: &[u32], opc: &OpModule) -> Result<Vec<i64>> {
    let unit = |k: usize| -> Result<i64> { code.get(k).map(|&x| x as i64).ok_or_else(index_error) };
    let mut offsets: Vec<i64> = Vec::new();
    let n = code.len();
    match opc.findlabels {
        LabelFinder::Wordcode => {
            if opc.version >= (3, 10) {
                return Err(Error::NotImplemented("xdis.wordcode.findlabels for Python 3.10+".into()));
            }
            // unpack_opargs_wordcode: `code[0]` is looked at first
            if n == 0 {
                return Err(index_error());
            }
            let mut extended_arg = 0i64;
            let mut i = 0usize;
            while i < n {
                let op = code[i] as u32;
                if op_has_argument(op, opc) {
                    let arg = unit(i + 1)? | extended_arg;
                    extended_arg = if Some(op) == opc.extended_arg { arg << 8 } else { 0 };
                    let jump_offset = if is_jrel(opc, op) {
                        i as i64 + 2 + arg
                    } else if is_jabs(opc, op) {
                        arg
                    } else {
                        i += 2;
                        continue;
                    };
                    if !offsets.contains(&jump_offset) {
                        offsets.push(jump_offset);
                    }
                }
                i += 2;
            }
        }
        LabelFinder::CrossDis => {
            if opc.version >= (3, 10) {
                return Err(Error::NotImplemented("xdis.cross_dis.findlabels_310".into()));
            }
            // findlabels_pre_310 with unpack_opargs_bytecode, which reads one byte of the argument
            let mut extended_arg = 0i64;
            let mut offset = 0usize;
            while offset < n {
                let prev_offset = offset;
                let op = unit(offset)? as u32;
                offset += 1;
                if op_has_argument(op, opc) {
                    let arg = unit(offset)? | extended_arg;
                    extended_arg = if Some(op) == opc.extended_arg { extended_arg_val(opc, arg) } else { 0 };
                    offset += 2;
                    let mut jump_offset = -1;
                    if is_jrel(opc, op) {
                        jump_offset = prev_offset as i64 + instruction_size(op, opc) + arg;
                    } else if is_jabs(opc, op) {
                        jump_offset = arg;
                    }
                    if jump_offset >= 0 && !offsets.contains(&jump_offset) {
                        offsets.push(jump_offset);
                    }
                }
            }
        }
    }
    Ok(offsets)
}

/// `xdis.cross_dis.findlinestarts(code, dup_lines)` for code objects without `co_lines`: the
/// pairs `(offset, line number)` from `co_lnotab`.
pub fn findlinestarts(co: &Code, opc: &OpModule, dup_lines: bool) -> Result<Vec<(i64, i64)>> {
    if opc.findlinestarts == LineFinder::SetLineno {
        return findlinestarts_set_lineno(co);
    }
    if opc.findlinestarts != LineFinder::CrossDis || co.class.has_co_lines() {
        return Err(Error::NotImplemented(format!("findlinestarts of {} for {}", co.class.name(), opc.name)));
    }
    let table: Vec<i64> = match &co.linetable {
        Obj::Bytes(b) => b.iter().map(|&x| x as i64).collect(),
        Obj::Str(s) => s.chars().map(|c| c as i64).collect(),
        other => {
            return Err(Error::NotImplemented(format!("findlinestarts with a co_lnotab of type {}", other.type_name())))
        }
    };
    let mut out = Vec::new();
    if table.is_empty() {
        out.push((0, co.firstlineno));
        return Ok(out);
    }
    let byte_increments: Vec<i64> = table.iter().step_by(2).copied().collect();
    let line_deltas: Vec<i64> = table.iter().skip(1).step_by(2).copied().collect();
    let bytecode_len = match &co.code {
        Obj::Bytes(b) => b.len() as i64,
        Obj::Str(s) => s.chars().count() as i64,
        Obj::List(l) => l.borrow().len() as i64,
        Obj::Tuple(t) => t.len() as i64,
        other => return Err(Error::Type(format!("object of type '{}' has no len()", other.type_name()))),
    };
    let mut lastlineno: Option<i64> = None;
    let mut lineno = co.firstlineno;
    let mut offset = 0i64;
    let mut byte_incr = 0i64;
    for (&bi, &ld) in byte_increments.iter().zip(line_deltas.iter()) {
        byte_incr = bi;
        if byte_incr != 0 {
            if Some(lineno) != lastlineno || (dup_lines && 0 < byte_incr && byte_incr < 255) {
                out.push((offset, lineno));
                lastlineno = Some(lineno);
            }
            if offset >= bytecode_len {
                return Ok(out);
            }
            offset += byte_incr;
        }
        let mut line_delta = ld;
        if line_delta >= 0x80 {
            line_delta -= 0x100;
        }
        lineno += line_delta;
    }
    if Some(lineno) != lastlineno || (dup_lines && 0 < byte_incr && byte_incr < 255) {
        out.push((offset, lineno));
    }
    Ok(out)
}

/// `xdis.opcodes.opcode_14.findlinestarts`, which the opcode modules of Python 1.0 to 1.4 use:
/// the offset after each `SET_LINENO` with its argument. The opcode numbers are those of
/// `opcode_14` (`SET_LINENO` is 127 and `HAVE_ARGUMENT` 90 in all of them).
pub fn findlinestarts_set_lineno(co: &Code) -> Result<Vec<(i64, i64)>> {
    let code: Vec<i64> = match &co.code {
        Obj::Bytes(b) => b.iter().map(|&x| x as i64).collect(),
        Obj::Str(s) if s.is_empty() => Vec::new(),
        Obj::Str(_) => return Err(Error::Type("'>=' not supported between instances of 'str' and 'int'".into())),
        other => {
            return Err(Error::NotImplemented(format!("findlinestarts with a co_code of type {}", other.type_name())))
        }
    };
    let byte = |k: usize| code.get(k).copied().ok_or_else(|| Error::Index("index out of range".into()));
    let n = code.len();
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < n {
        let op = code[offset];
        offset += 1;
        if op == 127 {
            let lineno = byte(offset)? + byte(offset + 1)? * 256;
            out.push((offset as i64 + 2, lineno));
        }
        if op >= 90 {
            offset += 2;
        }
    }
    Ok(out)
}

/// `dict(pairs)`: the last value of a key wins.
pub fn linestarts_dict(pairs: &[(i64, i64)]) -> HashMap<i64, i64> {
    let mut d = HashMap::new();
    for &(k, v) in pairs {
        d.insert(k, v);
    }
    d
}

/// `list(xdis.Bytecode(co, opc))`: all instructions with the fields of
/// `xdis.instruction.Instruction`, as `get_instructions_bytes` yields them (the
/// `EXTENDED_ARG` instructions included).
pub fn get_instructions(co: &Code, opc: &'static OpModule) -> Result<Vec<Inst>> {
    // Bytecode.__init__ and get_instructions_bytes, with the exceptions of xdis
    let base = disassemble(co, opc)?;
    let linestarts = linestarts_dict(&findlinestarts(co, opc, true)?);
    let units = code_units(&co.code)?;
    let labels = findlabels(&units, opc)?;
    let extended_arg_size = match opc.extended_arg {
        Some(op) => instruction_size(op, opc),
        None => 0,
    };
    let mut out = Vec::with_capacity(base.len());
    let mut extended_arg_count = 0i64;
    for ins in base {
        let offset = ins.offset as i64;
        let op = ins.opcode;
        let start_offset = if oppop(opc, op)? == 0 { Some(offset) } else { None };
        out.push(Inst {
            opname: ins.opname,
            opcode: op,
            arg: ins.arg,
            argval: ins.argval,
            argrepr: ins.argrepr,
            offset,
            starts_line: linestarts.get(&offset).copied(),
            is_jump_target: labels.contains(&offset),
            has_arg: op_has_argument(op, opc),
            optype: get_optype(op, opc),
            inst_size: instruction_size(op, opc) + extended_arg_count * extended_arg_size,
            has_extended_arg: extended_arg_count != 0,
            tos_str: None,
            start_offset,
        });
        if ins.opname == "EXTENDED_ARG" {
            extended_arg_count += 1;
        } else {
            extended_arg_count = 0;
        }
    }
    Ok(out)
}

impl Inst {
    /// `Instruction.is_jump`
    pub fn is_jump(&self) -> bool {
        self.optype == "jabs" || self.optype == "jrel"
    }

    /// `Instruction.jumps_forward`: `is_jump() and offset < argval`.
    pub fn jumps_forward(&self) -> Result<bool> {
        if !self.is_jump() {
            return Ok(false);
        }
        match small_int(&self.argval) {
            Some(v) => Ok(self.offset < v),
            None => Err(Error::Type(format!(
                "'<' not supported between instances of 'int' and '{}'",
                self.argval.type_name()
            ))),
        }
    }

    /// `repr(Instruction)`: the repr of the named tuple.
    pub fn repr(&self) -> String {
        fn opt<T: std::fmt::Display>(v: &Option<T>) -> String {
            match v {
                Some(x) => x.to_string(),
                None => "None".into(),
            }
        }
        fn b(v: bool) -> &'static str {
            if v {
                "True"
            } else {
                "False"
            }
        }
        format!(
            "Instruction(opcode={}, opname={}, arg={}, argval={}, argrepr={}, offset={}, starts_line={}, \
             is_jump_target={}, positions=None, optype={}, has_arg={}, inst_size={}, has_extended_arg={}, \
             fallthrough=None, tos_str={}, start_offset={})",
            self.opcode,
            repr(&Obj::str(self.opname)),
            opt(&self.arg),
            repr(&self.argval),
            repr(&self.argrepr),
            self.offset,
            opt(&self.starts_line),
            b(self.is_jump_target),
            repr(&Obj::str(self.optype)),
            b(self.has_arg),
            self.inst_size,
            b(self.has_extended_arg),
            match &self.tos_str {
                Some(s) => repr(&Obj::str(s)),
                None => "None".into(),
            },
            opt(&self.start_offset),
        )
    }
}
