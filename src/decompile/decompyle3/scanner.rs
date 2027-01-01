//! The scanner of decompyle3, which turns a code object into tokens: `decompyle3.scanner`
//! (`Scanner`, `get_scanner`), `scanners/scanner37base.py` (`Scanner37Base`), `scanner37.py`,
//! `scanner38.py`, `pypy37.py` and `pypy38.py`.
//!
//! The structure follows the Python classes: [`Scanner::ingest`] is `Scanner38.ingest` (or
//! `Scanner37.ingest` for 3.7), which calls [`Scanner::ingest37`] (`Scanner37.ingest`), which
//! calls [`Scanner::ingest_base`] (`Scanner37Base.ingest`). The exceptions that the Python code
//! raises on malformed code (`IndexError`, `KeyError`, `AssertionError`, `TypeError`, ...) are
//! returned as the corresponding errors, so that `engine::message` gives `str(exception)`.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use crate::error::{Error, Result};
use crate::pylib::code::Code;
use crate::pylib::dis::OpModule;
use crate::pylib::obj::{py_eq, repr, small_int, to_str, Obj};

use super::tok::off2int;
use crate::decompile::scan::{self, Inst};
use crate::decompile::tree::{Node, Offset, Token};
use crate::decompile::xdis;

/// The `customize` dictionary of `ingest`.
pub use super::parser::Customize;

/// `decompyle3.scanner.PYTHON_VERSIONS`
pub const PYTHON_VERSIONS: [(u32, u32); 2] = [(3, 7), (3, 8)];

/// `CONST_COLLECTIONS` of scanner37base.py
pub const CONST_COLLECTIONS: [&str; 3] = ["CONST_LIST", "CONST_SET", "CONST_DICT"];

/// `LineTuple` of `build_lines_data`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineTuple {
    pub l_no: i64,
    pub next: i64,
}

/// An entry of `self.structs`: `{"type": ..., "start": ..., "end": ...}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Struct {
    pub kind: String,
    pub start: i64,
    pub end: i64,
}

/// A key of `offset2tok_index`: a token offset, which is an `int` or a `str`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum OffsetKey {
    Int(i64),
    Str(String),
}

impl From<&Offset> for OffsetKey {
    fn from(o: &Offset) -> OffsetKey {
        match o {
            Offset::Int(i) => OffsetKey::Int(*i),
            Offset::Str(s) => OffsetKey::Str(s.clone()),
        }
    }
}

fn assertion(msg: &str) -> Error {
    Error::Value(format!("AssertionError: {}", msg))
}

fn list_index_error() -> Error {
    Error::Index("list index out of range".into())
}

/// `lst[i]` with Python's negative indices.
fn py_get<T: Clone>(v: &[T], i: i64) -> Result<T> {
    let n = v.len() as i64;
    let k = if i < 0 { n + i } else { i };
    if k < 0 || k >= n {
        return Err(list_index_error());
    }
    Ok(v[k as usize].clone())
}

/// `lst[i] = value` with Python's negative indices.
fn py_set<T>(v: &mut [T], i: i64, value: T) -> Result<()> {
    let n = v.len() as i64;
    let k = if i < 0 { n + i } else { i };
    if k < 0 || k >= n {
        return Err(Error::Index("list assignment index out of range".into()));
    }
    v[k as usize] = value;
    Ok(())
}

/// The value of an `int` object, or the `TypeError` of a comparison with one.
fn int_of(o: &Obj) -> Result<i64> {
    small_int(o).ok_or_else(|| {
        Error::Type(format!("'<' not supported between instances of '{}' and 'int'", o.type_name()))
    })
}

/// Python truthiness of an optional offset: `None` and `0` are false.
fn truthy(o: Option<i64>) -> bool {
    matches!(o, Some(v) if v != 0)
}

/// `restrict_to_parent`: restrict a target to the boundaries of the parent structure.
fn restrict_to_parent(target: i64, parent: &Struct) -> i64 {
    if !(parent.start < target && target < parent.end) {
        parent.end
    } else {
        target
    }
}

/// `Scanner37Base` with the subclasses `Scanner37`, `Scanner38`, `ScannerPyPy37` and
/// `ScannerPyPy38`.
pub struct Scanner {
    pub version: (u32, u32),
    pub is_pypy: bool,
    pub opc: &'static OpModule,
    /// `self.code`: `array("B", co.co_code)`
    pub code: Vec<u8>,
    pub insts: Vec<Inst>,
    pub offset2inst_index: HashMap<i64, usize>,
    /// `self.prev_op` (also `self.prev`)
    pub prev_op: Vec<i64>,
    pub lines: Vec<LineTuple>,
    pub linestarts: HashMap<i64, i64>,
    pub offset2tok_index: HashMap<OffsetKey, usize>,
    pub load_asserts: HashSet<i64>,
    pub structs: Vec<Struct>,
    pub loops: Vec<i64>,
    pub fixed_jumps: IndexMap<i64, i64>,
    pub except_targets: IndexMap<i64, i64>,
    pub ignore_if: HashSet<i64>,
    pub stmts: HashSet<i64>,
    pub next_stmt: Vec<i64>,
    pub not_continue: HashSet<i64>,
    pub return_end_ifs: HashSet<i64>,
    pub setup_loop_targets: IndexMap<i64, i64>,
    pub setup_loops: IndexMap<i64, i64>,
    // the opcode classification of Scanner37Base.__init__
    pub setup_ops: HashSet<u32>,
    pub setup_ops_no_loop: HashSet<u32>,
    pub pop_jump_tf: HashSet<u32>,
    pub not_continue_follow: [&'static str; 2],
    pub statement_opcodes: HashSet<u32>,
    pub designator_ops: HashSet<u32>,
    pub jump_if_pop: HashSet<u32>,
    pub pop_jump_if_pop: HashSet<u32>,
    pub statement_opcode_sequences: Vec<(u32, u32)>,
    pub varargs_ops: HashSet<u32>,
    pub make_function_flags: [&'static str; 4],
    /// The attributes of the opcode module: `opmap` with `PJIF`, `PJIT` and the values that
    /// `Scanner37Base.__init__` assigns for 3.8 (`BREAK_LOOP = 80`, `CONTINUE_LOOP = 119`).
    attrs: HashMap<String, u32>,
}

impl Scanner {
    /// `get_scanner(version, is_pypy)` and the `__init__` of the scanner class.
    pub fn new(version: (u32, u32), is_pypy: bool) -> Result<Scanner> {
        if !PYTHON_VERSIONS.contains(&version) {
            return Err(Error::Value(format!(
                "RuntimeError: Unsupported Python version, {}.{}, for decompilation",
                version.0, version.1
            )));
        }
        // Scanner.__init__
        let opc = scan::opcode_module(&scan::opcode_module_name(version, is_pypy))?;
        let mut attrs: HashMap<String, u32> = HashMap::new();
        for (k, name) in opc.opname.iter().enumerate() {
            if name.starts_with('<') && name.ends_with('>') {
                continue;
            }
            attrs.insert(name.replace('+', "_"), k as u32);
        }
        for (alias, name) in [("PJIF", "POP_JUMP_IF_FALSE"), ("PJIT", "POP_JUMP_IF_TRUE")] {
            if let Some(&v) = attrs.get(name) {
                attrs.insert(alias.to_string(), v);
            }
        }
        let mut s = Scanner {
            version,
            is_pypy,
            opc,
            code: Vec::new(),
            insts: Vec::new(),
            offset2inst_index: HashMap::new(),
            prev_op: Vec::new(),
            lines: Vec::new(),
            linestarts: HashMap::new(),
            offset2tok_index: HashMap::new(),
            load_asserts: HashSet::new(),
            structs: Vec::new(),
            loops: Vec::new(),
            fixed_jumps: IndexMap::new(),
            except_targets: IndexMap::new(),
            ignore_if: HashSet::new(),
            stmts: HashSet::new(),
            next_stmt: Vec::new(),
            not_continue: HashSet::new(),
            return_end_ifs: HashSet::new(),
            setup_loop_targets: IndexMap::new(),
            setup_loops: IndexMap::new(),
            setup_ops: HashSet::new(),
            setup_ops_no_loop: HashSet::new(),
            pop_jump_tf: HashSet::new(),
            not_continue_follow: ["END_FINALLY", "POP_BLOCK"],
            statement_opcodes: HashSet::new(),
            designator_ops: HashSet::new(),
            jump_if_pop: HashSet::new(),
            pop_jump_if_pop: HashSet::new(),
            statement_opcode_sequences: Vec::new(),
            varargs_ops: HashSet::new(),
            make_function_flags: ["default", "keyword-only", "annotation", "closure"],
            attrs,
        };
        // Scanner37Base.__init__
        let mut setup_ops: Vec<u32>;
        if s.version < (3, 8) {
            setup_ops = vec![s.attr("SETUP_LOOP")?, s.attr("SETUP_EXCEPT")?, s.attr("SETUP_FINALLY")?];
            let setup_loop = s.attr("SETUP_LOOP")?;
            s.setup_ops_no_loop = setup_ops.iter().copied().filter(|&o| o != setup_loop).collect();
        } else {
            setup_ops = vec![s.attr("SETUP_FINALLY")?];
            s.setup_ops_no_loop = setup_ops.iter().copied().collect();
            // self.opc.BREAK_LOOP = 80; self.opc.CONTINUE_LOOP = 119
            s.attrs.insert("BREAK_LOOP".into(), 80);
            s.attrs.insert("CONTINUE_LOOP".into(), 119);
        }
        setup_ops.push(s.attr("SETUP_WITH")?);
        s.setup_ops = setup_ops.into_iter().collect();
        s.pop_jump_tf = [s.attr("PJIF")?, s.attr("PJIT")?].into_iter().collect();
        let mut statement_opcodes = Vec::new();
        for name in [
            "POP_BLOCK",
            "STORE_FAST",
            "DELETE_FAST",
            "STORE_DEREF",
            "STORE_GLOBAL",
            "DELETE_GLOBAL",
            "STORE_NAME",
            "DELETE_NAME",
            "STORE_ATTR",
            "DELETE_ATTR",
            "STORE_SUBSCR",
            "POP_TOP",
            "DELETE_SUBSCR",
            "END_FINALLY",
            "RETURN_VALUE",
            "RAISE_VARARGS",
            "PRINT_EXPR",
            "JUMP_ABSOLUTE",
            "BREAK_LOOP",
            "CONTINUE_LOOP",
        ] {
            statement_opcodes.push(s.attr(name)?);
        }
        s.statement_opcodes = statement_opcodes.into_iter().chain(s.setup_ops_no_loop.iter().copied()).collect();
        let mut designator_ops = HashSet::new();
        for name in [
            "STORE_FAST",
            "STORE_NAME",
            "STORE_GLOBAL",
            "STORE_DEREF",
            "STORE_ATTR",
            "STORE_SUBSCR",
            "UNPACK_SEQUENCE",
            "JUMP_ABSOLUTE",
            "UNPACK_EX",
        ] {
            designator_ops.insert(s.attr(name)?);
        }
        s.designator_ops = designator_ops;
        s.jump_if_pop = [s.attr("JUMP_IF_FALSE_OR_POP")?, s.attr("JUMP_IF_TRUE_OR_POP")?].into_iter().collect();
        s.pop_jump_if_pop = [
            s.attr("JUMP_IF_FALSE_OR_POP")?,
            s.attr("JUMP_IF_TRUE_OR_POP")?,
            s.attr("POP_JUMP_IF_TRUE")?,
            s.attr("POP_JUMP_IF_FALSE")?,
        ]
        .into_iter()
        .collect();
        s.statement_opcode_sequences = vec![
            (s.attr("POP_JUMP_IF_FALSE")?, s.attr("JUMP_FORWARD")?),
            (s.attr("POP_JUMP_IF_FALSE")?, s.attr("JUMP_ABSOLUTE")?),
            (s.attr("POP_JUMP_IF_TRUE")?, s.attr("JUMP_FORWARD")?),
            (s.attr("POP_JUMP_IF_TRUE")?, s.attr("JUMP_ABSOLUTE")?),
        ];
        let mut varargs_ops = HashSet::new();
        for name in [
            "BUILD_LIST",
            "BUILD_TUPLE",
            "BUILD_SET",
            "BUILD_SLICE",
            "BUILD_MAP",
            "UNPACK_SEQUENCE",
            "RAISE_VARARGS",
            "CALL_METHOD",
            "BUILD_SET_UNPACK",
            "BUILD_MAP_UNPACK",
            "BUILD_LIST_UNPACK",
            "BUILD_TUPLE_UNPACK",
            "BUILD_CONST_KEY_MAP",
        ] {
            varargs_ops.insert(s.attr(name)?);
        }
        s.varargs_ops = varargs_ops;
        Ok(s)
    }

    /// The name of the Python class of the scanner.
    pub fn class_name(&self) -> String {
        format!("Scanner{}{}{}", if self.is_pypy { "PyPy" } else { "" }, self.version.0, self.version.1)
    }

    /// `self.opc.<name>`, with the `AttributeError` of a module that does not have it.
    pub fn attr(&self, name: &str) -> Result<u32> {
        self.attrs.get(name).copied().ok_or_else(|| {
            Error::Value(format!(
                "AttributeError: module 'xdis.opcodes.{}' has no attribute '{}'",
                self.opc.name, name
            ))
        })
    }

    /// `self.code[i]` with Python's negative indices.
    pub fn code_at(&self, i: i64) -> Result<u32> {
        let n = self.code.len() as i64;
        let k = if i < 0 { n + i } else { i };
        if k < 0 || k >= n {
            return Err(Error::Index("array index out of range".into()));
        }
        Ok(self.code[k as usize] as u32)
    }

    /// `self.prev_op[i]`
    pub fn prev_at(&self, i: i64) -> Result<i64> {
        py_get(&self.prev_op, i)
    }

    /// `self.lines[i]`
    pub fn line_at(&self, i: i64) -> Result<LineTuple> {
        py_get(&self.lines, i)
    }

    /// `self.offset2inst_index[offset]`
    pub fn inst_index(&self, offset: i64) -> Result<usize> {
        self.offset2inst_index.get(&offset).copied().ok_or_else(|| Error::Key(offset.to_string()))
    }

    /// `instruction_size(op, self.opc)`
    fn size(&self, op: u32) -> i64 {
        xdis::instruction_size(op, self.opc)
    }

    /// `Token(...)` of tok.py: `has_extended_arg` turns the offset into `"<offset>_<offset+2>"`,
    /// a token without argument has neither `attr` nor `pattr`, and a missing `op` is looked up
    /// in `opc.opmap` by the kind.
    #[allow(clippy::too_many_arguments)]
    pub fn make_token(
        &self,
        opname: &str,
        attr: Obj,
        pattr: Obj,
        offset: Offset,
        linestart: Option<i64>,
        op: Option<u32>,
        has_arg: bool,
        has_extended_arg: bool,
        tos_str: Option<String>,
        start_offset: Option<i64>,
        optype: Option<&str>,
    ) -> Token {
        let mut t = Token::new(opname);
        t.attr = attr;
        t.pattr = pattr;
        t.has_arg = has_arg;
        t.linestart = linestart;
        t.offset = if has_extended_arg {
            match &offset {
                Offset::Int(i) => Offset::Str(format!("{}_{}", i, i + 2)),
                other => other.clone(),
            }
        } else {
            offset
        };
        t.optype = optype.map(Rc::from);
        t.start_offset = start_offset;
        t.tos_str = tos_str;
        t.has_extended_arg = has_extended_arg;
        if !has_arg {
            t.attr = Obj::None;
            t.pattr = Obj::None;
        }
        t.opc = Some(self.opc.name);
        t.op = match op {
            Some(o) => Some(o),
            None => xdis::opmap(self.opc, opname),
        };
        t
    }

    // ---------------------------------------------------------------- decompyle3/scanner.py

    /// `Scanner.build_instructions`
    pub fn build_instructions(&mut self, co: &Code) -> Result<()> {
        self.code = scan::code_array(co)?;
        // Bytecode(co, self.opc) raises its errors when the instructions are decoded below; the
        // order of the checks is that of Bytecode.__init__ and get_instructions_bytes.
        let instructions = xdis::get_instructions(co, self.opc)?;
        self.build_prev_op()?;
        self.insts = self.remove_extended_args(instructions)?;
        self.lines = self.build_lines_data(co)?;
        self.offset2inst_index = HashMap::new();
        for (i, inst) in self.insts.iter().enumerate() {
            self.offset2inst_index.insert(inst.offset, i);
            let mut offset = inst.offset;
            let mut inst_size = inst.inst_size;
            while inst_size > 0 {
                self.offset2inst_index.insert(offset, i);
                offset += 2;
                inst_size -= 2;
            }
        }
        Ok(())
    }

    /// `Scanner.build_lines_data`
    pub fn build_lines_data(&mut self, co: &Code) -> Result<Vec<LineTuple>> {
        let linestarts = xdis::findlinestarts(co, self.opc, false)?;
        self.linestarts = xdis::linestarts_dict(&linestarts);
        if self.linestarts.is_empty() {
            return Ok(Vec::new());
        }
        let mut lines = Vec::new();
        let mut prev_line_no = linestarts[0].1;
        let mut offset = 0i64;
        for &(start_offset, line_no) in &linestarts[1..] {
            while offset < start_offset {
                lines.push(LineTuple { l_no: prev_line_no, next: start_offset });
                offset += 1;
            }
            prev_line_no = line_no;
        }
        let codelen = self.code.len() as i64;
        while offset < codelen {
            lines.push(LineTuple { l_no: prev_line_no, next: codelen });
            offset += 1;
        }
        Ok(lines)
    }

    /// `Scanner.build_prev_op`
    pub fn build_prev_op(&mut self) -> Result<()> {
        let codelen = self.code.len() as i64;
        let mut prev_op = vec![0i64];
        let mut offset = 0i64;
        while offset < codelen {
            let op = self.code_at(offset)?;
            for _ in 0..self.size(op) {
                prev_op.push(offset);
            }
            offset += self.size(self.code_at(offset)?);
        }
        self.prev_op = prev_op;
        Ok(())
    }

    /// `Scanner.is_jump_forward`
    pub fn is_jump_forward(&self, offset: i64) -> Result<bool> {
        let opname = self.get_inst(offset)?.opname;
        if opname == "JUMP_FORWARD" {
            return Ok(true);
        }
        if opname != "JUMP_ABSOLUTE" {
            return Ok(false);
        }
        Ok(offset < self.get_target(offset)?)
    }

    /// `Scanner.prev_offset`
    pub fn prev_offset(&self, offset: i64) -> Result<i64> {
        let k = self.inst_index(offset)? as i64 - 1;
        Ok(py_get(&self.insts, k)?.offset)
    }

    /// `Scanner.get_inst`: the instruction at an offset, which may be the offset of an
    /// `EXTENDED_ARG` that was removed.
    pub fn get_inst(&self, offset: i64) -> Result<Inst> {
        let ea = self.opc.extended_arg.unwrap_or(0);
        let offset_increment = self.size(ea);
        if !self.offset2inst_index.contains_key(&offset) {
            let inst;
            if self.code_at(offset)? != ea {
                let target_name = py_get(self.opc.opname, self.code_at(offset)? as i64)?;
                let mut next_offset = offset - offset_increment;
                while !self.offset2inst_index.contains_key(&next_offset) {
                    next_offset -= offset_increment;
                    if self.code_at(next_offset)? != ea {
                        return Err(assertion(""));
                    }
                }
                inst = self.insts[self.offset2inst_index[&next_offset]].clone();
                if inst.opname != target_name {
                    return Err(assertion(&inst.repr()));
                }
            } else {
                let mut next_offset = offset + offset_increment;
                let limit = self.code.len() as i64 + offset_increment;
                while !self.offset2inst_index.contains_key(&next_offset) {
                    next_offset += offset_increment;
                    if next_offset > limit {
                        // Python searches forever: no instruction starts at these offsets.
                        return Err(Error::NotImplemented(
                            "decompyle3 Scanner.get_inst loops forever on this code".into(),
                        ));
                    }
                }
                inst = self.insts[self.offset2inst_index[&next_offset]].clone();
            }
            if !inst.has_extended_arg {
                return Err(assertion(""));
            }
            return Ok(inst);
        }
        Ok(self.insts[self.offset2inst_index[&offset]].clone())
    }

    /// `Scanner.get_target`: the jump target of the instruction at an offset, or the offset of
    /// the next instruction.
    pub fn get_target(&self, offset: i64) -> Result<i64> {
        let inst = self.get_inst(offset)?;
        if xdis::is_jump_op(self.opc, inst.opcode) {
            int_of(&inst.argval)
        } else {
            Ok(xdis::next_offset(inst.opcode, self.opc, inst.offset))
        }
    }

    /// `Scanner.get_argument`
    pub fn get_argument(&self, pos: i64) -> Result<i64> {
        Ok(self.code_at(pos + 1)? as i64 + self.code_at(pos + 2)? as i64 * 256)
    }

    /// `Scanner.next_offset`
    pub fn next_offset(&self, op: u32, offset: i64) -> i64 {
        xdis::next_offset(op, self.opc, offset)
    }

    /// `Scanner.first_instr`
    pub fn first_instr(
        &self,
        start: i64,
        end: i64,
        instr: &[u32],
        target: Option<i64>,
        exact: bool,
    ) -> Result<Option<i64>> {
        if !(start >= 0 && end <= self.code.len() as i64) {
            return Err(assertion(""));
        }
        let mut result_offset = None;
        let mut current_distance = self.code.len() as i64;
        let mut offset = start;
        while offset < end {
            let op = self.code_at(offset)?;
            if instr.contains(&op) {
                let Some(target) = target else { return Ok(Some(offset)) };
                let dest = self.get_target(offset)?;
                if dest == target {
                    return Ok(Some(offset));
                } else if !exact {
                    let new_distance = (target - dest).abs();
                    if new_distance < current_distance {
                        current_distance = new_distance;
                        result_offset = Some(offset);
                    }
                }
            }
            offset += self.size(self.code_at(offset)?);
        }
        Ok(result_offset)
    }

    /// `Scanner.last_instr`
    pub fn last_instr(
        &self,
        start: i64,
        end: i64,
        instr: &[u32],
        target: Option<i64>,
        exact: bool,
    ) -> Result<Option<i64>> {
        if !(start >= 0 && end <= self.code.len() as i64) {
            return Ok(None);
        }
        let mut result_offset = None;
        let first = py_get(&self.insts, 0)?.offset;
        let mut current_distance = py_get(&self.insts, -1)?.offset - first;
        let ea = self.opc.extended_arg;
        let mut offset = start;
        while offset < end {
            let op = self.code_at(offset)?;
            if Some(op) == ea {
                // the extended argument is computed but no longer used by get_target
                self.code_at(offset + 1)?;
                offset += self.size(self.code_at(offset)?);
                continue;
            }
            if instr.contains(&op) {
                match target {
                    None => result_offset = Some(offset),
                    Some(target) => {
                        let dest = self.get_target(offset)?;
                        if dest == target {
                            current_distance = 0;
                            result_offset = Some(offset);
                        } else if !exact {
                            let new_distance = (target - dest).abs();
                            if new_distance <= current_distance {
                                current_distance = new_distance;
                                result_offset = Some(offset);
                            }
                        }
                    }
                }
            }
            offset += self.size(self.code_at(offset)?);
        }
        Ok(result_offset)
    }

    /// `Scanner.inst_matches`
    pub fn inst_matches(
        &self,
        start: i64,
        end: i64,
        instr: &HashSet<u32>,
        target: Option<i64>,
        include_beyond_target: bool,
    ) -> Result<Vec<i64>> {
        let first = self.inst_index(start)?;
        let mut result = Vec::new();
        for inst in &self.insts[first..] {
            if instr.contains(&inst.opcode) {
                match target {
                    None => result.push(inst.offset),
                    Some(target) => {
                        let t = self.get_target(inst.offset)?;
                        if include_beyond_target && t >= target {
                            result.push(inst.offset);
                        } else if t == target {
                            result.push(inst.offset);
                        }
                    }
                }
            }
            if inst.offset >= end {
                break;
            }
        }
        Ok(result)
    }

    /// `Scanner.opname_for_offset`
    pub fn opname_for_offset(&self, offset: i64) -> Result<&'static str> {
        py_get(self.opc.opname, self.code_at(offset)? as i64)
    }

    /// `Scanner.op_name`
    pub fn op_name(&self, op: u32) -> Result<&'static str> {
        py_get(self.opc.opname, op as i64)
    }

    /// `Scanner.remove_extended_args`
    pub fn remove_extended_args(&mut self, instructions: Vec<Inst>) -> Result<Vec<Inst>> {
        let mut new_instructions = Vec::new();
        let mut last_was_extarg = false;
        let n = instructions.len();
        let mut starts_line: Option<i64> = None;
        let mut is_jump_target = false;
        let mut offset = 0i64;
        for (i, inst) in instructions.iter().enumerate() {
            if inst.opname == "EXTENDED_ARG" && i + 1 < n && instructions[i + 1].opname != "MAKE_FUNCTION" {
                last_was_extarg = true;
                starts_line = inst.starts_line;
                is_jump_target = inst.is_jump_target;
                offset = inst.offset;
                continue;
            }
            let mut inst = inst.clone();
            if last_was_extarg {
                inst.starts_line = starts_line;
                inst.is_jump_target = is_jump_target;
                inst.offset = offset;
                let new_prev = self.prev_at(instructions[i].offset)?;
                let mut j = py_get(&instructions, i as i64 + 1)?.offset;
                let old_prev = self.prev_at(j)?;
                while self.prev_at(j)? == old_prev && j < n as i64 {
                    py_set(&mut self.prev_op, j, new_prev)?;
                    j += 1;
                }
            }
            last_was_extarg = false;
            new_instructions.push(inst);
        }
        Ok(new_instructions)
    }

    // ------------------------------------------------------- scanners/scanner37base.py

    /// `Scanner37Base.bound_collection_from_tokens`
    pub fn bound_collection_from_tokens(
        &self,
        tokens: &[Node],
        next_tokens: Vec<Node>,
        t: &Node,
        i: usize,
        collection_type: &str,
    ) -> Result<Vec<Node>> {
        let tt = t.tok().unwrap().clone();
        let Some(mut count) = small_int(&tt.attr) else {
            return Err(assertion(""));
        };
        if count > i as i64 {
            return Err(assertion(""));
        }
        if collection_type == "CONST_DICT" {
            count += 1;
        }
        let with_t = |mut v: Vec<Node>| {
            v.push(t.clone());
            v
        };
        if count < 5 {
            return Ok(with_t(next_tokens));
        }
        let collection_start = i as i64 - count;
        for j in collection_start..i as i64 {
            let kind = py_get(tokens, j)?.kind();
            if !matches!(&*kind, "LOAD_CODE" | "LOAD_CONST" | "LOAD_FAST" | "LOAD_GLOBAL" | "LOAD_NAME" | "LOAD_STR") {
                return Ok(with_t(next_tokens));
            }
        }
        let collection_enum = CONST_COLLECTIONS.iter().position(|c| *c == collection_type).ok_or_else(|| {
            Error::Value(format!("{} is not in tuple", repr(&Obj::str(collection_type))))
        })?;
        let keep = next_tokens.len().saturating_sub(count as usize);
        let mut new_tokens: Vec<Node> = next_tokens[..keep].to_vec();
        let start_offset = py_get(tokens, collection_start)?.offset().unwrap();
        new_tokens.push(Node::token(self.make_token(
            "COLLECTION_START",
            Obj::int(collection_enum as i64),
            Obj::str(collection_type),
            Offset::Str(format!("{}_0", start_offset)),
            None,
            None,
            true,
            false,
            None,
            None,
            None,
        )));
        for j in collection_start..i as i64 {
            let tj = py_get(tokens, j)?;
            let tj = tj.tok().unwrap().clone();
            new_tokens.push(Node::token(self.make_token(
                "ADD_VALUE",
                tj.attr.clone(),
                tj.pattr.clone(),
                tj.offset.clone(),
                tj.linestart,
                None,
                true,
                false,
                None,
                None,
                tj.optype.as_deref(),
            )));
        }
        let mut b = self.make_token(
            &format!("BUILD_{}", collection_type),
            tt.attr.clone(),
            tt.pattr.clone(),
            tt.offset.clone(),
            tt.linestart,
            None,
            tt.has_arg,
            false,
            None,
            None,
            None,
        );
        b.opc = tt.opc;
        new_tokens.push(Node::token(b));
        Ok(new_tokens)
    }

    /// `Scanner37Base.ingest`
    pub fn ingest_base(&mut self, co: &Rc<Code>) -> Result<(Vec<Node>, Customize)> {
        self.build_instructions(co)?;

        let mut customize = Customize::new();
        if self.is_pypy {
            customize.insert("PyPy".into(), Obj::int(0));
        }

        // Scan for assertions: LOAD_GLOBAL AssertionError after a POP_JUMP_IF_ whose target
        // follows a RAISE_VARARGS.
        self.load_asserts = HashSet::new();
        let mut tokens: Vec<Node> = Vec::new();
        self.offset2tok_index = HashMap::new();

        let n = self.insts.len();
        for i in 0..n {
            let inst = &self.insts[i];
            let assert_can_follow = inst.opname.starts_with("POP_JUMP_IF_") && i + 2 < n;
            if assert_can_follow {
                let load_global_inst = &self.insts[i + 1];
                if load_global_inst.opname == "LOAD_GLOBAL"
                    && py_eq(&load_global_inst.argval, &Obj::str("AssertionError"))
                    && !matches!(inst.argval, Obj::None)
                {
                    let target = int_of(&inst.argval)?;
                    let lg_offset = load_global_inst.offset;
                    let raise_inst = self.get_inst(self.prev_at(target)?)?;
                    if raise_inst.opname.starts_with("RAISE_VARARGS") {
                        self.load_asserts.insert(lg_offset);
                    }
                }
            }
        }

        let mut last_continue: Option<Node> = None;

        // Combine a JUMP_FORWARD to an extended-argument jump with that jump.
        for i in 0..self.insts.len() {
            let inst = self.insts[i].clone();
            if inst.opname == "JUMP_FORWARD" {
                let jump_inst = self.get_inst(int_of(&inst.argval)?)?;
                if jump_inst.has_extended_arg && jump_inst.opname.starts_with("JUMP") {
                    self.insts[i] = Inst {
                        is_jump_target: inst.is_jump_target,
                        starts_line: inst.starts_line,
                        offset: inst.offset,
                        opname: jump_inst.opname,
                        opcode: jump_inst.opcode,
                        has_arg: jump_inst.has_arg,
                        arg: jump_inst.arg,
                        argval: jump_inst.argval.clone(),
                        argrepr: jump_inst.argrepr.clone(),
                        tos_str: None,
                        optype: jump_inst.optype,
                        inst_size: jump_inst.inst_size,
                        has_extended_arg: inst.has_extended_arg,
                        start_offset: None,
                    };
                }
            }
        }

        // {target offset: [jump offsets]}
        let jump_targets = self.find_jump_targets()?;

        let mut last_op_was_break = false;
        let mut j: usize = 0;
        let make_function = self.attr("MAKE_FUNCTION")?;
        let jump_absolute = self.attr("JUMP_ABSOLUTE")?;
        let n = self.insts.len();

        macro_rules! tokens_append {
            ($tok:expr) => {{
                let token: Token = $tok;
                let key = OffsetKey::from(&token.offset);
                tokens.push(Node::token(token));
                self.offset2tok_index.insert(key, j);
                j += 1;
                if j != tokens.len() {
                    return Err(assertion(""));
                }
            }};
        }

        for i in 0..n {
            let inst = self.insts[i].clone();
            let mut argval = inst.argval.clone();
            let op = inst.opcode;

            if inst.opname == "EXTENDED_ARG" && i + 1 < n && self.insts[i + 1].opcode != make_function {
                continue;
            }

            if let Some(jumps) = jump_targets.get(&inst.offset) {
                let mut jumps = jumps.clone();
                jumps.sort_by(|a, b| b.cmp(a));
                for (jump_idx, &jump_offset) in jumps.iter().enumerate() {
                    let mut come_from_name = "COME_FROM".to_string();
                    let mut opname = self.opname_for_offset(jump_offset)?;
                    if opname == "EXTENDED_ARG" {
                        let k = xdis::next_offset(op, self.opc, jump_offset);
                        opname = self.opname_for_offset(k)?;
                    }
                    if let Some(come_from_type) = opname.strip_prefix("SETUP_") {
                        come_from_name = format!("COME_FROM_{}", come_from_type);
                    } else if self.except_targets.contains_key(&inst.offset) {
                        come_from_name = "COME_FROM_EXCEPT_CLAUSE".into();
                    }
                    let t = self.make_token(
                        &come_from_name,
                        Obj::int(jump_offset),
                        Obj::str(&jump_offset.to_string()),
                        Offset::Str(format!("{}_{}", inst.offset, jump_idx)),
                        None,
                        None,
                        true,
                        false,
                        None,
                        None,
                        Some(inst.optype),
                    );
                    tokens_append!(t);
                }
            }

            let mut pattr = inst.argrepr.clone();
            let mut opname: String = inst.opname.to_string();

            if xdis::is_const(self.opc, op) {
                let const_ = argval.clone();
                if let Obj::Code(c) = &const_ {
                    let co_name = c.name.str_data();
                    let is = |s: &str| co_name.as_deref() == Some(s);
                    if is("<lambda>") {
                        if opname != "LOAD_CONST" {
                            return Err(assertion(""));
                        }
                        opname = "LOAD_LAMBDA".into();
                    } else if is("<genexpr>") {
                        opname = "LOAD_GENEXPR".into();
                    } else if is("<dictcomp>") {
                        opname = "LOAD_DICTCOMP".into();
                    } else if is("<setcomp>") {
                        opname = "LOAD_SETCOMP".into();
                    } else if is("<listcomp>") {
                        opname = "LOAD_LISTCOMP".into();
                    } else {
                        opname = "LOAD_CODE".into();
                    }
                    match co_name {
                        Some(name) => pattr = Obj::str(&format!("<code_object {}>", name)),
                        None => {
                            return Err(Error::Type(format!(
                                "can only concatenate str (not \"{}\") to str",
                                c.name.type_name()
                            )))
                        }
                    }
                } else if const_.is_str() {
                    opname = "LOAD_STR".into();
                } else {
                    // argval, _ = _get_const_info(inst.arg, co.co_consts) gives the same object
                    pattr = const_;
                }
            } else if opname == "IMPORT_NAME" {
                let dot = Obj::str(".");
                let contains = match &inst.argval {
                    Obj::Str(_) | Obj::Unicode2(_) => inst.argval.str_data().unwrap().contains('.'),
                    Obj::Bytes(_) => {
                        return Err(Error::Type("a bytes-like object is required, not 'str'".into()))
                    }
                    Obj::Tuple(v) | Obj::Set(v) | Obj::FrozenSet(v) => v.iter().any(|x| py_eq(x, &dot)),
                    Obj::List(v) => v.borrow().iter().any(|x| py_eq(x, &dot)),
                    Obj::Dict(d) => d.borrow().iter().any(|(k, _)| py_eq(k, &dot)),
                    other => {
                        return Err(Error::Type(format!(
                            "argument of type '{}' is not iterable",
                            other.type_name()
                        )))
                    }
                };
                if contains {
                    opname = "IMPORT_NAME_ATTR".into();
                }
            } else if opname == "LOAD_FAST" && py_eq(&argval, &Obj::str(".0")) {
                opname = "LOAD_ARG".into();
            } else if opname == "MAKE_FUNCTION" || opname == "MAKE_CLOSURE" {
                let mut flags = int_of(&argval)?;
                opname = if flags == 8 {
                    "MAKE_FUNCTION_CLOSURE".into()
                } else if flags == 9 {
                    "MAKE_FUNCTION_CLOSURE_POS".into()
                } else {
                    format!("MAKE_FUNCTION_{}", flags)
                };
                let mut attr = Vec::new();
                for _ in self.make_function_flags.iter() {
                    let bit = flags & 1;
                    attr.push(Obj::int(bit));
                    flags >>= 1;
                }
                let t = self.make_token(
                    &opname,
                    Obj::List(Rc::new(std::cell::RefCell::new(attr))),
                    pattr,
                    Offset::Int(inst.offset),
                    inst.starts_line,
                    Some(op),
                    inst.has_arg,
                    inst.has_extended_arg,
                    None,
                    None,
                    Some(inst.optype),
                );
                tokens_append!(t);
                continue;
            } else if self.varargs_ops.contains(&op) {
                let pos_args = argval.clone();
                if self.is_pypy && !pos_args.truthy() && opname == "BUILD_MAP" {
                    opname = "BUILD_MAP_n".into();
                } else {
                    opname = format!("{}_{}", opname, percent_d(&pos_args)?);
                }
            } else if self.is_pypy && opname == "JUMP_IF_NOT_DEBUG" {
                customize.insert(opname.clone(), Obj::int(0));
            } else if opname == "UNPACK_EX" {
                let a = int_of(&argval)?;
                let before_args = a & 0xFF;
                let after_args = (a >> 8) & 0xFF;
                pattr = Obj::str(&format!("{} before vararg, {} after", before_args, after_args));
                argval = Obj::tuple(vec![Obj::int(before_args), Obj::int(after_args)]);
                opname = format!("{}_{}+{}", opname, before_args, after_args);
            } else if op == jump_absolute {
                // JUMP_LOOP, BREAK_LOOP, CONTINUE or JUMP_FORWARD
                pattr = argval.clone();
                let target = int_of(&inst.argval)?;
                if target <= inst.offset {
                    let next_inst = py_get(&self.insts, i as i64 + 1)?;
                    let next_opname = next_inst.opname;
                    let target_inst = &self.insts[self.inst_index(target)?];
                    let is_continue = target_inst.opname == "FOR_ITER"
                        && matches!(next_inst.opname, "JUMP_FORWARD" | "JUMP_ABSOLUTE");

                    if self.version < (3, 8)
                        && (is_continue
                            || (self.stmts.contains(&inst.offset)
                                && (inst.starts_line.is_some_and(|l| l != 0)
                                    && !self.not_continue_follow.contains(&next_opname))))
                    {
                        opname = "CONTINUE".into();
                    } else {
                        opname = "JUMP_LOOP".into();
                        let argval_i = int_of(&argval)?;
                        let last = py_get(&tokens, -1)?;
                        let last_is_jump_loop = last.is("JUMP_LOOP");
                        if last_is_jump_loop && int_of(&last.attr())? <= argval_i {
                            let prev = py_get(&tokens, -2)?;
                            if prev.is("BREAK_LOOP") {
                                tokens.pop();
                                j -= 1;
                            } else if prev.is("POP_TOP")
                                && (is_continue && !py_eq(&next_inst.argval, &last.attr()))
                            {
                                last.set_kind("BREAK_LOOP");
                            } else {
                                last.set_kind("CONTINUE");
                                last_continue = Some(last.clone());
                            }
                        } else if let Some(lc) = &last_continue {
                            if last.is("JUMP_LOOP") {
                                let last_attr = int_of(&last.attr())?;
                                if int_of(&lc.attr())? <= last_attr {
                                    let lc_offset = lc.offset().unwrap();
                                    let greater = match &lc_offset {
                                        Offset::Int(o) => *o > last_attr,
                                        Offset::Str(_) => {
                                            return Err(Error::Type(
                                                "'>' not supported between instances of 'str' and 'int'".into(),
                                            ))
                                        }
                                    };
                                    if greater {
                                        py_get(&tokens, -2)?.set_kind("BREAK_LOOP");
                                    }
                                }
                            }
                        }
                    }
                    if last_op_was_break && opname == "CONTINUE" {
                        last_op_was_break = false;
                        continue;
                    }
                } else {
                    opname = "JUMP_FORWARD".into();
                }
            } else if opname.starts_with("POP_JUMP_IF_") && !inst.jumps_forward()? {
                opname.push_str("_LOOP");
            } else if self.load_asserts.contains(&inst.offset) {
                opname = "LOAD_ASSERT".into();
            }

            last_op_was_break = opname == "BREAK_LOOP";
            let t = self.make_token(
                &opname,
                argval,
                pattr,
                Offset::Int(inst.offset),
                inst.starts_line,
                Some(op),
                inst.has_arg,
                inst.has_extended_arg,
                inst.tos_str.clone(),
                inst.start_offset,
                None,
            );
            tokens_append!(t);
            if opname == "CONTINUE" {
                last_continue = tokens.last().cloned();
            }
        }
        Ok((tokens, customize))
    }

    /// `Scanner37Base.find_jump_targets`: the offsets that are jumped to, with the offsets of
    /// the jumps, where COME_FROM tokens are inserted.
    pub fn find_jump_targets(&mut self) -> Result<IndexMap<i64, Vec<i64>>> {
        let n = self.code.len() as i64;
        self.structs = vec![Struct { kind: "root".into(), start: 0, end: n - 1 }];
        self.loops = Vec::new();
        self.fixed_jumps = IndexMap::new();
        self.except_targets = IndexMap::new();
        self.ignore_if = HashSet::new();
        self.build_statement_indices()?;
        self.not_continue = HashSet::new();
        self.return_end_ifs = HashSet::new();
        self.setup_loop_targets = IndexMap::new();
        self.setup_loops = IndexMap::new();

        let for_iter = self.attr("FOR_ITER")?;
        let end_finally = self.attr("END_FINALLY")?;
        let mut targets: IndexMap<i64, Vec<i64>> = IndexMap::new();
        for i in 0..self.insts.len() {
            let offset = self.insts[i].offset;
            let op = self.insts[i].opcode;
            self.detect_control_flow(offset, i)?;
            let inst = &self.insts[i];
            if inst.has_arg {
                let label = if inst.is_jump() && op != for_iter {
                    match &inst.argval {
                        Obj::None => None,
                        v => Some(int_of(v)?),
                    }
                } else {
                    self.fixed_jumps.get(&offset).copied()
                };
                if let Some(label) = label {
                    if label != -1 {
                        targets.entry(label).or_default().push(offset);
                    }
                }
            } else if op == end_finally && self.fixed_jumps.contains_key(&offset) {
                let label = self.fixed_jumps[&offset];
                targets.entry(label).or_default().push(offset);
            }
        }
        Ok(targets)
    }

    /// `Scanner37Base.build_statement_indices`
    pub fn build_statement_indices(&mut self) -> Result<()> {
        let start = 0i64;
        let end = self.code.len() as i64;
        let codelen = end;

        let prelim = self.inst_matches(start, end, &self.statement_opcodes, None, false)?;
        let mut stmts: HashSet<i64> = prelim.iter().copied().collect();

        let mut pass_stmts: HashSet<i64> = HashSet::new();
        let sequences = self.statement_opcode_sequences.clone();
        for sequence in &sequences {
            let seq = [sequence.0, sequence.1];
            let mut pos = start;
            let limit = end - (seq.len() as i64 + 1);
            while pos < limit {
                let mut i = pos;
                let mut matched = true;
                for &elem in &seq {
                    if elem != self.code_at(i)? {
                        matched = false;
                        break;
                    }
                    i += self.size(self.code_at(i)?);
                }
                if matched {
                    let k = self.prev_at(i)?;
                    stmts.insert(k);
                    pass_stmts.insert(k);
                }
                pos += self.size(self.code_at(pos)?);
            }
        }

        let stmt_offset_list: Vec<i64> = if !pass_stmts.is_empty() {
            let mut v: Vec<i64> = stmts.iter().copied().collect();
            v.sort();
            v
        } else {
            prelim
        };
        let jump_absolute = self.attr("JUMP_ABSOLUTE")?;
        let list_append = self.attr("LIST_APPEND")?;
        let pop_top = self.attr("POP_TOP")?;
        let rot_two = self.attr("ROT_TWO")?;
        let for_iter = self.attr("FOR_ITER")?;
        let mut slist: Vec<i64> = Vec::new();
        let mut last_stmt_offset = -1i64;
        let mut i = 0i64;
        for &stmt_offset in &stmt_offset_list {
            let code = self.code_at(stmt_offset)?;
            if code == jump_absolute && !pass_stmts.contains(&stmt_offset) {
                let target = self.get_target(stmt_offset)?;
                if target > stmt_offset || self.line_at(last_stmt_offset)?.l_no == self.line_at(stmt_offset)?.l_no {
                    if !stmts.remove(&stmt_offset) {
                        return Err(Error::Key(stmt_offset.to_string()));
                    }
                    continue;
                }
                let mut j = self.prev_at(stmt_offset)?;
                while self.code_at(j)? == jump_absolute && j > 0 {
                    j = self.prev_at(j)?;
                }
                if self.code_at(j)? == list_append {
                    if !stmts.remove(&stmt_offset) {
                        return Err(Error::Key(stmt_offset.to_string()));
                    }
                    continue;
                }
            } else if code == pop_top && self.code_at(self.prev_at(stmt_offset)?)? == rot_two {
                if !stmts.remove(&stmt_offset) {
                    return Err(Error::Key(stmt_offset.to_string()));
                }
                continue;
            } else if self.designator_ops.contains(&code) {
                let mut j = self.prev_at(stmt_offset)?;
                while self.designator_ops.contains(&self.code_at(j)?) {
                    let k = self.prev_at(j)?;
                    if k == j {
                        // Python loops forever: prev_op[j] == j
                        return Err(Error::NotImplemented(
                            "decompyle3 build_statement_indices loops forever on this code".into(),
                        ));
                    }
                    j = k;
                }
                if self.code_at(j)? == for_iter {
                    if !stmts.remove(&stmt_offset) {
                        return Err(Error::Key(stmt_offset.to_string()));
                    }
                    continue;
                }
            }
            for _ in 0..(stmt_offset - i).max(0) {
                slist.push(stmt_offset);
            }
            last_stmt_offset = stmt_offset;
            i = stmt_offset;
        }
        let fill = (codelen - slist.len() as i64).max(0);
        for _ in 0..fill {
            slist.push(codelen);
        }
        self.stmts = stmts;
        self.next_stmt = slist;
        Ok(())
    }

    /// `Scanner37Base.detect_control_flow`: detect the block structures and their boundaries
    /// to fix optimized jumps.
    pub fn detect_control_flow(&mut self, offset: i64, inst_index: usize) -> Result<()> {
        let inst = self.insts[inst_index].clone();
        let op = inst.opcode;

        // the innermost parent structure of the offset
        let mut parent = self.structs[0].clone();
        let mut start = parent.start;
        let mut end = parent.end;
        for s in &self.structs {
            if s.start <= offset && offset < s.end && s.start >= start && s.end <= end {
                start = s.start;
                end = s.end;
                parent = s.clone();
            }
        }

        let pre38 = self.version < (3, 8);
        if pre38 && op == self.attr("SETUP_LOOP")? {
            return self.detect_setup_loop(offset, &inst, &parent, start);
        } else if self.pop_jump_tf.contains(&op) {
            let target = int_of(&inst.argval)?;
            self.fixed_jumps.insert(offset, target);
        } else if !pre38 && inst.is_jump() {
            let target = int_of(&inst.argval)?;
            self.fixed_jumps.insert(offset, target);
        } else if pre38 && op == self.attr("SETUP_EXCEPT")? {
            let target = self.get_target(offset)?;
            let end = restrict_to_parent(target, &parent);
            self.fixed_jumps.insert(offset, end);
        } else if pre38 && op == self.attr("POP_EXCEPT")? {
            let next_offset = xdis::next_offset(op, self.opc, offset);
            let target = self.get_target(next_offset)?;
            if target > next_offset {
                let next_op = self.code_at(next_offset)?;
                if self.attr("JUMP_ABSOLUTE")? == next_op
                    && self.attr("END_FINALLY")? != self.code_at(xdis::next_offset(next_op, self.opc, next_offset))?
                {
                    self.fixed_jumps.insert(next_offset, target);
                    self.except_targets.insert(target, next_offset);
                }
            }
        } else if op == self.attr("SETUP_FINALLY")? {
            let target = self.get_target(offset)?;
            let end = restrict_to_parent(target, &parent);
            self.fixed_jumps.insert(offset, end);
        } else if self.jump_if_pop.contains(&op) {
            let target = self.get_target(offset)?;
            if target > offset {
                let jump_forward = self.attr("JUMP_FORWARD")?;
                let unop_target = self.last_instr(offset, target, &[jump_forward], Some(target), true)?;
                let fixed = match unop_target {
                    Some(u) if u != 0 && self.code_at(u + 3)? != self.attr("ROT_TWO")? => u,
                    _ => restrict_to_parent(target, &parent),
                };
                self.fixed_jumps.insert(offset, fixed);
            }
        } else if op == self.attr("RETURN_VALUE")? {
            // In RETURN_VALUE, JUMP_ABSOLUTE, RETURN_VALUE is never RETURN_END_IF
            let next_offset = xdis::next_offset(op, self.opc, offset);
            if next_offset < self.code.len() as i64
                && self.code_at(next_offset)? == self.attr("JUMP_ABSOLUTE")?
                && self.return_end_ifs.contains(&offset)
            {
                self.return_end_ifs.remove(&offset);
            }
        } else if op == self.attr("JUMP_FORWARD")? {
            // JUMP_FORWARD x, [non-jump, insns], RETURN_VALUE, x: RETURN_VALUE is not RETURN_END_IF
            let rtarget = self.get_target(offset)?;
            let rtarget_prev = self.prev_at(rtarget)?;
            if self.code_at(rtarget_prev)? == self.attr("RETURN_VALUE")? && self.return_end_ifs.contains(&rtarget_prev) {
                let mut i = rtarget_prev;
                while i != offset {
                    // op3.JUMP_FORWARD, op3.JUMP_ABSOLUTE of opcode_37
                    if [110, 113].contains(&self.code_at(i)?) {
                        return Ok(());
                    }
                    i = self.prev_at(i)?;
                }
                self.return_end_ifs.remove(&rtarget_prev);
            }
        }
        Ok(())
    }

    /// The `SETUP_LOOP` case of `detect_control_flow` (Python 3.7): categorize the loop as
    /// `for`, `while` or `while 1` and find its end.
    fn detect_setup_loop(&mut self, offset: i64, inst: &Inst, parent: &Struct, start: i64) -> Result<()> {
        let jump_absolute = self.attr("JUMP_ABSOLUTE")?;
        let return_value = self.attr("RETURN_VALUE")?;
        let pop_block = self.attr("POP_BLOCK")?;
        let start = start + inst.inst_size;
        let mut target = self.get_target(offset)?;
        let mut end = restrict_to_parent(target, parent);
        self.setup_loops.insert(target, offset);
        if target != end {
            self.fixed_jumps.insert(offset, end);
        }
        let next_line_byte = self.line_at(offset)?.next;
        let mut jump_back = self.last_instr(start, end, &[jump_absolute], Some(next_line_byte), false)?;
        let jump_forward_offset = match jump_back {
            Some(jb) if jb != 0 => Some(xdis::next_offset(self.code_at(jb)?, self.opc, jb)),
            _ => None,
        };
        let return_val_offset1 = self.prev_at(self.prev_at(end)?)?;
        if let (Some(jb), Some(jfo)) = (jump_back.filter(|&v| v != 0), jump_forward_offset) {
            if jb != self.prev_at(end)? && self.is_jump_forward(jfo)? {
                let c = self.code_at(self.prev_at(end)?)?;
                if c == return_value || (c == pop_block && self.code_at(return_val_offset1)? == return_value) {
                    jump_back = None;
                }
            }
        }
        let loop_type: &str;
        let jump_back: i64 = if !truthy(jump_back) {
            // loop suite ends in return
            let jb = self.last_instr(start, end, &[return_value], None, true)?;
            let Some(jb) = jb.filter(|&v| v != 0) else { return Ok(()) };
            let jb_inst = self.get_inst(jb)?;
            let jump_back = self.next_offset(jb_inst.opcode, jb);
            let mut if_offset = None;
            if !self.pop_jump_tf.contains(&self.code_at(self.prev_at(next_line_byte)?)?) {
                if_offset = Some(self.prev_at(next_line_byte)?);
            }
            if truthy(if_offset) {
                loop_type = "while";
                self.ignore_if.insert(if_offset.unwrap());
            } else {
                loop_type = "for";
            }
            target = next_line_byte;
            end = xdis::next_offset(self.code_at(jump_back)?, self.opc, jump_back);
            jump_back
        } else {
            let mut jb_opt = jump_back;
            if self.get_target(jump_back.unwrap())? >= next_line_byte {
                jb_opt = self.last_instr(start, end, &[jump_absolute], Some(start), false)?;
            }
            // get_inst(None) indexes the code with None
            let Some(mut jb) = jb_opt else {
                return Err(Error::Type("array indices must be integers".into()));
            };
            let jb_inst = self.get_inst(jb)?;
            let jb_next_offset = self.next_offset(jb_inst.opcode, jb);
            if end > jb_next_offset && self.is_jump_forward(end)? {
                if self.is_jump_forward(jb_next_offset)? && self.get_target(jb_next_offset)? == self.get_target(end)? {
                    self.fixed_jumps.insert(offset, jb_next_offset);
                    end = jb_next_offset;
                }
            } else if target < offset {
                self.fixed_jumps.insert(offset, jb_next_offset);
                end = jb_next_offset;
            }
            target = self.get_target(jb)?;
            let c = self.code_at(target)?;
            if c == self.attr("FOR_ITER")? || c == self.attr("GET_ITER")? {
                loop_type = "for";
            } else {
                let test = self.prev_at(next_line_byte)?;
                if test == offset {
                    loop_type = "while 1";
                } else {
                    loop_type = "while";
                    if xdis::is_jump_op(self.opc, self.code_at(test)?) {
                        self.ignore_if.insert(test);
                        let test_target = self.get_target(test)?;
                        if test_target > jb + 3 {
                            jb = test_target;
                        }
                    }
                }
            }
            self.not_continue.insert(jb);
            jb
        };
        self.loops.push(target);
        self.structs.push(Struct { kind: format!("{}-loop", loop_type), start: target, end: jump_back });
        let after_jump_offset = xdis::next_offset(self.code_at(jump_back)?, self.opc, jump_back);
        if after_jump_offset != end {
            self.structs.push(Struct { kind: format!("{}-else", loop_type), start: after_jump_offset, end });
        }
        Ok(())
    }

    /// `Scanner37Base.next_except_jump`. decompyle3 never calls it; the last loop refers to
    /// `self.setup_opts_no_loop`, which does not exist.
    pub fn next_except_jump(&mut self, start: i64) -> Result<Option<i64>> {
        if self.code_at(start)? == self.attr("DUP_TOP")? {
            let pjif = self.attr("POP_JUMP_IF_FALSE")?;
            let except_match = self.first_instr(start, self.code.len() as i64, &[pjif], None, true)?;
            if let Some(em) = except_match.filter(|&v| v != 0) {
                let jmp = self.prev_at(self.get_target(em)?)?;
                self.ignore_if.insert(em);
                self.not_continue.insert(jmp);
                return Ok(Some(jmp));
            }
        }
        let end_finally = self.attr("END_FINALLY")?;
        let mut count_end_finally = 0;
        let count_setup = 0;
        let mut i = start;
        let n = self.code.len() as i64;
        while i < n {
            let op = self.code_at(i)?;
            if op == end_finally {
                if count_end_finally == count_setup {
                    let p = self.code_at(self.prev_at(i)?)?;
                    if ![self.attr("JUMP_ABSOLUTE")?, self.attr("JUMP_FORWARD")?, self.attr("RETURN_VALUE")?].contains(&p) {
                        return Err(assertion(""));
                    }
                    let k = self.prev_at(i)?;
                    self.not_continue.insert(k);
                    return Ok(Some(k));
                }
                count_end_finally += 1;
            } else {
                return Err(Error::Value(format!(
                    "AttributeError: '{}' object has no attribute 'setup_opts_no_loop'",
                    self.class_name()
                )));
            }
            i += self.size(self.code_at(i)?);
        }
        Ok(None)
    }

    // ------------------------------------------------------------ scanners/scanner37.py

    /// `Scanner37.ingest`
    pub fn ingest37(&mut self, co: &Rc<Code>) -> Result<(Vec<Node>, Customize)> {
        let (tokens, customize) = self.ingest_base(co)?;
        let tokens = self.ingest37_post(tokens)?;
        Ok((tokens, customize))
    }

    /// The part of `Scanner37.ingest` after `Scanner37Base.ingest`: constant collections and
    /// the kinds of the instructions with argument counts.
    pub fn ingest37_post(&mut self, tokens: Vec<Node>) -> Result<Vec<Node>> {
        let mut new_tokens: Vec<Node> = Vec::new();
        for (i, t) in tokens.iter().enumerate() {
            let (op, kind, attr) = {
                let tt = t.tok().unwrap();
                (tt.op, tt.kind.clone(), tt.attr.clone())
            };
            let collections =
                [self.attr("BUILD_CONST_KEY_MAP")?, self.attr("BUILD_LIST")?, self.attr("BUILD_SET")?];
            if op.is_some_and(|o| collections.contains(&o)) {
                let collection_type = if kind.starts_with("BUILD_CONST_KEY_MAP") {
                    "DICT".to_string()
                } else {
                    match kind.split('_').nth(1) {
                        Some(s) => s.to_string(),
                        None => return Err(list_index_error()),
                    }
                };
                new_tokens =
                    self.bound_collection_from_tokens(&tokens, new_tokens, t, i, &format!("CONST_{}", collection_type))?;
                continue;
            }
            let is = |name: &str| -> Result<bool> { Ok(op.is_some() && op == Some(self.attr(name)?)) };
            if is("CALL_FUNCTION_EX")? && (bitand(&attr, 1)?) {
                t.set_kind("CALL_FUNCTION_EX_KW");
            } else if is("BUILD_STRING")? {
                t.set_kind(&format!("BUILD_STRING_{}", to_str(&attr)));
            } else if is("CALL_FUNCTION_KW")? {
                t.set_kind(&format!("CALL_FUNCTION_KW_{}", to_str(&attr)));
            } else if is("FORMAT_VALUE")? {
                if bitand(&attr, 4)? {
                    t.set_kind("FORMAT_VALUE_ATTR");
                }
            } else if is("BUILD_MAP_UNPACK_WITH_CALL")? {
                t.set_kind(&format!("BUILD_MAP_UNPACK_WITH_CALL_{}", percent_d(&attr)?));
            } else if !self.is_pypy && is("BUILD_TUPLE_UNPACK_WITH_CALL")? {
                t.set_kind(&format!("BUILD_TUPLE_UNPACK_WITH_CALL_{}", percent_d(&attr)?));
            }
            new_tokens.push(t.clone());
        }
        Ok(new_tokens)
    }

    // ------------------------------------------------------------ scanners/scanner38.py

    /// `Scanner38.ingest` for 3.8 and `Scanner37.ingest` for 3.7: the tokens of a code object
    /// and the `customize` dictionary.
    pub fn ingest(&mut self, co: &Rc<Code>) -> Result<(Vec<Node>, Customize)> {
        let (tokens, customize) = self.ingest37(co)?;
        if self.version >= (3, 8) {
            let tokens = self.ingest38_post(tokens)?;
            return Ok((tokens, customize));
        }
        Ok((tokens, customize))
    }

    /// The part of `Scanner38.ingest` after `Scanner37.ingest`: jumps out of loops become
    /// `BREAK_LOOP`.
    pub fn ingest38_post(&mut self, tokens: Vec<Node>) -> Result<Vec<Node>> {
        // the key is the start of the loop, the value where the loop ends
        let mut jump_back_targets: HashMap<i64, Offset> = HashMap::new();
        for token in &tokens {
            if token.is("JUMP_LOOP") {
                jump_back_targets.insert(int_of(&token.attr())?, token.offset().unwrap());
            }
        }
        let mut loop_ends: Vec<i64> = Vec::new();
        let last_end = |tokens: &[Node]| -> Result<i64> {
            let last = py_get(tokens, tokens.len() as i64 - 1)?;
            let o = last.offset().unwrap();
            Ok(off2int(&o, true)? + 10)
        };
        let mut next_end = last_end(&tokens)?;

        let mut new_tokens = Vec::new();
        for token in &tokens {
            let opname = token.kind();
            let offset = token.offset().unwrap();
            if off2int(&offset, false)? == next_end {
                if loop_ends.pop().is_none() {
                    return Err(Error::Index("pop from empty list".into()));
                }
                next_end = match loop_ends.last() {
                    Some(&e) => e,
                    None => last_end(&tokens)?,
                };
            }

            if let Offset::Int(o) = &offset {
                if let Some(end) = jump_back_targets.get(o) {
                    next_end = off2int(end, false)?;
                    loop_ends.push(next_end);
                }
            }

            // Turn JUMP opcodes into "BREAK_LOOP" opcodes.
            if (&*opname == "JUMP_FORWARD" || &*opname == "JUMP_ABSOLUTE") && !loop_ends.is_empty() {
                let jump_target = int_of(&token.attr())?;
                if jump_target > *loop_ends.last().unwrap() {
                    token.set_kind("BREAK_LOOP");
                } else {
                    if &*opname == "JUMP_ABSOLUTE" && jump_target <= next_end {
                        new_tokens.push(token.clone());
                        continue;
                    }
                    let mut jump_back_index = self.inst_index(off2int(&offset, false)?)? as i64;
                    if jump_back_index + 1 < self.insts.len() as i64
                        && self.insts[(jump_back_index + 1) as usize].opname == "JUMP_LOOP"
                    {
                        jump_back_index += 1;
                    } else {
                        jump_back_index -= 1;
                    }
                    let jump_back_inst = py_get(&self.insts, jump_back_index)?;
                    let break_loop = jump_back_inst.starts_line.is_some_and(|l| l != 0)
                        && !matches!(jump_back_inst.opname, "JUMP_LOOP" | "COMPARE_OP" | "POP_EXCEPT");
                    let token_off = off2int(&offset, true)?;
                    if break_loop
                        || (jump_back_inst.opname == "JUMP_LOOP" && int_of(&jump_back_inst.argval)? < token_off)
                    {
                        token.set_kind("BREAK_LOOP");
                    }
                }
            }
            new_tokens.push(token.clone());
        }
        Ok(new_tokens)
    }
}

/// `"%d" % value`
fn percent_d(o: &Obj) -> Result<String> {
    match o {
        Obj::Int(v) | Obj::Long(v) => Ok(v.to_string()),
        Obj::Bool(b) => Ok((*b as u8).to_string()),
        Obj::Float(f) if f.is_finite() => Ok(format!("{}", f.trunc() as i64)),
        other => Err(Error::Type(format!("%d format: a real number is required, not {}", other.type_name()))),
    }
}

/// `value & mask` as a truth value.
fn bitand(o: &Obj, mask: i64) -> Result<bool> {
    match o.as_bigint() {
        Some(v) => Ok((v & num_bigint::BigInt::from(mask)) != num_bigint::BigInt::from(0)),
        None => Err(Error::Type(format!("unsupported operand type(s) for &: '{}' and 'int'", o.type_name()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::stage;
    use serde_json::{json, Value as Json};

    /// The class name and `str()` of the exception that an error stands for.
    fn class_and_message(e: &Error) -> (String, String) {
        let m = e.message();
        // pylib::dis writes an AssertionError without message as Value("AssertionError")
        if m == "AssertionError" {
            return ("AssertionError".into(), String::new());
        }
        for prefix in ["AttributeError", "AssertionError", "RuntimeError", "ImportError", "ModuleNotFoundError"] {
            if let Some(rest) = m.strip_prefix(&format!("{}: ", prefix)) {
                return (prefix.to_string(), rest.to_string());
            }
        }
        (e.python_name().to_string(), m.to_string())
    }

    /// Replaces the memory addresses in code object representations (`at 0x...`).
    fn scrub(s: &str) -> String {
        let mut out = String::new();
        let mut rest = s;
        while let Some(k) = rest.find(" at 0x") {
            out.push_str(&rest[..k + 6]);
            rest = &rest[k + 6..];
            let hex_len = rest.chars().take_while(|c| c.is_ascii_hexdigit()).count();
            rest = &rest[hex_len..];
        }
        out.push_str(rest);
        out
    }

    fn scrub_json(j: &Json) -> Json {
        match j {
            Json::String(s) => Json::String(scrub(s)),
            Json::Array(a) => Json::Array(a.iter().map(scrub_json).collect()),
            Json::Object(m) => Json::Object(m.iter().map(|(k, v)| (k.clone(), scrub_json(v))).collect()),
            other => other.clone(),
        }
    }

    fn encode_inst(i: &Inst, paths: &[(*const (), Vec<usize>)]) -> Json {
        json!({
            "opname": i.opname, "opcode": i.opcode, "arg": i.arg,
            "argval": stage::encode_obj(&i.argval, paths), "argrepr": stage::encode_obj(&i.argrepr, paths),
            "offset": i.offset, "starts_line": i.starts_line, "is_jump_target": i.is_jump_target,
            "has_arg": i.has_arg, "optype": i.optype, "inst_size": i.inst_size,
            "has_extended_arg": i.has_extended_arg, "tos_str": i.tos_str, "start_offset": i.start_offset,
        })
    }

    /// Compares the state after a stage with a dump entry; formats the tokens first, as the
    /// dump does (with the side effect of `Token.format`). Returns the first difference.
    fn compare(
        scanner: &Scanner,
        tokens: &[Node],
        customize: &Customize,
        entry: &Json,
        paths: &[(*const (), Vec<usize>)],
    ) -> Option<String> {
        let expected = entry["tokens"].as_array().unwrap();
        let mut got = Vec::new();
        let mut formats = Vec::new();
        for t in tokens {
            let f = match super::super::tok::try_format(&t.tok().unwrap(), "", None) {
                Ok(s) => json!(s),
                Err(e) => {
                    let (c, m) = class_and_message(&e);
                    json!({"error": c, "message": m})
                }
            };
            formats.push(f);
            super::super::tok::apply_format_side_effect(&mut t.tok_mut().unwrap()).unwrap();
            got.push(stage::encode_token(&t.tok().unwrap(), paths));
        }
        if got.len() != expected.len() {
            let gk: Vec<String> = tokens.iter().map(|t| t.kind().to_string()).collect();
            let ek: Vec<&str> = expected.iter().map(|t| t["kind"].as_str().unwrap()).collect();
            return Some(format!("token count {} != {}\n  got {:?}\n  exp {:?}", got.len(), expected.len(), gk, ek));
        }
        for (k, (g, e)) in got.iter().zip(expected.iter()).enumerate() {
            let en = stage::normalize(e);
            if scrub_json(g) != scrub_json(&en) {
                return Some(format!("token {}: got {} expected {}", k, g, en));
            }
            let ef = &e["format"];
            if scrub_json(&formats[k]) != scrub_json(ef) {
                return Some(format!("format {}: got {} expected {}", k, formats[k], ef));
            }
        }
        let mut gc: Vec<(String, i64)> = customize.iter().map(|(k, v)| (k.clone(), crate::pylib::obj::small_int(v).unwrap_or(0))).collect();
        gc.sort();
        let mut ec: Vec<(String, i64)> = entry["customize"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_i64().unwrap()))
            .collect();
        ec.sort();
        if gc != ec {
            return Some(format!("customize {:?} != {:?}", gc, ec));
        }
        let ei = entry["insts"].as_array().unwrap();
        if ei.len() != scanner.insts.len() {
            return Some(format!("inst count {} != {}", scanner.insts.len(), ei.len()));
        }
        for (k, (g, e)) in scanner.insts.iter().zip(ei.iter()).enumerate() {
            let g = encode_inst(g, paths);
            if scrub_json(&g) != scrub_json(e) {
                return Some(format!("inst {}: got {} expected {}", k, g, e));
            }
        }
        let mut go: Vec<(i64, i64)> = scanner.offset2inst_index.iter().map(|(k, v)| (*k, *v as i64)).collect();
        go.sort();
        let mut eo: Vec<(i64, i64)> = entry["offset2inst_index"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (p[0].as_i64().unwrap(), p[1].as_i64().unwrap()))
            .collect();
        eo.sort();
        if go != eo {
            return Some("offset2inst_index differs".into());
        }
        None
    }

    fn compare_error(e: &Error, entry: &Json) -> Option<String> {
        let (c, m) = class_and_message(e);
        match (entry.get("error"), entry.get("message")) {
            (Some(ec), Some(em)) if ec.as_str() == Some(&c) && em.as_str() == Some(&m) => None,
            _ => Some(format!("error {}: {} expected {:?}: {:?}", c, m, entry.get("error"), entry.get("message"))),
        }
    }

    /// Runs the scanner on every `ingest` entry of the stage dumps of a name; returns (passed,
    /// failed) entries.
    fn run(name: &str) -> (usize, usize, Vec<String>) {
        let lines = stage::load(name);
        let (mut pass, mut fail) = (0, 0);
        let mut failures = Vec::new();
        for line in &lines {
            let data = stage::hex(line["input"].as_str().unwrap());
            let codes = crate::pylib::decompile::extract_code_from_buffer(&data, None).unwrap();
            let pycode = &codes[0];
            let root = pycode.container.clone();
            let paths = stage::code_paths(&root);
            let mut v2 = (pycode.version[0], pycode.version.get(1).copied().unwrap_or(0));
            let mut is_pypy = pycode.is_pypy;
            // the dumps of decompile_scanner_dump.py name the scanner that ran
            if let Some(v) = line.get("version") {
                v2 = (v[0].as_u64().unwrap() as u32, v[1].as_u64().unwrap() as u32);
                is_pypy = line["is_pypy"].as_bool().unwrap();
            }
            let mut scanner = Scanner::new(v2, is_pypy).unwrap();
            if line.get("hang").is_some() {
                // Python loops forever on one of the code objects: the port must refuse
                let mut refused = false;
                for (_, path) in &paths {
                    let p = json!(path);
                    if let Obj::Code(co) = stage::code_at(&root, &p) {
                        if let Err(Error::NotImplemented(_)) = scanner.ingest(&co) {
                            refused = true;
                            break;
                        }
                    }
                }
                if refused {
                    pass += 1;
                } else {
                    fail += 1;
                    failures.push(format!("{}: Python hangs, the port does not", line["id"]));
                }
                continue;
            }
            let entries = line["ingest"].as_array().unwrap();
            let per = if v2 >= (3, 8) { 2 } else { 1 };
            let mut k = 0;
            while k < entries.len() {
                let group = &entries[k..(k + per).min(entries.len())];
                k += per;
                let path = &group[0]["code"];
                if path.is_null() {
                    continue;
                }
                let co = match stage::code_at(&root, path) {
                    Obj::Code(c) => c,
                    _ => panic!("not code"),
                };
                let id = line["id"].as_str().map(|s| s.to_string()).unwrap_or_else(|| line["id"].to_string());
                let mut report = |msg: Option<String>, n: usize| {
                    if let Some(m) = msg {
                        fail += n;
                        if failures.len() < 40 {
                            failures.push(format!("{} {}: {}", id, path, m));
                        }
                    } else {
                        pass += n;
                    }
                };
                let r37 = scanner.ingest_base(&co).and_then(|(t, c)| Ok((scanner.ingest37_post(t)?, c)));
                match r37 {
                    Err(e) => {
                        if matches!(e, Error::NotImplemented(_)) {
                            report(Some(format!("not implemented: {}", e.message())), group.len());
                            continue;
                        }
                        let mut msg = None;
                        for g in group {
                            if let Some(m) = compare_error(&e, g) {
                                msg = Some(m);
                            }
                        }
                        report(msg, group.len());
                    }
                    Ok((tokens, customize)) => {
                        report(compare(&scanner, &tokens, &customize, &group[0], &paths), 1);
                        if per == 2 && group.len() == 2 {
                            match scanner.ingest38_post(tokens) {
                                Err(e) => report(compare_error(&e, &group[1]), 1),
                                Ok(tokens) => report(compare(&scanner, &tokens, &customize, &group[1], &paths), 1),
                            }
                        }
                    }
                }
            }
        }
        (pass, fail, failures)
    }

    fn check(name: &str) {
        let (pass, fail, failures) = run(name);
        for f in &failures {
            eprintln!("{}", f);
        }
        eprintln!("decompyle3 scanner, {}: {} entries passed, {} failed", name, pass, fail);
        assert!(pass > 0);
        assert_eq!(fail, 0);
    }

    #[test]
    fn stage_d3_38() {
        check("d3_38");
    }

    #[test]
    fn stage_d3_38_mut() {
        check("d3_38_mut");
    }

    /// The scanners of 3.7, PyPy 3.7 and PyPy 3.8 on the code objects of the 3.8 vector sets
    /// (decompile_scanner_dump.py).
    #[test]
    fn scan_38() {
        check("d3_scan_38");
    }

    #[test]
    fn scan_38_mut() {
        check("d3_scan_38_mut");
    }

    /// The same scanners on pyc files with the loop blocks of 3.7 (decompile_py37ify.py).
    #[test]
    fn scan_37ify() {
        check("d3_scan_37ify");
        check("d3_scan_37ify_mut");
    }

    /// All four scanners on mutated bytecode (decompile_scanner_mutate.py).
    #[test]
    fn scanmut() {
        check("d3_scanmut");
    }

    #[test]
    fn ingest_api() {
        // the public entry point gives the tokens of the last stage
        let lines = stage::load("d3_38");
        let line = &lines[0];
        let root = stage::root_code(line);
        let co = match &root {
            Obj::Code(c) => c.clone(),
            _ => panic!(),
        };
        let mut s = Scanner::new((3, 8), false).unwrap();
        let (tokens, customize) = s.ingest(&co).unwrap();
        assert_eq!(tokens.len(), line["ingest"][1]["tokens"].as_array().unwrap().len());
        assert!(customize.is_empty());
        assert!(Scanner::new((3, 6), false).is_err());
    }
}
