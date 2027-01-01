//! The scanners of Python 1.0 to 2.7: `scanners/scanner2.py` (`Scanner2`), `scanner26.py`
//! (`Scanner26.ingest`), `scanner27.py`, the `__init__` methods of `scanner10.py` to
//! `scanner25.py`, `Scanner15.ingest` / `Scanner16.ingest` and `pypy27.py`.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use crate::error::{Error, Result};
use crate::pylib::code::Code;
use crate::pylib::obj::{py_eq, Obj};

use super::{
    assertion, code_name, code_object_pattr, const_at, consts_len, is_assertion_error, key_error, percent_d, py_get,
    truthy, Customize, Scanner, Seq, Struct,
};
use crate::decompile::tree::{Node, Offset};
use crate::decompile::xdis;

/// `Scanner2.unmangle_name`
fn unmangle_name(name: &Obj, classname: &str) -> Result<Obj> {
    let s = match name {
        Obj::Str(_) | Obj::Unicode2(_) => name.str_data().unwrap(),
        Obj::Bytes(_) => {
            return Err(Error::Type("startswith first arg must be bytes or a tuple of bytes, not str".into()))
        }
        other => {
            return Err(Error::Value(format!(
                "AttributeError: '{}' object has no attribute 'startswith'",
                other.type_name()
            )))
        }
    };
    let last2: String = {
        let chars: Vec<char> = s.chars().collect();
        chars[chars.len().saturating_sub(2)..].iter().collect()
    };
    if s.starts_with(classname) && last2 != "__" {
        let skip = classname.chars().count() - 2;
        return Ok(Obj::str(&s.chars().skip(skip).collect::<String>()));
    }
    Ok(name.clone())
}

/// `co.co_cellvars + co.co_freevars`
fn cells(co: &Code) -> Result<Vec<Obj>> {
    match (&co.cellvars, &co.freevars) {
        (Obj::Tuple(a), Obj::Tuple(b)) => Ok(a.iter().chain(b.iter()).cloned().collect()),
        (Obj::List(a), Obj::List(b)) => Ok(a.borrow().iter().chain(b.borrow().iter()).cloned().collect()),
        (a, b) => Err(Error::NotImplemented(format!(
            "uncompyle6 scanner with co_cellvars of type {} and co_freevars of type {}",
            a.type_name(),
            b.type_name()
        ))),
    }
}

/// The kind of sequence that `co.co_cellvars + co.co_freevars` gives.
fn cells_kind(co: &Code) -> &'static str {
    match &co.cellvars {
        Obj::List(_) => "list",
        _ => "tuple",
    }
}

/// `Scanner2.unmangle_code_names`: the free variables, names and local variable names with the
/// name mangling of a class undone.
pub(crate) fn unmangle_code_names(co: &Code, classname: Option<&str>) -> Result<(Seq, Seq, Seq)> {
    match classname.filter(|c| !c.is_empty()) {
        Some(classname) => {
            let classname = format!("_{}__", classname.trim_start_matches('_'));
            let free = if co.class.has_cells() {
                let mut v = Vec::new();
                for name in cells(co)? {
                    v.push(unmangle_name(&name, &classname)?);
                }
                Seq::list(v)
            } else {
                Seq::tuple(Vec::new())
            };
            let mut names = Vec::new();
            for name in Seq::from_obj(&co.names)?.items {
                names.push(unmangle_name(&name, &classname)?);
            }
            let mut varnames = Vec::new();
            for name in Seq::from_obj(&co.varnames)?.items {
                varnames.push(unmangle_name(&name, &classname)?);
            }
            Ok((free, Seq::list(names), Seq::list(varnames)))
        }
        None => {
            let free = if co.class.has_cells() {
                let v = cells(co)?;
                if cells_kind(co) == "list" {
                    Seq::list(v)
                } else {
                    Seq::tuple(v)
                }
            } else {
                Seq::tuple(Vec::new())
            };
            Ok((free, Seq::from_obj(&co.names)?, Seq::from_obj(&co.varnames)?))
        }
    }
}

/// `sorted(list, reverse=True)`
fn sorted_desc(v: &[i64]) -> Vec<i64> {
    let mut v = v.to_vec();
    v.sort_by(|a, b| b.cmp(a));
    v
}

impl Scanner {
    // ------------------------------------------------------------ __init__ methods

    /// `Scanner2.__init__` (after `Scanner.__init__`)
    pub(super) fn init2(&mut self) -> Result<()> {
        self.pop_jump_if = self.attrs_of(["PJIF", "PJIT"])?.into_iter().collect();
        self.jump_forward = self.attrs_of(["JUMP_ABSOLUTE", "JUMP_FORWARD"])?.into_iter().collect();
        self.genexpr_name = "<genexpr>";
        self.load_asserts = HashSet::new();
        self.statement_opcodes = self
            .attrs_of([
                "SETUP_LOOP",
                "BREAK_LOOP",
                "SETUP_FINALLY",
                "END_FINALLY",
                "SETUP_EXCEPT",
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
                "DELETE_SUBSCR",
                "RETURN_VALUE",
                "RAISE_VARARGS",
                "POP_TOP",
                "PRINT_EXPR",
                "PRINT_ITEM",
                "PRINT_NEWLINE",
                "PRINT_ITEM_TO",
                "PRINT_NEWLINE_TO",
                "CONTINUE_LOOP",
                "JUMP_ABSOLUTE",
                "EXEC_STMT",
            ])?
            .into_iter()
            .collect();
        self.designator_ops = self
            .attrs_of([
                "STORE_FAST",
                "STORE_NAME",
                "STORE_GLOBAL",
                "STORE_DEREF",
                "STORE_ATTR",
                "STORE_SLICE_0",
                "STORE_SLICE_1",
                "STORE_SLICE_2",
                "STORE_SLICE_3",
                "STORE_SUBSCR",
                "UNPACK_SEQUENCE",
                "JUMP_ABSOLUTE",
            ])?
            .into_iter()
            .collect();
        self.pop_jump_if_or_pop = HashSet::new();
        self.varargs_ops = self
            .attrs_of([
                "BUILD_LIST",
                "BUILD_TUPLE",
                "BUILD_SLICE",
                "UNPACK_SEQUENCE",
                "MAKE_FUNCTION",
                "CALL_FUNCTION",
                "MAKE_CLOSURE",
                "CALL_FUNCTION_VAR",
                "CALL_FUNCTION_KW",
                "CALL_FUNCTION_VAR_KW",
                "DUP_TOPX",
                "RAISE_VARARGS",
            ])?
            .into_iter()
            .collect();
        Ok(())
    }

    /// `Scanner27.__init__` (after `Scanner2.__init__`)
    pub(super) fn init27(&mut self, is_pypy: bool) -> Result<()> {
        let extra = self.attrs_of([
            "SETUP_WITH",
            "STORE_SLICE_0",
            "STORE_SLICE_1",
            "STORE_SLICE_2",
            "STORE_SLICE_3",
            "DELETE_SLICE_0",
            "DELETE_SLICE_1",
            "DELETE_SLICE_2",
            "DELETE_SLICE_3",
        ])?;
        self.statement_opcodes.extend(extra);
        let mut varargs: HashSet<u32> = self
            .attrs_of([
                "BUILD_LIST",
                "BUILD_TUPLE",
                "BUILD_SLICE",
                "UNPACK_SEQUENCE",
                "MAKE_FUNCTION",
                "CALL_FUNCTION",
                "MAKE_CLOSURE",
                "CALL_FUNCTION_VAR",
                "CALL_FUNCTION_KW",
                "CALL_FUNCTION_VAR_KW",
                "DUP_TOPX",
                "RAISE_VARARGS",
                "BUILD_SET",
                "BUILD_MAP",
            ])?
            .into_iter()
            .collect();
        if is_pypy {
            varargs.insert(self.attr("CALL_METHOD")?);
        }
        self.varargs_ops = varargs;
        self.setup_ops = self.attrs_of(["SETUP_EXCEPT", "SETUP_FINALLY", "SETUP_WITH"])?.into_iter().collect();
        self.designator_ops = self
            .attrs_of([
                "STORE_FAST",
                "STORE_NAME",
                "STORE_GLOBAL",
                "STORE_DEREF",
                "STORE_ATTR",
                "STORE_SLICE_0",
                "STORE_SLICE_1",
                "STORE_SLICE_2",
                "STORE_SLICE_3",
                "STORE_SUBSCR",
                "UNPACK_SEQUENCE",
                "JUMP_ABSOLUTE",
            ])?
            .into_iter()
            .collect();
        self.pop_jump_if_or_pop = self.attrs_of(["JUMP_IF_FALSE_OR_POP", "JUMP_IF_TRUE_OR_POP"])?.into_iter().collect();
        Ok(())
    }

    /// `Scanner26.__init__` (after `Scanner2.__init__`)
    pub(super) fn init26(&mut self) -> Result<()> {
        self.setup_ops = self.attrs_of(["SETUP_EXCEPT", "SETUP_FINALLY"])?.into_iter().collect();
        Ok(())
    }

    // ------------------------------------------------------------ Scanner2.ingest

    /// `Scanner2.ingest` (Python 2.7)
    pub fn ingest2(&mut self, co: &Rc<Code>, classname: Option<&str>) -> Result<(Vec<Node>, Customize)> {
        self.build_instructions(co)?;
        let mut new_tokens: Vec<Node> = Vec::new();
        let mut customize = Customize::new();
        if self.is_pypy {
            customize.insert("PyPy".into(), Obj::int(0));
        }
        let codelen = self.code.len() as i64;
        let (free, names, varnames) = unmangle_code_names(co, classname)?;
        self.names = names.items.clone();

        // Scan for assertions: LOAD_GLOBAL AssertionError after a POP_JUMP.
        self.load_asserts = HashSet::new();
        let mut i = 0i64;
        while i < codelen {
            let have_pop_jump = if self.is_pypy {
                let (pjif, pjit) = (self.attr("PJIF")?, self.attr("PJIT")?);
                let c = self.code_at(i)?;
                c == pjif || c == pjit
            } else {
                self.code_at(i)? == self.attr("PJIT")?
            };
            if have_pop_jump && self.code_at(i + 3)? == self.attr("LOAD_GLOBAL")? {
                let name = names.get(self.get_argument(i + 3)?)?;
                if is_assertion_error(&name) {
                    self.load_asserts.insert(i + 3);
                }
            }
            i = self.step(i)?;
        }

        let load_asserts_save = self.load_asserts.clone();
        let jump_targets = self.find_jump_targets2()?;
        self.load_asserts = load_asserts_save;

        let replace = self.print_replacements(codelen, false)?;

        let mut extended_arg = 0i64;
        let mut offset = 0i64;
        while offset < codelen {
            'body: {
                if let Some(jumps) = jump_targets.get(&offset) {
                    for (jump_idx, jump_offset) in sorted_desc(jumps).into_iter().enumerate() {
                        let mut come_from_name = "COME_FROM".to_string();
                        let op_name = self.opname_for_offset(jump_offset)?;
                        if op_name.starts_with("SETUP_") && self.version == (2, 7) {
                            let come_from_type = &op_name["SETUP_".len()..];
                            if come_from_type != "LOOP" && come_from_type != "EXCEPT" {
                                come_from_name = format!("COME_FROM_{}", come_from_type);
                            }
                        }
                        new_tokens.push(Node::token(Scanner::make_token(
                            &come_from_name,
                            Obj::int(jump_offset),
                            Obj::str(&jump_offset.to_string()),
                            Offset::Str(format!("{}_{}", offset, jump_idx)),
                            None,
                            None,
                            Some(true),
                            None,
                            false,
                            None,
                        )?));
                    }
                }

                let op = self.code_at(offset)?;
                let mut op_name = self.op_name(op)?.to_string();
                let mut oparg = Obj::None;
                let mut pattr = Obj::None;
                let has_arg = xdis::op_has_argument(op, self.opc);
                if has_arg {
                    let a = self
                        .get_argument(offset)?
                        .checked_add(extended_arg)
                        .ok_or_else(|| Error::NotImplemented("EXTENDED_ARG values beyond 64 bits".into()))?;
                    oparg = Obj::int(a);
                    extended_arg = 0;
                    if op == self.attr("EXTENDED_ARG")? {
                        extended_arg = a
                            .checked_mul(1 << 16)
                            .ok_or_else(|| Error::NotImplemented("EXTENDED_ARG values beyond 64 bits".into()))?;
                        break 'body;
                    }
                    if op_name == "BUILD_LIST" || op_name == "BUILD_SET" {
                        let t = Scanner::make_token(
                            &op_name,
                            oparg.clone(),
                            pattr.clone(),
                            Offset::Int(offset),
                            self.linestarts.get(&offset).copied(),
                            Some(op),
                            Some(has_arg),
                            Some(self.opc.name),
                            false,
                            None,
                        )?;
                        let collection_type = op_name.split('_').nth(1).unwrap().to_string();
                        let n = new_tokens.len();
                        if let Some(next) =
                            self.bound_collection_from_tokens(&new_tokens, &t, n, &format!("CONST_{}", collection_type))?
                        {
                            new_tokens = next;
                            break 'body;
                        }
                    }
                    if xdis::is_const(self.opc, op) {
                        let const_ = const_at(co, a)?;
                        if let Some(name) = code_name(&const_) {
                            oparg = const_.clone();
                            let is = |s: &str| py_eq(&name, &Obj::str(s));
                            if is("<lambda>") {
                                if op_name != "LOAD_CONST" {
                                    return Err(assertion(""));
                                }
                                op_name = "LOAD_LAMBDA".into();
                            } else if is("<genexpr>") {
                                op_name = "LOAD_GENEXPR".into();
                            } else if is("<dictcomp>") {
                                op_name = "LOAD_DICTCOMP".into();
                            } else if is("<setcomp>") {
                                op_name = "LOAD_SETCOMP".into();
                            } else {
                                op_name = "LOAD_CODE".into();
                            }
                            pattr = code_object_pattr(&name)?;
                        } else {
                            // argval, _ = _get_const_info(oparg, co.co_consts) is not used
                            consts_len(co)?;
                            pattr = const_;
                        }
                    } else if xdis::is_name(self.opc, op) {
                        pattr = names.get(a)?;
                    } else if xdis::is_jrel(self.opc, op) {
                        if self.version == (2, 7) {
                            self.patch_continue(&new_tokens, offset, op)?;
                        }
                        pattr = Obj::str(&(offset + 3 + a).to_string());
                    } else if xdis::is_jabs(self.opc, op) {
                        if self.version == (2, 7) {
                            self.patch_continue(&new_tokens, offset, op)?;
                        }
                        pattr = Obj::str(&a.to_string());
                    } else if xdis::is_local(self.opc, op) {
                        pattr = varnames.get(a)?;
                    } else if xdis::is_compare(self.opc, op) {
                        pattr = cmp_op(self.opc, a)?;
                    } else if xdis::is_free(self.opc, op) {
                        pattr = free.get(a)?;
                    }
                }

                if self.varargs_ops.contains(&op) {
                    if op == self.attr("BUILD_TUPLE")?
                        && self.code_at(self.prev_at(offset)?)? == self.attr("LOAD_CLOSURE")?
                    {
                        break 'body;
                    }
                    if self.is_pypy && !oparg.truthy() && op_name == "BUILD_MAP" {
                        op_name = "BUILD_MAP_n".into();
                    } else {
                        op_name = format!("{}_{}", op_name, percent_d(&oparg)?);
                    }
                    customize.insert(op_name.clone(), oparg.clone());
                } else if op == self.attr("JUMP_ABSOLUTE")? {
                    let target = self.get_target(offset)?;
                    if target <= offset {
                        op_name = "JUMP_BACK".into();
                        let mut j = self.offset2inst_index.get(&offset).copied();
                        if j.is_none() && offset > self.attr("ARG_MAX_VALUE")? as i64 {
                            j = Some(self.inst_index(offset - 3)?);
                        }
                        let target_index = self.inst_index(target)?;
                        let mut is_continue = self.inst_at(target_index as i64 - 1)?.opname == "SETUP_LOOP";
                        if is_continue {
                            let Some(j) = j else {
                                return Err(Error::Type(
                                    "unsupported operand type(s) for +: 'NoneType' and 'int'".into(),
                                ));
                            };
                            is_continue = self.inst_at(j as i64 + 1)?.opname == "JUMP_FORWARD";
                        }
                        if is_continue {
                            op_name = "CONTINUE".into();
                        }
                        if self.stmts.contains(&offset) {
                            let c = self.code_at(offset + 3)?;
                            let (ef, pb) = (self.attr("END_FINALLY")?, self.attr("POP_BLOCK")?);
                            if c != ef && c != pb {
                                let cond1 = self.linestarts.contains_key(&offset)
                                    && self.code_at(self.prev_at(offset)?)? == self.attr("JUMP_ABSOLUTE")?;
                                if cond1
                                    || self.code_at(target)? == self.attr("FOR_ITER")?
                                    || !self.not_continue.contains(&offset)
                                {
                                    op_name = "CONTINUE".into();
                                }
                            }
                        }
                    }
                } else if op == self.attr("LOAD_GLOBAL")? {
                    if self.load_asserts.contains(&offset) {
                        op_name = "LOAD_ASSERT".into();
                    }
                } else if op == self.attr("RETURN_VALUE")? && self.return_end_ifs.contains(&offset) {
                    op_name = "RETURN_END_IF".into();
                }

                let linestart = self.linestarts.get(&offset).copied();
                let kind = match replace.get(&offset) {
                    Some(r) => r.to_string(),
                    None => op_name,
                };
                new_tokens.push(Node::token(Scanner::make_token(
                    &kind,
                    oparg,
                    pattr,
                    Offset::Int(offset),
                    linestart,
                    Some(op),
                    Some(has_arg),
                    Some(self.opc.name),
                    false,
                    None,
                )?));
            }
            offset = self.step(offset)?;
        }
        Ok((new_tokens, customize))
    }

    /// The loop of `Scanner2.ingest` and `Scanner26.ingest` that distinguishes `print ...` from
    /// `print ...,`: `PRINT_ITEM_CONT` and `PRINT_NEWLINE_CONT` for the statements that follow
    /// a `PRINT_ITEM` on the same line.
    fn print_replacements(&self, codelen: i64, check_lines: bool) -> Result<HashMap<i64, &'static str>> {
        let mut last_stmt = self.next_stmt_at(0)?;
        let mut i = self.next_stmt_at(last_stmt)?;
        let mut replace = HashMap::new();
        while i < codelen - 1 {
            if (!check_lines || !self.lines.is_empty()) && self.line_at(last_stmt)?.next > i {
                if self.code_at(last_stmt)? == self.attr("PRINT_ITEM")? {
                    if self.code_at(i)? == self.attr("PRINT_ITEM")? {
                        replace.insert(i, "PRINT_ITEM_CONT");
                    } else if self.code_at(i)? == self.attr("PRINT_NEWLINE")? {
                        replace.insert(i, "PRINT_NEWLINE_CONT");
                    }
                }
            }
            last_stmt = i;
            let next = self.next_stmt_at(i)?;
            if next <= i {
                return Err(Error::NotImplemented("uncompyle6 scanner loops forever on next_stmt".into()));
            }
            i = next;
        }
        Ok(replace)
    }

    /// `Scanner2.build_statement_indices`
    pub fn build_statement_indices2(&mut self) -> Result<()> {
        let start = 0i64;
        let end = self.code.len() as i64;
        let [pjif, pjit, jf, ja] = self.attrs_of(["PJIF", "PJIT", "JUMP_FORWARD", "JUMP_ABSOLUTE"])?;
        let stmt_opcode_seqs = [[pjif, jf], [pjif, ja], [pjit, jf], [pjit, ja]];
        let statement_opcodes: Vec<u32> = self.statement_opcodes.iter().copied().collect();
        let prelim = self.all_instr(start, end, &statement_opcodes, None, false)?;
        let mut stmts: HashSet<i64> = prelim.iter().copied().collect();
        let mut pass_stmts: HashSet<i64> = HashSet::new();
        for seq in &stmt_opcode_seqs {
            let limit = end - (seq.len() as i64 + 1);
            let mut pos = start;
            while pos < limit {
                let mut i = pos;
                let mut matched = true;
                for &elem in seq {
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
                pos = self.step(pos)?;
            }
        }
        let stmt_list: Vec<i64> = if !pass_stmts.is_empty() {
            let mut v: Vec<i64> = stmts.iter().copied().collect();
            v.sort();
            v
        } else {
            prelim
        };
        let mut last_stmt = -1i64;
        let mut slist: Vec<i64> = Vec::new();
        let mut i = 0i64;
        for &s in &stmt_list {
            let c = self.code_at(s)?;
            if c == self.attr("JUMP_ABSOLUTE")? && !pass_stmts.contains(&s) {
                let target = self.get_target(s)?;
                if target > s || (!self.lines.is_empty() && self.line_at(last_stmt)?.l_no == self.line_at(s)?.l_no) {
                    if !stmts.remove(&s) {
                        return Err(key_error(s));
                    }
                    continue;
                }
                let mut j = self.prev_at(s)?;
                while self.code_at(j)? == self.attr("JUMP_ABSOLUTE")? {
                    let k = self.prev_at(j)?;
                    if k == j {
                        return Err(Error::NotImplemented(
                            "uncompyle6 Scanner2.build_statement_indices loops forever on this code".into(),
                        ));
                    }
                    j = k;
                }
                if self.version >= (2, 3) && self.opname_for_offset(j)? == "LIST_APPEND" {
                    if !stmts.remove(&s) {
                        return Err(key_error(s));
                    }
                    continue;
                }
            } else if c == self.attr("POP_TOP")? {
                let prev = self.code_at(self.prev_at(s)?)?;
                let drop = prev == self.attr("ROT_TWO")?
                    || (self.version < (2, 7)
                        && (prev == self.attr("JUMP_IF_FALSE")?
                            || prev == self.attr("JUMP_IF_TRUE")?
                            || prev == self.attr("RETURN_VALUE")?));
                if drop {
                    if !stmts.remove(&s) {
                        return Err(key_error(s));
                    }
                    continue;
                }
            } else if self.designator_ops.contains(&c) {
                let mut j = self.prev_at(s)?;
                while self.designator_ops.contains(&self.code_at(j)?) {
                    let k = self.prev_at(j)?;
                    if k == j {
                        return Err(Error::NotImplemented(
                            "uncompyle6 Scanner2.build_statement_indices loops forever on this code".into(),
                        ));
                    }
                    j = k;
                }
                if self.version > (2, 1) && self.code_at(j)? == self.attr("FOR_ITER")? {
                    if !stmts.remove(&s) {
                        return Err(key_error(s));
                    }
                    continue;
                }
            }
            last_stmt = s;
            for _ in 0..(s - i).max(0) {
                slist.push(s);
            }
            i = s;
        }
        let fill = (end - slist.len() as i64).max(0);
        for _ in 0..fill {
            slist.push(end);
        }
        self.stmts = stmts;
        self.next_stmt = slist;
        Ok(())
    }

    /// `Scanner2.next_except_jump`
    pub fn next_except_jump2(&mut self, start: i64) -> Result<Option<i64>> {
        if self.code_at(start)? == self.attr("DUP_TOP")? {
            let pjif = self.attr("PJIF")?;
            let except_match = self.first_instr(start, self.code.len() as i64, &[pjif], None, true)?;
            if let Some(except_match) = except_match.filter(|&v| v != 0) {
                let mut jmp = self.prev_at(self.get_target(except_match)?)?;
                if self.version < (2, 7) && self.jump_forward.contains(&self.code_at(jmp)?) {
                    self.not_continue.insert(jmp);
                    jmp = self.get_target(jmp)?;
                    let prev_offset = self.prev_at(except_match)?;
                    if self.code_at(prev_offset)? == self.attr("COMPARE_OP")? && self.code_at(prev_offset + 1)? != 10 {
                        return Ok(None);
                    }
                    // an offset compared with opcodes, as in the Python code
                    let jmp_u = u32::try_from(jmp).ok();
                    let in_set = jmp_u.is_some_and(|j| self.pop_jump_if.contains(&j) || self.jump_forward.contains(&j));
                    if !in_set {
                        self.ignore_if.insert(except_match);
                        return Ok(None);
                    }
                }
                self.ignore_if.insert(except_match);
                self.not_continue.insert(jmp);
                return Ok(Some(jmp));
            }
        }
        let mut count_end_finally = 0;
        let mut count_setup = 0;
        let end_finally = self.attr("END_FINALLY")?;
        let n = self.code.len() as i64;
        let mut i = start;
        while i < n {
            let op = self.code_at(i)?;
            if op == end_finally {
                if count_end_finally == count_setup {
                    if self.version == (2, 7) {
                        let c = self.code_at(self.prev_at(i)?)?;
                        if !(self.jump_forward.contains(&c) || c == self.attr("RETURN_VALUE")?) {
                            return Err(assertion(""));
                        }
                    }
                    let k = self.prev_at(i)?;
                    self.not_continue.insert(k);
                    return Ok(Some(k));
                }
                count_end_finally += 1;
            } else if self.setup_ops.contains(&op) {
                count_setup += 1;
            }
            i = self.step(i)?;
        }
        Ok(None)
    }

    /// `Scanner2.rem_or`
    pub fn rem_or2(
        &self,
        start: i64,
        end: i64,
        instr: &[u32],
        target: Option<i64>,
        include_beyond_target: bool,
    ) -> Result<Vec<i64>> {
        if !(start >= 0 && end <= self.code.len() as i64 && start <= end) {
            return Err(assertion(""));
        }
        let mut instr_offsets = Vec::new();
        let mut i = start;
        while i < end {
            let op = self.code_at(i)?;
            if instr.contains(&op) {
                match target {
                    None => instr_offsets.push(i),
                    Some(target) => {
                        let t = self.get_target(i)?;
                        if include_beyond_target && t >= target {
                            instr_offsets.push(i);
                        } else if t == target {
                            instr_offsets.push(i);
                        }
                    }
                }
            }
            i = self.step(i)?;
        }
        let pjits = self.all_instr(start, end, &[self.attr("PJIT")?], None, false)?;
        for pjit in pjits {
            let tgt = self.get_target(pjit)? - 3;
            instr_offsets = instr_offsets.into_iter().filter(|&i| i <= pjit || i >= tgt).collect();
        }
        Ok(instr_offsets)
    }

    /// `Scanner2.patch_continue`
    pub fn patch_continue(&self, tokens: &[Node], offset: i64, op: u32) -> Result<()> {
        if op == self.attr("JUMP_FORWARD")? || op == self.attr("JUMP_ABSOLUTE")? {
            let n = tokens.len();
            if n > 2 && tokens[n - 1].is("JUMP_BACK") && self.code_at(offset + 3)? == self.attr("END_FINALLY")? {
                tokens[n - 1].set_kind("CONTINUE");
            }
        }
        Ok(())
    }

    /// `Scanner2.find_jump_targets`
    pub fn find_jump_targets2(&mut self) -> Result<IndexMap<i64, Vec<i64>>> {
        let n = self.code.len() as i64;
        self.structs = vec![Struct::new("root", 0, n - 1)];
        self.loops = Vec::new();
        self.fixed_jumps = IndexMap::new();
        self.ignore_if = HashSet::new();
        self.build_statement_indices2()?;
        self.not_continue = HashSet::new();
        self.return_end_ifs = HashSet::new();
        self.setup_loop_targets = IndexMap::new();
        self.setup_loops = IndexMap::new();
        self.thens = IndexMap::new();

        let mut targets: IndexMap<i64, Vec<i64>> = IndexMap::new();
        let mut extended_arg = 0i64;
        let mut offset = 0i64;
        while offset < n {
            'body: {
                let op = self.code_at(offset)?;
                if op == self.attr("EXTENDED_ARG")? {
                    let arg = self.code_at(offset + 1)? as i64 | extended_arg;
                    extended_arg = extended_arg
                        .checked_add(arg.checked_mul(1 << 16).ok_or_else(|| {
                            Error::NotImplemented("EXTENDED_ARG values beyond 64 bits".into())
                        })?)
                        .ok_or_else(|| Error::NotImplemented("EXTENDED_ARG values beyond 64 bits".into()))?;
                    break 'body;
                }
                self.detect_control_flow2(offset, op)?;
                if xdis::op_has_argument(op, self.opc) {
                    let mut label = self.fixed_jumps.get(&offset).copied();
                    let oparg = self.get_argument(offset)?;
                    if label.is_none() {
                        if xdis::is_jrel(self.opc, op) && self.op_name(op)? != "FOR_ITER" {
                            label = Some(offset + 3 + oparg);
                        } else if self.version == (2, 7) && xdis::is_jabs(self.opc, op) {
                            let (a, b) = (self.attr("JUMP_IF_FALSE_OR_POP")?, self.attr("JUMP_IF_TRUE_OR_POP")?);
                            if (op == a || op == b) && oparg > offset {
                                label = Some(oparg);
                            }
                        }
                    }
                    if let Some(label) = label.filter(|&l| l != -1) {
                        if self.version == (2, 7) {
                            let source = self.setup_loops.get(&label).copied().unwrap_or(offset);
                            targets.entry(label).or_default().push(source);
                        } else if !(self.code_at(label)? == self.attr("POP_TOP")?
                            && self.code_at(self.prev_at(label)?)? == self.attr("RETURN_VALUE")?)
                        {
                            let mut skip_come_from = self.code_at(offset + 3)? == self.attr("END_FINALLY")?
                                || (self.code_at(offset + 3)? == self.attr("POP_TOP")?
                                    && self.code_at(offset + 4)? == self.attr("END_FINALLY")?);
                            if skip_come_from && op == self.attr("JUMP_FORWARD")? {
                                skip_come_from = false;
                            }
                            if !skip_come_from && !self.ignore_if.contains(&offset) {
                                let source = self.setup_loops.get(&label).copied().unwrap_or(offset);
                                if self.version > (2, 6)
                                    || self.code_at(source)? != self.attr("SETUP_LOOP")?
                                    || self.code_at(label)? != self.attr("JUMP_FORWARD")?
                                {
                                    targets.entry(label).or_default().push(source);
                                }
                            }
                        }
                    }
                } else if op == self.attr("END_FINALLY")?
                    && self.fixed_jumps.contains_key(&offset)
                    && self.version == (2, 7)
                {
                    let label = self.fixed_jumps[&offset];
                    targets.entry(label).or_default().push(offset);
                }
                extended_arg = 0;
            }
            offset = self.step(offset)?;
        }
        Ok(targets)
    }

    /// `Scanner2.detect_control_flow`: detect the block structures and their boundaries to fix
    /// optimized jumps.
    pub fn detect_control_flow2(&mut self, offset: i64, op: u32) -> Result<()> {
        // the innermost parent structure of the offset
        let mut parent = self.structs[0].clone();
        let mut start = parent.start;
        let mut end = parent.end;
        let next_line_byte = end;
        for s in &self.structs {
            if s.start <= offset && offset < s.end && s.start >= start && s.end <= end {
                start = s.start;
                end = s.end;
                parent = s.clone();
            }
        }

        if op == self.attr("SETUP_LOOP")? {
            return self.detect_setup_loop2(offset, op, &parent, start, next_line_byte);
        } else if op == self.attr("SETUP_EXCEPT")? {
            return self.detect_setup_except2(offset, op, &parent);
        } else if self.pop_jump_if.contains(&op) {
            return self.detect_pop_jump_if2(offset, op, &parent);
        } else if self.pop_jump_if_or_pop.contains(&op) {
            let target = self.get_target(offset)?;
            self.fixed_jumps.insert(offset, Scanner::restrict_to_parent(target, &parent));
        }
        Ok(())
    }

    /// The `SETUP_LOOP` case of `Scanner2.detect_control_flow`.
    fn detect_setup_loop2(&mut self, offset: i64, op: u32, parent: &Struct, start: i64, next_line_byte: i64) -> Result<()> {
        let mut next_line_byte = next_line_byte;
        let inst = self.insts[self.inst_index(offset)?].clone();
        let start = start + self.size(op);
        let mut setup_target = super::int_of(&inst.argval)?;
        let mut loop_end_offset = Scanner::restrict_to_parent(setup_target, parent);
        self.setup_loop_targets.insert(offset, setup_target);
        self.setup_loops.insert(setup_target, offset);
        if setup_target != loop_end_offset {
            self.fixed_jumps.insert(offset, loop_end_offset);
        }
        if !self.lines.is_empty() {
            next_line_byte = self.line_at(offset)?.next;
        }
        let ja = self.attr("JUMP_ABSOLUTE")?;
        let mut jump_back_offset = self.last_instr(start, loop_end_offset, &[ja], Some(next_line_byte), false)?;
        let mut jump_forward_offset = 0i64;
        let mut return_val_offset1 = 0i64;
        if let Some(jbo) = jump_back_offset.filter(|&v| v != 0) {
            if self.version < (2, 7) {
                jump_forward_offset = jbo + 4;
                return_val_offset1 = self.prev_at(self.prev_at(self.prev_at(loop_end_offset)?)?)?;
                let jump_target = self.get_target(jbo)?;
                if jump_target > jbo || {
                    let c = self.code_at(jbo + 3)?;
                    c == self.attr("JUMP_FORWARD")? || c == ja
                } {
                    jump_back_offset = None;
                }
            } else {
                jump_forward_offset = jbo + 3;
                return_val_offset1 = self.prev_at(self.prev_at(loop_end_offset)?)?;
            }
        }
        if let Some(jbo) = jump_back_offset.filter(|&v| v != 0) {
            if jbo != self.prev_at(loop_end_offset)? && self.jump_forward.contains(&self.code_at(jump_forward_offset)?) {
                let c = self.code_at(self.prev_at(loop_end_offset)?)?;
                let rv = self.attr("RETURN_VALUE")?;
                if c == rv || (c == self.attr("POP_BLOCK")? && self.code_at(return_val_offset1)? == rv) {
                    jump_back_offset = None;
                }
            }
        }
        let loop_type: &str;
        let jump_back_offset: i64 = if !truthy(jump_back_offset) {
            // loop suite ends in return
            let rv = self.attr("RETURN_VALUE")?;
            let jbo = self.last_instr(start, loop_end_offset, &[rv], None, true)?;
            let Some(jbo) = jbo.filter(|&v| v != 0) else { return Ok(()) };
            let jbo = jbo + 1;
            let mut if_offset = None;
            if self.version < (2, 7) {
                if self.code_at(self.prev_at(next_line_byte)?)? == self.attr("POP_TOP")?
                    && self.pop_jump_if.contains(&self.code_at(self.prev_at(self.prev_at(next_line_byte)?)?)?)
                {
                    if_offset = Some(self.prev_at(self.prev_at(next_line_byte)?)?);
                }
            } else if self.pop_jump_if.contains(&self.code_at(self.prev_at(next_line_byte)?)?) {
                if_offset = Some(self.prev_at(next_line_byte)?);
            }
            if truthy(if_offset) {
                loop_type = "while";
                self.ignore_if.insert(if_offset.unwrap());
                if self.version < (2, 7) && self.code_at(self.prev_at(jbo)?)? == rv {
                    let k = self.prev_at(jbo)?;
                    self.ignore_if.insert(k);
                }
            } else {
                loop_type = "for";
            }
            setup_target = next_line_byte;
            loop_end_offset = jbo + 3;
            jbo
        } else {
            let mut jbo_opt = jump_back_offset;
            if self.get_target(jump_back_offset.unwrap())? >= next_line_byte {
                jbo_opt = self.last_instr(start, loop_end_offset, &[ja], Some(start), false)?;
            }
            let Some(mut jbo) = jbo_opt else {
                return Err(Error::Type("unsupported operand type(s) for +: 'NoneType' and 'int'".into()));
            };
            if loop_end_offset > jbo + 4 && self.jump_forward.contains(&self.code_at(loop_end_offset)?) {
                if self.jump_forward.contains(&self.code_at(jbo + 4)?)
                    && self.get_target(jbo + 4)? == self.get_target(loop_end_offset)?
                {
                    self.fixed_jumps.insert(offset, jbo + 4);
                    loop_end_offset = jbo + 4;
                }
            } else if setup_target < offset {
                self.fixed_jumps.insert(offset, jbo + 4);
                loop_end_offset = jbo + 4;
            }
            setup_target = self.get_target(jbo)?;
            let is_for = self.version > (2, 1) && {
                let c = self.code_at(setup_target)?;
                c == self.attr("FOR_ITER")? || c == self.attr("GET_ITER")?
            };
            if is_for {
                loop_type = "for";
            } else {
                let test_op_offset = if self.version < (2, 7)
                    && self.code_at(self.prev_at(next_line_byte)?)? == self.attr("POP_TOP")?
                {
                    self.prev_at(self.prev_at(next_line_byte)?)?
                } else {
                    self.prev_at(next_line_byte)?
                };
                if test_op_offset == offset {
                    loop_type = "while 1";
                } else {
                    loop_type = "while";
                    if xdis::is_jump_op(self.opc, self.code_at(test_op_offset)?) {
                        let test_target = self.get_target(test_op_offset)?;
                        self.ignore_if.insert(test_op_offset);
                        if test_target > jbo + 3 {
                            jbo = test_target;
                        }
                    }
                }
            }
            self.not_continue.insert(jbo);
            jbo
        };
        self.loops.push(setup_target);
        self.structs.push(Struct::new(&format!("{}-loop", loop_type), setup_target, jump_back_offset));
        if jump_back_offset + 3 != loop_end_offset {
            self.structs.push(Struct::new(&format!("{}-else", loop_type), jump_back_offset + 3, loop_end_offset));
        }
        Ok(())
    }

    /// The `SETUP_EXCEPT` case of `Scanner2.detect_control_flow`.
    fn detect_setup_except2(&mut self, offset: i64, op: u32, parent: &Struct) -> Result<()> {
        let start = offset + self.size(op);
        let target = self.get_target(offset)?;
        let end_offset = Scanner::restrict_to_parent(target, parent);
        if target != end_offset {
            self.fixed_jumps.insert(offset, end_offset);
        }
        self.structs.push(Struct::new("try", start - 3, end_offset - 4));
        let start_else = self.get_target(self.prev_at(end_offset)?)?;
        let mut end_else = start_else;

        let mut end_finally_offset = end_offset;
        let mut setup_except_nest = 0;
        let n = self.code.len() as i64;
        while end_finally_offset < n {
            let c = self.code_at(end_finally_offset)?;
            if c == self.attr("END_FINALLY")? {
                if setup_except_nest == 0 {
                    break;
                }
                setup_except_nest -= 1;
            } else if c == self.attr("SETUP_EXCEPT")? {
                setup_except_nest += 1;
            }
            end_finally_offset += self.size(self.code_at(end_finally_offset)?);
        }

        // the except blocks
        let mut i = end_offset;
        let mut seen: HashSet<i64> = HashSet::new();
        while i < n && i < end_finally_offset {
            if !seen.insert(i) {
                // next_except_jump depends on i and the code only: Python loops forever.
                return Err(Error::NotImplemented(
                    "uncompyle6 Scanner2.detect_control_flow loops forever on this code".into(),
                ));
            }
            let jmp = self.next_except_jump2(i)?;
            let Some(jmp) = jmp else {
                i = self.next_stmt_at(i)?;
                continue;
            };
            if self.code_at(jmp)? == self.attr("RETURN_VALUE")? {
                self.structs.push(Struct::new("except", i, jmp + 1));
                i = jmp + 1;
            } else {
                let target = self.get_target(jmp)?;
                if target != start_else {
                    end_else = self.get_target(jmp)?;
                }
                if self.code_at(jmp)? == self.attr("JUMP_FORWARD")? {
                    if self.version <= (2, 6) {
                        self.fixed_jumps.insert(jmp, target);
                    } else {
                        self.fixed_jumps.insert(jmp, -1);
                    }
                }
                self.structs.push(Struct::new("except", i, jmp));
                i = jmp + 3;
            }
        }

        // the try-else block
        if end_else != start_else {
            let r_end_else = Scanner::restrict_to_parent(end_else, parent);
            if self.version == (2, 7) {
                self.structs.push(Struct::new("try-else", i + 1, r_end_else));
                self.fixed_jumps.insert(i, r_end_else);
            }
        } else {
            self.fixed_jumps.insert(i, i + 1);
        }
        Ok(())
    }

    /// The `POP_JUMP_IF` (`JUMP_IF_` before 2.7) case of `Scanner2.detect_control_flow`.
    fn detect_pop_jump_if2(&mut self, offset: i64, op: u32, parent: &Struct) -> Result<()> {
        let target = self.get_target(offset)?;
        let mut rtarget = Scanner::restrict_to_parent(target, parent);

        // Do not let the jump go out of the bounds of the parent structure.
        if target != rtarget && parent.kind == "and/or" {
            self.fixed_jumps.insert(offset, rtarget);
            return Ok(());
        }
        let jump_if_offset = offset;
        let start = offset + 3;

        let mut test_target = target;
        let test_set: HashSet<u32>;
        if self.version < (2, 7) {
            if self.code_at(self.prev_at(test_target)?)? == self.attr("POP_TOP")? {
                test_target = self.prev_at(test_target)?;
            }
            test_set = self.pop_jump_if.clone();
        } else {
            test_set = self.pop_jump_if_or_pop.union(&self.pop_jump_if).copied().collect();
        }
        if test_set.contains(&self.code_at(self.prev_at(test_target)?)?) && target > offset {
            let pt = self.prev_at(target)?;
            self.fixed_jumps.insert(offset, pt);
            self.structs.push(Struct::new("and/or", start, pt));
            return Ok(());
        }

        let mut pre_rtarget = self.prev_at(rtarget)?;

        if op == self.attr("PJIF")? {
            let pjif = self.attr("PJIF")?;
            let m = self.rem_or2(start, self.next_stmt_at(offset)?, &[pjif], Some(target), false)?;
            if !m.is_empty() {
                let jf_pre = self.jump_forward.contains(&self.code_at(pre_rtarget)?);
                if jf_pre
                    && !self.stmts.contains(&pre_rtarget)
                    && Scanner::restrict_to_parent(self.get_target(pre_rtarget)?, parent) == rtarget
                {
                    let ppr = self.prev_at(pre_rtarget)?;
                    let pop_jump_if: Vec<u32> = self.pop_jump_if.iter().copied().collect();
                    let first = self.code_at(ppr)? == self.attr("JUMP_ABSOLUTE")?
                        && !self.remove_mid_line_ifs(&[offset])?.is_empty()
                        && target == self.get_target(ppr)?
                        && (!self.stmts.contains(&ppr) || self.get_target(ppr)? > ppr)
                        && 1 == self.remove_mid_line_ifs(&self.rem_or2(start, ppr, &pop_jump_if, Some(target), false)?)?.len();
                    if first {
                        // pass
                    } else {
                        let second = self.code_at(ppr)? == self.attr("RETURN_VALUE")?
                            && !self.remove_mid_line_ifs(&[offset])?.is_empty()
                            && {
                                let a: HashSet<i64> = self
                                    .remove_mid_line_ifs(&self.rem_or2(start, ppr, &pop_jump_if, Some(target), false)?)?
                                    .into_iter()
                                    .collect();
                                let instr = [self.attr("PJIF")?, self.attr("PJIT")?, self.attr("JUMP_ABSOLUTE")?];
                                let b: HashSet<i64> = self
                                    .remove_mid_line_ifs(&self.rem_or2(start, ppr, &instr, Some(pre_rtarget), true)?)?
                                    .into_iter()
                                    .collect();
                                a.union(&b).count() == 1
                            };
                        if second {
                            // pass
                        } else {
                            let mut fix = None;
                            let jump_ifs = self.all_instr(start, self.next_stmt_at(offset)?, &[pjif], None, false)?;
                            let mut last_jump_good = true;
                            for j in jump_ifs {
                                if target == self.get_target(j)? {
                                    if self.line_at(j)?.next == j + 3 && last_jump_good {
                                        fix = Some(j);
                                        break;
                                    }
                                } else {
                                    last_jump_good = false;
                                }
                            }
                            let v = match fix.filter(|&f| f != 0) {
                                Some(f) => f,
                                None => *m.last().unwrap(),
                            };
                            self.fixed_jumps.insert(offset, v);
                            return Ok(());
                        }
                    }
                } else {
                    if self.version < (2, 7) && ["root", "for-loop", "if-then", "else", "try"].contains(&parent.kind.as_str())
                    {
                        self.fixed_jumps.insert(offset, rtarget);
                    } else {
                        self.fixed_jumps.insert(offset, *m.last().unwrap());
                    }
                    return Ok(());
                }
            }
        } else {
            let assert_offset = if self.version < (2, 7) && self.code_at(offset + 3)? == self.attr("POP_TOP")? {
                offset + 4
            } else {
                offset + 3
            };
            if self.load_asserts.contains(&assert_offset) {
                if self.code_at(pre_rtarget)? == self.attr("RAISE_VARARGS")? {
                    return Ok(());
                }
                self.load_asserts.remove(&assert_offset);
            }

            let next = self.next_stmt_at(offset)?;
            if self.prev_at(next)? == offset {
                // pass
            } else if self.jump_forward.contains(&self.code_at(next)?) && target == self.get_target(next)? {
                if self.code_at(self.prev_at(next)?)? == self.attr("PJIF")? {
                    let c = self.code_at(self.prev_at(pre_rtarget)?)?;
                    if self.code_at(next)? == self.attr("JUMP_FORWARD")?
                        || target != rtarget
                        || !(c == self.attr("JUMP_ABSOLUTE")? || c == self.attr("RETURN_VALUE")?)
                    {
                        let v = self.prev_at(next)?;
                        self.fixed_jumps.insert(offset, v);
                        return Ok(());
                    }
                }
            } else if self.code_at(next)? == self.attr("JUMP_ABSOLUTE")?
                && self.jump_forward.contains(&self.code_at(target)?)
            {
                let next_target = self.get_target(next)?;
                if self.get_target(target)? == next_target {
                    let v = self.prev_at(next)?;
                    self.fixed_jumps.insert(offset, v);
                    return Ok(());
                } else if self.jump_forward.contains(&self.code_at(next_target)?)
                    && self.get_target(next_target)? == self.get_target(target)?
                {
                    let v = self.prev_at(next)?;
                    self.fixed_jumps.insert(offset, v);
                    return Ok(());
                }
            }
        }

        // no structure for the test of a while loop
        if self.ignore_if.contains(&offset) {
            return Ok(());
        }

        if self.version == (2, 7) {
            let ja = self.attr("JUMP_ABSOLUTE")?;
            if self.code_at(pre_rtarget)? == ja
                && self.stmts.contains(&pre_rtarget)
                && pre_rtarget != offset
                && self.prev_at(pre_rtarget)? != offset
            {
                if self.code_at(rtarget)? == ja && self.code_at(rtarget + 3)? == self.attr("POP_BLOCK")? {
                    if self.code_at(self.prev_at(pre_rtarget)?)? != ja {
                        // pass
                    } else if self.get_target(self.prev_at(pre_rtarget)?)? != target {
                        // pass
                    } else {
                        rtarget = pre_rtarget;
                    }
                } else {
                    rtarget = pre_rtarget;
                }
                pre_rtarget = self.prev_at(rtarget)?;
            }
        }

        // Does the "jump if" jump beyond a jump op?
        let code_pre_rtarget = self.code_at(pre_rtarget)?;
        if self.jump_forward.contains(&code_pre_rtarget) {
            let if_end = self.get_target(pre_rtarget)?;

            // Is this a loop and not an "if" statement?
            if if_end < pre_rtarget && self.setup_loop_targets.contains_key(&self.prev_at(if_end)?) {
                if if_end > start {
                    return Ok(());
                }
                // the next instruction may be a jump to the target of a SETUP_LOOP
                let next_offset = target + self.size(self.code_at(target)?);
                let next_op = self.code_at(next_offset)?;
                if self.op_name(next_op)? == "JUMP_FORWARD" {
                    let jump_target = self.get_target(next_offset)?;
                    if self.setup_loops.contains_key(&jump_target) {
                        self.structs.push(Struct::new("while-loop", jump_if_offset, jump_target));
                        self.fixed_jumps.insert(jump_if_offset, jump_target);
                        return Ok(());
                    }
                }
            }

            let end_offset = Scanner::restrict_to_parent(if_end, parent);
            let mut if_then_maybe: Option<Struct> = None;
            let mut jump_op: &str = "";
            let mut jump_inst = 0i64;

            if (2, 2) <= self.version && self.version <= (2, 6) {
                if self.opname_for_offset(jump_if_offset)?.starts_with("JUMP_IF") {
                    let jump_if_target = self.code_at(jump_if_offset + 1)? as i64;
                    if self.opname_for_offset(jump_if_target + jump_if_offset + 3)? == "POP_TOP" {
                        jump_inst = jump_if_target + jump_if_offset;
                        let jump_offset = self.code_at(jump_inst + 1)?;
                        jump_op = self.opname_for_offset(jump_inst)?;
                        if jump_op == "JUMP_FORWARD" && jump_offset == 1 {
                            self.structs.push(Struct::new("if-then", start - 3, pre_rtarget));
                            self.thens.insert(start, end_offset);
                        } else if jump_op == "JUMP_ABSOLUTE" {
                            if_then_maybe = Some(Struct::new("if-then", start - 3, pre_rtarget));
                        }
                    }
                }
            } else if self.version == (2, 7) {
                self.structs.push(Struct::new("if-then", start - 3, pre_rtarget));
            }

            if !self.linestarts.contains_key(&pre_rtarget) || self.version < (2, 7) {
                self.not_continue.insert(pre_rtarget);
            }

            if rtarget < end_offset {
                // an "else" block of some kind
                if let Some(maybe) = if_then_maybe {
                    if jump_op == "JUMP_ABSOLUTE" {
                        let jump_target = self.get_target(jump_inst)?;
                        if self.opname_for_offset(end_offset)? == "JUMP_FORWARD" {
                            let end_target = self.get_target(end_offset)?;
                            if jump_target == end_target {
                                self.structs.push(maybe);
                                self.thens.insert(start, end_offset);
                            }
                        }
                    }
                }
                self.structs.push(Struct::new("else", rtarget, end_offset));
            }
        } else if code_pre_rtarget == self.attr("RETURN_VALUE")? {
            if self.version == (2, 7) || !self.ignore_if.contains(&pre_rtarget) {
                // 10 is exception-match: an exception clause, not an if-then clause
                let p = self.prev_at(offset)?;
                if self.code_at(p)? != self.attr("COMPARE_OP")? || self.code_at(p + 1)? != 10 {
                    self.structs.push(Struct::new("if-then", start, rtarget));
                    self.thens.insert(start, rtarget);
                    if self.version == (2, 7) || self.code_at(pre_rtarget + 1)? != self.attr("JUMP_FORWARD")? {
                        self.fixed_jumps.insert(offset, rtarget);
                        let ppr = self.prev_at(pre_rtarget)?;
                        if self.version == (2, 7) && self.insts[self.inst_index(ppr)?].is_jump_target {
                            self.return_end_ifs.insert(ppr);
                        } else {
                            self.return_end_ifs.insert(pre_rtarget);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    // ----------------------------------------------------------- Scanner26.ingest

    /// `Scanner26.ingest` (Python 1.0 to 2.6)
    pub fn ingest26(&mut self, co: &Rc<Code>, classname: Option<&str>) -> Result<(Vec<Node>, Customize)> {
        self.build_instructions(co)?;
        let mut tokens: Vec<Node> = Vec::new();
        let mut customize = Customize::new();
        if self.is_pypy {
            customize.insert("PyPy".into(), Obj::int(0));
        }
        let codelen = self.code.len() as i64;
        let (free, names, varnames) = unmangle_code_names(co, classname)?;
        self.names = names.items.clone();

        self.load_asserts = HashSet::new();
        let mut i = 0i64;
        while i < codelen {
            if self.code_at(i)? == self.attr("JUMP_IF_TRUE")?
                && i + 4 < codelen
                && self.code_at(i + 3)? == self.attr("POP_TOP")?
                && self.code_at(i + 4)? == self.attr("LOAD_GLOBAL")?
            {
                let name = names.get(self.get_argument(i + 4)?)?;
                if is_assertion_error(&name) {
                    self.load_asserts.insert(i + 4);
                }
            }
            i = self.step(i)?;
        }

        let jump_targets = self.find_jump_targets2()?;
        let replace = self.print_replacements(codelen, true)?;

        let mut extended_arg = 0i64;
        let mut offset = 0i64;
        while offset < codelen {
            'body: {
                let op = self.code_at(offset)?;
                let mut op_name = py_get(self.opc.opname, op as i64)?.to_string();
                let mut oparg = Obj::None;
                let mut pattr = Obj::None;

                if let Some(jumps) = jump_targets.get(&offset) {
                    let mut jump_idx = 0;
                    let mut last_jump_offset = -1i64;
                    for jump_offset in sorted_desc(jumps) {
                        if jump_offset != last_jump_offset {
                            tokens.push(Node::token(Scanner::make_token(
                                "COME_FROM",
                                Obj::int(jump_offset),
                                Obj::str(&jump_offset.to_string()),
                                Offset::Str(format!("{}_{}", offset, jump_idx)),
                                None,
                                None,
                                Some(true),
                                None,
                                false,
                                None,
                            )?));
                            jump_idx += 1;
                            last_jump_offset = jump_offset;
                        }
                    }
                } else if let Some(&then) = self.thens.get(&offset) {
                    tokens.push(Node::token(Scanner::make_token(
                        "THEN",
                        Obj::None,
                        Obj::int(then),
                        Offset::Str(format!("{}_0", offset)),
                        None,
                        None,
                        Some(true),
                        None,
                        false,
                        None,
                    )?));
                }

                let has_arg = op >= self.attr("HAVE_ARGUMENT")?;
                if has_arg {
                    let a = self
                        .get_argument(offset)?
                        .checked_add(extended_arg)
                        .ok_or_else(|| Error::NotImplemented("EXTENDED_ARG values beyond 64 bits".into()))?;
                    oparg = Obj::int(a);
                    extended_arg = 0;
                    if op == self.attr("EXTENDED_ARG")? {
                        extended_arg = a
                            .checked_mul(1 << 16)
                            .ok_or_else(|| Error::NotImplemented("EXTENDED_ARG values beyond 64 bits".into()))?;
                        break 'body;
                    }
                    if op_name == "BUILD_LIST" || op_name == "BUILD_SET" {
                        let t = Scanner::make_token(
                            &op_name,
                            oparg.clone(),
                            pattr.clone(),
                            Offset::Int(offset),
                            self.linestarts.get(&offset).copied(),
                            Some(op),
                            Some(has_arg),
                            Some(self.opc.name),
                            false,
                            None,
                        )?;
                        let collection_type = op_name.split('_').nth(1).unwrap().to_string();
                        let n = tokens.len();
                        if let Some(next) =
                            self.bound_collection_from_tokens(&tokens, &t, n, &format!("CONST_{}", collection_type))?
                        {
                            tokens = next;
                            break 'body;
                        }
                    }
                    if xdis::is_const(self.opc, op) {
                        let const_ = const_at(co, a)?;
                        if let Some(name) = code_name(&const_) {
                            oparg = const_.clone();
                            let is = |s: &str| py_eq(&name, &Obj::str(s));
                            if is("<lambda>") {
                                if op_name != "LOAD_CONST" {
                                    return Err(assertion(""));
                                }
                                op_name = "LOAD_LAMBDA".into();
                            } else if is(self.genexpr_name) {
                                op_name = "LOAD_GENEXPR".into();
                            } else if is("<dictcomp>") {
                                op_name = "LOAD_DICTCOMP".into();
                            } else if is("<setcomp>") {
                                op_name = "LOAD_SETCOMP".into();
                            } else {
                                op_name = "LOAD_CODE".into();
                            }
                            pattr = code_object_pattr(&name)?;
                        } else {
                            consts_len(co)?;
                            pattr = const_;
                        }
                    } else if xdis::is_name(self.opc, op) {
                        pattr = names.get(a)?;
                    } else if xdis::is_jrel(self.opc, op) {
                        pattr = Obj::str(&(offset + 3 + a).to_string());
                        if op == self.attr("JUMP_FORWARD")? {
                            self.get_target(offset)?;
                            if let Some(last) = tokens.last() {
                                if last.is("JUMP_BACK") {
                                    last.set_kind("CONTINUE");
                                }
                            }
                        }
                    } else if xdis::is_jabs(self.opc, op) {
                        pattr = Obj::str(&a.to_string());
                    } else if xdis::is_local(self.opc, op) {
                        pattr = if self.version < (1, 5) { names.get(a)? } else { varnames.get(a)? };
                    } else if xdis::is_compare(self.opc, op) {
                        pattr = cmp_op(self.opc, a)?;
                    } else if xdis::is_free(self.opc, op) {
                        pattr = free.get(a)?;
                    }
                }

                if self.varargs_ops.contains(&op) {
                    if self.version >= (2, 5)
                        && op == self.attr("BUILD_TUPLE")?
                        && self.code_at(self.prev_at(offset)?)? == self.attr("LOAD_CLOSURE")?
                    {
                        break 'body;
                    }
                    op_name = format!("{}_{}", op_name, percent_d(&oparg)?);
                    customize.insert(op_name.clone(), oparg.clone());
                } else if self.version > (2, 0) && op == self.attr("CONTINUE_LOOP")? {
                    customize.insert(op_name.clone(), Obj::int(0));
                } else if ["CONTINUE_LOOP", "EXEC_STMT", "LOAD_LISTCOMP", "LOAD_SETCOMP"].contains(&op_name.as_str()) {
                    customize.insert(op_name.clone(), Obj::int(0));
                } else if op == self.attr("JUMP_ABSOLUTE")? {
                    let target = self.get_target(offset)?;
                    if target <= offset {
                        op_name = "JUMP_BACK".into();
                        let c = if self.stmts.contains(&offset) { Some(self.code_at(offset + 3)?) } else { None };
                        let not_end = match c {
                            Some(c) => c != self.attr("END_FINALLY")? && c != self.attr("POP_BLOCK")?,
                            None => false,
                        };
                        if not_end {
                            let cond1 = self.linestarts.contains_key(&offset)
                                && py_get(&tokens, -1)?.is("JUMP_BACK");
                            if cond1 || !self.not_continue.contains(&offset) {
                                op_name = "CONTINUE".into();
                            }
                        } else {
                            let last = py_get(&tokens, -1)?;
                            if last.is("JUMP_BACK") {
                                last.set_kind("CONTINUE");
                            }
                        }
                    }
                } else if op == self.attr("LOAD_GLOBAL")? {
                    if self.load_asserts.contains(&offset) {
                        op_name = "LOAD_ASSERT".into();
                    }
                } else if op == self.attr("RETURN_VALUE")? && self.return_end_ifs.contains(&offset) {
                    op_name = "RETURN_END_IF".into();
                }

                let linestart = self.linestarts.get(&offset).copied();
                let kind = match replace.get(&offset) {
                    Some(r) => r.to_string(),
                    None => op_name,
                };
                tokens.push(Node::token(Scanner::make_token(
                    &kind,
                    oparg,
                    pattr,
                    Offset::Int(offset),
                    linestart,
                    Some(op),
                    Some(has_arg),
                    Some(self.opc.name),
                    false,
                    None,
                )?));
            }
            offset = self.step(offset)?;
        }
        Ok((tokens, customize))
    }

    /// The part of `Scanner15.ingest` (and `Scanner16.ingest`) after `Scanner26.ingest`.
    pub fn ingest15_post(&mut self, tokens: Vec<Node>) -> Result<Vec<Node>> {
        for t in &tokens {
            let (op, attr) = {
                let tt = t.tok().unwrap();
                (tt.op, tt.attr.clone())
            };
            let unpack_list = self.attr("UNPACK_LIST")?;
            if op == Some(unpack_list) {
                t.set_kind(&format!("UNPACK_LIST_{}", percent_d(&attr)?));
            }
        }
        Ok(tokens)
    }
}

/// `self.opc.cmp_op[i]`
pub(crate) fn cmp_op(opc: &crate::pylib::dis::OpModule, i: i64) -> Result<Obj> {
    let n = opc.cmp_op.len() as i64;
    let k = if i < 0 { n + i } else { i };
    if k < 0 || k >= n {
        return Err(Error::Index("tuple index out of range".into()));
    }
    Ok(Obj::str(opc.cmp_op[k as usize]))
}
