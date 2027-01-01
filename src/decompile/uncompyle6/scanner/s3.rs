//! The scanners of Python 3.0 to 3.6: `scanners/scanner3.py` (`Scanner3`), `scanner30.py`
//! (`Scanner30.detect_control_flow`), `scanner31.py` to `scanner36.py` and `pypy32.py` to
//! `pypy36.py`. `Scanner3.next_except_jump` is not ported: nothing calls it.

use std::collections::HashSet;
use std::rc::Rc;

use indexmap::IndexMap;

use crate::error::{Error, Result};
use crate::pylib::code::Code;
use crate::pylib::obj::{py_eq, small_int, Obj};

use super::{
    assertion, bitand, code_name, code_object_pattr, consts_len, int_of, is_assertion_error, percent_d, percent_s,
    py_get, truthy, Customize, Scanner, Struct, CONST_COLLECTIONS,
};
use crate::decompile::scan::Inst;
use crate::decompile::tree::{Node, Offset, Token};
use crate::decompile::xdis;

/// `a <= b` for two objects that should be integers.
pub(crate) fn le(a: &Obj, b: &Obj) -> Result<bool> {
    match (a.as_bigint(), b.as_bigint()) {
        (Some(x), Some(y)) => Ok(x <= y),
        _ => Err(Error::Type(format!(
            "'<=' not supported between instances of '{}' and '{}'",
            a.type_name(),
            b.type_name()
        ))),
    }
}

/// `get_code_name(code)` of `uncompyle6.util`
fn get_code_name(name: &Obj) -> Result<Obj> {
    match name {
        Obj::Unicode2(b) => match std::str::from_utf8(b) {
            Ok(s) => Ok(Obj::str(s)),
            Err(_) => Err(Error::NotImplemented("UnicodeDecodeError of get_code_name".into())),
        },
        other => Ok(other.clone()),
    }
}

/// `xdis.opcodes.opcode_3x.parse_fn_counts_30_35`
fn parse_fn_counts_30_35(argc: i64) -> (i64, i64, i64) {
    let mut annotate_count = (argc >> 16) & 0x7FFF;
    if annotate_count > 1 {
        annotate_count -= 1;
    }
    (argc & 0xFF, (argc >> 8) & 0xFF, annotate_count)
}

impl Scanner {
    /// `Scanner3.__init__` (after `Scanner.__init__`)
    pub(super) fn init3(&mut self, is_pypy: bool) -> Result<()> {
        let mut setup_ops = self.attrs_of(["SETUP_LOOP", "SETUP_EXCEPT", "SETUP_FINALLY"])?.to_vec();
        let setup_loop = self.attr("SETUP_LOOP")?;
        self.setup_ops_no_loop = setup_ops.iter().copied().filter(|&o| o != setup_loop).collect();
        if self.version >= (3, 2) {
            setup_ops.push(self.attr("SETUP_WITH")?);
        }
        self.setup_ops = setup_ops.into_iter().collect();
        if self.version == (3, 0) {
            self.pop_jump_tf = self.attrs_of(["JUMP_IF_FALSE", "JUMP_IF_TRUE"])?.into_iter().collect();
            self.not_continue_follow = vec!["END_FINALLY", "POP_BLOCK", "POP_TOP"];
        } else {
            self.pop_jump_tf = self.attrs_of(["PJIF", "PJIT"])?.into_iter().collect();
            self.not_continue_follow = vec!["END_FINALLY", "POP_BLOCK"];
        }
        let mut statement_opcodes: HashSet<u32> = self
            .attrs_of([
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
            ])?
            .into_iter()
            .collect();
        statement_opcodes.extend(self.attrs_of(["BREAK_LOOP", "CONTINUE_LOOP"])?);
        statement_opcodes.extend(self.setup_ops_no_loop.iter().copied());
        self.statement_opcodes = statement_opcodes;
        self.designator_ops = self
            .attrs_of([
                "STORE_FAST",
                "STORE_NAME",
                "STORE_GLOBAL",
                "STORE_DEREF",
                "STORE_ATTR",
                "STORE_SUBSCR",
                "UNPACK_SEQUENCE",
                "JUMP_ABSOLUTE",
                "UNPACK_EX",
            ])?
            .into_iter()
            .collect();
        if self.version > (3, 0) {
            self.jump_if_pop = self.attrs_of(["JUMP_IF_FALSE_OR_POP", "JUMP_IF_TRUE_OR_POP"])?.into_iter().collect();
            self.pop_jump_if_pop = self
                .attrs_of(["JUMP_IF_FALSE_OR_POP", "JUMP_IF_TRUE_OR_POP", "POP_JUMP_IF_TRUE", "POP_JUMP_IF_FALSE"])?
                .into_iter()
                .collect();
            let [pjif, pjit, jf, ja] =
                self.attrs_of(["POP_JUMP_IF_FALSE", "POP_JUMP_IF_TRUE", "JUMP_FORWARD", "JUMP_ABSOLUTE"])?;
            self.statement_opcode_sequences = vec![vec![pjif, jf], vec![pjif, ja], vec![pjit, jf], vec![pjit, ja]];
        } else {
            self.jump_if_pop = HashSet::new();
            self.pop_jump_if_pop = HashSet::new();
            let [jf, ja] = self.attrs_of(["JUMP_FORWARD", "JUMP_ABSOLUTE"])?;
            self.statement_opcode_sequences = vec![vec![jf], vec![ja], vec![jf], vec![ja]];
        }
        let mut varargs: HashSet<u32> = self
            .attrs_of([
                "BUILD_LIST",
                "BUILD_TUPLE",
                "BUILD_SET",
                "BUILD_SLICE",
                "BUILD_MAP",
                "UNPACK_SEQUENCE",
                "RAISE_VARARGS",
            ])?
            .into_iter()
            .collect();
        if is_pypy || self.version >= (3, 7) {
            varargs.insert(self.attr("CALL_METHOD")?);
        }
        if self.version >= (3, 5) {
            varargs.extend(self.attrs_of([
                "BUILD_SET_UNPACK",
                "BUILD_MAP_UNPACK",
                "BUILD_LIST_UNPACK",
                "BUILD_TUPLE_UNPACK",
            ])?);
            if self.version >= (3, 6) {
                varargs.insert(self.attr("BUILD_CONST_KEY_MAP")?);
                self.make_function_flags = Some(["default", "keyword-only", "annotation", "closure"]);
            }
        }
        self.varargs_ops = varargs;
        Ok(())
    }

    /// `Scanner3.bound_collection_from_inst`
    #[allow(clippy::too_many_arguments)]
    fn bound_collection_from_inst(
        &self,
        next_tokens: &[Node],
        t: &Token,
        i: usize,
        collection_type: &str,
    ) -> Result<Option<Vec<Node>>> {
        let Some(mut count) = (if t.attr.is_int() { small_int(&t.attr) } else { None }) else {
            return Err(assertion(""));
        };
        if count > i as i64 {
            return Err(assertion(""));
        }
        if collection_type == "CONST_DICT" {
            count += 1;
        }
        if count < 5 {
            return Ok(None);
        }
        let collection_start = i as i64 - count;
        for j in collection_start..i as i64 {
            let opname = py_get(&self.insts, j)?.opname;
            if !matches!(
                opname,
                "LOAD_ASSERT" | "LOAD_CODE" | "LOAD_CONST" | "LOAD_FAST" | "LOAD_GLOBAL" | "LOAD_NAME" | "LOAD_STR"
            ) {
                return Ok(None);
            }
        }
        let collection_enum = CONST_COLLECTIONS
            .iter()
            .position(|c| *c == collection_type)
            .ok_or_else(|| Error::Value("tuple.index(x): x not in tuple".into()))?;
        let keep = next_tokens.len().saturating_sub(count as usize);
        let mut new_tokens: Vec<Node> = next_tokens[..keep].to_vec();
        let start_offset = py_get(&self.insts, collection_start)?.offset;
        new_tokens.push(Node::token(Scanner::make_token(
            "COLLECTION_START",
            Obj::int(collection_enum as i64),
            Obj::str(collection_type),
            Offset::Str(format!("{}_0", start_offset)),
            None,
            None,
            Some(true),
            Some(self.opc.name),
            false,
            Some("pseudo"),
        )?));
        for j in collection_start..i as i64 {
            let inst = py_get(&self.insts, j)?;
            new_tokens.push(Node::token(Scanner::make_token(
                "ADD_VALUE",
                inst.argval.clone(),
                inst.argrepr.clone(),
                Offset::Int(inst.offset),
                inst.starts_line,
                None,
                Some(true),
                Some(self.opc.name),
                false,
                Some(inst.optype),
            )?));
        }
        new_tokens.push(Node::token(Scanner::make_token(
            &format!("BUILD_{}", collection_type),
            t.attr.clone(),
            t.pattr.clone(),
            t.offset.clone(),
            t.linestart,
            None,
            Some(t.has_arg),
            t.opc,
            false,
            Some("pseudo"),
        )?));
        Ok(Some(new_tokens))
    }

    /// `Scanner3.bound_map_from_inst_35`
    fn bound_map_from_inst_35(&self, next_tokens: &[Node], t: &Token, i: usize) -> Result<Option<Vec<Node>>> {
        let Some(count) = (if t.attr.is_int() { small_int(&t.attr) } else { None }) else {
            return Err(assertion(""));
        };
        let i = i as i64;
        if count > i {
            return Ok(None);
        }
        if count < 5 {
            return Ok(None);
        }
        let collection_start = i - count * 2;
        if count * 2 > i {
            return Err(assertion(""));
        }
        let mut j = collection_start;
        while j < i {
            if py_get(&self.insts, j)?.opname != "LOAD_CONST" {
                return Ok(None);
            }
            if py_get(&self.insts, j + 1)?.opname != "LOAD_CONST" {
                return Ok(None);
            }
            j += 2;
        }
        let collection_enum = 3;
        let keep = next_tokens.len().saturating_sub((2 * count) as usize);
        let mut new_tokens: Vec<Node> = next_tokens[..keep].to_vec();
        let first = py_get(&self.insts, collection_start)?;
        new_tokens.push(Node::token(Scanner::make_token(
            "COLLECTION_START",
            Obj::int(collection_enum),
            Obj::str("CONST_MAP"),
            Offset::Str(format!("{}_0", first.offset)),
            first.starts_line,
            None,
            Some(true),
            Some(self.opc.name),
            false,
            Some("pseudo"),
        )?));
        let mut j = collection_start;
        while j < i {
            for (name, k) in [("ADD_KEY", j), ("ADD_VALUE", j + 1)] {
                let inst = py_get(&self.insts, k)?;
                new_tokens.push(Node::token(Scanner::make_token(
                    name,
                    inst.argval.clone(),
                    inst.argrepr.clone(),
                    Offset::Int(inst.offset),
                    inst.starts_line,
                    None,
                    Some(true),
                    Some(self.opc.name),
                    false,
                    Some("pseudo"),
                )?));
            }
            j += 2;
        }
        new_tokens.push(Node::token(Scanner::make_token(
            "BUILD_DICT_OLDER",
            t.attr.clone(),
            t.pattr.clone(),
            t.offset.clone(),
            t.linestart,
            None,
            Some(t.has_arg),
            t.opc,
            false,
            Some("pseudo"),
        )?));
        Ok(Some(new_tokens))
    }

    /// `Scanner3.ingest` (Python 3.0 to 3.6)
    pub fn ingest3(&mut self, co: &Rc<Code>) -> Result<(Vec<Node>, Customize)> {
        self.build_instructions(co)?;
        let mut customize = Customize::new();
        if self.is_pypy {
            customize.insert("PyPy".into(), Obj::int(0));
        }

        // Scan for assertions: LOAD_GLOBAL AssertionError after a conditional jump whose
        // target follows a RAISE_VARARGS.
        self.load_asserts = HashSet::new();
        let n = self.insts.len();
        for i in 0..n {
            let inst = self.insts[i].clone();
            let opname = inst.opname;
            let (assert_can_follow, jump_if_inst) = if self.version == (3, 0) {
                let mut acf = opname == "POP_TOP" && i + 1 < n;
                let mut jii = None;
                if acf {
                    let prev_inst = py_get(&self.insts, i as i64 - 1)?;
                    acf = matches!(prev_inst.opname, "JUMP_IF_TRUE" | "JUMP_IF_FALSE") && i + 1 < n;
                    jii = Some(prev_inst);
                }
                (acf, jii)
            } else {
                (matches!(opname, "POP_JUMP_IF_TRUE" | "POP_JUMP_IF_FALSE") && i + 1 < n, Some(inst.clone()))
            };
            if assert_can_follow {
                let next_inst = &self.insts[i + 1];
                let jii = jump_if_inst.unwrap();
                if next_inst.opname == "LOAD_GLOBAL" && is_assertion_error(&next_inst.argval) && jii.argval.truthy() {
                    let raise_idx = self.inst_index(self.prev_at(int_of(&jii.argval)?)?)?;
                    if self.insts[raise_idx].opname.starts_with("RAISE_VARARGS") {
                        self.load_asserts.insert(next_inst.offset);
                    }
                }
            }
        }

        let jump_targets = self.find_jump_targets3()?;

        let mut last_op_was_break = false;
        let mut new_tokens: Vec<Node> = Vec::new();
        for i in 0..n {
            let inst = self.insts[i].clone();
            let mut opname: String = inst.opname.to_string();
            let mut argval = inst.argval.clone();
            let mut pattr = inst.argrepr.clone();
            let mut t = Scanner::make_token(
                &opname,
                argval.clone(),
                pattr.clone(),
                Offset::Int(inst.offset),
                inst.starts_line,
                Some(inst.opcode),
                Some(inst.has_arg),
                Some(self.opc.name),
                inst.has_extended_arg,
                None,
            )?;

            // things that smash new_tokens like BUILD_LIST come first
            if matches!(inst.opname, "BUILD_CONST_KEY_MAP" | "BUILD_LIST" | "BUILD_SET") {
                let collection_type = if inst.opname.starts_with("BUILD_CONST_KEY_MAP") {
                    "DICT".to_string()
                } else {
                    inst.opname.split('_').nth(1).unwrap().to_string()
                };
                if let Some(try_tokens) =
                    self.bound_collection_from_inst(&new_tokens, &t, i, &format!("CONST_{}", collection_type))?
                {
                    new_tokens = try_tokens;
                    continue;
                }
            } else if inst.opname == "BUILD_MAP" && self.version >= (3, 5) {
                if let Some(try_tokens) = self.bound_map_from_inst_35(&new_tokens, &t, i)? {
                    new_tokens = try_tokens;
                    continue;
                }
            }

            let op = inst.opcode;
            if inst.opname == "EXTENDED_ARG" {
                continue;
            }

            if let Some(jumps) = jump_targets.get(&inst.offset) {
                let mut jumps = jumps.clone();
                jumps.sort_by(|a, b| b.cmp(a));
                for (jump_idx, &jump_offset) in jumps.iter().enumerate() {
                    let mut come_from_name = "COME_FROM".to_string();
                    let mut come_from_opname = self.opname_for_offset(jump_offset)?;
                    if come_from_opname == "EXTENDED_ARG" {
                        let j = xdis::next_offset(op, self.opc, jump_offset);
                        come_from_opname = self.opname_for_offset(j)?;
                    }
                    if let Some(come_from_type) = come_from_opname.strip_prefix("SETUP_") {
                        come_from_name = format!("COME_FROM_{}", come_from_type);
                    } else if self.except_targets.contains_key(&inst.offset) {
                        come_from_name = "COME_FROM_EXCEPT_CLAUSE".into();
                    }
                    new_tokens.push(Node::token(Scanner::make_token(
                        &come_from_name,
                        Obj::int(jump_offset),
                        Obj::str(&jump_offset.to_string()),
                        Offset::Str(format!("{}_{}", inst.offset, jump_idx)),
                        None,
                        None,
                        Some(true),
                        Some(self.opc.name),
                        false,
                        None,
                    )?));
                }
            } else if let Some(&end_offset) = self.else_start.get(&inst.offset) {
                new_tokens.push(Node::token(Scanner::make_token(
                    "ELSE",
                    Obj::None,
                    Obj::str(&end_offset.to_string()),
                    Offset::Str(inst.offset.to_string()),
                    None,
                    None,
                    Some(true),
                    Some(self.opc.name),
                    false,
                    None,
                )?));
            }

            if xdis::is_const(self.opc, op) {
                let const_ = argval.clone();
                if let Some(name) = code_name(&const_) {
                    let co_name = get_code_name(&name)?;
                    let is = |s: &str| py_eq(&co_name, &Obj::str(s));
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
                    pattr = code_object_pattr(&co_name)?;
                } else if const_.is_str() {
                    opname = "LOAD_STR".into();
                } else {
                    if let Some(a) = inst.arg {
                        if a < consts_len(co)? {
                            // argval, _ = _get_const_info(inst.arg, co.co_consts): the same object
                            argval = super::const_at(co, a)?;
                        }
                    }
                    pattr = const_;
                }
            } else if inst.opname == "LOAD_FAST" && py_eq(&argval, &Obj::str(".0")) {
                opname = "LOAD_ARG".into();
            } else if inst.opname == "MAKE_FUNCTION" || inst.opname == "MAKE_CLOSURE" {
                let attr: Obj;
                if self.version >= (3, 6) {
                    let mut flags = int_of(&argval)?;
                    opname = if flags == 8 {
                        "MAKE_FUNCTION_CLOSURE".into()
                    } else if flags == 9 {
                        "MAKE_FUNCTION_CLOSURE_POS".into()
                    } else {
                        format!("MAKE_FUNCTION_{}", flags)
                    };
                    let mut bits = Vec::new();
                    for _ in 0..4 {
                        bits.push(Obj::int(flags & 1));
                        flags >>= 1;
                    }
                    attr = Obj::List(Rc::new(std::cell::RefCell::new(bits)));
                } else {
                    let (pos_args, name_pair_args, annotate_args) = parse_fn_counts_30_35(int_of(&inst.argval)?);
                    pattr = Obj::str(&format!(
                        "{} positional, {} keyword only, {} annotated",
                        pos_args, name_pair_args, annotate_args
                    ));
                    if name_pair_args > 0 && annotate_args > 0 {
                        opname.push_str(&format!("_N{}_A{}", name_pair_args, annotate_args));
                    } else if annotate_args > 0 {
                        opname.push_str(&format!("_A_{}", annotate_args));
                    } else if name_pair_args > 0 {
                        opname.push_str(&format!("_N_{}", name_pair_args));
                    } else {
                        opname.push_str("_0");
                    }
                    attr = Obj::tuple(vec![Obj::int(pos_args), Obj::int(name_pair_args), Obj::int(annotate_args)]);
                }
                new_tokens.push(Node::token(Scanner::make_token(
                    &opname,
                    attr,
                    pattr,
                    Offset::Int(inst.offset),
                    inst.starts_line,
                    Some(op),
                    Some(inst.has_arg),
                    Some(self.opc.name),
                    false,
                    None,
                )?));
                continue;
            } else if self.varargs_ops.contains(&op) {
                let pos_args = argval.clone();
                if self.is_pypy && !pos_args.truthy() && opname == "BUILD_MAP" {
                    opname = "BUILD_MAP_n".into();
                } else {
                    opname = format!("{}_{}", opname, percent_d(&pos_args)?);
                }
            } else if self.is_pypy && (opname == "JUMP_IF_NOT_DEBUG" || opname == "CALL_FUNCTION") {
                if opname == "JUMP_IF_NOT_DEBUG" {
                    customize.insert(opname.clone(), Obj::int(0));
                } else if self.version >= (3, 6) && gt(&argval, 255)? {
                    opname = "CALL_FUNCTION_KW".into();
                }
            } else if opname == "UNPACK_EX" {
                let a = int_of(&argval)?;
                let before_args = a & 0xFF;
                let after_args = (a >> 8) & 0xFF;
                pattr = Obj::str(&format!("{} before vararg, {} after", before_args, after_args));
                argval = Obj::tuple(vec![Obj::int(before_args), Obj::int(after_args)]);
                opname = format!("{}_{}+{}", opname, before_args, after_args);
            } else if op == self.attr("JUMP_ABSOLUTE")? {
                pattr = argval.clone();
                let target = self.get_target(inst.offset)?;
                if target <= inst.offset {
                    let next_opname = py_get(&self.insts, i as i64 + 1)?.opname;
                    let mut is_continue = self.insts[self.inst_index(target)?].opname == "FOR_ITER"
                        && py_get(&self.insts, i as i64 + 1)?.opname == "JUMP_FORWARD";
                    if self.version == (3, 0) && py_get(&self.insts, i as i64 + 1)?.opname == "JUMP_FORWARD" && !is_continue {
                        let target_prev = self.inst_index(self.prev_at(target)?)?;
                        is_continue = self.insts[target_prev].opname == "SETUP_LOOP";
                    }
                    if is_continue
                        || (self.stmts.contains(&inst.offset)
                            && truthy(inst.starts_line)
                            && !self.not_continue_follow.contains(&next_opname))
                    {
                        opname = "CONTINUE".into();
                    } else {
                        opname = "JUMP_BACK".into();
                        let last = py_get(&new_tokens, -1)?;
                        if last.is("JUMP_BACK") && le(&last.attr(), &argval)? {
                            if py_get(&new_tokens, -2)?.is("BREAK_LOOP") {
                                new_tokens.pop();
                            } else {
                                last.set_kind("CONTINUE");
                            }
                        }
                    }
                    if last_op_was_break && opname == "CONTINUE" {
                        last_op_was_break = false;
                        continue;
                    }
                }
            } else if op == self.attr("RETURN_VALUE")? {
                if self.return_end_ifs.contains(&inst.offset) {
                    opname = "RETURN_END_IF".into();
                }
            } else if self.load_asserts.contains(&inst.offset) {
                opname = "LOAD_ASSERT".into();
            }

            last_op_was_break = opname == "BREAK_LOOP";
            t.kind = Rc::from(opname.as_str());
            t.attr = argval;
            t.pattr = pattr;
            new_tokens.push(Node::token(t));
        }
        Ok((new_tokens, customize))
    }

    /// `Scanner3.find_jump_targets`
    pub fn find_jump_targets3(&mut self) -> Result<IndexMap<i64, Vec<i64>>> {
        let n = self.code.len() as i64;
        self.structs = vec![Struct::new("root", 0, n - 1)];
        self.loops = Vec::new();
        self.fixed_jumps = IndexMap::new();
        self.except_targets = IndexMap::new();
        self.ignore_if = HashSet::new();
        self.build_statement_indices3(false)?;
        self.else_start = IndexMap::new();
        self.not_continue = HashSet::new();
        self.return_end_ifs = HashSet::new();
        self.setup_loop_targets = IndexMap::new();
        self.setup_loops = IndexMap::new();

        let mut targets: IndexMap<i64, Vec<i64>> = IndexMap::new();
        for i in 0..self.insts.len() {
            let offset = self.insts[i].offset;
            let op = self.insts[i].opcode;
            if self.version == (3, 0) {
                self.detect_control_flow30(offset, &targets, i)?;
            } else {
                self.detect_control_flow3(offset, &targets, i)?;
            }
            let inst = self.insts[i].clone();
            if inst.has_arg {
                let mut label = self.fixed_jumps.get(&offset).copied();
                let oparg = inst.arg;
                let next_offset = if self.version >= (3, 6) && self.code_at(offset)? == self.attr("EXTENDED_ARG")? {
                    let j = xdis::next_offset(op, self.opc, offset);
                    xdis::next_offset(op, self.opc, j)
                } else {
                    xdis::next_offset(op, self.opc, offset)
                };
                if label.is_none() {
                    if xdis::is_jrel(self.opc, op) && op != self.attr("FOR_ITER")? {
                        label = Some(next_offset + arg_of(oparg)?);
                    } else if xdis::is_jabs(self.opc, op) && self.jump_if_pop.contains(&op) && arg_of(oparg)? > offset {
                        label = Some(arg_of(oparg)?);
                    }
                }
                if let Some(label) = label.filter(|&l| l != -1) {
                    targets.entry(label).or_default().push(offset);
                }
            } else if op == self.attr("END_FINALLY")? && self.fixed_jumps.contains_key(&offset) {
                let label = self.fixed_jumps[&offset];
                targets.entry(label).or_default().push(offset);
            }
        }
        Ok(targets)
    }

    /// `Scanner3.build_statement_indices` and `Scanner37Base.build_statement_indices`, which
    /// differ in the `j > 0` of the loop over the preceding absolute jumps (`guard`).
    pub fn build_statement_indices3(&mut self, guard: bool) -> Result<()> {
        let start = 0i64;
        let end = self.code.len() as i64;
        let codelen = end;
        let statement_opcodes: Vec<u32> = self.statement_opcodes.iter().copied().collect();
        let prelim = self.inst_matches(start, end, &statement_opcodes, None, false)?;
        let mut stmts: HashSet<i64> = prelim.iter().copied().collect();
        let mut pass_stmts: HashSet<i64> = HashSet::new();
        let sequences = self.statement_opcode_sequences.clone();
        for sequence in &sequences {
            let limit = end - (sequence.len() as i64 + 1);
            let mut pos = start;
            while pos < limit {
                let mut i = pos;
                let mut matched = true;
                for &elem in sequence {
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
        let stmt_offset_list: Vec<i64> = if !pass_stmts.is_empty() {
            let mut v: Vec<i64> = stmts.iter().copied().collect();
            v.sort();
            v
        } else {
            prelim
        };
        let mut slist: Vec<i64> = Vec::new();
        let mut last_stmt_offset = -1i64;
        let mut i = 0i64;
        for &stmt_offset in &stmt_offset_list {
            let code = self.code_at(stmt_offset)?;
            if code == self.attr("JUMP_ABSOLUTE")? && !pass_stmts.contains(&stmt_offset) {
                let target = self.get_target(stmt_offset)?;
                if target > stmt_offset || self.line_at(last_stmt_offset)?.l_no == self.line_at(stmt_offset)?.l_no {
                    if !stmts.remove(&stmt_offset) {
                        return Err(super::key_error(stmt_offset));
                    }
                    continue;
                }
                let ja = self.attr("JUMP_ABSOLUTE")?;
                let mut j = self.prev_at(stmt_offset)?;
                while self.code_at(j)? == ja && (!guard || j > 0) {
                    let k = self.prev_at(j)?;
                    if k == j {
                        return Err(Error::NotImplemented(
                            "uncompyle6 build_statement_indices loops forever on this code".into(),
                        ));
                    }
                    j = k;
                }
                if self.code_at(j)? == self.attr("LIST_APPEND")? {
                    if !stmts.remove(&stmt_offset) {
                        return Err(super::key_error(stmt_offset));
                    }
                    continue;
                }
            } else if code == self.attr("POP_TOP")? && self.code_at(self.prev_at(stmt_offset)?)? == self.attr("ROT_TWO")? {
                if !stmts.remove(&stmt_offset) {
                    return Err(super::key_error(stmt_offset));
                }
                continue;
            } else if self.designator_ops.contains(&code) {
                let mut j = self.prev_at(stmt_offset)?;
                while self.designator_ops.contains(&self.code_at(j)?) {
                    let k = self.prev_at(j)?;
                    if k == j {
                        return Err(Error::NotImplemented(
                            "uncompyle6 build_statement_indices loops forever on this code".into(),
                        ));
                    }
                    j = k;
                }
                if self.code_at(j)? == self.attr("FOR_ITER")? {
                    if !stmts.remove(&stmt_offset) {
                        return Err(super::key_error(stmt_offset));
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

    /// `Scanner3.is_jump_back`
    pub fn is_jump_back(&self, offset: i64) -> Result<bool> {
        if self.code_at(offset)? != self.attr("JUMP_ABSOLUTE")? {
            return Ok(false);
        }
        Ok(offset > self.get_target(offset)?)
    }

    /// `Scanner3.rem_or`
    pub fn rem_or3(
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
        let mut instr_offsets = self.inst_matches(start, end, instr, target, include_beyond_target)?;
        let jump_true_op = if self.version == (3, 0) {
            self.attr("JUMP_IF_TRUE")?
        } else {
            self.attr("POP_JUMP_IF_TRUE")?
        };
        let pjit_offsets = self.inst_matches(start, end, &[jump_true_op], None, false)?;
        for pjit_offset in pjit_offsets {
            let pjit_tgt = self.get_target(pjit_offset)? - 3;
            instr_offsets = instr_offsets.into_iter().filter(|&o| o <= pjit_offset || o >= pjit_tgt).collect();
        }
        Ok(instr_offsets)
    }

    /// The innermost parent structure of an offset.
    pub(super) fn parent_struct(&self, offset: i64) -> (Struct, i64, i64) {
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
        (parent, start, end)
    }

    /// The `SETUP_LOOP` case of `Scanner3.detect_control_flow`, `Scanner30.detect_control_flow`
    /// and `Scanner37Base.detect_control_flow` (3.7); `v30` selects the variant of 3.0.
    pub(super) fn detect_setup_loop3(&mut self, offset: i64, inst: &Inst, parent: &Struct, start: i64, v30: bool) -> Result<()> {
        let ja = self.attr("JUMP_ABSOLUTE")?;
        let start = if v30 { start + self.size(inst.opcode) } else { start + inst.inst_size };
        let mut target = self.get_target(offset)?;
        let mut end = Scanner::restrict_to_parent(target, parent);
        self.setup_loops.insert(target, offset);
        if target != end {
            self.fixed_jumps.insert(offset, end);
        }
        let next_line_byte = self.line_at(offset)?.next;
        let mut jump_back = self.last_instr(start, end, &[ja], Some(next_line_byte), false)?;
        let jump_forward_offset = match jump_back {
            Some(jb) if jb != 0 => Some(xdis::next_offset(self.code_at(jb)?, self.opc, jb)),
            _ => None,
        };
        let return_val_offset1 = self.prev_at(self.prev_at(end)?)?;
        if let Some(jb) = jump_back.filter(|&v| v != 0) {
            let jfo = jump_forward_offset.unwrap();
            if jb != self.prev_at(end)? && self.is_jump_forward(jfo)? {
                let c = self.code_at(self.prev_at(end)?)?;
                let rv = self.attr("RETURN_VALUE")?;
                if c == rv || (c == self.attr("POP_BLOCK")? && self.code_at(return_val_offset1)? == rv) {
                    jump_back = None;
                }
            }
        }
        let loop_type: &str;
        let jump_back: i64 = if !truthy(jump_back) {
            // loop suite ends in return
            let rv = self.attr("RETURN_VALUE")?;
            let jb = self.last_instr(start, end, &[rv], None, true)?;
            let Some(jb) = jb.filter(|&v| v != 0) else { return Ok(()) };
            let jb_inst = self.get_inst(jb)?;
            let jump_back = self.next_offset(jb_inst.opcode, jb);
            let mut if_offset = None;
            let c = self.code_at(self.prev_at(next_line_byte)?)?;
            let is_jump_tf = if v30 {
                c == self.attr("JUMP_IF_FALSE")? || c == self.attr("JUMP_IF_TRUE")?
            } else {
                self.pop_jump_tf.contains(&c)
            };
            if !is_jump_tf {
                if_offset = Some(self.prev_at(next_line_byte)?);
            }
            if truthy(if_offset) {
                loop_type = "while";
                self.ignore_if.insert(if_offset.unwrap());
            } else {
                loop_type = "for";
            }
            target = next_line_byte;
            end = if v30 { jump_back + 3 } else { xdis::next_offset(self.code_at(jump_back)?, self.opc, jump_back) };
            jump_back
        } else {
            let mut jb_opt = jump_back;
            if self.get_target(jump_back.unwrap())? >= next_line_byte {
                jb_opt = self.last_instr(start, end, &[ja], Some(start), false)?;
            }
            // get_inst(None): None is not in offset2inst_index and None - 2 fails
            let Some(mut jb) = jb_opt else {
                return Err(Error::Type(format!(
                    "unsupported operand type(s) for -=: 'NoneType' and 'int'"
                )));
            };
            let jb_inst = self.get_inst(jb)?;
            let jb_next_offset = self.next_offset(jb_inst.opcode, jb);
            if end > jb_next_offset && self.is_jump_forward(end)? {
                if self.is_jump_forward(jb_next_offset)? {
                    if v30 {
                        if self.get_target(jb + 4)? == self.get_target(end)? {
                            self.fixed_jumps.insert(offset, jb + 4);
                            end = jb_next_offset;
                        }
                    } else if self.get_target(jb_next_offset)? == self.get_target(end)? {
                        self.fixed_jumps.insert(offset, jb_next_offset);
                        end = jb_next_offset;
                    }
                }
            } else if target < offset {
                self.fixed_jumps.insert(offset, if v30 { jb + 4 } else { jb_next_offset });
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
        self.structs.push(Struct::new(&format!("{}-loop", loop_type), target, jump_back));
        let mut after_jump_offset = xdis::next_offset(self.code_at(jump_back)?, self.opc, jump_back);
        if v30 && self.get_inst(after_jump_offset)?.opname == "POP_TOP" {
            after_jump_offset = xdis::next_offset(self.code_at(after_jump_offset)?, self.opc, after_jump_offset);
        }
        if after_jump_offset != end {
            self.structs.push(Struct::new(&format!("{}-else", loop_type), after_jump_offset, end));
        }
        Ok(())
    }

    /// `Scanner3.detect_control_flow`: detect the block structures and their boundaries to fix
    /// optimized jumps.
    pub fn detect_control_flow3(&mut self, offset: i64, targets: &IndexMap<i64, Vec<i64>>, inst_index: usize) -> Result<()> {
        let inst = self.insts[inst_index].clone();
        let op = inst.opcode;
        let (parent, start, end) = self.parent_struct(offset);
        let _ = end;

        if self.version < (3, 8) && op == self.attr("SETUP_LOOP")? {
            return self.detect_setup_loop3(offset, &inst, &parent, start, false);
        } else if self.pop_jump_tf.contains(&op) {
            return self.detect_pop_jump3(offset, &inst, &parent, targets, inst_index);
        } else if self.version < (3, 8) && op == self.attr("SETUP_EXCEPT")? {
            let target = self.get_target(offset)?;
            let end = Scanner::restrict_to_parent(target, &parent);
            self.fixed_jumps.insert(offset, end);
        } else if op == self.attr("POP_EXCEPT")? {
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
            let end = Scanner::restrict_to_parent(target, &parent);
            self.fixed_jumps.insert(offset, end);
        } else if self.jump_if_pop.contains(&op) {
            self.detect_jump_if_pop(offset, &parent)?;
        } else if self.version >= (3, 5) {
            self.detect_return_end_if(offset, op, false)?;
        }
        Ok(())
    }

    /// The `JUMP_IF_{FALSE,TRUE}_OR_POP` case of `detect_control_flow`.
    pub(super) fn detect_jump_if_pop(&mut self, offset: i64, parent: &Struct) -> Result<()> {
        let target = self.get_target(offset)?;
        if target > offset {
            let jf = self.attr("JUMP_FORWARD")?;
            let unop_target = self.last_instr(offset, target, &[jf], Some(target), true)?;
            let fixed = match unop_target {
                Some(u) if u != 0 && self.code_at(u + 3)? != self.attr("ROT_TWO")? => u,
                _ => Scanner::restrict_to_parent(target, parent),
            };
            self.fixed_jumps.insert(offset, fixed);
        }
        Ok(())
    }

    /// The last case of `detect_control_flow` (3.5 and later): `RETURN_VALUE` before a jump is
    /// not `RETURN_END_IF`. `v30` selects the variant of `Scanner30` (which looks at the byte
    /// after the opcode and uses the opcodes of 3.0).
    pub(super) fn detect_return_end_if(&mut self, offset: i64, op: u32, v30: bool) -> Result<()> {
        if op == self.attr("RETURN_VALUE")? {
            let next_offset = if v30 { offset + 1 } else { xdis::next_offset(op, self.opc, offset) };
            if next_offset < self.code.len() as i64
                && self.code_at(next_offset)? == self.attr("JUMP_ABSOLUTE")?
                && self.return_end_ifs.contains(&offset)
            {
                self.return_end_ifs.remove(&offset);
            }
        } else if op == self.attr("JUMP_FORWARD")? {
            let rtarget = self.get_target(offset)?;
            let rtarget_prev = self.prev_at(rtarget)?;
            if self.code_at(rtarget_prev)? == self.attr("RETURN_VALUE")? && self.return_end_ifs.contains(&rtarget_prev) {
                // op3.JUMP_FORWARD, op3.JUMP_ABSOLUTE of opcode_33 (or opcode_30 / opcode_37)
                let jumps: [u32; 2] = if v30 { [110, 113] } else { [110, 113] };
                let mut i = rtarget_prev;
                while i != offset {
                    if jumps.contains(&self.code_at(i)?) {
                        return Ok(());
                    }
                    let k = self.prev_at(i)?;
                    if k == i {
                        return Err(Error::NotImplemented(
                            "uncompyle6 detect_control_flow loops forever on this code".into(),
                        ));
                    }
                    i = k;
                }
                self.return_end_ifs.remove(&rtarget_prev);
            }
        }
        Ok(())
    }

    /// The `POP_JUMP_IF_{FALSE,TRUE}` case of `Scanner3.detect_control_flow`.
    fn detect_pop_jump3(
        &mut self,
        offset: i64,
        inst: &Inst,
        parent: &Struct,
        targets: &IndexMap<i64, Vec<i64>>,
        inst_index: usize,
    ) -> Result<()> {
        let op = inst.opcode;
        let start = offset + inst.inst_size;
        let target = int_of(&inst.argval)?;
        let mut rtarget = Scanner::restrict_to_parent(target, parent);

        if target != rtarget && parent.kind == "and/or" {
            self.fixed_jumps.insert(offset, rtarget);
            return Ok(());
        }

        let pretarget = self.get_inst(self.prev_at(target)?)?;
        if self.pop_jump_if_pop.contains(&pretarget.opcode) && target > offset && pretarget.offset != offset {
            let pretarget_argval_ne = !(pretarget.argval.is_int() && small_int(&pretarget.argval) == Some(target));
            if self.version < (3, 5) || pretarget_argval_ne {
                self.fixed_jumps.insert(offset, pretarget.offset);
                self.structs.push(Struct::new("and/or", start, pretarget.offset));
                return Ok(());
            }
        }

        let pre_rtarget = self.prev_at(rtarget)?;

        if op == self.attr("POP_JUMP_IF_FALSE")? {
            let pjif = self.attr("POP_JUMP_IF_FALSE")?;
            let m = self.rem_or3(start, self.next_stmt_at(offset)?, &[pjif], Some(target), false)?;
            if !m.is_empty() {
                let is_jump_forward = self.is_jump_forward(pre_rtarget)?;
                if is_jump_forward
                    && !self.stmts.contains(&pre_rtarget)
                    && Scanner::restrict_to_parent(self.get_target(pre_rtarget)?, parent) == rtarget
                {
                    let ppr = self.prev_at(pre_rtarget)?;
                    let pop_jump_tf: Vec<u32> = self.pop_jump_tf.iter().copied().collect();
                    let first = self.code_at(ppr)? == self.attr("JUMP_ABSOLUTE")?
                        && !self.remove_mid_line_ifs(&[offset])?.is_empty()
                        && target == self.get_target(ppr)?
                        && (!self.stmts.contains(&ppr) || self.get_target(ppr)? > ppr)
                        && 1 == self.remove_mid_line_ifs(&self.rem_or3(start, ppr, &pop_jump_tf, Some(target), false)?)?.len();
                    if !first {
                        let second = self.code_at(ppr)? == self.attr("RETURN_VALUE")?
                            && !self.remove_mid_line_ifs(&[offset])?.is_empty()
                            && {
                                let a: HashSet<i64> = self
                                    .remove_mid_line_ifs(&self.rem_or3(start, ppr, &pop_jump_tf, Some(target), false)?)?
                                    .into_iter()
                                    .collect();
                                let instr = self.attrs_of(["POP_JUMP_IF_FALSE", "POP_JUMP_IF_TRUE", "JUMP_ABSOLUTE"])?;
                                let b: HashSet<i64> = self
                                    .remove_mid_line_ifs(&self.rem_or3(start, ppr, &instr, Some(pre_rtarget), true)?)?
                                    .into_iter()
                                    .collect();
                                a.union(&b).count() == 1
                            };
                        if !second && self.version <= (3, 2) {
                            let mut fix = None;
                            let jump_ifs = self.inst_matches(start, self.next_stmt_at(offset)?, &[pjif], None, false)?;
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
                    if self.version < (3, 6) {
                        self.fixed_jumps.insert(offset, *m.last().unwrap());
                    } else if target > offset {
                        self.fixed_jumps.insert(offset, target);
                    }
                    return Ok(());
                }
            }
        } else {
            let next = self.next_stmt_at(offset)?;
            if self.prev_at(next)? == offset {
                // pass
            } else if self.is_jump_forward(next)? && target == self.get_target(next)? {
                if self.code_at(self.prev_at(next)?)? == self.attr("POP_JUMP_IF_FALSE")? {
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
                && self.is_jump_forward(target)?
                && self.get_target(target)? == self.get_target(next)?
            {
                let v = self.prev_at(next)?;
                self.fixed_jumps.insert(offset, v);
                return Ok(());
            }
        }

        // no structure for the test of a while loop
        if self.ignore_if.contains(&offset) {
            return Ok(());
        }

        let ja = self.attr("JUMP_ABSOLUTE")?;
        let rtarget_is_ja = self.code_at(pre_rtarget)? == ja;
        if rtarget_is_ja
            && self.stmts.contains(&pre_rtarget)
            && pre_rtarget != offset
            && self.prev_at(pre_rtarget)? != offset
            && !(self.code_at(rtarget)? == ja
                && self.code_at(rtarget + 3)? == self.attr("POP_BLOCK")?
                && self.code_at(self.prev_at(pre_rtarget)?)? != ja)
        {
            rtarget = pre_rtarget;
        }

        let rtarget_break: Vec<u32> = if self.version < (3, 8) {
            self.attrs_of(["RETURN_VALUE", "BREAK_LOOP"])?.to_vec()
        } else {
            vec![self.attr("RETURN_VALUE")?]
        };

        if self.is_jump_forward(pre_rtarget)? || (rtarget_is_ja && self.version >= (3, 5)) {
            let if_end = self.get_target(pre_rtarget)?;
            if if_end < pre_rtarget
                && self.version < (3, 8)
                && self.code_at(self.prev_at(if_end)?)? == self.attr("SETUP_LOOP")?
                && if_end > start
            {
                return Ok(());
            }
            let end = Scanner::restrict_to_parent(if_end, parent);
            self.structs.push(Struct::new("if-then", start, pre_rtarget));
            self.not_continue.insert(pre_rtarget);
            if rtarget < end {
                let c = self.code_at(rtarget)?;
                let cond = !(c == self.attr("END_FINALLY")? || c == ja) && {
                    let p = self.code_at(self.prev_at(pre_rtarget)?)?;
                    !(p == self.attr("POP_EXCEPT")? || p == self.attr("END_FINALLY")?)
                };
                if cond {
                    self.structs.push(Struct::new("else", rtarget, end));
                    self.else_start.insert(rtarget, end);
                }
            }
        } else if self.is_jump_back(pre_rtarget)? {
            self.structs.push(Struct::new("if-then", start, pre_rtarget));
            self.not_continue.insert(pre_rtarget);
        } else if rtarget_break.contains(&self.code_at(pre_rtarget)?) {
            self.structs.push(Struct::new("if-then", start, rtarget));
            let jump_prev = self.prev_at(offset)?;
            if self.is_pypy && self.code_at(jump_prev)? == self.attr("COMPARE_OP")? {
                let c = super::s2::cmp_op(self.opc, self.code_at(jump_prev + 1)? as i64)?;
                if py_eq(&c, &Obj::str("exception-match")) {
                    return Ok(());
                }
            }
            if self.version >= (3, 5) {
                if self.version < (3, 6) && self.code_at(rtarget)? == self.attr("SETUP_EXCEPT")? {
                    return Ok(());
                }
                let mut next_op = rtarget;
                if self.code_at(next_op)? == self.attr("POP_BLOCK")? {
                    next_op += self.size(self.code_at(next_op)?);
                }
                if self.code_at(next_op)? == ja {
                    next_op += self.size(self.code_at(next_op)?);
                }
                if let Some(try_ops) = targets.get(&next_op) {
                    for &try_op in try_ops {
                        let come_from_op = self.code_at(try_op)?;
                        if self.version < (3, 8) && come_from_op == self.attr("SETUP_EXCEPT")? {
                            return Ok(());
                        }
                    }
                }
            }
            if self.version >= (3, 4) {
                self.fixed_jumps.insert(offset, rtarget);
            }
            if self.code_at(pre_rtarget)? == self.attr("RETURN_VALUE")? {
                let exception_match = inst_index > 0
                    && py_eq(&self.insts[inst_index - 1].argval, &Obj::str("exception-match"));
                if !exception_match {
                    self.return_end_ifs.insert(pre_rtarget);
                }
            } else {
                self.fixed_jumps.insert(offset, rtarget);
                self.not_continue.insert(pre_rtarget);
            }
        } else {
            let mut normal_jump = self.version >= (3, 6);
            if self.version == (3, 5) {
                let j = self.inst_index(target)?;
                if j + 2 < self.insts.len() && self.insts[j + 2].is_jump_target {
                    normal_jump = self.insts[j + 1].opname == "POP_BLOCK";
                }
            }
            if normal_jump {
                if target > offset {
                    self.fixed_jumps.insert(offset, target);
                }
            } else if rtarget > offset {
                self.fixed_jumps.insert(offset, rtarget);
            }
        }
        Ok(())
    }

    /// `Scanner30.detect_control_flow`
    pub fn detect_control_flow30(&mut self, offset: i64, targets: &IndexMap<i64, Vec<i64>>, inst_index: usize) -> Result<()> {
        let inst = self.insts[inst_index].clone();
        let op = inst.opcode;
        let (parent, start, _end) = self.parent_struct(offset);

        if op == self.attr("SETUP_LOOP")? {
            return self.detect_setup_loop3(offset, &inst, &parent, start, true);
        } else if self.pop_jump_tf.contains(&op) {
            return self.detect_jump_tf30(offset, op, &parent, targets);
        } else if op == self.attr("SETUP_EXCEPT")? {
            let target = self.get_target(offset)?;
            let end = Scanner::restrict_to_parent(target, &parent);
            self.fixed_jumps.insert(offset, end);
        } else if op == self.attr("SETUP_FINALLY")? {
            let target = self.get_target(offset)?;
            let end = Scanner::restrict_to_parent(target, &parent);
            self.fixed_jumps.insert(offset, end);
        } else if self.jump_if_pop.contains(&op) {
            self.detect_jump_if_pop(offset, &parent)?;
        } else if self.version >= (3, 5) {
            self.detect_return_end_if(offset, op, true)?;
        }
        Ok(())
    }

    /// The `JUMP_IF_{FALSE,TRUE}` case of `Scanner30.detect_control_flow`. The opcodes named
    /// `opc.X` there are those of `xdis.opcodes.opcode_30`, whatever the opcode module of the
    /// scanner is.
    fn detect_jump_tf30(&mut self, offset: i64, op: u32, parent: &Struct, targets: &IndexMap<i64, Vec<i64>>) -> Result<()> {
        let o30 = super::module_attrs(crate::decompile::scan::opcode_module("opcode_30")?);
        let jif30 = o30["JUMP_IF_FALSE"];
        let jit30 = o30["JUMP_IF_TRUE"];
        let ja30 = o30["JUMP_ABSOLUTE"];
        let jump_tf = [jif30, jit30];

        let start = offset + self.size(op);
        let target = self.get_target(offset)?;
        let mut rtarget = Scanner::restrict_to_parent(target, parent);

        if target != rtarget && parent.kind == "and/or" {
            self.fixed_jumps.insert(offset, rtarget);
            return Ok(());
        }

        let pt = self.prev_at(target)?;
        if self.pop_jump_if_pop.contains(&self.code_at(pt)?) && target > offset && pt != offset {
            self.fixed_jumps.insert(offset, pt);
            self.structs.push(Struct::new("and/or", start, pt));
            return Ok(());
        }

        let pre_rtarget = self.prev_at(rtarget)?;

        if op == jif30 {
            let m = self.rem_or3(start, self.next_stmt_at(offset)?, &[jif30], Some(target), false)?;
            if !m.is_empty() {
                let is_jump_forward = self.is_jump_forward(pre_rtarget)?;
                if is_jump_forward
                    && !self.stmts.contains(&pre_rtarget)
                    && Scanner::restrict_to_parent(self.get_target(pre_rtarget)?, parent) == rtarget
                {
                    let ppr = self.prev_at(pre_rtarget)?;
                    let first = self.code_at(ppr)? == self.attr("JUMP_ABSOLUTE")?
                        && !self.remove_mid_line_ifs(&[offset])?.is_empty()
                        && target == self.get_target(ppr)?
                        && (!self.stmts.contains(&ppr) || self.get_target(ppr)? > ppr)
                        && 1 == self.remove_mid_line_ifs(&self.rem_or3(start, ppr, &jump_tf, Some(target), false)?)?.len();
                    if !first {
                        let second = self.code_at(ppr)? == self.attr("RETURN_VALUE")?
                            && !self.remove_mid_line_ifs(&[offset])?.is_empty()
                            && {
                                let a: HashSet<i64> = self
                                    .remove_mid_line_ifs(&self.rem_or3(start, ppr, &jump_tf, Some(target), false)?)?
                                    .into_iter()
                                    .collect();
                                let instr = [jif30, jit30, ja30];
                                let b: HashSet<i64> = self
                                    .remove_mid_line_ifs(&self.rem_or3(start, ppr, &instr, Some(pre_rtarget), true)?)?
                                    .into_iter()
                                    .collect();
                                a.union(&b).count() == 1
                            };
                        if !second {
                            let mut fix = None;
                            let jump_ifs = self.inst_matches(start, self.next_stmt_at(offset)?, &[jif30], None, false)?;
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
                    self.fixed_jumps.insert(offset, *m.last().unwrap());
                    return Ok(());
                }
            }
        } else {
            let next = self.next_stmt_at(offset)?;
            if self.prev_at(next)? == offset {
                // pass
            } else if self.is_jump_forward(next)? && target == self.get_target(next)? {
                if self.code_at(self.prev_at(next)?)? == jif30 {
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
                && self.is_jump_forward(target)?
                && self.get_target(target)? == self.get_target(next)?
            {
                let v = self.prev_at(next)?;
                self.fixed_jumps.insert(offset, v);
                return Ok(());
            }
        }

        if self.ignore_if.contains(&offset) {
            return Ok(());
        }

        let ja = self.attr("JUMP_ABSOLUTE")?;
        if self.code_at(pre_rtarget)? == ja
            && self.stmts.contains(&pre_rtarget)
            && pre_rtarget != offset
            && self.prev_at(pre_rtarget)? != offset
            && !(self.code_at(rtarget)? == ja
                && self.code_at(rtarget + 3)? == self.attr("POP_BLOCK")?
                && self.code_at(self.prev_at(pre_rtarget)?)? != ja)
        {
            rtarget = pre_rtarget;
        }

        if self.is_jump_forward(pre_rtarget)? {
            let if_end = self.get_target(pre_rtarget)?;
            if if_end < pre_rtarget && self.code_at(self.prev_at(if_end)?)? == self.attr("SETUP_LOOP")? && if_end > start {
                return Ok(());
            }
            self.structs.push(Struct::new("if-then", start, pre_rtarget));
            self.not_continue.insert(pre_rtarget);
        } else if self.is_jump_back(pre_rtarget)? {
            self.structs.push(Struct::new("if-then", start, pre_rtarget));
            self.not_continue.insert(pre_rtarget);
        } else if {
            let c = self.code_at(pre_rtarget)?;
            c == self.attr("RETURN_VALUE")? || c == self.attr("BREAK_LOOP")?
        } {
            self.structs.push(Struct::new("if-then", start, rtarget));
            let jump_prev = self.prev_at(offset)?;
            if self.is_pypy && self.code_at(jump_prev)? == self.attr("COMPARE_OP")? {
                let c = super::s2::cmp_op(self.opc, self.code_at(jump_prev + 1)? as i64)?;
                if py_eq(&c, &Obj::str("exception-match")) {
                    return Ok(());
                }
            }
            if self.version >= (3, 5) {
                if self.code_at(rtarget)? == self.attr("SETUP_EXCEPT")? {
                    return Ok(());
                }
                let mut next_op = rtarget;
                if self.code_at(next_op)? == self.attr("POP_BLOCK")? {
                    next_op += self.size(self.code_at(next_op)?);
                }
                if self.code_at(next_op)? == ja {
                    next_op += self.size(self.code_at(next_op)?);
                }
                if let Some(try_ops) = targets.get(&next_op) {
                    for &try_op in try_ops {
                        if self.code_at(try_op)? == self.attr("SETUP_EXCEPT")? {
                            return Ok(());
                        }
                    }
                }
            }
            if self.code_at(pre_rtarget)? == self.attr("RETURN_VALUE")? {
                if self.version == (3, 0) {
                    let mut next_op = rtarget;
                    if self.code_at(next_op)? == self.attr("POP_TOP")? {
                        next_op = rtarget;
                    }
                    for block in &self.structs {
                        if block.kind == "while-loop" && block.end == next_op {
                            return Ok(());
                        }
                    }
                    next_op += self.size(self.code_at(next_op)?);
                    if self.code_at(next_op)? == self.attr("POP_BLOCK")? {
                        return Ok(());
                    }
                }
                self.return_end_ifs.insert(pre_rtarget);
            } else {
                self.fixed_jumps.insert(offset, rtarget);
                self.not_continue.insert(pre_rtarget);
            }
        }
        Ok(())
    }

    /// The part of `Scanner36.ingest` after `Scanner3.ingest`.
    pub fn ingest36_post(&mut self, tokens: Vec<Node>) -> Result<Vec<Node>> {
        let not_pypy36 = !(self.version == (3, 6) && self.is_pypy);
        for t in &tokens {
            let (op, attr) = {
                let tt = t.tok().unwrap();
                (tt.op, tt.attr.clone())
            };
            let is = |name: &str| -> Result<bool> { Ok(op.is_some() && op == Some(self.attr(name)?)) };
            if not_pypy36 && is("CALL_FUNCTION_EX")? && bitand(&attr, 1)? {
                t.set_kind("CALL_FUNCTION_EX_KW");
            } else if is("BUILD_STRING")? {
                t.set_kind(&format!("BUILD_STRING_{}", percent_s(&attr)));
            } else if is("CALL_FUNCTION_KW")? {
                t.set_kind(&format!("CALL_FUNCTION_KW_{}", percent_s(&attr)));
            } else if is("FORMAT_VALUE")? {
                if bitand(&attr, 4)? {
                    t.set_kind("FORMAT_VALUE_ATTR");
                }
            } else if not_pypy36 && is("BUILD_MAP_UNPACK_WITH_CALL")? {
                t.set_kind(&format!("BUILD_MAP_UNPACK_WITH_CALL_{}", percent_d(&attr)?));
            } else if not_pypy36 && is("BUILD_TUPLE_UNPACK_WITH_CALL")? {
                t.set_kind(&format!("BUILD_TUPLE_UNPACK_WITH_CALL_{}", percent_d(&attr)?));
            }
        }
        Ok(tokens)
    }
}

/// `inst.arg` where the Python code computes with it.
fn arg_of(a: Option<i64>) -> Result<i64> {
    a.ok_or_else(|| Error::Type("unsupported operand type(s) for +: 'int' and 'NoneType'".into()))
}

/// `value > n`
fn gt(o: &Obj, n: i64) -> Result<bool> {
    match o.as_bigint() {
        Some(v) => Ok(v > num_bigint::BigInt::from(n)),
        None => Err(Error::Type(format!("'>' not supported between instances of '{}' and 'int'", o.type_name()))),
    }
}
