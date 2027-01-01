//! The scanners of Python 3.7 and 3.8: `scanners/scanner37base.py` (`Scanner37Base`),
//! `scanner37.py` (`Scanner37.ingest`), `scanner38.py` (`Scanner38.ingest`), `pypy37.py` and
//! `pypy38.py`. `Scanner37Base.next_except_jump` is not ported: nothing calls it.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use crate::error::{Error, Result};
use crate::pylib::code::Code;
use crate::pylib::obj::{py_eq, small_int, Obj};

use super::s3::le;
use super::{
    assertion, bitand, code_name, code_object_pattr, consts_len, int_of, is_assertion_error, percent_d, percent_s,
    py_get, truthy, Customize, OffsetKey, Scanner, Struct,
};
use crate::decompile::scan::Inst;
use crate::decompile::tree::{Node, Offset, Token};
use crate::decompile::uncompyle6::tok::off2int;
use crate::decompile::xdis;

/// `CONST_COLLECTIONS` of scanner37base.py (which `Scanner37` does not use: it takes the one
/// of scanner.py).
pub const CONST_COLLECTIONS_37: [&str; 3] = ["CONST_LIST", "CONST_SET", "CONST_DICT"];

impl Scanner {
    /// `Scanner37Base.__init__` (after `Scanner.__init__`)
    pub(super) fn init37base(&mut self) -> Result<()> {
        let mut setup_ops: Vec<u32>;
        if self.version < (3, 8) {
            setup_ops = self.attrs_of(["SETUP_LOOP", "SETUP_EXCEPT", "SETUP_FINALLY"])?.to_vec();
            let setup_loop = self.attr("SETUP_LOOP")?;
            self.setup_ops_no_loop = setup_ops.iter().copied().filter(|&o| o != setup_loop).collect();
        } else {
            setup_ops = vec![self.attr("SETUP_FINALLY")?];
            self.setup_ops_no_loop = setup_ops.iter().copied().collect();
            // self.opc.BREAK_LOOP = 80; self.opc.CONTINUE_LOOP = 119
            self.attrs.insert("BREAK_LOOP".into(), 80);
            self.attrs.insert("CONTINUE_LOOP".into(), 119);
        }
        setup_ops.push(self.attr("SETUP_WITH")?);
        self.setup_ops = setup_ops.into_iter().collect();
        self.pop_jump_tf = self.attrs_of(["PJIF", "PJIT"])?.into_iter().collect();
        self.not_continue_follow = vec!["END_FINALLY", "POP_BLOCK"];
        let statement_opcodes: HashSet<u32> = self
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
                "BREAK_LOOP",
                "CONTINUE_LOOP",
            ])?
            .into_iter()
            .collect();
        self.statement_opcodes = statement_opcodes.union(&self.setup_ops_no_loop).copied().collect();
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
        self.jump_if_pop = self.attrs_of(["JUMP_IF_FALSE_OR_POP", "JUMP_IF_TRUE_OR_POP"])?.into_iter().collect();
        self.pop_jump_if_pop = self
            .attrs_of(["JUMP_IF_FALSE_OR_POP", "JUMP_IF_TRUE_OR_POP", "POP_JUMP_IF_TRUE", "POP_JUMP_IF_FALSE"])?
            .into_iter()
            .collect();
        let [pjif, pjit, jf, ja] = self.attrs_of(["POP_JUMP_IF_FALSE", "POP_JUMP_IF_TRUE", "JUMP_FORWARD", "JUMP_ABSOLUTE"])?;
        self.statement_opcode_sequences = vec![vec![pjif, jf], vec![pjif, ja], vec![pjit, jf], vec![pjit, ja]];
        self.varargs_ops = self
            .attrs_of([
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
            ])?
            .into_iter()
            .collect();
        self.make_function_flags = Some(["default", "keyword-only", "annotation", "closure"]);
        Ok(())
    }

    /// `Scanner37Base.ingest`
    pub fn ingest37base(&mut self, co: &Rc<Code>) -> Result<(Vec<Node>, Customize)> {
        self.build_instructions(co)?;
        let mut customize = Customize::new();
        if self.is_pypy {
            customize.insert("PyPy".into(), Obj::int(0));
        }

        // Scan for assertions: LOAD_GLOBAL AssertionError after a POP_JUMP_IF_TRUE whose
        // target follows a RAISE_VARARGS.
        self.load_asserts = HashSet::new();
        let mut tokens: Vec<Node> = Vec::new();
        self.offset2tok_index = HashMap::new();
        let n = self.insts.len();
        for i in 0..n {
            let inst = &self.insts[i];
            if inst.opname == "POP_JUMP_IF_TRUE" && i + 1 < n {
                let next_inst = &self.insts[i + 1];
                if next_inst.opname == "LOAD_GLOBAL"
                    && is_assertion_error(&next_inst.argval)
                    && !matches!(inst.argval, Obj::None)
                {
                    let lg_offset = next_inst.offset;
                    let raise_inst = self.get_inst(self.prev_at(int_of(&inst.argval)?)?)?;
                    if raise_inst.opname.starts_with("RAISE_VARARGS") {
                        self.load_asserts.insert(lg_offset);
                    }
                }
            }
        }

        // Combine a JUMP_FORWARD to an extended-argument jump with that jump.
        for i in 0..self.insts.len() {
            let inst = self.insts[i].clone();
            if inst.opname == "JUMP_FORWARD" {
                let jump_inst = self.get_inst(int_of(&inst.argval)?)?;
                if jump_inst.has_extended_arg && jump_inst.opname.starts_with("JUMP") {
                    self.insts[i] = Inst {
                        opcode: jump_inst.opcode,
                        opname: jump_inst.opname,
                        arg: jump_inst.arg,
                        argval: jump_inst.argval.clone(),
                        argrepr: jump_inst.argrepr.clone(),
                        offset: inst.offset,
                        starts_line: inst.starts_line,
                        is_jump_target: inst.is_jump_target,
                        optype: jump_inst.optype,
                        has_arg: jump_inst.has_arg,
                        inst_size: jump_inst.inst_size,
                        has_extended_arg: inst.has_extended_arg,
                        tos_str: None,
                        start_offset: None,
                    };
                }
            }
        }

        let jump_targets = self.find_jump_targets37()?;

        let mut j: usize = 0;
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
                    let t = Scanner::make_token(
                        &come_from_name,
                        Obj::int(jump_offset),
                        Obj::str(&jump_offset.to_string()),
                        Offset::Str(format!("{}_{}", inst.offset, jump_idx)),
                        None,
                        None,
                        Some(true),
                        Some(self.opc.name),
                        false,
                        Some(inst.optype),
                    )?;
                    tokens_append!(t);
                }
            }

            let mut pattr = inst.argrepr.clone();
            let mut opname: String = inst.opname.to_string();

            if xdis::is_const(self.opc, op) {
                let const_ = argval.clone();
                if let Some(name) = code_name(&const_) {
                    let is = |s: &str| py_eq(&name, &Obj::str(s));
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
                    pattr = code_object_pattr(&name)?;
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
            } else if opname == "IMPORT_NAME" {
                if contains_dot(&inst.argval)? {
                    opname = "IMPORT_NAME_ATTR".into();
                }
            } else if opname == "LOAD_FAST" && py_eq(&argval, &Obj::str(".0")) {
                opname = "LOAD_ARG".into();
            } else if opname == "MAKE_FUNCTION" || opname == "MAKE_CLOSURE" {
                let mut flags = int_of(&argval)?;
                opname = format!("MAKE_FUNCTION_{}", flags);
                let mut attr = Vec::new();
                for _ in 0..4 {
                    attr.push(Obj::int(flags & 1));
                    flags >>= 1;
                }
                let t = Scanner::make_token(
                    &opname,
                    Obj::List(Rc::new(std::cell::RefCell::new(attr))),
                    pattr,
                    Offset::Int(inst.offset),
                    inst.starts_line,
                    Some(op),
                    Some(inst.has_arg),
                    Some(self.opc.name),
                    inst.has_extended_arg,
                    Some(inst.optype),
                )?;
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
                pattr = argval.clone();
                let target = int_of(&inst.argval)?;
                if target <= inst.offset {
                    let next_opname = py_get(&self.insts, i as i64 + 1)?.opname;
                    let next_inst = py_get(&self.insts, i as i64 + 1)?;
                    let is_continue = self.insts[self.inst_index(target)?].opname == "FOR_ITER"
                        && matches!(next_inst.opname, "JUMP_FORWARD" | "JUMP_ABSOLUTE");
                    if self.version < (3, 8)
                        && (is_continue
                            || (self.stmts.contains(&inst.offset)
                                && truthy(inst.starts_line)
                                && !self.not_continue_follow.contains(&next_opname)))
                    {
                        opname = "CONTINUE".into();
                    } else {
                        opname = "JUMP_BACK".into();
                        let last = py_get(&tokens, -1)?;
                        if last.is("JUMP_LOOP") && le(&last.attr(), &argval)? {
                            if py_get(&tokens, -2)?.is("BREAK_LOOP") {
                                tokens.pop();
                                j -= 1;
                            } else if py_get(&tokens, -2)?.is("POP_TOP")
                                && (is_continue && !py_eq(&next_inst.argval, &last.attr()))
                            {
                                last.set_kind("BREAK_LOOP");
                            } else {
                                last.set_kind("CONTINUE");
                            }
                        }
                    }
                } else {
                    opname = "JUMP_FORWARD".into();
                }
            } else if self.load_asserts.contains(&inst.offset) {
                opname = "LOAD_ASSERT".into();
            }

            let t = Scanner::make_token(
                &opname,
                argval,
                pattr,
                Offset::Int(inst.offset),
                inst.starts_line,
                Some(op),
                Some(inst.has_arg),
                Some(self.opc.name),
                inst.has_extended_arg,
                Some(inst.optype),
            )?;
            tokens_append!(t);
        }
        Ok((tokens, customize))
    }

    /// `Scanner37Base.find_jump_targets`
    pub fn find_jump_targets37(&mut self) -> Result<IndexMap<i64, Vec<i64>>> {
        let n = self.code.len() as i64;
        self.structs = vec![Struct::new("root", 0, n - 1)];
        self.loops = Vec::new();
        self.fixed_jumps = IndexMap::new();
        self.except_targets = IndexMap::new();
        self.ignore_if = HashSet::new();
        self.build_statement_indices3(true)?;
        self.not_continue = HashSet::new();
        self.return_end_ifs = HashSet::new();
        self.setup_loop_targets = IndexMap::new();
        self.setup_loops = IndexMap::new();

        let mut targets: IndexMap<i64, Vec<i64>> = IndexMap::new();
        for i in 0..self.insts.len() {
            let offset = self.insts[i].offset;
            let op = self.insts[i].opcode;
            self.detect_control_flow37(offset, i)?;
            let inst = self.insts[i].clone();
            if inst.has_arg {
                let mut label = self.fixed_jumps.get(&offset).copied();
                let oparg = inst.arg;
                let next_offset = if self.code_at(offset)? == self.attr("EXTENDED_ARG")? {
                    let j = xdis::next_offset(op, self.opc, offset);
                    xdis::next_offset(op, self.opc, j)
                } else {
                    xdis::next_offset(op, self.opc, offset)
                };
                if label.is_none() {
                    let arg = || oparg.ok_or_else(|| Error::Type("unsupported operand type(s) for +: 'int' and 'NoneType'".into()));
                    if xdis::is_jrel(self.opc, op) && op != self.attr("FOR_ITER")? {
                        label = Some(next_offset + arg()?);
                    } else if xdis::is_jabs(self.opc, op) && self.jump_if_pop.contains(&op) && arg()? > offset {
                        label = Some(arg()?);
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

    /// `Scanner37Base.detect_control_flow`
    pub fn detect_control_flow37(&mut self, offset: i64, inst_index: usize) -> Result<()> {
        let inst = self.insts[inst_index].clone();
        let op = inst.opcode;
        let (parent, start, _end) = self.parent_struct(offset);
        let pre38 = self.version < (3, 8);
        if pre38 && op == self.attr("SETUP_LOOP")? {
            return self.detect_setup_loop3(offset, &inst, &parent, start, false);
        } else if self.pop_jump_tf.contains(&op) {
            let target = int_of(&inst.argval)?;
            self.fixed_jumps.insert(offset, target);
        } else if pre38 && op == self.attr("SETUP_EXCEPT")? {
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
        } else {
            self.detect_return_end_if(offset, op, false)?;
        }
        Ok(())
    }

    // ------------------------------------------------------------ scanners/scanner37.py

    /// `Scanner37.bound_collection_from_tokens`
    fn bound_collection37(
        &self,
        tokens: &[Node],
        next_tokens: Vec<Node>,
        t: &Node,
        i: usize,
        collection_type: &str,
    ) -> Result<Vec<Node>> {
        let tt = t.tok().unwrap().clone();
        let Some(mut count) = (if tt.attr.is_int() { small_int(&tt.attr) } else { None }) else {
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
        let collection_enum = super::CONST_COLLECTIONS
            .iter()
            .position(|c| *c == collection_type)
            .ok_or_else(|| Error::Value("tuple.index(x): x not in tuple".into()))?;
        let keep = next_tokens.len().saturating_sub(count as usize);
        let mut new_tokens: Vec<Node> = next_tokens[..keep].to_vec();
        let start_offset = py_get(tokens, collection_start)?.offset().unwrap();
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
            let tj = py_get(tokens, j)?;
            let tj = tj.tok().unwrap().clone();
            new_tokens.push(Node::token(Scanner::make_token(
                "ADD_VALUE",
                tj.attr.clone(),
                tj.pattr.clone(),
                tj.offset.clone(),
                tj.linestart,
                None,
                Some(true),
                Some(self.opc.name),
                false,
                tj.optype.as_deref(),
            )?));
        }
        new_tokens.push(Node::token(Scanner::make_token(
            &format!("BUILD_{}", collection_type),
            tt.attr.clone(),
            tt.pattr.clone(),
            tt.offset.clone(),
            tt.linestart,
            None,
            Some(tt.has_arg),
            tt.opc,
            false,
            None,
        )?));
        Ok(new_tokens)
    }

    /// The part of `Scanner37.ingest` after `Scanner37Base.ingest`.
    pub fn ingest37_post(&mut self, tokens: Vec<Node>) -> Result<Vec<Node>> {
        let mut new_tokens: Vec<Node> = Vec::new();
        for (i, t) in tokens.iter().enumerate() {
            let (op, kind, attr) = {
                let tt = t.tok().unwrap();
                (tt.op, tt.kind.clone(), tt.attr.clone())
            };
            let collections = self.attrs_of(["BUILD_CONST_KEY_MAP", "BUILD_LIST", "BUILD_SET"])?;
            if op.is_some_and(|o| collections.contains(&o)) {
                let collection_type = if kind.starts_with("BUILD_CONST_KEY_MAP") {
                    "DICT".to_string()
                } else {
                    match kind.split('_').nth(1) {
                        Some(s) => s.to_string(),
                        None => return Err(super::list_index_error()),
                    }
                };
                new_tokens = self.bound_collection37(&tokens, new_tokens, t, i, &format!("CONST_{}", collection_type))?;
                continue;
            }
            let is = |name: &str| -> Result<bool> { Ok(op.is_some() && op == Some(self.attr(name)?)) };
            if is("CALL_FUNCTION_EX")? && bitand(&attr, 1)? {
                t.set_kind("CALL_FUNCTION_EX_KW");
            } else if is("BUILD_STRING")? {
                t.set_kind(&format!("BUILD_STRING_{}", percent_s(&attr)));
            } else if is("CALL_FUNCTION_KW")? {
                t.set_kind(&format!("CALL_FUNCTION_KW_{}", percent_s(&attr)));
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

    /// The part of `Scanner38.ingest` after `Scanner37.ingest`: jumps out of loops become
    /// `BREAK_LOOP`.
    pub fn ingest38_post(&mut self, tokens: Vec<Node>) -> Result<Vec<Node>> {
        // the key is the start of the loop, the value where the loop ends
        let mut jump_back_targets: HashMap<i64, Offset> = HashMap::new();
        for token in &tokens {
            if token.is("JUMP_BACK") {
                // the attr of a JUMP_BACK is the integer target of the jump
                let attr = token.attr();
                match attr.as_bigint().and_then(|v| i64::try_from(v).ok()) {
                    Some(k) => {
                        jump_back_targets.insert(k, token.offset().unwrap());
                    }
                    None => {
                        return Err(Error::NotImplemented(format!(
                            "Scanner38.ingest with a JUMP_BACK target of type {}",
                            attr.type_name()
                        )))
                    }
                }
            }
        }
        let mut loop_ends: Vec<i64> = Vec::new();
        let last_end = |tokens: &[Node]| -> Result<i64> {
            let last = py_get(tokens, tokens.len() as i64 - 1)?;
            Ok(off2int(&last.offset().unwrap(), true)? + 10)
        };
        let mut next_end = last_end(&tokens)?;

        let mut new_tokens = Vec::new();
        for (i, token) in tokens.iter().enumerate() {
            let opname = token.kind();
            let offset = token.offset().unwrap();
            if offset == Offset::Int(next_end) {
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
                let jump_target = token.attr();
                if &*opname == "JUMP_ABSOLUTE" && le(&jump_target, &Obj::int(next_end))? {
                    new_tokens.push(token.clone());
                    continue;
                }
                let mut j = i as i64;
                loop {
                    let prev = py_get(&tokens, j - 1)?;
                    if !(prev.is("POP_TOP") || prev.is("POP_BLOCK") || prev.is("POP_EXCEPT")) {
                        break;
                    }
                    j -= 1;
                    if truthy(py_get(&tokens, j)?.linestart()) {
                        break;
                    }
                }
                let token_with_linestart = py_get(&tokens, j)?;
                if truthy(token_with_linestart.linestart()) {
                    token.set_kind("BREAK_LOOP");
                }
            }
            new_tokens.push(token.clone());
        }
        Ok(new_tokens)
    }
}

/// `"." in inst.argval`
fn contains_dot(v: &Obj) -> Result<bool> {
    let dot = Obj::str(".");
    Ok(match v {
        Obj::Str(_) | Obj::Unicode2(_) => v.str_data().unwrap().contains('.'),
        Obj::Bytes(_) => return Err(Error::Type("a bytes-like object is required, not 'str'".into())),
        Obj::Tuple(t) | Obj::Set(t) | Obj::FrozenSet(t) => t.iter().any(|x| py_eq(x, &dot)),
        Obj::List(l) => l.borrow().iter().any(|x| py_eq(x, &dot)),
        Obj::Dict(d) => d.borrow().iter().any(|(k, _)| py_eq(k, &dot)),
        other => {
            return Err(Error::Type(format!("argument of type '{}' is not iterable", other.type_name())));
        }
    })
}
