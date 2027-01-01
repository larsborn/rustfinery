//! The scanners of uncompyle6, which turn a code object into tokens: `uncompyle6/scanner.py`
//! (`Scanner`, `get_scanner`) and `uncompyle6/scanners/*.py`.
//!
//! One [`Scanner`] stands for all the scanner classes of uncompyle6. What differs between them
//! is kept in fields that the `__init__` methods of the classes compute:
//!
//! - Python 1.0 to 2.6: `Scanner10` ... `Scanner26`. All of them run `Scanner26.ingest`
//!   ([`Scanner::ingest26`], in [`s2`]); 1.0 to 1.6 rename `UNPACK_LIST` afterwards
//!   (`Scanner15.ingest`, `Scanner16.ingest`), and 1.0 to 2.2 drop `SET_LINENO` tokens
//!   (`Scanner22.ingest22`). Their `__init__` chains all end in `Scanner26.__init__` and
//!   `Scanner2.__init__` with version 2.6, so their opcode classification sets are made with the
//!   opcode numbers of `xdis.opcodes.opcode_26`; the opcode module and the version of the scanner
//!   are replaced afterwards.
//! - Python 2.7 and PyPy 2.7: `Scanner27` (`Scanner2.ingest`, [`Scanner::ingest2`]).
//! - Python 3.0 to 3.6 and PyPy 3.2 to 3.6: `Scanner30` ... `Scanner36` (`Scanner3.ingest`,
//!   [`Scanner::ingest3`] in [`s3`], with `Scanner30.detect_control_flow` for 3.0 and the
//!   `Scanner36.ingest` post-processing for 3.6).
//! - Python 3.7, 3.8 and PyPy 3.7, 3.8: `Scanner37Base.ingest` ([`Scanner::ingest37base`] in
//!   [`s37`]) followed by `Scanner37.ingest` and `Scanner38.ingest`.
//!
//! Exceptions of the Python code on malformed bytecode are returned as the corresponding
//! errors (`Error::Index`, `Error::Key`, `Error::Type`, `Error::Value("AssertionError: ...")`,
//! `Error::Value("AttributeError: ...")`), so that `engine::message` gives `str(exception)`.
//! Where the Python code loops forever, the port returns `Error::NotImplemented`.
//!
//! `Error::NotImplemented` is returned for: the loops that never end in Python
//! (`build_statement_indices` on a jump or store at offset 0, the except blocks of
//! `Scanner2.detect_control_flow`, the `JUMP_FORWARD` case of `detect_control_flow` when the
//! jump target lies before the jump); `EXTENDED_ARG` chains whose value exceeds 64 bits (Python
//! has big integers); code objects whose `co_consts`, `co_names`, `co_varnames`,
//! `co_cellvars` or `co_freevars` are not tuples or lists; a `co_name` of type
//! `UnicodeForPython3` that is not UTF-8 (`get_code_name` of Scanner3); a `JUMP_BACK` whose
//! argument value is not an integer (`Scanner38.ingest`). `Scanner3.next_except_jump` and
//! `Scanner37Base.next_except_jump` are not ported (nothing calls them).
//!
//! Tokens: `linestart` of `False` (the `COLLECTION_START` of Scanner3 and Scanner37) is `None`;
//! a token made without an opcode module gets `opc = Some("opcode_313")` (`xdis.std` of the
//! interpreter of the reference), which also looks up its `op` by the kind. `Token.format` is
//! not called here; its side effect (`pattr = str(pattr)` of absolute jumps) is
//! [`super::tok::apply_format_side_effect`].

pub mod s2;
pub mod s3;
pub mod s37;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use crate::error::{Error, Result};
use crate::pylib::code::Code;
use crate::pylib::dis::OpModule;
use crate::pylib::obj::{py_eq, small_int, Obj};

use super::tok::STD_OPC;
use crate::decompile::engine::version_str;
use crate::decompile::scan::{self, Inst};
use crate::decompile::tree::{Node, Offset, Token};
use crate::decompile::xdis;

/// The `customize` dictionary of `ingest`.
pub use crate::decompile::decompyle3::parser::Customize;

/// `uncompyle6.scanner.PYTHON_VERSIONS`: the versions that `get_scanner` accepts (1.2 is not
/// among them, although there is a `scanner12` module).
pub const PYTHON_VERSIONS: [(u32, u32); 22] = [
    (1, 0),
    (1, 1),
    (1, 3),
    (1, 4),
    (1, 5),
    (1, 6),
    (2, 1),
    (2, 2),
    (2, 3),
    (2, 4),
    (2, 5),
    (2, 6),
    (2, 7),
    (3, 0),
    (3, 1),
    (3, 2),
    (3, 3),
    (3, 4),
    (3, 5),
    (3, 6),
    (3, 7),
    (3, 8),
];

/// The versions that have a module `uncompyle6.scanners.pypyXY`.
pub const PYPY_VERSIONS: [(u32, u32); 7] = [(2, 7), (3, 2), (3, 3), (3, 5), (3, 6), (3, 7), (3, 8)];

/// `uncompyle6.scanner.CONST_COLLECTIONS`
pub const CONST_COLLECTIONS: [&str; 4] = ["CONST_LIST", "CONST_SET", "CONST_DICT", "CONST_MAP"];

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

impl Struct {
    fn new(kind: &str, start: i64, end: i64) -> Struct {
        Struct { kind: kind.to_string(), start, end }
    }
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

/// Which `ingest` the scanner class runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// `Scanner26.ingest` (Python 1.0 to 2.6)
    S26,
    /// `Scanner2.ingest` (Python 2.7)
    S2,
    /// `Scanner3.ingest` (Python 3.0 to 3.6)
    S3,
    /// `Scanner37Base.ingest` (Python 3.7 and 3.8)
    S37,
}

// ------------------------------------------------------------------ Python helpers

pub(crate) fn assertion(msg: &str) -> Error {
    if msg.is_empty() {
        Error::Value("AssertionError".into())
    } else {
        Error::Value(format!("AssertionError: {}", msg))
    }
}

pub(crate) fn list_index_error() -> Error {
    Error::Index("list index out of range".into())
}

pub(crate) fn key_error(k: i64) -> Error {
    Error::Key(k.to_string())
}

/// `lst[i]` with Python's negative indices.
pub(crate) fn py_get<T: Clone>(v: &[T], i: i64) -> Result<T> {
    let n = v.len() as i64;
    let k = if i < 0 { n + i } else { i };
    if k < 0 || k >= n {
        return Err(list_index_error());
    }
    Ok(v[k as usize].clone())
}

/// `lst[i] = value` with Python's negative indices.
pub(crate) fn py_set<T>(v: &mut [T], i: i64, value: T) -> Result<()> {
    let n = v.len() as i64;
    let k = if i < 0 { n + i } else { i };
    if k < 0 || k >= n {
        return Err(Error::Index("list assignment index out of range".into()));
    }
    v[k as usize] = value;
    Ok(())
}

/// The value of an `int` object where the Python code compares it or computes with it.
pub(crate) fn int_of(o: &Obj) -> Result<i64> {
    small_int(o).ok_or_else(|| match o {
        Obj::None => Error::Type("'<' not supported between instances of 'NoneType' and 'int'".into()),
        _ => Error::Type(format!("'<' not supported between instances of '{}' and 'int'", o.type_name())),
    })
}

/// Python truthiness of an optional offset: `None` and `0` are false.
pub(crate) fn truthy(o: Option<i64>) -> bool {
    matches!(o, Some(v) if v != 0)
}

/// `"%d" % value`
pub(crate) fn percent_d(o: &Obj) -> Result<String> {
    match o {
        Obj::Int(v) | Obj::Long(v) => Ok(v.to_string()),
        Obj::Bool(b) => Ok((*b as u8).to_string()),
        Obj::Float(f) if f.is_finite() => Ok(format!("{}", f.trunc() as i64)),
        Obj::Float(f) if f.is_nan() => Err(Error::Value("cannot convert float NaN to integer".into())),
        Obj::Float(_) => Err(Error::Overflow("cannot convert float infinity to integer".into())),
        other => Err(Error::Type(format!("%d format: a real number is required, not {}", other.type_name()))),
    }
}

/// `value & mask` as a truth value.
pub(crate) fn bitand(o: &Obj, mask: i64) -> Result<bool> {
    match o.as_bigint() {
        Some(v) => Ok((v & num_bigint::BigInt::from(mask)) != num_bigint::BigInt::from(0)),
        None => Err(Error::Type(format!("unsupported operand type(s) for &: '{}' and 'int'", o.type_name()))),
    }
}

/// `"%s" % value` for the kinds that the scanners build from `t.attr`.
pub(crate) fn percent_s(o: &Obj) -> String {
    crate::pylib::obj::to_str(o)
}

/// `iscode(const)` and `const.co_name`.
pub(crate) fn code_name(o: &Obj) -> Option<Obj> {
    match o {
        Obj::Code(c) => Some(c.name.clone()),
        _ => None,
    }
}

/// `"<code_object " + name + ">"`
pub(crate) fn code_object_pattr(name: &Obj) -> Result<Obj> {
    match name.str_data() {
        Some(n) => Ok(Obj::str(&format!("<code_object {}>", n))),
        None => Err(Error::Type(format!("can only concatenate str (not \"{}\") to str", name.type_name()))),
    }
}

/// A sequence that the scanners index: `co_names`, `co_varnames`, the free variables, or the
/// lists of unmangled names.
#[derive(Clone, Debug)]
pub(crate) struct Seq {
    items: Vec<Obj>,
    kind: &'static str,
}

impl Seq {
    pub(crate) fn from_obj(o: &Obj) -> Result<Seq> {
        match o {
            Obj::Tuple(t) => Ok(Seq { items: t.as_ref().clone(), kind: "tuple" }),
            Obj::List(l) => Ok(Seq { items: l.borrow().clone(), kind: "list" }),
            other => Err(Error::NotImplemented(format!(
                "uncompyle6 scanner with a code object attribute of type {}",
                other.type_name()
            ))),
        }
    }

    pub(crate) fn list(items: Vec<Obj>) -> Seq {
        Seq { items, kind: "list" }
    }

    pub(crate) fn tuple(items: Vec<Obj>) -> Seq {
        Seq { items, kind: "tuple" }
    }

    /// `seq[i]`
    pub(crate) fn get(&self, i: i64) -> Result<Obj> {
        let n = self.items.len() as i64;
        let k = if i < 0 { n + i } else { i };
        if k < 0 || k >= n {
            return Err(Error::Index(format!("{} index out of range", self.kind)));
        }
        Ok(self.items[k as usize].clone())
    }
}

/// `co.co_consts[i]`
pub(crate) fn const_at(co: &Code, i: i64) -> Result<Obj> {
    match &co.consts {
        Obj::Tuple(_) | Obj::List(_) => Seq::from_obj(&co.consts)?.get(i),
        Obj::None => Err(Error::Type("'NoneType' object is not subscriptable".into())),
        other => Err(Error::NotImplemented(format!("uncompyle6 scanner with co_consts of type {}", other.type_name()))),
    }
}

/// `len(co.co_consts)`
pub(crate) fn consts_len(co: &Code) -> Result<i64> {
    match &co.consts {
        Obj::Tuple(t) => Ok(t.len() as i64),
        Obj::List(l) => Ok(l.borrow().len() as i64),
        Obj::None => Err(Error::Type("object of type 'NoneType' has no len()".into())),
        other => Err(Error::NotImplemented(format!("uncompyle6 scanner with co_consts of type {}", other.type_name()))),
    }
}

// --------------------------------------------------------------- opcode modules

/// The attributes of an opcode module that the scanners read (`opc.SETUP_LOOP`, ...): the
/// names of `opmap` (with `+` replaced by `_`), `PJIF`, `PJIT`, `HAVE_ARGUMENT`,
/// `EXTENDED_ARG_SHIFT` and `ARG_MAX_VALUE`.
pub fn module_attrs(opc: &OpModule) -> HashMap<String, u32> {
    let mut attrs: HashMap<String, u32> = HashMap::new();
    for (k, name) in opc.opname.iter().enumerate() {
        if name.starts_with('<') && name.ends_with('>') {
            continue;
        }
        attrs.insert(name.replace('+', "_"), k as u32);
    }
    // update_pj2 / update_pj3
    let (f, t) = if attrs.contains_key("POP_JUMP_IF_FALSE") {
        ("POP_JUMP_IF_FALSE", "POP_JUMP_IF_TRUE")
    } else {
        ("JUMP_IF_FALSE", "JUMP_IF_TRUE")
    };
    if opc.version < (3, 11) {
        if let (Some(&a), Some(&b)) = (attrs.get(f), attrs.get(t)) {
            attrs.insert("PJIF".into(), a);
            attrs.insert("PJIT".into(), b);
        }
    }
    attrs.insert("HAVE_ARGUMENT".into(), opc.have_argument);
    let shift = xdis::extended_arg_shift(opc);
    attrs.insert("EXTENDED_ARG_SHIFT".into(), shift);
    attrs.insert("ARG_MAX_VALUE".into(), (1u32 << shift) - 1);
    attrs
}

/// `opc.<name>` with the `AttributeError` of a module that does not have it.
pub(crate) fn attr_in(opc: &OpModule, attrs: &HashMap<String, u32>, name: &str) -> Result<u32> {
    attrs.get(name).copied().ok_or_else(|| {
        Error::Value(format!("AttributeError: module 'xdis.opcodes.{}' has no attribute '{}'", opc.name, name))
    })
}

// ------------------------------------------------------------------------ Scanner

/// All scanner classes of uncompyle6; see the module documentation.
pub struct Scanner {
    /// `self.version`
    pub version: (u32, u32),
    pub is_pypy: bool,
    /// `self.opc`
    pub opc: &'static OpModule,
    /// The name of the Python class, e.g. `Scanner27` or `ScannerPyPy38`.
    pub class_name: String,
    pub family: Family,
    /// `self.code`: `array("B", co.co_code)`
    pub code: Vec<u8>,
    pub insts: Vec<Inst>,
    pub offset2inst_index: HashMap<i64, usize>,
    /// `self.prev_op`, which is also `self.prev`
    pub prev_op: Vec<i64>,
    pub lines: Vec<LineTuple>,
    pub linestarts: HashMap<i64, i64>,
    // the opcode classification sets of the __init__ methods
    pub statement_opcodes: HashSet<u32>,
    pub designator_ops: HashSet<u32>,
    pub varargs_ops: HashSet<u32>,
    pub setup_ops: HashSet<u32>,
    pub setup_ops_no_loop: HashSet<u32>,
    /// `Scanner2.pop_jump_if`
    pub pop_jump_if: HashSet<u32>,
    /// `Scanner2.jump_forward`
    pub jump_forward: HashSet<u32>,
    /// `Scanner2.pop_jump_if_or_pop`
    pub pop_jump_if_or_pop: HashSet<u32>,
    /// `Scanner3.pop_jump_tf`
    pub pop_jump_tf: HashSet<u32>,
    pub not_continue_follow: Vec<&'static str>,
    pub jump_if_pop: HashSet<u32>,
    pub pop_jump_if_pop: HashSet<u32>,
    pub statement_opcode_sequences: Vec<Vec<u32>>,
    /// `MAKE_FUNCTION_FLAGS` (3.6 and later)
    pub make_function_flags: Option<[&'static str; 4]>,
    pub genexpr_name: &'static str,
    // the state of ingest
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
    pub thens: IndexMap<i64, i64>,
    pub else_start: IndexMap<i64, i64>,
    pub offset2tok_index: HashMap<OffsetKey, usize>,
    /// `self.names` of `Scanner2.ingest`
    pub names: Vec<Obj>,
    /// The attributes of `self.opc`, with those that `Scanner37Base.__init__` assigns.
    attrs: HashMap<String, u32>,
}

impl Scanner {
    /// `get_scanner(version, is_pypy)` with the `__init__` methods of the scanner classes.
    pub fn new(version: &[u32], is_pypy: bool) -> Result<Scanner> {
        let v = if version.len() >= 2 { Some((version[0], version[1])) } else { None };
        let Some(v) = v.filter(|v| PYTHON_VERSIONS.contains(v)) else {
            return Err(Error::Value(format!(
                "RuntimeError: Unsupported Python version, {}, for decompilation",
                version_str(version)
            )));
        };
        if is_pypy && !PYPY_VERSIONS.contains(&v) {
            return Err(Error::Value(format!(
                "ModuleNotFoundError: No module named 'uncompyle6.scanners.pypy{}{}'",
                v.0, v.1
            )));
        }
        let class_name = format!("Scanner{}{}{}", if is_pypy { "PyPy" } else { "" }, v.0, v.1);
        if v == (2, 7) {
            // Scanner27.__init__ and ScannerPyPy27.__init__
            let mut s = Scanner::init_base(v, is_pypy, Family::S2, class_name)?;
            s.init2()?;
            s.init27(is_pypy)?;
            return Ok(s);
        }
        if v.0 < 3 {
            // Scanner26.__init__ runs with version 2.6; the classes below 2.6 replace the
            // opcode module and the version afterwards.
            let mut s = Scanner::init_base((2, 6), false, Family::S26, class_name)?;
            s.init2()?;
            s.init26()?;
            // Scanner25.__init__ assigns opcode_25 before it calls Scanner26.__init__, which
            // replaces it with opcode_26: the scanner of 2.5 keeps the opcodes of 2.6.
            if v != (2, 5) {
                s.opc = scan::opcode_module(&scan::opcode_module_name(v, false))?;
                s.attrs = module_attrs(s.opc);
            }
            s.version = v;
            if v <= (2, 4) {
                s.genexpr_name = "<generator expression>";
            }
            return Ok(s);
        }
        if v <= (3, 6) {
            // Scanner33.__init__ does not pass is_pypy on: ScannerPyPy33 gets the scanner of
            // CPython 3.3 with the opcode module of PyPy 3.3.
            let init_pypy = is_pypy && v != (3, 3);
            let mut s = Scanner::init_base(v, init_pypy, Family::S3, class_name)?;
            s.init3(init_pypy)?;
            if is_pypy {
                s.opc = scan::opcode_module(&scan::opcode_module_name(v, true))?;
                s.attrs = module_attrs(s.opc);
            }
            return Ok(s);
        }
        let mut s = Scanner::init_base(v, is_pypy, Family::S37, class_name)?;
        s.init37base()?;
        Ok(s)
    }

    /// `Scanner.__init__`
    fn init_base(version: (u32, u32), is_pypy: bool, family: Family, class_name: String) -> Result<Scanner> {
        let opc = scan::opcode_module(&scan::opcode_module_name(version, is_pypy))?;
        Ok(Scanner {
            version,
            is_pypy,
            opc,
            class_name,
            family,
            code: Vec::new(),
            insts: Vec::new(),
            offset2inst_index: HashMap::new(),
            prev_op: Vec::new(),
            lines: Vec::new(),
            linestarts: HashMap::new(),
            statement_opcodes: HashSet::new(),
            designator_ops: HashSet::new(),
            varargs_ops: HashSet::new(),
            setup_ops: HashSet::new(),
            setup_ops_no_loop: HashSet::new(),
            pop_jump_if: HashSet::new(),
            jump_forward: HashSet::new(),
            pop_jump_if_or_pop: HashSet::new(),
            pop_jump_tf: HashSet::new(),
            not_continue_follow: Vec::new(),
            jump_if_pop: HashSet::new(),
            pop_jump_if_pop: HashSet::new(),
            statement_opcode_sequences: Vec::new(),
            make_function_flags: None,
            genexpr_name: "<genexpr>",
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
            thens: IndexMap::new(),
            else_start: IndexMap::new(),
            offset2tok_index: HashMap::new(),
            names: Vec::new(),
            attrs: module_attrs(opc),
        })
    }

    /// `self.opc.<name>`
    pub fn attr(&self, name: &str) -> Result<u32> {
        attr_in(self.opc, &self.attrs, name)
    }

    /// `self.opc.<name>` for several names, in order.
    pub(crate) fn attrs_of<const N: usize>(&self, names: [&str; N]) -> Result<[u32; N]> {
        let mut out = [0u32; N];
        for (k, n) in names.iter().enumerate() {
            out[k] = self.attr(n)?;
        }
        Ok(out)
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

    /// `self.prev_op[i]` (or `self.prev[i]`)
    pub fn prev_at(&self, i: i64) -> Result<i64> {
        py_get(&self.prev_op, i)
    }

    /// `self.lines[i]`
    pub fn line_at(&self, i: i64) -> Result<LineTuple> {
        py_get(&self.lines, i)
    }

    /// `self.next_stmt[i]`
    pub fn next_stmt_at(&self, i: i64) -> Result<i64> {
        py_get(&self.next_stmt, i)
    }

    /// `self.insts[i]`
    pub fn inst_at(&self, i: i64) -> Result<Inst> {
        py_get(&self.insts, i)
    }

    /// `self.offset2inst_index[offset]`
    pub fn inst_index(&self, offset: i64) -> Result<usize> {
        self.offset2inst_index.get(&offset).copied().ok_or_else(|| key_error(offset))
    }

    /// `instruction_size(op, self.opc)`
    pub fn size(&self, op: u32) -> i64 {
        xdis::instruction_size(op, self.opc)
    }

    /// `Token(...)` of tok.py: `has_extended_arg` turns the offset into `"<offset>_<offset+2>"`,
    /// `has_arg is False` removes `attr` and `pattr`, a missing `opc` is `xdis.std`'s and a
    /// missing `op` is looked up in `opc.opmap` by the kind.
    #[allow(clippy::too_many_arguments)]
    pub fn make_token(
        opname: &str,
        attr: Obj,
        pattr: Obj,
        offset: Offset,
        linestart: Option<i64>,
        op: Option<u32>,
        has_arg: Option<bool>,
        opc: Option<&'static str>,
        has_extended_arg: bool,
        optype: Option<&str>,
    ) -> Result<Token> {
        let mut t = Token::new(opname);
        t.attr = attr;
        t.pattr = pattr;
        t.has_arg = has_arg.unwrap_or(false);
        t.optype = optype.map(Rc::from);
        t.offset = if has_extended_arg {
            match &offset {
                Offset::Int(i) => Offset::Str(format!("{}_{}", i, i + 2)),
                Offset::Str(_) => {
                    return Err(Error::Type("%d format: a real number is required, not str".into()))
                }
            }
        } else {
            offset
        };
        t.has_extended_arg = has_extended_arg;
        t.linestart = linestart;
        if has_arg == Some(false) {
            t.attr = Obj::None;
            t.pattr = Obj::None;
        }
        let opc_name = opc.unwrap_or(STD_OPC);
        t.opc = Some(opc_name);
        t.op = match op {
            Some(o) => Some(o),
            None => xdis::opmap(scan::opcode_module(opc_name)?, opname),
        };
        Ok(t)
    }

    // ----------------------------------------------------------- uncompyle6/scanner.py

    /// `Scanner.build_instructions`
    pub fn build_instructions(&mut self, co: &Code) -> Result<()> {
        self.code = scan::code_array(co)?;
        // Bytecode(co, self.opc) and list(bytecode); build_prev_op in between cannot fail.
        let instructions = xdis::get_instructions(co, self.opc)?;
        self.build_prev_op()?;
        self.insts = self.remove_extended_args(instructions)?;
        self.lines = self.build_lines_data(co)?;
        self.offset2inst_index = HashMap::new();
        for (i, inst) in self.insts.iter().enumerate() {
            self.offset2inst_index.insert(inst.offset, i);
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

    /// `Scanner.get_inst`: the instruction at an offset, which may be the offset of the
    /// instruction after an `EXTENDED_ARG` that was removed.
    pub fn get_inst(&self, offset: i64) -> Result<Inst> {
        let mut offset = offset;
        if !self.offset2inst_index.contains_key(&offset) {
            let ea = self.attr("EXTENDED_ARG")?;
            offset -= self.size(ea);
            if self.code_at(offset)? != ea {
                return Err(assertion(""));
            }
        }
        Ok(self.insts[self.inst_index(offset)?].clone())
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

    /// The offset after the instruction at `offset` in `op_range`.
    fn step(&self, offset: i64) -> Result<i64> {
        Ok(offset + self.size(self.code_at(offset)?))
    }

    /// `Scanner.first_instr`
    pub fn first_instr(&self, start: i64, end: i64, instr: &[u32], target: Option<i64>, exact: bool) -> Result<Option<i64>> {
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
            offset = self.step(offset)?;
        }
        Ok(result_offset)
    }

    /// `Scanner.last_instr`
    pub fn last_instr(&self, start: i64, end: i64, instr: &[u32], target: Option<i64>, exact: bool) -> Result<Option<i64>> {
        if !(start >= 0 && end <= self.code.len() as i64) {
            return Ok(None);
        }
        let mut result_offset = None;
        let first = py_get(&self.insts, 0)?.offset;
        let mut current_distance = py_get(&self.insts, -1)?.offset - first;
        let ea = self.attr("EXTENDED_ARG")?;
        let mut offset = start;
        while offset < end {
            let op = self.code_at(offset)?;
            if op == ea {
                // the extended argument is computed but get_target no longer uses it
                self.code_at(offset + 1)?;
                offset = self.step(offset)?;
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
            offset = self.step(offset)?;
        }
        Ok(result_offset)
    }

    /// `Scanner.inst_matches`
    pub fn inst_matches(
        &self,
        start: i64,
        end: i64,
        instr: &[u32],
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

    /// `Scanner.all_instr`
    pub fn all_instr(
        &self,
        start: i64,
        end: i64,
        instr: &[u32],
        target: Option<i64>,
        include_beyond_target: bool,
    ) -> Result<Vec<i64>> {
        if !(start >= 0 && end <= self.code.len() as i64) {
            return Err(assertion(""));
        }
        let ea = self.attr("EXTENDED_ARG")?;
        let mut result = Vec::new();
        let mut offset = start;
        while offset < end {
            let op = self.code_at(offset)?;
            if op == ea {
                self.code_at(offset + 1)?;
                offset = self.step(offset)?;
                continue;
            }
            if instr.contains(&op) {
                match target {
                    None => result.push(offset),
                    Some(target) => {
                        let t = self.get_target(offset)?;
                        if include_beyond_target && t >= target {
                            result.push(offset);
                        } else if t == target {
                            result.push(offset);
                        }
                    }
                }
            }
            offset = self.step(offset)?;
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

    /// `Scanner.remove_mid_line_ifs`
    pub fn remove_mid_line_ifs(&self, ifs: &[i64]) -> Result<Vec<i64>> {
        let mut filtered = Vec::new();
        for &i in ifs {
            if self.line_at(i)?.l_no == self.line_at(i + 3)?.l_no {
                let c = self.code_at(self.prev_at(self.line_at(i)?.next)?)?;
                if c == self.attr("PJIT")? || c == self.attr("PJIF")? {
                    continue;
                }
            }
            filtered.push(i);
        }
        Ok(filtered)
    }

    /// `Scanner.restrict_to_parent`
    pub fn restrict_to_parent(target: i64, parent: &Struct) -> i64 {
        if !(parent.start < target && target < parent.end) {
            parent.end
        } else {
            target
        }
    }

    /// `Scanner.bound_collection_from_tokens` (the version of the base class, which 2.x uses).
    pub fn bound_collection_from_tokens(
        &self,
        tokens: &[Node],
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
            let kind = py_get(tokens, j)?.kind();
            if !matches!(&*kind, "LOAD_CONST" | "LOAD_FAST" | "LOAD_GLOBAL" | "LOAD_NAME") {
                return Ok(None);
            }
        }
        let collection_enum = CONST_COLLECTIONS
            .iter()
            .position(|c| *c == collection_type)
            .ok_or_else(|| Error::Value(format!("tuple.index(x): x not in tuple")))?;
        let keep = tokens.len().saturating_sub(count as usize);
        let mut new_tokens: Vec<Node> = tokens[..keep].to_vec();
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
            None,
        )?));
        for j in collection_start..i as i64 {
            let tj = py_get(tokens, j)?;
            let tj = tj.tok().unwrap().clone();
            let opname = if &*tj.kind == "LOAD_CONST" { "ADD_VALUE" } else { "ADD_VALUE_VAR" };
            new_tokens.push(Node::token(Scanner::make_token(
                opname,
                tj.attr.clone(),
                tj.pattr.clone(),
                tj.offset.clone(),
                tj.linestart,
                None,
                Some(true),
                Some(self.opc.name),
                false,
                None,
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
            None,
        )?));
        Ok(Some(new_tokens))
    }

    // ------------------------------------------------------------------------ ingest

    /// `scanner.ingest(co, classname)`: the tokens of a code object and the `customize`
    /// dictionary, with all the post-processing of the scanner class.
    pub fn ingest(&mut self, co: &Rc<Code>, classname: Option<&str>) -> Result<(Vec<Node>, Customize)> {
        let mut result = self.ingest_first(co, classname)?;
        for stage in self.stages() {
            result = self.ingest_post(stage, result)?;
        }
        if self.family == Family::S26 && self.version <= (2, 2) {
            // Scanner22.ingest22
            let (tokens, customize) = result;
            let tokens = tokens.into_iter().filter(|t| !t.is("SET_LINENO")).collect();
            return Ok((tokens, customize));
        }
        Ok(result)
    }

    /// The `ingest` method that makes the tokens: `Scanner26.ingest`, `Scanner2.ingest`,
    /// `Scanner3.ingest` or `Scanner37Base.ingest`.
    pub fn ingest_first(&mut self, co: &Rc<Code>, classname: Option<&str>) -> Result<(Vec<Node>, Customize)> {
        match self.family {
            Family::S26 => self.ingest26(co, classname),
            Family::S2 => self.ingest2(co, classname),
            Family::S3 => self.ingest3(co),
            Family::S37 => self.ingest37base(co),
        }
    }

    /// The `ingest` methods of the subclasses that post-process the tokens, in the order in
    /// which they return (each calls the one of its base class first).
    pub fn stages(&self) -> Vec<Stage> {
        match self.family {
            Family::S26 if self.version <= (1, 6) => vec![Stage::UnpackList],
            Family::S3 if self.version == (3, 6) => vec![Stage::S36],
            Family::S37 if self.version == (3, 7) => vec![Stage::S37],
            Family::S37 => vec![Stage::S37, Stage::S38],
            _ => Vec::new(),
        }
    }

    /// Runs one post-processing stage.
    pub fn ingest_post(&mut self, stage: Stage, result: (Vec<Node>, Customize)) -> Result<(Vec<Node>, Customize)> {
        let (tokens, customize) = result;
        let tokens = match stage {
            Stage::UnpackList => self.ingest15_post(tokens)?,
            Stage::S36 => self.ingest36_post(tokens)?,
            Stage::S37 => self.ingest37_post(tokens)?,
            Stage::S38 => self.ingest38_post(tokens)?,
        };
        Ok((tokens, customize))
    }
}

/// A post-processing `ingest` of a subclass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// `Scanner15.ingest` / `Scanner16.ingest`: `UNPACK_LIST_<n>`
    UnpackList,
    /// `Scanner36.ingest`
    S36,
    /// `Scanner37.ingest`
    S37,
    /// `Scanner38.ingest`
    S38,
}

/// `argval == "AssertionError"`
pub(crate) fn is_assertion_error(o: &Obj) -> bool {
    py_eq(o, &Obj::str("AssertionError"))
}
