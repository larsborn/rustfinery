//! The disassembler of xdis: `xdis.std.Bytecode` with the opcode tables of all Python versions,
//! including the errors that it raises for malformed code.

use crate::error::{Error, Result};

use super::code::{Code, CodeClass};
use super::obj::{repr, str_repr, Obj};
use super::tables::{
    DEFAULT_OP_MODULE, INTRINSIC_1, INTRINSIC_2, MAKE_FUNCTION_FLAGS, NB_OPS, OP_IMPORTS, OP_MODULES,
};

/// The argument formatters in `opcode_arg_fmt` of the opcode modules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fmt {
    CallFunctionPosNameEncoded,
    MakeFunction1027,
    RaiseVarargsOlder,
    RotFour,
    RotThree,
    RotTwo,
    ExtendedArg,
    PrintNewline,
    BinaryOp,
    SwapOp,
    CallIntrinsic1,
    CallIntrinsic2,
    BuildMapUnpackWithCall35,
    BuildMapUnpackWithCall36,
    CallFunction36,
    CallFunctionEx36,
    CallFunctionKw36,
    MakeFunction36,
    ExtendedArg36,
    ValueFlags,
    CallMethod,
    RaiseVarargs37,
    ContainsOp,
    IsOp,
    MakeFunction3035,
}

/// The function `findlabels` of an opcode module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LabelFinder {
    /// `xdis.wordcode.findlabels`
    Wordcode,
    /// `xdis.cross_dis.findlabels`
    CrossDis,
}

/// The function `findlinestarts` of an opcode module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineFinder {
    /// `xdis.cross_dis.findlinestarts`
    CrossDis,
    /// `xdis.opcodes.opcode_14.findlinestarts`, which scans for `SET_LINENO`.
    SetLineno,
    /// `xdis.opcodes.opcode_313.findlinestarts_313`
    CoLines313,
}

/// An opcode module of xdis.
pub struct OpModule {
    pub name: &'static str,
    pub version: (u32, u32),
    pub python_version: (u32, u32),
    pub is_pypy: bool,
    pub have_argument: u32,
    pub extended_arg: Option<u32>,
    pub opname: &'static [&'static str],
    /// Bit k is set if the opcode is in the k-th category of `CONST NAME JREL JABS LOCAL FREE
    /// COMPARE NARGS VARGS ENCODED_ARG`.
    pub categories: &'static [u16],
    pub cmp_op: &'static [&'static str],
    pub fmt: &'static [(u32, Fmt)],
    pub findlabels: LabelFinder,
    pub findlinestarts: LineFinder,
    pub set_lineno: u32,
}

const CONST: u16 = 1;
const NAME: u16 = 2;
const JREL: u16 = 4;
const JABS: u16 = 8;
const LOCAL: u16 = 16;
const FREE: u16 = 32;
const COMPARE: u16 = 64;
const NARGS: u16 = 128;

impl OpModule {
    fn cat(&self, op: u32) -> u16 {
        self.categories.get(op as usize).copied().unwrap_or(0)
    }

    fn fmt_of(&self, op: u32) -> Option<Fmt> {
        self.fmt.iter().find(|(o, _)| *o == op).map(|(_, f)| *f)
    }

    fn opname_of(&self, op: u32) -> Result<&'static str> {
        self.opname
            .get(op as usize)
            .copied()
            .ok_or_else(|| Error::Index("list index out of range".into()))
    }

    fn is_wordcode(&self) -> bool {
        self.version >= (3, 6)
    }
}

/// The opcode module that `refinery.lib.py.disassemble_code` picks for a version tuple; `None`
/// is the default module of the running interpreter.
pub fn op_module(version: &[u32]) -> &'static OpModule {
    let major = version[0];
    let minor = version.get(1).copied().unwrap_or(0);
    let mut build = version.get(2).copied().unwrap_or(0) as i64;
    while build >= 0 {
        let key = format!("{}.{}.{}", major, minor, build);
        if let Some((_, index)) = OP_IMPORTS.iter().find(|(k, _)| *k == key) {
            return &OP_MODULES[*index];
        }
        build -= 1;
    }
    &OP_MODULES[DEFAULT_OP_MODULE]
}

/// One instruction.
#[derive(Clone, Debug)]
pub struct Instruction {
    pub offset: usize,
    pub opcode: u32,
    pub opname: &'static str,
    pub arg: Option<i64>,
    pub argval: Obj,
    /// The argument representation; usually a string, but names are passed through as they are.
    pub argrepr: Obj,
}

fn index_error() -> Error {
    Error::Index("index out of range".into())
}

fn attribute_error(what: &str) -> Error {
    Error::Value(format!("AttributeError: {}", what))
}

/// The code units of `co_code`: `code2num` for every index.
fn code_units(code: &Obj) -> Result<Vec<u32>> {
    match code {
        Obj::Bytes(b) => Ok(b.iter().map(|&x| x as u32).collect()),
        Obj::Str(s) => Ok(s.chars().map(|c| c as u32).collect()),
        Obj::Unicode2(_) => Ok(code.str_data().unwrap().chars().map(|c| c as u32).collect()),
        _ => Err(Error::NotImplemented(format!("disassembly of co_code of type {}", code.type_name()))),
    }
}

/// `xdis.codetype.code311.parse_linetable`, `Code310.co_lines`: only whether they fail.
fn check_co_lines(code: &Code) -> Result<()> {
    match code.class {
        CodeClass::Native => Ok(()),
        CodeClass::Code310 => match &code.linetable {
            Obj::Bytes(_) => Ok(()),
            other => Err(Error::Type(format!("a bytes-like object is required, not '{}'", other.type_name()))),
        },
        CodeClass::Code311 => match &code.linetable {
            Obj::Bytes(_) => Ok(()),
            Obj::Str(s) if s.is_empty() => Ok(()),
            Obj::Dict(d) if d.borrow().is_empty() => Ok(()),
            other => Err(Error::Type(format!("unsupported operand type(s) for &: '{}' and 'int'", other.type_name()))),
        },
        _ => Err(attribute_error("object has no attribute 'co_lines'")),
    }
}

/// Runs `opc.findlinestarts(code)` for its errors; the line numbers are not needed.
fn check_linestarts(code: &Code, opc: &OpModule, units: &[u32]) -> Result<()> {
    match opc.findlinestarts {
        LineFinder::CoLines313 => check_co_lines(code),
        LineFinder::CrossDis => {
            if code.class.has_co_lines() {
                return check_co_lines(code);
            }
            if code.class == CodeClass::Code13 {
                return Err(attribute_error("'Code13' object has no attribute 'co_lnotab'"));
            }
            Ok(())
        }
        LineFinder::SetLineno => {
            if matches!(code.code, Obj::Str(_) | Obj::Unicode2(_)) {
                if units.is_empty() {
                    return Ok(());
                }
                return Err(Error::Type("'>=' not supported between instances of 'str' and 'int'".into()));
            }
            let n = units.len();
            let mut offset = 0usize;
            while offset < n {
                let op = units[offset];
                offset += 1;
                if op == opc.set_lineno {
                    if offset + 1 >= n {
                        return Err(index_error());
                    }
                }
                if op >= 90 {
                    offset += 2;
                }
            }
            Ok(())
        }
    }
}

/// Runs `opc.findlabels(code, opc)` for its errors.
fn check_labels(opc: &OpModule, units: &[u32]) -> Result<()> {
    let n = units.len();
    match opc.findlabels {
        LabelFinder::Wordcode => {
            if opc.version < (3, 10) && n == 0 {
                return Err(index_error());
            }
            let mut i = 0;
            while i < n {
                if units[i] >= opc.have_argument && i + 1 >= n {
                    return Err(index_error());
                }
                i += 2;
            }
            Ok(())
        }
        LabelFinder::CrossDis => {
            let mut offset = 0;
            while offset < n {
                let op = units[offset];
                offset += 1;
                if op >= opc.have_argument {
                    if offset >= n {
                        return Err(index_error());
                    }
                    offset += 2;
                }
            }
            Ok(())
        }
    }
}

/// `tuple + tuple` or `list + list` of two name sequences.
fn concat(a: &Obj, b: &Obj) -> Result<Vec<Obj>> {
    match (a, b) {
        (Obj::Tuple(_), Obj::Tuple(_)) | (Obj::List(_), Obj::List(_)) => {
            let mut v = a.seq_items().unwrap();
            v.extend(b.seq_items().unwrap());
            Ok(v)
        }
        _ => Err(Error::Type(format!(
            "can only concatenate {} (not \"{}\") to {}",
            a.type_name(),
            b.type_name(),
            a.type_name()
        ))),
    }
}

/// `get_name_info`
fn name_info(index: i64, names: Option<&[Obj]>) -> (Obj, Obj) {
    if let Some(names) = names {
        if index >= 0 && (index as usize) < names.len() {
            let v = names[index as usize].clone();
            return (v.clone(), v);
        }
    }
    (Obj::int(index), Obj::Str(index.to_string().into()))
}

/// `prefer_double_quote`
fn prefer_double_quote(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() < 2 {
        let inner: String = chars.iter().skip(1).collect();
        if !inner.contains('"') {
            return format!("\"{}\"", inner);
        }
        return s.to_string();
    }
    let inner: String = chars[1..chars.len() - 1].iter().collect();
    if !inner.contains('"') {
        return format!("\"{}\"", inner);
    }
    s.to_string()
}

/// `get_const_info`
fn const_info(index: i64, consts: &[Obj]) -> Result<(Obj, Obj)> {
    let value = if index >= 0 && (index as usize) < consts.len() {
        consts[index as usize].clone()
    } else {
        return Err(Error::Index("tuple index out of range".into()));
    };
    if let Obj::Float(f) = value {
        if f.is_nan() || f.is_infinite() {
            let s = crate::value::float_repr(f);
            return Ok((value, Obj::Str(format!("float('{}')", s).into())));
        }
    }
    let r = if value.is_str() { prefer_double_quote(&repr(&value)) } else { repr(&value) };
    Ok((value, Obj::Str(r.into())))
}

/// String concatenation `a + b` where `b` may be a name object.
fn concat_str(prefix: &str, b: &Obj) -> Result<Obj> {
    match b.str_data() {
        Some(s) => Ok(Obj::Str(format!("{}{}", prefix, s).into())),
        None => Err(Error::Type(format!("can only concatenate str (not \"{}\") to str", b.type_name()))),
    }
}

fn concat_names(a: &Obj, b: &Obj) -> Result<Obj> {
    let Some(a) = a.str_data() else {
        return Err(Error::Type(format!("unsupported operand type(s) for +: '{}' and 'str'", a.type_name())));
    };
    let ab = concat_str(&format!("{}, ", a), b)?;
    Ok(ab)
}

fn py_divmod(a: i64, b: i64) -> (i64, i64) {
    (a.div_euclid(b), a.rem_euclid(b))
}

/// Applies an argument formatter.
fn format_arg(f: Fmt, arg: Option<i64>) -> Result<String> {
    let none = || Error::Type("unsupported operand type(s) for NoneType".into());
    let s = |x: &str| Ok(x.to_string());
    match f {
        Fmt::RotFour => s("TOS, TOS1, TOS2, TOS3 = TOS1, TOS2, TOS3, TOS"),
        Fmt::RotThree => s("TOS, TOS1, TOS2 = TOS1, TOS2, TOS"),
        Fmt::RotTwo => s("TOS, TOS1 = TOS1, TOS"),
        Fmt::PrintNewline => s("print \"\\n\""),
        Fmt::ContainsOp => s(if arg == Some(0) { "in" } else { "not in" }),
        Fmt::IsOp => s(if arg == Some(0) { "is" } else { "is not" }),
        Fmt::MakeFunction1027 => Ok(match arg {
            Some(a) => format!("{} default parameters", a),
            None => "None default parameters".to_string(),
        }),
        _ => {
            let a = arg.ok_or_else(none)?;
            Ok(match f {
                Fmt::CallFunctionPosNameEncoded => {
                    let (name_default, pos_args) = py_divmod(a, 256);
                    format!("{} positional, {} named", pos_args, name_default)
                }
                Fmt::RaiseVarargsOlder => match a {
                    0 => "reraise".into(),
                    1 => "exception".into(),
                    2 => "exception, parameter".into(),
                    3 => "exception, parameter, traceback".into(),
                    _ => return Err(Error::Value("AssertionError".into())),
                },
                Fmt::RaiseVarargs37 => match a {
                    0 => "reraise".into(),
                    1 => "exception instance".into(),
                    2 => "exception instance with __cause__".into(),
                    _ => return Err(Error::Value("AssertionError".into())),
                },
                Fmt::ExtendedArg => (a as i128 * 65536).to_string(),
                Fmt::ExtendedArg36 => (a as i128 * 256).to_string(),
                Fmt::BinaryOp => NB_OPS
                    .get(a as usize)
                    .ok_or_else(|| Error::Index("list index out of range".into()))?
                    .to_string(),
                Fmt::SwapOp => format!("TOS <-> TOS{}", a - 1),
                Fmt::CallIntrinsic1 => INTRINSIC_1
                    .get(a as usize)
                    .ok_or_else(|| Error::Index("list index out of range".into()))?
                    .to_string(),
                Fmt::CallIntrinsic2 => INTRINSIC_2
                    .get(a as usize)
                    .ok_or_else(|| Error::Index("list index out of range".into()))?
                    .to_string(),
                Fmt::BuildMapUnpackWithCall35 => {
                    let (rel, count) = py_divmod(a, 256);
                    format!("{} mappings, function at {}", count, count + rel)
                }
                Fmt::BuildMapUnpackWithCall36 => format!("{} mappings", a),
                Fmt::CallFunction36 => format!("{} positional argument{}", a, if a == 1 { "" } else { "s" }),
                Fmt::CallFunctionEx36 => {
                    if a & 1 != 0 { "keyword and positional arguments".into() } else { "positional arguments only".into() }
                }
                Fmt::CallFunctionKw36 => format!("{} total positional and keyword args", a),
                Fmt::MakeFunction36 => {
                    if a == 0 {
                        "No arguments".into()
                    } else {
                        let mut flags = a;
                        let mut parts: Vec<&str> = Vec::new();
                        for flag in MAKE_FUNCTION_FLAGS {
                            if flags & 1 != 0 {
                                parts.push(flag);
                            }
                            flags >>= 1;
                        }
                        parts.join(", ")
                    }
                }
                Fmt::ValueFlags => match a & 3 {
                    0 => "".into(),
                    1 => "!s".into(),
                    2 => "!r".into(),
                    _ => "!a".into(),
                },
                Fmt::CallMethod => format!("{} positional", a),
                Fmt::MakeFunction3035 => {
                    let mut annotate = (a >> 16) & 0x7FFF;
                    if annotate > 1 {
                        annotate -= 1;
                    }
                    let pos = a & 0xFF;
                    let named = (a >> 8) & 0xFF;
                    if (pos, named, annotate) == (0, 0, 0) {
                        "No arguments".into()
                    } else {
                        format!("{} positional, {} keyword only, {} annotated", pos, named, annotate)
                    }
                }
                _ => unreachable!(),
            })
        }
    }
}

fn seq_or_none(o: &Obj) -> Result<Vec<Obj>> {
    o.seq_items().ok_or_else(|| Error::Type(format!("'{}' object is not subscriptable", o.type_name())))
}

/// Disassembles a code object: `list(xdis.std.Bytecode(code, opc=opc))`.
pub fn disassemble(code: &Code, opc: &OpModule) -> Result<Vec<Instruction>> {
    // Bytecode.__init__
    if opc.version >= (1, 5) && !code.class.has_firstlineno() {
        return Err(attribute_error("'Code13' object has no attribute 'co_firstlineno'"));
    }
    let cells: Vec<Obj> = if opc.version > (2, 0) {
        if !code.class.has_cells() {
            return Err(attribute_error("object has no attribute 'co_cellvars'"));
        }
        concat(&code.cellvars, &code.freevars)?
    } else {
        Vec::new()
    };
    let units = code_units(&code.code)?;
    check_linestarts(code, opc, &units)?;
    if opc.version >= (3, 11) && !opc.is_pypy && code.class.has_exceptiontable() {
        match &code.exceptiontable {
            Some(Obj::Bytes(_)) => {}
            Some(Obj::Str(s)) if s.is_empty() => {}
            Some(other) => {
                return Err(Error::Type(format!("'{}' object is not iterable", other.type_name())));
            }
            None => return Err(Error::Type("'NoneType' object is not iterable".into())),
        }
    }
    // get_instructions_bytes
    check_labels(opc, &units)?;
    let varnames_obj = &code.varnames;
    let varnames = seq_or_none(varnames_obj)?;
    let names = seq_or_none(&code.names)?;
    let consts = seq_or_none(&code.consts)?;
    let python_36 = opc.python_version >= (3, 6);
    let n = units.len();
    let unit = |k: usize| -> Result<u32> { units.get(k).copied().ok_or_else(index_error) };
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < n {
        // get_logical_instruction_at_offset
        let mut extended_arg: i64 = 0;
        let mut last_was_extended = true;
        let mut i = offset;
        let mut last: Option<(u32, usize)> = None;
        while i < n && last_was_extended {
            let op = unit(i)?;
            let opname = opc.opname_of(op)?;
            let start = i;
            i += 1;
            let mut arg = None;
            let mut argval = Obj::None;
            let mut argrepr = Obj::Str("".into());
            let has_arg = op >= opc.have_argument;
            let cat = opc.cat(op);
            if has_arg {
                let a: i64;
                if python_36 {
                    a = unit(i)? as i64 | extended_arg;
                    extended_arg = if opname == "EXTENDED_ARG" { a << 8 } else { 0 };
                    i += 1;
                } else {
                    a = unit(i)? as i64 + unit(i + 1)? as i64 * 0x100 + extended_arg;
                    i += 2;
                    extended_arg = if opname == "EXTENDED_ARG" { a * 0x10000 } else { 0 };
                }
                arg = Some(a);
                argval = Obj::int(a);
                // localsplusnames
                let lpn = || -> Result<Vec<Obj>> {
                    let mut v = if varnames_obj.truthy() {
                        match varnames_obj {
                            Obj::Tuple(t) => t.as_ref().clone(),
                            other => {
                                return Err(Error::Type(format!(
                                    "can only concatenate {} (not \"tuple\") to {}",
                                    other.type_name(),
                                    other.type_name()
                                )))
                            }
                        }
                    } else {
                        Vec::new()
                    };
                    for c in cells.iter() {
                        if !varnames.iter().any(|x| super::obj::py_eq(x, c)) {
                            v.push(c.clone());
                        }
                    }
                    Ok(v)
                };
                let localsplusnames = lpn()?;
                let v = opc.version;
                if cat & CONST != 0 {
                    let (val, r) = const_info(a, &consts)?;
                    argval = val;
                    argrepr = r;
                } else if cat & NAME != 0 {
                    if v >= (3, 11) && opname == "LOAD_GLOBAL" {
                        let (val, r) = name_info(a >> 1, Some(&names));
                        argval = val;
                        argrepr = if a & 1 != 0 { concat_str("NULL + ", &r)? } else { r };
                    } else if v >= (3, 12) && opname == "LOAD_ATTR" {
                        let (val, r) = name_info(a >> 1, Some(&names));
                        argval = val;
                        argrepr = if a & 1 != 0 { concat_str("NULL|self + ", &r)? } else { r };
                    } else if v >= (3, 12) && opname == "LOAD_SUPER_ATTR" {
                        let (val, r) = name_info(a >> 2, Some(&names));
                        argval = val;
                        argrepr = if a & 1 != 0 { concat_str("NULL|self + ", &r)? } else { r };
                    } else {
                        let (val, r) = name_info(a, Some(&names));
                        argval = val;
                        argrepr = r;
                    }
                } else if cat & JREL != 0 {
                    let signed = if opname.contains("JUMP_BACKWARD") { -a } else { a };
                    let jump = if opc.python_version >= (3, 10) { signed * 2 } else { signed };
                    let mut target = i as i64 + jump;
                    if v >= (3, 13)
                        && matches!(
                            opname,
                            "POP_JUMP_IF_TRUE"
                                | "POP_JUMP_IF_FALSE"
                                | "POP_JUMP_IF_NONE"
                                | "POP_JUMP_IF_NOT_NONE"
                                | "JUMP_BACKWARD"
                        )
                    {
                        target += 2;
                    }
                    if v >= (3, 12) && opname == "FOR_ITER" {
                        target += 2;
                    }
                    argval = Obj::int(target);
                    argrepr = Obj::Str(format!("to {}", target).into());
                } else if cat & JABS != 0 {
                    let target = if opc.python_version >= (3, 10) { a * 2 } else { a };
                    argval = Obj::int(target);
                    argrepr = Obj::Str(format!("to {}", target).into());
                } else if cat & LOCAL != 0 {
                    if v >= (3, 13)
                        && matches!(opname, "LOAD_FAST_LOAD_FAST" | "STORE_FAST_LOAD_FAST" | "STORE_FAST_STORE_FAST")
                    {
                        let (v1, r1) = name_info(a >> 4, Some(&localsplusnames));
                        let (v2, r2) = name_info(a & 15, Some(&localsplusnames));
                        argval = Obj::tuple(vec![v1, v2]);
                        argrepr = concat_names(&r1, &r2)?;
                    } else if v >= (3, 11) {
                        let (val, r) = name_info(a, Some(&localsplusnames));
                        argval = val;
                        argrepr = r;
                    } else {
                        let (val, r) = name_info(a, Some(&varnames));
                        argval = val;
                        argrepr = r;
                    }
                } else if cat & FREE != 0 {
                    let (val, r) = if v >= (3, 11) {
                        name_info(a, Some(&localsplusnames))
                    } else {
                        name_info(a, Some(&cells))
                    };
                    argval = val;
                    argrepr = r;
                } else if cat & COMPARE != 0 {
                    let index = if opc.python_version >= (3, 13) {
                        a >> 5
                    } else if opc.python_version >= (3, 12) {
                        a >> 4
                    } else {
                        a
                    };
                    let s = opc
                        .cmp_op
                        .get(index as usize)
                        .ok_or_else(|| Error::Index("tuple index out of range".into()))?;
                    argval = Obj::str(s);
                    argrepr = Obj::str(s);
                } else if cat & NARGS != 0 {
                    if python_36 && (opname == "CALL_FUNCTION" || opname == "CALL_FUNCTION_EX") {
                        let b = unit(i - 1)? as i64;
                        argrepr = Obj::Str(
                            if opname == "CALL_FUNCTION" {
                                format_arg(Fmt::CallFunction36, Some(b))?
                            } else {
                                format_arg(Fmt::CallFunctionEx36, Some(b))?
                            }
                            .into(),
                        );
                    } else if !(python_36 || matches!(opname, "RAISE_VARARGS" | "DUP_TOPX" | "MAKE_FUNCTION")) {
                        argrepr = Obj::Str(format!("{} positional, {} named", unit(i - 2)?, unit(i - 1)?).into());
                    }
                }
                if let Some(f) = opc.fmt_of(op) {
                    argrepr = Obj::Str(format_arg(f, arg)?.into());
                }
            } else {
                if python_36 {
                    i += 1;
                }
                if let Some(f) = opc.fmt_of(op) {
                    argrepr = Obj::Str(format_arg(f, None)?.into());
                }
            }
            out.push(Instruction { offset: start, opcode: op, opname, arg, argval, argrepr });
            last = Some((op, start));
            last_was_extended = opname == "EXTENDED_ARG";
        }
        let (op, start) = last.unwrap();
        let size = if opc.is_wordcode() { 2 } else if op < opc.have_argument { 1 } else { 3 };
        offset = start + size;
    }
    Ok(out)
}

/// `str.lower()` of `normalize_word_separators(opname, '.')`.
pub fn display_opname(opname: &str) -> String {
    let mut out = String::new();
    let mut sep = false;
    for c in opname.chars() {
        if matches!(c, '-' | '_' | '.' | ',' | ';' | ':' | '/' | '\\') || c.is_whitespace() {
            sep = true;
            continue;
        }
        if sep && !out.is_empty() {
            out.push('.');
        }
        sep = false;
        out.extend(c.to_lowercase());
    }
    out
}

/// Whether two strings are equal for the purpose of a `str` representation.
pub fn quote(s: &str) -> String {
    str_repr(s)
}
