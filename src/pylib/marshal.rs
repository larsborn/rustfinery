//! `refinery.lib.py.Marshal`: refinery's own cross-version unmarshaller. It guesses the Python
//! version of code objects by trying the code object layouts of all versions, and it collects
//! the strings and byte strings that it reads.

use std::cell::RefCell;
use std::rc::Rc;

use num_bigint::BigInt;
use num_traits::{ToPrimitive, Zero};

use crate::error::{Error, Result};

use super::code::{Code, CodeClass};
use super::dis::{disassemble, op_module};
use super::obj::{build_set, dict_set, Obj};
use super::pyfloat::py_float_str;
use super::tables::{BY_VERSION, PY_VERSIONS};
use super::xdis::deopt_313;

pub type Version = (u32, u32, u32);

const MAX_STACK_DEPTH: usize = 2000;

/// The versions in `refinery.lib.py.PV` at which the layout of code objects changes.
const PV: [Version; 9] = [(1, 0, 0), (1, 3, 0), (1, 5, 0), (2, 1, 0), (2, 3, 0), (3, 0, 0), (3, 8, 0), (3, 10, 0), (3, 11, 0)];
const V_1_00: Version = (1, 0, 0);
const V_1_03: Version = (1, 3, 0);
const V_1_05: Version = (1, 5, 0);
const V_2_01: Version = (2, 1, 0);
const V_2_03: Version = (2, 3, 0);
const V_3_00: Version = (3, 0, 0);
const V_3_08: Version = (3, 8, 0);
const V_3_10: Version = (3, 10, 0);
const V_3_11: Version = (3, 11, 0);

/// Errors while unmarshalling: `Null` is the exception that the reference raises for the NULL
/// type code, which ends dictionaries.
#[derive(Debug)]
pub enum MErr {
    Null,
    Err(Error),
}

impl From<Error> for MErr {
    fn from(e: Error) -> Self {
        MErr::Err(e)
    }
}

impl MErr {
    pub fn into_error(self) -> Error {
        match self {
            MErr::Null => Error::Value("RuntimeError: Null".into()),
            MErr::Err(e) => e,
        }
    }
}

type MResult<T> = std::result::Result<T, MErr>;

fn eof(size: usize, got: usize) -> MErr {
    MErr::Err(Error::Value(format!(
        "Unexpected end of buffer; attempted to read {} bytes, but got only {}.",
        size, got
    )))
}

/// The expected type of `Marshal.object(typecheck)`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect {
    Any,
    Bytes,
    Tuple,
    Str,
}

/// `version2tuple`
pub fn version2tuple(v: &str) -> Result<Version> {
    let b = v.as_bytes();
    let invalid = || Error::Value(v.to_string());
    if b.len() < 3 || !b[0].is_ascii_digit() || b[1] != b'.' {
        return Err(invalid());
    }
    let major = (b[0] - b'0') as u32;
    let mut k = 2;
    let start = k;
    while k < b.len() && b[k].is_ascii_digit() {
        k += 1;
    }
    if k == start {
        return Err(invalid());
    }
    let minor: u32 = v[start..k].parse().map_err(|_| invalid())?;
    let mut micro = 0;
    if k < b.len() && b[k] == b'.' {
        let s = k + 1;
        let mut e = s;
        while e < b.len() && b[e].is_ascii_digit() {
            e += 1;
        }
        if e > s {
            micro = v[s..e].parse().map_err(|_| invalid())?;
        }
    }
    Ok((major, minor, micro))
}

/// `code_header(version)`: the header of a pyc file for the given version.
pub fn code_header(version: Version) -> Result<Vec<u8>> {
    let vs = format!("{}.{}.{}", version.0, version.1, version.2);
    let magic = BY_VERSION
        .iter()
        .find(|(k, _)| *k == vs)
        .map(|(_, m)| *m)
        .ok_or_else(|| Error::Key(format!("'{}'", vs)))?;
    Ok(header_for(magic, version))
}

/// `code_header()` for the running interpreter.
pub fn code_header_sys() -> Vec<u8> {
    let (a, b, c) = super::tables::SYS_VERSION;
    let magic = (super::tables::PYTHON_MAGIC_INT as u16).to_le_bytes();
    header_for([magic[0], magic[1], b'\r', b'\n'], (a, b, c))
}

fn header_for(magic: [u8; 4], vt: Version) -> Vec<u8> {
    let mut out = magic.to_vec();
    out.extend_from_slice(&[0; 4]);
    if vt >= (3, 3, 0) {
        out.extend_from_slice(&[0; 4]);
    }
    if vt >= (3, 7, 0) {
        out.extend_from_slice(&[0; 4]);
    }
    out
}

/// The arguments of the code object constructor while a code object is parsed.
#[derive(Clone)]
struct Arguments {
    argcount: i64,
    posonlyargcount: i64,
    kwonlyargcount: i64,
    nlocals: i64,
    stacksize: i64,
    flags: i64,
    codestring: Option<Obj>,
    constants: Obj,
    names: Obj,
    varnames: Obj,
    freevars: Obj,
    cellvars: Obj,
    filename: Obj,
    name: Obj,
    qualname: Obj,
    firstlineno: i64,
    linetable: Obj,
    exceptiontable: Obj,
}

impl Arguments {
    fn new() -> Self {
        let empty = || Obj::tuple(Vec::new());
        Arguments {
            argcount: 0,
            posonlyargcount: 0,
            kwonlyargcount: 0,
            nlocals: 0,
            stacksize: 1000,
            flags: 0,
            codestring: None,
            constants: empty(),
            names: empty(),
            varnames: empty(),
            freevars: empty(),
            cellvars: empty(),
            filename: Obj::str(""),
            name: Obj::str(""),
            qualname: Obj::str(""),
            firstlineno: 1,
            linetable: Obj::bytes(b""),
            exceptiontable: Obj::bytes(b""),
        }
    }

    /// The dictionary `arguments`, which is the result when the code object cannot be built.
    fn to_dict(&self) -> Obj {
        let mut items: Vec<(Obj, Obj)> = Vec::new();
        let mut put = |k: &str, v: Obj| items.push((Obj::str(k), v));
        put("name", self.name.clone());
        put("qualname", self.qualname.clone());
        put("filename", self.filename.clone());
        put("argcount", Obj::int(self.argcount));
        put("posonlyargcount", Obj::int(self.posonlyargcount));
        put("kwonlyargcount", Obj::int(self.kwonlyargcount));
        put("nlocals", Obj::int(self.nlocals));
        put("flags", Obj::int(self.flags));
        put("stacksize", Obj::int(self.stacksize));
        put("firstlineno", Obj::int(self.firstlineno));
        put("linetable", self.linetable.clone());
        put("exceptiontable", self.exceptiontable.clone());
        put("constants", self.constants.clone());
        put("names", self.names.clone());
        put("varnames", self.varnames.clone());
        put("freevars", self.freevars.clone());
        put("cellvars", self.cellvars.clone());
        if let Some(c) = &self.codestring {
            put("codestring", c.clone());
        }
        Obj::Dict(Rc::new(RefCell::new(items)))
    }
}

const INT_MAX: i64 = i32::MAX as i64;

/// `types.CodeType(...)` of CPython 3.13 with the arguments that refinery passes.
fn code_type(a: &Arguments) -> Result<Code> {
    let fail = |m: &str| Err(Error::Value(m.to_string()));
    for v in [a.argcount, a.posonlyargcount, a.kwonlyargcount, a.nlocals, a.stacksize, a.flags, a.firstlineno] {
        if v > INT_MAX {
            return Err(Error::Overflow("Python int too large to convert to C int".into()));
        }
    }
    let Some(Obj::Bytes(code)) = &a.codestring else { return fail("code() missing codestring") };
    let names_of = |o: &Obj| -> Result<Vec<Rc<str>>> {
        let Obj::Tuple(t) = o else { return Err(Error::Type("must be tuple".into())) };
        t.iter()
            .map(|n| match n {
                Obj::Str(s) => Ok(s.clone()),
                other => Err(Error::Type(format!(
                    "name tuples must contain only strings, not '{}'",
                    other.type_name()
                ))),
            })
            .collect()
    };
    let names = names_of(&a.names)?;
    let varnames = names_of(&a.varnames)?;
    let freevars = names_of(&a.freevars)?;
    let cellvars = names_of(&a.cellvars)?;
    let _ = names;
    if a.argcount < a.posonlyargcount || a.posonlyargcount < 0 || a.kwonlyargcount < 0 || a.stacksize < 0 || a.flags < 0
    {
        return fail("SystemError: bad argument to internal function");
    }
    // the merged locals: cells that are also variables are merged into the variable
    let mut lp: Vec<(Rc<str>, u8)> = varnames.iter().map(|n| (n.clone(), 0x20u8)).collect();
    let nvarnames = varnames.len();
    for c in cellvars.iter() {
        if let Some(j) = varnames.iter().position(|v| v == c) {
            lp[j].1 |= 0x40;
        } else {
            lp.push((c.clone(), 0x40));
        }
    }
    for f in freevars.iter() {
        lp.push((f.clone(), 0x80));
    }
    if code.len() % 2 != 0 {
        return fail("code: co_code is malformed");
    }
    let nlocals = nvarnames as i64;
    let plain = nlocals
        - a.argcount
        - a.kwonlyargcount
        - ((a.flags & 0x4 != 0) as i64)
        - ((a.flags & 0x8 != 0) as i64);
    if plain < 0 {
        return fail("code: co_varnames is too small");
    }
    if a.nlocals != nlocals {
        return fail("code: co_nlocals != len(co_varnames)");
    }
    if a.flags & 1 == 0 {
        let mut ext: i64 = 0;
        for unit in code.chunks(2) {
            let (op, arg) = (unit[0], unit[1] as i64 | ext);
            if op == 86 && arg >= lp.len() as i64 {
                return Err(Error::Value(format!("code: LOAD_FAST_AND_CLEAR oparg {} out of range", arg)));
            }
            ext = if op == 71 { arg << 8 } else { 0 };
        }
    }
    let co_code = deopt_313(code)?;
    let pick = |bit: u8| Obj::tuple(lp.iter().filter(|(_, k)| k & bit != 0).map(|(n, _)| Obj::Str(n.clone())).collect());
    Ok(Code {
        class: CodeClass::Native,
        argcount: a.argcount,
        posonlyargcount: Some(a.posonlyargcount),
        kwonlyargcount: a.kwonlyargcount,
        nlocals,
        stacksize: a.stacksize,
        flags: a.flags,
        code: Obj::bytes(&co_code),
        consts: a.constants.clone(),
        names: a.names.clone(),
        varnames: pick(0x20),
        freevars: pick(0x80),
        cellvars: pick(0x40),
        filename: a.filename.clone(),
        name: a.name.clone(),
        qualname: a.qualname.clone(),
        firstlineno: a.firstlineno,
        linetable: a.linetable.clone(),
        exceptiontable: Some(a.exceptiontable.clone()),
    })
}

/// `refinery.lib.py.Marshal`
pub struct Marshal<'a> {
    data: &'a [u8],
    pos: usize,
    refs: Vec<Obj>,
    version: Option<Version>,
    min_version: Version,
    max_version: Version,
    depth: usize,
    dumpcode: bool,
    /// The strings that were read, in order.
    pub strings: Vec<String>,
    /// The byte strings that were read, in order.
    pub buffers: Vec<Vec<u8>>,
    store_strings: bool,
}

impl<'a> Marshal<'a> {
    pub fn new(data: &'a [u8], dumpcode: bool, version: Option<Version>) -> Self {
        Marshal {
            data,
            pos: 0,
            refs: Vec::new(),
            version,
            min_version: PY_VERSIONS[0],
            max_version: PY_VERSIONS[PY_VERSIONS.len() - 1],
            depth: 0,
            dumpcode,
            strings: Vec::new(),
            buffers: Vec::new(),
            store_strings: true,
        }
    }

    pub fn max_version(&self) -> Version {
        self.max_version
    }

    pub fn min_version(&self) -> Version {
        self.min_version
    }

    fn eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn read(&mut self, n: usize) -> &'a [u8] {
        let start = self.pos.min(self.data.len());
        let end = start.saturating_add(n).min(self.data.len());
        self.pos = end;
        &self.data[start..end]
    }

    fn read_int(&mut self, nbytes: usize) -> MResult<u64> {
        let b = self.read(nbytes);
        if b.len() < nbytes {
            return Err(eof(nbytes, b.len()));
        }
        let mut v = 0u64;
        for (k, x) in b.iter().enumerate() {
            v |= (*x as u64) << (8 * k);
        }
        Ok(v)
    }

    fn u8(&mut self) -> MResult<u8> {
        if self.pos >= self.data.len() {
            return Err(MErr::Err(Error::Value(
                "Unexpected end of buffer; attempted to read 1 bytes, but got only 0.".into(),
            )));
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn f64(&mut self) -> MResult<f64> {
        let v = self.read_int(8)?;
        Ok(f64::from_bits(v))
    }

    fn read_prefixed(&mut self, prefix_bits: usize) -> MResult<&'a [u8]> {
        let n = self.read_int(prefix_bits / 8)?;
        Ok(self.read(n.min(usize::MAX as u64) as usize))
    }

    fn latin1(b: &[u8]) -> String {
        b.iter().map(|&c| c as char).collect()
    }

    fn ascii_float(&mut self) -> MResult<f64> {
        let s = Self::latin1(self.read_prefixed(8)?);
        py_float_str(&s).ok_or_else(|| {
            MErr::Err(Error::Value(format!("could not convert string to float: {}", super::obj::str_repr(&s))))
        })
    }

    /// `Marshal.object()`
    pub fn object(&mut self) -> Result<Obj> {
        self.object_typed(Expect::Any, true).map_err(MErr::into_error)
    }

    fn object_typed(&mut self, expect: Expect, store_strings: bool) -> MResult<Obj> {
        let depth = self.depth;
        let store = self.store_strings;
        if depth > MAX_STACK_DEPTH {
            return Err(MErr::Err(Error::Value(format!(
                "RuntimeError: The marshal stack depth limit of {} was exceeded.",
                MAX_STACK_DEPTH
            ))));
        }
        self.depth = depth + 1;
        self.store_strings = store_strings;
        let result = self.load_object();
        self.depth = depth;
        self.store_strings = store;
        let o = result?;
        let ok = match expect {
            Expect::Any => true,
            Expect::Bytes => matches!(o, Obj::Bytes(_)),
            Expect::Tuple => matches!(o, Obj::Tuple(_)),
            Expect::Str => matches!(o, Obj::Str(_)),
        };
        if !ok {
            return Err(MErr::Err(Error::Type(format!("Unmarshelled object of type {}", o.type_name()))));
        }
        Ok(o)
    }

    fn sequence(&mut self, prefix: usize, store_reference: bool, kind: u8) -> MResult<Obj> {
        let index = if store_reference {
            self.refs.push(Obj::None);
            Some(self.refs.len() - 1)
        } else {
            None
        };
        let n = self.read_int(prefix / 8)?;
        let mut items = Vec::new();
        let mut k = 0u64;
        while k < n {
            items.push(self.object_typed(Expect::Any, true)?);
            k += 1;
        }
        let rv = match kind {
            b'(' => Obj::tuple(items),
            b'[' => Obj::List(Rc::new(RefCell::new(items))),
            b'<' => Obj::Set(Rc::new(build_set(items)?.0)),
            _ => Obj::FrozenSet(Rc::new(build_set(items)?.0)),
        };
        if let Some(i) = index {
            self.refs[i] = rv.clone();
        }
        Ok(rv)
    }

    fn load_object(&mut self) -> MResult<Obj> {
        let head = self.u8()?;
        let mut code = head & 0x7F;
        let store_reference = head & 0x80 != 0;
        const KNOWN: &[u8] = b"aAygcCx{.Ff>iItl[N0r<zZ:)SsRT(u?";
        if !KNOWN.contains(&code) {
            return Err(MErr::Err(Error::Value(format!("Unknown marshal type code 0x{:02X}.", code))));
        }
        let mut prefix = 32;
        let mut interned = false;
        let mut latin1 = false;
        if code == b'C' {
            code = b'c';
        }
        if code == b')' {
            code = b'(';
            prefix = 8;
        }
        if code == b'A' {
            code = b'a';
            interned = true;
        }
        if code == b'Z' {
            code = b'z';
            interned = true;
        }
        if code == b'z' {
            code = b'a';
            prefix = 8;
        }
        if code == b't' {
            code = b'u';
            interned = true;
        }
        if code == b'a' {
            code = b'u';
            latin1 = true;
        }
        let _ = interned;
        let rv = match code {
            b'0' => return Err(MErr::Null),
            b'N' => return Ok(Obj::None),
            b'S' => return Ok(Obj::StopIteration),
            b'.' => return Ok(Obj::Ellipsis),
            b'F' => return Ok(Obj::Bool(false)),
            b'T' => return Ok(Obj::Bool(true)),
            b'i' => Obj::int(self.read_int(4)? as u32 as i32 as i64),
            b'I' => Obj::int(self.read_int(8)? as i64),
            b'l' => {
                let n = self.read_int(4)?;
                let mut rv = BigInt::zero();
                let mut k = 0u64;
                while k < n {
                    let digit = self.read_int(2)?;
                    if digit >> 15 != 0 {
                        return Err(MErr::Err(Error::Value("Python LONG digit has MSB set.".into())));
                    }
                    rv = (rv << 15usize) | BigInt::from(digit);
                    k += 1;
                }
                Obj::Int(rv)
            }
            b'f' => Obj::Float(self.ascii_float()?),
            b'g' => Obj::Float(self.f64()?),
            b'x' => {
                let im = self.ascii_float()?;
                let re = self.ascii_float()?;
                Obj::Complex(re, im)
            }
            b'y' => {
                let im = self.f64()?;
                let re = self.f64()?;
                Obj::Complex(re, im)
            }
            b's' => {
                let b = self.read_prefixed(32)?.to_vec();
                if self.store_strings {
                    self.buffers.push(b.clone());
                }
                Obj::Bytes(Rc::new(b))
            }
            b'u' => {
                let b = self.read_prefixed(prefix)?;
                let s = if latin1 {
                    Self::latin1(b)
                } else {
                    match std::str::from_utf8(b) {
                        Ok(s) => s.to_string(),
                        Err(_) => {
                            return Err(MErr::Err(Error::Value("UnicodeDecodeError: 'utf-8' codec can't decode".into())))
                        }
                    }
                };
                if self.store_strings {
                    self.strings.push(s.clone());
                }
                Obj::str(&s)
            }
            b'(' | b'[' | b'<' | b'>' => return self.sequence(prefix, store_reference, code),
            b'{' => {
                let dict = Rc::new(RefCell::new(Vec::new()));
                let rv = Obj::Dict(dict.clone());
                if store_reference {
                    self.refs.push(rv.clone());
                }
                loop {
                    let key = match self.object_typed(Expect::Any, true) {
                        Err(MErr::Null) => break,
                        other => other?,
                    };
                    let val = match self.object_typed(Expect::Any, true) {
                        Err(MErr::Null) => break,
                        other => other?,
                    };
                    dict_set(&mut dict.borrow_mut(), key, val)?;
                }
                return Ok(rv);
            }
            b'r' => {
                let index = self.read_int(4)?;
                return match self.refs.get(index as usize) {
                    Some(o) => Ok(o.clone()),
                    None => Err(MErr::Err(Error::Value("Invalid reference during unmarshal.".into()))),
                };
            }
            b':' => {
                let index = if store_reference {
                    self.refs.push(Obj::None);
                    Some(self.refs.len() - 1)
                } else {
                    None
                };
                let a = self.object_typed(Expect::Any, true)?;
                let b = self.object_typed(Expect::Any, true)?;
                let c = self.object_typed(Expect::Any, true)?;
                let rv = Obj::Slice(Rc::new((a, b, c)));
                if let Some(i) = index {
                    self.refs[i] = rv.clone();
                }
                return Ok(rv);
            }
            b'c' => return self.code_object(head, store_reference),
            _ => return Err(MErr::Err(Error::Value(format!("Unknown marshal type code 0x{:02X}.", code)))),
        };
        if store_reference {
            self.refs.push(rv.clone());
        }
        Ok(rv)
    }

    fn intval(&mut self, version: Version) -> MResult<i64> {
        Ok(if version >= V_2_03 { self.read_int(4)? as i64 } else { self.read_int(2)? as i64 })
    }

    /// One attempt at parsing the fields of a code object with the layout of a version.
    fn code_fields(&mut self, version: Version, start: usize, args: &mut Arguments) -> MResult<()> {
        const MAX_ARGS: i64 = 0x100;
        const MAX_VARS: i64 = 0x10000;
        let too_big = || MErr::Err(Error::Value("ValueError".into()));
        if V_1_03 <= version {
            let n = self.intval(version)?;
            if n > MAX_ARGS {
                return Err(too_big());
            }
            args.argcount = n;
        }
        if V_3_08 <= version {
            let n = self.intval(version)?;
            if n > MAX_ARGS {
                return Err(too_big());
            }
            args.posonlyargcount = n;
        }
        if V_3_00 <= version {
            let n = self.intval(version)?;
            if n > MAX_ARGS {
                return Err(too_big());
            }
            args.kwonlyargcount = n;
        }
        if V_1_03 <= version && version < V_3_11 {
            let n = self.intval(version)?;
            if n > MAX_VARS {
                return Err(too_big());
            }
            args.nlocals = n;
        }
        if V_1_05 <= version {
            args.stacksize = self.intval(version)?;
        }
        if V_1_03 <= version {
            args.flags = self.intval(version)?;
        }
        if V_1_00 <= version {
            args.codestring = Some(self.object_typed(Expect::Bytes, false)?);
            args.constants = self.object_typed(Expect::Tuple, true)?;
            args.names = self.object_typed(Expect::Tuple, true)?;
        }
        if V_1_03 <= version && version < V_3_11 {
            args.varnames = self.object_typed(Expect::Tuple, true)?;
        }
        if V_2_01 <= version && version < V_3_11 {
            args.freevars = self.object_typed(Expect::Tuple, true)?;
            args.cellvars = self.object_typed(Expect::Tuple, true)?;
        }
        if V_3_11 <= version {
            let names = self.object_typed(Expect::Tuple, false)?;
            let kinds = self.object_typed(Expect::Bytes, false)?;
            let (Obj::Tuple(names), Obj::Bytes(kinds)) = (names, kinds) else { unreachable!() };
            let (mut fv, mut cv, mut vn) = (Vec::new(), Vec::new(), Vec::new());
            let mut nlocals = 0;
            for (name, kind) in names.iter().zip(kinds.iter()) {
                if kind & 0x80 != 0 {
                    fv.push(name.clone());
                } else if kind & 0x40 != 0 {
                    cv.push(name.clone());
                } else if kind & 0x20 != 0 {
                    vn.push(name.clone());
                    nlocals += 1;
                } else {
                    return Err(MErr::Err(Error::Type("Read unexpected variable kind".into())));
                }
            }
            args.freevars = Obj::tuple(fv);
            args.cellvars = Obj::tuple(cv);
            args.varnames = Obj::tuple(vn);
            args.nlocals = nlocals;
        }
        if V_1_00 <= version {
            args.filename = self.object_typed(Expect::Str, true)?;
            args.name = self.object_typed(Expect::Str, true)?;
        }
        if V_3_11 <= version {
            args.qualname = self.object_typed(Expect::Str, true)?;
        }
        if V_1_05 <= version {
            args.firstlineno = self.intval(version)?;
        }
        if V_1_05 <= version && version < V_3_10 {
            let lnotab = self.object_typed(Expect::Bytes, false)?;
            if let Obj::Bytes(b) = &lnotab {
                if b.len() % 2 != 0 {
                    return Err(too_big());
                }
            }
            args.linetable = lnotab;
        }
        if V_3_10 <= version {
            args.linetable = self.object_typed(Expect::Bytes, false)?;
        }
        if V_3_11 <= version {
            args.exceptiontable = self.object_typed(Expect::Bytes, false)?;
        }
        if start == 1 && !self.eof() {
            return Err(too_big());
        }
        Ok(())
    }

    fn code_object(&mut self, head: u8, store_reference: bool) -> MResult<Obj> {
        let index = if store_reference {
            self.refs.push(Obj::None);
            Some(self.refs.len() - 1)
        } else {
            None
        };
        let start = self.pos;
        let (nb, ns, nr) = (self.buffers.len(), self.strings.len(), self.refs.len());
        let versions: Vec<Version> = match self.version {
            Some(v) => vec![v],
            None => PV.to_vec(),
        };
        let mut arguments = Arguments::new();
        let mut parsed = false;
        for version in versions {
            if version < self.min_version {
                continue;
            }
            self.buffers.truncate(nb);
            self.strings.truncate(ns);
            self.refs.truncate(nr);
            self.pos = start;
            arguments = Arguments::new();
            match self.code_fields(version, start, &mut arguments) {
                Err(MErr::Err(Error::Critical(m))) => return Err(MErr::Err(Error::Critical(m))),
                Err(_) => continue,
                Ok(()) => {
                    if version < self.min_version {
                        continue;
                    }
                    self.min_version = version;
                    parsed = true;
                    break;
                }
            }
        }
        if !parsed {
            return Err(MErr::Err(Error::Value("RuntimeError: Failed to parse code object.".into())));
        }
        let code_object = match code_type(&arguments) {
            Ok(c) => Some(Rc::new(c)),
            Err(Error::Critical(m)) => return Err(MErr::Err(Error::Critical(m))),
            Err(_) => None,
        };
        if let Some(code) = &code_object {
            let mut new_max = self.min_version;
            let old_max = self.max_version;
            for &v in PY_VERSIONS {
                if v < new_max {
                    continue;
                }
                if v > old_max {
                    break;
                }
                match disassemble(code, op_module(&[v.0, v.1])) {
                    Ok(_) => new_max = v,
                    Err(Error::Critical(m)) => return Err(MErr::Err(Error::Critical(m))),
                    Err(_) => break,
                }
            }
            self.max_version = new_max;
        }
        let rv = if !self.dumpcode {
            match code_object {
                Some(c) => Obj::Code(c),
                None => arguments.to_dict(),
            }
        } else {
            let mut out = code_header(self.max_version)?;
            out.push(head);
            out.extend_from_slice(&self.data[start..self.pos]);
            Obj::Bytes(Rc::new(out))
        };
        if let Some(i) = index {
            self.refs[i] = rv.clone();
        }
        Ok(rv)
    }
}

/// Converts an integer to big endian bytes of minimal length, as `pym` does.
pub fn int_to_blob(v: &BigInt) -> Result<Vec<u8>> {
    if v.sign() == num_bigint::Sign::Minus {
        return Err(Error::Overflow("can't convert negative int to unsigned".into()));
    }
    if v.is_zero() {
        return Ok(Vec::new());
    }
    let _ = v.to_u64();
    Ok(v.to_bytes_be().1)
}
