//! `xdis.load.load_module_from_file_object`: reads the header of a pyc file and unmarshals the
//! code object, either with xdis' version independent unmarshaller or, for the bytecode of the
//! running interpreter (CPython 3.13), with the built-in `marshal.loads`.

use std::cell::RefCell;
use std::rc::Rc;

use num_bigint::BigInt;

use crate::error::{Error, Result};

use super::code::{Code, CodeClass};
use super::obj::{build_set, dict_set, Obj};
use super::pyfloat::{c_string_to_double, py_float};
use super::tables::{GRAAL3_MAGICS, JYTHON_MAGICS, MAGICS, PYPY3_MAGICS, PYTHON_MAGIC_INT, RUSTPYTHON_MAGICS};

/// The result of loading a pyc file.
#[derive(Debug)]
pub struct Loaded {
    /// `magic_int2tuple` of the magic in the file.
    pub version: Vec<u32>,
    pub timestamp: Option<u32>,
    pub magic_int: u32,
    /// The unmarshalled object; usually a code object.
    pub code: Obj,
    pub is_pypy: bool,
    pub source_size: Option<u32>,
    pub sip_hash: Option<u64>,
}

/// The class of the Python exception that an error of the port stands for.
fn exception_class(e: &Error) -> String {
    if let Error::Value(m) = e {
        if let Some((name, _)) = m.split_once(": ") {
            if name.ends_with("Error") && name.chars().all(|c| c.is_ascii_alphanumeric()) {
                return name.to_string();
            }
        }
    }
    e.python_name().to_string()
}

/// `str(exception)` for an error of the port.
fn exception_message(e: &Error) -> String {
    let m = e.message();
    if let Error::Value(_) = e {
        if let Some(rest) = m.strip_prefix(&format!("{}: ", exception_class(e))) {
            return rest.to_string();
        }
    }
    m.to_string()
}

fn import_error(msg: impl Into<String>) -> Error {
    Error::Value(format!("ImportError: {}", msg.into()))
}

/// `magicint2version[magic_int]` and `magic_int2tuple(magic_int)`.
pub fn magic_info(magic_int: u32) -> Option<(&'static str, Option<&'static [u32]>)> {
    MAGICS.iter().find(|(m, _, _)| *m == magic_int).map(|(_, v, t)| (*v, *t))
}

/// `magic_int2tuple`; a `KeyError` or `RuntimeError` in Python.
pub fn magic_int2tuple(magic_int: u32) -> Result<Vec<u32>> {
    match magic_info(magic_int) {
        None => Err(Error::Key(magic_int.to_string())),
        Some((v, None)) => Err(Error::Value(format!("RuntimeError: Can't find a valid Python version for version {}", v))),
        Some((_, Some(t))) => Ok(t.to_vec()),
    }
}

fn ver_ge(v: &[u32], other: &[u32]) -> bool {
    v >= other
}

/// `is_pypy(magic_int, filename)`
fn is_pypy(magic_int: u32, filename: &str) -> bool {
    if (magic_int == 3413 || magic_int == 3414) && filename.ends_with("pypy38.pyc") {
        return true;
    }
    magic_int == 62211 + 7 || magic_int == 3180 + 7 || PYPY3_MAGICS.contains(&magic_int)
}

const INTERIM: &[u32] = &[
    3010, 3020, 3030, 3040, 3050, 3060, 3061, 3071, 3361, 3091, 3101, 3103, 3141, 3270, 3280, 3290, 3300, 3320,
    3330, 3371, 62071, 62081, 62091, 62092, 62111,
];

/// A file object over a buffer with the semantics of `MemoryFile.read`: short reads are not
/// errors.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn read(&mut self, size: i64) -> &'a [u8] {
        let start = self.pos.min(self.data.len());
        let end = if size < 0 { self.data.len() } else { (start + size as usize).min(self.data.len()) };
        self.pos = end;
        &self.data[start..end]
    }

    fn exact<const N: usize>(&mut self) -> Result<[u8; N]> {
        let b = self.read(N as i64);
        b.try_into().map_err(|_| Error::Value(format!("struct.error: unpack requires a buffer of {} bytes", N)))
    }

    fn i32(&mut self) -> Result<i32> {
        Ok(i32::from_le_bytes(self.exact::<4>()?))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.exact::<4>()?))
    }

    fn i16(&mut self) -> Result<i16> {
        Ok(i16::from_le_bytes(self.exact::<2>()?))
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.exact::<1>()?[0])
    }

    fn rest(&mut self) -> &'a [u8] {
        self.read(-1)
    }
}

/// `xdis.load.load_module_from_file_object(MemoryFile(data), filename)`
pub fn load_module(data: &[u8], filename: &str) -> Result<Loaded> {
    let mut fp = Reader { data, pos: 0 };
    let magic = fp.read(4);
    if magic.len() < 4 {
        return Err(Error::Value("struct.error: unpack requires a buffer of 4 bytes".into()));
    }
    let mut magic_int = u16::from_le_bytes([magic[0], magic[1]]) as u32;
    let original_magic = magic_int;
    let pypy32_zero = magic[0] == b'0';
    let tuple_version = match magic_info(magic_int) {
        None => {
            return Err(import_error(format!("Unknown magic number {} in {}", magic_int, filename)));
        }
        Some(_) => magic_int2tuple(magic_int)?,
    };
    if [2657, 22138].contains(&magic_int)
        || GRAAL3_MAGICS.contains(&magic_int)
        || RUSTPYTHON_MAGICS.contains(&magic_int)
        || JYTHON_MAGICS.contains(&magic_int)
    {
        return Err(import_error(format!("Magic int {} is not supported.", magic_int)));
    }
    if INTERIM.contains(&magic_int) {
        return Err(import_error("interim Python bytecode is not supported"));
    }
    if magic_int == 62135 {
        return Err(Error::NotImplemented("decryption of Dropbox Python 2.5 bytecode".into()));
    }
    if magic_int == 62215 {
        return Err(import_error("dropbox-hacked Python bytecode"));
    }
    if pypy32_zero {
        magic_int = 3180 + 7;
    }
    let wrap = |e: Error| match e {
        Error::NotImplemented(_) => e,
        e => import_error(format!(
            "Ill-formed bytecode file {}\n<class '{}'>; {}",
            filename,
            exception_class(&e),
            exception_message(&e)
        )),
    };
    let version = magic_int2tuple(magic_int).map_err(wrap)?;
    let mut timestamp = None;
    let mut source_size = None;
    let mut sip_hash = None;
    let ts = fp.read(4);
    let result: Result<Obj> = (|| {
        if magic_int == 3439 || ver_ge(&version, &[3, 7]) {
            let pep_bits = *ts.last().ok_or_else(|| Error::Index("index out of range".into()))?;
            if pep_bits & 1 != 0 || magic_int == 3393 {
                sip_hash = Some(u64::from_le_bytes(fp.exact::<8>()?));
            } else {
                timestamp = Some(fp.u32()?);
                source_size = Some(fp.u32()?);
            }
        } else {
            if magic_int != 2657 {
                let t: [u8; 4] = ts
                    .try_into()
                    .map_err(|_| Error::Value("struct.error: unpack requires a buffer of 4 bytes".into()))?;
                timestamp = Some(u32::from_le_bytes(t));
            }
            if (3200..20121).contains(&magic_int) && ver_ge(&version, &[1, 5])
                || PYPY3_MAGICS.contains(&magic_int)
                || magic_int == 2657
            {
                source_size = Some(fp.u32()?);
            }
        }
        if magic_int == PYTHON_MAGIC_INT {
            let co = native_loads(fp.rest())?;
            if let Obj::Tuple(t) = &co {
                let first = t.first().cloned().ok_or_else(|| Error::Index("tuple index out of range".into()))?;
                if !matches!(first, Obj::Code(_)) {
                    return Err(Error::Value("AssertionError".into()));
                }
                return Ok(first);
            }
            Ok(co)
        } else {
            let mut u = Unmarshaller::new(&mut fp, magic_int)?;
            u.r_object(false)
        }
    })();
    let code = result.map_err(wrap)?;
    let _ = original_magic;
    Ok(Loaded {
        version: tuple_version,
        timestamp,
        magic_int,
        code,
        is_pypy: is_pypy(magic_int, filename),
        source_size,
        sip_hash,
    })
}

/// `xdis.unmarshal._VersionIndependentUnmarshaller`
struct Unmarshaller<'r, 'a> {
    fp: &'r mut Reader<'a>,
    magic_int: u32,
    version_tuple: Vec<u32>,
    intern_strings: Vec<Obj>,
    intern_objects: Vec<Obj>,
    is_pypy: bool,
    depth: usize,
}

/// Python list indexing with negative indices.
fn py_index<T: Clone>(list: &[T], index: i32) -> Result<T> {
    let n = list.len() as i64;
    let mut k = index as i64;
    if k < 0 {
        k += n;
    }
    if k < 0 || k >= n {
        return Err(Error::Index("list index out of range".into()));
    }
    Ok(list[k as usize].clone())
}

/// `compat_str`: bytes become a string if they are valid UTF-8.
fn compat_str(b: &[u8]) -> Obj {
    match std::str::from_utf8(b) {
        Ok(s) => Obj::str(s),
        Err(_) => Obj::bytes(b),
    }
}

/// The recursion limit of the interpreter, approximately: every level of nesting takes two
/// Python frames.
const XDIS_MAX_DEPTH: usize = 480;

impl<'r, 'a> Unmarshaller<'r, 'a> {
    fn new(fp: &'r mut Reader<'a>, magic_int: u32) -> Result<Self> {
        if RUSTPYTHON_MAGICS.contains(&magic_int) {
            return Err(Error::NotImplemented("RustPython bytecode".into()));
        }
        magic_int2tuple(magic_int)?;
        Ok(Unmarshaller {
            fp,
            magic_int,
            version_tuple: Vec::new(),
            intern_strings: Vec::new(),
            intern_objects: Vec::new(),
            is_pypy: PYPY3_MAGICS.contains(&magic_int),
            depth: 0,
        })
    }

    fn r_ref(&mut self, obj: Obj, save: bool) -> Obj {
        if save {
            self.intern_objects.push(obj.clone());
        }
        obj
    }

    fn reserve(&mut self, save: bool) -> Option<usize> {
        if save {
            self.intern_objects.push(Obj::None);
            Some(self.intern_objects.len() - 1)
        } else {
            None
        }
    }

    fn insert(&mut self, obj: Obj, index: Option<usize>) -> Obj {
        if let Some(i) = index {
            self.intern_objects[i] = obj.clone();
        }
        obj
    }

    fn r_object(&mut self, bytes_for_s: bool) -> Result<Obj> {
        self.depth += 1;
        if self.depth > XDIS_MAX_DEPTH {
            return Err(Error::Value("RecursionError: maximum recursion depth exceeded".into()));
        }
        let r = self.r_object_inner(bytes_for_s);
        self.depth -= 1;
        r
    }

    fn r_object_inner(&mut self, bytes_for_s: bool) -> Result<Obj> {
        let b = self.fp.read(1);
        let Some(&byte1) = b.first() else {
            return Err(Error::Type("ord() expected a character, but string of length 0 found".into()));
        };
        let save = byte1 & 0x80 != 0;
        let t = byte1 & 0x7F;
        Ok(match t {
            b'0' | b'N' => Obj::None,
            b'S' => Obj::StopIteration,
            b'.' => Obj::Ellipsis,
            b'F' => Obj::Bool(false),
            b'T' => Obj::Bool(true),
            b'i' => {
                let v = self.fp.i32()?;
                self.r_ref(Obj::int(v as i64), save)
            }
            b'I' => {
                let v = i64::from_le_bytes(self.fp.exact::<8>()?);
                self.r_ref(Obj::int(v), save)
            }
            b'l' => {
                let n = self.fp.i32()?;
                if n == 0 {
                    return Ok(Obj::Long(BigInt::from(0)));
                }
                let mut d = BigInt::from(0);
                for j in 0..n.unsigned_abs() {
                    let md = self.fp.i16()? as i64;
                    d += BigInt::from(md) << (j as usize * 15);
                }
                if n < 0 {
                    d = -d;
                }
                self.r_ref(Obj::Long(d), save)
            }
            b'f' => {
                let size = self.fp.u8()?;
                let s = self.fp.read(size as i64);
                let v = py_float(s).ok_or_else(|| Error::Value("could not convert string to float".into()))?;
                self.r_ref(Obj::Float(v), save)
            }
            b'g' => {
                let v = f64::from_le_bytes(self.fp.exact::<8>()?);
                self.r_ref(Obj::Float(v), save)
            }
            b'x' => {
                let part = |this: &mut Self| -> Result<f64> {
                    let size = if this.magic_int <= 62061 { this.fp.u8()? as i64 } else { this.fp.i32()? as i64 };
                    let s = this.fp.read(size);
                    py_float(s).ok_or_else(|| Error::Value("could not convert string to float".into()))
                };
                let re = part(self)?;
                let im = part(self)?;
                self.r_ref(Obj::Complex(re, im), save)
            }
            b'y' => {
                let re = f64::from_le_bytes(self.fp.exact::<8>()?);
                let im = f64::from_le_bytes(self.fp.exact::<8>()?);
                self.r_ref(Obj::Complex(re, im), save)
            }
            b's' => {
                let size = self.fp.i32()?;
                let s = self.fp.read(size as i64);
                let o = if bytes_for_s { Obj::bytes(s) } else { compat_str(s) };
                self.r_ref(o, save)
            }
            b'A' | b't' => {
                let size = self.fp.i32()?;
                let o = compat_str(self.fp.read(size as i64));
                self.intern_strings.push(o.clone());
                self.r_ref(o, save)
            }
            b'a' => {
                let size = self.fp.i32()?;
                let o = compat_str(self.fp.read(size as i64));
                self.r_ref(o, save)
            }
            b'z' => {
                let size = self.fp.u8()?;
                let o = compat_str(self.fp.read(size as i64));
                self.r_ref(o, save)
            }
            b'Z' => {
                let size = self.fp.u8()?;
                let o = compat_str(self.fp.read(size as i64));
                self.intern_strings.push(o.clone());
                self.r_ref(o, save)
            }
            b'u' => {
                let size = self.fp.i32()?;
                let s = self.fp.read(size as i64);
                let o = if self.version_tuple.as_slice() < &[3, 0][..] {
                    Obj::Unicode2(Rc::new(s.to_vec()))
                } else {
                    match std::str::from_utf8(s) {
                        Ok(text) => Obj::str(text),
                        Err(_) => return Err(Error::Value("UnicodeDecodeError: 'utf-8' codec can't decode".into())),
                    }
                };
                self.r_ref(o, save)
            }
            b')' => {
                let size = self.fp.u8()?;
                let index = self.reserve(save);
                let mut items = Vec::new();
                for _ in 0..size {
                    items.push(self.r_object(bytes_for_s)?);
                }
                self.insert(Obj::tuple(items), index)
            }
            b'(' => {
                let size = self.fp.i32()?;
                // the reference keeps the empty tuple that was stored before the items
                self.r_ref(Obj::tuple(Vec::new()), save);
                let mut items = Vec::new();
                let mut k = size;
                while k > 0 {
                    items.push(self.r_object(bytes_for_s)?);
                    k -= 1;
                }
                Obj::tuple(items)
            }
            b'[' => {
                let size = self.fp.i32()?;
                let list = Rc::new(RefCell::new(Vec::new()));
                self.r_ref(Obj::List(list.clone()), save);
                let mut k = size;
                while k > 0 {
                    let item = self.r_object(bytes_for_s)?;
                    list.borrow_mut().push(item);
                    k -= 1;
                }
                Obj::List(list)
            }
            b'<' | b'>' => {
                let size = self.fp.i32()?;
                let index = self.reserve(save);
                let mut items = Vec::new();
                let mut k = size;
                while k > 0 {
                    items.push(self.r_object(bytes_for_s)?);
                    k -= 1;
                }
                let (set, _) = build_set(items)?;
                // xdis swaps the two type codes: '<' is a set in CPython, but a frozenset here
                let o = if t == b'<' { Obj::FrozenSet(Rc::new(set)) } else { Obj::Set(Rc::new(set)) };
                self.insert(o, index)
            }
            b'{' => {
                let dict = Rc::new(RefCell::new(Vec::new()));
                self.r_ref(Obj::Dict(dict.clone()), save);
                loop {
                    let key = self.r_object(bytes_for_s)?;
                    if matches!(key, Obj::None) {
                        break;
                    }
                    let val = self.r_object(bytes_for_s)?;
                    if matches!(val, Obj::None) {
                        break;
                    }
                    dict_set(&mut dict.borrow_mut(), key, val)?;
                }
                Obj::Dict(dict)
            }
            b'R' => {
                let refnum = self.fp.i32()?;
                py_index(&self.intern_strings, refnum)?
            }
            b'r' => {
                let refnum = self.fp.i32()?;
                py_index(&self.intern_objects, refnum)?
            }
            b'?' => return Err(Error::Key("?".into())),
            b'c' | b'C' => self.t_code(save)?,
            _ => Obj::None,
        })
    }

    fn t_code(&mut self, save: bool) -> Result<Obj> {
        let index = self.reserve(save);
        self.version_tuple = magic_int2tuple(self.magic_int)?;
        let v = self.version_tuple.clone();
        let ge = |x: &[u32]| v.as_slice() >= x;
        let co_argcount = if ge(&[2, 3]) {
            self.fp.i32()? as i64
        } else if ge(&[1, 3]) {
            self.fp.i16()? as i64
        } else {
            0
        };
        let co_posonlyargcount = if ge(&[3, 8]) {
            if [3400, 3401, 3410, 3411].contains(&self.magic_int) {
                Some(0)
            } else {
                Some(self.fp.i32()? as i64)
            }
        } else {
            None
        };
        let kwonly = if ge(&[3, 0]) { self.fp.i32()? as i64 } else { 0 };
        let mut co_nlocals = 0i64;
        let v2 = (v[0], v.get(1).copied().unwrap_or(0));
        if v.as_slice() < &[3, 11][..] || (v2 == (3, 11) && self.is_pypy) {
            if ge(&[2, 3]) {
                co_nlocals = self.fp.i32()? as i64;
            } else if ge(&[1, 3]) {
                co_nlocals = self.fp.i16()? as i64;
            }
        }
        let co_stacksize = if ge(&[2, 3]) {
            self.fp.i32()? as i64
        } else if ge(&[1, 5]) {
            self.fp.i16()? as i64
        } else {
            0
        };
        let co_flags = if ge(&[2, 3]) {
            self.fp.i32()? as i64
        } else if ge(&[1, 3]) {
            self.fp.i16()? as i64
        } else {
            0
        };
        let co_code = self.r_object(true)?;
        let bytes_for_s = v.as_slice() > &[3, 0][..];
        let co_consts = self.r_object(bytes_for_s)?;
        let co_names = self.r_object(bytes_for_s)?;
        let mut co_varnames = Obj::tuple(Vec::new());
        let mut co_freevars = Obj::tuple(Vec::new());
        let mut co_cellvars = Obj::tuple(Vec::new());
        let co_filename;
        let co_name;
        let co_qualname;
        if ge(&[3, 11]) {
            if self.is_pypy {
                let _qualname = self.r_object(bytes_for_s)?;
                let _firstlineno = self.fp.u32()?;
                let _lnotab = self.r_object(bytes_for_s)?;
                // the variables co_filename and co_name are never assigned on this path
                return Err(Error::Value("UnboundLocalError: co_filename".into()));
            }
            let names = self.r_object(bytes_for_s)?;
            let kinds = self.r_object(bytes_for_s)?;
            let names = iterate(&names)?;
            let kinds: Vec<Obj> = match &kinds {
                Obj::Bytes(b) => b.iter().map(|&x| Obj::int(x as i64)).collect(),
                other => iterate(other)?,
            };
            let (mut vn, mut cv, mut fv) = (Vec::new(), Vec::new(), Vec::new());
            for (name, kind) in names.into_iter().zip(kinds) {
                let k = match &kind {
                    Obj::Int(_) | Obj::Bool(_) | Obj::Long(_) => super::obj::small_int(&kind).unwrap_or(0),
                    other => {
                        return Err(Error::Type(format!(
                            "unsupported operand type(s) for &: '{}' and 'int'",
                            other.type_name()
                        )))
                    }
                };
                if k & 0x20 != 0 {
                    vn.push(name.clone());
                    if k & 0x40 != 0 {
                        cv.push(name);
                    }
                } else if k & 0x40 != 0 {
                    cv.push(name);
                } else if k & 0x80 != 0 {
                    fv.push(name);
                }
            }
            co_nlocals = vn.len() as i64;
            co_varnames = Obj::tuple(vn);
            co_cellvars = Obj::tuple(cv);
            co_freevars = Obj::tuple(fv);
            co_filename = self.r_object(bytes_for_s)?;
            co_name = self.r_object(bytes_for_s)?;
            co_qualname = Some(self.r_object(bytes_for_s)?);
        } else {
            co_qualname = None;
            if ge(&[1, 3]) {
                co_varnames = self.r_object(false)?;
            }
            if ge(&[2, 0]) {
                co_freevars = self.r_object(bytes_for_s)?;
                co_cellvars = self.r_object(bytes_for_s)?;
            }
            co_filename = self.r_object(bytes_for_s)?;
            co_name = self.r_object(bytes_for_s)?;
        }
        let mut co_exceptiontable = None;
        let co_firstlineno;
        let co_lnotab;
        if ge(&[1, 5]) {
            co_firstlineno = if ge(&[2, 3]) { self.fp.i32()? as i64 } else { self.fp.i16()? as i64 };
            if ge(&[3, 11]) {
                co_lnotab = self.r_object(bytes_for_s)?;
                co_exceptiontable = Some(self.r_object(bytes_for_s)?);
            } else {
                co_lnotab = self.r_object(bytes_for_s)?;
            }
        } else {
            co_firstlineno = -1;
            co_lnotab = Obj::bytes(b"");
        }
        let class = CodeClass::portable(&v);
        let qualname = co_qualname.unwrap_or_else(|| co_name.clone());
        let code = Code {
            class,
            argcount: co_argcount,
            posonlyargcount: co_posonlyargcount,
            kwonlyargcount: kwonly,
            nlocals: co_nlocals,
            stacksize: co_stacksize,
            flags: co_flags,
            code: co_code,
            consts: co_consts,
            names: co_names,
            varnames: co_varnames,
            freevars: co_freevars,
            cellvars: co_cellvars,
            filename: co_filename,
            name: co_name,
            qualname,
            firstlineno: co_firstlineno,
            linetable: co_lnotab,
            exceptiontable: co_exceptiontable,
        };
        code.check()?;
        let obj = Obj::Code(Rc::new(code));
        Ok(self.insert(obj, index))
    }
}

/// `iter(obj)` as a list, for the objects that `zip` accepts.
fn iterate(o: &Obj) -> Result<Vec<Obj>> {
    match o {
        Obj::Tuple(_) | Obj::List(_) => Ok(o.seq_items().unwrap()),
        Obj::Bytes(b) => Ok(b.iter().map(|&x| Obj::int(x as i64)).collect()),
        Obj::Str(s) => Ok(s.chars().map(|c| Obj::str(&c.to_string())).collect()),
        Obj::Set(s) | Obj::FrozenSet(s) => Ok(s.as_ref().clone()),
        Obj::Dict(d) => Ok(d.borrow().iter().map(|(k, _)| k.clone()).collect()),
        other => Err(Error::Type(format!("'{}' object is not iterable", other.type_name()))),
    }
}

// ------------------------------------------------------------------------------------------------
// The built-in marshal.loads of CPython 3.13

struct Native<'a> {
    data: &'a [u8],
    pos: usize,
    refs: Vec<Option<Obj>>,
    depth: usize,
}

fn too_short() -> Error {
    Error::Value("EOFError: marshal data too short".into())
}

fn bad(msg: &str) -> Error {
    Error::Value(format!("bad marshal data ({})", msg))
}

impl<'a> Native<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.data.len() - self.pos < n {
            return Err(too_short());
        }
        let b = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(b)
    }

    fn r_byte(&mut self) -> Option<u8> {
        let b = self.data.get(self.pos).copied();
        if b.is_some() {
            self.pos += 1;
        }
        b
    }

    fn r_long(&mut self) -> Result<i32> {
        Ok(i32::from_le_bytes(self.bytes(4)?.try_into().unwrap()))
    }

    fn r_short(&mut self) -> Result<i16> {
        Ok(i16::from_le_bytes(self.bytes(2)?.try_into().unwrap()))
    }

    fn r_ref(&mut self, o: Obj, flag: bool) -> Obj {
        if flag {
            self.refs.push(Some(o.clone()));
        }
        o
    }

    fn reserve(&mut self, flag: bool) -> Option<usize> {
        if flag {
            self.refs.push(None);
            Some(self.refs.len() - 1)
        } else {
            None
        }
    }

    fn insert(&mut self, o: Obj, idx: Option<usize>) -> Obj {
        if let Some(i) = idx {
            self.refs[i] = Some(o.clone());
        }
        o
    }

    fn size(&mut self, what: &str) -> Result<usize> {
        let n = self.r_long()?;
        if n < 0 {
            return Err(bad(&format!("{} size out of range", what)));
        }
        Ok(n as usize)
    }

    /// `r_object`; `Ok(None)` is a NULL without an error.
    fn r_object(&mut self) -> Result<Option<Obj>> {
        let Some(code) = self.r_byte() else {
            return Err(Error::Value("EOFError: EOF read where object expected".into()));
        };
        self.depth += 1;
        if self.depth > 2000 {
            self.depth -= 1;
            return Err(Error::Value("recursion limit exceeded".into()));
        }
        let r = self.r_object_inner(code);
        self.depth -= 1;
        r
    }

    fn need(&mut self, what: &str) -> Result<Obj> {
        match self.r_object()? {
            Some(o) => Ok(o),
            None => Err(Error::Type(format!("NULL object in marshal data for {}", what))),
        }
    }

    fn float_str(&mut self) -> Result<f64> {
        let Some(n) = self.r_byte() else {
            return Err(Error::Value("EOFError: EOF read where object expected".into()));
        };
        let s = self.bytes(n as usize)?;
        c_string_to_double(s).ok_or_else(|| Error::Value("could not convert string to float".into()))
    }

    fn r_object_inner(&mut self, code: u8) -> Result<Option<Obj>> {
        let flag = code & 0x80 != 0;
        let t = code & 0x7F;
        let o = match t {
            b'0' => return Ok(None),
            b'N' => Obj::None,
            b'S' => Obj::StopIteration,
            b'.' => Obj::Ellipsis,
            b'F' => Obj::Bool(false),
            b'T' => Obj::Bool(true),
            b'i' => {
                let n = self.r_long()?;
                self.r_ref(Obj::int(n as i64), flag)
            }
            b'I' => {
                let lo = self.r_long()? as u32 as i64;
                let hi = self.r_long()? as i64;
                self.r_ref(Obj::int(lo | (hi << 32)), flag)
            }
            b'l' => {
                let n = self.r_long()?;
                let size = n.unsigned_abs() as usize;
                let mut v = BigInt::from(0);
                for j in 0..size {
                    let md = self.r_short()?;
                    if md < 0 {
                        return Err(bad("digit out of range in long"));
                    }
                    if j + 1 == size && md == 0 {
                        return Err(bad("unnormalized long data"));
                    }
                    v += BigInt::from(md) << (15 * j);
                }
                if n < 0 {
                    v = -v;
                }
                self.r_ref(Obj::Int(v), flag)
            }
            b'f' => {
                let v = self.float_str()?;
                self.r_ref(Obj::Float(v), flag)
            }
            b'g' => {
                let v = f64::from_le_bytes(self.bytes(8)?.try_into().unwrap());
                self.r_ref(Obj::Float(v), flag)
            }
            b'x' => {
                let re = self.float_str()?;
                let im = self.float_str()?;
                self.r_ref(Obj::Complex(re, im), flag)
            }
            b'y' => {
                let re = f64::from_le_bytes(self.bytes(8)?.try_into().unwrap());
                let im = f64::from_le_bytes(self.bytes(8)?.try_into().unwrap());
                self.r_ref(Obj::Complex(re, im), flag)
            }
            b's' => {
                let n = self.size("bytes object")?;
                let b = self.bytes(n)?;
                self.r_ref(Obj::bytes(b), flag)
            }
            b'a' | b'A' | b'z' | b'Z' => {
                let n = if t == b'a' || t == b'A' {
                    self.size("string")?
                } else {
                    match self.r_byte() {
                        Some(n) => n as usize,
                        None => return Err(Error::Value("EOFError: EOF read where object expected".into())),
                    }
                };
                let b = self.bytes(n)?;
                let s: String = b.iter().map(|&c| c as char).collect();
                self.r_ref(Obj::str(&s), flag)
            }
            b'u' | b't' => {
                let n = self.size("string")?;
                let b = self.bytes(n)?;
                let s = std::str::from_utf8(b).map_err(|_| {
                    Error::NotImplemented("strings with surrogates in native marshal data".into())
                });
                let s = match s {
                    Ok(s) => s,
                    Err(e) => {
                        if decode_surrogatepass(b) {
                            return Err(e);
                        }
                        return Err(Error::Value("UnicodeDecodeError: 'utf-8' codec can't decode".into()));
                    }
                };
                self.r_ref(Obj::str(s), flag)
            }
            b')' | b'(' => {
                let n = if t == b')' {
                    match self.r_byte() {
                        Some(n) => n as usize,
                        None => return Err(Error::Value("EOFError: EOF read where object expected".into())),
                    }
                } else {
                    self.size("tuple")?
                };
                let idx = self.reserve(flag);
                let mut items = Vec::with_capacity(n.min(1 << 16));
                for _ in 0..n {
                    items.push(self.need("tuple")?);
                }
                self.insert(Obj::tuple(items), idx)
            }
            b'[' => {
                let n = self.size("list")?;
                let list = Rc::new(RefCell::new(Vec::new()));
                let o = self.r_ref(Obj::List(list.clone()), flag);
                for _ in 0..n {
                    let item = self.need("list")?;
                    list.borrow_mut().push(item);
                }
                o
            }
            b'{' => {
                let dict = Rc::new(RefCell::new(Vec::new()));
                let o = self.r_ref(Obj::Dict(dict.clone()), flag);
                loop {
                    let Some(key) = self.r_object()? else { break };
                    let Some(val) = self.r_object()? else { break };
                    dict_set(&mut dict.borrow_mut(), key, val)?;
                }
                o
            }
            b'<' | b'>' => {
                let n = self.size("set")?;
                if n == 0 && t == b'>' {
                    self.r_ref(Obj::FrozenSet(Rc::new(Vec::new())), flag)
                } else {
                    let idx = self.reserve(flag);
                    let mut items = Vec::new();
                    for _ in 0..n {
                        items.push(self.need("set")?);
                    }
                    let (set, _) = build_set(items)?;
                    let o = if t == b'<' { Obj::Set(Rc::new(set)) } else { Obj::FrozenSet(Rc::new(set)) };
                    self.insert(o, idx)
                }
            }
            b'c' => {
                let idx = self.reserve(flag);
                let argcount = self.r_long()? as i64;
                let posonly = self.r_long()? as i64;
                let kwonly = self.r_long()? as i64;
                let stacksize = self.r_long()? as i64;
                let flags = self.r_long()? as i64;
                let field = |this: &mut Self| -> Result<Option<Obj>> { this.r_object() };
                let code = field(self)?;
                let consts = field(self)?;
                let names = field(self)?;
                let lpn = field(self)?;
                let kinds = field(self)?;
                let filename = field(self)?;
                let name = field(self)?;
                let qualname = field(self)?;
                let firstlineno = self.r_long()? as i64;
                let linetable = field(self)?;
                let exceptiontable = field(self)?;
                let code = native_code(NativeArgs {
                    argcount,
                    posonly,
                    kwonly,
                    stacksize,
                    flags,
                    code,
                    consts,
                    names,
                    localsplusnames: lpn,
                    localspluskinds: kinds,
                    filename,
                    name,
                    qualname,
                    firstlineno,
                    linetable,
                    exceptiontable,
                })?;
                self.insert(Obj::Code(Rc::new(code)), idx)
            }
            b'r' => {
                let n = self.r_long()?;
                if n < 0 || n as usize >= self.refs.len() {
                    return Err(bad("invalid reference"));
                }
                match &self.refs[n as usize] {
                    Some(o) => o.clone(),
                    None => return Err(bad("invalid reference")),
                }
            }
            _ => return Err(bad("unknown type code")),
        };
        Ok(Some(o))
    }
}

/// Whether bytes are valid UTF-8 when encoded surrogates are allowed.
fn decode_surrogatepass(b: &[u8]) -> bool {
    let mut k = 0;
    let mut fixed = Vec::with_capacity(b.len());
    while k < b.len() {
        if b[k] == 0xED && k + 2 < b.len() && (0xA0..=0xBF).contains(&b[k + 1]) && (0x80..=0xBF).contains(&b[k + 2]) {
            fixed.extend_from_slice("\u{FFFD}".as_bytes());
            k += 3;
        } else {
            fixed.push(b[k]);
            k += 1;
        }
    }
    std::str::from_utf8(&fixed).is_ok()
}

/// The fields of a code object as `marshal` reads them in CPython 3.11 and later.
pub struct NativeArgs {
    pub argcount: i64,
    pub posonly: i64,
    pub kwonly: i64,
    pub stacksize: i64,
    pub flags: i64,
    pub code: Option<Obj>,
    pub consts: Option<Obj>,
    pub names: Option<Obj>,
    pub localsplusnames: Option<Obj>,
    pub localspluskinds: Option<Obj>,
    pub filename: Option<Obj>,
    pub name: Option<Obj>,
    pub qualname: Option<Obj>,
    pub firstlineno: i64,
    pub linetable: Option<Obj>,
    pub exceptiontable: Option<Obj>,
}

fn bad_call() -> Error {
    Error::Value("SystemError: bad argument to internal function".into())
}

/// `_PyCode_Validate` and `_PyCode_New` of CPython 3.13 for the code objects that `marshal`
/// reads.
fn native_code(a: NativeArgs) -> Result<Code> {
    let is = |o: &Option<Obj>, f: fn(&Obj) -> bool| o.as_ref().map(f).unwrap_or(false);
    if !is(&a.filename, |o| matches!(o, Obj::Str(_)))
        || !is(&a.name, |o| matches!(o, Obj::Str(_)))
        || !is(&a.qualname, |o| matches!(o, Obj::Str(_)))
        || !is(&a.code, |o| matches!(o, Obj::Bytes(_)))
        || !is(&a.consts, |o| matches!(o, Obj::Tuple(_)))
        || !is(&a.names, |o| matches!(o, Obj::Tuple(_)))
        || !is(&a.localsplusnames, |o| matches!(o, Obj::Tuple(_)))
        || !is(&a.localspluskinds, |o| matches!(o, Obj::Bytes(_)))
        || !is(&a.linetable, |o| matches!(o, Obj::Bytes(_)))
        || !is(&a.exceptiontable, |o| matches!(o, Obj::Bytes(_)))
    {
        return Err(bad_call());
    }
    let Some(Obj::Tuple(lpn)) = &a.localsplusnames else { unreachable!() };
    let Some(Obj::Bytes(kinds)) = &a.localspluskinds else { unreachable!() };
    let Some(Obj::Bytes(code)) = &a.code else { unreachable!() };
    if lpn.len() != kinds.len() {
        return Err(bad_call());
    }
    if a.argcount < a.posonly || a.posonly < 0 || a.kwonly < 0 || a.stacksize < 0 || a.flags < 0 {
        return Err(bad_call());
    }
    if code.len() % 2 != 0 {
        return Err(Error::Value("code: co_code is malformed".into()));
    }
    let nlocals = kinds.iter().filter(|&&k| k & 0x20 != 0).count() as i64;
    let plain = nlocals
        - a.argcount
        - a.kwonly
        - ((a.flags & 0x4 != 0) as i64)
        - ((a.flags & 0x8 != 0) as i64);
    if plain < 0 {
        return Err(Error::Value("code: co_varnames is too small".into()));
    }
    let Some(Obj::Tuple(names)) = &a.names else { unreachable!() };
    for n in names.iter().chain(lpn.iter()) {
        if !matches!(n, Obj::Str(_)) {
            return Err(Error::Value("SystemError: non-string found in code slot".into()));
        }
    }
    let co_code = deopt_313(code)?;
    let pick = |bit: u8| -> Obj {
        Obj::tuple(lpn.iter().zip(kinds.iter()).filter(|(_, &k)| k & bit != 0).map(|(n, _)| n.clone()).collect())
    };
    Ok(Code {
        class: CodeClass::Native,
        argcount: a.argcount,
        posonlyargcount: Some(a.posonly),
        kwonlyargcount: a.kwonly,
        nlocals,
        stacksize: a.stacksize,
        flags: a.flags,
        code: Obj::bytes(&co_code),
        consts: a.consts.unwrap(),
        names: a.names.clone().unwrap(),
        varnames: pick(0x20),
        freevars: pick(0x80),
        cellvars: pick(0x40),
        filename: a.filename.unwrap(),
        name: a.name.unwrap(),
        qualname: a.qualname.unwrap(),
        firstlineno: a.firstlineno,
        linetable: a.linetable.unwrap(),
        exceptiontable: a.exceptiontable,
    })
}

/// What the `co_code` getter of CPython 3.13 returns for the instructions of a code object:
/// specialized and instrumented instructions are replaced by their base instruction and inline
/// caches are zeroed.
pub fn deopt_313(code: &[u8]) -> Result<Vec<u8>> {
    let mut out = code.to_vec();
    let n = out.len() / 2;
    let mut i = 0;
    while i < n {
        let op = out[2 * i];
        let Some((base, caches)) = super::tables::DEOPT_313[op as usize] else {
            return Err(Error::Critical(format!("opcode {} crashes the Python 3.13 interpreter", op)));
        };
        out[2 * i] = base;
        for j in 1..=caches as usize {
            if i + j < n {
                out[2 * (i + j)] = 0;
                out[2 * (i + j) + 1] = 0;
            }
        }
        i += 1 + caches as usize;
    }
    Ok(out)
}

/// The built-in `marshal.loads` of CPython 3.13.
pub fn native_loads(data: &[u8]) -> Result<Obj> {
    let mut n = Native { data, pos: 0, refs: Vec::new(), depth: 0 };
    match n.r_object()? {
        Some(o) => Ok(o),
        None => Err(Error::Type("NULL object in marshal data for object".into())),
    }
}

impl Loaded {
    pub fn code(&self) -> Option<&Rc<Code>> {
        match &self.code {
            Obj::Code(c) => Some(c),
            _ => None,
        }
    }
}
