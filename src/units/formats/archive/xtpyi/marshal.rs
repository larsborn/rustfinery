//! A minimal reader for Python's marshal format: what `xtpyi` needs to read the table of
//! contents of a PYZ archive.
//!
//! The reference reads the table with `marshal.loads` of CPython 3.13 and, if that fails, with
//! `refinery.lib.py.Marshal`. [`loads`] does the same with two modes of one reader: `strict`
//! follows `Python/marshal.c` of CPython 3.13, the other one the fallback reader of refinery,
//! which differs in the integer encoding of `TYPE_LONG`, unsigned sizes, the order of complex
//! parts, references to objects under construction, and `TYPE_SLICE`.
//!
//! Not supported in either mode, because a table of contents never contains them: code objects,
//! strings with lone surrogates (CPython decodes them with `surrogatepass`), and references to
//! a container from inside itself in CPython. These are reported as errors.

use crate::error::{Error, Result};

/// A Python object read from marshal data.
#[derive(Clone, Debug)]
pub enum Obj {
    None,
    Bool(bool),
    /// An integer; larger values saturate, which keeps all comparisons that matter here.
    Int(i128),
    Float(f64),
    Complex(f64, f64),
    Bytes(Vec<u8>),
    Str(String),
    Tuple(Vec<Obj>),
    List(Vec<Obj>),
    Dict(Vec<(Obj, Obj)>),
    Set(Vec<Obj>),
    FrozenSet(Vec<Obj>),
    Ellipsis,
    StopIteration,
    Slice(Box<[Obj; 3]>),
}

impl Obj {
    /// Whether the object can be a key of a dictionary.
    pub fn hashable(&self) -> bool {
        match self {
            Obj::List(_) | Obj::Dict(_) | Obj::Set(_) => false,
            Obj::Tuple(items) => items.iter().all(Obj::hashable),
            Obj::Slice(parts) => parts.iter().all(Obj::hashable),
            _ => true,
        }
    }

    /// The numeric value of a number, for comparisons across `bool`, `int`, `float`, `complex`.
    fn number(&self) -> Option<(f64, f64, Option<i128>)> {
        match self {
            Obj::Bool(b) => Some((*b as i32 as f64, 0.0, Some(*b as i128))),
            Obj::Int(i) => Some((*i as f64, 0.0, Some(*i))),
            Obj::Float(f) => Some((*f, 0.0, None)),
            Obj::Complex(r, i) => Some((*r, *i, None)),
            _ => None,
        }
    }

    /// Python's `==` for the objects that can be keys of a dictionary.
    pub fn py_eq(&self, other: &Obj) -> bool {
        if let (Some(a), Some(b)) = (self.number(), other.number()) {
            return match (a.2, b.2) {
                (Some(x), Some(y)) => x == y,
                _ => a.0 == b.0 && a.1 == b.1,
            };
        }
        match (self, other) {
            (Obj::None, Obj::None) | (Obj::Ellipsis, Obj::Ellipsis) | (Obj::StopIteration, Obj::StopIteration) => true,
            (Obj::Bytes(a), Obj::Bytes(b)) => a == b,
            (Obj::Str(a), Obj::Str(b)) => a == b,
            (Obj::Tuple(a), Obj::Tuple(b)) => a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.py_eq(y)),
            (Obj::Slice(a), Obj::Slice(b)) => a.iter().zip(b.iter()).all(|(x, y)| x.py_eq(y)),
            (Obj::FrozenSet(a), Obj::FrozenSet(b)) => {
                a.len() == b.len() && a.iter().all(|x| b.iter().any(|y| x.py_eq(y)))
            }
            _ => false,
        }
    }
}

/// Inserts into a dictionary like Python: an equal key keeps its place and gets the new value.
pub fn dict_insert(dict: &mut Vec<(Obj, Obj)>, key: Obj, value: Obj) {
    match dict.iter_mut().find(|(k, _)| k.py_eq(&key)) {
        Some(slot) => slot.1 = value,
        None => dict.push((key, value)),
    }
}

fn set_insert(set: &mut Vec<Obj>, item: Obj) {
    if !set.iter().any(|x| x.py_eq(&item)) {
        set.push(item);
    }
}

const MAX_DEPTH: usize = 2000;
const FLAG_REF: u8 = 0x80;

fn bad(message: &str) -> Error {
    Error::Value(format!("bad marshal data ({})", message))
}

fn eof() -> Error {
    Error::Value("marshal data too short".into())
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    /// Objects that later data can refer to; `None` for a container under construction.
    refs: Vec<Option<Obj>>,
    strict: bool,
    depth: usize,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.data.len() - self.pos < n {
            return Err(eof());
        }
        let out = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }

    fn i32(&mut self) -> Result<i32> {
        let b = self.bytes(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(self.i32()? as u32)
    }

    /// The size of a string or container: signed and checked in CPython, unsigned in the
    /// fallback reader.
    fn size(&mut self, what: &str) -> Result<usize> {
        if self.strict {
            let n = self.i32()?;
            if n < 0 {
                return Err(bad(&format!("{} size out of range", what)));
            }
            Ok(n as usize)
        } else {
            Ok(self.u32()? as usize)
        }
    }

    fn f64(&mut self) -> Result<f64> {
        let b = self.bytes(8)?;
        Ok(f64::from_le_bytes(b.try_into().unwrap()))
    }

    fn text_float(&mut self) -> Result<f64> {
        let n = self.u8()? as usize;
        let text: String = self.bytes(n)?.iter().map(|b| *b as char).collect();
        let text = if self.strict { text.as_str() } else { text.trim() };
        let lower = text.to_ascii_lowercase();
        let digits = lower.trim_start_matches(['+', '-']);
        // Rust accepts `infinity` and `nan` like Python does, but not `in` or `na`.
        let valid = !digits.is_empty()
            && (digits.chars().all(|c| c.is_ascii_digit() || matches!(c, '.' | 'e' | '+' | '-'))
                || matches!(digits, "inf" | "infinity" | "nan"));
        match text.parse::<f64>() {
            Ok(value) if valid => Ok(value),
            _ => Err(Error::Value(format!("could not convert string to float: '{}'", text))),
        }
    }

    fn reserve(&mut self, flag: bool) -> Option<usize> {
        flag.then(|| {
            self.refs.push(None);
            self.refs.len() - 1
        })
    }

    fn fill(&mut self, index: Option<usize>, obj: &Obj) {
        if let Some(index) = index {
            self.refs[index] = Some(obj.clone());
        }
    }

    /// Reads an element of a sequence, where `NULL` is an error.
    fn element(&mut self) -> Result<Obj> {
        self.object()?.ok_or_else(|| Error::Type("NULL object in marshal data".into()))
    }

    fn object(&mut self) -> Result<Option<Obj>> {
        if self.depth >= MAX_DEPTH {
            return Err(Error::Value("recursion limit exceeded".into()));
        }
        self.depth += 1;
        let result = self.load();
        self.depth -= 1;
        result
    }

    fn load(&mut self) -> Result<Option<Obj>> {
        let head = self.u8().map_err(|_| Error::Value("EOF read where object expected".into()))?;
        let flag = head & FLAG_REF != 0;
        let code = head & !FLAG_REF;
        let simple = match code {
            b'0' => return Ok(None),
            b'N' => return Ok(Some(Obj::None)),
            b'F' => return Ok(Some(Obj::Bool(false))),
            b'T' => return Ok(Some(Obj::Bool(true))),
            b'.' => return Ok(Some(Obj::Ellipsis)),
            b'S' => return Ok(Some(Obj::StopIteration)),
            b'i' => Obj::Int(self.i32()? as i128),
            b'I' => {
                let b = self.bytes(8)?;
                Obj::Int(i64::from_le_bytes(b.try_into().unwrap()) as i128)
            }
            b'l' => self.long()?,
            b'f' => Obj::Float(self.text_float()?),
            b'g' => Obj::Float(self.f64()?),
            b'x' => {
                let (a, b) = (self.text_float()?, self.text_float()?);
                if self.strict { Obj::Complex(a, b) } else { Obj::Complex(b, a) }
            }
            b'y' => {
                let (a, b) = (self.f64()?, self.f64()?);
                if self.strict { Obj::Complex(a, b) } else { Obj::Complex(b, a) }
            }
            b's' => {
                let n = self.size("bytes object")?;
                Obj::Bytes(self.bytes(n)?.to_vec())
            }
            b'u' | b't' => {
                let n = self.size("string")?;
                let raw = self.bytes(n)?;
                match std::str::from_utf8(raw) {
                    Ok(text) => Obj::Str(text.to_string()),
                    Err(_) => return Err(Error::Value("'utf-8' codec can't decode bytes".into())),
                }
            }
            b'a' | b'A' => {
                let n = self.size("string")?;
                Obj::Str(self.bytes(n)?.iter().map(|b| *b as char).collect())
            }
            b'z' | b'Z' => {
                let n = self.u8()? as usize;
                Obj::Str(self.bytes(n)?.iter().map(|b| *b as char).collect())
            }
            b')' | b'(' | b'[' | b'<' | b'>' => {
                let n = if code == b')' { self.u8()? as usize } else { self.size("container")? };
                let index = self.reserve(flag);
                let mut items = Vec::new();
                for _ in 0..n {
                    let item = self.element()?;
                    if matches!(code, b'<' | b'>') {
                        if !item.hashable() {
                            return Err(Error::Type("unhashable type".into()));
                        }
                        set_insert(&mut items, item);
                    } else {
                        items.push(item);
                    }
                }
                let obj = match code {
                    b')' | b'(' => Obj::Tuple(items),
                    b'[' => Obj::List(items),
                    b'<' => Obj::Set(items),
                    _ => Obj::FrozenSet(items),
                };
                self.fill(index, &obj);
                return Ok(Some(obj));
            }
            b'{' => {
                let index = self.reserve(flag);
                let mut items = Vec::new();
                loop {
                    let Some(key) = self.object()? else { break };
                    let Some(value) = self.object()? else { break };
                    if !key.hashable() {
                        return Err(Error::Type("unhashable type".into()));
                    }
                    dict_insert(&mut items, key, value);
                }
                let obj = Obj::Dict(items);
                self.fill(index, &obj);
                return Ok(Some(obj));
            }
            b'r' => {
                let n = if self.strict { self.i32()? as i64 } else { self.u32()? as i64 };
                return match usize::try_from(n).ok().and_then(|n| self.refs.get(n)) {
                    Some(Some(obj)) => Ok(Some(obj.clone())),
                    // The fallback reader refers to the placeholder `None` of an object that
                    // is under construction.
                    Some(None) if !self.strict => Ok(Some(Obj::None)),
                    _ => Err(bad("invalid reference")),
                };
            }
            b':' if !self.strict => {
                let index = self.reserve(flag);
                let parts = [self.element()?, self.element()?, self.element()?];
                let obj = Obj::Slice(Box::new(parts));
                self.fill(index, &obj);
                return Ok(Some(obj));
            }
            b'c' | b'C' => return Err(Error::NotImplemented("unmarshalling code objects".into())),
            _ => return Err(bad("unknown type code")),
        };
        if flag {
            self.refs.push(Some(simple.clone()));
        }
        Ok(Some(simple))
    }

    fn long(&mut self) -> Result<Obj> {
        let mut value: i128 = 0;
        let mut saturated = false;
        if self.strict {
            let n = self.i32()?;
            if n == i32::MIN {
                return Err(bad("long size out of range"));
            }
            let size = n.unsigned_abs() as usize;
            let mut digits = Vec::with_capacity(size.min(0x1000));
            for k in 0..size {
                let b = self.bytes(2)?;
                let digit = u16::from_le_bytes([b[0], b[1]]);
                if digit > 0x7FFF {
                    return Err(bad("digit out of range in long"));
                }
                if k == size - 1 && digit == 0 {
                    return Err(bad("unnormalized long data"));
                }
                digits.push(digit);
            }
            for digit in digits.iter().rev() {
                accumulate(&mut value, &mut saturated, *digit);
            }
            if n < 0 {
                value = -value;
            }
        } else {
            let size = self.u32()?;
            for _ in 0..size {
                let b = self.bytes(2)?;
                let digit = u16::from_le_bytes([b[0], b[1]]);
                if digit >> 15 != 0 {
                    return Err(Error::Value("Python LONG digit has MSB set.".into()));
                }
                accumulate(&mut value, &mut saturated, digit);
            }
        }
        Ok(Obj::Int(value))
    }
}

fn accumulate(value: &mut i128, saturated: &mut bool, digit: u16) {
    if *saturated {
        return;
    }
    match value.checked_mul(1 << 15) {
        Some(v) => *value = v | digit as i128,
        None => {
            *value = i128::MAX;
            *saturated = true;
        }
    }
}

fn read(data: &[u8], strict: bool) -> Result<Obj> {
    let mut reader = Reader { data, pos: 0, refs: Vec::new(), strict, depth: 0 };
    match reader.object()? {
        Some(obj) => Ok(obj),
        None => Err(Error::Type(if strict {
            "NULL object in marshal data for object".into()
        } else {
            String::new()
        })),
    }
}

/// `marshal.loads(data)`, or the fallback reader of refinery if that fails. Data after the
/// object is ignored.
pub fn loads(data: &[u8]) -> Result<Obj> {
    match read(data, true) {
        Ok(obj) => Ok(obj),
        Err(error @ Error::NotImplemented(_)) => Err(error),
        Err(_) => read(data, false),
    }
}
