//! A reader for the subset of the pickle format that `xtrpa` permits.
//!
//! The Python unit first walks the index with `pickletools.genops` and rejects every opcode
//! that is not on its list, then loads it with `pickle.loads(index, encoding='latin1')`. This
//! module does both in one pass: the argument of every opcode is read like `genops` reads it,
//! the opcode is checked against the list, and then it is executed like the unpickler in
//! `_pickle.c` executes it. No opcode on the list can call anything, so nothing is executed.
//!
//! Objects live in a [`Heap`] and are referred to by their index, because the memo of a pickle
//! shares objects: a list that is memoized while it is empty and filled later is one object.

use std::collections::HashMap;

use num_bigint::BigInt;
use num_traits::{FromPrimitive, ToPrimitive, Zero};

use crate::error::{Error, Result};

pub type Id = usize;

/// The digits that Python converts between `int` and `str` without complaint.
const MAX_STR_DIGITS: usize = 4300;

/// The deepest nesting of tuples that is compared or checked for being hashable.
const MAX_DEPTH: usize = 500;

#[derive(Default)]
pub struct Dict {
    pub items: Vec<(Id, Id)>,
    /// Where the items with a string as key are.
    strings: HashMap<String, usize>,
}

pub enum Obj {
    None,
    Bool(bool),
    Int(BigInt),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    ByteArray(Vec<u8>),
    List(Vec<Id>),
    Tuple(Vec<Id>),
    Dict(Dict),
    Set(Vec<Id>),
    FrozenSet(Vec<Id>),
}

#[derive(Default)]
pub struct Heap {
    pub objects: Vec<Obj>,
}

fn value(message: impl Into<String>) -> Error {
    Error::Value(message.into())
}

fn underflow() -> Error {
    value("unpickling stack underflow")
}

impl Heap {
    pub fn add(&mut self, object: Obj) -> Id {
        self.objects.push(object);
        self.objects.len() - 1
    }

    pub fn get(&self, id: Id) -> &Obj {
        &self.objects[id]
    }

    /// The value of an `int` or `bool`.
    pub fn int(&self, id: Id) -> Option<BigInt> {
        match &self.objects[id] {
            Obj::Int(i) => Some(i.clone()),
            Obj::Bool(b) => Some(BigInt::from(*b as u8)),
            _ => None,
        }
    }

    pub fn type_name(&self, id: Id) -> &'static str {
        match &self.objects[id] {
            Obj::None => "NoneType",
            Obj::Bool(_) => "bool",
            Obj::Int(_) => "int",
            Obj::Float(_) => "float",
            Obj::Str(_) => "str",
            Obj::Bytes(_) => "bytes",
            Obj::ByteArray(_) => "bytearray",
            Obj::List(_) => "list",
            Obj::Tuple(_) => "tuple",
            Obj::Dict(_) => "dict",
            Obj::Set(_) => "set",
            Obj::FrozenSet(_) => "frozenset",
        }
    }

    pub fn truthy(&self, id: Id) -> bool {
        match &self.objects[id] {
            Obj::None => false,
            Obj::Bool(b) => *b,
            Obj::Int(i) => !i.is_zero(),
            Obj::Float(f) => *f != 0.0,
            Obj::Str(s) => !s.is_empty(),
            Obj::Bytes(b) | Obj::ByteArray(b) => !b.is_empty(),
            Obj::List(l) | Obj::Tuple(l) | Obj::Set(l) | Obj::FrozenSet(l) => !l.is_empty(),
            Obj::Dict(d) => !d.items.is_empty(),
        }
    }

    fn check_hashable(&self, id: Id, depth: usize) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(Error::NotImplemented("xtrpa: keys nested deeper than 500 levels".into()));
        }
        match &self.objects[id] {
            Obj::ByteArray(_) | Obj::List(_) | Obj::Dict(_) | Obj::Set(_) => {
                Err(Error::Type(format!("unhashable type: '{}'", self.type_name(id))))
            }
            Obj::Tuple(items) => items.iter().try_for_each(|item| self.check_hashable(*item, depth + 1)),
            _ => Ok(()),
        }
    }

    fn number(&self, id: Id) -> Option<Num> {
        match &self.objects[id] {
            Obj::Bool(b) => Some(Num::Int(BigInt::from(*b as u8))),
            Obj::Int(i) => Some(Num::Int(i.clone())),
            Obj::Float(f) => Some(Num::Float(*f)),
            _ => None,
        }
    }

    /// Whether two hashable objects are the same key of a dictionary.
    pub fn same_key(&self, a: Id, b: Id) -> bool {
        if a == b {
            return true;
        }
        if let (Some(x), Some(y)) = (self.number(a), self.number(b)) {
            return match (x, y) {
                (Num::Int(x), Num::Int(y)) => x == y,
                (Num::Float(x), Num::Float(y)) => x == y,
                (Num::Int(i), Num::Float(f)) | (Num::Float(f), Num::Int(i)) => {
                    f.is_finite() && f.fract() == 0.0 && BigInt::from_f64(f).is_some_and(|f| f == i)
                }
            };
        }
        match (&self.objects[a], &self.objects[b]) {
            (Obj::None, Obj::None) => true,
            (Obj::Str(x), Obj::Str(y)) => x == y,
            (Obj::Bytes(x), Obj::Bytes(y)) => x == y,
            (Obj::Tuple(x), Obj::Tuple(y)) => {
                x.len() == y.len() && x.iter().zip(y).all(|(x, y)| self.same_key(*x, *y))
            }
            (Obj::FrozenSet(x), Obj::FrozenSet(y)) => {
                x.len() == y.len() && x.iter().all(|x| y.iter().any(|y| self.same_key(*x, *y)))
            }
            _ => false,
        }
    }

    /// `dict[key]`.
    pub fn dict_get(&self, dict: &Dict, key: Id) -> Option<Id> {
        if let Obj::Str(text) = &self.objects[key] {
            return dict.strings.get(text).map(|k| dict.items[*k].1);
        }
        dict.items
            .iter()
            .find(|(k, _)| !matches!(self.objects[*k], Obj::Str(_)) && self.same_key(*k, key))
            .map(|(_, v)| *v)
    }

    fn dict_set(&mut self, dict: Id, key: Id, item: Id) -> Result<()> {
        self.check_hashable(key, 0)?;
        let text = match &self.objects[key] {
            Obj::Str(text) => Some(text.clone()),
            _ => None,
        };
        let found = match (&self.objects[dict], &text) {
            (Obj::Dict(d), Some(text)) => d.strings.get(text).copied(),
            (Obj::Dict(d), None) => d
                .items
                .iter()
                .position(|(k, _)| !matches!(self.objects[*k], Obj::Str(_)) && self.same_key(*k, key)),
            _ => unreachable!(),
        };
        let Obj::Dict(d) = &mut self.objects[dict] else { unreachable!() };
        match found {
            Some(position) => d.items[position].1 = item,
            None => {
                if let Some(text) = text {
                    d.strings.insert(text, d.items.len());
                }
                d.items.push((key, item));
            }
        }
        Ok(())
    }

    fn set_add(&self, items: &mut Vec<Id>, item: Id) -> Result<()> {
        self.check_hashable(item, 0)?;
        if !items.iter().any(|known| self.same_key(*known, item)) {
            items.push(item);
        }
        Ok(())
    }

    /// What `bytes(iterable)` accepts as one item: an integer below 256.
    pub fn byte(&self, id: Id) -> Result<u8> {
        match self.int(id) {
            Some(i) => i.to_u8().ok_or_else(|| value("bytes must be in range(0, 256)")),
            None => Err(Error::Type(format!(
                "'{}' object cannot be interpreted as an integer",
                self.type_name(id)
            ))),
        }
    }
}

enum Num {
    Int(BigInt),
    Float(f64),
}

/// `int(text, base)` for the bases 0, 10 and 16, for a byte string or an ASCII string.
pub fn py_int(text: &[u8], base: u32) -> Option<BigInt> {
    let space = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C);
    let start = text.iter().position(|b| !space(b))?;
    let end = text.iter().rposition(|b| !space(b))? + 1;
    let mut digits = &text[start..end];
    let negative = match digits.first() {
        Some(b'-') => {
            digits = &digits[1..];
            true
        }
        Some(b'+') => {
            digits = &digits[1..];
            false
        }
        _ => false,
    };
    let mut radix = if base == 0 { 10 } else { base };
    let mut prefixed = false;
    if digits.len() >= 2 && digits[0] == b'0' {
        let prefix = match digits[1] | 0x20 {
            b'x' => Some(16),
            b'o' => Some(8),
            b'b' => Some(2),
            _ => None,
        };
        if let Some(prefix) = prefix {
            if base == 0 || base == prefix {
                radix = prefix;
                prefixed = true;
                digits = &digits[2..];
            }
        }
    }
    // An underscore is allowed between digits, and between the prefix and the first digit.
    let mut plain = Vec::with_capacity(digits.len());
    let mut underscore = !prefixed;
    for (k, b) in digits.iter().enumerate() {
        if *b == b'_' {
            if underscore || k + 1 == digits.len() {
                return None;
            }
            underscore = true;
            continue;
        }
        underscore = false;
        if !(*b as char).is_digit(radix) {
            return None;
        }
        plain.push(*b);
    }
    if plain.is_empty() {
        return None;
    }
    if base == 0 && !prefixed && plain[0] == b'0' && plain.iter().any(|b| *b != b'0') {
        return None;
    }
    if radix == 10 && plain.len() > MAX_STR_DIGITS {
        return None;
    }
    let number = BigInt::parse_bytes(&plain, radix)?;
    Some(if negative { -number } else { number })
}

/// `codecs.escape_decode`.
fn escape_decode(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    let mut k = 0;
    while k < data.len() {
        let b = data[k];
        k += 1;
        if b != b'\\' {
            out.push(b);
            continue;
        }
        let Some(&c) = data.get(k) else {
            return Err(value("Trailing \\ in string"));
        };
        k += 1;
        match c {
            b'\n' => {}
            b'\\' | b'\'' | b'"' => out.push(c),
            b'b' => out.push(8),
            b'f' => out.push(12),
            b't' => out.push(9),
            b'n' => out.push(10),
            b'r' => out.push(13),
            b'v' => out.push(11),
            b'a' => out.push(7),
            b'0'..=b'7' => {
                let mut code = (c - b'0') as u32;
                for _ in 0..2 {
                    match data.get(k) {
                        Some(d @ b'0'..=b'7') => {
                            code = code * 8 + (*d - b'0') as u32;
                            k += 1;
                        }
                        _ => break,
                    }
                }
                out.push(code as u8);
            }
            b'x' => {
                let digit = |at: usize| data.get(at).and_then(|d| (*d as char).to_digit(16));
                match (digit(k), digit(k + 1)) {
                    (Some(high), Some(low)) => {
                        out.push((high * 16 + low) as u8);
                        k += 2;
                    }
                    _ => return Err(value(format!("invalid \\x escape at position {}", k - 2))),
                }
            }
            other => {
                out.push(b'\\');
                out.push(other);
            }
        }
    }
    Ok(out)
}

/// `str(data, 'raw-unicode-escape')`.
fn raw_unicode_escape(data: &[u8]) -> Result<String> {
    let mut out = String::with_capacity(data.len());
    let mut k = 0;
    while k < data.len() {
        let b = data[k];
        k += 1;
        if b != b'\\' {
            out.push(b as char);
            continue;
        }
        // An escape begins after an odd number of backslashes.
        let mut count = 1;
        while k < data.len() && data[k] == b'\\' {
            count += 1;
            k += 1;
        }
        let size = match data.get(k) {
            Some(b'u') if count % 2 == 1 => 4,
            Some(b'U') if count % 2 == 1 => 8,
            _ => {
                out.extend(std::iter::repeat_n('\\', count));
                continue;
            }
        };
        out.extend(std::iter::repeat_n('\\', count - 1));
        k += 1;
        let digits = data.get(k..k + size).ok_or_else(|| value("truncated \\uXXXX escape"))?;
        let text = std::str::from_utf8(digits).map_err(|_| value("truncated \\uXXXX escape"))?;
        if !text.bytes().all(|d| d.is_ascii_hexdigit()) {
            return Err(value("truncated \\uXXXX escape"));
        }
        let code = u32::from_str_radix(text, 16).map_err(|_| value("truncated \\uXXXX escape"))?;
        // A lone surrogate cannot be part of a string here, see bugs/archives2.md.
        out.push(char::from_u32(code).ok_or_else(|| value("\\Uxxxxxxxx out of range"))?);
        k += size;
    }
    Ok(out)
}

fn utf8(data: &[u8]) -> Result<String> {
    // Python decodes with `surrogatepass`; a string with a lone surrogate cannot be the path
    // of an item, and it cannot be represented here.
    String::from_utf8(data.to_vec()).map_err(|_| value("'utf-8' codec can't decode the string"))
}

fn latin1(data: &[u8]) -> String {
    data.iter().map(|b| *b as char).collect()
}

/// The name of an opcode that exists in pickle but is not permitted.
fn forbidden(opcode: u8) -> Option<&'static str> {
    Some(match opcode {
        b'P' => "PERSID",
        b'Q' => "BINPERSID",
        b'R' => "REDUCE",
        b'b' => "BUILD",
        b'c' => "GLOBAL",
        b'e' => "APPENDS",
        b'i' => "INST",
        b'o' => "OBJ",
        0x81 => "NEWOBJ",
        0x82 => "EXT1",
        0x83 => "EXT2",
        0x84 => "EXT4",
        0x92 => "NEWOBJ_EX",
        0x93 => "STACK_GLOBAL",
        0x97 => "NEXT_BUFFER",
        0x98 => "READONLY_BUFFER",
        _ => return None,
    })
}

struct Machine<'a> {
    data: &'a [u8],
    cursor: usize,
    heap: Heap,
    stack: Vec<Id>,
    marks: Vec<usize>,
    memo: HashMap<usize, Id>,
}

impl<'a> Machine<'a> {
    fn take(&mut self, size: usize) -> Result<&'a [u8]> {
        let rest = &self.data[self.cursor..];
        if rest.len() < size {
            return Err(value(format!("expected {} bytes, but only {} remain", size, rest.len())));
        }
        self.cursor += size;
        Ok(&rest[..size])
    }

    fn uint(&mut self, size: usize) -> Result<u64> {
        let bytes = self.take(size)?;
        Ok(bytes.iter().rev().fold(0u64, |n, b| n << 8 | *b as u64))
    }

    /// A length of 8 bytes; one above `sys.maxsize` is rejected.
    fn size8(&mut self) -> Result<usize> {
        let size = self.uint(8)?;
        if size > i64::MAX as u64 {
            return Err(value(format!("size {} is larger than sys.maxsize", size)));
        }
        usize::try_from(size).map_err(|_| value("size is too large"))
    }

    fn line(&mut self) -> Result<&'a [u8]> {
        let rest = &self.data[self.cursor..];
        let Some(end) = rest.iter().position(|b| *b == b'\n') else {
            return Err(value("no newline found when trying to read stringnl"));
        };
        self.cursor += end + 1;
        Ok(&rest[..end])
    }

    fn fence(&self) -> usize {
        self.marks.last().copied().unwrap_or(0)
    }

    fn marker(&mut self) -> Result<usize> {
        self.marks.pop().ok_or_else(|| value("could not find MARK"))
    }

    fn push(&mut self, object: Obj) {
        let id = self.heap.add(object);
        self.stack.push(id);
    }

    fn top(&self) -> Result<Id> {
        if self.stack.len() <= self.fence() {
            return Err(underflow());
        }
        Ok(self.stack[self.stack.len() - 1])
    }

    /// `Pdata_poptuple` and `Pdata_poplist`.
    fn pop_from(&mut self, start: usize) -> Result<Vec<Id>> {
        if start < self.fence() || start > self.stack.len() {
            return Err(underflow());
        }
        Ok(self.stack.split_off(start))
    }

    fn memo_index(&self, text: &[u8]) -> Result<usize> {
        let index = py_int(text, 10).ok_or_else(|| value("invalid literal for int() with base 10"))?;
        match index.to_i64() {
            Some(index) if index >= 0 => Ok(index as usize),
            Some(_) => Err(value("negative PUT argument")),
            None => Err(Error::Overflow("Python int too large to convert to C ssize_t".into())),
        }
    }

    fn put(&mut self, index: usize) -> Result<()> {
        let top = self.top()?;
        // The unpickler keeps the memo in an array that it doubles up to the index and fails
        // with a MemoryError when that array cannot be allocated; whether that happens depends
        // on the machine. The oracle machine allocates even for the index 0xFFFFFFFF, so this
        // port never fails here.
        self.memo.insert(index, top);
        Ok(())
    }

    fn fetch(&mut self, index: usize) -> Result<()> {
        match self.memo.get(&index) {
            Some(id) => {
                self.stack.push(*id);
                Ok(())
            }
            None => Err(Error::Key(format!("Memo value not found at index {}", index))),
        }
    }

    /// `load_int`: the opcode INT.
    fn int(&mut self) -> Result<Obj> {
        let line = self.line()?;
        let invalid = || value("could not convert string to int");
        if line != b"00" && line != b"01" {
            py_int(line, 10).ok_or_else(invalid)?;
        }
        // The unpickler first tries `strtol` with the base 0, where a leading zero means an
        // octal number, and a C long has 32 bits on Windows.
        let space = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C);
        let mut k = line.iter().position(|b| !space(b)).unwrap_or(line.len());
        let mut negative = false;
        if let Some(sign @ (b'+' | b'-')) = line.get(k) {
            negative = *sign == b'-';
            k += 1;
        }
        let radix = if line.get(k) == Some(&b'0') { 8 } else { 10 };
        let mut number: i64 = 0;
        let mut overflow = false;
        let mut count = 0;
        while let Some(digit) = line.get(k).and_then(|b| (*b as char).to_digit(radix)) {
            number = number.saturating_mul(radix as i64).saturating_add(digit as i64);
            overflow |= number > i32::MAX as i64 + negative as i64;
            count += 1;
            k += 1;
        }
        if count > 0 && !overflow && k == line.len() {
            let number = if negative { -number } else { number };
            if line.len() == 2 && (number == 0 || number == 1) {
                return Ok(Obj::Bool(number == 1));
            }
            return Ok(Obj::Int(BigInt::from(number)));
        }
        py_int(line, 0).map(Obj::Int).ok_or_else(invalid)
    }

    /// `load_long`: the opcode LONG.
    fn long(&mut self) -> Result<Obj> {
        let line = self.line()?;
        let line = line.strip_suffix(b"L").unwrap_or(line);
        let invalid = || value("invalid literal for int()");
        let number = py_int(line, 10).ok_or_else(invalid)?;
        py_int(line, 0).ok_or_else(invalid)?;
        Ok(Obj::Int(number))
    }

    fn float(&mut self) -> Result<Obj> {
        let line = self.line()?;
        let text = std::str::from_utf8(line).ok().filter(|t| !t.contains('_'));
        let number = text.and_then(|t| t.parse::<f64>().ok());
        let number = number.ok_or_else(|| value("could not convert string to float"))?;
        // `load_float` uses `PyOS_string_to_double` with an overflow exception: a finite
        // literal that rounds to infinity fails, unlike `float` in `pickletools.genops`.
        if number.is_infinite() && !text.unwrap_or("").to_ascii_lowercase().contains("inf") {
            let shown = String::from_utf8_lossy(line);
            return Err(Error::Overflow(format!("value too large to convert to float: '{shown}
'")));
        }
        Ok(Obj::Float(number))
    }

    fn string(&mut self) -> Result<Obj> {
        let line = self.line()?;
        let quoted = line.len() >= 2 && matches!(line[0], b'"' | b'\'') && line[line.len() - 1] == line[0];
        if !quoted {
            return Err(value("the STRING opcode argument must be quoted"));
        }
        let data = escape_decode(&line[1..line.len() - 1])?;
        // `pickletools.genops` decodes the argument as latin-1, which cannot fail.
        Ok(Obj::Str(latin1(&data)))
    }

    /// `do_append` for one item.
    fn append(&mut self) -> Result<()> {
        if self.stack.len() < 1 + self.fence() + 1 {
            return Err(underflow());
        }
        let item = self.stack.pop().unwrap();
        let target = self.stack[self.stack.len() - 1];
        let byte = self.heap.byte(item);
        match &mut self.heap.objects[target] {
            Obj::List(items) => items.push(item),
            Obj::ByteArray(bytes) => bytes.push(byte?),
            _ => {
                return Err(Error::Value(format!(
                    "'{}' object has no attribute 'append'",
                    self.heap.type_name(target)
                )))
            }
        }
        Ok(())
    }

    /// `do_setitems`.
    fn setitems(&mut self, start: usize) -> Result<()> {
        let length = self.stack.len();
        if start > length || start <= self.fence() {
            return Err(underflow());
        }
        if length == start {
            return Ok(());
        }
        if (length - start) % 2 != 0 {
            return Err(value("odd number of items for SETITEMS"));
        }
        let target = self.stack[start - 1];
        let items = self.stack.split_off(start);
        for pair in items.chunks(2) {
            let (key, item) = (pair[0], pair[1]);
            match &self.heap.objects[target] {
                Obj::Dict(_) => self.heap.dict_set(target, key, item)?,
                Obj::List(_) | Obj::ByteArray(_) => self.assign(target, key, item)?,
                _ => {
                    return Err(Error::Type(format!(
                        "'{}' object does not support item assignment",
                        self.heap.type_name(target)
                    )))
                }
            }
        }
        Ok(())
    }

    /// `sequence[key] = item` for a list or a bytearray.
    fn assign(&mut self, target: Id, key: Id, item: Id) -> Result<()> {
        let index = self.heap.int(key).ok_or_else(|| Error::Type("indices must be integers".into()))?;
        let byte = self.heap.byte(item);
        let length = match &self.heap.objects[target] {
            Obj::List(items) => items.len(),
            Obj::ByteArray(bytes) => bytes.len(),
            _ => unreachable!(),
        };
        let index = if index < BigInt::zero() { index + length } else { index };
        let index = index
            .to_usize()
            .filter(|k| *k < length)
            .ok_or_else(|| Error::Index("assignment index out of range".into()))?;
        match &mut self.heap.objects[target] {
            Obj::List(items) => items[index] = item,
            Obj::ByteArray(bytes) => bytes[index] = byte?,
            _ => unreachable!(),
        }
        Ok(())
    }

    fn additems(&mut self) -> Result<()> {
        let mark = self.marker()?;
        let length = self.stack.len();
        if mark > length || mark <= self.fence() {
            return Err(underflow());
        }
        if length == mark {
            return Ok(());
        }
        let target = self.stack[mark - 1];
        let added = self.stack.split_off(mark);
        let mut items = match &mut self.heap.objects[target] {
            Obj::Set(items) => std::mem::take(items),
            _ => {
                return Err(Error::Value(format!(
                    "'{}' object has no attribute 'add'",
                    self.heap.type_name(target)
                )))
            }
        };
        let outcome = added.iter().try_for_each(|item| self.heap.set_add(&mut items, *item));
        self.heap.objects[target] = Obj::Set(items);
        outcome
    }

    /// Executes one opcode; returns the result of the pickle for STOP.
    fn step(&mut self) -> Result<Option<Id>> {
        let position = self.cursor;
        let Some(&opcode) = self.data.get(position) else {
            return Err(value("pickle exhausted before seeing STOP"));
        };
        self.cursor += 1;
        if let Some(name) = forbidden(opcode) {
            return Err(value(format!("Insecure pickle opcode {} not permitted.", name)));
        }
        match opcode {
            b'(' => self.marks.push(self.stack.len()),
            b'.' => return self.top().map(Some),
            b'0' => {
                // POP removes a mark that is on top of the stack.
                if self.marks.last() == Some(&self.stack.len()) {
                    self.marks.pop();
                } else {
                    self.top()?;
                    self.stack.pop();
                }
            }
            b'1' => {
                let mark = self.marker()?;
                self.stack.truncate(mark);
            }
            b'2' => {
                let top = self.top()?;
                self.stack.push(top);
            }
            b'F' => {
                let object = self.float()?;
                self.push(object);
            }
            b'I' => {
                let object = self.int()?;
                self.push(object);
            }
            b'J' => {
                let number = self.uint(4)? as u32 as i32;
                self.push(Obj::Int(BigInt::from(number)));
            }
            b'K' | b'M' => {
                let number = self.uint(if opcode == b'K' { 1 } else { 2 })?;
                self.push(Obj::Int(BigInt::from(number)));
            }
            b'L' => {
                let object = self.long()?;
                self.push(object);
            }
            b'N' => self.push(Obj::None),
            b'S' => {
                let object = self.string()?;
                self.push(object);
            }
            b'T' | b'U' => {
                let size = if opcode == b'T' {
                    let size = self.uint(4)? as u32 as i32;
                    usize::try_from(size).map_err(|_| value("BINSTRING pickle has negative byte count"))?
                } else {
                    self.uint(1)? as usize
                };
                let text = latin1(self.take(size)?);
                self.push(Obj::Str(text));
            }
            b'V' => {
                let text = raw_unicode_escape(self.line()?)?;
                self.push(Obj::Str(text));
            }
            b'X' | 0x8C | 0x8D => {
                let size = match opcode {
                    b'X' => self.uint(4)? as usize,
                    0x8C => self.uint(1)? as usize,
                    _ => self.size8()?,
                };
                let text = utf8(self.take(size)?)?;
                self.push(Obj::Str(text));
            }
            b'B' | b'C' | 0x8E => {
                let size = match opcode {
                    b'B' => self.uint(4)? as usize,
                    b'C' => self.uint(1)? as usize,
                    _ => self.size8()?,
                };
                let data = self.take(size)?.to_vec();
                self.push(Obj::Bytes(data));
            }
            0x96 => {
                let size = self.size8()?;
                let data = self.take(size)?.to_vec();
                self.push(Obj::ByteArray(data));
            }
            b'G' => {
                let bits = self.take(8)?;
                self.push(Obj::Float(f64::from_be_bytes(bits.try_into().unwrap())));
            }
            0x8A | 0x8B => {
                let size = if opcode == 0x8A {
                    self.uint(1)? as usize
                } else {
                    let size = self.uint(4)? as u32 as i32;
                    usize::try_from(size).map_err(|_| value("LONG pickle has negative byte count"))?
                };
                let number = BigInt::from_signed_bytes_le(self.take(size)?);
                self.push(Obj::Int(number));
            }
            b'a' => self.append()?,
            b'd' => {
                let mark = self.marker()?;
                let items = self.pop_from(mark)?;
                if items.len() % 2 != 0 {
                    return Err(value("odd number of items for DICT"));
                }
                let dict = self.heap.add(Obj::Dict(Dict::default()));
                for pair in items.chunks(2) {
                    self.heap.dict_set(dict, pair[0], pair[1])?;
                }
                self.stack.push(dict);
            }
            b'}' => self.push(Obj::Dict(Dict::default())),
            b']' => self.push(Obj::List(Vec::new())),
            b')' => self.push(Obj::Tuple(Vec::new())),
            0x8F => self.push(Obj::Set(Vec::new())),
            b'g' => {
                let line = self.line()?;
                let index = py_int(line, 10).and_then(|k| k.to_usize());
                self.fetch(index.ok_or_else(|| Error::Key("Memo value not found".into()))?)?;
            }
            b'h' | b'j' => {
                let index = self.uint(if opcode == b'h' { 1 } else { 4 })? as usize;
                self.fetch(index)?;
            }
            b'p' => {
                let line = self.line()?;
                let index = self.memo_index(line)?;
                self.put(index)?;
            }
            b'q' | b'r' => {
                let index = self.uint(if opcode == b'q' { 1 } else { 4 })? as usize;
                self.put(index)?;
            }
            0x94 => self.put(self.memo.len())?,
            b'l' => {
                let mark = self.marker()?;
                let items = self.pop_from(mark)?;
                self.push(Obj::List(items));
            }
            b't' => {
                let mark = self.marker()?;
                let items = self.pop_from(mark)?;
                self.push(Obj::Tuple(items));
            }
            0x85..=0x87 => {
                let count = (opcode - 0x84) as usize;
                if self.stack.len() < count {
                    return Err(underflow());
                }
                let items = self.pop_from(self.stack.len() - count)?;
                self.push(Obj::Tuple(items));
            }
            0x91 => {
                let mark = self.marker()?;
                let added = self.pop_from(mark)?;
                let mut items = Vec::new();
                added.iter().try_for_each(|item| self.heap.set_add(&mut items, *item))?;
                self.push(Obj::FrozenSet(items));
            }
            0x90 => self.additems()?,
            b's' => {
                let start = self.stack.len().checked_sub(2).ok_or_else(underflow)?;
                self.setitems(start)?;
            }
            b'u' => {
                let mark = self.marker()?;
                self.setitems(mark)?;
            }
            0x80 => {
                let protocol = self.uint(1)?;
                if protocol > 5 {
                    return Err(value(format!("unsupported pickle protocol: {}", protocol)));
                }
            }
            0x88 => self.push(Obj::Bool(true)),
            0x89 => self.push(Obj::Bool(false)),
            0x95 => {
                // The frame has to be there, and is then read like everything else.
                let size = self.size8()?;
                self.take(size)?;
                self.cursor -= size;
            }
            other => {
                return Err(value(format!(
                    "at position {}, opcode {} unknown",
                    position,
                    crate::value::bytes_repr(&[other])
                )))
            }
        }
        Ok(None)
    }
}

/// `pickle.loads(data, encoding='latin1')` for a pickle of permitted opcodes only.
pub fn loads(data: &[u8]) -> Result<(Heap, Id)> {
    let mut machine =
        Machine { data, cursor: 0, heap: Heap::default(), stack: Vec::new(), marks: Vec::new(), memo: HashMap::new() };
    loop {
        if let Some(result) = machine.step()? {
            return Ok((machine.heap, result));
        }
    }
}
