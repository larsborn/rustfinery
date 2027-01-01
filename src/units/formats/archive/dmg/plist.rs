//! Property lists: what `plistlib.loads` of Python reads, in the XML and in the binary format.
//!
//! The objects of a list live in an arena and refer to each other by index, because a binary
//! property list can contain an array or a dictionary that contains itself.

use num_bigint::BigInt;
use num_traits::{FromPrimitive, Zero};

use crate::error::{Error, Result};
use crate::pyre::{Flags, Regex};
use crate::xml::{self, Element};

/// The deepest nesting of containers that is read. The reference implementation reads a binary
/// list recursively and fails at the recursion limit of Python, which is 1000 frames.
const DEPTH_LIMIT: usize = 900;

#[derive(Clone, Debug)]
pub enum Object {
    None,
    Bool(bool),
    Int(BigInt),
    Real(f64),
    /// A date, as the text that Python shows for it.
    Date(String),
    Data(Vec<u8>),
    Str(String),
    Uid(BigInt),
    Array(Vec<usize>),
    /// The keys and values in the order in which the keys were first set.
    Dict(Vec<(usize, usize)>),
}

/// A parsed property list.
#[derive(Debug, Default)]
pub struct Plist {
    pub objects: Vec<Object>,
    /// The index of the root object; `None` when the document has no object, which Python
    /// reads as `None`.
    pub root: Option<usize>,
}

fn invalid() -> Error {
    Error::Value("Invalid file".into())
}

impl Plist {
    fn add(&mut self, object: Object) -> usize {
        self.objects.push(object);
        self.objects.len() - 1
    }

    pub fn get(&self, index: usize) -> &Object {
        &self.objects[index]
    }

    /// `dict.get(key)` for a string key.
    pub fn lookup(&self, dict: usize, key: &str) -> Option<usize> {
        let Object::Dict(items) = &self.objects[dict] else { return None };
        items.iter().find(|(k, _)| matches!(&self.objects[*k], Object::Str(s) if s == key)).map(|(_, v)| *v)
    }

    /// `bool(object)`.
    pub fn truthy(&self, index: usize) -> bool {
        match &self.objects[index] {
            Object::None => false,
            Object::Bool(b) => *b,
            Object::Int(i) => !i.is_zero(),
            Object::Real(f) => *f != 0.0,
            Object::Date(_) | Object::Uid(_) => true,
            Object::Data(d) => !d.is_empty(),
            Object::Str(s) => !s.is_empty(),
            Object::Array(a) => !a.is_empty(),
            Object::Dict(d) => !d.is_empty(),
        }
    }

    /// `str(object)`, or `repr(object)`.
    pub fn text(&self, index: usize, repr: bool) -> String {
        self.text_within(index, repr, &mut Vec::new())
    }

    fn text_within(&self, index: usize, repr: bool, parents: &mut Vec<usize>) -> String {
        match &self.objects[index] {
            Object::None => "None".into(),
            Object::Bool(true) => "True".into(),
            Object::Bool(false) => "False".into(),
            Object::Int(i) => i.to_string(),
            Object::Real(f) => crate::value::float_repr(*f),
            Object::Date(d) if repr => format!("datetime.datetime({})", d),
            Object::Date(d) => d.clone(),
            Object::Data(d) => crate::value::bytes_repr(d),
            Object::Str(s) if repr => crate::value::str_repr(s),
            Object::Str(s) => s.clone(),
            Object::Uid(i) => format!("UID({})", i),
            Object::Array(items) => {
                if parents.contains(&index) {
                    return "[...]".into();
                }
                parents.push(index);
                let parts: Vec<String> = items.iter().map(|k| self.text_within(*k, true, parents)).collect();
                parents.pop();
                format!("[{}]", parts.join(", "))
            }
            Object::Dict(items) => {
                if parents.contains(&index) {
                    return "{...}".into();
                }
                parents.push(index);
                let parts: Vec<String> = items
                    .iter()
                    .map(|(k, v)| format!("{}: {}", self.text_within(*k, true, parents), self.text_within(*v, true, parents)))
                    .collect();
                parents.pop();
                format!("{{{}}}", parts.join(", "))
            }
        }
    }

    /// Whether two objects that can be keys of a dictionary are equal in Python.
    fn same_key(&self, a: usize, b: usize) -> bool {
        if a == b {
            return true;
        }
        fn number(object: &Object) -> Option<(Option<BigInt>, f64)> {
            match object {
                Object::Bool(b) => Some((Some(BigInt::from(*b as u8)), 0.0)),
                Object::Int(i) => Some((Some(i.clone()), 0.0)),
                Object::Real(f) => match BigInt::from_f64(*f) {
                    Some(i) if f.fract() == 0.0 => Some((Some(i), 0.0)),
                    _ => Some((None, *f)),
                },
                _ => None,
            }
        }
        match (&self.objects[a], &self.objects[b]) {
            (Object::None, Object::None) => true,
            (Object::Date(x), Object::Date(y)) => x == y,
            (Object::Data(x), Object::Data(y)) => x == y,
            (Object::Str(x), Object::Str(y)) => x == y,
            (Object::Uid(x), Object::Uid(y)) => x == y,
            (x, y) => match (number(x), number(y)) {
                (Some((Some(x), _)), Some((Some(y), _))) => x == y,
                (Some((None, x)), Some((None, y))) => x == y,
                _ => false,
            },
        }
    }

    /// `d[key] = value`.
    fn dict_set(&mut self, dict: usize, key: usize, value: usize) {
        let Object::Dict(items) = &self.objects[dict] else { return };
        let position = items.iter().position(|(k, _)| self.same_key(*k, key));
        let Object::Dict(items) = &mut self.objects[dict] else { return };
        match position {
            Some(position) => items[position].1 = value,
            None => items.push((key, value)),
        }
    }
}

/// `plistlib.loads(data)`: the format is found from the first bytes.
pub fn loads(data: &[u8]) -> Result<Plist> {
    let header = &data[..data.len().min(32)];
    if is_fmt_xml(header) {
        return load_xml(data);
    }
    if header.starts_with(b"bplist00") {
        return Binary { data, offsets: Vec::new(), slots: Vec::new(), ref_size: 0, plist: Plist::default() }.parse();
    }
    Err(invalid())
}

fn is_fmt_xml(header: &[u8]) -> bool {
    let prefixes: [&[u8]; 2] = [b"<?xml", b"<plist"];
    if prefixes.iter().any(|p| header.starts_with(p)) {
        return true;
    }
    let widen = |prefix: &[u8], big: bool| -> Vec<u8> {
        prefix.iter().flat_map(|c| if big { [0, *c] } else { [*c, 0] }).collect()
    };
    for prefix in prefixes {
        let candidates = [
            [&[0xEF, 0xBB, 0xBF][..], prefix].concat(),
            [&[0xFE, 0xFF][..], &widen(prefix, true)].concat(),
            [&[0xFF, 0xFE][..], &widen(prefix, false)].concat(),
        ];
        if candidates.iter().any(|c| header.starts_with(c)) {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------------------------
// XML
// ---------------------------------------------------------------------------------------------

/// `binascii.a2b_base64` in its lenient mode.
fn a2b_base64(text: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut quad_pos = 0u32;
    let mut leftchar = 0u8;
    let mut pads = 0u32;
    let mut count = 0usize;
    for ch in text {
        if *ch == b'=' {
            if quad_pos >= 2 {
                pads += 1;
                if quad_pos + pads >= 4 {
                    return Ok(out);
                }
            }
            continue;
        }
        let value = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        pads = 0;
        count += 1;
        match quad_pos {
            0 => {
                quad_pos = 1;
                leftchar = value;
            }
            1 => {
                quad_pos = 2;
                out.push((leftchar << 2) | (value >> 4));
                leftchar = value & 0x0F;
            }
            2 => {
                quad_pos = 3;
                out.push((leftchar << 4) | (value >> 2));
                leftchar = value & 0x03;
            }
            _ => {
                quad_pos = 0;
                out.push((leftchar << 6) | value);
                leftchar = 0;
            }
        }
    }
    match quad_pos {
        0 => Ok(out),
        1 => Err(Error::Value(format!(
            "Invalid base64-encoded string: number of data characters ({}) cannot be 1 more than a multiple of 4",
            count
        ))),
        _ => Err(Error::Value("Incorrect padding".into())),
    }
}

/// `int(text)` and `int(text, 16)` as the XML parser of `plistlib` uses them.
fn integer(raw: &str) -> Result<BigInt> {
    if raw.starts_with("0x") || raw.starts_with("0X") {
        return crate::pyexpr::parse_int(raw, 16);
    }
    // Python refuses to convert more than 4300 decimal digits.
    if raw.chars().filter(char::is_ascii_digit).count() > 4300 {
        return Err(Error::Value("Exceeds the limit (4300 digits) for integer string conversion".into()));
    }
    crate::pyexpr::parse_int(raw, 10)
}

/// `_date_from_string`: the text that Python shows for the date.
fn date(raw: &str) -> Result<String> {
    let pattern: &[u8] = br"(\d\d\d\d)(?:-(\d\d)(?:-(\d\d)(?:T(\d\d)(?::(\d\d)(?::(\d\d))?)?)?)?)?Z";
    let regex = Regex::new(pattern, Flags::NONE)?;
    let subject = raw.as_bytes();
    let found = regex
        .match_at(subject, 0, usize::MAX)
        .ok_or_else(|| Error::Value("'NoneType' object has no attribute 'groupdict'".into()))?;
    let mut parts = [0u32; 6];
    let mut count = 0;
    for (k, part) in parts.iter_mut().enumerate() {
        let Some(group) = found.group(k + 1) else { break };
        *part = std::str::from_utf8(group).ok().and_then(|t| t.parse().ok()).unwrap_or(0);
        count += 1;
    }
    if count < 3 {
        return Err(Error::Type("function missing required argument".into()));
    }
    let date = crate::extract::date::DateTime::new(parts[0] as i64, parts[1], parts[2], parts[3], parts[4], parts[5])
        .ok_or_else(|| Error::Value("the date is out of range".into()))?;
    Ok(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        date.year, date.month, date.day, date.hour, date.minute, date.second
    ))
}

/// The state of `_PlistParser`.
#[derive(Default)]
struct XmlParser {
    plist: Plist,
    stack: Vec<usize>,
    current_key: Option<String>,
    data: String,
}

impl XmlParser {
    fn unexpected(what: &str) -> Error {
        Error::Value(format!("unexpected {}", what))
    }

    fn add_object(&mut self, object: Object) -> Result<usize> {
        let top = self.stack.last().copied();
        if let Some(key) = self.current_key.take() {
            let dict = top.filter(|k| matches!(self.plist.get(*k), Object::Dict(_)));
            let Some(dict) = dict else { return Err(Self::unexpected("element")) };
            let key = self.plist.add(Object::Str(key));
            let index = self.plist.add(object);
            self.plist.dict_set(dict, key, index);
            return Ok(index);
        }
        let Some(top) = top else {
            let index = self.plist.add(object);
            self.plist.root = Some(index);
            return Ok(index);
        };
        if !matches!(self.plist.get(top), Object::Array(_)) {
            return Err(Self::unexpected("element"));
        }
        let index = self.plist.add(object);
        if let Object::Array(items) = &mut self.plist.objects[top] {
            items.push(index);
        }
        Ok(index)
    }

    fn begin(&mut self, tag: &str) -> Result<()> {
        self.data.clear();
        match tag {
            "dict" => {
                let index = self.add_object(Object::Dict(Vec::new()))?;
                self.stack.push(index);
            }
            "array" => {
                let index = self.add_object(Object::Array(Vec::new()))?;
                self.stack.push(index);
            }
            _ => {}
        }
        Ok(())
    }

    fn end(&mut self, tag: &str) -> Result<()> {
        match tag {
            "dict" => {
                if self.current_key.as_deref().is_some_and(|k| !k.is_empty()) {
                    return Err(Error::Value("missing value for key".into()));
                }
                self.stack.pop().ok_or_else(|| Error::Index("pop from empty list".into()))?;
            }
            "key" => {
                let top = self.stack.last().ok_or_else(|| Error::Index("list index out of range".into()))?;
                let pending = self.current_key.as_deref().is_some_and(|k| !k.is_empty());
                if pending || !matches!(self.plist.get(*top), Object::Dict(_)) {
                    return Err(Self::unexpected("key"));
                }
                self.current_key = Some(std::mem::take(&mut self.data));
            }
            "array" => {
                self.stack.pop().ok_or_else(|| Error::Index("pop from empty list".into()))?;
            }
            "true" => {
                self.add_object(Object::Bool(true))?;
            }
            "false" => {
                self.add_object(Object::Bool(false))?;
            }
            "integer" => {
                let raw = std::mem::take(&mut self.data);
                self.add_object(Object::Int(integer(&raw)?))?;
            }
            "real" => {
                let raw = std::mem::take(&mut self.data);
                self.add_object(Object::Real(crate::args::parse_float(&raw)?))?;
            }
            "string" => {
                let raw = std::mem::take(&mut self.data);
                self.add_object(Object::Str(raw))?;
            }
            "data" => {
                let raw = std::mem::take(&mut self.data);
                self.add_object(Object::Data(a2b_base64(raw.as_bytes())?))?;
            }
            "date" => {
                let raw = std::mem::take(&mut self.data);
                self.add_object(Object::Date(date(&raw)?))?;
            }
            _ => {}
        }
        Ok(())
    }
}

fn load_xml(data: &[u8]) -> Result<Plist> {
    let root = xml::strict_parse(data)?;
    let mut parser = XmlParser::default();
    // The events of the document in their order, without recursion: an element begins, its text
    // follows, then its children, each followed by its tail, and then the element ends.
    let mut path: Vec<(&Element, usize)> = Vec::new();
    parser.begin(&root.tag)?;
    if let Some(text) = &root.text {
        parser.data.push_str(&xml::resolve_entities(text));
    }
    path.push((&root, 0));
    while let Some((element, next)) = path.last_mut() {
        let element: &Element = element;
        match element.children.get(*next) {
            Some(child) => {
                *next += 1;
                parser.begin(&child.tag)?;
                if let Some(text) = &child.text {
                    parser.data.push_str(&xml::resolve_entities(text));
                }
                path.push((child, 0));
            }
            None => {
                parser.end(&element.tag)?;
                path.pop();
                if let Some(tail) = &element.tail {
                    if !path.is_empty() {
                        parser.data.push_str(&xml::resolve_entities(tail));
                    }
                }
            }
        }
    }
    Ok(parser.plist)
}

// ---------------------------------------------------------------------------------------------
// binary
// ---------------------------------------------------------------------------------------------

struct Binary<'a> {
    data: &'a [u8],
    offsets: Vec<u64>,
    /// The object that was read for each reference.
    slots: Vec<Option<usize>>,
    ref_size: usize,
    plist: Plist,
}

impl<'a> Binary<'a> {
    /// `fp.seek(offset)` followed by `fp.read(size)`.
    fn read(&self, offset: u64, size: u64) -> &'a [u8] {
        let length = self.data.len() as u64;
        let start = offset.min(length);
        let end = start.saturating_add(size).min(length);
        &self.data[start as usize..end as usize]
    }

    /// `_read_ints` at the given offset; returns the integers and the offset behind them.
    fn read_ints(&self, offset: u64, n: u64, size: usize) -> Result<(Vec<u64>, u64)> {
        let total = (size as u64).checked_mul(n).ok_or_else(invalid)?;
        let data = self.read(offset, total);
        if size == 0 || data.len() as u64 != total {
            return Err(invalid());
        }
        let mut values = Vec::with_capacity(n as usize);
        for item in data.chunks_exact(size) {
            // An integer that does not fit can never be a valid reference or offset.
            let value = item.iter().fold(0u64, |a, b| if a >> 56 != 0 { u64::MAX } else { a << 8 | *b as u64 });
            values.push(value);
        }
        Ok((values, offset + total))
    }

    /// `_get_size`: returns the size and the offset behind it.
    fn get_size(&self, token_l: u8, offset: u64) -> Result<(u64, u64)> {
        if token_l != 0xF {
            return Ok((token_l as u64, offset));
        }
        let marker = self.read(offset, 1).first().ok_or_else(invalid)?;
        let size = 1u64 << (marker & 3);
        let data = self.read(offset + 1, size);
        if data.len() as u64 != size {
            return Err(invalid());
        }
        Ok((data.iter().fold(0u64, |a, b| a << 8 | *b as u64), offset + 1 + size))
    }

    fn parse(mut self) -> Result<Plist> {
        if self.data.len() < 32 {
            return Err(invalid());
        }
        let trailer = &self.data[self.data.len() - 32..];
        let offset_size = trailer[6] as usize;
        self.ref_size = trailer[7] as usize;
        let field = |k: usize| u64::from_be_bytes(trailer[k..k + 8].try_into().unwrap());
        let (num_objects, top_object, offset_table_offset) = (field(8), field(16), field(24));
        // Python seeks to an offset of up to 63 bits; a larger one is an error.
        if offset_table_offset >> 63 != 0 {
            return Err(invalid());
        }
        self.offsets = self.read_ints(offset_table_offset, num_objects, offset_size)?.0;
        self.slots = vec![None; self.offsets.len()];
        let root = self.read_object(top_object, 0)?;
        self.plist.root = Some(root);
        Ok(self.plist)
    }

    fn read_object(&mut self, reference: u64, depth: usize) -> Result<usize> {
        let reference = usize::try_from(reference).ok().filter(|r| *r < self.slots.len()).ok_or_else(invalid)?;
        if let Some(index) = self.slots[reference] {
            return Ok(index);
        }
        if depth > DEPTH_LIMIT {
            return Err(Error::Value("maximum recursion depth exceeded".into()));
        }
        let offset = self.offsets[reference];
        if offset >> 63 != 0 {
            return Err(invalid());
        }
        let token = *self.read(offset, 1).first().ok_or_else(invalid)?;
        let offset = offset + 1;
        let (token_h, token_l) = (token & 0xF0, token & 0x0F);
        let exact = |data: &'a [u8], size: u64| if data.len() as u64 == size { Ok(data) } else { Err(invalid()) };
        let object = match (token, token_h) {
            (0x00, _) => Object::None,
            (0x08, _) => Object::Bool(false),
            (0x09, _) => Object::Bool(true),
            (0x0F, _) => Object::Data(Vec::new()),
            (_, 0x10) => {
                let data = self.read(offset, 1 << token_l);
                let value = BigInt::from_bytes_be(num_bigint::Sign::Plus, data);
                let signed = token_l >= 3 && data.first().is_some_and(|b| b & 0x80 != 0);
                Object::Int(if signed { value - (BigInt::from(1) << (8 * data.len())) } else { value })
            }
            (0x22, _) => {
                let data = exact(self.read(offset, 4), 4)?;
                Object::Real(f32::from_be_bytes(data.try_into().unwrap()) as f64)
            }
            (0x23, _) => {
                let data = exact(self.read(offset, 8), 8)?;
                Object::Real(f64::from_be_bytes(data.try_into().unwrap()))
            }
            (0x33, _) => {
                let data = exact(self.read(offset, 8), 8)?;
                Object::Date(binary_date(f64::from_be_bytes(data.try_into().unwrap()))?)
            }
            (_, 0x40) => {
                let (size, offset) = self.get_size(token_l, offset)?;
                Object::Data(exact(self.read(offset, size), size)?.to_vec())
            }
            (_, 0x50) => {
                let (size, offset) = self.get_size(token_l, offset)?;
                let data = exact(self.read(offset, size), size)?;
                if !data.is_ascii() {
                    return Err(invalid());
                }
                Object::Str(String::from_utf8_lossy(data).into_owned())
            }
            (_, 0x60) => {
                let (size, offset) = self.get_size(token_l, offset)?;
                let size = size.checked_mul(2).ok_or_else(invalid)?;
                let data = exact(self.read(offset, size), size)?;
                let units = data.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]));
                Object::Str(char::decode_utf16(units).collect::<std::result::Result<String, _>>().map_err(|_| invalid())?)
            }
            (_, 0x80) => {
                let data = self.read(offset, 1 + token_l as u64);
                Object::Uid(BigInt::from_bytes_be(num_bigint::Sign::Plus, data))
            }
            (_, 0xA0) => {
                let (size, offset) = self.get_size(token_l, offset)?;
                let (references, _) = self.read_ints(offset, size, self.ref_size)?;
                let index = self.plist.add(Object::Array(Vec::new()));
                self.slots[reference] = Some(index);
                for item in references {
                    let item = self.read_object(item, depth + 1)?;
                    if let Object::Array(items) = &mut self.plist.objects[index] {
                        items.push(item);
                    }
                }
                return Ok(index);
            }
            (_, 0xD0) => {
                let (size, offset) = self.get_size(token_l, offset)?;
                let (keys, offset) = self.read_ints(offset, size, self.ref_size)?;
                let (values, _) = self.read_ints(offset, size, self.ref_size)?;
                let index = self.plist.add(Object::Dict(Vec::new()));
                self.slots[reference] = Some(index);
                for (key, value) in keys.into_iter().zip(values) {
                    let key = self.read_object(key, depth + 1)?;
                    let value = self.read_object(value, depth + 1)?;
                    // A list or a dictionary cannot be a key.
                    if matches!(self.plist.get(key), Object::Array(_) | Object::Dict(_)) {
                        return Err(invalid());
                    }
                    self.plist.dict_set(index, key, value);
                }
                return Ok(index);
            }
            _ => return Err(invalid()),
        };
        let index = self.plist.add(object);
        self.slots[reference] = Some(index);
        Ok(index)
    }
}

/// `datetime(2001, 1, 1) + timedelta(seconds=f)` as text.
fn binary_date(seconds: f64) -> Result<String> {
    if !seconds.is_finite() {
        return Err(invalid());
    }
    let whole = seconds.trunc();
    let micro = ((seconds - whole) * 1e6).round_ties_even();
    if whole.abs() > 1e15 {
        return Err(invalid());
    }
    let total = whole as i128 * 1_000_000 + micro as i128;
    // The seconds between 1970 and 2001.
    let stamp = total.div_euclid(1_000_000) as i64 + 978_307_200;
    let micro = total.rem_euclid(1_000_000);
    let date = crate::extract::date::DateTime::from_timestamp_utc(stamp).ok_or_else(invalid)?;
    let mut text = format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        date.year, date.month, date.day, date.hour, date.minute, date.second
    );
    if micro != 0 {
        text.push_str(&format!(".{:06}", micro));
    }
    Ok(text)
}
