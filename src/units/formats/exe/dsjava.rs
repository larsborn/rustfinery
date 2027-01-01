//! `dsjava`: deserializes Java serialized data and writes it as JSON; a port of
//! `refinery.units.formats.java.deserialize` and of the parts of `javaobj.v2` (javaobj-py3)
//! that it uses: the stream parser, the beans, the default object transformer and the decoder
//! of modified UTF-8.

use std::collections::HashMap;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::json::{self, Json};
use crate::unit::{Out, Unit};

/// Deserialize Java serialized data and re-serialize as JSON.
#[derive(Default)]
pub struct DsJava;

const TC_NULL: i8 = 0x70;
const TC_REFERENCE: i8 = 0x71;
const TC_CLASSDESC: i8 = 0x72;
const TC_OBJECT: i8 = 0x73;
const TC_STRING: i8 = 0x74;
const TC_ARRAY: i8 = 0x75;
const TC_CLASS: i8 = 0x76;
const TC_BLOCKDATA: i8 = 0x77;
const TC_ENDBLOCKDATA: i8 = 0x78;
const TC_RESET: i8 = 0x79;
const TC_BLOCKDATALONG: i8 = 0x7A;
const TC_EXCEPTION: i8 = 0x7B;
const TC_LONGSTRING: i8 = 0x7C;
const TC_PROXYCLASSDESC: i8 = 0x7D;
const TC_ENUM: i8 = 0x7E;

const SC_WRITE_METHOD: i8 = 0x01;
const SC_SERIALIZABLE: i8 = 0x02;
const SC_EXTERNALIZABLE: i8 = 0x04;
const SC_ENUM: i8 = 0x10;

const BASE_REFERENCE_IDX: i64 = 0x7E0000;

/// The deepest recursion that is permitted; the reference runs into the recursion limit of
/// Python somewhere around here.
const MAX_DEPTH: usize = 900;

/// A value: a primitive of a field or an array, or a parsed object.
#[derive(Clone, Copy, Debug)]
enum V {
    Null,
    Node(usize),
    Int(i64),
    Float(f64),
    Bool(bool),
    Char(u32),
}

struct Field {
    ftype: u8,
    name: String,
}

#[derive(Default)]
struct Desc {
    proxy: bool,
    name: Option<String>,
    flags: i8,
    fields: Vec<Field>,
    super_class: Option<usize>,
    is_super: bool,
    interfaces: Vec<String>,
    has_enum_constants: bool,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum DataType {
    NoWrClass,
    WrClass,
    ExternalContents,
    ObjectAnnotation,
}

impl Desc {
    fn data_type(&self) -> Result<DataType> {
        if self.flags & SC_SERIALIZABLE != 0 {
            return Ok(if self.flags & SC_WRITE_METHOD != 0 { DataType::WrClass } else { DataType::NoWrClass });
        }
        if self.flags & SC_EXTERNALIZABLE != 0 {
            return Ok(if self.flags & SC_WRITE_METHOD != 0 {
                DataType::ObjectAnnotation
            } else {
                DataType::ExternalContents
            });
        }
        Err(Error::Value("Unhandled Class Data Type".into()))
    }

    fn validate(&self) -> Result<()> {
        let both = SC_SERIALIZABLE | SC_EXTERNALIZABLE;
        if self.flags & both == 0 && !self.fields.is_empty() {
            return Err(Error::Value("Non-serializable, non-externalizable class has fields".into()));
        }
        if self.flags & both == both {
            return Err(Error::Value("Class is both serializable and externalizable".into()));
        }
        if self.flags & SC_ENUM != 0 {
            if !self.fields.is_empty() || !self.interfaces.is_empty() {
                return Err(Error::Value("Enums shouldn't implement interfaces or have non-constant fields".into()));
            }
        } else if self.has_enum_constants {
            return Err(Error::Value("Non-enum classes shouldn't have enum constants".into()));
        }
        Ok(())
    }
}

/// The class that the default object transformer creates for an object.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Transformer {
    Plain,
    Primitive,
    List,
    Map,
    LinkedHashMap,
    Set,
    TreeSet,
    Time,
}

fn transformer(name: Option<&str>) -> Transformer {
    match name {
        Some("java.lang.Boolean" | "java.lang.Integer" | "java.lang.Long") => Transformer::Primitive,
        Some("java.util.ArrayList" | "java.util.LinkedList") => Transformer::List,
        Some("java.util.HashMap" | "java.util.TreeMap") => Transformer::Map,
        Some("java.util.LinkedHashMap") => Transformer::LinkedHashMap,
        Some("java.util.HashSet" | "java.util.LinkedHashSet") => Transformer::Set,
        Some("java.util.TreeSet") => Transformer::TreeSet,
        Some("java.time.Ser") => Transformer::Time,
        _ => Transformer::Plain,
    }
}

struct Inst {
    desc: usize,
    kind: Transformer,
    items: Vec<V>,
    entries: Vec<(V, V)>,
    field_data: Vec<(usize, Vec<(String, V)>)>,
    annotations: Vec<(usize, Vec<V>)>,
    is_exception: bool,
}

enum Node {
    Str(String),
    Desc(Desc),
    Inst(Inst),
    Array(Vec<V>),
    Enum(usize),
    Class,
    Block(Vec<u8>),
    ExceptionState,
}

/// Why parsing stopped: an error, or `ExceptionRead` with the exception object.
enum Stop {
    Fail(Error),
    Exception(usize),
}

impl From<Error> for Stop {
    fn from(e: Error) -> Stop {
        Stop::Fail(e)
    }
}

type P<T> = std::result::Result<T, Stop>;

fn fail<T>(message: impl Into<String>) -> P<T> {
    Err(Stop::Fail(Error::Value(message.into())))
}

fn eof<T>() -> P<T> {
    fail("Stream has ended unexpectedly while parsing.")
}

/// `decode_modified_utf8` with strict errors.
fn decode_modified_utf8(data: &[u8]) -> Result<String> {
    let bad = |what: &str| Error::Value(format!("'mutf8' codec can't decode bytes: {}", what));
    let mut out = String::new();
    let mut k = 0;
    let next = |k: &mut usize| -> Result<u32> {
        let b = *data.get(*k).ok_or_else(|| bad("incomplete byte sequence"))?;
        *k += 1;
        Ok(b as u32)
    };
    while k < data.len() {
        let d = data[k] as u32;
        k += 1;
        let value = if d == 0 {
            return Err(bad("embedded zero-byte not allowed"));
        } else if d & 0x80 == 0 {
            d
        } else if d & 0x40 == 0 {
            return Err(bad("misplaced continuation character"));
        } else if d & 0x20 == 0 {
            let b = next(&mut k)?;
            if b & 0xC0 != 0x80 {
                return Err(bad("invalid 2-byte sequence"));
            }
            ((d & 0x1F) << 6) | (b & 0x3F)
        } else if d & 0x10 != 0 {
            return Err(bad("invalid encoding character"));
        } else if d == 0xED {
            // The reference reads every sequence that begins with 0xED as a surrogate pair.
            let maps: [(u32, u32, u32); 5] = [(0xF0, 0xA0, 4), (0xC0, 0x80, 6), (0xFF, 0xED, 0), (0xF0, 0xB0, 4), (0xC0, 0x80, 6)];
            let mut value = 0u32;
            for (mask, expected, bits) in maps {
                let b = next(&mut k)?;
                if b & mask != expected {
                    return Err(bad("invalid 6-byte sequence"));
                }
                value = (value << bits) | (b & ((1 << bits) - 1));
            }
            value + 0x10000
        } else {
            let mut value = d & 0x0F;
            for _ in 0..2 {
                let b = next(&mut k)?;
                if b & 0xC0 != 0x80 {
                    return Err(bad("invalid 3-byte sequence"));
                }
                value = (value << 6) | (b & 0x3F);
            }
            value
        };
        out.push(char::from_u32(value).ok_or_else(|| bad("invalid code point"))?);
    }
    Ok(out)
}

struct Parser<'a> {
    data: &'a [u8],
    pos: usize,
    nodes: Vec<Node>,
    handles: HashMap<i64, usize>,
    current: i64,
    depth: usize,
    tail: Tail,
}

/// What a read that goes beyond the end of the data meets: for a gzip stream, the end of the
/// compressed data can be missing or damaged.
#[derive(Clone)]
enum Tail {
    /// A short read.
    Clean,
    /// An `EOFError`.
    Truncated,
    /// Any other error.
    Bad(String),
}

impl<'a> Parser<'a> {
    fn beyond<T>(&mut self) -> P<T> {
        self.pos = self.data.len();
        match &self.tail {
            Tail::Bad(message) => fail(message.clone()),
            _ => eof(),
        }
    }

    fn take(&mut self, n: usize) -> P<&'a [u8]> {
        if self.data.len() - self.pos < n {
            return self.beyond();
        }
        let out = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    /// `fd.read(n)`: fewer bytes at the end of the data.
    fn read_some(&mut self, n: usize) -> P<&'a [u8]> {
        if self.data.len() - self.pos < n && !matches!(self.tail, Tail::Clean) {
            return self.beyond();
        }
        let end = self.pos.saturating_add(n).min(self.data.len());
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn i8(&mut self) -> P<i8> {
        Ok(self.take(1)?[0] as i8)
    }
    fn u8(&mut self) -> P<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> P<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn i16(&mut self) -> P<i16> {
        Ok(self.u16()? as i16)
    }
    fn i32(&mut self) -> P<i32> {
        let b = self.take(4)?;
        Ok(i32::from_be_bytes(b.try_into().unwrap()))
    }
    fn i64(&mut self) -> P<i64> {
        let b = self.take(8)?;
        Ok(i64::from_be_bytes(b.try_into().unwrap()))
    }
    fn read_utf(&mut self) -> P<String> {
        let n = self.u16()? as usize;
        let data = self.read_some(n)?;
        Ok(decode_modified_utf8(data)?)
    }

    fn add(&mut self, node: Node) -> usize {
        self.nodes.push(node);
        self.nodes.len() - 1
    }

    fn reset(&mut self) {
        self.handles.clear();
        self.current = BASE_REFERENCE_IDX;
    }

    fn new_handle(&mut self) -> i64 {
        let h = self.current;
        self.current += 1;
        h
    }

    fn set_handle(&mut self, handle: i64, node: usize) -> P<()> {
        if self.handles.contains_key(&handle) {
            return fail(format!("Trying to reset handle {:x}", handle));
        }
        self.handles.insert(handle, node);
        Ok(())
    }

    fn desc(&self, id: usize) -> &Desc {
        match &self.nodes[id] {
            Node::Desc(d) => d,
            _ => unreachable!(),
        }
    }

    fn desc_mut(&mut self, id: usize) -> &mut Desc {
        match &mut self.nodes[id] {
            Node::Desc(d) => d,
            _ => unreachable!(),
        }
    }

    fn inst_mut(&mut self, id: usize) -> &mut Inst {
        match &mut self.nodes[id] {
            Node::Inst(i) => i,
            _ => unreachable!(),
        }
    }

    fn is_exception(&self, v: V) -> bool {
        matches!(v, V::Node(id) if matches!(&self.nodes[id], Node::Inst(i) if i.is_exception))
    }

    fn enter(&mut self) -> P<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return fail("maximum recursion depth exceeded");
        }
        Ok(())
    }

    fn run(&mut self) -> P<Vec<V>> {
        if self.u16()? != 0xACED {
            return fail("Invalid file magic");
        }
        if self.u16()? != 0x0005 {
            return fail("Invalid file version");
        }
        self.reset();
        let mut contents = Vec::new();
        loop {
            let type_code = match self.i8() {
                Ok(code) => code,
                Err(_) if matches!(self.tail, Tail::Bad(_)) => return self.beyond(),
                Err(_) => break,
            };
            if type_code == TC_RESET {
                self.reset();
                continue;
            }
            let mut content = self.read_content(type_code, true, None)?;
            if self.is_exception(content) {
                content = V::Node(self.add(Node::ExceptionState));
            }
            contents.push(content);
        }
        let mut handles: Vec<&usize> = self.handles.values().collect();
        handles.sort();
        for id in handles {
            if let Node::Desc(d) = &self.nodes[*id] {
                d.validate()?;
            }
        }
        Ok(contents)
    }

    fn read_content(&mut self, type_code: i8, block_data: bool, class_desc: Option<usize>) -> P<V> {
        self.enter()?;
        let result = self.read_content_inner(type_code, block_data, class_desc);
        self.depth -= 1;
        result
    }

    fn read_content_inner(&mut self, type_code: i8, block_data: bool, class_desc: Option<usize>) -> P<V> {
        if !block_data && (type_code == TC_BLOCKDATA || type_code == TC_BLOCKDATALONG) {
            return fail("Got a block data, but not allowed here.");
        }
        let result = match type_code {
            TC_OBJECT => self.do_object(),
            TC_CLASS => self.do_class(),
            TC_ARRAY => self.do_array(),
            TC_STRING | TC_LONGSTRING => self.read_new_string(type_code).map(V::Node),
            TC_ENUM => self.do_enum(),
            TC_CLASSDESC | TC_PROXYCLASSDESC => self.do_classdesc(type_code).map(|d| d.map_or(V::Null, V::Node)),
            TC_REFERENCE => self.do_reference(),
            TC_NULL => Ok(V::Null),
            TC_EXCEPTION => self.do_exception(),
            TC_BLOCKDATA | TC_BLOCKDATALONG => self.do_block_data(type_code),
            _ => {
                if let Some(cd) = class_desc {
                    let d = self.desc(cd);
                    if d.name.as_deref().is_some_and(|n| !n.is_empty()) && d.data_type()? == DataType::WrClass {
                        return fail("Custom readObject can not be processed");
                    }
                }
                return fail(format!("Unknown type code: 0x{:x}", type_code));
            }
        };
        match result {
            Err(Stop::Exception(id)) => Ok(V::Node(id)),
            other => other,
        }
    }

    fn read_new_string(&mut self, type_code: i8) -> P<usize> {
        if type_code == TC_REFERENCE {
            let previous = self.do_reference()?;
            return match previous {
                V::Node(id) if matches!(self.nodes[id], Node::Str(_)) => Ok(id),
                _ => fail("Invalid reference to a Java string"),
            };
        }
        let handle = self.new_handle();
        let length = match type_code {
            TC_STRING => self.u16()? as usize,
            TC_LONGSTRING => {
                let length = self.i64()?;
                if !(0..=2147483647).contains(&length) {
                    return fail(format!("Invalid string length: {}", length));
                }
                length as usize
            }
            // The reference fails with an UnboundLocalError.
            _ => return fail("cannot access local variable 'length'"),
        };
        let data = self.read_some(length)?;
        let value = decode_modified_utf8(data)?;
        let id = self.add(Node::Str(value));
        self.set_handle(handle, id)?;
        Ok(id)
    }

    fn read_classdesc(&mut self) -> P<Option<usize>> {
        let type_code = self.i8()?;
        self.do_classdesc(type_code)
    }

    fn do_classdesc(&mut self, type_code: i8) -> P<Option<usize>> {
        self.enter()?;
        let result = self.do_classdesc_inner(type_code);
        self.depth -= 1;
        result
    }

    fn do_classdesc_inner(&mut self, type_code: i8) -> P<Option<usize>> {
        match type_code {
            TC_CLASSDESC => {
                let name = self.read_utf()?;
                let _uid = self.i64()?;
                let handle = self.new_handle();
                let flags = self.i8()?;
                let count = self.i16()?;
                if count < 0 {
                    return fail(format!("Invalid field count: {}", count));
                }
                let mut fields = Vec::new();
                for _ in 0..count {
                    let ftype = self.i8()? as u8;
                    let name = self.read_utf()?;
                    if ftype == b'L' || ftype == b'[' {
                        let code = self.i8()?;
                        let class_name = self.read_new_string(code)?;
                        if ftype == b'L' {
                            let Node::Str(value) = &self.nodes[class_name] else { unreachable!() };
                            if value.is_empty() {
                                return fail("Class name can't be empty");
                            }
                            if !value.starts_with('L') || !value.ends_with(';') {
                                return fail(format!("Invalid object field type: {}", value));
                            }
                        }
                    } else if !b"BCDFIJSZ".contains(&ftype) {
                        return fail(format!("Invalid field type char: 0x{:x}", ftype as i8));
                    }
                    fields.push(Field { ftype, name });
                }
                let desc = Desc { name: Some(name), flags, fields, ..Desc::default() };
                let id = self.add(Node::Desc(desc));
                self.set_handle(handle, id)?;
                self.read_class_annotations(Some(id))?;
                let super_class = self.read_classdesc()?;
                if let Some(s) = super_class {
                    self.desc_mut(s).is_super = true;
                }
                self.desc_mut(id).super_class = super_class;
                Ok(Some(id))
            }
            TC_NULL => Ok(None),
            TC_REFERENCE => match self.do_reference()? {
                V::Node(id) if matches!(self.nodes[id], Node::Desc(_)) => Ok(Some(id)),
                _ => fail("Referenced object is not a class description"),
            },
            TC_PROXYCLASSDESC => {
                let handle = self.new_handle();
                let count = self.i32()?;
                let mut interfaces = Vec::new();
                for _ in 0..count.max(0) {
                    interfaces.push(self.read_utf()?);
                }
                let id = self.add(Node::Desc(Desc { proxy: true, interfaces, ..Desc::default() }));
                self.read_class_annotations(None)?;
                let super_class = self.read_classdesc()?;
                if let Some(s) = super_class {
                    self.desc_mut(s).is_super = true;
                }
                self.desc_mut(id).super_class = super_class;
                self.set_handle(handle, id)?;
                Ok(Some(id))
            }
            _ => fail("Expected a valid class description starter"),
        }
    }

    fn read_class_annotations(&mut self, class_desc: Option<usize>) -> P<Vec<V>> {
        let mut contents = Vec::new();
        loop {
            let type_code = self.i8()?;
            if type_code == TC_ENDBLOCKDATA {
                return Ok(contents);
            }
            if type_code == TC_RESET {
                self.reset();
                continue;
            }
            let content = self.read_content(type_code, true, class_desc)?;
            if let V::Node(id) = content {
                if self.is_exception(content) {
                    return Err(Stop::Exception(id));
                }
            }
            contents.push(content);
        }
    }

    fn do_object(&mut self) -> P<V> {
        let desc = self.read_classdesc()?;
        let handle = self.new_handle();
        let Some(desc) = desc else {
            return fail("Object without class description");
        };
        let kind = transformer(self.desc(desc).name.as_deref());
        let id = self.add(Node::Inst(Inst {
            desc,
            kind,
            items: Vec::new(),
            entries: Vec::new(),
            field_data: Vec::new(),
            annotations: Vec::new(),
            is_exception: false,
        }));
        self.set_handle(handle, id)?;
        self.read_class_data(id)?;
        Ok(V::Node(id))
    }

    fn hierarchy(&self, desc: usize, classes: &mut Vec<usize>, depth: usize) -> P<()> {
        if depth > MAX_DEPTH {
            return fail("maximum recursion depth exceeded");
        }
        if let Some(s) = self.desc(desc).super_class {
            if !self.desc(s).proxy {
                self.hierarchy(s, classes, depth + 1)?;
            }
        }
        classes.push(desc);
        Ok(())
    }

    fn read_class_data(&mut self, id: usize) -> P<()> {
        let (desc, kind) = match &self.nodes[id] {
            Node::Inst(i) => (i.desc, i.kind),
            _ => unreachable!(),
        };
        let mut classes = Vec::new();
        self.hierarchy(desc, &mut classes, self.depth)?;
        let mut all_data: Vec<(usize, Vec<(String, V)>)> = Vec::new();
        let mut annotations: Vec<(usize, Vec<V>)> = Vec::new();
        for cd in classes {
            self.desc(cd).validate()?;
            let data_type = self.desc(cd).data_type()?;
            if data_type == DataType::NoWrClass || data_type == DataType::WrClass {
                let fields: Vec<(u8, String)> = self.desc(cd).fields.iter().map(|f| (f.ftype, f.name.clone())).collect();
                let mut values = Vec::new();
                for (ftype, name) in fields {
                    values.push((name, self.read_field_value(ftype)?));
                }
                all_data.push((cd, values));
                if data_type == DataType::WrClass {
                    let ann = self.read_class_annotations(Some(cd))?;
                    annotations.push((cd, ann));
                }
            } else {
                if data_type == DataType::ObjectAnnotation {
                    match kind {
                        Transformer::LinkedHashMap => self.linked_hash_map_blockdata(id)?,
                        Transformer::Time => {}
                        _ => return fail("hit externalizable with nonzero SC_BLOCK_DATA; can't interpret data"),
                    }
                }
                let ann = self.read_class_annotations(Some(cd))?;
                annotations.push((cd, ann));
            }
        }
        {
            let inst = self.inst_mut(id);
            inst.annotations = annotations;
            inst.field_data = all_data;
        }
        self.load_from_instance(id)
    }

    /// Whether Python can hash the value, as a dictionary key or a set member needs.
    fn hashable(&self, v: V) -> bool {
        match v {
            V::Node(id) => match &self.nodes[id] {
                Node::Inst(i) => !matches!(
                    i.kind,
                    Transformer::List | Transformer::Map | Transformer::LinkedHashMap | Transformer::Set | Transformer::TreeSet
                ),
                Node::Array(_) | Node::Block(_) => false,
                _ => true,
            },
            _ => true,
        }
    }

    fn unhashable<T>(&self) -> P<T> {
        Err(Stop::Fail(Error::Type("unhashable type".into())))
    }

    /// Whether two keys of a map are the same key.
    fn same_key(&self, a: V, b: V) -> bool {
        match (a, b) {
            (V::Node(x), V::Node(y)) if x == y => true,
            (V::Node(x), V::Node(y)) => match (&self.nodes[x], &self.nodes[y]) {
                (Node::Str(s), Node::Str(t)) => s == t,
                _ => false,
            },
            (V::Null, V::Null) => true,
            _ => false,
        }
    }

    fn map_insert(&mut self, id: usize, key: V, value: V) -> P<()> {
        if !self.hashable(key) {
            return self.unhashable();
        }
        let position = match &self.nodes[id] {
            Node::Inst(i) => i.entries.iter().position(|(k, _)| self.same_key(*k, key)),
            _ => unreachable!(),
        };
        let inst = self.inst_mut(id);
        match position {
            Some(p) => inst.entries[p].1 = value,
            None => inst.entries.push((key, value)),
        }
        Ok(())
    }

    fn linked_hash_map_blockdata(&mut self, id: usize) -> P<()> {
        let _buckets = self.i32()?;
        let size = self.i32()?;
        for _ in 0..size.max(0) {
            let key_code = self.i8()?;
            let key = self.read_content(key_code, true, None)?;
            let value_code = self.i8()?;
            let value = self.read_content(value_code, true, None)?;
            self.map_insert(id, key, value)?;
        }
        if self.i8()? != TC_ENDBLOCKDATA {
            return fail("Didn't find the end of block data");
        }
        let last = self.i8()?;
        if last != 0 {
            return fail(format!("Should find 0x0, got {:x}", last));
        }
        Ok(())
    }

    fn load_from_instance(&mut self, id: usize) -> P<()> {
        let (kind, annotations) = match &self.nodes[id] {
            Node::Inst(i) => (i.kind, i.annotations.clone()),
            _ => unreachable!(),
        };
        let named = |p: &Parser, cd: usize, names: &[&str]| self_name(p, cd).is_some_and(|n| names.contains(&n));
        match kind {
            Transformer::List => {
                for (cd, ann) in &annotations {
                    if named(self, *cd, &["java.util.ArrayList", "java.util.LinkedList"]) {
                        let items = ann.iter().skip(1).copied().collect();
                        self.inst_mut(id).items = items;
                        break;
                    }
                }
            }
            Transformer::Map | Transformer::LinkedHashMap => {
                for (cd, ann) in &annotations {
                    if named(self, *cd, &["java.util.HashMap", "java.util.TreeMap"]) {
                        let rest: Vec<V> = ann.iter().skip(1).copied().collect();
                        for pair in rest.chunks_exact(2) {
                            self.map_insert(id, pair[0], pair[1])?;
                        }
                        break;
                    }
                }
            }
            Transformer::Set | Transformer::TreeSet => {
                let (names, skip): (&[&str], usize) = if kind == Transformer::Set {
                    (&["java.util.HashSet", "java.util.LinkedHashSet"], 1)
                } else {
                    (&["java.util.TreeSet"], 2)
                };
                for (cd, ann) in &annotations {
                    if named(self, *cd, names) {
                        // The members are not part of the output; only their hashes matter.
                        if ann.iter().skip(skip).any(|v| !self.hashable(*v)) {
                            return self.unhashable();
                        }
                        break;
                    }
                }
            }
            Transformer::Time => {
                for (cd, ann) in &annotations {
                    if named(self, *cd, &["java.time.Ser"]) {
                        let Some(first) = ann.first() else {
                            return Err(Stop::Fail(Error::Index("list index out of range".into())));
                        };
                        let data = match first {
                            V::Node(b) => match &self.nodes[*b] {
                                Node::Block(data) => data.clone(),
                                _ => return fail("Require a BlockData as annotation"),
                            },
                            _ => return fail("Require a BlockData as annotation"),
                        };
                        time_check(&data)?;
                        break;
                    }
                }
            }
            Transformer::Plain | Transformer::Primitive => {}
        }
        Ok(())
    }

    fn read_field_value(&mut self, ftype: u8) -> P<V> {
        Ok(match ftype {
            b'B' => V::Int(self.i8()? as i64),
            b'C' => V::Char(self.u16()? as u32),
            b'D' => V::Float(f64::from_bits(self.i64()? as u64)),
            b'F' => V::Float(f32::from_bits(self.i32()? as u32) as f64),
            b'I' => V::Int(self.i32()? as i64),
            b'J' => V::Int(self.i64()?),
            b'S' => V::Int(self.i16()? as i64),
            b'Z' => V::Bool(self.u8()? != 0),
            b'L' | b'[' => {
                let sub = self.i8()?;
                if ftype == b'[' {
                    if sub == TC_NULL {
                        return Ok(V::Null);
                    }
                    if sub == TC_REFERENCE {
                        return self.do_reference();
                    }
                    if sub != TC_ARRAY {
                        return fail("Array type listed, but type code != TC_ARRAY");
                    }
                }
                let content = self.read_content(sub, false, None)?;
                if let V::Node(id) = content {
                    if self.is_exception(content) {
                        return Err(Stop::Exception(id));
                    }
                }
                content
            }
            _ => return fail(format!("Can't process type: {}", ftype)),
        })
    }

    fn do_reference(&mut self) -> P<V> {
        let handle = self.i32()? as i64;
        match self.handles.get(&handle) {
            Some(id) => Ok(V::Node(*id)),
            None => fail(format!("Invalid reference handle: {:x}", handle)),
        }
    }

    fn do_enum(&mut self) -> P<V> {
        let Some(cd) = self.read_classdesc()? else {
            return fail("Enum description can't be null");
        };
        let handle = self.new_handle();
        let sub = self.i8()?;
        let value = self.read_new_string(sub)?;
        self.desc_mut(cd).has_enum_constants = true;
        let id = self.add(Node::Enum(value));
        self.set_handle(handle, id)?;
        Ok(V::Node(id))
    }

    fn do_class(&mut self) -> P<V> {
        let Some(_cd) = self.read_classdesc()? else {
            return fail("Class without class description");
        };
        let handle = self.new_handle();
        let id = self.add(Node::Class);
        self.set_handle(handle, id)?;
        Ok(V::Node(id))
    }

    fn do_array(&mut self) -> P<V> {
        let Some(cd) = self.read_classdesc()? else {
            return fail("Array without class description");
        };
        let handle = self.new_handle();
        let name: Vec<char> = self.desc(cd).name.as_deref().unwrap_or("").chars().collect();
        if name.len() < 2 {
            return fail("Invalid name in array class description");
        }
        let code = name[1] as u32;
        if code > 0xFF {
            return fail("'latin-1' codec can't encode character");
        }
        let ftype = code as u8;
        if !b"BCDFIJSZ[L".contains(&ftype) {
            return fail(format!("{} is not a valid FieldType", code));
        }
        let size = self.i32()?;
        if size < 0 {
            return fail("Invalid array size");
        }
        let mut items = Vec::new();
        for _ in 0..size {
            items.push(self.read_field_value(ftype)?);
        }
        let id = self.add(Node::Array(items));
        self.set_handle(handle, id)?;
        Ok(V::Node(id))
    }

    fn do_exception(&mut self) -> P<V> {
        self.reset();
        let type_code = self.i8()?;
        if type_code == TC_RESET {
            return fail("TC_RESET read while reading exception");
        }
        let content = self.read_content(type_code, false, None)?;
        let id = match content {
            V::Null => return fail("Null exception object"),
            V::Node(id) if matches!(self.nodes[id], Node::Inst(_)) => id,
            _ => return fail("Exception object is not an instance"),
        };
        if self.is_exception(content) {
            return Err(Stop::Exception(id));
        }
        self.inst_mut(id).is_exception = true;
        self.reset();
        Ok(content)
    }

    fn do_block_data(&mut self, type_code: i8) -> P<V> {
        let size = if type_code == TC_BLOCKDATA { self.u8()? as i64 } else { self.i32()? as i64 };
        if size < 0 {
            return fail("Invalid value for block data size");
        }
        let data = self.read_some(size as usize)?.to_vec();
        Ok(V::Node(self.add(Node::Block(data))))
    }
}

fn self_name<'p>(p: &'p Parser<'_>, cd: usize) -> Option<&'p str> {
    p.desc(cd).name.as_deref()
}

/// `JavaTime.load_from_instance`: only whether the data can be read matters.
fn time_check(data: &[u8]) -> P<()> {
    struct R<'a>(&'a [u8]);
    impl R<'_> {
        fn take(&mut self, n: usize) -> P<&[u8]> {
            if self.0.len() < n {
                return fail("unpack requires a buffer of more bytes");
            }
            let (a, b) = self.0.split_at(n);
            self.0 = b;
            Ok(a)
        }
        fn b(&mut self) -> P<i8> {
            Ok(self.take(1)?[0] as i8)
        }
        fn local_date(&mut self) -> P<()> {
            self.take(6).map(|_| ())
        }
        fn local_time(&mut self) -> P<()> {
            if self.b()? >= 0 && self.b()? >= 0 && self.b()? >= 0 {
                self.take(4)?;
            }
            Ok(())
        }
        fn offset(&mut self) -> P<()> {
            if self.b()? == 127 {
                self.take(4)?;
            }
            Ok(())
        }
        fn region(&mut self) -> P<()> {
            let n = self.take(2)?;
            let n = u16::from_be_bytes([n[0], n[1]]) as usize;
            let text = &self.0[..n.min(self.0.len())];
            self.0 = &self.0[text.len()..];
            if std::str::from_utf8(text).is_err() {
                decode_modified_utf8(text)?;
            }
            Ok(())
        }
    }
    let mut r = R(data);
    match r.b()? {
        1 | 2 => r.take(12).map(|_| ()),
        3 => r.local_date(),
        4 => r.local_time(),
        5 => r.local_date().and_then(|_| r.local_time()),
        6 => r.local_date().and_then(|_| r.local_time()).and_then(|_| r.offset()).and_then(|_| r.region()),
        7 => r.region(),
        8 => r.offset(),
        9 => r.local_time().and_then(|_| r.offset()),
        10 => r.local_date().and_then(|_| r.local_time()).and_then(|_| r.offset()),
        11 => r.take(4).map(|_| ()),
        12 => r.take(5).map(|_| ()),
        13 => r.take(2).map(|_| ()),
        14 => r.take(12).map(|_| ()),
        _ => Ok(()),
    }
}

/// The result of `_preprocess`: a value with lists and dictionaries converted.
enum Pre {
    V(V),
    Bytes(Vec<u8>),
    List(Vec<Pre>),
    Dict(Vec<(String, Pre)>),
}

struct Writer<'p, 'a> {
    p: &'p Parser<'a>,
    /// The objects that are being converted, to detect data that contains itself.
    path: Vec<usize>,
}

impl Writer<'_, '_> {
    /// `_is_byte_array`
    fn byte_array(&self, items: &[V]) -> Option<Vec<u8>> {
        if items.is_empty() {
            return None;
        }
        let mut ints = Vec::with_capacity(items.len());
        for v in items {
            match v {
                V::Int(i) => ints.push(*i),
                V::Bool(b) => ints.push(*b as i64),
                _ => return None,
            }
        }
        let signed = ints.iter().all(|i| (-0x80..0x80).contains(i));
        let unsigned = ints.iter().all(|i| (0..0x100).contains(i));
        (signed || unsigned).then(|| ints.iter().map(|i| (*i & 0xFF) as u8).collect())
    }

    fn enter(&mut self, id: usize) -> Result<()> {
        if self.path.contains(&id) {
            return Err(Error::Value("Circular reference detected".into()));
        }
        if self.path.len() >= 1000 {
            return Err(Error::Value("The data is nested more than 1000 levels deep.".into()));
        }
        self.path.push(id);
        Ok(())
    }

    fn list(&mut self, items: &[V], id: Option<usize>) -> Result<Pre> {
        if let Some(bytes) = self.byte_array(items) {
            return Ok(Pre::Bytes(bytes));
        }
        if let Some(id) = id {
            self.enter(id)?;
        }
        let out = items.iter().map(|v| self.pre(*v)).collect::<Result<_>>();
        if id.is_some() {
            self.path.pop();
        }
        Ok(Pre::List(out?))
    }

    /// `_preprocess`
    fn pre(&mut self, v: V) -> Result<Pre> {
        let V::Node(id) = v else { return Ok(Pre::V(v)) };
        match &self.p.nodes[id] {
            Node::Array(items) => self.list(items, Some(id)),
            Node::Inst(i) if i.kind == Transformer::List => self.list(&i.items, Some(id)),
            Node::Inst(i) if matches!(i.kind, Transformer::Map | Transformer::LinkedHashMap) => {
                self.enter(id)?;
                let mut out: Vec<(String, Pre)> = Vec::new();
                for (key, value) in &i.entries {
                    let key = match key {
                        V::Node(k) => match &self.p.nodes[*k] {
                            Node::Str(s) => s.clone(),
                            _ => return Err(Error::Type("unsupported key".into())),
                        },
                        _ => return Err(Error::Type("unsupported key".into())),
                    };
                    let value = self.pre(*value)?;
                    json::dict_set(&mut out, key, value);
                }
                self.path.pop();
                Ok(Pre::Dict(out))
            }
            _ => Ok(Pre::V(v)),
        }
    }

    /// `jsonable` with `_tojson` for a preprocessed value.
    fn json(&mut self, p: Pre) -> Result<Json> {
        Ok(match p {
            Pre::Bytes(b) => Json::Str(b.iter().map(|c| *c as char).collect()),
            Pre::List(items) => Json::Array(items.into_iter().map(|i| self.json(i)).collect::<Result<_>>()?),
            Pre::Dict(entries) => {
                Json::Object(entries.into_iter().map(|(k, v)| Ok((k, self.json(v)?))).collect::<Result<_>>()?)
            }
            Pre::V(v) => self.value(v)?,
        })
    }

    fn value(&mut self, v: V) -> Result<Json> {
        let id = match v {
            V::Null => return Ok(Json::Null),
            V::Int(i) => return Ok(Json::int(i)),
            V::Float(f) => return Ok(Json::Float(f)),
            V::Bool(b) => return Ok(Json::Bool(b)),
            V::Char(c) => {
                let c = if (0xD800..0xE000).contains(&c) { char::from_u32(0x10F800 + c - 0xD800) } else { char::from_u32(c) };
                return Ok(Json::Str(c.unwrap_or('\u{FFFD}').to_string()));
            }
            V::Node(id) => id,
        };
        let not_serializable = || Error::Type("object is not JSON serializable".into());
        match &self.p.nodes[id] {
            Node::Str(s) => Ok(Json::Str(s.clone())),
            Node::Enum(s) => match &self.p.nodes[*s] {
                Node::Str(s) => Ok(Json::Str(s.clone())),
                _ => unreachable!(),
            },
            Node::Array(_) => {
                let pre = self.pre(v)?;
                self.json(pre)
            }
            Node::Inst(i) if matches!(i.kind, Transformer::List | Transformer::Map | Transformer::LinkedHashMap) => {
                let pre = self.pre(v)?;
                self.json(pre)
            }
            Node::Inst(i) => {
                let cd = self.p.desc(i.desc);
                let Some((_, fields)) = i.field_data.iter().find(|(c, _)| *c == i.desc) else {
                    return Err(Error::Key("the class has no field data".into()));
                };
                self.enter(id)?;
                let mut pre: Vec<(String, Pre)> = Vec::new();
                for (name, value) in fields {
                    let value = self.pre(*value)?;
                    json::dict_set(&mut pre, name.clone(), value);
                }
                if let Some(name) = &cd.name {
                    if name.starts_with("java.lang.") && pre.len() == 1 && pre[0].0 == "value" {
                        let (_, value) = pre.pop().unwrap();
                        let out = self.json(value);
                        self.path.pop();
                        return out;
                    }
                }
                let fields = self.json(Pre::Dict(pre))?;
                let mut result = vec![
                    ("class".to_string(), cd.name.clone().map_or(Json::Null, Json::Str)),
                    ("fields".to_string(), fields),
                ];
                if cd.is_super {
                    result.push(("flags".into(), Json::Array(vec![Json::str("SUPER")])));
                }
                if !cd.interfaces.is_empty() {
                    result.push(("interfaces".into(), Json::Array(cd.interfaces.iter().cloned().map(Json::Str).collect())));
                }
                self.path.pop();
                Ok(Json::Object(result))
            }
            Node::Desc(_) | Node::Class | Node::Block(_) | Node::ExceptionState => Err(not_serializable()),
        }
    }
}

/// `java_data_fd`: a stream that begins with the magic of gzip is decompressed.
/// Inflates a raw deflate stream: the output, the number of bytes read, and whether the stream
/// ended (`Some(true)`), is incomplete (`Some(false)`) or is damaged (`None`).
fn inflate_raw(data: &[u8]) -> (Vec<u8>, usize, Option<bool>) {
    use miniz_oxide::inflate::stream::{inflate, InflateState};
    use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};
    let mut state = InflateState::new_boxed(DataFormat::Raw);
    let mut out = Vec::new();
    let mut buffer = vec![0u8; 1 << 16];
    let mut pos = 0;
    loop {
        let r = inflate(&mut state, &data[pos..], &mut buffer, MZFlush::None);
        pos += r.bytes_consumed;
        out.extend_from_slice(&buffer[..r.bytes_written]);
        match r.status {
            Ok(MZStatus::StreamEnd) => return (out, pos, Some(true)),
            Ok(_) if r.bytes_consumed == 0 && r.bytes_written == 0 => return (out, pos, Some(false)),
            Ok(_) => {}
            Err(MZError::Buf) => return (out, pos, Some(false)),
            Err(_) => return (out, pos, None),
        }
    }
}

/// `gzip.GzipFile` as far as the parser reads it: the decompressed members, and what a read
/// beyond them meets.
fn gunzip(data: &[u8]) -> (Vec<u8>, Tail) {
    let mut out = Vec::new();
    let mut k = 0;
    let mut first = true;
    loop {
        if !first {
            while data.get(k) == Some(&0) {
                k += 1;
            }
            if k >= data.len() {
                return (out, Tail::Clean);
            }
        }
        first = false;
        if data.len() - k < 2 || data[k..k + 2] != *b"\x1F\x8B" {
            return (out, Tail::Bad("Not a gzipped file".into()));
        }
        k += 2;
        let Some(&method) = data.get(k) else { return (out, Tail::Truncated) };
        if method != 8 {
            return (out, Tail::Bad("Unknown compression method".into()));
        }
        let Some(&flags) = data.get(k + 1) else { return (out, Tail::Truncated) };
        k += 8;
        if k > data.len() {
            return (out, Tail::Truncated);
        }
        if flags & 4 != 0 {
            let (Some(a), Some(b)) = (data.get(k), data.get(k + 1)) else { return (out, Tail::Truncated) };
            k += 2 + (*a as usize | (*b as usize) << 8);
        }
        for bit in [8u8, 16] {
            if flags & bit != 0 {
                loop {
                    let Some(c) = data.get(k) else { return (out, Tail::Truncated) };
                    k += 1;
                    if *c == 0 {
                        break;
                    }
                }
            }
        }
        if flags & 2 != 0 {
            k += 2;
        }
        if k > data.len() {
            return (out, Tail::Truncated);
        }
        let (member, used, state) = inflate_raw(&data[k..]);
        out.extend_from_slice(&member);
        match state {
            None => return (out, Tail::Bad("invalid deflate data".into())),
            Some(false) => return (out, Tail::Truncated),
            Some(true) => {}
        }
        k += used;
        if data.len() - k < 8 {
            return (out, Tail::Truncated);
        }
        let crc = u32::from_le_bytes(data[k..k + 4].try_into().unwrap());
        let size = u32::from_le_bytes(data[k + 4..k + 8].try_into().unwrap());
        k += 8;
        if crc != crc32fast::hash(&member) {
            return (out, Tail::Bad("CRC check failed".into()));
        }
        if size != member.len() as u32 {
            return (out, Tail::Bad("Incorrect length of data produced".into()));
        }
    }
}

/// `javaobj.v2.loads` followed by `_preprocess` and `json.dumps`.
pub fn deserialize(data: &[u8]) -> Result<Vec<u8>> {
    let first = *data.first().ok_or_else(|| Error::Index("list index out of range".into()))?;
    let unzipped;
    let mut tail = Tail::Clean;
    let stream = if first == 0xAC {
        data
    } else if first == 0x1F && *data.get(1).ok_or_else(|| Error::Index("list index out of range".into()))? == 0x8B {
        let (plain, end) = gunzip(data);
        unzipped = plain;
        tail = end;
        &unzipped
    } else {
        data
    };
    let mut parser =
        Parser { data: stream, pos: 0, nodes: Vec::new(), handles: HashMap::new(), current: BASE_REFERENCE_IDX, depth: 0, tail };
    let contents = match parser.run() {
        Ok(contents) => contents,
        Err(Stop::Fail(e)) => return Err(e),
        Err(Stop::Exception(_)) => return Err(Error::Value("exception read outside of an object".into())),
    };
    let mut writer = Writer { p: &parser, path: Vec::new() };
    let pre = match contents.len() {
        0 => Pre::V(V::Null),
        1 => writer.pre(contents[0])?,
        _ => writer.list(&contents, None)?,
    };
    let document = writer.json(pre)?;
    Ok(json::dumps(&document, true))
}

impl Unit for DsJava {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let result = json::on_deep_stack({
            let input = data.data.clone();
            move || deserialize(&input)
        })?;
        out.emit(result);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(b"\xAC\xED\x00\x05"))
    }
}
