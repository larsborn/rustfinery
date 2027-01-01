//! Deserialization of .NET data that was serialized with `BinaryFormatter`.
//!
//! A port of `refinery.lib.dotnet.deserialize`. The reference implementation builds a graph of
//! Python objects in which one object can be held by several others, and then edits that graph
//! in place: references to later objects are filled in when their target arrives, cycles are
//! cut, and objects that would be shown too often or too deep are replaced by references. Which
//! object is "the same" is decided by identity, so the graph is kept here as an arena of nodes
//! whose index is their identity.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use crate::dotnet::error::{DnError, DnResult};
use crate::dotnet::reader::{Codec, DnReader};
use crate::json::Json;

/// The .NET Framework cannot allocate an object larger than 2 GB.
pub const MAXIMUM_OBJECT_SIZE: u64 = 1 << 31;
/// The memory size of an array element that is a reference.
pub const REFERENCE_SIZE: u64 = 8;
/// The largest number of dimensions of a rectangular array.
pub const MAXIMUM_RANK: i32 = 32;
/// The number of nulls that the null run records of one stream may expand to in total.
pub const NULL_RUN_BUDGET: u64 = 1 << 24;
/// The number of values that references may add to the output by showing an object again.
pub const OUTPUT_BUDGET: u64 = 1 << 24;
/// The number of containers that one entry of the output may nest.
pub const NESTING_LIMIT: usize = 100;

/// The identity of a value in the graph.
pub type Id = u32;

/// The node of `None`, which every graph has.
const NONE: Id = 0;

#[derive(Clone, Debug)]
pub struct Record {
    /// The name of the class of the record.
    pub kind: &'static str,
    /// The public attributes in the order of their assignment.
    pub fields: Vec<(&'static str, Id)>,
    pub object_id: Option<u32>,
    refcount: u32,
    /// For the null records: the number of nulls that the record stands for.
    null_count: Option<u64>,
}

#[derive(Clone, Debug)]
pub enum Node {
    None,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<Id>),
    Dict(Box<IndexMap<String, Id>>),
    Record(Box<Record>),
    /// A member of an `IntEnum`: the name of the class and the name of the member.
    Enum(&'static str, &'static str),
    /// A value of `MsgFlags`.
    MsgFlags(u32),
    /// A `datetime`, as JSON shows it.
    DateTime(String),
    /// A `timedelta` in microseconds; it has no representation in JSON.
    TimeDelta(f64),
    /// `Reference`: stands in for an object that is shown elsewhere.
    Reference(u32),
}

const BINARY_TYPE_CODES: [&str; 8] =
    ["Primitive", "String", "Object", "SystemClass", "Class", "ObjectArray", "StringArray", "PrimitiveArray"];

const BINARY_ARRAY_TYPES: [&str; 6] =
    ["Single", "Jagged", "Rectangular", "SingleOffset", "JaggedOffset", "RectangularOffset"];

fn primitive_type_name(code: u8) -> Option<&'static str> {
    Some(match code {
        0x01 => "Boolean",
        0x02 => "Byte",
        0x03 => "Char",
        0x05 => "Decimal",
        0x06 => "Double",
        0x07 => "Int16",
        0x08 => "Int32",
        0x09 => "Int64",
        0x0A => "SByte",
        0x0B => "Single",
        0x0C => "TimeSpan",
        0x0D => "DateTime",
        0x0E => "UInt16",
        0x0F => "UInt32",
        0x10 => "UInt64",
        0x11 => "Null",
        0x12 => "LengthPrefixedString",
        _ => return None,
    })
}

/// `PrimitiveTypeSize`.
fn primitive_type_size(code: u8) -> u64 {
    match code {
        0x01 | 0x02 | 0x0A => 1,
        0x03 | 0x07 | 0x0E => 2,
        0x08 | 0x0B | 0x0F => 4,
        0x05 => 16,
        _ => 8,
    }
}

pub const MSG_FLAGS: &[(&str, u32)] = &[
    ("NoArgs", 0x00000001),
    ("ArgsInline", 0x00000002),
    ("ArgsIsArray", 0x00000004),
    ("ArgsInArray", 0x00000008),
    ("NoContext", 0x00000010),
    ("ContextInline", 0x00000020),
    ("ContextInArray", 0x00000040),
    ("MethodSignatureInArray", 0x00000080),
    ("PropertiesInArray", 0x00000100),
    ("NoReturnValue", 0x00000200),
    ("ReturnValueVoid", 0x00000400),
    ("ReturnValueInline", 0x00000800),
    ("ReturnValueInArray", 0x00001000),
    ("ExceptionInArray", 0x00002000),
    ("GenericMethod", 0x00008000),
];

/// The date of a `DateTime` value as Python formats it with `isoformat(' ', 'seconds')`.
pub(crate) fn format_date_time(raw: u64) -> DnResult<String> {
    let kind = raw >> 62;
    let ticks = raw & ((1u64 << 62) - 1);
    let seconds = ticks / 10_000_000;
    let days = (seconds / 86400) as i64;
    // datetime.max is the last day of the year 9999.
    if days > 3_652_058 {
        return Err(DnError::Overflow("date value out of range".into()));
    }
    // Days since 0001-01-01 to a date of the proleptic Gregorian calendar.
    let z = days + 306;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    let rest = seconds % 86400;
    let mut text =
        format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", year, month, day, rest / 3600, rest / 60 % 60, rest % 60);
    let offset = match kind {
        1 => Some(0),
        2 => Some(chrono::Local::now().offset().local_minus_utc()),
        _ => None,
    };
    if let Some(offset) = offset {
        let sign = if offset < 0 { '-' } else { '+' };
        let offset = offset.unsigned_abs();
        text.push_str(&format!("{}{:02}:{:02}", sign, offset / 3600, offset / 60 % 60));
        if offset % 60 != 0 {
            text.push_str(&format!(":{:02}", offset % 60));
        }
    }
    Ok(text)
}

/// Where a reference to a later object is stored when that object arrives.
#[derive(Clone, Debug)]
enum Slot {
    Dict(Id, String),
    List(Id, usize),
}

/// The member names and member types of a class record that states them.
struct Layout {
    names: Vec<String>,
    codes: Vec<u8>,
    /// For a primitive member: its type.
    primitives: Vec<u8>,
}

#[derive(Default)]
struct Context {
    object_catalogue: HashMap<u32, Id>,
    unresolved_references: HashMap<u32, Vec<(u64, Slot)>>,
    null_run_budget: u64,
    unfinished: HashSet<u32>,
    completed: Vec<Id>,
    subscriptions: Vec<(u32, u64)>,
    libraries: Vec<Id>,
    class_layouts: HashMap<u32, Rc<Layout>>,
    next_token: u64,
}

/// What `BinaryFormatterParser` is asked to do.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub keep_meta: bool,
    pub dereference: bool,
    pub ignore_errors: bool,
}

impl Default for Options {
    fn default() -> Options {
        Options { keep_meta: false, dereference: true, ignore_errors: false }
    }
}

/// The number of Python stack frames at which the reference implementation fails with a
/// `RecursionError`, counted from the frame of the parser. The true number depends on how the
/// parser was called.
const FRAME_LIMIT: usize = 960;

struct Parser<'a> {
    reader: DnReader<'a>,
    nodes: Vec<Node>,
    context: Context,
    warnings: Vec<String>,
    frames: usize,
}

type Parse<'a> = fn(&mut Parser<'a>, Id) -> DnResult<()>;

impl<'a> Parser<'a> {
    fn alloc(&mut self, node: Node) -> Id {
        self.nodes.push(node);
        (self.nodes.len() - 1) as Id
    }

    fn int(&mut self, value: impl Into<i64>) -> Id {
        self.alloc(Node::Int(value.into()))
    }

    fn text(&mut self, value: String) -> Id {
        self.alloc(Node::Str(value))
    }

    fn record(&self, id: Id) -> &Record {
        match &self.nodes[id as usize] {
            Node::Record(record) => record,
            _ => unreachable!("the node is a record"),
        }
    }

    fn record_mut(&mut self, id: Id) -> &mut Record {
        match &mut self.nodes[id as usize] {
            Node::Record(record) => record,
            _ => unreachable!("the node is a record"),
        }
    }

    /// Sets a public attribute of a record.
    fn set(&mut self, record: Id, name: &'static str, value: Id) {
        let fields = &mut self.record_mut(record).fields;
        match fields.iter_mut().find(|(key, _)| *key == name) {
            Some(field) => field.1 = value,
            None => fields.push((name, value)),
        }
    }

    fn field(&self, record: Id, name: &str) -> Option<Id> {
        self.record(record).fields.iter().find(|(key, _)| *key == name).map(|(_, value)| *value)
    }

    fn set_object_id(&mut self, record: Id, value: u32) {
        self.record_mut(record).object_id = Some(value);
        self.context.unfinished.insert(value);
    }

    /// `Record.unpack`: the value that a record stands for.
    fn unpack(&self, id: Id) -> Id {
        unpack(&self.nodes, id)
    }

    fn enter(&mut self, frames: usize) -> DnResult<()> {
        self.frames += frames;
        if self.frames > FRAME_LIMIT {
            return Err(DnError::Recursion("maximum recursion depth exceeded".into()));
        }
        Ok(())
    }

    /// Creates a record of the given class and parses it: `Record.__init__`.
    fn construct(&mut self, kind: &'static str, parse: Parse<'a>) -> DnResult<Id> {
        let null_count = if kind == "Null" { Some(1) } else { None };
        let id = self.alloc(Node::Record(Box::new(Record {
            kind,
            fields: Vec::new(),
            object_id: None,
            refcount: 0,
            null_count,
        })));
        let frames = self.frames;
        let result = self.enter(3).and_then(|_| parse(self, id));
        self.frames = frames;
        let object_id = self.record(id).object_id;
        if let Some(object_id) = object_id {
            self.context.unfinished.remove(&object_id);
        }
        result?;
        if let Some(object_id) = object_id {
            self.context.object_catalogue.insert(object_id, id);
            self.context.completed.push(id);
            if let Some(waiting) = self.context.unresolved_references.remove(&object_id) {
                for (_, slot) in waiting {
                    self.record_mut(id).refcount += 1;
                    let value = self.unpack(id);
                    self.store(&slot, value);
                }
            }
        }
        Ok(id)
    }

    fn store(&mut self, slot: &Slot, value: Id) {
        match slot {
            Slot::Dict(dict, key) => {
                if let Node::Dict(items) = &mut self.nodes[*dict as usize] {
                    items.insert(key.clone(), value);
                }
            }
            Slot::List(list, index) => {
                if let Node::List(items) = &mut self.nodes[*list as usize] {
                    items[*index] = value;
                }
            }
        }
    }

    /// `RecordsByTypeCode[code](reader, context)`.
    fn record_by_code(&mut self, code: u8) -> DnResult<Id> {
        let (kind, parse): (&'static str, Parse<'a>) = match code {
            0x00 => ("SerializedStreamHeader", Self::parse_stream_header),
            0x01 => ("ClassWithId", Self::parse_class_with_id),
            0x02 => ("SystemClassWithMembers", Self::parse_system_class_with_members),
            0x03 => ("ClassWithMembers", Self::parse_class_with_members),
            0x04 => ("SystemClassWithMembersAndTypes", Self::parse_system_class_with_types),
            0x05 => ("ClassWithMembersAndTypes", Self::parse_class_with_types),
            0x06 => ("BinaryObjectString", Self::parse_object_string),
            0x07 => ("BinaryArray", Self::parse_binary_array),
            0x08 => ("MemberPrimitiveTyped", Self::parse_member_primitive_typed),
            0x09 => ("MemberReference", Self::parse_member_reference),
            0x0A => ("Null", Self::parse_nothing),
            0x0B => ("MessageEnd", Self::parse_nothing),
            0x0C => ("BinaryLibrary", Self::parse_binary_library),
            0x0D => ("ObjectNullMultiple256", Self::parse_null_multiple_256),
            0x0E => ("ObjectNullMultiple", Self::parse_null_multiple),
            0x0F => ("ArraySinglePrimitive", Self::parse_array_single_primitive),
            0x10 => ("ArraySingleObject", Self::parse_array_single_object),
            0x11 | 0x14 => ("ArraySingleString", Self::parse_array_single_object),
            0x15 => ("MethodCall", Self::parse_method_call),
            0x16 => ("MethodReturn", Self::parse_nothing),
            other => return Err(DnError::Key(other.to_string())),
        };
        self.construct(kind, parse)
    }

    /// `_next_record`: the record that stands for the next value. Libraries before it are kept
    /// in the context.
    fn next_record(&mut self) -> DnResult<Id> {
        let frames = self.frames;
        self.enter(1)?;
        let result = loop {
            let code = match self.reader.eu8() {
                Ok(code) => code,
                Err(error) => break Err(error),
            };
            match self.record_by_code(code) {
                Ok(record) if self.record(record).kind == "BinaryLibrary" => self.context.libraries.push(record),
                other => break other,
            }
        };
        self.frames = frames;
        result
    }

    fn string(&mut self) -> DnResult<Id> {
        let value = self.reader.read_dn_length_prefixed_string(Codec::Utf8)?;
        Ok(self.text(value))
    }

    fn u32(&mut self) -> DnResult<Id> {
        let value = self.reader.eu32()?;
        Ok(self.int(value))
    }

    /// `read_dn_count`: a count that must not be negative.
    fn count(&mut self, name: &str) -> DnResult<i32> {
        let count = self.reader.ei32()?;
        if count < 0 {
            return Err(self.reader.dn_error(format!("Invalid negative {} {}.", name, count)));
        }
        Ok(count)
    }

    fn primitive_type_code(&mut self) -> DnResult<u8> {
        let code = self.reader.eu8()?;
        match primitive_type_name(code) {
            Some(_) => Ok(code),
            None => Err(DnError::Value(format!("{} is not a valid PrimitiveTypeCode", code))),
        }
    }

    /// `read_dn_primitive_value_type`: the type of a primitive that is a value.
    fn primitive_value_type(&mut self) -> DnResult<u8> {
        let code = self.primitive_type_code()?;
        if code == 0x11 || code == 0x12 {
            let name = primitive_type_name(code).unwrap_or_default();
            return Err(self.reader.dn_error(format!("Invalid type {} for a primitive value.", name)));
        }
        Ok(code)
    }

    fn primitive_enum(&mut self, code: u8) -> Id {
        self.alloc(Node::Enum("PrimitiveTypeCode", primitive_type_name(code).unwrap_or_default()))
    }

    /// `read_dn_primitive_type`: the value of a primitive of the given type.
    fn primitive(&mut self, code: u8) -> DnResult<Id> {
        let reader = &mut self.reader;
        let node = match code {
            0x01 => Node::Bool(reader.eu8()? != 0),
            0x02 => Node::Int(reader.eu8()? as i64),
            // The reference reads a character as one byte, see bugs/dotnet.md.
            0x03 => Node::Str((reader.eu8()? as char).to_string()),
            0x05 | 0x12 => Node::Str(reader.read_dn_length_prefixed_string(Codec::Utf8)?),
            0x06 => Node::Float(reader.f64()?),
            0x07 => Node::Int(reader.i16()? as i64),
            0x08 => Node::Int(reader.i32()? as i64),
            0x09 => Node::Int(reader.i64()?),
            0x0A => Node::Int(reader.i8()? as i64),
            0x0B => Node::Float(reader.f32()? as f64),
            0x0C => Node::TimeDelta(0.1 * reader.i64()? as f64),
            0x0D => Node::DateTime(format_date_time(reader.eu64()?)?),
            0x0E => Node::Int(reader.u16()? as i64),
            0x0F => Node::Int(reader.u32()? as i64),
            0x10 => Node::UInt(reader.eu64()?),
            _ => return Ok(NONE),
        };
        Ok(self.alloc(node))
    }

    /// `_deref`: the target of a member reference, if it is complete; otherwise the reference
    /// stays and waits for its target.
    fn deref(&mut self, value: Id, slot: Slot) -> Id {
        let id_ref = match &self.nodes[value as usize] {
            Node::Record(record) if record.kind == "MemberReference" => {
                match record.fields.first().map(|(_, id)| &self.nodes[*id as usize]) {
                    Some(Node::Int(id_ref)) => *id_ref as u32,
                    _ => return value,
                }
            }
            _ => return value,
        };
        if self.context.unfinished.contains(&id_ref) {
            return value;
        }
        if let Some(target) = self.context.object_catalogue.get(&id_ref) {
            return self.unpack(*target);
        }
        let token = self.context.next_token;
        self.context.next_token += 1;
        self.context.unresolved_references.entry(id_ref).or_default().push((token, slot));
        self.context.subscriptions.push((id_ref, token));
        value
    }

    fn parse_nothing(&mut self, _: Id) -> DnResult<()> {
        Ok(())
    }

    fn parse_stream_header(&mut self, record: Id) -> DnResult<()> {
        for name in ["RootId", "HeadId", "MajorVersion", "MinorVersion"] {
            let value = self.u32()?;
            self.set(record, name, value);
        }
        Ok(())
    }

    fn parse_class_type_info(&mut self, record: Id) -> DnResult<()> {
        let name = self.string()?;
        self.set(record, "TypeName", name);
        let library = self.u32()?;
        self.set(record, "LibraryId", library);
        Ok(())
    }

    fn parse_class_info(&mut self, record: Id) -> DnResult<()> {
        let name = self.string()?;
        self.set(record, "ClassName", name);
        let count = self.reader.eu32()?;
        let mut members = Vec::new();
        for _ in 0..count {
            members.push(self.string()?);
        }
        let members = self.alloc(Node::List(members));
        self.set(record, "Members", members);
        Ok(())
    }

    /// `_binary_type`: the additional information for a type code.
    fn binary_type(&mut self, code: u8) -> DnResult<(Id, u8)> {
        match code {
            0 => {
                let primitive = self.primitive_value_type()?;
                Ok((self.primitive_enum(primitive), primitive))
            }
            3 => Ok((self.string()?, 0)),
            4 => {
                let frames = self.frames;
                let info = self.enter(1).and_then(|_| self.construct("ClassTypeInfo", Self::parse_class_type_info));
                self.frames = frames;
                Ok((info?, 0))
            }
            7 => {
                let primitive = self.primitive_type_code()?;
                Ok((self.primitive_enum(primitive), primitive))
            }
            _ => Ok((NONE, 0)),
        }
    }

    fn binary_type_code(&mut self, code: u8) -> DnResult<Id> {
        match BINARY_TYPE_CODES.get(code as usize) {
            Some(name) => Ok(self.alloc(Node::Enum("BinaryTypeCode", name))),
            None => Err(DnError::Value(format!("{} is not a valid BinaryTypeCode", code))),
        }
    }

    /// `ClassRecord._parse_values`: the values of the members of a class.
    fn parse_values(&mut self, record: Id, layout: Rc<Layout>) -> DnResult<()> {
        let frames = self.frames;
        let result = self.enter(1).and_then(|_| self.parse_values_inner(record, &layout));
        self.frames = frames;
        result
    }

    fn parse_values_inner(&mut self, record: Id, layout: &Layout) -> DnResult<()> {
        let members = self.alloc(Node::Dict(Box::default()));
        for (index, name) in layout.names.iter().enumerate() {
            let value = if layout.codes[index] == 0 {
                self.primitive(layout.primitives[index])?
            } else {
                let frames = self.frames;
                let next = self.enter(1).and_then(|_| self.next_record());
                self.frames = frames;
                let value = self.unpack(next?);
                self.deref(value, Slot::Dict(members, name.clone()))
            };
            if let Node::Dict(items) = &mut self.nodes[members as usize] {
                items.insert(name.clone(), value);
            }
        }
        self.set(record, "Members", members);
        Ok(())
    }

    /// `ClassWithTypes._parse_class`.
    fn parse_class(&mut self, record: Id, library: bool) -> DnResult<()> {
        self.enter(1)?;
        let object_id = self.reader.eu32()?;
        self.set_object_id(record, object_id);
        let info = self.construct("ClassInfo", Self::parse_class_info)?;
        self.set(record, "ClassInfo", info);
        let names: Vec<String> = match self.field(info, "Members").map(|id| &self.nodes[id as usize]) {
            Some(Node::List(items)) => items
                .iter()
                .map(|id| match &self.nodes[*id as usize] {
                    Node::Str(name) => name.clone(),
                    _ => String::new(),
                })
                .collect(),
            _ => Vec::new(),
        };
        // MemberTypeInfo
        let types = self.alloc(Node::Record(Box::new(Record {
            kind: "MemberTypeInfo",
            fields: Vec::new(),
            object_id: None,
            refcount: 0,
            null_count: None,
        })));
        let mut codes = Vec::with_capacity(names.len());
        let mut code_nodes = Vec::with_capacity(names.len());
        for _ in 0..names.len() {
            let code = self.reader.u8fast()?;
            code_nodes.push(self.binary_type_code(code)?);
            codes.push(code);
        }
        let code_list = self.alloc(Node::List(code_nodes));
        self.set(types, "TypeCodes", code_list);
        let mut primitives = Vec::with_capacity(names.len());
        let mut infos = Vec::with_capacity(names.len());
        for code in &codes {
            let (info, primitive) = self.binary_type(*code)?;
            infos.push(info);
            primitives.push(primitive);
        }
        let info_list = self.alloc(Node::List(infos));
        self.set(types, "TypeInfos", info_list);
        self.set(record, "MemberTypeInfo", types);
        if library {
            let library = self.u32()?;
            self.set(record, "LibraryId", library);
        }
        let layout = Rc::new(Layout { names, codes, primitives });
        self.context.class_layouts.insert(object_id, layout.clone());
        self.parse_values(record, layout)
    }

    fn parse_class_with_types(&mut self, record: Id) -> DnResult<()> {
        self.parse_class(record, true)
    }

    fn parse_system_class_with_types(&mut self, record: Id) -> DnResult<()> {
        self.parse_class(record, false)
    }

    fn parse_class_with_members(&mut self, record: Id) -> DnResult<()> {
        self.parse_system_class_with_members(record)?;
        let library = self.u32()?;
        self.set(record, "LibraryId", library);
        Ok(())
    }

    fn parse_system_class_with_members(&mut self, record: Id) -> DnResult<()> {
        let object_id = self.reader.eu32()?;
        self.set_object_id(record, object_id);
        let info = self.construct("ClassInfo", Self::parse_class_info)?;
        self.set(record, "ClassInfo", info);
        Ok(())
    }

    fn parse_class_with_id(&mut self, record: Id) -> DnResult<()> {
        let object_id = self.reader.eu32()?;
        self.set_object_id(record, object_id);
        let layout_id = self.reader.eu32()?;
        let metadata = self.int(layout_id);
        self.set(record, "MetadataId", metadata);
        let Some(layout) = self.context.class_layouts.get(&layout_id).cloned() else {
            return Err(self.reader.dn_error(format!(
                "The class layout {} is unknown; no class record with member types has this id.",
                layout_id
            )));
        };
        self.parse_values(record, layout)
    }

    fn parse_binary_library(&mut self, record: Id) -> DnResult<()> {
        let library = self.u32()?;
        self.set(record, "LibraryId", library);
        let name = self.string()?;
        self.set(record, "LibraryName", name);
        Ok(())
    }

    fn parse_object_string(&mut self, record: Id) -> DnResult<()> {
        let object_id = self.reader.eu32()?;
        self.set_object_id(record, object_id);
        let value = self.string()?;
        self.set(record, "Value", value);
        Ok(())
    }

    fn parse_member_reference(&mut self, record: Id) -> DnResult<()> {
        let id_ref = self.u32()?;
        self.set(record, "IdRef", id_ref);
        Ok(())
    }

    fn parse_null_multiple_256(&mut self, record: Id) -> DnResult<()> {
        let count = self.reader.eu8()?;
        self.record_mut(record).null_count = Some(count as u64);
        let node = self.int(count);
        self.set(record, "NullCount", node);
        Ok(())
    }

    fn parse_null_multiple(&mut self, record: Id) -> DnResult<()> {
        let count = self.reader.eu32()?;
        self.record_mut(record).null_count = Some(count as u64);
        let node = self.int(count);
        self.set(record, "NullCount", node);
        Ok(())
    }

    fn parse_member_primitive_typed(&mut self, record: Id) -> DnResult<()> {
        let code = self.primitive_type_code()?;
        let kind = self.primitive_enum(code);
        self.set(record, "Type", kind);
        let value = self.primitive(code)?;
        self.set(record, "Value", value);
        Ok(())
    }

    /// `_nested`: the elements as rows of rows for an array of several dimensions.
    fn nested(&mut self, elements: Id, lengths: &[u64]) -> Id {
        let empty = match &self.nodes[elements as usize] {
            Node::List(items) => items.is_empty(),
            Node::Bytes(data) => data.is_empty(),
            _ => true,
        };
        if empty || lengths.len() < 2 {
            return elements;
        }
        let width = (lengths[lengths.len() - 1] as usize).max(1);
        let mut rows: Vec<Id> = match self.nodes[elements as usize].clone() {
            Node::List(items) => {
                let chunks: Vec<Vec<Id>> = items.chunks(width).map(<[Id]>::to_vec).collect();
                chunks.into_iter().map(|chunk| self.alloc(Node::List(chunk))).collect()
            }
            Node::Bytes(data) => {
                let chunks: Vec<Vec<u8>> = data.chunks(width).map(<[u8]>::to_vec).collect();
                chunks.into_iter().map(|chunk| self.alloc(Node::Bytes(chunk))).collect()
            }
            _ => Vec::new(),
        };
        for length in lengths[1..lengths.len() - 1].iter().rev() {
            let chunks: Vec<Vec<Id>> = rows.chunks((*length as usize).max(1)).map(<[Id]>::to_vec).collect();
            rows = chunks.into_iter().map(|chunk| self.alloc(Node::List(chunk))).collect();
        }
        self.alloc(Node::List(rows))
    }

    /// `ArrayRecord._parse_elements`.
    fn parse_elements(&mut self, record: Id, lengths: &[u64], primitive: Option<u8>) -> DnResult<()> {
        self.enter(1)?;
        let mut count: u128 = 1;
        for length in lengths {
            count = count.saturating_mul(*length as u128);
        }
        let size = primitive.map(primitive_type_size).unwrap_or(REFERENCE_SIZE);
        if count.saturating_mul(size as u128) > MAXIMUM_OBJECT_SIZE as u128 {
            let kind = self.record(record).kind;
            return Err(self.reader.dn_error(format!(
                "{} of {} elements with {} bytes each exceeds the .NET object size limit of {} bytes.",
                kind, count, size, MAXIMUM_OBJECT_SIZE
            )));
        }
        let count = count as u64;
        match primitive {
            None => {
                let (elements, references) = self.read_element_records(record, count)?;
                let elements = self.alloc(Node::List(elements));
                let values = self.nested(elements, lengths);
                self.set(record, "Value", values);
                // _resolve_references
                let strides: Vec<u64> = (1..lengths.len()).map(|k| lengths[k..].iter().product()).collect();
                for reference in references {
                    let mut row = values;
                    let mut index = reference;
                    for stride in &strides {
                        let outer = index / (*stride as usize).max(1);
                        index %= (*stride as usize).max(1);
                        row = match &self.nodes[row as usize] {
                            Node::List(items) => items[outer],
                            _ => row,
                        };
                    }
                    let current = match &self.nodes[row as usize] {
                        Node::List(items) => items[index],
                        _ => continue,
                    };
                    let value = self.deref(current, Slot::List(row, index));
                    self.store(&Slot::List(row, index), value);
                }
            }
            Some(0x02) => {
                let data = self.reader.read(Some(count as usize)).to_vec();
                let elements = self.alloc(Node::Bytes(data));
                let values = self.nested(elements, lengths);
                self.set(record, "Value", values);
            }
            Some(primitive) => {
                let mut elements = Vec::new();
                for _ in 0..count {
                    elements.push(self.primitive(primitive)?);
                }
                let elements = self.alloc(Node::List(elements));
                let values = self.nested(elements, lengths);
                self.set(record, "Value", values);
            }
        }
        Ok(())
    }

    /// `_read_element_records`: the elements of an array of references, and the positions of
    /// those that are member references.
    fn read_element_records(&mut self, record: Id, count: u64) -> DnResult<(Vec<Id>, Vec<usize>)> {
        let frames = self.frames;
        let result = self.enter(2).and_then(|_| self.read_element_records_inner(record, count));
        self.frames = frames;
        result
    }

    fn read_element_records_inner(&mut self, record: Id, count: u64) -> DnResult<(Vec<Id>, Vec<usize>)> {
        let mut elements: Vec<Id> = Vec::new();
        let mut references = Vec::new();
        let mut cut = false;
        let mut position = 0u64;
        while position < count {
            let next = self.next_record()?;
            let element = self.record(next);
            let null_count = element.null_count;
            let slots = match null_count {
                Some(nulls) => nulls.min(count - position),
                None => 1,
            };
            position += slots;
            if cut {
                continue;
            }
            if null_count.is_none() {
                if element.kind == "MemberReference" {
                    references.push(elements.len());
                }
                elements.push(self.unpack(next));
                continue;
            }
            let nulls = if element.kind == "Null" {
                slots
            } else {
                let expanded = slots.min(self.context.null_run_budget);
                self.context.null_run_budget -= expanded;
                expanded
            };
            elements.resize(elements.len() + nulls as usize, NONE);
            if nulls < slots {
                cut = true;
                let array = self.record(record);
                let object_id = array.object_id.map(|id| id.to_string()).unwrap_or_else(|| "None".into());
                self.warnings.push(format!(
                    "{} with ObjectId {} declares {} elements; cut at index {} because null runs in this stream exceed {} nulls",
                    array.kind,
                    object_id,
                    count,
                    elements.len(),
                    NULL_RUN_BUDGET
                ));
            }
        }
        Ok((elements, references))
    }

    fn parse_binary_array(&mut self, record: Id) -> DnResult<()> {
        let object_id = self.reader.eu32()?;
        self.set_object_id(record, object_id);
        let kind = self.reader.eu8()?;
        let Some(kind_name) = BINARY_ARRAY_TYPES.get(kind as usize) else {
            return Err(DnError::Value(format!("{} is not a valid BinaryArrayType", kind)));
        };
        let node = self.alloc(Node::Enum("BinaryArrayType", kind_name));
        self.set(record, "BinaryArrayTypeEnum", node);
        let rank = self.count("array rank")?;
        let node = self.int(rank);
        self.set(record, "Rank", node);
        let rectangular = kind_name.starts_with("Rectangular");
        if rank == 0 {
            return Err(self.reader.dn_error("Invalid array rank 0."));
        }
        if rectangular && rank > MAXIMUM_RANK {
            return Err(self.reader.dn_error(format!(
                "Invalid rank {} of a rectangular array; .NET allows at most {}.",
                rank, MAXIMUM_RANK
            )));
        }
        let mut lengths = Vec::new();
        let mut nodes = Vec::new();
        for _ in 0..rank {
            let length = self.count("array length")?;
            lengths.push(length as u64);
            nodes.push(self.int(length));
        }
        let node = self.alloc(Node::List(nodes));
        self.set(record, "Lengths", node);
        let mut bounds = Vec::new();
        if kind_name.ends_with("Offset") {
            for _ in 0..rank {
                let bound = self.reader.ei32()?;
                bounds.push(self.int(bound));
            }
        }
        let node = self.alloc(Node::List(bounds));
        self.set(record, "LowerBounds", node);
        let code = self.reader.eu8()?;
        let node = self.binary_type_code(code)?;
        self.set(record, "TypeEnum", node);
        let (info, primitive) = self.binary_type(code)?;
        self.set(record, "AdditionalTypeInfo", info);
        if !rectangular {
            lengths.truncate(1);
        }
        self.parse_elements(record, &lengths, if code == 0 { Some(primitive) } else { None })
    }

    fn parse_array_single_object(&mut self, record: Id) -> DnResult<()> {
        let object_id = self.reader.eu32()?;
        self.set_object_id(record, object_id);
        let length = self.count("array length")?;
        let node = self.int(length);
        self.set(record, "Length", node);
        self.parse_elements(record, &[length as u64], None)
    }

    fn parse_array_single_primitive(&mut self, record: Id) -> DnResult<()> {
        let object_id = self.reader.eu32()?;
        self.set_object_id(record, object_id);
        let length = self.count("array length")?;
        let node = self.int(length);
        self.set(record, "Length", node);
        let primitive = self.primitive_value_type()?;
        let node = self.primitive_enum(primitive);
        self.set(record, "PrimitiveType", node);
        self.parse_elements(record, &[length as u64], Some(primitive))
    }

    /// `read_dn_string_value_with_code`.
    fn string_with_code(&mut self) -> DnResult<Id> {
        let code = self.reader.u8fast()?;
        if code != 18 {
            return Err(self.reader.dn_error(format!("Invalid type {} for string value with code.", code)));
        }
        self.string()
    }

    fn parse_method_call(&mut self, record: Id) -> DnResult<()> {
        let flags = self.reader.eu32()?;
        let node = self.alloc(Node::MsgFlags(flags));
        self.set(record, "MessageEnum", node);
        let name = self.string_with_code()?;
        self.set(record, "MethodName", name);
        let name = self.string_with_code()?;
        self.set(record, "TypeName", name);
        let context = if flags & 0x10 != 0 { NONE } else { self.string_with_code()? };
        self.set(record, "CallContext", context);
        let args = if flags & 1 != 0 { NONE } else { self.construct("ArrayOfValueWithCode", Self::parse_array_of_value_with_code)? };
        self.set(record, "Args", args);
        Ok(())
    }

    fn parse_array_of_value_with_code(&mut self, record: Id) -> DnResult<()> {
        let length = self.reader.eu32()?;
        let node = self.int(length);
        self.set(record, "Length", node);
        let values = self.alloc(Node::List(Vec::new()));
        self.set(record, "ListOfValues", values);
        let types = self.alloc(Node::List(Vec::new()));
        self.set(record, "ListOfTypes", types);
        for _ in 0..length {
            let code = self.primitive_type_code()?;
            let kind = self.primitive_enum(code);
            if let Node::List(items) = &mut self.nodes[types as usize] {
                items.push(kind);
            }
            let value = self.primitive(code)?;
            if let Node::List(items) = &mut self.nodes[values as usize] {
                items.push(value);
            }
        }
        Ok(())
    }

    /// `Context.abandon_record`: withdraws the references to later objects that the record
    /// being read still waits for.
    fn abandon_record(&mut self) {
        for (object_id, token) in std::mem::take(&mut self.context.subscriptions) {
            if let Some(waiting) = self.context.unresolved_references.get_mut(&object_id) {
                waiting.retain(|(t, _)| *t != token);
                if waiting.is_empty() {
                    self.context.unresolved_references.remove(&object_id);
                }
            }
        }
    }
}

fn unpack(nodes: &[Node], id: Id) -> Id {
    let mut id = id;
    loop {
        match &nodes[id as usize] {
            Node::Record(record) => {
                if record.null_count.is_some() {
                    return NONE;
                }
                match record.fields.iter().find(|(name, _)| *name == "Value") {
                    Some((_, value)) => id = *value,
                    None => return id,
                }
            }
            _ => return id,
        }
    }
}

/// The result of `BinaryFormatterParser`: a list of records or of their values.
pub struct Deserialized {
    pub nodes: Vec<Node>,
    /// The entries of the list.
    pub entries: Vec<Id>,
    /// The warnings that the parser logged.
    pub warnings: Vec<String>,
}

fn is_container(node: &Node) -> bool {
    matches!(node, Node::List(_) | Node::Dict(_) | Node::Record(_))
}

fn is_text(node: &Node) -> bool {
    matches!(node, Node::Str(_) | Node::Bytes(_))
}

/// `len` of a string or byte string.
fn text_len(node: &Node) -> u64 {
    match node {
        Node::Str(text) => text.chars().count() as u64,
        Node::Bytes(data) => data.len() as u64,
        _ => 0,
    }
}

/// `_is_referable`: whether the value is a distinct object of the record that it belongs to.
fn is_referable(node: &Node) -> bool {
    is_container(node) || is_text(node) && text_len(node) > 1
}

fn member_count(node: &Node) -> u64 {
    match node {
        Node::List(items) => items.len() as u64,
        Node::Dict(items) => items.len() as u64,
        Node::Record(record) => record.fields.len() as u64,
        _ => 0,
    }
}

/// The member of a container at a position, with its current value.
fn member_at(node: &Node, position: usize) -> Option<Id> {
    match node {
        Node::List(items) => items.get(position).copied(),
        Node::Dict(items) => items.get_index(position).map(|(_, value)| *value),
        Node::Record(record) => record.fields.get(position).map(|(_, value)| *value),
        _ => None,
    }
}

fn set_member(node: &mut Node, position: usize, value: Id) {
    match node {
        Node::List(items) => items[position] = value,
        Node::Dict(items) => {
            if let Some((_, slot)) = items.get_index_mut(position) {
                *slot = value;
            }
        }
        Node::Record(record) => record.fields[position].1 = value,
        _ => {}
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Select {
    Container,
    Text,
    ContainerOrText,
}

impl Select {
    fn accepts(self, node: &Node) -> bool {
        match self {
            Select::Container => is_container(node),
            Select::Text => is_text(node),
            Select::ContainerOrText => is_container(node) || is_text(node),
        }
    }
}

/// `_members` as a cursor: the next member of the container at or behind the position whose
/// type is selected.
fn next_member(nodes: &[Node], container: Id, position: &mut usize, select: Select) -> Option<(usize, Id)> {
    loop {
        let child = member_at(&nodes[container as usize], *position)?;
        let at = *position;
        *position += 1;
        if select.accepts(&nodes[child as usize]) {
            return Some((at, child));
        }
    }
}

impl Deserialized {
    fn reference(&mut self, object_id: u32) -> Id {
        self.nodes.push(Node::Reference(object_id));
        (self.nodes.len() - 1) as Id
    }

    fn object_id_of(&self, record: Id) -> u32 {
        match &self.nodes[record as usize] {
            Node::Record(record) => record.object_id.unwrap_or(0),
            _ => 0,
        }
    }

    /// `_cut_cycles`: replaces every reference to an enclosing object by a `Reference`.
    /// Returns every container that the entries hold, each after all containers in it.
    fn cut_cycles(&mut self, owners: &HashMap<Id, Id>) -> DnResult<Vec<Id>> {
        let mut path: HashSet<Id> = HashSet::new();
        let mut done: HashSet<Id> = HashSet::new();
        let mut order = Vec::new();
        for root in self.entries.clone() {
            if !is_container(&self.nodes[root as usize]) || done.contains(&root) {
                continue;
            }
            path.insert(root);
            let mut stack: Vec<(Id, usize)> = vec![(root, 0)];
            while let Some((node, mut position)) = stack.last().copied() {
                let mut descend = None;
                while let Some((at, child)) = next_member(&self.nodes, node, &mut position, Select::Container) {
                    if done.contains(&child) {
                        continue;
                    }
                    if path.contains(&child) {
                        let owner = owners.get(&child).ok_or_else(|| DnError::Key(child.to_string()))?;
                        let reference = self.reference(self.object_id_of(*owner));
                        set_member(&mut self.nodes[node as usize], at, reference);
                        continue;
                    }
                    descend = Some(child);
                    break;
                }
                if let Some(last) = stack.last_mut() {
                    last.1 = position;
                }
                match descend {
                    Some(child) => {
                        path.insert(child);
                        stack.push((child, 0));
                    }
                    None => {
                        stack.pop();
                        path.remove(&node);
                        done.insert(node);
                        order.push(node);
                    }
                }
            }
        }
        Ok(order)
    }

    fn top_level_size(&self, entry: Id) -> u64 {
        let node = &self.nodes[entry as usize];
        if is_text(node) {
            text_len(node)
        } else {
            1
        }
    }

    /// `_shared_size`: the number of values when every object shows in full once.
    fn shared_size(&self, order: &[Id]) -> u64 {
        let listed: HashSet<Id> = self.entries.iter().copied().collect();
        let mut counted: HashSet<Id> = HashSet::new();
        let mut size: u64 = self.entries.iter().map(|entry| self.top_level_size(*entry)).sum();
        for node in order {
            size += member_count(&self.nodes[*node as usize]);
            let mut position = 0;
            while let Some((_, text)) = next_member(&self.nodes, *node, &mut position, Select::Text) {
                let value = &self.nodes[text as usize];
                if is_referable(value) {
                    if listed.contains(&text) || counted.contains(&text) {
                        continue;
                    }
                    counted.insert(text);
                }
                size = (size + text_len(value)).wrapping_sub(1);
            }
        }
        size
    }

    /// `_expanded_size`: the number of values when every reference shows its object in full,
    /// counted up to the limit.
    fn expanded_size(&self, order: &[Id], limit: u64) -> DnResult<u64> {
        let mut sizes: HashMap<Id, u64> = HashMap::new();
        for node in order {
            // The size can fall below zero in between: an empty string counts as minus one.
            let mut size = 1 + member_count(&self.nodes[*node as usize]) as i128;
            let mut position = 0;
            while let Some((_, value)) = next_member(&self.nodes, *node, &mut position, Select::ContainerOrText) {
                let child = &self.nodes[value as usize];
                let add = if is_container(child) {
                    *sizes.get(&value).ok_or_else(|| DnError::Key(value.to_string()))?
                } else {
                    text_len(child)
                };
                size += add as i128 - 1;
            }
            sizes.insert(*node, size.min(limit as i128).max(0) as u64);
        }
        let mut total = 0u64;
        for entry in &self.entries {
            total += if is_container(&self.nodes[*entry as usize]) {
                *sizes.get(entry).ok_or_else(|| DnError::Key(entry.to_string()))?
            } else {
                self.top_level_size(*entry)
            };
            if total >= limit {
                return Ok(limit);
            }
        }
        Ok(total)
    }

    /// `_bound_output`: bounds the size and the nesting depth of the entries.
    fn bound_output(&mut self, order: &[Id], owners: &HashMap<Id, Id>, keep_meta: bool) -> DnResult<()> {
        let shared = self.shared_size(order);
        let share = self.expanded_size(order, shared + OUTPUT_BUDGET + 1)?.wrapping_sub(shared) as i64
            > OUTPUT_BUDGET as i64;
        let select = if share { Select::ContainerOrText } else { Select::Container };
        let mut listed: HashSet<Id> = self.entries.iter().copied().collect();
        let mut shown: HashSet<Id> = HashSet::new();
        let mut walked: HashSet<Id> = HashSet::new();
        let mut repeats = 0u64;
        let mut nested = 0u64;
        let mut k = 0;
        while k < self.entries.len() {
            let entry = self.entries[k];
            k += 1;
            if !is_container(&self.nodes[entry as usize]) || share && walked.contains(&entry) {
                continue;
            }
            walked.insert(entry);
            shown.insert(entry);
            let mut stack: Vec<(Id, usize, usize)> = vec![(entry, 0, 0)];
            while let Some((node, mut position, depth)) = stack.last().copied() {
                let mut descend = None;
                while let Some((at, child)) = next_member(&self.nodes, node, &mut position, select) {
                    let child_is_container = is_container(&self.nodes[child as usize]);
                    if let Some(owner) = owners.get(&child).copied() {
                        if owner != node {
                            if share && shown.contains(&child) {
                                let reference = self.reference(self.object_id_of(owner));
                                set_member(&mut self.nodes[node as usize], at, reference);
                                repeats += 1;
                                continue;
                            }
                            if depth >= NESTING_LIMIT && child_is_container {
                                let reference = self.reference(self.object_id_of(owner));
                                set_member(&mut self.nodes[node as usize], at, reference);
                                shown.insert(child);
                                nested += 1;
                                let separate = if keep_meta { owner } else { child };
                                if listed.insert(separate) {
                                    self.entries.push(separate);
                                }
                                continue;
                            }
                        }
                        shown.insert(child);
                    }
                    if !child_is_container || share && walked.contains(&child) {
                        continue;
                    }
                    descend = Some(child);
                    break;
                }
                if let Some(last) = stack.last_mut() {
                    last.1 = position;
                }
                match descend {
                    Some(child) => {
                        walked.insert(child);
                        stack.push((child, 0, depth + 1));
                    }
                    None => {
                        stack.pop();
                    }
                }
            }
        }
        if repeats > 0 {
            self.warnings.push(format!(
                "Showing every reference in full would take more than {} values; an object shows as a reference after its first appearance.",
                OUTPUT_BUDGET
            ));
        }
        if nested > 0 {
            self.warnings.push(format!(
                "Objects nested more than {} levels deep show as a reference and as an entry of their own.",
                NESTING_LIMIT
            ));
        }
        Ok(())
    }

    /// `repr` of an entry that is a record: the name of its class.
    pub fn type_name(&self, id: Id) -> String {
        match &self.nodes[id as usize] {
            Node::Record(record) => record.kind.to_string(),
            other => python_type_name(other).to_string(),
        }
    }

    /// The bytes of an entry that is a byte string: `asbuffer`.
    pub fn as_bytes(&self, id: Id) -> Option<&[u8]> {
        match &self.nodes[id as usize] {
            Node::Bytes(data) => Some(data),
            _ => None,
        }
    }

    pub fn python_type_name(&self, id: Id) -> &'static str {
        python_type_name(&self.nodes[id as usize])
    }

    /// `struct_to_json` of a value, as far as the JSON writer accepts it.
    pub fn to_json(&self, id: Id) -> DnResult<Json> {
        Ok(match &self.nodes[id as usize] {
            Node::None => Json::Null,
            Node::Bool(value) => Json::Bool(*value),
            Node::Int(value) => Json::int(*value),
            Node::UInt(value) => Json::int(*value),
            Node::Float(value) => Json::Float(*value),
            Node::Str(value) => Json::Str(value.clone()),
            Node::Bytes(value) => Json::Bytes(value.clone()),
            Node::List(items) => {
                let mut list = Vec::with_capacity(items.len());
                for item in items {
                    list.push(if *item == NONE { Json::Null } else { self.to_json(*item)? });
                }
                Json::Array(list)
            }
            Node::Dict(items) => {
                let mut object = Vec::with_capacity(items.len());
                for (key, value) in items.iter() {
                    object.push((key.clone(), self.to_json(*value)?));
                }
                Json::Object(object)
            }
            Node::Record(record) => {
                let mut object = Vec::with_capacity(record.fields.len());
                for (key, value) in &record.fields {
                    object.push((key.to_string(), self.to_json(*value)?));
                }
                Json::Object(object)
            }
            Node::Enum(_, name) => Json::str(*name),
            Node::MsgFlags(value) => Json::Array(
                MSG_FLAGS.iter().filter(|(_, bit)| value & bit == *bit).map(|(name, _)| Json::str(*name)).collect(),
            ),
            Node::DateTime(text) => Json::Str(text.clone()),
            // The JSON writer of the reference has no conversion for a timedelta, see
            // bugs/dotnet.md.
            Node::TimeDelta(_) => return Err(DnError::Type("Object of type timedelta is not JSON serializable".into())),
            Node::Reference(id_ref) => Json::Object(vec![("IdRef".to_string(), Json::int(*id_ref))]),
        })
    }
}

fn python_type_name(node: &Node) -> &'static str {
    match node {
        Node::None => "NoneType",
        Node::Bool(_) => "bool",
        Node::Int(_) | Node::UInt(_) => "int",
        Node::Float(_) => "float",
        Node::Str(_) => "str",
        Node::Bytes(_) => "memoryview",
        Node::List(_) => "list",
        Node::Dict(_) => "dict",
        Node::Record(record) => record.kind,
        Node::Enum(class, _) => class,
        Node::MsgFlags(_) => "MsgFlags",
        Node::DateTime(_) => "datetime",
        Node::TimeDelta(_) => "timedelta",
        Node::Reference(_) => "Reference",
    }
}

/// `BinaryFormatterParser`: parses a stream of records.
pub fn parse(data: &[u8], options: Options) -> DnResult<Deserialized> {
    let mut parser = Parser {
        reader: DnReader::new(data),
        nodes: vec![Node::None],
        context: Context { null_run_budget: NULL_RUN_BUDGET, ..Context::default() },
        warnings: Vec::new(),
        frames: 0,
    };
    let mut entries: Vec<Id> = Vec::new();
    let mut header_found = false;
    loop {
        parser.context.subscriptions.clear();
        parser.context.libraries.clear();
        parser.frames = 0;
        let mut step = || -> DnResult<Option<Id>> {
            let code = parser.reader.eu8()?;
            if code == 0x0B {
                return Ok(None);
            }
            if !header_found && !options.ignore_errors {
                if code != 0x00 {
                    // An unknown type code fails before this check.
                    if !matches!(code, 0x01..=0x11 | 0x14..=0x16) {
                        return Err(DnError::Key(code.to_string()));
                    }
                    return Err(DnError::Value("The stream did not begin with a header.".into()));
                }
                header_found = true;
            }
            parser.record_by_code(code).map(Some)
        };
        let record = match step() {
            Ok(Some(record)) => record,
            Ok(None) => break,
            Err(DnError::Eof { rest, .. }) => {
                parser.abandon_record();
                if !rest.is_empty() {
                    let info =
                        parser.text("The following remaining data could not be processed.".to_string());
                    let data = parser.alloc(Node::Bytes(rest));
                    let overflow = parser.alloc(Node::Record(Box::new(Record {
                        kind: "Overflow",
                        fields: vec![("Info", info), ("Data", data)],
                        object_id: None,
                        refcount: 0,
                        null_count: None,
                    })));
                    entries.push(overflow);
                }
                break;
            }
            Err(error) => {
                parser.abandon_record();
                if options.ignore_errors {
                    continue;
                }
                return Err(error);
            }
        };
        entries.extend(parser.context.libraries.iter().copied());
        if options.dereference && parser.record(record).refcount > 0 {
            continue;
        }
        entries.push(if options.keep_meta { record } else { parser.unpack(record) });
    }
    let mut owners: HashMap<Id, Id> = HashMap::new();
    for record in &parser.context.completed {
        let value = unpack(&parser.nodes, *record);
        if is_referable(&parser.nodes[value as usize]) {
            owners.insert(value, *record);
        }
    }
    let mut result = Deserialized { nodes: parser.nodes, entries, warnings: parser.warnings };
    let order = result.cut_cycles(&owners)?;
    result.bound_output(&order, &owners, options.keep_meta)?;
    Ok(result)
}
