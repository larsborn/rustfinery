//! The CLI header, the metadata root, its streams and the metadata tables.
//!
//! A port of `refinery.lib.dotnet.header`.

use indexmap::IndexMap;

use crate::dotnet::error::{DnError, DnResult};
use crate::dotnet::pe::{Pe, CLR_RUNTIME_HEADER};
use crate::dotnet::reader::{Codec, DnReader};
use crate::json::Json;
use crate::structures::decode_latin1;

// ---------------------------------------------------------------------------------------------
// Flags and enumerations.

/// The members of an `IntFlag` class in the order of their definition.
pub type FlagNames = &'static [(&'static str, u64)];

pub const FIELD_FLAGS: FlagNames = &[
    ("Static", 1 << 0),
    ("InitOnly", 1 << 1),
    ("Literal", 1 << 2),
    ("NotSerialized", 1 << 3),
    ("HasFieldRVA", 1 << 4),
    ("SpecialName", 1 << 5),
    ("RTSpecialName", 1 << 6),
    ("HasFieldMarshal", 1 << 7),
    ("PinvokeImpl", 1 << 8),
    ("HasDefault", 1 << 9),
];

pub const FIELD_ACCESS: &[&str] =
    &["CompilerControlled", "Private", "FamAndAssem", "Assembly", "Family", "FamOrAssem", "Public"];

pub const METHOD_CODE_TYPE: &[&str] = &["IL", "Native", "OPTIL", "Runtime"];

pub const METHOD_IMPL_FLAGS: FlagNames = &[
    ("Unmanaged", 0x0004),
    ("NoInlining", 0x0008),
    ("ForwardRef", 0x0010),
    ("Synchronized", 0x0020),
    ("NoOptimization", 0x0040),
    ("PreserveSig", 0x0080),
    ("AggressiveInlining", 0x0100),
    ("InternalCall", 0x1000),
];

pub const METHOD_FLAGS: FlagNames = &[
    ("Static", 0x0010),
    ("Final", 0x0020),
    ("Virtual", 0x0040),
    ("HideBySig", 0x0080),
    ("NewSlot", 0x0100),
    ("CheckAccessOnOverride", 0x0200),
    ("Abstract", 0x0400),
    ("SpecialName", 0x0800),
    ("PInvokeImpl", 0x2000),
    ("RTSpecialName", 0x1000),
    ("HasSecurity", 0x4000),
    ("RequireSecObject", 0x8000),
];

pub const NET_DIRECTORY_FLAGS: FlagNames = &[
    ("IL_ONLY", 0b1),
    ("REQUIRE_32BIT", 0b10),
    ("IL_LIBRARY", 0b100),
    ("STRONG_NAME_SIGNED", 0b1000),
    ("NATIVE_ENTRYPOINT", 0b10000),
    ("TRACK_DEBUG_DATA", 0b10000000000000000),
];

pub const NET_META_FLAGS: FlagNames = &[
    ("LargeStrA", 0b1),
    ("LargeGUID", 0b10),
    ("LargeBlob", 0b100),
    ("Padding", 0b1000),
    ("DeltaOnly", 0b100000),
    ("ExtraData", 0b1000000),
    ("HasDelete", 0b10000000),
];

/// The names of the flags that are set: what `struct_to_json` makes of an `IntFlag`.
pub fn flag_names(value: u64, names: FlagNames) -> Vec<&'static str> {
    names.iter().filter(|(_, bit)| value & bit == *bit).map(|(name, _)| *name).collect()
}

fn flags_json(value: u64, names: FlagNames) -> Json {
    Json::Array(flag_names(value, names).into_iter().map(Json::str).collect())
}

fn object(items: Vec<(&str, Json)>) -> Json {
    Json::Object(items.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

// ---------------------------------------------------------------------------------------------
// The CLI header.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImageDataDirectory {
    pub virtual_address: u32,
    pub size: u32,
}

impl ImageDataDirectory {
    fn parse(reader: &mut DnReader) -> DnResult<ImageDataDirectory> {
        Ok(ImageDataDirectory { virtual_address: reader.eu32()?, size: reader.eu32()? })
    }

    fn json(&self) -> Json {
        object(vec![("VirtualAddress", Json::int(self.virtual_address)), ("Size", Json::int(self.size))])
    }
}

#[derive(Clone, Debug, Default)]
pub struct NetDirectory {
    pub size: u32,
    pub major_runtime_version: u16,
    pub minor_runtime_version: u16,
    pub meta_data: ImageDataDirectory,
    pub flags: u32,
    pub entry_point_token: u32,
    pub resources: ImageDataDirectory,
    pub string_name_signature: ImageDataDirectory,
    pub code_manager_table: ImageDataDirectory,
    pub vtable_fixups: ImageDataDirectory,
    pub export_address_table_jumps: ImageDataDirectory,
    pub managed_native_header: ImageDataDirectory,
}

impl NetDirectory {
    pub fn parse(reader: &mut DnReader) -> DnResult<NetDirectory> {
        Ok(NetDirectory {
            size: reader.eu32()?,
            major_runtime_version: reader.eu16()?,
            minor_runtime_version: reader.eu16()?,
            meta_data: ImageDataDirectory::parse(reader)?,
            flags: reader.eu32()?,
            entry_point_token: reader.eu32()?,
            resources: ImageDataDirectory::parse(reader)?,
            string_name_signature: ImageDataDirectory::parse(reader)?,
            code_manager_table: ImageDataDirectory::parse(reader)?,
            vtable_fixups: ImageDataDirectory::parse(reader)?,
            export_address_table_jumps: ImageDataDirectory::parse(reader)?,
            managed_native_header: ImageDataDirectory::parse(reader)?,
        })
    }

    /// `struct_to_json(header.head)`.
    pub fn json(&self) -> Json {
        object(vec![
            ("Size", Json::int(self.size)),
            ("MajorRuntimeVersion", Json::int(self.major_runtime_version)),
            ("MinorRuntimeVersion", Json::int(self.minor_runtime_version)),
            ("MetaData", self.meta_data.json()),
            ("Flags", Json::int(self.flags)),
            ("EntryPointToken", Json::int(self.entry_point_token)),
            ("Resources", self.resources.json()),
            ("StringNameSignature", self.string_name_signature.json()),
            ("CodeManagerTable", self.code_manager_table.json()),
            ("VTableFixups", self.vtable_fixups.json()),
            ("ExportAddressTableJumps", self.export_address_table_jumps.json()),
            ("ManagedNativeHeader", self.managed_native_header.json()),
            ("KnownFlags", flags_json(self.flags as u64, NET_DIRECTORY_FLAGS)),
        ])
    }
}

// ---------------------------------------------------------------------------------------------
// The heaps.

/// What a heap contains and how its items are read.
pub trait HeapKind<'a> {
    type Item: Clone;

    /// `stream_next`: reads the item at the cursor.
    fn next(reader: &mut DnReader<'a>) -> DnResult<Self::Item>;

    /// The item for a negative offset, and for an offset inside of an item that has no parts.
    fn default() -> Self::Item;

    /// `container[skip:]` if the item is a string or a byte string.
    fn tail(item: &Self::Item, skip: usize) -> Option<Self::Item>;

    fn json(item: &Self::Item) -> Json;
}

/// `#Strings`: zero-terminated names.
pub struct StrA;
/// `#US`: user strings in UTF-16.
pub struct StrU;
/// `#GUID`.
pub struct Guid;
/// `#Blob`.
pub struct Blob;

impl<'a> HeapKind<'a> for StrA {
    type Item = String;

    fn next(reader: &mut DnReader<'a>) -> DnResult<String> {
        Ok(decode_latin1(reader.read_c_string()?))
    }

    fn default() -> String {
        String::new()
    }

    fn tail(item: &String, skip: usize) -> Option<String> {
        Some(item.chars().skip(skip).collect())
    }

    fn json(item: &String) -> Json {
        Json::Str(item.clone())
    }
}

impl<'a> HeapKind<'a> for StrU {
    type Item = String;

    fn next(reader: &mut DnReader<'a>) -> DnResult<String> {
        reader.read_dn_unicode_string()
    }

    fn default() -> String {
        String::new()
    }

    fn tail(item: &String, skip: usize) -> Option<String> {
        Some(item.chars().skip(skip).collect())
    }

    fn json(item: &String) -> Json {
        Json::Str(item.clone())
    }
}

impl<'a> HeapKind<'a> for Guid {
    type Item = Option<String>;

    fn next(reader: &mut DnReader<'a>) -> DnResult<Option<String>> {
        reader.read_dn_uuid().map(Some)
    }

    fn default() -> Option<String> {
        None
    }

    fn tail(_: &Option<String>, _: usize) -> Option<Option<String>> {
        None
    }

    fn json(item: &Option<String>) -> Json {
        match item {
            Some(uuid) => Json::Str(uuid.clone()),
            None => Json::Null,
        }
    }
}

impl<'a> HeapKind<'a> for Blob {
    type Item = &'a [u8];

    fn next(reader: &mut DnReader<'a>) -> DnResult<&'a [u8]> {
        reader.read_dn_blob()
    }

    fn default() -> &'a [u8] {
        b""
    }

    fn tail(item: &&'a [u8], skip: usize) -> Option<&'a [u8]> {
        Some(&item[skip.min(item.len())..])
    }

    fn json(item: &&'a [u8]) -> Json {
        Json::Bytes(item.to_vec())
    }
}

/// A metadata heap: `NetMetaDataStream`, a dictionary from offsets to items.
///
/// The heap is read from start to end when it is created. An offset that is not the start of an
/// item is read when it is asked for, and the item that is found there is added to the
/// dictionary: the heap grows while the tables are parsed.
pub struct Heap<'a, K: HeapKind<'a>> {
    reader: DnReader<'a>,
    /// The items by their offset, in the order in which they were found.
    pub items: IndexMap<i64, K::Item>,
    /// The offsets of the items that were found when the heap was read from start to end.
    offsets: Vec<i64>,
}

impl<'a, K: HeapKind<'a>> Heap<'a, K> {
    pub fn parse(data: &'a [u8]) -> DnResult<Heap<'a, K>> {
        let mut reader = DnReader::new(data);
        let mut items = IndexMap::new();
        let mut offsets = Vec::new();
        let mut offset = 0usize;
        while !reader.eof() {
            offsets.push(offset as i64);
            items.insert(offset as i64, K::next(&mut reader)?);
            offset = reader.tell();
        }
        Ok(Heap { reader, items, offsets })
    }

    /// `heap[offset]`.
    pub fn get(&mut self, offset: i64) -> DnResult<K::Item> {
        if let Some(item) = self.items.get(&offset) {
            return Ok(item.clone());
        }
        if offset < 0 {
            return Ok(K::default());
        }
        self.reader.seekset(offset);
        match K::next(&mut self.reader) {
            Ok(item) => {
                self.items.insert(offset, item.clone());
                return Ok(item);
            }
            Err(DnError::Eof { .. } | DnError::Index(_) | DnError::Parser(_)) => {}
            Err(error) => return Err(error),
        }
        if self.offsets.is_empty() {
            return Err(DnError::Index("list index out of range".into()));
        }
        let position = self.offsets.partition_point(|o| *o < offset);
        let closest = if position == 0 { self.offsets[self.offsets.len() - 1] } else { self.offsets[position - 1] };
        let container = &self.items[&closest];
        let skip = usize::try_from(offset - closest).unwrap_or(0);
        Ok(K::tail(container, skip).unwrap_or_else(K::default))
    }

    /// The items in the order of the dictionary: `heap.values()`.
    pub fn values(&self) -> impl Iterator<Item = &K::Item> {
        self.items.values()
    }

    pub fn json(&self) -> Json {
        Json::Object(self.items.iter().map(|(offset, item)| (offset.to_string(), K::json(item))).collect())
    }
}

// ---------------------------------------------------------------------------------------------
// The tables.

/// The type of a table column.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Col {
    U16,
    U32,
    /// An offset into `#Strings`.
    Str,
    /// An offset into `#Blob`.
    Blob,
    /// A one-based index into `#GUID`.
    Guid,
    /// An index into one of the given tables; several tables make a coded index.
    Idx(&'static [u8]),
}

/// The identifier that stands for an unused tag of a coded index: `NetTable.Unused`.
pub const UNUSED: u8 = 0xFF;

pub struct Schema {
    pub name: &'static str,
    pub cols: &'static [(&'static str, Col)],
}

pub mod table {
    pub const MODULE: u8 = 0x00;
    pub const TYPE_REF: u8 = 0x01;
    pub const TYPE_DEF: u8 = 0x02;
    pub const FIELD_PTR: u8 = 0x03;
    pub const FIELD: u8 = 0x04;
    pub const METHOD_PTR: u8 = 0x05;
    pub const METHOD_DEF: u8 = 0x06;
    pub const PARAM_PTR: u8 = 0x07;
    pub const PARAM: u8 = 0x08;
    pub const INTERFACE_IMPL: u8 = 0x09;
    pub const MEMBER_REF: u8 = 0x0A;
    pub const CONSTANT: u8 = 0x0B;
    pub const CUSTOM_ATTRIBUTE: u8 = 0x0C;
    pub const FIELD_MARSHAL: u8 = 0x0D;
    pub const PERMISSION: u8 = 0x0E;
    pub const CLASS_LAYOUT: u8 = 0x0F;
    pub const FIELD_LAYOUT: u8 = 0x10;
    pub const STAND_ALONE_SIG: u8 = 0x11;
    pub const EVENT_MAP: u8 = 0x12;
    pub const EVENT_PTR: u8 = 0x13;
    pub const EVENT: u8 = 0x14;
    pub const PROPERTY_MAP: u8 = 0x15;
    pub const PROPERTY_PTR: u8 = 0x16;
    pub const PROPERTY: u8 = 0x17;
    pub const METHOD_SEMANTICS: u8 = 0x18;
    pub const METHOD_IMPL: u8 = 0x19;
    pub const MODULE_REF: u8 = 0x1A;
    pub const TYPE_SPEC: u8 = 0x1B;
    pub const IMPL_MAP: u8 = 0x1C;
    pub const FIELD_RVA: u8 = 0x1D;
    pub const ENC_LOG: u8 = 0x1E;
    pub const ENC_MAP: u8 = 0x1F;
    pub const ASSEMBLY: u8 = 0x20;
    pub const ASSEMBLY_PROCESSOR: u8 = 0x21;
    pub const ASSEMBLY_OS: u8 = 0x22;
    pub const ASSEMBLY_REF: u8 = 0x23;
    pub const ASSEMBLY_REF_PROCESSOR: u8 = 0x24;
    pub const ASSEMBLY_REF_OS: u8 = 0x25;
    pub const FILE: u8 = 0x26;
    pub const EXPORTED_TYPE: u8 = 0x27;
    pub const MANIFEST_RESOURCE: u8 = 0x28;
    pub const NESTED_CLASS: u8 = 0x29;
    pub const GENERIC_PARAM: u8 = 0x2A;
    pub const METHOD_SPEC: u8 = 0x2B;
    pub const GENERIC_PARAM_CONSTRAINT: u8 = 0x2C;
    pub const COUNT: usize = 0x2D;
}

use table::*;

const TYPE_DEF_OR_REF: Col = Col::Idx(&[TYPE_DEF, TYPE_REF, TYPE_SPEC]);
const HAS_CONSTANT: Col = Col::Idx(&[FIELD, PARAM, PROPERTY]);
const HAS_CUSTOM_ATTRIBUTE: Col = Col::Idx(&[
    METHOD_DEF,
    FIELD,
    TYPE_REF,
    TYPE_DEF,
    PARAM,
    INTERFACE_IMPL,
    MEMBER_REF,
    MODULE,
    PERMISSION,
    PROPERTY,
    EVENT,
    STAND_ALONE_SIG,
    MODULE_REF,
    TYPE_SPEC,
    ASSEMBLY,
    ASSEMBLY_REF,
    FILE,
    EXPORTED_TYPE,
    MANIFEST_RESOURCE,
    GENERIC_PARAM,
    GENERIC_PARAM_CONSTRAINT,
    METHOD_SPEC,
]);
const HAS_FIELD_MARSHALL: Col = Col::Idx(&[FIELD, PARAM]);
const HAS_DECL_SECURITY: Col = Col::Idx(&[TYPE_DEF, METHOD_DEF, ASSEMBLY]);
const MEMBER_REF_PARENT: Col = Col::Idx(&[TYPE_DEF, TYPE_REF, MODULE_REF, METHOD_DEF, TYPE_SPEC]);
const HAS_SEMANTICS: Col = Col::Idx(&[EVENT, PROPERTY]);
const METHOD_DEF_OR_REF: Col = Col::Idx(&[METHOD_DEF, MEMBER_REF]);
const MEMBER_FORWARDED: Col = Col::Idx(&[FIELD, METHOD_DEF]);
const IMPLEMENTATION: Col = Col::Idx(&[FILE, ASSEMBLY_REF, EXPORTED_TYPE]);
const CUSTOM_ATTRIBUTE_TYPE: Col = Col::Idx(&[UNUSED, UNUSED, METHOD_DEF, MEMBER_REF, UNUSED]);
const RESOLUTION_SCOPE: Col = Col::Idx(&[MODULE, MODULE_REF, ASSEMBLY_REF, TYPE_REF]);
const TYPE_OR_METHOD_DEF: Col = Col::Idx(&[TYPE_DEF, METHOD_DEF]);

const fn one(id: &'static [u8]) -> Col {
    Col::Idx(id)
}

/// The tables by their identifier: `NetMetaDataTables.TypesByID` with the fields of each row.
pub static SCHEMAS: [Schema; COUNT] = [
    Schema {
        name: "Module",
        cols: &[
            ("Generation", Col::U16),
            ("Name", Col::Str),
            ("MvId", Col::Guid),
            ("EncId", Col::Guid),
            ("EncBaseId", Col::Guid),
        ],
    },
    Schema {
        name: "TypeRef",
        cols: &[("ResolutionScope", RESOLUTION_SCOPE), ("TypeName", Col::Str), ("TypeNamespace", Col::Str)],
    },
    Schema {
        name: "TypeDef",
        cols: &[
            ("Flags", Col::U32),
            ("TypeName", Col::Str),
            ("TypeNamespace", Col::Str),
            ("Extends", TYPE_DEF_OR_REF),
            ("FieldList", one(&[FIELD])),
            ("MethodList", one(&[METHOD_DEF])),
        ],
    },
    Schema { name: "FieldPtr", cols: &[("Ref", Col::U16)] },
    Schema { name: "Field", cols: &[("AccessAndFlags", Col::U16), ("Name", Col::Str), ("Signature", Col::Blob)] },
    Schema { name: "MethodPtr", cols: &[("Ref", Col::U16)] },
    Schema {
        name: "MethodDef",
        cols: &[
            ("RVA", Col::U32),
            ("_ImplFlags", Col::U16),
            ("_Flags", Col::U16),
            ("Name", Col::Str),
            ("Signature", Col::Blob),
            ("ParamList", one(&[PARAM])),
        ],
    },
    Schema { name: "ParamPtr", cols: &[("Ref", Col::U16)] },
    Schema { name: "Param", cols: &[("Flags", Col::U16), ("Sequence", Col::U16), ("Name", Col::Str)] },
    Schema { name: "InterfaceImpl", cols: &[("Class", one(&[TYPE_DEF])), ("Interface", TYPE_DEF_OR_REF)] },
    Schema { name: "MemberRef", cols: &[("Class", MEMBER_REF_PARENT), ("Name", Col::Str), ("Signature", Col::Blob)] },
    Schema { name: "Constant", cols: &[("Type", Col::U16), ("Parent", HAS_CONSTANT), ("Value", Col::Blob)] },
    Schema {
        name: "CustomAttribute",
        cols: &[("Parent", HAS_CUSTOM_ATTRIBUTE), ("Type", CUSTOM_ATTRIBUTE_TYPE), ("Value", Col::Blob)],
    },
    Schema { name: "FieldMarshal", cols: &[("Parent", HAS_FIELD_MARSHALL), ("NativeType", Col::Blob)] },
    Schema {
        name: "Permission",
        cols: &[("Action", Col::U16), ("Parent", HAS_DECL_SECURITY), ("PermissionSet", Col::Blob)],
    },
    Schema {
        name: "ClassLayout",
        cols: &[("PackingSize", Col::U16), ("ClassSize", Col::U32), ("Parent", one(&[TYPE_DEF]))],
    },
    Schema { name: "FieldLayout", cols: &[("Offset", Col::U32), ("Field", one(&[FIELD]))] },
    Schema { name: "StandAloneSig", cols: &[("Signature", Col::Blob)] },
    Schema { name: "EventMap", cols: &[("Parent", one(&[TYPE_DEF])), ("EventList", one(&[EVENT]))] },
    Schema { name: "EventPtr", cols: &[("Ref", Col::U16)] },
    Schema { name: "Event", cols: &[("EventFlags", Col::U16), ("Name", Col::Str), ("EventType", TYPE_DEF_OR_REF)] },
    Schema { name: "PropertyMap", cols: &[("Parent", one(&[TYPE_DEF])), ("PropertyList", one(&[PROPERTY]))] },
    Schema { name: "PropertyPtr", cols: &[("Ref", Col::U16)] },
    Schema { name: "Property", cols: &[("Flags", Col::U16), ("Name", Col::Str), ("Type", Col::Blob)] },
    Schema {
        name: "MethodSemantics",
        cols: &[("Semantics", Col::U16), ("Method", one(&[METHOD_DEF])), ("Association", HAS_SEMANTICS)],
    },
    Schema {
        name: "MethodImpl",
        cols: &[
            ("Class", one(&[TYPE_DEF])),
            ("MethodBody", METHOD_DEF_OR_REF),
            ("MethodDeclaration", METHOD_DEF_OR_REF),
        ],
    },
    Schema { name: "ModuleRef", cols: &[("Name", Col::Str)] },
    Schema { name: "TypeSpec", cols: &[("Signature", Col::Blob)] },
    Schema {
        name: "ImplMap",
        cols: &[
            ("MappingFlags", Col::U16),
            ("MemberForwarded", MEMBER_FORWARDED),
            ("ImportName", Col::Str),
            ("ImportScope", one(&[MODULE_REF])),
        ],
    },
    Schema { name: "FieldRVA", cols: &[("RVA", Col::U32), ("Field", one(&[FIELD]))] },
    Schema { name: "ENCLog", cols: &[("Token", Col::U32), ("FuncCode", Col::U32)] },
    Schema { name: "ENCMap", cols: &[("Token", Col::U32)] },
    Schema {
        name: "Assembly",
        cols: &[
            ("HashAlgId", Col::U32),
            ("MajorVersion", Col::U16),
            ("MinorVersion", Col::U16),
            ("BuildNumber", Col::U16),
            ("RevisionNumber", Col::U16),
            ("Flags", Col::U32),
            ("PublicKey", Col::Blob),
            ("Name", Col::Str),
            ("Culture", Col::Str),
        ],
    },
    Schema { name: "AssemblyProcessor", cols: &[("Processor", Col::U32)] },
    Schema {
        name: "AssemblyOS",
        cols: &[("OsPlatformId", Col::U32), ("OsMajorVersion", Col::U32), ("OsMinorVersion", Col::U32)],
    },
    Schema {
        name: "AssemblyRef",
        cols: &[
            ("MajorVersion", Col::U16),
            ("MinorVersion", Col::U16),
            ("BuildNumber", Col::U16),
            ("RevisionNumber", Col::U16),
            ("Flags", Col::U32),
            ("PublicKeyOrToken", Col::Blob),
            ("Name", Col::Str),
            ("Culture", Col::Str),
            ("HashValue", Col::Blob),
        ],
    },
    Schema { name: "AssemblyRefProcessor", cols: &[("Processor", Col::U32), ("AssemblyRef", one(&[ASSEMBLY_REF]))] },
    Schema {
        name: "AssemblyRefOS",
        cols: &[
            ("OsPlatformId", Col::U32),
            ("OsMajorVersion", Col::U32),
            ("OsMinorVersion", Col::U32),
            ("AssemblyRef", one(&[ASSEMBLY_REF])),
        ],
    },
    Schema { name: "File", cols: &[("Flags", Col::U32), ("Name", Col::Str), ("HashValue", Col::Blob)] },
    Schema {
        name: "ExportedType",
        cols: &[
            ("Flags", Col::U32),
            ("TypeDefId", Col::U32),
            ("TypeName", Col::Str),
            ("TypeNamespace", Col::Str),
            ("Implementation", IMPLEMENTATION),
        ],
    },
    Schema {
        name: "ManifestResource",
        cols: &[("Offset", Col::U32), ("Flags", Col::U32), ("Name", Col::Str), ("Implementation", IMPLEMENTATION)],
    },
    Schema {
        name: "NestedClass",
        cols: &[("NestedClass", one(&[TYPE_DEF])), ("EnclosingClass", one(&[TYPE_DEF]))],
    },
    Schema {
        name: "GenericParam",
        cols: &[("Number", Col::U16), ("Flags", Col::U16), ("Owner", TYPE_OR_METHOD_DEF), ("Name", Col::Str)],
    },
    Schema { name: "MethodSpec", cols: &[("Method", METHOD_DEF_OR_REF), ("Instantiation", Col::Blob)] },
    Schema {
        name: "GenericParamConstraint",
        cols: &[("Owner", one(&[GENERIC_PARAM])), ("Constraint", TYPE_DEF_OR_REF)],
    },
];

/// The name of a table: `NetTable(id).name`.
pub fn table_name(id: u8) -> &'static str {
    match id {
        UNUSED => "Unused",
        id => SCHEMAS.get(id as usize).map(|s| s.name).unwrap_or("None"),
    }
}

/// A reference to a row of another table: `Index`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Index {
    /// The table; `None` when the tag of a coded index stands for no table.
    pub table: Option<u8>,
    /// The one-based number of the row.
    pub index: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Cell<'a> {
    Int(u32),
    Str(String),
    Blob(&'a [u8]),
    Guid(Option<String>),
    Index(Index),
}

/// A row of a metadata table. Its cells are in the order of the columns of the table.
#[derive(Clone, Debug, PartialEq)]
pub struct Row<'a> {
    pub cells: Vec<Cell<'a>>,
}

impl<'a> Row<'a> {
    pub fn int(&self, column: usize) -> u32 {
        match &self.cells[column] {
            Cell::Int(value) => *value,
            _ => 0,
        }
    }

    pub fn str(&self, column: usize) -> &str {
        match &self.cells[column] {
            Cell::Str(value) => value,
            _ => "",
        }
    }

    pub fn blob(&self, column: usize) -> &'a [u8] {
        match &self.cells[column] {
            Cell::Blob(value) => value,
            _ => b"",
        }
    }

    pub fn index(&self, column: usize) -> Index {
        match &self.cells[column] {
            Cell::Index(value) => *value,
            _ => Index { table: None, index: 0 },
        }
    }
}

/// `BitMask`: the positions of the bits that are set.
fn bits(mask: u64) -> impl Iterator<Item = u8> {
    (0..64u8).filter(move |k| mask >> k & 1 == 1)
}

#[derive(Clone, Debug, Default)]
pub struct TablesHeader {
    pub major_version: u8,
    pub minor_version: u8,
    pub flags: u8,
    pub existing_rows: u64,
    pub sorted_rows: u64,
    /// The number of rows of each table that exists, in the order of the tables.
    pub row_count: Vec<(u8, u32)>,
}

impl TablesHeader {
    fn parse(reader: &mut DnReader) -> DnResult<TablesHeader> {
        let _reserved = reader.eu32()?;
        let major_version = reader.eu8()?;
        let minor_version = reader.eu8()?;
        let flags = reader.eu8()?;
        let _reserved = reader.eu8()?;
        let existing_rows = reader.eu64()?;
        let sorted_rows = reader.eu64()?;
        let mut row_count = Vec::new();
        for k in bits(existing_rows) {
            row_count.push((k, reader.eu32()?));
        }
        Ok(TablesHeader { major_version, minor_version, flags, existing_rows, sorted_rows, row_count })
    }

    fn rows_of(&self, id: u8) -> u32 {
        self.row_count.iter().find(|(k, _)| *k == id).map(|(_, count)| *count).unwrap_or(0)
    }

    fn json(&self) -> Json {
        object(vec![
            ("MajorVersion", Json::int(self.major_version)),
            ("MinorVersion", Json::int(self.minor_version)),
            ("Flags", flags_json(self.flags as u64, NET_META_FLAGS)),
            ("ExistingRows", Json::Str(format!("{:b}", self.existing_rows))),
            ("SortedRows", Json::Str(format!("{:b}", self.sorted_rows))),
            (
                "RowCount",
                Json::Object(self.row_count.iter().map(|(k, count)| (k.to_string(), Json::int(*count))).collect()),
            ),
        ])
    }
}

/// The metadata tables: `NetMetaDataTables`.
pub struct Tables<'a> {
    pub header: TablesHeader,
    pub extra_data: Option<u32>,
    /// The rows of every table by its identifier; tables that do not exist are empty.
    pub rows: Vec<Vec<Row<'a>>>,
}

impl<'a> Tables<'a> {
    fn parse(
        data: &'a [u8],
        stra: Option<&mut Heap<'a, StrA>>,
        blob: Option<&mut Heap<'a, Blob>>,
        guid: Option<&mut Heap<'a, Guid>>,
    ) -> DnResult<Tables<'a>> {
        let mut reader = DnReader::new(data);
        let reader = &mut reader;
        let header = TablesHeader::parse(reader)?;
        let extra_data = if header.flags & 0x40 != 0 { Some(reader.eu32()?) } else { None };
        let large_stra = header.flags & 1 != 0;
        let large_guid = header.flags & 2 != 0;
        let large_blob = header.flags & 4 != 0;
        let missing = |name: &str| DnError::Attribute(format!("NetMetaDataStreams has no attribute {}", name));
        let stra = stra.ok_or_else(|| missing("StrA"))?;
        let blob = blob.ok_or_else(|| missing("Blob"))?;
        let guid = guid.ok_or_else(|| missing("GUID"))?;
        let mut rows: Vec<Vec<Row<'a>>> = (0..COUNT).map(|_| Vec::new()).collect();

        fn index(reader: &mut DnReader, large: bool) -> DnResult<u32> {
            Ok(if large { reader.eu32()? } else { reader.eu16()? as u32 })
        }

        for (id, count) in header.row_count.clone() {
            let Some(schema) = SCHEMAS.get(id as usize) else {
                return Err(DnError::Runtime(format!(
                    "Cannot parse unknown table index {:#02x}; unable to continue parsing.",
                    id
                )));
            };
            // For an index: the number of bits of the tag, and whether it takes four bytes.
            let layout: Vec<(u32, bool)> = schema
                .cols
                .iter()
                .map(|(_, col)| match col {
                    Col::Idx(options) => {
                        let longest = options.iter().map(|t| header.rows_of(*t) as u64).max().unwrap_or(0);
                        let bits = usize::BITS - (options.len().max(1) - 1).leading_zeros();
                        (bits, longest << bits > 0xFFFF)
                    }
                    _ => (0, false),
                })
                .collect();
            let target = &mut rows[id as usize];
            for _ in 0..count {
                let mut cells = Vec::with_capacity(schema.cols.len());
                for ((_, col), (bits, large)) in schema.cols.iter().zip(&layout) {
                    cells.push(match col {
                        Col::U16 => Cell::Int(reader.eu16()? as u32),
                        Col::U32 => Cell::Int(reader.eu32()?),
                        Col::Str => Cell::Str(stra.get(index(reader, large_stra)? as i64)?),
                        Col::Blob => Cell::Blob(blob.get(index(reader, large_blob)? as i64)?),
                        Col::Guid => Cell::Guid(guid.get((index(reader, large_guid)? as i64 - 1) << 4)?),
                        Col::Idx(options) => {
                            let raw = index(reader, *large)?;
                            let tag = (raw & ((1u32 << bits) - 1)) as usize;
                            Cell::Index(Index { table: options.get(tag).copied(), index: raw >> bits })
                        }
                    });
                }
                target.push(Row { cells });
            }
        }
        Ok(Tables { header, extra_data, rows })
    }

    /// The rows of a table.
    pub fn table(&self, id: u8) -> &[Row<'a>] {
        &self.rows[id as usize]
    }

    /// `tables[index]`: the row that an index refers to.
    pub fn resolve(&self, index: Index) -> DnResult<&Row<'a>> {
        match index.table {
            Some(id) if id != UNUSED && index.index >= 1 => self
                .table(id)
                .get(index.index as usize - 1)
                .ok_or_else(|| DnError::Index("list index out of range".into())),
            _ => Err(DnError::Key(String::new())),
        }
    }

    fn row_json(&self, id: u8, row: &Row<'a>) -> DnResult<Json> {
        let cell = |cell: &Cell<'a>| match cell {
            Cell::Int(value) => Json::int(*value),
            Cell::Str(value) => Json::Str(value.clone()),
            Cell::Blob(value) => Json::Bytes(value.to_vec()),
            Cell::Guid(value) => Guid::json(value),
            Cell::Index(index) => object(vec![
                ("Table", Json::str(index.table.map(table_name).unwrap_or("None"))),
                ("Index", Json::int(index.index)),
            ]),
        };
        match id {
            FIELD => {
                let flags = row.int(0);
                let access = FIELD_ACCESS.get((flags & 7) as usize).ok_or_else(|| {
                    DnError::Value(format!("{} is not a valid FieldAccess", flags & 7))
                })?;
                Ok(object(vec![
                    ("Name", cell(&row.cells[1])),
                    ("Signature", cell(&row.cells[2])),
                    ("Flags", flags_json((flags >> 4) as u64, FIELD_FLAGS)),
                    ("Access", Json::str(*access)),
                ]))
            }
            METHOD_DEF => {
                let impl_flags = row.int(1);
                let flags = row.int(2);
                Ok(object(vec![
                    ("RVA", cell(&row.cells[0])),
                    ("Name", cell(&row.cells[3])),
                    ("Signature", cell(&row.cells[4])),
                    ("CodeType", Json::str(METHOD_CODE_TYPE[(impl_flags & 3) as usize])),
                    ("ImplFlags", flags_json((impl_flags & !3) as u64, METHOD_IMPL_FLAGS)),
                    ("Flags", flags_json((flags & !7) as u64, METHOD_FLAGS)),
                    ("MemberAccess", Json::int(flags & 7)),
                ]))
            }
            _ => {
                let schema = &SCHEMAS[id as usize];
                Ok(Json::Object(
                    schema.cols.iter().zip(&row.cells).map(|((name, _), c)| (name.to_string(), cell(c))).collect(),
                ))
            }
        }
    }

    pub fn json(&self) -> DnResult<Json> {
        let mut items = vec![("Header".to_string(), self.header.json())];
        if let Some(extra) = self.extra_data {
            items.push(("ExtraData".to_string(), Json::int(extra)));
        }
        for (id, schema) in SCHEMAS.iter().enumerate() {
            let rows: DnResult<Vec<Json>> = self.rows[id].iter().map(|row| self.row_json(id as u8, row)).collect();
            items.push((schema.name.to_string(), Json::Array(rows?)));
        }
        Ok(Json::Object(items))
    }
}

// Columns of the tables that the units read.
pub mod col {
    pub const TYPE_DEF_NAME: usize = 1;
    pub const TYPE_DEF_NAMESPACE: usize = 2;
    pub const TYPE_DEF_METHOD_LIST: usize = 5;
    pub const TYPE_REF_NAME: usize = 1;
    pub const FIELD_FLAGS: usize = 0;
    pub const FIELD_NAME: usize = 1;
    pub const FIELD_SIGNATURE: usize = 2;
    pub const METHOD_RVA: usize = 0;
    pub const METHOD_IMPL_FLAGS: usize = 1;
    pub const METHOD_FLAGS: usize = 2;
    pub const METHOD_NAME: usize = 3;
    pub const MEMBER_REF_NAME: usize = 1;
    pub const FIELD_RVA_RVA: usize = 0;
    pub const FIELD_RVA_FIELD: usize = 1;
    pub const RESOURCE_OFFSET: usize = 0;
    pub const RESOURCE_NAME: usize = 2;
}

// ---------------------------------------------------------------------------------------------
// The metadata root.

#[derive(Clone, Debug, Default)]
pub struct StreamEntry {
    pub virtual_address: u32,
    pub size: u32,
    pub name: String,
}

/// The streams of the metadata: `NetMetaDataStreams`. A stream that the metadata does not have
/// is `None`, where Python has no attribute.
#[derive(Default)]
pub struct Streams<'a> {
    pub blob: Option<Heap<'a, Blob>>,
    pub guid: Option<Heap<'a, Guid>>,
    pub stru: Option<Heap<'a, StrU>>,
    pub stra: Option<Heap<'a, StrA>>,
    pub tables: Option<Tables<'a>>,
}

fn missing(name: &str) -> DnError {
    DnError::Attribute(format!("'NetMetaDataStreams' object has no attribute '{}'", name))
}

impl<'a> Streams<'a> {
    fn parse(data: &'a [u8], info: &[StreamEntry]) -> DnResult<Streams<'a>> {
        let mut table_name = "#~";
        for entry in info {
            if entry.name == "#~" {
                break;
            }
            if entry.name == "#-" {
                table_name = "#-";
                break;
            }
        }
        let mut streams = Streams::default();
        for name in ["#Blob", "#GUID", "#US", "#Strings", table_name] {
            let Some(entry) = info.iter().find(|entry| entry.name.to_uppercase() == name.to_uppercase()) else {
                continue;
            };
            let start = (entry.virtual_address as usize).min(data.len());
            let end = start.saturating_add(entry.size as usize).min(data.len());
            let stream = &data[start..end];
            if name == table_name {
                streams.tables =
                    Some(Tables::parse(stream, streams.stra.as_mut(), streams.blob.as_mut(), streams.guid.as_mut())?);
            } else if name == "#Strings" {
                streams.stra = Some(Heap::parse(stream)?);
            } else if name == "#US" {
                streams.stru = Some(Heap::parse(stream)?);
            } else if name == "#Blob" {
                streams.blob = Some(Heap::parse(stream)?);
            } else {
                streams.guid = Some(Heap::parse(stream)?);
            }
        }
        Ok(streams)
    }

    pub fn tables(&self) -> DnResult<&Tables<'a>> {
        self.tables.as_ref().ok_or_else(|| missing("Tables"))
    }

    pub fn stra(&self) -> DnResult<&Heap<'a, StrA>> {
        self.stra.as_ref().ok_or_else(|| missing("StrA"))
    }

    pub fn stru(&self) -> DnResult<&Heap<'a, StrU>> {
        self.stru.as_ref().ok_or_else(|| missing("StrU"))
    }

    pub fn stru_mut(&mut self) -> DnResult<&mut Heap<'a, StrU>> {
        self.stru.as_mut().ok_or_else(|| missing("US"))
    }

    pub fn blob(&self) -> DnResult<&Heap<'a, Blob>> {
        self.blob.as_ref().ok_or_else(|| missing("Blob"))
    }

    fn json(&self) -> DnResult<Json> {
        let mut items = Vec::new();
        if let Some(blob) = &self.blob {
            items.push(("Blob".to_string(), blob.json()));
        }
        if let Some(guid) = &self.guid {
            items.push(("GUID".to_string(), guid.json()));
        }
        if let Some(stru) = &self.stru {
            items.push(("StrU".to_string(), stru.json()));
            items.push(("US".to_string(), stru.json()));
        }
        if let Some(stra) = &self.stra {
            items.push(("StrA".to_string(), stra.json()));
            items.push(("Strings".to_string(), stra.json()));
        }
        if let Some(tables) = &self.tables {
            items.push(("Tables".to_string(), tables.json()?));
        }
        Ok(Json::Object(items))
    }
}

/// The metadata root: `NetMetaData`.
pub struct NetMetaData<'a> {
    pub signature: u32,
    pub major_version: u16,
    pub minor_version: u16,
    pub version_string: String,
    pub flags: u16,
    pub stream_count: u16,
    pub stream_info: Vec<StreamEntry>,
    pub streams: Streams<'a>,
}

impl<'a> NetMetaData<'a> {
    pub fn parse(data: &'a [u8]) -> DnResult<NetMetaData<'a>> {
        let mut reader = DnReader::new(data);
        let reader = &mut reader;
        let invalid = || DnError::InvalidHeader(".NET parsing failed: Invalid signature.".into());
        let signature = reader.eu32().map_err(|_| invalid())?;
        if signature != 0x424A5342 {
            return Err(invalid());
        }
        let major_version = reader.eu16()?;
        let minor_version = reader.eu16()?;
        let _reserved = reader.eu32()?;
        let size = reader.eu32()?;
        let version_string = reader.read_dn_string_primitive(Some(size as usize), 4, Codec::Latin1)?;
        let flags = reader.eu16()?;
        let stream_count = reader.eu16()?;
        let mut stream_info = Vec::new();
        for _ in 0..stream_count {
            stream_info.push(StreamEntry {
                virtual_address: reader.eu32()?,
                size: reader.eu32()?,
                name: reader.read_dn_null_terminated_string(4)?,
            });
        }
        let streams = Streams::parse(data, &stream_info)?;
        Ok(NetMetaData {
            signature,
            major_version,
            minor_version,
            version_string,
            flags,
            stream_count,
            stream_info,
            streams,
        })
    }

    /// `struct_to_json(header.meta)`.
    pub fn json(&self) -> DnResult<Json> {
        let info = self
            .stream_info
            .iter()
            .map(|entry| {
                object(vec![
                    ("VirtualAddress", Json::int(entry.virtual_address)),
                    ("Size", Json::int(entry.size)),
                    ("Name", Json::Str(entry.name.clone())),
                ])
            })
            .collect();
        Ok(object(vec![
            ("Signature", Json::int(self.signature)),
            ("MajorVersion", Json::int(self.major_version)),
            ("MinorVersion", Json::int(self.minor_version)),
            ("VersionString", Json::Str(self.version_string.clone())),
            ("Flags", Json::int(self.flags)),
            ("StreamCount", Json::int(self.stream_count)),
            ("StreamInfo", Json::Array(info)),
            ("Streams", self.streams.json()?),
        ]))
    }
}

// ---------------------------------------------------------------------------------------------
// Method bodies.

/// The header of an IL method body in the tiny or the fat format, and its code: `MethodBodyInfo`.
#[derive(Clone, Debug, PartialEq)]
pub struct MethodBodyInfo<'a> {
    pub fat: bool,
    pub max_stack: u16,
    pub init_locals: bool,
    pub more_sections: bool,
    pub local_var_sig_tok: u32,
    pub code: &'a [u8],
}

impl<'a> MethodBodyInfo<'a> {
    pub fn parse(data: &'a [u8]) -> DnResult<MethodBodyInfo<'a>> {
        let mut reader = DnReader::new(data);
        let typeflag = reader.peek_u8()?;
        if typeflag & 0b11 == 0b10 {
            reader.skip(1);
            let code = reader.read(Some((typeflag >> 2) as usize));
            return Ok(MethodBodyInfo {
                fat: false,
                max_stack: 8,
                init_locals: false,
                more_sections: false,
                local_var_sig_tok: 0,
                code,
            });
        }
        if typeflag & 0b11 != 0b11 {
            return Err(DnError::Value(format!("Invalid method body header byte: 0x{:02X}", typeflag)));
        }
        let flags_and_size = reader.eu16()?;
        let header_size = (flags_and_size >> 12) as i64 * 4;
        let flags = flags_and_size & 0xFFF;
        let max_stack = reader.eu16()?;
        let code_size = reader.eu32()?;
        let local_var_sig_tok = reader.eu32()?;
        reader.seekset(header_size);
        let code = reader.read(Some(code_size as usize));
        Ok(MethodBodyInfo {
            fat: true,
            max_stack,
            init_locals: flags & 0x10 != 0,
            more_sections: flags & 0x08 != 0,
            local_var_sig_tok,
            code,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// The header of a .NET file.

/// A manifest resource: `DotNetResource`.
#[derive(Clone, Debug, PartialEq)]
pub struct DotNetResource<'a> {
    pub name: String,
    pub data: &'a [u8],
}

/// Everything that is parsed from a .NET PE file: `DotNetHeader`.
pub struct DotNetHeader<'a> {
    pub data: &'a [u8],
    pub pe: Pe,
    pub head: NetDirectory,
    pub meta: NetMetaData<'a>,
    pub resources: Vec<DotNetResource<'a>>,
}

impl<'a> DotNetHeader<'a> {
    pub fn new(data: &'a [u8], parse_resources: bool) -> DnResult<DotNetHeader<'a>> {
        let pe = Pe::load(data).ok_or_else(DnError::invalid_header)?;
        let directory = pe.data_directory(CLR_RUNTIME_HEADER).ok_or_else(DnError::invalid_header)?;
        let head = NetDirectory::parse(&mut DnReader::new(pe.slice(data, directory.rva, directory.size)))
            .map_err(|_| DnError::invalid_header())?;
        let meta = NetMetaData::parse(pe.slice(data, head.meta_data.virtual_address, head.meta_data.size))
            .map_err(|_| DnError::invalid_header())?;
        let mut header = DotNetHeader { data, pe, head, meta, resources: Vec::new() };
        if parse_resources {
            header.resources = header.parse_resources()?;
        }
        Ok(header)
    }

    fn parse_resources(&self) -> DnResult<Vec<DotNetResource<'a>>> {
        let tables = self.meta.streams.tables()?;
        let mut reader =
            DnReader::new(self.pe.slice(self.data, self.head.resources.virtual_address, self.head.resources.size));
        let mut resources = Vec::new();
        for entry in tables.table(MANIFEST_RESOURCE) {
            let name = entry.str(col::RESOURCE_NAME).to_string();
            reader.seekset(entry.int(col::RESOURCE_OFFSET) as i64);
            let data: &'a [u8] = match reader.u32() {
                Ok(size) => reader.read(Some(size as usize)),
                Err(_) => b"",
            };
            resources.push(DotNetResource { name, data });
        }
        Ok(resources)
    }

    pub fn tables(&self) -> DnResult<&Tables<'a>> {
        self.meta.streams.tables()
    }

    /// `struct_to_json(header.resources)`.
    pub fn resources_json(&self) -> Json {
        Json::Array(
            self.resources
                .iter()
                .map(|r| object(vec![("Name", Json::Str(r.name.clone())), ("Data", Json::Bytes(r.data.to_vec()))]))
                .collect(),
        )
    }
}
