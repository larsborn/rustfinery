//! A port of `refinery.lib.asn1.schema`: the schema language that the reader decodes by.
//! Schemas and fields live in the arena of [`Schemas`]; an index plays the part of the
//! identity of a Python schema object. Universal type numbers are interned, so that equal
//! numbers have the same index, as equal Python integers are the same key.

use std::collections::HashMap;

use num_bigint::BigInt;

use super::tree::packed_tag;
use super::values::is_string_type;

pub const BOOLEAN: u64 = 1;
pub const INTEGER: u64 = 2;
pub const BIT_STRING: u64 = 3;
pub const OCTET_STRING: u64 = 4;
pub const NULL: u64 = 5;
pub const OID: u64 = 6;
pub const ENUMERATED: u64 = 10;
pub const UTF8_STRING: u64 = 12;
pub const SEQUENCE: u64 = 16;
pub const SET: u64 = 17;
pub const PRINTABLE_STRING: u64 = 19;
pub const IA5_STRING: u64 = 22;
pub const UTC_TIME: u64 = 23;
pub const GEN_TIME: u64 = 24;

pub const CLASS_UNIVERSAL: u8 = 0;
pub const CLASS_APPLICATION: u8 = 1;
pub const CLASS_CONTEXT: u8 = 2;

pub type SchemaId = u32;
pub type FieldId = u32;

#[derive(Clone, Debug)]
pub enum Schema {
    /// A universal type number.
    Prim(u64),
    Any,
    Seq(Vec<FieldId>),
    Set(Vec<FieldId>),
    SeqOf(SchemaId),
    SetOf(SchemaId),
    Choice(Vec<FieldId>),
    Tagged { inner: SchemaId, tag_num: u64, explicit: bool, tag_class: u8 },
    /// An OCTET STRING whose contents are the encoding of one element of the type.
    Contains(SchemaId),
    /// A forward reference of the compiler, replaced before the schemas are used.
    Ref(String),
}

/// A default value of a field.
#[derive(Clone, Debug, PartialEq)]
pub enum DefaultValue {
    Null,
    Bool(bool),
    Int(BigInt),
    Str(String),
}

/// The key of a table of declared types.
#[derive(Clone, Debug, PartialEq)]
pub enum TableKey {
    Oid(&'static str),
    Bytes(Vec<u8>),
}

#[derive(Clone, Debug)]
pub enum Table {
    One(SchemaId),
    Map(Vec<(TableKey, SchemaId)>),
}

/// `Declared`: the type of the encoding that a field holds.
#[derive(Clone, Debug)]
pub struct Declared {
    pub table: Table,
    pub key: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fit {
    Exact,
    Masked,
    Any,
    Choice,
}

/// `F`: a field of a record or an alternative of a CHOICE.
#[derive(Clone, Debug)]
pub struct Field {
    pub name: String,
    pub ty: SchemaId,
    pub implicit: Option<u64>,
    pub explicit: Option<u64>,
    pub optional: bool,
    pub default: Option<DefaultValue>,
    pub tag_class: u8,
    pub transform: Option<&'static str>,
    pub declared: Option<Declared>,
    pub fit: (Fit, u64),
}

#[derive(Debug, Default)]
pub struct Schemas {
    pub nodes: Vec<Schema>,
    pub fields: Vec<Field>,
    prims: HashMap<u64, SchemaId>,
    any: Option<SchemaId>,
}

impl Schemas {
    pub fn new() -> Schemas {
        let mut s = Schemas::default();
        let any = s.push(Schema::Any);
        s.any = Some(any);
        s
    }

    pub fn push(&mut self, schema: Schema) -> SchemaId {
        self.nodes.push(schema);
        (self.nodes.len() - 1) as SchemaId
    }

    pub fn any(&self) -> SchemaId {
        self.any.unwrap()
    }

    pub fn prim(&mut self, number: u64) -> SchemaId {
        if let Some(&id) = self.prims.get(&number) {
            return id;
        }
        let id = self.push(Schema::Prim(number));
        self.prims.insert(number, id);
        id
    }

    /// The interned schema of a universal type number, if it was ever made.
    pub fn prim_of(&self, number: u64) -> Option<SchemaId> {
        self.prims.get(&number).copied()
    }

    pub fn get(&self, id: SchemaId) -> &Schema {
        &self.nodes[id as usize]
    }

    pub fn field(&self, id: FieldId) -> &Field {
        &self.fields[id as usize]
    }

    pub fn add_field(&mut self, field: Field) -> FieldId {
        self.fields.push(field);
        (self.fields.len() - 1) as FieldId
    }

    pub fn is_choice(&self, id: SchemaId) -> bool {
        matches!(self.get(id), Schema::Choice(_))
    }

    /// The fields of a record, or the alternatives of a CHOICE.
    pub fn fields_of(&self, id: SchemaId) -> &[FieldId] {
        match self.get(id) {
            Schema::Seq(f) | Schema::Set(f) | Schema::Choice(f) => f,
            _ => &[],
        }
    }

    pub fn is_record(&self, id: SchemaId) -> bool {
        matches!(self.get(id), Schema::Seq(_) | Schema::Set(_))
    }

    pub fn is_list(&self, id: SchemaId) -> bool {
        matches!(self.get(id), Schema::SeqOf(_) | Schema::SetOf(_))
    }

    /// `expected_tag`
    pub fn expected_tag(&self, id: SchemaId) -> Option<u64> {
        match self.get(id) {
            Schema::Prim(n) => Some(packed_tag(CLASS_UNIVERSAL, *n == SEQUENCE || *n == SET, *n)),
            Schema::Seq(_) | Schema::SeqOf(_) => Some(packed_tag(CLASS_UNIVERSAL, true, SEQUENCE)),
            Schema::Set(_) | Schema::SetOf(_) => Some(packed_tag(CLASS_UNIVERSAL, true, SET)),
            Schema::Tagged { tag_num, explicit, tag_class, .. } => Some(packed_tag(*tag_class, *explicit, *tag_num)),
            _ => None,
        }
    }

    /// Whether elements of the type are compared by their tag regardless of construction.
    pub fn masked(&self, id: SchemaId) -> bool {
        match self.get(id) {
            Schema::Prim(n) => is_string_type(*n),
            Schema::Tagged { explicit, .. } => !explicit,
            _ => false,
        }
    }

    /// `F._work_out_fit`
    pub fn work_out_fit(&self, field: &Field) -> (Fit, u64) {
        if let Some(explicit) = field.explicit {
            return (Fit::Exact, packed_tag(field.tag_class, true, explicit));
        }
        if let Some(implicit) = field.implicit {
            return (Fit::Masked, packed_tag(field.tag_class, false, implicit));
        }
        match self.expected_tag(field.ty) {
            None => (if self.is_choice(field.ty) { Fit::Choice } else { Fit::Any }, 0),
            Some(tag) => {
                if self.masked(field.ty) {
                    (Fit::Masked, tag)
                } else {
                    (Fit::Exact, tag)
                }
            }
        }
    }

    /// Works out the fit of every field, once their types and tags are final.
    pub fn settle(&mut self) {
        for k in 0..self.fields.len() {
            let fit = self.work_out_fit(&self.fields[k]);
            self.fields[k].fit = fit;
        }
    }

    /// `declare`: the field `name` of the record holds an encoding of the type that the table
    /// gives for the value at the dotted path `key`.
    pub fn declare(&mut self, record: SchemaId, name: &str, table: Table, key: Option<&str>) {
        let fields = match self.get(record) {
            Schema::Seq(f) | Schema::Set(f) => f.clone(),
            _ => panic!("only the fields of a record can be declared"),
        };
        let names: Vec<String> = fields.iter().map(|f| self.field(*f).name.clone()).collect();
        let path: Vec<String> = key.map(|k| k.split('.').map(str::to_string).collect()).unwrap_or_default();
        let index = names.iter().position(|n| n == name).expect("the record has no such field");
        if let Some(first) = path.first() {
            assert!(names[..index].contains(first), "the key does not start at an earlier field");
        }
        self.fields[fields[index] as usize].declared = Some(Declared { table, key: path });
    }
}
