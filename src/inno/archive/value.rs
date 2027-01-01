//! Dynamic records: the attributes of the Python `Struct` classes in the order in which they are
//! assigned, so that `struct_to_json` gives the same document. Enumerations keep their Python
//! names for the same reason.

use crate::error::{Error, Result};
use crate::json::Json;

/// An `enum.IntEnum` or `enum.IntFlag` class: its name and its members in definition order.
pub struct EnumDef {
    pub name: &'static str,
    pub members: &'static [(&'static str, i64)],
    pub flag: bool,
}

impl EnumDef {
    /// The name of a value of an `IntEnum`: the first member with that value.
    pub fn name_of(&self, value: i64) -> Option<&'static str> {
        self.members.iter().find(|(_, v)| *v == value).map(|(n, _)| *n)
    }

    pub fn value(&self, name: &str) -> i64 {
        self.members.iter().find(|(n, _)| *n == name).map(|(_, v)| *v).unwrap_or_else(|| panic!("{}.{}", self.name, name))
    }

    /// `Cls(value)`, which raises `ValueError` for a value that is not a member.
    pub fn make(&'static self, value: i64) -> Result<V> {
        if self.flag {
            return Ok(V::Flags(self, value as u64));
        }
        match self.name_of(value) {
            Some(_) => Ok(V::Enum(self, value)),
            None => Err(Error::Value(format!("{} is not a valid {}", value, self.name))),
        }
    }

    /// `_enum(Cls, value, default)`.
    pub fn make_or(&'static self, value: i64, default: &str) -> V {
        match self.name_of(value) {
            Some(_) => V::Enum(self, value),
            None => V::Enum(self, self.value(default)),
        }
    }

    pub fn of(&'static self, name: &str) -> V {
        if self.flag {
            V::Flags(self, self.value(name) as u64)
        } else {
            V::Enum(self, self.value(name))
        }
    }

    /// The canonical members of a flag class, as iterating the class yields them: the members
    /// with a single bit, in definition order.
    pub fn canonical(&self) -> impl Iterator<Item = (&'static str, u64)> + '_ {
        let mut seen = 0u64;
        self.members.iter().filter_map(move |(n, v)| {
            let v = *v as u64;
            if v != 0 && v & (v - 1) == 0 && seen & v == 0 {
                seen |= v;
                Some((*n, v))
            } else {
                None
            }
        })
    }

    /// The names of the canonical members that are set in the value.
    pub fn names(&self, value: u64) -> Vec<&'static str> {
        self.canonical().filter(|(_, v)| value & v == *v).map(|(n, _)| n).collect()
    }
}

/// Defines an `EnumDef` with consecutive values like `enum.auto()` after a first value.
#[macro_export]
macro_rules! inno_enum {
    ($vis:vis $id:ident = $name:literal, flag = $flag:expr, [$($m:literal = $v:expr),* $(,)?]) => {
        $vis static $id: $crate::inno::archive::value::EnumDef = $crate::inno::archive::value::EnumDef {
            name: $name,
            members: &[$(($m, $v)),*],
            flag: $flag,
        };
    };
}

/// A value of a record attribute.
#[derive(Clone)]
pub enum V {
    None,
    Bool(bool),
    Int(i128),
    Str(String),
    Bytes(Vec<u8>),
    Enum(&'static EnumDef, i64),
    Flags(&'static EnumDef, u64),
    /// A date as the text that the JSON writer makes of it.
    Date(String),
    /// A `Version` record, whose JSON is its dotted text.
    Ver { major: u64, minor: u64, build: u64 },
    Rec(Rec),
    List(Vec<V>),
}

impl std::fmt::Debug for V {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", String::from_utf8_lossy(&crate::json::dumps(&self.to_json(), false)))
    }
}

impl V {
    pub fn int(v: impl Into<i128>) -> V {
        V::Int(v.into())
    }

    pub fn str(s: impl Into<String>) -> V {
        V::Str(s.into())
    }

    pub fn opt_str(s: Option<String>) -> V {
        match s {
            Some(s) => V::Str(s),
            None => V::None,
        }
    }

    pub fn is_none(&self) -> bool {
        matches!(self, V::None)
    }

    /// Python truthiness.
    pub fn truthy(&self) -> bool {
        match self {
            V::None => false,
            V::Bool(b) => *b,
            V::Int(i) => *i != 0,
            V::Str(s) => !s.is_empty(),
            V::Bytes(b) => !b.is_empty(),
            V::Enum(_, v) => *v != 0,
            V::Flags(_, v) => *v != 0,
            V::Date(_) => true,
            V::Ver { .. } => true,
            V::Rec(_) => true,
            V::List(l) => !l.is_empty(),
        }
    }

    pub fn as_int(&self) -> i128 {
        match self {
            V::Int(i) => *i,
            V::Bool(b) => *b as i128,
            V::Enum(_, v) => *v as i128,
            V::Flags(_, v) => *v as i128,
            _ => 0,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            V::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            V::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_rec(&self) -> Option<&Rec> {
        match self {
            V::Rec(r) => Some(r),
            _ => None,
        }
    }

    pub fn as_list(&self) -> &[V] {
        match self {
            V::List(l) => l,
            _ => &[],
        }
    }

    /// The name of an enumeration value.
    pub fn enum_name(&self) -> Option<&'static str> {
        match self {
            V::Enum(def, v) => def.name_of(*v),
            _ => None,
        }
    }

    /// `struct_to_json` followed by the conversions of `json.dumps(..., tojson=bytes_as_array)`.
    pub fn to_json(&self) -> Json {
        match self {
            V::None => Json::Null,
            V::Bool(b) => Json::Bool(*b),
            V::Int(i) => Json::int(*i),
            V::Str(s) => Json::Str(s.clone()),
            V::Bytes(b) => Json::Array(b.iter().map(|b| Json::int(*b)).collect()),
            V::Enum(def, v) => match def.name_of(*v) {
                Some(n) => Json::str(n),
                None => Json::int(*v),
            },
            V::Flags(def, v) => Json::Array(def.names(*v).into_iter().map(Json::str).collect()),
            V::Date(s) => Json::Str(s.clone()),
            V::Ver { major, minor, build } => Json::Str(format!("{}.{}.{:04}", major, minor, build)),
            V::Rec(r) => r.to_json(),
            V::List(l) => Json::Array(l.iter().map(V::to_json).collect()),
        }
    }
}

/// The public attributes of a Python `Struct`, in the order of their first assignment.
#[derive(Clone, Default)]
pub struct Rec {
    pub fields: Vec<(&'static str, V)>,
}

impl Rec {
    pub fn new() -> Rec {
        Rec { fields: Vec::new() }
    }

    /// Assigns an attribute; a known attribute keeps its position.
    pub fn set(&mut self, name: &'static str, value: V) {
        if let Some(slot) = self.fields.iter_mut().find(|(n, _)| *n == name) {
            slot.1 = value;
        } else {
            self.fields.push((name, value));
        }
    }

    pub fn has(&self, name: &str) -> bool {
        self.fields.iter().any(|(n, _)| *n == name)
    }

    pub fn get(&self, name: &str) -> Option<&V> {
        self.fields.iter().find(|(n, _)| *n == name).map(|(_, v)| v)
    }

    pub fn get_mut(&mut self, name: &str) -> Option<&mut V> {
        self.fields.iter_mut().find(|(n, _)| *n == name).map(|(_, v)| v)
    }

    /// The attribute; `V::None` when it does not exist.
    pub fn v(&self, name: &str) -> &V {
        static NONE: V = V::None;
        self.get(name).unwrap_or(&NONE)
    }

    pub fn int(&self, name: &str) -> i128 {
        self.v(name).as_int()
    }

    pub fn u64(&self, name: &str) -> u64 {
        self.int(name) as u64
    }

    pub fn str(&self, name: &str) -> Option<&str> {
        self.v(name).as_str()
    }

    pub fn bytes(&self, name: &str) -> Option<&[u8]> {
        self.v(name).as_bytes()
    }

    pub fn rec(&self, name: &str) -> Option<&Rec> {
        self.v(name).as_rec()
    }

    pub fn list(&self, name: &str) -> &[V] {
        self.v(name).as_list()
    }

    pub fn flags(&self, name: &str) -> u64 {
        self.int(name) as u64
    }

    pub fn to_json(&self) -> Json {
        Json::Object(self.fields.iter().map(|(n, v)| (n.to_string(), v.to_json())).collect())
    }
}
