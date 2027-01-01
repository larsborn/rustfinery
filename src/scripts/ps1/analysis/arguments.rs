//! Which slots of a .NET call the callee writes through: a port of
//! `refinery.lib.scripts.ps1.analysis.arguments`.
//!
//! A *slot* is the receiver ([`RECEIVER`]) or one argument, addressed by position. The tables are
//! the hand-kept rows of the reference. The reference checks every row against the collected
//! metadata when the module is imported (`_floored`, `_floored_keepers`) and refuses to load when
//! one does not hold; the rows hold for the shipped metadata, so the port resolves the type of each
//! row once and trusts the rest (the tests compare every row's answers with the reference).

use std::collections::BTreeSet;
use std::rc::Rc;

use crate::scripts::base::pystr;
use crate::scripts::ps1::data;
use crate::scripts::ps1::dotnet::TypeName;

/// `RECEIVER`: the slot a call's receiver occupies.
pub const RECEIVER: i64 = -1;

/// `Ps1WrittenSlots`: which slots of one call the callee may write through. `slots` is the union
/// over every overload the call's arity matches; `settled` says whether the arity picked out a
/// single overload.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct WrittenSlots {
    pub slots: BTreeSet<i64>,
    pub settled: bool,
}

impl WrittenSlots {
    pub fn contains(&self, slot: i64) -> bool {
        self.slots.contains(&slot)
    }
}

/// `NOTHING`: nothing is written and the answer is exact.
pub fn nothing() -> WrittenSlots {
    WrittenSlots { slots: BTreeSet::new(), settled: true }
}

/// `UNBOUND`: the table names the member but no overload of it takes this many arguments.
pub fn unbound() -> WrittenSlots {
    WrittenSlots { slots: BTreeSet::new(), settled: false }
}

type Row = (&'static str, &'static str, &'static [(usize, &'static [i64])]);

/// `_STATIC_WRITES`, as written in the reference.
const STATIC_WRITES: &[Row] = &[
    ("array", "clear", &[(3, &[0])]),
    ("array", "constrainedcopy", &[(5, &[2])]),
    ("array", "copy", &[(3, &[1]), (5, &[2])]),
    ("array", "reverse", &[(1, &[0]), (3, &[0])]),
    ("array", "sort", &[(1, &[0]), (2, &[0, 1]), (3, &[0, 1]), (4, &[0, 1]), (5, &[0, 1])]),
    ("buffer", "blockcopy", &[(5, &[2])]),
    ("buffer", "setbyte", &[(3, &[0])]),
    ("convert", "tobase64chararray", &[(5, &[3]), (6, &[3])]),
    ("runtime.interopservices.marshal", "copy", &[(4, &[1])]),
];

/// `_INSTANCE_WRITES`, as written in the reference.
const INSTANCE_WRITES: &[Row] = &[
    ("array", "copyto", &[(2, &[0])]),
    ("array", "setvalue", &[(2, &[RECEIVER]), (3, &[RECEIVER]), (4, &[RECEIVER])]),
    ("collections.arraylist", "add", &[(1, &[RECEIVER])]),
    ("collections.arraylist", "addrange", &[(1, &[RECEIVER])]),
    ("collections.arraylist", "insert", &[(2, &[RECEIVER])]),
    ("collections.arraylist", "clear", &[(0, &[RECEIVER])]),
    ("collections.arraylist", "copyto", &[(1, &[0]), (2, &[0]), (4, &[1])]),
    ("collections.arraylist", "reverse", &[(0, &[RECEIVER]), (2, &[RECEIVER])]),
    ("collections.arraylist", "sort", &[(0, &[RECEIVER]), (1, &[RECEIVER]), (3, &[RECEIVER])]),
    ("collections.bitarray", "set", &[(2, &[RECEIVER])]),
    ("hashtable", "add", &[(2, &[RECEIVER])]),
    ("io.stream", "read", &[(3, &[0])]),
    ("io.textreader", "readblock", &[(3, &[0])]),
    ("random", "nextbytes", &[(1, &[0])]),
    ("security.cryptography.randomnumbergenerator", "getnonzerobytes", &[(1, &[0])]),
    ("security.cryptography.icryptotransform", "transformblock", &[(5, &[3])]),
    ("string", "copyto", &[(4, &[1])]),
    ("string", "replace", &[(2, &[])]),
    ("text.encoding", "getbytes", &[(1, &[]), (3, &[]), (4, &[]), (5, &[3])]),
    ("text.encoding", "getchars", &[(1, &[]), (3, &[]), (4, &[]), (5, &[3])]),
    ("text.encoding", "getstring", &[(1, &[]), (2, &[]), (3, &[])]),
    ("text.stringbuilder", "append", &[(1, &[RECEIVER]), (2, &[RECEIVER]), (3, &[RECEIVER])]),
    ("text.stringbuilder", "appendline", &[(0, &[RECEIVER]), (1, &[RECEIVER])]),
];

/// `_KEEPS_NOTHING_STATIC`.
const KEEPS_NOTHING_STATIC: &[(&str, &str)] = &[("string", "join")];

/// `_KEEPS_NOTHING_ON_A_VALUE`.
const KEEPS_NOTHING_ON_A_VALUE: &[(&str, &str)] = &[("text.encoding", "getstring")];

/// One row of a written-slot table, keyed by the canonical type (`data.required_type_key`).
struct Resolved {
    key: TypeName,
    member: &'static str,
    by_arity: &'static [(usize, &'static [i64])],
}

impl Resolved {
    fn slots_at(&self, arity: usize) -> Option<&'static [i64]> {
        self.by_arity.iter().find(|(a, _)| *a == arity).map(|(_, slots)| *slots)
    }
}

struct Tables {
    static_writes: Vec<Resolved>,
    instance_writes: Vec<Resolved>,
    keeps_static: Vec<(TypeName, &'static str)>,
    keeps_on_a_value: Vec<(TypeName, &'static str)>,
}

fn resolve_rows(rows: &'static [Row]) -> Vec<Resolved> {
    rows.iter()
        .map(|(type_name, member, by_arity)| Resolved { key: data::required_type_key(type_name), member, by_arity })
        .collect()
}

fn resolve_keepers(rows: &'static [(&'static str, &'static str)]) -> Vec<(TypeName, &'static str)> {
    rows.iter().map(|(type_name, member)| (data::required_type_key(type_name), *member)).collect()
}

thread_local! {
    static TABLES: Rc<Tables> = Rc::new(Tables {
        static_writes: resolve_rows(STATIC_WRITES),
        instance_writes: resolve_rows(INSTANCE_WRITES),
        keeps_static: resolve_keepers(KEEPS_NOTHING_STATIC),
        keeps_on_a_value: resolve_keepers(KEEPS_NOTHING_ON_A_VALUE),
    });
}

fn tables() -> Rc<Tables> {
    TABLES.with(|tables| tables.clone())
}

/// The number of parameters of every overload of `member` on `type_name`, on the side `static`
/// names (`data.static_overloads` / `data.instance_overloads`).
fn overload_arities(type_name: &TypeName, member: &str, is_static: bool) -> Vec<usize> {
    let overloads =
        if is_static { data::static_overloads(type_name, member) } else { data::instance_overloads(type_name, member) };
    overloads
        .iter()
        .map(|overload| overload.get("parameters").and_then(|p| p.as_array()).map_or(0, |p| p.len()))
        .collect()
}

/// `_HOLDS_NOTHING`.
const HOLDS_NOTHING: [&str; 15] = [
    "system.boolean",
    "system.byte",
    "system.char",
    "system.decimal",
    "system.double",
    "system.int16",
    "system.int32",
    "system.int64",
    "system.sbyte",
    "system.single",
    "system.string",
    "system.uint16",
    "system.uint32",
    "system.uint64",
    "system.void",
];

/// The checks `_floored` and `_floored_keepers` make when the reference imports the module: every
/// row's type resolves, its member has overloads on the row's side, the arities of a written-slot
/// row are exactly those of the overloads and every slot is one the call has, and every overload
/// of a keep-nothing row returns a type that holds nothing and takes no parameter by reference.
/// The error is the message of the reference's `ValueError` (the type spelled as the row spells
/// it).
pub fn check_tables() -> Result<(), String> {
    for (rows, is_static) in [(STATIC_WRITES, true), (INSTANCE_WRITES, false)] {
        let side = if is_static { "static" } else { "instance" };
        for (type_name, member, by_arity) in rows {
            let key = data::resolve_type(*type_name)
                .ok_or_else(|| format!("a PowerShell analysis table names {:?}, which the collected metadata does not resolve", type_name))?
                .generic_definition();
            let available: BTreeSet<usize> = overload_arities(&key, member, is_static).into_iter().collect();
            if available.is_empty() {
                return Err(format!(
                    "the written-slot table names {}::{}, which the collected metadata carries no {} overload of.",
                    type_name, member, side
                ));
            }
            let given: BTreeSet<usize> = by_arity.iter().map(|(arity, _)| *arity).collect();
            if given != available {
                return Err(format!(
                    "the written-slot table gives {}::{} entries at {:?} arguments where the collected overloads take {:?}",
                    type_name, member, given, available
                ));
            }
            for (arity, slots) in by_arity.iter() {
                let unreachable: Vec<i64> = slots
                    .iter()
                    .copied()
                    .filter(|&slot| !((0 <= slot && (slot as usize) < *arity) || (slot == RECEIVER && !is_static)))
                    .collect();
                if !unreachable.is_empty() {
                    return Err(format!(
                        "the written-slot table gives {}::{} at {} arguments the slots {:?}, which that call has no part at",
                        type_name, member, arity, unreachable
                    ));
                }
            }
        }
    }
    for (rows, is_static) in [(KEEPS_NOTHING_STATIC, true), (KEEPS_NOTHING_ON_A_VALUE, false)] {
        let side = if is_static { "static" } else { "instance" };
        for (type_name, member) in rows {
            let key = data::required_type_key(type_name);
            let overloads = if is_static { data::static_overloads(&key, member) } else { data::instance_overloads(&key, member) };
            if overloads.is_empty() {
                return Err(format!(
                    "the keep-nothing table names {}::{}, which the collected metadata carries no {} overload of.",
                    type_name, member, side
                ));
            }
            for overload in overloads {
                let returns = overload.get("returns").filter(|r| r.truthy()).map(|r| pystr::lower(&r.py_str())).unwrap_or_default();
                if !HOLDS_NOTHING.contains(&returns.as_str()) {
                    return Err(format!("the keep-nothing table names {}::{}, an overload of which returns {}", type_name, member, returns));
                }
                let parameters = overload.get("parameters").and_then(|p| p.as_array()).unwrap_or(&[]);
                if parameters.iter().any(|p| p.get("byref").is_some_and(|b| b.truthy())) {
                    return Err(format!(
                        "the keep-nothing table names {}::{}, an overload of which takes a parameter by reference.",
                        type_name, member
                    ));
                }
            }
        }
    }
    Ok(())
}

/// `keeps_nothing`.
pub fn keeps_nothing(type_name: &TypeName, member: &str, is_static: bool) -> bool {
    let tables = tables();
    let table = if is_static { &tables.keeps_static } else { &tables.keeps_on_a_value };
    let key = type_name.generic_definition();
    let wanted = pystr::lower(member);
    table.iter().any(|(t, m)| *t == key && *m == wanted)
}

/// `written_slots`.
pub fn written_slots(type_name: Option<&TypeName>, member: &str, arity: usize, is_static: bool) -> WrittenSlots {
    let type_name = match type_name {
        None => return across_every_type(member, arity, is_static),
        Some(type_name) => type_name,
    };
    let tables = tables();
    let table = if is_static { &tables.static_writes } else { &tables.instance_writes };
    let key = type_name.generic_definition();
    let wanted = pystr::lower(member);
    let row = match table.iter().find(|row| row.key == key && row.member == wanted) {
        Some(row) => row,
        None => return nothing(),
    };
    let slots = match row.slots_at(arity) {
        Some(slots) => slots,
        None => return unbound(),
    };
    let matched = overload_arities(type_name, member, is_static).into_iter().filter(|&n| n == arity).count();
    WrittenSlots { slots: slots.iter().copied().collect(), settled: matched == 1 }
}

/// `describes`.
pub fn describes(type_name: Option<&TypeName>, member: &str, arity: usize, is_static: bool) -> bool {
    let tables = tables();
    let table = if is_static { &tables.static_writes } else { &tables.instance_writes };
    let wanted = pystr::lower(member);
    if let (Some(type_name), true) = (type_name, is_static) {
        let key = type_name.generic_definition();
        return table.iter().any(|row| row.key == key && row.member == wanted);
    }
    table.iter().any(|row| {
        row.member == wanted
            && row.slots_at(arity).is_some()
            && match type_name {
                None => true,
                Some(type_name) => data::is_assignable_to(type_name, &row.key) == Some(true),
            }
    })
}

/// `_across_every_type`.
fn across_every_type(member: &str, arity: usize, is_static: bool) -> WrittenSlots {
    let tables = tables();
    let table = if is_static { &tables.static_writes } else { &tables.instance_writes };
    let wanted = pystr::lower(member);
    let mut slots = BTreeSet::new();
    let mut named = false;
    for row in table {
        if row.member != wanted {
            continue;
        }
        named = true;
        if let Some(found) = row.slots_at(arity) {
            slots.extend(found.iter().copied());
        }
    }
    if named {
        WrittenSlots { slots, settled: false }
    } else {
        nothing()
    }
}
