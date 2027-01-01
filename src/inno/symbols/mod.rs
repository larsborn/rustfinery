//! Port of `refinery.lib.inno.symbols`: the declarations of the functions, classes and events that
//! Inno Setup and Pascal Script provide to a script.
//!
//! The Python module parses its declarations from docstrings when it is imported; here the parsed
//! tables are generated into [`tables`] by `temp/inno/I/gen_symbols.py` and turned into the same
//! case-insensitive dictionaries on first use. The parser itself (`parse_decl`, `parse_function`)
//! is therefore not ported.

use std::sync::OnceLock;

use indexmap::IndexMap;

use super::{casefold, CaseInsensitiveDict};

mod tables;

/// A parameter of a documented declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IFPSParam {
    pub name: &'static str,
    /// The name of the type, `None` for an untyped parameter (`var X`).
    pub type_: Option<&'static str>,
    /// True unless the parameter is passed by reference (`var`).
    pub const_: bool,
}

/// A documented declaration of a function, procedure, property accessor or method.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IFPSSignature {
    pub name: &'static str,
    /// `procedure`, `function`, `property`, `constructor`, `getter` or `setter`.
    pub kind: &'static str,
    pub parameters: &'static [IFPSParam],
    pub return_type: Option<&'static str>,
    pub void: bool,
}

impl IFPSSignature {
    pub fn argc(&self) -> usize {
        self.parameters.len()
    }
}

/// A documented class and its members; property accessors appear as `Get<Name>` and
/// `Set<Name>`, with the object as their first parameter `This`.
#[derive(Clone, Debug)]
pub struct IFPSClass {
    pub name: &'static str,
    pub members: CaseInsensitiveDict<&'static IFPSSignature>,
}

/// `IFPSClasses`: the documented classes and every type name that the documentation mentions.
#[derive(Clone, Debug)]
pub struct IFPSClassReference {
    /// From the case-folded name of a type to its documented spelling.
    pub types: IndexMap<String, &'static str>,
    pub classes: CaseInsensitiveDict<IFPSClass>,
}

/// `IFPSAPI`: the functions of Inno Setup and Pascal Script by name.
pub fn ifps_api() -> &'static CaseInsensitiveDict<&'static IFPSSignature> {
    static API: OnceLock<CaseInsensitiveDict<&'static IFPSSignature>> = OnceLock::new();
    API.get_or_init(|| {
        let mut d = CaseInsensitiveDict::new();
        for (name, sig) in tables::API {
            d.insert(name, sig);
        }
        d
    })
}

/// `IFPSClasses`.
pub fn ifps_classes() -> &'static IFPSClassReference {
    static CLASSES: OnceLock<IFPSClassReference> = OnceLock::new();
    CLASSES.get_or_init(|| {
        let mut types = IndexMap::new();
        for (k, v) in tables::TYPES {
            types.insert(k.to_string(), *v);
        }
        let mut classes = CaseInsensitiveDict::new();
        for (key, name, members) in tables::CLASSES {
            let mut m = CaseInsensitiveDict::new();
            for (mk, sig) in members.iter() {
                m.insert(mk, sig);
            }
            classes.insert(key, IFPSClass { name, members: m });
        }
        IFPSClassReference { types, classes }
    })
}

/// `IFPSClasses.Types.get(name.casefold(), name)`: the documented spelling of a type name.
pub fn normalize_type_name(name: &str) -> String {
    match ifps_classes().types.get(&casefold(name)) {
        Some(n) => n.to_string(),
        None => name.to_string(),
    }
}

/// `IFPSEvents`: the event functions that Setup calls in a script, by name.
pub fn ifps_events() -> &'static CaseInsensitiveDict<&'static IFPSSignature> {
    static EVENTS: OnceLock<CaseInsensitiveDict<&'static IFPSSignature>> = OnceLock::new();
    EVENTS.get_or_init(|| {
        let mut d = CaseInsensitiveDict::new();
        for (sig, _) in tables::EVENTS {
            d.insert(sig.name, sig);
        }
        d
    })
}

/// `IFPSEventDescriptions`: each event with the description of when Setup calls it.
pub fn ifps_event_descriptions() -> &'static [(IFPSSignature, &'static str)] {
    tables::EVENTS
}
