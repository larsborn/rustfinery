//! A port of `refinery.lib.scripts.js.builtins`: the functions the language installs on the
//! prototypes of the values a fold holds (`PROTOTYPE_METHODS`), the constructors owning them, and
//! the built-ins whose methods a fold runs.
//!
//! The `frozenset` constants are `LazyLock<HashSet<&'static str>>` of the same name; the dicts are
//! slices or lookup functions. `CONSTRUCTORS` and `PROTOTYPE_FUNCTIONS` hold the one
//! [`BuiltinFunction`] instance of each function, so that `Value::Builtin` identity (the address)
//! is the identity of the reference.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use indexmap::IndexMap;

use super::values::BuiltinFunction;

/// `PROTOTYPE_METHODS`, owners in the order of the reference, keys sorted.
pub static PROTOTYPE_METHODS: &[(&str, &[&str])] = &[
    (
        "Object",
        &[
            "__defineGetter__",
            "__defineSetter__",
            "__lookupGetter__",
            "__lookupSetter__",
            "hasOwnProperty",
            "isPrototypeOf",
            "propertyIsEnumerable",
            "toLocaleString",
            "toString",
            "valueOf",
        ],
    ),
    ("Function", &["apply", "bind", "call", "toString"]),
    (
        "Array",
        &[
            "at",
            "concat",
            "copyWithin",
            "entries",
            "every",
            "fill",
            "filter",
            "find",
            "findIndex",
            "findLast",
            "findLastIndex",
            "flat",
            "flatMap",
            "forEach",
            "includes",
            "indexOf",
            "join",
            "keys",
            "lastIndexOf",
            "map",
            "pop",
            "push",
            "reduce",
            "reduceRight",
            "reverse",
            "shift",
            "slice",
            "some",
            "sort",
            "splice",
            "toLocaleString",
            "toReversed",
            "toSorted",
            "toSpliced",
            "toString",
            "unshift",
            "values",
            "with",
        ],
    ),
    (
        "String",
        &[
            "anchor",
            "at",
            "big",
            "blink",
            "bold",
            "charAt",
            "charCodeAt",
            "codePointAt",
            "concat",
            "endsWith",
            "fixed",
            "fontcolor",
            "fontsize",
            "includes",
            "indexOf",
            "isWellFormed",
            "italics",
            "lastIndexOf",
            "link",
            "localeCompare",
            "match",
            "matchAll",
            "normalize",
            "padEnd",
            "padStart",
            "repeat",
            "replace",
            "replaceAll",
            "search",
            "slice",
            "small",
            "split",
            "startsWith",
            "strike",
            "sub",
            "substr",
            "substring",
            "sup",
            "toLocaleLowerCase",
            "toLocaleUpperCase",
            "toLowerCase",
            "toString",
            "toUpperCase",
            "toWellFormed",
            "trim",
            "trimEnd",
            "trimLeft",
            "trimRight",
            "trimStart",
            "valueOf",
        ],
    ),
    ("Number", &["toExponential", "toFixed", "toLocaleString", "toPrecision", "toString", "valueOf"]),
    ("Boolean", &["toString", "valueOf"]),
];

/// `PROTOTYPE_METHODS.get(owner)`.
pub fn prototype_methods(owner: &str) -> Option<&'static [&'static str]> {
    PROTOTYPE_METHODS.iter().find(|(o, _)| *o == owner).map(|(_, methods)| *methods)
}

/// `key in PROTOTYPE_METHODS[owner]` (false for an owner that is not a key).
pub fn has_prototype_method(owner: &str, key: &str) -> bool {
    prototype_methods(owner).is_some_and(|methods| methods.contains(&key))
}

/// `ALIASED_METHODS`.
pub static ALIASED_METHODS: &[((&str, &str), &str)] = &[(("String", "trimLeft"), "trimStart"), (("String", "trimRight"), "trimEnd")];

/// `ALIASED_METHODS.get((owner, key))`.
pub fn aliased_method(owner: &str, key: &str) -> Option<&'static str> {
    ALIASED_METHODS.iter().find(|((o, k), _)| *o == owner && *k == key).map(|(_, name)| *name)
}

/// `HTML_METHODS`.
pub static HTML_METHODS: &[(&str, (&str, &str))] = &[
    ("anchor", ("a", "name")),
    ("big", ("big", "")),
    ("blink", ("blink", "")),
    ("bold", ("b", "")),
    ("fixed", ("tt", "")),
    ("fontcolor", ("font", "color")),
    ("fontsize", ("font", "size")),
    ("italics", ("i", "")),
    ("link", ("a", "href")),
    ("small", ("small", "")),
    ("strike", ("strike", "")),
    ("sub", ("sub", "")),
    ("sup", ("sup", "")),
];

/// `HTML_METHODS.get(name)`.
pub fn html_method(name: &str) -> Option<(&'static str, &'static str)> {
    HTML_METHODS.iter().find(|(n, _)| *n == name).map(|(_, tag)| *tag)
}

fn set(items: &[&'static str]) -> HashSet<&'static str> {
    items.iter().copied().collect()
}

/// `ITERATOR_METHODS`.
pub static ITERATOR_METHODS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| set(&["entries", "keys", "values"]));

/// `PROTOTYPE_CHAIN_PROPERTIES`.
pub static PROTOTYPE_CHAIN_PROPERTIES: LazyLock<HashSet<&'static str>> = LazyLock::new(|| set(&["__proto__", "constructor"]));

/// `OBJECT_PROTOTYPE_MEMBERS`.
pub static OBJECT_PROTOTYPE_MEMBERS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    let mut names = set(prototype_methods("Object").unwrap());
    names.extend(PROTOTYPE_CHAIN_PROPERTIES.iter().copied());
    names
});

/// `BUILTIN_MEMBER_NAMES`.
pub static BUILTIN_MEMBER_NAMES: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    let mut names: HashSet<&'static str> = PROTOTYPE_METHODS.iter().flat_map(|(_, methods)| methods.iter().copied()).collect();
    names.extend(PROTOTYPE_CHAIN_PROPERTIES.iter().copied());
    names
});

fn leak(name: &str, is_constructor: bool) -> &'static BuiltinFunction {
    Box::leak(Box::new(BuiltinFunction::new(name, is_constructor)))
}

/// `CONSTRUCTORS`, in the order of the reference.
pub static CONSTRUCTORS: LazyLock<IndexMap<&'static str, &'static BuiltinFunction>> = LazyLock::new(|| {
    PROTOTYPE_METHODS.iter().map(|(owner, _)| *owner).chain(["RegExp"]).map(|owner| (owner, leak(owner, true))).collect()
});

/// `PROTOTYPE_FUNCTIONS`, by `(owner, key)`.
pub static PROTOTYPE_FUNCTIONS: LazyLock<HashMap<(&'static str, &'static str), &'static BuiltinFunction>> = LazyLock::new(|| {
    let mut functions: HashMap<(&'static str, &'static str), &'static BuiltinFunction> = HashMap::new();
    for (owner, methods) in PROTOTYPE_METHODS {
        for key in methods.iter() {
            let name = aliased_method(owner, key).unwrap_or(key);
            let function = *functions.entry((owner, name)).or_insert_with(|| leak(name, false));
            functions.insert((owner, key), function);
        }
    }
    functions
});

/// `PROTOTYPE_FUNCTIONS.get((owner, key))`.
pub fn prototype_function(owner: &str, key: &str) -> Option<&'static BuiltinFunction> {
    let (o, _) = PROTOTYPE_METHODS.iter().find(|(o, _)| *o == owner)?;
    let k = prototype_methods(o)?.iter().find(|k| **k == key)?;
    PROTOTYPE_FUNCTIONS.get(&(*o, *k)).copied()
}

/// `CONSTRUCTORS.get(owner)`.
pub fn constructor(owner: &str) -> Option<&'static BuiltinFunction> {
    CONSTRUCTORS.get(owner).copied()
}

/// `RECEIVER_WRITING_METHODS`.
pub static RECEIVER_WRITING_METHODS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    set(&["__defineGetter__", "__defineSetter__", "copyWithin", "fill", "pop", "push", "reverse", "shift", "sort", "splice", "unshift"])
});

/// `PURE_INTRINSIC_METHODS`.
pub static PURE_INTRINSIC_METHODS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    set(&[
        "String.fromCharCode",
        "Array.isArray",
        "Math.abs",
        "Math.ceil",
        "Math.floor",
        "Math.round",
        "Math.trunc",
        "Math.sign",
        "Math.max",
        "Math.min",
        "Math.pow",
        "Math.sqrt",
        "Math.cbrt",
        "Math.log",
        "Math.log2",
        "Math.log10",
        "Math.exp",
        "Number.isNaN",
        "Number.isFinite",
        "Number.isInteger",
        "Number.isSafeInteger",
        "Number.parseInt",
        "Number.parseFloat",
    ])
});

/// `PURE_GLOBAL_FUNCTIONS`.
pub static PURE_GLOBAL_FUNCTIONS: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| set(&["parseInt", "parseFloat", "isNaN", "isFinite"]));

/// `PURE_INTRINSIC_ROOTS`.
pub static PURE_INTRINSIC_ROOTS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    let mut names: HashSet<&'static str> = PURE_INTRINSIC_METHODS.iter().map(|name| name.split('.').next().unwrap()).collect();
    names.extend(PURE_GLOBAL_FUNCTIONS.iter().copied());
    names
});

#[cfg(test)]
mod tests {
    use serde_json::{json, Value as J};

    use super::*;
    use crate::scripts::js::values::test_vectors::rows_of;

    fn sorted(set: &HashSet<&'static str>) -> J {
        let mut items: Vec<&str> = set.iter().copied().collect();
        items.sort();
        json!(items)
    }

    #[test]
    fn builtins_vectors() {
        let rows = rows_of("builtins");
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        let methods: Vec<J> = PROTOTYPE_METHODS
            .iter()
            .map(|(owner, keys)| {
                let mut keys = keys.to_vec();
                keys.sort();
                json!([owner, keys])
            })
            .collect();
        assert_eq!(row["PROTOTYPE_METHODS"], json!(methods));
        let aliased: Vec<J> = ALIASED_METHODS.iter().map(|((o, k), v)| json!([[o, k], v])).collect();
        assert_eq!(row["ALIASED_METHODS"], json!(aliased));
        let html: Vec<J> = HTML_METHODS.iter().map(|(k, (t, a))| json!([k, [t, a]])).collect();
        assert_eq!(row["HTML_METHODS"], json!(html));
        assert_eq!(row["ITERATOR_METHODS"], sorted(&ITERATOR_METHODS));
        assert_eq!(row["PROTOTYPE_CHAIN_PROPERTIES"], sorted(&PROTOTYPE_CHAIN_PROPERTIES));
        assert_eq!(row["OBJECT_PROTOTYPE_MEMBERS"], sorted(&OBJECT_PROTOTYPE_MEMBERS));
        assert_eq!(row["BUILTIN_MEMBER_NAMES"], sorted(&BUILTIN_MEMBER_NAMES));
        assert_eq!(row["RECEIVER_WRITING_METHODS"], sorted(&RECEIVER_WRITING_METHODS));
        assert_eq!(row["PURE_INTRINSIC_METHODS"], sorted(&PURE_INTRINSIC_METHODS));
        assert_eq!(row["PURE_GLOBAL_FUNCTIONS"], sorted(&PURE_GLOBAL_FUNCTIONS));
        assert_eq!(row["PURE_INTRINSIC_ROOTS"], sorted(&PURE_INTRINSIC_ROOTS));
        let constructors: Vec<J> = CONSTRUCTORS.iter().map(|(k, v)| json!([k, v.name, v.is_constructor, v.repr()])).collect();
        assert_eq!(row["CONSTRUCTORS"], json!(constructors));
        // PROTOTYPE_FUNCTIONS: name, flag and the keys holding the same instance
        let mut keys: Vec<(&str, &str)> = PROTOTYPE_FUNCTIONS.keys().copied().collect();
        keys.sort();
        let mut functions: Vec<J> = keys
            .iter()
            .map(|(o, k)| {
                let function = PROTOTYPE_FUNCTIONS[&(*o, *k)];
                let same: Vec<J> = keys
                    .iter()
                    .filter(|key| std::ptr::eq(PROTOTYPE_FUNCTIONS[*key], function))
                    .map(|(o2, k2)| json!([o2, k2]))
                    .collect();
                json!([o, k, function.name, function.is_constructor, same])
            })
            .collect();
        functions.sort_by_key(|j| j.to_string());
        let mut expected: Vec<J> = row["PROTOTYPE_FUNCTIONS"].as_array().unwrap().clone();
        expected.sort_by_key(|j| j.to_string());
        assert_eq!(expected, functions);
        for (o, k) in keys {
            assert!(std::ptr::eq(prototype_function(o, k).unwrap(), PROTOTYPE_FUNCTIONS[&(o, k)]));
            assert!(has_prototype_method(o, k));
        }
        assert!(prototype_function("String", "foo").is_none());
        assert!(constructor("RegExp").is_some() && constructor("Math").is_none());
        assert_eq!(html_method("anchor"), Some(("a", "name")));
        assert_eq!(aliased_method("String", "trimRight"), Some("trimEnd"));
    }
}
