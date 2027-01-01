//! `BUILTIN_REGISTRY` of `refinery.lib.scripts.js.deobfuscation.interpreter`: the functions of the
//! host the interpreter (and the simplifier) computes, `registered_builtin`, and the helpers the
//! registered functions share (`_to_index`, `_from_end`, ...).
//!
//! Every registered function is wrapped by `_as_a_value` in the reference, so a call costs two
//! frames (`as_a_value` and the function) before the function's own calls; [`RegisteredBuiltin`]
//! counts them. A Python `int` an answer is is held as its double.

use std::sync::LazyLock;

use indexmap::IndexMap;
use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};

use super::{enter, js_throw, probe, Sig, Stop, MAX_ARRAY_LEN, R};
use crate::scripts::base::pystr;
use crate::scripts::js::analysis::environment::HostEnvironment;
use crate::scripts::js::analysis::intrinsics::prototype_owner;
use crate::scripts::js::builtins::HTML_METHODS;
use crate::scripts::js::deobfuscation::helpers::{code_points, own_property_keys};
use crate::scripts::js::model::JsTree;
use crate::scripts::js::numbers::{canonical_array_index, is_trimmable, js_parse_float, js_parse_int};
use crate::scripts::js::utf16::{from_code_units, to_code_units};
use crate::scripts::js::values::{
    array_element_string, converts_uninterceptably, js_pow, js_strict_equal, longer_than_a_fold_builds, to_int,
    to_int32, to_number, to_string, to_uint32, utf8_text, TextJoiner, Value, LONGEST_TEXT,
};

/// `sys.maxsize`.
const MAXSIZE: i128 = i64::MAX as i128;

/// The owner of a registry key: a Python type of the value domain (its `__name__`: `str`, `list`,
/// `int`, `float`, `JsBuffer`), the name of a static object (`'Math'`), or `None` (a global).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Owner {
    Type(&'static str),
    Static(&'static str),
    Global,
}

/// A method computes for a receiver, a static or global function for its arguments alone.
#[derive(Clone, Copy)]
enum Body {
    Method(fn(&mut JsTree, &Value, &[Value]) -> R<Value>),
    Function(fn(&mut JsTree, &[Value]) -> R<Value>),
    /// `_register_html_method(method, tag, attribute)`.
    Html(&'static str, &'static str),
}

/// `RegisteredBuiltin`. The function is wrapped as `_as_a_value` wraps it: call it with
/// [`RegisteredBuiltin::call`].
pub struct RegisteredBuiltin {
    pub owner: Owner,
    pub name: &'static str,
    body: Body,
    pub reads_strings: bool,
    pub engine_written: bool,
}

impl RegisteredBuiltin {
    /// `builtin.function(obj, args)` for a method (`receiver` given) or `builtin.function(args)`
    /// for a function, through `_as_a_value`. `Stop::Interpreter` covers `HostApproximated`.
    pub fn call(&self, tree: &mut JsTree, receiver: Option<&Value>, args: &[Value]) -> Result<Value, Stop> {
        self.call_inner(tree, receiver, args).map_err(Sig::into_stop)
    }

    /// `_as_a_value(fn)(*args)`.
    pub(super) fn call_inner(&self, tree: &mut JsTree, receiver: Option<&Value>, args: &[Value]) -> R<Value> {
        // as_a_value
        enter(tree, 1)?;
        let result = self.as_a_value(tree, receiver, args);
        tree.leave(1);
        result
    }

    fn as_a_value(&self, tree: &mut JsTree, receiver: Option<&Value>, args: &[Value]) -> R<Value> {
        enter(tree, 1)?;
        let result = match self.body {
            Body::Method(f) => f(tree, receiver.unwrap_or(&Value::Undefined), args),
            Body::Function(f) => f(tree, args),
            Body::Html(tag, attribute) => create_html(tree, receiver.unwrap_or(&Value::Undefined), args, tag, attribute),
        };
        tree.leave(1);
        let result = match result {
            Err(Sig::Host) => return Err(Sig::Interp),
            other => other?,
        };
        if let Value::Str(text) = &result {
            probe(tree, to_code_units_depth(text))?;
            let units = to_code_units(text);
            let length = pystr::len(&units);
            probe(tree, longer_than_depth(length))?;
            if longer_than_a_fold_builds(tree, length) {
                return Err(Sig::Interp);
            }
            return Ok(Value::Str(units));
        }
        Ok(result)
    }
}

/// The frames of `to_code_units` for `text`: the function, and `_spell_as_units` with
/// `code_units` where a character above the basic plane is rewritten.
pub(super) fn to_code_units_depth(text: &str) -> usize {
    if text.chars().any(|c| c as u32 >= 0x10000 && !pystr::is_surrogate(c)) {
        3
    } else {
        1
    }
}

/// The frames of `from_code_units` for `text`: the function, and `_join_pair` where a pair is
/// joined.
pub(super) fn from_code_units_depth(text: &str) -> usize {
    let chars: Vec<char> = text.chars().collect();
    for pair in chars.windows(2) {
        let (a, b) = (pystr::ord(pair[0]), pystr::ord(pair[1]));
        if (0xD800..0xDC00).contains(&a) && (0xDC00..0xE000).contains(&b) {
            return 2;
        }
    }
    1
}

/// The frames of `longer_than_a_fold_builds(length)`: `longest_text` is asked only above
/// `LONGEST_TEXT`.
pub(super) fn longer_than_depth(length: usize) -> usize {
    if length > LONGEST_TEXT {
        2
    } else {
        1
    }
}

// ------------------------------------------------------------------------------------------------
// The registry
// ------------------------------------------------------------------------------------------------

fn method(owner: &'static str, name: &'static str, f: fn(&mut JsTree, &Value, &[Value]) -> R<Value>) -> RegisteredBuiltin {
    RegisteredBuiltin { owner: Owner::Type(owner), name, body: Body::Method(f), reads_strings: false, engine_written: false }
}

fn function(owner: Owner, name: &'static str, f: fn(&mut JsTree, &[Value]) -> R<Value>) -> RegisteredBuiltin {
    RegisteredBuiltin { owner, name, body: Body::Function(f), reads_strings: false, engine_written: false }
}

fn reading_strings(mut builtin: RegisteredBuiltin) -> RegisteredBuiltin {
    builtin.reads_strings = true;
    builtin
}

/// `BUILTIN_REGISTRY`, in the order the reference registers its keys (stacked decorators apply
/// from the bottom up).
pub static BUILTIN_REGISTRY: LazyLock<IndexMap<(Owner, &'static str), RegisteredBuiltin>> = LazyLock::new(|| {
    use Owner::{Global, Static};
    let mut entries: Vec<RegisteredBuiltin> = vec![
        method("str", "charAt", str_char_at),
        method("str", "charCodeAt", str_char_code_at),
        method("str", "indexOf", str_index_of),
        method("str", "lastIndexOf", str_last_index_of),
        method("str", "includes", str_includes),
        method("str", "startsWith", str_starts_with),
        method("str", "endsWith", str_ends_with),
        method("list", "slice", slice),
        method("str", "slice", slice),
        method("str", "substring", str_substring),
        method("str", "substr", str_substr),
        method("str", "split", str_split),
        method("str", "replace", str_replace),
        method("str", "replaceAll", str_replace_all),
        method("str", "toLowerCase", str_to_lower),
        method("str", "toUpperCase", str_to_upper),
        method("str", "trim", str_trim),
        method("str", "trimStart", str_trim_start),
        method("str", "trimEnd", str_trim_end),
        method("str", "repeat", str_repeat),
        method("str", "padStart", str_pad_start),
        method("str", "padEnd", str_pad_end),
        method("list", "at", at),
        method("str", "at", at),
    ];
    for (name, (tag, attribute)) in HTML_METHODS.iter() {
        entries.push(RegisteredBuiltin {
            owner: Owner::Type("str"),
            name,
            body: Body::Html(tag, attribute),
            reads_strings: true,
            engine_written: true,
        });
    }
    entries.extend([
        function(Static("String"), "fromCharCode", string_from_char_code),
        function(Static("JSON"), "parse", json_parse),
        method("list", "push", arr_push),
        method("list", "pop", arr_pop),
        method("list", "shift", arr_shift),
        method("list", "unshift", arr_unshift),
        method("list", "reverse", arr_reverse),
        method("list", "concat", arr_concat),
        method("list", "splice", arr_splice),
        method("list", "join", arr_join),
        method("list", "toString", arr_to_string),
        method("float", "toString", number_to_string),
        method("int", "toString", number_to_string),
        method("list", "indexOf", arr_index_of),
        method("list", "includes", arr_includes),
        method("list", "flat", arr_flat),
        method("list", "fill", arr_fill),
        function(Static("Math"), "floor", math_floor),
        function(Static("Math"), "ceil", math_ceil),
        function(Static("Math"), "round", math_round),
        function(Static("Math"), "abs", math_abs),
        function(Static("Math"), "pow", math_pow),
        function(Static("Math"), "sqrt", math_sqrt),
        function(Static("Math"), "min", math_min),
        function(Static("Math"), "max", math_max),
        function(Static("Math"), "trunc", math_trunc),
        function(Static("Math"), "sign", math_sign),
        function(Static("Math"), "log", math_log),
        function(Static("Math"), "log2", math_log2),
        function(Static("Number"), "parseInt", global_parse_int),
        function(Global, "parseInt", global_parse_int),
        function(Static("Number"), "parseFloat", global_parse_float),
        function(Global, "parseFloat", global_parse_float),
        function(Global, "isNaN", global_is_nan),
        function(Global, "isFinite", global_is_finite),
        function(Global, "Number", global_number),
        function(Global, "String", global_string),
        reading_strings(function(Global, "atob", global_atob)),
        reading_strings(function(Global, "btoa", global_btoa)),
        reading_strings(function(Global, "escape", global_escape)),
        reading_strings(function(Global, "unescape", global_unescape)),
        reading_strings(function(Global, "decodeURIComponent", global_decode_uri_component)),
        reading_strings(function(Global, "encodeURIComponent", global_encode_uri_component)),
        function(Static("Object"), "keys", object_keys),
        function(Static("Object"), "values", object_values),
        function(Static("Object"), "entries", object_entries),
        function(Global, "Array", global_array),
        function(Static("Array"), "from", array_from),
        function(Static("Array"), "isArray", array_is_array),
        function(Static("Buffer"), "from", buffer_from),
        method("JsBuffer", "toString", list_to_string),
        method("JsBuffer", "indexOf", buffer_index_of),
        method("JsBuffer", "lastIndexOf", buffer_last_index_of),
        method("JsBuffer", "includes", buffer_includes),
    ]);
    let mut registry = IndexMap::new();
    for entry in entries {
        registry.insert((entry.owner, entry.name), entry);
    }
    registry
});

/// The index of `BUILTIN_REGISTRY` by owner and name.
static REGISTRY_INDEX: LazyLock<std::collections::HashMap<Owner, std::collections::HashMap<&'static str, usize>>> = LazyLock::new(|| {
    let mut index: std::collections::HashMap<Owner, std::collections::HashMap<&'static str, usize>> = std::collections::HashMap::new();
    for (i, (owner, name)) in BUILTIN_REGISTRY.keys().enumerate() {
        index.entry(*owner).or_default().insert(name, i);
    }
    index
});

/// `BUILTIN_REGISTRY.get((owner, name))`.
pub fn registry_get(owner: Owner, name: &str) -> Option<&'static RegisteredBuiltin> {
    let i = *REGISTRY_INDEX.get(&owner)?.get(name)?;
    BUILTIN_REGISTRY.get_index(i).map(|(_, builtin)| builtin)
}

/// The frames `registered_builtin` takes for a key it holds: itself, and where it asks the host,
/// `has_function` with the `engine` property and the `Enum.__hash__` of `_SPECS[self]`.
pub(super) fn registered_builtin_depth(owner: Owner, found: bool) -> usize {
    if !found {
        1
    } else if matches!(owner, Owner::Static(_)) {
        1
    } else {
        4
    }
}

/// `registered_builtin`.
pub fn registered_builtin(owner: Owner, name: &str, environment: HostEnvironment) -> Option<&'static RegisteredBuiltin> {
    let builtin = registry_get(owner, name)?;
    if builtin.engine_written && environment.engine().is_none() {
        return None;
    }
    let owner = match owner {
        Owner::Type(t) => prototype_owner(t),
        Owner::Static(_) => return Some(builtin),
        Owner::Global => None,
    };
    if !environment.has_function(owner, name) {
        return None;
    }
    Some(builtin)
}

/// `registered_builtin` counting its frames: `found` keys ask the host.
pub(super) fn registered_builtin_framed(tree: &mut JsTree, owner: Owner, name: &str, environment: HostEnvironment) -> R<Option<&'static RegisteredBuiltin>> {
    let builtin = registry_get(owner, name);
    let mut depth = registered_builtin_depth(owner, builtin.is_some());
    if let Some(b) = builtin {
        if b.engine_written && environment.engine().is_none() {
            // `environment.engine` (a property) with the `Enum.__hash__` of `_SPECS[self]`
            depth = 3;
        }
    }
    probe(tree, depth)?;
    Ok(registered_builtin(owner, name, environment))
}

/// `STATIC_OBJECTS`.
pub const STATIC_OBJECTS: [&str; 7] = ["Math", "String", "Object", "Array", "Number", "JSON", "Buffer"];

pub fn is_static_object(name: &str) -> bool {
    STATIC_OBJECTS.contains(&name)
}

/// `is_runtime_name`.
pub fn is_runtime_name(name: &str) -> bool {
    is_static_object(name) || registry_get(Owner::Global, name).is_some()
}

// ------------------------------------------------------------------------------------------------
// Shared helpers
// ------------------------------------------------------------------------------------------------

fn chars(s: &str) -> Vec<char> {
    s.chars().collect()
}

fn text(c: &[char]) -> String {
    c.iter().collect()
}

fn arg(args: &[Value], i: usize) -> Value {
    args.get(i).cloned().unwrap_or(Value::Undefined)
}

/// `int(n)` for a finite double, saturated to the range of `i128` (every use compares or clamps).
fn trunc_i128(n: f64) -> i128 {
    n.trunc() as i128
}

/// `_to_index`.
pub(super) fn to_index(tree: &mut JsTree, value: &Value) -> R<i128> {
    enter(tree, 1)?;
    let n = to_number(tree, value);
    tree.leave(1);
    let n = n?;
    Ok(if n.is_nan() {
        0
    } else if n == f64::INFINITY {
        MAXSIZE
    } else if n == f64::NEG_INFINITY {
        -MAXSIZE
    } else {
        trunc_i128(n)
    })
}

/// `_index_or`.
fn index_or(tree: &mut JsTree, args: &[Value], position: usize, absent: i128) -> R<i128> {
    enter(tree, 1)?;
    let result = if position >= args.len() || args[position].is_undefined() { Ok(absent) } else { to_index(tree, &args[position]) };
    tree.leave(1);
    result
}

/// `_from_end`.
fn from_end(tree: &mut JsTree, index: i128, length: i128) -> R<i128> {
    probe(tree, 1)?;
    Ok(if index < 0 { (length.saturating_add(index)).max(0) } else { index })
}

/// `_to_array_length`.
pub(super) fn to_array_length(tree: &mut JsTree, value: &Value) -> R<u32> {
    enter(tree, 1)?;
    let result = (|| -> R<_> {
        let number_len = to_number(tree, value)?;
        probe(tree, 2)?;
        let length = to_uint32(number_len);
        if length as f64 != number_len {
            return Err(js_throw(tree, "RangeError", "Invalid array length"));
        }
        Ok(length)
    })();
    tree.leave(1);
    result
}

/// `_element_read`.
fn element_read(tree: &mut JsTree, value: Value) -> R<Value> {
    probe(tree, 1)?;
    Ok(if matches!(value, Value::Hole) { Value::Undefined } else { value })
}

/// Python `seq[start:end]` bounds for non-negative `start` / `end`.
fn bounds(start: i128, end: i128, n: usize) -> (usize, usize) {
    let n = n as i128;
    let s = start.clamp(0, n);
    let e = end.clamp(0, n);
    if s >= e {
        (s as usize, s as usize)
    } else {
        (s as usize, e as usize)
    }
}

/// Python `hay.find(needle, start)` with `start >= 0`.
fn py_find(hay: &[char], needle: &[char], start: i128) -> i128 {
    let n = hay.len() as i128;
    if start > n || n - start < needle.len() as i128 {
        return -1;
    }
    let start = start as usize;
    if needle.is_empty() {
        return start as i128;
    }
    let last = hay.len() - needle.len();
    let mut i = start;
    while i <= last {
        if &hay[i..i + needle.len()] == needle {
            return i as i128;
        }
        i += 1;
    }
    -1
}

/// Python `hay.rfind(needle, 0, end)` with `end >= 0`.
fn py_rfind(hay: &[char], needle: &[char], end: i128) -> i128 {
    let end = end.min(hay.len() as i128) as usize;
    if end < needle.len() {
        return -1;
    }
    let mut i = end - needle.len();
    loop {
        if &hay[i..i + needle.len()] == needle {
            return i as i128;
        }
        if i == 0 {
            return -1;
        }
        i -= 1;
    }
}

fn num(n: i128) -> Value {
    Value::Number(n as f64)
}

/// The receiver as code units.
fn receiver_text(value: &Value) -> Vec<char> {
    match value {
        Value::Str(s) => chars(s),
        _ => Vec::new(),
    }
}

/// A snapshot of an array receiver's elements.
fn items(value: &Value) -> Vec<Value> {
    value.as_list().map(|a| a.borrow().clone()).unwrap_or_default()
}

/// Joins parts as `joined_text` does. `offset` is how many frames the code pushing a part runs
/// below the frame of `joined_text` (a generator handing the parts runs one below it); the
/// `longer_than_a_fold_builds` that `joined_text` asks runs one frame below `joined_text`.
pub(super) struct Joined {
    joiner: TextJoiner,
    separator_len: isize,
    length: isize,
    offset: isize,
}

impl Joined {
    pub(super) fn new(separator: &str, offset: isize) -> Joined {
        let separator_len = pystr::len(separator) as isize;
        Joined { joiner: TextJoiner::new(separator), separator_len, length: -separator_len, offset }
    }

    pub(super) fn push(&mut self, tree: &mut JsTree, part: String) -> R<()> {
        self.length += self.separator_len + pystr::len(&part) as isize;
        let depth = longer_than_depth(self.length.max(0) as usize) as isize - self.offset;
        if depth > 0 {
            probe(tree, depth as usize)?;
        }
        self.joiner.push(tree, part).map_err(Sig::from)
    }

    pub(super) fn finish(self) -> String {
        self.joiner.finish()
    }
}

// ------------------------------------------------------------------------------------------------
// String methods
// ------------------------------------------------------------------------------------------------

fn str_char_at(tree: &mut JsTree, s: &Value, args: &[Value]) -> R<Value> {
    let s = receiver_text(s);
    let idx = if args.is_empty() { 0 } else { to_index(tree, &args[0])? };
    if 0 <= idx && idx < s.len() as i128 {
        return Ok(Value::Str(s[idx as usize].to_string()));
    }
    Ok(Value::str(""))
}

fn str_char_code_at(tree: &mut JsTree, s: &Value, args: &[Value]) -> R<Value> {
    let s = receiver_text(s);
    let idx = if args.is_empty() { 0 } else { to_index(tree, &args[0])? };
    if 0 <= idx && idx < s.len() as i128 {
        return Ok(Value::Number(pystr::ord(s[idx as usize]) as f64));
    }
    Ok(Value::Number(f64::NAN))
}

fn str_index_of(tree: &mut JsTree, s: &Value, args: &[Value]) -> R<Value> {
    let s = receiver_text(s);
    if args.is_empty() {
        return Ok(num(-1));
    }
    let search = chars(&to_string(tree, &args[0])?);
    let start = if args.len() > 1 { to_index(tree, &args[1])? } else { 0 };
    Ok(num(py_find(&s, &search, start.max(0))))
}

fn str_last_index_of(tree: &mut JsTree, s: &Value, args: &[Value]) -> R<Value> {
    let s = receiver_text(s);
    if args.is_empty() {
        return Ok(num(-1));
    }
    let search = chars(&to_string(tree, &args[0])?);
    let n = s.len() as i128;
    let start = if args.len() > 1 {
        let pos = to_number(tree, &args[1])?;
        if pos.is_nan() {
            n
        } else {
            to_index(tree, &args[1])?.min(n).max(0)
        }
    } else {
        n
    };
    Ok(num(py_rfind(&s, &search, start + search.len() as i128)))
}

fn str_includes(tree: &mut JsTree, s: &Value, args: &[Value]) -> R<Value> {
    let s = receiver_text(s);
    if args.is_empty() {
        return Ok(Value::Bool(false));
    }
    let search = chars(&to_string(tree, &args[0])?);
    let start = if args.len() > 1 { to_index(tree, &args[1])? } else { 0 };
    Ok(Value::Bool(py_find(&s, &search, start.max(0)) != -1))
}

fn str_starts_with(tree: &mut JsTree, s: &Value, args: &[Value]) -> R<Value> {
    let s = receiver_text(s);
    if args.is_empty() {
        return Ok(Value::Bool(false));
    }
    let prefix = chars(&to_string(tree, &args[0])?);
    let start = if args.len() > 1 { to_index(tree, &args[1])?.max(0) } else { 0 };
    let (a, b) = bounds(start, s.len() as i128, s.len());
    Ok(Value::Bool(s[a..b].starts_with(&prefix)))
}

fn str_ends_with(tree: &mut JsTree, s: &Value, args: &[Value]) -> R<Value> {
    let s = receiver_text(s);
    if args.is_empty() {
        return Ok(Value::Bool(false));
    }
    let suffix = chars(&to_string(tree, &args[0])?);
    let n = s.len() as i128;
    let end = index_or(tree, args, 1, n)?.min(n).max(0);
    Ok(Value::Bool(s[..end as usize].ends_with(&suffix)))
}

/// `_slice`, for a string or an array (a new list).
fn slice(tree: &mut JsTree, sequence: &Value, args: &[Value]) -> R<Value> {
    let n = match sequence {
        Value::Str(s) => pystr::len(s),
        other => other.as_list().map(|a| a.borrow().len()).unwrap_or(0),
    } as i128;
    let start = if args.is_empty() { 0 } else { to_index(tree, &args[0])? };
    let start = from_end(tree, start, n)?;
    let end = index_or(tree, args, 1, n)?;
    let end = from_end(tree, end, n)?;
    let (a, b) = bounds(start, end, n as usize);
    Ok(match sequence {
        Value::Str(s) => Value::Str(text(&chars(s)[a..b])),
        other => Value::new_array(items(other)[a..b].to_vec()),
    })
}

fn str_substring(tree: &mut JsTree, s: &Value, args: &[Value]) -> R<Value> {
    let s = receiver_text(s);
    let n = s.len() as i128;
    let start = if args.is_empty() { 0 } else { to_index(tree, &args[0])? };
    let end = index_or(tree, args, 1, n)?;
    let mut start = start.min(n).max(0);
    let mut end = end.min(n).max(0);
    if start > end {
        std::mem::swap(&mut start, &mut end);
    }
    Ok(Value::Str(text(&s[start as usize..end as usize])))
}

fn str_substr(tree: &mut JsTree, s: &Value, args: &[Value]) -> R<Value> {
    let s = receiver_text(s);
    let n = s.len() as i128;
    let start = if args.is_empty() { 0 } else { to_index(tree, &args[0])? };
    let start = from_end(tree, start, n)?;
    let length = index_or(tree, args, 1, n)?;
    let (a, b) = bounds(start, start.saturating_add(length.max(0)), s.len());
    Ok(Value::Str(text(&s[a..b])))
}

/// `_to_uint32(to_number(value))`.
fn uint32_of(tree: &mut JsTree, value: &Value) -> R<u32> {
    let n = to_number(tree, value)?;
    probe(tree, 2)?;
    Ok(to_uint32(n))
}

fn str_split(tree: &mut JsTree, s: &Value, args: &[Value]) -> R<Value> {
    let text_value = match s {
        Value::Str(t) => t.clone(),
        _ => String::new(),
    };
    if args.is_empty() || args[0].is_undefined() {
        if args.len() > 1 && !args[1].is_undefined() && uint32_of(tree, &args[1])? == 0 {
            return Ok(Value::new_array(Vec::new()));
        }
        return Ok(Value::new_array(vec![Value::Str(text_value)]));
    }
    let sep = to_string(tree, &args[0])?;
    let mut result: Vec<Value> = if sep.is_empty() {
        text_value.chars().map(|c| Value::Str(c.to_string())).collect()
    } else {
        py_split(&chars(&text_value), &chars(&sep)).into_iter().map(Value::Str).collect()
    };
    if args.len() > 1 && !args[1].is_undefined() {
        let limit = uint32_of(tree, &args[1])? as usize;
        result.truncate(limit);
    }
    Ok(Value::new_array(result))
}

/// Python `str.split(sep)` for a non-empty separator.
fn py_split(s: &[char], sep: &[char]) -> Vec<String> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i + sep.len() <= s.len() {
        if &s[i..i + sep.len()] == sep {
            parts.push(text(&s[start..i]));
            i += sep.len();
            start = i;
        } else {
            i += 1;
        }
    }
    parts.push(text(&s[start..]));
    parts
}

/// `_expanded_replacement`: the parts, pushed one by one (each a resumption of the generator).
fn expanded_replacement(tree: &mut JsTree, joined: &mut Joined, replacement: &[char], s: &[char], start: usize, matched: &[char]) -> R<()> {
    let mut i = 0;
    let n = replacement.len();
    while i < n {
        let c = replacement[i];
        if c == '$' && i + 1 < n {
            let nxt = replacement[i + 1];
            match nxt {
                '$' => yield_part(tree, joined, "$".to_string())?,
                '&' => yield_part(tree, joined, text(matched))?,
                '`' => yield_part(tree, joined, text(&s[..start]))?,
                '\'' => {
                    let from = (start + matched.len()).min(s.len());
                    yield_part(tree, joined, text(&s[from..]))?
                }
                _ => {
                    yield_part(tree, joined, "$".to_string())?;
                    yield_part(tree, joined, nxt.to_string())?;
                }
            }
            i += 2;
            continue;
        }
        yield_part(tree, joined, c.to_string())?;
        i += 1;
    }
    Ok(())
}

/// A part a generator yields to `joined_text`: the generator frame runs one below `joined_text`.
fn yield_part(tree: &mut JsTree, joined: &mut Joined, part: String) -> R<()> {
    joined.push(tree, part)
}

/// `_search_and_replacement`.
fn search_and_replacement(tree: &mut JsTree, args: &[Value]) -> R<(String, String)> {
    enter(tree, 1)?;
    let result = (|| -> R<_> {
        let search = arg(args, 0);
        let replacement = arg(args, 1);
        if matches!(replacement, Value::Function(_)) {
            return Err(Sig::Interp);
        }
        Ok((to_string(tree, &search)?, to_string(tree, &replacement)?))
    })();
    tree.leave(1);
    result
}

/// Runs `body` as the body of `joined_text` (one frame).
fn in_joined_text<T>(tree: &mut JsTree, body: impl FnOnce(&mut JsTree) -> R<T>) -> R<T> {
    enter(tree, 1)?;
    let result = body(tree);
    tree.leave(1);
    result
}

fn str_replace(tree: &mut JsTree, s: &Value, args: &[Value]) -> R<Value> {
    let s_chars = receiver_text(s);
    let (search, replacement) = search_and_replacement(tree, args)?;
    let search = chars(&search);
    let replacement = chars(&replacement);
    let index = py_find(&s_chars, &search, 0);
    if index < 0 {
        return Ok(s.clone());
    }
    let index = index as usize;
    // `joined_text` over `itertools.chain`; the generator `_expanded_replacement` runs one frame
    // below `joined_text`, as deep as the length check, and calls nothing
    in_joined_text(tree, |tree| {
        let mut joined = Joined::new("", 0);
        joined.push(tree, text(&s_chars[..index]))?;
        expanded_replacement(tree, &mut joined, &replacement, &s_chars, index, &search)?;
        joined.push(tree, text(&s_chars[index + search.len()..]))?;
        Ok(Value::Str(joined.finish()))
    })
}

fn str_replace_all(tree: &mut JsTree, s: &Value, args: &[Value]) -> R<Value> {
    let s_chars = receiver_text(s);
    let (search, replacement) = search_and_replacement(tree, args)?;
    if search.is_empty() {
        return Err(Sig::Interp);
    }
    let search = chars(&search);
    let replacement = chars(&replacement);
    // the generator `parts` runs one frame below `joined_text`, and `_expanded_replacement` (which
    // calls nothing) one below that
    in_joined_text(tree, |tree| {
        enter(tree, 1)?;
        let r = (|| -> R<_> {
            let mut joined = Joined::new("", 1);
            let mut pos = 0usize;
            let mut replaced = false;
            loop {
                let index = py_find(&s_chars, &search, pos as i128);
                if index < 0 {
                    break;
                }
                let index = index as usize;
                joined.push(tree, text(&s_chars[pos..index]))?;
                if !replaced {
                    probe(tree, 1)?;
                    replaced = true;
                }
                expanded_replacement(tree, &mut joined, &replacement, &s_chars, index, &search)?;
                pos = index + search.len();
            }
            joined.push(tree, text(&s_chars[pos..]))?;
            Ok(joined.finish())
        })();
        tree.leave(1);
        Ok(Value::Str(r?))
    })
}

fn str_to_lower(tree: &mut JsTree, s: &Value, _args: &[Value]) -> R<Value> {
    let s = s.as_str().unwrap_or("");
    probe(tree, from_code_units_depth(s))?;
    Ok(Value::Str(pystr::lower(&from_code_units(s))))
}

fn str_to_upper(tree: &mut JsTree, s: &Value, _args: &[Value]) -> R<Value> {
    let s = s.as_str().unwrap_or("");
    probe(tree, from_code_units_depth(s))?;
    Ok(Value::Str(pystr::upper(&from_code_units(s))))
}

fn str_trim(_tree: &mut JsTree, s: &Value, _args: &[Value]) -> R<Value> {
    Ok(Value::str(s.as_str().unwrap_or("").trim_matches(is_trimmable)))
}

fn str_trim_start(_tree: &mut JsTree, s: &Value, _args: &[Value]) -> R<Value> {
    Ok(Value::str(s.as_str().unwrap_or("").trim_start_matches(is_trimmable)))
}

fn str_trim_end(_tree: &mut JsTree, s: &Value, _args: &[Value]) -> R<Value> {
    Ok(Value::str(s.as_str().unwrap_or("").trim_end_matches(is_trimmable)))
}

fn str_repeat(tree: &mut JsTree, s: &Value, args: &[Value]) -> R<Value> {
    let s = s.as_str().unwrap_or("");
    let number = if args.is_empty() { 0.0 } else { to_number(tree, &args[0])? };
    let count = to_index(tree, &Value::Number(number))?;
    if count < 0 || number == f64::INFINITY {
        return Err(js_throw(tree, "RangeError", "Invalid count value"));
    }
    if count == 0 || s.is_empty() {
        return Ok(Value::str(""));
    }
    let length = (pystr::len(s) as i128).saturating_mul(count);
    let length = usize::try_from(length).unwrap_or(usize::MAX);
    probe(tree, longer_than_depth(length))?;
    if longer_than_a_fold_builds(tree, length) {
        return Err(Sig::Interp);
    }
    Ok(Value::Str(s.repeat(count as usize)))
}

/// `_str_pad`.
fn str_pad(tree: &mut JsTree, s: &Value, args: &[Value], prepend: bool) -> R<Value> {
    enter(tree, 1)?;
    let result = (|| -> R<_> {
        let s = s.as_str().unwrap_or("");
        let target_len = if args.is_empty() { 0 } else { to_index(tree, &args[0])? };
        let fill = if args.len() < 2 || args[1].is_undefined() { " ".to_string() } else { to_string(tree, &args[1])? };
        let len_s = pystr::len(s) as i128;
        let needed = target_len - len_s;
        if needed <= 0 || fill.is_empty() {
            return Ok(Value::str(s));
        }
        let length = usize::try_from(target_len).unwrap_or(usize::MAX);
        probe(tree, longer_than_depth(length))?;
        if longer_than_a_fold_builds(tree, length) {
            return Err(Sig::Interp);
        }
        let fill: Vec<char> = chars(&fill);
        let needed = needed as usize;
        let pad: String = fill.iter().cycle().take(needed).collect();
        Ok(Value::Str(if prepend { pad + s } else { format!("{}{}", s, pad) }))
    })();
    tree.leave(1);
    result
}

fn str_pad_start(tree: &mut JsTree, s: &Value, args: &[Value]) -> R<Value> {
    str_pad(tree, s, args, true)
}

fn str_pad_end(tree: &mut JsTree, s: &Value, args: &[Value]) -> R<Value> {
    str_pad(tree, s, args, false)
}

fn at(tree: &mut JsTree, sequence: &Value, args: &[Value]) -> R<Value> {
    let mut idx = if args.is_empty() { 0 } else { to_index(tree, &args[0])? };
    let element = match sequence {
        Value::Str(s) => {
            let c = chars(s);
            if idx < 0 {
                idx += c.len() as i128;
            }
            if 0 <= idx && idx < c.len() as i128 {
                Some(Value::Str(c[idx as usize].to_string()))
            } else {
                None
            }
        }
        other => {
            let items = items(other);
            if idx < 0 {
                idx += items.len() as i128;
            }
            if 0 <= idx && idx < items.len() as i128 {
                Some(items[idx as usize].clone())
            } else {
                None
            }
        }
    };
    match element {
        Some(e) => element_read(tree, e),
        None => Ok(Value::Undefined),
    }
}

/// `_create_html` of `_register_html_method`.
fn create_html(tree: &mut JsTree, s: &Value, args: &[Value], tag: &str, attribute: &str) -> R<Value> {
    let s = s.as_str().unwrap_or("");
    let mut opening = tag.to_string();
    if !attribute.is_empty() {
        let value = to_string(tree, &arg(args, 0))?.replace('"', "&quot;");
        opening = format!("{} {}=\"{}\"", tag, attribute, value);
    }
    Ok(Value::Str(format!("<{}>{}</{}>", opening, s, tag)))
}

fn string_from_char_code(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    let mut out = String::new();
    // `''.join` over a generator expression
    enter(tree, 1)?;
    let result = (|| -> R<_> {
        for a in args {
            let code = to_int(tree, a)?;
            let low = (&code & BigInt::from(0xFFFF)).to_u32().unwrap_or(0);
            let low = if code.is_negative() { ((&code % BigInt::from(0x10000)) + BigInt::from(0x10000)).to_u32().unwrap_or(0) & 0xFFFF } else { low };
            out.push(pystr::chr(low).unwrap_or('\u{0}'));
        }
        Ok(())
    })();
    tree.leave(1);
    result?;
    Ok(Value::Str(out))
}

// ------------------------------------------------------------------------------------------------
// JSON.parse
// ------------------------------------------------------------------------------------------------

/// The nesting the C scanner of `json` decodes before `Py_EnterRecursiveCall` raises.
pub(super) const JSON_NESTING_LIMIT: usize = super::JSON_C_RECURSION_LIMIT;

enum Json {
    Null,
    Bool(bool),
    Number(f64),
    Str(String),
    Array(Vec<Json>),
    Object(IndexMap<String, Json>),
}

struct JsonError;

struct JsonScanner<'a> {
    s: &'a [char],
    depth: usize,
}

impl JsonScanner<'_> {
    fn ws(&self, mut i: usize) -> usize {
        while i < self.s.len() && matches!(self.s[i], ' ' | '\t' | '\n' | '\r') {
            i += 1;
        }
        i
    }

    fn starts(&self, i: usize, word: &str) -> bool {
        let w: Vec<char> = word.chars().collect();
        i + w.len() <= self.s.len() && self.s[i..i + w.len()] == w[..]
    }

    /// `scan_once`: the value at `i` and the index after it.
    fn value(&mut self, i: usize) -> Result<(Json, usize), JsonError> {
        let s = self.s;
        if i >= s.len() {
            return Err(JsonError);
        }
        match s[i] {
            '"' => {
                let (text, end) = self.string(i + 1)?;
                Ok((Json::Str(text), end))
            }
            '{' => {
                self.depth += 1;
                if self.depth > JSON_NESTING_LIMIT {
                    return Err(JsonError);
                }
                let r = self.object(i + 1);
                self.depth -= 1;
                r
            }
            '[' => {
                self.depth += 1;
                if self.depth > JSON_NESTING_LIMIT {
                    return Err(JsonError);
                }
                let r = self.array(i + 1);
                self.depth -= 1;
                r
            }
            'n' if self.starts(i, "null") => Ok((Json::Null, i + 4)),
            't' if self.starts(i, "true") => Ok((Json::Bool(true), i + 4)),
            'f' if self.starts(i, "false") => Ok((Json::Bool(false), i + 5)),
            // `parse_constant` refuses NaN and the infinities
            'N' if self.starts(i, "NaN") => Err(JsonError),
            'I' if self.starts(i, "Infinity") => Err(JsonError),
            '-' if self.starts(i, "-Infinity") => Err(JsonError),
            _ => self.number(i),
        }
    }

    fn number(&self, start: usize) -> Result<(Json, usize), JsonError> {
        let s = self.s;
        let digit = |i: usize| i < s.len() && s[i].is_ascii_digit();
        let mut i = start;
        if i < s.len() && s[i] == '-' {
            i += 1;
        }
        if digit(i) && s[i] != '0' {
            while digit(i) {
                i += 1;
            }
        } else if i < s.len() && s[i] == '0' {
            i += 1;
        } else {
            return Err(JsonError);
        }
        let mut end = i;
        if i < s.len() && s[i] == '.' && digit(i + 1) {
            i += 1;
            while digit(i) {
                i += 1;
            }
            end = i;
        }
        if i < s.len() && (s[i] == 'e' || s[i] == 'E') {
            let mut j = i + 1;
            if j < s.len() && (s[j] == '-' || s[j] == '+') {
                j += 1;
            }
            if digit(j) {
                while digit(j) {
                    j += 1;
                }
                end = j;
            }
        }
        let numeral: String = s[start..end].iter().collect();
        let value = pystr::float(&numeral).map_err(|_| JsonError)?;
        Ok((Json::Number(value), end))
    }

    fn string(&self, mut i: usize) -> Result<(String, usize), JsonError> {
        let s = self.s;
        let mut out = String::new();
        loop {
            if i >= s.len() {
                return Err(JsonError);
            }
            let c = s[i];
            if c == '"' {
                return Ok((out, i + 1));
            }
            if c != '\\' {
                if (c as u32) < 0x20 {
                    return Err(JsonError);
                }
                out.push(c);
                i += 1;
                continue;
            }
            i += 1;
            if i >= s.len() {
                return Err(JsonError);
            }
            let e = s[i];
            i += 1;
            match e {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'b' => out.push('\u{8}'),
                'f' => out.push('\u{c}'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let code = self.hex4(i)?;
                    i += 4;
                    if (0xD800..0xDC00).contains(&code) && i + 1 < s.len() && s[i] == '\\' && s[i + 1] == 'u' {
                        if let Ok(low) = self.hex4(i + 2) {
                            if (0xDC00..0xE000).contains(&low) {
                                let joined = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                                out.push(char::from_u32(joined).unwrap());
                                i += 6;
                                continue;
                            }
                        }
                    }
                    out.push(pystr::chr(code).ok_or(JsonError)?);
                }
                _ => return Err(JsonError),
            }
        }
    }

    fn hex4(&self, i: usize) -> Result<u32, JsonError> {
        if i + 4 > self.s.len() {
            return Err(JsonError);
        }
        let mut code = 0u32;
        for k in 0..4 {
            code = code * 16 + self.s[i + k].to_digit(16).filter(|_| self.s[i + k].is_ascii()).ok_or(JsonError)?;
        }
        Ok(code)
    }

    fn object(&mut self, i: usize) -> Result<(Json, usize), JsonError> {
        let s = self.s;
        let mut map = IndexMap::new();
        let mut i = self.ws(i);
        if i < s.len() && s[i] == '}' {
            return Ok((Json::Object(map), i + 1));
        }
        loop {
            if i >= s.len() || s[i] != '"' {
                return Err(JsonError);
            }
            let (key, end) = self.string(i + 1)?;
            i = self.ws(end);
            if i >= s.len() || s[i] != ':' {
                return Err(JsonError);
            }
            i = self.ws(i + 1);
            let (value, end) = self.value(i)?;
            map.insert(key, value);
            i = self.ws(end);
            if i < s.len() && s[i] == '}' {
                return Ok((Json::Object(map), i + 1));
            }
            if i >= s.len() || s[i] != ',' {
                return Err(JsonError);
            }
            i = self.ws(i + 1);
        }
    }

    fn array(&mut self, i: usize) -> Result<(Json, usize), JsonError> {
        let s = self.s;
        let mut items = Vec::new();
        let mut i = self.ws(i);
        if i < s.len() && s[i] == ']' {
            return Ok((Json::Array(items), i + 1));
        }
        loop {
            let (value, end) = self.value(i)?;
            items.push(value);
            i = self.ws(end);
            if i < s.len() && s[i] == ']' {
                return Ok((Json::Array(items), i + 1));
            }
            if i >= s.len() || s[i] != ',' {
                return Err(JsonError);
            }
            i = self.ws(i + 1);
        }
    }
}

/// `json.loads(text, parse_int=float, parse_constant=...)`, `None` where it raises.
fn json_loads(text: &str) -> Option<Json> {
    let s: Vec<char> = text.chars().collect();
    if s.first() == Some(&'\u{feff}') {
        return None;
    }
    let mut scanner = JsonScanner { s: &s, depth: 0 };
    let start = scanner.ws(0);
    let (value, end) = scanner.value(start).ok()?;
    if scanner.ws(end) != s.len() {
        return None;
    }
    Some(value)
}

/// `_json_to_value`, one frame per level.
fn json_to_value(tree: &mut JsTree, value: Json) -> R<Value> {
    enter(tree, 1)?;
    let result = (|| -> R<_> {
        Ok(match value {
            Json::Null => Value::Null,
            Json::Bool(b) => Value::Bool(b),
            Json::Number(n) => Value::Number(n),
            Json::Str(text) => {
                probe(tree, to_code_units_depth(&text))?;
                Value::Str(to_code_units(&text))
            }
            Json::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(json_to_value(tree, item)?);
                }
                Value::new_array(out)
            }
            Json::Object(map) => {
                let mut out = IndexMap::new();
                for (key, item) in map {
                    probe(tree, to_code_units_depth(&key))?;
                    let key = to_code_units(&key);
                    let item = json_to_value(tree, item)?;
                    out.insert(key, item);
                }
                Value::new_object(out)
            }
        })
    })();
    tree.leave(1);
    result
}

fn json_parse(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    if args.is_empty() {
        return Err(Sig::Interp);
    }
    if args.len() > 1 && matches!(args[1], Value::Function(_)) {
        return Err(Sig::Interp);
    }
    let s = to_string(tree, &args[0])?;
    // `json.loads` with `decode` and `raw_decode` run inside the `try` that turns every exception
    // into a refusal, a `RecursionError` among them; the scanner calls `parse_constant` one frame
    // further down
    let deepest = if ["NaN", "Infinity"].iter().any(|c| s.contains(c)) { 4 } else { 3 };
    if !tree.probe(deepest) {
        tree.take_failure();
        return Err(Sig::Interp);
    }
    let parsed = json_loads(&s).ok_or(Sig::Interp)?;
    json_to_value(tree, parsed)
}

// ------------------------------------------------------------------------------------------------
// Array methods
// ------------------------------------------------------------------------------------------------

fn arr_push(_tree: &mut JsTree, arr: &Value, args: &[Value]) -> R<Value> {
    let list = arr.as_list().ok_or(Sig::Interp)?;
    let mut list = list.borrow_mut();
    list.extend(args.iter().cloned());
    Ok(Value::Number(list.len() as f64))
}

fn arr_pop(tree: &mut JsTree, arr: &Value, _args: &[Value]) -> R<Value> {
    let list = arr.as_list().ok_or(Sig::Interp)?;
    let item = list.borrow_mut().pop();
    match item {
        Some(item) => element_read(tree, item),
        None => Ok(Value::Undefined),
    }
}

fn arr_shift(tree: &mut JsTree, arr: &Value, _args: &[Value]) -> R<Value> {
    let list = arr.as_list().ok_or(Sig::Interp)?;
    let item = {
        let mut list = list.borrow_mut();
        if list.is_empty() {
            None
        } else {
            Some(list.remove(0))
        }
    };
    match item {
        Some(item) => element_read(tree, item),
        None => Ok(Value::Undefined),
    }
}

fn arr_unshift(_tree: &mut JsTree, arr: &Value, args: &[Value]) -> R<Value> {
    let list = arr.as_list().ok_or(Sig::Interp)?;
    let mut list = list.borrow_mut();
    for (i, a) in args.iter().enumerate() {
        let i = i.min(list.len());
        list.insert(i, a.clone());
    }
    Ok(Value::Number(list.len() as f64))
}

fn arr_reverse(_tree: &mut JsTree, arr: &Value, _args: &[Value]) -> R<Value> {
    let list = arr.as_list().ok_or(Sig::Interp)?;
    list.borrow_mut().reverse();
    Ok(arr.clone())
}

fn arr_concat(_tree: &mut JsTree, arr: &Value, args: &[Value]) -> R<Value> {
    let mut result = items(arr);
    for a in args {
        match a.as_list() {
            Some(list) => {
                let inner = list.borrow().clone();
                result.extend(inner);
            }
            None => result.push(a.clone()),
        }
    }
    Ok(Value::new_array(result))
}

fn arr_splice(tree: &mut JsTree, arr: &Value, args: &[Value]) -> R<Value> {
    let list = arr.as_list().ok_or(Sig::Interp)?.clone();
    if args.is_empty() {
        return Ok(Value::new_array(Vec::new()));
    }
    let n = list.borrow().len() as i128;
    let first = to_index(tree, &args[0])?;
    let start = from_end(tree, first, n)?.min(n);
    let delete_count = if args.len() > 1 { to_index(tree, &args[1])? } else { n - start };
    let delete_count = delete_count.min(n - start).max(0);
    let (a, b) = (start as usize, (start + delete_count) as usize);
    let removed: Vec<Value> = list.borrow_mut().splice(a..b, args.get(2..).unwrap_or(&[]).iter().cloned()).collect();
    Ok(Value::new_array(removed))
}

fn arr_join(tree: &mut JsTree, arr: &Value, args: &[Value]) -> R<Value> {
    let sep = if args.is_empty() || args[0].is_undefined() { ",".to_string() } else { to_string(tree, &args[0])? };
    let list = arr.as_list().ok_or(Sig::Interp)?.clone();
    let is_buffer = matches!(arr, Value::Buffer(_));
    in_joined_text(tree, |tree| {
        let mut joined = Joined::new(&sep, 0);
        let mut index = 0;
        loop {
            let item = match list.borrow().get(index) {
                Some(item) => item.clone(),
                None => break,
            };
            index += 1;
            // the generator expression
            enter(tree, 1)?;
            // A Buffer holds Python `int`s, which `js_number_to_string` makes a double first
            // (`to_js_number`, one frame below it); the value domain here holds only doubles.
            let int_held = is_buffer && matches!(item, Value::Number(_));
            let part = if int_held { probe(tree, 4).and_then(|_| array_element_string(tree, &item).map_err(Sig::from)) } else { array_element_string(tree, &item).map_err(Sig::from) };
            tree.leave(1);
            joined.push(tree, part?)?;
        }
        // the generator expression ends
        probe(tree, 1)?;
        Ok(Value::Str(joined.finish()))
    })
}

fn arr_to_string(tree: &mut JsTree, arr: &Value, _args: &[Value]) -> R<Value> {
    Ok(Value::Str(to_string(tree, arr)?))
}

/// `_number_to_string`.
fn number_to_string(tree: &mut JsTree, num: &Value, args: &[Value]) -> R<Value> {
    let radix = if !args.is_empty() && !args[0].is_undefined() { to_int(tree, &args[0])? } else { BigInt::from(10) };
    if radix == BigInt::from(10) {
        return Ok(Value::Str(to_string(tree, num)?));
    }
    if radix < BigInt::from(2) || radix > BigInt::from(36) {
        return Err(js_throw(tree, "RangeError", "toString() radix must be between 2 and 36"));
    }
    let radix = radix.to_u32().unwrap();
    let value = to_number(tree, num)?;
    if value.is_nan() || value.is_infinite() {
        return Ok(Value::Str(to_string(tree, &Value::Number(value))?));
    }
    if value != value.trunc() {
        return Err(Sig::Interp);
    }
    let mut integer = BigInt::from(num_bigint::BigInt::from(crate::scripts::js::numbers::exact_integer(value).unwrap_or_default())).abs();
    if integer >= (BigInt::from(1) << 53) && radix & (radix - 1) != 0 {
        return Err(Sig::Interp);
    }
    if integer.is_zero() {
        return Ok(Value::str("0"));
    }
    let digits: Vec<char> = "0123456789abcdefghijklmnopqrstuvwxyz".chars().collect();
    let mut out: Vec<char> = Vec::new();
    let big_radix = BigInt::from(radix);
    while !integer.is_zero() {
        let d = (&integer % &big_radix).to_usize().unwrap();
        out.push(digits[d]);
        integer /= &big_radix;
    }
    out.reverse();
    let text: String = out.into_iter().collect();
    Ok(Value::Str(if value < 0.0 { format!("-{}", text) } else { text }))
}

fn arr_index_of(tree: &mut JsTree, arr: &Value, args: &[Value]) -> R<Value> {
    if args.is_empty() {
        return Ok(num(-1));
    }
    let list = arr.as_list().ok_or(Sig::Interp)?.clone();
    let target = args[0].clone();
    let first = if args.len() > 1 { to_index(tree, &args[1])? } else { 0 };
    let start = from_end(tree, first, list.borrow().len() as i128)?;
    let mut i = start;
    while i < list.borrow().len() as i128 {
        let item = list.borrow()[i as usize].clone();
        probe(tree, 1)?;
        if js_strict_equal(&item, &target) {
            return Ok(num(i));
        }
        i += 1;
    }
    Ok(num(-1))
}

/// `_same_value_zero`.
fn same_value_zero(tree: &mut JsTree, a: Value, b: &Value) -> R<bool> {
    enter(tree, 1)?;
    let result = (|| -> R<_> {
        let a = element_read(tree, a)?;
        if let (Value::Number(x), Value::Number(y)) = (&a, b) {
            if x.is_nan() && y.is_nan() {
                return Ok(true);
            }
        }
        probe(tree, 1)?;
        Ok(js_strict_equal(&a, b))
    })();
    tree.leave(1);
    result
}

fn arr_includes(tree: &mut JsTree, arr: &Value, args: &[Value]) -> R<Value> {
    if args.is_empty() {
        return Ok(Value::Bool(false));
    }
    let list = items(arr);
    let first = if args.len() > 1 { to_index(tree, &args[1])? } else { 0 };
    let start = from_end(tree, first, list.len() as i128)?;
    let (a, _) = bounds(start, list.len() as i128, list.len());
    // `any` over a generator expression
    enter(tree, 1)?;
    let result = (|| -> R<_> {
        for item in list[a..].iter() {
            if same_value_zero(tree, item.clone(), &args[0])? {
                return Ok(true);
            }
        }
        Ok(false)
    })();
    tree.leave(1);
    Ok(Value::Bool(result?))
}

/// `_flatten` of `_arr_flat`.
fn flatten(tree: &mut JsTree, list: &[Value], d: i128) -> R<Vec<Value>> {
    enter(tree, 1)?;
    let result = (|| -> R<_> {
        let mut result = Vec::new();
        for item in list {
            if matches!(item, Value::Hole) {
                continue;
            }
            match item.as_list() {
                Some(inner) if d > 0 => {
                    let inner = inner.borrow().clone();
                    result.extend(flatten(tree, &inner, d - 1)?);
                }
                _ => result.push(item.clone()),
            }
        }
        Ok(result)
    })();
    tree.leave(1);
    result
}

fn arr_flat(tree: &mut JsTree, arr: &Value, args: &[Value]) -> R<Value> {
    let depth = index_or(tree, args, 0, 1)?;
    let list = items(arr);
    Ok(Value::new_array(flatten(tree, &list, depth)?))
}

fn arr_fill(tree: &mut JsTree, arr: &Value, args: &[Value]) -> R<Value> {
    let value = arg(args, 0);
    let list = arr.as_list().ok_or(Sig::Interp)?.clone();
    let n = list.borrow().len() as i128;
    let first = if args.len() > 1 { to_index(tree, &args[1])? } else { 0 };
    let start = from_end(tree, first, n)?;
    let end = index_or(tree, args, 2, n)?;
    let end = from_end(tree, end, n)?;
    let mut i = start;
    while i < end.min(n) {
        list.borrow_mut()[i as usize] = value.clone();
        i += 1;
    }
    Ok(arr.clone())
}

/// `_ARRAY_HOF_METHODS`.
pub(super) const ARRAY_HOF_METHODS: [&str; 8] = ["every", "some", "map", "filter", "reduce", "forEach", "find", "findIndex"];

/// `_BUFFER_PRESERVING_HOFS`.
pub(super) const BUFFER_PRESERVING_HOFS: [&str; 2] = ["map", "filter"];

/// `_BUFFER_BORROWED_ARRAY_METHODS`.
pub(super) const BUFFER_BORROWED_ARRAY_METHODS: [&str; 4] = ["at", "join", "reverse", "slice"];

// ------------------------------------------------------------------------------------------------
// Math
// ------------------------------------------------------------------------------------------------

/// `_to_js_integer`; `half_up` marks `_round_half_up`, a Python function of one frame.
fn to_js_integer(tree: &mut JsTree, args: &[Value], round: fn(f64) -> f64, half_up: bool) -> R<Value> {
    enter(tree, 1)?;
    let result = (|| -> R<_> {
        let v = if args.is_empty() { f64::NAN } else { to_number(tree, &args[0])? };
        if v.is_nan() {
            return Ok(Value::Number(f64::NAN));
        }
        if v.is_infinite() {
            return Ok(Value::Number(v));
        }
        if half_up {
            probe(tree, 1)?;
        }
        let result = round(v);
        if result == 0.0 && v.is_sign_negative() {
            return Ok(Value::Number(-0.0));
        }
        Ok(Value::Number(result + 0.0))
    })();
    tree.leave(1);
    result
}

fn math_floor(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    to_js_integer(tree, args, f64::floor, false)
}

fn math_ceil(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    to_js_integer(tree, args, f64::ceil, false)
}

/// `_round_half_up`.
fn round_half_up(v: f64) -> f64 {
    let lower = v.floor();
    if v - lower < 0.5 {
        lower
    } else {
        lower + 1.0
    }
}

fn math_round(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    to_js_integer(tree, args, round_half_up, true)
}

fn math_abs(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    Ok(Value::Number(if args.is_empty() { f64::NAN } else { to_number(tree, &args[0])?.abs() }))
}

/// The frames of `_js_pow` (with `to_js_number`, and `_exact_power` with `_odd_power`).
fn pow_depth(base: f64, exp: f64) -> usize {
    let exact = exp != 0.0 && !base.is_nan() && !exp.is_nan() && !exp.is_infinite() && base != 0.0 && !base.is_infinite() && exp == exp.trunc();
    if exact {
        3
    } else {
        2
    }
}

fn math_pow(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    if args.len() < 2 {
        return Ok(Value::Number(f64::NAN));
    }
    let a = to_number(tree, &args[0])?;
    let b = to_number(tree, &args[1])?;
    probe(tree, pow_depth(a, b))?;
    match js_pow(a, b) {
        Ok(v) => Ok(Value::Number(v)),
        Err(e) if e.is_host_approximated() => Err(Sig::Interp),
        Err(e) => Err(Sig::from(e)),
    }
}

fn math_sqrt(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    let v = if args.is_empty() { f64::NAN } else { to_number(tree, &args[0])? };
    if v < 0.0 {
        return Ok(Value::Number(f64::NAN));
    }
    Ok(Value::Number(v.sqrt()))
}

fn numbers_of(tree: &mut JsTree, args: &[Value]) -> R<Vec<f64>> {
    let mut values = Vec::with_capacity(args.len());
    for a in args {
        values.push(to_number(tree, a)?);
    }
    // `any` over a generator expression
    probe(tree, 1)?;
    Ok(values)
}

fn math_min(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    if args.is_empty() {
        return Ok(Value::Number(f64::INFINITY));
    }
    let values = numbers_of(tree, args)?;
    if values.iter().any(|v| v.is_nan()) {
        return Ok(Value::Number(f64::NAN));
    }
    // Python `min` keeps the first of equal values
    let mut result = values[0];
    for v in &values[1..] {
        if *v < result {
            result = *v;
        }
    }
    if result == 0.0 {
        probe(tree, 1)?;
        if values.iter().any(|v| v.is_sign_negative()) {
            return Ok(Value::Number(-0.0));
        }
    }
    Ok(Value::Number(result))
}

fn math_max(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    if args.is_empty() {
        return Ok(Value::Number(f64::NEG_INFINITY));
    }
    let values = numbers_of(tree, args)?;
    if values.iter().any(|v| v.is_nan()) {
        return Ok(Value::Number(f64::NAN));
    }
    let mut result = values[0];
    for v in &values[1..] {
        if *v > result {
            result = *v;
        }
    }
    if result == 0.0 {
        probe(tree, 1)?;
        if values.iter().any(|v| v.is_sign_positive()) {
            return Ok(Value::Number(0.0));
        }
    }
    Ok(Value::Number(result))
}

fn math_trunc(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    to_js_integer(tree, args, f64::trunc, false)
}

fn math_sign(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    let v = if args.is_empty() { f64::NAN } else { to_number(tree, &args[0])? };
    Ok(Value::Number(if v.is_nan() {
        v
    } else if v > 0.0 {
        1.0
    } else if v < 0.0 {
        -1.0
    } else {
        v
    }))
}

/// `_math_log_impl`.
fn math_log_impl(tree: &mut JsTree, args: &[Value], f: fn(f64) -> f64) -> R<Value> {
    enter(tree, 1)?;
    let result = (|| -> R<_> {
        let v = if args.is_empty() { f64::NAN } else { to_number(tree, &args[0])? };
        if v <= 0.0 {
            return Ok(Value::Number(if v == 0.0 { f64::NEG_INFINITY } else { f64::NAN }));
        }
        Ok(Value::Number(f(v)))
    })();
    tree.leave(1);
    result
}

fn math_log(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    math_log_impl(tree, args, f64::ln)
}

fn math_log2(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    math_log_impl(tree, args, py_log2)
}

/// `math.log2`, which is exact for powers of two.
fn py_log2(v: f64) -> f64 {
    if v.is_infinite() {
        return v;
    }
    let (mantissa, exponent) = frexp(v);
    if mantissa == 0.5 {
        return (exponent - 1) as f64;
    }
    v.log2()
}

fn frexp(v: f64) -> (f64, i32) {
    if v == 0.0 || !v.is_finite() {
        return (v, 0);
    }
    let bits = v.to_bits();
    let exp = ((bits >> 52) & 0x7FF) as i32;
    if exp == 0 {
        let (m, e) = frexp(v * 2f64.powi(54));
        return (m, e - 54);
    }
    let mantissa = f64::from_bits((bits & !(0x7FF << 52)) | (1022u64 << 52));
    (mantissa, exp - 1022)
}

// ------------------------------------------------------------------------------------------------
// Global functions
// ------------------------------------------------------------------------------------------------

fn global_parse_int(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    if args.is_empty() {
        return Ok(Value::Number(f64::NAN));
    }
    let s = to_string(tree, &args[0])?;
    let radix = if args.len() > 1 {
        let n = to_number(tree, &args[1])?;
        probe(tree, 1)?;
        to_int32(n) as i64
    } else {
        0
    };
    // `js_parse_int` with `apply_sign` and `to_js_number`
    probe(tree, 2)?;
    match js_parse_int(&s, radix) {
        Err(_) => Err(Sig::Interp),
        Ok(None) => Ok(Value::Number(f64::NAN)),
        Ok(Some(v)) => Ok(Value::Number(v)),
    }
}

fn global_parse_float(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    if args.is_empty() {
        return Ok(Value::Number(f64::NAN));
    }
    let s = to_string(tree, &args[0])?;
    // `js_parse_float` with `_decimal_literal` and `apply_sign`
    probe(tree, 3)?;
    Ok(Value::Number(js_parse_float(&s)))
}

fn global_is_nan(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    let v = if args.is_empty() { f64::NAN } else { to_number(tree, &args[0])? };
    Ok(Value::Bool(v.is_nan()))
}

fn global_is_finite(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    let v = if args.is_empty() { f64::NAN } else { to_number(tree, &args[0])? };
    Ok(Value::Bool(v.is_finite()))
}

fn global_number(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    if args.is_empty() {
        return Ok(Value::Number(0.0));
    }
    Ok(Value::Number(to_number(tree, &args[0])?))
}

fn global_string(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    if args.is_empty() {
        return Ok(Value::str(""));
    }
    Ok(Value::Str(to_string(tree, &args[0])?))
}

fn global_atob(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    if args.is_empty() {
        return Err(Sig::Interp);
    }
    // `to_string` runs inside the `try` that turns every exception into a refusal
    let text = match to_string(tree, &args[0]) {
        Ok(text) => text,
        Err(_) => {
            tree.take_failure();
            return Err(Sig::Interp);
        }
    };
    if !tree.probe(1) {
        tree.take_failure();
        return Err(Sig::Interp);
    }
    match forgiving_base64_decode(&text) {
        Some(decoded) => Ok(Value::Str(decoded)),
        None => Err(Sig::Interp),
    }
}

/// The ASCII whitespace `atob` removes.
fn is_ascii_whitespace(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\u{c}' | '\r' | ' ')
}

fn b64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// `binascii.a2b_base64(data, strict_mode=strict)`, `None` where it raises.
fn a2b_base64(data: &[u8], strict: bool) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut quad_pos = 0;
    let mut left: u32 = 0;
    let mut pads = 0;
    let mut padding_started = false;
    if strict && data.first() == Some(&b'=') {
        return None;
    }
    for (i, &c) in data.iter().enumerate() {
        if c == b'=' {
            padding_started = true;
            if quad_pos >= 2 {
                pads += 1;
                if quad_pos + pads >= 4 {
                    if strict && i + 1 < data.len() {
                        return None;
                    }
                    return Some(out);
                }
            }
            continue;
        }
        let Some(v) = b64_value(c) else {
            if strict {
                return None;
            }
            continue;
        };
        if strict && padding_started {
            return None;
        }
        pads = 0;
        let v = v as u32;
        match quad_pos {
            0 => {
                quad_pos = 1;
                left = v;
            }
            1 => {
                quad_pos = 2;
                out.push(((left << 2) | (v >> 4)) as u8);
                left = v & 0x0F;
            }
            2 => {
                quad_pos = 3;
                out.push(((left << 4) | (v >> 2)) as u8);
                left = v & 0x03;
            }
            _ => {
                quad_pos = 0;
                out.push(((left << 6) | v) as u8);
                left = 0;
            }
        }
    }
    if quad_pos != 0 {
        return None;
    }
    Some(out)
}

/// `forgiving_base64_decode`.
pub fn forgiving_base64_decode(text: &str) -> Option<String> {
    let mut cleaned: Vec<char> = text.chars().filter(|c| !is_ascii_whitespace(*c)).collect();
    if cleaned.len() % 4 == 0 {
        if cleaned.ends_with(&['=', '=']) {
            cleaned.truncate(cleaned.len() - 2);
        } else if cleaned.ends_with(&['=']) {
            cleaned.truncate(cleaned.len() - 1);
        }
    }
    if cleaned.len() % 4 == 1 || cleaned.contains(&'=') {
        return None;
    }
    if !cleaned.iter().all(|c| c.is_ascii()) {
        return None;
    }
    let mut padded: Vec<u8> = cleaned.iter().map(|c| *c as u8).collect();
    let pad = (4 - padded.len() % 4) % 4;
    padded.extend(std::iter::repeat_n(b'=', pad));
    let decoded = a2b_base64(&padded, true)?;
    Some(decoded.iter().map(|b| *b as char).collect())
}

fn b64encode(raw: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in raw.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { ALPHABET[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { ALPHABET[n as usize & 63] as char } else { '=' });
    }
    out
}

/// `s.encode('latin-1')`, `None` where a character is above U+00FF.
fn latin1(s: &str) -> Option<Vec<u8>> {
    s.chars().map(|c| if (c as u32) < 0x100 { Some(c as u32 as u8) } else { None }).collect()
}

fn global_btoa(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    if args.is_empty() {
        return Err(Sig::Interp);
    }
    let s = to_string(tree, &args[0])?;
    match latin1(&s) {
        Some(raw) => {
            // `base64.b64encode`
            probe(tree, 1)?;
            Ok(Value::Str(b64encode(&raw)))
        }
        None => Err(Sig::Interp),
    }
}

/// `_ESCAPE_UNESCAPED`.
fn escape_unescaped(c: char) -> bool {
    c.is_ascii_alphanumeric() || "@*_+-./".contains(c)
}

fn global_escape(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    let s = if args.is_empty() { "undefined".to_string() } else { to_string(tree, &args[0])? };
    let mut escaped = String::new();
    for unit in s.chars() {
        let code = pystr::ord(unit);
        if escape_unescaped(unit) {
            escaped.push(unit);
        } else if code < 0x100 {
            escaped.push_str(&format!("%{:02X}", code));
        } else {
            escaped.push_str(&format!("%u{:04X}", code));
        }
    }
    Ok(Value::Str(escaped))
}

fn hex_digits(s: &[char], i: usize, n: usize) -> Option<u32> {
    if i + n > s.len() {
        return None;
    }
    let mut code = 0;
    for k in 0..n {
        let c = s[i + k];
        if !c.is_ascii_hexdigit() {
            return None;
        }
        code = code * 16 + c.to_digit(16).unwrap();
    }
    Some(code)
}

fn global_unescape(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    if args.is_empty() {
        return Ok(Value::str("undefined"));
    }
    let s = chars(&to_string(tree, &args[0])?);
    let mut out = String::new();
    let mut i = 0;
    let mut matched = false;
    while i < s.len() {
        if s[i] == '%' {
            if i + 1 < s.len() && s[i + 1] == 'u' {
                if let Some(code) = hex_digits(&s, i + 2, 4) {
                    out.push(pystr::chr(code).unwrap());
                    i += 6;
                    matched = true;
                    continue;
                }
            }
            if let Some(code) = hex_digits(&s, i + 1, 2) {
                out.push(pystr::chr(code).unwrap());
                i += 3;
                matched = true;
                continue;
            }
        }
        out.push(s[i]);
        i += 1;
    }
    if matched {
        // the replacement lambda, called by `re.sub`
        probe(tree, 1)?;
    }
    Ok(Value::Str(out))
}

/// `_uri_escape_octet`.
fn uri_escape_octet(tree: &mut JsTree, s: &[char], index: usize) -> R<u8> {
    probe(tree, 1)?;
    if index < s.len() && s[index] == '%' {
        if let Some(code) = hex_digits(s, index + 1, 2) {
            return Ok(code as u8);
        }
    }
    Err(Sig::Interp)
}

/// `_utf8_sequence_length`.
fn utf8_sequence_length(tree: &mut JsTree, lead: u8) -> R<usize> {
    probe(tree, 1)?;
    match lead {
        0xC0..=0xDF => Ok(2),
        0xE0..=0xEF => Ok(3),
        0xF0..=0xF7 => Ok(4),
        _ => Err(Sig::Interp),
    }
}

fn global_decode_uri_component(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    if args.is_empty() {
        return Err(Sig::Interp);
    }
    let s = chars(&to_string(tree, &args[0])?);
    let mut result = String::new();
    let mut index = 0;
    while index < s.len() {
        let unit = s[index];
        if unit != '%' {
            result.push(unit);
            index += 1;
            continue;
        }
        let lead = uri_escape_octet(tree, &s, index)?;
        index += 3;
        if lead < 0x80 {
            result.push(lead as char);
            continue;
        }
        let mut octets = vec![lead];
        let length = utf8_sequence_length(tree, lead)?;
        for _ in 0..length - 1 {
            octets.push(uri_escape_octet(tree, &s, index)?);
            index += 3;
        }
        let decoded = std::str::from_utf8(&octets).map_err(|_| Sig::Interp)?;
        probe(tree, to_code_units_depth(decoded))?;
        result.push_str(&to_code_units(decoded));
    }
    Ok(Value::Str(result))
}

fn global_encode_uri_component(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    if args.is_empty() {
        return Err(Sig::Interp);
    }
    let text = to_string(tree, &args[0])?;
    probe(tree, from_code_units_depth(&text))?;
    let s = from_code_units(&text);
    if s.chars().any(pystr::is_surrogate) {
        return Err(Sig::Interp);
    }
    // `urllib.parse.quote` with `quote_from_bytes`
    probe(tree, 2)?;
    let mut out = String::new();
    for b in s.as_bytes() {
        let c = *b as char;
        if c.is_ascii_alphanumeric() || "_.-~!'()*".contains(c) {
            out.push(c);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    Ok(Value::Str(out))
}

fn object_keys(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    if args.is_empty() {
        return Err(Sig::Interp);
    }
    match &args[0] {
        Value::Object(o) => {
            let keys = keys_of(tree, o)?;
            Ok(Value::new_array(keys.into_iter().map(Value::Str).collect()))
        }
        Value::Array(a) | Value::Buffer(a) => {
            let keys = a.borrow().iter().enumerate().filter(|(_, v)| !matches!(v, Value::Hole)).map(|(i, _)| Value::Str(i.to_string())).collect();
            Ok(Value::new_array(keys))
        }
        _ => Err(Sig::Interp),
    }
}

/// `own_property_keys(obj)` counting its frames.
pub(super) fn keys_of(tree: &mut JsTree, object: &crate::scripts::js::values::JsObject) -> R<Vec<String>> {
    // `own_property_keys` and `canonical_array_index`
    let depth = 1 + object.borrow().keys().map(|k| super::canonical_depth(k)).max().unwrap_or(0);
    probe(tree, depth)?;
    Ok(own_property_keys(&object.borrow()))
}

fn object_values(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    if let Some(Value::Object(o)) = args.first() {
        let keys = keys_of(tree, o)?;
        let map = o.borrow();
        return Ok(Value::new_array(keys.iter().map(|k| map[k].clone()).collect()));
    }
    Err(Sig::Interp)
}

fn object_entries(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    if let Some(Value::Object(o)) = args.first() {
        let keys = keys_of(tree, o)?;
        let map = o.borrow();
        return Ok(Value::new_array(keys.iter().map(|k| Value::new_array(vec![Value::Str(k.clone()), map[k].clone()])).collect()));
    }
    Err(Sig::Interp)
}

fn global_array(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    if args.len() != 1 {
        return Ok(Value::new_array(args.to_vec()));
    }
    let length = &args[0];
    if !matches!(length, Value::Number(_)) {
        return Ok(Value::new_array(vec![length.clone()]));
    }
    let count = to_array_length(tree, length)? as usize;
    if count > MAX_ARRAY_LEN {
        return Err(Sig::Interp);
    }
    Ok(Value::new_array(vec![Value::Hole; count]))
}

fn array_from(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    if args.is_empty() {
        return Ok(Value::new_array(Vec::new()));
    }
    if args.len() > 1 && !args[1].is_undefined() {
        return Err(Sig::Interp);
    }
    match &args[0] {
        Value::Str(s) => {
            probe(tree, 1)?;
            Ok(Value::new_array(code_points(s).into_iter().map(Value::Str).collect()))
        }
        Value::Array(a) | Value::Buffer(a) => {
            let items = a.borrow().clone();
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(element_read(tree, item)?);
            }
            Ok(Value::new_array(out))
        }
        _ => Err(Sig::Interp),
    }
}

fn array_is_array(_tree: &mut JsTree, args: &[Value]) -> R<Value> {
    Ok(Value::Bool(matches!(args.first(), Some(Value::Array(_)))))
}

/// `bytes.fromhex`.
fn from_hex(data: &str) -> Option<Vec<u8>> {
    let s: Vec<char> = data.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if matches!(s[i], ' ' | '\t' | '\n' | '\r' | '\u{b}' | '\u{c}') {
            i += 1;
            continue;
        }
        let hi = s[i].to_digit(16).filter(|_| s[i].is_ascii())?;
        let lo = s.get(i + 1).and_then(|c| c.to_digit(16).filter(|_| c.is_ascii()))?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Some(out)
}

fn bytes_value(data: Vec<u8>) -> Value {
    Value::new_buffer(data.into_iter().map(|b| Value::Number(b as f64)).collect())
}

fn buffer_from(tree: &mut JsTree, args: &[Value]) -> R<Value> {
    if args.is_empty() {
        return Err(Sig::Interp);
    }
    let data = &args[0];
    if let Some(list) = data.as_list() {
        let items = list.borrow().clone();
        // `JsBuffer` over a generator expression
        enter(tree, 1)?;
        let result = (|| -> R<_> {
            let mut out = Vec::with_capacity(items.len());
            for v in &items {
                let n = to_int(tree, v)?;
                out.push(Value::Number(low_byte(&n) as f64));
            }
            Ok(out)
        })();
        tree.leave(1);
        return Ok(Value::new_buffer(result?));
    }
    let Value::Str(data) = data else { return Err(Sig::Interp) };
    let encoding = match args.get(1) {
        None => "utf8".to_string(),
        Some(Value::Str(e)) => e.clone(),
        Some(_) => return Err(Sig::Interp),
    };
    let decoded = match encoding.as_str() {
        "base64" => {
            let normalized = data.replace('-', "+").replace('_', "/");
            let stripped: String = normalized.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')).collect();
            let mut padded = stripped.trim_end_matches('=').to_string();
            let pad = (4 - padded.len() % 4) % 4;
            padded.push_str(&"=".repeat(pad));
            // `base64.b64decode`
            probe(tree, 2)?;
            a2b_base64(padded.as_bytes(), false)
        }
        "utf8" | "utf-8" => {
            probe(tree, from_code_units_depth(data))?;
            let s = from_code_units(data);
            if s.chars().any(pystr::is_surrogate) {
                None
            } else {
                Some(s.into_bytes())
            }
        }
        "latin1" | "binary" => latin1(data),
        "hex" => from_hex(data),
        _ => return Err(Sig::Interp),
    };
    decoded.map(bytes_value).ok_or(Sig::Interp)
}

fn low_byte(n: &BigInt) -> u8 {
    let m = BigInt::from(256);
    (((n % &m) + &m) % &m).to_u8().unwrap_or(0)
}

/// `_buffer_bound`.
fn buffer_bound(tree: &mut JsTree, bound: &Value, length: usize, default: usize) -> R<usize> {
    enter(tree, 1)?;
    let result = (|| -> R<_> {
        if bound.is_undefined() {
            return Ok(default);
        }
        probe(tree, 1)?;
        if !converts_uninterceptably(bound) {
            return Err(Sig::Interp);
        }
        let number = to_number(tree, bound)?;
        if number.is_nan() {
            return Ok(0);
        }
        Ok(number.max(0.0).min(length as f64) as usize)
    })();
    tree.leave(1);
    result
}

fn list_to_string(tree: &mut JsTree, buf: &Value, args: &[Value]) -> R<Value> {
    let encoding = match args.first() {
        None | Some(Value::Undefined) => "utf8".to_string(),
        Some(Value::Str(e)) => e.clone(),
        Some(_) => return Err(Sig::Interp),
    };
    let items = items(buf);
    let start = buffer_bound(tree, &arg(args, 1), items.len(), 0)?;
    let end = buffer_bound(tree, &arg(args, 2), items.len(), items.len())?;
    let (a, b) = bounds(start as i128, end as i128, items.len());
    let mut raw = Vec::with_capacity(b - a);
    // `bytes` over a generator expression
    enter(tree, 1)?;
    let r = (|| -> R<_> {
        for v in &items[a..b] {
            raw.push(low_byte(&to_int(tree, v)?));
        }
        Ok(())
    })();
    tree.leave(1);
    r?;
    match encoding.as_str() {
        "utf8" | "utf-8" => {
            let text = String::from_utf8_lossy(&raw).into_owned();
            // `utf8_text` and `to_code_units`
            probe(tree, 1 + to_code_units_depth(&text))?;
            Ok(Value::Str(utf8_text(&raw)))
        }
        "latin1" | "binary" => Ok(Value::Str(raw.iter().map(|b| *b as char).collect())),
        "base64" => {
            probe(tree, 1)?;
            Ok(Value::Str(b64encode(&raw)))
        }
        "hex" => Ok(Value::Str(raw.iter().map(|b| format!("{:02x}", b)).collect())),
        "ascii" => {
            if raw.iter().all(|b| *b < 0x80) {
                Ok(Value::Str(raw.iter().map(|b| *b as char).collect()))
            } else {
                Err(Sig::Interp)
            }
        }
        _ => Err(Sig::Interp),
    }
}

/// `_buffer_byte`.
pub(super) fn buffer_byte(tree: &mut JsTree, value: &Value) -> R<u8> {
    enter(tree, 1)?;
    let result = (|| -> R<_> {
        probe(tree, 1)?;
        if !converts_uninterceptably(value) {
            return Err(Sig::Interp);
        }
        Ok(low_byte(&to_int(tree, value)?))
    })();
    tree.leave(1);
    result
}

/// `_buffer_needle`.
fn buffer_needle(tree: &mut JsTree, value: &Value) -> R<Vec<u8>> {
    enter(tree, 1)?;
    let result = (|| -> R<_> {
        let needle = match value {
            Value::Buffer(b) => {
                let items = b.borrow().clone();
                let mut out = Vec::new();
                for v in &items {
                    out.push(buffer_byte(tree, v)?);
                }
                out
            }
            Value::Str(s) => {
                probe(tree, from_code_units_depth(s))?;
                let s = from_code_units(s);
                if s.chars().any(pystr::is_surrogate) {
                    return Err(Sig::Interp);
                }
                s.into_bytes()
            }
            Value::Number(_) => vec![buffer_byte(tree, value)?],
            _ => return Err(Sig::Interp),
        };
        if needle.is_empty() {
            return Err(Sig::Interp);
        }
        Ok(needle)
    })();
    tree.leave(1);
    result
}

/// `_buffer_search_start`.
fn buffer_search_start(tree: &mut JsTree, offset: &Value, length: usize, needle: usize, forward: bool) -> R<i64> {
    probe(tree, 1)?;
    let length = length as i64;
    let needle = needle as i64;
    let mut number = match offset {
        Value::Undefined => f64::NAN,
        Value::Null => 0.0,
        Value::Number(n) => *n,
        _ => return Err(Sig::Interp),
    };
    if number.is_nan() {
        number = if forward { 0.0 } else { length as f64 };
    }
    let position: i64 = if number.is_infinite() {
        if number > 0.0 {
            0x7FFF_FFFF
        } else {
            -0x8000_0000
        }
    } else if number == number.trunc() {
        (number.max(-2147483648.0).min(2147483647.0)) as i64
    } else {
        return Err(Sig::Interp);
    };
    if position < 0 {
        if position + length >= 0 {
            return Ok(position + length);
        }
        return Ok(if forward { 0 } else { -1 });
    }
    if position + needle <= length {
        return Ok(position);
    }
    Ok(if forward { -1 } else { length - 1 })
}

fn find_bytes(hay: &[u8], needle: &[u8], start: usize) -> i64 {
    if start > hay.len() {
        return -1;
    }
    hay[start..].windows(needle.len()).position(|w| w == needle).map(|p| (p + start) as i64).unwrap_or(-1)
}

fn rfind_bytes(hay: &[u8], needle: &[u8], end: usize) -> i64 {
    let end = end.min(hay.len());
    if end < needle.len() {
        return -1;
    }
    hay[..end].windows(needle.len()).rposition(|w| w == needle).map(|p| p as i64).unwrap_or(-1)
}

/// `_buffer_search`.
fn buffer_search(tree: &mut JsTree, buf: &Value, args: &[Value], forward: bool) -> R<i64> {
    enter(tree, 1)?;
    let result = (|| -> R<_> {
        if args.is_empty() || args.len() > 2 && !args[2].is_undefined() {
            return Err(Sig::Interp);
        }
        let needle = buffer_needle(tree, &args[0])?;
        let mut haystack = Vec::new();
        for v in items(buf) {
            haystack.push(buffer_byte(tree, &v)?);
        }
        let start = buffer_search_start(tree, &arg(args, 1), haystack.len(), needle.len(), forward)?;
        if start < 0 {
            return Ok(-1);
        }
        let start = start as usize;
        if forward {
            Ok(find_bytes(&haystack, &needle, start))
        } else {
            Ok(rfind_bytes(&haystack, &needle, start + needle.len()))
        }
    })();
    tree.leave(1);
    result
}

fn buffer_index_of(tree: &mut JsTree, buf: &Value, args: &[Value]) -> R<Value> {
    Ok(Value::Number(buffer_search(tree, buf, args, true)? as f64))
}

fn buffer_last_index_of(tree: &mut JsTree, buf: &Value, args: &[Value]) -> R<Value> {
    Ok(Value::Number(buffer_search(tree, buf, args, false)? as f64))
}

fn buffer_includes(tree: &mut JsTree, buf: &Value, args: &[Value]) -> R<Value> {
    Ok(Value::Bool(buffer_search(tree, buf, args, true)? != -1))
}

#[allow(dead_code)]
fn _unused(_: Option<u64>) {
    let _ = canonical_array_index;
}
