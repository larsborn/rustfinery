//! A port of `refinery.lib.scripts.js.deobfuscation.stringarray.templates`: the accessor functions
//! obfuscators read a string array with, written down as JavaScript, and the normal form in which a
//! function of a program is compared with one written down.
//!
//! An obfuscator writes each accessor from a template and chooses the names of its variables, the
//! names of the properties it keeps things in, and its offset. A function is an accessor only where
//! it equals one of these templates in everything else. The comparison ([`recognized_accessor`]) is
//! one of normal forms ([`NormalForm`]).
//!
//! The forms of the templates are computed once per thread (`functools.lru_cache`) over a tree and
//! a semantic model of their own, apart from the read notes of the pass that asks (`reads::apart`):
//! the reference notes what the model of a template reads into the notes of the pass, under
//! bindings and nodes no unit of the program holds; here ids of another tree would alias.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use super::arithmetic::arithmetic;
use super::codec::{Base64, Encoding, B64_ALPHABET, B64_STANDARD, HOST_BASE64, OWN_BASE64, OWN_BASE64_PADDED};
use crate::scripts::base::{Failure, Kind, NodeId};
use crate::scripts::js::analysis::assembly::build_default;
use crate::scripts::js::analysis::model::{BindingId, BindingKind, JsModel, SemanticModel};
use crate::scripts::js::analysis::reads;
use crate::scripts::js::deobfuscation::helpers::{access_key, property_key, string_value};
use crate::scripts::js::frames;
use crate::scripts::js::model::{strip_parens, Js, JsTree};
use crate::scripts::js::parser::parse;

/// `Holder`: what declares a part of a string array: a function declaration, or a variable
/// declarator with its value. A node id of either kind.
pub type Holder = NodeId;

/// `function_held`: the function `node` gives a name: the declaration it is, or the function
/// expression it declares a variable with, or `None`.
pub fn function_held(tree: &JsTree, node: Option<NodeId>) -> Option<NodeId> {
    let node = node?;
    match tree.kind(node) {
        Js::FunctionDeclaration { .. } => Some(node),
        Js::VariableDeclarator { id: Some(id), init } if matches!(tree.kind(*id), Js::Identifier { .. }) => {
            let value = strip_parens(tree, *init)?;
            matches!(tree.kind(value), Js::FunctionExpression { .. }).then_some(value)
        }
        _ => None,
    }
}

/// `Cache`: where an accessor keeps the strings it has decoded, while the table turns as well.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cache {
    None,
    Object,
    Arguments,
    UntilTurned,
    Position,
}

impl Cache {
    pub fn value(self) -> &'static str {
        match self {
            Cache::None => "none",
            Cache::Object => "object",
            Cache::Arguments => "arguments",
            Cache::UntilTurned => "until turned",
            Cache::Position => "position",
        }
    }

    pub fn from_value(value: &str) -> Option<Cache> {
        Some(match value {
            "none" => Cache::None,
            "object" => Cache::Object,
            "arguments" => Cache::Arguments,
            "until turned" => Cache::UntilTurned,
            "position" => Cache::Position,
            _ => return None,
        })
    }
}

/// `RecognizedAccessor`: what the template a function equals says about it, and the expression
/// the function subtracts from the index it is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecognizedAccessor {
    pub encoding: Encoding,
    pub base64: Base64,
    pub cache: Cache,
    pub offset: NodeId,
}

// ------------------------------------------------------------------------------------------------
// The templates
// ------------------------------------------------------------------------------------------------

/// `string.Template.substitute`: `$$` is a dollar sign, `$name` the value given for `name`.
pub fn substitute(template: &str, values: &[(&str, &str)]) -> String {
    let chars: Vec<char> = template.chars().collect();
    let mut out = String::with_capacity(template.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c != '$' {
            out.push(c);
            i += 1;
            continue;
        }
        if chars.get(i + 1) == Some(&'$') {
            out.push('$');
            i += 2;
            continue;
        }
        let start = i + 1;
        let mut end = start;
        while end < chars.len() && (chars[end] == '_' || chars[end].is_ascii_alphanumeric()) && !(end == start && chars[end].is_ascii_digit()) {
            end += 1;
        }
        let name: String = chars[start..end].iter().collect();
        let value = values.iter().find(|(k, _)| *k == name).unwrap_or_else(|| panic!("template names ${} without a value", name)).1;
        out.push_str(value);
        i = end;
    }
    out
}

/// `_Table`: how a template reads its table: what it runs first to hold the table (`held`), and
/// what names the table from then on (`table`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Table {
    held: &'static str,
    table: &'static str,
}

const IN_A_FUNCTION: Table = Table { held: "var t = X();", table: "t" };

const IN_A_VARIABLE: Table = Table { held: "", table: "X" };

const PLAIN: [&str; 4] = [
    "function D(i, k) { i = i - OFFSET; $held var v = $table[i]; return v; }",
    "function D(i, k) { i = i - OFFSET; $held return $table[i]; }",
    "function D(a, b) { $held D = function (i, k) { i = i - OFFSET; var v = $table[i]; return v; }; return D(a, b); }",
    "function D(a, b) { $held D = function (i, k) { i = i - OFFSET; return $table[i]; }; return D(a, b); }",
];

const CACHING_IN_AN_OBJECT: &str = r#"
    function D(i, k) {
      i = i - OFFSET;
      $held
      var v = $table[i];
      if (D.ready === undefined) { $decode D.kept = {}; D.ready = true; }
      var g = $table[0];
      var m = i + g;
      var h = D.kept[m];
      if (!h) { $watch v = $decoded; D.kept[m] = v; } else { v = h; }
      return v;
    }
"#;

const CACHING_UNTIL_THE_TABLE_TURNS: &str = r#"
    function D(i, k) {
      i = i - OFFSET;
      $held
      var v = $table[i];
      if (D.ready === undefined) { $decode D.kept = {}; D.ready = true; }
      var g = $table[0];
      if (D.first !== g) { D.kept = {}; D.first = g; }
      var h = D.kept[i];
      if (h === undefined) { $watch v = $decoded; D.kept[i] = v; } else { v = h; }
      return v;
    }
"#;

const CACHING_IN_ITS_ARGUMENTS: &str = r#"
    function D(a, b) {
      $held
      D = function (i, k) {
        i = i - OFFSET;
        var v = $table[i];
        if (D.ready === undefined) { $decode a = arguments; D.ready = true; }
        var g = $table[0];
        var m = i + g;
        var h = a[m];
        if (!h) { $watch v = $decoded; a[m] = v; } else { v = h; }
        return v;
      };
      return D(a, b);
    }
"#;

const CACHING_BY_POSITION: &str = r#"
    function D(i, k) {
      i = i - OFFSET;
      $held
      var v = $table[i];
      if (D.ready === undefined) { $decode D.kept = {}; D.ready = true; }
      var h = D.kept[i];
      if (h === undefined) { $watch v = $decoded; D.kept[i] = v; } else { v = h; }
      return v;
    }
"#;

const CACHING_BY_POSITION_AND_KEY: &str = r#"
    function D(i, k) {
      i = i - OFFSET;
      $held
      var v = $table[i];
      if (D.ready === undefined) { $decode D.kept = {}; D.ready = true; }
      i += k;
      if (D.kept[i] === undefined) { $watch v = $decoded; D.kept[i] = v; } else { v = D.kept[i]; }
      return v;
    }
"#;

const BASE64: &str = r#"
    var f = function (s) {
      var o = '', r = '';
      $prepared
      for (
        var b = 0, u, e, p = 0;
        e = s.charAt(p++);
        ~e && (u = b % 4 ? u * 64 + e : e, b++ % 4) ? o += $character : 0
      ) {
        e = '$alphabet'.indexOf(e);
      }
      for (var d = 0, l = o.length; d < l; d++) {
        r += '%' + ('00' + o.charCodeAt(d).toString(16)).slice(-2);
      }
      return decodeURIComponent(r);
    };
"#;

const RC4: &str = r#"
    var c = function (s, k) {
      var x = $state, j = 0, q, r = ''$escaped;
      $readable
      var i;
      for (i = 0; i < 256; i++) { x[i] = i; }
      for (i = 0; i < 256; i++) {
        j = (j + x[i] + k.charCodeAt(i % k.length)) % 256;
        q = x[i]; x[i] = x[j]; x[j] = q;
      }
      i = 0;
      j = 0;
      for (var y = 0; y < s.length; y++) {
        i = (i + 1) % 256;
        j = (j + x[i]) % 256;
        q = x[i]; x[i] = x[j]; x[j] = q;
        r += String.fromCharCode(s.charCodeAt(y) ^ x[(x[i] + x[j]) % 256]);
      }
      return r;
    };
"#;

const ATOB: &str = r#"
    function (z) {
      var s = String(z).replace(/=+$$/, '');
      $before
      for (
        var b = 0, u, e, p = 0$within;
        e = s.charAt(p++);
        ~e && (u = b % 4 ? u * 64 + e : e, b++ % 4) ? o += String.fromCharCode(255 & u >> (-2 * b & 6)) : 0
      ) {
        e = '$alphabet'.indexOf(e);
      }
      return o;
    }
"#;

const OUTPUTS_OF_ATOB: [(&str, &str); 2] = [("var o = '';", ""), ("", ", o = ''")];

const ESCAPED: &str = "for (var d = 0, l = s.length; d < l; d++) { z += '%' + ('00' + s.charCodeAt(d).toString(16)).slice(-2); }";

fn base64_through_atob() -> String {
    format!("D.decode = function (q) {{ var s = atob(q); var z = []; {} return decodeURIComponent(z); }};", ESCAPED)
}

const GLOBAL_OBJECTS: [&str; 5] = [
    "var g = function () { var r; try { r = globalThis; } catch (e) { r = window; } return r; }; var w = g();",
    "var g = function () { var r; try { r = globalThis; } catch (e) { r = window; } return r; }; var w = globalThis;",
    "var w; try { w = globalThis; } catch (e) { w = window; }",
    "var w = globalThis;",
    "var w = typeof window !== 'undefined' ? window : typeof process === 'object' && typeof require === 'function' && typeof global === 'object' ? global : this;",
];

const AN_ARRAY: &str = "[]";

const AN_OBJECT_WITHOUT_A_PROTOTYPE: &str = "{ __proto__: null }";

const CHARACTER: &str = "String.fromCharCode(255 & u >> (-2 * b & 6))";

fn character_checks() -> [(String, String); 3] {
    [
        (String::new(), CHARACTER.to_string()),
        ("var n = '' + f;".to_string(), format!("n.charCodeAt(p + 10) - 10 !== 0 ? {} : b", CHARACTER)),
        (
            r"var n = '' + f; var w = ('' + function () { return 0; }).indexOf('\n') !== -1;".to_string(),
            format!("w || n.charCodeAt(p + 10) - 10 !== 0 ? {} : b", CHARACTER),
        ),
    ]
}

const WATCHING: &str = r#"
    var S = function (d) {
      this.decoder = d;
      this.states = [1, 0, 0];
      this.fresh = function () { return 'newState'; };
      this.head = '\\w+ *\\(\\) *{\\w+ *';
      this.tail = '[\'|"].+[\'|"];? *}';
    };
    S.prototype.check = function () {
      var g = new RegExp(this.head + this.tail);
      $tested
    };
    S.prototype.run = function (c) {
      if (!Boolean(~c)) { return c; }
      return this.next(this.decoder);
    };
    S.prototype.next = function (d) {
      for (var m = 0, n = this.states.length; m < n; m++) {
        this.states.push(Math.round(Math.random()));
        n = this.states.length;
      }
      return d(this.states[0]);
    };
    $started
"#;

const STATE_TESTED: &str = "g.test(this.fresh.toString()) ? --this.states[1] : --this.states[0]";

const WATCH_STARTS: [&str; 2] = ["new S(D).check();", r"if (('' + function () { return 0; }).indexOf('\n') === -1) { new S(D).check(); }"];

/// `_WATCHES`.
fn watches() -> Vec<String> {
    let runs = [format!("var h = {}; return this.run(h);", STATE_TESTED), format!("return this.run({});", STATE_TESTED)];
    let mut out = Vec::new();
    for tested in &runs {
        for started in WATCH_STARTS {
            out.push(substitute(WATCHING, &[("tested", tested), ("started", started)]));
        }
    }
    out
}

const A_STRING_OF_THE_WATCH: &str = "newState";

/// `_Features`: what the code of an accessor shows of the template it may equal.
#[derive(Clone, Debug)]
struct Features {
    table: Table,
    alphabet: Option<String>,
    enciphered: bool,
    watched: bool,
    in_arguments: bool,
}

/// `_Written`: an accessor as an obfuscator writes it (`text`), and what that says about it.
#[derive(Clone, Debug)]
struct Written {
    text: String,
    encoding: Encoding,
    base64: Base64,
    cache: Cache,
}

/// `_written_accessors`: the templates of the accessors showing `features`, in the order of the
/// reference.
fn written_accessors(features: &Features) -> Vec<Written> {
    let table = [("held", features.table.held), ("table", features.table.table)];
    let Some(alphabet) = features.alphabet.as_deref() else {
        return PLAIN
            .iter()
            .map(|text| Written { text: substitute(text, &table), encoding: Encoding::None, base64: OWN_BASE64, cache: Cache::None })
            .collect();
    };
    let mut out = Vec::new();
    if alphabet == B64_ALPHABET {
        accessors_reading_by_themselves(features, &mut out);
    }
    if features.table == IN_A_VARIABLE && !features.in_arguments {
        accessors_reading_through_atob(features, alphabet, &mut out);
    }
    out
}

/// `_accessors_reading_by_themselves`.
fn accessors_reading_by_themselves(features: &Features, out: &mut Vec<Written>) {
    let shells: Vec<(&str, &str, Cache)> = if features.in_arguments {
        vec![(CACHING_IN_ITS_ARGUMENTS, AN_ARRAY, Cache::Arguments)]
    } else {
        vec![
            (CACHING_IN_AN_OBJECT, AN_ARRAY, Cache::Object),
            (CACHING_UNTIL_THE_TABLE_TURNS, AN_ARRAY, Cache::UntilTurned),
            (CACHING_UNTIL_THE_TABLE_TURNS, AN_OBJECT_WITHOUT_A_PROTOTYPE, Cache::UntilTurned),
        ]
    };
    let mut checks = character_checks().to_vec();
    if features.watched {
        checks.reverse();
    }
    let watched: Vec<String> = if features.watched { watches() } else { vec![String::new()] };
    for (prepared, character) in &checks {
        for watch in &watched {
            let base64 = substitute(BASE64, &[("prepared", prepared), ("character", character), ("alphabet", B64_ALPHABET)]);
            for &(shell, state, cache) in &shells {
                if features.enciphered {
                    let rc4 = substitute(RC4, &[("state", state), ("escaped", ""), ("readable", "s = f(s);")]);
                    out.push(written(features, shell, &format!("{}{}D.decode = c;", base64, rc4), watch, OWN_BASE64, cache));
                } else if state == AN_ARRAY {
                    out.push(written(features, shell, &format!("{}D.decode = f;", base64), watch, OWN_BASE64, cache));
                }
            }
        }
    }
}

/// `_accessors_reading_through_atob`.
fn accessors_reading_through_atob(features: &Features, alphabet: &str, out: &mut Vec<Written>) {
    let form = if alphabet == B64_STANDARD { HOST_BASE64 } else { OWN_BASE64_PADDED };
    let mut decode = base64_through_atob();
    let mut shells = vec![CACHING_BY_POSITION];
    if features.enciphered {
        let readable = format!("s = atob(s); {} s = decodeURIComponent(z);", ESCAPED);
        let rc4 = substitute(RC4, &[("state", AN_ARRAY), ("escaped", ", z = ''"), ("readable", &readable)]);
        decode = format!("{}D.decode = c;", rc4);
        shells.push(CACHING_BY_POSITION_AND_KEY);
    }
    let watched: Vec<String> = if features.watched { watches() } else { vec![String::new()] };
    for (before, within) in OUTPUTS_OF_ATOB {
        let atob = substitute(ATOB, &[("before", before), ("within", within), ("alphabet", alphabet)]);
        let sources: Vec<String> = if form == HOST_BASE64 {
            GLOBAL_OBJECTS.iter().map(|found| format!("(function () {{ {} w.atob || (w.atob = {}); }}());", found, atob)).collect()
        } else {
            vec![format!("var atob = {};", atob)]
        };
        for source in &sources {
            for watch in &watched {
                for shell in &shells {
                    out.push(written(features, shell, &format!("{}{}", source, decode), watch, form, Cache::Position));
                }
            }
        }
    }
}

/// `_written`.
fn written(features: &Features, shell: &str, decode: &str, watch: &str, base64: Base64, cache: Cache) -> Written {
    let watch = if features.enciphered { format!("if (D.once === undefined) {{ {} D.once = true; }}", watch) } else { watch.to_string() };
    let decoded = if features.enciphered { "D.decode(v, k)" } else { "D.decode(v)" };
    let text = substitute(
        shell,
        &[("held", features.table.held), ("table", features.table.table), ("decode", decode), ("watch", &watch), ("decoded", decoded)],
    );
    Written { text, encoding: if features.enciphered { Encoding::Rc4 } else { Encoding::B64 }, base64, cache }
}

thread_local! {
    static FORMS_WRITTEN: RefCell<HashMap<String, Rc<Form>>> = RefCell::new(HashMap::new());
}

/// `_form_written`: the normal form of the accessor `template` spells (memoized per thread).
fn form_written(template: &str) -> Rc<Form> {
    if let Some(form) = FORMS_WRITTEN.with(|f| f.borrow().get(template).cloned()) {
        return form;
    }
    let form = Rc::new(form_of_source(&format!("function X() {{}} {}", template), |tree, root| {
        let Js::Script { body, .. } = tree.kind(root) else { return None };
        let (table, accessor) = (*body.first()?, *body.get(1)?);
        Some((accessor, vec![accessor, table]))
    }));
    FORMS_WRITTEN.with(|f| f.borrow_mut().insert(template.to_string(), form.clone()));
    form
}

/// The normal form of a function of a source parsed and modelled apart: `pick` names the function
/// and the holders. A source that does not parse into the expected shape has the form `None`,
/// which no function of a program has.
pub(crate) fn form_of_source(source: &str, pick: impl FnOnce(&JsTree, NodeId) -> Option<(NodeId, Vec<NodeId>)>) -> Form {
    let _apart = reads::apart::<JsModel>();
    let Ok((mut tree, root)) = parse(source) else { return Form::None };
    let Some((function, holders)) = pick(&tree, root) else { return Form::None };
    let model = build_default(&mut tree, root);
    if frames::settle(&mut tree) {
        return Form::None;
    }
    let form = match NormalForm::new(&mut tree, &model, function, &holders) {
        Ok(normal) => normal.form,
        Err(_) => Form::None,
    };
    // a failure of the tree apart stays there
    frames::settle(&mut tree);
    form
}

/// `recognized_accessor`: what the template the function `accessor` declares equals says about
/// it, or `None` where it equals none: a function reading its strings from what `table` holds. A
/// function nested too deep to be compared equals none.
pub fn recognized_accessor(tree: &mut JsTree, model: &SemanticModel, accessor: Holder, table: Holder) -> Option<RecognizedAccessor> {
    let function = function_held(tree, Some(accessor))?;
    let mut alphabet: Option<String> = None;
    let (mut enciphered, mut watched, mut in_arguments) = (false, false, false);
    for node in tree.walk(function) {
        match tree.kind(node) {
            Js::StringLiteral { value, .. } => {
                if let Some(v) = value {
                    if v == B64_ALPHABET || v == B64_STANDARD {
                        alphabet = Some(v.clone());
                    }
                }
                watched = watched || value.as_deref() == Some(A_STRING_OF_THE_WATCH);
            }
            Js::BinaryExpression { operator, .. } => enciphered = enciphered || operator == "^",
            Js::Identifier { name, .. } => in_arguments = in_arguments || name == "arguments",
            _ => {}
        }
    }
    let normal = NormalForm::new(tree, model, function, &[accessor, table]).ok()?;
    let offset = normal.offset?;
    let held = if matches!(tree.kind(table), Js::FunctionDeclaration { .. }) { IN_A_FUNCTION } else { IN_A_VARIABLE };
    let features = Features { table: held, alphabet, enciphered, watched, in_arguments };
    for written in written_accessors(&features) {
        if *form_written(&written.text) == normal.form {
            return Some(RecognizedAccessor { encoding: written.encoding, base64: written.base64, cache: written.cache, offset });
        }
    }
    None
}

// ------------------------------------------------------------------------------------------------
// The normal form
// ------------------------------------------------------------------------------------------------

/// `_LANGUAGE_KEYS`: the names of the properties of the language the templates read.
const LANGUAGE_KEYS: [&str; 16] = [
    "__proto__",
    "atob",
    "charAt",
    "charCodeAt",
    "fromCharCode",
    "indexOf",
    "length",
    "prototype",
    "push",
    "random",
    "replace",
    "round",
    "shift",
    "slice",
    "test",
    "toString",
];

/// `_SYMMETRIC`: the operators whose operands may be written in either order where one of them
/// is a constant.
const SYMMETRIC: [&str; 8] = ["*", "&", "|", "^", "==", "!=", "===", "!=="];

/// `_RETURNS_THE_GLOBAL_OBJECT`.
const RETURNS_THE_GLOBAL_OBJECT: [&str; 2] = ["return this", "return (function() {}.constructor(\"return this\")( ));"];

/// A `Hashable` of the reference: nested tuples of strings, numbers, booleans and `None`.
/// Equality is Python's: a boolean, an integer and a float are equal where their values are.
#[derive(Clone, Debug)]
pub enum Form {
    None,
    Str(String),
    Num(f64),
    Int(i64),
    Bool(bool),
    Tuple(Vec<Form>),
}

impl Form {
    fn numeric(&self) -> Option<f64> {
        match self {
            Form::Num(v) => Some(*v),
            Form::Int(v) => Some(*v as f64),
            Form::Bool(v) => Some(*v as i64 as f64),
            _ => None,
        }
    }

    fn s(text: &str) -> Form {
        Form::Str(text.to_string())
    }

    fn tag(&self) -> Option<&str> {
        match self {
            Form::Tuple(items) => match items.first() {
                Some(Form::Str(s)) => Some(s),
                _ => None,
            },
            _ => None,
        }
    }

    fn items(&self) -> &[Form] {
        match self {
            Form::Tuple(items) => items,
            _ => &[],
        }
    }
}

impl PartialEq for Form {
    fn eq(&self, other: &Form) -> bool {
        match (self, other) {
            (Form::None, Form::None) => true,
            (Form::Str(a), Form::Str(b)) => a == b,
            (Form::Tuple(a), Form::Tuple(b)) => a == b,
            (a, b) => match (a.numeric(), b.numeric()) {
                (Some(x), Some(y)) => x == y,
                _ => false,
            },
        }
    }
}

macro_rules! tuple {
    ($($item:expr),* $(,)?) => { Form::Tuple(vec![$($item),*]) };
}

/// The value fields of a node beside its children, as `_field` reads them.
enum Field {
    Node(Option<NodeId>),
    Nodes(Vec<NodeId>),
    Sparse(Vec<Option<NodeId>>),
    Value(Form),
}

fn b(v: bool) -> Field {
    Field::Value(Form::Bool(v))
}

fn t(v: &str) -> Field {
    Field::Value(Form::s(v))
}

fn ot(v: &Option<String>) -> Field {
    Field::Value(v.as_deref().map_or(Form::None, Form::s))
}

/// `_value_fields(type(node))` with the values: the dataclass fields in their order, without
/// `offset`, `parent`, the comments and the spelling fields.
fn value_fields(kind: &Js) -> Vec<Field> {
    use Field::{Node as N, Nodes as L, Sparse as P};
    match kind {
        Js::ErrorNode { text, message } => vec![t(text), t(message)],
        Js::Identifier { name, .. } | Js::PrivateIdentifier { name, .. } => vec![t(name)],
        Js::NumericLiteral { value, .. } => vec![Field::Value(Form::Num(*value))],
        Js::BigIntLiteral { .. } => vec![],
        Js::StringLiteral { value, terminated, .. } => vec![ot(value), b(*terminated)],
        Js::RegExpLiteral { pattern, flags, terminated, .. } => vec![t(pattern), t(flags), b(*terminated)],
        Js::TemplateLiteral { quasis, expressions } => vec![L(quasis.clone()), L(expressions.clone())],
        Js::TemplateElement { value, tail, terminated, opened, .. } => vec![ot(value), b(*tail), b(*terminated), b(*opened)],
        Js::BooleanLiteral { value } => vec![b(*value)],
        Js::NullLiteral {} | Js::ThisExpression {} | Js::EmptyStatement {} | Js::DebuggerStatement {} => vec![],
        Js::ArrayExpression { elements, terminated } | Js::ArrayPattern { elements, terminated } => {
            vec![P(elements.clone()), b(*terminated)]
        }
        Js::ObjectExpression { properties, terminated } | Js::ObjectPattern { properties, terminated } => {
            vec![L(properties.clone()), b(*terminated)]
        }
        Js::Property { key, value, computed, shorthand, method, kind } => {
            vec![N(*key), N(*value), b(*computed), b(*shorthand), b(*method), t(&format!("PropertyKind.{:?}", kind))]
        }
        Js::SpreadElement { argument } | Js::RestElement { argument } | Js::ThrowStatement { argument } | Js::ReturnStatement { argument } => {
            vec![N(*argument)]
        }
        Js::AwaitExpression { argument } => vec![N(*argument)],
        Js::FunctionExpression { id, params, body, generator, is_async, .. }
        | Js::FunctionDeclaration { id, params, body, generator, is_async, .. } => {
            vec![N(*id), L(params.clone()), N(*body), b(*generator), b(*is_async)]
        }
        Js::ArrowFunctionExpression { params, body, is_async, .. } => vec![L(params.clone()), N(*body), b(*is_async)],
        Js::Decorator { expression } => vec![N(*expression)],
        Js::ClassExpression { id, super_class, body, decorators } | Js::ClassDeclaration { id, super_class, body, decorators } => {
            vec![N(*id), N(*super_class), N(*body), L(decorators.clone())]
        }
        Js::UnaryExpression { operator, operand, prefix } => vec![t(operator), N(*operand), b(*prefix)],
        Js::UpdateExpression { operator, argument, prefix } => vec![t(operator), N(*argument), b(*prefix)],
        Js::BinaryExpression { left, operator, right }
        | Js::LogicalExpression { left, operator, right }
        | Js::AssignmentExpression { left, operator, right } => vec![N(*left), t(operator), N(*right)],
        Js::ConditionalExpression { test, consequent, alternate } | Js::IfStatement { test, consequent, alternate } => {
            vec![N(*test), N(*consequent), N(*alternate)]
        }
        Js::MemberExpression { object, property, computed, optional } => vec![N(*object), N(*property), b(*computed), b(*optional)],
        Js::CallExpression { callee, arguments, optional, terminated } => {
            vec![N(*callee), L(arguments.clone()), b(*optional), b(*terminated)]
        }
        Js::NewExpression { callee, arguments, terminated } => vec![N(*callee), L(arguments.clone()), b(*terminated)],
        Js::SequenceExpression { expressions } => vec![L(expressions.clone())],
        Js::YieldExpression { argument, delegate } => vec![N(*argument), b(*delegate)],
        Js::TaggedTemplateExpression { tag, quasi } => vec![N(*tag), N(*quasi)],
        Js::ParenthesizedExpression { expression, terminated } => vec![N(*expression), b(*terminated)],
        Js::AssignmentPattern { left, right } => vec![N(*left), N(*right)],
        Js::ClassBody { body, terminated } | Js::StaticBlock { body, terminated } | Js::BlockStatement { body, terminated } => {
            vec![L(body.clone()), b(*terminated)]
        }
        Js::MethodDefinition { key, value, kind, computed, is_static, decorators } => vec![
            N(*key),
            N(*value),
            t(&format!("MethodKind.{:?}", kind)),
            b(*computed),
            b(*is_static),
            L(decorators.clone()),
        ],
        Js::PropertyDefinition { key, value, computed, is_static, decorators } => {
            vec![N(*key), N(*value), b(*computed), b(*is_static), L(decorators.clone())]
        }
        Js::ExpressionStatement { expression, .. } => vec![N(*expression)],
        Js::VariableDeclaration { declarations, kind } => vec![L(declarations.clone()), t(&format!("VarKind.{}", kind.name()))],
        Js::VariableDeclarator { id, init } => vec![N(*id), N(*init)],
        Js::WhileStatement { test, body } | Js::DoWhileStatement { test, body } => vec![N(*test), N(*body)],
        Js::ForStatement { init, test, update, body } => vec![N(*init), N(*test), N(*update), N(*body)],
        Js::ForInStatement { left, right, body } => vec![N(*left), N(*right), N(*body)],
        Js::ForOfStatement { left, right, body, is_await } => vec![N(*left), N(*right), N(*body), b(*is_await)],
        Js::SwitchStatement { discriminant, cases, terminated } => vec![N(*discriminant), L(cases.clone()), b(*terminated)],
        Js::SwitchCase { test, body } => vec![N(*test), L(body.clone())],
        Js::TryStatement { block, handler, finalizer } => vec![N(*block), N(*handler), N(*finalizer)],
        Js::CatchClause { param, body } => vec![N(*param), N(*body)],
        Js::BreakStatement { label } | Js::ContinueStatement { label } => vec![N(*label)],
        Js::LabeledStatement { label, body } => vec![N(*label), N(*body)],
        Js::WithStatement { object, body } => vec![N(*object), N(*body)],
        Js::ImportSpecifier { imported, local } => vec![N(*imported), N(*local)],
        Js::ImportDefaultSpecifier { local } | Js::ImportNamespaceSpecifier { local } => vec![N(*local)],
        Js::ImportAttribute { key, value } => vec![N(*key), N(*value)],
        Js::ImportDeclaration { specifiers, source, attributes, attributes_keyword } => {
            vec![L(specifiers.clone()), N(*source), L(attributes.clone()), t(attributes_keyword)]
        }
        Js::ImportExpression { source, options } => vec![N(*source), N(*options)],
        Js::MetaProperty { meta, property } => vec![t(meta), t(property)],
        Js::ExportSpecifier { local, exported } => vec![N(*local), N(*exported)],
        Js::ExportNamedDeclaration { declaration, specifiers, source, attributes, attributes_keyword } => {
            vec![N(*declaration), L(specifiers.clone()), N(*source), L(attributes.clone()), t(attributes_keyword)]
        }
        Js::ExportDefaultDeclaration { declaration } => vec![N(*declaration)],
        Js::ExportAllDeclaration { source, exported, attributes, attributes_keyword } => {
            vec![N(*source), N(*exported), L(attributes.clone()), t(attributes_keyword)]
        }
        Js::Script { body, terminated, .. } => vec![L(body.clone()), b(*terminated)],
    }
}

/// `NormalForm`: what `function`, which may name what the `holders` declare, comes to when the
/// choices of an obfuscator and the work of other passes are taken out (`form`). The first
/// subtraction from a variable is the one an accessor shifts its index with, and what it subtracts
/// stays out of the form (`offset`).
pub struct NormalForm<'m> {
    pub offset: Option<NodeId>,
    pub form: Form,
    model: &'m SemanticModel,
    compared: NodeId,
    variables: IndexMap<BindingId, usize>,
    named: HashSet<BindingId>,
    keys: HashMap<String, usize>,
}

/// A `RecursionError` the normal form raised (and the constructor caught off the tree).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooDeep;

impl<'m> NormalForm<'m> {
    /// `NormalForm(model, function, holders)`. `Err` where the reference raises `RecursionError`
    /// (the failure is taken off the tree again, as the callers of the reference catch it); a
    /// failure the tree held before is left there and answered with `Err` as well.
    pub fn new(tree: &mut JsTree, model: &'m SemanticModel, function: NodeId, holders: &[NodeId]) -> Result<NormalForm<'m>, TooDeep> {
        let mut normal = NormalForm {
            offset: None,
            form: Form::None,
            model,
            compared: function,
            variables: IndexMap::new(),
            named: HashSet::new(),
            keys: HashMap::new(),
        };
        for &holder in holders {
            let id = match tree.kind(holder) {
                Js::FunctionDeclaration { id, .. } | Js::VariableDeclarator { id, .. } => *id,
                _ => None,
            };
            if let Some(id) = id.filter(|i| matches!(tree.kind(*i), Js::Identifier { .. })) {
                if let Some(binding) = model.binding_of(tree, id) {
                    let n = normal.variables.len();
                    normal.variables.insert(binding, n);
                }
            }
        }
        if frames::settle(tree) {
            return Err(TooDeep);
        }
        // `__init__` and `RecursionDepth.__enter__`
        if !tree.enter(2) {
            return Self::caught(tree);
        }
        let form = normal.function(tree, function);
        tree.leave(2);
        if frames::settle(tree) {
            return Self::caught(tree);
        }
        normal.form = form;
        Ok(normal)
    }

    fn caught(tree: &mut JsTree) -> Result<NormalForm<'m>, TooDeep> {
        match tree.take_failure() {
            Some(Failure::Recursion) | None => {}
            Some(other) => tree.fail(other),
        }
        Err(TooDeep)
    }

    fn function(&mut self, tree: &mut JsTree, function: NodeId) -> Form {
        if !tree.enter(2) {
            return Form::None;
        }
        let (is_async, generator, params, body) = match tree.kind(function) {
            Js::FunctionDeclaration { is_async, generator, params, body, .. } | Js::FunctionExpression { is_async, generator, params, body, .. } => {
                (*is_async, *generator, params.clone(), *body)
            }
            _ => (false, false, Vec::new(), None),
        };
        let mut formed = Vec::with_capacity(params.len());
        for param in params {
            formed.push(self.expression(tree, Some(param)));
        }
        let statements = self.statements(tree, &[body]);
        tree.leave(2);
        tuple![Form::s("function"), Form::Bool(is_async), Form::Bool(generator), Form::Tuple(formed), statements]
    }

    fn statements(&mut self, tree: &mut JsTree, nodes: &[Option<NodeId>]) -> Form {
        if !tree.enter(2) {
            return Form::None;
        }
        let mut out = Vec::new();
        for &node in nodes {
            self.statement(tree, node, &mut out);
        }
        tree.leave(2);
        Form::Tuple(out)
    }

    /// `_statement`: the forms of the statements `node` comes to.
    fn statement(&mut self, tree: &mut JsTree, node: Option<NodeId>, out: &mut Vec<Form>) {
        if !tree.enter(1) {
            return;
        }
        self.statement_inner(tree, node, out);
        tree.leave(1);
    }

    fn statement_inner(&mut self, tree: &mut JsTree, node: Option<NodeId>, out: &mut Vec<Form>) {
        let Some(node) = strip_parens(tree, node) else { return };
        match tree.kind(node).clone() {
            Js::EmptyStatement {} => {}
            Js::BlockStatement { body, .. } => {
                for statement in body {
                    self.statement(tree, Some(statement), out);
                }
            }
            Js::ExpressionStatement { expression, .. } => self.statement(tree, expression, out),
            Js::SequenceExpression { expressions } => {
                for expression in expressions {
                    self.statement(tree, Some(expression), out);
                }
            }
            Js::VariableDeclaration { declarations, .. } => {
                for declarator in declarations {
                    self.declarator(tree, declarator, out);
                }
            }
            Js::IfStatement { test, consequent, alternate } | Js::ConditionalExpression { test, consequent, alternate } => {
                let choice = self.choice(tree, test, consequent, alternate);
                out.push(choice);
            }
            Js::LogicalExpression { left, operator, right } if operator == "&&" => {
                let choice = self.choice(tree, left, right, None);
                out.push(choice);
            }
            Js::LogicalExpression { left, operator, right } if operator == "||" => {
                let choice = self.choice(tree, left, None, right);
                out.push(choice);
            }
            Js::ForStatement { init, test, update, body } => {
                self.statement(tree, init, out);
                let test = self.expression(tree, test);
                let update = self.expression(tree, update);
                let body = self.statements(tree, &[body]);
                out.push(tuple![Form::s("for"), test, update, body]);
            }
            Js::ReturnStatement { argument } => {
                let mut value = strip_parens(tree, argument);
                if let Some(v) = value {
                    if let Js::SequenceExpression { expressions } = tree.kind(v) {
                        if let Some((last, before)) = expressions.split_last() {
                            let before: Vec<Option<NodeId>> = before.iter().map(|n| Some(*n)).collect();
                            value = Some(*last);
                            let formed = self.statements(tree, &before);
                            out.extend(formed.items().iter().cloned());
                        }
                    }
                }
                let formed = self.expression(tree, value);
                out.push(tuple![Form::s("return"), formed]);
            }
            kind if kind.is_expression() => {
                let formed = self.expression(tree, Some(node));
                out.push(formed);
            }
            _ => {
                let formed = self.fields(tree, node);
                out.push(formed);
            }
        }
    }

    /// `_declarator`.
    fn declarator(&mut self, tree: &mut JsTree, declarator: NodeId, out: &mut Vec<Form>) {
        if !tree.enter(1) {
            return;
        }
        let (id, init) = match tree.kind(declarator) {
            Js::VariableDeclarator { id, init } => (*id, *init),
            _ => (None, None),
        };
        let binding = id.filter(|i| matches!(tree.kind(*i), Js::Identifier { .. })).and_then(|i| self.model.binding_of(tree, i));
        let moved = match binding {
            Some(b) => self.written_where_read(tree, b).is_some(),
            None => false,
        };
        if moved || init.is_none() {
            if let Some(b) = binding {
                if self.named.contains(&b) && (moved || self.model.arena[b].is_lexical()) {
                    out.push(tuple![Form::s("declared late"), Form::Bool(init.is_none())]);
                }
            }
            tree.leave(1);
            return;
        }
        let stored_again = binding.is_some_and(|b| self.model.arena[b].kind == BindingKind::Const && !self.model.writes_of(b).is_empty());
        let id_form = self.expression(tree, id);
        let init_form = self.expression(tree, init);
        out.push(tuple![Form::s(if stored_again { "const" } else { "let" }), id_form, init_form]);
        tree.leave(1);
    }

    /// `_choice`: the form of a choice between `consequent` and `alternate`, which a negated
    /// `test` swaps.
    fn choice(&mut self, tree: &mut JsTree, test: Option<NodeId>, consequent: Option<NodeId>, alternate: Option<NodeId>) -> Form {
        if !tree.enter(1) {
            return Form::None;
        }
        let (mut test, mut consequent, mut alternate) = (strip_parens(tree, test), consequent, alternate);
        while let Some(t) = test {
            match tree.kind(t) {
                Js::UnaryExpression { operator, operand, .. } if operator == "!" => {
                    let operand = *operand;
                    test = strip_parens(tree, operand);
                    std::mem::swap(&mut consequent, &mut alternate);
                }
                _ => break,
            }
        }
        let mut tested = self.expression(tree, test);
        if let Form::Tuple(items) = &tested {
            if items.len() == 4 && items[0] == Form::s("binary") {
                if let Form::Str(op) = &items[1] {
                    if op == "!==" || op == "!=" {
                        let replaced = op.replacen('!', "=", 1);
                        tested = tuple![Form::s("binary"), Form::Str(replaced), items[2].clone(), items[3].clone()];
                        std::mem::swap(&mut consequent, &mut alternate);
                    }
                }
            }
        }
        let c = self.statements(tree, &[consequent]);
        let a = self.statements(tree, &[alternate]);
        tree.leave(1);
        tuple![Form::s("if"), tested, c, a]
    }

    fn expression(&mut self, tree: &mut JsTree, node: Option<NodeId>) -> Form {
        if !tree.enter(1) {
            return Form::None;
        }
        let result = self.expression_inner(tree, node);
        tree.leave(1);
        result
    }

    fn expression_inner(&mut self, tree: &mut JsTree, node: Option<NodeId>) -> Form {
        let Some(node) = strip_parens(tree, node) else { return Form::None };
        match tree.kind(node).clone() {
            Js::Identifier { .. } => return self.variable(tree, node),
            Js::StringLiteral { .. } => {
                return tuple![Form::s("string"), string_value(tree, Some(node)).map_or(Form::None, Form::Str)];
            }
            Js::NumericLiteral { value, .. } => return tuple![Form::s("number"), Form::Num(value)],
            Js::BooleanLiteral { value } => return tuple![Form::s("boolean"), Form::Bool(value)],
            Js::UnaryExpression { operator, operand, .. } => {
                let operand = self.expression(tree, operand);
                return self.unary(tree, &operator, operand);
            }
            Js::BinaryExpression { .. } => return self.binary(tree, node),
            Js::MemberExpression { object, optional, .. } => {
                let object = self.expression(tree, object);
                let property = self.property(tree, node);
                return tuple![Form::s("member"), Form::Bool(optional), object, property];
            }
            Js::Property { key, value, .. } => {
                let named = match property_key(tree, node) {
                    None => self.expression(tree, key),
                    Some(key) => self.key(tree, &key),
                };
                let value = self.expression(tree, value);
                return tuple![Form::s("property"), named, value];
            }
            Js::FunctionExpression { .. } => return self.function(tree, node),
            Js::CallExpression { .. } => {
                if self.makes_the_global_object(tree, node) {
                    return tuple![Form::s("global"), Form::s("globalThis")];
                }
            }
            Js::AssignmentExpression { left: Some(left), operator, right } if operator == "=" => {
                if matches!(tree.kind(left), Js::Identifier { .. }) {
                    if let Some(binding) = self.model.resolve(tree, left) {
                        if !self.variables.contains_key(&binding) {
                            let l = self.expression(tree, Some(left));
                            let r = self.expression(tree, right);
                            return tuple![Form::s("let"), l, r];
                        }
                    }
                }
            }
            _ => {}
        }
        self.fields(tree, node)
    }

    /// `_makes_the_global_object`: whether `call` calls a function made of code that returns the
    /// global object, as `Function('return this')()` does.
    fn makes_the_global_object(&mut self, tree: &mut JsTree, call: NodeId) -> bool {
        if !tree.enter(1) {
            return false;
        }
        let result = (|| {
            let Js::CallExpression { callee, arguments, .. } = tree.kind(call) else { return false };
            let Some(made) = strip_parens(tree, *callee) else { return false };
            let Js::CallExpression { callee: maker, arguments: made_arguments, .. } = tree.kind(made) else { return false };
            if !arguments.is_empty() || made_arguments.len() != 1 {
                return false;
            }
            let returned = string_value(tree, Some(made_arguments[0]));
            if !returned.as_deref().is_some_and(|r| RETURNS_THE_GLOBAL_OBJECT.contains(&r)) {
                return false;
            }
            let Some(maker) = strip_parens(tree, *maker) else { return false };
            match tree.kind(maker) {
                Js::MemberExpression { object, .. } => {
                    let object = *object;
                    access_key(tree, maker).as_deref() == Some("constructor")
                        && strip_parens(tree, object).is_some_and(|o| matches!(tree.kind(o), Js::FunctionExpression { .. }))
                }
                Js::Identifier { .. } => self.variable(tree, maker) == tuple![Form::s("global"), Form::s("Function")],
                _ => false,
            }
        })();
        tree.leave(1);
        result
    }

    fn unary(&mut self, tree: &mut JsTree, operator: &str, operand: Form) -> Form {
        if !tree.probe(1) {
            return Form::None;
        }
        let items = operand.items();
        let tag = operand.tag();
        if items.len() == 2 {
            match (operator, tag, &items[1]) {
                ("-", Some("number"), Form::Num(v)) => return tuple![Form::s("number"), Form::Num(-v)],
                ("!", Some("number"), Form::Num(v)) => return tuple![Form::s("boolean"), Form::Bool(*v == 0.0)],
                ("!", Some("boolean"), Form::Bool(v)) => return tuple![Form::s("boolean"), Form::Bool(!v)],
                ("void", Some("number"), _) => return tuple![Form::s("global"), Form::s("undefined")],
                _ => {}
            }
        }
        if operator == "!" && items.len() >= 2 && tag == Some("JsArrayExpression") && items[1] == Form::Tuple(Vec::new()) {
            return tuple![Form::s("boolean"), Form::Bool(false)];
        }
        tuple![Form::s("unary"), Form::s(operator), operand]
    }

    fn binary(&mut self, tree: &mut JsTree, node: NodeId) -> Form {
        if !tree.enter(1) {
            return Form::None;
        }
        let Js::BinaryExpression { left, operator, right } = tree.kind(node).clone() else {
            tree.leave(1);
            return Form::None;
        };
        let left_form = self.expression(tree, left);
        if self.offset.is_none()
            && operator == "-"
            && right.is_some()
            && strip_parens(tree, left).is_some_and(|l| matches!(tree.kind(l), Js::Identifier { .. }))
        {
            self.offset = right;
            tree.leave(1);
            return tuple![Form::s("shift"), left_form];
        }
        let right_form = self.expression(tree, right);
        let (mut l, mut r) = (left_form, right_form);
        let number = |f: &Form| -> Option<f64> {
            match (f.tag(), f.items()) {
                (Some("number"), [_, Form::Num(v)]) => Some(*v),
                _ => None,
            }
        };
        if let (Some(a), Some(bv)) = (number(&l), number(&r)) {
            if let Ok(value) = arithmetic(tree, &operator, a, bv) {
                tree.leave(1);
                return tuple![Form::s("number"), Form::Num(value)];
            }
        } else {
            let constant = match (l.tag(), l.items().len()) {
                (Some("number" | "string" | "boolean"), 2) => true,
                (Some("global"), 2) => l.items()[1] == Form::s("undefined"),
                _ => false,
            };
            if constant && SYMMETRIC.contains(&operator.as_str()) {
                std::mem::swap(&mut l, &mut r);
            }
        }
        tree.leave(1);
        tuple![Form::s("binary"), Form::Str(operator), l, r]
    }

    fn property(&mut self, tree: &mut JsTree, node: NodeId) -> Form {
        if !tree.enter(1) {
            return Form::None;
        }
        let result = match access_key(tree, node) {
            None => {
                let property = match tree.kind(node) {
                    Js::MemberExpression { property, .. } => *property,
                    _ => None,
                };
                self.expression(tree, property)
            }
            Some(key) => self.key(tree, &key),
        };
        tree.leave(1);
        result
    }

    fn key(&mut self, tree: &mut JsTree, key: &str) -> Form {
        if !tree.probe(1) {
            return Form::None;
        }
        if LANGUAGE_KEYS.contains(&key) {
            return tuple![Form::s("key"), Form::s(key)];
        }
        let n = self.keys.len();
        let number = *self.keys.entry(key.to_string()).or_insert(n);
        tuple![Form::s("chosen key"), Form::Int(number as i64)]
    }

    /// `_variable`: the form of the name `node`.
    fn variable(&mut self, tree: &mut JsTree, node: NodeId) -> Form {
        if !tree.enter(1) {
            return Form::None;
        }
        let result = self.variable_inner(tree, node);
        tree.leave(1);
        result
    }

    fn variable_inner(&mut self, tree: &mut JsTree, node: NodeId) -> Form {
        let name = tree.kind(node).identifier_name().unwrap_or("").to_string();
        let binding = self.model.binding_of(tree, node).or_else(|| self.model.resolve(tree, node));
        let Some(binding) = binding else { return tuple![Form::s("global"), Form::Str(name)] };
        self.named.insert(binding);
        if !self.variables.contains_key(&binding) {
            if !self.model.arena[binding].declared_within(tree, &self.model.arena, self.compared) {
                if let Some(host) = self.name_of_the_host(tree, binding) {
                    return tuple![Form::s("global"), Form::Str(host)];
                }
                return tuple![Form::s("variable of the program"), Form::Str(name)];
            }
            if let Some(value) = self.written_where_read(tree, binding) {
                return self.expression(tree, Some(value));
            }
        }
        let n = self.variables.len();
        let number = *self.variables.entry(binding).or_insert(n);
        tuple![Form::s("variable"), Form::Int(number as i64)]
    }

    /// `_name_of_the_host`: the name of the host the variable `binding` of the program stands for,
    /// or `None`.
    fn name_of_the_host(&mut self, tree: &mut JsTree, binding: BindingId) -> Option<String> {
        if !tree.probe(1) {
            return None;
        }
        let model = self.model;
        let b = &model.arena[binding];
        if b.name == "atob" && model.global_code_finds(tree, binding) {
            return Some("atob".to_string());
        }
        let (values, complete) = model.values_through_calls(tree, Some(binding));
        if values.is_empty() {
            let unset = b.name == "undefined" && matches!(b.kind, BindingKind::Param | BindingKind::Var);
            return (unset || model.parameter_never_passed(tree, binding, false)).then(|| "undefined".to_string());
        }
        let mut names: Vec<Option<String>> = Vec::new();
        for value in values {
            let value = strip_parens(tree, Some(value));
            let name = value.and_then(|v| match tree.kind(v) {
                Js::Identifier { name, .. } if model.resolve(tree, v).is_none() => Some(name.clone()),
                _ => None,
            });
            if !names.contains(&name) {
                names.push(name);
            }
        }
        if complete && names.len() == 1 {
            names.pop().unwrap()
        } else {
            None
        }
    }

    /// `_written_where_read`: the only value `binding` is given, where the function does the same
    /// with that value written wherever the variable is read: a string, or a function that is read
    /// once.
    fn written_where_read(&mut self, tree: &mut JsTree, binding: BindingId) -> Option<NodeId> {
        if !tree.probe(1) {
            return None;
        }
        let value = strip_parens(tree, self.model.singular_value(tree, Some(binding)))?;
        if matches!(tree.kind(value), Js::FunctionExpression { .. }) {
            return (self.model.reads_of(binding).len() == 1).then_some(value);
        }
        (tree.kind(value).is_expression() && string_value(tree, Some(value)).is_some()).then_some(value)
    }

    fn fields(&mut self, tree: &mut JsTree, node: NodeId) -> Form {
        if !tree.enter(2) {
            return Form::None;
        }
        let kind = tree.kind(node);
        let mut out = vec![Form::s(Kind::name(kind))];
        for field in value_fields(kind) {
            let formed = self.field(tree, field);
            out.push(formed);
        }
        tree.leave(2);
        Form::Tuple(out)
    }

    fn field(&mut self, tree: &mut JsTree, field: Field) -> Form {
        if !tree.enter(1) {
            return Form::None;
        }
        let result = match field {
            Field::Node(None) => Form::None,
            Field::Node(Some(node)) => self.expression(tree, Some(node)),
            Field::Nodes(nodes) => self.tuple_of(tree, nodes.into_iter().map(Some).collect()),
            Field::Sparse(nodes) => self.tuple_of(tree, nodes),
            Field::Value(form) => form,
        };
        tree.leave(1);
        result
    }

    /// `tuple(self._field(item) for item in value)`.
    fn tuple_of(&mut self, tree: &mut JsTree, nodes: Vec<Option<NodeId>>) -> Form {
        if !tree.enter(1) {
            return Form::None;
        }
        let mut out = Vec::with_capacity(nodes.len());
        for node in nodes {
            let formed = match node {
                None => {
                    let _ = tree.probe(1);
                    Form::None
                }
                Some(node) => self.field(tree, Field::Node(Some(node))),
            };
            out.push(formed);
        }
        tree.leave(1);
        Form::Tuple(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn substitution() {
        assert_eq!(substitute("a $x $$y", &[("x", "1")]), "a 1 $y");
        assert_eq!(substitute("/=+$$/", &[]), "/=+$/");
    }

    #[test]
    fn template_texts_count() {
        let features = Features { table: IN_A_VARIABLE, alphabet: Some(B64_STANDARD.to_string()), enciphered: true, watched: true, in_arguments: false };
        // 2 outputs x 5 global objects x 4 watches x 2 shells
        assert_eq!(written_accessors(&features).len(), 80);
        let features = Features { table: IN_A_FUNCTION, alphabet: Some(B64_ALPHABET.to_string()), enciphered: false, watched: false, in_arguments: false };
        assert_eq!(written_accessors(&features).len(), 3 * 2);
    }
}
