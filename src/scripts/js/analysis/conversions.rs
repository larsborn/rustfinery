//! A port of `refinery.lib.scripts.js.analysis.conversions`: where a JavaScript program may give a
//! function a conversion of its own from code that does not name the function
//! (`ConversionInstalls`), and the record a run keeps of the conversions it could not fold yet
//! (`ConversionSettlement`).
//!
//! The reference holds the effect judgments through a weak proxy and the semantic model directly;
//! here every method takes the tree and the [`EffectJudgments`] that hold the scan, and reads the
//! model off them. The memos of the readers are `RefCell`s, so the scan is queried through `&self`
//! and shared as `Rc<ConversionInstalls>`. Recursive readers count the frames of the reference
//! (`tree.enter/leave`).

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;

use indexmap::{IndexMap, IndexSet};

use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::judgments::{EffectJudgments, Intrinsic};
use crate::scripts::js::analysis::model::{
    call_of, constructed_class, element_positions, enclosing_member_access, enclosing_operator, is_member_write_target,
    read_is_only_tested, receiver_owner, reference_role, BindingId, BindingKind, Role, SemanticModel,
};
use crate::scripts::js::keys::{expression_key, installers_read, key_is, key_text, settled_tree};
use crate::scripts::js::model::{
    strip_parens, Js, JsTree, PropertyKind, ACCESSOR_INSTALL_METHODS, CONVERSION_INSTALL_METHODS, RECEIVER_INSTALL_METHODS,
};

/// `CONVERSION_KEYS`: the keys a write installs a conversion under.
pub const CONVERSION_KEYS: &[&str] = &["toString", "valueOf", "__proto__"];

const TO_PRIMITIVE: &[&str] = &["toPrimitive"];

/// `InstallFamily`: the properties a scan of installs asks about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstallFamily {
    pub keys: &'static [&'static str],
    pub symbols: &'static [&'static str],
    pub methods: &'static [&'static str],
    pub reflected: &'static [&'static str],
    pub stored: bool,
    pub deleted: bool,
    pub owned: bool,
}

/// `CONVERSIONS`.
pub const CONVERSIONS: InstallFamily = InstallFamily {
    keys: CONVERSION_KEYS,
    symbols: TO_PRIMITIVE,
    methods: CONVERSION_INSTALL_METHODS,
    reflected: &["set"],
    stored: true,
    deleted: false,
    owned: false,
};

/// `NAMES`.
pub const NAMES: InstallFamily = InstallFamily {
    keys: &["name"],
    symbols: &[],
    methods: ACCESSOR_INSTALL_METHODS,
    reflected: &["deleteProperty"],
    stored: false,
    deleted: true,
    owned: true,
};

const CALL_OR_APPLY: &[&str] = &["call", "apply"];
const PROTOTYPE: &[&str] = &["prototype"];
const CREATE: &[&str] = &["create"];
const REFLECT: &[&str] = &["Reflect"];
const BIND: &[&str] = &["bind"];
const GET_OWN_PROPERTY_DESCRIPTOR: &[&str] = &["getOwnPropertyDescriptor"];

/// `NON_FUNCTION_BUILDERS`: built-ins whose result is never a function.
pub const NON_FUNCTION_BUILDERS: &[&str] = &[
    "Array",
    "Map",
    "Set",
    "WeakMap",
    "WeakSet",
    "Date",
    "RegExp",
    "Error",
    "TypeError",
    "RangeError",
    "SyntaxError",
    "ReferenceError",
    "EvalError",
    "URIError",
    "ArrayBuffer",
    "DataView",
    "Uint8Array",
    "Int8Array",
    "Uint16Array",
    "Int16Array",
    "Uint32Array",
    "Int32Array",
    "Float32Array",
    "Float64Array",
    "Uint8ClampedArray",
    "BigInt64Array",
    "BigUint64Array",
    "Promise",
    "String",
    "Number",
    "Boolean",
];

/// `_NAME_DEPTH`.
pub const NAME_DEPTH: usize = 8;

fn among(names: &[&str], name: Option<&str>) -> bool {
    name.is_some_and(|n| names.contains(&n))
}

/// A name a key reader follows: a binding, or `_ArgumentAt(function, position)`, an element of the
/// `arguments` of a function (any one where the position is `None`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyName {
    Binding(BindingId),
    ArgumentAt(NodeId, Option<usize>),
}

/// What `_key_atoms` yields: a name to follow, an answer of its own (`True`/`False`), or `None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Atom {
    Name(KeyName),
    Known(bool),
    Unknown,
}

impl Atom {
    fn of_binding(binding: Option<BindingId>) -> Atom {
        match binding {
            Some(b) => Atom::Name(KeyName::Binding(b)),
            None => Atom::Unknown,
        }
    }
}

fn is_value_free_of_functions(kind: &Js) -> bool {
    matches!(
        kind,
        Js::ObjectExpression { .. }
            | Js::ArrayExpression { .. }
            | Js::StringLiteral { .. }
            | Js::NumericLiteral { .. }
            | Js::BooleanLiteral { .. }
            | Js::NullLiteral { .. }
            | Js::RegExpLiteral { .. }
            | Js::TemplateLiteral { .. }
            | Js::UnaryExpression { .. }
            | Js::BinaryExpression { .. }
            | Js::UpdateExpression { .. }
    )
}

/// `ConversionSettlement`: the record one deobfuscation run keeps of the conversions it could not
/// fold yet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConversionSettlement {
    pub version: Option<u64>,
    pub waiting: Option<u64>,
}

impl ConversionSettlement {
    pub fn new() -> ConversionSettlement {
        ConversionSettlement::default()
    }

    /// `settled`.
    pub fn settled(&self, version: u64) -> bool {
        self.version == Some(version)
    }

    /// `defer`.
    pub fn defer(&mut self, version: u64) {
        self.waiting = Some(version);
    }

    /// `waits_on`.
    pub fn waits_on(&self, version: u64) -> bool {
        self.waiting == Some(version)
    }

    /// `settle`.
    pub fn settle(&mut self, version: u64) {
        self.version = Some(version);
        self.waiting = None;
    }

    /// `reopen`.
    pub fn reopen(&mut self) {
        self.version = None;
        self.waiting = None;
    }
}

/// `_is_direct_callee`.
pub fn is_direct_callee(tree: &JsTree, node: NodeId) -> bool {
    matches!(call_of(tree, node).map(|c| tree.kind(c)), Some(Js::CallExpression { .. }))
}

/// `_owns_a_prototype`.
pub fn owns_a_prototype(tree: &JsTree, value: Option<NodeId>) -> bool {
    let Some(value) = value else { return false };
    let kind = tree.kind(value);
    if kind.is_class() {
        return true;
    }
    let (generator, is_async) = match kind {
        Js::FunctionDeclaration { generator, is_async, .. } | Js::FunctionExpression { generator, is_async, .. } => (*generator, *is_async),
        _ => return false,
    };
    let is_a_method = match tree.parent(value).map(|h| tree.kind(h)) {
        Some(Js::MethodDefinition { .. }) => true,
        Some(Js::Property { method, kind, .. }) => *method || *kind != PropertyKind::Init,
        _ => false,
    };
    if is_a_method {
        return generator;
    }
    generator || !is_async
}

/// `_stores_under_its_key`.
pub fn stores_under_its_key(tree: &JsTree, member: NodeId) -> bool {
    if !is_member_write_target(tree, member) {
        return false;
    }
    let governor = enclosing_operator(tree, member);
    !matches!(governor.map(|g| tree.kind(g)), Some(Js::UnaryExpression { operator, .. }) if operator == "delete")
}

/// `_spread_out`: the arguments as far as their positions are known, and whether a spread hides
/// the ones after them.
pub fn spread_out(tree: &JsTree, arguments: &[NodeId]) -> (Vec<NodeId>, bool) {
    let mut spread = Vec::new();
    for &argument in arguments {
        let stripped = strip_parens(tree, Some(argument));
        let Some(Js::SpreadElement { argument: inner }) = stripped.map(|s| tree.kind(s)) else {
            spread.push(stripped.unwrap_or(argument));
            continue;
        };
        let array = strip_parens(tree, *inner);
        let Some(Js::ArrayExpression { elements, .. }) = array.map(|a| tree.kind(a)) else {
            return (spread, true);
        };
        for element in elements {
            let element = strip_parens(tree, *element);
            match element {
                None => return (spread, true),
                Some(e) if matches!(tree.kind(e), Js::SpreadElement { .. }) => return (spread, true),
                Some(e) => spread.push(e),
            }
        }
    }
    (spread, false)
}

/// `_destructured_key`.
pub fn destructured_key(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> Option<String> {
    let declaration = *model.arena[binding].declarations.first()?;
    let mut parent = tree.parent(declaration);
    if let Some(p) = parent {
        if matches!(tree.kind(p), Js::AssignmentPattern { .. }) {
            parent = tree.parent(p);
        }
    }
    let parent = parent?;
    if matches!(tree.kind(parent), Js::Property { .. })
        && matches!(tree.parent(parent).map(|g| tree.kind(g)), Some(Js::ObjectPattern { .. }))
    {
        return key_text(tree, parent);
    }
    None
}

/// `_entry_position`.
pub fn entry_position(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> Option<(NodeId, usize)> {
    let declaration = *model.arena[binding].declarations.first()?;
    let pattern = tree.parent(declaration)?;
    let Js::ArrayPattern { elements, .. } = tree.kind(pattern) else { return None };
    elements.iter().position(|e| *e == Some(declaration)).map(|index| (pattern, index))
}

fn remembered<K: Hash + Eq + Clone, T: Clone>(memo: &RefCell<HashMap<K, T>>, key: K, compute: impl FnOnce() -> T) -> T {
    if let Some(answer) = memo.borrow().get(&key) {
        return answer.clone();
    }
    let answer = compute();
    memo.borrow_mut().insert(key, answer.clone());
    answer
}

/// Enter `frames` frames of the reference, run `body`, leave them; `fallback` where the budget
/// is spent (the result is discarded after a failure).
fn framed<R>(tree: &mut JsTree, frames: usize, fallback: R, body: impl FnOnce(&mut JsTree) -> R) -> R {
    if !tree.enter(frames) {
        return fallback;
    }
    let answer = body(tree);
    tree.leave(frames);
    answer
}

/// The function literals a value may evaluate to (`frozenset[Node]`), or `None` for any function.
pub type Held = Option<HashSet<NodeId>>;

/// `ConversionInstalls`: the conversion installs of one script.
pub struct ConversionInstalls {
    family: InstallFamily,
    keys: RefCell<HashMap<KeyName, Option<bool>>>,
    sources: RefCell<HashMap<(BindingId, usize), Option<bool>>>,
    may_hold: RefCell<HashMap<(BindingId, usize), bool>>,
    held: RefCell<HashMap<(BindingId, usize), Held>>,
    fresh_receivers: RefCell<HashMap<NodeId, bool>>,
    prototypes_free_of_functions: RefCell<HashMap<(BindingId, usize), bool>>,
    installer_aliases: IndexMap<BindingId, String>,
    installers_escape: bool,
    /// `reach`: the function literals an install may reach, `None` for any function.
    pub reach: Held,
}

impl ConversionInstalls {
    /// `ConversionInstalls(effects, family)`: scan the program.
    pub fn new(tree: &mut JsTree, effects: &EffectJudgments, family: InstallFamily) -> ConversionInstalls {
        let mut installs = ConversionInstalls {
            family,
            keys: RefCell::new(HashMap::new()),
            sources: RefCell::new(HashMap::new()),
            may_hold: RefCell::new(HashMap::new()),
            held: RefCell::new(HashMap::new()),
            fresh_receivers: RefCell::new(HashMap::new()),
            prototypes_free_of_functions: RefCell::new(HashMap::new()),
            installer_aliases: IndexMap::new(),
            installers_escape: false,
            reach: None,
        };
        let (aliases, escape) = installs.collect_installer_aliases(tree, effects);
        installs.installer_aliases = aliases;
        installs.installers_escape = escape;
        installs.reach = installs.scan(tree, effects);
        installs
    }

    /// The family the scan asks about.
    pub fn family(&self) -> InstallFamily {
        self.family
    }

    /// `may_reach`.
    pub fn may_reach(&self, effects: &EffectJudgments, function: NodeId) -> bool {
        let model = effects.model();
        model.reading_the_whole_program(|| match &self.reach {
            None => true,
            Some(reach) => reach.contains(&function),
        })
    }

    /// `installers_of_call`: the installers `call` may run, by their method names.
    pub fn installers_of_call(&self, tree: &JsTree, effects: &EffectJudgments, call: NodeId) -> Vec<String> {
        let model = effects.model();
        let callee = strip_parens(tree, call_callee(tree, call));
        if let Some(callee) = callee {
            if matches!(tree.kind(callee), Js::Identifier { .. }) {
                let Some(binding) = model.resolve(tree, callee) else { return Vec::new() };
                let installer = model.reading_the_whole_program(|| self.installer_aliases.get(&binding).cloned());
                return installer.into_iter().collect();
            }
        }
        drop(model);
        let mut installers: Vec<String> = Vec::new();
        for (member, receiver) in installers_read(tree, call) {
            let Some(installer) = self.installer_key(tree, effects, member) else { continue };
            if installers.contains(&installer) {
                continue;
            }
            if receiver || !RECEIVER_INSTALL_METHODS.contains(&installer.as_str()) {
                installers.push(installer);
            }
        }
        installers
    }

    /// `install_spelled`: what the installer call spells for the value at argument `target`, or
    /// its receiver for -1.
    pub fn install_spelled(&self, tree: &mut JsTree, effects: &EffectJudgments, call: NodeId, installer: &str, target: i64) -> Option<bool> {
        let call_args = call_arguments(tree, call).to_vec();
        let (arguments, hidden) = spread_out(tree, &call_args);
        let argument = |index: usize| arguments.get(index).copied();
        let unknown_past = |index: usize| hidden && index >= arguments.len();
        if installer == "setPrototypeOf" {
            return Some(target == 0);
        }
        if installer == "defineProperty" || installer == "Reflect.deleteProperty" {
            if target != 0 {
                return Some(false);
            }
            return if unknown_past(1) { None } else { self.spells_key(tree, effects, argument(1)) };
        }
        if installer == "Reflect.set" {
            if target != 0 && target != 3 {
                return Some(false);
            }
            return if unknown_past(1) { None } else { self.spells_key(tree, effects, argument(1)) };
        }
        if installer == "assign" || installer == "defineProperties" {
            if target != 0 {
                return Some(false);
            }
            let sources: Vec<NodeId> = arguments.iter().skip(1).copied().collect();
            let model = effects.model();
            let answers: Vec<Option<bool>> =
                model.reading_the_whole_program(|| sources.iter().map(|s| self.spells_source(tree, effects, Some(*s), 0)).collect());
            if answers.iter().any(|a| *a == Some(true)) {
                return Some(true);
            }
            if hidden || answers.iter().any(|a| a.is_none()) {
                return None;
            }
            return Some(false);
        }
        if RECEIVER_INSTALL_METHODS.contains(&installer) {
            if target != -1 {
                return Some(false);
            }
            return if unknown_past(0) { None } else { self.spells_key(tree, effects, argument(0)) };
        }
        Some(false)
    }

    /// `spells_member_key`.
    pub fn spells_member_key(&self, tree: &mut JsTree, effects: &EffectJudgments, key: Option<NodeId>, computed: bool) -> Option<bool> {
        if computed {
            return self.spells_key(tree, effects, key);
        }
        let name = match key.map(|k| tree.kind(k)) {
            Some(Js::Identifier { name, .. }) => Some(name.clone()),
            _ => expression_key(tree, key),
        };
        Some(among(self.family.keys, name.as_deref()))
    }

    /// `spells_key`: whether the key expression spells a key of the family; `None` where it is
    /// known only at runtime.
    pub fn spells_key(&self, tree: &mut JsTree, effects: &EffectJudgments, node: Option<NodeId>) -> Option<bool> {
        let mut answer = Some(false);
        let mut found = false;
        self.key_atoms(tree, effects, node, &mut |tree, atom| {
            let atom = match atom {
                Atom::Name(name) => {
                    let model = effects.model();
                    match model.reading_the_whole_program(|| self.key_of_name(tree, effects, name)) {
                        Some(b) => Atom::Known(b),
                        None => Atom::Unknown,
                    }
                }
                other => other,
            };
            match atom {
                Atom::Known(true) => {
                    found = true;
                    true
                }
                Atom::Unknown => {
                    answer = None;
                    false
                }
                _ => false,
            }
        });
        if found {
            return Some(true);
        }
        answer
    }

    /// `_key_atoms`: hands each atom to `sink`, which answers whether to stop; answers whether a
    /// sink stopped (the generator of the reference is consumed lazily).
    fn key_atoms(
        &self,
        tree: &mut JsTree,
        effects: &EffectJudgments,
        node: Option<NodeId>,
        sink: &mut dyn FnMut(&mut JsTree, Atom) -> bool,
    ) -> bool {
        framed(tree, 1, true, |tree| {
            let Some(node) = strip_parens(tree, node) else { return sink(tree, Atom::Unknown) };
            if let Some(text) = expression_key(tree, Some(node)) {
                return sink(tree, Atom::Known(self.family.keys.contains(&text.as_str())));
            }
            match tree.kind(node).clone() {
                Js::MemberExpression { object, .. } => {
                    let atom = if !self.family.symbols.is_empty() && key_is(tree, node, self.family.symbols, &settled_tree()) {
                        Atom::Known(true)
                    } else if key_text(tree, node).is_some() && effects.trusted_intrinsic(tree, object).as_deref() == Some("Symbol") {
                        Atom::Known(false)
                    } else {
                        match self.argument_read(tree, effects, node) {
                            Some(name) => Atom::Name(name),
                            None => Atom::Unknown,
                        }
                    };
                    sink(tree, atom)
                }
                Js::SequenceExpression { expressions } => self.key_atoms(tree, effects, expressions.last().copied(), sink),
                Js::ConditionalExpression { consequent, alternate, .. } => {
                    self.key_atoms(tree, effects, consequent, sink) || self.key_atoms(tree, effects, alternate, sink)
                }
                Js::Identifier { .. } => {
                    let atom = Atom::of_binding(effects.model().resolve(tree, node));
                    sink(tree, atom)
                }
                _ => sink(tree, Atom::Unknown),
            }
        })
    }

    /// `_argument_read`.
    fn argument_read(&self, tree: &JsTree, effects: &EffectJudgments, member: NodeId) -> Option<KeyName> {
        let model = effects.model();
        let Js::MemberExpression { object, .. } = tree.kind(member) else { return None };
        let receiver = strip_parens(tree, *object)?;
        if !matches!(tree.kind(receiver), Js::Identifier { .. }) {
            return None;
        }
        let binding = model.resolve(tree, receiver)?;
        if model.arena[binding].kind != BindingKind::Arguments {
            return None;
        }
        let function = model.arena[model.arena[binding].scope].node;
        let params = match tree.kind(function) {
            Js::FunctionDeclaration { params, .. } | Js::FunctionExpression { params, .. } => params.clone(),
            _ => return None,
        };
        let Some(positions) = element_positions(tree, member) else { return Some(KeyName::ArgumentAt(function, None)) };
        if positions.is_empty() {
            return None;
        }
        let position = positions.start as usize;
        if position < params.len() {
            let parameter = params[position];
            if matches!(tree.kind(parameter), Js::Identifier { .. }) {
                return model.binding_of(tree, parameter).map(KeyName::Binding);
            }
        }
        Some(KeyName::ArgumentAt(function, Some(position)))
    }

    /// `_key_of_name`.
    fn key_of_name(&self, tree: &mut JsTree, effects: &EffectJudgments, name: KeyName) -> Option<bool> {
        framed(tree, 3, None, |tree| remembered(&self.keys, name, || self.read_key_of_name(tree, effects, name)))
    }

    fn read_key_of_name(&self, tree: &mut JsTree, effects: &EffectJudgments, name: KeyName) -> Option<bool> {
        let mut answer = Some(false);
        let mut seen: HashSet<KeyName> = HashSet::from([name]);
        let mut level = vec![name];
        for _ in 0..NAME_DEPTH {
            let mut following: Vec<KeyName> = Vec::new();
            for &source in &level {
                let handle = |atom: Atom, answer: &mut Option<bool>, seen: &mut HashSet<KeyName>, following: &mut Vec<KeyName>| -> bool {
                    match atom {
                        Atom::Name(n) => {
                            if seen.insert(n) {
                                following.push(n);
                            }
                            false
                        }
                        Atom::Known(true) => true,
                        Atom::Unknown => {
                            *answer = None;
                            false
                        }
                        Atom::Known(false) => false,
                    }
                };
                let remembered_answer = if source != name { self.keys.borrow().get(&source).copied() } else { None };
                if let Some(kept) = remembered_answer {
                    let atom = match kept {
                        Some(b) => Atom::Known(b),
                        None => Atom::Unknown,
                    };
                    if handle(atom, &mut answer, &mut seen, &mut following) {
                        return Some(true);
                    }
                    continue;
                }
                if let KeyName::Binding(binding) = source {
                    let model = effects.model();
                    if among(self.family.symbols, destructured_key(tree, &model, binding).as_deref()) {
                        return Some(true);
                    }
                }
                let (values, complete) = {
                    let model = effects.model();
                    match source {
                        KeyName::Binding(binding) => model.values_through_calls(tree, Some(binding)),
                        KeyName::ArgumentAt(function, position) => model.arguments_through_calls(tree, function, position),
                    }
                };
                if !complete || values.is_empty() {
                    answer = None;
                }
                let mut stop = false;
                for value in values {
                    if self.key_atoms(tree, effects, Some(value), &mut |_, atom| {
                        stop = handle(atom, &mut answer, &mut seen, &mut following);
                        stop
                    }) {
                        break;
                    }
                }
                if stop {
                    return Some(true);
                }
            }
            if following.is_empty() {
                return answer;
            }
            level = following;
        }
        Some(true)
    }

    /// `_spells_source`.
    fn spells_source(&self, tree: &mut JsTree, effects: &EffectJudgments, node: Option<NodeId>, depth: usize) -> Option<bool> {
        framed(tree, 1, None, |tree| {
            let node = strip_parens(tree, node);
            if let Some(Js::ObjectExpression { properties, .. }) = node.map(|n| tree.kind(n)) {
                let properties = properties.clone();
                let mut unknown = false;
                for prop in properties {
                    match tree.kind(prop).clone() {
                        Js::SpreadElement { argument } => {
                            let spread = self.spells_source(tree, effects, argument, depth + 1);
                            if spread == Some(true) {
                                return Some(true);
                            }
                            if spread.is_none() {
                                unknown = true;
                            }
                        }
                        Js::Property { key, computed, .. } => {
                            let spelled = self.spells_member_key(tree, effects, key, computed);
                            if spelled == Some(true) {
                                return Some(true);
                            }
                            if spelled.is_none() {
                                unknown = true;
                            }
                        }
                        _ => unknown = true,
                    }
                }
                return if unknown { None } else { Some(false) };
            }
            let node = node?;
            if !matches!(tree.kind(node), Js::Identifier { .. }) || depth >= NAME_DEPTH {
                return None;
            }
            let binding = effects.model().resolve(tree, node)?;
            framed(tree, 2, None, |tree| {
                remembered(&self.sources, (binding, depth), || {
                    let (values, complete) = effects.model().values_through_calls(tree, Some(binding));
                    let mut answers = Vec::new();
                    for value in &values {
                        answers.push(self.spells_source(tree, effects, Some(*value), depth + 1));
                    }
                    if answers.iter().any(|a| *a == Some(true)) {
                        return Some(true);
                    }
                    let reads = effects.model().arena[binding].reads.clone();
                    for read in reads {
                        let Some(member) = enclosing_member_access(tree, read) else { continue };
                        if !stores_under_its_key(tree, member) {
                            continue;
                        }
                        let (property, computed) = member_parts(tree, member);
                        if self.spells_member_key(tree, effects, property, computed) == Some(true) {
                            return Some(true);
                        }
                    }
                    if complete
                        && !values.is_empty()
                        && effects.binding_is_immutable_container(tree, binding, None, None, false)
                        && answers.iter().all(|a| *a == Some(false))
                    {
                        return Some(false);
                    }
                    None
                })
            })
        })
    }

    /// `_may_hold_function`: whether `node` may evaluate to a function.
    pub fn may_hold_function(&self, tree: &mut JsTree, effects: &EffectJudgments, node: Option<NodeId>, depth: usize) -> bool {
        framed(tree, 1, true, |tree| {
            let Some(node) = strip_parens(tree, node) else { return false };
            let kind = tree.kind(node).clone();
            if is_value_free_of_functions(&kind) {
                return false;
            }
            match &kind {
                Js::SequenceExpression { expressions } => {
                    return !expressions.is_empty() && self.may_hold_function(tree, effects, expressions.last().copied(), depth);
                }
                Js::LogicalExpression { left, right, .. } => {
                    return self.may_hold_function(tree, effects, *left, depth) || self.may_hold_function(tree, effects, *right, depth);
                }
                Js::ConditionalExpression { consequent, alternate, .. } => {
                    return self.may_hold_function(tree, effects, *consequent, depth)
                        || self.may_hold_function(tree, effects, *alternate, depth);
                }
                Js::AssignmentExpression { operator, right, .. } if operator == "=" => {
                    return self.may_hold_function(tree, effects, *right, depth);
                }
                Js::ThisExpression {} => return !self.this_is_fresh(tree, effects, node),
                Js::NewExpression { callee, .. } | Js::CallExpression { callee, .. } => {
                    let is_call = matches!(kind, Js::CallExpression { .. });
                    let stripped = strip_parens(tree, *callee);
                    if is_call {
                        if let Some(c) = stripped {
                            if let Js::MemberExpression { object, .. } = tree.kind(c) {
                                let object = *object;
                                if key_is(tree, c, CALL_OR_APPLY, &settled_tree())
                                    && among(NON_FUNCTION_BUILDERS, effects.trusted_intrinsic(tree, object).as_deref())
                                {
                                    return false;
                                }
                                if key_is(tree, c, CREATE, &settled_tree())
                                    && effects.trusted_intrinsic(tree, object).as_deref() == Some("Object")
                                {
                                    return false;
                                }
                            }
                        }
                    }
                    return !among(NON_FUNCTION_BUILDERS, effects.trusted_intrinsic(tree, *callee).as_deref());
                }
                Js::MemberExpression { .. } if key_is(tree, node, PROTOTYPE, &settled_tree()) => {
                    return !self.prototype_holds_no_function(tree, effects, node, depth);
                }
                Js::Identifier { .. } => {}
                _ => return true,
            }
            if effects.intrinsic_of(tree, Some(node)) == Some(Intrinsic::GlobalObject) {
                return false;
            }
            if depth >= NAME_DEPTH {
                return true;
            }
            let Some(binding) = effects.model().resolve(tree, node) else { return true };
            framed(tree, 2, true, |tree| {
                remembered(&self.may_hold, (binding, depth), || {
                    let (values, complete) = effects.model().values_through_calls(tree, Some(binding));
                    if !complete || values.is_empty() {
                        return true;
                    }
                    values.iter().any(|v| self.may_hold_function(tree, effects, Some(*v), depth + 1))
                })
            })
        })
    }

    /// `_held_functions`: the function literals `node` may evaluate to, `None` for any.
    pub fn held_functions(&self, tree: &mut JsTree, effects: &EffectJudgments, node: Option<NodeId>, depth: usize) -> Held {
        framed(tree, 1, None, |tree| {
            let Some(node) = strip_parens(tree, node) else { return Some(HashSet::new()) };
            let kind = tree.kind(node).clone();
            if kind.is_function() {
                return Some(HashSet::from([node]));
            }
            if kind.is_class() {
                return Some(HashSet::new());
            }
            let parts: Vec<Option<NodeId>> = match &kind {
                Js::SequenceExpression { expressions } => expressions.last().map(|e| Some(*e)).into_iter().collect(),
                Js::LogicalExpression { left, right, .. } => vec![*left, *right],
                Js::ConditionalExpression { consequent, alternate, .. } => vec![*consequent, *alternate],
                Js::AssignmentExpression { operator, right, .. } if operator == "=" => vec![*right],
                Js::Identifier { .. } => return self.functions_held_by_name(tree, effects, node, depth),
                _ => {
                    return if self.may_hold_function(tree, effects, Some(node), depth) { None } else { Some(HashSet::new()) };
                }
            };
            self.union_of_held(tree, effects, &parts, depth)
        })
    }

    fn functions_held_by_name(&self, tree: &mut JsTree, effects: &EffectJudgments, node: NodeId, depth: usize) -> Held {
        framed(tree, 1, None, |tree| {
            if effects.intrinsic_of(tree, Some(node)) == Some(Intrinsic::GlobalObject) {
                return Some(HashSet::new());
            }
            if depth >= NAME_DEPTH {
                return None;
            }
            let binding = effects.model().resolve(tree, node)?;
            framed(tree, 2, None, |tree| {
                remembered(&self.held, (binding, depth), || {
                    let (values, complete) = effects.model().values_through_calls(tree, Some(binding));
                    if !complete || values.is_empty() {
                        return None;
                    }
                    let parts: Vec<Option<NodeId>> = values.into_iter().map(Some).collect();
                    self.union_of_held(tree, effects, &parts, depth + 1)
                })
            })
        })
    }

    fn union_of_held(&self, tree: &mut JsTree, effects: &EffectJudgments, parts: &[Option<NodeId>], depth: usize) -> Held {
        framed(tree, 1, None, |tree| {
            let mut held = HashSet::new();
            for part in parts {
                let more = self.held_functions(tree, effects, *part, depth)?;
                held.extend(more);
            }
            Some(held)
        })
    }

    /// `_this_is_fresh`.
    fn this_is_fresh(&self, tree: &mut JsTree, effects: &EffectJudgments, node: NodeId) -> bool {
        let Some(owner) = receiver_owner(tree, node) else { return false };
        if !matches!(tree.kind(owner), Js::FunctionDeclaration { .. } | Js::FunctionExpression { .. }) {
            return false;
        }
        framed(tree, 2, false, |tree| remembered(&self.fresh_receivers, owner, || self.receiver_is_fresh(tree, effects, owner)))
    }

    /// `_receiver_is_fresh`.
    fn receiver_is_fresh(&self, tree: &mut JsTree, effects: &EffectJudgments, owner: NodeId) -> bool {
        let (generator, is_async, id) = match tree.kind(owner) {
            Js::FunctionDeclaration { generator, is_async, id, .. } | Js::FunctionExpression { generator, is_async, id, .. } => {
                (*generator, *is_async, *id)
            }
            _ => return false,
        };
        if generator || is_async {
            return false;
        }
        if effects.model().reached_without_its_name(tree, owner) {
            return false;
        }
        if matches!(tree.parent(owner).map(|p| tree.kind(p)), Some(Js::MethodDefinition { .. })) {
            let Some(cls) = constructed_class(tree, owner) else { return false };
            let super_class = match tree.kind(cls) {
                Js::ClassDeclaration { super_class, .. } | Js::ClassExpression { super_class, .. } => *super_class,
                _ => None,
            };
            return super_class.is_none() || among(NON_FUNCTION_BUILDERS, effects.trusted_intrinsic(tree, super_class).as_deref());
        }
        if matches!(tree.kind(owner), Js::FunctionDeclaration { .. }) {
            let names = effects.model().function_names(tree, owner);
            let Some(names) = names else { return false };
            let bindings = names.bindings(&effects.model().arena);
            for name in bindings {
                let reads = names.reads_of(&effects.model().arena, name);
                if !self.only_constructed(tree, effects, Some(name), Some(&reads)) {
                    return false;
                }
            }
            return true;
        }
        if let Some(id) = id {
            if matches!(tree.kind(id), Js::Identifier { .. }) {
                let own = effects.model().binding_of(tree, id);
                if own.is_some() && !self.only_constructed(tree, effects, own, None) {
                    return false;
                }
            }
        }
        let holding = effects.model().name_holding(tree, owner);
        self.only_constructed(tree, effects, holding, None)
    }

    /// `_only_constructed`.
    fn only_constructed(&self, tree: &JsTree, effects: &EffectJudgments, binding: Option<BindingId>, reads: Option<&[NodeId]>) -> bool {
        let model = effects.model();
        let Some(binding) = binding else { return false };
        if model.reached_without_a_read(tree, binding) {
            return false;
        }
        if model.constructors_may_escape(tree) {
            return false;
        }
        let all_reads: Vec<NodeId> = match reads {
            Some(r) => r.to_vec(),
            None => model.arena[binding].reads.clone(),
        };
        for read in all_reads {
            let parent = enclosing_operator(tree, read);
            match parent.map(|p| (p, tree.kind(p))) {
                Some((_, Js::NewExpression { callee, .. })) if strip_parens(tree, *callee) == Some(read) => continue,
                Some((p, Js::MemberExpression { object, .. }))
                    if strip_parens(tree, *object) == Some(read) && key_is(tree, p, PROTOTYPE, &settled_tree()) =>
                {
                    continue
                }
                Some((_, Js::BinaryExpression { operator, right, .. }))
                    if operator == "instanceof" && strip_parens(tree, *right) == Some(read) =>
                {
                    continue
                }
                _ => {}
            }
            if read_is_only_tested(tree, read, true) {
                continue;
            }
            return false;
        }
        true
    }

    /// `_prototype_holds_no_function`.
    fn prototype_holds_no_function(&self, tree: &mut JsTree, effects: &EffectJudgments, member: NodeId, depth: usize) -> bool {
        framed(tree, 1, false, |tree| {
            let object = match tree.kind(member) {
                Js::MemberExpression { object, .. } => *object,
                _ => None,
            };
            let owner = strip_parens(tree, object);
            if let Some(trusted) = effects.trusted_intrinsic(tree, owner) {
                return trusted != "Function";
            }
            let Some(owner) = owner else { return false };
            if !matches!(tree.kind(owner), Js::Identifier { .. }) || depth >= NAME_DEPTH {
                return false;
            }
            let Some(binding) = effects.model().resolve(tree, owner) else { return false };
            framed(tree, 2, false, |tree| {
                remembered(&self.prototypes_free_of_functions, (binding, depth), || {
                    self.prototypes_of_hold_no_function(tree, effects, binding, depth)
                })
            })
        })
    }

    /// `_prototypes_of_hold_no_function`.
    fn prototypes_of_hold_no_function(&self, tree: &mut JsTree, effects: &EffectJudgments, binding: BindingId, depth: usize) -> bool {
        framed(tree, 1, false, |tree| {
            let (values, complete) = effects.model().values_through_calls(tree, Some(binding));
            if !complete || values.is_empty() {
                return false;
            }
            let literals: Vec<Option<NodeId>> = values.iter().map(|v| strip_parens(tree, Some(*v))).collect();
            if !literals.iter().all(|v| owns_a_prototype(tree, *v)) {
                return false;
            }
            let functions: Vec<NodeId> = literals
                .iter()
                .flatten()
                .copied()
                .filter(|v| matches!(tree.kind(*v), Js::FunctionDeclaration { .. } | Js::FunctionExpression { .. }))
                .collect();
            if functions.is_empty() {
                return true;
            }
            {
                let model = effects.model();
                if model.reached_without_a_read(tree, binding) || model.constructors_may_escape(tree) {
                    return false;
                }
            }
            let mut names: IndexSet<BindingId> = IndexSet::from([binding]);
            for function in functions {
                if effects.model().reached_without_its_name(tree, function) {
                    return false;
                }
                let Some(holding) = self.names_holding(tree, effects, function) else { return false };
                names.extend(holding);
            }
            for name in names {
                let reads = effects.model().arena[name].reads.clone();
                for read in reads {
                    if !self.read_keeps_the_prototype(tree, effects, read, depth) {
                        return false;
                    }
                }
            }
            true
        })
    }

    /// `_names_holding`.
    fn names_holding(&self, tree: &JsTree, effects: &EffectJudgments, function: NodeId) -> Option<Vec<BindingId>> {
        let model = effects.model();
        match tree.kind(function) {
            Js::FunctionDeclaration { .. } => model.function_names(tree, function).map(|names| names.bindings(&model.arena)),
            Js::FunctionExpression { id, .. } => {
                let Some(id) = *id else { return Some(Vec::new()) };
                model.binding_of(tree, id).map(|own| vec![own])
            }
            _ => Some(Vec::new()),
        }
    }

    /// `_read_keeps_the_prototype`.
    fn read_keeps_the_prototype(&self, tree: &mut JsTree, effects: &EffectJudgments, read: NodeId, depth: usize) -> bool {
        framed(tree, 1, false, |tree| {
            let parent = enclosing_operator(tree, read);
            match parent.map(|p| tree.kind(p)) {
                Some(Js::NewExpression { callee, .. }) | Some(Js::CallExpression { callee, .. }) if strip_parens(tree, *callee) == Some(read) => {
                    return true;
                }
                Some(Js::BinaryExpression { operator, right, .. }) if operator == "instanceof" && strip_parens(tree, *right) == Some(read) => {
                    return true;
                }
                _ => {}
            }
            if read_is_only_tested(tree, read, false) {
                return true;
            }
            let Some(parent) = parent else { return false };
            let Js::MemberExpression { object, .. } = tree.kind(parent) else { return false };
            if strip_parens(tree, *object) != Some(read) {
                return false;
            }
            if !key_is(tree, parent, PROTOTYPE, &settled_tree()) {
                return false;
            }
            let governor = enclosing_operator(tree, parent);
            match governor.map(|g| tree.kind(g)) {
                Some(Js::CallExpression { callee, .. }) if strip_parens(tree, *callee) == Some(parent) => return false,
                Some(Js::TaggedTemplateExpression { tag, .. }) if strip_parens(tree, *tag) == Some(parent) => return false,
                _ => {}
            }
            if !is_member_write_target(tree, parent) {
                return true;
            }
            let Some(Js::AssignmentExpression { left, operator, right }) = governor.map(|g| tree.kind(g).clone()) else { return false };
            operator == "=" && strip_parens(tree, left) == Some(parent) && !self.may_hold_function(tree, effects, right, depth + 1)
        })
    }

    fn is_global_reflect(&self, tree: &JsTree, effects: &EffectJudgments, node: Option<NodeId>) -> bool {
        let Some(node) = strip_parens(tree, node) else { return false };
        let model = effects.model();
        matches!(tree.kind(node), Js::Identifier { name, .. } if name == "Reflect")
            && model.is_reference(tree, node)
            && model.resolve(tree, node).is_none()
    }

    /// `_installer_key`.
    fn installer_key(&self, tree: &JsTree, effects: &EffectJudgments, member: NodeId) -> Option<String> {
        let family = &self.family;
        if key_is(tree, member, family.methods, &settled_tree()) {
            return key_text(tree, member);
        }
        let object = member_parts_object(tree, member);
        if !family.reflected.is_empty() && self.is_global_reflect(tree, effects, object) && key_is(tree, member, family.reflected, &settled_tree()) {
            return Some(format!("Reflect.{}", key_text(tree, member).unwrap_or_else(|| "None".into())));
        }
        None
    }

    /// `_calls_or_tests_only`.
    fn calls_or_tests_only(&self, tree: &JsTree, effects: &EffectJudgments, binding: BindingId) -> bool {
        let model = effects.model();
        if model.reached_without_a_read(tree, binding) {
            return false;
        }
        model.arena[binding].reads.iter().all(|read| is_direct_callee(tree, *read) || read_is_only_tested(tree, *read, true))
    }

    /// `_installer_alias`.
    fn installer_alias(&self, tree: &JsTree, effects: &EffectJudgments, member: NodeId) -> Option<BindingId> {
        let alias = {
            let model = effects.model();
            let alias = model.name_holding(tree, member)?;
            if strip_parens(tree, model.singular_value(tree, Some(alias))) != Some(member) {
                return None;
            }
            alias
        };
        if self.calls_or_tests_only(tree, effects, alias) {
            Some(alias)
        } else {
            None
        }
    }

    /// `_pattern_alias`.
    fn pattern_alias(&self, tree: &JsTree, effects: &EffectJudgments, prop: NodeId) -> Option<BindingId> {
        let value = match tree.kind(prop) {
            Js::Property { value, .. } => *value,
            _ => None,
        };
        let mut target = strip_parens(tree, value);
        if let Some(Js::AssignmentPattern { left, .. }) = target.map(|t| tree.kind(t)) {
            target = strip_parens(tree, *left);
        }
        let target = target?;
        if !matches!(tree.kind(target), Js::Identifier { .. }) {
            return None;
        }
        let alias = {
            let model = effects.model();
            model.declarator_store_binding(tree, target).or_else(|| model.resolve(tree, target))?
        };
        if self.calls_or_tests_only(tree, effects, alias) {
            Some(alias)
        } else {
            None
        }
    }

    /// `_collect_installer_aliases`.
    fn collect_installer_aliases(&self, tree: &JsTree, effects: &EffectJudgments) -> (IndexMap<BindingId, String>, bool) {
        let mut aliases = IndexMap::new();
        let mut escape = false;
        let root = effects.model().root;
        for node in tree.walk(root) {
            let (key, alias) = match tree.kind(node) {
                Js::MemberExpression { .. } => {
                    let Some(key) = self.installer_key(tree, effects, node) else { continue };
                    if is_member_write_target(tree, node) || is_direct_callee(tree, node) || read_is_only_tested(tree, node, true) {
                        continue;
                    }
                    (key, self.installer_alias(tree, effects, node))
                }
                Js::Property { .. } if matches!(tree.parent(node).map(|p| tree.kind(p)), Some(Js::ObjectPattern { .. })) => {
                    if key_is(tree, node, REFLECT, &settled_tree()) {
                        escape = true;
                        continue;
                    }
                    let Some(key) = key_text(tree, node) else { continue };
                    if !key_is(tree, node, self.family.methods, &settled_tree()) {
                        continue;
                    }
                    (key, self.pattern_alias(tree, effects, node))
                }
                _ => continue,
            };
            match alias {
                None => escape = true,
                Some(alias) => {
                    aliases.insert(alias, key);
                }
            }
        }
        (aliases, escape)
    }

    /// `_is_copy_write`.
    fn is_copy_write(&self, tree: &mut JsTree, effects: &EffectJudgments, member: NodeId) -> bool {
        let Some(store) = enclosing_operator(tree, member) else { return false };
        let Js::AssignmentExpression { left, right, .. } = tree.kind(store).clone() else { return false };
        if strip_parens(tree, left) != Some(member) {
            return false;
        }
        let (property, computed) = member_parts(tree, member);
        let key = strip_parens(tree, property);
        let Some(key) = key else { return false };
        if !computed || !matches!(tree.kind(key), Js::Identifier { .. }) {
            return false;
        }
        let Some(binding) = effects.model().resolve(tree, key) else { return false };
        self.copies_under(tree, effects, right, binding, 0)
    }

    /// `_copies_under`.
    fn copies_under(&self, tree: &mut JsTree, effects: &EffectJudgments, value: Option<NodeId>, key: BindingId, depth: usize) -> bool {
        framed(tree, 1, false, |tree| {
            let Some(value) = strip_parens(tree, value) else { return false };
            match tree.kind(value).clone() {
                Js::MemberExpression { property, computed, .. } => {
                    let other = strip_parens(tree, property);
                    return computed
                        && other.is_some_and(|o| matches!(tree.kind(o), Js::Identifier { .. }))
                        && effects.model().resolve(tree, other.unwrap()) == Some(key);
                }
                Js::CallExpression { callee, arguments, .. } => {
                    let Some(callee) = strip_parens(tree, callee) else { return false };
                    let Js::MemberExpression { object, .. } = tree.kind(callee) else { return false };
                    let object = *object;
                    if key_is(tree, callee, BIND, &settled_tree()) {
                        return self.copies_under(tree, effects, object, key, depth);
                    }
                    if arguments.len() > 1 && key_is(tree, callee, GET_OWN_PROPERTY_DESCRIPTOR, &settled_tree()) {
                        let other = strip_parens(tree, Some(arguments[1]));
                        return other.is_some_and(|o| matches!(tree.kind(o), Js::Identifier { .. }))
                            && effects.model().resolve(tree, other.unwrap()) == Some(key);
                    }
                    return false;
                }
                Js::Identifier { .. } => {}
                _ => return false,
            }
            if depth >= NAME_DEPTH {
                return false;
            }
            let Some(binding) = effects.model().resolve(tree, value) else { return false };
            let values = {
                let model = effects.model();
                let entry = entry_position(tree, &model, binding);
                if let Some((pattern, 1)) = entry {
                    if entry_position(tree, &model, key) == Some((pattern, 0)) {
                        return true;
                    }
                }
                model.values_through_calls(tree, Some(binding)).0
            };
            values.iter().any(|other| self.copies_under(tree, effects, Some(*other), key, depth + 1))
        })
    }

    /// `_gives_an_own_conversion`.
    fn gives_an_own_conversion(&self, tree: &mut JsTree, effects: &EffectJudgments, node: NodeId) -> bool {
        match tree.kind(node).clone() {
            Js::Property { key, computed, .. } => {
                matches!(tree.parent(node).map(|p| tree.kind(p)), Some(Js::ObjectExpression { .. }))
                    && self.spells_member_key(tree, effects, key, computed) == Some(true)
            }
            Js::MethodDefinition { key, computed, .. } | Js::PropertyDefinition { key, computed, .. } => {
                self.spells_member_key(tree, effects, key, computed) == Some(true)
            }
            Js::MemberExpression { property, computed, .. } => {
                stores_under_its_key(tree, node) && self.spells_member_key(tree, effects, property, computed) == Some(true)
            }
            Js::CallExpression { .. } => {
                for installer in self.installers_of_call(tree, effects, node) {
                    for target in [-1, 0, 3] {
                        if self.install_spelled(tree, effects, node, &installer, target) == Some(true) {
                            return true;
                        }
                    }
                }
                false
            }
            _ => false,
        }
    }

    /// `_gives_some_object_an_own_conversion`.
    fn gives_some_object_an_own_conversion(&self, tree: &mut JsTree, effects: &EffectJudgments) -> bool {
        if self.family.owned {
            return true;
        }
        let root = effects.model().root;
        for node in tree.walk(root) {
            if self.gives_an_own_conversion(tree, effects, node) {
                return true;
            }
        }
        false
    }

    fn reads_reflect_as_a_value(&self, tree: &JsTree, effects: &EffectJudgments, node: NodeId) -> bool {
        if !self.is_global_reflect(tree, effects, Some(node)) || reference_role(tree, node) != Role::Read {
            return false;
        }
        if read_is_only_tested(tree, node, true) {
            return false;
        }
        match enclosing_member_access(tree, node) {
            None => true,
            Some(parent) => key_text(tree, parent).is_none(),
        }
    }

    /// `_scan`.
    fn scan(&self, tree: &mut JsTree, effects: &EffectJudgments) -> Held {
        if self.installers_escape || effects.model().has_reflection_surface(tree) {
            return None;
        }
        let mut sites: Vec<Option<NodeId>> = Vec::new();
        let mut copies: Vec<Option<NodeId>> = Vec::new();
        let root = effects.model().root;
        for node in tree.walk(root) {
            match tree.kind(node).clone() {
                Js::Identifier { .. } => {
                    if self.reads_reflect_as_a_value(tree, effects, node) {
                        return None;
                    }
                }
                Js::MemberExpression { object, property, computed, .. } => {
                    if is_member_write_target(tree, node) {
                        let stores = stores_under_its_key(tree, node);
                        if !(if stores { self.family.stored } else { self.family.deleted }) {
                            continue;
                        }
                        let spelled = self.spells_member_key(tree, effects, property, computed);
                        if spelled == Some(true) || (spelled.is_none() && !stores) {
                            sites.push(object);
                        } else if spelled.is_none() && self.is_copy_write(tree, effects, node) {
                            copies.push(object);
                        }
                    } else if !read_is_only_tested(tree, node, true) && key_is(tree, node, REFLECT, &settled_tree()) {
                        return None;
                    }
                }
                Js::CallExpression { .. } => {
                    if self.collect_install_sites(tree, effects, node, &mut sites, &mut copies) {
                        return None;
                    }
                }
                _ => {}
            }
        }
        if !copies.is_empty() && self.gives_some_object_an_own_conversion(tree, effects) {
            sites.extend(copies);
        }
        self.union_of_held(tree, effects, &sites, 0)
    }

    /// `_collect_install_sites`.
    fn collect_install_sites(
        &self,
        tree: &mut JsTree,
        effects: &EffectJudgments,
        call: NodeId,
        sites: &mut Vec<Option<NodeId>>,
        copies: &mut Vec<Option<NodeId>>,
    ) -> bool {
        let mut anywhere = false;
        for installer in self.installers_of_call(tree, effects, call) {
            anywhere = self.collect_installs_of(tree, effects, call, &installer, sites, copies) || anywhere;
        }
        anywhere
    }

    /// `_collect_installs_of`.
    fn collect_installs_of(
        &self,
        tree: &mut JsTree,
        effects: &EffectJudgments,
        call: NodeId,
        installer: &str,
        sites: &mut Vec<Option<NodeId>>,
        copies: &mut Vec<Option<NodeId>>,
    ) -> bool {
        let unread = self.family.owned;
        if RECEIVER_INSTALL_METHODS.contains(&installer) {
            let callee = strip_parens(tree, call_callee(tree, call));
            let spelled = self.install_spelled(tree, effects, call, installer, -1);
            if let Some(callee) = callee {
                if let Js::MemberExpression { object, .. } = tree.kind(callee) {
                    if spelled == Some(true) || (unread && spelled.is_none()) {
                        sites.push(*object);
                    }
                }
            }
            return false;
        }
        let call_args = call_arguments(tree, call).to_vec();
        let (arguments, hidden) = spread_out(tree, &call_args);
        let targets: &[usize] = if installer == "Reflect.set" { &[0, 3] } else { &[0] };
        for &target in targets {
            if target >= arguments.len() {
                if hidden {
                    return true;
                }
                continue;
            }
            let spelled = self.install_spelled(tree, effects, call, installer, target as i64);
            if spelled == Some(true) || (unread && spelled.is_none()) {
                sites.push(Some(arguments[target]));
            } else if spelled.is_none() && target == 0 && self.copies_a_source(tree, effects, installer, &arguments, hidden) {
                copies.push(Some(arguments[target]));
            }
        }
        false
    }

    /// `_copies_a_source`.
    fn copies_a_source(&self, tree: &mut JsTree, effects: &EffectJudgments, installer: &str, arguments: &[NodeId], hidden: bool) -> bool {
        if installer == "assign" || installer == "defineProperties" {
            return true;
        }
        if hidden || arguments.len() < 3 {
            return false;
        }
        let Some(key) = strip_parens(tree, Some(arguments[1])) else { return false };
        if !matches!(tree.kind(key), Js::Identifier { .. }) {
            return false;
        }
        let Some(binding) = effects.model().resolve(tree, key) else { return false };
        self.copies_under(tree, effects, Some(arguments[2]), binding, 0)
    }
}

fn member_parts(tree: &JsTree, member: NodeId) -> (Option<NodeId>, bool) {
    match tree.kind(member) {
        Js::MemberExpression { property, computed, .. } => (*property, *computed),
        _ => (None, false),
    }
}

fn member_parts_object(tree: &JsTree, member: NodeId) -> Option<NodeId> {
    match tree.kind(member) {
        Js::MemberExpression { object, .. } => *object,
        _ => None,
    }
}

/// `call.callee` of a call or `new`.
pub(crate) fn call_callee(tree: &JsTree, call: NodeId) -> Option<NodeId> {
    match tree.kind(call) {
        Js::CallExpression { callee, .. } | Js::NewExpression { callee, .. } => *callee,
        _ => None,
    }
}

/// `call.arguments` of a call or `new`.
pub(crate) fn call_arguments(tree: &JsTree, call: NodeId) -> &[NodeId] {
    match tree.kind(call) {
        Js::CallExpression { arguments, .. } | Js::NewExpression { arguments, .. } => arguments,
        _ => &[],
    }
}
