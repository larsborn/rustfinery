//! A port of `refinery.lib.scripts.js.deobfuscation.modulemap`.
//!
//! A loader keeping the functions of a program as text decodes and builds each one the first time
//! it is asked for, from a map of encoded sources, and hands out the one it built every time after:
//!
//! ```text
//! var MM = {key: '<base64 source>', ...};
//! var e = {};
//! function c(M) {
//!   if (M in e == false) {
//!     if (M in MM != true) { throw new Error(''); }
//!     const I = atob(MM[M]);
//!     e[M] = new Function(I)();
//!   }
//!   return e[M];
//! }
//! ```
//!
//! This transformer decodes every entry and writes each source as a function at the top of the
//! script, the map then holds the functions, and the construction becomes a call of the entry:
//!
//! ```text
//! const __inlined_fn_1a2b3c4d = function () { <decoded source> };
//! var MM = {key: __inlined_fn_1a2b3c4d, ...};
//!     e[M] = (0, MM[M])();
//! ```
//!
//! Port notes: MurmurHash3 (`refinery.lib.crypto.murmur.mmh32`) is copied as [`mmh32`]: the
//! crate's `units::crypto::hash::murmur` is compiled only with the `crypto-hash` feature.

use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;

use crate::scripts::base::modelcache::Shared;
use crate::scripts::base::unitpass::{unit_visit, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{BodyEdit, NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::assembly::build_default;
use crate::scripts::js::analysis::cache::{model_cache, ModelCache, SharedModel};
use crate::scripts::js::analysis::effects::build_effects;
use crate::scripts::js::analysis::environment::FileKind;
use crate::scripts::js::analysis::model::{
    enclosing_member_access, enclosing_operator, is_invocation_target, is_member_write_target, strict_at, BindingId,
    BindingKind, JsModel, SemanticModel,
};
use crate::scripts::js::analysis::reads::{apart, KindSet, ReadKind};
use crate::scripts::js::analysis::tampering::{denotes_function_intrinsic, IntrinsicQuestion};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::helpers::{cached, fresh_name, remove_declarator};
use crate::scripts::js::deobfuscation::interpreter::registry::{forgiving_base64_decode, registered_builtin, Owner};
use crate::scripts::js::deobfuscation::reflection::parse_construction_function;
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::model::{object_sets_prototype, strip_parens, Js, JsTree, PropertyKind, VarKind};
use crate::scripts::js::strict::directive_prologue;

/// `_CODECS`: the functions a map's entries may be decoded with, by the global name the
/// construction calls.
fn codec_of(name: &str) -> Option<fn(&str) -> Option<String>> {
    match name {
        "atob" => Some(forgiving_base64_decode),
        _ => None,
    }
}

const FUNCTION: &str = "Function";
const OBJECT: &str = "Object";
const PROTO: &str = "__proto__";
const NAME_PREFIX: &str = "__inlined_fn_";
/// `_BUILT_FUNCTION_NAME`.
const BUILT_FUNCTION_NAME: &str = "anonymous";

/// `mmh32` of `refinery.lib.crypto.murmur` with the seed 0: MurmurHash3, 32 bits.
pub fn mmh32(key: &[u8]) -> u32 {
    const C1: u32 = 0xCC9E_2D51;
    const C2: u32 = 0x1B87_3593;
    let mut h1: u32 = 0;
    let blocks = key.len() / 4;
    for block in key[..blocks * 4].chunks_exact(4) {
        let mut k1 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
        k1 = k1.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h1 ^= k1;
        h1 = h1.rotate_left(13).wrapping_mul(5).wrapping_add(0xE654_6B64);
    }
    let tail = &key[blocks * 4..];
    let mut k1: u32 = 0;
    if tail.len() >= 3 {
        k1 ^= (tail[2] as u32) << 16;
    }
    if tail.len() >= 2 {
        k1 ^= (tail[1] as u32) << 8;
    }
    if !tail.is_empty() {
        k1 ^= tail[0] as u32;
        k1 = k1.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h1 ^= k1;
    }
    h1 ^= key.len() as u32;
    h1 ^= h1 >> 16;
    h1 = h1.wrapping_mul(0x85EB_CA6B);
    h1 ^= h1 >> 13;
    h1 = h1.wrapping_mul(0xC2B2_AE35);
    h1 ^= h1 >> 16;
    h1
}

/// `_Site`: a construction that builds an entry of a map.
#[derive(Clone, Copy, Debug)]
struct Site {
    invocation: NodeId,
    construction: NodeId,
    decode: NodeId,
    read: NodeId,
    holder: Option<NodeId>,
}

impl Site {
    /// `codec`.
    fn codec(&self, tree: &JsTree) -> String {
        let Js::CallExpression { callee, .. } = tree.kind(self.decode) else { unreachable!() };
        let codec = strip_parens(tree, *callee).expect("AssertionError");
        tree.kind(codec).identifier_name().expect("AssertionError").to_string()
    }

    /// `key`.
    fn key(&self, tree: &JsTree) -> NodeId {
        let Js::MemberExpression { property, .. } = tree.kind(self.read) else { unreachable!() };
        let key = strip_parens(tree, *property).expect("AssertionError");
        assert!(matches!(tree.kind(key), Js::Identifier { .. }), "AssertionError");
        key
    }

    /// `statement`: the statement the site runs in.
    fn statement(&self, tree: &JsTree) -> NodeId {
        let mut node = self.holder.unwrap_or(self.invocation);
        loop {
            let parent = tree.parent(node).expect("AssertionError");
            if matches!(tree.kind(parent), Js::BlockStatement { .. } | Js::Script { .. }) {
                return node;
            }
            node = parent;
        }
    }
}

/// `_Entry`: an entry of a map that can move out of it.
#[derive(Clone, Debug)]
struct Entry {
    prop: NodeId,
    key: String,
    text: String,
    function: NodeId,
}

/// `_built_function_text`.
fn built_function_text(parameters: &str, body: &str) -> String {
    format!("function {}({}\n) {{\n{}\n}}", BUILT_FUNCTION_NAME, parameters, body)
}

/// `_built_function`: the function the construction builds from the decoded source `text`.
fn built_function(tree: &mut JsTree, construction: NodeId, text: &str) -> Option<NodeId> {
    let (_, function) = parse_construction_function(tree, construction, text)?;
    tree.kind(function).function_body()?;
    tree.node_mut(function).parent = None;
    let source = built_function_text("", text);
    match tree.kind_mut(function) {
        Js::FunctionExpression { source_text, source_name, .. } => {
            *source_text = Some(source);
            *source_name = Some(BUILT_FUNCTION_NAME.to_string());
        }
        _ => return None,
    }
    Some(function)
}

/// `_may_replace_what_a_construction_reads`: whether running `function`, built at the top of a
/// script, may replace what a construction of the map reads before it builds an entry, asked of a
/// program that calls a copy of it in place, apart from every computation in progress.
fn may_replace_what_a_construction_reads(tree: &mut JsTree, function: NodeId, codec: &str) -> bool {
    let copy = tree.clone_node(function);
    let call = tree.add(Js::CallExpression { callee: Some(copy), arguments: Vec::new(), optional: false, terminated: true });
    let statement = tree.add(Js::ExpressionStatement { expression: Some(call), directive: false });
    let program = tree.add(Js::Script { body: vec![statement], module: false, recovered: false, html_comment: None, terminated: true });
    let _frame = apart::<JsModel>();
    let model = build_default(tree, program);
    let model: SharedModel = Rc::new(RefCell::new(model));
    let effects = build_effects(tree, model, None, None, None, None);
    let written = effects.intrinsic_writes.clone();
    written.name_written(codec) || written.name_written(FUNCTION) || effects.global_key_written(OBJECT, PROTO)
}

/// `_inlined_name`.
fn inlined_name(text: &str) -> String {
    format!("{}{:08x}", NAME_PREFIX, mmh32(text.as_bytes()))
}

/// `_Membership`: the two names of a test `key in container`.
#[derive(Clone, Copy)]
struct Membership {
    key: NodeId,
    container: NodeId,
}

/// `_is_boolean`.
fn is_boolean(tree: &JsTree, node: Option<NodeId>, value: bool) -> bool {
    matches!(strip_parens(tree, node).map(|n| tree.kind(n)), Some(Js::BooleanLiteral { value: v }) if *v == value)
}

/// `_membership`.
fn membership(tree: &JsTree, node: Option<NodeId>) -> Option<Membership> {
    let node = strip_parens(tree, node)?;
    let Js::BinaryExpression { operator, left, right } = tree.kind(node) else { return None };
    if operator != "in" {
        return None;
    }
    let key = strip_parens(tree, *left)?;
    let container = strip_parens(tree, *right)?;
    if !matches!(tree.kind(key), Js::Identifier { .. }) || !matches!(tree.kind(container), Js::Identifier { .. }) {
        return None;
    }
    Some(Membership { key, container })
}

/// `_absence`.
fn absence(tree: &JsTree, node: Option<NodeId>) -> Option<Membership> {
    let node = strip_parens(tree, node)?;
    match tree.kind(node) {
        Js::UnaryExpression { operator, operand, .. } if operator == "!" => membership(tree, *operand),
        Js::BinaryExpression { operator, left, right } => {
            if (operator == "==" || operator == "===") && is_boolean(tree, *right, false) {
                return membership(tree, *left);
            }
            if (operator == "!=" || operator == "!==") && is_boolean(tree, *right, true) {
                return membership(tree, *left);
            }
            None
        }
        _ => None,
    }
}

/// `_throws`.
fn throws(tree: &JsTree, statement: Option<NodeId>) -> bool {
    match statement.map(|s| tree.kind(s)) {
        Some(Js::BlockStatement { body, .. }) => body.len() == 1 && matches!(tree.kind(body[0]), Js::ThrowStatement { .. }),
        Some(Js::ThrowStatement { .. }) => true,
        _ => false,
    }
}

/// `_ancestors`: each ancestor of `node`, innermost first, paired with its child.
fn ancestors(tree: &JsTree, node: NodeId) -> Vec<(NodeId, NodeId)> {
    let mut result = Vec::new();
    let mut child = node;
    while let Some(parent) = tree.parent(child) {
        result.push((parent, child));
        child = parent;
    }
    result
}

/// `_entry_key`.
fn entry_key(tree: &JsTree, prop: NodeId) -> Option<String> {
    let Js::Property { key, computed, .. } = tree.kind(prop) else { return None };
    match key.map(|k| tree.kind(k)) {
        Some(Js::StringLiteral { value, .. }) => value.clone(),
        Some(Js::Identifier { name, .. }) if !*computed => Some(name.clone()),
        _ => None,
    }
}

/// `_fixed`: the binding the name reads, where it holds one value wherever it is read.
fn fixed(tree: &JsTree, model: &SemanticModel, name: Option<NodeId>) -> Option<BindingId> {
    let name = name.filter(|n| matches!(tree.kind(*n), Js::Identifier { .. }))?;
    let binding = model.resolve(tree, name)?;
    let b = &model.arena[binding];
    if b.kind == BindingKind::ImplicitGlobal
        || !b.writes.is_empty()
        || !b.indefinite_writes.is_empty()
        || !b.dynamic_refs.is_empty()
        || b.written_at_entry
        || b.declarations.len() != 1
        || model.reflection_can_reach(tree, binding)
    {
        return None;
    }
    Some(binding)
}

/// `_decoded_somewhere`.
fn decoded_somewhere(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> bool {
    for reference in model.references(tree, binding, None) {
        let Some(read) = enclosing_member_access(tree, reference) else { continue };
        if !matches!(tree.kind(read), Js::MemberExpression { computed: true, .. }) {
            continue;
        }
        if let Some(decode) = enclosing_operator(tree, read) {
            if let Js::CallExpression { arguments, callee, .. } = tree.kind(decode) {
                if arguments.len() == 1 {
                    if let Some(codec) = strip_parens(tree, *callee) {
                        if let Js::Identifier { name, .. } = tree.kind(codec) {
                            if codec_of(name).is_some() {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

/// `_held_once`: the object literal `binding` holds for good.
fn held_once(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> Option<NodeId> {
    let b = &model.arena[binding];
    if !b.writes.is_empty()
        || !b.indefinite_writes.is_empty()
        || !b.dynamic_refs.is_empty()
        || b.exported
        || b.declarations.len() != 1
        || model.reflection_can_reach(tree, binding)
    {
        return None;
    }
    let literal = model.declared_value(tree, Some(binding))?;
    if !matches!(tree.kind(literal), Js::ObjectExpression { .. }) || object_sets_prototype(tree, literal) {
        return None;
    }
    Some(literal)
}

fn identifier_name(tree: &JsTree, node: NodeId) -> String {
    tree.kind(node).identifier_name().unwrap_or("").to_string()
}

/// `JsModuleMapUnwrapper`: write every entry of a map of encoded function sources as a function
/// at the top of the script and rewrite each construction into a call of the entry.
#[derive(Default)]
pub struct JsModuleMapUnwrapper {
    state: TransformerState,
    units: UnitState<Js>,
}

impl JsModuleMapUnwrapper {
    pub fn new() -> Self {
        Self::default()
    }

    /// `_writes_at_the_top`.
    fn writes_at_the_top(tree: &JsTree, model: &SemanticModel, root: NodeId) -> bool {
        model.file_kind() == FileKind::Script && !strict_at(tree, root)
    }

    /// `_unwrap`: decide the whole rewrite of the map `table`, then make it in one go.
    fn unwrap(&mut self, tree: &mut JsTree, root: NodeId, name: NodeId, table: NodeId) -> bool {
        let cache = model_cache(&mut self.state, tree, root);
        let Some(shared) = cached(tree, &cache, |c, tree| c.model(tree)) else { return false };
        let binding = {
            let model = shared.borrow();
            let Some(binding) = model.binding_of(tree, name) else { return false };
            if held_once(tree, &model, binding) != Some(table) {
                return false;
            }
            binding
        };
        if !Self::data_only(tree, table) {
            return false;
        }
        let Some(sites) = self.sites(tree, &cache, &shared, binding) else { return false };
        let Some(entries) = Self::entries(tree, table, &sites) else { return false };
        let names = Self::choose_names(tree, root, &entries);
        let mut declarations = Vec::new();
        for entry in &entries {
            let chosen = &names[&entry.key];
            let value = tree.add(Js::identifier(chosen.clone()));
            tree.set_child(entry.prop, "value", Some(value));
            let id = tree.add(Js::identifier(chosen.clone()));
            let declarator = tree.add(Js::VariableDeclarator { id: Some(id), init: Some(entry.function) });
            declarations.push(tree.add(Js::VariableDeclaration { declarations: vec![declarator], kind: VarKind::Const }));
        }
        let map_name = identifier_name(tree, name);
        for site in &sites {
            let key_name = identifier_name(tree, site.key(tree));
            let zero = tree.add(Js::NumericLiteral { value: 0.0, raw: "0".to_string() });
            let object = tree.add(Js::identifier(map_name.clone()));
            let property = tree.add(Js::identifier(key_name));
            let member = tree.add(Js::MemberExpression { object: Some(object), property: Some(property), computed: true, optional: false });
            let callee = tree.add(Js::SequenceExpression { expressions: vec![zero, member] });
            let arguments = match tree.kind(site.invocation) {
                Js::CallExpression { arguments, .. } => arguments.clone(),
                _ => Vec::new(),
            };
            let call = tree.add(Js::CallExpression { callee: Some(callee), arguments, optional: false, terminated: true });
            tree.replace_in_parent(site.invocation, call);
            if let Some(holder) = site.holder {
                remove_declarator(tree, holder);
            }
        }
        let mut edit = BodyEdit::new(root, "body");
        let prologue = directive_prologue(tree, Some(root));
        let body = match tree.kind(root) {
            Js::Script { body, .. } => body.clone(),
            _ => Vec::new(),
        };
        if let Some(&last) = prologue.last() {
            let mut items = vec![last];
            items.extend(declarations);
            edit.splice(last, items);
        } else if let Some(&first) = body.first() {
            let mut items = declarations;
            items.push(first);
            edit.splice(first, items);
        }
        edit.apply(tree);
        self.mark_changed(tree);
        true
    }

    /// `_data_only`.
    fn data_only(tree: &JsTree, table: NodeId) -> bool {
        let Js::ObjectExpression { properties, .. } = tree.kind(table) else { return false };
        let mut keys: HashSet<String> = HashSet::new();
        for &prop in properties {
            let Js::Property { kind, method, shorthand, .. } = tree.kind(prop) else { return false };
            if *kind != PropertyKind::Init || *method || *shorthand {
                return false;
            }
            let Some(key) = entry_key(tree, prop) else { return false };
            if !keys.insert(key) {
                return false;
            }
        }
        true
    }

    /// `_sites`: every construction that builds an entry of the map `binding`.
    fn sites(&mut self, tree: &mut JsTree, cache: &Shared<ModelCache>, shared: &SharedModel, binding: BindingId) -> Option<Vec<Site>> {
        let mut sites = Vec::new();
        let references = shared.borrow().references(tree, binding, None);
        for reference in references {
            if !matches!(tree.kind(reference), Js::Identifier { .. }) {
                return None;
            }
            let outer = enclosing_operator(tree, reference)?;
            match tree.kind(outer) {
                Js::BinaryExpression { operator, right, .. } => {
                    if operator != "in" || strip_parens(tree, *right) != Some(reference) {
                        return None;
                    }
                    continue;
                }
                Js::MemberExpression { object, .. } => {
                    if strip_parens(tree, *object) != Some(reference) {
                        return None;
                    }
                }
                _ => return None,
            }
            let site = self.site(tree, cache, shared, outer)?;
            if !Self::guarded(tree, &shared.borrow(), &site, binding) {
                return None;
            }
            sites.push(site);
        }
        if sites.is_empty() || !Self::runs_no_other_code(tree, cache, shared, &sites)? {
            return None;
        }
        Some(sites)
    }

    /// `_site`: the construction the map read `read` is decoded for.
    fn site(&mut self, tree: &mut JsTree, cache: &Shared<ModelCache>, shared: &SharedModel, read: NodeId) -> Option<Site> {
        let (decode, codec, holder, construction, invocation, callee) = {
            let model = shared.borrow();
            let Js::MemberExpression { computed, optional, property, .. } = tree.kind(read) else { return None };
            if !*computed || *optional || is_member_write_target(tree, read) {
                return None;
            }
            fixed(tree, &model, *property)?;
            let decode = enclosing_operator(tree, read)?;
            let Js::CallExpression { optional, arguments, callee, .. } = tree.kind(decode) else { return None };
            if *optional || arguments.len() != 1 || strip_parens(tree, Some(arguments[0])) != Some(read) {
                return None;
            }
            let codec = strip_parens(tree, *callee)?;
            match tree.kind(codec) {
                Js::Identifier { name, .. } if codec_of(name).is_some() => {}
                _ => return None,
            }
            let mut holder = None;
            let mut argument = decode;
            let mut outer = enclosing_operator(tree, decode);
            if let Some(o) = outer {
                if matches!(tree.kind(o), Js::VariableDeclarator { .. }) {
                    let held = Self::held_text(tree, &model, o)?;
                    holder = Some(o);
                    argument = held;
                    outer = enclosing_operator(tree, held);
                }
            }
            let construction = outer?;
            match tree.kind(construction) {
                Js::NewExpression { arguments, .. } | Js::CallExpression { arguments, optional: false, .. } => {
                    if arguments.len() != 1 || strip_parens(tree, Some(arguments[0])) != Some(argument) {
                        return None;
                    }
                }
                _ => return None,
            }
            let invocation = enclosing_operator(tree, construction)?;
            let Js::CallExpression { optional, callee: invoked, .. } = tree.kind(invocation) else { return None };
            if *optional || strip_parens(tree, *invoked) != Some(construction) {
                return None;
            }
            let construction_callee = match tree.kind(construction) {
                Js::NewExpression { callee, .. } | Js::CallExpression { callee, .. } => *callee,
                _ => None,
            };
            let callee = strip_parens(tree, construction_callee)?;
            if tree.kind(callee).identifier_name() != Some(FUNCTION) || !matches!(tree.kind(callee), Js::Identifier { .. }) {
                return None;
            }
            (decode, codec, holder, construction, invocation, callee)
        };
        let effects = cached(tree, cache, |c, tree| c.effects(tree))?;
        let dominance = cached(tree, cache, |c, tree| c.dominance(tree))?;
        let denotes = {
            let model = shared.borrow();
            let mut question = IntrinsicQuestion::default();
            denotes_function_intrinsic(tree, Some(callee), &model, &effects, &dominance, &mut question, 0)
        };
        if denotes != Some(true) {
            return None;
        }
        let site = Site { invocation, construction, decode, read, holder };
        if holder.is_some() && !Self::holder_runs_right_before(tree, &site) {
            return None;
        }
        if !Self::codec_reaches_the_host(tree, cache, shared, codec)? {
            return None;
        }
        Some(site)
    }

    /// `_held_text`: the one read of the `const` `holder` declares.
    fn held_text(tree: &JsTree, model: &SemanticModel, holder: NodeId) -> Option<NodeId> {
        let declaration = tree.parent(holder)?;
        let Js::VariableDeclaration { kind, declarations } = tree.kind(declaration) else { return None };
        if *kind != VarKind::Const || declarations.len() != 1 {
            return None;
        }
        let Js::VariableDeclarator { id, .. } = tree.kind(holder) else { return None };
        let held = (*id).filter(|h| matches!(tree.kind(*h), Js::Identifier { .. }))?;
        let binding = model.binding_of(tree, held)?;
        let b = &model.arena[binding];
        if !b.writes.is_empty() || !b.dynamic_refs.is_empty() || b.reads.len() != 1 || model.reflection_can_reach(tree, binding) {
            return None;
        }
        let read = b.reads[0];
        if matches!(tree.kind(read), Js::Identifier { .. }) {
            Some(read)
        } else {
            None
        }
    }

    /// `_holder_runs_right_before`.
    fn holder_runs_right_before(tree: &JsTree, site: &Site) -> bool {
        let holder = site.holder.expect("AssertionError");
        let declaration = tree.parent(holder);
        let mut statement = site.invocation;
        loop {
            let Some(parent) = tree.parent(statement) else { return false };
            if matches!(tree.kind(parent), Js::BlockStatement { .. } | Js::Script { .. }) {
                break;
            }
            statement = parent;
        }
        if !matches!(tree.kind(statement), Js::ExpressionStatement { .. }) {
            return false;
        }
        let holder_list = tree.parent(statement);
        let Some(declaration) = declaration else { return false };
        if tree.parent(declaration) != holder_list {
            return false;
        }
        let body = match holder_list.map(|h| tree.kind(h)) {
            Some(Js::BlockStatement { body, .. }) | Some(Js::Script { body, .. }) => body,
            _ => panic!("AssertionError"),
        };
        let index = body.iter().position(|&item| item == declaration).expect("StopIteration");
        index + 1 < body.len() && body[index + 1] == statement
    }

    /// `_codec_reaches_the_host`.
    fn codec_reaches_the_host(tree: &mut JsTree, cache: &Shared<ModelCache>, shared: &SharedModel, codec: NodeId) -> Option<bool> {
        let name = identifier_name(tree, codec);
        {
            let model = shared.borrow();
            if !model.bare_name_reaches_the_host(tree, &name, codec) {
                return Some(false);
            }
            if registered_builtin(Owner::Global, &name, *model.environment()).is_none() {
                return Some(false);
            }
        }
        let effects = cached(tree, cache, |c, tree| c.effects(tree))?;
        Some(effects.intrinsic_name_unwritten(tree, Some(codec)).is_some())
    }

    /// `_runs_no_other_code`.
    fn runs_no_other_code(tree: &mut JsTree, cache: &Shared<ModelCache>, shared: &SharedModel, sites: &[Site]) -> Option<bool> {
        let effects = cached(tree, cache, |c, tree| c.effects(tree))?;
        if effects.intrinsic_writes.name_written(FUNCTION) {
            return Some(false);
        }
        if effects.global_key_written(OBJECT, PROTO) {
            return Some(false);
        }
        {
            let model = shared.borrow();
            if model.holds_a_with_statement() {
                return Some(false);
            }
            let callees: HashSet<Option<NodeId>> = sites
                .iter()
                .map(|site| {
                    let callee = match tree.kind(site.construction) {
                        Js::NewExpression { callee, .. } | Js::CallExpression { callee, .. } => *callee,
                        _ => None,
                    };
                    strip_parens(tree, callee)
                })
                .collect();
            if model.opaque_reflection_sites(tree).into_iter().any(|site| !callees.contains(&Some(site))) {
                return Some(false);
            }
            if !model.has_opaque_global_write(tree) {
                return Some(true);
            }
        }
        for site in sites {
            if !cached(tree, cache, |c, tree| c.builtins_intact_at(tree, site.construction))? {
                return Some(false);
            }
        }
        Some(true)
    }

    /// `_guarded`: whether two tests in front of `site` make the key it reads the map's own.
    fn guarded(tree: &JsTree, model: &SemanticModel, site: &Site, map_binding: BindingId) -> bool {
        let key_binding = model.resolve(tree, site.key(tree));
        let anchor = site.statement(tree);
        for (parent, child) in ancestors(tree, anchor) {
            if matches!(tree.kind(parent), Js::FunctionDeclaration { .. } | Js::FunctionExpression { .. } | Js::Script { .. }) {
                return false;
            }
            let Js::IfStatement { test, consequent, alternate } = tree.kind(parent) else { continue };
            if *consequent != Some(child) {
                continue;
            }
            if alternate.is_some() {
                continue;
            }
            let Some(outer) = absence(tree, *test) else { continue };
            if model.resolve(tree, outer.key) != key_binding {
                continue;
            }
            let cache_binding = model.resolve(tree, outer.container);
            let Some(cache_binding) = cache_binding.filter(|&b| b != map_binding) else { continue };
            let block = consequent.expect("the consequent holds the anchor");
            let Js::BlockStatement { body, .. } = tree.kind(block) else { return false };
            let Some(&first) = body.first() else { return false };
            let Js::IfStatement { test: first_test, consequent: first_consequent, alternate: first_alternate } = tree.kind(first) else {
                return false;
            };
            if first_alternate.is_some() || !throws(tree, *first_consequent) {
                return false;
            }
            let Some(inner) = absence(tree, *first_test) else { return false };
            if model.resolve(tree, inner.key) != key_binding || model.resolve(tree, inner.container) != Some(map_binding) {
                return false;
            }
            if !Self::after_in_block(tree, block, first, anchor) {
                return false;
            }
            return Self::cache_keeps_its_prototype(tree, model, cache_binding);
        }
        false
    }

    /// `_after_in_block`.
    fn after_in_block(tree: &JsTree, block: NodeId, first: NodeId, anchor: NodeId) -> bool {
        let mut cursor = anchor;
        loop {
            let parent = tree.parent(cursor);
            if parent == Some(block) {
                break;
            }
            match parent {
                Some(p) if matches!(tree.kind(p), Js::BlockStatement { .. }) => cursor = p,
                _ => return false,
            }
        }
        let Js::BlockStatement { body, .. } = tree.kind(block) else { return false };
        let position = |node: NodeId| body.iter().position(|&n| n == node).expect("ValueError");
        position(cursor) > position(first)
    }

    /// `_cache_keeps_its_prototype`.
    fn cache_keeps_its_prototype(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> bool {
        if held_once(tree, model, binding).is_none() {
            return false;
        }
        for reference in model.references(tree, binding, None) {
            if !matches!(tree.kind(reference), Js::Identifier { .. }) {
                return false;
            }
            let Some(outer) = enclosing_operator(tree, reference) else { return false };
            match tree.kind(outer) {
                Js::BinaryExpression { operator, right, .. } => {
                    if operator != "in" || strip_parens(tree, *right) != Some(reference) {
                        return false;
                    }
                    continue;
                }
                Js::MemberExpression { object, .. } => {
                    if strip_parens(tree, *object) != Some(reference) {
                        return false;
                    }
                }
                _ => return false,
            }
            let Js::MemberExpression { optional, computed, property, .. } = tree.kind(outer) else { unreachable!() };
            let (optional, computed, property) = (*optional, *computed, *property);
            if optional || is_invocation_target(tree, outer) {
                return false;
            }
            if !is_member_write_target(tree, outer) {
                if let Some(holder) = enclosing_operator(tree, outer) {
                    if matches!(tree.kind(holder), Js::UnaryExpression { operator, .. } if operator == "delete") {
                        return false;
                    }
                }
                continue;
            }
            let Some(store) = enclosing_operator(tree, outer) else { return false };
            match tree.kind(store) {
                Js::AssignmentExpression { operator, left, .. } if operator == "=" && strip_parens(tree, *left) == Some(outer) => {}
                _ => return false,
            }
            let key = strip_parens(tree, property);
            if !computed {
                match key.map(|k| tree.kind(k)) {
                    Some(Js::Identifier { name, .. }) if name != PROTO => continue,
                    _ => return false,
                }
            }
            if let Some(Js::StringLiteral { value, .. }) = key.map(|k| tree.kind(k)) {
                if value.as_deref() == Some(PROTO) {
                    return false;
                }
                continue;
            }
            let Some(key_binding) = fixed(tree, model, key) else { return false };
            if !Self::behind_an_absence_test(tree, model, store, key_binding, binding) {
                return false;
            }
        }
        true
    }

    /// `_behind_an_absence_test`.
    fn behind_an_absence_test(tree: &JsTree, model: &SemanticModel, store: NodeId, key: BindingId, cache: BindingId) -> bool {
        fn tests_absence(tree: &JsTree, model: &SemanticModel, test: Option<NodeId>, key: BindingId, cache: BindingId) -> bool {
            let test = strip_parens(tree, test);
            if let Some(Js::LogicalExpression { operator, left, right }) = test.map(|t| tree.kind(t)) {
                if operator == "&&" {
                    return tests_absence(tree, model, *left, key, cache) || tests_absence(tree, model, *right, key, cache);
                }
            }
            let Some(found) = absence(tree, test) else { return false };
            model.resolve(tree, found.key) == Some(key) && model.resolve(tree, found.container) == Some(cache)
        }
        for (parent, child) in ancestors(tree, store) {
            match tree.kind(parent) {
                Js::IfStatement { test, consequent, .. } if *consequent == Some(child) => {
                    if tests_absence(tree, model, *test, key, cache) {
                        return true;
                    }
                }
                Js::LogicalExpression { operator, left, right } if operator == "&&" && *right == Some(child) => {
                    if tests_absence(tree, model, *left, key, cache) {
                        return true;
                    }
                }
                Js::FunctionDeclaration { .. } | Js::FunctionExpression { .. } | Js::Script { .. } => return false,
                _ => {}
            }
        }
        false
    }

    /// `_entries`: each entry of `table` as the function the constructions of `sites` build from
    /// it, or `None` where one builds none.
    fn entries(tree: &mut JsTree, table: NodeId, sites: &[Site]) -> Option<Vec<Entry>> {
        let codecs: HashSet<String> = sites.iter().map(|site| site.codec(tree)).collect();
        if codecs.len() != 1 {
            return None;
        }
        let codec = codecs.into_iter().next().unwrap();
        let decode = codec_of(&codec).expect("a codec of the table");
        let construction = sites[0].construction;
        let properties = match tree.kind(table) {
            Js::ObjectExpression { properties, .. } => properties.clone(),
            _ => Vec::new(),
        };
        let mut entries = Vec::new();
        for prop in properties {
            let Js::Property { value, .. } = tree.kind(prop) else { panic!("AssertionError") };
            let Some(Js::StringLiteral { value: encoded, .. }) = value.map(|v| tree.kind(v)) else { panic!("AssertionError") };
            let encoded = encoded.clone();
            let key = entry_key(tree, prop)?;
            let text = decode(&encoded?)?;
            let function = built_function(tree, construction, &text)?;
            if may_replace_what_a_construction_reads(tree, function, &codec) {
                return None;
            }
            entries.push(Entry { prop, key, text, function });
        }
        Some(entries)
    }

    /// `_choose_names`: the name each function is written under, by key.
    fn choose_names(tree: &JsTree, root: NodeId, entries: &[Entry]) -> indexmap::IndexMap<String, String> {
        let mut spelled: Vec<String> = Vec::new();
        let roots = std::iter::once(root).chain(entries.iter().map(|e| e.function));
        for node in roots {
            for part in tree.walk(node) {
                match tree.kind(part) {
                    Js::Identifier { name, .. } => spelled.push(name.clone()),
                    Js::StringLiteral { value: Some(value), .. } => spelled.push(value.clone()),
                    Js::TemplateLiteral { quasis, .. } => {
                        for &quasi in quasis {
                            if let Js::TemplateElement { value: Some(value), .. } = tree.kind(quasi) {
                                spelled.push(value.clone());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        let texts = spelled.join("\0");
        let mut used: HashSet<String> = HashSet::new();
        let mut chosen = indexmap::IndexMap::new();
        for entry in entries {
            let name = {
                let mut taken = |name: &str| used.contains(name) || texts.contains(name);
                fresh_name(&inlined_name(&entry.text), &mut taken)
            };
            chosen.insert(entry.key.clone(), name.clone());
            used.insert(name);
        }
        chosen
    }
}

impl Transformer<Js> for JsModuleMapUnwrapper {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        unit_visit(self, tree, node)
    }
}

impl UnitTransformer<Js> for JsModuleMapUnwrapper {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn pass_name(&self) -> &'static str {
        "JsModuleMapUnwrapper"
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    /// `run`: one sweep, where a function written at the top of the program runs as one the
    /// constructions of a map build, and none otherwise.
    fn run(&mut self, tree: &mut JsTree, program: NodeId) {
        if !matches!(tree.kind(program), Js::Script { .. }) {
            return;
        }
        if !tree.enter(1) {
            return;
        }
        let cache = model_cache(&mut self.state, tree, program);
        if let Some(shared) = cached(tree, &cache, |c, tree| c.model(tree)) {
            let writes = Self::writes_at_the_top(tree, &shared.borrow(), program);
            if writes {
                self.sweep(tree, program);
            }
        }
        tree.leave(1);
    }

    fn look(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !matches!(tree.kind(program), Js::Script { .. }) {
            return;
        }
        if !tree.enter(1) {
            return;
        }
        for statement in self.code_of(tree, unit) {
            if tree.failed() {
                break;
            }
            let Js::VariableDeclaration { declarations, .. } = tree.kind(statement) else { continue };
            if declarations.len() != 1 {
                continue;
            }
            let Js::VariableDeclarator { id: Some(id), init } = tree.kind(declarations[0]) else { continue };
            let id = *id;
            if !matches!(tree.kind(id), Js::Identifier { .. }) {
                continue;
            }
            let Some(table) = *init else { continue };
            let Js::ObjectExpression { properties, .. } = tree.kind(table) else { continue };
            if properties.is_empty() {
                continue;
            }
            let all_strings = properties.iter().all(|&prop| {
                matches!(tree.kind(prop), Js::Property { value: Some(v), .. } if matches!(tree.kind(*v), Js::StringLiteral { .. }))
            });
            if !all_strings {
                continue;
            }
            let cache = model_cache(&mut self.state, tree, program);
            let Some(shared) = cached(tree, &cache, |c, tree| c.model(tree)) else { break };
            let decoded = {
                let model = shared.borrow();
                let Some(binding) = model.binding_of(tree, id) else { continue };
                model.reading_the_references_of(tree, binding, || decoded_somewhere(tree, &model, binding))
            };
            if !decoded {
                continue;
            }
            shared.borrow().noting_the_whole_program();
            if self.unwrap(tree, program, id, table) {
                break;
            }
        }
        tree.leave(1);
    }
}

impl JsUnitTransformer for JsModuleMapUnwrapper {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn murmur_matches_the_reference() {
        // mmh32 of refinery.lib.crypto.murmur, recorded with the oracle.
        for (text, expected) in super::tests_data::MURMUR {
            assert_eq!(super::mmh32(text.as_bytes()), *expected, "{:?}", text);
        }
    }

    #[test]
    fn modulemap_vectors() {
        crate::scripts::js::deobfuscation::objectfold::tests::replay_pass("JsModuleMapUnwrapper");
    }
}

#[cfg(test)]
mod tests_data {
    pub const MURMUR: &[(&str, u32)] = &[
        ("", 0x00000000),
        ("a", 0x3c2569b2),
        ("ab", 0x9bbfd75f),
        ("abc", 0xb3dd93fa),
        ("abcd", 0x43ed676a),
        ("abcde", 0xe89b9af6),
        ("return 1;", 0x85100e17),
        ("var x = function () { return this; };\n", 0x9ada4fd7),
        ("hello world, this is a longer text", 0xf72a9e97),
    ];
}
