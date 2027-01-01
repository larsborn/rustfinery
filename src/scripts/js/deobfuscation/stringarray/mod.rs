//! A port of `refinery.lib.scripts.js.deobfuscation.stringarray` (`__init__.py`): resolve the
//! string-array rotation pattern produced by popular JavaScript obfuscators.
//!
//! The obfuscator extracts all string literals into a single array, held by a function or by a
//! variable, wraps access through an accessor function and scrambles the array via a rotation IIFE
//! that push/shifts a given number of times, or until a checksum computed from parseInt of the
//! array's own elements matches a target constant. This transformer detects that three-part
//! pattern, simulates the rotation, resolves every accessor call to its string literal, and
//! removes the dead definitions.
//!
//! Port notes: the model is read through the shared cache (`Rc<RefCell<SemanticModel>>`); a borrow
//! is held while the pass decides and dropped before the model is asked for again after its edits.
//! An accessor is identified by its holder node where the reference compares `id(accessor)`.

pub mod arithmetic;
pub mod codec;
pub mod kits;
pub mod rotation;
pub mod templates;

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use num_bigint::BigInt;

use self::arithmetic::{EvaluationError, Evaluated};
use self::codec::{Base64, Encoding};
use self::kits::{
    array_function, array_variable, calls_naming, declared_by, decode_call, find_accessor_functions, find_decoders, is_unmistakable,
    position_asked, reached_only_from, statements_naming, table_read_at_a_shifted_index, unused_forwarders, AccessorFunction, Decoders,
    KeptStrings, StringTable,
};
use self::rotation::{
    counted_turns, counts_down_in_a_loop, extract_checksum_expression, find_rotation_iife, simulate_rotation, RotatedStrings, RotationIIFE,
};
use self::templates::{Cache, Holder};
use crate::scripts::base::modelcache::Shared;
use crate::scripts::base::unitpass::{unit_visit, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerSpec, TransformerState};
use crate::scripts::js::analysis::cache::{model_cache, ModelCache, SharedModel};
use crate::scripts::js::analysis::effects::side_effect_free_reading;
use crate::scripts::js::analysis::evaluation::evaluated_later;
use crate::scripts::js::analysis::intrinsics::IntrinsicWrites;
use crate::scripts::js::analysis::model::{enclosing_function, BindingId, SemanticModel};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::chosennames::{spelled_outside, used_where_no_node_shows};
use crate::scripts::js::deobfuscation::helpers::{cached, make_string_literal, remove_declarator};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::frames;
use crate::scripts::js::keys::unheld;
use crate::scripts::js::model::{strip_parens, Js, JsTree};
use crate::scripts::js::strict::statement_list;

/// `_statements_beside`: the script or the block that holds `holder`, or the declaration it is
/// part of, as one of its statements, or `None` where another node holds it.
fn statements_beside(tree: &JsTree, holder: Holder) -> Option<NodeId> {
    let declaration = if matches!(tree.kind(holder), Js::VariableDeclarator { .. }) { tree.parent(holder) } else { Some(holder) };
    let parent = declaration.and_then(|d| tree.parent(d))?;
    matches!(tree.kind(parent), Js::Script { .. } | Js::BlockStatement { .. }).then_some(parent)
}

/// `_MOVES_OF_A_ROTATION`.
const MOVES_OF_A_ROTATION: [(&str, &str); 2] = [("Array", "push"), ("Array", "shift")];

/// `_METHODS_OF_A_DECODER`.
const METHODS_OF_A_DECODER: [(&str, &str); 6] = [
    ("Number", "toString"),
    ("String", "charAt"),
    ("String", "charCodeAt"),
    ("String", "fromCharCode"),
    ("String", "indexOf"),
    ("String", "slice"),
];

/// `_runs_on_its_own_builtins`: whether the built-ins the rotation and the `accessors` call are
/// the ones of the language, as far as the text of the program says.
fn runs_on_its_own_builtins(
    writes: &IntrinsicWrites,
    accessors: &[AccessorFunction],
    rotation: Option<&RotationIIFE>,
    text_of: &dyn Fn(NodeId) -> Option<String>,
) -> bool {
    let mut names: Vec<&str> = Vec::new();
    let mut keys: Vec<(&str, &str)> = Vec::new();
    if let Some(rotation) = rotation {
        keys.extend(MOVES_OF_A_ROTATION);
        if !rotation.counted {
            names.push("parseInt");
        }
    }
    if accessors.iter().any(|a| a.base64.padded) {
        keys.push(("String", "replace"));
    }
    if accessors.iter().any(|a| a.encoding != Encoding::None) {
        names.push("decodeURIComponent");
        keys.extend(METHODS_OF_A_DECODER);
    }
    !(names.iter().any(|name| writes.name_stored(name)) || keys.iter().any(|(owner, key)| writes.key_stored(owner, key, Some(text_of))))
}

/// `_string_answered`: the string `call`, a call to `accessor`, answers once the strings stand in
/// the order of `table`.
fn string_answered(tree: &mut JsTree, call: NodeId, accessor: &AccessorFunction, table: &RotatedStrings) -> Evaluated<String> {
    let arguments = match tree.kind(call) {
        Js::CallExpression { arguments, .. } => arguments.clone(),
        _ => Vec::new(),
    };
    let assumptions = unheld();
    for argument in arguments {
        if !side_effect_free_reading(tree, argument, None, &assumptions) {
            return Err(EvaluationError);
        }
    }
    let position = position_asked(tree, call, accessor)?;
    table.kept.check(accessor, &position, &table.strings)?;
    decode_call(tree, call, accessor, &table.strings)
}

/// `_text_of`: the string `node` comes to where it is a call of one of the `decoders` reading
/// `table`, or `None`.
fn text_of(tree: &mut JsTree, model: &SemanticModel, decoders: &Decoders, table: &RotatedStrings, node: NodeId) -> Option<String> {
    let call = strip_parens(tree, Some(node))?;
    let accessor = decoders.called_by(tree, model, call)?.clone();
    string_answered(tree, call, &accessor, table).ok()
}

/// `_replace_accessor_calls`: replace every call to a decoder below `root` with the string it
/// answers. Returns the number of replaced calls.
fn replace_accessor_calls(
    tree: &mut JsTree,
    root: NodeId,
    model: &SemanticModel,
    decoders: &Decoders,
    table: &RotatedStrings,
    inside: &HashSet<NodeId>,
    too_early: &mut dyn FnMut(&JsTree, NodeId, &AccessorFunction) -> bool,
) -> usize {
    let calls: Vec<(NodeId, AccessorFunction)> = decoders.calls(tree, model).into_iter().filter(|(call, _)| !inside.contains(call)).collect();
    let early: Vec<&(NodeId, AccessorFunction)> = calls.iter().filter(|(call, accessor)| too_early(tree, *call, accessor)).collect();
    let staying: HashSet<NodeId> = early.iter().map(|(call, _)| *call).collect();
    let keeping: HashSet<NodeId> = early.iter().filter(|(_, a)| a.cache != Cache::None).map(|(_, a)| a.node).collect();
    let mut answered: Vec<(NodeId, (NodeId, BigInt), String)> = Vec::new();
    let mut kept: HashMap<(NodeId, BigInt), HashSet<String>> = HashMap::new();
    for (call, accessor) in &calls {
        if staying.contains(call) || keeping.contains(&accessor.node) {
            continue;
        }
        let Ok(value) = string_answered(tree, *call, accessor, table) else { continue };
        let Ok(position) = position_asked(tree, *call, accessor) else { continue };
        let place = (accessor.node, position);
        answered.push((*call, place.clone(), value.clone()));
        if accessor.cache != Cache::None {
            kept.entry(place).or_default().insert(value);
        }
    }
    let mut replacements = Vec::new();
    for (call, place, value) in answered {
        if kept.get(&place).map_or(0, |k| k.len()) <= 1 && tree.is_descendant_of(call, root) {
            let literal = make_string_literal(tree, &value);
            replacements.push((call, literal));
        }
    }
    tree.replace_each_in_parent(&replacements)
}

/// `_Order`: the order the statements of one list run in.
struct Order {
    places: HashMap<NodeId, usize>,
}

impl Order {
    fn new(tree: &JsTree, scope: NodeId) -> Order {
        let body = statement_list(tree, Some(scope)).unwrap_or_default();
        Order { places: body.into_iter().enumerate().map(|(place, statement)| (statement, place)).collect() }
    }

    /// `_place`: the place of the statement that evaluates `node` where it runs, or `None`.
    fn place(&self, tree: &JsTree, mut node: NodeId) -> Option<usize> {
        loop {
            if let Some(place) = self.places.get(&node) {
                return Some(*place);
            }
            let holder = tree.parent(node)?;
            if evaluated_later(tree, holder, node) {
                return None;
            }
            node = holder;
        }
    }

    /// `runs_before_one_of`.
    fn runs_before_one_of(&self, tree: &JsTree, node: NodeId, others: &[NodeId]) -> bool {
        let Some(place) = self.place(tree, node) else { return false };
        others.iter().any(|part| self.place(tree, *part).is_some_and(|other| place < other))
    }
}

/// `_nodes_of`: every node of `parts`, the parts of a string array.
fn nodes_of(tree: &JsTree, parts: &[NodeId]) -> HashSet<NodeId> {
    parts.iter().flat_map(|part| tree.walk(*part)).collect()
}

/// `_replaced_before`: whether `binding`, the name of `function`, holds another value by the time
/// any of `uses` reads it.
fn replaced_before(tree: &mut JsTree, models: &Shared<ModelCache>, model: &SemanticModel, function: NodeId, binding: BindingId, uses: &[NodeId]) -> bool {
    let b = &model.arena[binding];
    if !b.copies_made.is_empty() {
        return false;
    }
    let statements = statement_list(tree, tree.parent(function)).unwrap_or_default();
    let further_down: HashSet<NodeId> = statements.iter().copied().skip_while(|s| *s != function).collect();
    for &name in &b.declarations.clone() {
        let Some(declaration) = tree.parent(name) else { continue };
        match tree.kind(declaration) {
            Js::FunctionDeclaration { .. } => {
                if declaration != function && further_down.contains(&declaration) {
                    return true;
                }
            }
            Js::VariableDeclarator { init: Some(_), .. } => {
                let Some(dominance) = cached(tree, models, |c, t| c.dominance(t)) else { return false };
                if dominance.runs_before_all(tree, declaration, uses.iter().copied()) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// `_nothing_outside_spells`: whether deleting `removed`, the parts of a string array whose nodes
/// are `inside`, takes no value from a use of a name they declare.
fn nothing_outside_spells(
    tree: &mut JsTree,
    models: &Shared<ModelCache>,
    model: &SemanticModel,
    removed: &[NodeId],
    inside: &HashSet<NodeId>,
    trusted: bool,
) -> bool {
    for &part in removed {
        let id = match tree.kind(part) {
            Js::FunctionDeclaration { id, .. } | Js::VariableDeclarator { id, .. } => *id,
            _ => continue,
        };
        let Some(id) = id.filter(|i| matches!(tree.kind(*i), Js::Identifier { .. })) else { continue };
        let Some(binding) = model.binding_of(tree, id) else { return false };
        if used_where_no_node_shows(tree, model, binding, trusted) {
            return false;
        }
        let uses = spelled_outside(tree, model, binding, inside);
        if uses.is_empty() {
            continue;
        }
        if matches!(tree.kind(part), Js::FunctionDeclaration { .. }) && replaced_before(tree, models, model, part, binding, &uses) {
            continue;
        }
        return false;
    }
    true
}

/// `_remove_infrastructure`: delete `nodes`, the parts of a string array, each the way its kind
/// is deleted.
fn remove_infrastructure(tree: &mut JsTree, nodes: &[NodeId]) {
    for &node in nodes {
        if matches!(tree.kind(node), Js::VariableDeclarator { .. }) {
            remove_declarator(tree, node);
        } else {
            tree.remove_from_parent(node);
        }
    }
}

/// What a cached rotation was simulated with of one accessor: its name, its offset, its
/// encoding, how it reads base64 and where it keeps its strings.
type Signature = (String, BigInt, Encoding, Base64, Cache);

/// `_CachedResolution`: the strings of a string array that can only be an obfuscator's in the
/// order its accessors read them, stored on what holds the array to survive across pipeline
/// iterations.
struct CachedResolution {
    table: RotatedStrings,
    accessors: Vec<Signature>,
}

/// `_accessor_signature`.
fn accessor_signature(accessors: &[AccessorFunction]) -> Vec<Signature> {
    accessors.iter().map(|a| (a.name.clone(), a.base_offset.clone(), a.encoding, a.base64, a.cache)).collect()
}

/// `_CACHE_ATTR`.
const CACHE_ATTR: &str = "_stringarray_cache";

/// `JsStringArrayResolver`: resolve every call of an accessor of a string array to the string it
/// returns, and remove the array, its accessors and its rotation where nothing else names them.
pub struct JsStringArrayResolver {
    state: TransformerState,
    units: UnitState<Js>,
    decided: HashSet<NodeId>,
    orders: HashMap<NodeId, Rc<Order>>,
}

impl Default for JsStringArrayResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl JsStringArrayResolver {
    pub fn new() -> JsStringArrayResolver {
        JsStringArrayResolver { state: TransformerState::new(), units: UnitState::new(), decided: HashSet::new(), orders: HashMap::new() }
    }

    /// The transformer class for a pipeline.
    pub fn spec() -> TransformerSpec<Js> {
        TransformerSpec::new("JsStringArrayResolver", || Box::new(JsStringArrayResolver::new()))
    }

    fn models(&mut self, tree: &JsTree, root: NodeId) -> Shared<ModelCache> {
        model_cache(&mut self.state, tree, root)
    }

    /// `model_cache(self, root).model`, or `None` with the error noted on the tree.
    fn model(&mut self, tree: &mut JsTree, root: NodeId) -> Option<(Shared<ModelCache>, SharedModel)> {
        let models = self.models(tree, root);
        let model = cached(tree, &models, |c, t| c.model(t))?;
        Some((models, model))
    }

    /// `_resolve_the_variable_turned_by`: resolve the string array held by the variable that the
    /// function holding `lp`, one that counts the turns of a rotation down, is passed first where
    /// it is called.
    fn resolve_the_variable_turned_by(&mut self, tree: &mut JsTree, root: NodeId, lp: NodeId) {
        let Some(rotation) = enclosing_function(tree, lp) else { return };
        let mut call = tree.parent(rotation);
        while let Some(c) = call.filter(|c| matches!(tree.kind(*c), Js::ParenthesizedExpression { .. })) {
            call = tree.parent(c);
        }
        let Some(call) = call else { return };
        let Js::CallExpression { arguments, .. } = tree.kind(call) else { return };
        let Some(&turned) = arguments.first() else { return };
        if matches!(tree.kind(turned), Js::Identifier { .. }) {
            self.resolve_the_variable(tree, root, turned);
        }
    }

    /// `_resolve_the_variable`: resolve the string array held by the variable `read` names, where
    /// one declaration gives it an array of strings.
    fn resolve_the_variable(&mut self, tree: &mut JsTree, root: NodeId, read: NodeId) {
        let Some((_, model)) = self.model(tree, root) else { return };
        let table = {
            let model = model.borrow();
            let Some(binding) = model.resolve(tree, read) else { return };
            let b = &model.arena[binding];
            if b.declarations.len() != 1 {
                return;
            }
            array_variable(tree, tree.parent(b.declarations[0]))
        };
        if let Some(table) = table {
            self.resolve(tree, root, &table);
        }
    }

    /// `_table_as_read`: the string table in the order the accessors read it, or `None` when that
    /// order cannot be established.
    fn table_as_read(
        tree: &mut JsTree,
        model: &SemanticModel,
        array: &StringTable,
        decoders: &Decoders,
        rotation: Option<&RotationIIFE>,
    ) -> Option<RotatedStrings> {
        let Some(rotation) = rotation else { return Some(RotatedStrings { strings: array.strings.clone(), kept: KeptStrings::new() }) };
        if rotation.counted {
            return counted_turns(&array.strings, rotation.target);
        }
        let checksum = extract_checksum_expression(tree, &rotation.body, rotation.target_param.as_deref())?;
        let calls: Vec<NodeId> = tree.walk(checksum).into_iter().filter(|n| matches!(tree.kind(*n), Js::CallExpression { .. })).collect();
        let mut decoder_calls: HashMap<NodeId, AccessorFunction> = HashMap::new();
        for &node in &calls {
            if let Some(accessor) = decoders.called_by(tree, model, node) {
                decoder_calls.insert(node, accessor.clone());
            }
        }
        let parse_int_calls: HashSet<NodeId> = calls
            .iter()
            .copied()
            .filter(|&node| match tree.kind(node) {
                Js::CallExpression { callee: Some(callee), .. } => {
                    tree.kind(*callee).identifier_name() == Some("parseInt") && model.resolve(tree, *callee).is_none()
                }
                _ => false,
            })
            .collect();
        simulate_rotation(tree, &array.strings, checksum, &decoder_calls, &parse_int_calls, rotation.target)
    }

    /// `_is_too_early`: whether `call`, which calls `accessor`, runs before a statement of `scope`
    /// that gives a variable holding it or the `table` its value, or that turns the strings of such
    /// a variable.
    fn is_too_early(
        orders: &mut HashMap<NodeId, Rc<Order>>,
        tree: &JsTree,
        scope: NodeId,
        table: &StringTable,
        rotation: Option<&RotationIIFE>,
        call: NodeId,
        accessor: &AccessorFunction,
    ) -> bool {
        let mut needed: Vec<NodeId> =
            [table.node, accessor.node].into_iter().filter(|part| matches!(tree.kind(*part), Js::VariableDeclarator { .. })).collect();
        if let Some(rotation) = rotation {
            if matches!(tree.kind(table.node), Js::VariableDeclarator { .. }) {
                needed.push(rotation.node);
            }
        }
        if needed.is_empty() {
            return false;
        }
        let order = orders.entry(scope).or_insert_with(|| Rc::new(Order::new(tree, scope))).clone();
        order.runs_before_one_of(tree, call, &needed)
    }

    /// `_resolve`: resolve the accessor calls of the string array `array` holds, among the
    /// statements its holder stands in, and remove what nothing names any longer.
    fn resolve(&mut self, tree: &mut JsTree, root: NodeId, array: &StringTable) {
        if !self.decided.insert(array.node) {
            return;
        }
        let Some((models, model_rc)) = self.model(tree, root) else { return };
        let decided = {
            let model = model_rc.borrow();
            self.decide(tree, &models, &model, array)
        };
        let Some((mut infrastructure, decoders, trusted, replaced)) = decided else { return };
        let Some((models, model_rc)) = self.model(tree, root) else { return };
        let removal = {
            let model = model_rc.borrow();
            let mut inside = nodes_of(tree, &infrastructure);
            if trusted {
                infrastructure.extend(unused_forwarders(tree, &model, &decoders, &inside));
                inside = nodes_of(tree, &infrastructure);
            }
            nothing_outside_spells(tree, &models, &model, &infrastructure, &inside, trusted)
        };
        if frames::settle(tree) {
            return;
        }
        if removal {
            remove_infrastructure(tree, &infrastructure);
            self.mark_changed(tree);
        } else if replaced > 0 {
            self.mark_changed(tree);
        }
    }

    /// The part of `_resolve` up to the replacement of the calls: the infrastructure, the
    /// decoders, whether the string array is trusted, and the number of replaced calls; `None`
    /// where the pass leaves the string array alone.
    fn decide(
        &mut self,
        tree: &mut JsTree,
        models: &Shared<ModelCache>,
        model: &SemanticModel,
        array: &StringTable,
    ) -> Option<(Vec<NodeId>, Decoders, bool, usize)> {
        let scope = statements_beside(tree, array.node)?;
        if model.stands_in_a_with_body(tree, array.node) {
            return None;
        }
        let beside = statements_naming(tree, model, array, scope);
        let accessors = find_accessor_functions(tree, model, &beside, array);
        let rotation = find_rotation_iife(tree, model, &beside, array);
        if accessors.is_empty() && !rotation.as_ref().is_some_and(|r| r.counted) {
            return None;
        }
        let signature = accessor_signature(&accessors);
        let known: Option<RotatedStrings> = tree
            .stash(array.node, CACHE_ATTR)
            .and_then(|stash| stash.downcast::<CachedResolution>().ok())
            .filter(|cache| cache.accessors == signature)
            .map(|cache| cache.table.clone());
        let mut machinery: Vec<NodeId> = vec![array.node];
        machinery.extend(accessors.iter().map(|a| a.node));
        if let Some(rotation) = &rotation {
            machinery.push(rotation.node);
        }
        let inside = nodes_of(tree, &machinery);
        let trusted = known.is_some() || is_unmistakable(tree, model, &accessors, rotation.is_some(), &inside);
        let writes = cached(tree, models, |c, t| c.intrinsic_writes(t))?;
        if !reached_only_from(tree, model, &writes, array, &inside, trusted) {
            return None;
        }
        let decoders = find_decoders(tree, model, &writes, &accessors, trusted);
        if !trusted && !Self::every_call_finds_its_string(tree, models, model, array, &decoders, &inside) {
            return None;
        }
        let table = match known.clone() {
            Some(table) => table,
            None => Self::table_as_read(tree, model, array, &decoders, rotation.as_ref())?,
        };
        if trusted && known.is_none() {
            tree.set_stash(array.node, CACHE_ATTR, Rc::new(CachedResolution { table: table.clone(), accessors: signature }));
        }
        let own_builtins = {
            let cell = RefCell::new(&mut *tree);
            let read = |node: NodeId| -> Option<String> {
                let mut tree = cell.borrow_mut();
                text_of(&mut tree, model, &decoders, &table, node)
            };
            runs_on_its_own_builtins(&writes, &accessors, rotation.as_ref(), &read)
        };
        if !own_builtins {
            return None;
        }
        let mut infrastructure = machinery;
        infrastructure.extend(decoders.alias_declarators.iter().copied());
        let inside = nodes_of(tree, &infrastructure);
        let orders = &mut self.orders;
        let mut too_early =
            |tree: &JsTree, call: NodeId, accessor: &AccessorFunction| Self::is_too_early(orders, tree, scope, array, rotation.as_ref(), call, accessor);
        let replaced = replace_accessor_calls(tree, scope, model, &decoders, &table, &inside, &mut too_early);
        Some((infrastructure, decoders, trusted, replaced))
    }

    /// `_every_call_finds_its_string`: whether each call of the `decoders` that is none of the
    /// nodes `inside` runs after every variable it reads its string through has the value the text
    /// gives it.
    fn every_call_finds_its_string(
        tree: &mut JsTree,
        models: &Shared<ModelCache>,
        model: &SemanticModel,
        array: &StringTable,
        decoders: &Decoders,
        inside: &HashSet<NodeId>,
    ) -> bool {
        let held_by_a_variable = matches!(tree.kind(array.node), Js::VariableDeclarator { .. });
        if held_by_a_variable {
            let mut names: Vec<Option<BindingId>> = vec![declared_by(tree, model, array.node)];
            names.extend(decoders.accessors.keys().map(|b| Some(*b)));
            if names.into_iter().any(|name| name.is_none_or(|n| model.seen_without_its_name(tree, n))) {
                return false;
            }
        }
        let accessors: Vec<(BindingId, AccessorFunction)> = decoders.accessors.iter().map(|(b, a)| (*b, a.clone())).collect();
        for (name, accessor) in accessors {
            let mut needed: Vec<Option<BindingId>> = [array.node, accessor.node]
                .into_iter()
                .filter(|part| matches!(tree.kind(*part), Js::VariableDeclarator { .. }))
                .map(|part| declared_by(tree, model, part))
                .collect();
            if held_by_a_variable && Some(name) != declared_by(tree, model, accessor.node) {
                needed.push(Some(name));
            }
            for call in calls_naming(tree, model, name) {
                if inside.contains(&call) {
                    continue;
                }
                for binding in &needed {
                    let Some(dominance) = cached(tree, models, |c, t| c.dominance(t)) else { return false };
                    if !dominance.binding_established_before(tree, *binding, call) {
                        return false;
                    }
                }
            }
        }
        true
    }
}

impl Transformer<Js> for JsStringArrayResolver {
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

/// `looks_at = (JsFunctionDeclaration, JsFunctionExpression)`.
fn looks_at_functions(kind: &Js) -> bool {
    matches!(kind, Js::FunctionDeclaration { .. } | Js::FunctionExpression { .. })
}

impl UnitTransformer<Js> for JsStringArrayResolver {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    fn looks_at(&self) -> Option<fn(&Js) -> bool> {
        Some(looks_at_functions)
    }

    fn pass_name(&self) -> &'static str {
        "JsStringArrayResolver"
    }

    fn run(&mut self, tree: &mut JsTree, program: NodeId) {
        self.decided = HashSet::new();
        self.orders = HashMap::new();
        if !tree.enter(1) {
            return;
        }
        self.sweep(tree, program);
        tree.leave(1);
    }

    fn look(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !matches!(tree.kind(program), Js::Script { .. }) || !looks_at_functions(tree.kind(unit)) {
            return;
        }
        if !tree.enter(1) {
            return;
        }
        self.look_at_function(tree, program, unit);
        tree.leave(1);
    }
}

impl JsStringArrayResolver {
    /// The body of `look` for a function of a script.
    fn look_at_function(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        let Some((_, model)) = self.model(tree, program) else { return };
        let table = {
            let model = model.borrow();
            model.reading_the_code_below(tree, unit, || array_function(tree, unit))
        };
        if let Some(table) = table {
            model.borrow().noting_the_whole_program();
            self.resolve(tree, program, &table);
            return;
        }
        let read = {
            let model = model.borrow();
            model.reading_the_code_below(tree, unit, || table_read_at_a_shifted_index(tree, unit))
        };
        if let Some(read) = read {
            model.borrow().noting_the_whole_program();
            self.resolve_the_variable(tree, program, read);
            return;
        }
        let counts = {
            let model = model.borrow();
            model.reading_the_code_below(tree, unit, || counts_down_in_a_loop(tree, unit))
        };
        if counts {
            model.borrow().noting_the_whole_program();
            self.resolve_the_variable_turned_by(tree, program, unit);
        }
    }
}

impl JsUnitTransformer for JsStringArrayResolver {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value as Json};

    use super::kits::holders_among;
    use super::templates::recognized_accessor;
    use super::*;
    use crate::scripts::js::analysis::assembly::build_default;
    use crate::scripts::js::keys::testkit::{dec, enc, on_big_stack, parse, rows, Index, Tally};
    use crate::scripts::js::synth::{JsSynthesizer, SynthOptions};

    fn form_name(base64: Base64) -> &'static str {
        if base64 == codec::OWN_BASE64 {
            "own"
        } else if base64 == codec::OWN_BASE64_PADDED {
            "own_padded"
        } else {
            "host"
        }
    }

    fn recognized(tree: &mut JsTree, root: NodeId) -> Json {
        let index = Index::new(tree, root);
        let model = build_default(tree, root);
        frames::settle(tree);
        if tree.take_failure().is_some() {
            return json!("recursion");
        }
        let mut tables = Vec::new();
        for &node in &index.nodes {
            tables.extend(array_function(tree, node));
            tables.extend(array_variable(tree, Some(node)));
        }
        let body = statement_list(tree, Some(root)).unwrap_or_default();
        let mut out = Vec::new();
        for table in tables.iter().take(4) {
            for holder in holders_among(tree, &body) {
                let Some(got) = recognized_accessor(tree, &model, holder, table.node) else { continue };
                out.push(json!([index.at(table.node), index.at(holder), got.encoding.value(), form_name(got.base64), got.cache.value(), index.at(got.offset)]));
            }
        }
        Json::Array(out)
    }

    /// The pass alone (one visit, no pipeline) and `recognized_accessor` against the reference.
    #[test]
    fn pass_vectors() {
        on_big_stack(|| {
            let mut tally = Tally::new("stringarray pass");
            for row in rows("scripts_djs_stringarray_pass") {
                let source = dec(&row["src"]);
                let Some((mut tree, root)) = parse(&source) else { continue };
                frames::set_limit(&mut tree, 10000, 20);
                tally.total += 1;
                let got = recognized(&mut tree, root);
                tally.check("recognized", &row["src"], &row["recognized"], &got);
                let Some((mut tree, root)) = parse(&source) else { continue };
                frames::set_limit(&mut tree, 10000, 20);
                let mut pass = JsStringArrayResolver::default();
                pass.visit(&mut tree, root);
                frames::settle(&mut tree);
                let (out, changed, error) = match tree.take_failure() {
                    None => (enc(&JsSynthesizer::new(SynthOptions::default()).convert(&mut tree, root)), json!(pass.changed()), Json::Null),
                    Some(crate::scripts::base::Failure::Recursion) => (Json::Null, Json::Null, json!("recursion")),
                    Some(_) => (Json::Null, Json::Null, json!("error")),
                };
                tally.total += 1;
                let expected_error = if row["error"].is_null() { Json::Null } else if row["error"] == "recursion" { json!("recursion") } else { json!("error") };
                tally.check("pass", &row["src"], &json!([row["out"], row["changed"], expected_error]), &json!([out, changed, error]));
            }
            tally.finish();
        });
    }
}
