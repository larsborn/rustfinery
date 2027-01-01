//! A port of `refinery.lib.scripts.js.deobfuscation.unused`: remove unreachable function
//! declarations and unused variable assignments.
//!
//! The pass performs seven phases: dead function removal (transitive reachability from the
//! statements that are no function declarations), dead variable removal (assignments to names
//! nothing reads), dead store removal (a write the flow-sensitive liveness proves dead),
//! pseudo-global localization (a script-scope `var` that behaves as one function's local moves
//! into it), redundant global member store removal, discarded completion value removal (the
//! `return` value of a function whose every invocation throws it away), and empty statement
//! removal.
//!
//! Port notes:
//! - A statement list of the reference is a live list object (`set_child_list` splices it), so
//!   every place the reference reads `body` reads the list of the holder anew here.
//! - `self.changed = False` at the start of a sweep is kept as the flag `swept_changed`, which
//!   every edit of the pass sets with the change it announces ([`JsUnusedCodeRemoval::note_change`]);
//!   the cumulative `changed` of the transformer only ever grows, as the reference's `_changed`
//!   ends as the disjunction of every sweep.
//! - The models are read through the cache at each ask; the semantic model is borrowed only for
//!   the length of a question, never across an ask of the cache.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::{IndexMap, IndexSet};

use crate::error::Error;
use crate::scripts::base::modelcache::ModelCache as ModelCacheTrait;
use crate::scripts::base::unitpass::{unit_visit, Due, Reach, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{ListRemoval, NodeId, Shared, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::{model_cache, ModelCache, SharedModel};
use crate::scripts::js::analysis::completion::{definitely_answers_the_completion, reaches_script_completion};
use crate::scripts::js::analysis::dominance::DominanceModel;
use crate::scripts::js::analysis::effects::EffectModel;
use crate::scripts::js::analysis::environment::{GLOBAL_OBJECT_ALIASES, SAME_REALM_GLOBAL_OBJECT_ALIASES};
use crate::scripts::js::analysis::evaluation::walk_scope;
use crate::scripts::js::analysis::liveness::LivenessModel;
use crate::scripts::js::analysis::localization::localization_target;
use crate::scripts::js::analysis::model::{
    annex_b_suppressor_names, enclosing_operator, is_binding_site, is_simple_assignment_target, is_the_this_of_a_script, may_be_global_object_base,
    names_read_in, object_leaves, outside_every_function, strict_at, BindingId, BindingKind, ScopeId, ScopeKind, SemanticModel,
};
use crate::scripts::js::analysis::reaching::ReachingModel;
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::tampering::TamperingModel;
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::builtins::prototype_methods;
use crate::scripts::js::deobfuscation::argwrap::options_of;
use crate::scripts::js::deobfuscation::deadcode::read_established;
use crate::scripts::js::deobfuscation::helpers::{
    access_key, cached, coerces_uninterceptably, collect_identifier_names, denoted_value, extract_literal_value, insert_after_prologue,
    remove_declarator, var_declaration,
};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::model::{object_member_access_runs_accessor, strip_parens, value_is_discarded, Js, JsTree, VarKind};
use crate::scripts::js::options::preserves_script_return;
use crate::scripts::js::strict::{is_bare_string_statement, is_use_strict_directive};
use crate::scripts::js::values::Value;

// ------------------------------------------------------------------------------------------------
// Module-level helpers
// ------------------------------------------------------------------------------------------------

/// The statements a holder of a statement list holds now (`holder.body`).
fn body_of(tree: &JsTree, holder: NodeId) -> Vec<NodeId> {
    match tree.kind(holder) {
        Js::Script { body, .. } | Js::BlockStatement { body, .. } | Js::SwitchCase { body, .. } => body.clone(),
        _ => Vec::new(),
    }
}

/// The name of an identifier.
fn name_of(tree: &JsTree, node: NodeId) -> Option<&str> {
    match tree.kind(node) {
        Js::Identifier { name, .. } => Some(name.as_str()),
        _ => None,
    }
}

/// `_global_alias_read_names`: the global properties `root` reads through the global object.
fn global_alias_read_names(tree: &JsTree, model: &SemanticModel, root: NodeId) -> HashSet<String> {
    let mut names = HashSet::new();
    for node in tree.walk(root) {
        let Js::MemberExpression { object, .. } = tree.kind(node) else { continue };
        let Some(name) = access_key(tree, node) else { continue };
        if is_simple_assignment_target(tree, node) {
            continue;
        }
        if object_leaves(tree, *object, None)
            .into_iter()
            .any(|leaf| may_be_global_object_base(tree, Some(leaf)) || model.may_hold_the_global_object(tree, Some(leaf)))
        {
            names.insert(name);
        }
    }
    names
}

/// `_IDENTITY_OBSERVING_UNARY`.
const IDENTITY_OBSERVING_UNARY: [&str; 3] = ["typeof", "void", "!"];

/// `_IDENTITY_COMPARISONS`.
const IDENTITY_COMPARISONS: [&str; 2] = ["===", "!=="];

/// `_KEYS_HANDING_ON_THE_GLOBAL_OBJECT`: `GLOBAL_OBJECT_ALIASES | PROTOTYPE_METHODS['Object'] |
/// {'parent'}`.
fn hands_on_the_global_object(key: &str) -> bool {
    GLOBAL_OBJECT_ALIASES.contains(key) || prototype_methods("Object").is_some_and(|methods| methods.contains(&key)) || key == "parent"
}

/// `_observes_no_global_property`: whether the position `node` stands in cannot read a property
/// of the global object it denotes.
fn observes_no_global_property(tree: &JsTree, node: NodeId) -> bool {
    let Some(parent) = enclosing_operator(tree, node) else { return is_simple_assignment_target(tree, node) };
    match tree.kind(parent) {
        Js::MemberExpression { object, .. } if strip_parens(tree, *object) == Some(node) => {
            access_key(tree, parent).is_some_and(|key| !hands_on_the_global_object(&key))
        }
        Js::UnaryExpression { operator, operand, .. } => {
            IDENTITY_OBSERVING_UNARY.contains(&operator.as_str()) && strip_parens(tree, *operand) == Some(node)
        }
        Js::BinaryExpression { operator, .. } => IDENTITY_COMPARISONS.contains(&operator.as_str()),
        Js::ConditionalExpression { test, .. } | Js::DoWhileStatement { test, .. } | Js::IfStatement { test, .. } | Js::WhileStatement { test, .. } => {
            strip_parens(tree, *test) == Some(node)
        }
        Js::ForStatement { test, .. } => test.is_some() && strip_parens(tree, *test) == Some(node),
        Js::ExpressionStatement { expression, .. } => strip_parens(tree, *expression) == Some(node),
        _ => is_simple_assignment_target(tree, node),
    }
}

/// `_the_global_object_escapes`: whether the global object itself reaches a position the
/// per-name scans cannot read through.
fn the_global_object_escapes(tree: &JsTree, model: &SemanticModel, root: NodeId) -> bool {
    for node in tree.walk(root) {
        match tree.kind(node) {
            Js::ThisExpression { .. } => {
                if is_the_this_of_a_script(tree, node) && !observes_no_global_property(tree, node) {
                    return true;
                }
            }
            Js::Identifier { name, .. } => {
                if !model.is_reference(tree, node) || observes_no_global_property(tree, node) {
                    continue;
                }
                if GLOBAL_OBJECT_ALIASES.contains(name.as_str()) {
                    match model.resolve(tree, node) {
                        None => return true,
                        Some(binding) if model.arena[binding].kind == BindingKind::ImplicitGlobal => return true,
                        _ => {}
                    }
                }
                if model.names_the_global_object(tree, Some(node)) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// `_plain_assignment`: the assignment `target = value` that `statement` makes as a whole.
fn plain_assignment(tree: &JsTree, statement: NodeId) -> Option<NodeId> {
    let Js::ExpressionStatement { expression: Some(store), .. } = tree.kind(statement) else { return None };
    match tree.kind(*store) {
        Js::AssignmentExpression { operator, .. } if operator == "=" => Some(*store),
        _ => None,
    }
}

/// The `left` and `right` of an assignment.
fn assignment_sides(tree: &JsTree, store: NodeId) -> (Option<NodeId>, Option<NodeId>) {
    match tree.kind(store) {
        Js::AssignmentExpression { left, right, .. } => (*left, *right),
        _ => (None, None),
    }
}

/// `_store_into_a_name`: the store `x = value` into a name that `statement` makes as a whole.
fn store_into_a_name(tree: &JsTree, statement: NodeId) -> Option<NodeId> {
    if !matches!(tree.kind(statement), Js::ExpressionStatement { .. }) {
        return None;
    }
    let store = plain_assignment(tree, statement)?;
    let (left, _) = assignment_sides(tree, store);
    left.filter(|&l| matches!(tree.kind(l), Js::Identifier { .. })).map(|_| store)
}

/// `_plain_store_target`: the name a store of `node` writes, a statement `x = value` or a
/// declarator `var x = value`.
fn plain_store_target(tree: &JsTree, node: NodeId) -> Option<NodeId> {
    if let Js::VariableDeclarator { id, init } = tree.kind(node) {
        return match (id, init) {
            (Some(target), Some(_)) if matches!(tree.kind(*target), Js::Identifier { .. }) => Some(*target),
            _ => None,
        };
    }
    let store = store_into_a_name(tree, node)?;
    assignment_sides(tree, store).0
}

/// `_is_pure_property_write`.
fn is_pure_property_write(tree: &mut JsTree, stmt: NodeId, func_name: &str, removable: &mut dyn FnMut(&mut JsTree, NodeId) -> bool) -> bool {
    if !matches!(tree.kind(stmt), Js::ExpressionStatement { .. }) {
        return false;
    }
    let Some(expr) = plain_assignment(tree, stmt) else { return false };
    let (lhs, right) = assignment_sides(tree, expr);
    let Some(lhs) = lhs else { return false };
    let Js::MemberExpression { object, property, computed, .. } = tree.kind(lhs).clone() else { return false };
    if !object.is_some_and(|o| name_of(tree, o) == Some(func_name)) {
        return false;
    }
    if let Some(right) = right {
        if collect_identifier_names(tree, right).contains(func_name) {
            return false;
        }
        if !removable(tree, right) {
            return false;
        }
    }
    match property {
        Some(property) if computed => removable(tree, property),
        _ => true,
    }
}

/// `_reachable_functions`: the function names transitively reachable from the statements of
/// `body` that are no function declarations, and each unreachable write-only function with the
/// statements that are its only references.
fn reachable_functions(
    tree: &mut JsTree,
    body: &[NodeId],
    functions: &IndexMap<String, NodeId>,
    entrypoints: &HashSet<String>,
    removable: &mut dyn FnMut(&mut JsTree, NodeId) -> bool,
) -> (HashSet<String>, IndexMap<String, Vec<NodeId>>) {
    let mut named: Vec<(NodeId, Rc<HashSet<String>>)> = Vec::new();
    let mut naming: IndexMap<String, Vec<NodeId>> = IndexMap::new();
    for &stmt in body {
        if matches!(tree.kind(stmt), Js::FunctionDeclaration { .. }) {
            continue;
        }
        let names = collect_identifier_names(tree, stmt);
        for name in functions.keys() {
            if names.contains(name) {
                naming.entry(name.clone()).or_default().push(stmt);
            }
        }
        named.push((stmt, names));
    }
    let mut write_only: IndexMap<String, Vec<NodeId>> = IndexMap::new();
    for (name, stmts) in &naming {
        if entrypoints.contains(name) {
            continue;
        }
        let mut all = true;
        for &stmt in stmts {
            if !is_pure_property_write(tree, stmt, name, removable) {
                all = false;
                break;
            }
        }
        if all {
            write_only.insert(name.clone(), stmts.clone());
        }
    }
    let written: HashSet<NodeId> = write_only.values().flatten().copied().collect();
    let mut reachable: HashSet<String> = entrypoints.iter().filter(|name| functions.contains_key(*name)).cloned().collect();
    for (stmt, names) in &named {
        if !written.contains(stmt) {
            reachable.extend(names.iter().filter(|name| functions.contains_key(*name)).cloned());
        }
    }
    let mut frontier: Vec<String> = reachable.iter().cloned().collect();
    while let Some(name) = frontier.pop() {
        let mut spellings = vec![functions[&name]];
        if let Some(stmts) = write_only.get(&name) {
            spellings.extend(stmts.iter().copied());
        }
        for spelling in spellings {
            let names = collect_identifier_names(tree, spelling);
            for ident_name in names.iter() {
                if functions.contains_key(ident_name) && !reachable.contains(ident_name) {
                    reachable.insert(ident_name.clone());
                    frontier.push(ident_name.clone());
                }
            }
        }
    }
    let unreachable_write_only = write_only.into_iter().filter(|(name, _)| !reachable.contains(name)).collect();
    (reachable, unreachable_write_only)
}

/// `_pattern_target_idents`: the identifier targets of a destructuring pattern made of plain
/// identifiers only.
fn pattern_target_idents(tree: &JsTree, left: Option<NodeId>) -> Option<Vec<NodeId>> {
    let left = left?;
    match tree.kind(left) {
        Js::ArrayExpression { elements, .. } | Js::ArrayPattern { elements, .. } => {
            let mut idents = Vec::new();
            for elem in elements {
                let elem = (*elem)?;
                if !matches!(tree.kind(elem), Js::Identifier { .. }) {
                    return None;
                }
                idents.push(elem);
            }
            (!idents.is_empty()).then_some(idents)
        }
        Js::ObjectExpression { properties, .. } | Js::ObjectPattern { properties, .. } => {
            let mut idents = Vec::new();
            for &prop in properties {
                let Js::Property { computed, value, .. } = tree.kind(prop) else { return None };
                if *computed {
                    return None;
                }
                let value = (*value)?;
                if !matches!(tree.kind(value), Js::Identifier { .. }) {
                    return None;
                }
                idents.push(value);
            }
            (!idents.is_empty()).then_some(idents)
        }
        _ => None,
    }
}

/// `_destructuring_target_safe`.
fn destructuring_target_safe(tree: &JsTree, left: Option<NodeId>, right: Option<NodeId>) -> bool {
    let (Some(left), Some(right)) = (left, right) else { return false };
    match tree.kind(left) {
        Js::ArrayExpression { .. } | Js::ArrayPattern { .. } => matches!(tree.kind(right), Js::ArrayExpression { .. }),
        Js::ObjectExpression { .. } | Js::ObjectPattern { .. } => {
            let Js::ObjectExpression { properties, .. } = tree.kind(right) else { return false };
            for &prop in properties {
                match tree.kind(prop) {
                    Js::Property { computed: false, .. } => {}
                    _ => return false,
                }
            }
            !object_member_access_runs_accessor(tree, right)
        }
        _ => false,
    }
}

/// `_stores_the_same_value`.
fn stores_the_same_value(tree: &JsTree, first: NodeId, second: NodeId) -> bool {
    match (tree.kind(first), tree.kind(second)) {
        (Js::Identifier { name: a, .. }, Js::Identifier { name: b, .. }) => a == b,
        (Js::NumericLiteral { value: a, .. }, Js::NumericLiteral { value: b, .. }) => a == b && a.is_sign_negative() == b.is_sign_negative(),
        (Js::NullLiteral { .. }, Js::NullLiteral { .. }) => true,
        (Js::StringLiteral { value: a, .. }, Js::StringLiteral { value: b, .. }) => a.is_some() && a == b,
        (Js::BooleanLiteral { value: a }, Js::BooleanLiteral { value: b }) => a == b,
        _ => false,
    }
}

/// `_right_sides_around`: for each read in `reads` standing in one of the right-hand sides
/// `right_sides`, every candidate right-hand side holding it, the outermost first.
fn right_sides_around(tree: &JsTree, reads: &HashSet<NodeId>, rhs_owner: &HashMap<NodeId, BindingId>, right_sides: &[NodeId]) -> HashMap<NodeId, Vec<NodeId>> {
    let mut nested: HashSet<NodeId> = HashSet::new();
    for &right in right_sides {
        for node in tree.walk(right) {
            if node != right && rhs_owner.contains_key(&node) {
                nested.insert(node);
            }
        }
    }
    let mut around: HashMap<NodeId, Vec<NodeId>> = HashMap::new();
    for &right in right_sides {
        if nested.contains(&right) {
            continue;
        }
        let mut pending: Vec<(NodeId, Vec<NodeId>)> = vec![(right, vec![right])];
        while let Some((node, holding)) = pending.pop() {
            if reads.contains(&node) {
                around.insert(node, holding.clone());
            }
            for child in tree.children(node) {
                if rhs_owner.contains_key(&child) {
                    let mut more = holding.clone();
                    more.push(child);
                    pending.push((child, more));
                } else {
                    pending.push((child, holding.clone()));
                }
            }
        }
    }
    around
}

/// `_GlobalMemberStore`.
struct GlobalMemberStore {
    key: String,
    value: NodeId,
    base: NodeId,
}

/// `_global_member_store_form`: the member written, the value stored and the base read of
/// `stmt` where it has the form of a store-class statement.
fn global_member_store_form(tree: &JsTree, stmt: NodeId) -> Option<(NodeId, NodeId, NodeId)> {
    if !matches!(tree.kind(stmt), Js::ExpressionStatement { .. }) {
        return None;
    }
    let expr = plain_assignment(tree, stmt)?;
    let (left, right) = assignment_sides(tree, expr);
    let target = strip_parens(tree, left)?;
    let value = strip_parens(tree, right)?;
    let Js::MemberExpression { object, .. } = tree.kind(target) else { return None };
    if !matches!(
        tree.kind(value),
        Js::Identifier { .. } | Js::StringLiteral { .. } | Js::NumericLiteral { .. } | Js::BooleanLiteral { .. } | Js::NullLiteral { .. }
    ) {
        return None;
    }
    let base = strip_parens(tree, *object)?;
    if !name_of(tree, base).is_some_and(|name| SAME_REALM_GLOBAL_OBJECT_ALIASES.contains(name)) {
        return None;
    }
    access_key(tree, target)?;
    Some((target, value, base))
}

/// `_holds_two_global_member_stores`.
fn holds_two_global_member_stores(tree: &JsTree, body: &[NodeId]) -> bool {
    body.iter().filter(|&&stmt| global_member_store_form(tree, stmt).is_some()).take(2).count() == 2
}

/// `_CodeDue`: the code of the units due in one sweep, walked once at its start.
#[derive(Default)]
struct CodeDue {
    lists: HashMap<NodeId, Vec<NodeId>>,
    stores: HashMap<NodeId, Vec<NodeId>>,
    finished: Vec<(NodeId, NodeId)>,
}

impl CodeDue {
    /// `_CodeDue.of`.
    fn of(tree: &JsTree, program: NodeId, due: &[NodeId]) -> CodeDue {
        let mut code = CodeDue::default();
        let wanted: HashSet<NodeId> = due.iter().copied().collect();
        if !wanted.contains(&program) {
            return code;
        }
        let is_unit = MODEL_UNITS.is_unit;
        let kinds = MODEL_UNITS.nested_kind;
        let mut stack: Vec<(NodeId, NodeId, bool)> = vec![(program, program, false)];
        while let Some((node, unit, finished)) = stack.pop() {
            if finished {
                if matches!(tree.kind(node), Js::BlockStatement { .. }) {
                    code.finished.push((unit, node));
                }
                continue;
            }
            match tree.kind(node) {
                Js::Script { .. } | Js::BlockStatement { .. } => code.lists.entry(unit).or_default().push(node),
                Js::ExpressionStatement { .. } | Js::VariableDeclarator { .. } => code.stores.entry(unit).or_default().push(node),
                _ => {}
            }
            stack.push((node, unit, true));
            let top = node == program;
            for child in tree.children(node).into_iter().rev() {
                if (top || kinds(tree.kind(child))) && is_unit(tree, child) {
                    if wanted.contains(&child) {
                        stack.push((child, child, false));
                    }
                    continue;
                }
                stack.push((child, unit, false));
            }
        }
        code.finished.push((program, program));
        code
    }
}

// ------------------------------------------------------------------------------------------------
// The judgments the stages share
// ------------------------------------------------------------------------------------------------

/// `_is_removable`: whether evaluating `node` can be dropped without losing an observable
/// effect.
fn is_removable(tree: &mut JsTree, cache: &Shared<ModelCache>, node: NodeId, defunct: Option<&HashSet<String>>) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let answer = match cached(tree, cache, |c, tree| c.effects(tree)) {
        None => false,
        Some(effects) => {
            let mut member_safe = |tree: &mut JsTree, member: NodeId| member_read_ok(tree, cache, &effects, member);
            let mut established_call = |tree: &mut JsTree, call: NodeId| unused_call_established(tree, cache, call);
            let mut established_read = |tree: &mut JsTree, node: NodeId| read_established(tree, cache, node);
            effects.is_side_effect_free(
                tree,
                node,
                defunct,
                Some(&mut member_safe),
                Some(&mut established_call),
                true,
                true,
                Some(&mut established_read),
                true,
            )
        }
    };
    tree.leave(1);
    answer
}

/// `_call_established`: whether a pure call may be dropped.
fn unused_call_established(tree: &mut JsTree, cache: &Shared<ModelCache>, call: NodeId) -> bool {
    let Some(effects) = cached(tree, cache, |c, tree| c.effects(tree)) else { return false };
    effects.call_clearable(
        tree,
        call,
        &mut |tree: &mut JsTree, name: BindingId| {
            cached(tree, cache, |c, tree| c.reaching(tree)).is_some_and(|r| r.dominance.binding_established_before(tree, Some(name), call))
        },
        &mut |tree: &mut JsTree, binding: BindingId| cached(tree, cache, |c, tree| c.reaching(tree)).is_some_and(|r| r.dominance.past_dead_zone(tree, binding, call)),
        Some(&mut |tree: &mut JsTree| cached(tree, cache, |c, tree| c.trust_at(tree, call))),
    )
}

/// `_member_read_ok`.
fn member_read_ok(tree: &mut JsTree, cache: &Shared<ModelCache>, effects: &EffectModel, member: NodeId) -> bool {
    let mut established = |tree: &mut JsTree, binding: BindingId, member: NodeId| alias_established(tree, cache, binding, member);
    effects.member_read_getter_free(tree, member, Some(&mut established))
}

/// `_alias_established`.
fn alias_established(tree: &mut JsTree, cache: &Shared<ModelCache>, binding: BindingId, member: NodeId) -> bool {
    let base = match tree.kind(member) {
        Js::MemberExpression { object, .. } => *object,
        _ => None,
    };
    let Some(base) = base else { return false };
    let Some(reaching) = cached(tree, cache, |c, tree| c.reaching(tree)) else { return false };
    reaching.holds_its_value_at(tree, binding, base)
}

/// `_owns`: whether removing dead assignments to `binding` is the responsibility of the variable
/// scope `scope`.
fn owns(model: &SemanticModel, scope: ScopeId, binding: Option<BindingId>) -> bool {
    let Some(binding) = binding else { return false };
    let b = &model.arena[binding];
    b.kind == BindingKind::ImplicitGlobal || b.scope == scope
}

/// `_is_var_scope_root`.
fn is_var_scope_root(tree: &JsTree, parent: NodeId) -> bool {
    match tree.kind(parent) {
        Js::Script { .. } => true,
        Js::BlockStatement { .. } => tree.parent(parent).is_some_and(|p| tree.kind(p).is_function()),
        _ => false,
    }
}

/// `_at_or_below`: whether `unit` is `holder` or a unit nested in it.
fn at_or_below(model: &SemanticModel, unit: NodeId, holder: Option<NodeId>) -> bool {
    let units = model.units();
    let mut cursor = Some(unit);
    while let Some(c) = cursor {
        if Some(c) == holder {
            return true;
        }
        cursor = units.holding(c);
    }
    false
}

/// `_in_one_of`.
fn in_one_of(tree: &JsTree, node: NodeId, members: &HashSet<NodeId>, holder: Option<NodeId>) -> bool {
    let mut cursor = Some(node);
    while let Some(c) = cursor {
        if members.contains(&c) {
            return true;
        }
        if Some(c) == holder {
            return false;
        }
        cursor = tree.parent(c);
    }
    false
}

/// `_may_give_the_script_its_value`.
fn may_give_the_script_its_value(tree: &JsTree, block: NodeId) -> bool {
    outside_every_function(tree, block) && !strict_at(tree, block)
}

// ------------------------------------------------------------------------------------------------
// The pass
// ------------------------------------------------------------------------------------------------

/// `JsUnusedCodeRemoval`: remove function declarations that are never referenced from live code,
/// and remove assignments to variables that are never read in the outer scope.
#[derive(Default)]
pub struct JsUnusedCodeRemoval {
    state: TransformerState,
    units: UnitState<Js>,
    cache: Option<Shared<ModelCache>>,
    epoch: u64,
    /// `self.changed` within one sweep, which the reference resets at the start of each.
    swept_changed: bool,
}

impl JsUnusedCodeRemoval {
    pub fn new() -> Self {
        Self::default()
    }

    /// `self.changed = True`.
    fn note_change(&mut self, tree: &mut JsTree) {
        self.swept_changed = true;
        self.mark_changed(tree);
    }

    fn shared(&self) -> Shared<ModelCache> {
        self.cache.clone().expect("the cache is set at the start of a sweep")
    }

    fn model(&self, tree: &mut JsTree) -> Option<SharedModel> {
        cached(tree, &self.shared(), |c, tree| c.model(tree))
    }

    fn effects(&self, tree: &mut JsTree) -> Option<Rc<EffectModel>> {
        cached(tree, &self.shared(), |c, tree| c.effects(tree))
    }

    fn liveness(&self, tree: &mut JsTree) -> Option<Rc<LivenessModel>> {
        cached(tree, &self.shared(), |c, tree| c.liveness(tree))
    }

    fn reaching(&self, tree: &mut JsTree) -> Option<Rc<ReachingModel>> {
        cached(tree, &self.shared(), |c, tree| c.reaching(tree))
    }

    fn dominance(&self, tree: &mut JsTree) -> Option<Rc<DominanceModel>> {
        cached(tree, &self.shared(), |c, tree| c.dominance(tree))
    }

    fn tampering(&self, tree: &mut JsTree) -> Option<Rc<TamperingModel>> {
        cached(tree, &self.shared(), |c, tree| c.tampering(tree))
    }

    fn removable(&self, tree: &mut JsTree, node: NodeId, defunct: Option<&HashSet<String>>) -> bool {
        is_removable(tree, &self.shared(), node, defunct)
    }

    /// `ListRemoval.remove`, an error noted on the tree.
    fn list_remove(tree: &mut JsTree, lists: &mut ListRemoval, node: NodeId) -> bool {
        match lists.remove(tree, node) {
            Ok(removed) => removed,
            Err(error) => {
                tree.fail_with(error);
                false
            }
        }
    }

    /// `ListRemoval.apply`, an error noted on the tree.
    fn list_apply(tree: &mut JsTree, lists: &mut ListRemoval) -> bool {
        match lists.apply(tree) {
            Ok(changed) => changed,
            Err(error) => {
                tree.fail_with(error);
                false
            }
        }
    }

    /// `run`: sweep the units due until a sweep changes nothing, each sweep holding the models of
    /// the tree it started on.
    fn run_sweeps(&mut self, tree: &mut JsTree, program: NodeId) {
        if !matches!(tree.kind(program), Js::Script { .. }) {
            return;
        }
        loop {
            self.swept_changed = false;
            let due = self.due(tree, program);
            if tree.failed() {
                return;
            }
            self.epoch = tree.tree_version(program);
            let cache = model_cache(&mut self.state, tree, program);
            let held = cache.clone();
            let result = cache.pinned(tree, |tree| {
                held.with(|c| c.warm(tree, &["liveness"]))?;
                let effects = held.with(|c| c.effects(tree))?;
                if effects.code_may_rebind_a_global_name(tree) {
                    held.with(|c| c.tampering(tree))?;
                }
                self.cache = Some(held.clone());
                self.sweep_once(tree, program, &due.order);
                Ok(())
            });
            if let Err(error) = result {
                tree.fail_with(error);
            }
            if tree.failed() || !self.swept_changed {
                break;
            }
        }
    }

    /// `_sweep`: one sweep over the units `due` of `program`.
    fn sweep_once(&mut self, tree: &mut JsTree, program: NodeId, due: &[NodeId]) {
        if !tree.enter(1) {
            return;
        }
        self.sweep_inner(tree, program, due);
        tree.leave(1);
    }

    fn sweep_inner(&mut self, tree: &mut JsTree, program: NodeId, due: &[NodeId]) {
        let code = CodeDue::of(tree, program, due);
        let discarded_values = self.remove_discarded_completions(tree, due);
        if tree.failed() {
            return;
        }
        self.remove_stores_of_undefined(tree, due, &code);
        if tree.failed() {
            return;
        }
        self.remove_dead_stores(tree, due, &code);
        if tree.failed() {
            return;
        }
        self.remove_redundant_global_stores(tree, due, &code);
        if tree.failed() {
            return;
        }
        self.remove_empty_statements(tree, due, &code);
        self.localize_pseudo_globals(tree, due);
        if tree.failed() {
            return;
        }
        let mut placed: HashMap<NodeId, bool> = HashMap::new();
        let mut index = 0;
        while index < code.finished.len() {
            let unit = code.finished[index].0;
            let mut end = index;
            while end < code.finished.len() && code.finished[end].0 == unit {
                end += 1;
            }
            let epoch = self.epoch;
            let holders: Vec<NodeId> =
                code.finished[index..end].iter().map(|&(_, holder)| holder).filter(|&holder| tree.attached_since(holder, epoch, Some(&mut placed))).collect();
            index = end;
            if holders.is_empty() {
                continue;
            }
            self.looking(tree, unit, |pass, tree| {
                for holder in holders {
                    if tree.failed() {
                        break;
                    }
                    pass.process_body(tree, holder);
                }
            });
            if tree.failed() {
                return;
            }
        }
        self.state_discarded_values(tree, program, discarded_values);
    }

    /// `_standing`: the units of `due` that the tree still holds.
    fn standing(&self, tree: &JsTree, due: &[NodeId]) -> Vec<NodeId> {
        due.iter().copied().filter(|&unit| tree.attached_since(unit, self.epoch, None)).collect()
    }

    /// `_own_lists`: every statement list the code of `unit` runs in order that the tree still
    /// holds.
    fn own_lists(&self, tree: &JsTree, unit: NodeId, code: &CodeDue) -> Vec<Vec<NodeId>> {
        let mut placed: HashMap<NodeId, bool> = HashMap::new();
        let mut out = Vec::new();
        for &holder in code.lists.get(&unit).map(|l| l.as_slice()).unwrap_or(&[]) {
            if tree.attached_since(holder, self.epoch, Some(&mut placed)) {
                out.push(body_of(tree, holder));
            }
        }
        out
    }

    /// `_remove_stores_of_undefined`: drop `x = undefined` where the `var` it stores holds
    /// `undefined` already.
    fn remove_stores_of_undefined(&mut self, tree: &mut JsTree, due: &[NodeId], code: &CodeDue) {
        let Some(_) = self.model(tree) else { return };
        let Some(dominance) = self.dominance(tree) else { return };
        let mut removals: Vec<NodeId> = Vec::new();
        for unit in self.standing(tree, due) {
            let stores: Vec<(NodeId, NodeId)> = self
                .own_lists(tree, unit, code)
                .into_iter()
                .flatten()
                .filter_map(|statement| store_into_a_name(tree, statement).map(|store| (statement, store)))
                .collect();
            if stores.is_empty() {
                continue;
            }
            self.looking(tree, unit, |pass, tree| {
                for (statement, store) in stores {
                    if tree.failed() {
                        break;
                    }
                    if pass.stores_undefined_needlessly(tree, statement, store, &dominance) {
                        removals.push(statement);
                    }
                }
            });
            if tree.failed() {
                return;
            }
        }
        let removals: Vec<NodeId> = removals.into_iter().filter(|&s| tree.parent(s).is_some()).collect();
        self.remove_all(tree, removals);
    }

    /// `_stores_undefined_needlessly`.
    fn stores_undefined_needlessly(&mut self, tree: &mut JsTree, statement: NodeId, store: NodeId, dominance: &DominanceModel) -> bool {
        let (target, right) = assignment_sides(tree, store);
        let Some(target) = target else { return false };
        let Some(shared) = self.model(tree) else { return false };
        let cache = self.shared();
        let value = {
            let model = shared.borrow();
            let mut uninterceptable = |tree: &mut JsTree, converted: &Value| {
                let effects = cached(tree, &cache, |c, tree| c.effects(tree));
                coerces_uninterceptably(tree, effects.as_deref(), converted)
            };
            denoted_value(tree, right, &model, &mut uninterceptable, None, None)
        };
        if !matches!(value, Some(Value::Undefined)) {
            return false;
        }
        let model = shared.borrow();
        let Some(binding) = model.resolve(tree, target) else { return false };
        if model.arena[binding].kind != BindingKind::Var || !model.dynamic_references(tree, binding, None).is_empty() || model.reflection_can_reach(tree, binding) {
            return false;
        }
        let scope = model.arena[binding].scope;
        let mut owner = tree.parent(statement);
        if let Some(o) = owner {
            if matches!(tree.kind(o), Js::BlockStatement { .. }) && tree.parent(o).is_some_and(|p| tree.kind(p).is_function()) {
                owner = tree.parent(o);
            }
        }
        let s = &model.arena[scope];
        if owner != Some(s.node) || !(s.kind == ScopeKind::Function || (s.kind == ScopeKind::Script && model.file_kind().scopes_declarations_to_the_file())) {
            return false;
        }
        let Some(sites) = model.binding_value_sites(tree, Some(binding)) else { return false };
        let others: Vec<NodeId> = sites.into_iter().filter(|&site| site != target).collect();
        !others.is_empty() && others.iter().all(|&site| dominance.runs_before(tree, statement, site))
    }

    /// `_remove_dead_stores`: drop writes whose stored value the flow-sensitive liveness proves
    /// dead while the binding is still read elsewhere.
    fn remove_dead_stores(&mut self, tree: &mut JsTree, due: &[NodeId], code: &CodeDue) {
        let mut lists = ListRemoval::new();
        let mut kept_for_effect: Vec<NodeId> = Vec::new();
        let mut cleared: Vec<NodeId> = Vec::new();
        let mut placed: HashMap<NodeId, bool> = HashMap::new();
        for unit in self.standing(tree, due) {
            let epoch = self.epoch;
            let mut stores: Vec<(NodeId, NodeId)> = Vec::new();
            for &node in code.stores.get(&unit).map(|l| l.as_slice()).unwrap_or(&[]) {
                if let Some(target) = plain_store_target(tree, node) {
                    if tree.attached_since(node, epoch, Some(&mut placed)) {
                        stores.push((node, target));
                    }
                }
            }
            if stores.is_empty() {
                continue;
            }
            self.looking(tree, unit, |pass, tree| {
                for (node, target) in stores {
                    if tree.failed() {
                        break;
                    }
                    if !pass.is_flow_dead_store(tree, target) {
                        continue;
                    }
                    if let Js::VariableDeclarator { init, .. } = tree.kind(node) {
                        if let Some(init) = *init {
                            if pass.removable(tree, init, None) {
                                cleared.push(node);
                            }
                        }
                        continue;
                    }
                    let expression = match tree.kind(node) {
                        Js::ExpressionStatement { expression, .. } => *expression,
                        _ => None,
                    };
                    let right = expression.and_then(|e| assignment_sides(tree, e).1);
                    match right {
                        Some(right) if !pass.removable(tree, right, None) => kept_for_effect.push(node),
                        _ => {
                            Self::list_remove(tree, &mut lists, node);
                        }
                    }
                }
            });
            if tree.failed() {
                return;
            }
        }
        if Self::list_apply(tree, &mut lists) {
            self.note_change(tree);
        }
        self.keep_for_effect(tree, kept_for_effect);
        for decl in cleared {
            tree.set_child(decl, "init", None);
            self.note_change(tree);
        }
    }

    /// `_is_flow_dead_store`.
    fn is_flow_dead_store(&mut self, tree: &mut JsTree, write: NodeId) -> bool {
        let Some(liveness) = self.liveness(tree) else { return false };
        if !liveness.is_dead_store(tree, write) {
            return false;
        }
        let Some(shared) = self.model(tree) else { return false };
        let model = shared.borrow();
        let binding = model.binding_of(tree, write).or_else(|| model.resolve(tree, write));
        binding.is_some_and(|b| model.arena[b].is_read())
    }

    /// `_remove_redundant_global_stores`: drop a store to a member of the global object whose
    /// value an earlier store in the same unbroken run of such stores already left there.
    fn remove_redundant_global_stores(&mut self, tree: &mut JsTree, due: &[NodeId], code: &CodeDue) {
        let mut removals: Vec<NodeId> = Vec::new();
        for unit in self.standing(tree, due) {
            let bodies: Vec<Vec<NodeId>> = self.own_lists(tree, unit, code).into_iter().filter(|body| holds_two_global_member_stores(tree, body)).collect();
            if bodies.is_empty() {
                continue;
            }
            self.looking(tree, unit, |pass, tree| {
                let mut found: Vec<NodeId> = Vec::new();
                for body in &bodies {
                    found.extend(pass.redundant_global_stores_in(tree, body));
                }
                if !found.is_empty() {
                    if let Some(effects) = pass.effects(tree) {
                        if effects.global_pristine() {
                            removals.extend(found);
                        }
                    }
                }
            });
            if tree.failed() {
                return;
            }
        }
        self.remove_all(tree, removals);
    }

    /// `_redundant_global_stores_in`.
    fn redundant_global_stores_in(&mut self, tree: &mut JsTree, body: &[NodeId]) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut stored: IndexMap<String, NodeId> = IndexMap::new();
        let mut bases_read: HashSet<String> = HashSet::new();
        for &stmt in body {
            let Some(store) = self.global_member_store(tree, stmt) else {
                stored.clear();
                bases_read.clear();
                continue;
            };
            stored.retain(|_, held| name_of(tree, *held) != Some(store.key.as_str()));
            let base_name = name_of(tree, store.base).unwrap_or_default().to_string();
            let duplicate = match stored.get(&store.key) {
                Some(&held) if stores_the_same_value(tree, held, store.value) => {
                    bases_read.contains(&base_name) || {
                        let Some(shared) = self.model(tree) else { return out };
                        let throws = shared.borrow().read_may_throw(tree, store.base);
                        !throws
                    }
                }
                _ => false,
            };
            if duplicate {
                out.push(stmt);
            } else {
                stored.insert(store.key, store.value);
                bases_read.insert(base_name);
            }
        }
        out
    }

    /// `_global_member_store`.
    fn global_member_store(&mut self, tree: &mut JsTree, stmt: NodeId) -> Option<GlobalMemberStore> {
        let (target, value, base) = global_member_store_form(tree, stmt)?;
        let shared = self.model(tree)?;
        let key = shared.borrow().global_alias_member_name(tree, target)?;
        Some(GlobalMemberStore { key, value, base })
    }

    /// `_remove_discarded_completions`: drop the value of the `return` ending the body of a
    /// function whose every invocation throws its completion value away. Answers the `return`s
    /// that become the statement of their expression at the end of the sweep.
    fn remove_discarded_completions(&mut self, tree: &mut JsTree, due: &[NodeId]) -> Vec<NodeId> {
        let mut removals: Vec<NodeId> = Vec::new();
        let mut statements: Vec<NodeId> = Vec::new();
        for function in self.standing(tree, due) {
            if !tree.kind(function).is_function() {
                continue;
            }
            let Some(body) = tree.kind(function).function_body() else { continue };
            let Js::BlockStatement { body: list, .. } = tree.kind(body) else { continue };
            let Some(&node) = list.last() else { continue };
            if !matches!(tree.kind(node), Js::ReturnStatement { argument: Some(_) }) {
                continue;
            }
            let verdict = self.looking(tree, function, |pass, tree| pass.discarded_completion(tree, function, node));
            if tree.failed() {
                return Vec::new();
            }
            match verdict {
                None => {}
                Some(true) => removals.push(node),
                Some(false) => statements.push(node),
            }
        }
        self.remove_all(tree, removals);
        statements
    }

    /// `_discarded_completion`: `None` where the `return` stays, `Some(true)` where its value
    /// costs nothing and it goes, `Some(false)` where it becomes the statement of its expression.
    fn discarded_completion(&mut self, tree: &mut JsTree, function: NodeId, node: NodeId) -> Option<bool> {
        if !tree.enter(1) {
            return None;
        }
        let answer = self.discarded_completion_inner(tree, function, node);
        tree.leave(1);
        answer
    }

    fn discarded_completion_inner(&mut self, tree: &mut JsTree, function: NodeId, node: NodeId) -> Option<bool> {
        let Js::ReturnStatement { argument: Some(argument) } = tree.kind(node) else { return None };
        let argument = *argument;
        let cache = self.shared();
        if tree.kind(function).function_is_async() {
            let shared = self.model(tree)?;
            let model = shared.borrow();
            let mut uninterceptable = |tree: &mut JsTree, converted: &Value| {
                let effects = cached(tree, &cache, |c, tree| c.effects(tree));
                coerces_uninterceptably(tree, effects.as_deref(), converted)
            };
            match denoted_value(tree, Some(argument), &model, &mut uninterceptable, None, None) {
                Some(value) if !value.is_object() => {}
                _ => return None,
            }
        }
        let removable = self.removable(tree, argument, None);
        if !removable && !strip_parens(tree, Some(argument)).is_some_and(|a| matches!(tree.kind(a), Js::AssignmentExpression { .. })) {
            return None;
        }
        {
            let shared = self.model(tree)?;
            let model = shared.borrow();
            if let Some(names) = model.function_names(tree, function) {
                for name in names.bindings(&model.arena) {
                    let b = &model.arena[name];
                    if b.exported {
                        return None;
                    }
                    match model.arena.var_scope(b.scope) {
                        None => return None,
                        Some(owner) if model.arena[owner].kind == ScopeKind::Script => return None,
                        _ => {}
                    }
                }
            }
        }
        let tampering = self.tampering(tree)?;
        let preserves = preserves_script_return(options_of(&self.state));
        let shared = self.model(tree)?;
        let root = shared.borrow().root;
        let mut goes_nowhere = |tree: &mut JsTree, node: NodeId| value_goes_nowhere(tree, node, preserves, root);
        if !tampering.every_invocation_discards_the_value(tree, function, &mut goes_nowhere) {
            return None;
        }
        Some(removable)
    }

    /// `_state_discarded_values`: put the expression of each `return` in `returns` in a statement
    /// of its own.
    fn state_discarded_values(&mut self, tree: &mut JsTree, root: NodeId, returns: Vec<NodeId>) {
        for node in returns {
            let Js::ReturnStatement { argument: Some(argument) } = tree.kind(node) else { continue };
            let argument = *argument;
            if tree.tree_root(node) != root {
                continue;
            }
            let statement = tree.add(Js::ExpressionStatement { expression: Some(argument), directive: false });
            if tree.replace_in_parent(node, statement) {
                self.note_change(tree);
            }
        }
    }

    /// `_remove_empty_statements`: drop an empty statement, an empty block and a `debugger`
    /// statement standing in a statement list. Asks the model nothing, and opens no look.
    fn remove_empty_statements(&mut self, tree: &mut JsTree, due: &[NodeId], code: &CodeDue) {
        let mut removals: Vec<NodeId> = Vec::new();
        for unit in self.standing(tree, due) {
            for body in self.own_lists(tree, unit, code) {
                for stmt in body {
                    match tree.kind(stmt) {
                        Js::EmptyStatement { .. } | Js::DebuggerStatement { .. } => removals.push(stmt),
                        Js::BlockStatement { body, terminated: true } if body.is_empty() => {
                            let node = tree.node(stmt);
                            if !tree.parent(stmt).is_some_and(|p| matches!(tree.kind(p), Js::LabeledStatement { .. }))
                                && node.leading_comments.is_empty()
                                && node.trailing_comments.is_empty()
                            {
                                removals.push(stmt);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        self.remove_all(tree, removals);
    }

    /// `_remove_all`: remove every one of `statements` from the list holding it, each list
    /// edited once.
    fn remove_all(&mut self, tree: &mut JsTree, statements: Vec<NodeId>) {
        let mut lists = ListRemoval::new();
        for stmt in statements {
            Self::list_remove(tree, &mut lists, stmt);
        }
        if Self::list_apply(tree, &mut lists) {
            self.note_change(tree);
        }
    }

    /// `_localize_pseudo_globals`: relocate a script-scope `var`, or a name no declaration binds,
    /// that behaves as one function's local into that function.
    fn localize_pseudo_globals(&mut self, tree: &mut JsTree, due: &[NodeId]) {
        let mut relocations: Vec<(NodeId, Vec<String>)> = Vec::new();
        let mut declarators: Vec<NodeId> = Vec::new();
        let mut order: HashMap<BindingId, usize> = HashMap::new();
        for function in self.standing(tree, due) {
            if !tree.kind(function).is_function() {
                continue;
            }
            let Some(body) = tree.kind(function).function_body() else { continue };
            if !matches!(tree.kind(body), Js::BlockStatement { .. }) {
                continue;
            }
            let mut taken: Vec<BindingId> = Vec::new();
            self.looking(tree, function, |pass, tree| {
                for binding in pass.names_of_the_script_in(tree, function) {
                    if tree.failed() {
                        break;
                    }
                    if let Some(sites) = pass.sites_taken_into(tree, function, binding) {
                        taken.push(binding);
                        declarators.extend(sites);
                    }
                }
            });
            if tree.failed() {
                return;
            }
            if taken.is_empty() {
                continue;
            }
            let Some(shared) = self.model(tree) else { return };
            let model = shared.borrow();
            if taken.len() > 1 {
                if order.is_empty() {
                    let scope = model.arena[taken[0]].scope;
                    order.extend(model.arena[scope].bindings.values().enumerate().map(|(index, &binding)| (binding, index)));
                }
                if let Some(&missing) = taken.iter().find(|b| !order.contains_key(b)) {
                    drop(model);
                    tree.fail_with(Error::Key(format!("{:?}", missing)));
                    return;
                }
                taken.sort_by_key(|b| order[b]);
            }
            relocations.push((body, taken.iter().map(|&b| model.arena[b].name.clone()).collect()));
        }
        if relocations.is_empty() {
            return;
        }
        for declarator in declarators {
            remove_declarator(tree, declarator);
        }
        for (body, names) in relocations {
            let declaration = var_declaration(tree, &names);
            insert_after_prologue(tree, body, vec![declaration]);
        }
        self.note_change(tree);
    }

    /// `_names_of_the_script_in`: every binding of the script's scope the code of `function`
    /// references.
    fn names_of_the_script_in(&mut self, tree: &mut JsTree, function: NodeId) -> Vec<BindingId> {
        let Some(shared) = self.model(tree) else { return Vec::new() };
        let model = shared.borrow();
        let root_scope = model.root_scope;
        model.bindings_referenced_in(tree, function).into_iter().filter(|&b| model.arena[b].scope == root_scope).collect()
    }

    /// `_sites_taken_into`: where `binding` moves into `function` from, or `None`.
    fn sites_taken_into(&mut self, tree: &mut JsTree, function: NodeId, binding: BindingId) -> Option<Vec<NodeId>> {
        let liveness = self.liveness(tree)?;
        if liveness.pseudo_local_owner(tree, binding) != Some(function) {
            return None;
        }
        let reaching = self.reaching(tree)?;
        if localization_target(tree, &liveness, &reaching, binding) != Some(function) {
            return None;
        }
        let shared = self.model(tree)?;
        let model = shared.borrow();
        if model.arena[binding].kind == BindingKind::ImplicitGlobal {
            return Some(Vec::new());
        }
        model.declarators_of(tree, binding).filter(|sites| !sites.is_empty())
    }

    /// `_reflection_reachable`: whether code this pass cannot read could name `binding`.
    fn reflection_reachable(&mut self, tree: &mut JsTree, binding: Option<BindingId>) -> bool {
        let Some(binding) = binding else { return false };
        let Some(shared) = self.model(tree) else { return false };
        let (seen, implicit, name) = {
            let model = shared.borrow();
            let b = &model.arena[binding];
            (model.seen_without_its_name(tree, binding), b.kind == BindingKind::ImplicitGlobal, b.name.clone())
        };
        if seen {
            return true;
        }
        if implicit {
            let Some(effects) = self.effects(tree) else { return false };
            if effects.installed_under(&name) {
                return true;
            }
        }
        let reached = shared.borrow().reached_from_outside(tree, binding);
        reached
    }

    /// `_process_body`.
    fn process_body(&mut self, tree: &mut JsTree, parent: NodeId) {
        if !tree.enter(1) {
            return;
        }
        let removed_functions = self.remove_dead_functions(tree, parent);
        let (mut dead_variables, preserved) = self.remove_dead_variables(tree, parent, &removed_functions);
        let defunct: HashSet<String> = removed_functions.union(&dead_variables).cloned().collect();
        let destructured = self.remove_dead_destructuring(tree, parent, &defunct);
        dead_variables.extend(destructured);
        if matches!(tree.kind(parent), Js::Script { .. }) {
            let properties = self.remove_dead_global_properties(tree, parent, &dead_variables);
            dead_variables.extend(properties);
        }
        self.remove_empty_declarators(tree, parent, &HashSet::new());
        let defunct: HashSet<String> = removed_functions.union(&dead_variables).cloned().collect();
        self.remove_dead_expressions(tree, parent, defunct, &preserved);
        tree.leave(1);
    }

    /// `_remove_dead_functions`.
    fn remove_dead_functions(&mut self, tree: &mut JsTree, parent: NodeId) -> HashSet<String> {
        if tree.failed() {
            return HashSet::new();
        }
        let body = body_of(tree, parent);
        let mut functions: IndexMap<String, NodeId> = IndexMap::new();
        for &stmt in &body {
            if let Js::FunctionDeclaration { id: Some(id), .. } = tree.kind(stmt) {
                if let Some(name) = name_of(tree, *id) {
                    functions.insert(name.to_string(), stmt);
                }
            }
        }
        if functions.is_empty() {
            return HashSet::new();
        }
        let mut roots = self.host_entrypoints(tree, &functions);
        if !matches!(tree.kind(parent), Js::Script { .. }) {
            roots.extend(self.referenced_outside(tree, parent, &body, &functions));
        }
        roots.extend(self.seen_without_their_names(tree, &functions));
        let cache = self.shared();
        let mut removable = |tree: &mut JsTree, node: NodeId| is_removable(tree, &cache, node, None);
        let (reachable, write_only_stmts) = reachable_functions(tree, &body, &functions, &roots, &mut removable);
        let mut unreachable: Vec<String> = functions.keys().filter(|name| !reachable.contains(*name)).cloned().collect();
        if unreachable.is_empty() || tree.failed() {
            return HashSet::new();
        }
        if matches!(tree.kind(parent), Js::BlockStatement { .. }) && may_give_the_script_its_value(tree, parent) {
            let Some(shared) = self.model(tree) else { return HashSet::new() };
            let root = shared.borrow().root;
            unreachable.retain(|name| !reaches_script_completion(tree, functions[name], root));
            if unreachable.is_empty() {
                return HashSet::new();
            }
        }
        let mut lists = ListRemoval::new();
        for name in &unreachable {
            Self::list_remove(tree, &mut lists, functions[name]);
            for &stmt in write_only_stmts.get(name).map(|s| s.as_slice()).unwrap_or(&[]) {
                Self::list_remove(tree, &mut lists, stmt);
            }
        }
        if Self::list_apply(tree, &mut lists) {
            self.note_change(tree);
        }
        unreachable.into_iter().collect()
    }

    /// `_referenced_outside`: which of `functions` the model resolves a reference to from
    /// outside the statement list `body`.
    fn referenced_outside(&mut self, tree: &mut JsTree, parent: NodeId, body: &[NodeId], functions: &IndexMap<String, NodeId>) -> HashSet<String> {
        let Some(shared) = self.model(tree) else { return HashSet::new() };
        let model = shared.borrow();
        let holder = model.unit_of(tree, parent);
        let members: HashSet<NodeId> = body.iter().copied().collect();
        let mut walked: Option<HashSet<NodeId>> = None;
        let mut placed: HashMap<NodeId, bool> = HashMap::new();
        let mut names: HashSet<String> = HashSet::new();
        for (name, &func) in functions {
            let Js::FunctionDeclaration { id: Some(id), .. } = tree.kind(func) else { continue };
            let id = *id;
            if !matches!(tree.kind(id), Js::Identifier { .. }) {
                continue;
            }
            let Some(binding) = model.binding_of(tree, id) else { continue };
            if model.annex_b_copy_observed(tree, func) {
                names.insert(name.clone());
                continue;
            }
            let references = model.references(tree, binding, None);
            if references.is_empty() {
                continue;
            }
            let units = model.units_of_the_references_of(tree, binding);
            for reference in references {
                if !tree.attached_since(reference, self.epoch, Some(&mut placed)) {
                    continue;
                }
                let outside = match units.get(&reference) {
                    Some(&unit) => !at_or_below(&model, unit, holder) || !in_one_of(tree, reference, &members, holder),
                    None => {
                        let walked = walked.get_or_insert_with(|| body.iter().flat_map(|&stmt| tree.walk(stmt)).collect());
                        !walked.contains(&reference)
                    }
                };
                if outside {
                    names.insert(name.clone());
                    break;
                }
            }
        }
        names
    }

    /// `_host_entrypoints`: which of `functions` code outside the file calls.
    fn host_entrypoints(&mut self, tree: &mut JsTree, functions: &IndexMap<String, NodeId>) -> HashSet<String> {
        let Some(shared) = self.model(tree) else { return HashSet::new() };
        let model = shared.borrow();
        let mut names = HashSet::new();
        for (name, &func) in functions {
            let Js::FunctionDeclaration { id: Some(id), .. } = tree.kind(func) else { continue };
            if !matches!(tree.kind(*id), Js::Identifier { .. }) {
                continue;
            }
            if let Some(binding) = model.binding_of(tree, *id) {
                if model.called_from_outside(tree, binding) {
                    names.insert(name.clone());
                }
            }
        }
        names
    }

    /// `_seen_without_their_names`: which of `functions` code sees in a way no spelling of their
    /// name shows.
    fn seen_without_their_names(&mut self, tree: &mut JsTree, functions: &IndexMap<String, NodeId>) -> HashSet<String> {
        let Some(shared) = self.model(tree) else { return HashSet::new() };
        let model = shared.borrow();
        let mut names = HashSet::new();
        for (name, &func) in functions {
            let Js::FunctionDeclaration { id: Some(id), .. } = tree.kind(func) else { continue };
            if !matches!(tree.kind(*id), Js::Identifier { .. }) {
                continue;
            }
            if let Some(binding) = model.binding_of(tree, *id) {
                if model.seen_without_its_name(tree, binding) {
                    names.insert(name.clone());
                }
            }
        }
        names
    }

    /// `_remove_dead_variables`: remove simple assignments whose target is never read. Answers
    /// the dead target names and the statements kept for their side effects.
    fn remove_dead_variables(&mut self, tree: &mut JsTree, parent: NodeId, defunct: &HashSet<String>) -> (HashSet<String>, HashSet<NodeId>) {
        if tree.failed() || !is_var_scope_root(tree, parent) {
            return (HashSet::new(), HashSet::new());
        }
        let Some(shared) = self.model(tree) else { return (HashSet::new(), HashSet::new()) };
        let Some(scope) = shared.borrow().scope_of(parent) else {
            tree.fail_with(Error::Value("AssertionError".into()));
            return (HashSet::new(), HashSet::new());
        };
        let mut stores: IndexMap<BindingId, Vec<NodeId>> = IndexMap::new();
        for node in walk_scope(tree, parent, false) {
            if !matches!(tree.kind(node), Js::ExpressionStatement { .. }) {
                continue;
            }
            let Some(expr) = plain_assignment(tree, node) else { continue };
            let Some(target) = assignment_sides(tree, expr).0.filter(|&t| matches!(tree.kind(t), Js::Identifier { .. })) else { continue };
            let binding = shared.borrow().resolve(tree, target);
            let Some(binding) = binding else { continue };
            if self.reflection_reachable(tree, Some(binding)) {
                continue;
            }
            let model = shared.borrow();
            if owns(&model, scope, Some(binding)) || model.arena[binding].is_dead() {
                stores.entry(binding).or_default().push(node);
            }
        }
        if stores.is_empty() || tree.failed() {
            return (HashSet::new(), HashSet::new());
        }
        let mut lists = ListRemoval::new();
        let (dead, removable) = self.dead_store_bindings(tree, &stores, defunct, &mut lists);
        if dead.is_empty() || tree.failed() {
            return (HashSet::new(), HashSet::new());
        }
        let mut preserved: IndexSet<NodeId> = IndexSet::new();
        let mut eliminated: Vec<BindingId> = Vec::new();
        for &binding in stores.keys().filter(|b| dead.contains(*b)) {
            let mut fully = true;
            let mut removed: HashSet<NodeId> = HashSet::new();
            for &stmt in &stores[&binding] {
                let expr = match tree.kind(stmt) {
                    Js::ExpressionStatement { expression, .. } => *expression,
                    _ => None,
                };
                let (left, right) = expr.map(|e| assignment_sides(tree, e)).unwrap_or((None, None));
                if right.is_none() || removable.get(&stmt).copied().unwrap_or(false) {
                    if Self::list_remove(tree, &mut lists, stmt) {
                        removed.extend(left);
                    } else {
                        fully = false;
                    }
                } else {
                    preserved.insert(stmt);
                    removed.extend(left);
                }
            }
            if fully && self.every_store_goes(tree, binding, &removed) {
                eliminated.push(binding);
            }
        }
        let (names, declared) = {
            let model = shared.borrow();
            let names: HashSet<String> = eliminated.iter().map(|&b| model.arena[b].name.clone()).collect();
            let declared: HashSet<NodeId> = eliminated.iter().flat_map(|&b| model.declarations_of(b)).collect();
            (names, declared)
        };
        if Self::list_apply(tree, &mut lists) {
            self.note_change(tree);
        }
        self.keep_for_effect(tree, preserved.iter().copied().collect());
        self.remove_empty_declarators(tree, parent, &declared);
        (names, preserved.into_iter().collect())
    }

    /// `_every_store_goes`.
    fn every_store_goes(&mut self, tree: &mut JsTree, binding: BindingId, removed: &HashSet<NodeId>) -> bool {
        let Some(shared) = self.model(tree) else { return false };
        let model = shared.borrow();
        model.writes_of(binding).into_iter().filter(|&w| matches!(tree.kind(w), Js::Identifier { .. })).all(|w| removed.contains(&w))
            && !model.a_dynamic_reference_may_store(tree, binding)
    }

    /// `_dead_store_bindings`: from candidate bindings mapped to their assignments, the dead
    /// ones, and whether each assignment's right-hand side is removable.
    fn dead_store_bindings(
        &mut self,
        tree: &mut JsTree,
        stores: &IndexMap<BindingId, Vec<NodeId>>,
        defunct: &HashSet<String>,
        lists: &mut ListRemoval,
    ) -> (HashSet<BindingId>, HashMap<NodeId, bool>) {
        let candidates: Vec<BindingId> = stores.keys().copied().collect();
        let mut rhs_owner: HashMap<NodeId, BindingId> = HashMap::new();
        let mut rhs_names: HashMap<NodeId, Rc<HashSet<String>>> = HashMap::new();
        let mut right_sides: Vec<NodeId> = Vec::new();
        let mut all_statements: Vec<NodeId> = Vec::new();
        let mut right_of: HashMap<NodeId, NodeId> = HashMap::new();
        for (&binding, statements) in stores {
            for &stmt in statements {
                all_statements.push(stmt);
                let expr = match tree.kind(stmt) {
                    Js::ExpressionStatement { expression, .. } => *expression,
                    _ => None,
                };
                if let Some(expr) = expr {
                    if let Js::AssignmentExpression { right: Some(right), .. } = tree.kind(expr) {
                        let right = *right;
                        rhs_owner.insert(right, binding);
                        right_sides.push(right);
                        right_of.insert(stmt, right);
                        let names = collect_identifier_names(tree, right);
                        rhs_names.insert(stmt, names);
                    }
                }
            }
        }
        let mut in_a_list: HashSet<NodeId> = HashSet::new();
        for &stmt in &all_statements {
            match lists.owning_list(tree, stmt) {
                Ok(Some(_)) => {
                    in_a_list.insert(stmt);
                }
                Ok(None) => {}
                Err(error) => {
                    tree.fail_with(error);
                    return (HashSet::new(), HashMap::new());
                }
            }
        }
        let Some(shared) = self.model(tree) else { return (HashSet::new(), HashMap::new()) };
        let reads: HashMap<BindingId, Vec<NodeId>> = {
            let model = shared.borrow();
            candidates.iter().map(|&b| (b, model.reads_of(b))).collect()
        };
        let all_reads: HashSet<NodeId> = reads.values().flatten().copied().collect();
        let around = right_sides_around(tree, &all_reads, &rhs_owner, &right_sides);
        let mut placed: HashMap<NodeId, bool> = HashMap::new();
        let mut gone: HashSet<NodeId> = HashSet::new();
        for &binding in &candidates {
            for &read in &reads[&binding] {
                if !around.contains_key(&read) && !tree.attached_since(read, self.epoch, Some(&mut placed)) {
                    gone.insert(read);
                }
            }
        }
        let mut live: HashSet<BindingId> = HashSet::new();
        let mut removable: HashMap<NodeId, bool> = HashMap::new();
        let mut rhs_verdicts: HashMap<NodeId, bool> = HashMap::new();
        let mut pending: Vec<NodeId> = all_statements.clone();
        let names_of: HashMap<BindingId, String> = {
            let model = shared.borrow();
            candidates.iter().map(|&b| (b, model.arena[b].name.clone())).collect()
        };
        loop {
            let assumed_dead: HashSet<BindingId> = candidates.iter().copied().filter(|b| !live.contains(b)).collect();
            let mut defunct_now: HashSet<String> = defunct.clone();
            defunct_now.extend(assumed_dead.iter().map(|b| names_of[b].clone()));
            for &stmt in &pending {
                if let Some(&right) = right_of.get(&stmt) {
                    let verdict = self.removable(tree, right, Some(&defunct_now));
                    removable.insert(stmt, verdict);
                    rhs_verdicts.insert(right, verdict && in_a_list.contains(&stmt));
                }
                if tree.failed() {
                    return (HashSet::new(), HashMap::new());
                }
            }
            let mut grown: HashSet<BindingId> = live.clone();
            for &binding in candidates.iter().filter(|b| !live.contains(b)) {
                for &read in &reads[&binding] {
                    if gone.contains(&read) {
                        continue;
                    }
                    let holding = around.get(&read).map(|h| h.as_slice()).unwrap_or(&[]);
                    if holding.is_empty() || rhs_owner[&holding[0]] == binding {
                        grown.insert(binding);
                        break;
                    }
                    if !holding.iter().any(|right| assumed_dead.contains(&rhs_owner[right]) && rhs_verdicts.get(right).copied().unwrap_or(false)) {
                        grown.insert(binding);
                        break;
                    }
                }
            }
            let newly_live: HashSet<BindingId> = grown.difference(&live).copied().collect();
            if newly_live.is_empty() {
                break;
            }
            live = grown;
            let newly_names: HashSet<&String> = newly_live.iter().map(|b| &names_of[b]).collect();
            pending = all_statements
                .iter()
                .copied()
                .filter(|stmt| rhs_names.get(stmt).is_some_and(|names| names.iter().any(|n| newly_names.contains(n))))
                .collect();
        }
        (candidates.into_iter().filter(|b| !live.contains(b)).collect(), removable)
    }

    /// `_remove_dead_destructuring`: remove destructuring-assignment statements whose every target
    /// the variable scope owns, that are never read, and whose right-hand side is side-effect-free.
    fn remove_dead_destructuring(&mut self, tree: &mut JsTree, parent: NodeId, defunct: &HashSet<String>) -> HashSet<String> {
        if tree.failed() || !is_var_scope_root(tree, parent) {
            return HashSet::new();
        }
        let Some(shared) = self.model(tree) else { return HashSet::new() };
        let Some(scope) = shared.borrow().scope_of(parent) else {
            tree.fail_with(Error::Value("AssertionError".into()));
            return HashSet::new();
        };
        let mut candidates: Vec<(NodeId, Vec<BindingId>, bool)> = Vec::new();
        for node in walk_scope(tree, parent, false) {
            if !matches!(tree.kind(node), Js::ExpressionStatement { .. }) {
                continue;
            }
            let Some(expr) = plain_assignment(tree, node) else { continue };
            let (left, right) = assignment_sides(tree, expr);
            let Some(targets) = pattern_target_idents(tree, left) else { continue };
            let bindings: Vec<Option<BindingId>> = {
                let model = shared.borrow();
                targets.iter().map(|&t| model.resolve(tree, t)).collect()
            };
            if bindings.iter().any(|&b| !owns(&shared.borrow(), scope, b)) {
                continue;
            }
            let mut reachable = false;
            for &binding in &bindings {
                if self.reflection_reachable(tree, binding) {
                    reachable = true;
                    break;
                }
            }
            if reachable {
                continue;
            }
            let Some(right) = right else { continue };
            if !self.removable(tree, right, Some(defunct)) {
                continue;
            }
            if !destructuring_target_safe(tree, left, Some(right)) {
                continue;
            }
            let owned: Vec<BindingId> = bindings.into_iter().flatten().collect();
            let writes_a_global = {
                let model = shared.borrow();
                owned.iter().any(|&b| model.arena[b].kind == BindingKind::ImplicitGlobal)
            };
            candidates.push((node, owned, writes_a_global));
        }
        if candidates.is_empty() || tree.failed() {
            return HashSet::new();
        }
        let read_in_scope = names_read_in(tree, parent);
        let mut lists = ListRemoval::new();
        let mut removed: IndexSet<BindingId> = IndexSet::new();
        for (stmt, targets, writes_a_global) in candidates {
            let read_names = if writes_a_global { shared.borrow().names_read_in_the_program(tree) } else { read_in_scope.clone() };
            if targets.iter().any(|&t| read_names.contains(&shared.borrow().arena[t].name)) {
                continue;
            }
            if !Self::list_remove(tree, &mut lists, stmt) {
                continue;
            }
            removed.extend(targets);
        }
        let declared: Vec<(String, Vec<NodeId>)> = {
            let model = shared.borrow();
            removed.iter().map(|&b| (model.arena[b].name.clone(), model.declarations_of(b))).collect()
        };
        if !Self::list_apply(tree, &mut lists) {
            return HashSet::new();
        }
        let removed_names: HashSet<&String> = declared.iter().map(|(name, _)| name).collect();
        let still_written: HashSet<String> = tree
            .walk(parent)
            .into_iter()
            .filter_map(|node| match tree.kind(node) {
                Js::Identifier { name, .. } if removed_names.contains(name) && is_simple_assignment_target(tree, node) => Some(name.clone()),
                _ => None,
            })
            .collect();
        let dead: Vec<&(String, Vec<NodeId>)> = declared.iter().filter(|(name, _)| !still_written.contains(name)).collect();
        if !dead.is_empty() {
            let dead_declarations: HashSet<NodeId> = dead.iter().flat_map(|(_, decls)| decls.iter().copied()).collect();
            self.remove_empty_declarators(tree, parent, &dead_declarations);
        }
        self.note_change(tree);
        dead.into_iter().map(|(name, _)| name.clone()).collect()
    }

    /// `_remove_dead_global_properties`: remove global-property write statements whose property
    /// name is never referenced anywhere in the script.
    fn remove_dead_global_properties(&mut self, tree: &mut JsTree, parent: NodeId, defunct: &HashSet<String>) -> HashSet<String> {
        if tree.failed() {
            return HashSet::new();
        }
        let Some(effects) = self.effects(tree) else { return HashSet::new() };
        if !effects.global_pristine() {
            return HashSet::new();
        }
        let Some(shared) = self.model(tree) else { return HashSet::new() };
        let mut write_stmts: IndexMap<String, Vec<NodeId>> = IndexMap::new();
        {
            let model = shared.borrow();
            for node in walk_scope(tree, parent, false) {
                if !matches!(tree.kind(node), Js::ExpressionStatement { .. }) {
                    continue;
                }
                let Some(expr) = plain_assignment(tree, node) else { continue };
                let Some(lhs) = assignment_sides(tree, expr).0 else { continue };
                let Js::MemberExpression { object, computed, .. } = tree.kind(lhs) else { continue };
                if *computed {
                    continue;
                }
                let Some(object) = *object else { continue };
                if !name_of(tree, object).is_some_and(|name| SAME_REALM_GLOBAL_OBJECT_ALIASES.contains(name)) || model.read_may_throw(tree, object) {
                    continue;
                }
                if let Some(name) = model.global_alias_member_name(tree, lhs) {
                    write_stmts.entry(name).or_default().push(node);
                }
            }
            if write_stmts.is_empty() {
                return HashSet::new();
            }
            if the_global_object_escapes(tree, &model, parent) {
                return HashSet::new();
            }
        }
        let alias_reads = global_alias_read_names(tree, &shared.borrow(), parent);
        let mut bare_refs: HashSet<String> = HashSet::new();
        for node in tree.walk(parent) {
            let Js::Identifier { name, .. } = tree.kind(node) else { continue };
            if !write_stmts.contains_key(name) || is_binding_site(tree, node) {
                continue;
            }
            if let Some(p) = tree.parent(node) {
                if let Js::MemberExpression { property, computed, .. } = tree.kind(p) {
                    if *property == Some(node) && !*computed {
                        continue;
                    }
                }
            }
            bare_refs.insert(name.clone());
        }
        let preserves = preserves_script_return(options_of(&self.state));
        let mut lists = ListRemoval::new();
        let mut kept_for_effect: Vec<NodeId> = Vec::new();
        let mut dead: HashSet<String> = HashSet::new();
        for (name, stmts) in &write_stmts {
            if alias_reads.contains(name) || bare_refs.contains(name) {
                continue;
            }
            if shared.borrow().host_reaches_global(tree, name) {
                continue;
            }
            if preserves && stmts.iter().any(|&stmt| reaches_script_completion(tree, stmt, parent)) {
                continue;
            }
            dead.insert(name.clone());
            for &stmt in stmts {
                let right = match tree.kind(stmt) {
                    Js::ExpressionStatement { expression: Some(expr), .. } => match tree.kind(*expr) {
                        Js::AssignmentExpression { right, .. } => Some(*right),
                        _ => None,
                    },
                    _ => None,
                };
                let goes = match right {
                    None | Some(None) => true,
                    Some(Some(right)) => {
                        let both: HashSet<String> = defunct.union(&dead).cloned().collect();
                        self.removable(tree, right, Some(&both))
                    }
                };
                if goes {
                    Self::list_remove(tree, &mut lists, stmt);
                } else {
                    kept_for_effect.push(stmt);
                }
            }
        }
        if Self::list_apply(tree, &mut lists) {
            self.note_change(tree);
        }
        self.keep_for_effect(tree, kept_for_effect);
        dead
    }

    /// `_keep_for_effect`: replace each of `stores` by the value it stores.
    fn keep_for_effect(&mut self, tree: &mut JsTree, stores: Vec<NodeId>) {
        for stmt in stores {
            let right = match tree.kind(stmt) {
                Js::ExpressionStatement { expression: Some(expr), .. } => assignment_sides(tree, *expr).1,
                _ => None,
            };
            tree.set_child(stmt, "expression", right);
            self.note_change(tree);
        }
    }

    /// `_remove_dead_expressions`: remove standalone expression statements that are
    /// side-effect-free given the set of known-removed names, discovering orphan functions.
    fn remove_dead_expressions(&mut self, tree: &mut JsTree, parent: NodeId, mut defunct: HashSet<String>, preserved: &HashSet<NodeId>) {
        if tree.failed() {
            return;
        }
        let body = body_of(tree, parent);
        let mut functions: IndexMap<String, NodeId> = IndexMap::new();
        for &stmt in &body {
            if let Js::FunctionDeclaration { id: Some(id), .. } = tree.kind(stmt) {
                if let Some(name) = name_of(tree, *id) {
                    if !defunct.contains(name) {
                        functions.insert(name.to_string(), stmt);
                    }
                }
            }
        }
        if !functions.is_empty() && !preserved.is_empty() {
            let mut stmt_names: HashMap<NodeId, Rc<HashSet<String>>> = HashMap::new();
            for &stmt in &body {
                if !matches!(tree.kind(stmt), Js::FunctionDeclaration { .. }) {
                    let names = collect_identifier_names(tree, stmt);
                    stmt_names.insert(stmt, names);
                }
            }
            let mut clears: HashMap<String, bool> = HashMap::new();
            let mut extended = true;
            while extended {
                extended = false;
                let entries: Vec<(String, NodeId)> = functions.iter().map(|(n, &f)| (n.clone(), f)).collect();
                for (name, func) in entries {
                    if defunct.contains(&name) {
                        continue;
                    }
                    let mut referencing: Vec<NodeId> = Vec::new();
                    let mut broke = false;
                    for &stmt in &body_of(tree, parent) {
                        if matches!(tree.kind(stmt), Js::FunctionDeclaration { .. }) {
                            continue;
                        }
                        if !stmt_names.get(&stmt).is_some_and(|names| names.contains(&name)) {
                            continue;
                        }
                        let expression = match tree.kind(stmt) {
                            Js::ExpressionStatement { expression, .. } => *expression,
                            _ => None,
                        };
                        if !preserved.contains(&stmt)
                            || !matches!(tree.kind(stmt), Js::ExpressionStatement { .. })
                            || expression.is_none_or(|e| matches!(tree.kind(e), Js::AssignmentExpression { .. }))
                        {
                            broke = true;
                            break;
                        }
                        referencing.push(stmt);
                    }
                    if broke || referencing.is_empty() {
                        continue;
                    }
                    let mut assumed_pure = defunct.clone();
                    let Some(effects) = self.effects(tree) else { return };
                    if effects.summary_of(func).is_pure() {
                        if !clears.contains_key(&name) {
                            let clear = self.each_call_clears(tree, &name, &referencing);
                            clears.insert(name.clone(), clear);
                        }
                        if clears[&name] {
                            assumed_pure.insert(name.clone());
                        }
                    }
                    let mut all = true;
                    for &stmt in &referencing {
                        let expression = match tree.kind(stmt) {
                            Js::ExpressionStatement { expression, .. } => *expression,
                            _ => None,
                        };
                        if !expression.is_some_and(|e| self.removable(tree, e, Some(&assumed_pure))) {
                            all = false;
                            break;
                        }
                    }
                    if tree.failed() {
                        return;
                    }
                    if all {
                        defunct.insert(name);
                        extended = true;
                    }
                }
            }
        }
        let statements = body_of(tree, parent);
        let last_answer: i64 =
            (0..statements.len()).rev().find(|&index| definitely_answers_the_completion(tree, statements[index])).map(|i| i as i64).unwrap_or(-1);
        let mut lists = ListRemoval::new();
        let mut prologue_intact = true;
        for (index, &stmt) in statements.iter().enumerate() {
            if self.dead_expression_may_go(tree, stmt, &statements, index, (index as i64) < last_answer, prologue_intact, &defunct) {
                Self::list_remove(tree, &mut lists, stmt);
            } else {
                prologue_intact = prologue_intact && is_bare_string_statement(tree, stmt);
            }
            if tree.failed() {
                return;
            }
        }
        for name in &defunct {
            if let Some(&function) = functions.get(name) {
                Self::list_remove(tree, &mut lists, function);
            }
        }
        if Self::list_apply(tree, &mut lists) {
            self.note_change(tree);
        }
    }

    /// `_each_call_clears`: whether every call of `name` in `statements` may be cleared where it
    /// stands.
    fn each_call_clears(&mut self, tree: &mut JsTree, name: &str, statements: &[NodeId]) -> bool {
        let cache = self.shared();
        for &stmt in statements {
            for node in tree.walk(stmt) {
                let Js::CallExpression { callee: Some(callee), .. } = tree.kind(node) else { continue };
                if name_of(tree, *callee) == Some(name) && !unused_call_established(tree, &cache, node) {
                    return false;
                }
            }
        }
        true
    }

    /// `_dead_expression_may_go`.
    #[allow(clippy::too_many_arguments)]
    fn dead_expression_may_go(
        &mut self,
        tree: &mut JsTree,
        stmt: NodeId,
        statements: &[NodeId],
        index: usize,
        answered_behind: bool,
        prologue_intact: bool,
        defunct: &HashSet<String>,
    ) -> bool {
        let Js::ExpressionStatement { expression, .. } = tree.kind(stmt) else { return false };
        let Some(expression) = *expression else { return false };
        if let Js::AssignmentExpression { left, .. } = tree.kind(expression) {
            let target = strip_parens(tree, *left);
            let Some(target) = target.filter(|&t| matches!(tree.kind(t), Js::MemberExpression { .. })) else { return false };
            let Some(effects) = self.effects(tree) else { return false };
            if !effects.store_unobserved(tree, target) {
                return false;
            }
        }
        if is_use_strict_directive(tree, stmt) {
            return false;
        }
        if !answered_behind {
            if preserves_script_return(options_of(&self.state)) {
                return false;
            }
            if !matches!(extract_literal_value(tree, expression), Some(Value::Undefined)) {
                return false;
            }
        }
        if !self.removable(tree, expression, Some(defunct)) {
            return false;
        }
        !(prologue_intact
            && !is_bare_string_statement(tree, stmt)
            && index + 1 < statements.len()
            && is_bare_string_statement(tree, statements[index + 1]))
    }

    /// `_remove_empty_declarators`: remove `var X;` declarators whose binding is wholly
    /// unreferenced. `dead` holds the declarations of the bindings found dead while removing their
    /// assignments.
    fn remove_empty_declarators(&mut self, tree: &mut JsTree, parent: NodeId, dead: &HashSet<NodeId>) {
        if tree.failed() {
            return;
        }
        let Some(shared) = self.model(tree) else { return };
        let file_kind = shared.borrow().file_kind();
        let mut lists = ListRemoval::new();
        for stmt in body_of(tree, parent) {
            let Js::VariableDeclaration { declarations, kind } = tree.kind(stmt).clone() else { continue };
            let load_bearing: HashSet<String> =
                if matches!(kind, VarKind::Let | VarKind::Const) { annex_b_suppressor_names(tree, stmt, file_kind, None) } else { HashSet::new() };
            let mut dropped: Vec<NodeId> = Vec::new();
            for &decl in &declarations {
                if self.empty_declarator_may_go(tree, decl, &load_bearing, dead) {
                    dropped.push(decl);
                }
            }
            if tree.failed() {
                return;
            }
            if dropped.is_empty() {
                continue;
            }
            if dropped.len() == declarations.len() {
                Self::list_remove(tree, &mut lists, stmt);
                continue;
            }
            for decl in dropped {
                Self::list_remove(tree, &mut lists, decl);
            }
        }
        if Self::list_apply(tree, &mut lists) {
            self.note_change(tree);
        }
    }

    /// `_empty_declarator_may_go`.
    fn empty_declarator_may_go(&mut self, tree: &mut JsTree, decl: NodeId, load_bearing: &HashSet<String>, dead: &HashSet<NodeId>) -> bool {
        let Js::VariableDeclarator { id: Some(id), init } = tree.kind(decl).clone() else { return false };
        let Some(name) = name_of(tree, id) else { return false };
        if load_bearing.contains(name) {
            return false;
        }
        let Some(shared) = self.model(tree) else { return false };
        let binding = shared.borrow().binding_of(tree, id);
        if self.reflection_reachable(tree, binding) {
            return false;
        }
        let (stores_elsewhere, unreferenced) = {
            let model = shared.borrow();
            let unreferenced = binding.is_some_and(|b| model.reads_of(b).is_empty() && model.writes_of(b).is_empty());
            (model.stores_elsewhere(tree, id), unreferenced)
        };
        if stores_elsewhere {
            return false;
        }
        match init {
            None => dead.contains(&id) || unreferenced,
            Some(init) => unreferenced && self.removable(tree, init, None),
        }
    }
}

/// `_value_goes_nowhere`: whether the value of `node` is thrown away.
fn value_goes_nowhere(tree: &mut JsTree, node: NodeId, preserves: bool, root: NodeId) -> bool {
    if !value_is_discarded(tree, node) {
        return false;
    }
    if !preserves {
        return true;
    }
    match enclosing_operator(tree, node) {
        Some(statement) if matches!(tree.kind(statement), Js::ExpressionStatement { .. }) => !reaches_script_completion(tree, statement, root),
        _ => true,
    }
}

impl Transformer<Js> for JsUnusedCodeRemoval {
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

impl UnitTransformer<Js> for JsUnusedCodeRemoval {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn reach(&self) -> Reach {
        Reach::NESTED
    }

    fn pass_name(&self) -> &'static str {
        "JsUnusedCodeRemoval"
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    fn run(&mut self, tree: &mut JsTree, program: NodeId) {
        if !tree.enter(1) {
            return;
        }
        self.run_sweeps(tree, program);
        tree.leave(1);
    }

    fn look_at_each(&mut self, _tree: &mut JsTree, _program: NodeId, _due: &Due) {
        // The run of the pass is its own (`run`): it never makes the sweep of the base.
    }
}

impl JsUnitTransformer for JsUnusedCodeRemoval {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution, ReadKind::OneFunction])
    }
}

/// The differential replay of the five passes of the group (`temp/djs/gen/unused_vectors.py`):
/// each pass run alone on a parsed snippet, as the reference's tests do.
#[cfg(test)]
pub(crate) mod tests {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::rc::Rc;

    use serde_json::{json, Value as Json};

    use crate::scripts::base::{Failure, Transformer};
    use crate::scripts::js::keys::testkit::{self, dec, Tally};
    use crate::scripts::js::model::Js;
    use crate::scripts::js::options::{DeobfuscationOptions, ExecutionModel};
    use crate::scripts::js::synth::JsSynthesizer;

    fn options_named(name: &str) -> Option<Rc<dyn std::any::Any>> {
        let options = match name {
            "none" => return None,
            "module" => DeobfuscationOptions { execution: ExecutionModel::Module, ..Default::default() },
            "preserve" => DeobfuscationOptions { preserve_script_return: true, ..Default::default() },
            other => panic!("unknown option set {}", other),
        };
        Some(Rc::new(options))
    }

    fn make(kind: &str) -> Box<dyn Transformer<Js>> {
        match kind {
            "unused" => Box::new(super::JsUnusedCodeRemoval::default()),
            "deadcode" => Box::new(crate::scripts::js::deobfuscation::deadcode::JsDeadCodeElimination::default()),
            "singleuse" => Box::new(crate::scripts::js::deobfuscation::singleuse::JsSingleUseFunctionInliner::default()),
            "antidbg" => Box::new(crate::scripts::js::deobfuscation::antidbg::JsRemoveSelfDefending::default()),
            "debugtrap" => Box::new(crate::scripts::js::deobfuscation::debugtrap::JsRemoveDebuggerTrap::default()),
            other => panic!("unknown pass {}", other),
        }
    }

    fn run_alone(kind: &str, source: &str, option: &str) -> (Json, bool) {
        let Some((mut tree, root)) = testkit::parse(source) else {
            return (json!({"x": "error", "t": "parse"}), false);
        };
        crate::scripts::js::frames::set_limit(&mut tree, 10000, 40);
        let mut pass = make(kind);
        pass.state_mut().options = options_named(option);
        pass.visit(&mut tree, root);
        crate::scripts::js::frames::settle(&mut tree);
        if let Some(failure) = tree.take_failure() {
            let name = match failure {
                Failure::Recursion => "RecursionError".to_string(),
                Failure::Error(error) => error.python_name().to_string(),
            };
            return (json!({"x": "error", "t": name}), false);
        }
        let changed = pass.changed();
        let out = JsSynthesizer::default().convert(&mut tree, root);
        (json!(out), changed)
    }

    /// Replays the rows of the pass `kind` (`unused`, `deadcode`, `singleuse`, `antidbg`,
    /// `debugtrap`); a panic of the port counts as a failing row.
    pub(crate) fn replay(kind: &'static str) {
        testkit::on_big_stack(move || {
            let mut tally = Tally::new(kind);
            for row in testkit::rows("scripts_djs_unused") {
                if row["k"] != kind {
                    continue;
                }
                let src = dec(&row["src"]);
                let option = row["opt"].as_str().unwrap().to_string();
                let input = json!([row["src"], option]);
                tally.total += 1;
                let ran = catch_unwind(AssertUnwindSafe(|| run_alone(kind, &src, &option)));
                let (out, changed) = match ran {
                    Ok(result) => result,
                    Err(_) => {
                        tally.fail("panic", &input, &row["out"], &json!("panic"));
                        continue;
                    }
                };
                let expected = match &row["out"] {
                    Json::Object(o) if o.contains_key("x") => row["out"].clone(),
                    other => json!(dec(other)),
                };
                tally.check("out", &input, &expected, &out);
                tally.check("changed", &input, &row["changed"], &json!(changed));
            }
            tally.finish();
        });
    }

    #[test]
    fn unused_vectors() {
        replay("unused");
    }
}
