//! A semantic model for PowerShell: a port of `refinery.lib.scripts.ps1.analysis.model`.
//!
//! A tree of scopes with resolved variable bindings and def/use sets, computed once over a script
//! and then queried by the transforms. Only the script and every `Ps1ScriptBlock` introduce a
//! scope. A bare assignment inside a block binds locally (write-local); a bare read is recorded on
//! every enclosing scope that binds the name (read fall-through, conservatively).
//!
//! The reference's objects with identity become arenas here: a [`Scope`] is a [`ScopeId`] and a
//! [`Binding`] a [`BindingId`], both indices into the model, read with [`SemanticModel::scope`] and
//! [`SemanticModel::binding`].

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet, VecDeque};

use indexmap::{IndexMap, IndexSet};

use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::analysis::arguments::{self, WrittenSlots, RECEIVER};
use crate::scripts::ps1::analysis::identity::{self, object_sources, passage_out_of};
use crate::scripts::ps1::analysis::naming::{
    environment_sweeps, looks_up_unreadable_name, named_references, reads_unreadable_name, unreadable_name_target,
    EnvironmentSweep, NameRole, NameTarget, NamedReference,
};
use crate::scripts::ps1::ast;
use crate::scripts::ps1::data;
use crate::scripts::ps1::dotnet::TypeName;
use crate::scripts::ps1::model::{AccessKind, Ps1, Ps1Tree, ScopeModifier};

/// `Ps1NameSet`: some variable names of a script, every name or the ones in `names`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct NameSet {
    pub every_name: bool,
    pub names: HashSet<String>,
}

impl NameSet {
    /// `key in name_set`.
    pub fn contains(&self, key: &str) -> bool {
        self.every_name || self.names.contains(key)
    }
}

/// `Ps1OccurrenceRole`: what one occurrence of a variable does to the value the name holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum OccurrenceRole {
    NotAReference,
    Read,
    WriteReplacing,
    WriteObserving,
    WriteThrough,
}

impl OccurrenceRole {
    /// `(stores, observes, substitutable, through)`.
    fn answers(self) -> (bool, bool, bool, bool) {
        match self {
            OccurrenceRole::NotAReference => (false, false, false, false),
            OccurrenceRole::Read => (false, true, true, false),
            OccurrenceRole::WriteReplacing => (true, false, false, false),
            OccurrenceRole::WriteObserving => (true, true, false, false),
            OccurrenceRole::WriteThrough => (true, true, false, true),
        }
    }

    /// Whether the occurrence is filed among the binding's writes.
    pub fn stores(self) -> bool {
        self.answers().0
    }

    /// Whether the occurrence observes the value the name holds.
    pub fn observes(self) -> bool {
        self.answers().1
    }

    /// Whether a value may be installed in the occurrence's place.
    pub fn substitutable(self) -> bool {
        self.answers().2
    }

    /// Whether the occurrence reaches a place inside the value rather than the binding itself.
    pub fn through(self) -> bool {
        self.answers().3
    }

    /// The name of the enumeration member in the reference.
    pub fn name(self) -> &'static str {
        match self {
            OccurrenceRole::NotAReference => "NOT_A_REFERENCE",
            OccurrenceRole::Read => "READ",
            OccurrenceRole::WriteReplacing => "WRITE_REPLACING",
            OccurrenceRole::WriteObserving => "WRITE_OBSERVING",
            OccurrenceRole::WriteThrough => "WRITE_THROUGH",
        }
    }
}

fn is_increment(operator: &str) -> bool {
    operator == "++" || operator == "--"
}

/// `occurrence_role`.
pub fn occurrence_role(tree: &Ps1Tree, var: NodeId) -> OccurrenceRole {
    if is_member_declaration(tree, var) {
        return OccurrenceRole::NotAReference;
    }
    if stores_through(tree, var) || stores_through_a_call_slot(tree, enclosing_call_slot(tree, var).as_ref()) {
        return OccurrenceRole::WriteThrough;
    }
    if let Some(assignment) = ast::assignment_of(tree, var) {
        if let Ps1::AssignmentExpression { operator, .. } = tree.kind(assignment) {
            if operator == "=" {
                return OccurrenceRole::WriteReplacing;
            }
        }
        return OccurrenceRole::WriteObserving;
    }
    let parent = match tree.parent(var) {
        Some(parent) => parent,
        None => return OccurrenceRole::Read,
    };
    match tree.kind(parent) {
        Ps1::UnaryExpression { operator, operand, .. } if is_increment(operator) => {
            if *operand == Some(var) {
                return OccurrenceRole::WriteObserving;
            }
        }
        Ps1::ForEachLoop { variable, .. } if *variable == Some(var) => return OccurrenceRole::WriteReplacing,
        Ps1::ParameterDeclaration { variable, .. } if *variable == Some(var) => return OccurrenceRole::WriteReplacing,
        _ => {}
    }
    if ast::is_reference_cast(tree, Some(parent)) {
        if let Ps1::CastExpression { operand, .. } = tree.kind(parent) {
            if *operand == Some(var) {
                return OccurrenceRole::WriteObserving;
            }
        }
    }
    OccurrenceRole::Read
}

fn is_splatted(tree: &Ps1Tree, var: NodeId) -> bool {
    matches!(tree.kind(var), Ps1::Variable { splatted: true, .. })
}

fn variable_scope(tree: &Ps1Tree, var: NodeId) -> Option<ScopeModifier> {
    match tree.kind(var) {
        Ps1::Variable { scope, .. } => Some(*scope),
        _ => None,
    }
}

fn variable_name_lower(tree: &Ps1Tree, var: NodeId) -> String {
    match tree.kind(var) {
        Ps1::Variable { name, .. } => pystr::lower(name),
        _ => String::new(),
    }
}

/// `is_substitutable_position`.
pub fn is_substitutable_position(tree: &Ps1Tree, var: NodeId) -> bool {
    occurrence_role(tree, var).substitutable() && !is_splatted(tree, var)
}

/// `declares_binding`.
pub fn declares_binding(tree: &Ps1Tree, var: NodeId) -> bool {
    if ast::is_reference_cast(tree, tree.parent(var)) {
        return false;
    }
    let role = occurrence_role(tree, var);
    role.stores() && !role.through()
}

/// `is_assignment_write_target`.
pub fn is_assignment_write_target(tree: &Ps1Tree, var: NodeId) -> bool {
    ast::assignment_of(tree, var).is_some()
}

/// `replaces_value`.
pub fn replaces_value(tree: &Ps1Tree, var: NodeId) -> bool {
    match ast::assignment_of(tree, var) {
        Some(assignment) => matches!(tree.kind(assignment), Ps1::AssignmentExpression { operator, .. } if operator == "="),
        None => false,
    }
}

/// `observes_previous_value`.
pub fn observes_previous_value(tree: &Ps1Tree, var: NodeId) -> bool {
    let role = occurrence_role(tree, var);
    role.stores() && role.observes()
}

/// `is_mutated_in_place`.
pub fn is_mutated_in_place(tree: &Ps1Tree, var: NodeId) -> bool {
    occurrence_role(tree, var).through()
}

/// `_may_change_an_object`.
fn may_change_an_object(tree: &Ps1Tree, node: NodeId) -> bool {
    match tree.kind(node) {
        Ps1::Variable { .. } => occurrence_role(tree, node).through(),
        Ps1::AssignmentExpression { target, .. } => {
            stored_places(tree, *target).into_iter().any(|place| is_rooted_in_a_value(tree, place))
        }
        Ps1::UnaryExpression { operator, operand, .. } if is_increment(operator) => {
            stored_places(tree, *operand).into_iter().any(|place| is_rooted_in_a_value(tree, place))
        }
        Ps1::InvokeMember { member, member_name, .. } => {
            member.is_some() || !written_slots_of(tree, node, member_name).slots.is_empty()
        }
        _ => false,
    }
}

/// `_stored_places`.
fn stored_places(tree: &Ps1Tree, target: Option<NodeId>) -> Vec<NodeId> {
    let mut out = Vec::new();
    collect_stored_places(tree, target, &mut out);
    out
}

fn collect_stored_places(tree: &Ps1Tree, target: Option<NodeId>, out: &mut Vec<NodeId>) {
    let target = match ast::unwrap_assignment_target(tree, target) {
        Some(target) => target,
        None => return,
    };
    if let Ps1::ArrayLiteral { elements } = tree.kind(target) {
        for &element in elements {
            collect_stored_places(tree, Some(element), out);
        }
    } else {
        out.push(target);
    }
}

fn object_of(tree: &Ps1Tree, node: NodeId) -> Option<Option<NodeId>> {
    match tree.kind(node) {
        Ps1::IndexExpression { object, .. } | Ps1::MemberAccess { object, .. } => Some(*object),
        _ => None,
    }
}

/// `_is_rooted_in_a_value`.
fn is_rooted_in_a_value(tree: &Ps1Tree, place: NodeId) -> bool {
    if object_of(tree, place).is_none() {
        return false;
    }
    let mut cursor = Some(place);
    while let Some(node) = cursor {
        cursor = match tree.kind(node) {
            Ps1::ParenExpression { expression } => *expression,
            Ps1::IndexExpression { object, .. } | Ps1::MemberAccess { object, .. } => *object,
            _ => break,
        };
    }
    !matches!(cursor.map(|c| tree.kind(c)), Some(Ps1::Variable { .. }))
}

/// `_stores_through`.
fn stores_through(tree: &Ps1Tree, var: NodeId) -> bool {
    steps_through(tree, var) > 0
}

/// `_steps_through`.
fn steps_through(tree: &Ps1Tree, var: NodeId) -> usize {
    let mut cursor = var;
    let mut steps = 0;
    loop {
        if let Some(passage) = passage_out_of(tree, cursor) {
            if !passage.whole {
                steps += 1;
            }
            cursor = passage.expression;
            continue;
        }
        let parent = match tree.parent(cursor) {
            Some(parent) => parent,
            None => return 0,
        };
        match tree.kind(parent) {
            Ps1::IndexExpression { object, .. } | Ps1::MemberAccess { object, .. } => {
                if *object != Some(cursor) {
                    return 0;
                }
                steps += 1;
            }
            Ps1::ArrayLiteral { .. } => {}
            Ps1::AssignmentExpression { target, .. } => return if *target == Some(cursor) { steps } else { 0 },
            Ps1::UnaryExpression { operator, operand, .. } if is_increment(operator) => {
                return if *operand == Some(cursor) { steps } else { 0 };
            }
            _ => return 0,
        }
        cursor = parent;
    }
}

/// `changes_the_object_it_names`.
pub fn changes_the_object_it_names(tree: &Ps1Tree, var: NodeId) -> bool {
    if steps_through(tree, var) == 1 {
        return true;
    }
    match enclosing_call_slot(tree, var) {
        Some(found) => !found.through_a_part && stores_through_a_call_slot(tree, Some(&found)),
        None => false,
    }
}

/// `Ps1CallSlot`: a slot of a .NET call that the callee writes through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallSlot {
    pub call: NodeId,
    pub slot: i64,
    pub written: WrittenSlots,
    pub through_a_part: bool,
    pub may_be_a_copy: bool,
}

/// `_CallSlotPosition`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CallSlotPosition {
    call: NodeId,
    slot: i64,
    through_a_part: bool,
    may_be_a_copy: bool,
}

/// The string member of an `InvokeMember`, or `None` where the member is an expression.
fn string_member(tree: &Ps1Tree, call: NodeId) -> Option<&str> {
    match tree.kind(call) {
        Ps1::InvokeMember { member: None, member_name, .. } => Some(member_name),
        _ => None,
    }
}

/// `_stores_through_a_call_slot`.
fn stores_through_a_call_slot(tree: &Ps1Tree, found: Option<&CallSlotPosition>) -> bool {
    let found = match found {
        Some(found) => found,
        None => return false,
    };
    match string_member(tree, found.call) {
        None => true,
        Some(member) => written_slots_of(tree, found.call, member).contains(found.slot),
    }
}

/// `written_slots_of`.
pub fn written_slots_of(tree: &Ps1Tree, call: NodeId, member: &str) -> WrittenSlots {
    let (object, arguments, access) = match tree.kind(call) {
        Ps1::InvokeMember { object, arguments, access, .. } => (*object, arguments.len(), *access),
        _ => return arguments::nothing(),
    };
    let is_static = access == AccessKind::Static;
    let resolved = match (is_static, object.map(|o| tree.kind(o))) {
        (true, Some(Ps1::TypeExpression { name })) => data::resolve_type(name),
        _ => None,
    };
    arguments::written_slots(resolved.as_ref(), member, arguments, is_static)
}

/// `written_call_slot`.
pub fn written_call_slot(tree: &Ps1Tree, var: NodeId) -> Option<CallSlot> {
    let found = enclosing_call_slot(tree, var)?;
    let member = string_member(tree, found.call)?;
    let written = written_slots_of(tree, found.call, member);
    if !written.contains(found.slot) {
        return None;
    }
    Some(CallSlot {
        call: found.call,
        slot: found.slot,
        written,
        through_a_part: found.through_a_part,
        may_be_a_copy: found.may_be_a_copy,
    })
}

/// `_enclosing_call_slot`.
fn enclosing_call_slot(tree: &Ps1Tree, var: NodeId) -> Option<CallSlotPosition> {
    let mut cursor = var;
    let mut part = false;
    let mut copied = false;
    let parent;
    loop {
        if let Some(passage) = passage_out_of(tree, cursor) {
            copied = copied || !passage.certain;
            part = part || !passage.whole;
            cursor = passage.expression;
            continue;
        }
        let up = tree.parent(cursor);
        if let Some(up) = up {
            if object_of(tree, up) == Some(Some(cursor)) {
                part = true;
                cursor = up;
                continue;
            }
        }
        parent = up;
        break;
    }
    let parent = parent?;
    if !matches!(tree.kind(parent), Ps1::InvokeMember { .. }) {
        return None;
    }
    let slot = call_slot_of(tree, parent, cursor)?;
    Some(CallSlotPosition { call: parent, slot, through_a_part: part, may_be_a_copy: copied })
}

/// `_call_slot_of`.
fn call_slot_of(tree: &Ps1Tree, call: NodeId, node: NodeId) -> Option<i64> {
    match tree.kind(call) {
        Ps1::InvokeMember { object, arguments, .. } => {
            if *object == Some(node) {
                return Some(RECEIVER);
            }
            arguments.iter().position(|&a| a == node).map(|p| p as i64)
        }
        _ => None,
    }
}

/// `is_write_occurrence`.
pub fn is_write_occurrence(tree: &Ps1Tree, var: NodeId) -> bool {
    occurrence_role(tree, var).stores()
}

/// `_is_member_declaration`.
fn is_member_declaration(tree: &Ps1Tree, var: NodeId) -> bool {
    match tree.parent(var).map(|p| tree.kind(p)) {
        Some(Ps1::PropertyMember { variable, .. }) => *variable == Some(var),
        _ => false,
    }
}

/// `ScopeKind`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum ScopeKind {
    Script,
    Function,
    ScriptBlock,
}

impl ScopeKind {
    pub fn value(self) -> &'static str {
        match self {
            ScopeKind::Script => "script",
            ScopeKind::Function => "function",
            ScopeKind::ScriptBlock => "scriptblock",
        }
    }
}

/// `VARIABLE_QUALIFIERS`.
pub fn is_variable_qualifier(scope: ScopeModifier) -> bool {
    matches!(
        scope,
        ScopeModifier::Global | ScopeModifier::Local | ScopeModifier::Script | ScopeModifier::Private | ScopeModifier::Variable
    )
}

/// `NARROWER_QUALIFIERS`.
pub fn is_narrower_qualifier(scope: ScopeModifier) -> bool {
    matches!(scope, ScopeModifier::Script | ScopeModifier::Local | ScopeModifier::Private)
}

/// `_SCRIPT_VARIABLE_SPELLINGS`.
fn is_script_variable_spelling(scope: ScopeModifier) -> bool {
    scope == ScopeModifier::None || scope == ScopeModifier::Using || is_variable_qualifier(scope)
}

/// `_OWN_SCOPE_QUALIFIERS`.
fn is_own_scope_qualifier(scope: ScopeModifier) -> bool {
    matches!(scope, ScopeModifier::Local | ScopeModifier::Private)
}

/// The index of a scope in its [`SemanticModel`].
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct ScopeId(pub usize);

/// The index of a binding in its [`SemanticModel`].
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct BindingId(pub usize);

/// `stands_in_a_trap_body`.
pub fn stands_in_a_trap_body(tree: &Ps1Tree, node: NodeId, scope: &Scope) -> bool {
    let mut cursor = tree.parent(node);
    while let Some(c) = cursor {
        if c == scope.node {
            break;
        }
        if matches!(tree.kind(c), Ps1::TrapStatement { .. }) {
            return true;
        }
        cursor = tree.parent(c);
    }
    false
}

/// `Ps1AliasLink`: one definition that gave two names the same object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AliasLink {
    pub definition: NodeId,
    pub first: BindingId,
    pub second: BindingId,
    pub certain: bool,
}

impl AliasLink {
    /// `across`.
    pub fn across(&self, binding: BindingId) -> Option<BindingId> {
        if binding == self.first {
            return Some(self.second);
        }
        if binding == self.second {
            Some(self.first)
        } else {
            None
        }
    }
}

/// `_link_adjacency`.
fn link_adjacency(links: &[AliasLink]) -> HashMap<BindingId, Vec<AliasLink>> {
    let mut adjacent: HashMap<BindingId, Vec<AliasLink>> = HashMap::new();
    for link in links {
        adjacent.entry(link.first).or_default().push(*link);
        adjacent.entry(link.second).or_default().push(*link);
    }
    adjacent
}

/// `_alias_chains_from`.
fn alias_chains_from(adjacent: &HashMap<BindingId, Vec<AliasLink>>, source: BindingId) -> HashMap<BindingId, Vec<AliasLink>> {
    let mut reached: HashMap<BindingId, Vec<AliasLink>> = HashMap::new();
    let mut frontier: VecDeque<(BindingId, Vec<AliasLink>)> = VecDeque::from([(source, Vec::new())]);
    let mut seen: HashSet<BindingId> = HashSet::from([source]);
    while let Some((here, chain)) = frontier.pop_front() {
        for link in adjacent.get(&here).map(|v| v.as_slice()).unwrap_or(&[]) {
            let there = match link.across(here) {
                Some(there) if !seen.contains(&there) => there,
                _ => continue,
            };
            seen.insert(there);
            let mut walked = chain.clone();
            walked.push(*link);
            reached.insert(there, walked.clone());
            frontier.push_back((there, walked));
        }
    }
    reached
}

/// `Occurrence`: one reference to one binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Occurrence {
    pub node: NodeId,
    pub role: OccurrenceRole,
    pub key: String,
    /// The definitions this occurrence reaches the binding through (Chow's chi).
    pub shared_through: Vec<AliasLink>,
}

impl Occurrence {
    fn new(node: NodeId, role: OccurrenceRole, key: String) -> Occurrence {
        Occurrence { node, role, key, shared_through: Vec::new() }
    }

    /// `may_define`.
    pub fn may_define(&self) -> bool {
        !self.shared_through.is_empty()
    }
}

/// `Binding`: a single variable name bound within one scope.
#[derive(Clone, Debug)]
pub struct Binding {
    pub name: String,
    pub scope: ScopeId,
    pub reads: Vec<Occurrence>,
    pub writes: Vec<Occurrence>,
    pub read_through_using: bool,
    /// Every type a constrained write of this binding names (a set, kept in insertion order);
    /// `None` for a spelling the data resolves to nothing.
    pub constraints: Vec<Option<TypeName>>,
}

impl Binding {
    fn new(name: String, scope: ScopeId) -> Binding {
        Binding { name, scope, reads: Vec::new(), writes: Vec::new(), read_through_using: false, constraints: Vec::new() }
    }

    /// `is_read`.
    pub fn is_read(&self) -> bool {
        !self.reads.is_empty()
    }

    /// `uses`: the reads and the writes that observe the value.
    pub fn uses(&self) -> Vec<&Occurrence> {
        self.reads.iter().chain(self.writes.iter().filter(|w| w.role.observes())).collect()
    }

    /// `is_dead`.
    pub fn is_dead(&self) -> bool {
        self.uses().is_empty() && !self.read_through_using
    }
}

/// `Scope`: a lexical scope introduced by the script or a script block.
#[derive(Clone, Debug)]
pub struct Scope {
    pub kind: ScopeKind,
    pub node: NodeId,
    pub parent: Option<ScopeId>,
    pub children: Vec<ScopeId>,
    /// The bindings by key, in the order they were created.
    pub bindings: IndexMap<String, BindingId>,
    pub writes_unreadable_names: bool,
}

/// `scope_local_nodes`: every descendant of `scope_node` that belongs to its scope, yielding but
/// not descending into a nested script block.
pub fn scope_local_nodes(tree: &Ps1Tree, scope_node: NodeId) -> Vec<NodeId> {
    let mut out = Vec::new();
    let mut stack = tree.children(scope_node);
    while let Some(node) = stack.pop() {
        out.push(node);
        if matches!(tree.kind(node), Ps1::ScriptBlock { .. }) {
            continue;
        }
        stack.extend(tree.children(node));
    }
    out
}

/// `NAME_ROLES`.
pub fn name_role(role: NameRole) -> OccurrenceRole {
    match role {
        NameRole::Reads => OccurrenceRole::Read,
        NameRole::Writes => OccurrenceRole::WriteReplacing,
        NameRole::Appends => OccurrenceRole::WriteObserving,
        NameRole::Unbinds => OccurrenceRole::WriteReplacing,
    }
}

/// `observed_names`.
pub fn observed_names(tree: &Ps1Tree, node: NodeId) -> Vec<String> {
    let references = named_references(tree, node);
    observed_names_with(tree, node, &references)
}

/// `_observed_names`.
fn observed_names_with(tree: &Ps1Tree, node: NodeId, references: &[NamedReference]) -> Vec<String> {
    let mut out = Vec::new();
    if let Ps1::Variable { scope, .. } = tree.kind(node) {
        if is_script_variable_spelling(*scope) && occurrence_role(tree, node).observes() {
            out.push(ast::binding_key(tree, node));
        }
    }
    for reference in references {
        if name_role(reference.role).observes() {
            out.push(reference.key.clone());
        }
    }
    out
}

/// `Ps1SemanticModel`: the resolved scope/binding/def-use model for one script.
#[derive(Debug)]
pub struct SemanticModel {
    pub root: NodeId,
    pub root_scope: ScopeId,
    scope_arena: Vec<Scope>,
    binding_arena: Vec<Binding>,
    node_scope: HashMap<NodeId, ScopeId>,
    binding_of: HashMap<NodeId, BindingId>,
    change_sites: OnceCell<Vec<NodeId>>,
    one_object: OnceCell<HashMap<BindingId, Vec<BindingId>>>,
    alias_links: OnceCell<Vec<AliasLink>>,
    reads_unreadable_names: bool,
    names_read_in_bodies: HashSet<String>,
    bodies_look_up_unreadable_names: bool,
    handed_out: HashSet<String>,
    addresses_unreadable_names: bool,
    removed: HashSet<String>,
    constrained: HashSet<String>,
    given_options: HashSet<String>,
    doubts_every_scope: bool,
    doubt_sources: Vec<NodeId>,
    environment_keys: IndexSet<String>,
    sweeps: Vec<EnvironmentSweep>,
    swept_keys: HashMap<String, Vec<String>>,
    sweeps_at: HashMap<NodeId, Vec<usize>>,
    write_patterns: IndexMap<String, EnvironmentSweep>,
}

/// `build_semantic_model`. The frame budget of `tree` is consulted for the nesting of script
/// blocks; after a failure the model is incomplete and the caller checks `tree.failed()`.
pub fn build_semantic_model(tree: &mut Ps1Tree, root: NodeId) -> SemanticModel {
    identity::memoized(|| build(tree, root))
}

fn build(tree: &mut Ps1Tree, root: NodeId) -> SemanticModel {
    let mut model = SemanticModel {
        root,
        root_scope: ScopeId(0),
        scope_arena: vec![Scope {
            kind: ScopeKind::Script,
            node: root,
            parent: None,
            children: Vec::new(),
            bindings: IndexMap::new(),
            writes_unreadable_names: false,
        }],
        binding_arena: Vec::new(),
        node_scope: HashMap::from([(root, ScopeId(0))]),
        binding_of: HashMap::new(),
        change_sites: OnceCell::new(),
        one_object: OnceCell::new(),
        alias_links: OnceCell::new(),
        reads_unreadable_names: false,
        names_read_in_bodies: HashSet::new(),
        bodies_look_up_unreadable_names: false,
        handed_out: HashSet::new(),
        addresses_unreadable_names: false,
        removed: HashSet::new(),
        constrained: HashSet::new(),
        given_options: HashSet::new(),
        doubts_every_scope: false,
        doubt_sources: Vec::new(),
        environment_keys: IndexSet::new(),
        sweeps: Vec::new(),
        swept_keys: HashMap::new(),
        sweeps_at: HashMap::new(),
        write_patterns: IndexMap::new(),
    };
    model.populate(tree, ScopeId(0));
    if tree.failed() {
        return model;
    }
    let tree: &Ps1Tree = tree;
    model.declare_swept();
    if model.doubts_every_scope {
        for scope in model.scopes() {
            model.scope_arena[scope.0].writes_unreadable_names = true;
        }
    }
    model.build_def_use(tree);
    model
}

impl SemanticModel {
    /// The scope `id` names.
    pub fn scope(&self, id: ScopeId) -> &Scope {
        &self.scope_arena[id.0]
    }

    /// The binding `id` names.
    pub fn binding(&self, id: BindingId) -> &Binding {
        &self.binding_arena[id.0]
    }

    /// The binding of `key` in `scope`, if there is one.
    pub fn binding_in(&self, scope: ScopeId, key: &str) -> Option<BindingId> {
        self.scope(scope).bindings.get(key).copied()
    }

    /// `script_scope`.
    pub fn script_scope(&self) -> ScopeId {
        self.root_scope
    }

    /// `object_change_sites`.
    pub fn object_change_sites(&self, tree: &Ps1Tree) -> &[NodeId] {
        self.change_sites.get_or_init(|| {
            identity::memoized(|| tree.walk(self.root).into_iter().filter(|&n| may_change_an_object(tree, n)).collect())
        })
    }

    /// `names_for_one_object`.
    pub fn names_for_one_object(&self, binding: BindingId) -> Vec<BindingId> {
        let map = self.one_object.get_or_init(|| {
            let mut one_object = HashMap::new();
            for (members, _) in self.alias_classes() {
                for &member in &members {
                    one_object.insert(member, members.clone());
                }
            }
            one_object
        });
        map.get(&binding).cloned().unwrap_or_else(|| vec![binding])
    }

    /// `scope_of`.
    pub fn scope_of(&self, node: NodeId) -> Option<ScopeId> {
        self.node_scope.get(&node).copied()
    }

    /// `binding_of`.
    pub fn binding_of(&self, var: NodeId) -> Option<BindingId> {
        self.binding_of.get(&var).copied()
    }

    /// `reads_in_scope`.
    pub fn reads_in_scope(&self, tree: &Ps1Tree, node: NodeId, scope: ScopeId) -> HashSet<String> {
        let bindings = &self.scope(scope).bindings;
        identity::memoized(|| {
            let mut names = HashSet::new();
            for descendant in tree.walk(node) {
                for name in observed_names(tree, descendant) {
                    if bindings.contains_key(&name) {
                        names.insert(name);
                    }
                }
            }
            names
        })
    }

    /// `variables_in_scope`.
    pub fn variables_in_scope(&self, tree: &Ps1Tree, node: NodeId, scope: ScopeId) -> HashSet<String> {
        let bindings = &self.scope(scope).bindings;
        let mut names = HashSet::new();
        for descendant in tree.walk(node) {
            match tree.kind(descendant) {
                Ps1::CommandInvocation { .. } | Ps1::InvokeMember { .. } => {
                    for reference in named_references(tree, descendant) {
                        if bindings.contains_key(&reference.key) {
                            names.insert(reference.key);
                        }
                    }
                }
                Ps1::Variable { name, scope, .. } if is_script_variable_spelling(*scope) => {
                    let name = pystr::lower(name);
                    if bindings.contains_key(&name) {
                        names.insert(name);
                    }
                }
                _ => {}
            }
        }
        names
    }

    /// `write_sites`.
    pub fn write_sites(&self) -> IndexMap<String, Vec<NodeId>> {
        let mut sites: IndexMap<String, Vec<NodeId>> = IndexMap::new();
        for binding in self.every_binding() {
            for write in &self.binding(binding).writes {
                sites.entry(write.key.clone()).or_default().push(write.node);
            }
        }
        sites
    }

    /// `scopes`: every scope, the root first and each scope before its own descendants.
    pub fn scopes(&self) -> Vec<ScopeId> {
        let mut out = Vec::new();
        let mut stack = vec![self.root_scope];
        while let Some(scope) = stack.pop() {
            stack.extend(self.scope(scope).children.iter().copied());
            out.push(scope);
        }
        out
    }

    /// `script_scope_write_names`.
    pub fn script_scope_write_names(&self) -> HashSet<String> {
        let mut names = HashSet::new();
        for scope in self.scopes() {
            if self.within_function(scope) {
                continue;
            }
            for &binding in self.scope(scope).bindings.values() {
                let binding = self.binding(binding);
                if !binding.writes.is_empty() {
                    names.insert(binding.name.clone());
                }
            }
        }
        names
    }

    /// `_within_function`.
    fn within_function(&self, scope: ScopeId) -> bool {
        let mut cursor = Some(scope);
        while let Some(c) = cursor {
            if self.scope(c).kind == ScopeKind::Function {
                return true;
            }
            cursor = self.scope(c).parent;
        }
        false
    }

    /// `reads_unreadable_names`.
    pub fn reads_unreadable_names(&self) -> bool {
        self.reads_unreadable_names
    }

    /// `read_in_bodies`.
    pub fn read_in_bodies(&self) -> NameSet {
        NameSet { every_name: self.bodies_look_up_unreadable_names, names: self.names_read_in_bodies.clone() }
    }

    /// `variables_handed_out`.
    pub fn variables_handed_out(&self) -> &HashSet<String> {
        &self.handed_out
    }

    /// `variables_removed`.
    pub fn variables_removed(&self) -> NameSet {
        NameSet { every_name: self.addresses_unreadable_names, names: self.removed.clone() }
    }

    /// `variables_constrained`.
    pub fn variables_constrained(&self) -> NameSet {
        NameSet { every_name: self.addresses_unreadable_names, names: self.constrained.clone() }
    }

    /// `variables_given_options`.
    pub fn variables_given_options(&self) -> &HashSet<String> {
        &self.given_options
    }

    /// `writes_unreadable_names`.
    pub fn writes_unreadable_names(&self) -> bool {
        self.scopes().into_iter().any(|scope| self.scope(scope).writes_unreadable_names)
    }

    /// `doubt_sources`.
    pub fn doubt_sources(&self) -> &[NodeId] {
        &self.doubt_sources
    }

    fn new_scope(&mut self, kind: ScopeKind, node: NodeId, parent: ScopeId) -> ScopeId {
        let id = ScopeId(self.scope_arena.len());
        self.scope_arena.push(Scope {
            kind,
            node,
            parent: Some(parent),
            children: Vec::new(),
            bindings: IndexMap::new(),
            writes_unreadable_names: false,
        });
        id
    }

    /// Creates the binding of `key` in `scope` unless there is one.
    fn ensure_binding(&mut self, scope: ScopeId, key: &str) {
        if self.scope_arena[scope.0].bindings.contains_key(key) {
            return;
        }
        let id = BindingId(self.binding_arena.len());
        self.binding_arena.push(Binding::new(key.to_string(), scope));
        self.scope_arena[scope.0].bindings.insert(key.to_string(), id);
    }

    /// `_populate`.
    fn populate(&mut self, tree: &mut Ps1Tree, scope: ScopeId) {
        if !tree.enter(1) {
            return;
        }
        let scope_node = self.scope(scope).node;
        for node in scope_local_nodes(tree, scope_node) {
            if matches!(tree.kind(node), Ps1::ScriptBlock { .. }) {
                let kind = scriptblock_kind(tree, node);
                let child = self.new_scope(kind, node, scope);
                self.scope_arena[scope.0].children.push(child);
                self.node_scope.insert(node, child);
                self.populate(tree, child);
                if tree.failed() {
                    break;
                }
                continue;
            }
            self.node_scope.insert(node, scope);
            let tree: &Ps1Tree = tree;
            match tree.kind(node) {
                Ps1::AssignmentExpression { target, .. } => {
                    let is_variable = matches!(target.map(|t| tree.kind(t)), Some(Ps1::Variable { .. }));
                    if !is_variable {
                        for variable in ast::assignment_target_variables(tree, *target) {
                            self.constrained.insert(variable_name_lower(tree, variable));
                        }
                    }
                }
                Ps1::ParameterDeclaration { variable: Some(variable), .. } => {
                    self.constrained.insert(variable_name_lower(tree, *variable));
                }
                Ps1::CommandInvocation { .. } | Ps1::InvokeMember { .. } | Ps1::Variable { .. } => {
                    let unreadable = unreadable_name_target(tree, node);
                    let references = named_references(tree, node);
                    self.sweeps.extend(environment_sweeps(tree, node));
                    for reference in &references {
                        if ast::variable_table_name(&reference.key).is_none() {
                            self.environment_keys.insert(reference.key.clone());
                        }
                    }
                    let is_variable = matches!(tree.kind(node), Ps1::Variable { .. });
                    if is_variable && variable_scope(tree, node) == Some(ScopeModifier::Env) {
                        self.environment_keys.insert(ast::binding_key(tree, node));
                    }
                    self.note_removals_and_constraints(unreadable, &references);
                    if scope != self.root_scope {
                        self.names_read_in_bodies.extend(observed_names_with(tree, node, &references));
                        if looks_up_unreadable_name(tree, node) {
                            self.bodies_look_up_unreadable_names = true;
                        }
                    }
                    if is_variable && declares_binding(tree, node) {
                        self.declare(tree, node, scope);
                    } else {
                        self.declare_named(tree, node, scope, unreadable, &references);
                    }
                }
                _ => {}
            }
        }
        tree.leave(1);
    }

    /// `_declare_swept`.
    fn declare_swept(&mut self) {
        let sweep_keys: Vec<String> = self.sweeps.iter().filter_map(|sweep| sweep.key()).collect();
        self.environment_keys.extend(sweep_keys);
        for k in 0..self.sweeps.len() {
            let sweep = self.sweeps[k].clone();
            self.sweeps_at.entry(sweep.node).or_default().push(k);
            if !self.swept_keys.contains_key(&sweep.pattern) {
                let keys = match sweep.key() {
                    Some(key) => vec![key],
                    None => self.environment_keys.iter().filter(|key| sweep.matches(key)).cloned().collect(),
                };
                self.swept_keys.insert(sweep.pattern.clone(), keys);
            }
            if !sweep.writes() || self.write_patterns.contains_key(&sweep.pattern) {
                continue;
            }
            self.write_patterns.insert(sweep.pattern.clone(), sweep.clone());
            let keys = self.swept_keys[&sweep.pattern].clone();
            for key in keys {
                self.removed.insert(key.clone());
                self.ensure_binding(self.root_scope, &key);
            }
        }
    }

    /// `sweeps_over`.
    pub fn sweeps_over(&self, key: &str) -> bool {
        self.write_patterns.values().any(|sweep| sweep.key().is_none() && sweep.matches(key))
    }

    /// `_note_removals_and_constraints`.
    fn note_removals_and_constraints(&mut self, unreadable: Option<NameTarget>, references: &[NamedReference]) {
        if unreadable.is_some() {
            self.addresses_unreadable_names = true;
        }
        for reference in references {
            if reference.role == NameRole::Unbinds || reference.hands_out {
                self.removed.insert(reference.key.clone());
            }
            if reference.hands_out || reference.constrains {
                self.constrained.insert(reference.key.clone());
                self.given_options.insert(reference.key.clone());
            }
        }
    }

    /// `_declare`.
    fn declare(&mut self, tree: &Ps1Tree, var: NodeId, current: ScopeId) {
        if let Some(scope) = self.defining_scope(tree, var, current) {
            let key = ast::binding_key(tree, var);
            self.ensure_binding(scope, &key);
        }
    }

    /// `_declare_named`.
    fn declare_named(
        &mut self,
        tree: &Ps1Tree,
        node: NodeId,
        current: ScopeId,
        unreadable: Option<NameTarget>,
        references: &[NamedReference],
    ) {
        if let Some(target) = unreadable {
            if target != NameTarget::Local {
                self.doubt(target, current, node);
            }
        }
        if reads_unreadable_name(tree, node) {
            self.reads_unreadable_names = true;
        }
        for reference in references {
            if reference.hands_out {
                self.handed_out.insert(reference.key.clone());
            }
            if reference.role == NameRole::Reads {
                continue;
            }
            if let Some(scope) = self.named_scope(reference, current) {
                self.ensure_binding(scope, &reference.key);
            }
        }
    }

    /// `_named_scope`.
    fn named_scope(&mut self, reference: &NamedReference, current: ScopeId) -> Option<ScopeId> {
        match reference.target {
            NameTarget::Script => Some(self.root_scope),
            NameTarget::Local => Some(current),
            NameTarget::Unreadable => {
                self.doubt(NameTarget::Unreadable, current, reference.node);
                None
            }
        }
    }

    /// `_doubt`.
    fn doubt(&mut self, target: NameTarget, current: ScopeId, source: NodeId) {
        self.doubt_sources.push(source);
        if target == NameTarget::Script {
            let root = self.root_scope;
            self.scope_arena[root.0].writes_unreadable_names = true;
            return;
        }
        self.scope_arena[current.0].writes_unreadable_names = true;
        if target == NameTarget::Unreadable {
            self.doubts_every_scope = true;
        }
    }

    /// `_defining_scope`.
    fn defining_scope(&self, tree: &Ps1Tree, var: NodeId, current: ScopeId) -> Option<ScopeId> {
        match variable_scope(tree, var)? {
            ScopeModifier::None | ScopeModifier::Local | ScopeModifier::Private | ScopeModifier::Variable => Some(current),
            ScopeModifier::Script | ScopeModifier::Global | ScopeModifier::Using | ScopeModifier::Env => Some(self.root_scope),
            _ => None,
        }
    }

    /// `_build_def_use`.
    fn build_def_use(&mut self, tree: &Ps1Tree) {
        for node in tree.walk(self.root) {
            let scope = match self.node_scope.get(&node) {
                Some(scope) => *scope,
                None => continue,
            };
            match tree.kind(node) {
                Ps1::CommandInvocation { .. } | Ps1::InvokeMember { .. } => {
                    self.attribute_named(tree, node, scope);
                    continue;
                }
                Ps1::Variable { .. } => {}
                _ => continue,
            }
            if is_member_declaration(tree, node) {
                continue;
            }
            let role = occurrence_role(tree, node);
            if !role.stores() {
                self.attribute_read(tree, node, scope);
            } else if role.through() {
                self.attribute_write_through(tree, node, scope);
            } else if declares_binding(tree, node) {
                self.attribute_write(tree, node, scope);
            } else {
                self.attribute_reference(tree, node, scope);
            }
        }
        self.record_type_constraints(tree);
        self.share_stores_through_aliases(tree);
    }

    /// `_record_type_constraints`.
    fn record_type_constraints(&mut self, tree: &Ps1Tree) {
        for binding in self.every_binding() {
            let mut found: Vec<Option<TypeName>> = Vec::new();
            for write in &self.binding(binding).writes {
                if write.may_define() || !matches!(tree.kind(write.node), Ps1::Variable { .. }) {
                    continue;
                }
                for named in ast::target_constraints(tree, write.node) {
                    found.push(data::resolve_type(&named));
                }
            }
            let constraints = &mut self.binding_arena[binding.0].constraints;
            for resolved in found {
                if !constraints.contains(&resolved) {
                    constraints.push(resolved);
                }
            }
        }
    }

    /// `_every_binding`.
    fn every_binding(&self) -> Vec<BindingId> {
        let mut out = Vec::new();
        for scope in self.scopes() {
            out.extend(self.scope(scope).bindings.values().copied());
        }
        out
    }

    /// `_share_stores_through_aliases`.
    fn share_stores_through_aliases(&mut self, tree: &Ps1Tree) {
        for (members, links) in self.alias_classes_with(tree) {
            let mut stores: Vec<(BindingId, NodeId, OccurrenceRole)> = Vec::new();
            for &binding in &members {
                for write in &self.binding(binding).writes {
                    if write.role.through() && !write.may_define() {
                        stores.push((binding, write.node, write.role));
                    }
                }
            }
            if stores.is_empty() {
                continue;
            }
            let adjacent = link_adjacency(&links);
            let mut reached: HashMap<BindingId, HashMap<BindingId, Vec<AliasLink>>> = HashMap::new();
            for &(source, _, _) in &stores {
                reached.entry(source).or_insert_with(|| alias_chains_from(&adjacent, source));
            }
            for &binding in &members {
                let mut filed: HashSet<NodeId> = self.binding(binding).writes.iter().map(|w| w.node).collect();
                for &(source, node, role) in &stores {
                    if source == binding || filed.contains(&node) {
                        continue;
                    }
                    let chain = match reached[&source].get(&binding) {
                        Some(chain) => chain.clone(),
                        None => continue,
                    };
                    filed.insert(node);
                    let name = self.binding(binding).name.clone();
                    self.binding_arena[binding.0].writes.push(Occurrence { node, role, key: name, shared_through: chain });
                }
            }
        }
    }

    /// `_alias_classes`, for the queries after the build (the tree is not needed: every link was
    /// computed while the model was built and is recomputed from the writes it filed).
    fn alias_classes(&self) -> Vec<(Vec<BindingId>, Vec<AliasLink>)> {
        group_alias_classes(self.alias_links.get().map(|v| v.as_slice()).unwrap_or(&[]))
    }

    fn alias_classes_with(&mut self, tree: &Ps1Tree) -> Vec<(Vec<BindingId>, Vec<AliasLink>)> {
        let links = self.alias_definitions(tree);
        let classes = group_alias_classes(&links);
        let _ = self.alias_links.set(links);
        classes
    }

    /// `_alias_definitions`.
    fn alias_definitions(&self, tree: &Ps1Tree) -> Vec<AliasLink> {
        let mut links = Vec::new();
        for binding in self.every_binding() {
            for write in &self.binding(binding).writes {
                if write.may_define() || write.role.through() {
                    continue;
                }
                let scope = match tree.kind(write.node) {
                    Ps1::Variable { scope, .. } => *scope,
                    _ => continue,
                };
                if scope == ScopeModifier::Env {
                    // The `env:` drive stores the string it converts the value to and never the
                    // object itself, so a write to it hands no object to a second name.
                    continue;
                }
                let stored = match ast::stored_value(tree, write.node) {
                    Some(stored) => stored,
                    None => continue,
                };
                let mut certain = true;
                let mut source = stored.value;
                while let Some(s) = source {
                    if matches!(tree.kind(s), Ps1::Variable { .. }) {
                        break;
                    }
                    let sources = object_sources(tree, s);
                    certain = certain && sources.certain();
                    source = sources.operand;
                }
                let source = match source {
                    Some(s) if matches!(tree.kind(s), Ps1::Variable { .. }) => s,
                    _ => continue,
                };
                let target = self.binding_of.get(&write.node).copied();
                let named = self.binding_of.get(&source).copied();
                let (target, named) = match (target, named) {
                    (Some(t), Some(n)) if t != n => (t, n),
                    _ => continue,
                };
                let unconstrained = self.binding(target).constraints.is_empty();
                links.push(AliasLink { definition: write.node, first: target, second: named, certain: certain && unconstrained });
            }
        }
        links
    }

    /// `_attribute_write`.
    fn attribute_write(&mut self, tree: &Ps1Tree, var: NodeId, scope: ScopeId) {
        if let Some(binding) = self.lookup_write_binding(tree, var, scope) {
            self.record(tree, binding, var, true);
        }
    }

    /// `_attribute_reference`.
    fn attribute_reference(&mut self, tree: &Ps1Tree, var: NodeId, scope: ScopeId) {
        let modifier = variable_scope(tree, var).unwrap_or_default();
        if modifier != ScopeModifier::None && !is_variable_qualifier(modifier) {
            self.attribute_read(tree, var, scope);
            return;
        }
        for binding in self.bindings_a_read_reaches(tree, var, scope) {
            self.record(tree, binding, var, true);
        }
    }

    /// `_attribute_write_through`.
    fn attribute_write_through(&mut self, tree: &Ps1Tree, var: NodeId, scope: ScopeId) {
        for binding in self.bindings_a_read_reaches(tree, var, scope) {
            self.record(tree, binding, var, true);
        }
    }

    /// `_bindings_a_read_reaches`.
    fn bindings_a_read_reaches(&self, tree: &Ps1Tree, var: NodeId, scope: ScopeId) -> Vec<BindingId> {
        let name = ast::binding_key(tree, var);
        let mut out = Vec::new();
        if variable_scope(tree, var) == Some(ScopeModifier::None) {
            let mut cursor = Some(scope);
            while let Some(c) = cursor {
                if let Some(binding) = self.binding_in(c, &name) {
                    out.push(binding);
                }
                cursor = self.scope(c).parent;
            }
            return out;
        }
        for target in self.qualified_read_scopes(tree, var, scope) {
            if let Some(binding) = self.binding_in(target, &name) {
                out.push(binding);
            }
        }
        out
    }

    /// `_attribute_named`.
    fn attribute_named(&mut self, tree: &Ps1Tree, cmd: NodeId, scope: ScopeId) {
        for reference in named_references(tree, cmd) {
            let role = name_role(reference.role);
            if reference.role == NameRole::Reads {
                let mut cursor = Some(scope);
                while let Some(c) = cursor {
                    if let Some(binding) = self.binding_in(c, &reference.key) {
                        self.binding_arena[binding.0].reads.push(Occurrence::new(cmd, role, reference.key.clone()));
                    }
                    cursor = self.scope(c).parent;
                }
                continue;
            }
            let target = match self.named_scope(&reference, scope) {
                Some(target) => target,
                None => continue,
            };
            if let Some(binding) = self.binding_in(target, &reference.key) {
                self.binding_arena[binding.0].writes.push(Occurrence::new(cmd, role, reference.key.clone()));
            }
        }
        let sweeps = self.sweeps_at.get(&cmd).cloned().unwrap_or_default();
        for k in sweeps {
            let sweep = self.sweeps[k].clone();
            self.attribute_sweep(&sweep);
        }
    }

    /// `_attribute_sweep`.
    fn attribute_sweep(&mut self, sweep: &EnvironmentSweep) {
        let writes = sweep.writes();
        let role = if writes { OccurrenceRole::WriteObserving } else { OccurrenceRole::Read };
        let keys = self.swept_keys.get(&sweep.pattern).cloned().unwrap_or_default();
        for key in keys {
            if let Some(binding) = self.binding_in(self.root_scope, &key) {
                let occurrence = Occurrence::new(sweep.node, role, key);
                let binding = &mut self.binding_arena[binding.0];
                if writes {
                    binding.writes.push(occurrence);
                } else {
                    binding.reads.push(occurrence);
                }
            }
        }
    }

    /// `_record`: files one variable occurrence against `binding`, among its writes or its reads.
    fn record(&mut self, tree: &Ps1Tree, binding: BindingId, var: NodeId, into_writes: bool) {
        let role = occurrence_role(tree, var);
        let entry = &mut self.binding_arena[binding.0];
        let occurrence = Occurrence::new(var, role, entry.name.clone());
        if into_writes {
            entry.writes.push(occurrence);
        } else {
            entry.reads.push(occurrence);
        }
        self.binding_of.entry(var).or_insert(binding);
    }

    /// `_lookup_write_binding`.
    fn lookup_write_binding(&self, tree: &Ps1Tree, var: NodeId, scope: ScopeId) -> Option<BindingId> {
        let defining = self.defining_scope(tree, var, scope)?;
        self.binding_in(defining, &ast::binding_key(tree, var))
    }

    /// `_attribute_read`.
    fn attribute_read(&mut self, tree: &Ps1Tree, var: NodeId, scope: ScopeId) {
        let modifier = variable_scope(tree, var).unwrap_or_default();
        if modifier == ScopeModifier::None {
            self.attribute_bare_read(tree, var, scope);
        } else if modifier == ScopeModifier::Env {
            if let Some(binding) = self.binding_in(self.root_scope, &ast::binding_key(tree, var)) {
                self.record(tree, binding, var, false);
            }
        } else if is_variable_qualifier(modifier) {
            for binding in self.bindings_a_read_reaches(tree, var, scope) {
                self.record(tree, binding, var, false);
            }
        } else if modifier == ScopeModifier::Using {
            self.attribute_using_read(tree, var, scope);
        }
    }

    /// `_attribute_using_read`.
    fn attribute_using_read(&mut self, tree: &Ps1Tree, var: NodeId, scope: ScopeId) {
        let key = ast::binding_key(tree, var);
        for target in self.qualified_read_scopes(tree, var, scope) {
            if let Some(binding) = self.binding_in(target, &key) {
                self.binding_arena[binding.0].read_through_using = true;
                self.binding_of.insert(var, binding);
            }
        }
    }

    /// `_qualified_read_scopes`.
    fn qualified_read_scopes(&self, tree: &Ps1Tree, var: NodeId, scope: ScopeId) -> Vec<ScopeId> {
        let modifier = variable_scope(tree, var).unwrap_or_default();
        if modifier == ScopeModifier::Variable {
            let mut out = Vec::new();
            let mut cursor = Some(scope);
            while let Some(c) = cursor {
                out.push(c);
                cursor = self.scope(c).parent;
            }
            return out;
        }
        if is_own_scope_qualifier(modifier) && stands_in_a_trap_body(tree, var, self.scope(scope)) {
            return Vec::new();
        }
        self.defining_scope(tree, var, scope).into_iter().collect()
    }

    /// `_attribute_bare_read`.
    fn attribute_bare_read(&mut self, tree: &Ps1Tree, var: NodeId, scope: ScopeId) {
        let name = variable_name_lower(tree, var);
        let mut cursor = Some(scope);
        while let Some(c) = cursor {
            if let Some(binding) = self.binding_in(c, &name) {
                self.record(tree, binding, var, false);
            }
            cursor = self.scope(c).parent;
        }
    }
}

/// `_scriptblock_kind`.
fn scriptblock_kind(tree: &Ps1Tree, node: NodeId) -> ScopeKind {
    match tree.parent(node).map(|p| tree.kind(p)) {
        Some(Ps1::FunctionDefinition { body, .. }) if *body == Some(node) => ScopeKind::Function,
        _ => ScopeKind::ScriptBlock,
    }
}

/// The grouping half of `_alias_classes`: the bindings a chain of definitions gives one object
/// to, each class beside the definitions that joined it, in the order of the reference's dict.
fn group_alias_classes(links: &[AliasLink]) -> Vec<(Vec<BindingId>, Vec<AliasLink>)> {
    let mut class_of: IndexMap<BindingId, usize> = IndexMap::new();
    let mut lists: Vec<Vec<BindingId>> = Vec::new();
    let mut joined: Vec<Vec<AliasLink>> = Vec::new();
    for link in links {
        let here = match class_of.get(&link.first) {
            Some(&here) => here,
            None => {
                lists.push(vec![link.first]);
                joined.push(Vec::new());
                class_of.insert(link.first, lists.len() - 1);
                lists.len() - 1
            }
        };
        let there = class_of.get(&link.second).copied();
        if there != Some(here) {
            let moved: Vec<BindingId> = match there {
                None => {
                    lists[here].push(link.second);
                    vec![link.second]
                }
                Some(there) => {
                    let members = lists[there].clone();
                    lists[here].extend(members.iter().copied());
                    let carried = std::mem::take(&mut joined[there]);
                    joined[here].extend(carried);
                    members
                }
            };
            for binding in moved {
                class_of.insert(binding, here);
            }
        }
        joined[here].push(*link);
    }
    let mut seen: HashSet<usize> = HashSet::new();
    let mut out = Vec::new();
    for (_, &index) in &class_of {
        if !seen.insert(index) {
            continue;
        }
        out.push((lists[index].clone(), joined[index].clone()));
    }
    out
}
