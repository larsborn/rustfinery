//! Where a terminating error raised at a point in a PowerShell script goes: a port of
//! `refinery.lib.scripts.ps1.analysis.faults`.
//!
//! [`FaultReach`] is `Ps1FaultReach`. Deviations forced by the arena and the borrow rules:
//!
//! - Every method takes the tree it reads (`&Ps1Tree`); the kept answers are `RefCell` maps keyed
//!   by [`NodeId`] (the reference keys them by `id(node)`).
//! - The reference draws the descended control-flow graph (and its dispatch, where none is handed
//!   in) on first demand. Drawing it needs `&mut Ps1Tree` (frame budget, session memo), so
//!   [`build_fault_reach`] draws it at once. The model is discarded whenever the tree moves, so the
//!   answers are the same; only when the graph is drawn differs. Where the handed model holds no
//!   graph at all (no root), the reference raises `ValueError` once the dispatch is needed; here
//!   the dispatch is one that reads no tree, and every positional question finds no place.
//! - `RaiseVerdicts` and `SkipVerdicts` (the protocols) are the traits [`RaiseVerdicts`] and
//!   [`SkipVerdicts`]; a caller hands them in as `Rc<dyn ...>`, since the reference keeps the
//!   scan and the walks it builds for one reading by the reading's identity. The kept scan and
//!   walks hold the reading weakly. An observer of [`SkipVerdicts::observers`] is a closure over the
//!   tree and a graph node.
//! - A `Ps1Reading` or `_Unguarded` held by a region is a [`ReadingRef`], compared by identity.
//! - `float('inf')` / `float('-inf')` depths are `f64` infinities.
//! - The ast predicates are read through their `_ref` twins, which count no frames; like the value
//!   domain, this analysis does not model the recursion limit of the reference.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::{Rc, Weak};

use indexmap::{IndexMap, IndexSet};

use crate::scripts::base::analysis::cfg::{plain_successors, CfgNode, ControlFlowGraph, Flow, Projection};
use crate::scripts::base::analysis::components::Condensation;
use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::ast;
use crate::scripts::ps1::model::{integer_value, Ps1, Ps1Tree};

use super::callgraph::{BodyCallers, CallGraph};
use super::cfg::{build_control_flow_model_with, dispatch_for, ControlFlowModel, TrapSet};
use super::dispatch::{member_of, preferences_of, Dispatch, ErrorKind, Fate, Reading, ERROR_KINDS, INFINITE_DEPTH};
use super::handlers::{handler_acts, names_every_error, settled, TrapDisposition};
use super::session::{session_of, stops_on_error, writes_stop_to_the_default_table};
use super::values::{evaluate, text_of};

/// The call graph of a script, handed over on first need (`Callable[[], Ps1CallGraph]`).
pub type CallsFn = Rc<dyn Fn() -> Rc<CallGraph>>;

/// An observer of [`SkipVerdicts::observers`]: whether a member of a region is observed.
pub type Observer = Rc<dyn Fn(&Ps1Tree, CfgNode) -> bool>;

/// `_STRICT_MODE_COMMANDS`.
const STRICT_MODE_COMMANDS: [&str; 2] = ["set-psdebug", "set-strictmode"];

/// `_spelled_text`.
fn spelled_text(tree: &Ps1Tree, node: NodeId) -> Option<String> {
    let written = ast::string_value_ref(tree, Some(node));
    if written.is_some() || !matches!(tree.kind(node), Ps1::BinaryExpression { .. }) {
        return written;
    }
    text_of(&evaluate(tree, Some(node)).value)
}

/// `_arms_strict_mode`.
fn arms_strict_mode(tree: &Ps1Tree, node: NodeId) -> bool {
    if matches!(tree.kind(node), Ps1::CommandInvocation { .. }) {
        if let Some(name) = ast::resolve_command_name(tree, node) {
            if STRICT_MODE_COMMANDS.contains(&name.as_str()) {
                return true;
            }
        }
    }
    let Some(written) = spelled_text(tree, node) else { return false };
    let written = pystr::lower(&written);
    STRICT_MODE_COMMANDS.iter().any(|command| written.contains(command))
}

/// `_arms_strict_mode_v2`.
fn arms_strict_mode_v2(tree: &Ps1Tree, node: NodeId) -> bool {
    if matches!(tree.kind(node), Ps1::CommandInvocation { .. }) {
        if ast::resolve_command_name(tree, node).as_deref() != Some("set-strictmode") {
            return false;
        }
        let version = ast::bound_argument_value(tree, node, "version");
        let is_one = match version.map(|v| tree.kind(v)) {
            Some(Ps1::IntegerLiteral { raw, .. }) => integer_value(raw) == 1.into(),
            _ => false,
        };
        return !is_one;
    }
    let Some(written) = spelled_text(tree, node) else { return false };
    if !pystr::lower(&written).contains("set-strictmode") {
        return false;
    }
    if let Some(parent) = tree.parent(node) {
        if let Ps1::CommandInvocation { name, .. } = tree.kind(parent) {
            if *name == Some(node) {
                return false;
            }
        }
    }
    true
}

/// `ends_the_script(element, stop_default, converts=...)`: whether an error raised at *element*
/// stops the script, rather than being reported and stepped over, where no handler takes it.
pub fn ends_the_script(tree: &Ps1Tree, element: NodeId, stop_default: bool, converts: &dyn Fn(&Ps1Tree, NodeId) -> bool) -> bool {
    for node in tree.walk(element) {
        match tree.kind(node) {
            Ps1::ThrowStatement { .. } => return true,
            Ps1::TrapStatement { .. } if converts(tree, node) => return true,
            Ps1::CommandInvocation { .. } if stop_default || stops_on_error(tree, node) => return true,
            _ => {}
        }
    }
    false
}

/// `_normal_successors`.
fn normal_successors(graph: &ControlFlowGraph, node: CfgNode) -> Vec<CfgNode> {
    plain_successors(graph, node)
}

/// `_enclosing_trap_body`.
fn enclosing_trap_body(tree: &Ps1Tree, node: NodeId, memo: &mut HashMap<NodeId, Option<NodeId>>) -> Option<NodeId> {
    let mut climbed: Vec<NodeId> = Vec::new();
    let mut found: Option<NodeId> = None;
    let mut cursor = tree.parent(node);
    while let Some(c) = cursor {
        if let Some(&known) = memo.get(&c) {
            found = known;
            break;
        }
        match tree.kind(c) {
            Ps1::TrapStatement { .. } => {
                found = Some(c);
                break;
            }
            Ps1::ScriptBlock { .. } => break,
            _ => {}
        }
        climbed.push(c);
        cursor = tree.parent(c);
    }
    for step in climbed {
        memo.insert(step, found);
    }
    found
}

/// What `within` of a region answers: whether a node was built for the statements it measures.
#[derive(Clone)]
pub enum Within {
    /// The nodes built for some statements (`graph.builder_of(...)`).
    Built(HashSet<CfgNode>),
    /// `_anything_but(excluded)`.
    AnythingBut(CfgNode),
}

impl Within {
    /// `graph.builder_of(statements)`, or `None` where one of them was not built.
    pub fn built_for(graph: &ControlFlowGraph, statements: impl IntoIterator<Item = NodeId>) -> Option<Within> {
        let built = graph.builder_of(statements)?;
        Some(Within::Built(graph.nodes().iter().copied().filter(|&node| built.holds(node)).collect()))
    }

    pub fn holds(&self, node: CfgNode) -> bool {
        match self {
            Within::Built(nodes) => nodes.contains(&node),
            Within::AnythingBut(excluded) => node != *excluded,
        }
    }
}

fn is_trap(tree: &Ps1Tree, element: Option<NodeId>) -> bool {
    element.is_some_and(|e| matches!(tree.kind(e), Ps1::TrapStatement { .. }))
}

fn is_catch_or_trap(tree: &Ps1Tree, element: NodeId) -> bool {
    matches!(tree.kind(element), Ps1::CatchClause { .. } | Ps1::TrapStatement { .. })
}

/// `Ps1StepOverRegion`: what one run makes that another, carrying on at `resumed`, does not.
pub struct StepOverRegion {
    pub graph: Rc<ControlFlowGraph>,
    pub resumed: HashSet<CfgNode>,
    pub condensation: Condensation<CfgNode>,
    pub members: Vec<CfgNode>,
    within: Within,
}

impl StepOverRegion {
    /// `Ps1StepOverRegion(steps, resumed, within)` over *graph*.
    pub fn new(tree: &Ps1Tree, graph: Rc<ControlFlowGraph>, steps: &[Vec<CfgNode>], resumed: HashSet<CfgNode>, within: Within) -> StepOverRegion {
        let flows = |node: &CfgNode| -> Vec<CfgNode> {
            let node = *node;
            if !within.holds(node) {
                return Vec::new();
            }
            if is_trap(tree, graph.element(node)) {
                return graph
                    .successors(node)
                    .iter()
                    .copied()
                    .filter(|&target| graph.is_exceptional(node, target) && !resumed.contains(&target))
                    .collect();
            }
            Projection::Forward.successors(&graph, node).into_iter().filter(|target| !resumed.contains(target)).collect()
        };
        let starts: Vec<CfgNode> = steps.iter().flatten().copied().filter(|node| !resumed.contains(node)).collect();
        let condensation = Condensation::new(starts, flows);
        let members = condensation.components.iter().flatten().copied().collect();
        StepOverRegion { graph, resumed, condensation, members, within }
    }

    /// `leaves`.
    fn leaves(&self, tree: &Ps1Tree, node: CfgNode) -> bool {
        !is_trap(tree, self.graph.element(node)) && !self.within.holds(node)
    }

    /// `query(observed)`.
    pub fn query(self: &Rc<Self>, observed: Observer) -> SkipQuery {
        let region = self.clone();
        let combined: Observer = Rc::new(move |tree: &Ps1Tree, node: CfgNode| region.leaves(tree, node) || observed(tree, node));
        SkipQuery { region: self.clone(), observed: combined, members: RefCell::new(HashMap::new()), reaches: RefCell::new(HashMap::new()) }
    }
}

/// `Ps1SkipQuery`: one reader of observability asked over one [`StepOverRegion`].
pub struct SkipQuery {
    region: Rc<StepOverRegion>,
    observed: Observer,
    members: RefCell<HashMap<usize, Rc<Vec<CfgNode>>>>,
    reaches: RefCell<HashMap<usize, bool>>,
}

impl SkipQuery {
    fn observed_members(&self, tree: &Ps1Tree, number: usize) -> Rc<Vec<CfgNode>> {
        if let Some(found) = self.members.borrow().get(&number) {
            return found.clone();
        }
        let mut hits: Vec<CfgNode> = Vec::new();
        for &member in &self.region.condensation.components[number] {
            if (self.observed)(tree, member) {
                hits.push(member);
                if hits.len() > 1 {
                    break;
                }
            }
        }
        let found = Rc::new(hits);
        self.members.borrow_mut().insert(number, found.clone());
        found
    }

    /// `reaches_observed`.
    pub fn reaches_observed(&self, tree: &Ps1Tree, node: CfgNode) -> bool {
        match self.region.condensation.number_of(&node) {
            None => false,
            Some(number) => {
                let mut memo = std::mem::take(&mut *self.reaches.borrow_mut());
                let found = self.region.condensation.holds(number, |other| !self.observed_members(tree, other).is_empty(), &mut memo, true);
                let mut kept = self.reaches.borrow_mut();
                for (key, value) in memo {
                    kept.insert(key, value);
                }
                found
            }
        }
    }
}

/// `_Fate` paired with what tells two members apart: the key `_SetFacts._key` answers.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum SetKey {
    Declined,
    Acts(NodeId),
    Jumps(u8),
}

/// `_Kind`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum TrapKind {
    Untyped,
    Typed,
    Universal,
}

fn trap_type_name(tree: &Ps1Tree, trap: NodeId) -> &str {
    match tree.kind(trap) {
        Ps1::TrapStatement { type_name, .. } => type_name,
        _ => "",
    }
}

/// `_SetFacts`.
struct SetFacts {
    trap_set: Rc<TrapSet>,
    stop: bool,
    typed: HashSet<NodeId>,
    selectable: HashSet<SetKey>,
    catching: HashSet<SetKey>,
    acts: bool,
}

impl SetFacts {
    fn new(tree: &Ps1Tree, trap_set: Rc<TrapSet>, stop: bool) -> SetFacts {
        let typed = trap_set.members().iter().copied().filter(|&t| !pystr::strip(trap_type_name(tree, t)).is_empty()).collect();
        let mut facts = SetFacts { trap_set, stop, typed, selectable: HashSet::new(), catching: HashSet::new(), acts: false };
        facts.selectable = facts.trap_set.selectable().iter().map(|&t| facts.key(tree, t)).collect();
        facts.catching = facts.catching_without(tree, &HashSet::new());
        facts.acts = facts.trap_set.selectable().iter().any(|&t| handler_acts(tree, t));
        facts
    }

    fn keepers(&self, tree: &Ps1Tree, proposed: &[NodeId]) -> Vec<NodeId> {
        let chosen: HashSet<NodeId> = proposed.iter().copied().collect();
        let mut kinds: HashSet<TrapKind> = HashSet::new();
        let mut keepers = Vec::new();
        for &trap in self.trap_set.selectable().iter().rev() {
            if chosen.contains(&trap) {
                let kind = Self::kind(tree, trap);
                if kinds.insert(kind) {
                    keepers.push(trap);
                }
            }
        }
        keepers
    }

    fn kind(tree: &Ps1Tree, trap: NodeId) -> TrapKind {
        let name = trap_type_name(tree, trap);
        if pystr::strip(name).is_empty() {
            return TrapKind::Untyped;
        }
        if names_every_error(name) {
            return TrapKind::Universal;
        }
        TrapKind::Typed
    }

    fn key(&self, tree: &Ps1Tree, trap: NodeId) -> SetKey {
        if handler_acts(tree, trap) {
            return SetKey::Acts(trap);
        }
        SetKey::Jumps(settled(self.trap_set.disposition(trap), self.stop).0)
    }

    fn catching_without(&self, tree: &Ps1Tree, removed: &HashSet<NodeId>) -> HashSet<SetKey> {
        let keys: HashSet<SetKey> = self.trap_set.selection.catching(removed).into_iter().map(|t| self.key(tree, t)).collect();
        if keys.is_empty() {
            [SetKey::Declined].into_iter().collect()
        } else {
            keys
        }
    }

    fn selectable_alike(&self) -> bool {
        self.selectable.len() <= 1
    }

    fn disposes_alike_without(&self, tree: &Ps1Tree, removed: &HashSet<NodeId>) -> bool {
        let catching = self.catching_without(tree, removed);
        if self.typed.is_disjoint(removed) {
            return catching == self.catching;
        }
        self.selectable.len() == 1 && catching.is_subset(&self.selectable)
    }
}

/// `RaiseVerdicts`: what the points of one tree may raise under one reading of the world, and
/// which bodies its calls run.
pub trait RaiseVerdicts {
    /// The kinds of error *point* may raise, judged where it stands.
    fn kinds(&self, tree: &Ps1Tree, point: NodeId) -> ErrorKind;
    /// The bodies of the script *call* may run, or `None` where it may run one that cannot be
    /// named.
    fn bodies_run_by(&self, tree: &Ps1Tree, call: NodeId) -> Option<Vec<NodeId>>;
    /// The bodies evaluating *node* may run, and whether it may run one that cannot be named.
    fn bodies_consulted(&self, tree: &Ps1Tree, node: NodeId) -> (Rc<Vec<NodeId>>, bool);
    /// Whether *body* may run itself again through the calls its points make.
    fn is_recursive(&self, tree: &Ps1Tree, body: NodeId) -> bool;
}

/// `SkipVerdicts`: whether a statement one run executes and the other does not does something a
/// run can see.
pub trait SkipVerdicts {
    /// For each of *regions* of *graph*, whether a member of it is observed by a run that rejoins
    /// the other where the region resumes.
    fn observers(&self, tree: &Ps1Tree, graph: &Rc<ControlFlowGraph>, regions: &[Rc<StepOverRegion>]) -> Vec<Observer>;
}

fn address<T: ?Sized>(rc: &Rc<T>) -> usize {
    Rc::as_ptr(rc) as *const () as usize
}

/// One reading of where an error goes (`_Reading`): a `Ps1Reading`, asked under every value of
/// the outward flag, or `_Unguarded`, the reading of a called body by a caller that does not pass
/// errors outward. `serial` tells two `_Unguarded` objects over one reading apart.
#[derive(Clone)]
pub enum ReadingRef {
    Real(Rc<Reading>),
    Unguarded(Rc<Reading>, u64),
}

impl ReadingRef {
    fn fate(&self, tree: &Ps1Tree, point: NodeId, kinds: ErrorKind) -> Option<Fate> {
        match self {
            ReadingRef::Real(reading) => reading.fate(tree, point, kinds, None),
            ReadingRef::Unguarded(reading, _) => reading.fate(tree, point, kinds, Some(false)),
        }
    }

    fn identity(&self) -> (usize, u64) {
        match self {
            ReadingRef::Real(reading) => (address(reading), 0),
            ReadingRef::Unguarded(reading, serial) => (address(reading), *serial),
        }
    }

    fn is(&self, reading: &Rc<Reading>) -> bool {
        matches!(self, ReadingRef::Real(r) if Rc::ptr_eq(r, reading))
    }
}

/// `_Region`.
struct Region {
    outer: NodeId,
    graph: Rc<ControlFlowGraph>,
    reading: ReadingRef,
    inners: IndexSet<NodeId>,
}

/// `_Regions`.
#[derive(Default)]
struct Regions {
    regions: IndexMap<(NodeId, (usize, u64)), Region>,
}

impl Regions {
    fn add(&mut self, outer: NodeId, graph: &Rc<ControlFlowGraph>, reading: &ReadingRef, inner: NodeId) {
        let key = (outer, reading.identity());
        let region = self
            .regions
            .entry(key)
            .or_insert_with(|| Region { outer, graph: graph.clone(), reading: reading.clone(), inners: IndexSet::new() });
        region.inners.insert(inner);
    }
}

/// `_Holders`.
#[derive(Clone)]
struct Holders {
    own: HashSet<NodeId>,
    shared: bool,
}

/// `_Scope`.
struct Scope {
    group: usize,
    owner: NodeId,
    offered: bool,
    bodies: Option<HashSet<NodeId>>,
    holders: Option<Holders>,
}

/// `_Found`.
#[derive(Default)]
struct Found {
    total: usize,
    groups: HashMap<usize, usize>,
    owners: HashMap<NodeId, usize>,
    pairs: HashMap<(usize, NodeId), usize>,
    offered_total: usize,
    offered: HashMap<usize, usize>,
}

impl Found {
    fn add(&mut self, scope: &Scope) {
        let (group, owner) = (scope.group, scope.owner);
        self.total += 1;
        *self.groups.entry(group).or_default() += 1;
        *self.owners.entry(owner).or_default() += 1;
        *self.pairs.entry((group, owner)).or_default() += 1;
        if scope.offered {
            self.offered_total += 1;
            *self.offered.entry(group).or_default() += 1;
        }
    }

    fn empty(&self) -> bool {
        self.total == 0
    }

    fn another(&self, group: usize, owner: NodeId) -> bool {
        let total = self.total as isize;
        let groups = *self.groups.get(&group).unwrap_or(&0) as isize;
        let owners = *self.owners.get(&owner).unwrap_or(&0) as isize;
        let pairs = *self.pairs.get(&(group, owner)).unwrap_or(&0) as isize;
        total - groups - owners + pairs > 0
    }

    fn offered_besides(&self, group: usize) -> bool {
        self.offered_total > *self.offered.get(&group).unwrap_or(&0)
    }

    fn offered_to(&self, group: usize) -> bool {
        *self.offered.get(&group).unwrap_or(&0) > 0
    }
}

/// `_Scopes`.
struct Scopes {
    shared: HashSet<NodeId>,
    by_owner: HashMap<NodeId, Found>,
    by_body: HashMap<NodeId, Found>,
    by_holder: HashMap<NodeId, Found>,
    every_body: Found,
    every_call: Found,
    sharing: Found,
}

impl Scopes {
    fn new(shared: HashSet<NodeId>) -> Scopes {
        Scopes {
            shared,
            by_owner: HashMap::new(),
            by_body: HashMap::new(),
            by_holder: HashMap::new(),
            every_body: Found::default(),
            every_call: Found::default(),
            sharing: Found::default(),
        }
    }

    fn add(&mut self, scope: Scope) {
        self.by_owner.entry(scope.owner).or_default().add(&scope);
        match &scope.bodies {
            None => self.every_body.add(&scope),
            Some(bodies) => {
                for &body in bodies {
                    self.by_body.entry(body).or_default().add(&scope);
                }
            }
        }
        match &scope.holders {
            None => self.every_call.add(&scope),
            Some(holders) => {
                for &holder in &holders.own {
                    self.by_holder.entry(holder).or_default().add(&scope);
                }
                if holders.shared {
                    self.sharing.add(&scope);
                }
            }
        }
    }

    fn holding(&self, tree: &Ps1Tree, statement: NodeId) -> Vec<&Found> {
        let mut out: Vec<&Found> = Vec::new();
        let mut cursor = Some(statement);
        while let Some(c) = cursor {
            if let Some(found) = self.by_owner.get(&c) {
                out.push(found);
            }
            cursor = tree.parent(c);
        }
        let mut in_a_body = false;
        let mut cursor = tree.parent(statement);
        while let Some(c) = cursor {
            if matches!(tree.kind(c), Ps1::ScriptBlock { .. }) {
                in_a_body = true;
                if let Some(found) = self.by_body.get(&c) {
                    out.push(found);
                }
            }
            cursor = tree.parent(c);
        }
        if in_a_body {
            out.push(&self.every_body);
        }
        if let Some(found) = self.by_holder.get(&statement) {
            out.push(found);
        }
        if self.shared.contains(&statement) {
            out.push(&self.sharing);
        }
        if self.every_call.empty() {
            return out;
        }
        if tree.walk(statement).into_iter().any(|node| matches!(tree.kind(node), Ps1::CommandInvocation { .. } | Ps1::InvokeMember { .. })) {
            out.push(&self.every_call);
        }
        out
    }
}

/// `_CarryOns`.
#[derive(Default)]
struct CarryOns {
    slots: HashMap<NodeId, CfgNode>,
    completions: HashMap<NodeId, Vec<CfgNode>>,
}

/// `_descends`.
fn descends(tree: &Ps1Tree, node: NodeId, ancestor: NodeId) -> bool {
    let mut cursor = Some(node);
    while let Some(c) = cursor {
        if c == ancestor {
            return true;
        }
        cursor = tree.parent(c);
    }
    false
}

/// `_bare_call`: the command a statement consists of and does nothing else with.
fn bare_call(tree: &Ps1Tree, point: NodeId) -> Option<NodeId> {
    let mut operand = ast::fault_operand(tree, point);
    loop {
        match operand.map(|o| tree.kind(o)) {
            Some(Ps1::Pipeline { elements }) if elements.len() == 1 => {
                let Ps1::PipelineElement { expression, redirections } = tree.kind(elements[0]) else {
                    // `element.redirections` of a node that is no pipeline element raises in
                    // the reference; the parser never builds one.
                    return None;
                };
                if !redirections.is_empty() {
                    return None;
                }
                operand = *expression;
            }
            Some(Ps1::PipelineElement { expression, redirections }) if redirections.is_empty() => {
                operand = *expression;
            }
            _ => break,
        }
    }
    let operand = operand?;
    match tree.kind(operand) {
        Ps1::CommandInvocation { redirections, .. } if redirections.is_empty() => Some(operand),
        _ => None,
    }
}

/// `_inside_one_of`.
fn inside_one_of(tree: &Ps1Tree, node: NodeId, ancestors: &HashSet<NodeId>) -> bool {
    let mut cursor = Some(node);
    while let Some(c) = cursor {
        if ancestors.contains(&c) {
            return true;
        }
        cursor = tree.parent(c);
    }
    false
}

/// `_acting`.
fn acting(tree: &Ps1Tree, fate: &Fate) -> BTreeSet<NodeId> {
    fate.caught.iter().chain(fate.trapped.iter()).copied().filter(|&handler| handler_acts(tree, handler)).collect()
}

/// `_landed`.
fn landed(fate: &Fate) -> BTreeSet<NodeId> {
    fate.carried.union(&fate.swallowed).copied().collect()
}

/// `_holders_of`.
fn holders_of(tree: &Ps1Tree, sites: &[NodeId]) -> HashSet<NodeId> {
    let mut found: HashSet<NodeId> = HashSet::new();
    for &site in sites {
        let mut cursor = Some(site);
        while let Some(c) = cursor {
            if !found.insert(c) {
                break;
            }
            cursor = tree.parent(c);
        }
    }
    found
}

/// `_arrives_nowhere`.
fn arrives_nowhere(fate: &Fate) -> bool {
    !(!fate.carried.is_empty()
        || !fate.caught.is_empty()
        || !fate.swallowed.is_empty()
        || !fate.trapped.is_empty()
        || fate.offered_to_traps
        || !fate.replaces.is_empty()
        || fate.leaves())
}

/// `_differs_beyond_regions`.
fn differs_beyond_regions(tree: &Ps1Tree, before: &Fate, after: &Fate) -> bool {
    if acting(tree, before) != acting(tree, after) {
        return true;
    }
    if before.ends_run != after.ends_run || before.to_caller != after.to_caller || before.replaces != after.replaces {
        return true;
    }
    let first = landed(before);
    let second = landed(after);
    first != second && (first.is_empty() || second.is_empty())
}

/// `_collect_regions`.
fn collect_regions(
    tree: &Ps1Tree,
    graph: &Rc<ControlFlowGraph>,
    before: &Fate,
    after: &Fate,
    real: &ReadingRef,
    without: &ReadingRef,
    regions: &mut Regions,
) -> bool {
    let first = landed(before);
    let second = landed(after);
    for &a in &first {
        for &b in &second {
            if a == b {
                continue;
            }
            let (inner, outer, reading) = if descends(tree, a, b) {
                (a, b, real)
            } else if descends(tree, b, a) {
                (b, a, without)
            } else {
                return false;
            };
            regions.add(outer, graph, reading, inner);
        }
    }
    true
}

/// `_after`: the nodes a run enters where it carries on after the member *statement* of a list.
fn after(graph: &ControlFlowGraph, statement: NodeId, carry_ons: &CarryOns) -> Option<Vec<CfgNode>> {
    let within = graph.builder_of([statement])?;
    let mut reached: IndexSet<CfgNode> = IndexSet::new();
    if let Some(&carry_on) = carry_ons.slots.get(&statement) {
        for &successor in graph.successors(carry_on) {
            if !graph.is_exceptional(carry_on, successor) && !within.holds(successor) {
                reached.insert(successor);
            }
        }
    }
    let found: Option<&[CfgNode]> = match graph.completion_of(statement) {
        Some(found) => Some(found),
        None => carry_ons.completions.get(&statement).map(|v| v.as_slice()),
    };
    for &node in found.unwrap_or(&[]) {
        for &successor in graph.successors(node) {
            if graph.completes_into(node, successor) && !within.holds(successor) {
                reached.insert(successor);
            }
        }
    }
    if reached.is_empty() {
        None
    } else {
        Some(reached.into_iter().collect())
    }
}

/// `_raise_leaves_region`.
fn raise_leaves_region(tree: &Ps1Tree, graph: &ControlFlowGraph, member: CfgNode, outer: NodeId, reading: &ReadingRef, raises: &dyn RaiseVerdicts) -> bool {
    let Some(element) = graph.element(member) else { return false };
    if is_catch_or_trap(tree, element) {
        return false;
    }
    let kinds = raises.kinds(tree, element);
    if !kinds.any() {
        return false;
    }
    let Some(fate) = reading.fate(tree, element, kinds) else { return true };
    if fate.acts || fate.ends_run || fate.to_caller.any() || !fate.replaces.is_empty() {
        return true;
    }
    landed(&fate).into_iter().any(|statement| statement != outer && !descends(tree, statement, outer))
}

fn depth_value(depth: usize) -> f64 {
    if depth == INFINITE_DEPTH {
        f64::INFINITY
    } else {
        depth as f64
    }
}

/// `_OfferedScan`: which points are offered to the `trap` sets of which block, judged in graph
/// order and only as far as a question needs.
pub struct OfferedScan {
    raises: Weak<dyn RaiseVerdicts>,
    raises_address: usize,
    dispatch: Rc<Dispatch>,
    points: Vec<NodeId>,
    state: RefCell<ScanState>,
}

#[derive(Default)]
struct ScanState {
    cursor: usize,
    done: bool,
    by_owner: HashMap<NodeId, Vec<NodeId>>,
    traps_run: HashSet<NodeId>,
    unplaced: Vec<NodeId>,
    owners_of: HashMap<BTreeSet<NodeId>, Vec<NodeId>>,
}

impl OfferedScan {
    fn new(tree: &Ps1Tree, faults: &FaultReach, raises: &Rc<dyn RaiseVerdicts>) -> OfferedScan {
        let mut points = Vec::new();
        for graph in faults.control_flow().graphs().values() {
            for &cfg_node in graph.nodes() {
                let Some(point) = graph.element(cfg_node) else { continue };
                if is_catch_or_trap(tree, point) {
                    continue;
                }
                points.push(point);
            }
        }
        OfferedScan {
            raises: Rc::downgrade(raises),
            raises_address: address(raises),
            dispatch: faults.dispatch().clone(),
            points,
            state: RefCell::new(ScanState::default()),
        }
    }

    /// `_advance`.
    fn advance(&self, tree: &Ps1Tree) -> bool {
        if self.state.borrow().done {
            return false;
        }
        let Some(raises) = self.raises.upgrade() else {
            self.state.borrow_mut().done = true;
            return false;
        };
        loop {
            let point = {
                let mut state = self.state.borrow_mut();
                if state.cursor >= self.points.len() {
                    state.done = true;
                    return false;
                }
                let point = self.points[state.cursor];
                state.cursor += 1;
                point
            };
            let kinds = raises.kinds(tree, point);
            if !kinds.any() {
                continue;
            }
            let fate = self.dispatch.fate(tree, point, kinds);
            let mut state = self.state.borrow_mut();
            let Some(fate) = fate else {
                state.unplaced.push(point);
                return true;
            };
            let owners = match state.owners_of.get(&fate.trapped) {
                Some(owners) => owners.clone(),
                None => {
                    let mut owners: IndexSet<NodeId> = IndexSet::new();
                    for &trap in &fate.trapped {
                        state.traps_run.insert(trap);
                        if let Some(parent) = tree.parent(trap) {
                            owners.insert(parent);
                        }
                    }
                    let owners: Vec<NodeId> = owners.into_iter().collect();
                    state.owners_of.insert(fate.trapped.clone(), owners.clone());
                    owners
                }
            };
            for owner in owners {
                state.by_owner.entry(owner).or_default().push(point);
            }
            return true;
        }
    }

    /// The point at *index* of `offered_to(owner)`, advancing as far as that needs.
    fn offered_at(&self, tree: &Ps1Tree, owner: NodeId, index: usize) -> Option<NodeId> {
        loop {
            if let Some(&point) = self.state.borrow().by_owner.get(&owner).and_then(|points| points.get(index)) {
                return Some(point);
            }
            if !self.advance(tree) {
                return None;
            }
        }
    }

    /// `offered_to`: the points offered to the `trap` set *owner* holds, in graph order.
    pub fn offered_to(&self, tree: &Ps1Tree, owner: NodeId) -> Vec<NodeId> {
        let mut out = Vec::new();
        while let Some(point) = self.offered_at(tree, owner, out.len()) {
            out.push(point);
        }
        out
    }

    /// `is_offered`.
    pub fn is_offered(&self, tree: &Ps1Tree, owner: NodeId) -> bool {
        loop {
            {
                let state = self.state.borrow();
                if state.by_owner.get(&owner).is_some_and(|points| !points.is_empty())
                    || state.unplaced.iter().any(|&point| descends(tree, point, owner))
                {
                    return true;
                }
            }
            if !self.advance(tree) {
                return false;
            }
        }
    }

    /// `unplaced_within`.
    pub fn unplaced_within(&self, tree: &Ps1Tree, owner: NodeId) -> bool {
        while self.advance(tree) {}
        self.state.borrow().unplaced.iter().any(|&point| descends(tree, point, owner))
    }

    /// `may_run`.
    pub fn may_run(&self, tree: &Ps1Tree, trap: NodeId) -> bool {
        loop {
            {
                let state = self.state.borrow();
                if state.traps_run.contains(&trap) || !state.unplaced.is_empty() {
                    return true;
                }
            }
            if !self.advance(tree) {
                return false;
            }
        }
    }
}

/// A walk `_shared_query` keeps, with the readings it was built for held weakly, so that their
/// addresses, which key it, are not handed to another reading while it is kept (the reference
/// keys it by `id()` and holds neither).
struct SharedQuery {
    query: Rc<SkipQuery>,
    _raises: Weak<dyn RaiseVerdicts>,
    _skips: Weak<dyn SkipVerdicts>,
}

/// `Ps1FaultReach`: the fault routing of one script, read off its control-flow graphs.
pub struct FaultReach {
    given: Rc<ControlFlowModel>,
    calls: CallsFn,
    model: Rc<ControlFlowModel>,
    version: Option<u64>,
    dispatch: Rc<Dispatch>,
    set_facts: RefCell<HashMap<usize, Rc<SetFacts>>>,
    ending: RefCell<HashMap<NodeId, bool>>,
    stop_default: Cell<Option<bool>>,
    strict: Cell<Option<bool>>,
    strict_v2: Cell<Option<bool>>,
    trap_bodies: RefCell<HashMap<NodeId, Option<NodeId>>>,
    kept_for: Cell<Option<u64>>,
    unattributed_holders_found: RefCell<Option<Option<Rc<HashSet<NodeId>>>>>,
    offered: RefCell<Option<Rc<OfferedScan>>>,
    shared_queries: RefCell<HashMap<(u32, NodeId, usize, usize), SharedQuery>>,
    carry_ons: RefCell<HashMap<u32, Rc<CarryOns>>>,
    unguarded_serial: Cell<u64>,
}

impl FaultReach {
    /// `call_graph`.
    pub fn call_graph(&self) -> Rc<CallGraph> {
        (self.calls)()
    }

    /// `dispatch`.
    pub fn dispatch(&self) -> &Rc<Dispatch> {
        &self.dispatch
    }

    /// `control_flow`: the one graph every question is read off, descended into `$( )` and `@( )`.
    pub fn control_flow(&self) -> &Rc<ControlFlowModel> {
        &self.model
    }

    /// The control-flow model handed to the constructor.
    pub fn given(&self) -> &Rc<ControlFlowModel> {
        &self.given
    }

    /// `_script`: the tree the graphs were built over.
    fn script(&self, tree: &Ps1Tree) -> Option<NodeId> {
        self.given.graphs().values().next().map(|graph| tree.tree_root(graph.owner))
    }

    /// `fate_of`.
    pub fn fate_of(&self, tree: &Ps1Tree, node: NodeId, kinds: ErrorKind) -> Option<(Rc<ControlFlowGraph>, CfgNode, Fate)> {
        let (graph, start) = self.model.locate(tree, node)?;
        let point = graph.element(start)?;
        let fate = self.dispatch.fate(tree, point, kinds)?;
        Some((graph, start, fate))
    }

    /// `_replaces_what_is_in_flight`.
    fn replaces_what_is_in_flight(&self, tree: &Ps1Tree, graph: &ControlFlowGraph, fate: &Fate) -> bool {
        let dispatch = &self.dispatch;
        for &statement in &fate.replaces {
            if dispatch.jumps_through(tree, statement) {
                return true;
            }
            let finally_block = match tree.kind(statement) {
                Ps1::TryCatchFinally { finally_block, .. } => *finally_block,
                _ => None,
            };
            let entry = finally_block.and_then(|f| graph.node_of(f));
            let Some(entry) = entry else { return true };
            if !graph.predecessors(entry).iter().any(|&source| graph.is_exceptional(source, entry)) {
                continue;
            }
            let Some(level) = dispatch.level_of(tree, statement) else { return true };
            let fates: HashSet<Fate> = ERROR_KINDS.iter().map(|&kind| dispatch.disposed(tree, &level, statement, kind)).collect();
            if fates.len() > 1 {
                return true;
            }
        }
        false
    }

    /// `points_in`: the points inside *node* at which the graphs say something is evaluated.
    pub fn points_in(&self, tree: &Ps1Tree, node: NodeId) -> Vec<NodeId> {
        tree.walk(node).into_iter().filter(|&inner| self.model.node_of(inner).is_some()).collect()
    }

    /// `places`.
    pub fn places(&self, node: NodeId) -> bool {
        self.model.node_of(node).is_some()
    }

    /// `escapes_the_body`.
    pub fn escapes_the_body(&self, tree: &Ps1Tree, node: NodeId, kinds: ErrorKind) -> bool {
        let Some((_, _, fate)) = self.fate_of(tree, node, kinds) else { return false };
        if fate.acts || (fate.leaves() && fate.offered_to_traps) {
            return false;
        }
        !(!fate.caught.is_empty() || fate.offered_to_traps) || fate.leaves()
    }

    /// `observed_at`.
    pub fn observed_at(&self, tree: &Ps1Tree, node: NodeId, kinds: ErrorKind) -> bool {
        let Some((_, _, fate)) = self.fate_of(tree, node, kinds) else { return true };
        if fate.acts || fate.ends_run {
            return true;
        }
        fate.to_caller.any()
    }

    /// `lands_past_a_live_tail`.
    pub fn lands_past_a_live_tail(&self, tree: &Ps1Tree, node: NodeId, kinds: ErrorKind) -> bool {
        let Some((graph, start, fate)) = self.fate_of(tree, node, kinds) else { return false };
        let Some(point) = graph.element(start) else { return false };
        if normal_successors(&graph, start).is_empty() {
            return false;
        }
        let tail = self.dispatch.tail_of(tree, point);
        if !fate.carried.is_subset(&tail) || !fate.swallowed.is_subset(&tail) {
            return true;
        }
        self.replaces_what_is_in_flight(tree, &graph, &fate)
    }

    /// `_landing_depth`.
    fn landing_depth(&self, tree: &Ps1Tree, element: NodeId, kinds: ErrorKind) -> f64 {
        match self.model.locate(tree, element) {
            Some((graph, node)) if graph.element(node) == Some(element) => {}
            _ => return f64::INFINITY,
        }
        match self.dispatch.fate(tree, element, kinds) {
            None => f64::NEG_INFINITY,
            Some(fate) => depth_value(fate.outermost),
        }
    }

    /// `raises_past`: whether an error raised at a point inside *statement* may be taken past it.
    /// *memo* is the table its first question fills for the whole tree.
    pub fn raises_past(&self, tree: &Ps1Tree, statement: NodeId, raises: &dyn Fn(&Ps1Tree, NodeId) -> ErrorKind, memo: &mut HashMap<NodeId, f64>) -> bool {
        if memo.is_empty() {
            if let Some(root) = self.script(tree) {
                for node in tree.walk(root).into_iter().rev() {
                    let mut lowest = f64::INFINITY;
                    if self.model.node_of(node).is_some() {
                        let kinds = raises(tree, node);
                        if kinds.any() {
                            lowest = self.landing_depth(tree, node, kinds);
                        }
                    }
                    for child in tree.children(node) {
                        lowest = lowest.min(*memo.get(&child).unwrap_or(&f64::INFINITY));
                    }
                    memo.insert(node, lowest);
                }
            }
        }
        match memo.get(&statement) {
            None => true,
            Some(&lowest) => lowest < depth_value(self.dispatch.depth_of(tree, statement)),
        }
    }

    /// `raises_out_of_the_body`.
    pub fn raises_out_of_the_body(&self, tree: &Ps1Tree, statement: NodeId, raises: &dyn Fn(&Ps1Tree, NodeId) -> ErrorKind, memo: &mut HashMap<NodeId, bool>) -> bool {
        if memo.is_empty() {
            if let Some(root) = self.script(tree) {
                for node in tree.walk(root).into_iter().rev() {
                    let mut found = false;
                    if self.model.node_of(node).is_some() {
                        let kinds = raises(tree, node);
                        if kinds.any() {
                            found = match self.dispatch.fate(tree, node, kinds) {
                                None => true,
                                Some(fate) => fate.to_caller.any(),
                            };
                        }
                    }
                    let value = found
                        || tree
                            .children(node)
                            .into_iter()
                            .filter(|&child| !matches!(tree.kind(child), Ps1::ScriptBlock { .. }))
                            .any(|child| *memo.get(&child).unwrap_or(&false));
                    memo.insert(node, value);
                }
            }
        }
        *memo.get(&statement).unwrap_or(&true)
    }

    /// `kinds_the_try_catches`.
    pub fn kinds_the_try_catches(
        &self,
        tree: &Ps1Tree,
        operand: NodeId,
        cleared: &mut dyn FnMut(&Ps1Tree, NodeId) -> bool,
        handed_back: &dyn Fn(&Ps1Tree, NodeId) -> ErrorKind,
    ) -> ErrorKind {
        let mut kinds = ErrorKind::NONE;
        if ast::raises_a_caught_terminating_error_ref(tree, operand, Some(&mut *cleared)) {
            kinds = kinds | ErrorKind::STATEMENT;
        }
        if ast::is_soft_error_source_ref(tree, operand, Some(&mut *cleared)) && self.error_is_terminating(tree, operand) {
            kinds = kinds | ErrorKind::MARKED;
        }
        kinds | handed_back(tree, operand)
    }

    /// `never_runs`.
    pub fn never_runs(&self, tree: &Ps1Tree, node: NodeId, raises: &Rc<dyn RaiseVerdicts>) -> bool {
        self.forget_a_moved_tree(tree);
        let trap = enclosing_trap_body(tree, node, &mut self.trap_bodies.borrow_mut());
        let Some(trap) = trap else { return false };
        let scan = self.offered_scan(tree, raises);
        if self.moved(tree) {
            return false;
        }
        !scan.may_run(tree, trap)
    }

    /// `escapes_a_trap_body`.
    pub fn escapes_a_trap_body(&self, tree: &Ps1Tree, node: NodeId, kinds: ErrorKind) -> bool {
        self.forget_a_moved_tree(tree);
        let trap = enclosing_trap_body(tree, node, &mut self.trap_bodies.borrow_mut());
        trap.is_some() && self.escapes_the_body(tree, node, kinds)
    }

    /// `deleting_the_raise_resurrects_a_continuation`.
    pub fn deleting_the_raise_resurrects_a_continuation(&self, tree: &Ps1Tree, node: NodeId, kinds: ErrorKind) -> bool {
        self.lands_past_a_live_tail(tree, node, kinds) || self.escapes_a_trap_body(tree, node, kinds)
    }

    /// `error_is_terminating`.
    pub fn error_is_terminating(&self, tree: &Ps1Tree, node: NodeId) -> bool {
        self.terminates(tree, node)
    }

    /// `removable_traps`.
    pub fn removable_traps(&self, tree: &Ps1Tree, traps: &[NodeId], raises: &Rc<dyn RaiseVerdicts>, skips: &Rc<dyn SkipVerdicts>) -> Vec<NodeId> {
        let mut by_set: IndexMap<usize, (Rc<TrapSet>, Vec<NodeId>)> = IndexMap::new();
        for &trap in traps {
            if let Some(trap_set) = self.trap_set_of(trap) {
                by_set.entry(address(&trap_set)).or_insert_with(|| (trap_set.clone(), Vec::new())).1.push(trap);
            }
        }
        let mut removable = Vec::new();
        for (_, (trap_set, proposed)) in by_set {
            removable.extend(self.removable_from(tree, &trap_set, &proposed, raises, skips));
        }
        removable
    }

    fn removable_from(
        &self,
        tree: &Ps1Tree,
        trap_set: &Rc<TrapSet>,
        proposed: &[NodeId],
        raises: &Rc<dyn RaiseVerdicts>,
        skips: &Rc<dyn SkipVerdicts>,
    ) -> Vec<NodeId> {
        if !self.removing_matters(tree, trap_set, proposed, raises, skips) {
            return proposed.to_vec();
        }
        for keeper in self.facts(tree, trap_set).keepers(tree, proposed) {
            let rest: Vec<NodeId> = proposed.iter().copied().filter(|&t| t != keeper).collect();
            if !rest.is_empty() && !self.removing_matters(tree, trap_set, &rest, raises, skips) {
                return rest;
            }
        }
        let spare: Vec<NodeId> = proposed.iter().copied().filter(|&t| !trap_set.selection.is_selectable(t)).collect();
        if !spare.is_empty() && !self.removing_matters(tree, trap_set, &spare, raises, skips) {
            return spare;
        }
        Vec::new()
    }

    /// `removing_traps_is_observed`. `Err` where the reference raises `ValueError`.
    pub fn removing_traps_is_observed(
        &self,
        tree: &Ps1Tree,
        traps: &[NodeId],
        raises: &Rc<dyn RaiseVerdicts>,
        skips: &Rc<dyn SkipVerdicts>,
    ) -> Result<bool, &'static str> {
        let Some(&first) = traps.first() else { return Err("no trap was named") };
        let Some(trap_set) = self.trap_set_of(first) else { return Ok(true) };
        if traps.iter().any(|&trap| !self.trap_set_of(trap).is_some_and(|other| Rc::ptr_eq(&other, &trap_set))) {
            return Err("the traps named belong to more than one set");
        }
        Ok(self.removing_matters(tree, &trap_set, traps, raises, skips))
    }

    fn trap_set_of(&self, trap: NodeId) -> Option<Rc<TrapSet>> {
        self.model.trap_set_of(trap)
    }

    /// `_forget_a_moved_tree`.
    fn forget_a_moved_tree(&self, tree: &Ps1Tree) {
        let version = self.script(tree).map(|root| tree.tree_version(tree.tree_root(root)));
        if version != self.kept_for.get() {
            self.trap_bodies.borrow_mut().clear();
            *self.offered.borrow_mut() = None;
            self.shared_queries.borrow_mut().clear();
            self.carry_ons.borrow_mut().clear();
            *self.unattributed_holders_found.borrow_mut() = None;
            self.kept_for.set(version);
        }
    }

    /// `_moved`.
    fn moved(&self, tree: &Ps1Tree) -> bool {
        match (self.version, self.script(tree)) {
            (Some(version), Some(root)) => tree.tree_version(tree.tree_root(root)) != version,
            _ => true,
        }
    }

    fn facts(&self, tree: &Ps1Tree, trap_set: &Rc<TrapSet>) -> Rc<SetFacts> {
        let key = address(trap_set);
        if let Some(found) = self.set_facts.borrow().get(&key) {
            return found.clone();
        }
        let facts = Rc::new(SetFacts::new(tree, trap_set.clone(), self.stops_on_every_error(tree)));
        self.set_facts.borrow_mut().insert(key, facts.clone());
        facts
    }

    /// `edits_that_wait`: the indices of the groups that wait for the others to land, and the
    /// statements of a group that wait for the `trap` deletions of their own group.
    pub fn edits_that_wait(
        &self,
        tree: &Ps1Tree,
        deleted: &[Vec<NodeId>],
        touched: &[Vec<NodeId>],
        raises: &Rc<dyn RaiseVerdicts>,
    ) -> (HashSet<usize>, HashSet<NodeId>) {
        let scan = self.offered_scan(tree, raises);
        let shared = self.unattributed_holders(tree).map(|h| (*h).clone()).unwrap_or_default();
        let mut scopes = Scopes::new(shared);
        for (index, traps) in deleted.iter().enumerate() {
            let mut owners: IndexSet<NodeId> = IndexSet::new();
            for &trap in traps {
                if let Some(parent) = tree.parent(trap) {
                    owners.insert(parent);
                }
            }
            for owner in owners {
                let offered = scan.is_offered(tree, owner);
                let bodies = self.bodies_run_within(tree, owner, raises.as_ref());
                let holders = self.site_holders_above(tree, owner);
                scopes.add(Scope { group: index, owner, offered, bodies, holders });
            }
        }
        let mut waiting: HashSet<usize> = HashSet::new();
        let mut withheld: HashSet<NodeId> = HashSet::new();
        for (index, statements) in touched.iter().enumerate() {
            let own: HashSet<NodeId> = deleted.get(index).map(|d| d.iter().copied().collect()).unwrap_or_default();
            for &statement in statements {
                if own.contains(&statement) {
                    let Some(parent) = tree.parent(statement) else { continue };
                    if !scan.is_offered(tree, parent) {
                        continue;
                    }
                    if scopes.holding(tree, statement).iter().any(|found| found.another(index, parent)) {
                        waiting.insert(index);
                    }
                    continue;
                }
                for found in scopes.holding(tree, statement) {
                    if found.offered_besides(index) {
                        waiting.insert(index);
                    }
                    if found.offered_to(index) {
                        withheld.insert(statement);
                    }
                }
            }
        }
        (waiting, withheld)
    }

    /// `_site_holders_above`.
    fn site_holders_above(&self, tree: &Ps1Tree, owner: NodeId) -> Option<Holders> {
        let (sites, runs_a_function) = self.climb_to_sites(tree, &[owner])?;
        let holders = holders_of(tree, &sites);
        if !runs_a_function {
            return Some(Holders { own: holders, shared: false });
        }
        self.unattributed_holders(tree)?;
        Some(Holders { own: holders, shared: true })
    }

    /// `_unattributed_holders`.
    fn unattributed_holders(&self, tree: &Ps1Tree) -> Option<Rc<HashSet<NodeId>>> {
        self.forget_a_moved_tree(tree);
        if let Some(found) = self.unattributed_holders_found.borrow().as_ref() {
            return found.clone();
        }
        let unattributed: Vec<NodeId> = self.call_graph().unattributed_sites().to_vec();
        let holders = self.climb_to_sites(tree, &unattributed).map(|(sites, _)| {
            let mut all = unattributed.clone();
            all.extend(sites);
            Rc::new(holders_of(tree, &all))
        });
        *self.unattributed_holders_found.borrow_mut() = Some(holders.clone());
        holders
    }

    /// `_climb_to_sites`.
    fn climb_to_sites(&self, tree: &Ps1Tree, starts: &[NodeId]) -> Option<(Vec<NodeId>, bool)> {
        let mut found: IndexSet<NodeId> = IndexSet::new();
        let mut seen: HashSet<NodeId> = HashSet::new();
        let mut pending: Vec<NodeId> = starts.to_vec();
        let mut runs_a_function = false;
        let calls = self.call_graph();
        while let Some(start) = pending.pop() {
            let mut cursor = Some(start);
            while let Some(c) = cursor {
                if matches!(tree.kind(c), Ps1::ScriptBlock { .. }) {
                    break;
                }
                cursor = tree.parent(c);
            }
            let Some(block) = cursor else { continue };
            if !seen.insert(block) {
                continue;
            }
            let sites = calls.sites_running(tree, block, true)?;
            if tree.parent(block).is_some_and(|p| matches!(tree.kind(p), Ps1::FunctionDefinition { .. })) {
                runs_a_function = true;
            }
            for site in sites {
                if found.insert(site) {
                    pending.push(site);
                }
            }
        }
        Some((found.into_iter().collect(), runs_a_function))
    }

    /// `_bodies_run_within`.
    fn bodies_run_within(&self, tree: &Ps1Tree, owner: NodeId, raises: &dyn RaiseVerdicts) -> Option<HashSet<NodeId>> {
        let graph = match self.model.locate(tree, owner) {
            Some((graph, _)) => graph,
            None => self.model.graph_of(owner)?,
        };
        let mut found: HashSet<NodeId> = HashSet::new();
        let mut pending: Vec<Rc<ControlFlowGraph>> = Vec::new();
        let mut points: Vec<NodeId> = graph
            .nodes()
            .iter()
            .filter_map(|&node| graph.element(node))
            .filter(|&element| descends(tree, element, owner))
            .collect();
        loop {
            for &point in &points {
                for operand in ast::point_operands(tree, point).unwrap_or_default() {
                    let (bodies, unknown) = raises.bodies_consulted(tree, operand);
                    if unknown {
                        return None;
                    }
                    for &body in bodies.iter() {
                        if !found.insert(body) {
                            continue;
                        }
                        let body_graph = self.model.graph_of(body)?;
                        pending.push(body_graph);
                    }
                }
            }
            let Some(next) = pending.pop() else { return Some(found) };
            points = next.nodes().iter().filter_map(|&node| next.element(node)).collect();
        }
    }

    /// `_offered_scan`.
    fn offered_scan(&self, tree: &Ps1Tree, raises: &Rc<dyn RaiseVerdicts>) -> Rc<OfferedScan> {
        self.forget_a_moved_tree(tree);
        if let Some(found) = self.offered.borrow().as_ref() {
            if found.raises_address == address(raises) {
                return found.clone();
            }
        }
        let found = Rc::new(OfferedScan::new(tree, self, raises));
        *self.offered.borrow_mut() = Some(found.clone());
        found
    }

    /// `_removing_matters`.
    fn removing_matters(&self, tree: &Ps1Tree, trap_set: &Rc<TrapSet>, traps: &[NodeId], raises: &Rc<dyn RaiseVerdicts>, skips: &Rc<dyn SkipVerdicts>) -> bool {
        if self.moved(tree) {
            return true;
        }
        let Some(owner) = tree.parent(traps[0]) else { return true };
        if self.dispatch.level(tree, owner).traps.is_none() {
            return true;
        }
        let removed: HashSet<NodeId> = traps.iter().copied().collect();
        let scan = self.offered_scan(tree, raises);
        if !scan.is_offered(tree, owner) {
            return false;
        }
        self.removal_differs(tree, trap_set, owner, &removed, &scan, raises, skips) || scan.unplaced_within(tree, owner)
    }

    /// `_removal_differs`.
    #[allow(clippy::too_many_arguments)]
    fn removal_differs(
        &self,
        tree: &Ps1Tree,
        trap_set: &Rc<TrapSet>,
        owner: NodeId,
        removed: &HashSet<NodeId>,
        scan: &OfferedScan,
        raises: &Rc<dyn RaiseVerdicts>,
        skips: &Rc<dyn SkipVerdicts>,
    ) -> bool {
        let dispatch = &self.dispatch;
        if removed.len() < trap_set.members().len() {
            return !self.facts(tree, trap_set).disposes_alike_without(tree, removed);
        }
        let facts = self.facts(tree, trap_set);
        if facts.acts || !facts.selectable_alike() {
            return true;
        }
        let mut regions = Regions::default();
        for real in dispatch.readings() {
            let without = dispatch.without(tree, &real, owner, removed);
            let real_ref = ReadingRef::Real(real.clone());
            let without_ref = ReadingRef::Real(without.clone());
            let mut index = 0;
            while let Some(point) = scan.offered_at(tree, owner, index) {
                index += 1;
                if inside_one_of(tree, point, removed) {
                    continue;
                }
                let kinds = raises.kinds(tree, point);
                let statement = member_of(tree, point);
                let level = statement.and_then(|s| real.levels.level_of(tree, s));
                let located = self.model.locate(tree, point);
                let (Some(level), Some((graph, _))) = (level, located) else { return true };
                for kind in ERROR_KINDS {
                    if !kinds.contains(kind) {
                        continue;
                    }
                    for &guarded in level.guards(tree) {
                        let before = real.fate(tree, point, kind, Some(guarded));
                        let after = without.fate(tree, point, kind, Some(guarded));
                        let (Some(before), Some(after)) = (before, after) else { return true };
                        if before == after {
                            continue;
                        }
                        if kind == ErrorKind::CALLED && arrives_nowhere(&after) {
                            if !self.called_tails_collected(tree, point, before, &graph, without_ref.clone(), &mut regions, raises.as_ref(), &real) {
                                return true;
                            }
                            continue;
                        }
                        if differs_beyond_regions(tree, &before, &after) {
                            return true;
                        }
                        if !collect_regions(tree, &graph, &before, &after, &real_ref, &without_ref, &mut regions) {
                            return true;
                        }
                    }
                }
            }
        }
        self.regions_observed(tree, &regions, raises, skips)
    }

    /// `_called_tails_collected`.
    #[allow(clippy::too_many_arguments)]
    fn called_tails_collected(
        &self,
        tree: &Ps1Tree,
        point: NodeId,
        before: Fate,
        graph: &Rc<ControlFlowGraph>,
        reading: ReadingRef,
        regions: &mut Regions,
        raises: &dyn RaiseVerdicts,
        real: &Rc<Reading>,
    ) -> bool {
        let serial = self.unguarded_serial.get() + 1;
        self.unguarded_serial.set(serial);
        let unguarded = ReadingRef::Unguarded(real.clone(), serial);
        let mut pending: Vec<(NodeId, Fate, Rc<ControlFlowGraph>, ReadingRef, bool)> = vec![(point, before, graph.clone(), reading, false)];
        let mut visited: HashSet<NodeId> = HashSet::new();
        while let Some((point, before, graph, reading, nested)) = pending.pop() {
            if !acting(tree, &before).is_empty() || before.ends_run || !before.replaces.is_empty() {
                return false;
            }
            if before.to_caller.any() && !nested {
                return false;
            }
            let statement = member_of(tree, point);
            let call = bare_call(tree, point);
            let (Some(statement), Some(call)) = (statement, call) else { return false };
            if statement != point {
                return false;
            }
            for landed_on in landed(&before) {
                if landed_on == statement {
                    continue;
                }
                if !descends(tree, statement, landed_on) {
                    return false;
                }
                regions.add(landed_on, &graph, &reading, statement);
            }
            let Ps1::CommandInvocation { name, arguments, invocation_operator, .. } = tree.kind(call) else { return false };
            if !arguments.is_empty() {
                return false;
            }
            if name.is_some_and(|n| matches!(tree.kind(n), Ps1::ScriptBlock { .. })) {
                if invocation_operator != "&" {
                    return false;
                }
            } else if !(invocation_operator.is_empty() || invocation_operator == "&") {
                return false;
            }
            let bodies = raises.bodies_run_by(tree, call);
            let Some(bodies) = bodies.filter(|b| !b.is_empty()) else { return false };
            for body in bodies {
                if raises.is_recursive(tree, body) {
                    return false;
                }
                if !visited.insert(body) {
                    continue;
                }
                let Some(body_graph) = self.model.graph_of(body) else { return false };
                for &cfg_node in body_graph.nodes() {
                    let Some(inner) = body_graph.element(cfg_node) else { continue };
                    if is_catch_or_trap(tree, inner) {
                        continue;
                    }
                    let kinds = raises.kinds(tree, inner);
                    for kind in ERROR_KINDS {
                        if !kinds.contains(kind) {
                            continue;
                        }
                        let left = real.fate(tree, inner, kind, Some(false));
                        let taken = real.fate(tree, inner, kind, Some(true));
                        let (Some(left), Some(taken)) = (left, taken) else { return false };
                        if left == taken {
                            continue;
                        }
                        if kind == ErrorKind::CALLED && arrives_nowhere(&left) {
                            let Some(calling) = member_of(tree, inner) else { return false };
                            regions.add(body, &body_graph, &unguarded, calling);
                            pending.push((inner, taken, body_graph.clone(), unguarded.clone(), true));
                            continue;
                        }
                        if !acting(tree, &left).is_empty() || left.ends_run || left.to_caller.any() || !left.replaces.is_empty() {
                            return false;
                        }
                        for landed_on in landed(&left) {
                            if !descends(tree, landed_on, body) {
                                return false;
                            }
                            regions.add(body, &body_graph, &unguarded, landed_on);
                        }
                    }
                }
            }
        }
        true
    }

    /// `_shared_query`.
    fn shared_query(
        &self,
        tree: &Ps1Tree,
        graph: &Rc<ControlFlowGraph>,
        outer: NodeId,
        raises: &Rc<dyn RaiseVerdicts>,
        skips: &Rc<dyn SkipVerdicts>,
    ) -> Option<Rc<SkipQuery>> {
        self.forget_a_moved_tree(tree);
        let key = (graph.serial(), outer, address(raises), address(skips));
        if let Some(found) = self.shared_queries.borrow().get(&key) {
            return Some(found.query.clone());
        }
        let built: Vec<CfgNode> = graph.built_for(outer)?.to_vec();
        let within = Within::built_for(graph, [outer])?;
        let carry_ons = self.carry_on_index(graph);
        let resumed = after(graph, outer, &carry_ons)?;
        let region = Rc::new(StepOverRegion::new(tree, graph.clone(), &[built], resumed.into_iter().collect(), within));
        let semantic = skips.observers(tree, graph, std::slice::from_ref(&region)).into_iter().next()?;
        let real = ReadingRef::Real(self.dispatch.evaluation());
        let memo: RefCell<HashMap<CfgNode, bool>> = RefCell::new(HashMap::new());
        let weak_raises = Rc::downgrade(raises);
        let region_graph = graph.clone();
        let observed: Observer = Rc::new(move |tree: &Ps1Tree, member: CfgNode| {
            if let Some(&hit) = memo.borrow().get(&member) {
                return hit;
            }
            let hit = semantic(tree, member)
                || weak_raises
                    .upgrade()
                    .is_none_or(|raises| raise_leaves_region(tree, &region_graph, member, outer, &real, raises.as_ref()));
            memo.borrow_mut().insert(member, hit);
            hit
        });
        let found = Rc::new(region.query(observed));
        let kept = SharedQuery { query: found.clone(), _raises: Rc::downgrade(raises), _skips: Rc::downgrade(skips) };
        self.shared_queries.borrow_mut().insert(key, kept);
        Some(found)
    }

    /// `_carry_on_index`.
    fn carry_on_index(&self, graph: &ControlFlowGraph) -> Rc<CarryOns> {
        if let Some(found) = self.carry_ons.borrow().get(&graph.serial()) {
            return found.clone();
        }
        let mut found = CarryOns::default();
        for trap_set in self.model.trap_sets_in(graph) {
            for (&statement, &slot) in &trap_set.slots {
                found.slots.insert(statement, slot);
            }
            for (&statement, ends) in &trap_set.completions {
                found.completions.insert(statement, ends.clone());
            }
        }
        for &node in graph.nodes() {
            if let Some(carries_on_after) = self.model.report_of(node) {
                found.slots.entry(carries_on_after).or_insert(node);
            }
        }
        let found = Rc::new(found);
        self.carry_ons.borrow_mut().insert(graph.serial(), found.clone());
        found
    }

    /// `_regions_observed`.
    fn regions_observed(&self, tree: &Ps1Tree, regions: &Regions, raises: &Rc<dyn RaiseVerdicts>, skips: &Rc<dyn SkipVerdicts>) -> bool {
        self.forget_a_moved_tree(tree);
        let real = self.dispatch.evaluation();
        let mut built: Vec<(&Region, Vec<Vec<CfgNode>>, Rc<StepOverRegion>)> = Vec::new();
        for region in regions.regions.values() {
            let graph = &region.graph;
            let outer = region.outer;
            if region.reading.is(&real) && outer != graph.owner {
                let Some(query) = self.shared_query(tree, graph, outer, raises, skips) else { return true };
                let carry_ons = self.carry_on_index(graph);
                for &inner in &region.inners {
                    let Some(next) = after(graph, inner, &carry_ons) else { return true };
                    if next.iter().any(|&node| query.reaches_observed(tree, node)) {
                        return true;
                    }
                }
                continue;
            }
            let carry_ons = self.carry_on_index(graph);
            let (within, resumed) = if outer == graph.owner {
                (Some(Within::AnythingBut(graph.exit)), Some(vec![graph.exit]))
            } else {
                (Within::built_for(graph, [outer]), after(graph, outer, &carry_ons))
            };
            let (Some(within), Some(resumed)) = (within, resumed) else { return true };
            let mut starts: Vec<Vec<CfgNode>> = Vec::new();
            for &inner in &region.inners {
                let Some(next) = after(graph, inner, &carry_ons) else { return true };
                starts.push(next);
            }
            let walk = Rc::new(StepOverRegion::new(tree, graph.clone(), &starts, resumed.into_iter().collect(), within));
            built.push((region, starts, walk));
        }
        let mut by_graph: IndexMap<u32, Vec<Rc<StepOverRegion>>> = IndexMap::new();
        for (region, _, walk) in &built {
            by_graph.entry(region.graph.serial()).or_default().push(walk.clone());
        }
        let mut observers: HashMap<usize, Observer> = HashMap::new();
        for (region, _, walk) in &built {
            if !observers.contains_key(&address(walk)) {
                let walks = &by_graph[&region.graph.serial()];
                for (other, made) in walks.iter().zip(skips.observers(tree, &region.graph, walks)) {
                    observers.insert(address(other), made);
                }
            }
        }
        for (region, starts, walk) in &built {
            let semantic = observers[&address(walk)].clone();
            let memo: Rc<RefCell<HashMap<CfgNode, bool>>> = Rc::new(RefCell::new(HashMap::new()));
            let weak_raises = Rc::downgrade(raises);
            let reading = region.reading.clone();
            let outer = region.outer;
            let region_graph = region.graph.clone();
            let observed: Observer = Rc::new(move |tree: &Ps1Tree, member: CfgNode| {
                if let Some(&found) = memo.borrow().get(&member) {
                    return found;
                }
                let found = semantic(tree, member)
                    || weak_raises
                        .upgrade()
                        .is_none_or(|raises| raise_leaves_region(tree, &region_graph, member, outer, &reading, raises.as_ref()));
                memo.borrow_mut().insert(member, found);
                found
            });
            let query = walk.query(observed);
            if starts.iter().flatten().any(|&node| query.reaches_observed(tree, node)) {
                return true;
            }
        }
        false
    }

    /// `_converts`.
    fn converts(&self, trap: NodeId) -> bool {
        match self.trap_set_of(trap) {
            None => true,
            Some(trap_set) => trap_set.selection.is_selectable(trap) && trap_set.disposition(trap).contains(TrapDisposition::RETHROWS),
        }
    }

    /// `_ends_the_script`.
    fn ends_the_script_kept(&self, tree: &Ps1Tree, element: NodeId) -> bool {
        if let Some(&remembered) = self.ending.borrow().get(&element) {
            return remembered;
        }
        let remembered = ends_the_script(tree, element, self.a_stop_default_is_in_force(tree), &|_, trap| self.converts(trap));
        self.ending.borrow_mut().insert(element, remembered);
        remembered
    }

    /// `_terminates`.
    fn terminates(&self, tree: &Ps1Tree, element: NodeId) -> bool {
        self.stops_on_every_error(tree) || self.ends_the_script_kept(tree, element)
    }

    /// `_stops_on_every_error`.
    fn stops_on_every_error(&self, tree: &Ps1Tree) -> bool {
        match self.script(tree) {
            Some(root) => session_of(tree, root).stops,
            None => false,
        }
    }

    /// `_a_stop_default_is_in_force`.
    fn a_stop_default_is_in_force(&self, tree: &Ps1Tree) -> bool {
        if let Some(known) = self.stop_default.get() {
            return known;
        }
        let found = match self.script(tree) {
            Some(root) => tree.walk(root).into_iter().any(|node| writes_stop_to_the_default_table(tree, node)),
            None => false,
        };
        self.stop_default.set(Some(found));
        found
    }

    /// `strict_mode_may_be_in_force`.
    pub fn strict_mode_may_be_in_force(&self, tree: &Ps1Tree) -> bool {
        if let Some(known) = self.strict.get() {
            return known;
        }
        let found = match self.script(tree) {
            None => true,
            Some(root) => tree.walk(root).into_iter().any(|node| arms_strict_mode(tree, node)),
        };
        self.strict.set(Some(found));
        found
    }

    /// `strict_mode_v2_may_be_in_force`.
    pub fn strict_mode_v2_may_be_in_force(&self, tree: &Ps1Tree) -> bool {
        if let Some(known) = self.strict_v2.get() {
            return known;
        }
        let found = match self.script(tree) {
            None => true,
            Some(root) => tree.walk(root).into_iter().any(|node| arms_strict_mode_v2(tree, node)),
        };
        self.strict_v2.set(Some(found));
        found
    }
}

/// `build_fault_reach(control_flow, calls, dispatch)`: the [`FaultReach`] over one script. Draws
/// the descended graph (and the dispatch where none is handed in) at once; see the module docs.
pub fn build_fault_reach(tree: &mut Ps1Tree, control_flow: Rc<ControlFlowModel>, calls: CallsFn, dispatch: Option<Rc<Dispatch>>) -> FaultReach {
    let root = control_flow.graphs().values().next().map(|graph| tree.tree_root(graph.owner));
    let dispatch = match (dispatch, root) {
        (Some(dispatch), _) => dispatch,
        (None, Some(root)) => Rc::new(dispatch_for(tree, root, Some(Rc::new(BodyCallers::new(root, calls.clone()))))),
        (None, None) => Rc::new(Dispatch::new(
            preferences_of(false, false),
            preferences_of(false, false),
            Rc::new(|_: &Ps1Tree, _: NodeId| TrapDisposition::NONE),
            None,
        )),
    };
    let mut model = control_flow.clone();
    let mut version = None;
    if let Some(root) = root {
        version = Some(tree.tree_version(tree.tree_root(root)));
        if matches!(tree.kind(root), Ps1::Script { .. })
            && tree.walk(root).into_iter().any(|node| ast::is_statement_list_expression(tree.kind(node)))
        {
            model = Rc::new(build_control_flow_model_with(tree, root, true, Some(dispatch.clone())));
        }
    }
    FaultReach {
        given: control_flow,
        calls,
        model,
        version,
        dispatch,
        set_facts: RefCell::new(HashMap::new()),
        ending: RefCell::new(HashMap::new()),
        stop_default: Cell::new(None),
        strict: Cell::new(None),
        strict_v2: Cell::new(None),
        trap_bodies: RefCell::new(HashMap::new()),
        kept_for: Cell::new(None),
        unattributed_holders_found: RefCell::new(None),
        offered: RefCell::new(None),
        shared_queries: RefCell::new(HashMap::new()),
        carry_ons: RefCell::new(HashMap::new()),
        unguarded_serial: Cell::new(0),
    }
}
