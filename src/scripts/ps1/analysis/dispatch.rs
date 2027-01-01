//! Where Windows PowerShell 5.1 sends an error raised at a point of a script: a port of
//! `refinery.lib.scripts.ps1.analysis.dispatch`.
//!
//! The reference keeps every answer in dicts keyed by `id(node)`; here those are `RefCell` maps keyed
//! by [`NodeId`], and the readings, levels and the shared state of one tree are `Rc`s, so that a
//! [`Level`] compares by identity (`Rc::ptr_eq`) where the reference compares with `is`. Every method
//! takes the tree it reads. The recursions (`level`, `dispose`/`leaving`, `tail_of`) are bounded by
//! the nesting of statement lists, which the parser of the reference needs several times as many
//! frames for, so they count no frames.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::{Rc, Weak};

use crate::scripts::base::NodeId;
use crate::scripts::ps1::model::{Ps1, Ps1Tree};

use super::handlers::{carries_on, declared_traps, handler_acts, settled, swallows_every_error, TrapDisposition, TrapSelection};
use super::world::runs_code_it_cannot_read;

/// `Ps1ErrorKind` (an `enum.Flag`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, PartialOrd, Ord)]
pub struct ErrorKind(pub u8);

impl ErrorKind {
    pub const NONE: ErrorKind = ErrorKind(0);
    pub const STATEMENT: ErrorKind = ErrorKind(1);
    pub const THROWN: ErrorKind = ErrorKind(2);
    pub const MARKED: ErrorKind = ErrorKind(4);
    pub const CALLED: ErrorKind = ErrorKind(8);

    /// `other in self`.
    pub fn contains(self, other: ErrorKind) -> bool {
        self.0 & other.0 == other.0
    }

    /// `bool(self)`.
    pub fn any(self) -> bool {
        self.0 != 0
    }

    /// The value of the flag in the reference.
    pub fn value(self) -> u8 {
        self.0
    }
}

impl std::ops::BitOr for ErrorKind {
    type Output = ErrorKind;
    fn bitor(self, rhs: ErrorKind) -> ErrorKind {
        ErrorKind(self.0 | rhs.0)
    }
}

impl std::ops::BitAnd for ErrorKind {
    type Output = ErrorKind;
    fn bitand(self, rhs: ErrorKind) -> ErrorKind {
        ErrorKind(self.0 & rhs.0)
    }
}

/// `ERROR_KINDS`: every kind of error, one at a time.
pub const ERROR_KINDS: [ErrorKind; 4] = [ErrorKind::STATEMENT, ErrorKind::THROWN, ErrorKind::MARKED, ErrorKind::CALLED];

/// `HANDED_BACK`.
pub const HANDED_BACK: ErrorKind = ErrorKind(8 | 2 | 4);

/// `EVERY_KIND`.
pub const EVERY_KIND: ErrorKind = ErrorKind(1 | 8 | 2 | 4);

/// `Ps1Preference`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Preference {
    Continue,
    Silent,
    Stop,
}

impl Preference {
    pub fn name(self) -> &'static str {
        match self {
            Preference::Continue => "CONTINUE",
            Preference::Silent => "SILENT",
            Preference::Stop => "STOP",
        }
    }

    fn bit(self) -> u8 {
        match self {
            Preference::Continue => 1,
            Preference::Silent => 2,
            Preference::Stop => 4,
        }
    }
}

/// A `frozenset[Ps1Preference]`. Iterates in the order of the member names, which is the order
/// `Ps1Dispatch.readings` sorts by; nothing else here depends on the order.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Preferences(pub u8);

impl Preferences {
    pub fn single(preference: Preference) -> Preferences {
        Preferences(preference.bit())
    }

    pub fn contains(self, preference: Preference) -> bool {
        self.0 & preference.bit() != 0
    }

    pub fn with(self, preference: Preference) -> Preferences {
        Preferences(self.0 | preference.bit())
    }

    pub fn len(self) -> usize {
        self.0.count_ones() as usize
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn iter(self) -> impl Iterator<Item = Preference> {
        [Preference::Continue, Preference::Silent, Preference::Stop].into_iter().filter(move |p| self.contains(*p))
    }
}

/// `preferences_of`.
pub fn preferences_of(stops: bool, silenced: bool) -> Preferences {
    let mut found = Preferences::single(Preference::Continue);
    if stops {
        found = found.with(Preference::Stop);
    }
    if silenced {
        found = found.with(Preference::Silent);
    }
    found
}

/// `Ps1LevelKind`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum LevelKind {
    Body,
    Nested,
    Try,
    Catch,
    Finally,
    Trap,
}

impl LevelKind {
    pub fn name(self) -> &'static str {
        match self {
            LevelKind::Body => "BODY",
            LevelKind::Nested => "NESTED",
            LevelKind::Try => "TRY",
            LevelKind::Catch => "CATCH",
            LevelKind::Finally => "FINALLY",
            LevelKind::Trap => "TRAP",
        }
    }
}

/// `Ps1Level`: one statement list as 5.1 runs it.
pub struct Level {
    pub kind: LevelKind,
    pub owner: NodeId,
    pub parent: Option<Rc<Level>>,
    pub holder: Option<NodeId>,
    pub traps: Option<Rc<TrapSelection>>,
    pub passes_on: Option<bool>,
    pub called: bool,
    pub preferences: Preferences,
    /// `guarding`: the source of the guards and the owner it is asked about, or `None` for
    /// `_unguarded`.
    guarding: Option<(Rc<GuardSource>, NodeId)>,
}

impl Level {
    /// `guards`: the values the outward flag may hold where the body this list belongs to was
    /// called.
    pub fn guards(&self, tree: &Ps1Tree) -> &'static [bool] {
        match &self.guarding {
            None => &[false],
            Some((source, owner)) => source.body_guards(tree, *owner),
        }
    }
}

/// `float('inf')` of `Ps1Fate.outermost`.
pub const INFINITE_DEPTH: usize = usize::MAX;

/// `Ps1Fate`: every place an error may end up. `outermost` is [`INFINITE_DEPTH`] for `inf`.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Fate {
    pub carried: BTreeSet<NodeId>,
    pub caught: BTreeSet<NodeId>,
    pub swallowed: BTreeSet<NodeId>,
    pub trapped: BTreeSet<NodeId>,
    pub acts: bool,
    pub offered_to_traps: bool,
    pub ends_run: bool,
    pub to_caller: ErrorKind,
    pub replaces: BTreeSet<NodeId>,
    pub outermost: usize,
}

impl Default for Fate {
    fn default() -> Fate {
        Fate {
            carried: BTreeSet::new(),
            caught: BTreeSet::new(),
            swallowed: BTreeSet::new(),
            trapped: BTreeSet::new(),
            acts: false,
            offered_to_traps: false,
            ends_run: false,
            to_caller: ErrorKind::NONE,
            replaces: BTreeSet::new(),
            outermost: INFINITE_DEPTH,
        }
    }
}

fn one(node: NodeId) -> BTreeSet<NodeId> {
    let mut set = BTreeSet::new();
    set.insert(node);
    set
}

impl Fate {
    /// `_NOWHERE`.
    pub fn nowhere() -> Fate {
        Fate::default()
    }

    /// `leaves`.
    pub fn leaves(&self) -> bool {
        self.ends_run || self.to_caller.any()
    }

    /// `joined`.
    pub fn joined(&self, other: &Fate) -> Fate {
        let mut out = self.clone();
        out.join(other);
        out
    }

    /// `joined`, in place.
    pub fn join(&mut self, other: &Fate) {
        self.carried.extend(other.carried.iter().copied());
        self.caught.extend(other.caught.iter().copied());
        self.swallowed.extend(other.swallowed.iter().copied());
        self.trapped.extend(other.trapped.iter().copied());
        self.acts |= other.acts;
        self.offered_to_traps |= other.offered_to_traps;
        self.ends_run |= other.ends_run;
        self.to_caller = self.to_caller | other.to_caller;
        self.replaces.extend(other.replaces.iter().copied());
        self.outermost = self.outermost.min(other.outermost);
    }

    /// `renamed`.
    pub fn renamed(&self, statement: NodeId, to: NodeId, depth: usize) -> Fate {
        if !self.carried.contains(&statement) {
            return self.clone();
        }
        let mut out = self.clone();
        out.carried.remove(&statement);
        out.carried.insert(to);
        out.outermost = out.outermost.min(depth);
        out
    }
}

/// `_Jump`.
type Jump = u8;
const JUMP_RETURN: Jump = 1;
const JUMP_EXIT: Jump = 2;
const JUMP_LOOP: Jump = 4;
const JUMP_LABELLED: Jump = 8;
const JUMP_RUNS_CODE: Jump = 16;
const LOOP_JUMPS: Jump = JUMP_LOOP | JUMP_LABELLED;

fn is_loop_or_switch(kind: &Ps1) -> bool {
    matches!(
        kind,
        Ps1::DoLoop { .. } | Ps1::ForEachLoop { .. } | Ps1::ForLoop { .. } | Ps1::SwitchStatement { .. } | Ps1::WhileLoop { .. }
    )
}

/// `isinstance(node, STATEMENT_LIST_EXPRESSIONS)` of `refinery.lib.scripts.ps1.ast`.
fn is_statement_list_expression(kind: &Ps1) -> bool {
    matches!(kind, Ps1::SubExpression { .. } | Ps1::ArrayExpression { .. })
}

/// `_list_owner`.
fn list_owner(tree: &Ps1Tree, node: NodeId) -> bool {
    let kind = tree.kind(node);
    matches!(kind, Ps1::Block { .. }) || kind.is_code() || is_statement_list_expression(kind)
}

fn is_block(tree: &Ps1Tree, node: NodeId) -> bool {
    matches!(tree.kind(node), Ps1::Block { .. })
}

/// `getattr(owner, 'body', ())` of a statement list owner.
fn body_of(tree: &Ps1Tree, owner: NodeId) -> &[NodeId] {
    tree.kind(owner).body_list().unwrap_or(&[])
}

/// `member_of`: the statement of a statement list that holds *node*, *node* itself where it is
/// one.
pub fn member_of(tree: &Ps1Tree, node: NodeId) -> Option<NodeId> {
    let mut cursor = node;
    loop {
        let parent = tree.parent(cursor)?;
        if list_owner(tree, parent) && !is_block(tree, cursor) {
            return Some(cursor);
        }
        cursor = parent;
    }
}

/// `_last_statement`.
fn last_statement(tree: &Ps1Tree, owner: NodeId) -> Option<NodeId> {
    body_of(tree, owner).iter().rev().copied().find(|&s| !matches!(tree.kind(s), Ps1::TrapStatement { .. }))
}

/// `_kind`.
fn level_kind(tree: &Ps1Tree, owner: NodeId) -> (LevelKind, Option<NodeId>) {
    if tree.kind(owner).is_code() {
        return (LevelKind::Body, None);
    }
    let parent = tree.parent(owner);
    if is_block(tree, owner) {
        match parent {
            None => return (LevelKind::Body, None),
            Some(p) => match tree.kind(p) {
                kind if kind.is_code() => return (LevelKind::Body, None),
                Ps1::TryCatchFinally { finally_block, .. } => {
                    if *finally_block == Some(owner) {
                        return (LevelKind::Finally, Some(p));
                    }
                    return (LevelKind::Try, Some(p));
                }
                Ps1::CatchClause { .. } => return (LevelKind::Catch, tree.parent(p)),
                Ps1::TrapStatement { .. } => return (LevelKind::Trap, Some(p)),
                _ => {}
            },
        }
    }
    match member_of(tree, owner) {
        None => (LevelKind::Body, None),
        Some(holder) => (LevelKind::Nested, Some(holder)),
    }
}

/// `_is_script`.
fn is_script(tree: &Ps1Tree, owner: NodeId) -> bool {
    matches!(tree.kind(owner), Ps1::Script { .. }) || tree.parent(owner).is_some_and(|p| matches!(tree.kind(p), Ps1::Script { .. }))
}

/// `_runs_code`.
fn runs_code(kind: &Ps1) -> bool {
    matches!(kind, Ps1::CommandInvocation { .. } | Ps1::InvokeMember { .. } | Ps1::ScriptBlock { .. })
}

/// How the body of a `trap` may end: the callable `dispositions` of the reference.
pub type Dispositions = Rc<dyn Fn(&Ps1Tree, NodeId) -> TrapDisposition>;

/// `Ps1CallSites`: the calls that may run each body of a script.
pub trait CallSites {
    /// Every script block of the script.
    fn bodies(&self, tree: &Ps1Tree) -> Vec<NodeId>;
    /// The calls naming *body* that may run it, or `None` where its callers cannot all be named.
    fn sites_running(&self, tree: &Ps1Tree, body: NodeId) -> Option<Vec<NodeId>>;
    /// The calls that run code nobody can read.
    fn unattributed_sites(&self, tree: &Ps1Tree) -> Vec<NodeId>;
}

/// What `Ps1Dispatch._body_guards` reads: the call sites, the levels of the evaluation, and the
/// table of guarded bodies built from both on first use.
pub struct GuardSource {
    sites: Option<Rc<dyn CallSites>>,
    guarded: RefCell<Option<Rc<HashSet<NodeId>>>>,
    levels: RefCell<Weak<Levels>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum GuardKey {
    Body(NodeId),
    EveryFunction,
    /// `id(None)`: a caller that is no body, which is never popped from the stack.
    Nobody,
}

impl GuardSource {
    /// `Ps1Dispatch._body_guards`.
    fn body_guards(&self, tree: &Ps1Tree, owner: NodeId) -> &'static [bool] {
        let Some(sites) = &self.sites else { return &[false, true] };
        let block = if matches!(tree.kind(owner), Ps1::ScriptBlock { .. }) { Some(owner) } else { tree.parent(owner) };
        let guarded = {
            let known = self.guarded.borrow().clone();
            match known {
                Some(g) => g,
                None => {
                    let g = Rc::new(self.guarded_bodies(tree, sites.as_ref()));
                    *self.guarded.borrow_mut() = Some(g.clone());
                    g
                }
            }
        };
        match block {
            None => &[false, true],
            Some(b) if guarded.contains(&b) => &[false, true],
            _ => &[false],
        }
    }

    /// `Ps1Dispatch._guarded_bodies`.
    fn guarded_bodies(&self, tree: &Ps1Tree, sites: &dyn CallSites) -> HashSet<NodeId> {
        let levels = self.levels.borrow().upgrade().expect("the evaluation outlives its guards");
        let mut direct: HashSet<GuardKey> = HashSet::new();
        let mut inherits: HashMap<GuardKey, Vec<GuardKey>> = HashMap::new();

        let read = |key: GuardKey, callers: &[NodeId], direct: &mut HashSet<GuardKey>, inherits: &mut HashMap<GuardKey, Vec<GuardKey>>| {
            for &site in callers {
                let statement = member_of(tree, site);
                let level = statement.and_then(|s| levels.level_of(tree, s));
                let Some(level) = level else {
                    direct.insert(key);
                    return;
                };
                if level.passes_on == Some(true) {
                    direct.insert(key);
                    return;
                }
                if level.passes_on.is_none() {
                    let mut root = level.clone();
                    while let Some(parent) = root.parent.clone() {
                        root = parent;
                    }
                    let owner = root.owner;
                    let caller =
                        if matches!(tree.kind(owner), Ps1::ScriptBlock { .. }) { Some(owner) } else { tree.parent(owner) };
                    let caller = match caller {
                        Some(c) => GuardKey::Body(c),
                        None => GuardKey::Nobody,
                    };
                    inherits.entry(caller).or_default().push(key);
                }
            }
        };

        let mut functions: Vec<GuardKey> = Vec::new();
        for body in sites.bodies(tree) {
            if tree.parent(body).is_some_and(|p| matches!(tree.kind(p), Ps1::FunctionDefinition { .. })) {
                functions.push(GuardKey::Body(body));
            }
            match sites.sites_running(tree, body) {
                None => {
                    direct.insert(GuardKey::Body(body));
                }
                Some(named) => read(GuardKey::Body(body), &named, &mut direct, &mut inherits),
            }
        }
        read(GuardKey::EveryFunction, &sites.unattributed_sites(tree), &mut direct, &mut inherits);
        let mut guarded: HashSet<GuardKey> = HashSet::new();
        let mut stack: Vec<GuardKey> = direct.into_iter().collect();
        while let Some(key) = stack.pop() {
            if !guarded.insert(key) {
                continue;
            }
            if key == GuardKey::EveryFunction {
                stack.extend(functions.iter().copied());
                continue;
            }
            if let Some(more) = inherits.get(&key) {
                stack.extend(more.iter().copied());
            }
        }
        guarded
            .into_iter()
            .filter_map(|k| match k {
                GuardKey::Body(b) => Some(b),
                _ => None,
            })
            .collect()
    }
}

/// What every reading of one tree shares besides the preferences.
struct Common {
    guards: Rc<GuardSource>,
    dispositions: Dispositions,
    depths: RefCell<HashMap<NodeId, usize>>,
    selections: RefCell<HashMap<NodeId, Option<Rc<TrapSelection>>>>,
}

/// `_Tree`: what every reading of one tree shares, under one set of preferences.
pub struct TreeState {
    pub preferences: Preferences,
    pub called: Preferences,
    common: Rc<Common>,
}

impl TreeState {
    /// `reading`.
    fn reading(&self, preference: Preference, called: Preference) -> Rc<TreeState> {
        Rc::new(TreeState {
            preferences: Preferences::single(preference),
            called: Preferences::single(called),
            common: self.common.clone(),
        })
    }

    /// `disposition`.
    pub fn disposition(&self, tree: &Ps1Tree, trap: NodeId) -> TrapDisposition {
        (self.common.dispositions)(tree, trap)
    }

    /// `depth_of`.
    pub fn depth_of(&self, tree: &Ps1Tree, node: NodeId) -> usize {
        let mut depths = self.common.depths.borrow_mut();
        if let Some(&found) = depths.get(&node) {
            return found;
        }
        let mut climbed: Vec<NodeId> = Vec::new();
        let mut cursor = Some(node);
        let mut found: Option<usize> = None;
        while let Some(c) = cursor {
            if let Some(&f) = depths.get(&c) {
                found = Some(f);
                break;
            }
            climbed.push(c);
            cursor = tree.parent(c);
        }
        let mut depth: isize = found.map_or(-1, |f| f as isize);
        for &step in climbed.iter().rev() {
            depth += 1;
            depths.insert(step, depth as usize);
        }
        depths[&node]
    }

    /// `traps_of`.
    pub fn traps_of(&self, tree: &Ps1Tree, owner: NodeId) -> Option<Rc<TrapSelection>> {
        if let Some(found) = self.common.selections.borrow().get(&owner) {
            return found.clone();
        }
        let traps = declared_traps(tree, body_of(tree, owner));
        let found = if traps.is_empty() { None } else { Some(Rc::new(TrapSelection::new(tree, &traps))) };
        self.common.selections.borrow_mut().insert(owner, found.clone());
        found
    }
}

/// `_tries_a_trap_may_run_in`.
fn tries_a_trap_may_run_in(tree: &Ps1Tree, owner: NodeId) -> Vec<NodeId> {
    body_of(tree, owner)
        .iter()
        .copied()
        .filter(|&s| match tree.kind(s) {
            Ps1::TryCatchFinally { catch_clauses, .. } => !catch_clauses.is_empty() && !swallows_every_error(tree, s),
            _ => false,
        })
        .collect()
}

/// `_Levels`: the statement lists of one tree as [`Level`] values.
pub struct Levels {
    tree: Rc<TreeState>,
    moved: Option<NodeId>,
    around: Option<Rc<Level>>,
    real: Option<Rc<Levels>>,
    replaced: Option<(NodeId, Option<Rc<TrapSelection>>)>,
    levels: RefCell<HashMap<NodeId, Rc<Level>>>,
}

impl Levels {
    fn new(
        tree: Rc<TreeState>,
        moved: Option<NodeId>,
        around: Option<Rc<Level>>,
        real: Option<Rc<Levels>>,
        replaced: Option<(NodeId, Option<Rc<TrapSelection>>)>,
    ) -> Levels {
        Levels { tree, moved, around, real, replaced, levels: RefCell::new(HashMap::new()) }
    }

    /// `level_of`.
    pub fn level_of(&self, tree: &Ps1Tree, statement: NodeId) -> Option<Rc<Level>> {
        let owner = tree.parent(statement)?;
        if !list_owner(tree, owner) || is_block(tree, statement) {
            return None;
        }
        Some(self.level(tree, owner))
    }

    /// `level`.
    pub fn level(&self, tree: &Ps1Tree, owner: NodeId) -> Rc<Level> {
        if let Some(level) = self.levels.borrow().get(&owner) {
            return level.clone();
        }
        let level = match (&self.around, self.moved) {
            (Some(around), Some(moved)) if moved == owner => around.clone(),
            _ => {
                let (mut kind, mut holder) = level_kind(tree, owner);
                let mut parent = None;
                if let Some(h) = holder {
                    parent = self.level_of(tree, h);
                    if parent.is_none() {
                        kind = LevelKind::Body;
                        holder = None;
                    }
                }
                let not_replaced = match &self.replaced {
                    None => true,
                    Some((r, _)) => *r != owner,
                };
                match &self.real {
                    Some(real) if !self.owns(parent.as_ref()) && not_replaced => real.level(tree, owner),
                    _ => self.build(tree, owner, kind, holder, parent),
                }
            }
        };
        self.levels.borrow_mut().insert(owner, level.clone());
        level
    }

    /// `_owns`.
    fn owns(&self, level: Option<&Rc<Level>>) -> bool {
        let Some(level) = level else { return false };
        if let Some(around) = &self.around {
            if Rc::ptr_eq(level, around) {
                return true;
            }
        }
        self.levels.borrow().get(&level.owner).is_some_and(|l| Rc::ptr_eq(l, level))
    }

    /// `_build`.
    fn build(&self, tree: &Ps1Tree, owner: NodeId, kind: LevelKind, holder: Option<NodeId>, parent: Option<Rc<Level>>) -> Rc<Level> {
        let state = &self.tree;
        let traps = match &self.replaced {
            Some((r, selection)) if *r == owner => selection.clone(),
            _ => state.traps_of(tree, owner),
        };
        let called = match &parent {
            Some(p) => p.called,
            None => !is_script(tree, owner),
        };
        let passes_on = if traps.is_some() || matches!(kind, LevelKind::Try | LevelKind::Catch | LevelKind::Trap) {
            Some(true)
        } else if let Some(p) = &parent {
            p.passes_on
        } else if called {
            None
        } else {
            Some(false)
        };
        let guarding = if let Some(p) = &parent {
            p.guarding.clone()
        } else if !called {
            None
        } else {
            Some((state.common.guards.clone(), owner))
        };
        let preferences = if called { state.called } else { state.preferences };
        Rc::new(Level { kind, owner, parent, holder, traps, passes_on, called, preferences, guarding })
    }
}

/// `_SetFate`.
#[derive(Clone)]
struct SetFate {
    fate: Fate,
    carries_on: bool,
}

type FateKey = (NodeId, ErrorKind, bool);

/// `Ps1Reading`: the rules applied over one reading of the lists, with every answer kept.
pub struct Reading {
    pub tree: Rc<TreeState>,
    pub levels: Rc<Levels>,
    leaving: RefCell<HashMap<FateKey, Fate>>,
    disposed: RefCell<HashMap<FateKey, Fate>>,
    sets: RefCell<HashMap<(NodeId, bool), SetFate>>,
    out_of_traps: RefCell<HashMap<FateKey, Fate>>,
}

impl Reading {
    fn new(tree: Rc<TreeState>, levels: Rc<Levels>) -> Reading {
        Reading {
            tree,
            levels,
            leaving: RefCell::new(HashMap::new()),
            disposed: RefCell::new(HashMap::new()),
            sets: RefCell::new(HashMap::new()),
            out_of_traps: RefCell::new(HashMap::new()),
        }
    }

    /// `placed`.
    pub fn placed(&self, tree: &Ps1Tree, point: NodeId) -> Option<(Rc<Level>, NodeId)> {
        let statement = member_of(tree, point)?;
        let level = self.levels.level_of(tree, statement)?;
        Some((level, statement))
    }

    /// `fate`.
    pub fn fate(&self, tree: &Ps1Tree, point: NodeId, kinds: ErrorKind, guarded: Option<bool>) -> Option<Fate> {
        let (level, statement) = self.placed(tree, point)?;
        let mut fate = Fate::nowhere();
        for kind in ERROR_KINDS {
            if kinds.contains(kind) {
                match guarded {
                    None => fate.join(&self.disposed(tree, &level, statement, kind)),
                    Some(g) => fate.join(&self.dispose(tree, &level, statement, kind, g)),
                }
            }
        }
        Some(fate)
    }

    /// `disposed`.
    pub fn disposed(&self, tree: &Ps1Tree, level: &Rc<Level>, statement: NodeId, kind: ErrorKind) -> Fate {
        let mut fate = Fate::nowhere();
        for &guarded in level.guards(tree) {
            fate.join(&self.dispose(tree, level, statement, kind, guarded));
        }
        fate
    }

    /// `dispose`.
    pub fn dispose(&self, tree: &Ps1Tree, level: &Rc<Level>, statement: NodeId, kind: ErrorKind, guarded: bool) -> Fate {
        let key = (statement, kind, guarded);
        if let Some(fate) = self.disposed.borrow().get(&key) {
            return fate.clone();
        }
        let fate = self.dispose_as(tree, level, statement, kind, guarded);
        self.disposed.borrow_mut().insert(key, fate.clone());
        fate
    }

    fn carried(&self, tree: &Ps1Tree, statement: NodeId) -> Fate {
        Fate { carried: one(statement), outermost: self.tree.depth_of(tree, statement), ..Fate::default() }
    }

    /// `dispose_as`: not kept.
    pub fn dispose_as(&self, tree: &Ps1Tree, level: &Rc<Level>, statement: NodeId, kind: ErrorKind, guarded: bool) -> Fate {
        let passes_on = level.passes_on.unwrap_or(guarded);
        let mut kind = kind;
        if kind == ErrorKind::CALLED {
            if level.traps.is_none() && !passes_on {
                return Fate::nowhere();
            }
            kind = ErrorKind::STATEMENT;
        }
        if let Some(traps) = &level.traps {
            let taken = self.taken_by(tree, level, traps, guarded);
            if taken.carries_on {
                return taken.fate.joined(&self.carried(tree, statement));
            }
            return taken.fate;
        }
        if passes_on || kind == ErrorKind::MARKED {
            return self.leaving(tree, level, kind, guarded);
        }
        let mut fate = Fate::nowhere();
        let mut carries = false;
        for preference in level.preferences.iter() {
            if preference == Preference::Stop {
                fate.join(&self.leaving(tree, level, ErrorKind::MARKED, guarded));
            } else if preference == Preference::Silent || kind != ErrorKind::THROWN {
                carries = true;
            } else {
                fate.join(&self.leaving(tree, level, kind, guarded));
            }
        }
        if carries {
            fate.join(&self.carried(tree, statement));
        }
        fate
    }

    /// `_taken_by`.
    fn taken_by(&self, tree: &Ps1Tree, level: &Rc<Level>, traps: &TrapSelection, guarded: bool) -> SetFate {
        let key = (level.owner, guarded);
        if let Some(found) = self.sets.borrow().get(&key) {
            return found.clone();
        }
        let found = self.take(tree, level, traps, guarded);
        self.sets.borrow_mut().insert(key, found.clone());
        found
    }

    /// `_take`.
    fn take(&self, tree: &Ps1Tree, level: &Rc<Level>, traps: &TrapSelection, guarded: bool) -> SetFate {
        let state = &self.tree;
        let mut fate = Fate { offered_to_traps: true, ..Fate::default() };
        let mut resumes = false;
        for &trap in &traps.selectable {
            let acting = handler_acts(tree, trap);
            let depth = match tree.parent(trap) {
                Some(parent) if acting => state.depth_of(tree, parent),
                _ => INFINITE_DEPTH,
            };
            fate.join(&Fate { trapped: one(trap), acts: acting, outermost: depth, ..Fate::default() });
            if carries_on(state.disposition(tree, trap)) {
                resumes = true;
            }
        }
        if self.lets_past(tree, level, traps) {
            fate.join(&self.leaving(tree, level, ErrorKind::MARKED, guarded));
        }
        SetFate { fate, carries_on: resumes }
    }

    /// `lets_past`.
    pub fn lets_past(&self, tree: &Ps1Tree, level: &Level, traps: &TrapSelection) -> bool {
        if !traps.takes_every_error() {
            return true;
        }
        let stops = level.preferences.contains(Preference::Stop);
        traps
            .selectable
            .iter()
            .any(|&trap| settled(self.tree.disposition(tree, trap), stops).contains(TrapDisposition::RETHROWS))
    }

    /// `leaving`.
    pub fn leaving(&self, tree: &Ps1Tree, level: &Rc<Level>, kind: ErrorKind, guarded: bool) -> Fate {
        let key = (level.owner, kind, guarded);
        if let Some(fate) = self.leaving.borrow().get(&key) {
            return fate.clone();
        }
        let fate = self.leave(tree, level, kind, guarded);
        self.leaving.borrow_mut().insert(key, fate.clone());
        fate
    }

    /// `_leave`.
    fn leave(&self, tree: &Ps1Tree, level: &Rc<Level>, kind: ErrorKind, guarded: bool) -> Fate {
        let (parent, holder) = match (&level.parent, level.holder) {
            (Some(p), Some(h)) => (p, h),
            _ => {
                if level.called {
                    return Fate { to_caller: kind, ..Fate::default() };
                }
                return Fate { ends_run: true, ..Fate::default() };
            }
        };
        match level.kind {
            LevelKind::Trap => return self.out_of_a_trap(tree, parent, kind, guarded),
            LevelKind::Try => return self.offered(tree, parent, holder, kind, guarded),
            _ => {}
        }
        let mut fate = self.dispose(tree, parent, holder, kind, guarded);
        if level.kind == LevelKind::Finally {
            fate.join(&Fate { replaces: one(holder), ..Fate::default() });
        }
        fate
    }

    /// `_out_of_a_trap`.
    fn out_of_a_trap(&self, tree: &Ps1Tree, level: &Rc<Level>, kind: ErrorKind, guarded: bool) -> Fate {
        let key = (level.owner, kind, guarded);
        if let Some(fate) = self.out_of_traps.borrow().get(&key) {
            return fate.clone();
        }
        let mut fate = self.leaving(tree, level, kind, guarded);
        for statement in tries_a_trap_may_run_in(tree, level.owner) {
            fate.join(&self.dispose(tree, level, statement, kind, guarded));
        }
        self.out_of_traps.borrow_mut().insert(key, fate.clone());
        fate
    }

    /// `_offered`.
    fn offered(&self, tree: &Ps1Tree, level: &Rc<Level>, statement: NodeId, kind: ErrorKind, guarded: bool) -> Fate {
        let mut fate = Fate::nowhere();
        let depth = self.tree.depth_of(tree, statement);
        let clauses: Vec<NodeId> = match tree.kind(statement) {
            Ps1::TryCatchFinally { catch_clauses, .. } => catch_clauses.clone(),
            _ => Vec::new(),
        };
        for clause in clauses {
            let empty = match tree.kind(clause) {
                Ps1::CatchClause { body, .. } => body.is_none_or(|b| body_of(tree, b).is_empty()),
                _ => true,
            };
            fate.join(&Fate {
                caught: one(clause),
                swallowed: if empty { one(statement) } else { BTreeSet::new() },
                acts: handler_acts(tree, clause),
                outermost: depth,
                ..Fate::default()
            });
        }
        if swallows_every_error(tree, statement) {
            return fate;
        }
        fate.joined(&self.dispose(tree, level, statement, kind, guarded))
    }
}

/// `Ps1Lift`: the body of one `catch` clause read as though its statements stood in place of the
/// `try` the clause belongs to.
pub struct Lift {
    real: Rc<Reading>,
    tree: Rc<TreeState>,
    catch: Rc<Level>,
    around: Rc<Level>,
    body: NodeId,
    statement: NodeId,
    last: Option<NodeId>,
    pub keeps_the_flag: bool,
    lifted: RefCell<Option<Rc<Reading>>>,
}

impl Lift {
    /// `member_alike`. `Err` where the reference raises `ValueError`: the lists inside the body run
    /// otherwise once it stands in place.
    pub fn member_alike(&self, tree: &Ps1Tree, member: NodeId, kinds: ErrorKind) -> Result<bool, &'static str> {
        if !self.keeps_the_flag {
            return Err("the lists inside the body run otherwise once it stands in place");
        }
        if Some(member) == self.last {
            return Ok(true);
        }
        for kind in ERROR_KINDS {
            if !kinds.contains(kind) {
                continue;
            }
            for &guarded in self.catch.guards(tree) {
                if !self.real.dispose(tree, &self.around, self.statement, kind, guarded).carried.is_empty() {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// `point_alike`.
    pub fn point_alike(&self, tree: &Ps1Tree, point: NodeId, kinds: ErrorKind) -> bool {
        let lifted = {
            let known = self.lifted.borrow().clone();
            match known {
                Some(l) => l,
                None => {
                    let levels = Rc::new(Levels::new(
                        self.tree.clone(),
                        Some(self.body),
                        Some(self.around.clone()),
                        Some(self.real.levels.clone()),
                        None,
                    ));
                    let l = Rc::new(Reading::new(self.tree.clone(), levels));
                    *self.lifted.borrow_mut() = Some(l.clone());
                    l
                }
            }
        };
        let depth = self.tree.depth_of(tree, self.statement);
        for kind in ERROR_KINDS {
            if !kinds.contains(kind) {
                continue;
            }
            for &guarded in self.catch.guards(tree) {
                let before = self.real.fate(tree, point, kind, Some(guarded));
                let after = lifted.fate(tree, point, kind, Some(guarded));
                let (Some(before), Some(mut after)) = (before, after) else { return false };
                if let Some(last) = self.last {
                    after = after.renamed(last, self.statement, depth);
                }
                if before != after {
                    return false;
                }
            }
        }
        true
    }
}

/// `Ps1Dispatch`: the dispatch of one script's errors, read off its tree.
pub struct Dispatch {
    readings: RefCell<Option<Vec<Rc<Reading>>>>,
    tree: Rc<TreeState>,
    evaluation: Rc<Reading>,
    tails: RefCell<HashMap<NodeId, BTreeSet<NodeId>>>,
    jumping: RefCell<HashMap<(NodeId, Jump), bool>>,
    jumps: RefCell<HashMap<NodeId, Jump>>,
}

impl Dispatch {
    /// `Ps1Dispatch(preferences, called_preferences, dispositions, sites)`.
    pub fn new(
        preferences: Preferences,
        called_preferences: Preferences,
        dispositions: Dispositions,
        sites: Option<Rc<dyn CallSites>>,
    ) -> Dispatch {
        let guards = Rc::new(GuardSource { sites, guarded: RefCell::new(None), levels: RefCell::new(Weak::new()) });
        let common = Rc::new(Common {
            guards: guards.clone(),
            dispositions,
            depths: RefCell::new(HashMap::new()),
            selections: RefCell::new(HashMap::new()),
        });
        let tree = Rc::new(TreeState {
            preferences: preferences.with(Preference::Continue),
            called: called_preferences.with(Preference::Continue),
            common,
        });
        let levels = Rc::new(Levels::new(tree.clone(), None, None, None, None));
        *guards.levels.borrow_mut() = Rc::downgrade(&levels);
        let evaluation = Rc::new(Reading::new(tree.clone(), levels));
        Dispatch {
            readings: RefCell::new(None),
            tree,
            evaluation,
            tails: RefCell::new(HashMap::new()),
            jumping: RefCell::new(HashMap::new()),
            jumps: RefCell::new(HashMap::new()),
        }
    }

    /// `depth_of`.
    pub fn depth_of(&self, tree: &Ps1Tree, node: NodeId) -> usize {
        self.tree.depth_of(tree, node)
    }

    /// `level_of`.
    pub fn level_of(&self, tree: &Ps1Tree, statement: NodeId) -> Option<Rc<Level>> {
        self.evaluation.levels.level_of(tree, statement)
    }

    /// `fate`.
    pub fn fate(&self, tree: &Ps1Tree, point: NodeId, kinds: ErrorKind) -> Option<Fate> {
        self.evaluation.fate(tree, point, kinds, None)
    }

    /// `fate_under_any_caller`.
    pub fn fate_under_any_caller(&self, tree: &Ps1Tree, point: NodeId, kinds: ErrorKind) -> Option<Fate> {
        let found = self.evaluation.fate(tree, point, kinds, Some(false));
        let guarded = self.evaluation.fate(tree, point, kinds, Some(true));
        Some(found?.joined(&guarded?))
    }

    /// `disposition`.
    pub fn disposition(&self, tree: &Ps1Tree, trap: NodeId) -> TrapDisposition {
        self.tree.disposition(tree, trap)
    }

    /// `lets_past`.
    pub fn lets_past(&self, tree: &Ps1Tree, owner: NodeId) -> bool {
        let level = self.level(tree, owner);
        match &level.traps {
            None => true,
            Some(traps) => self.evaluation.lets_past(tree, &level, traps),
        }
    }

    /// `traps_run_inside_a_try`.
    pub fn traps_run_inside_a_try(&self, tree: &Ps1Tree, owner: NodeId) -> bool {
        !tries_a_trap_may_run_in(tree, owner).is_empty()
    }

    /// `disposed`.
    pub fn disposed(&self, tree: &Ps1Tree, level: &Rc<Level>, statement: NodeId, kind: ErrorKind) -> Fate {
        self.evaluation.disposed(tree, level, statement, kind)
    }

    /// `tail_of`.
    pub fn tail_of(&self, tree: &Ps1Tree, statement: NodeId) -> BTreeSet<NodeId> {
        if let Some(found) = self.tails.borrow().get(&statement) {
            return found.clone();
        }
        let mut found = one(statement);
        if let Some(level) = self.level_of(tree, statement) {
            if let Some(holder) = level.holder {
                if last_statement(tree, level.owner) == Some(statement) {
                    let ends_with_holder = matches!(level.kind, LevelKind::Try | LevelKind::Catch | LevelKind::Finally)
                        || (matches!(tree.kind(holder), Ps1::IfStatement { .. })
                            && is_block(tree, level.owner)
                            && tree.parent(level.owner) == Some(holder));
                    if ends_with_holder {
                        found.extend(self.tail_of(tree, holder));
                    }
                }
            }
        }
        self.tails.borrow_mut().insert(statement, found.clone());
        found
    }

    /// `jumps_through`.
    pub fn jumps_through(&self, tree: &Ps1Tree, statement: NodeId) -> bool {
        let Ps1::TryCatchFinally { try_block, catch_clauses, .. } = tree.kind(statement) else { return false };
        let mut regions: Vec<NodeId> = catch_clauses
            .iter()
            .filter_map(|&clause| match tree.kind(clause) {
                Ps1::CatchClause { body, .. } => *body,
                _ => None,
            })
            .collect();
        if let Some(t) = try_block {
            regions.push(*t);
        }
        regions.into_iter().any(|region| self.may_jump_out_of(tree, region))
    }

    /// `may_jump_out_of`.
    pub fn may_jump_out_of(&self, tree: &Ps1Tree, node: NodeId) -> bool {
        let leaving = self.leaving_jumps(tree, node);
        if leaving & !JUMP_RUNS_CODE != 0 {
            return true;
        }
        leaving & JUMP_RUNS_CODE != 0 && self.a_body_jumps_out(tree, node, JUMP_EXIT | LOOP_JUMPS)
    }

    /// `lets_out_a_loop_jump`.
    pub fn lets_out_a_loop_jump(&self, tree: &Ps1Tree, node: NodeId) -> bool {
        let leaving = self.leaving_jumps(tree, node);
        if leaving & LOOP_JUMPS != 0 {
            return true;
        }
        leaving & JUMP_RUNS_CODE != 0 && self.a_body_jumps_out(tree, node, LOOP_JUMPS)
    }

    /// `_leaving_jumps`.
    fn leaving_jumps(&self, tree: &Ps1Tree, node: NodeId) -> Jump {
        let mut memo = self.jumps.borrow_mut();
        let mut stack: Vec<(NodeId, bool)> = vec![(node, false)];
        while let Some((current, expanded)) = stack.pop() {
            if memo.contains_key(&current) {
                continue;
            }
            let children = tree.children(current);
            if !expanded {
                stack.push((current, true));
                stack.extend(children.iter().filter(|c| !memo.contains_key(c)).map(|&c| (c, false)));
                continue;
            }
            let mut leaving: Jump = 0;
            for child in &children {
                leaving |= memo[child];
            }
            let kind = tree.kind(current);
            match kind {
                Ps1::ExitStatement { .. } => leaving |= JUMP_EXIT,
                Ps1::ReturnStatement { .. } => leaving |= JUMP_RETURN,
                Ps1::BreakStatement { label } | Ps1::ContinueStatement { label } => {
                    leaving |= if label.is_some() { JUMP_LABELLED } else { JUMP_LOOP };
                }
                k if is_loop_or_switch(k) => leaving &= !JUMP_LOOP,
                Ps1::TrapStatement { .. } => leaving &= !(JUMP_LOOP | JUMP_LABELLED),
                _ => {}
            }
            if matches!(kind, Ps1::ScriptBlock { .. }) {
                leaving &= !JUMP_RETURN;
            }
            if runs_code(kind) {
                leaving |= JUMP_RUNS_CODE;
            }
            memo.insert(current, leaving);
        }
        memo[&node]
    }

    /// `_a_body_jumps_out`.
    fn a_body_jumps_out(&self, tree: &Ps1Tree, node: NodeId, escaping: Jump) -> bool {
        let root = tree.tree_root(node);
        let key = (root, escaping);
        if let Some(&found) = self.jumping.borrow().get(&key) {
            return found;
        }
        let found = tree.walk(root).into_iter().any(|inner| {
            runs_code_it_cannot_read(tree, inner)
                || (matches!(tree.kind(inner), Ps1::ScriptBlock { .. }) && self.leaving_jumps(tree, inner) & escaping != 0)
        });
        self.jumping.borrow_mut().insert(key, found);
        found
    }

    /// `evaluation`.
    pub fn evaluation(&self) -> Rc<Reading> {
        self.evaluation.clone()
    }

    /// `level`.
    pub fn level(&self, tree: &Ps1Tree, owner: NodeId) -> Rc<Level> {
        self.evaluation.levels.level(tree, owner)
    }

    /// `without`: *reading* as though the `trap` statements of the list *owner* holds that
    /// *removed* names were not written.
    pub fn without(&self, tree: &Ps1Tree, reading: &Rc<Reading>, owner: NodeId, removed: &HashSet<NodeId>) -> Rc<Reading> {
        let state = reading.tree.clone();
        let traps = state.traps_of(tree, owner);
        let kept: Vec<NodeId> = match &traps {
            None => Vec::new(),
            Some(t) => t.members.iter().copied().filter(|m| !removed.contains(m)).collect(),
        };
        let selection = if kept.is_empty() { None } else { Some(Rc::new(TrapSelection::new(tree, &kept))) };
        let levels = Rc::new(Levels::new(state.clone(), None, None, Some(reading.levels.clone()), Some((owner, selection))));
        Rc::new(Reading::new(state, levels))
    }

    /// `readings`.
    pub fn readings(&self) -> Vec<Rc<Reading>> {
        if let Some(found) = self.readings.borrow().as_ref() {
            return found.clone();
        }
        let tree = &self.tree;
        let found = if tree.preferences.len() == 1 && tree.called.len() == 1 {
            vec![self.evaluation.clone()]
        } else {
            let mut found = Vec::new();
            for preference in tree.preferences.iter() {
                for called in tree.called.iter() {
                    let single = tree.reading(preference, called);
                    let levels = Rc::new(Levels::new(single.clone(), None, None, None, None));
                    found.push(Rc::new(Reading::new(single, levels)));
                }
            }
            found
        };
        *self.readings.borrow_mut() = Some(found.clone());
        found
    }

    /// `lifted`.
    pub fn lifted(&self, tree: &Ps1Tree, clause: NodeId) -> Option<Lift> {
        let Ps1::CatchClause { body, .. } = tree.kind(clause) else { return None };
        let body = (*body)?;
        let statement = tree.parent(clause)?;
        if !matches!(tree.kind(statement), Ps1::TryCatchFinally { .. }) {
            return None;
        }
        let around = self.level_of(tree, statement);
        let catch = self.evaluation.levels.level(tree, body);
        let around = around?;
        if catch.traps.is_some() {
            return None;
        }
        let last = last_statement(tree, body);
        let keeps_the_flag = around.passes_on == Some(true);
        Some(Lift {
            real: self.evaluation.clone(),
            tree: self.tree.clone(),
            catch,
            around,
            body,
            statement,
            last,
            keeps_the_flag,
            lifted: RefCell::new(None),
        })
    }
}
