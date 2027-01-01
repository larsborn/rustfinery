//! Passes that look at one unit of a program at a time: a port of
//! `refinery.lib.scripts.unitpass`. The units are those a language cuts its programs into
//! ([`UnitRule`]).
//!
//! The run of such a pass ([`UnitTransformer::run`]) is the pass's own: by default one sweep. A
//! sweep ([`UnitTransformer::sweep`]) asks which units are due now and looks at each of them
//! ([`UnitTransformer::look_at_each`]), every unit after the units nested in it and the units
//! nested in one unit in source order; a unit an earlier look of the sweep removed is not looked
//! at. A pass that walks ([`UnitTransformer::walks`]) looks at them in the order one walk of the
//! whole program reaches them instead, and its look at a unit looks at each due unit nested in
//! it where the visit reaches its root. A pass may also take the due units
//! ([`UnitTransformer::due`]) and look at each of them in several stages; each look is then a
//! block the pass opens around its work on that unit ([`UnitTransformer::looking`]).
//!
//! The look the base gives a visitor ([`UnitTransformer::look`]) visits the unit from its root
//! and stops at the root of every unit nested in it: a unit root is looked at whole by its own
//! look and by no other. The look at the program, whose own code is the list of its top-level
//! statements, is [`UnitTransformer::look_at_program`], which does nothing unless the pass
//! writes it.
//!
//! The records of a pass tell it which units are due ([`Looks`]); without records, every sweep
//! looks at every unit. A language starts the run of a unit pass in the handler of its program;
//! called on a node that is no program, a unit pass walks that node whole, as any pass does.
//!
//! # How the reference is mapped
//!
//! The reference is a subclass of `Transformer` that puts a bound into the dispatch table, at
//! the kinds of node the root of a nested unit can be. Here a pass
//!
//! - owns a [`UnitState`] beside its `TransformerState` and implements [`UnitTransformer`]:
//!   the class attributes (`units`, `reach`, `nested_stops`, `looks_at`, `walks`) are methods,
//!   and every method of the reference is a provided method that a pass may write itself;
//! - writes its handlers in [`UnitTransformer::handle`] (the `visit_ClassName` methods; the
//!   default is `generic_visit`), where the handler of the program calls `self.run(tree, node)`;
//! - implements `Transformer::visit` as `unit_visit(self, tree, node)`, which is
//!   `Visitor.visit` with the bound.
//!
//! ```ignore
//! impl Transformer<Toy> for Pass {
//!     fn state(&self) -> &TransformerState { &self.state }
//!     fn state_mut(&mut self) -> &mut TransformerState { &mut self.state }
//!     fn visit(&mut self, tree: &mut Tree<Toy>, node: NodeId) -> Option<NodeId> { unit_visit(self, tree, node) }
//! }
//!
//! impl UnitTransformer<Toy> for Pass {
//!     fn unit_state(&self) -> &UnitState<Toy> { &self.units }
//!     fn unit_state_mut(&mut self) -> &mut UnitState<Toy> { &mut self.units }
//!     fn units(&self) -> UnitRule<Toy> { TOY_UNITS }
//!     fn handle(&mut self, tree: &mut Tree<Toy>, node: NodeId) -> Option<NodeId> {
//!         match tree.kind(node) {
//!             Toy::Program { .. } => { self.run(tree, node); None }
//!             _ => generic_visit(self, tree, node),
//!         }
//!     }
//! }
//! ```
//!
//! The context managers of the reference (`looking`, `Looks.looking`) are a method that takes
//! the block, and [`Looks::enter`] / [`Looks::leave`]. What the reference raises is noted on
//! the tree ([`Tree::fail_with`]); a sweep stops looking once the tree has a failure.
//!
//! The frames of the reference are counted where they stay on its stack while a visit
//! recurses: one for `Visitor.visit`, one for the bound at a node of a nested kind, and one for
//! each of `run`, `sweep`, `look_at_each`, `walk_reaches`, `pass_through` and `look`. A handler
//! counts its own frame, as everywhere ([`generic_visit`](super::generic_visit) does). The
//! calls that return before the visit goes on (`due`, `still_due`, `takes_its_turn`, the
//! entry of a context manager) are not counted.

use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;

use super::tree::{Kind, NodeId, Tree};
use super::units::{UnitRule, UnitTree, UnitWalk};
use super::visit::{generic_visit, Transformer};
use crate::error::{Error, Result};

/// `Reach`: what a look of a unit pass reads beyond the code of its unit: the units nested in
/// it ([`Reach::NESTED`]), the units around it ([`Reach::AROUND`]), both, or neither. A pass
/// reading the units nested in its unit may leave the units of some kinds to their own looks
/// ([`UnitTransformer::nested_stops`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Hash)]
pub struct Reach(u8);

impl Reach {
    pub const NONE: Reach = Reach(0);
    pub const NESTED: Reach = Reach(1);
    pub const AROUND: Reach = Reach(2);
    pub const BOTH: Reach = Reach(3);

    /// `other in self`.
    pub fn contains(self, other: Reach) -> bool {
        self.0 & other.0 == other.0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl std::ops::BitOr for Reach {
    type Output = Reach;

    fn bitor(self, other: Reach) -> Reach {
        Reach(self.0 | other.0)
    }
}

impl std::ops::BitAnd for Reach {
    type Output = Reach;

    fn bitand(self, other: Reach) -> Reach {
        Reach(self.0 & other.0)
    }
}

/// The units due in a sweep, in the order of looks: a list, and the walk that leads to them
/// where the list is a [`UnitWalk`] (`isinstance(due, UnitWalk)`).
#[derive(Clone, Default)]
pub struct Due {
    pub order: Vec<NodeId>,
    pub walk: Option<Rc<UnitWalk>>,
}

impl From<Vec<NodeId>> for Due {
    fn from(order: Vec<NodeId>) -> Due {
        Due { order, walk: None }
    }
}

impl From<UnitWalk> for Due {
    fn from(walk: UnitWalk) -> Due {
        Due { order: walk.order.clone(), walk: Some(Rc::new(walk)) }
    }
}

/// `Looks`: what the records of a unit pass give it for a run: the units due when a sweep
/// starts, and the block in which the pass looks at one of them.
pub trait Looks<K: Kind> {
    /// The units of the program due now, in the order of looks
    /// ([`UnitTransformer::in_its_order`]): of a program the records keep no looks for, such as
    /// one the pass parsed apart, every unit. Asking about the program they keep looks for
    /// starts a sweep of it.
    fn due(&mut self, tree: &mut Tree<K>, program: NodeId) -> Due;

    /// Entered where the block in which the pass looks at `unit` starts (`looking`).
    fn enter(&mut self, tree: &mut Tree<K>, unit: NodeId);

    /// Left where that block ends, also where the look failed.
    fn leave(&mut self, tree: &mut Tree<K>, unit: NodeId);

    /// Whether the sweep looks at `unit` when its turn comes, a unit due or one a walk of the
    /// sweep passes through. `renewing` tells that the pass renews the models it holds before
    /// its next decision ([`UnitTransformer::renewal_pending`]).
    fn still_due(&mut self, tree: &mut Tree<K>, unit: NodeId, renewing: bool) -> bool;
}

/// The looks of a pass, shared with the records that gave them.
pub type SharedLooks<K> = Rc<RefCell<dyn Looks<K>>>;

/// The state `UnitTransformer.__init__` adds to a transformer.
pub struct UnitState<K: Kind> {
    /// The records of the pass give it its looks; a pass that has none looks at every unit.
    pub looks: Option<SharedLooks<K>>,
    unit: Option<NodeId>,
    looking_at: Option<NodeId>,
    in_place: HashSet<NodeId>,
    walk: Option<Rc<UnitWalk>>,
    swept: Option<(NodeId, u64)>,
}

impl<K: Kind> Default for UnitState<K> {
    fn default() -> Self {
        UnitState { looks: None, unit: None, looking_at: None, in_place: HashSet::new(), walk: None, swept: None }
    }
}

impl<K: Kind> UnitState<K> {
    pub fn new() -> UnitState<K> {
        UnitState::default()
    }

    /// `looking_at`: the unit whose look is in progress, the innermost where a look is made
    /// inside another, and `None` outside every look.
    pub fn looking_at(&self) -> Option<NodeId> {
        self.looking_at
    }

    /// The unit whose root the visit in progress started from (`_unit`): the bound stops the
    /// visit at the root of every other unit. `None` outside every look of the base.
    pub fn visited_unit(&self) -> Option<NodeId> {
        self.unit
    }
}

/// `UnitTransformer`: a pass that looks at one unit of a program at a time, under the unit rule
/// of its language ([`units`](UnitTransformer::units)), declaring what a look reads beyond the
/// code of its unit ([`reach`](UnitTransformer::reach)).
///
/// A pass *walks* where a decision it makes in one unit may rest on what an edit it made in
/// another unit showed it in the same run: its sweep makes the looks in the order one walk of
/// the whole program would make its decisions ([`UnitTree::in_walk_order`]), and the look at a
/// unit looks at each due unit nested in it where the visit reaches its root, each in its own
/// block, and passes through a unit that is not due on its way to one that is.
pub trait UnitTransformer<K: Kind>: Transformer<K> + Sized {
    // ----------------------------------------------------------------------------------------
    // The declaration of the pass
    // ----------------------------------------------------------------------------------------

    fn unit_state(&self) -> &UnitState<K>;

    fn unit_state_mut(&mut self) -> &mut UnitState<K>;

    /// `units`: the unit rule of the language.
    fn units(&self) -> UnitRule<K>;

    /// The handlers of the pass: what `visit_ClassName` and the fallback to `generic_visit` are
    /// in the reference. The handler of the program starts the run
    /// ([`run`](UnitTransformer::run)).
    fn handle(&mut self, tree: &mut Tree<K>, node: NodeId) -> Option<NodeId> {
        generic_visit(self, tree, node)
    }

    /// `reach`: what a look reads beyond the code of its unit.
    fn reach(&self) -> Reach {
        Reach::NONE
    }

    /// `nested_stops`: where a look reads the units nested in its unit, whether a nested unit
    /// of this kind is left to its own look. `None` where the pass names no such kind.
    fn nested_stops(&self) -> Option<fn(&K) -> bool> {
        None
    }

    /// `looks_at`: a pass that decides only in the looks at units of some kinds names them, and
    /// its sweeps open no look at a unit of another kind. `None` where it names none; a pass
    /// that walks names none.
    fn looks_at(&self) -> Option<fn(&K) -> bool> {
        None
    }

    /// `walks`: whether the pass makes its looks in the order of one walk of the program.
    fn walks(&self) -> bool {
        false
    }

    /// The name of the class of the pass in the reference, for its messages. The name of the
    /// type by default.
    fn pass_name(&self) -> &'static str {
        let name = std::any::type_name::<Self>();
        let name = name.split('<').next().unwrap_or(name);
        name.rsplit("::").next().unwrap_or(name)
    }

    /// `__init_subclass__`: the declaration of a pass that walks and names the kinds of unit it
    /// looks at is refused (`TypeError`). There is no moment a class is defined here; a
    /// language asks where it builds its passes, or in a test.
    fn check_declaration(&self) -> Result<()> {
        if self.walks() && self.looks_at().is_some() {
            return Err(Error::Type(format!("{} walks and names the kinds of unit it looks at", self.pass_name())));
        }
        Ok(())
    }

    /// `renewal_pending`: whether the next decision of the pass reads models it renews before
    /// it, other than the ones it decided on so far: a pass holding no models renews none.
    fn renewal_pending(&mut self, _tree: &mut Tree<K>) -> bool {
        false
    }

    /// `look_at_program`: the look at the program, whose own code is the list of its top-level
    /// statements, each a unit of its own: nothing, unless the pass writes it.
    fn look_at_program(&mut self, _tree: &mut Tree<K>, _program: NodeId) {}

    // ----------------------------------------------------------------------------------------
    // The run
    // ----------------------------------------------------------------------------------------

    /// `looking_at`: see [`UnitState::looking_at`].
    fn looking_at(&self) -> Option<NodeId> {
        self.unit_state().looking_at
    }

    /// `in_its_order`: the units of `due`, units `units` lists, or the program and every unit
    /// where `due` is not given, in the order a sweep of the pass looks at them: the order one
    /// walk of the whole program reaches them where the pass walks, with the way there, and
    /// every unit after the units nested in it otherwise.
    fn in_its_order(&self, units: &UnitTree<K>, due: Option<&[NodeId]>) -> Due {
        if self.walks() {
            Due::from(units.in_walk_order(due))
        } else {
            Due::from(units.in_look_order(due))
        }
    }

    /// `run`: the run of the pass on the program: one sweep, unless the pass writes another
    /// run.
    fn run(&mut self, tree: &mut Tree<K>, program: NodeId) {
        if !tree.enter(1) {
            return;
        }
        self.sweep(tree, program);
        tree.leave(1);
    }

    /// `sweep`: look at every unit of the program that is due when the sweep starts
    /// ([`due`](UnitTransformer::due)), as [`look_at_each`](UnitTransformer::look_at_each)
    /// does.
    fn sweep(&mut self, tree: &mut Tree<K>, program: NodeId) {
        if !tree.enter(1) {
            return;
        }
        let due = self.due(tree, program);
        if !tree.failed() {
            self.look_at_each(tree, program, &due);
        }
        tree.leave(1);
    }

    /// `look_at_each`: look at every unit of `due`, the units of the program due in this sweep,
    /// in that order, each in its block ([`looking`](UnitTransformer::looking)), where it is
    /// still due, but at none of a kind the pass does not look at, at none an earlier look of
    /// the sweep removed, and, where the pass walks, at none an earlier look looked at where
    /// its visit reached the root; the walk starts at the program. A sweep made inside a look,
    /// of a program the pass parsed apart, leaves the units the sweep around it has yet to look
    /// at as they were.
    fn look_at_each(&mut self, tree: &mut Tree<K>, program: NodeId, due: &Due) {
        if !tree.enter(1) {
            return;
        }
        let epoch = tree.tree_version(program);
        let walks = self.walks();
        let looks_at = self.looks_at();
        let state = self.unit_state_mut();
        let in_place: HashSet<NodeId> = if walks { due.order.iter().copied().collect() } else { HashSet::new() };
        let walk = if walks { due.walk.clone() } else { None };
        let around = (
            std::mem::replace(&mut state.in_place, in_place),
            std::mem::replace(&mut state.walk, walk),
            std::mem::replace(&mut state.swept, Some((program, epoch))),
        );
        if walks {
            self.walk_reaches(tree, program, program, epoch);
        }
        for &unit in &due.order {
            if tree.failed() {
                break;
            }
            if walks {
                self.walk_reaches(tree, program, unit, epoch);
                continue;
            }
            if let Some(looks_at) = looks_at {
                if !looks_at(tree.kind(unit)) {
                    continue;
                }
            }
            if tree.tree_version(program) != epoch && !tree.attached_since(unit, epoch, None) {
                continue;
            }
            if self.still_due(tree, unit) {
                self.looking(tree, unit, |pass, tree| pass.look(tree, program, unit));
            }
        }
        let state = self.unit_state_mut();
        (state.in_place, state.walk, state.swept) = around;
        tree.leave(1);
    }

    /// `takes_its_turn`: what a walk of the sweep does where it reaches the root of `unit`, once
    /// for each unit: it looks at a unit due that no look of the sweep looked at yet, and at a
    /// unit it would pass through, where either is still due, and answers `Some(true)`; it
    /// passes through such a unit otherwise, and answers `Some(false)`. For any other unit, and
    /// for every unit where the pass does not walk, it answers `None`.
    fn takes_its_turn(&mut self, tree: &mut Tree<K>, unit: NodeId) -> Option<bool> {
        let state = self.unit_state_mut();
        if !state.in_place.remove(&unit) && !state.walk.as_ref().is_some_and(|walk| walk.through.contains(&unit)) {
            return None;
        }
        Some(self.still_due(tree, unit))
    }

    /// `walk_reaches`: where a walk of the program the pass makes reaches the root of `unit`,
    /// taken from a list of nodes made at the tree version `epoch`: look at it there in a block
    /// of its own, or pass through it, as its turn tells, unless an edit since `epoch` removed
    /// it. The look at the program reaches the root of none of its statements, so the walk goes
    /// on from the program to them as from a unit it passes through, whether it looks at it or
    /// not. Answers whether `unit` was a unit the walk of the sweep looks at or passes through.
    fn walk_reaches(&mut self, tree: &mut Tree<K>, program: NodeId, unit: NodeId, epoch: u64) -> bool {
        let state = self.unit_state();
        if !state.in_place.contains(&unit) && !state.walk.as_ref().is_some_and(|walk| walk.through.contains(&unit)) {
            return false;
        }
        if !tree.enter(1) {
            return true;
        }
        if tree.tree_version(program) != epoch && !tree.attached_since(unit, epoch, None) {
            tree.leave(1);
            return true;
        }
        if self.takes_its_turn(tree, unit) != Some(true) {
            self.pass_through(tree, unit);
            tree.leave(1);
            return true;
        }
        self.looking(tree, unit, |pass, tree| pass.look(tree, program, unit));
        if unit == program && !tree.failed() {
            self.pass_through(tree, unit);
        }
        tree.leave(1);
        true
    }

    /// `pass_through`: where the pass walks and its walk reaches the root of `unit` without
    /// looking at it, reach each unit nested in it that is due in the sweep or holds one, in
    /// the order of the walk ([`UnitWalk::leading_to`]), as the look at `unit` would have where
    /// it reaches its root.
    fn pass_through(&mut self, tree: &mut Tree<K>, unit: NodeId) {
        let state = self.unit_state();
        let (Some(walk), Some((program, epoch))) = (state.walk.clone(), state.swept) else {
            return;
        };
        if !tree.enter(1) {
            return;
        }
        for &inner in walk.leading_to(unit) {
            if tree.failed() {
                break;
            }
            self.walk_reaches(tree, program, inner, epoch);
        }
        tree.leave(1);
    }

    /// `code_of`: the nodes of the code of `unit` down to the units nested in it: what a look
    /// at `unit` reads of the tree where its pass reads no unit nested in it. The roots of
    /// those units are no part of it. A pass that walks takes them in the order of the source,
    /// the order its walk decides in, and any other in the order of [`Tree::walk`]. The
    /// reference yields the nodes one by one; this is the list of the tree as it stands.
    fn code_of(&self, tree: &Tree<K>, unit: NodeId) -> Vec<NodeId> {
        let rule = self.units();
        let walks = self.walks();
        let mut stops = |tree: &Tree<K>, node: NodeId| (rule.nested_kind)(tree.kind(node)) && (rule.is_unit)(tree, node);
        let mut short_of = |node: NodeId| {
            if walks {
                tree.walk_in_order_short_of(node, &mut stops)
            } else {
                tree.walk_short_of(node, &mut stops)
            }
        };
        if !tree.kind(unit).is_program() {
            return short_of(unit);
        }
        let mut code = vec![unit];
        let mut children = tree.children(unit);
        if !walks {
            children.reverse();
        }
        for child in children {
            if !(rule.is_unit)(tree, child) {
                code.extend(short_of(child));
            }
        }
        code
    }

    /// `due`: the units of the program due now, in the order of looks
    /// ([`in_its_order`](UnitTransformer::in_its_order)): what the records tell, and every unit
    /// where there are none. Asking starts a sweep.
    fn due(&mut self, tree: &mut Tree<K>, program: NodeId) -> Due {
        match self.unit_state().looks.clone() {
            None => self.in_its_order(&UnitTree::of(tree, program, self.units()), None),
            Some(looks) => looks.borrow_mut().due(tree, program),
        }
    }

    /// `looking`: the block in which the pass looks at `unit`: every look at it, and all the
    /// work on it, of one sweep is made in such a block, the block of the records where the
    /// pass has records, and `unit` is the unit looked at
    /// ([`looking_at`](UnitTransformer::looking_at)) inside it.
    fn looking<R>(&mut self, tree: &mut Tree<K>, unit: NodeId, block: impl FnOnce(&mut Self, &mut Tree<K>) -> R) -> R {
        let state = self.unit_state_mut();
        let around = state.looking_at.replace(unit);
        let looks = state.looks.clone();
        if let Some(looks) = &looks {
            looks.borrow_mut().enter(tree, unit);
        }
        let result = block(self, tree);
        if let Some(looks) = &looks {
            looks.borrow_mut().leave(tree, unit);
        }
        self.unit_state_mut().looking_at = around;
        result
    }

    /// `still_due`: whether the sweep looks at `unit` when its turn comes, as the records tell
    /// ([`Looks::still_due`]); every unit where there are none.
    fn still_due(&mut self, tree: &mut Tree<K>, unit: NodeId) -> bool {
        match self.unit_state().looks.clone() {
            None => true,
            Some(looks) => {
                let renewing = self.renewal_pending(tree);
                looks.borrow_mut().still_due(tree, unit, renewing)
            }
        }
    }

    /// `look`: the look the base gives a visitor at `unit` of the program: a visit from the root
    /// of the unit, stopping at the root of every unit nested in it, and a node the visit
    /// returns in place of the root installed there. The look at the program is
    /// [`look_at_program`](UnitTransformer::look_at_program).
    fn look(&mut self, tree: &mut Tree<K>, program: NodeId, unit: NodeId) {
        if !tree.enter(1) {
            return;
        }
        if unit == program {
            self.look_at_program(tree, program);
            tree.leave(1);
            return;
        }
        let around = self.unit_state_mut().unit.replace(unit);
        let replacement = self.visit(tree, unit);
        self.unit_state_mut().unit = around;
        if let Some(replacement) = replacement {
            if !tree.failed() {
                if tree.replace_in_parent(unit, replacement) {
                    self.mark_changed(tree);
                } else {
                    tree.fail_with(Error::Value(format!("{} replaced the root of a unit its tree no longer holds", self.pass_name())));
                }
            }
        }
        tree.leave(1);
    }
}

/// `Visitor.visit` of a unit pass: the handler of the node
/// ([`UnitTransformer::handle`]), behind the bound where the node is of a kind the root of a
/// nested unit can be (`_bounded`): the visit goes to no such root but that of the unit looked
/// at, and, where the pass walks, that of a unit the walk looks at where it reaches its root
/// ([`UnitTransformer::takes_its_turn`]), there in a block of its own. The
/// `Transformer::visit` of a unit pass is this function.
pub fn unit_visit<K: Kind, T: UnitTransformer<K>>(pass: &mut T, tree: &mut Tree<K>, node: NodeId) -> Option<NodeId> {
    if !tree.enter(1) {
        return None;
    }
    let rule = pass.units();
    let result = if !(rule.nested_kind)(tree.kind(node)) {
        pass.handle(tree, node)
    } else if !tree.enter(1) {
        None
    } else {
        let result = bounded(pass, tree, node, &rule);
        tree.leave(1);
        result
    };
    tree.leave(1);
    result
}

/// `visit_unless_the_root_of_a_nested_unit`.
fn bounded<K: Kind, T: UnitTransformer<K>>(pass: &mut T, tree: &mut Tree<K>, node: NodeId, rule: &UnitRule<K>) -> Option<NodeId> {
    let unit = pass.unit_state().unit;
    if unit.is_none() || unit == Some(node) || !(rule.is_unit)(tree, node) {
        return pass.handle(tree, node);
    }
    match pass.takes_its_turn(tree, node) {
        Some(true) => {}
        Some(false) => {
            pass.pass_through(tree, node);
            return None;
        }
        None => return None,
    }
    pass.unit_state_mut().unit = Some(node);
    let result = pass.looking(tree, node, |pass, tree| pass.handle(tree, node));
    pass.unit_state_mut().unit = unit;
    result
}
