//! The units of a program tree: a port of `refinery.lib.scripts.analysis.units`.
//!
//! A language names its units with a [`UnitRule`]: which nodes are the root of a unit, and which
//! parts of a unit root are evaluated in its unit. The program is the outermost unit, and every
//! other unit is nested in the nearest unit above it. [`UnitTree`] lists the units of a tree
//! with their nesting and puts units in the order a pass looks at them; [`reached_units`] finds
//! the units an edit since an epoch reached, through the marks edits leave.

use std::collections::{HashMap, HashSet, VecDeque};

use super::tree::{Kind, NodeId, Tree};

/// `UnitRule`: how a language cuts a program into units.
pub struct UnitRule<K: Kind> {
    /// Whether a node is the root of a unit nested in the program.
    pub is_unit: fn(&Tree<K>, NodeId) -> bool,
    /// For a node and one of its children: whether the node is the root of a unit that covers
    /// the child.
    pub covers: fn(&Tree<K>, NodeId, NodeId) -> bool,
    /// Whether a node of this kind can be the root of a unit nested in another unit
    /// (`nested_kinds`).
    pub nested_kind: fn(&K) -> bool,
}

impl<K: Kind> Clone for UnitRule<K> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K: Kind> Copy for UnitRule<K> {}

impl<K: Kind> UnitRule<K> {
    fn same(&self, other: &UnitRule<K>) -> bool {
        self.is_unit as usize == other.is_unit as usize
            && self.covers as usize == other.covers as usize
            && self.nested_kind as usize == other.nested_kind as usize
    }
}

/// `_climb`: the first node above `start` that `stops`, asked of it and of the part of it the
/// climb comes from, accepts, or the root of the tree. `seen` holds the answer of every node an
/// earlier climb passed.
fn climb<K: Kind>(
    tree: &Tree<K>,
    start: NodeId,
    stops: &dyn Fn(&Tree<K>, NodeId, NodeId) -> bool,
    seen: &mut HashMap<NodeId, NodeId>,
) -> NodeId {
    let mut passed = Vec::new();
    let mut cursor = start;
    let mut found = None;
    while found.is_none() {
        let Some(holder) = tree.parent(cursor) else { break };
        found = seen.get(&cursor).copied();
        if found.is_none() {
            passed.push(cursor);
            if stops(tree, holder, cursor) {
                found = Some(holder);
            } else {
                cursor = holder;
            }
        }
    }
    let found = found.unwrap_or(cursor);
    for node in passed {
        seen.insert(node, found);
    }
    found
}

/// `covering_unit`: the root of the unit that covers the node under the rule.
pub fn covering_unit<K: Kind>(tree: &Tree<K>, rule: &UnitRule<K>, node: NodeId, seen: Option<&mut HashMap<NodeId, NodeId>>) -> NodeId {
    let covers = rule.covers;
    let mut own = HashMap::new();
    climb(tree, node, &move |tree, holder, part| covers(tree, holder, part), seen.unwrap_or(&mut own))
}

/// `_nested_units`: the unit roots below `unit` that no other unit root between them and
/// `unit` holds, in source order.
fn nested_units<K: Kind>(tree: &Tree<K>, rule: &UnitRule<K>, unit: NodeId) -> Vec<NodeId> {
    let mut found = Vec::new();
    let mut stack: Vec<NodeId> = tree.children(unit).into_iter().rev().collect();
    while let Some(node) = stack.pop() {
        if (rule.is_unit)(tree, node) {
            found.push(node);
        } else {
            stack.extend(tree.children(node).into_iter().rev());
        }
    }
    found
}

/// `UnitTree`: the units of one tree under a rule, with their nesting.
pub struct UnitTree<K: Kind> {
    pub rule: UnitRule<K>,
    pub root: NodeId,
    nested: HashMap<NodeId, Vec<NodeId>>,
    holders: HashMap<NodeId, NodeId>,
    positions: HashMap<NodeId, usize>,
    places: HashMap<NodeId, Option<NodeId>>,
    known: HashSet<NodeId>,
}

/// `UnitWalk`: the units due in a sweep of a pass that walks, in the order one walk of the
/// whole tree reaches their roots, with the way the walk takes to them.
pub struct UnitWalk {
    pub order: Vec<NodeId>,
    /// The units the walk passes through: they hold a unit due and are not due themselves.
    pub through: HashSet<NodeId>,
    leading: HashMap<NodeId, Vec<NodeId>>,
    spans: HashMap<NodeId, (usize, usize)>,
}

impl UnitWalk {
    /// The units nested in `unit` that are due or hold a unit due, in source order.
    pub fn leading_to(&self, unit: NodeId) -> &[NodeId] {
        self.leading.get(&unit).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Whether `inner` is nested in `outer` at any depth, both units the walk reaches.
    pub fn holds(&self, outer: NodeId, inner: NodeId) -> bool {
        match (self.spans.get(&outer), self.spans.get(&inner)) {
            (Some(around), Some(within)) => around.0 < within.0 && within.0 < around.1,
            _ => false,
        }
    }
}

impl<K: Kind> UnitTree<K> {
    /// `UnitTree.of`: the units of the tree at `root` under `rule`.
    pub fn of(tree: &Tree<K>, root: NodeId, rule: UnitRule<K>) -> UnitTree<K> {
        let mut units = UnitTree {
            rule,
            root,
            nested: HashMap::new(),
            holders: HashMap::new(),
            positions: HashMap::new(),
            places: HashMap::new(),
            known: HashSet::from([root]),
        };
        let mut stack = vec![root];
        while let Some(unit) = stack.pop() {
            let inner = nested_units(tree, &rule, unit);
            for (position, node) in inner.iter().enumerate() {
                units.holders.insert(*node, unit);
                units.positions.insert(*node, position);
                units.places.insert(*node, tree.parent(*node));
                units.known.insert(*node);
            }
            stack.extend(inner.iter().rev());
            units.nested.insert(unit, inner);
        }
        units
    }

    /// The program and every unit, in source order, each before the units nested in it.
    pub fn units(&self) -> Vec<NodeId> {
        let mut found = Vec::new();
        let mut stack = vec![self.root];
        while let Some(unit) = stack.pop() {
            found.push(unit);
            stack.extend(self.nested_in(unit).iter().rev());
        }
        found
    }

    /// Whether the node is the program or a unit this tree lists.
    pub fn knows(&self, node: NodeId) -> bool {
        self.known.contains(&node)
    }

    /// The units nested in `unit`, in source order.
    pub fn nested_in(&self, unit: NodeId) -> &[NodeId] {
        self.nested.get(&unit).map(Vec::as_slice).unwrap_or(&[])
    }

    /// The unit `unit` is nested in, or `None` for the program.
    pub fn holding(&self, unit: NodeId) -> Option<NodeId> {
        self.holders.get(&unit).copied()
    }

    /// Where `unit` stands among the units nested in the unit it is nested in.
    pub fn position(&self, unit: NodeId) -> usize {
        self.positions[&unit]
    }

    /// The units of `due`, or the program and every unit where `due` is not given, in the order
    /// a pass looks at them: each unit after the units nested in it.
    pub fn in_look_order(&self, due: Option<&[NodeId]>) -> Vec<NodeId> {
        match due {
            None => self.after_the_units_in_them(&|unit| self.nested_in(unit).to_vec()),
            Some(due) => {
                let (wanted, leading) = self.leading_to(due);
                let found = self.after_the_units_in_them(&|unit| leading.get(&unit).cloned().unwrap_or_default());
                found.into_iter().filter(|unit| wanted.contains(unit)).collect()
            }
        }
    }

    /// The units of `due`, or the program and every unit where `due` is not given, in the order
    /// one walk of the whole tree reaches their roots, with the way the walk takes to them.
    pub fn in_walk_order(&self, due: Option<&[NodeId]>) -> UnitWalk {
        let Some(due) = due else {
            return UnitWalk { order: self.units(), through: HashSet::new(), leading: HashMap::new(), spans: HashMap::new() };
        };
        let (wanted, leading) = self.leading_to(due);
        let mut found = Vec::new();
        let mut spans = HashMap::new();
        let mut stack: Vec<(NodeId, Option<usize>)> = vec![(self.root, None)];
        let mut count = 0;
        while let Some((unit, entered)) = stack.pop() {
            if let Some(entered) = entered {
                spans.insert(unit, (entered, count));
                continue;
            }
            if wanted.contains(&unit) {
                found.push(unit);
            }
            stack.push((unit, Some(count)));
            count += 1;
            if let Some(inner) = leading.get(&unit) {
                stack.extend(inner.iter().rev().map(|n| (*n, None)));
            }
        }
        let mut through: HashSet<NodeId> = leading.values().flatten().filter(|unit| !wanted.contains(unit)).copied().collect();
        if leading.contains_key(&self.root) && !wanted.contains(&self.root) {
            through.insert(self.root);
        }
        UnitWalk { order: found, through, leading, spans }
    }

    /// `changed_since`: whether an edit after `epoch` changed `unit`, a unit this tree lists as
    /// the tree stood at `epoch`.
    pub fn changed_since(&self, tree: &Tree<K>, unit: NodeId, epoch: u64, placed: Option<&mut HashMap<NodeId, bool>>) -> bool {
        if !tree.attached_since(unit, epoch, placed) {
            return true;
        }
        if self.places.get(&unit).copied().flatten() != tree.parent(unit) {
            return true;
        }
        if tree.tree_version(unit) <= epoch {
            return false;
        }
        let rule = &self.rule;
        let mut stack = vec![unit];
        while let Some(node) = stack.pop() {
            if tree.written_since(node, epoch) {
                return true;
            }
            let nested = node != unit && (rule.is_unit)(tree, node);
            for child in tree.children(node) {
                if tree.tree_version(child) > epoch && !(nested && (rule.covers)(tree, node, child)) {
                    stack.push(child);
                }
            }
        }
        false
    }

    fn leading_to(&self, due: &[NodeId]) -> (HashSet<NodeId>, HashMap<NodeId, Vec<NodeId>>) {
        let mut wanted = HashSet::new();
        let mut leading: HashMap<NodeId, Vec<NodeId>> = HashMap::new();
        for unit in due {
            wanted.insert(*unit);
            let mut cursor = *unit;
            while let Some(holder) = self.holding(cursor) {
                let led = leading.entry(holder).or_default();
                if led.contains(&cursor) {
                    break;
                }
                led.push(cursor);
                cursor = holder;
            }
        }
        for led in leading.values_mut() {
            led.sort_by_key(|node| self.positions[node]);
        }
        (wanted, leading)
    }

    fn after_the_units_in_them(&self, inside: &dyn Fn(NodeId) -> Vec<NodeId>) -> Vec<NodeId> {
        let mut found = Vec::new();
        let mut stack = vec![(self.root, false)];
        while let Some((unit, done)) = stack.pop() {
            if done {
                found.push(unit);
                continue;
            }
            stack.push((unit, true));
            stack.extend(inside(unit).into_iter().rev().map(|inner| (inner, false)));
        }
        found
    }

    /// `same_as`: whether `other` lists the same units under the same rule, in the same order
    /// and with the same units nested in each, each standing where its list names it.
    pub fn same_as(&self, other: &UnitTree<K>) -> bool {
        let listed = self.units();
        if !self.rule.same(&other.rule) || listed != other.units() {
            return false;
        }
        if listed.iter().any(|unit| self.nested_in(*unit) != other.nested_in(*unit)) {
            return false;
        }
        if self.positions != other.positions {
            return false;
        }
        listed.iter().all(|unit| self.places.get(unit).copied().flatten() == other.places.get(unit).copied().flatten())
    }
}

/// `UnitUpdate`: what edits since an epoch changed in the units of a tree.
pub struct UnitUpdate {
    /// The units the earlier tree listed that an edit reached.
    pub reached: Vec<NodeId>,
    /// The units the earlier tree did not list.
    pub new: Vec<NodeId>,
    /// The units the earlier tree listed that the tree no longer holds.
    pub dropped: Vec<NodeId>,
    /// For every unit that listed its nested units again, the units it listed before.
    pub relisted: Vec<(NodeId, Vec<NodeId>)>,
    /// The units the earlier tree listed that no edit reached and whose root another node
    /// holds now.
    pub reheld: Vec<NodeId>,
}

/// `reached_units`: makes `units`, which lists the units of a tree as it stood at the epoch
/// `since`, list them as the tree now stands, and answers what changed.
pub fn reached_units<K: Kind>(tree: &Tree<K>, units: &mut UnitTree<K>, since: u64) -> UnitUpdate {
    let rule = units.rule;
    let mut reached: Vec<NodeId> = Vec::new();
    let mut reheld: Vec<NodeId> = Vec::new();
    let mut relisting: HashSet<NodeId> = HashSet::new();
    let mut pending: VecDeque<NodeId> = VecDeque::new();
    let mut sites: HashSet<NodeId> = HashSet::new();
    let mut covering: HashMap<NodeId, NodeId> = HashMap::new();
    let mut above: HashMap<NodeId, NodeId> = HashMap::new();

    fn push_unique(list: &mut Vec<NodeId>, node: NodeId) {
        if !list.contains(&node) {
            list.push(node);
        }
    }

    let covers = rule.covers;
    let is_unit = rule.is_unit;
    let mut note = |start: NodeId,
                    reached: &mut Vec<NodeId>,
                    relisting: &mut HashSet<NodeId>,
                    pending: &mut VecDeque<NodeId>,
                    sites: &mut HashSet<NodeId>| {
        for site in tree.edited_since(start, since) {
            if !sites.insert(site) {
                continue;
            }
            let unit = climb(tree, site, &move |tree, holder, part| covers(tree, holder, part), &mut covering);
            push_unique(reached, unit);
            if is_unit(tree, site) {
                push_unique(reached, site);
                if relisting.insert(site) {
                    pending.push_back(site);
                }
            }
            let holder = climb(tree, site, &move |tree, holder, _| is_unit(tree, holder), &mut above);
            if relisting.insert(holder) {
                pending.push_back(holder);
            }
        }
    };

    note(units.root, &mut reached, &mut relisting, &mut pending, &mut sites);
    let mut new: Vec<NodeId> = Vec::new();
    let mut made: HashSet<NodeId> = HashSet::new();
    let mut relisted: Vec<(NodeId, Vec<NodeId>)> = Vec::new();
    let mut cut: Vec<(NodeId, NodeId)> = Vec::new();
    while let Some(unit) = pending.pop_front() {
        if !units.known.contains(&unit) || made.contains(&unit) {
            continue;
        }
        let before = units.nested.get(&unit).cloned().unwrap_or_default();
        match relisted.iter().position(|(u, _)| *u == unit) {
            Some(index) => relisted[index].1 = before.clone(),
            None => relisted.push((unit, before.clone())),
        }
        let mut stack = vec![unit];
        while let Some(lister) = stack.pop() {
            let inner = nested_units(tree, &rule, lister);
            for (position, node) in inner.iter().enumerate() {
                if !units.known.contains(node) {
                    units.known.insert(*node);
                    made.insert(*node);
                    new.push(*node);
                    stack.push(*node);
                } else {
                    if !made.contains(node) && tree.tree_version(*node) > since {
                        note(*node, &mut reached, &mut relisting, &mut pending, &mut sites);
                    }
                    if units.places.get(node).copied().flatten() != tree.parent(*node) {
                        push_unique(&mut reheld, *node);
                    }
                }
                units.holders.insert(*node, lister);
                units.positions.insert(*node, position);
                units.places.insert(*node, tree.parent(*node));
            }
            units.nested.insert(lister, inner);
        }
        let listed: HashSet<NodeId> = units.nested_in(unit).iter().copied().collect();
        cut.extend(before.iter().filter(|node| !listed.contains(node)).map(|node| (*node, unit)));
    }
    let mut dropped: Vec<NodeId> = Vec::new();
    while let Some((unit, holder)) = cut.pop() {
        if units.holders.get(&unit) != Some(&holder) {
            continue;
        }
        dropped.push(unit);
        units.known.remove(&unit);
        units.holders.remove(&unit);
        units.positions.remove(&unit);
        units.places.remove(&unit);
        relisted.retain(|(u, _)| *u != unit);
        if let Some(inner) = units.nested.remove(&unit) {
            cut.extend(inner.into_iter().map(|node| (node, unit)));
        }
    }
    let known = &units.known;
    UnitUpdate {
        reached: reached.iter().copied().filter(|unit| !made.contains(unit) && known.contains(unit)).collect(),
        new: new.into_iter().filter(|unit| known.contains(unit)).collect(),
        dropped: dropped.into_iter().filter(|unit| !made.contains(unit)).collect(),
        relisted,
        reheld: reheld.into_iter().filter(|unit| !reached.contains(unit) && known.contains(unit)).collect(),
    }
}
