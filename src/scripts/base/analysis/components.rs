//! Strongly connected components of a directed graph given as a successor function, and the
//! condensation built on them: a port of `refinery.lib.scripts.analysis.components`.
//!
//! Vertices are any `V: Clone + Hash + Eq`; equality stands for the identity (`id(node)`) the
//! reference compares by, so a vertex type has to compare by identity too (`NodeId`,
//! [`CfgNode`](super::cfg::CfgNode)). Nothing here recurses; every walk keeps an explicit stack, as
//! in the reference.

use std::cell::OnceCell;
use std::collections::HashMap;
use std::hash::Hash;

/// `strongly_connected_components`: the components of the graph `successors` spans from `nodes`,
/// each listed after every component it has an edge into (Tarjan's algorithm, iterative). The
/// walk from each of `nodes` in turn lists everything it reaches before the next one starts.
///
/// `successors` is asked once per vertex, when the walk first enters it; its answer is iterated
/// as the walk goes on, as the reference iterates the iterator it took.
pub fn strongly_connected_components<V, I>(nodes: impl IntoIterator<Item = V>, mut successors: impl FnMut(&V) -> I) -> Vec<Vec<V>>
where
    V: Clone + Hash + Eq,
    I: IntoIterator<Item = V>,
{
    let mut index: HashMap<V, usize> = HashMap::new();
    let mut lowlink: HashMap<V, usize> = HashMap::new();
    let mut stacked: std::collections::HashSet<V> = std::collections::HashSet::new();
    let mut pending: Vec<V> = Vec::new();
    let mut components: Vec<Vec<V>> = Vec::new();

    let mut enter = |node: V,
                     index: &mut HashMap<V, usize>,
                     lowlink: &mut HashMap<V, usize>,
                     stacked: &mut std::collections::HashSet<V>,
                     pending: &mut Vec<V>|
     -> (V, std::vec::IntoIter<V>) {
        let number = index.len();
        index.insert(node.clone(), number);
        lowlink.insert(node.clone(), number);
        pending.push(node.clone());
        stacked.insert(node.clone());
        let next: Vec<V> = successors(&node).into_iter().collect();
        (node, next.into_iter())
    };

    for start in nodes {
        if index.contains_key(&start) {
            continue;
        }
        let mut work = vec![enter(start, &mut index, &mut lowlink, &mut stacked, &mut pending)];
        while let Some(top) = work.len().checked_sub(1) {
            let node = work[top].0.clone();
            let mut descended = false;
            while let Some(successor) = work[top].1.next() {
                if !index.contains_key(&successor) {
                    let entered = enter(successor, &mut index, &mut lowlink, &mut stacked, &mut pending);
                    work.push(entered);
                    descended = true;
                    break;
                }
                if stacked.contains(&successor) {
                    let low = lowlink[&node].min(index[&successor]);
                    lowlink.insert(node.clone(), low);
                }
            }
            if descended {
                continue;
            }
            work.pop();
            if let Some(parent) = work.last() {
                let parent = parent.0.clone();
                let low = lowlink[&parent].min(lowlink[&node]);
                lowlink.insert(parent, low);
            }
            if lowlink[&node] == index[&node] {
                let mut component = Vec::new();
                loop {
                    let member = pending.pop().expect("tarjan stack");
                    stacked.remove(&member);
                    let done = member == node;
                    component.push(member);
                    if done {
                        break;
                    }
                }
                components.push(component);
            }
        }
    }
    components
}

/// `Condensation`: the graph `successors` spans from `nodes`, condensed into its strongly
/// connected components, numbered in the order [`strongly_connected_components`] lists them.
pub struct Condensation<V> {
    pub components: Vec<Vec<V>>,
    index: HashMap<V, usize>,
    downstream: Vec<Vec<usize>>,
    upstream: Vec<Vec<usize>>,
    looped: Vec<bool>,
    sizes: OnceCell<Vec<usize>>,
}

impl<V: Clone + Hash + Eq> Condensation<V> {
    pub fn new<I: IntoIterator<Item = V>>(nodes: impl IntoIterator<Item = V>, mut successors: impl FnMut(&V) -> I) -> Condensation<V> {
        let components = strongly_connected_components(nodes, &mut successors);
        let mut index = HashMap::new();
        for (number, component) in components.iter().enumerate() {
            for member in component {
                index.insert(member.clone(), number);
            }
        }
        let mut downstream: Vec<Vec<usize>> = Vec::with_capacity(components.len());
        let mut upstream: Vec<Vec<usize>> = vec![Vec::new(); components.len()];
        let mut looped = Vec::with_capacity(components.len());
        for (number, component) in components.iter().enumerate() {
            let mut reached: indexmap::IndexSet<usize> = indexmap::IndexSet::new();
            let mut cycle = component.len() > 1;
            for member in component {
                for target in successors(member) {
                    // The reference raises `KeyError` for a target outside the walk, which a
                    // successor function that answers alike twice never names.
                    let other = index[&target];
                    if other == number {
                        cycle = true;
                    } else {
                        reached.insert(other);
                    }
                }
            }
            for &other in &reached {
                upstream[other].push(number);
            }
            downstream.push(reached.into_iter().collect());
            looped.push(cycle);
        }
        Condensation { components, index, downstream, upstream, looped, sizes: OnceCell::new() }
    }

    /// `number_of`: the number of the component of `node`, `None` for a node outside the walk.
    pub fn number_of(&self, node: &V) -> Option<usize> {
        self.index.get(node).copied()
    }

    /// `size_up_to`: how many nodes the components numbered up to `number` hold together.
    pub fn size_up_to(&self, number: usize) -> usize {
        self.sizes.get_or_init(|| {
            let mut total = 0;
            self.components
                .iter()
                .map(|component| {
                    total += component.len();
                    total
                })
                .collect()
        })[number]
    }

    pub fn downstream(&self, number: usize) -> &[usize] {
        &self.downstream[number]
    }

    pub fn upstream(&self, number: usize) -> &[usize] {
        &self.upstream[number]
    }

    pub fn looped(&self, number: usize) -> bool {
        self.looped[number]
    }

    pub fn len(&self) -> usize {
        self.components.len()
    }

    pub fn is_empty(&self) -> bool {
        self.components.is_empty()
    }

    /// `accumulate`: for every component, `own` of it joined with the accumulation of every
    /// component downstream (or upstream) of it.
    pub fn accumulate<T: Clone>(&self, mut own: impl FnMut(usize) -> T, mut join: impl FnMut(T, &T) -> T, downstream: bool) -> Vec<T> {
        let count = self.components.len();
        let mut result: Vec<Option<T>> = vec![None; count];
        let order: Box<dyn Iterator<Item = usize>> = if downstream { Box::new(0..count) } else { Box::new((0..count).rev()) };
        for number in order {
            let mut value = own(number);
            let edges = if downstream { &self.downstream[number] } else { &self.upstream[number] };
            for &other in edges {
                value = join(value, result[other].as_ref().expect("numbers fall along every edge"));
            }
            result[number] = Some(value);
        }
        result.into_iter().map(|value| value.expect("every component")).collect()
    }

    /// `holds`: whether `test` holds of component `number` or of one on one side of it,
    /// transitively, decided on demand and kept in `memo`.
    pub fn holds(&self, number: usize, mut test: impl FnMut(usize) -> bool, memo: &mut HashMap<usize, bool>, downstream: bool) -> bool {
        let mut tested: HashMap<usize, bool> = HashMap::new();
        let mut stack = vec![number];
        while let Some(&current) = stack.last() {
            if memo.contains_key(&current) {
                stack.pop();
                continue;
            }
            if let std::collections::hash_map::Entry::Vacant(slot) = tested.entry(current) {
                let passed = test(current);
                slot.insert(passed);
                if passed {
                    memo.insert(current, true);
                    stack.pop();
                    continue;
                }
            }
            let neighbours = if downstream { &self.downstream[current] } else { &self.upstream[current] };
            if neighbours.iter().any(|other| memo.get(other) == Some(&true)) {
                memo.insert(current, true);
                stack.pop();
                continue;
            }
            let pending: Vec<usize> = neighbours.iter().copied().filter(|other| !memo.contains_key(other)).collect();
            if !pending.is_empty() {
                stack.extend(pending);
                continue;
            }
            memo.insert(current, false);
            stack.pop();
        }
        memo[&number]
    }

    /// `found_within`: `holds`, leaving out every component numbered below `limit` downstream
    /// and above it upstream, walked breadth-first and ended at the nearest component that passes.
    pub fn found_within(
        &self,
        number: usize,
        mut test: impl FnMut(usize) -> bool,
        memo: &mut HashMap<usize, bool>,
        downstream: bool,
        limit: usize,
    ) -> bool {
        if let Some(&known) = memo.get(&number) {
            return known;
        }
        let edges = if downstream { &self.downstream } else { &self.upstream };
        let mut parent: HashMap<usize, usize> = HashMap::new();
        parent.insert(number, number);
        let mut queue = vec![number];
        let mut at = 0;
        while at < queue.len() {
            let mut current = queue[at];
            at += 1;
            if memo.get(&current) == Some(&true) || test(current) {
                while current != number {
                    memo.insert(current, true);
                    current = parent[&current];
                }
                memo.insert(number, true);
                return true;
            }
            for &other in &edges[current] {
                if parent.contains_key(&other) || (if downstream { other < limit } else { other > limit }) || memo.get(&other) == Some(&false) {
                    continue;
                }
                parent.insert(other, current);
                queue.push(other);
            }
        }
        for current in queue {
            memo.insert(current, false);
        }
        false
    }
}
