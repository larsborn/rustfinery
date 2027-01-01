//! The deobfuscation scheduler: a port of `refinery.lib.scripts.pipeline`.
//!
//! Transformers are organized into groups of co-dependent transforms that iterate until stable.
//! Groups form a DAG: a group runs once all of its dependencies are stable, and when a group
//! makes changes, all other groups are marked unstable (or the ones its invalidation set
//! names). The order in which transformers run decides the text a deobfuscator prints, so the
//! loops here follow the reference statement by statement.

use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::tree::{Failure, Kind, NodeId, Tree};
use super::visit::{SharedCache, Transformer};
use crate::error::Error;

/// Why a run of the pipeline ended before it was done.
#[derive(Clone, Debug)]
pub enum Stop {
    /// `DeobfuscationLimit`: a pass reached a bound on its work. The tree is a partial result.
    Limit(String),
    /// `DeobfuscationTimeout`: the step budget is used up. Names the group and the transformer
    /// whose change exhausted it.
    Timeout { group: String, transformer: String },
    /// The reference raises something else; the tree is of no use.
    Failure(Failure),
}

impl Stop {
    /// The message of the exception in the reference.
    pub fn message(&self) -> String {
        match self {
            Stop::Limit(message) => message.clone(),
            Stop::Timeout { group, transformer } => {
                format!("transformer {} in group {} exceeded the step budget", transformer, group)
            }
            Stop::Failure(Failure::Recursion) => "maximum recursion depth exceeded".into(),
            Stop::Failure(Failure::Error(error)) => error.to_string(),
        }
    }
}

/// A transformer class: its name, whether it promises to need no second run after its own
/// change (`Transformer.self_converging`), and how to make an object of it.
pub struct TransformerSpec<K: Kind> {
    pub name: &'static str,
    pub self_converging: bool,
    pub make: fn() -> Box<dyn Transformer<K>>,
}

impl<K: Kind> TransformerSpec<K> {
    pub fn new(name: &'static str, make: fn() -> Box<dyn Transformer<K>>) -> TransformerSpec<K> {
        TransformerSpec { name, self_converging: false, make }
    }
}

/// `PipelineObserver`: a hook the scheduler calls around every transformer invocation.
pub trait PipelineObserver<K: Kind> {
    fn before(&mut self, _group: &str, _transformer: &TransformerSpec<K>, _tree: &mut Tree<K>, _ast: NodeId) {}

    fn after(&mut self, _group: &str, _transformer: &TransformerSpec<K>, _tree: &mut Tree<K>, _ast: NodeId, _changed: bool) {}

    fn failed(&mut self, _group: &str, _transformer: &TransformerSpec<K>) {}

    /// `PipelineObserver.fork`: an observer for a run whose result the caller may discard, called
    /// around its transformers in place of this one; [`merge`](Self::merge) adopts what it saw
    /// where the caller keeps the result. The default forks to an observer that records nothing
    /// ([`NullObserver`]), so an observer that does not override both sees nothing of such a run.
    fn fork(&mut self) -> Box<dyn PipelineObserver<K>> {
        Box::new(NullObserver)
    }

    /// `PipelineObserver.merge`: adopts what `fork`, an observer [`fork`](Self::fork) returned,
    /// saw of a run whose result the caller kept. The default does nothing. An observer that
    /// overrides both reads its own type back out of `fork` through
    /// [`as_any_mut`](Self::as_any_mut).
    fn merge(&mut self, _fork: Box<dyn PipelineObserver<K>>) {}

    /// The observer as `Any`, for a [`merge`](Self::merge) that needs the concrete type of the
    /// fork it is handed back (Python reads its attributes directly). `None` by default; an
    /// observer that forks to its own type returns `Some(self)`. Not in the reference.
    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        None
    }
}

/// The observer the default [`PipelineObserver::fork`] returns: the base class
/// `PipelineObserver()` itself, which records nothing.
pub struct NullObserver;

impl<K: Kind> PipelineObserver<K> for NullObserver {}

/// `PassRecords`: what the scheduler knows of the runs of the transformers it schedules.
pub trait PassRecords<K: Kind> {
    /// Whether the transformer has nothing to do on the tree as it stands.
    fn idle(&self, transformer: &TransformerSpec<K>) -> bool;

    /// Runs the transformer once and returns whether the run changed the tree. Each call of
    /// `make` gives a new object of the transformer; `visit` runs such an object over the
    /// tree, with the observer called around it.
    fn run(
        &mut self,
        tree: &mut Tree<K>,
        transformer: &TransformerSpec<K>,
        make: &mut dyn FnMut() -> Box<dyn Transformer<K>>,
        visit: &mut dyn FnMut(&mut Tree<K>, Box<dyn Transformer<K>>) -> Result<bool, Stop>,
    ) -> Result<bool, Stop>;

    /// Called around every call of the observer, which is no part of the run.
    fn observing(&mut self, entering: bool) {
        let _ = entering;
    }
}

/// `GroupRunRecords`: the records one group run keeps where the scheduler is given none.
#[derive(Default)]
pub struct GroupRunRecords {
    idle: HashSet<&'static str>,
}

impl<K: Kind> PassRecords<K> for GroupRunRecords {
    fn idle(&self, transformer: &TransformerSpec<K>) -> bool {
        self.idle.contains(transformer.name)
    }

    fn run(
        &mut self,
        tree: &mut Tree<K>,
        transformer: &TransformerSpec<K>,
        make: &mut dyn FnMut() -> Box<dyn Transformer<K>>,
        visit: &mut dyn FnMut(&mut Tree<K>, Box<dyn Transformer<K>>) -> Result<bool, Stop>,
    ) -> Result<bool, Stop> {
        let changed = visit(tree, make())?;
        if !changed {
            self.idle.insert(transformer.name);
        } else if transformer.self_converging {
            self.idle.clear();
            self.idle.insert(transformer.name);
        } else {
            self.idle.clear();
        }
        Ok(changed)
    }
}

/// What a run of the pipeline shares with every transformer.
#[derive(Default)]
pub struct Run<'a, K: Kind> {
    /// The step budget; zero for none.
    pub max_steps: usize,
    pub models: Option<SharedCache>,
    pub options: Option<Rc<dyn Any>>,
    pub observer: Option<&'a mut dyn PipelineObserver<K>>,
    pub records: Option<&'a mut dyn PassRecords<K>>,
    /// Where this answers yes before a transformer would run, the run ends there.
    pub ended: Option<&'a mut dyn FnMut() -> bool>,
}

impl<'a, K: Kind> Run<'a, K> {
    pub fn new(max_steps: usize) -> Run<'a, K> {
        Run { max_steps, models: None, options: None, observer: None, records: None, ended: None }
    }

    fn has_ended(&mut self) -> bool {
        match &mut self.ended {
            Some(ended) => ended(),
            None => false,
        }
    }
}

/// `TransformerGroup`: a named set of co-dependent transformers that iterate until stable.
pub struct TransformerGroup<K: Kind> {
    pub name: &'static str,
    pub transformers: Vec<TransformerSpec<K>>,
}

impl<K: Kind> TransformerGroup<K> {
    pub fn new(name: &'static str, transformers: Vec<TransformerSpec<K>>) -> TransformerGroup<K> {
        TransformerGroup { name, transformers }
    }

    /// Runs all transformers in a loop until none report changes. Returns whether any
    /// transformation was applied and the updated step counter.
    pub fn run(&self, tree: &mut Tree<K>, ast: NodeId, steps: usize, run: &mut Run<'_, K>) -> Result<(bool, usize), Stop> {
        if !tree.enter(1) {
            return Err(Stop::Failure(tree.take_failure().unwrap_or(Failure::Recursion)));
        }
        let mut own = GroupRunRecords::default();
        let result = self.run_inner(tree, ast, steps, run, &mut own);
        tree.leave(1);
        result
    }

    fn run_inner(
        &self,
        tree: &mut Tree<K>,
        ast: NodeId,
        mut steps: usize,
        run: &mut Run<'_, K>,
        own: &mut GroupRunRecords,
    ) -> Result<(bool, usize), Stop> {
        let mut changed = false;
        loop {
            let mut round_changed = false;
            for spec in &self.transformers {
                if run.has_ended() {
                    return Ok((changed || round_changed, steps));
                }
                let idle = match &run.records {
                    Some(records) => records.idle(spec),
                    None => PassRecords::<K>::idle(own, spec),
                };
                if idle {
                    continue;
                }
                let models = run.models.clone();
                let options = run.options.clone();
                let mut make = || {
                    let mut transformer = (spec.make)();
                    transformer.state_mut().models = models.clone();
                    transformer.state_mut().options = options.clone();
                    transformer
                };
                let group = self.name;
                // The observer and the records are two borrows of the run; the records come
                // out of it for the call.
                let mut records = run.records.take();
                let outcome = {
                    let observer = &mut run.observer;
                    let mut visit = |tree: &mut Tree<K>, mut transformer: Box<dyn Transformer<K>>| -> Result<bool, Stop> {
                        // `TransformerGroup._visit`.
                        if !tree.enter(1) {
                            return Err(Stop::Failure(tree.take_failure().unwrap_or(Failure::Recursion)));
                        }
                        if let Some(observer) = observer.as_mut() {
                            observer.before(group, spec, tree, ast);
                        }
                        transformer.visit(tree, ast);
                        tree.leave(1);
                        let failure = tree.take_failure().map(Stop::Failure);
                        let limit = transformer.state_mut().limit.take().map(Stop::Limit);
                        if let Some(stop) = failure.or(limit) {
                            if let Some(observer) = observer.as_mut() {
                                observer.failed(group, spec);
                            }
                            return Err(stop);
                        }
                        let changed = transformer.changed();
                        if let Some(observer) = observer.as_mut() {
                            observer.after(group, spec, tree, ast, changed);
                        }
                        Ok(changed)
                    };
                    match records.as_mut() {
                        Some(records) => records.run(tree, spec, &mut make, &mut visit),
                        None => {
                            if !tree.enter(1) {
                                Err(Stop::Failure(tree.take_failure().unwrap_or(Failure::Recursion)))
                            } else {
                                let outcome = PassRecords::<K>::run(own, tree, spec, &mut make, &mut visit);
                                tree.leave(1);
                                outcome
                            }
                        }
                    }
                };
                run.records = records;
                if !outcome? {
                    continue;
                }
                steps += 1;
                round_changed = true;
                if run.max_steps > 0 && steps > run.max_steps {
                    return Err(Stop::Timeout { group: self.name.to_string(), transformer: spec.name.to_string() });
                }
            }
            if !round_changed {
                break;
            }
            changed = true;
        }
        Ok((changed, steps))
    }
}

/// `DeobfuscationPipeline`: runs transformer groups respecting a dependency DAG.
pub struct DeobfuscationPipeline<K: Kind> {
    groups: Vec<TransformerGroup<K>>,
    dependencies: HashMap<&'static str, HashSet<&'static str>>,
    invalidators: HashMap<&'static str, HashSet<&'static str>>,
}

impl<K: Kind> DeobfuscationPipeline<K> {
    /// `dependencies` names, for a group, the groups that have to be stable before it runs;
    /// `invalidators` names, for a group, the groups its change makes unstable (all others
    /// when the group is not listed).
    pub fn new(
        groups: Vec<TransformerGroup<K>>,
        dependencies: &[(&'static str, &[&'static str])],
        invalidators: &[(&'static str, &[&'static str])],
    ) -> Result<DeobfuscationPipeline<K>, Error> {
        let names: HashSet<&'static str> = groups.iter().map(|g| g.name).collect();
        let collect = |pairs: &[(&'static str, &[&'static str])]| -> HashMap<&'static str, HashSet<&'static str>> {
            pairs.iter().map(|(name, others)| (*name, others.iter().copied().collect())).collect()
        };
        let dependencies = collect(dependencies);
        let invalidators = collect(invalidators);
        for (name, deps) in &dependencies {
            if !names.contains(name) {
                return Err(Error::Value(format!("unknown group in dependencies: '{}'", name)));
            }
            if deps.iter().any(|d| !names.contains(d)) {
                return Err(Error::Value(format!("group '{}' depends on unknown groups", name)));
            }
        }
        let pipeline = DeobfuscationPipeline { groups, dependencies, invalidators };
        let dependents = pipeline.transitive_dependents();
        for (name, targets) in &pipeline.invalidators {
            if !names.contains(name) {
                return Err(Error::Value(format!("unknown group in invalidators: '{}'", name)));
            }
            if targets.iter().any(|t| !names.contains(t)) {
                return Err(Error::Value(format!("group '{}' invalidates unknown groups", name)));
            }
            let mut missing: Vec<&str> = dependents[name].iter().filter(|d| !targets.contains(*d)).copied().collect();
            if !missing.is_empty() {
                missing.sort();
                return Err(Error::Value(format!("group '{}' does not invalidate {:?}, which depend on it", name, missing)));
            }
        }
        Ok(pipeline)
    }

    fn transitive_dependents(&self) -> HashMap<&'static str, HashSet<&'static str>> {
        let mut direct: HashMap<&'static str, HashSet<&'static str>> = self.groups.iter().map(|g| (g.name, HashSet::new())).collect();
        for (name, deps) in &self.dependencies {
            for dep in deps {
                direct.get_mut(dep).unwrap().insert(name);
            }
        }
        let mut dependents = HashMap::new();
        for group in &self.groups {
            let mut reached: HashSet<&'static str> = HashSet::new();
            let mut pending = vec![group.name];
            while let Some(current) = pending.pop() {
                for dependent in &direct[current] {
                    if reached.insert(dependent) {
                        pending.push(dependent);
                    }
                }
            }
            dependents.insert(group.name, reached);
        }
        dependents
    }

    /// Executes the pipeline. Returns the total number of transformer invocations that resulted
    /// in a change, including `initial_steps` carried over from an earlier phase.
    pub fn run(&self, tree: &mut Tree<K>, ast: NodeId, initial_steps: usize, run: &mut Run<'_, K>) -> Result<usize, Stop> {
        if !tree.enter(1) {
            return Err(Stop::Failure(tree.take_failure().unwrap_or(Failure::Recursion)));
        }
        let result = self.run_inner(tree, ast, initial_steps, run);
        tree.leave(1);
        result
    }

    fn run_inner(&self, tree: &mut Tree<K>, ast: NodeId, initial_steps: usize, run: &mut Run<'_, K>) -> Result<usize, Stop> {
        let mut stable: HashSet<&'static str> = HashSet::new();
        let mut steps = initial_steps;
        loop {
            let mut progress = false;
            for group in &self.groups {
                let name = group.name;
                if stable.contains(name) {
                    continue;
                }
                if let Some(deps) = self.dependencies.get(name) {
                    if !deps.is_empty() && !deps.is_subset(&stable) {
                        continue;
                    }
                }
                let (changed, updated) = group.run(tree, ast, steps, run)?;
                steps = updated;
                if run.has_ended() {
                    return Ok(steps);
                }
                stable.insert(name);
                progress = true;
                if changed {
                    match self.invalidators.get(name) {
                        None => {
                            stable.clear();
                            stable.insert(name);
                        }
                        Some(targets) => stable.retain(|s| !targets.contains(s)),
                    }
                    break;
                }
            }
            if !progress {
                break;
            }
        }
        Ok(steps)
    }
}
