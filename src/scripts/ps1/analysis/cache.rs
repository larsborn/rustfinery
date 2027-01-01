//! The per-run cache of the PowerShell analysis models: a port of
//! `refinery.lib.scripts.ps1.analysis.cache`, built on
//! [`ModelCache`](crate::scripts::base::modelcache::ModelCache) of the base.
//!
//! # Using the cache from a pass
//!
//! The pipeline builds one [`Ps1ModelCache`] over the script and shares it across every
//! transform of a run; a transform gets it back with [`model_cache`] (`model_cache(transformer,
//! root)` of the reference) and reads models inside [`Shared::with`]:
//!
//! ```ignore
//! let models = model_cache(self.state_mut(), tree, node);
//! let flow = models.with(|cache| cache.variable_flow(tree));
//! let world = models.with(|cache| cache.world_reach(tree));
//! if effects::is_side_effect_free(tree, expr, &world) { ... }
//! ```
//!
//! Never call `mark_changed` inside `with` (it borrows the cache to invalidate it). Every model is
//! an `Rc`, so a pass takes what it needs out of `with` and keeps reading it after. A model is
//! built on its first read and dropped together with all others when the version of the root
//! moves (an edit) or a transformer announces a change; [`Shared::pinned`] holds them across a
//! block of edits as in the reference. The options of the run (`Ps1DeobfuscationOptions`) are
//! the cache's `base().options`; [`new_cache`] takes them.
//!
//! # The slots
//!
//! One accessor per `_lazy` slot of the reference, each `fn slot(&mut self, tree: &mut Ps1Tree)`:
//!
//! | accessor | model |
//! |---|---|
//! | [`model`](Ps1ModelCache::model) | `Rc<`[`SemanticModel`]`>` |
//! | [`world_measurement`](Ps1ModelCache::world_measurement) | `Rc<`[`WorldMeasurement`]`>` |
//! | [`closed_world`](Ps1ModelCache::closed_world) (no slot) | [`TypeWorld`] |
//! | [`world_reach`](Ps1ModelCache::world_reach) | `Rc<`[`WorldReach`]`>`, the world every purity verdict of `effects` takes |
//! | [`call_graph`](Ps1ModelCache::call_graph) | `Rc<`[`CallGraph`]`>` |
//! | [`output_flow`](Ps1ModelCache::output_flow) | `Rc<`[`OutputFlow`]`>` |
//! | [`dispatch`](Ps1ModelCache::dispatch) | `Rc<`[`Dispatch`]`>` |
//! | [`control_flow`](Ps1ModelCache::control_flow) | `Rc<`[`ControlFlowModel`]`>` ([`Ps1Flow`]) |
//! | [`faults`](Ps1ModelCache::faults) | `Rc<`[`FaultReach`]`>` |
//! | [`dominance`](Ps1ModelCache::dominance) | `Rc<`[`Dominance`]`>` |
//! | [`blocks`](Ps1ModelCache::blocks) | `Rc<`[`BlockModel`]`>` |
//! | [`cycles`](Ps1ModelCache::cycles) | `Rc<`[`Cycles`]`>` |
//! | [`commands`](Ps1ModelCache::commands) | `Rc<`[`Commands`]`>` |
//! | [`handlers`](Ps1ModelCache::handlers) | `Rc<`[`HandlerVerdicts`]`>` |
//! | [`raises`](Ps1ModelCache::raises) (no slot), [`raises_alone`](Ps1ModelCache::raises_alone), [`raises_under_the_world`](Ps1ModelCache::raises_under_the_world) | `Rc<`[`RaiseModel`]`>` |
//! | [`error_state`](Ps1ModelCache::error_state) | `Rc<`[`ErrorState`]`>` |
//! | [`variable_flow`](Ps1ModelCache::variable_flow) | `Rc<`[`Variables`]`>` |
//! | [`variable_table_writes`](Ps1ModelCache::variable_table_writes) | `Rc<`[`VariableTableWrites`]`>` |
//! | [`object_flow`](Ps1ModelCache::object_flow) | `Rc<`[`Objects`]`>` |
//! | [`used_before_defined`](Ps1ModelCache::used_before_defined) | `Rc<HashSet<String>>` (command keys) |
//! | [`calls_after_a_definition`](Ps1ModelCache::calls_after_a_definition) | `Rc<HashSet<NodeId>>` (invocations) |
//! | [`names_may_be_read_unseen`](Ps1ModelCache::names_may_be_read_unseen) | `Rc<`[`NameSet`]`>` |
//! | [`caller_reads_the_script_scope`](Ps1ModelCache::caller_reads_the_script_scope) | `bool` |
//! | [`names_may_be_removed`](Ps1ModelCache::names_may_be_removed) | `Rc<`[`NameSet`]`>` |
//! | [`names_may_be_constrained`](Ps1ModelCache::names_may_be_constrained) | `Rc<`[`NameSet`]`>` |
//!
//! # Deviations from the reference
//!
//! The reference hands several models callables that read another slot on first need
//! (`lambda: self.call_graph`). The Rust models are `'static` and read the tree only when asked,
//! so they cannot call back into the cache; where the callee takes such a callable
//! (`BodyCallers`, `build_fault_reach`, `Ps1RaiseModel`, `Ps1HandlerVerdicts`), the cache reads
//! the slot at build time and hands over a callable that returns it. Every slot is a pure function
//! of the tree it is built for, so the answers are the same; only when a model is built differs.
//! `build_world_reach`, whose callable is read during the build, gets the control-flow model only
//! where it asks for it, exactly as in the reference.
//!
//! The `read_version` the reference hands `build_world_reach` is a view the cache keeps up to date
//! on every read of a slot and every drop of the slots: the version a pin holds, or the version
//! the tree stands at.

use std::any::Any;
use std::cell::Cell;
use std::collections::HashSet;
use std::rc::Rc;

use crate::error::Result;

use crate::scripts::base::analysis::cycles::{BodySite, CycleModel};
use crate::scripts::base::analysis::dominance::DominatorModel;
use crate::scripts::base::modelcache::{ModelCache, ModelCacheBase, Shared};
use crate::scripts::base::{AnalysisCache, NodeId, Tree, TransformerState};
use crate::scripts::ps1::model::{Ps1, Ps1Tree};

use super::blocks::{build_block_model, BlockModel};
use super::callgraph::{build_call_graph, calls_after_a_definition, names_used_before_defined, BodyCallers, CallGraph};
use super::cfg::{build_control_flow_model_with, dispatch_for, ControlFlowModel};
use super::commands::{build_command_model, CommandModel};
use super::dataflow::{build_variable_flow, CanFail, VariableFlow};
use super::dispatch::Dispatch;
use super::dominance::build_dominance;
use super::effects::{build_output_flow, is_a_library, HandlerVerdicts, OutputFlow, RaisesFn};
use super::errorstate::{build_error_state_reach, ErrorStateReach};
use super::faults::{build_fault_reach, CallsFn, FaultReach};
use super::handoff::CallTrust;
use super::listing::{variable_table_writes, VariableTableWrites};
use super::model::{build_semantic_model, NameSet, SemanticModel};
use super::objects::{build_object_flow, ObjectFlow};
use super::raising::RaiseModel;
use super::session::session_of_mut;
use super::world::{measure_world, runs_code_supplied_as_data, TypeWorld, WorldMeasurement};
use super::worldflow::{build_world_reach, ReadVersion, WorldReach};

/// The control-flow model every flow-generic model of the cache is built over.
pub type Ps1Flow = ControlFlowModel;
/// `DominatorModel` over [`Ps1Flow`].
pub type Dominance = DominatorModel<Ps1, Ps1Flow>;
/// `CycleModel` over [`Ps1Flow`].
pub type Cycles = CycleModel<Ps1, Ps1Flow>;
/// `Ps1CommandModel` over [`Ps1Flow`].
pub type Commands = CommandModel<Ps1Flow>;
/// `Ps1VariableFlow` over [`Ps1Flow`].
pub type Variables = VariableFlow<Ps1Flow>;
/// `Ps1ErrorStateReach` over [`Ps1Flow`].
pub type ErrorState = ErrorStateReach<Ps1Flow>;
/// `Ps1ObjectFlow` over [`Ps1Flow`].
pub type Objects = ObjectFlow<Ps1Flow>;

/// `Ps1ModelCache`: lazily builds and memoizes the analysis models for one root script.
pub struct Ps1ModelCache {
    base: ModelCacheBase,
    model: Option<Rc<SemanticModel>>,
    world_measurement: Option<Rc<WorldMeasurement>>,
    world_reach: Option<Rc<WorldReach>>,
    call_graph: Option<Rc<CallGraph>>,
    output_flow: Option<Rc<OutputFlow>>,
    dispatch: Option<Rc<Dispatch>>,
    control_flow: Option<Rc<Ps1Flow>>,
    faults: Option<Rc<FaultReach>>,
    dominance: Option<Rc<Dominance>>,
    blocks: Option<Rc<BlockModel>>,
    cycles: Option<Rc<Cycles>>,
    variable_flow: Option<Rc<Variables>>,
    variable_table_writes: Option<Rc<VariableTableWrites>>,
    object_flow: Option<Rc<Objects>>,
    commands: Option<Rc<Commands>>,
    error_state: Option<Rc<ErrorState>>,
    handlers: Option<Rc<HandlerVerdicts>>,
    used_before_defined: Option<Rc<HashSet<String>>>,
    calls_after_a_definition: Option<Rc<HashSet<NodeId>>>,
    names_may_be_read_unseen: Option<Rc<NameSet>>,
    caller_reads_the_script_scope: Option<bool>,
    names_may_be_removed: Option<Rc<NameSet>>,
    names_may_be_constrained: Option<Rc<NameSet>>,
    raises_alone: Option<Rc<RaiseModel>>,
    raises_under_the_world: Option<Rc<RaiseModel>>,
    /// The version a pin holds the models of, `None` where nothing is held: what `read_version`
    /// reads for the world reach.
    view: Rc<Cell<Option<u64>>>,
}

/// `_SLOTS`, without the leading underscore.
const SLOTS: &[&str] = &[
    "model",
    "world_measurement",
    "world_reach",
    "call_graph",
    "output_flow",
    "dispatch",
    "control_flow",
    "faults",
    "dominance",
    "blocks",
    "cycles",
    "variable_flow",
    "variable_table_writes",
    "object_flow",
    "commands",
    "error_state",
    "handlers",
    "used_before_defined",
    "calls_after_a_definition",
    "names_may_be_read_unseen",
    "caller_reads_the_script_scope",
    "names_may_be_removed",
    "names_may_be_constrained",
    "raises_alone",
    "raises_under_the_world",
];

/// A build under the frames of the reference: the property, `_lazy`, `_fill` and the lambda.
/// Where the budget is spent the tree holds the failure and the model is built anyway; nothing
/// built after a failure is read.
fn framed<T>(tree: &mut Ps1Tree, build: impl FnOnce(&mut Ps1Tree) -> T) -> T {
    let entered = tree.enter(4);
    let model = build(tree);
    if entered {
        tree.leave(4);
    }
    model
}

impl Ps1ModelCache {
    /// `Ps1ModelCache(root, options)`.
    pub fn new(tree: &Ps1Tree, root: NodeId, options: Option<Rc<dyn Any>>) -> Ps1ModelCache {
        let base = ModelCacheBase::new(tree, root, options);
        Ps1ModelCache {
            base,
            model: None,
            world_measurement: None,
            world_reach: None,
            call_graph: None,
            output_flow: None,
            dispatch: None,
            control_flow: None,
            faults: None,
            dominance: None,
            blocks: None,
            cycles: None,
            variable_flow: None,
            variable_table_writes: None,
            object_flow: None,
            commands: None,
            error_state: None,
            handlers: None,
            used_before_defined: None,
            calls_after_a_definition: None,
            names_may_be_read_unseen: None,
            caller_reads_the_script_scope: None,
            names_may_be_removed: None,
            names_may_be_constrained: None,
            raises_alone: None,
            raises_under_the_world: None,
            view: Rc::new(Cell::new(None)),
        }
    }

    /// The options of the run, as the builds read them.
    fn options(&self) -> Option<Rc<dyn Any>> {
        self.base.options.clone()
    }

    /// Brings the view `read_version` reads up to date.
    fn sync(&self) {
        let held = if self.pinning() && self.base.holding { Some(self.described()) } else { None };
        self.view.set(held);
    }

    /// `model`: the semantic model of scopes and bindings.
    pub fn model(&mut self, tree: &mut Ps1Tree) -> Rc<SemanticModel> {
        self.sync();
        self.lazy(tree, "model", |c| &mut c.model, |cache, tree| {
            let root = cache.root();
            framed(tree, |tree| Rc::new(build_semantic_model(tree, root)))
        })
    }

    /// `world_measurement`: the one walk that reads whether this script leaves the .NET type
    /// system and the command table intact.
    pub fn world_measurement(&mut self, tree: &mut Ps1Tree) -> Rc<WorldMeasurement> {
        self.sync();
        self.lazy(tree, "world_measurement", |c| &mut c.world_measurement, |cache, tree| {
            let root = cache.root();
            let options = cache.options();
            framed(tree, |tree| Rc::new(measure_world(tree, root, options.as_deref())))
        })
    }

    /// `closed_world`: whether this script leaves the .NET type system and the command table
    /// intact, and which command names it takes over.
    pub fn closed_world(&mut self, tree: &mut Ps1Tree) -> TypeWorld {
        self.world_measurement(tree).world.clone()
    }

    /// `world_reach`: the flow-sensitive reading of [`closed_world`](Self::closed_world), the
    /// world every purity verdict of `effects` is asked under.
    pub fn world_reach(&mut self, tree: &mut Ps1Tree) -> Rc<WorldReach> {
        self.sync();
        self.lazy(tree, "world_reach", |c| &mut c.world_reach, |cache, tree| {
            framed(tree, |tree| {
                let measurement = cache.world_measurement(tree);
                let root = cache.root();
                let view = cache.view.clone();
                let read_version: ReadVersion = Rc::new(move |tree: &Ps1Tree| match view.get() {
                    Some(held) => held,
                    None => tree.tree_version(root),
                });
                Rc::new(build_world_reach(tree, &measurement, &mut |tree: &mut Ps1Tree| cache.control_flow(tree), Some(read_version)))
            })
        })
    }

    /// `call_graph`: which definitions a command name reaches and which invocations reach it.
    pub fn call_graph(&mut self, tree: &mut Ps1Tree) -> Rc<CallGraph> {
        self.sync();
        self.lazy(tree, "call_graph", |c| &mut c.call_graph, |cache, tree| {
            framed(tree, |tree| {
                let world = cache.closed_world(tree);
                let root = cache.root();
                let options = cache.options();
                Rc::new(build_call_graph(tree, root, &world, options.as_deref()))
            })
        })
    }

    /// `output_flow`: where each function body's output ends up, joined over the call sites.
    pub fn output_flow(&mut self, tree: &mut Ps1Tree) -> Rc<OutputFlow> {
        self.sync();
        self.lazy(tree, "output_flow", |c| &mut c.output_flow, |cache, tree| {
            framed(tree, |tree| {
                let graph = cache.call_graph(tree);
                Rc::new(build_output_flow(tree, &graph))
            })
        })
    }

    /// The call graph as a callable that hands it over (`lambda: self.call_graph`).
    fn calls(&mut self, tree: &mut Ps1Tree) -> CallsFn {
        let graph = self.call_graph(tree);
        Rc::new(move || graph.clone())
    }

    /// `control_flow`: one control-flow graph per script block and one for the script.
    pub fn control_flow(&mut self, tree: &mut Ps1Tree) -> Rc<Ps1Flow> {
        self.sync();
        self.lazy(tree, "control_flow", |c| &mut c.control_flow, |cache, tree| {
            framed(tree, |tree| {
                let dispatch = cache.dispatch(tree);
                let root = cache.root();
                Rc::new(build_control_flow_model_with(tree, root, false, Some(dispatch)))
            })
        })
    }

    /// `dispatch`: where 5.1 sends an error raised at a point of this root.
    pub fn dispatch(&mut self, tree: &mut Ps1Tree) -> Rc<Dispatch> {
        self.sync();
        self.lazy(tree, "dispatch", |c| &mut c.dispatch, |cache, tree| {
            framed(tree, |tree| {
                let root = cache.root();
                let calls = cache.calls(tree);
                Rc::new(dispatch_for(tree, root, Some(Rc::new(BodyCallers::new(root, calls)))))
            })
        })
    }

    /// `faults`: where a terminating error raised at a point in this root goes.
    pub fn faults(&mut self, tree: &mut Ps1Tree) -> Rc<FaultReach> {
        self.sync();
        self.lazy(tree, "faults", |c| &mut c.faults, |cache, tree| {
            framed(tree, |tree| {
                let control_flow = cache.control_flow(tree);
                let calls = cache.calls(tree);
                let dispatch = cache.dispatch(tree);
                Rc::new(build_fault_reach(tree, control_flow, calls, Some(dispatch)))
            })
        })
    }

    /// `dominance`: whether one statement of this root is guaranteed to have executed by the time
    /// another runs.
    pub fn dominance(&mut self, tree: &mut Ps1Tree) -> Rc<Dominance> {
        self.sync();
        self.lazy(tree, "dominance", |c| &mut c.dominance, |cache, tree| {
            framed(tree, |tree| Rc::new(build_dominance(cache.control_flow(tree))))
        })
    }

    /// `blocks`: where each script block of this root runs.
    pub fn blocks(&mut self, tree: &mut Ps1Tree) -> Rc<BlockModel> {
        self.sync();
        self.lazy(tree, "blocks", |c| &mut c.blocks, |cache, tree| {
            framed(tree, |tree| {
                let shadowed = cache.closed_world(tree).shadowed_names().clone();
                Rc::new(build_block_model(cache.root(), shadowed))
            })
        })
    }

    /// `cycles`: which points of this script can be reached more than once.
    pub fn cycles(&mut self, tree: &mut Ps1Tree) -> Rc<Cycles> {
        self.sync();
        self.lazy(tree, "cycles", |c| &mut c.cycles, |cache, tree| {
            framed(tree, |tree| {
                let control_flow = cache.control_flow(tree);
                let blocks = cache.blocks(tree);
                let body_site: BodySite<Ps1> = Rc::new(move |tree: &Ps1Tree, owner: NodeId| blocks.body_site(tree, owner));
                Rc::new(CycleModel::new(control_flow, Some(body_site)))
            })
        })
    }

    /// `commands`: what each command invocation of this root denotes.
    pub fn commands(&mut self, tree: &mut Ps1Tree) -> Rc<Commands> {
        self.sync();
        self.lazy(tree, "commands", |c| &mut c.commands, |cache, tree| {
            framed(tree, |tree| {
                let control_flow = cache.control_flow(tree);
                let dominance = cache.dominance(tree);
                let blocks = cache.blocks(tree);
                let functions: HashSet<String> = cache.call_graph(tree).defined_names().into_iter().collect();
                let shadowed = cache.closed_world(tree).shadowed_names().clone();
                let root = cache.root();
                Rc::new(build_command_model(tree, root, control_flow, dominance, blocks, functions, shadowed))
            })
        })
    }

    /// `handlers`: the semantic half of whether deleting a handler changes what runs.
    pub fn handlers(&mut self, tree: &mut Ps1Tree) -> Rc<HandlerVerdicts> {
        self.sync();
        self.lazy(tree, "handlers", |c| &mut c.handlers, |cache, tree| {
            framed(tree, |tree| {
                let faults = cache.faults(tree);
                let under = cache.raises_under_the_world(tree);
                let alone = cache.raises_alone(tree);
                let raises: RaisesFn = Rc::new(move |under_the_world| if under_the_world { under.clone() } else { alone.clone() });
                let bodies = Rc::new(cache.model(tree).read_in_bodies());
                let root = cache.root();
                HandlerVerdicts::new(tree, faults, raises, root, Rc::new(move || bodies.clone()))
            })
        })
    }

    /// `raises`: [`raises_under_the_world`](Self::raises_under_the_world) when
    /// *under_the_world*, and [`raises_alone`](Self::raises_alone) otherwise.
    pub fn raises(&mut self, tree: &mut Ps1Tree, under_the_world: bool) -> Rc<RaiseModel> {
        if under_the_world {
            self.raises_under_the_world(tree)
        } else {
            self.raises_alone(tree)
        }
    }

    /// `raises_under_the_world`: what each point of this root may raise, read under
    /// [`world_reach`](Self::world_reach).
    pub fn raises_under_the_world(&mut self, tree: &mut Ps1Tree) -> Rc<RaiseModel> {
        self.sync();
        self.lazy(tree, "raises_under_the_world", |c| &mut c.raises_under_the_world, |cache, tree| {
            framed(tree, |tree| {
                let world = cache.world_reach(tree);
                cache.raise_model(tree, Some(world))
            })
        })
    }

    /// `raises_alone`: what each point of this root may raise, read without a world.
    pub fn raises_alone(&mut self, tree: &mut Ps1Tree) -> Rc<RaiseModel> {
        self.sync();
        self.lazy(tree, "raises_alone", |c| &mut c.raises_alone, |cache, tree| framed(tree, |tree| cache.raise_model(tree, None)))
    }

    /// `_raise_model`.
    fn raise_model(&mut self, tree: &mut Ps1Tree, world: Option<Rc<WorldReach>>) -> Rc<RaiseModel> {
        let faults = self.faults(tree);
        let calls = self.calls(tree);
        let commands = self.commands(tree);
        let defined = self.calls_after_a_definition(tree);
        let removed = self.names_may_be_removed(tree);
        let constrained = self.names_may_be_constrained(tree);
        let control_flow = self.control_flow(tree);
        let root = self.root();
        RaiseModel::new(
            tree,
            faults,
            world,
            calls,
            Rc::new(move || commands.clone()),
            Rc::new(move || defined.clone()),
            Rc::new(move || removed.clone()),
            Rc::new(move || constrained.clone()),
            control_flow,
            root,
        )
    }

    /// `error_state`: where each read of the persistent error record this root places stands.
    pub fn error_state(&mut self, tree: &mut Ps1Tree) -> Rc<ErrorState> {
        self.sync();
        self.lazy(tree, "error_state", |c| &mut c.error_state, |cache, tree| {
            framed(tree, |tree| {
                let commands = cache.commands(tree);
                let sites = commands.error_state_read_sites(tree);
                let control_flow = cache.control_flow(tree);
                let dominance = cache.dominance(tree);
                Rc::new(build_error_state_reach(tree, &sites, control_flow, dominance))
            })
        })
    }

    /// `variable_flow`: which write each variable read observes.
    pub fn variable_flow(&mut self, tree: &mut Ps1Tree) -> Rc<Variables> {
        self.sync();
        self.lazy(tree, "variable_flow", |c| &mut c.variable_flow, |cache, tree| {
            framed(tree, |tree| {
                let raises = cache.raises(tree, true);
                let model = cache.model(tree);
                let control_flow = cache.control_flow(tree);
                let dominance = cache.dominance(tree);
                let blocks = cache.blocks(tree);
                let cycles = cache.cycles(tree);
                let can_fail: CanFail = Rc::new(move |tree: &Ps1Tree, element: NodeId| raises.kinds(tree, element).any());
                Rc::new(build_variable_flow(model, control_flow, dominance, blocks, cycles, Some(can_fail)))
            })
        })
    }

    /// `variable_table_writes`: the names this root writes into the variable table.
    pub fn variable_table_writes(&mut self, tree: &mut Ps1Tree) -> Rc<VariableTableWrites> {
        self.sync();
        self.lazy(tree, "variable_table_writes", |c| &mut c.variable_table_writes, |cache, tree| {
            framed(tree, |tree| {
                let model = cache.model(tree);
                let sites = model.write_sites();
                Rc::new(variable_table_writes(tree, cache.root(), sites.keys()))
            })
        })
    }

    /// `object_flow`: which object each name holds, who else keeps it, and what may change it.
    pub fn object_flow(&mut self, tree: &mut Ps1Tree) -> Rc<Objects> {
        self.sync();
        self.lazy(tree, "object_flow", |c| &mut c.object_flow, |cache, tree| {
            framed(tree, |tree| {
                let variables = cache.variable_flow(tree);
                let world = cache.closed_world(tree);
                let reach = cache.world_reach(tree);
                let trust = CallTrust {
                    trusts: Rc::new(move |name: &str| world.runs_the_command_it_names(name)),
                    closed_at: Rc::new(move |tree: &Ps1Tree, node: NodeId| reach.closed_at(tree, node)),
                };
                Rc::new(build_object_flow(variables, trust))
            })
        })
    }

    /// `used_before_defined`: the command names some call to which no definition of the name is
    /// guaranteed to have run before.
    pub fn used_before_defined(&mut self, tree: &mut Ps1Tree) -> Rc<HashSet<String>> {
        self.sync();
        self.lazy(tree, "used_before_defined", |c| &mut c.used_before_defined, |cache, tree| {
            framed(tree, |tree| {
                let graph = cache.call_graph(tree);
                let dominance = cache.dominance(tree);
                Rc::new(names_used_before_defined(tree, &graph, &dominance))
            })
        })
    }

    /// `calls_after_a_definition`: the calls a definition of the name they call certainly ran
    /// before.
    pub fn calls_after_a_definition(&mut self, tree: &mut Ps1Tree) -> Rc<HashSet<NodeId>> {
        self.sync();
        self.lazy(tree, "calls_after_a_definition", |c| &mut c.calls_after_a_definition, |cache, tree| {
            framed(tree, |tree| {
                let graph = cache.call_graph(tree);
                let dominance = cache.dominance(tree);
                Rc::new(calls_after_a_definition(tree, &graph, &dominance))
            })
        })
    }

    /// `names_may_be_read_unseen`: the names this script may read where no occurrence of them
    /// stands.
    pub fn names_may_be_read_unseen(&mut self, tree: &mut Ps1Tree) -> Rc<NameSet> {
        self.sync();
        self.lazy(tree, "names_may_be_read_unseen", |c| &mut c.names_may_be_read_unseen, |cache, tree| {
            framed(tree, |tree| {
                let measurement = cache.world_measurement(tree);
                let every_name = runs_code_supplied_as_data(tree, &measurement) || cache.model(tree).reads_unreadable_names();
                let names = cache.model(tree).variables_handed_out().clone();
                Rc::new(NameSet { every_name, names })
            })
        })
    }

    /// `caller_reads_the_script_scope`: whether a caller this tree does not hold reads the
    /// variables of the script's own scope once the script has run (the script is a library).
    pub fn caller_reads_the_script_scope(&mut self, tree: &mut Ps1Tree) -> bool {
        self.sync();
        self.lazy(tree, "caller_reads_the_script_scope", |c| &mut c.caller_reads_the_script_scope, |cache, tree| {
            framed(tree, |tree| {
                let world = cache.world_reach(tree);
                is_a_library(tree, cache.root(), &world)
            })
        })
    }

    /// `names_may_be_removed`: the names a statement of this script may remove.
    pub fn names_may_be_removed(&mut self, tree: &mut Ps1Tree) -> Rc<NameSet> {
        self.sync();
        self.lazy(tree, "names_may_be_removed", |c| &mut c.names_may_be_removed, |cache, tree| {
            framed(tree, |tree| {
                let names = cache.model(tree).variables_removed();
                Rc::new(cache.doubted_where_defaults_bind(tree, names))
            })
        })
    }

    /// `names_may_be_constrained`: the names a statement of this script may constrain.
    pub fn names_may_be_constrained(&mut self, tree: &mut Ps1Tree) -> Rc<NameSet> {
        self.sync();
        self.lazy(tree, "names_may_be_constrained", |c| &mut c.names_may_be_constrained, |cache, tree| {
            framed(tree, |tree| {
                let names = cache.model(tree).variables_constrained();
                Rc::new(cache.doubted_where_defaults_bind(tree, names))
            })
        })
    }

    /// `_doubted_where_defaults_bind`.
    fn doubted_where_defaults_bind(&self, tree: &mut Ps1Tree, names: NameSet) -> NameSet {
        if session_of_mut(tree, self.root()).defaults {
            return NameSet { every_name: true, names: names.names };
        }
        names
    }
}

impl ModelCache<Ps1> for Ps1ModelCache {
    fn base(&self) -> &ModelCacheBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut ModelCacheBase {
        &mut self.base
    }

    fn create(tree: &Tree<Ps1>, root: NodeId, options: Option<Rc<dyn Any>>) -> Ps1ModelCache {
        Ps1ModelCache::new(tree, root, options)
    }

    fn slots(&self) -> &'static [&'static str] {
        SLOTS
    }

    fn clear_slots(&mut self) {
        self.model = None;
        self.world_measurement = None;
        self.world_reach = None;
        self.call_graph = None;
        self.output_flow = None;
        self.dispatch = None;
        self.control_flow = None;
        self.faults = None;
        self.dominance = None;
        self.blocks = None;
        self.cycles = None;
        self.variable_flow = None;
        self.variable_table_writes = None;
        self.object_flow = None;
        self.commands = None;
        self.error_state = None;
        self.handlers = None;
        self.used_before_defined = None;
        self.calls_after_a_definition = None;
        self.names_may_be_read_unseen = None;
        self.caller_reads_the_script_scope = None;
        self.names_may_be_removed = None;
        self.names_may_be_constrained = None;
        self.raises_alone = None;
        self.raises_under_the_world = None;
        self.sync();
    }

    fn slot_filled(&self, slot: &str) -> bool {
        match slot {
            "model" => self.model.is_some(),
            "world_measurement" => self.world_measurement.is_some(),
            "world_reach" => self.world_reach.is_some(),
            "call_graph" => self.call_graph.is_some(),
            "output_flow" => self.output_flow.is_some(),
            "dispatch" => self.dispatch.is_some(),
            "control_flow" => self.control_flow.is_some(),
            "faults" => self.faults.is_some(),
            "dominance" => self.dominance.is_some(),
            "blocks" => self.blocks.is_some(),
            "cycles" => self.cycles.is_some(),
            "variable_flow" => self.variable_flow.is_some(),
            "variable_table_writes" => self.variable_table_writes.is_some(),
            "object_flow" => self.object_flow.is_some(),
            "commands" => self.commands.is_some(),
            "error_state" => self.error_state.is_some(),
            "handlers" => self.handlers.is_some(),
            "used_before_defined" => self.used_before_defined.is_some(),
            "calls_after_a_definition" => self.calls_after_a_definition.is_some(),
            "names_may_be_read_unseen" => self.names_may_be_read_unseen.is_some(),
            "caller_reads_the_script_scope" => self.caller_reads_the_script_scope.is_some(),
            "names_may_be_removed" => self.names_may_be_removed.is_some(),
            "names_may_be_constrained" => self.names_may_be_constrained.is_some(),
            "raises_alone" => self.raises_alone.is_some(),
            "raises_under_the_world" => self.raises_under_the_world.is_some(),
            _ => false,
        }
    }

    fn build_slot(&mut self, tree: &mut Tree<Ps1>, slot: &str) -> Result<()> {
        match slot {
            "model" => drop(self.model(tree)),
            "world_measurement" => drop(self.world_measurement(tree)),
            "world_reach" => drop(self.world_reach(tree)),
            "call_graph" => drop(self.call_graph(tree)),
            "output_flow" => drop(self.output_flow(tree)),
            "dispatch" => drop(self.dispatch(tree)),
            "control_flow" => drop(self.control_flow(tree)),
            "faults" => drop(self.faults(tree)),
            "dominance" => drop(self.dominance(tree)),
            "blocks" => drop(self.blocks(tree)),
            "cycles" => drop(self.cycles(tree)),
            "variable_flow" => drop(self.variable_flow(tree)),
            "variable_table_writes" => drop(self.variable_table_writes(tree)),
            "object_flow" => drop(self.object_flow(tree)),
            "commands" => drop(self.commands(tree)),
            "error_state" => drop(self.error_state(tree)),
            "handlers" => drop(self.handlers(tree)),
            "used_before_defined" => drop(self.used_before_defined(tree)),
            "calls_after_a_definition" => drop(self.calls_after_a_definition(tree)),
            "names_may_be_read_unseen" => drop(self.names_may_be_read_unseen(tree)),
            "caller_reads_the_script_scope" => drop(self.caller_reads_the_script_scope(tree)),
            "names_may_be_removed" => drop(self.names_may_be_removed(tree)),
            "names_may_be_constrained" => drop(self.names_may_be_constrained(tree)),
            "raises_alone" => drop(self.raises_alone(tree)),
            "raises_under_the_world" => drop(self.raises_under_the_world(tree)),
            _ => return Err(crate::scripts::base::modelcache::no_such_slot(slot)),
        }
        Ok(())
    }

    fn read_whole(&mut self, _tree: &mut Tree<Ps1>, _slot: &'static str) -> Result<()> {
        // Called where a pin is entered (and by `hold`): the models read from here on describe
        // the version the cache describes now.
        if self.base.holding {
            self.view.set(Some(self.described()));
        }
        Ok(())
    }
}

impl AnalysisCache for Ps1ModelCache {
    fn invalidate(&mut self) {
        self.invalidate_models()
    }

    fn as_any(&mut self) -> &mut dyn Any {
        self
    }
}

/// `model_cache(transformer, root)`: the pipeline's shared cache for the tree of *root* when one
/// is attached to the transformer and built over that same root, otherwise a fresh cache stashed
/// on the transformer for reuse within its lifetime.
pub fn model_cache(state: &mut TransformerState, tree: &Ps1Tree, root: NodeId) -> Shared<Ps1ModelCache> {
    Ps1ModelCache::for_transformer(state, tree, root)
}

/// A new cache over the script under the options of the run, as `deobfuscate` hands the pipeline.
pub fn new_cache(tree: &Ps1Tree, root: NodeId, options: Option<Rc<dyn Any>>) -> Shared<Ps1ModelCache> {
    Shared::new(Ps1ModelCache::new(tree, root, options))
}
