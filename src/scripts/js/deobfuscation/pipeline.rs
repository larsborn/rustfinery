//! The JavaScript deobfuscation pipeline: a port of `refinery.lib.scripts.js.deobfuscation`
//! (`__init__.py`): the groups of passes and their dependencies ([`js_pipeline`]), the entry
//! point [`deobfuscate`], the call that undoes a run revealing a key and runs again (`_Call`),
//! and one round of it (`_Run`), with its settlement, the speculation that the writes the scan does
//! not follow write nothing, and the records of the passes kept with the tree.
//!
//! # The transformer-spec convention of the passes
//!
//! The pipeline lists every pass by its type: the struct named after the class of the reference,
//! in the module of the Python file that defines the class (`reflection::JsReflectionInlining`),
//! implementing `Default` (the constructor of the reference takes no argument) and
//! `JsUnitTransformer` (a pass that looks at one unit at a time, which every pass of the reference
//! is), or only `Transformer<Js>`. [`pipeline_groups`] makes the specs with [`JsSpec::unit`] or
//! [`JsSpec::plain`], with the class name and `self_converging` of the reference; a pass module
//! needs no spec function of its own. A unit pass gets its looks from the records of the run
//! ([`passrecords::JsPassRecords`]) when it is made, through [`JsSpec::unit`]; it must not set
//! `UnitState::looks` itself.
//!
//! A pass that is not ported yet is a STUB type made with [`stub_js_pass!`](crate::stub_js_pass)
//! in the pass's own file: the pipeline can be built and listed, and running the stubbed pass
//! panics.
//!
//! # Port notes
//!
//! - A Python exception is a `Stop` (`Err`), a failure noted on the tree is taken into one.
//! - `PassRecords.idle` of the base takes no tree, so the records follow the version of the tree
//!   themselves ([`passrecords::JsPassRecords::sync`]); every edit of a pipeline run is made by a
//!   pass run through the records, and the records are synced before each pipeline run.
//! - `PassRecords.observing` is not called by the base pipeline; the observer handed to a run is
//!   wrapped so that every call of it is made apart from the run (`reads.apart`), which is what the
//!   block of `JsPassRecords.observing` does.
//! - Queries over `&JsTree` count frames on the shadow depth of `js::frames`; a recursion failure
//!   pending there is settled onto the tree at every pass boundary (the records), after every
//!   pipeline run and read of the cache, and where the reference catches `RecursionError`.
//! - The frames of the reference are counted: `deobfuscate`, `_Call.deobfuscated`,
//!   `_Run.deobfuscated`, `to_settlement`, `assuming_followed_writes` and `_run_pipeline` are one
//!   frame each.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::passrecords::{JsPassRecords, ReadInput};
use crate::scripts::base::pystr;
use crate::scripts::base::unitpass::{Due, Reach, SharedLooks};
use crate::scripts::base::units::UnitTree;
use crate::scripts::base::{DeobfuscationPipeline, Failure, NodeId, PipelineObserver, Run, Shared, Stop, Transformer, TransformerGroup, TransformerSpec};
use crate::scripts::js::analysis::cache::{is_speculation_refuted, ModelCache};
use crate::scripts::js::analysis::conversions::ConversionSettlement;
use crate::scripts::js::analysis::intrinsics::UnfollowedWriteRefusals;
use crate::scripts::js::analysis::model::JsModel;
use crate::scripts::js::analysis::reads::{self, KindSet};
use crate::scripts::js::deobfuscation::unitpass::JsUnitTransformer;
use crate::scripts::js::deobfuscation::{
    antidbg, argwrap, b91strings, bodies, cff, constants, deadcode, debugtrap, dispatcher, evaluator, flatfunctions, globalfinder, iifeaccessor,
    lzstrings, modulemap, namespaces, objectfold, paramcopy, parameters, protospelling, reflection, restunpack, scramble, selfchecks, sequences,
    simplify, singleuse, stringarray, unpassed, unshuffle, unused, wordcodes, wrappers,
};
use crate::scripts::js::frames;
use crate::scripts::js::keys::{no_known_keys, KeyReveals, KnownKeys};
use crate::scripts::js::model::{Js, JsTree};
use crate::scripts::js::options::DeobfuscationOptions;
use crate::scripts::js::values::texts_as_long_as;

// ------------------------------------------------------------------------------------------------
// The specs of the passes
// ------------------------------------------------------------------------------------------------

/// What the records of the run read of a pass that looks at one unit at a time, the class
/// attributes of the reference (`asks`, `kinds`, `reach`, `nested_stops`, `walks`) and its
/// classmethod `in_its_order`.
#[derive(Clone, Copy)]
pub struct UnitDeclaration {
    pub asks: bool,
    pub kinds: KindSet,
    pub reach: Reach,
    pub nested_stops: Option<fn(&Js) -> bool>,
    pub walks: bool,
    pub in_its_order: fn(&UnitTree<Js>, Option<&[NodeId]>) -> Due,
}

/// A pass of the pipeline: the transformer class of the reference. `name` is the name of the
/// class (`cls.__name__`), `self_converging` its class attribute, `make` its constructor, and
/// `unit` the declaration of a pass that looks at one unit at a time (`isinstance(t,
/// UnitTransformer)`).
#[derive(Clone, Copy)]
pub struct JsSpec {
    pub name: &'static str,
    pub self_converging: bool,
    pub make: fn() -> Box<dyn Transformer<Js>>,
    pub unit: Option<UnitDeclaration>,
}

thread_local! {
    /// The looks the records hand to the next unit pass made ([`JsSpec::unit`]).
    static HANDED_LOOKS: RefCell<Option<SharedLooks<Js>>> = const { RefCell::new(None) };
}

/// The comments a pass wrote over while an edit journal is open: `(node, leading, trailing)` as
/// they were before the write, oldest first. The reference's `set_value(node, 'leading_comments',
/// ...)` is journaled, the base journal (`src/scripts/base/tree.rs`) does not record comments
/// (temp/djs/base-needs.md item "comments"), so the pipeline keeps this record beside every journal
/// it opens and plays it back with the undo.
type CommentFrame = Vec<(NodeId, Vec<String>, Vec<String>)>;

thread_local! {
    static COMMENT_JOURNALS: RefCell<Vec<CommentFrame>> = const { RefCell::new(Vec::new()) };
}

/// Sets the comments of `node` as `set_value` does: the old pair goes into the innermost open
/// comment journal, and the node is marked as edited.
pub fn set_comments(tree: &mut JsTree, node: NodeId, leading: Vec<String>, trailing: Vec<String>) {
    let old = {
        let n = tree.node_mut(node);
        let old = (std::mem::replace(&mut n.leading_comments, leading), std::mem::replace(&mut n.trailing_comments, trailing));
        old
    };
    COMMENT_JOURNALS.with(|stack| {
        if let Some(frame) = stack.borrow_mut().last_mut() {
            frame.push((node, old.0, old.1));
        }
    });
    tree.edit(node, |_| ());
}

/// `tree.journaled(block)` with a comment journal open beside it; the comment record comes back
/// with the undo and goes to [`undo_with_comments`] or [`keep_comments`].
fn journaled_with_comments<R>(tree: &mut JsTree, block: impl FnOnce(&mut JsTree) -> R) -> (R, crate::scripts::base::tree::Undo<Js>, CommentFrame) {
    COMMENT_JOURNALS.with(|stack| stack.borrow_mut().push(Vec::new()));
    let (result, undo) = tree.journaled(block);
    let frame = COMMENT_JOURNALS.with(|stack| stack.borrow_mut().pop()).unwrap_or_default();
    (result, undo, frame)
}

fn undo_with_comments(tree: &mut JsTree, undo: crate::scripts::base::tree::Undo<Js>, frame: CommentFrame) {
    tree.apply_undo(undo);
    for (node, leading, trailing) in frame.into_iter().rev() {
        let n = tree.node_mut(node);
        n.leading_comments = leading;
        n.trailing_comments = trailing;
    }
}

/// The edits of a journal are kept: an enclosing journal takes over their comment record.
fn keep_comments(frame: CommentFrame) {
    COMMENT_JOURNALS.with(|stack| {
        if let Some(outer) = stack.borrow_mut().last_mut() {
            outer.extend(frame);
        }
    });
}

/// Hands `looks` to the next unit pass made through [`JsSpec::unit`] (`subject.looks = looks`).
pub fn hand_looks(looks: Option<SharedLooks<Js>>) {
    HANDED_LOOKS.with(|slot| *slot.borrow_mut() = looks);
}

fn make_plain<T: Transformer<Js> + Default + 'static>() -> Box<dyn Transformer<Js>> {
    hand_looks(None);
    Box::new(T::default())
}

fn make_unit<T: JsUnitTransformer + Default + 'static>() -> Box<dyn Transformer<Js>> {
    let mut pass = T::default();
    if let Some(looks) = HANDED_LOOKS.with(|slot| slot.borrow_mut().take()) {
        pass.unit_state_mut().looks = Some(looks);
    }
    Box::new(pass)
}

fn declare<T: JsUnitTransformer + Default + 'static>() -> UnitDeclaration {
    let pass = T::default();
    UnitDeclaration {
        asks: pass.asks(),
        kinds: pass.kinds(),
        reach: pass.reach(),
        nested_stops: pass.nested_stops(),
        walks: pass.walks(),
        in_its_order: in_its_order::<T>,
    }
}

fn in_its_order<T: JsUnitTransformer + Default + 'static>(units: &UnitTree<Js>, due: Option<&[NodeId]>) -> Due {
    T::default().in_its_order(units, due)
}

/// Defines a STUB of a pass that is not ported yet, in the pass's own file:
/// `crate::stub_js_pass!(JsFoo); // STUB(pipeline): JsFoo`. The type is a unit pass with the
/// defaults of the declaration; visiting with it panics. The owner of the pass replaces the line by
/// the real type.
#[macro_export]
macro_rules! stub_js_pass {
    ($name:ident) => {
        #[derive(Default)]
        pub struct $name {
            state: $crate::scripts::base::TransformerState,
            units: $crate::scripts::base::UnitState<$crate::scripts::js::model::Js>,
        }

        impl $crate::scripts::base::Transformer<$crate::scripts::js::model::Js> for $name {
            fn state(&self) -> &$crate::scripts::base::TransformerState {
                &self.state
            }

            fn state_mut(&mut self) -> &mut $crate::scripts::base::TransformerState {
                &mut self.state
            }

            fn visit(&mut self, _tree: &mut $crate::scripts::js::model::JsTree, _node: $crate::scripts::base::NodeId) -> Option<$crate::scripts::base::NodeId> {
                unimplemented!(concat!("STUB ", stringify!($name)))
            }
        }

        impl $crate::scripts::base::UnitTransformer<$crate::scripts::js::model::Js> for $name {
            fn unit_state(&self) -> &$crate::scripts::base::UnitState<$crate::scripts::js::model::Js> {
                &self.units
            }

            fn unit_state_mut(&mut self) -> &mut $crate::scripts::base::UnitState<$crate::scripts::js::model::Js> {
                &mut self.units
            }

            fn units(&self) -> $crate::scripts::base::units::UnitRule<$crate::scripts::js::model::Js> {
                $crate::scripts::js::analysis::units::MODEL_UNITS
            }

            fn pass_name(&self) -> &'static str {
                stringify!($name)
            }
        }

        impl $crate::scripts::js::deobfuscation::unitpass::JsUnitTransformer for $name {}
    };
}

impl JsSpec {
    /// The spec of a pass that looks at the whole program.
    pub fn plain<T: Transformer<Js> + Default + 'static>(name: &'static str, self_converging: bool) -> JsSpec {
        JsSpec { name, self_converging, make: make_plain::<T>, unit: None }
    }

    /// The spec of a pass that looks at one unit at a time.
    pub fn unit<T: JsUnitTransformer + Default + 'static>(name: &'static str, self_converging: bool) -> JsSpec {
        JsSpec { name, self_converging, make: make_unit::<T>, unit: Some(declare::<T>()) }
    }

    fn base(&self) -> TransformerSpec<Js> {
        TransformerSpec { name: self.name, self_converging: self.self_converging, make: self.make }
    }
}

/// `_pipeline`: the groups of the reference, with their passes in order, and the dependencies.
pub fn pipeline_groups() -> Vec<(&'static str, Vec<JsSpec>)> {
    vec![
        ("unpack", vec![JsSpec::unit::<reflection::JsReflectionInlining>("JsReflectionInlining", false)]),
        ("decode", vec![JsSpec::unit::<wordcodes::JsWordCodeDecoder>("JsWordCodeDecoder", false)]),
        (
            "normalize",
            vec![
                JsSpec::unit::<bodies::JsBareBodyBlocking>("JsBareBodyBlocking", true),
                JsSpec::unit::<protospelling::JsPrototypeSpellingNormalization>("JsPrototypeSpellingNormalization", false),
                JsSpec::unit::<sequences::JsSequenceStatementSplitting>("JsSequenceStatementSplitting", true),
                JsSpec::unit::<argwrap::JsAssignmentsAsFunctionArgs>("JsAssignmentsAsFunctionArgs", false),
                JsSpec::unit::<simplify::JsSimplifications>("JsSimplifications", false),
                JsSpec::unit::<deadcode::JsDeadCodeElimination>("JsDeadCodeElimination", false),
            ],
        ),
        (
            "fold",
            vec![
                JsSpec::unit::<selfchecks::JsSelfCheckFolding>("JsSelfCheckFolding", false),
                JsSpec::unit::<namespaces::JsNamespaceFlattening>("JsNamespaceFlattening", false),
                JsSpec::unit::<wrappers::JsCallWrapperInliner>("JsCallWrapperInliner", false),
                JsSpec::unit::<dispatcher::JsDispatcherUnwrapper>("JsDispatcherUnwrapper", false),
                JsSpec::unit::<modulemap::JsModuleMapUnwrapper>("JsModuleMapUnwrapper", false),
                JsSpec::unit::<flatfunctions::JsFunctionUnflattening>("JsFunctionUnflattening", false),
                JsSpec::unit::<iifeaccessor::JsIIFEAccessorPromoter>("JsIIFEAccessorPromoter", false),
                JsSpec::unit::<evaluator::JsFunctionEvaluator>("JsFunctionEvaluator", false),
                JsSpec::unit::<objectfold::JsObjectFold>("JsObjectFold", false),
                JsSpec::unit::<cff::sequential::JsControlFlowUnflattening>("JsControlFlowUnflattening", false),
                JsSpec::unit::<cff::statemachine::JsStateMachineUnflattening>("JsStateMachineUnflattening", false),
                JsSpec::unit::<restunpack::JsRestArrayUnpacking>("JsRestArrayUnpacking", false),
                JsSpec::unit::<paramcopy::JsParameterCopyCoalescing>("JsParameterCopyCoalescing", false),
                JsSpec::unit::<parameters::JsRestPatternParameters>("JsRestPatternParameters", false),
                JsSpec::unit::<unpassed::JsUnpassedParameters>("JsUnpassedParameters", false),
                JsSpec::unit::<unshuffle::JsArrayUnshuffle>("JsArrayUnshuffle", false),
                JsSpec::unit::<constants::JsConstantInlining>("JsConstantInlining", false),
                JsSpec::unit::<globalfinder::JsGlobalFinderInlining>("JsGlobalFinderInlining", true),
            ],
        ),
        (
            "resolve",
            vec![
                JsSpec::unit::<stringarray::JsStringArrayResolver>("JsStringArrayResolver", false),
                JsSpec::unit::<b91strings::JsBase91AccessorDecoys>("JsBase91AccessorDecoys", false),
                JsSpec::unit::<b91strings::JsBase91StringDecoder>("JsBase91StringDecoder", false),
                JsSpec::unit::<scramble::JsScrambleStringDecoder>("JsScrambleStringDecoder", false),
                JsSpec::unit::<lzstrings::JsLZStringDecoder>("JsLZStringDecoder", false),
            ],
        ),
        (
            "cleanup",
            vec![
                JsSpec::unit::<antidbg::JsRemoveSelfDefending>("JsRemoveSelfDefending", false),
                JsSpec::unit::<debugtrap::JsRemoveDebuggerTrap>("JsRemoveDebuggerTrap", false),
                JsSpec::unit::<unused::JsUnusedCodeRemoval>("JsUnusedCodeRemoval", true),
                JsSpec::unit::<singleuse::JsSingleUseFunctionInliner>("JsSingleUseFunctionInliner", false),
            ],
        ),
    ]
}

/// The dependencies of `_pipeline`.
pub const PIPELINE_DEPENDENCIES: &[(&str, &[&str])] =
    &[("decode", &["unpack"]), ("normalize", &["decode"]), ("fold", &["normalize"]), ("resolve", &["fold"]), ("cleanup", &["fold"])];

/// The pipeline of the reference with the declarations of its unit passes, which the records of
/// a run read.
pub struct JsPipeline {
    pub pipeline: DeobfuscationPipeline<Js>,
    pub units: Rc<HashMap<&'static str, UnitDeclaration>>,
    pub specs: Vec<JsSpec>,
}

/// `_pipeline`.
pub fn js_pipeline() -> JsPipeline {
    js_pipeline_of(pipeline_groups(), PIPELINE_DEPENDENCIES)
}

/// A pipeline of the given groups and dependencies (`DeobfuscationPipeline(groups, dependencies)`).
pub fn js_pipeline_of(groups: Vec<(&'static str, Vec<JsSpec>)>, dependencies: &[(&'static str, &[&'static str])]) -> JsPipeline {
    let mut units = HashMap::new();
    let mut specs = Vec::new();
    let mut built = Vec::new();
    for (name, passes) in groups {
        let mut transformers = Vec::new();
        for spec in passes {
            if let Some(unit) = spec.unit {
                units.insert(spec.name, unit);
            }
            transformers.push(spec.base());
            specs.push(spec);
        }
        built.push(TransformerGroup::new(name, transformers));
    }
    let pipeline = DeobfuscationPipeline::new(built, dependencies, &[]).expect("the groups of the JavaScript pipeline are well formed");
    JsPipeline { pipeline, units: Rc::new(units), specs }
}

// ------------------------------------------------------------------------------------------------
// _TextSpelled
// ------------------------------------------------------------------------------------------------

/// `_TextSpelled`: the length of the text the string literals and the runs of the template
/// literals of the tree spell together, measured again wherever the tree changed since it was last
/// measured, and never less than a measurement before.
pub struct TextSpelled {
    ast: NodeId,
    version: Cell<Option<u64>>,
    length: Cell<usize>,
}

impl TextSpelled {
    pub fn new(ast: NodeId) -> TextSpelled {
        TextSpelled { ast, version: Cell::new(None), length: Cell::new(0) }
    }

    /// `__call__`.
    pub fn measure(&self, tree: &JsTree) -> usize {
        let version = tree.tree_version(self.ast);
        if Some(version) != self.version.get() {
            self.version.set(Some(version));
            let mut total = 0usize;
            for node in tree.walk(self.ast) {
                match tree.kind(node) {
                    Js::StringLiteral { value: Some(value), .. } | Js::TemplateElement { value: Some(value), .. } => total += pystr::len(value),
                    _ => {}
                }
            }
            self.length.set(self.length.get().max(total));
        }
        self.length.get()
    }
}

// ------------------------------------------------------------------------------------------------
// deobfuscate
// ------------------------------------------------------------------------------------------------

/// `_RUNS`: the most runs one call makes.
pub const RUNS: usize = 16;

/// `_RUNS_ENDING_EARLY`: how many runs of a call end at the first key they reveal.
pub const RUNS_ENDING_EARLY: usize = 2;

/// The default step budget of `deobfuscate`.
pub const MAX_STEPS: usize = 5000;

/// The keys of what the call keeps with the tree (`kept_results`).
const KEPT_KNOWN_KEYS: &str = "js.deobfuscation.KnownKeys";
const KEPT_KEYS_STILL_REVEALED: &str = "js.deobfuscation.KeysStillRevealed";

/// `KeysStillRevealed`: the message of the `DeobfuscationLimit`.
pub fn keys_still_revealed() -> Stop {
    Stop::Limit(format!(
        "names that may run code were still being decoded in run {}, so the result may not behave as the input does",
        RUNS
    ))
}

fn failure_stop(tree: &mut JsTree, error: Option<crate::error::Error>) -> Stop {
    frames::settle(tree);
    match tree.take_failure() {
        Some(failure) => Stop::Failure(failure),
        None => Stop::Failure(match error {
            Some(error) => Failure::Error(error),
            None => Failure::Recursion,
        }),
    }
}

/// Reads the cache, with an exception or a failure noted on the tree as a `Stop`.
fn cached<R>(tree: &mut JsTree, models: &Shared<ModelCache>, read: impl FnOnce(&mut ModelCache, &mut JsTree) -> crate::error::Result<R>) -> Result<R, Stop> {
    let result = models.with(|cache| read(cache, tree));
    match result {
        Err(error) => Err(failure_stop(tree, Some(error))),
        Ok(_) if frames::settle(tree) => Err(failure_stop(tree, None)),
        Ok(value) => Ok(value),
    }
}

/// The fork of an observer as the runs take it.
fn forked(fork: &mut Option<Box<dyn PipelineObserver<Js>>>) -> Option<&mut dyn PipelineObserver<Js>> {
    match fork {
        Some(fork) => Some(fork.as_mut()),
        None => None,
    }
}

/// The observer handed on again.
fn again<'a>(observer: &'a mut Option<&mut dyn PipelineObserver<Js>>) -> Option<&'a mut dyn PipelineObserver<Js>> {
    match observer {
        Some(observer) => Some(&mut **observer),
        None => None,
    }
}

/// `deobfuscate`: apply all available deobfuscators to the tree at `ast` under `options`. A
/// non-zero `max_steps` bounds the change-producing passes of each run ([`MAX_STEPS`] is the
/// default of the reference). The observer is called around every pass of the run kept.
pub fn deobfuscate(
    tree: &mut JsTree,
    ast: NodeId,
    max_steps: usize,
    options: DeobfuscationOptions,
    observer: Option<&mut dyn PipelineObserver<Js>>,
) -> Result<usize, Stop> {
    if !tree.enter(1) {
        return Err(failure_stop(tree, None));
    }
    let pipeline = js_pipeline();
    let call = Call { ast, options: Rc::new(options), max_steps, pipeline: &pipeline };
    let result = call.deobfuscated(tree, observer);
    tree.leave(1);
    result
}

/// `_Call`: one call of the deobfuscator over the tree at `ast` under `options`, which runs the
/// pipeline with the step budget `max_steps`; a run that reveals a key its answers assumed away is
/// undone and made again, knowing every key revealed so far.
pub struct Call<'p> {
    pub ast: NodeId,
    pub options: Rc<DeobfuscationOptions>,
    pub max_steps: usize,
    pub pipeline: &'p JsPipeline,
}

impl Call<'_> {
    /// `deobfuscated`: make the runs of the call, each with a fork of `observer` called around
    /// every pass, merged for the run kept, and return the steps the run kept took.
    pub fn deobfuscated(&self, tree: &mut JsTree, mut observer: Option<&mut dyn PipelineObserver<Js>>) -> Result<usize, Stop> {
        if !tree.enter(1) {
            return Err(failure_stop(tree, None));
        }
        let result = self.deobfuscated_inner(tree, &mut observer);
        tree.leave(1);
        result
    }

    fn deobfuscated_inner(&self, tree: &mut JsTree, observer: &mut Option<&mut dyn PipelineObserver<Js>>) -> Result<usize, Stop> {
        let ast = self.ast;
        if tree.kept_results(ast).contains_key(KEPT_KEYS_STILL_REVEALED) {
            return Err(keys_still_revealed());
        }
        let mut known: Rc<KnownKeys> =
            tree.kept_results(ast).get(KEPT_KNOWN_KEYS).and_then(|held| held.clone().downcast::<KnownKeys>().ok()).unwrap_or_else(no_known_keys);
        for number in 1..=RUNS {
            let mut fork = observer.as_mut().map(|o| o.fork());
            let ends = number <= RUNS_ENDING_EARLY && number < RUNS;
            let mut run = RoundRun::over(tree, ast, self.options.clone(), self.max_steps, self.pipeline, known.clone(), ends);
            let steps;
            if number == RUNS {
                steps = run.deobfuscated(tree, forked(&mut fork))?;
                let learned = run.keys.borrow().learned();
                if let Some(learned) = learned {
                    tree.kept_results(ast).insert(KEPT_KEYS_STILL_REVEALED.to_string(), learned as Rc<dyn Any>);
                    return Err(keys_still_revealed());
                }
            } else {
                let before = KeptBy::now(tree, ast);
                let (result, undo, comments) = journaled_with_comments(tree, |tree| run.deobfuscated(tree, forked(&mut fork)));
                if result.is_err() {
                    keep_comments(comments);
                    return result;
                }
                steps = result?;
                let learned = run.keys.borrow().learned();
                if let Some(learned) = learned {
                    undo_with_comments(tree, undo, comments);
                    before.restore(tree, ast);
                    known = learned;
                    continue;
                }
                keep_comments(comments);
            }
            tree.kept_results(ast).insert(KEPT_KNOWN_KEYS.to_string(), known as Rc<dyn Any>);
            if let (Some(observer), Some(fork)) = (observer.as_mut(), fork) {
                observer.merge(fork);
            }
            return Ok(steps);
        }
        unreachable!("the last run of a call is kept or raises")
    }
}

/// `_KeptBy`: what the tree keeps before a run of a call: the keys of its kept results and of
/// the records of its passes.
pub struct KeptBy {
    results: HashSet<String>,
    records: HashSet<String>,
}

impl KeptBy {
    /// `now`.
    pub fn now(tree: &mut JsTree, ast: NodeId) -> KeptBy {
        let kept = tree.kept_results(ast);
        let results = kept.keys().cloned().collect();
        let records = match JsPassRecords::store_of(kept) {
            Some(store) => store.borrow().keys().cloned().collect(),
            None => HashSet::new(),
        };
        KeptBy { results, records }
    }

    /// `restore`: drop from the kept results everything a run that is undone added to them.
    pub fn restore(&self, tree: &mut JsTree, ast: NodeId) {
        let kept = tree.kept_results(ast);
        kept.retain(|key, _| self.results.contains(key));
        if let Some(store) = JsPassRecords::store_of(kept) {
            store.borrow_mut().retain(|key, _| self.records.contains(key));
        }
    }
}

/// The observer of a run, called apart from the run (`JsPassRecords.observing`).
struct Apart<'o> {
    observer: &'o mut dyn PipelineObserver<Js>,
}

impl PipelineObserver<Js> for Apart<'_> {
    fn before(&mut self, group: &str, transformer: &TransformerSpec<Js>, tree: &mut JsTree, ast: NodeId) {
        let _apart = reads::apart::<JsModel>();
        self.observer.before(group, transformer, tree, ast);
    }

    fn after(&mut self, group: &str, transformer: &TransformerSpec<Js>, tree: &mut JsTree, ast: NodeId, changed: bool) {
        let _apart = reads::apart::<JsModel>();
        self.observer.after(group, transformer, tree, ast, changed);
    }

    fn failed(&mut self, group: &str, transformer: &TransformerSpec<Js>) {
        let _apart = reads::apart::<JsModel>();
        self.observer.failed(group, transformer);
    }
}

/// `_Run`: what every pipeline run of one round of a call shares.
pub struct RoundRun<'p> {
    pub ast: NodeId,
    pub max_steps: usize,
    pub models: Shared<ModelCache>,
    pub options: Rc<DeobfuscationOptions>,
    pub settlement: Rc<RefCell<ConversionSettlement>>,
    pub refusals: Rc<RefCell<UnfollowedWriteRefusals>>,
    pub keys: Rc<RefCell<KeyReveals>>,
    pub pipeline: &'p JsPipeline,
    pub records: JsPassRecords,
    pub ends: bool,
}

impl<'p> RoundRun<'p> {
    /// `over`: the run over the tree at `ast` under `options` that runs `pipeline`, knowing the
    /// keys `known`, which reads the builds of the lz-string library its input holds before the
    /// first pass it runs.
    pub fn over(
        tree: &mut JsTree,
        ast: NodeId,
        options: Rc<DeobfuscationOptions>,
        max_steps: usize,
        pipeline: &'p JsPipeline,
        known: Rc<KnownKeys>,
        ends: bool,
    ) -> RoundRun<'p> {
        let settlement = Rc::new(RefCell::new(ConversionSettlement::new()));
        let refusals = Rc::new(RefCell::new(UnfollowedWriteRefusals::new()));
        let keys = Rc::new(RefCell::new(KeyReveals::new(known)));
        let any_options: Rc<dyn Any> = options.clone();
        let models = Shared::new(ModelCache::new(tree, ast, Some(any_options), Some(settlement.clone()), Some(refusals.clone()), Some(keys.clone())));
        let reading = models.clone();
        let read_input: ReadInput = Box::new(move |tree: &mut JsTree| lzstrings::JsLZStringDecoder::read_input(tree, &reading));
        let records = JsPassRecords::new(tree, models.clone(), Some(read_input), pipeline.units.clone());
        RoundRun { ast, max_steps, models, options, settlement, refusals, keys, pipeline, records, ends }
    }

    /// `deobfuscated`: run the round as `deobfuscate` describes it, with `observer` called
    /// around every pass, and return the steps it took.
    pub fn deobfuscated(&mut self, tree: &mut JsTree, mut observer: Option<&mut dyn PipelineObserver<Js>>) -> Result<usize, Stop> {
        if !tree.enter(1) {
            return Err(failure_stop(tree, None));
        }
        let spelled = Rc::new(TextSpelled::new(self.ast));
        let result = texts_as_long_as(move |tree: &JsTree| spelled.measure(tree), || {
            let mut steps = self.to_settlement(tree, 0, again(&mut observer))?;
            if !self.ended() {
                let followable = cached(tree, &self.models, |cache, tree| cache.intrinsic_writes(tree).map(|w| w.followable))?;
                if !followable && self.refusals.borrow().refused {
                    steps = self.assuming_followed_writes(tree, steps, again(&mut observer))?;
                }
            }
            cached(tree, &self.models, |cache, tree| cache.look_at_the_assumed_keys(tree))?;
            Ok(steps)
        });
        tree.leave(1);
        result
    }

    /// `ended`: whether the run ends here: it ends at a reveal, and revealed a key the call did
    /// not know.
    pub fn ended(&self) -> bool {
        self.ends && self.keys.borrow().revealed()
    }

    /// `to_settlement`: run the pipeline until it reaches a fixpoint on a tree the settlement
    /// record does not wait on, or the run ends, with `steps` carried over.
    pub fn to_settlement(&mut self, tree: &mut JsTree, steps: usize, mut observer: Option<&mut dyn PipelineObserver<Js>>) -> Result<usize, Stop> {
        if !tree.enter(1) {
            return Err(failure_stop(tree, None));
        }
        let result = (|| {
            let ast = self.ast;
            let mut steps = self.run_pipeline(tree, steps, again(&mut observer))?;
            while !self.ended() && self.settlement.borrow().waits_on(tree.tree_version(ast)) {
                self.settlement.borrow_mut().settle(tree.tree_version(ast));
                let settled_steps = self.run_pipeline(tree, steps, again(&mut observer))?;
                if settled_steps == steps {
                    break;
                }
                steps = settled_steps;
            }
            Ok(steps)
        })();
        tree.leave(1);
        result
    }

    /// `_run_pipeline`.
    fn run_pipeline(&mut self, tree: &mut JsTree, steps: usize, observer: Option<&mut dyn PipelineObserver<Js>>) -> Result<usize, Stop> {
        if !tree.enter(1) {
            return Err(failure_stop(tree, None));
        }
        self.records.sync(tree);
        let mut apart = observer.map(|observer| Apart { observer });
        let keys = self.keys.clone();
        let mut ended = move || keys.borrow().revealed();
        let options: Rc<dyn Any> = self.options.clone();
        let mut run: Run<'_, Js> = Run::new(self.max_steps);
        run.models = Some(self.models.shared());
        run.options = Some(options);
        run.observer = apart.as_mut().map(|a| a as &mut dyn PipelineObserver<Js>);
        run.records = Some(&mut self.records);
        if self.ends {
            run.ended = Some(&mut ended);
        }
        let mut result = self.pipeline.pipeline.run(tree, self.ast, steps, &mut run);
        if result.is_ok() && frames::settle(tree) {
            result = Err(failure_stop(tree, None));
        }
        tree.leave(1);
        result
    }

    /// `assuming_followed_writes`: run to settlement again, assuming that every write the scan
    /// does not follow writes nothing, and keep the result only where the run discharged that
    /// assumption; otherwise the run's edits are undone and `steps` returned, with no key the
    /// undone run revealed. An exception undoes them as well and is raised again, except at the
    /// recursion limit and for `SpeculationRefuted`, where the run before this one is the result.
    pub fn assuming_followed_writes(
        &mut self,
        tree: &mut JsTree,
        steps: usize,
        observer: Option<&mut dyn PipelineObserver<Js>>,
    ) -> Result<usize, Stop> {
        if !tree.enter(1) {
            return Err(failure_stop(tree, None));
        }
        let result = self.assuming_followed_writes_inner(tree, steps, observer);
        tree.leave(1);
        result
    }

    fn assuming_followed_writes_inner(
        &mut self,
        tree: &mut JsTree,
        steps: usize,
        mut observer: Option<&mut dyn PipelineObserver<Js>>,
    ) -> Result<usize, Stop> {
        let mut fork = observer.as_mut().map(|o| o.fork());
        self.settlement.borrow_mut().reopen();
        cached(tree, &self.models, |cache, tree| cache.look_at_the_assumed_keys(tree))?;
        let revealed = self.keys.borrow().saved();
        let models = self.models.clone();
        let ((outcome, left, speculation), undo, comments) = journaled_with_comments(tree, |tree| {
            let speculation = models.with(|cache| cache.enter_speculation(tree));
            let outcome = self.to_settlement(tree, steps, forked(&mut fork));
            let raised = outcome.is_err() || frames::settle(tree);
            let left = models.with(|cache| cache.leave_speculation(tree, &speculation, raised));
            (outcome, left, speculation)
        });
        // The exception of the block, or else the one of leaving the speculation.
        let raised: Option<Stop> = match (outcome, left) {
            (Err(stop), _) => Some(stop),
            (Ok(_), Err(error)) => Some(failure_stop(tree, Some(error))),
            (Ok(speculated), Ok(())) => {
                if frames::settle(tree) {
                    Some(failure_stop(tree, None))
                } else if speculation.borrow().discharged() {
                    if let (Some(observer), Some(fork)) = (observer.as_mut(), fork) {
                        observer.merge(fork);
                    }
                    keep_comments(comments);
                    return Ok(speculated);
                } else {
                    None
                }
            }
        };
        undo_with_comments(tree, undo, comments);
        self.keys.borrow_mut().restore(&revealed);
        match raised {
            None => Ok(steps),
            Some(Stop::Failure(Failure::Recursion)) => Ok(steps),
            Some(Stop::Failure(Failure::Error(error))) if is_speculation_refuted(&error) => Ok(steps),
            Some(stop) => Err(stop),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The groups, their order and the passes of `_pipeline`, as the reference lists them.
    #[test]
    fn pipeline_lists_the_passes_of_the_reference() {
        let groups = pipeline_groups();
        let listed: Vec<(&str, Vec<&str>)> = groups.iter().map(|(name, specs)| (*name, specs.iter().map(|s| s.name).collect())).collect();
        let expected: Vec<(&str, Vec<&str>)> = vec![
            ("unpack", vec!["JsReflectionInlining"]),
            ("decode", vec!["JsWordCodeDecoder"]),
            (
                "normalize",
                vec![
                    "JsBareBodyBlocking",
                    "JsPrototypeSpellingNormalization",
                    "JsSequenceStatementSplitting",
                    "JsAssignmentsAsFunctionArgs",
                    "JsSimplifications",
                    "JsDeadCodeElimination",
                ],
            ),
            (
                "fold",
                vec![
                    "JsSelfCheckFolding",
                    "JsNamespaceFlattening",
                    "JsCallWrapperInliner",
                    "JsDispatcherUnwrapper",
                    "JsModuleMapUnwrapper",
                    "JsFunctionUnflattening",
                    "JsIIFEAccessorPromoter",
                    "JsFunctionEvaluator",
                    "JsObjectFold",
                    "JsControlFlowUnflattening",
                    "JsStateMachineUnflattening",
                    "JsRestArrayUnpacking",
                    "JsParameterCopyCoalescing",
                    "JsRestPatternParameters",
                    "JsUnpassedParameters",
                    "JsArrayUnshuffle",
                    "JsConstantInlining",
                    "JsGlobalFinderInlining",
                ],
            ),
            (
                "resolve",
                vec!["JsStringArrayResolver", "JsBase91AccessorDecoys", "JsBase91StringDecoder", "JsScrambleStringDecoder", "JsLZStringDecoder"],
            ),
            ("cleanup", vec!["JsRemoveSelfDefending", "JsRemoveDebuggerTrap", "JsUnusedCodeRemoval", "JsSingleUseFunctionInliner"]),
        ];
        assert_eq!(listed, expected);
        let converging: Vec<&str> = groups.iter().flat_map(|(_, specs)| specs.iter()).filter(|s| s.self_converging).map(|s| s.name).collect();
        assert_eq!(converging, vec!["JsBareBodyBlocking", "JsSequenceStatementSplitting", "JsGlobalFinderInlining", "JsUnusedCodeRemoval"]);
        let pipeline = js_pipeline();
        assert_eq!(pipeline.specs.len(), 35);
    }

    #[test]
    fn keys_still_revealed_message() {
        assert_eq!(
            keys_still_revealed().message(),
            "names that may run code were still being decoded in run 16, so the result may not behave as the input does"
        );
    }
}

/// Replays `conformance/core/scripts_djs_pipeline*.jsonl` (`temp/djs/gen/pipeline_vectors.py`):
/// `audit`, `strict_divergence`, the value side of `admission`, `CallAdmission.is_pure`, and two
/// calls of the machinery (`_Call`, `_Run`, `JsPassRecords`) over a pipeline of ported passes.
#[cfg(test)]
mod vectors {
    use std::collections::HashSet;

    use serde_json::{json, Value as Json};

    use super::*;
    use crate::scripts::js::analysis::assembly::build_default;
    use crate::scripts::js::deobfuscation::admission::{computed_parts, is_evaluable, unresolved_names, CallAdmission};
    use crate::scripts::js::deobfuscation::audit::mode_of_every_body;
    use crate::scripts::js::deobfuscation::strict_divergence as divergence;
    use crate::scripts::js::keys::sorted_names;
    use crate::scripts::js::keys::testkit::{dec, enc, on_big_stack, parse, rows, Index, Tally};
    use crate::scripts::js::model::SCRIPT_CONTEXT;
    use crate::scripts::js::strict::collect_strict_violations;
    use crate::scripts::js::synth::{JsSynthesizer, SynthOptions};

    fn errored(value: &Json) -> bool {
        value.get("error").is_some()
    }

    fn replay(part: &'static str) {
        on_big_stack(move || {
            let mut tally = Tally::new(part);
            for row in rows("scripts_djs_pipeline") {
                let src = dec(&row["src"]);
                let expected = &row[part];
                if part != "run" && errored(expected) {
                    continue;
                }
                let input = json!(src.chars().take(200).collect::<String>());
                let got = match part {
                    "run" => calls(&src),
                    _ => {
                        let Some((mut tree, script)) = parse(&src) else { continue };
                        let index = Index::new(&tree, script);
                        match part {
                            "audit" => audit(&tree, script, &index),
                            "strict" => strict(&mut tree, script),
                            "evaluable" => evaluable(&mut tree, script, &index),
                            "pure" => pure(&mut tree, script, &index),
                            _ => unreachable!(),
                        }
                    }
                };
                tally.total += 1;
                tally.check(part, &input, expected, &got);
            }
            tally.finish();
        });
    }

    fn audit(tree: &JsTree, script: NodeId, index: &Index) -> Json {
        Json::Array(mode_of_every_body(tree, script).into_iter().map(|(node, strict)| json!([index.at(node), strict])).collect())
    }

    fn strict(tree: &mut JsTree, script: NodeId) -> Json {
        let model = build_default(tree, script);
        let written: HashSet<String> =
            tree.walk(script).into_iter().filter_map(|n| tree.kind(n).identifier_name().map(str::to_string)).collect();
        let empty = HashSet::new();
        let tree = &*tree;
        json!({
            "violations": !collect_strict_violations(tree, script, true, false, SCRIPT_CONTEXT).is_empty(),
            "eval": divergence::has_direct_eval(tree, script),
            "this": divergence::references_this(tree, script),
            "free": divergence::writes_free_name(tree, script, &model, &empty),
            "free_resolved": divergence::writes_free_name(tree, script, &model, &written),
            "member": divergence::writes_unsafe_member(tree, script),
            "block": divergence::has_block_function(tree, script),
            "mapped": divergence::has_mapped_arguments_anywhere(tree, script),
            "poison": divergence::reads_poison_pill(tree, script),
            "diverges": divergence::diverges_under_strict(tree, script, &model, &empty),
            "diverges_resolved": divergence::diverges_under_strict(tree, script, &model, &written),
        })
    }

    fn evaluable(tree: &mut JsTree, script: NodeId, index: &Index) -> Json {
        let model = build_default(tree, script);
        let tree = &*tree;
        let mut out: Vec<(usize, Json)> = Vec::new();
        for node in tree.walk(script) {
            if !tree.kind(node).is_function() {
                continue;
            }
            let parts: Vec<Json> = match tree.kind(node).function_body() {
                None => Vec::new(),
                Some(body) => computed_parts(tree, body).into_iter().map(|p| index.at(p)).collect(),
            };
            let names = unresolved_names(tree, node, &HashSet::new(), &model);
            let names: Vec<Json> = sorted_names(names.iter()).iter().map(|s| enc(s)).collect();
            let k = index.get(node).unwrap_or(usize::MAX);
            out.push((k, json!([k, is_evaluable(tree, node, &HashSet::new(), &model), parts, names])));
        }
        out.sort_by_key(|(k, _)| *k);
        Json::Array(out.into_iter().map(|(_, row)| row).collect())
    }

    fn pure(tree: &mut JsTree, script: NodeId, index: &Index) -> Json {
        let cache = Shared::new(ModelCache::new(tree, script, None, None, None, None));
        let admission = match CallAdmission::new(tree, cache, script) {
            Ok(admission) => admission,
            Err(error) => return json!({ "error": error.to_string() }),
        };
        let mut out: Vec<(usize, Json)> = Vec::new();
        for node in tree.walk(script) {
            if tree.kind(node).is_function() {
                let k = index.get(node).unwrap_or(usize::MAX);
                out.push((k, json!([k, admission.is_pure(tree, node)])));
            }
        }
        out.sort_by_key(|(k, _)| *k);
        Json::Array(out.into_iter().map(|(_, row)| row).collect())
    }

    fn calls(src: &str) -> Json {
        let Some((mut tree, script)) = parse(src) else { return json!([]) };
        let pipeline = js_pipeline_of(
            vec![(
                "normalize",
                vec![
                    JsSpec::unit::<bodies::JsBareBodyBlocking>("JsBareBodyBlocking", true),
                    JsSpec::unit::<sequences::JsSequenceStatementSplitting>("JsSequenceStatementSplitting", true),
                ],
            )],
            &[],
        );
        let options = Rc::new(DeobfuscationOptions::default());
        let mut out = Vec::new();
        for _ in 0..2 {
            let call = Call { ast: script, options: options.clone(), max_steps: MAX_STEPS, pipeline: &pipeline };
            out.push(match call.deobfuscated(&mut tree, None) {
                Ok(steps) => {
                    let text = JsSynthesizer::new(SynthOptions::default()).convert(&mut tree, script);
                    json!({ "steps": steps, "text": enc(&text) })
                }
                Err(Stop::Failure(Failure::Recursion)) => json!({ "error": "RecursionError" }),
                Err(stop) => json!({ "error": stop.message() }),
            });
        }
        Json::Array(out)
    }

    #[test]
    fn audit_vectors() {
        replay("audit");
    }

    #[test]
    fn strict_divergence_vectors() {
        replay("strict");
    }

    #[test]
    fn admission_value_vectors() {
        replay("evaluable");
    }

    #[test]
    fn admission_purity_vectors() {
        replay("pure");
    }

    #[test]
    fn call_vectors() {
        replay("run");
    }
}
