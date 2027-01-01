//! The pipeline of `refinery.lib.scripts.ps1.deobfuscation` (`__init__.py`): the transformer
//! groups, the two phases and `deobfuscate` with its second, junk-removing phase.

use std::rc::Rc;

use crate::scripts::base::{DeobfuscationPipeline, Failure, NodeId, Run, Shared, Stop, TransformerGroup, TransformerSpec};
use crate::scripts::ps1::analysis::cache::Ps1ModelCache;
use crate::scripts::ps1::analysis::effects::runs_something;
use crate::scripts::ps1::model::{Ps1, Ps1Tree};
use crate::scripts::ps1::options::DeobfuscationOptions;

use super::{
    aliases, constants, deadcode, emulator, expandable, folding, iexinline, reflection, rename, securestring, simplify, typecast, typenames,
    unflatten, unused, wildcards,
};

fn folds() -> Vec<TransformerSpec<Ps1>> {
    vec![
        constants::spec_success_flag_inlining(),
        folding::spec(),
        deadcode::spec(),
        unflatten::spec(),
        constants::spec(),
        expandable::spec(),
        typecast::spec(),
        reflection::spec(),
    ]
}

fn cleanup() -> Vec<TransformerSpec<Ps1>> {
    vec![
        constants::spec_null_variable_inlining(),
        deadcode::spec(),
        unused::spec_unused_variable_removal(),
        unused::spec_dead_store_elimination(),
        unused::spec_junk_statement_removal(),
    ]
}

fn emulate() -> TransformerGroup<Ps1> {
    TransformerGroup::new(
        "emulate",
        vec![
            emulator::spec_foreach_pipeline(),
            emulator::spec_function_evaluator(),
            emulator::spec_subexpression_evaluator(),
            emulator::spec_prefix_evaluator(),
        ],
    )
}

fn normalize() -> TransformerGroup<Ps1> {
    TransformerGroup::new("normalize", vec![simplify::spec(), aliases::spec(), wildcards::spec(), typenames::spec()])
}

fn finalize() -> TransformerGroup<Ps1> {
    TransformerGroup::new("finalize", vec![securestring::spec(), iexinline::spec()])
}

/// `_phase1`.
pub fn phase1() -> DeobfuscationPipeline<Ps1> {
    DeobfuscationPipeline::new(
        vec![normalize(), TransformerGroup::new("fold", folds()), emulate(), finalize()],
        &[("fold", &["normalize"]), ("emulate", &["fold"]), ("finalize", &["emulate"])],
        &[("fold", &["normalize", "emulate", "finalize"])],
    )
    .expect("the first PowerShell phase is well-formed")
}

/// `_phase2`.
pub fn phase2() -> DeobfuscationPipeline<Ps1> {
    let mut full = folds();
    full.extend(cleanup());
    DeobfuscationPipeline::new(
        vec![
            normalize(),
            TransformerGroup::new("fold", full),
            emulate(),
            finalize(),
            TransformerGroup::new("cosmetic", vec![rename::spec()]),
        ],
        &[("fold", &["normalize"]), ("emulate", &["fold"]), ("finalize", &["emulate"]), ("cosmetic", &["finalize"])],
        &[("fold", &["normalize", "emulate", "finalize", "cosmetic"])],
    )
    .expect("the second PowerShell phase is well-formed")
}

fn cache_for(tree: &Ps1Tree, ast: NodeId, options: DeobfuscationOptions) -> Shared<Ps1ModelCache> {
    Shared::new(Ps1ModelCache::new(tree, ast, Some(options.shared())))
}

fn run_phase(
    pipeline: &DeobfuscationPipeline<Ps1>,
    tree: &mut Ps1Tree,
    ast: NodeId,
    initial_steps: usize,
    max_steps: usize,
    cache: &Shared<Ps1ModelCache>,
    options: DeobfuscationOptions,
) -> Result<usize, Stop> {
    let mut run = Run::new(max_steps);
    run.models = Some(cache.shared());
    run.options = Some(options.shared());
    pipeline.run(tree, ast, initial_steps, &mut run)
}

fn runs(tree: &mut Ps1Tree, ast: NodeId, cache: &Shared<Ps1ModelCache>) -> Result<bool, Stop> {
    let world = cache.with(|c| c.world_reach(tree));
    if let Some(failure) = tree.take_failure() {
        return Err(Stop::Failure(failure));
    }
    Ok(runs_something(tree, ast, &world))
}

/// `deobfuscate`: apply all available deobfuscators to the input. Returns the number of
/// change-producing transformer passes of both phases.
pub fn deobfuscate(
    tree: &mut Ps1Tree,
    ast: NodeId,
    max_steps: usize,
    remove_junk: bool,
    preserve_bare_output: bool,
    trust_eval: bool,
    preserve_environment: bool,
) -> Result<usize, Stop> {
    if !tree.enter(1) {
        return Err(Stop::Failure(tree.take_failure().unwrap_or(Failure::Recursion)));
    }
    let options = DeobfuscationOptions { preserve_bare_output, trust_eval, preserve_environment };
    let result = (|| {
        let cache = cache_for(tree, ast, options);
        let steps = run_phase(&phase1(), tree, ast, 0, max_steps, &cache, options)?;
        if !remove_junk {
            return Ok(steps);
        }
        remove_junk_phase(tree, ast, &cache, options, steps, max_steps)
    })();
    tree.leave(1);
    result
}

/// `_remove_junk`.
fn remove_junk_phase(
    tree: &mut Ps1Tree,
    ast: NodeId,
    cache: &Shared<Ps1ModelCache>,
    options: DeobfuscationOptions,
    steps: usize,
    max_steps: usize,
) -> Result<usize, Stop> {
    if !tree.enter(1) {
        return Err(Stop::Failure(tree.take_failure().unwrap_or(Failure::Recursion)));
    }
    let result = (|| {
        let phase = phase2();
        if options.preserve_bare_output {
            return run_phase(&phase, tree, ast, steps, max_steps, cache, options);
        }
        let printer = DeobfuscationOptions { preserve_bare_output: true, ..options };
        if !runs(tree, ast, cache)? {
            let fresh = cache_for(tree, ast, printer);
            return run_phase(&phase, tree, ast, steps, max_steps, &fresh, printer);
        }
        let snapshot = tree.clone_node(ast);
        if let Some(failure) = tree.take_failure() {
            match failure {
                // `_clone_node` raised `RecursionError`: run without a snapshot.
                Failure::Recursion => return run_phase(&phase, tree, ast, steps, max_steps, cache, options),
                other => return Err(Stop::Failure(other)),
            }
        }
        let stripped = match run_phase(&phase, tree, ast, steps, max_steps, cache, options) {
            Ok(stripped) => stripped,
            Err(stop) => {
                let pending = tree.take_failure();
                tree.restore(ast, snapshot).map_err(|e| Stop::Failure(Failure::Error(e)))?;
                if let Some(failure) = pending {
                    tree.fail(failure);
                }
                return Err(stop);
            }
        };
        if runs(tree, ast, cache)? {
            return Ok(stripped);
        }
        tree.restore(ast, snapshot).map_err(|e| Stop::Failure(Failure::Error(e)))?;
        let fresh = cache_for(tree, ast, printer);
        let printed = run_phase(&phase, tree, ast, stripped, max_steps, &fresh, printer)?;
        Ok(steps + printed - stripped)
    })();
    tree.leave(1);
    result
}

#[allow(dead_code)]
fn _shared_is_rc(_: Rc<()>) {}
