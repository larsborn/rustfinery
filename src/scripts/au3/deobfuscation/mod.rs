//! AutoIt3 deobfuscation transforms: a port of `refinery.lib.scripts.au3.deobfuscation`.
//!
//! Five groups, in the order the obfuscated shapes need them: `normalize` rewrites what a call
//! structurally is (`Execute` over a literal, calls through aliases, `Call`/`Assign`/`Eval` over
//! a literal name), `fold` replaces what is known (constant folding and propagation, dispatcher
//! loops), `emulate` replaces what a script function returns, `cleanup` removes what no live
//! code reaches, and `canonicalize` reprints builtin names in their official spelling. Every
//! transform reads the shared [`Au3ModelCache`](crate::scripts::au3::analysis::cache::Au3ModelCache).

pub mod cleanup;
pub mod fold;
pub mod helpers;
pub mod normalize;

use crate::scripts::au3::analysis::cache::new_cache;
use crate::scripts::au3::model::{Au3, Au3Tree};
use crate::scripts::base::{DeobfuscationPipeline, Failure, NodeId, Run, Stop, TransformerGroup, TransformerSpec};

/// The two accessors of a transformer's state, for `impl Transformer<Au3>` blocks.
macro_rules! state_accessors {
    () => {
        fn state(&self) -> &crate::scripts::base::TransformerState {
            &self.state
        }

        fn state_mut(&mut self) -> &mut crate::scripts::base::TransformerState {
            &mut self.state
        }
    };
}
pub(crate) use state_accessors;

/// The pipeline of the reference.
pub fn pipeline() -> DeobfuscationPipeline<Au3> {
    let mut canonical = TransformerSpec::new("Au3BuiltinCaseNormalization", || Box::new(cleanup::Au3BuiltinCaseNormalization::new()));
    canonical.self_converging = true;
    DeobfuscationPipeline::new(
        vec![
            TransformerGroup::new(
                "normalize",
                vec![
                    TransformerSpec::new("Au3ExecuteFlattening", || Box::new(normalize::Au3ExecuteFlattening::new())),
                    TransformerSpec::new("Au3IndirectCallRewrite", || Box::new(normalize::Au3IndirectCallRewrite::new())),
                    TransformerSpec::new("Au3DynamicNameFlattening", || Box::new(normalize::Au3DynamicNameFlattening::new())),
                ],
            ),
            TransformerGroup::new(
                "fold",
                vec![
                    TransformerSpec::new("Au3ConstantFolding", || Box::new(fold::Au3ConstantFolding::new())),
                    TransformerSpec::new("Au3ConstantPropagation", || Box::new(fold::Au3ConstantPropagation::new())),
                    TransformerSpec::new("Au3ControlFlowDeflattening", || Box::new(fold::Au3ControlFlowDeflattening::new())),
                ],
            ),
            TransformerGroup::new("emulate", vec![TransformerSpec::new("Au3FunctionEvaluation", || Box::new(cleanup::Au3FunctionEvaluation::new()))]),
            TransformerGroup::new(
                "cleanup",
                vec![
                    TransformerSpec::new("Au3DeadCodeElimination", || Box::new(cleanup::Au3DeadCodeElimination::new())),
                    TransformerSpec::new("Au3UnusedVariableRemoval", || Box::new(cleanup::Au3UnusedVariableRemoval::new())),
                ],
            ),
            TransformerGroup::new("canonicalize", vec![canonical]),
        ],
        &[("fold", &["normalize"]), ("emulate", &["fold"]), ("cleanup", &["emulate"]), ("canonicalize", &["cleanup"])],
        &[("fold", &["normalize", "emulate", "cleanup", "canonicalize"]), ("canonicalize", &[])],
    )
    .expect("the AutoIt3 pipeline is well-formed")
}

/// `deobfuscate`: applies all available deobfuscators to the script. A non-zero `max_steps`
/// bounds the number of change-producing transformer passes. Returns the number of transformer
/// runs that changed the tree.
pub fn deobfuscate(tree: &mut Au3Tree, ast: NodeId, max_steps: usize) -> Result<usize, Stop> {
    if !tree.enter(1) {
        return Err(Stop::Failure(tree.take_failure().unwrap_or(Failure::Recursion)));
    }
    let models = new_cache(tree, ast);
    let mut run = Run::new(max_steps);
    run.models = Some(models.shared());
    let result = pipeline().run(tree, ast, 0, &mut run);
    tree.leave(1);
    result
}
