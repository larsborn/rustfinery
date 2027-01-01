//! VBA deobfuscation transforms: a port of `refinery.lib.scripts.vba.deobfuscation`.

pub mod accumulator;
pub mod builtins;
pub mod constants;
pub mod deadcode;
pub mod emulator;
pub mod helpers;
pub mod names;
pub mod simplify;

use crate::scripts::base::{DeobfuscationPipeline, NodeId, Run, Stop, TransformerGroup, TransformerSpec};
use crate::scripts::vba::model::{Vba, VbaTree};

/// The pipeline of the reference: the group `fold` iterates until stable, and the group
/// `evaluate` runs once `fold` is stable.
pub fn pipeline() -> DeobfuscationPipeline<Vba> {
    DeobfuscationPipeline::new(
        vec![
            TransformerGroup::new(
                "fold",
                vec![
                    TransformerSpec::new("VbaSimplifications", || Box::new(simplify::VbaSimplifications::new())),
                    TransformerSpec::new("VbaStringAccumulatorFolding", || Box::new(accumulator::VbaStringAccumulatorFolding::new())),
                    TransformerSpec::new("VbaConstantInlining", || Box::new(constants::VbaConstantInlining::new())),
                    TransformerSpec::new("VbaDeadVariableRemoval", || Box::new(deadcode::VbaDeadVariableRemoval::new())),
                    TransformerSpec::new("VbaEmptyProcedureRemoval", || Box::new(deadcode::VbaEmptyProcedureRemoval::new())),
                ],
            ),
            TransformerGroup::new(
                "evaluate",
                vec![TransformerSpec::new("VbaFunctionEvaluator", || Box::new(emulator::VbaFunctionEvaluator::new()))],
            ),
        ],
        &[("evaluate", &["fold"])],
        &[],
    )
    .expect("the VBA pipeline is well-formed")
}

/// `deobfuscate`: applies all available deobfuscators to the module. Returns the number of
/// transformer runs that changed the tree.
pub fn deobfuscate(tree: &mut VbaTree, ast: NodeId, max_steps: usize) -> Result<usize, Stop> {
    if !tree.enter(1) {
        return Err(Stop::Failure(tree.take_failure().unwrap_or(crate::scripts::base::Failure::Recursion)));
    }
    let result = pipeline().run(tree, ast, 0, &mut Run::new(max_steps));
    tree.leave(1);
    result
}
