//! PHP deobfuscation transforms: a port of `refinery.lib.scripts.php.deobfuscation`.
//!
//! Like the module of the reference, this is a skeleton: the pipeline is wired up and carries
//! no passes yet.

pub mod helpers;

use crate::scripts::base::{DeobfuscationPipeline, NodeId, Run, Stop};
use crate::scripts::php::model::{Php, PhpTree};

/// `_pipeline`: no groups.
pub fn pipeline() -> DeobfuscationPipeline<Php> {
    DeobfuscationPipeline::new(Vec::new(), &[], &[]).expect("the PHP pipeline is well-formed")
}

/// `deobfuscate`: applies all available deobfuscators to the script. No passes are registered,
/// so this always reports zero applied transformations.
pub fn deobfuscate(tree: &mut PhpTree, ast: NodeId, max_steps: usize) -> Result<usize, Stop> {
    if !tree.enter(1) {
        return Err(Stop::Failure(tree.take_failure().unwrap_or(crate::scripts::base::Failure::Recursion)));
    }
    let result = pipeline().run(tree, ast, 0, &mut Run::new(max_steps));
    tree.leave(1);
    result
}
