//! The foundation shared by every script deobfuscator: a port of `refinery.lib.scripts`
//! (`__init__.py`, `pipeline.py`, `modelcache.py`, `unitpass.py`, `analysis/units.py`). See `README.md` in this directory for
//! the design, for how to add a language, and for what is not ported.

pub mod analysis;
pub mod modelcache;
pub mod pipeline;
pub mod pynum;
pub mod pystr;
pub mod synth;
pub mod tree;
mod unitables;
pub mod unitpass;
pub mod units;
pub mod visit;

pub use modelcache::{ChangeSet, ForeignPin, Input, KeptResultDisagrees, KeptSlot, ModelCache, ModelCacheBase, Shared};
pub use pipeline::{DeobfuscationPipeline, GroupRunRecords, PassRecords, PipelineObserver, Run, Stop, TransformerGroup, TransformerSpec};
pub use synth::SynthBuffer;
pub use tree::{
    BodyEdit, ChildField, EditJournal, Failure, Kind, ListIndex, ListRemoval, Node, NodeId, Place, Slot, SlotKind, SlotMut, Tree, TupleItem,
    Tuples, Undo, Walk, TREE_RECURSION_DEPTH,
};
pub use unitpass::{unit_visit, Due, Looks, Reach, SharedLooks, UnitState, UnitTransformer};
pub use visit::{framed, generic_visit, AnalysisCache, SharedCache, Transformer, TransformerState};

#[cfg(test)]
mod tests;
