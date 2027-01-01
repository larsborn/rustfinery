//! The analyses of the PowerShell deobfuscator: a port of `refinery.lib.scripts.ps1.analysis`.

pub mod aliasdef;
pub mod arguments;
pub mod assignment;
pub mod binding;
pub mod blocks;
pub mod cache;
pub mod callgraph;
pub mod calls;
pub mod commands;
pub mod cfg;
pub mod dataflow;
pub mod dispatch;
pub mod dominance;
pub mod effects;
pub mod environment;
pub mod errorstate;
pub mod faults;
pub mod handoff;
pub mod handlers;
pub mod identity;
pub mod listing;
pub mod model;
pub mod mutation;
pub mod naming;
pub mod objects;
pub mod opaque;
pub mod raising;
pub mod separator;
pub mod session;
pub mod textops;
pub mod values;
pub mod variable_types;
pub mod world;
pub mod worldflow;

// The re-exports of `refinery.lib.scripts.ps1.analysis.__init__` (`__all__`).
pub use cache::{model_cache, Ps1ModelCache};
pub use effects::{is_side_effect_free, statement_effect, StatementEffect};
pub use model::{
    build_semantic_model, declares_binding, is_assignment_write_target, is_substitutable_position, is_write_occurrence, occurrence_role,
    replaces_value, Binding, OccurrenceRole, Scope, ScopeKind, SemanticModel,
};
