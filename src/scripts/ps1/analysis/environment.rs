//! The environment drive as a storage of its own: a port of
//! `refinery.lib.scripts.ps1.analysis.environment`.

use std::any::Any;
use std::sync::LazyLock;

use crate::scripts::base::analysis::cfg::Flow;
use crate::scripts::base::{pystr, NodeId};
use crate::scripts::ps1::data::named_type;
use crate::scripts::ps1::dotnet::TypeName;
use crate::scripts::ps1::model::{Ps1, Ps1Tree, ScopeModifier};
use crate::scripts::ps1::options::environment_is_preserved;

use super::dataflow::{FlowGraphs, VariableFlow};
use super::model::SemanticModel;
use super::values::{invariant_text, make_string_literal, read};

/// `ENV_DRIVE_TYPE`: the type every value an `$env:` store is converted to.
pub static ENV_DRIVE_TYPE: LazyLock<TypeName> = LazyLock::new(|| named_type("System.String"));

/// The text [`as_the_env_drive_holds`] renders as a literal, without building the literal.
pub fn env_drive_text(tree: &Ps1Tree, value: NodeId) -> Option<String> {
    let held = invariant_text(&read(tree, Some(value)))?;
    if held.is_empty() {
        return None;
    }
    Some(held)
}

/// `as_the_env_drive_holds`: the literal an `$env:` store leaves behind, a fresh node of `tree`.
pub fn as_the_env_drive_holds(tree: &mut Ps1Tree, value: NodeId) -> Option<NodeId> {
    let held = env_drive_text(tree, value)?;
    Some(make_string_literal(tree, &held))
}

/// `stores_the_environment_name`: whether the script stores the environment variable `name`.
pub fn stores_the_environment_name(name: &str, semantic: &SemanticModel) -> bool {
    let key = format!("env:{}", pystr::lower(name));
    if let Some(binding) = semantic.scope(semantic.root_scope).bindings.get(&key) {
        if !semantic.binding(*binding).writes.is_empty() {
            return true;
        }
    }
    semantic.sweeps_over(&key)
}

/// `reads_a_stored_environment_name`: whether `node` reads an `$env:` name the script stores.
pub fn reads_a_stored_environment_name<F: Flow<Ps1> + FlowGraphs>(tree: &Ps1Tree, node: NodeId, flow: &VariableFlow<F>) -> bool {
    for occurrence in tree.walk(node) {
        if !matches!(tree.kind(occurrence), Ps1::Variable { scope: ScopeModifier::Env, .. }) {
            continue;
        }
        if let Some(binding) = flow.semantic.binding_of(occurrence) {
            if !flow.semantic.binding(binding).writes.is_empty() {
                return true;
            }
        }
    }
    false
}

/// `takes_a_read_the_environment_owns`: whether replacing `node` wholesale takes a read of an
/// `$env:` name the script stores with it.
pub fn takes_a_read_the_environment_owns<F: Flow<Ps1> + FlowGraphs>(
    tree: &Ps1Tree,
    node: NodeId,
    flow: Option<&VariableFlow<F>>,
    options: Option<&dyn Any>,
) -> bool {
    let Some(flow) = flow else {
        return false;
    };
    if !environment_is_preserved(options) {
        return false;
    }
    reads_a_stored_environment_name(tree, node, flow)
}
