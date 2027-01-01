//! The per-run model cache: a port of `refinery.lib.scripts.au3.analysis.cache`, built on
//! [`ModelCache`] of the base.

use std::any::Any;
use std::rc::Rc;

use super::aliases::{build_alias_model, Au3AliasModel};
use super::existence::{build_existence_model, call_target, parse_payload, Au3ExistenceModel, Au3ProbeMemo};
use super::propagation::{build_propagation_model, Au3PropagationModel};
use super::scopes::{build_scope_model, Au3ScopeModel};
use super::usage::{build_usage_model, callee_census, Au3UsageModel, ERROR_MACROS};
use super::values::{literal_value, to_string, Functions, Kind};
use crate::scripts::au3::ast;
use crate::scripts::au3::model::*;
use crate::scripts::base::modelcache::{ModelCache, ModelCacheBase, Shared};
use crate::scripts::base::{pystr, AnalysisCache, NodeId, Tree, TransformerState};

/// `Au3ModelCache`.
pub struct Au3ModelCache {
    base: ModelCacheBase,
    scopes: Option<Rc<Au3ScopeModel>>,
    existence: Option<Rc<Au3ExistenceModel>>,
    aliases: Option<Rc<Au3AliasModel>>,
    propagation: Option<Rc<Au3PropagationModel>>,
    usage: Option<Rc<Au3UsageModel>>,
    /// The probes of the census, remembered for the whole run.
    probes: Au3ProbeMemo,
}

impl Au3ModelCache {
    pub fn scopes(&mut self, tree: &mut Au3Tree) -> Rc<Au3ScopeModel> {
        self.lazy(tree, "scopes", |c| &mut c.scopes, |cache, tree| framed_build(tree, |tree| Rc::new(build_scope_model(tree, cache.root()))))
    }

    pub fn existence(&mut self, tree: &mut Au3Tree) -> Rc<Au3ExistenceModel> {
        self.lazy(tree, "existence", |c| &mut c.existence, |cache, tree| framed_build(tree, |tree| {
            let scopes = cache.scopes(tree);
            let root = cache.root();
            Rc::new(build_existence_model(tree, root, &scopes, &mut cache.probes))
        }))
    }

    pub fn aliases(&mut self, tree: &mut Au3Tree) -> Rc<Au3AliasModel> {
        self.lazy(tree, "aliases", |c| &mut c.aliases, |cache, tree| framed_build(tree, |tree| {
            let scopes = cache.scopes(tree);
            let propagation = cache.propagation(tree);
            Rc::new(build_alias_model(tree, cache.root(), &scopes, &propagation.summaries))
        }))
    }

    pub fn propagation(&mut self, tree: &mut Au3Tree) -> Rc<Au3PropagationModel> {
        self.lazy(tree, "propagation", |c| &mut c.propagation, |cache, tree| framed_build(tree, |tree| {
            let scopes = cache.scopes(tree);
            let existence = cache.existence(tree);
            Rc::new(build_propagation_model(tree, cache.root(), &scopes, &existence))
        }))
    }

    pub fn usage(&mut self, tree: &mut Au3Tree) -> Rc<Au3UsageModel> {
        self.lazy(tree, "usage", |c| &mut c.usage, |cache, tree| framed_build(tree, |tree| {
            let scopes = cache.scopes(tree);
            let propagation = cache.propagation(tree);
            Rc::new(build_usage_model(tree, cache.root(), &scopes, &propagation.summaries))
        }))
    }

    /// `entry_is_open`: whether the root runs from its own top-level statements.
    pub fn entry_is_open(&mut self, tree: &mut Au3Tree) -> bool {
        // The property is a frame of the reference.
        if !tree.enter(1) {
            return false;
        }
        let result = self.entry_is_open_inner(tree);
        tree.leave(1);
        result
    }

    fn entry_is_open_inner(&mut self, tree: &mut Au3Tree) -> bool {
        if self.scopes(tree).holds_an_include {
            return false;
        }
        if self.usage(tree).holds_unread_include() {
            return false;
        }
        let root = self.root();
        tree.body(root).iter().any(|statement| {
            !matches!(
                tree.kind(*statement),
                Au3::VariableDeclaration { .. } | Au3::EnumDeclaration { .. } | Au3::FunctionDeclaration { .. } | Au3::Directive { .. }
            )
        })
    }

    /// `may_read_error_state`: whether the script may read `@error` or `@extended`.
    pub fn may_read_error_state(&mut self, tree: &mut Au3Tree) -> bool {
        // The property is a frame of the reference.
        if !tree.enter(1) {
            return false;
        }
        let result = self.may_read_error_state_inner(tree);
        tree.leave(1);
        result
    }

    fn may_read_error_state_inner(&mut self, tree: &mut Au3Tree) -> bool {
        let usage = self.usage(tree);
        let root = self.root();
        let census = callee_census(tree, root, &usage.functions, usage.unparsed.values());
        if census.reads_error_macros || census.computed_callee {
            return true;
        }
        if self.scopes(tree).holds_an_include || usage.holds_unread_include() {
            return true;
        }
        if usage.unparsed.values().any(|facts| facts.identifiers.contains("execute")) {
            return true;
        }
        let functions: Functions = usage.functions.keys().cloned().collect();
        for node in tree.walk(root) {
            if tree.is_call(node) && call_may_read_error_state(tree, node, &usage.functions, &functions) {
                return true;
            }
        }
        false
    }
}

/// `_call_may_read_error_state`.
fn call_may_read_error_state(tree: &mut Au3Tree, call: NodeId, functions: &std::collections::HashMap<String, NodeId>, names: &Functions) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let result = (|| {
        let Au3::Call { callee: callee_node, arguments } = tree.kind(call).clone() else { return false };
        let Some(callee) = ast::direct_callee_name(tree, call).map(str::to_string) else {
            return !ast::unwrap_parens(tree, callee_node).is_some_and(|c| matches!(tree.kind(c), Au3::MemberAccess { .. }));
        };
        if functions.contains_key(&callee) {
            return false;
        }
        if callee == "execute" {
            if arguments.len() != 1 {
                return true;
            }
            return !payload_free_of_error_state(tree, Some(arguments[0]), functions, names);
        }
        if callee == "call" {
            let name = literal_value(tree, arguments.first().copied(), names, None);
            let spelling = match &name {
                Some(value) if value.kind() == Kind::String => to_string(value).map(|t| t.iter().collect::<String>()),
                _ => None,
            };
            let Some(spelling) = spelling else { return true };
            let tail = if arguments.is_empty() { &[][..] } else { &arguments[1..] };
            let Some(target) = call_target(tree, &spelling, tail, names) else { return true };
            if target != "execute" {
                return false;
            }
            return !payload_free_of_error_state(tree, arguments.get(1).copied(), functions, names);
        }
        false
    })();
    tree.leave(1);
    result
}

/// `_payload_free_of_error_state`.
fn payload_free_of_error_state(tree: &mut Au3Tree, argument: Option<NodeId>, functions: &std::collections::HashMap<String, NodeId>, names: &Functions) -> bool {
    if !tree.enter(1) {
        return false;
    }
    let result = (|| {
        let Some(argument) = argument else { return false };
        let Some(literal) = ast::unwrap_parens(tree, Some(argument)) else { return false };
        let Some(value) = tree.string_value(literal).map(str::to_string) else { return false };
        let Some(expression) = parse_payload(tree, argument, &value) else { return pystr::strip(&value).is_empty() };
        for node in tree.walk(expression) {
            match tree.kind(node) {
                Au3::Macro { name, .. } if ERROR_MACROS.contains(&name.as_str()) => return false,
                Au3::Call { .. } => {
                    if call_may_read_error_state(tree, node, functions, names) {
                        return false;
                    }
                }
                _ => {}
            }
        }
        true
    })();
    tree.leave(1);
    result
}

/// A build under the frames of the reference: the property, `_lazy`, `_fill` and the lambda.
/// After a `RecursionError` the model is empty; the tree holds the failure.
fn framed_build<T: Default>(tree: &mut Au3Tree, build: impl FnOnce(&mut Au3Tree) -> Rc<T>) -> Rc<T> {
    if !tree.enter(4) {
        return Rc::new(T::default());
    }
    let model = build(tree);
    tree.leave(4);
    model
}

impl ModelCache<Au3> for Au3ModelCache {
    crate::model_slots!(Au3; scopes, existence, aliases, propagation, usage);

    fn base(&self) -> &ModelCacheBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut ModelCacheBase {
        &mut self.base
    }

    fn create(tree: &Tree<Au3>, root: NodeId, options: Option<Rc<dyn Any>>) -> Au3ModelCache {
        Au3ModelCache {
            base: ModelCacheBase::new(tree, root, options),
            scopes: None,
            existence: None,
            aliases: None,
            propagation: None,
            usage: None,
            probes: Au3ProbeMemo::new(),
        }
    }
}

impl AnalysisCache for Au3ModelCache {
    fn invalidate(&mut self) {
        self.invalidate_models()
    }

    fn as_any(&mut self) -> &mut dyn Any {
        self
    }
}

/// `model_cache`: the shared cache of the pipeline for the root when one is attached to the
/// transformer and built over that same root, otherwise a fresh cache stashed on the
/// transformer.
pub fn model_cache(state: &mut TransformerState, tree: &Au3Tree, root: NodeId) -> Shared<Au3ModelCache> {
    Au3ModelCache::for_transformer(state, tree, root)
}

/// A new cache over the script, as `deobfuscate` hands the pipeline.
pub fn new_cache(tree: &Au3Tree, root: NodeId) -> Shared<Au3ModelCache> {
    Shared::new(Au3ModelCache::create(tree, root, None))
}
