// The replay of the first section of `conformance/tools/scripts_base_vectors.py`: model caches
// (`base::modelcache`) and unit passes (`base::unitpass`) over toy languages. Included by
// `tests/scripts_base.rs`.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use rustfinery::error::{Error, Result};
use rustfinery::scripts::base::modelcache::{ChangeSet, Input, KeptSlot, ModelCache, ModelCacheBase, Shared, State};
use rustfinery::scripts::base::units::{UnitRule, UnitTree};
use rustfinery::scripts::base::{
    generic_visit, unit_visit, AnalysisCache, Due, Failure, Looks, NodeId, SharedCache, Transformer, TransformerState, Tree, UnitState,
    UnitTransformer,
};
use serde_json::{json, Value as Json};

use super::{rows, verbose};

rustfinery::script_nodes! {
    pub enum SK {
        Script = "Script" (program) { #[child] body: Vec<NodeId> },
        Leaf = "Leaf" { name: String },
        ToyProgram = "ToyProgram" (program) { #[child] body: Vec<NodeId> },
        ToyIdent = "ToyIdent" { name: String },
        ToyFn = "ToyFn" { name: String, #[child] ident: Option<NodeId>, #[child] body: Vec<NodeId> },
        ToyBlock = "ToyBlock" { #[child] body: Vec<NodeId> },
        ToyLeaf = "ToyLeaf" { name: String },
        ToyPair = "ToyPair" { #[child] left: Option<NodeId>, #[child] right: Option<NodeId> },
    }
}

type T = Tree<SK>;

// ----------------------------------------------------------------------------------------------
// Model caches
// ----------------------------------------------------------------------------------------------

thread_local! {
    static LOG: RefCell<Vec<Json>> = const { RefCell::new(Vec::new()) };
    static FAILING: Cell<bool> = const { Cell::new(false) };
    static LISTING_FAILS: Cell<bool> = const { Cell::new(false) };
    static HOLDING: Cell<bool> = const { Cell::new(true) };
    static CHECK_REUSE: Cell<bool> = const { Cell::new(false) };
}

fn log(entry: Json) {
    LOG.with(|l| l.borrow_mut().push(entry));
}

/// A toy exception of the generator: the class name, and no message.
fn toy_error(class: &str) -> Error {
    Error::Value(format!("!{}", class))
}

fn base_for(tree: &T, root: NodeId, options: Option<Rc<dyn Any>>) -> ModelCacheBase {
    let mut base = ModelCacheBase::new(tree, root, options);
    base.holding = HOLDING.with(Cell::get);
    base.check_reuse = CHECK_REUSE.with(Cell::get);
    base
}

fn names_of(tree: &T, root: NodeId) -> Vec<String> {
    tree.walk_in_order(root)
        .into_iter()
        .filter_map(|n| match tree.kind(n) {
            SK::Leaf { name } => Some(name.clone()),
            _ => None,
        })
        .collect()
}

fn body_of(tree: &T, node: NodeId) -> Vec<NodeId> {
    match tree.kind(node) {
        SK::Script { body } | SK::ToyProgram { body } | SK::ToyBlock { body } | SK::ToyFn { body, .. } => body.clone(),
        _ => Vec::new(),
    }
}

fn edited(tree: &T, root: NodeId, since: u64) -> Json {
    let body = body_of(tree, root);
    json!(tree
        .edited_since(root, since)
        .into_iter()
        .map(|n| if n == root {
            "root".to_string()
        } else {
            match body.iter().position(|&b| b == n) {
                Some(k) => format!("#{}", k),
                None => "?".to_string(),
            }
        })
        .collect::<Vec<_>>())
}

fn build_names(slot: &str, tree: &T, root: NodeId) -> Rc<Vec<String>> {
    log(json!(["build", slot]));
    Rc::new(names_of(tree, root))
}

fn agree_names(a: &dyn Any, b: &dyn Any) -> bool {
    a.downcast_ref::<Vec<String>>() == b.downcast_ref::<Vec<String>>()
}

fn ptr<X: ?Sized>(rc: &Rc<X>) -> usize {
    Rc::as_ptr(rc) as *const () as usize
}

/// What a cache of the generator answers to the operations of a scenario.
trait ToyCache: ModelCache<SK> + AnalysisCache {
    fn class(&self) -> &'static str;
    /// `getattr(cache, slot)`: the value as JSON and its identity.
    fn read(&mut self, tree: &mut T, slot: &str) -> Result<(Json, usize)>;
}

#[derive(Clone, Copy, PartialEq)]
enum NamesVariant {
    Names,
    Stale,
    Failing,
    FailHold,
    HoldAssumed,
}

struct NamesCache {
    base: ModelCacheBase,
    variant: NamesVariant,
    names: Option<Rc<Vec<String>>>,
    assumed_names: Option<Rc<Vec<String>>>,
}

fn update_names(tree: &mut T, _old: State, changes: ChangeSet<'_, NamesCache>) -> Result<State> {
    log(json!(["update", "names", edited(tree, changes.root, changes.since)]));
    Ok(Rc::new(names_of(tree, changes.root)))
}

fn update_assumed(tree: &mut T, _old: State, changes: ChangeSet<'_, NamesCache>) -> Result<State> {
    log(json!(["update", "assumed_names", edited(tree, changes.root, changes.since)]));
    Ok(Rc::new(names_of(tree, changes.root)))
}

fn update_nothing(tree: &mut T, old: State, changes: ChangeSet<'_, NamesCache>) -> Result<State> {
    log(json!(["update", "names", edited(tree, changes.root, changes.since)]));
    Ok(old)
}

fn update_or_fail(tree: &mut T, _old: State, changes: ChangeSet<'_, NamesCache>) -> Result<State> {
    if FAILING.with(Cell::get) {
        return Err(toy_error("UpdateFailed"));
    }
    log(json!(["update", "names", edited(tree, changes.root, changes.since)]));
    Ok(Rc::new(names_of(tree, changes.root)))
}

impl NamesCache {
    fn new(tree: &T, root: NodeId, variant: NamesVariant) -> NamesCache {
        NamesCache { base: base_for(tree, root, None), variant, names: None, assumed_names: None }
    }

    fn names(&mut self, tree: &mut T) -> Result<Rc<Vec<String>>> {
        self.kept(tree, "names", |c| &mut c.names, |c, tree| Ok(build_names("names", tree, c.root())))
    }

    fn assumed_names(&mut self, tree: &mut T) -> Result<Rc<Vec<String>>> {
        self.kept(tree, "assumed_names", |c| &mut c.assumed_names, |c, tree| Ok(build_names("assumed_names", tree, c.root())))
    }
}

impl ModelCache<SK> for NamesCache {
    rustfinery::model_slots!(SK; names, assumed_names);

    fn base(&self) -> &ModelCacheBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut ModelCacheBase {
        &mut self.base
    }

    fn create(tree: &T, root: NodeId, _options: Option<Rc<dyn Any>>) -> Self {
        NamesCache::new(tree, root, NamesVariant::Names)
    }

    fn kept_slots(&self) -> Vec<(&'static str, KeptSlot<SK, Self>)> {
        let names = |key, update| KeptSlot { key, inputs: &[Input::Tree], update, agree: agree_names, bases: None };
        match self.variant {
            NamesVariant::Stale => vec![("names", names("stale.names", update_nothing))],
            NamesVariant::Failing => vec![("names", names("failing.names", update_or_fail))],
            _ => vec![
                ("names", names("names.names", update_names)),
                (
                    "assumed_names",
                    KeptSlot {
                        key: "names.assumed_names",
                        inputs: &[Input::Tree, Input::Speculation],
                        update: update_assumed,
                        agree: agree_names,
                        bases: None,
                    },
                ),
            ],
        }
    }

    fn read_whole(&mut self, tree: &mut T, slot: &'static str) -> Result<()> {
        match self.variant {
            NamesVariant::FailHold => Err(toy_error("HoldFailed")),
            NamesVariant::HoldAssumed if slot == "names" => self.assumed_names(tree).map(|_| ()),
            _ => Ok(()),
        }
    }
}

impl AnalysisCache for NamesCache {
    fn invalidate(&mut self) {
        self.invalidate_models()
    }

    fn as_any(&mut self) -> &mut dyn Any {
        self
    }
}

impl ToyCache for NamesCache {
    fn class(&self) -> &'static str {
        match self.variant {
            NamesVariant::Names => "NamesCache",
            NamesVariant::Stale => "StaleCache",
            NamesVariant::Failing => "FailingCache",
            NamesVariant::FailHold => "FailHoldCache",
            NamesVariant::HoldAssumed => "HoldAssumedCache",
        }
    }

    fn read(&mut self, tree: &mut T, slot: &str) -> Result<(Json, usize)> {
        let value = match slot {
            "names" => self.names(tree)?,
            "assumed_names" => self.assumed_names(tree)?,
            other => return Err(rustfinery::scripts::base::modelcache::no_such_slot(other)),
        };
        Ok((json!(*value), keep(value)))
    }
}

struct OptionsCache {
    base: ModelCacheBase,
    names: Option<Rc<Vec<String>>>,
}

fn options_text(cache: &OptionsCache) -> Option<String> {
    cache.base.options_as::<Option<String>>().and_then(|o| (*o).clone())
}

fn update_under(tree: &mut T, old: State, changes: ChangeSet<'_, OptionsCache>) -> Result<State> {
    log(json!(["update", "names", edited(tree, changes.root, changes.since)]));
    let old = old.downcast::<Vec<String>>().unwrap();
    let mut new = vec![old[0].clone()];
    new.extend(names_of(tree, changes.root));
    Ok(Rc::new(new))
}

impl OptionsCache {
    fn names(&mut self, tree: &mut T) -> Result<Rc<Vec<String>>> {
        self.kept(
            tree,
            "names",
            |c| &mut c.names,
            |c, tree| {
                log(json!(["build", "names"]));
                let mut value = vec![options_text(c).unwrap_or_else(|| "None".into())];
                value.extend(names_of(tree, c.root()));
                Ok(Rc::new(value))
            },
        )
    }
}

impl ModelCache<SK> for OptionsCache {
    rustfinery::model_slots!(SK; names);

    fn base(&self) -> &ModelCacheBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut ModelCacheBase {
        &mut self.base
    }

    fn create(tree: &T, root: NodeId, options: Option<Rc<dyn Any>>) -> Self {
        OptionsCache { base: base_for(tree, root, options), names: None }
    }

    fn kept_slots(&self) -> Vec<(&'static str, KeptSlot<SK, Self>)> {
        vec![(
            "names",
            KeptSlot { key: "options.names", inputs: &[Input::Tree, Input::Options], update: update_under, agree: agree_names, bases: None },
        )]
    }

    fn model_options(&self) -> Option<String> {
        options_text(self)
    }
}

impl AnalysisCache for OptionsCache {
    fn invalidate(&mut self) {
        self.invalidate_models()
    }

    fn as_any(&mut self) -> &mut dyn Any {
        self
    }
}

impl ToyCache for OptionsCache {
    fn class(&self) -> &'static str {
        "OptionsCache"
    }

    fn read(&mut self, tree: &mut T, slot: &str) -> Result<(Json, usize)> {
        if slot != "names" {
            return Err(rustfinery::scripts::base::modelcache::no_such_slot(slot));
        }
        let value = self.names(tree)?;
        Ok((json!(*value), keep(value)))
    }
}

struct UnkeptCache {
    base: ModelCacheBase,
    names: Option<Rc<Vec<String>>>,
}

impl UnkeptCache {
    fn names(&mut self, tree: &mut T) -> Rc<Vec<String>> {
        self.lazy(tree, "names", |c| &mut c.names, |c, tree| build_names("names", tree, c.root()))
    }
}

impl ModelCache<SK> for UnkeptCache {
    rustfinery::model_slots!(SK; names);

    fn base(&self) -> &ModelCacheBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut ModelCacheBase {
        &mut self.base
    }

    fn create(tree: &T, root: NodeId, options: Option<Rc<dyn Any>>) -> Self {
        UnkeptCache { base: base_for(tree, root, options), names: None }
    }
}

impl AnalysisCache for UnkeptCache {
    fn invalidate(&mut self) {
        self.invalidate_models()
    }

    fn as_any(&mut self) -> &mut dyn Any {
        self
    }
}

impl ToyCache for UnkeptCache {
    fn class(&self) -> &'static str {
        "UnkeptCache"
    }

    fn read(&mut self, tree: &mut T, slot: &str) -> Result<(Json, usize)> {
        if slot != "names" {
            return Err(rustfinery::scripts::base::modelcache::no_such_slot(slot));
        }
        let value = self.names(tree);
        Ok((json!(*value), keep(value)))
    }
}

struct Listing {
    names: RefCell<Vec<String>>,
}

struct Lengths {
    listing: Rc<Listing>,
    lengths: Vec<usize>,
}

struct Served {
    lengths: Vec<usize>,
    record: Option<String>,
}

struct DerivedCache {
    base: ModelCacheBase,
    wrong: bool,
    record: Option<String>,
    listing: Option<Rc<Listing>>,
    lengths: Option<Rc<Served>>,
}

fn lengths_of(listing: Rc<Listing>) -> Lengths {
    let lengths = listing.names.borrow().iter().map(|n| n.chars().count()).collect();
    Lengths { listing, lengths }
}

fn update_listing(tree: &mut T, state: State, changes: ChangeSet<'_, DerivedCache>) -> Result<State> {
    if LISTING_FAILS.with(Cell::get) {
        return Err(toy_error("UpdateFailed"));
    }
    log(json!(["update", "listing", edited(tree, changes.root, changes.since)]));
    let listing = state.clone().downcast::<Listing>().unwrap();
    *listing.names.borrow_mut() = names_of(tree, changes.root);
    Ok(state)
}

fn update_lengths(tree: &mut T, _state: State, changes: ChangeSet<'_, DerivedCache>) -> Result<State> {
    let listing = changes.models.listing(tree)?;
    log(json!(["update", "lengths", edited(tree, changes.root, changes.since)]));
    Ok(Rc::new(lengths_of(listing)))
}

fn update_lengths_wrongly(_tree: &mut T, state: State, _changes: ChangeSet<'_, DerivedCache>) -> Result<State> {
    Ok(state)
}

fn over_the_listing(tree: &mut T, cache: &mut DerivedCache) -> Result<Vec<State>> {
    Ok(vec![cache.listing(tree)? as State])
}

fn agree_listing(a: &dyn Any, b: &dyn Any) -> bool {
    // `Listing` is compared by identity (`eq=False`).
    std::ptr::eq(a as *const dyn Any as *const (), b as *const dyn Any as *const ())
}

fn agree_lengths(a: &dyn Any, b: &dyn Any) -> bool {
    let (a, b) = (a.downcast_ref::<Lengths>().unwrap(), b.downcast_ref::<Lengths>().unwrap());
    Rc::ptr_eq(&a.listing, &b.listing) && a.lengths == b.lengths
}

include!("scenarios.rs");
include!("units.rs");
