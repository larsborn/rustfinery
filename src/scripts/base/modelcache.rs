//! The machinery of the per-run analysis model caches: a port of
//! `refinery.lib.scripts.modelcache`.
//!
//! A language builds one cache over the script being transformed and shares it across every
//! transform of a run. The models are rebuilt only after the tree of that script changed, whether
//! a transform announced the change ([`Transformer::mark_changed`](super::Transformer), which
//! calls [`AnalysisCache::invalidate`]) or an edit moved the version of the tree
//! ([`Tree::tree_version`]). A model that declares itself kept ([`KeptSlot`]) is updated from the
//! edits instead of rebuilt, and a kept model derived from another is served composed with the
//! cache serving it.
//!
//! # How the reference is mapped
//!
//! The reference is a base class that finds the slots of a subclass by name (`_SLOTS`,
//! `getattr`, `setattr`). Here the cache of a language is a struct with one typed field
//! `Option<T>` per model and a [`ModelCacheBase`], and it implements [`ModelCache`]: a few
//! required methods tell the base what the reflection told it (the slot names, how to empty the
//! slots, whether one is filled, how to build one by name), and every method of the base class
//! is a provided method of the trait. [`model_slots`](crate::model_slots) writes the required
//! methods for the usual case.
//!
//! | reference | here |
//! |---|---|
//! | `ModelCacheBase.__init__(root, options)` | [`ModelCacheBase::new`], called by the constructor of the cache |
//! | `_SLOTS`, `_ROOT_SLOTS`, `_WARM_SLOTS` | [`ModelCache::slots`], [`ModelCache::declared_root_slots`], [`ModelCache::declared_warm_slots`] |
//! | `_KEPT`, `model_options` | [`ModelCache::kept_slots`], [`ModelCache::model_options`] |
//! | `_lazy(slot, build)` | [`ModelCache::lazy`] / [`ModelCache::try_lazy`]; of a kept slot [`ModelCache::kept`] |
//! | `_derived(slot, build)` | [`ModelCache::derived`] |
//! | `invalidate()`, `_drop(*changed)` | [`ModelCache::invalidate_models`], [`ModelCache::drop_models`] |
//! | `with cache.pinned():` | [`ModelCache::pinned`], [`Shared::pinned`]; the two halves are [`ModelCache::enter_pin`] and [`ModelCache::leave_pin`] |
//! | `warm`, `hold`, `renew`, `beside` | the methods of the same name |
//! | `described`, `read_version`, `pinning` | the methods of the same name |
//! | `_read_whole`, `_served`, `_building` | [`ModelCache::read_whole`], [`ModelCache::served`], [`ModelCache::building`] |
//! | `check_reuse`, `holding` (class attributes) | [`ModelCacheBase::check_reuse`], [`ModelCacheBase::holding`] (per cache) |
//! | `for_transformer(transformer, root)` | [`ModelCache::for_transformer`], which answers a [`Shared`] |
//! | `ForeignPin`, `KeptResultDisagrees`, `RuntimeError` | [`Error::Value`] with the message of the reference; [`ForeignPin::is`], [`KeptResultDisagrees::is`] |
//!
//! Slot names are those of the reference without the leading underscore (`"scopes"` for
//! `_scopes`); the messages put it back.
//!
//! Every method that reads the tree takes it as an argument: the tree is not reachable from a
//! node here. A build receives the cache and the tree, so it can read the other models.
//!
//! The kept store of the reference lives on the root node (`kept_results`); here it is
//! [`Tree::kept_results`], keyed by the [`KeptSlot::key`] of the declaration and the options.
//! What the tree keeps is an `Rc<dyn Any>` (the store is untyped, as in the reference), which is
//! the only place a model is not statically typed. The reference notes every cache that served
//! a kept model in a `WeakSet`, to ask each whether its pin took the model. Here every cache
//! owns the record of what its pin took behind an `Rc`, and the kept entry holds `Weak`
//! references to those records: a cache that is dropped drops its record, and the entry sees
//! that the reference is dead. No cache is kept alive by a kept model and nothing has to be
//! unregistered.
//!
//! # Example
//!
//! A cache with two models, the second built from the first:
//!
//! ```ignore
//! pub struct ToyCache {
//!     base: ModelCacheBase,
//!     names: Option<Rc<Vec<String>>>,
//!     lengths: Option<Rc<Vec<usize>>>,
//! }
//!
//! impl ToyCache {
//!     pub fn names(&mut self, tree: &mut Tree<Toy>) -> Rc<Vec<String>> {
//!         self.lazy(tree, "names", |cache| &mut cache.names, |cache, tree| Rc::new(names_of(tree, cache.root())))
//!     }
//!
//!     pub fn lengths(&mut self, tree: &mut Tree<Toy>) -> Rc<Vec<usize>> {
//!         self.lazy(tree, "lengths", |cache| &mut cache.lengths, |cache, tree| {
//!             let names = cache.names(tree);
//!             Rc::new(names.iter().map(String::len).collect())
//!         })
//!     }
//! }
//!
//! impl ModelCache<Toy> for ToyCache {
//!     crate::model_slots!(Toy; names, lengths);
//!
//!     fn base(&self) -> &ModelCacheBase { &self.base }
//!     fn base_mut(&mut self) -> &mut ModelCacheBase { &mut self.base }
//!     fn create(tree: &Tree<Toy>, root: NodeId, options: Option<Rc<dyn Any>>) -> ToyCache {
//!         ToyCache { base: ModelCacheBase::new(tree, root, options), names: None, lengths: None }
//!     }
//!     // Only `names` reads the tree when it is built.
//!     fn declared_root_slots(&self) -> Option<&'static [&'static str]> { Some(&["names"]) }
//! }
//!
//! impl AnalysisCache for ToyCache {
//!     fn invalidate(&mut self) { self.invalidate_models() }
//!     fn as_any(&mut self) -> &mut dyn Any { self }
//! }
//!
//! // In a transformer:
//! let models = ToyCache::for_transformer(self.state_mut(), tree, node);
//! let lengths = models.with(|cache| cache.lengths(tree));
//! ```

use std::any::Any;
use std::cell::RefCell;
use std::collections::HashMap;
use std::marker::PhantomData;
use std::rc::{Rc, Weak};

use super::tree::{Kind, NodeId, Tree};
use super::visit::{AnalysisCache, SharedCache, TransformerState};
use crate::error::{Error, Result};

/// `Input`: what a kept model is built from, besides the base models it reads: the tree, whose
/// edits the marks show ([`Tree::edited_since`]), the speculation a run may be under, and the
/// options the models of the cache read ([`ModelCache::model_options`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Input {
    Tree,
    Speculation,
    Options,
}

/// The state the tree keeps for a kept slot. A slot whose update changes the model in place
/// keeps a type with interior mutability.
pub type State = Rc<dyn Any>;

/// `ChangeSet`: what a kept model is updated for: every edit of the tree at `root` after the
/// epoch `since`, found through [`Tree::edited_since`] and [`Tree::tree_version`], and `models`,
/// the cache serving the update, through which a model derived from another reads the models
/// it is built over as they now stand.
pub struct ChangeSet<'a, C> {
    pub root: NodeId,
    pub since: u64,
    pub models: &'a mut C,
}

/// `ForeignPin`: the error where a cache reads a kept model that another live cache over the
/// same tree holds under its pin: an update would change the model under the block that holds
/// it.
pub struct ForeignPin;

/// `KeptResultDisagrees`: the error under [`ModelCacheBase::check_reuse`] where a kept model
/// differs from the one a build from scratch makes of the same tree.
pub struct KeptResultDisagrees;

const KEPT_MODEL: &str = "the kept model in slot ";
const FOREIGN_PIN: &str = " is held by the pin of another cache";
const DISAGREES: &str = " differs from one built from scratch";

/// The `repr` of the name the slot has in the reference.
fn spelled(slot: &str) -> String {
    format!("'_{}'", slot)
}

impl ForeignPin {
    pub fn error(slot: &str) -> Error {
        Error::Value(format!("{}{}{}", KEPT_MODEL, spelled(slot), FOREIGN_PIN))
    }

    /// Whether the error is the one of a foreign pin.
    pub fn is(error: &Error) -> bool {
        matches!(error, Error::Value(message) if message.starts_with(KEPT_MODEL) && message.ends_with(FOREIGN_PIN))
    }
}

impl KeptResultDisagrees {
    pub fn error(slot: &str) -> Error {
        Error::Value(format!("{}{}{}", KEPT_MODEL, spelled(slot), DISAGREES))
    }

    /// Whether the error is the one of a kept model that disagrees.
    pub fn is(error: &Error) -> bool {
        matches!(error, Error::Value(message) if message.starts_with(KEPT_MODEL) && message.ends_with(DISAGREES))
    }
}

/// `KeptSlot`: the declaration a model slot makes to be kept across edits instead of being
/// dropped with the others.
///
/// `inputs` names what the model is built from; `update` makes the model of the current tree
/// from the one built at an earlier epoch and the [`ChangeSet`] since then, by changing that
/// model or as a new value; `agree` is the equality under which
/// [`ModelCacheBase::check_reuse`] compares an updated model with one built from scratch.
///
/// Either way the model before the update is dead outside the pin that holds it. An update that
/// fails leaves nothing for a later read: the cache drops the kept model before the error
/// leaves it, and the next read builds one from scratch.
///
/// A model derived from the models of other slots names, as `bases`, what the slot of each of
/// those models updates in place, as a cache serves it. The tree then keeps the state of the
/// derived model, bound to the bases it was last built or updated over (by identity,
/// `Rc::ptr_eq`): a cache that serves another for any of them builds the state from scratch.
/// The serve step of the reference, which composes the model a cache serves from the kept state
/// and that cache, is the last argument of [`ModelCache::derived`], because it is the one step
/// that makes a typed model; `update` and `agree` read states.
///
/// `key` names the declaration: it is what the identity of the `KeptSlot` object is in the
/// reference. Two caches that declare a slot under the same key share the kept model, so the
/// key has to be unique among the declarations made for one tree.
pub struct KeptSlot<K: Kind, C> {
    pub key: &'static str,
    pub inputs: &'static [Input],
    pub update: fn(&mut Tree<K>, State, ChangeSet<'_, C>) -> Result<State>,
    pub agree: fn(&dyn Any, &dyn Any) -> bool,
    pub bases: Option<fn(&mut Tree<K>, &mut C) -> Result<Vec<State>>>,
}

impl<K: Kind, C> Clone for KeptSlot<K, C> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K: Kind, C> Copy for KeptSlot<K, C> {}

/// What the pin of a cache took, by slot.
type Taken = RefCell<HashMap<&'static str, State>>;

fn same(a: &State, b: &State) -> bool {
    std::ptr::eq(Rc::as_ptr(a) as *const (), Rc::as_ptr(b) as *const ())
}

/// `_KeptEntry`: what the tree keeps for a kept slot: its state, the epoch the state describes,
/// the pin record of every cache that served it, held weakly, and the bases the state is bound
/// to, none where the slot names no bases.
struct KeptEntry {
    state: State,
    epoch: u64,
    servers: Rc<RefCell<Vec<Weak<Taken>>>>,
    bases: Vec<State>,
}

impl KeptEntry {
    /// Whether the state is bound to `bases`: as many, each the very object.
    fn stands_over(&self, bases: &[State]) -> bool {
        bases.len() == self.bases.len() && bases.iter().zip(&self.bases).all(|(a, b)| same(a, b))
    }
}

/// The state of `ModelCacheBase` of the reference: the root, the options, the version the
/// models describe, the pin and what it took. The cache of a language owns one and hands it
/// out through [`ModelCache::base`].
pub struct ModelCacheBase {
    root: NodeId,
    /// The options the caller of the run supplied. They are held here rather than per language,
    /// because [`ModelCache::for_transformer`] is the one place a cache is created without a
    /// caller naming them, and takes them off the transformer.
    pub options: Option<Rc<dyn Any>>,
    /// When set, every kept model the cache updates is compared with one built from scratch,
    /// and a difference is the error [`KeptResultDisagrees`]. A class attribute in the
    /// reference, set by its test suite.
    pub check_reuse: bool,
    /// When cleared, a pin is counted and has a version but holds nothing: every read inside a
    /// pinned block is answered by models of the tree as it stands. A kept model read while
    /// the tree stands past the version of the pin is built from scratch and kept by nobody. A
    /// class attribute in the reference, cleared by its test suite.
    pub holding: bool,
    described: u64,
    pins: usize,
    pin_version: Option<u64>,
    taken: Rc<Taken>,
    states: HashMap<&'static str, State>,
    late_fill: Option<&'static str>,
    invalidation_requested: bool,
    beside: HashMap<&'static str, HashMap<String, Rc<dyn Any>>>,
    /// Counts how often the slots were emptied: a value made beside a model that was dropped
    /// while it was made is not kept.
    cleared: u64,
}

impl ModelCacheBase {
    /// `ModelCacheBase.__init__`. The root is normalized here ([`Tree::tree_root`]), because an
    /// edit moves the version of the nodes above its site alone: a cache holding a nested node
    /// as its root would read a version that an edit anywhere else never moves.
    pub fn new<K: Kind>(tree: &Tree<K>, root: NodeId, options: Option<Rc<dyn Any>>) -> ModelCacheBase {
        let root = tree.tree_root(root);
        ModelCacheBase {
            root,
            options,
            check_reuse: false,
            holding: true,
            described: tree.tree_version(root),
            pins: 0,
            pin_version: None,
            taken: Rc::new(RefCell::new(HashMap::new())),
            states: HashMap::new(),
            late_fill: None,
            invalidation_requested: false,
            beside: HashMap::new(),
            cleared: 0,
        }
    }

    /// The root of the tree the models are built from.
    pub fn root(&self) -> NodeId {
        self.root
    }

    /// `described`: the version of the tree the models this cache serves describe: the version
    /// the tree stands at, or inside a pin the version the pin holds the models of.
    pub fn described(&self) -> u64 {
        self.described
    }

    /// `pinning`: whether a block holds the models of this cache now, whether or not its pin
    /// holds anything ([`ModelCacheBase::holding`]).
    pub fn pinning(&self) -> bool {
        self.pins > 0
    }

    /// The options, where they are of the type `T`.
    pub fn options_as<T: 'static>(&self) -> Option<Rc<T>> {
        self.options.clone()?.downcast::<T>().ok()
    }

    fn holds(&self) -> bool {
        self.pins > 0 && self.holding
    }

    /// `_took`: whether the pin of the cache with the record `taken` took `state`, the kept
    /// state of `slot`.
    fn took(taken: &Taken, slot: &str, state: &State) -> bool {
        taken.borrow().get(slot).is_some_and(|held| same(held, state))
    }
}

/// What the accessor of a model answers, for [`model_slots`](crate::model_slots): the model, or
/// the model or an error.
pub trait Filled {
    fn filled(self) -> Result<()>;
}

impl<T: ?Sized> Filled for Rc<T> {
    fn filled(self) -> Result<()> {
        Ok(())
    }
}

impl<T> Filled for Result<T> {
    fn filled(self) -> Result<()> {
        self.map(|_| ())
    }
}

/// The error of [`ModelCache::build_slot`] for a name that is no slot (`AttributeError`).
pub fn no_such_slot(slot: &str) -> Error {
    Error::Value(format!("the cache has no model slot {}", spelled(slot)))
}

/// Writes [`ModelCache::slots`], [`ModelCache::clear_slots`], [`ModelCache::slot_filled`] and
/// [`ModelCache::build_slot`] inside an `impl ModelCache<K> for Cache` block, for a cache that
/// has, for every slot `name`, a field `name: Option<_>` and an accessor
/// `fn name(&mut self, tree: &mut Tree<K>)` that answers an `Rc<_>` or a `Result<_>`:
///
/// ```ignore
/// impl ModelCache<Au3> for Au3ModelCache {
///     crate::model_slots!(Au3; scopes, existence, aliases, propagation, usage);
///     ...
/// }
/// ```
#[macro_export]
macro_rules! model_slots {
    ($kind:ty; $($slot:ident),* $(,)?) => {
        fn slots(&self) -> &'static [&'static str] {
            &[$(stringify!($slot)),*]
        }

        fn clear_slots(&mut self) {
            $(self.$slot = None;)*
        }

        fn slot_filled(&self, slot: &str) -> bool {
            match slot {
                $(stringify!($slot) => self.$slot.is_some(),)*
                _ => false,
            }
        }

        fn build_slot(&mut self, tree: &mut $crate::scripts::base::Tree<$kind>, slot: &str) -> $crate::error::Result<()> {
            match slot {
                $(stringify!($slot) => $crate::scripts::base::modelcache::Filled::filled(self.$slot(tree)),)*
                _ => Err($crate::scripts::base::modelcache::no_such_slot(slot)),
            }
        }
    };
}

/// `ModelCacheBase` as a trait: the version tracking, invalidation and reuse shared by the model
/// cache of every language. The cache of a language implements the required methods and reads
/// each model through [`lazy`](ModelCache::lazy) (or [`kept`](ModelCache::kept),
/// [`derived`](ModelCache::derived)). The slots are dropped together whenever the version of
/// the root moves past the value they were built at, and rebuilt on the next access; dropping
/// them together keeps a derived model consistent with the model it was layered on. A slot
/// declared in [`kept_slots`](ModelCache::kept_slots) is dropped with the others but not lost:
/// the tree keeps it, and its next read, in this cache or in one built later over the same
/// tree, updates it from the edits made since it was built.
pub trait ModelCache<K: Kind>: Sized + 'static {
    // ----------------------------------------------------------------------------------------
    // What the cache of a language tells
    // ----------------------------------------------------------------------------------------

    fn base(&self) -> &ModelCacheBase;

    fn base_mut(&mut self) -> &mut ModelCacheBase;

    /// The cache over `root` under `options`, with every slot empty: the constructor
    /// [`for_transformer`](ModelCache::for_transformer) calls.
    fn create(tree: &Tree<K>, root: NodeId, options: Option<Rc<dyn Any>>) -> Self;

    /// `_SLOTS`: the names of the model slots.
    fn slots(&self) -> &'static [&'static str];

    /// Empties every model slot. Called through the base alone, which also drops what it keeps
    /// beside the slots.
    fn clear_slots(&mut self);

    /// Whether the slot holds a model.
    fn slot_filled(&self, slot: &str) -> bool;

    /// Reads the model of the slot through its accessor, which builds it where the slot is
    /// empty (`getattr(self, slot[1:])`).
    fn build_slot(&mut self, tree: &mut Tree<K>, slot: &str) -> Result<()>;

    /// `_ROOT_SLOTS`: the slots whose build reads the live tree, not only models already built:
    /// the set a pin refuses a late fill of. A model derived from held bases is safe to build
    /// late: it reads those bases and yields the answer of the entry version. `None` reads as
    /// every slot, the conservative default.
    fn declared_root_slots(&self) -> Option<&'static [&'static str]> {
        None
    }

    /// `_WARM_SLOTS`: the subset of the root slots that [`warm`](ModelCache::warm) builds at the
    /// entry of a pin. `None` falls back to the root slots.
    fn declared_warm_slots(&self) -> Option<&'static [&'static str]> {
        None
    }

    /// `_KEPT`: the slots kept across edits rather than dropped with the others, each with its
    /// declaration.
    fn kept_slots(&self) -> Vec<(&'static str, KeptSlot<K, Self>)> {
        Vec::new()
    }

    /// `model_options`: the options the models of this cache read, under which the tree keeps a
    /// kept model whose slot names [`Input::Options`]: a cache under other options is served
    /// another model. A cache whose kept slots read no options names none.
    fn model_options(&self) -> Option<String> {
        None
    }

    /// `_read_whole`: have the model served in the slot read now what it otherwise reads of the
    /// tree when asked. The models of a cache that does not write this read the tree at build
    /// alone.
    fn read_whole(&mut self, _tree: &mut Tree<K>, _slot: &'static str) -> Result<()> {
        Ok(())
    }

    /// `_served`: called where the slot was filled, with a model built, updated or taken from
    /// the tree. Nothing happens here.
    fn served(&mut self, _tree: &mut Tree<K>, _slot: &'static str) {}

    /// `_building`: entered around every build, update and serve of a model. A language whose
    /// computations note what they read builds a model apart from them here. The base enters
    /// nothing.
    fn building<R>(&mut self, tree: &mut Tree<K>, work: impl FnOnce(&mut Self, &mut Tree<K>) -> R) -> R {
        work(self, tree)
    }

    // ----------------------------------------------------------------------------------------
    // What the base does
    // ----------------------------------------------------------------------------------------

    /// The root of the tree the models are built from.
    fn root(&self) -> NodeId {
        self.base().root
    }

    /// `described`: see [`ModelCacheBase::described`].
    fn described(&self) -> u64 {
        self.base().described
    }

    /// `pinning`: see [`ModelCacheBase::pinning`].
    fn pinning(&self) -> bool {
        self.base().pins > 0
    }

    /// `read_version`: the version of the tree a model this cache serves may be asked about: the
    /// one a pin holds the models of, and the one the tree stands at where nothing is held.
    fn read_version(&self, tree: &Tree<K>) -> u64 {
        let base = self.base();
        if base.holds() {
            base.described
        } else {
            tree.tree_version(base.root)
        }
    }

    /// `_root_slots()`: the declared root slots, or every slot.
    fn root_slots(&self) -> &'static [&'static str] {
        self.declared_root_slots().unwrap_or_else(|| self.slots())
    }

    /// `_warm_slots()`: the declared warm slots, or the root slots.
    fn warm_slots(&self) -> &'static [&'static str] {
        self.declared_warm_slots().unwrap_or_else(|| self.root_slots())
    }

    /// `invalidate`: drop every model, at the announcement a transformer makes that the tree
    /// changed. Under a pin the drop is deferred to the outermost exit rather than refused. A
    /// kept model stays with the tree, and its next read updates it from the edits the marks
    /// show. This is what [`AnalysisCache::invalidate`] of the cache calls.
    fn invalidate_models(&mut self) {
        if self.base().holds() {
            self.base_mut().invalidation_requested = true;
            return;
        }
        reset_slots(self);
    }

    /// `_drop(*changed)`: drop every model, at the outermost exit when a pin holds them. A kept
    /// model is not lost, unless it is built from one of the inputs `changed` names, which
    /// discards it.
    fn drop_models(&mut self, tree: &mut Tree<K>, changed: &[Input]) {
        if !changed.is_empty() {
            let discarded: Vec<String> = self
                .kept_slots()
                .iter()
                .filter(|(_, kept)| kept.inputs.iter().any(|input| changed.contains(input)))
                .map(|(_, kept)| kept_prefix(kept.key))
                .collect();
            if !discarded.is_empty() {
                let root = self.base().root;
                tree.kept_results(root).retain(|key, _| !discarded.iter().any(|prefix| key.starts_with(prefix.as_str())));
            }
        }
        self.invalidate_models();
    }

    /// `_ensure_fresh`: drop the models where the tree moved past the version they describe,
    /// unless a pin holds them.
    fn ensure_fresh(&mut self, tree: &Tree<K>) {
        if self.base().holds() {
            return;
        }
        let version = tree.tree_version(self.base().root);
        if version != self.base().described {
            self.base_mut().described = version;
            self.invalidate_models();
        }
    }

    /// `beside`: the value a pass keeps beside the model in `slot` under `key`, made by `make`
    /// where none is kept: what a pass derives from a model is dropped with that model, and
    /// made again from the one that replaces it. A key is read back at the type it was made
    /// with.
    fn beside<T: 'static>(&mut self, tree: &mut Tree<K>, slot: &'static str, key: &str, make: impl FnOnce(&mut Self, &mut Tree<K>) -> T) -> Rc<T> {
        self.ensure_fresh(tree);
        if let Some(value) = self.base().beside.get(slot).and_then(|kept| kept.get(key)) {
            return value.clone().downcast::<T>().unwrap_or_else(|_| panic!("the value beside {} under {:?} is of another type", slot, key));
        }
        let cleared = self.base().cleared;
        let value = Rc::new(make(self, tree));
        if self.base().cleared == cleared {
            self.base_mut().beside.entry(slot).or_default().insert(key.to_string(), value.clone());
        }
        value
    }

    /// `_lazy` of a slot that is not kept: the value memoized in the slot, built through
    /// `build` on the first access after construction or an invalidation. `field` names the
    /// slot: `|cache| &mut cache.scopes`. Every model accessor routes through here, through
    /// [`try_lazy`](ModelCache::try_lazy), [`kept`](ModelCache::kept) or
    /// [`derived`](ModelCache::derived), so freshness is checked and the slot is filled by one
    /// primitive. The first root-reading slot built while a pin holds the cache and the tree
    /// has already moved past the entry of the pin is noted, for the refusal on the outermost
    /// exit.
    fn lazy<T: Clone>(
        &mut self,
        tree: &mut Tree<K>,
        slot: &'static str,
        field: fn(&mut Self) -> &mut Option<T>,
        build: impl FnOnce(&mut Self, &mut Tree<K>) -> T,
    ) -> T {
        match fill(self, tree, slot, field, |cache, tree| Ok(build(cache, tree))) {
            Ok(value) => value,
            Err(_) => unreachable!("a build that cannot fail failed"),
        }
    }

    /// [`lazy`](ModelCache::lazy) with a build that can fail, as one that reads a kept model can;
    /// a failed build leaves the slot empty.
    fn try_lazy<T: Clone>(
        &mut self,
        tree: &mut Tree<K>,
        slot: &'static str,
        field: fn(&mut Self) -> &mut Option<T>,
        build: impl FnOnce(&mut Self, &mut Tree<K>) -> Result<T>,
    ) -> Result<T> {
        fill(self, tree, slot, field, build)
    }

    /// `_lazy` of a kept slot that names no bases: the model the tree keeps for the slot,
    /// updated from the edits since it was built where there were any, or the one `build` makes
    /// where the tree keeps none. Where the slot has no declaration in
    /// [`kept_slots`](ModelCache::kept_slots) this is [`try_lazy`](ModelCache::try_lazy).
    fn kept<S: 'static>(
        &mut self,
        tree: &mut Tree<K>,
        slot: &'static str,
        field: fn(&mut Self) -> &mut Option<Rc<S>>,
        build: impl FnOnce(&mut Self, &mut Tree<K>) -> Result<Rc<S>>,
    ) -> Result<Rc<S>> {
        let build = |cache: &mut Self, tree: &mut Tree<K>| -> Result<State> { Ok(build(cache, tree)? as State) };
        self.derived(tree, slot, field, build, |_, _, state| {
            state.downcast::<S>().unwrap_or_else(|_| panic!("the model kept for the slot {} is of another type", slot))
        })
    }

    /// `_derived`: the model memoized in the kept slot that names bases ([`KeptSlot`]): composed
    /// by `serve` from the state the tree keeps for it, or from the state `build` makes where
    /// the tree keeps none. `serve` runs at every fill of the slot, so that no model, record or
    /// answer of the cache that served the state before survives into the next one.
    fn derived<T: Clone>(
        &mut self,
        tree: &mut Tree<K>,
        slot: &'static str,
        field: fn(&mut Self) -> &mut Option<T>,
        build: impl FnOnce(&mut Self, &mut Tree<K>) -> Result<State>,
        serve: impl FnOnce(&mut Self, &mut Tree<K>, State) -> T,
    ) -> Result<T> {
        fill(self, tree, slot, field, |cache, tree| {
            let declared = cache.kept_slots().into_iter().find(|(name, _)| *name == slot).map(|(_, kept)| kept);
            let state = match declared {
                None => build(cache, tree)?,
                Some(kept) => kept_state(cache, tree, slot, kept, build)?,
            };
            Ok(serve(cache, tree, state))
        })
    }

    /// The first half of `pinned`: enters a pin. Every `Ok` is answered by one
    /// [`leave_pin`](ModelCache::leave_pin); an error leaves no pin behind.
    fn enter_pin(&mut self, tree: &mut Tree<K>) -> Result<()> {
        self.ensure_fresh(tree);
        if self.base().pins == 0 {
            if self.base().holding {
                // `_hold_served`: every model the cache serves reads what it reads of the tree
                // when asked, before the block can edit the tree. Nothing is built here.
                for slot in self.slots() {
                    if self.slot_filled(slot) {
                        self.read_whole(tree, slot)?;
                    }
                }
            }
            let root = self.base().root;
            let base = self.base_mut();
            base.pin_version = Some(tree.tree_version(root));
            *base.taken.borrow_mut() = base.states.clone();
        }
        self.base_mut().pins += 1;
        Ok(())
    }

    /// The second half of `pinned`: leaves a pin. At the outermost exit the models are dropped
    /// when the block changed the tree, and the error is answered where a root-reading model
    /// was first built after the tree had moved past the version the pin was entered at, unless
    /// `block_raised` tells that the block failed already.
    fn leave_pin(&mut self, tree: &mut Tree<K>, block_raised: bool) -> Result<()> {
        self.base_mut().pins -= 1;
        if self.base().pins > 0 {
            return Ok(());
        }
        let version = tree.tree_version(self.base().root);
        let base = self.base_mut();
        let changed = base.invalidation_requested || version != base.described;
        let offender = base.late_fill.take();
        base.described = version;
        base.pin_version = None;
        base.taken.borrow_mut().clear();
        base.invalidation_requested = false;
        if changed {
            self.invalidate_models();
        }
        match offender {
            Some(offender) if !block_raised => Err(Error::Value(format!(
                "the root-reading model in slot {} was built at a tree version past the one the pin was entered at, layering it over models the \
                 pin held from an earlier tree",
                spelled(offender)
            ))),
            _ => Ok(()),
        }
    }

    /// `pinned`: hold the models for the duration of the block: each is still built on first
    /// use, and afterwards the memoized instance is served even as the tree changes underneath
    /// it. On exit the pin is released, and the models are dropped when the block changed the
    /// tree (its version moved past the entry value, or an invalidation was requested while the
    /// pin held), so no stale model outlives the block. A block that changed nothing keeps
    /// them. Pins are counted, so that an inner pin cannot release an outer one.
    ///
    /// The caller must know that its own rewrites cannot make the models it reads more
    /// permissive; see the reference.
    ///
    /// The outermost exit answers an error when a root-reading model was first built after the
    /// tree had moved past the version the pin was entered at
    /// ([`root_slots`](ModelCache::root_slots)): fixing that pass, or warming the model at
    /// entry ([`warm`](ModelCache::warm)), is the response. A block that fails (it answers an
    /// error, or the tree has a failure noted) is not refused on top.
    ///
    /// The block holds the cache mutably. A pass whose cache is the shared one of the pipeline
    /// uses [`Shared::pinned`] instead, which borrows the cache at entry and exit alone.
    fn pinned<R>(&mut self, tree: &mut Tree<K>, block: impl FnOnce(&mut Self, &mut Tree<K>) -> Result<R>) -> Result<R> {
        self.enter_pin(tree)?;
        let result = block(self, tree);
        let raised = result.is_err() || tree.failed();
        let left = self.leave_pin(tree, raised);
        let value = result?;
        left?;
        Ok(value)
    }

    /// `warm`: build the tree-reading models a pinned block reads, at the current tree version:
    /// the warm slots and the slots of `also`. A block that both edits the tree and reads
    /// models calls this at its entry, so no such model is first built after an edit has moved
    /// the tree, the one state the exit of the pin refuses.
    fn warm(&mut self, tree: &mut Tree<K>, also: &[&'static str]) -> Result<()> {
        let slots: Vec<&'static str> = self.warm_slots().iter().chain(also).copied().collect();
        self.hold(tree, &slots)
    }

    /// `hold`: build the models in `slots` at the current tree version, for a block that reads
    /// them across its edits, and have each read what it reads of the tree when asked
    /// ([`read_whole`](ModelCache::read_whole)).
    fn hold(&mut self, tree: &mut Tree<K>, slots: &[&'static str]) -> Result<()> {
        for slot in slots {
            self.build_slot(tree, slot)?;
            self.read_whole(tree, slot)?;
        }
        Ok(())
    }

    /// `renew`: inside the outermost pin, hold the models in `slots` of the current tree, by
    /// default (no slots) the warm set, as leaving the pin and entering it again would: where
    /// the block changed the tree since the pin was entered or last renewed, every held model
    /// is dropped first. The entry version of the pin moves here.
    ///
    /// Outside a pin nothing is held and nothing happens. Under a nested pin it is an error:
    /// the outer holder reads the models it would replace.
    fn renew(&mut self, tree: &mut Tree<K>, slots: &[&'static str]) -> Result<()> {
        if self.base().pins == 0 {
            return Ok(());
        }
        if self.base().pins > 1 {
            return Err(Error::Value("a nested pin cannot renew the models an outer pin holds".into()));
        }
        let version = tree.tree_version(self.base().root);
        self.base_mut().pin_version = Some(version);
        if self.base().invalidation_requested || version != self.base().described {
            reset_slots(self);
            let base = self.base_mut();
            base.described = version;
            base.invalidation_requested = false;
        }
        if slots.is_empty() {
            self.hold(tree, self.warm_slots())
        } else {
            self.hold(tree, slots)
        }
    }

    /// `for_transformer`: the shared cache of the pipeline when one of this exact type is
    /// attached to the transformer (`state.models`) and built over the tree of `root`,
    /// otherwise a fresh cache, stored back in the state so that later lookups within the
    /// lifetime of the transformer reuse it. A fresh cache takes the options the transformer
    /// holds.
    ///
    /// The root is normalized to the tree it belongs to, so a transform that visits a nested
    /// body means the same cache as one that visits the script.
    ///
    /// Not to be called while the shared cache is borrowed (inside [`Shared::with`]).
    fn for_transformer(state: &mut TransformerState, tree: &Tree<K>, root: NodeId) -> Shared<Self>
    where
        Self: AnalysisCache,
    {
        let root = tree.tree_root(root);
        if let Some(shared) = state.models.as_ref().and_then(Shared::<Self>::of) {
            if shared.with(|cache| cache.base().root == root) {
                return shared;
            }
        }
        let shared = Shared::new(Self::create(tree, root, state.options.clone()));
        state.models = Some(shared.shared());
        shared
    }
}

/// `_clear_slots`: empties the slots and drops what the base keeps with them.
fn reset_slots<K: Kind, C: ModelCache<K>>(cache: &mut C) {
    cache.clear_slots();
    let base = cache.base_mut();
    base.states.clear();
    base.beside.clear();
    base.cleared += 1;
}

/// `_fill`.
fn fill<K: Kind, C: ModelCache<K>, T: Clone>(
    cache: &mut C,
    tree: &mut Tree<K>,
    slot: &'static str,
    field: fn(&mut C) -> &mut Option<T>,
    make: impl FnOnce(&mut C, &mut Tree<K>) -> Result<T>,
) -> Result<T> {
    cache.ensure_fresh(tree);
    if let Some(value) = field(cache) {
        return Ok(value.clone());
    }
    let value = cache.building(tree, make)?;
    let base = cache.base();
    if base.holds() && base.late_fill.is_none() && tree.tree_version(base.root) != base.described && cache.root_slots().contains(&slot) {
        cache.base_mut().late_fill = Some(slot);
    }
    *field(cache) = Some(value.clone());
    cache.building(tree, |cache, tree| cache.served(tree, slot));
    Ok(value)
}

/// The start of every key the tree keeps a model of the declaration `key` under.
fn kept_prefix(key: &str) -> String {
    format!("kept:{}\0", key)
}

/// `_kept_key`: the declaration, and the options where the slot reads them.
fn kept_key<K: Kind, C: ModelCache<K>>(cache: &C, kept: &KeptSlot<K, C>) -> String {
    let mut key = kept_prefix(kept.key);
    if kept.inputs.contains(&Input::Options) {
        if let Some(options) = cache.model_options() {
            key.push('\0');
            key.push_str(&options);
        }
    }
    key
}

/// `_kept_state`: the state of the current tree for the kept slot: the one the tree keeps,
/// updated from the edits since it was built where there were any, or one built from scratch
/// where the tree keeps none or keeps one bound to other bases than this cache serves. Kept
/// again with the epoch it describes, the caches serving it and its bases.
///
/// Inside a pin that holds nothing, read while the tree stands past the version of the pin, it
/// is built from scratch and not kept. So is a state derived from base models whose build reads
/// the tree, inside any pin the tree has moved past.
///
/// A state the pin of another live cache took is not updated while that pin lasts. Where pins
/// hold their models, reading it is refused ([`ForeignPin`]); where they hold nothing, a read
/// past the edits since it was kept is answered by a state built from scratch, which nobody
/// keeps.
fn kept_state<K: Kind, C: ModelCache<K>>(
    cache: &mut C,
    tree: &mut Tree<K>,
    slot: &'static str,
    kept: KeptSlot<K, C>,
    build: impl FnOnce(&mut C, &mut Tree<K>) -> Result<State>,
) -> Result<State> {
    let root = cache.base().root;
    {
        let base = cache.base();
        if base.pins > 0
            && Some(tree.tree_version(root)) != base.pin_version
            && (!base.holding || kept.bases.is_some() && cache.root_slots().contains(&slot))
        {
            return build(cache, tree);
        }
    }
    let key = kept_key(cache, &kept);
    let mut epoch = tree.mutation_epoch();
    let bases = match kept.bases {
        None => Vec::new(),
        Some(bases) => bases(tree, cache)?,
    };
    if let Some(pinned) = cache.base().pin_version {
        if !bases.is_empty() && cache.base().pins > 0 && tree.tree_version(root) != pinned {
            epoch = pinned;
        }
    }
    let mut held: Option<Rc<KeptEntry>> = tree.kept_results(root).get(&key).and_then(|entry| entry.clone().downcast::<KeptEntry>().ok());
    if let Some(entry) = &held {
        let moved = tree.tree_version(root) > entry.epoch;
        let own = Rc::as_ptr(&cache.base().taken);
        let foreign = entry
            .servers
            .borrow()
            .iter()
            .filter_map(Weak::upgrade)
            .any(|server| !std::ptr::eq(Rc::as_ptr(&server), own) && ModelCacheBase::took(&server, slot, &entry.state));
        if foreign {
            if cache.base().holding {
                return Err(ForeignPin::error(slot));
            }
            if moved {
                return build(cache, tree);
            }
        }
        if !entry.stands_over(&bases) {
            held = None;
        }
    }
    let (state, servers) = match held {
        None => (build(cache, tree)?, Rc::new(RefCell::new(Vec::new()))),
        Some(entry) => {
            let mut state = entry.state.clone();
            let since = entry.epoch;
            if tree.tree_version(root) > since {
                match (kept.update)(tree, state, ChangeSet { root, since, models: &mut *cache }) {
                    Ok(updated) => state = updated,
                    Err(error) => {
                        tree.kept_results(root).remove(&key);
                        return Err(error);
                    }
                }
                if tree.failed() {
                    // The update raised in the reference: nothing is left for a later read.
                    tree.kept_results(root).remove(&key);
                    return Ok(state);
                }
                if cache.base().check_reuse {
                    let scratch = build(cache, tree)?;
                    if !(kept.agree)(&*state, &*scratch) {
                        tree.kept_results(root).remove(&key);
                        return Err(KeptResultDisagrees::error(slot));
                    }
                }
            }
            (state, entry.servers.clone())
        }
    };
    {
        let own = &cache.base().taken;
        let mut serving = servers.borrow_mut();
        serving.retain(|server| server.strong_count() > 0);
        if !serving.iter().any(|server| std::ptr::eq(server.as_ptr(), Rc::as_ptr(own))) {
            serving.push(Rc::downgrade(own));
        }
    }
    let entry = KeptEntry { state: state.clone(), epoch, servers, bases };
    tree.kept_results(root).insert(key, Rc::new(entry));
    let base = cache.base_mut();
    base.states.insert(slot, state.clone());
    if base.pins > 0 {
        base.taken.borrow_mut().insert(slot, state.clone());
    }
    Ok(state)
}

/// A cache of the type `C` that is shared as the pipeline shares it
/// ([`SharedCache`]): what `for_transformer` answers. The cache is borrowed for the length of
/// one [`with`](Shared::with) and not across the work of a pass, whose
/// [`mark_changed`](super::Transformer::mark_changed) borrows it to invalidate it.
pub struct Shared<C> {
    cache: SharedCache,
    marker: PhantomData<fn() -> C>,
}

impl<C> Clone for Shared<C> {
    fn clone(&self) -> Self {
        Shared { cache: self.cache.clone(), marker: PhantomData }
    }
}

impl<C: AnalysisCache + 'static> Shared<C> {
    pub fn new(cache: C) -> Shared<C> {
        let cache: SharedCache = Rc::new(RefCell::new(cache));
        Shared { cache, marker: PhantomData }
    }

    /// The shared cache as one of the type `C`, where it is one and is not borrowed.
    pub fn of(cache: &SharedCache) -> Option<Shared<C>> {
        let is = cache.try_borrow_mut().ok()?.as_any().is::<C>();
        is.then(|| Shared { cache: cache.clone(), marker: PhantomData })
    }

    /// The cache as the pipeline and the state of a transformer hold it.
    pub fn shared(&self) -> SharedCache {
        self.cache.clone()
    }

    /// Runs `work` with the cache.
    pub fn with<R>(&self, work: impl FnOnce(&mut C) -> R) -> R {
        let mut cache = self.cache.borrow_mut();
        let cache = cache.as_any().downcast_mut::<C>().expect("the shared cache is of the type it was found to be");
        work(cache)
    }

    /// [`ModelCache::pinned`] for a shared cache: the block does not hold the cache, so it may
    /// announce changes ([`mark_changed`](super::Transformer::mark_changed)) and read models
    /// through [`with`](Shared::with).
    pub fn pinned<K: Kind, R>(&self, tree: &mut Tree<K>, block: impl FnOnce(&mut Tree<K>) -> Result<R>) -> Result<R>
    where
        C: ModelCache<K>,
    {
        self.with(|cache| cache.enter_pin(tree))?;
        let result = block(tree);
        let raised = result.is_err() || tree.failed();
        let left = self.with(|cache| cache.leave_pin(tree, raised));
        let value = result?;
        left?;
        Ok(value)
    }
}
