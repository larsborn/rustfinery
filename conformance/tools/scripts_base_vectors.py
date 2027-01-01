"""
Generates differential test vectors for `refinery.lib.scripts.modelcache` and
`refinery.lib.scripts.unitpass`, the two language-independent modules that
`src/scripts/base/modelcache.rs` and `src/scripts/base/unitpass.rs` port.

Neither module can be asked anything without a language, so this script defines two toy
languages, small caches and passes over them, and drives the reference through scripted
sequences of operations. Only the sequences are chosen here; everything that is recorded was
observed on the reference. `tests/scripts_base.rs` defines the same toys on the Rust port,
replays the sequences and compares what it observes.

The output is a JSON lines file with these records:

- `{"kind": "cache", "name", "holding", "check_reuse", "ops": [...], "trace": [...]}`: a sequence
  of operations on model caches over trees of the shape `Script(body=[Leaf(name), ...])`. The
  trace has one entry per operation: `{"r": result, "log": [...], "caches": {...}, "trees": [...],
  "epoch": n}`. The result is a JSON value, or `{"err": [class, message]}`. `log` lists the builds,
  updates and makes the operation caused. `caches` maps the number of every live cache to
  `[described, read_version, pinning]`, `trees` lists the version of every tree, `epoch` is the
  mutation epoch. All versions are relative to the epoch at the start of the scenario.

  The operations:

  - `["tree", [names]]`: a new tree; trees are numbered from zero.
  - `["clone", tree]`: a clone of a tree, as a new tree.
  - `["edit", tree, index, name]`: `set_value` of the name of a leaf.
  - `["new", type, tree, argument, node]`: a new cache; caches are numbered from zero. `node` is
    null for the root or the index of the leaf the cache is constructed over. `argument` is the
    options of an `options` cache and the record of a `derived` one.
  - `["read", cache, slot]`: reads a model. The result is `{"v": value, "id": n}`, where equal
    numbers tell that the very same object was served.
  - `["invalidate", cache]`, `["drop", cache, [inputs]]`.
  - `["enter", cache]`, `["exit", cache, raised]`: the two halves of `pinned`.
  - `["renew", cache, [slots]]`, `["warm", cache, [slots]]`, `["hold", cache, [slots]]`.
  - `["beside", cache, slot, key, read]`: `beside`, with a `make` that reads the slot `read`
    (unless null), logs `["make", key]` and answers how many values were made so far.
  - `["del", cache]`: the cache is dropped.
  - `["set", flag, value]`: the flags `failing` (the update of a `failing` cache raises) and
    `listing_fails` (the update of the listing of a `derived` cache raises).
  - `["tnew", options]`: a new transformer; `["tattach", t, cache]`; `["tmark", t]` calls
    `mark_changed`; `["tfor", t, type, tree, node]` calls `for_transformer` and answers the
    number of the cache it returned.

- `{"kind": "unitpass", "name", "tree", "cfg", "start", "order", "code", "trace", "dump",
  "changed", "error"}`: one run of a unit pass over a toy program. See `UnitToy` below for the
  shape of `tree` and `cfg`.
- `{"kind": "declaration", "walks", "looks_at", "error"}`: what defining a pass raises.
- `{"kind": "frames", "name", "tree", "cfg", "need"}`: the lowest recursion limit, counted from
  the frame that calls `visit`, at which the run does not raise `RecursionError`.

usage: scripts_base_vectors.py [output.jsonl]
       scripts_base_vectors.py analysis [output.jsonl]   (the second section, see below)
"""
from __future__ import annotations

import contextlib
import gc
import json
import operator
import random
import sys

from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple
from unittest import mock

from refinery.lib.scripts import (
    Expression,
    Node,
    Script,
    Statement,
    Transformer,
    _clone_node,
    _remove_from_parent,
    edited_since,
    mutation_epoch,
    set_child_list,
    set_value,
    tree_root,
    tree_version,
)
from refinery.lib.scripts.analysis.units import UnitRule, UnitTree
from refinery.lib.scripts.modelcache import ChangeSet, Input, KeptSlot, ModelCacheBase
from refinery.lib.scripts.unitpass import UnitTransformer

# ----------------------------------------------------------------------------------------------
# Model caches
# ----------------------------------------------------------------------------------------------

LOG: list[list] = []
FLAGS = {'failing': False, 'listing_fails': False}


@dataclass(repr=False, eq=False)
class Leaf(Statement):
    name: str = ''


class UpdateFailed(Exception):
    pass


class HoldFailed(Exception):
    pass


class Boom(Exception):
    pass


def names_of(root: Node) -> tuple[str, ...]:
    return tuple(node.name for node in root.walk_in_order() if isinstance(node, Leaf))


def label_of(root: Node, node: Node) -> str:
    if node is root:
        return 'root'
    for index, leaf in enumerate(root.body):
        if leaf is node:
            return F'#{index}'
    return '?'


def edited(changes: ChangeSet) -> list[str]:
    return [label_of(changes.root, node) for node in edited_since(changes.root, changes.since)]


def build_names(slot: str, root: Node) -> tuple[str, ...]:
    LOG.append(['build', slot])
    return names_of(root)


def updating(slot: str):
    def update(old: tuple[str, ...], changes: ChangeSet) -> tuple[str, ...]:
        LOG.append(['update', slot, edited(changes)])
        return names_of(changes.root)
    return update


def update_nothing(old: tuple[str, ...], changes: ChangeSet) -> tuple[str, ...]:
    LOG.append(['update', 'names', edited(changes)])
    return old


def update_or_fail(old: tuple[str, ...], changes: ChangeSet) -> tuple[str, ...]:
    if FLAGS['failing']:
        raise UpdateFailed
    LOG.append(['update', 'names', edited(changes)])
    return names_of(changes.root)


class NamesCache(ModelCacheBase):

    _SLOTS = ('_names', '_assumed_names')
    _KEPT = {
        '_names': KeptSlot(frozenset({Input.TREE}), updating('names'), operator.eq),
        '_assumed_names': KeptSlot(frozenset({Input.TREE, Input.SPECULATION}), updating('assumed_names'), operator.eq),
    }

    @property
    def names(self) -> tuple[str, ...]:
        return self._lazy('_names', lambda: build_names('names', self.root))

    @property
    def assumed_names(self) -> tuple[str, ...]:
        return self._lazy('_assumed_names', lambda: build_names('assumed_names', self.root))


class StaleCache(NamesCache):
    _KEPT = {'_names': KeptSlot(frozenset({Input.TREE}), update_nothing, operator.eq)}


class FailingCache(NamesCache):
    _KEPT = {'_names': KeptSlot(frozenset({Input.TREE}), update_or_fail, operator.eq)}


class FailHoldCache(NamesCache):

    def _read_whole(self, slot: str) -> None:
        raise HoldFailed


class HoldAssumedCache(NamesCache):

    def _read_whole(self, slot: str) -> None:
        if slot == '_names':
            self.assumed_names


def build_under(options: object, root: Node) -> tuple[str, ...]:
    LOG.append(['build', 'names'])
    return (str(options), *names_of(root))


def update_under(old: tuple[str, ...], changes: ChangeSet) -> tuple[str, ...]:
    LOG.append(['update', 'names', edited(changes)])
    return (old[0], *names_of(changes.root))


class OptionsCache(ModelCacheBase):

    _SLOTS = ('_names',)
    _KEPT = {'_names': KeptSlot(frozenset({Input.TREE, Input.OPTIONS}), update_under, operator.eq)}

    @property
    def model_options(self) -> object:
        return self.options

    @property
    def names(self) -> tuple[str, ...]:
        return self._lazy('_names', lambda: build_under(self.options, self.root))


class UnkeptCache(ModelCacheBase):

    _SLOTS = ('_names',)

    @property
    def names(self) -> tuple[str, ...]:
        return self._lazy('_names', lambda: build_names('names', self.root))


@dataclass(eq=False)
class Listing:
    names: list[str]


@dataclass(frozen=True)
class Lengths:
    listing: Listing
    lengths: tuple[int, ...]


class Served(NamedTuple):
    lengths: tuple[int, ...]
    record: object


def build_listing(root: Node) -> Listing:
    LOG.append(['build', 'listing'])
    return Listing(list(names_of(root)))


def update_listing(listing: Listing, changes: ChangeSet) -> Listing:
    if FLAGS['listing_fails']:
        raise UpdateFailed
    LOG.append(['update', 'listing', edited(changes)])
    listing.names[:] = names_of(changes.root)
    return listing


def lengths_of(listing: Listing) -> Lengths:
    return Lengths(listing, tuple(len(name) for name in listing.names))


def update_lengths(state: Lengths, changes: ChangeSet) -> Lengths:
    listing = changes.models.listing
    LOG.append(['update', 'lengths', edited(changes)])
    return lengths_of(listing)


def update_lengths_wrongly(state: Lengths, changes: ChangeSet) -> Lengths:
    return state


def over_the_listing(models) -> tuple[object, ...]:
    return (models.listing,)


def serve_lengths(state: Lengths, models) -> Served:
    return Served(state.lengths, models.record)


class DerivedCache(ModelCacheBase):

    _SLOTS = ('_listing', '_lengths')
    _KEPT = {
        '_listing': KeptSlot(frozenset({Input.TREE}), update_listing, operator.eq),
        '_lengths': KeptSlot(frozenset({Input.TREE}), update_lengths, operator.eq, bases=over_the_listing, serve=serve_lengths),
    }

    def __init__(self, root: Node, record: object = None):
        self.record = record
        super().__init__(root)

    @property
    def listing(self) -> Listing:
        return self._lazy('_listing', lambda: build_listing(self.root))

    @property
    def lengths(self) -> Served:
        return self._derived('_lengths', self._build_lengths)

    def _build_lengths(self) -> Lengths:
        listing = self.listing
        LOG.append(['build', 'lengths'])
        return lengths_of(listing)


class WrongDerivedCache(DerivedCache):

    _KEPT = {
        '_listing': DerivedCache._KEPT['_listing'],
        '_lengths': KeptSlot(
            frozenset({Input.TREE}), update_lengths_wrongly, operator.eq, bases=over_the_listing, serve=serve_lengths),
    }


class PlainCache(ModelCacheBase):
    """
    The shape of the AutoIt cache: five models that are not kept, two of them built from the tree
    and three from other models.
    """

    _SLOTS = ('_scopes', '_existence', '_aliases', '_propagation', '_usage')
    _ROOT_SLOTS = ('_scopes', '_existence')
    _WARM_SLOTS = ('_scopes',)

    @property
    def scopes(self):
        return self._lazy('_scopes', lambda: build_names('scopes', self.root))

    @property
    def existence(self):
        return self._lazy('_existence', self._build_existence)

    def _build_existence(self):
        scopes = self.scopes
        LOG.append(['build', 'existence'])
        return ('e', len(scopes), ''.join(names_of(self.root)))

    @property
    def propagation(self):
        return self._lazy('_propagation', self._build_propagation)

    def _build_propagation(self):
        scopes = self.scopes
        existence = self.existence
        LOG.append(['build', 'propagation'])
        return ('p', '+'.join(scopes), existence[1])

    @property
    def aliases(self):
        return self._lazy('_aliases', self._build_aliases)

    def _build_aliases(self):
        scopes = self.scopes
        propagation = self.propagation
        LOG.append(['build', 'aliases'])
        return ('a', len(scopes), propagation[1])

    @property
    def usage(self):
        return self._lazy('_usage', self._build_usage)

    def _build_usage(self):
        scopes = self.scopes
        propagation = self.propagation
        LOG.append(['build', 'usage'])
        return ('u', list(reversed(scopes)), propagation[2])


class PlainUnclassifiedCache(PlainCache):
    _ROOT_SLOTS = None
    _WARM_SLOTS = None


CACHE_TYPES = {
    'names': NamesCache,
    'stale': StaleCache,
    'failing': FailingCache,
    'failhold': FailHoldCache,
    'holdassumed': HoldAssumedCache,
    'options': OptionsCache,
    'unkept': UnkeptCache,
    'derived': DerivedCache,
    'wrongderived': WrongDerivedCache,
    'plain': PlainCache,
    'plainu': PlainUnclassifiedCache,
}

SLOTS_OF = {
    'names': ['names', 'assumed_names'],
    'stale': ['names', 'assumed_names'],
    'failing': ['names', 'assumed_names'],
    'failhold': ['names', 'assumed_names'],
    'holdassumed': ['names', 'assumed_names'],
    'options': ['names'],
    'unkept': ['names'],
    'derived': ['listing', 'lengths'],
    'wrongderived': ['listing', 'lengths'],
    'plain': ['scopes', 'existence', 'aliases', 'propagation', 'usage'],
    'plainu': ['scopes', 'existence', 'aliases', 'propagation', 'usage'],
}

INPUTS = {'tree': Input.TREE, 'speculation': Input.SPECULATION, 'options': Input.OPTIONS}


def jsonable(value):
    if isinstance(value, Listing):
        return {'names': list(value.names)}
    if isinstance(value, Served):
        return {'lengths': list(value.lengths), 'record': value.record}
    if isinstance(value, (tuple, list)):
        return [jsonable(item) for item in value]
    return value


def run_cache_scenario(name: str, ops: list, holding: bool = True, check_reuse: bool = False) -> dict:
    LOG.clear()
    for flag in FLAGS:
        FLAGS[flag] = False
    trees: list[Script] = []
    caches: dict[int, ModelCacheBase] = {}
    pins: dict[int, list] = {}
    transformers: list[Transformer] = []
    served: list[object] = []
    made = [0]
    count = [0]
    base = mutation_epoch()
    trace = []

    def norm(version: int) -> int:
        return 0 if version == 0 else version - base

    def token(value: object) -> int:
        for index, known in enumerate(served):
            if known is value:
                return index
        served.append(value)
        return len(served) - 1

    def node_of(tree: int, node) -> Node:
        return trees[tree] if node is None else trees[tree].body[node]

    def add(cache: ModelCacheBase) -> int:
        for index, known in caches.items():
            if known is cache:
                return index
        index = count[0]
        count[0] += 1
        caches[index] = cache
        return index

    def execute(op: list):
        what = op[0]
        if what == 'tree':
            script = Script()
            set_child_list(script, 'body', [Leaf(name=text) for text in op[1]])
            trees.append(script)
            return None
        if what == 'clone':
            trees.append(_clone_node(trees[op[1]]))
            return None
        if what == 'edit':
            set_value(trees[op[1]].body[op[2]], 'name', op[3])
            return None
        if what == 'new':
            _, kind, tree, argument, node = op
            cls = CACHE_TYPES[kind]
            root = node_of(tree, node)
            index = count[0]
            count[0] += 1
            caches[index] = cls(root) if argument is None else cls(root, argument)
            return index
        if what == 'read':
            value = getattr(caches[op[1]], op[2])
            return {'v': jsonable(value), 'id': token(value)}
        if what == 'invalidate':
            caches[op[1]].invalidate()
            return None
        if what == 'drop':
            caches[op[1]]._drop(*(INPUTS[text] for text in op[2]))
            return None
        if what == 'enter':
            manager = caches[op[1]].pinned()
            manager.__enter__()
            pins.setdefault(op[1], []).append(manager)
            return None
        if what == 'exit':
            manager = pins[op[1]].pop()
            if op[2]:
                error = Boom()
                manager.__exit__(Boom, error, None)
            else:
                manager.__exit__(None, None, None)
            return None
        if what in ('renew', 'warm', 'hold'):
            getattr(caches[op[1]], what)(*(F'_{slot}' for slot in op[2]))
            return None
        if what == 'beside':
            _, index, slot, key, read = op
            cache = caches[index]

            def make() -> int:
                if read is not None:
                    getattr(cache, read)
                made[0] += 1
                LOG.append(['make', key])
                return made[0]
            return cache.beside(F'_{slot}', key, make)
        if what == 'del':
            del caches[op[1]]
            pins.pop(op[1], None)
            for transformer in transformers:
                if transformer.models is not None and transformer.models not in caches.values():
                    transformer.models = None
            gc.collect()
            return None
        if what == 'set':
            FLAGS[op[1]] = op[2]
            return None
        if what == 'tnew':
            transformer = Transformer()
            transformer.options = op[1]
            transformers.append(transformer)
            return len(transformers) - 1
        if what == 'tattach':
            transformers[op[1]].models = caches[op[2]]
            return None
        if what == 'tmark':
            transformers[op[1]].mark_changed()
            return None
        if what == 'tfor':
            _, index, kind, tree, node = op
            return add(CACHE_TYPES[kind].for_transformer(transformers[index], node_of(tree, node)))
        raise ValueError(what)

    with mock.patch.object(ModelCacheBase, 'holding', holding), mock.patch.object(ModelCacheBase, 'check_reuse', check_reuse):
        for op in ops:
            LOG.clear()
            try:
                result = execute(op)
            except Exception as error:
                result = {'err': [type(error).__name__, str(error)]}
            trace.append({
                'r': result,
                'log': [list(entry) for entry in LOG],
                'caches': {
                    str(index): [norm(cache.described), norm(cache.read_version), cache.pinning]
                    for index, cache in sorted(caches.items())
                },
                'trees': [norm(tree_version(tree)) for tree in trees],
                'epoch': mutation_epoch() - base,
            })
    caches.clear()
    pins.clear()
    gc.collect()
    return {'kind': 'cache', 'name': name, 'holding': holding, 'check_reuse': check_reuse, 'ops': ops, 'trace': trace}


def written_cache_scenarios():
    """
    The tests of `test/lib/scripts/test_modelcache.py` as sequences, and sequences for what they do
    not reach.
    """
    T = ['tree', ['a', 'b']]
    A = ['tree', ['a']]

    def new(kind, argument=None, tree=0, node=None):
        return ['new', kind, tree, argument, node]

    yield 'kept: a new cache over the same unedited tree serves the kept value', [
        T, new('names'), ['read', 0, 'names'], new('names'), ['read', 1, 'names']], {}
    yield 'kept: after an edit the kept value is updated with the sites edited', [
        T, new('names'), ['read', 0, 'names'], ['edit', 0, 1, 'x'], ['read', 0, 'names']], {}
    yield 'kept: a new cache after an edit updates the kept value', [
        T, new('names'), ['read', 0, 'names'], ['edit', 0, 0, 'x'], new('names'), ['read', 1, 'names']], {}
    yield 'kept: an announcement after an edit keeps the value for an update', [
        A, new('names'), ['read', 0, 'names'], ['tnew', None], ['tattach', 0, 0], ['edit', 0, 0, 'renamed'], ['tmark', 0],
        ['read', 0, 'names']], {}
    yield 'kept: a value held by a pin is updated after the pin', [
        A, new('names'), ['enter', 0], ['read', 0, 'names'], ['edit', 0, 0, 'x'], ['read', 0, 'names'], ['exit', 0, False],
        ['read', 0, 'names']], {}
    yield 'kept: a renewal updates the kept value', [
        A, new('names'), ['enter', 0], ['read', 0, 'names'], ['edit', 0, 0, 'x'], ['renew', 0, ['names']], ['read', 0, 'names'],
        ['exit', 0, False]], {}
    yield 'kept: a change of an input a value does not read keeps the value', [
        A, new('names'), ['read', 0, 'names'], ['read', 0, 'assumed_names'], ['drop', 0, ['speculation']], ['read', 0, 'names'],
        ['read', 0, 'assumed_names'], ['drop', 0, ['speculation']], ['read', 0, 'names'], ['read', 0, 'assumed_names']], {}
    yield 'kept: a clone starts from nothing', [
        A, new('names'), ['read', 0, 'names'], ['clone', 0], new('names', tree=1), ['read', 1, 'names']], {}
    yield 'kept: without the reuse check an update builds nothing from scratch', [
        A, new('stale'), ['read', 0, 'names'], ['edit', 0, 0, 'x'], ['read', 0, 'names']], {}
    yield 'one: a cache reading a kept value another cache holds under its pin is refused', [
        A, new('names'), ['enter', 0], ['read', 0, 'names'], ['edit', 0, 0, 'x'], new('names'), ['read', 1, 'names'],
        ['exit', 0, False], ['read', 1, 'names']], {}
    yield 'one: a cache that served a kept value last is refused it while another holds it', [
        A, new('names'), ['read', 0, 'names'], new('names'), ['read', 1, 'names'], ['enter', 0], ['read', 0, 'names'],
        ['edit', 0, 0, 'x'], ['read', 1, 'names'], ['exit', 0, False]], {}
    yield 'one: a cache reading a kept value after the pin that held it ended is served', [
        A, new('names'), ['enter', 0], ['read', 0, 'names'], ['edit', 0, 0, 'x'], ['exit', 0, False], new('names'),
        ['read', 1, 'names']], {}
    yield 'one: a cache reading after a pin failed to hold at its entry is served', [
        A, new('failhold'), ['read', 0, 'names'], ['enter', 0], ['edit', 0, 0, 'x'], new('names'), ['read', 1, 'names']], {}
    yield 'one: a kept value a pin built at its entry is refused while the pin holds it', [
        A, new('holdassumed'), ['read', 0, 'names'], ['enter', 0], ['edit', 0, 0, 'x'], new('names'),
        ['read', 1, 'assumed_names'], ['exit', 0, False], ['read', 1, 'assumed_names']], {}
    yield 'one: a dead cache holds no kept value under its pin', [
        A, new('names'), ['enter', 0], ['read', 0, 'names'], ['edit', 0, 0, 'x'], new('names'), ['read', 1, 'names'],
        ['del', 0], ['read', 1, 'names']], {}
    yield 'one: after an update that raised the next read builds from scratch', [
        A, new('failing'), ['read', 0, 'names'], ['edit', 0, 0, 'x'], ['set', 'failing', True], new('failing'),
        ['read', 1, 'names'], ['set', 'failing', False], new('failing'), ['read', 2, 'names']], {}
    yield 'one: a cache under other options never serves the value kept for another', [
        A, new('options', 'first'), ['read', 0, 'names'], new('options', 'second'), ['read', 1, 'names'],
        new('options', 'first'), ['read', 2, 'names'], ['edit', 0, 0, 'x'], ['read', 1, 'names'], ['read', 2, 'names'],
        ['drop', 1, ['options']], ['read', 1, 'names'], ['read', 0, 'names']], {}
    yield 'nothing: a read after an edit inside a pinned block answers for the tree as it stands', [
        A, new('unkept'), ['enter', 0], ['read', 0, 'names'], ['edit', 0, 0, 'x'], ['read', 0, 'names'], ['exit', 0, False]], {
            'holding': False}
    yield 'nothing: a model first read after an edit inside a pinned block is not refused', [
        A, new('unkept'), ['enter', 0], ['edit', 0, 0, 'x'], ['read', 0, 'names'], ['exit', 0, False]], {'holding': False}
    yield 'nothing: a kept value read past the tree of the pin is left to the edits since it was kept', [
        A, new('names'), ['read', 0, 'names'], ['enter', 0], ['edit', 0, 0, 'x'], ['read', 0, 'names'], ['edit', 0, 0, 'y'],
        ['exit', 0, False], new('names'), ['read', 1, 'names']], {'holding': False}
    yield 'beside: it is made once while the model stands', [
        A, new('names'), ['beside', 0, 'names', 'key', 'names'], ['beside', 0, 'names', 'key', 'names']], {}
    yield 'beside: it is made again after an edit', [
        A, new('names'), ['beside', 0, 'names', 'key', 'names'], ['edit', 0, 0, 'x'], ['beside', 0, 'names', 'key', 'names']], {}
    yield 'beside: it is made again after a renewal past an edit', [
        A, new('names'), ['enter', 0], ['beside', 0, 'names', 'key', 'names'], ['edit', 0, 0, 'x'],
        ['beside', 0, 'names', 'key', 'names'], ['renew', 0, ['names']], ['beside', 0, 'names', 'key', 'names'],
        ['exit', 0, False]], {}
    yield 'beside: keys and slots are apart, and an invalidation drops them', [
        A, new('unkept'), ['beside', 0, 'names', 'k', None], ['beside', 0, 'names', 'l', None], ['beside', 0, 'other', 'k', None],
        ['beside', 0, 'names', 'k', None], ['invalidate', 0], ['beside', 0, 'names', 'k', None]], {}
    yield 'derived: a cache over the unedited tree serves the kept state with its own record', [
        T, new('derived', 'first'), ['read', 0, 'lengths'], new('derived', 'second'), ['read', 1, 'lengths']], {}
    yield 'derived: after an edit the state is updated from the base as the cache serves it', [
        T, new('derived', 'first'), ['read', 0, 'lengths'], ['edit', 0, 0, 'ccc'], new('derived', 'second'),
        ['read', 1, 'lengths']], {}
    yield 'derived: a state over a base built from scratch is built from scratch', [
        T, new('derived'), ['read', 0, 'lengths'], ['edit', 0, 0, 'ccc'], ['set', 'listing_fails', True], new('derived'),
        ['read', 1, 'listing'], ['set', 'listing_fails', False], new('derived'), ['read', 2, 'lengths']], {}
    yield 'derived: a cache reading a state another cache holds under its pin is refused', [
        A, new('derived'), ['enter', 0], ['read', 0, 'lengths'], ['edit', 0, 0, 'x'], new('derived'), ['read', 1, 'lengths'],
        ['exit', 0, False]], {}
    yield 'derived: a pinned block reads the state it took with the record of its cache', [
        A, new('derived', 'holder'), ['enter', 0], ['read', 0, 'lengths'], ['edit', 0, 0, 'xyz'], ['read', 0, 'lengths'],
        ['exit', 0, False], ['read', 0, 'lengths']], {}
    yield 'derived: a state first read in a pin past an edit is built over the bases the pin holds', [
        A, new('derived', 'holder'), ['enter', 0], ['read', 0, 'listing'], ['edit', 0, 0, 'xyz'], ['read', 0, 'lengths'],
        ['exit', 0, False], ['read', 0, 'lengths'], new('derived', 'late'), ['read', 1, 'lengths']], {}
    yield 'reuse: an update that disagrees with a build from scratch is refused', [
        A, new('stale'), ['read', 0, 'names'], ['edit', 0, 0, 'x'], ['read', 0, 'names'], ['read', 0, 'names']], {
            'check_reuse': True}
    yield 'reuse: an update that agrees with a build from scratch is served', [
        A, new('names'), ['read', 0, 'names'], ['edit', 0, 0, 'x'], ['read', 0, 'names']], {'check_reuse': True}
    yield 'reuse: a cache over the unedited tree is served with nothing built from scratch', [
        A, new('names'), ['read', 0, 'names'], new('names'), ['read', 1, 'names']], {'check_reuse': True}
    yield 'reuse: a derived state updated unlike a build from scratch is refused', [
        A, new('wrongderived'), ['read', 0, 'lengths'], ['edit', 0, 0, 'xyz'], new('wrongderived'), ['read', 1, 'lengths'],
        ['read', 1, 'lengths']], {'check_reuse': True}
    # What the tests of the reference do not reach.
    P = ['tree', ['a', 'bb', 'ccc']]
    yield 'plain: models are built once, in the order they read each other', [
        P, new('plain'), ['read', 0, 'aliases'], ['read', 0, 'usage'], ['read', 0, 'existence'], ['read', 0, 'scopes']], {}
    yield 'plain: an edit drops every model together', [
        P, new('plain'), ['read', 0, 'usage'], ['edit', 0, 1, 'x'], ['read', 0, 'scopes'], ['read', 0, 'usage']], {}
    yield 'plain: an announcement drops every model', [
        P, new('plain'), ['read', 0, 'usage'], ['tnew', None], ['tattach', 0, 0], ['tmark', 0], ['read', 0, 'usage'],
        ['invalidate', 0], ['read', 0, 'scopes']], {}
    yield 'plain: a cache over a nested node is a cache over its tree', [
        P, new('plain', node=1), ['read', 0, 'scopes'], ['edit', 0, 2, 'x'], ['read', 0, 'scopes']], {}
    yield 'plain: a pin holds the models across an edit and drops them at its end', [
        P, new('plain'), ['enter', 0], ['read', 0, 'propagation'], ['edit', 0, 0, 'x'], ['read', 0, 'propagation'],
        ['read', 0, 'scopes'], ['exit', 0, False], ['read', 0, 'scopes']], {}
    yield 'plain: a pin that changed nothing keeps the models', [
        P, new('plain'), ['enter', 0], ['read', 0, 'propagation'], ['exit', 0, False], ['read', 0, 'propagation']], {}
    yield 'plain: an invalidation under a pin is deferred to its end', [
        P, new('plain'), ['enter', 0], ['read', 0, 'scopes'], ['invalidate', 0], ['read', 0, 'scopes'], ['exit', 0, False],
        ['read', 0, 'scopes']], {}
    yield 'plain: a root-reading model built late in a pin is refused at its end', [
        P, new('plain'), ['enter', 0], ['read', 0, 'scopes'], ['edit', 0, 0, 'x'], ['read', 0, 'existence'], ['exit', 0, False],
        ['read', 0, 'existence']], {}
    yield 'plain: a block that raised is not refused on top', [
        P, new('plain'), ['enter', 0], ['edit', 0, 0, 'x'], ['read', 0, 'scopes'], ['exit', 0, True], ['read', 0, 'scopes']], {}
    yield 'plain: a model derived from held bases may be built late', [
        P, new('plain'), ['enter', 0], ['read', 0, 'existence'], ['edit', 0, 0, 'x'], ['read', 0, 'usage'], ['exit', 0, False]], {}
    yield 'plain: a derived model that builds a root-reading one late is refused', [
        P, new('plain'), ['enter', 0], ['read', 0, 'scopes'], ['edit', 0, 0, 'x'], ['read', 0, 'usage'], ['exit', 0, False]], {}
    yield 'plain: an unclassified cache refuses every late fill', [
        P, new('plainu'), ['enter', 0], ['read', 0, 'existence'], ['edit', 0, 0, 'x'], ['read', 0, 'usage'], ['exit', 0, False]], {}
    yield 'plain: warming builds the warm set, and the slots named beside it', [
        P, new('plain'), ['enter', 0], ['warm', 0, []], ['edit', 0, 0, 'x'], ['read', 0, 'scopes'], ['exit', 0, False],
        ['enter', 0], ['warm', 0, ['existence']], ['edit', 0, 0, 'y'], ['read', 0, 'usage'], ['exit', 0, False]], {}
    yield 'plain: an unclassified cache warms every slot', [
        P, new('plainu'), ['warm', 0, []], ['hold', 0, ['usage']], ['hold', 0, ['nothing']]], {}
    yield 'plain: a renewal drops the held models past an edit and moves the entry version', [
        P, new('plain'), ['enter', 0], ['warm', 0, []], ['edit', 0, 0, 'x'], ['renew', 0, []], ['read', 0, 'scopes'],
        ['read', 0, 'existence'], ['edit', 0, 1, 'y'], ['read', 0, 'existence'], ['renew', 0, ['existence']],
        ['read', 0, 'existence'], ['exit', 0, False]], {}
    yield 'plain: a late build noted before a renewal is still refused', [
        P, new('plain'), ['enter', 0], ['read', 0, 'scopes'], ['edit', 0, 0, 'x'], ['read', 0, 'existence'], ['renew', 0, []],
        ['exit', 0, False]], {}
    yield 'plain: a renewal outside a pin does nothing, and under a nested pin is refused', [
        P, new('plain'), ['renew', 0, []], ['enter', 0], ['enter', 0], ['renew', 0, []], ['exit', 0, False], ['renew', 0, []],
        ['exit', 0, False]], {}
    yield 'plain: an inner pin does not release the outer one', [
        P, new('plain'), ['enter', 0], ['read', 0, 'scopes'], ['enter', 0], ['edit', 0, 0, 'x'], ['exit', 0, False],
        ['read', 0, 'scopes'], ['exit', 0, False], ['read', 0, 'scopes']], {}
    yield 'plain: pins that hold nothing', [
        P, new('plain'), ['enter', 0], ['read', 0, 'scopes'], ['edit', 0, 0, 'x'], ['read', 0, 'existence'], ['invalidate', 0],
        ['read', 0, 'scopes'], ['exit', 0, False], ['read', 0, 'scopes']], {'holding': False}
    yield 'for_transformer: a fresh cache is stored and found again, over any node of the tree', [
        P, ['tnew', None], ['tfor', 0, 'plain', 0, None], ['tfor', 0, 'plain', 0, 1], ['read', 0, 'scopes'], ['tmark', 0],
        ['read', 0, 'scopes']], {}
    yield 'for_transformer: a cache of another type or over another tree is replaced', [
        P, ['tree', ['z']], ['tnew', None], ['tfor', 0, 'plain', 0, None], ['tfor', 0, 'unkept', 0, None],
        ['tfor', 0, 'unkept', 1, None], ['tfor', 0, 'unkept', 1, 0], ['tfor', 0, 'plain', 0, None]], {}
    yield 'for_transformer: the attached cache of the pipeline is taken', [
        P, new('plain'), ['tnew', None], ['tattach', 0, 0], ['tfor', 0, 'plain', 0, 2], ['tnew', None], ['tattach', 1, 0],
        ['tfor', 1, 'plain', 0, None], ['tfor', 1, 'unkept', 0, None]], {}
    yield 'for_transformer: a fresh cache takes the options of the transformer', [
        A, ['tnew', 'first'], ['tfor', 0, 'options', 0, None], ['read', 0, 'names'], ['tnew', 'second'],
        ['tfor', 1, 'options', 0, None], ['read', 1, 'names'], ['tnew', 'first'], ['tfor', 2, 'options', 0, None],
        ['read', 2, 'names']], {}


def random_cache_scenario(rng: random.Random, family: str):
    kinds = {
        'names': ['names', 'names', 'holdassumed', 'failhold'],
        'reuse': ['names', 'stale', 'failing'],
        'unkept': ['unkept'],
        'plain': ['plain', 'plain', 'plainu'],
        'derived': ['derived', 'derived', 'wrongderived'],
        'options': ['options'],
        'mixed': ['names', 'derived', 'plain', 'unkept', 'options'],
    }[family]
    names = ['a', 'bb', 'ccc', 'x', 'yy', 'zzzz']
    ops: list = [['tree', rng.sample(names, rng.randint(1, 3))]]
    sizes = [len(ops[0][1])]
    live: dict[int, str] = {}
    depth: dict[int, int] = {}
    count = 0

    def new():
        nonlocal count
        kind = rng.choice(kinds)
        tree = rng.randrange(len(sizes))
        argument = None
        if kind == 'options':
            argument = rng.choice(['first', 'second'])
        elif kind in ('derived', 'wrongderived'):
            argument = rng.choice([None, 'r1', 'r2'])
        node = None if rng.random() < 0.8 else rng.randrange(sizes[tree])
        ops.append(['new', kind, tree, argument, node])
        live[count] = kind
        depth[count] = 0
        count += 1

    new()
    for _ in range(rng.randint(8, 28)):
        roll = rng.random()
        if not live or roll < 0.08:
            new()
            continue
        index = rng.choice(list(live))
        slots = SLOTS_OF[live[index]]
        if roll < 0.40:
            ops.append(['read', index, rng.choice(slots)])
        elif roll < 0.58:
            tree = rng.randrange(len(sizes))
            ops.append(['edit', tree, rng.randrange(sizes[tree]), rng.choice(names)])
        elif roll < 0.66:
            ops.append(['enter', index])
            # An entry that fails to hold leaves no pin behind.
            if live[index] != 'failhold':
                depth[index] += 1
            else:
                depth[index] = -1
        elif roll < 0.76:
            if depth[index] > 0:
                depth[index] -= 1
                ops.append(['exit', index, rng.random() < 0.15])
        elif roll < 0.80:
            ops.append(['invalidate', index])
        elif roll < 0.84:
            ops.append(['drop', index, rng.sample(['tree', 'speculation', 'options'], rng.randint(0, 2))])
        elif roll < 0.88:
            ops.append(['renew', index, rng.sample(slots, rng.randint(0, 1))])
        elif roll < 0.91:
            ops.append([rng.choice(['warm', 'hold']), index, rng.sample(slots, rng.randint(0, min(2, len(slots))))])
        elif roll < 0.95:
            ops.append(['beside', index, slots[0], rng.choice(['k', 'l']), rng.choice([None, slots[0], slots[-1]])])
        elif roll < 0.97:
            ops.append(['del', index])
            del live[index]
        elif roll < 0.985:
            ops.append(['set', rng.choice(['failing', 'listing_fails']), rng.random() < 0.5])
        else:
            ops.append(['clone', rng.randrange(len(sizes))])
            sizes.append(sizes[ops[-1][1]])
    return ops


# ----------------------------------------------------------------------------------------------
# Unit passes
# ----------------------------------------------------------------------------------------------

@dataclass(repr=False, eq=False)
class ToyProgram(Node, program=True):
    body: list[Statement] = field(default_factory=list)


@dataclass(repr=False, eq=False)
class ToyIdent(Expression):
    name: str = ''


@dataclass(repr=False, eq=False)
class ToyFn(Statement):
    name: str = ''
    ident: Expression | None = None
    body: list[Statement] = field(default_factory=list)


@dataclass(repr=False, eq=False)
class ToyBlock(Statement):
    body: list[Statement] = field(default_factory=list)


@dataclass(repr=False, eq=False)
class ToyLeaf(Statement):
    name: str = ''


@dataclass(repr=False, eq=False)
class ToyPair(Statement):
    left: Node | None = None
    right: Node | None = None


def _fn_is_unit(node: Node) -> bool:
    return isinstance(node, ToyFn)


def _fn_covers(node: Node, child: Node) -> bool:
    return isinstance(node, ToyFn) and child is not node.ident


def _top_is_unit(node: Node) -> bool:
    return isinstance(node, ToyFn) or isinstance(node.parent, ToyProgram)


def _top_covers(node: Node, child: Node) -> bool:
    if isinstance(node, ToyFn):
        return child is not node.ident
    return isinstance(node.parent, ToyProgram)


RULES = {
    # Functions are units; the name of a function belongs to the code around it.
    'fn': UnitRule(_fn_is_unit, _fn_covers, (ToyFn,)),
    # Functions and the top-level statements of a program are units.
    'top': UnitRule(_top_is_unit, _top_covers, (ToyFn, ToyBlock, ToyLeaf, ToyPair)),
}


class UnitToy:
    """
    A toy program and what a run over it records. A tree is given as nested lists:

    - `["P", [statements]]`: a program
    - `["F", name, has_ident, [statements]]`: a function, with a `ToyIdent` of its name or none
    - `["B", [statements]]`: a block
    - `["L", name]`: a leaf
    - `["X", left, right]`: a pair, each side a tree or null

    Every node has a label: `n<k>`, numbered before its children in the order of the tree; the
    identifier of a function takes the number after the function. A node built during a run has
    the label `<prefix><k>` of the tree it was built from, numbered the same way, the prefix
    being `s<j>.` for the j-th tree built during the run.

    `cfg` configures the pass:

    - `rule`: `fn` or `top`; `walks`: bool; `looks_at`: null or `"fn"`
    - `renewing`: what `renewal_pending` answers
    - `staged`: the run is two stages over the due units instead of a sweep
    - `looks`: null, or `{"due": null | [labels], "skip": [labels]}`: records that name the units
      due in the program of the run and the units no longer due when their turn comes
    - `actions`: what the handler of a leaf does, by the name of the leaf, and what the handler
      of a function does, by `fn:<name>`:
      - `["rename", name]`: `set_value` and `mark_changed`
      - `["remove", name]`: removes the function of that name from its parent
      - `["replace", name]`: returns a new leaf of that name
      - `["sub", tree]`: builds a program apart and visits it
      - `["vanish", name]` (function): removes the function itself and returns a new leaf
    """

    def __init__(self, tree, cfg: dict):
        self.cfg = cfg
        self.labels: dict[int, str] = {}
        self.nodes: dict[str, Node] = {}
        self.keep: list[Node] = []
        self.subs = 0
        self.program = self.build(tree, 'n')
        self.trace: list[list] = []

    def build(self, spec, prefix: str) -> Node:
        counter = [0]

        def take() -> str:
            label = F'{prefix}{counter[0]}'
            counter[0] += 1
            return label

        def note(node: Node, label: str) -> Node:
            self.labels[id(node)] = label
            self.nodes[label] = node
            self.keep.append(node)
            return node

        def make(spec) -> Node:
            label = take()
            what = spec[0]
            if what == 'P':
                return note(ToyProgram(body=[make(item) for item in spec[1]]), label)
            if what == 'F':
                ident = note(ToyIdent(name=spec[1]), take()) if spec[2] else None
                return note(ToyFn(name=spec[1], ident=ident, body=[make(item) for item in spec[3]]), label)
            if what == 'B':
                return note(ToyBlock(body=[make(item) for item in spec[1]]), label)
            if what == 'L':
                return note(ToyLeaf(name=spec[1]), label)
            if what == 'X':
                left = None if spec[1] is None else make(spec[1])
                right = None if spec[2] is None else make(spec[2])
                return note(ToyPair(left=left, right=right), label)
            raise ValueError(what)

        return make(spec)

    def sub(self, spec) -> Node:
        prefix = F's{self.subs}.'
        self.subs += 1
        return self.build(spec, prefix)

    def label(self, node: Node | None) -> str | None:
        return None if node is None else self.labels[id(node)]


def dump(node: Node | None) -> str:
    if node is None:
        return '-'
    if isinstance(node, ToyProgram):
        return 'P(' + ';'.join(dump(item) for item in node.body) + ')'
    if isinstance(node, ToyFn):
        return F'F {node.name}[' + dump(node.ident) + '](' + ';'.join(dump(item) for item in node.body) + ')'
    if isinstance(node, ToyBlock):
        return 'B{' + ';'.join(dump(item) for item in node.body) + '}'
    if isinstance(node, ToyLeaf):
        return node.name
    if isinstance(node, ToyIdent):
        return '$' + node.name
    if isinstance(node, ToyPair):
        return 'X(' + dump(node.left) + ',' + dump(node.right) + ')'
    raise TypeError(type(node))


class ToyLooks:

    def __init__(self, toy: UnitToy, pass_type: type, cfg: dict, rec: list | None):
        self.toy = toy
        self.pass_type = pass_type
        self.cfg = cfg
        self.rec = rec

    def due(self, program: Node):
        toy = self.toy
        if self.rec is not None:
            self.rec.append(['due', toy.label(program)])
        tree = UnitTree.of(program, self.pass_type.units)
        due = self.cfg['due']
        if program is toy.program and due is not None:
            return self.pass_type.in_its_order(tree, [toy.nodes[label] for label in due])
        return self.pass_type.in_its_order(tree)

    @contextlib.contextmanager
    def looking(self, unit: Node):
        rec = self.rec
        if rec is not None:
            rec.append(['enter', self.toy.label(unit)])
        try:
            yield
        finally:
            if rec is not None:
                rec.append(['leave', self.toy.label(unit)])

    def still_due(self, unit: Node, renewing: bool) -> bool:
        label = self.toy.label(unit)
        answer = label not in self.cfg['skip']
        if self.rec is not None:
            self.rec.append(['still', label, renewing, answer])
        return answer


class ToyPassBase(UnitTransformer):
    """
    Every handler is one frame that calls `generic_visit`, and records nothing through a call of
    a Python function, so that the frames of a run are those of the reference alone.
    """

    units = RULES['fn']

    def __init__(self, toy: UnitToy, rec: list | None):
        super().__init__()
        self.toy = toy
        self.cfg = toy.cfg
        self.rec = rec
        self.lab = toy.labels
        self.actions = toy.cfg.get('actions') or {}
        looks = toy.cfg.get('looks')
        if looks is not None:
            self.looks = ToyLooks(toy, type(self), looks, rec)

    def renewal_pending(self) -> bool:
        return bool(self.cfg.get('renewing'))

    def run(self, program: Node) -> None:
        if not self.cfg.get('staged'):
            return super().run(program)
        due = list(self.due(program))
        for stage in (1, 2):
            for unit in due:
                with self.looking(unit):
                    if self.rec is not None:
                        self.rec.append(['stage', stage, self.lab[id(unit)], self.toy.label(self.looking_at)])

    def look(self, program: Node, unit: Node) -> None:
        if self.rec is not None:
            self.rec.append(['look', self.lab[id(unit)]])
        super().look(program, unit)

    def look_at_program(self, program: Node) -> None:
        if self.rec is not None:
            self.rec.append(['program', self.lab[id(program)]])

    def pass_through(self, unit: Node) -> None:
        if self.rec is not None:
            self.rec.append(['through', self.lab[id(unit)]])
        super().pass_through(unit)

    def visit_ToyProgram(self, node: ToyProgram):
        if self.rec is not None:
            self.rec.append(['run', self.lab[id(node)]])
        self.run(node)
        return None

    def _seen(self, node: Node) -> None:
        at = self._looking_at
        self.rec.append(['visit', self.lab[id(node)], None if at is None else self.lab[id(at)]])

    def visit_ToyIdent(self, node: ToyIdent):
        if self.rec is not None:
            self._seen(node)
        return self.generic_visit(node)

    def visit_ToyBlock(self, node: ToyBlock):
        if self.rec is not None:
            self._seen(node)
        return self.generic_visit(node)

    def visit_ToyPair(self, node: ToyPair):
        if self.rec is not None:
            self._seen(node)
        return self.generic_visit(node)

    def visit_ToyFn(self, node: ToyFn):
        if self.rec is not None:
            self._seen(node)
        action = self.actions.get('fn:' + node.name)
        if action is not None:
            what, name = action
            if what == 'replace':
                return self.toy.sub(['L', name])
            if what == 'vanish':
                _remove_from_parent(node)
                self.mark_changed()
                return self.toy.sub(['L', name])
        return self.generic_visit(node)

    def visit_ToyLeaf(self, node: ToyLeaf):
        if self.rec is not None:
            self._seen(node)
        action = self.actions.get(node.name)
        if action is not None:
            what, argument = action
            if what == 'rename':
                set_value(node, 'name', argument)
                self.mark_changed()
            elif what == 'remove':
                for other in tree_root(node).walk():
                    if isinstance(other, ToyFn) and other.name == argument:
                        if _remove_from_parent(other):
                            self.mark_changed()
                        break
            elif what == 'replace':
                return self.toy.sub(['L', argument])
            elif what == 'sub':
                self.visit(self.toy.sub(argument))
        return None


def pass_type(cfg: dict) -> type[ToyPassBase]:
    return type('ToyPass', (ToyPassBase,), {
        'units': RULES[cfg['rule']],
        'walks': bool(cfg.get('walks')),
        'looks_at': (ToyFn,) if cfg.get('looks_at') == 'fn' else (),
    })


def run_unit_scenario(name: str, tree, cfg: dict, start: str | None = None) -> dict:
    toy = UnitToy(tree, cfg)
    cls = pass_type(cfg)
    swept = cls(toy, toy.trace)
    units = UnitTree.of(toy.program, cls.units)
    order = [toy.label(unit) for unit in cls.in_its_order(units)]
    code = {toy.label(unit): [toy.label(node) for node in swept.code_of(unit)] for unit in units.units}
    error = None
    try:
        swept.visit(toy.program if start is None else toy.nodes[start])
    except Exception as raised:
        error = [type(raised).__name__, str(raised)]
    return {
        'kind': 'unitpass',
        'name': name,
        'tree': tree,
        'cfg': cfg,
        'start': start,
        'order': order,
        'code': code,
        'trace': toy.trace,
        'dump': dump(toy.program),
        'changed': swept.changed,
        'error': error,
    }


def stack_depth() -> int:
    frame = sys._getframe()
    count = 0
    while frame is not None:
        count += 1
        frame = frame.f_back
    return count


def frames_needed(name: str, tree, cfg: dict) -> dict:
    cls = pass_type(cfg)

    def passes(limit: int) -> bool:
        toy = UnitToy(tree, cfg)
        swept = cls(toy, None)
        program = toy.program
        before = sys.getrecursionlimit()
        sys.setrecursionlimit(stack_depth() - 1 + limit)
        try:
            swept.visit(program)
        except RecursionError:
            return False
        finally:
            sys.setrecursionlimit(before)
        return True

    low, high = 1, 4000
    assert passes(high)
    while low < high:
        middle = (low + high) // 2
        if passes(middle):
            high = middle
        else:
            low = middle + 1
    return {'kind': 'frames', 'name': name, 'tree': tree, 'cfg': cfg, 'need': low}


EVERY_SHAPE = ['P', [
    ['L', 'top'],
    ['F', 'outer', True, [
        ['F', 'inner', True, [['L', 'a']]],
        ['X', ['L', 'x'], ['F', 'arrow', False, [['L', 'y']]]],
        ['B', [['L', 'b'], ['F', 'deep', True, [['B', [['F', 'deeper', False, [['L', 'c']]]]]]]]],
        ['L', 'last'],
    ]],
    ['B', [['F', 'blocked', True, []], ['L', 'd']]],
    ['X', None, ['L', 'call']],
]]


def written_unit_scenarios():
    def cfg(rule='fn', **more):
        return {'rule': rule, 'walks': False, 'looks_at': None, 'renewing': False, 'staged': False, 'looks': None, 'actions': {},
                **more}

    for rule in ('fn', 'top'):
        yield F'{rule}: every unit is looked at once', EVERY_SHAPE, cfg(rule), None
        yield F'{rule}: a pass that walks', EVERY_SHAPE, cfg(rule, walks=True), None
        yield F'{rule}: a pass naming the kinds of unit it looks at', EVERY_SHAPE, cfg(rule, looks_at='fn'), None
        yield F'{rule}: two stages', EVERY_SHAPE, cfg(rule, staged=True), None
        yield F'{rule}: two stages of a pass that walks', EVERY_SHAPE, cfg(rule, staged=True, walks=True), None
        yield F'{rule}: called on a function', EVERY_SHAPE, cfg(rule), 'n2'
        yield F'{rule}: called on a function, walking', EVERY_SHAPE, cfg(rule, walks=True), 'n2'
        yield F'{rule}: called on a block', EVERY_SHAPE, cfg(rule), 'n20'
        yield F'{rule}: records with every unit due', EVERY_SHAPE, cfg(rule, looks={'due': None, 'skip': []}), None
        yield F'{rule}: records with every unit due, walking', EVERY_SHAPE, cfg(
            rule, walks=True, renewing=True, looks={'due': None, 'skip': []}), None
        for due in (['n4'], ['n15', 'n4'], ['n17'], ['n2', 'n17', 'n21'], ['n0'], []):
            yield F'{rule}: records with {due} due', EVERY_SHAPE, cfg(rule, looks={'due': due, 'skip': []}), None
            yield F'{rule}: records with {due} due, walking', EVERY_SHAPE, cfg(
                rule, walks=True, looks={'due': due, 'skip': []}), None
        yield F'{rule}: units no longer due when their turn comes', EVERY_SHAPE, cfg(
            rule, looks={'due': None, 'skip': ['n4', 'n2', 'n0']}), None
        yield F'{rule}: units no longer due when their turn comes, walking', EVERY_SHAPE, cfg(
            rule, walks=True, looks={'due': None, 'skip': ['n4', 'n2', 'n15']}), None
        yield F'{rule}: a walk passes through a unit not due that is still due', EVERY_SHAPE, cfg(
            rule, walks=True, looks={'due': ['n17'], 'skip': ['n15']}), None
        yield F'{rule}: a rename', EVERY_SHAPE, cfg(rule, actions={'a': ['rename', 'A'], 'top': ['rename', 'TOP']}), None
        yield F'{rule}: a look removes a unit not yet looked at', ['P', [
            ['L', 'remove'], ['F', 'gone', True, [['F', 'inside', False, []]]], ['F', 'kept', True, []],
        ]], cfg(rule, actions={'remove': ['remove', 'gone']}), None
        yield F'{rule}: a look removes a unit not yet looked at, walking', ['P', [
            ['L', 'remove'], ['F', 'gone', True, [['F', 'inside', False, []]]], ['F', 'kept', True, []],
        ]], cfg(rule, walks=True, actions={'remove': ['remove', 'gone']}), None
        yield F'{rule}: a look inside a function removes a unit', ['P', [
            ['F', 'f', True, [['L', 'remove']]], ['F', 'gone', True, [['L', 'never']]], ['L', 'after'],
        ]], cfg(rule, actions={'remove': ['remove', 'gone']}), None
        yield F'{rule}: a look inside a function removes a unit, walking', ['P', [
            ['F', 'f', True, [['L', 'remove'], ['F', 'gone', True, [['L', 'never']]], ['F', 'stays', False, []]]], ['L', 'after'],
        ]], cfg(rule, walks=True, actions={'remove': ['remove', 'gone']}), None
        yield F'{rule}: a look replaces the root of its unit', ['P', [
            ['F', 'f', True, [['F', 'g', False, [['L', 'inner']]], ['L', 'r']]], ['L', 'r'], ['F', 'h', False, []],
        ]], cfg(rule, actions={'fn:g': ['replace', 'G'], 'r': ['replace', 'R'], 'fn:h': ['replace', 'H']}), None
        yield F'{rule}: a look replaces the root of its unit, walking', ['P', [
            ['F', 'f', True, [['F', 'g', False, [['L', 'inner']]], ['L', 'r']]], ['L', 'r'], ['F', 'h', False, []],
        ]], cfg(rule, walks=True, actions={'fn:g': ['replace', 'G'], 'r': ['replace', 'R'], 'fn:h': ['replace', 'H']}), None
        yield F'{rule}: a look replaces the root of a unit its tree no longer holds', ['P', [
            ['L', 'first'], ['F', 'f', True, [['L', 'x']]], ['L', 'never'],
        ]], cfg(rule, actions={'fn:f': ['vanish', 'ghost']}), None
        yield F'{rule}: a look replaces the root of a unit its tree no longer holds, with records', ['P', [
            ['L', 'first'], ['F', 'o', False, [['F', 'f', True, [['L', 'x']]]]], ['L', 'never'],
        ]], cfg(rule, walks=True, looks={'due': None, 'skip': []}, actions={'fn:f': ['vanish', 'ghost']}), None
        apart = ['P', [['L', 'snippet'], ['F', 'sf', True, [['L', 'deep'], ['F', 'sg', False, []]]]]]
        yield F'{rule}: a look visits a program parsed apart', ['P', [
            ['F', 'outer', True, [['L', 'trigger'], ['F', 'inner', True, [['L', 'deep']]]]], ['L', 'other'],
        ]], cfg(rule, actions={'trigger': ['sub', apart]}), None
        yield F'{rule}: a look visits a program parsed apart, walking', ['P', [
            ['F', 'outer', True, [['L', 'trigger'], ['F', 'inner', True, [['L', 'deep']]]]], ['L', 'other'],
        ]], cfg(rule, walks=True, actions={'trigger': ['sub', apart]}), None
        yield F'{rule}: a look visits a program parsed apart, with records', ['P', [
            ['F', 'outer', True, [['L', 'trigger'], ['F', 'inner', True, [['L', 'deep']]]]], ['L', 'other'],
        ]], cfg(rule, walks=True, looks={'due': ['n1', 'n5'], 'skip': []}, actions={'trigger': ['sub', apart]}), None
        yield F'{rule}: an empty program', ['P', []], cfg(rule, walks=True), None


def random_tree(rng: random.Random):
    names = iter(F'v{k}' for k in range(1000))
    fns = iter(F'f{k}' for k in range(1000))

    def statement(depth: int):
        roll = rng.random()
        if depth > 3 or roll < 0.35:
            return ['L', next(names)]
        if roll < 0.65:
            return ['F', next(fns), rng.random() < 0.6, [statement(depth + 1) for _ in range(rng.randint(0, 3))]]
        if roll < 0.82:
            return ['B', [statement(depth + 1) for _ in range(rng.randint(0, 3))]]
        return ['X', statement(depth + 1) if rng.random() < 0.8 else None, statement(depth + 1) if rng.random() < 0.8 else None]

    return ['P', [statement(0) for _ in range(rng.randint(0, 4))]]


def random_unit_scenario(rng: random.Random):
    tree = random_tree(rng)
    rule = rng.choice(['fn', 'top'])
    walks = rng.random() < 0.5
    cfg = {
        'rule': rule,
        'walks': walks,
        'looks_at': 'fn' if not walks and rng.random() < 0.2 else None,
        'renewing': rng.random() < 0.3,
        'staged': rng.random() < 0.08,
        'looks': None,
        'actions': {},
    }
    toy = UnitToy(tree, cfg)
    units = [toy.label(unit) for unit in UnitTree.of(toy.program, RULES[rule]).units]
    leaves = [node.name for node in toy.program.walk() if isinstance(node, ToyLeaf)]
    fns = [node.name for node in toy.program.walk() if isinstance(node, ToyFn)]
    if rng.random() < 0.6:
        due = None if rng.random() < 0.3 else rng.sample(units, rng.randint(0, len(units)))
        skip = rng.sample(units, rng.randint(0, min(2, len(units)))) if rng.random() < 0.5 else []
        cfg['looks'] = {'due': due, 'skip': skip}
    for _ in range(rng.randint(0, 3)):
        roll = rng.random()
        if leaves and roll < 0.3:
            cfg['actions'][rng.choice(leaves)] = ['rename', 'renamed']
        elif leaves and fns and roll < 0.55:
            cfg['actions'][rng.choice(leaves)] = ['remove', rng.choice(fns)]
        elif leaves and roll < 0.7:
            cfg['actions'][rng.choice(leaves)] = ['replace', 'replaced']
        elif leaves and roll < 0.8:
            cfg['actions'][rng.choice(leaves)] = ['sub', ['P', [['L', 'apart'], ['F', 'af', True, [['L', 'adeep']]]]]]
        elif fns and roll < 0.93:
            cfg['actions']['fn:' + rng.choice(fns)] = ['replace', 'was']
        elif fns:
            cfg['actions']['fn:' + rng.choice(fns)] = ['vanish', 'ghost']
    start = None
    if rng.random() < 0.1 and len(toy.nodes) > 1:
        start = rng.choice(sorted(toy.nodes))
    return tree, cfg, start


def nested(depth: int, inside):
    for _ in range(depth):
        inside = ['X', inside, None]
    return inside


def frame_scenarios():
    def cfg(rule='fn', **more):
        return {'rule': rule, 'walks': False, 'looks_at': None, 'renewing': False, 'staged': False, 'looks': None, 'actions': {},
                **more}

    for rule in ('fn', 'top'):
        for walks in (False, True):
            for looks in (None, {'due': None, 'skip': []}):
                tag = F'{rule}{" walking" if walks else ""}{" with records" if looks else ""}'
                c = cfg(rule, walks=walks, looks=looks)
                yield F'{tag}: an empty program', ['P', []], c
                yield F'{tag}: a leaf', ['P', [['L', 'a']]], c
                yield F'{tag}: an empty function', ['P', [['F', 'f', False, []]]], c
                yield F'{tag}: a function with a name', ['P', [['F', 'f', True, []]]], c
                for depth in (1, 2, 7, 30):
                    yield F'{tag}: a leaf {depth} pairs deep', ['P', [nested(depth, ['L', 'a'])]], c
                    yield F'{tag}: a leaf {depth} pairs deep in a function', ['P', [['F', 'f', False, [nested(depth, ['L', 'a'])]]]], c
                    yield F'{tag}: a function {depth} pairs deep in a function', ['P', [
                        ['F', 'f', False, [nested(depth, ['F', 'g', False, [nested(depth, ['L', 'a'])]])]]]], c
                tower = ['L', 'a']
                for k in range(6):
                    tower = ['F', F'f{k}', False, [tower]]
                yield F'{tag}: six functions in each other', ['P', [tower]], c
                yield F'{tag}: a program parsed apart', ['P', [['F', 'f', False, [nested(3, ['L', 't'])]]]], cfg(
                    rule, walks=walks, looks=looks, actions={'t': ['sub', ['P', [['F', 'g', False, [nested(5, ['L', 'z'])]]]]]})
    partial = {'due': ['n3'], 'skip': []}
    yield 'fn walking: through two units to one due', ['P', [
        ['F', 'a', False, [['F', 'b', False, [['F', 'c', False, [nested(4, ['L', 'x'])]]]]]]]], cfg(
            'fn', walks=True, looks=partial)
    yield 'fn: one unit due below two', ['P', [
        ['F', 'a', False, [['F', 'b', False, [['F', 'c', False, [nested(4, ['L', 'x'])]]]]]]]], cfg('fn', looks=partial)


# ----------------------------------------------------------------------------------------------
# Second section: the analysis package (`refinery.lib.scripts.analysis`)
# ----------------------------------------------------------------------------------------------
#
# Written to `conformance/core/scripts_base_cfgtoy.jsonl`, replayed by `tests/scripts_base.rs`
# against `src/scripts/base/analysis`. Records:
#
# - `{"kind": "analysis", "name", "tree", "q": [...]}`: a toy program (see `GToy`), its graphs
#   built by `ToyBuilder` and a list of queries, each `[what, *arguments, result]`. Graph nodes
#   are named by their position in `graph.nodes`, elements by their label (the preorder number of
#   the node in `tree`), graphs by the label of their owner.
# - `{"kind": "digraph", "name", "n", "adj", "q": [...]}`: a digraph over the integers `0..n` with
#   the successors of each vertex, and queries of `components` and `dominance` over it.
# - `{"kind": "cfgframes", "name", "tree", "need"}`: the lowest recursion limit, counted from the
#   frame that calls `build_control_flow`, at which building the graphs of `tree` does not raise.

from refinery.lib.scripts.analysis import cfg as acfg
from refinery.lib.scripts.analysis.cfg import ArmFlow, CfgBuilder, ControlFlowModel, Projection
from refinery.lib.scripts.analysis.components import Condensation, strongly_connected_components
from refinery.lib.scripts.analysis.cycles import CycleModel, nodes_on_a_cycle
from refinery.lib.scripts.analysis.dominance import DominatorModel, immediate_dominators
from refinery.lib.scripts.analysis.liveness import solve_liveness
from refinery.lib.scripts.analysis.reaching import ReachabilityQuery


@dataclass(repr=False, eq=False)
class G(Statement):
    """
    The one node class of the toy language of the analysis section. A tree is given as nested
    lists `[op, name, a, b, c, d, [body], [more]]`, each of `a` to `d` a tree or null; labels are
    preorder numbers in the order of the children (`a`, `b`, `c`, `d`, `body`, `more`).

    - `script`, `func`: `body` is the body; a `func` owns a graph, `a` is evaluated where the
      function is written.
    - `s`: an opaque statement, `a` an expression; `e`: an expression, `a` a nested one. The name
      `[q]uses/defs` gives the variables read and definitely written (liveness), and `q` refuses
      the edge into a handler (`offers`).
    - `if`: `b` consequent, `c` alternate. `while`/`do`: `b` body. `for`: `a` init, `b` test,
      `c` update, `d` body. `forin`: `a` subject, `b` target, `c` body. Loops park the labels in
      their name.
    - `block`: `body`. `chain`: `body` clauses (`clause`: `a` test, `b` body), `c` otherwise.
    - `switch`: `body` arms (`arm`: `body`); name: `E`/`S`/`C` arm flow, `x` exhaustive,
      `i` iterated.
    - `try`: `a` block, `body` handlers (`handler`: `a` body), `b` finalizer (`finally`: `body`);
      name `e`: escapes.
    - `label`, `labelb`: labels `name` (comma separated) on `a`; `labelb` binds to the body.
    - `break`, `continue` (label in `name`), `return`, `throw`.
    - `trap`: `more` is a handler for the statements of `body`; name `r` resumes the block.
    """
    op: str = ''
    name: str = ''
    a: Node | None = None
    b: Node | None = None
    c: Node | None = None
    d: Node | None = None
    body: list[Node] = field(default_factory=list)
    more: list[Node] = field(default_factory=list)


class GToy:

    def __init__(self, spec):
        self.labels: dict[int, int] = {}
        self.nodes: list[G] = []
        self.root = self.make(spec)

    def make(self, spec) -> G:
        node = G(op=spec[0], name=spec[1])
        self.labels[id(node)] = len(self.nodes)
        self.nodes.append(node)
        parts = [None if part is None else self.make(part) for part in spec[2:6]]
        body = [self.make(part) for part in spec[6]]
        more = [self.make(part) for part in spec[7]]
        node.a, node.b, node.c, node.d = parts
        node.body = body
        node.more = more
        for child in (*parts, *body, *more):
            if child is not None:
                child.parent = node
        return node

    def label(self, node) -> int | None:
        return None if node is None else self.labels[id(node)]


_FLOWS = {'E': ArmFlow.EXCLUSIVE, 'S': ArmFlow.SEQUENTIAL, 'C': ArmFlow.CUMULATIVE}


class ToyBuilder(CfgBuilder):

    def body_blocks(self, owner):
        return [list(owner.body)]

    def offers(self, element, target):
        return not element.name.startswith('q')

    def statement(self, s, frontier):
        op = s.op
        if op == 'block':
            return self.sequence(s.body, frontier)
        if op == 'if':
            arms = [s.b] if s.c is None else [s.b, s.c]
            return self.branch_on(s, arms, frontier, exhaustive=s.c is not None)
        if op in ('while', 'do', 'for', 'forin') and s.name:
            self.park_label(*s.name.split(','))
        if op == 'while':
            return self.loop_head_tested(s, s.b, frontier)
        if op == 'do':
            return self.loop_tail_tested(s, s.b, frontier)
        if op == 'for':
            return self.loop_counted(s.a, s.b, s.c, s.d, frontier)
        if op == 'forin':
            return self.loop_over(s, s.a, s.b, s.c, frontier)
        if op == 'chain':
            return self.branch_chain([(clause.a, clause.b) for clause in s.body], s.c, frontier)
        if op == 'switch':
            return self.dispatch(
                s, [list(arm.body) for arm in s.body], frontier,
                arm_flow=_FLOWS[s.name[0]], exhaustive='x' in s.name, iterated='i' in s.name)
        if op == 'try':
            return self.guarded(
                s.a, [(handler, handler.a) for handler in s.body], s.b,
                list(s.b.body) if s.b is not None else (), frontier, escapes='e' in s.name)
        if op in ('label', 'labelb'):
            return self.labelled(s.name.split(','), s.a, frontier, binds_to_body=op == 'labelb')
        if op == 'break':
            return self.jump_out(s, s.name or None, frontier)
        if op == 'continue':
            return self.jump_back(s, s.name or None, frontier)
        if op == 'return':
            return self.terminate(s, frontier, exceptional=False)
        if op == 'throw':
            return self.terminate(s, frontier, exceptional=True)
        if op == 'trap':
            return self.trap(s, frontier)
        return self.opaque(s, frontier)

    def trap(self, s, frontier):
        entry = self.detached_node(s)
        start = len(self.cfg.nodes)
        handler_exits = self.sequence(list(s.more), [entry])
        handling = [entry, *self.cfg.nodes[start:]]
        self._handlers.append(entry)
        if 'r' in s.name:
            self.mark_hub_bound(handling)
            with self.resumption(handler_exits):
                for statement in s.body:
                    built = self.member(statement, frontier)
                    frontier = self.resume_past(built)
            exits = frontier
        else:
            exits = self.sequence(list(s.body), frontier) + handler_exits
        self._handlers.pop()
        return exits


def toy_apart(holder, part) -> bool:
    return holder.op == 'func' and part is not holder.a


def toy_owns(node) -> bool:
    return node.op == 'func'


def toy_graphs(toy: GToy):
    return acfg.build_control_flow(toy.root, ToyBuilder, toy_owns)


def random_gtree(rng: random.Random, size: int, resume: float):
    budget = [size]
    variables = 'abcd'

    def leaf_name() -> str:
        uses = ''.join(rng.sample(variables, rng.randint(0, 2)))
        defs = ''.join(rng.sample(variables, rng.randint(0, 1)))
        return ('q' if rng.random() < 0.15 else '') + uses + '/' + defs

    def g(op, name='', a=None, b=None, c=None, d=None, body=(), more=()):
        return [op, name, a, b, c, d, list(body), list(more)]

    def expression(depth=0):
        return g('e', leaf_name(), expression(depth + 1) if depth < 2 and rng.random() < 0.2 else None)

    def maybe(make, p=0.75):
        return make() if rng.random() < p else None

    def labels() -> str:
        if rng.random() < 0.7:
            return ''
        return ','.join(rng.sample(['L1', 'L2', 'L3'], rng.randint(1, 2)))

    def statements(depth, count=None):
        if count is None:
            count = rng.randint(0, 4)
        return [statement(depth) for _ in range(count)]

    def statement(depth):
        budget[0] -= 1
        roll = rng.random()
        if depth > 4 or budget[0] <= 0 or roll < 0.30:
            return g('s', leaf_name(), maybe(expression, 0.3))
        roll = rng.random()
        if roll < 0.08:
            return g('if', '', None, statement(depth + 1), maybe(lambda: statement(depth + 1), 0.5))
        if roll < 0.15:
            return g('while', labels(), None, maybe(lambda: statement(depth + 1), 0.9))
        if roll < 0.20:
            return g('do', labels(), None, maybe(lambda: statement(depth + 1), 0.9))
        if roll < 0.27:
            return g('for', labels(), maybe(lambda: g('s', leaf_name()), 0.6), maybe(expression, 0.6), maybe(expression, 0.6),
                     maybe(lambda: statement(depth + 1), 0.9))
        if roll < 0.31:
            return g('forin', labels(), maybe(expression, 0.6), maybe(expression, 0.6), maybe(lambda: statement(depth + 1), 0.9))
        if roll < 0.42:
            return g('block', '', body=statements(depth + 1))
        if roll < 0.47:
            clauses = [g('clause', '', expression(), maybe(lambda: statement(depth + 1), 0.8)) for _ in range(rng.randint(0, 3))]
            return g('chain', '', c=maybe(lambda: statement(depth + 1), 0.5), body=clauses)
        if roll < 0.54:
            flags = rng.choice('ESC') + ('x' if rng.random() < 0.4 else '') + ('i' if rng.random() < 0.3 else '')
            arms = [g('arm', '', body=statements(depth + 1, rng.randint(0, 3))) for _ in range(rng.randint(0, 4))]
            return g('switch', flags, body=arms)
        if roll < 0.64:
            handlers = [g('handler', '', maybe(lambda: statement(depth + 1), 0.8)) for _ in range(rng.randint(0, 2))]
            final = maybe(lambda: g('finally', '', body=statements(depth + 1, rng.randint(0, 2))), 0.5)
            if not handlers and final is None:
                handlers = [g('handler', '', None)]
            return g('try', 'e' if rng.random() < 0.4 else '', maybe(lambda: statement(depth + 1), 0.9), final, body=handlers)
        if roll < 0.69:
            return g(rng.choice(['label', 'labelb']), ','.join(rng.sample(['L1', 'L2', 'L3'], rng.randint(1, 2))),
                     maybe(lambda: statement(depth + 1), 0.9))
        if roll < 0.76:
            return g('break', rng.choice(['', '', 'L1', 'L2', 'L9']))
        if roll < 0.81:
            return g('continue', rng.choice(['', '', 'L1', 'L2', 'L9']))
        if roll < 0.85:
            return g('return')
        if roll < 0.89:
            return g('throw')
        if roll < 0.89 + resume:
            return g('trap', 'r' if rng.random() < 0.7 else '', body=statements(depth + 1, rng.randint(0, 4)),
                     more=statements(depth + 1, rng.randint(0, 2)))
        return g('func', rng.choice(['', 'rep', 'once']), maybe(expression, 0.3), body=statements(depth + 1))

    return g('script', '', body=statements(0, rng.randint(0, 6)))


def dump_graph(toy: GToy, graph) -> dict:
    position = {id(node): index for index, node in enumerate(graph.nodes)}
    nodes = [[toy.label(node.element), int(node.is_resumption_hub), int(node.is_hub_bound)] for node in graph.nodes]
    succ = [[position[id(n)] for n in node.successors] for node in graph.nodes]
    pred = [[position[id(n)] for n in node.predecessors] for node in graph.nodes]
    ids = {id(node): index for index, node in enumerate(graph.nodes)}
    kinds = sorted([ids[s], ids[t], kind.value] for (s, t), kind in graph._edge_kinds.items())
    completions = [[toy.label(statement), [position[id(n)] for n in ends]] for statement, ends in graph._completions.values()]
    spans = [[toy.label(statement), span.start, span.stop] for statement, span in graph._spans.values()]
    node_of = sorted([toy.labels[key] if key in toy.labels else -1, position[id(node)]] for key, node in graph._node_of.items())
    return {
        'nodes': nodes, 'succ': succ, 'pred': pred, 'kinds': kinds, 'completions': completions, 'spans': spans,
        'node_of': node_of, 'resuming': graph.carries_resumption,
        'hub_bound': sorted(index for index, node in enumerate(graph.nodes) if id(node) in graph.hub_bound),
    }


PROJ = {'may': Projection.MAY, 'forward': Projection.FORWARD}


def analysis_record(name: str, spec, rng: random.Random) -> dict:
    toy = GToy(spec)
    graphs = toy_graphs(toy)
    model = ControlFlowModel(graphs, toy_apart)
    dominators = DominatorModel(model)
    q: list = []

    def pos_of(graph):
        return {id(node): index for index, node in enumerate(graph.nodes)}

    def positions(graph, ids) -> list[int]:
        where = pos_of(graph)
        return sorted(where[key] for key in ids)

    def projection_name(p) -> str:
        return 'may' if p is Projection.MAY else 'forward'

    owners = [toy.label(graph.owner) for graph in graphs.values()]
    q.append(['owners', owners])
    for graph in graphs.values():
        owner = toy.label(graph.owner)
        nodes = graph.nodes
        n = len(nodes)
        where = pos_of(graph)
        q.append(['graph', owner, dump_graph(toy, graph)])

        def sample(k):
            return sorted(rng.sample(range(n), min(n, k)))

        # reached_from_entry before and after the tree, under both projections
        for p in ('may', 'forward'):
            q.append(['reached', owner, p, positions(graph, dominators.reached_from_entry(graph, PROJ[p]))])
        for p in ('may', 'forward'):
            c = graph.condensation(PROJ[p])
            q.append(['cond', owner, p, {
                'components': [[where[id(m)] for m in comp] for comp in c.components],
                'down': [list(c.downstream(k)) for k in range(len(c.components))],
                'up': [list(c.upstream(k)) for k in range(len(c.components))],
                'looped': [c.looped(k) for k in range(len(c.components))],
                'sizes': [c.size_up_to(k) for k in range(len(c.components))],
            }])
        for _ in range(4):
            sources = sample(rng.randint(0, 3))
            for forward in (True, False):
                for p in ('may', 'forward'):
                    result = acfg.flood([nodes[k] for k in sources], forward=forward, projection=PROJ[p])
                    q.append(['flood', owner, sources, forward, p, positions(graph, result)])
        q.append(['readings', owner, [[projection_name(acfg.walk_reading(node, forward=f, projection=PROJ[p]))
                                       for f in (True, False) for p in ('may', 'forward')] for node in nodes]])
        for _ in range(3):
            sources = sample(rng.randint(0, 3))
            barrier = sample(rng.randint(0, 2))
            result = acfg.normal_reach([nodes[k] for k in sources], barrier=[nodes[k] for k in barrier])
            q.append(['normal_reach', owner, sources, barrier, positions(graph, result)])
        q.append(['plain', owner, [[[where[id(t)] for t in acfg.plain_successors(node)],
                                    [where[id(t)] for t in acfg.plain_predecessors(node)]] for node in nodes]])
        q.append(['exit_reach', owner, [[positions(graph, ids) for ids in graph.exit_reach(node)] for node in nodes]])
        pairs = sorted({(where[id(s)], where[id(t)]) for s in nodes for t in s.successors})
        pairs += [(rng.randrange(n), rng.randrange(n)) for _ in range(3)]
        q.append(['edges', owner, [[s, t, graph.completes_into(nodes[s], nodes[t]), graph.is_exceptional(nodes[s], nodes[t]),
                                    graph.raise_taken(nodes[s], nodes[t]), graph.edge_kind(nodes[s], nodes[t]).value]
                                   for s, t in pairs]])
        for _ in range(2):
            names = rng.sample(['A', 'B', 'C', 'D'], rng.randint(0, 4))
            labelled = [[label, sample(rng.randint(0, 3))] for label in names]
            for forward in (True, False):
                for p in ('may', 'forward'):
                    reach = acfg.flood_labels({label: [nodes[k] for k in ks] for label, ks in labelled}, forward=forward,
                                              projection=PROJ[p])
                    result = [[k for k in range(n) if reach.reaches(label, nodes[k])] for label in ('A', 'B', 'C', 'D', 'Z')]
                    q.append(['labels', owner, labelled, forward, p, result])
            reach = acfg.reachable_forward_labels(graph, {label: [nodes[k] for k in ks] for label, ks in labelled})
            q.append(['forward_labels', owner, labelled,
                      [[k for k in range(n) if reach.reaches(label, nodes[k])] for label in ('A', 'B', 'C', 'D')]])
        for _ in range(2):
            sources = sample(rng.randint(0, 3))
            q.append(['forward_from_any', owner, sources, positions(graph, acfg.reachable_forward_from_any(graph, [nodes[k] for k in sources]))])
        for p in ('may', 'forward'):
            tree = dominators.tree_of(graph, PROJ[p])
            idom = [[where[node], where[dom]] for node, dom in tree.idom.items()]
            q.append(['dom', owner, p, idom, [tree.interval(node) and list(tree.interval(node)) for node in nodes]])
            pairs = [(rng.randrange(n), rng.randrange(n)) for _ in range(8)] + [(0, k) for k in range(min(n, 4))]
            q.append(['dominates_node', owner, p, [[a, b, dominators.dominates_node(graph, nodes[a], nodes[b], PROJ[p])] for a, b in pairs]])
        idom, order = immediate_dominators(graph.exit, lambda v: v.predecessors, lambda v: v.successors)
        q.append(['postdom', owner, [[where[id(v)], where[id(d)]] for v, d in idom.items()], [where[id(v)] for v in order]])
        for p in ('may', 'forward'):
            q.append(['reached', owner, p, positions(graph, dominators.reached_from_entry(graph, PROJ[p]))])
        q.append(['cycle', owner, positions(graph, nodes_on_a_cycle(graph))])

        def node_sets(_, node):
            element = node.element
            if element is None or '/' not in element.name:
                return set(), set()
            uses, defs = element.name.lstrip('q').split('/')
            return set(uses), set(defs)

        live_in, live_out = solve_liveness(graph, node_sets)
        q.append(['liveness', owner, [sorted(live_in[id(node)]) for node in nodes], [sorted(live_out[id(node)]) for node in nodes]])
        statements = [statement for statement, _ in graph._spans.values()]
        for _ in range(3):
            chosen = rng.sample(statements, min(len(statements), rng.randint(0, 3)))
            if rng.random() < 0.15:
                chosen.append(toy.root)
            test = graph.builder_of(chosen)
            q.append(['builder_of', owner, [toy.label(s) for s in chosen],
                      None if test is None else [k for k in range(n) if test(nodes[k])]])
        for statement in statements:
            q.append(['completion', owner, toy.label(statement), None if graph.completion_of(statement) is None else
                      [where[id(x)] for x in graph.completion_of(statement)],
                      None if graph.built_for(statement) is None else [where[id(x)] for x in graph.built_for(statement)]])
        # reaching queries
        defining = [k for k, node in enumerate(nodes) if node.element is not None and '/' in node.element.name
                    and 'a' in node.element.name.split('/')[1]]
        killing = [k for k, node in enumerate(nodes) if node.element is not None and '/' in node.element.name
                   and 'b' in node.element.name.split('/')[1]]
        for p in ('may', 'forward'):
            query = ReachabilityQuery(dominators, PROJ[p])
            ops = []
            for _ in range(12):
                roll = rng.random()
                if roll < 0.4:
                    src, tgt = rng.randrange(n), rng.randrange(n)
                    if rng.random() < 0.3:
                        src = 0
                    cands = sample(rng.randint(0, 4))
                    excl = rng.choice([None, None, src, rng.randrange(n)])
                    result = query.any_between(graph, nodes[src], nodes[tgt], [id(nodes[k]) for k in cands],
                                               excluding=None if excl is None else nodes[excl])
                    ops.append(['between', src, tgt, cands, excl, result])
                else:
                    use = rng.randrange(n)
                    defs = [[F'd{k}', k] for k in defining]
                    if rng.random() < 0.2 and defs:
                        defs.append([F'x{defs[0][1]}', defs[0][1]])
                    kills = [k for k in killing if rng.random() < 0.5]
                    pairs = [(value, nodes[k]) for value, k in defs]
                    kill_ids = [id(nodes[k]) for k in kills]
                    if roll < 0.7:
                        ops.append(['def', use, defs, kills, query.reaching_definition(graph, nodes[use], pairs, kill_ids)])
                    elif roll < 0.85:
                        ops.append(['defs', use, defs, kills, query.reaching_definitions(graph, nodes[use], pairs, kill_ids)])
                    else:
                        ops.append(['entry', use, defs, kills, query.order(graph, pairs).reaching(nodes[use], kill_ids, on_entry=True)])
            q.append(['reaching', owner, p, ops])
    # element-level questions
    labels = list(range(len(toy.nodes)))
    for label in labels:
        element = toy.nodes[label]
        located = model.locate(element)
        around = model.graph_around(element)
        q.append(['locate', label, None if located is None else [toy.label(located[0].owner), pos_of(located[0])[id(located[1])]],
                  None if model.node_of(element) is None else pos_of(model.node_of(element).graph)[id(model.node_of(element))],
                  None if around is None else toy.label(around.owner), model.built_from(element)])
    for _ in range(25):
        a, b = rng.choice(labels), rng.choice(labels)
        q.append(['dominates', a, b, dominators.dominates(toy.nodes[a], toy.nodes[b]),
                  dominators.strictly_dominates(toy.nodes[a], toy.nodes[b])])
    for node in toy.nodes:
        for statements in (node.body, node.more):
            if statements:
                q.append(['never_running', [toy.label(s) for s in statements], [toy.label(s) for s in dominators.never_running(statements)]])
                for s in statements:
                    q.append(['completes', toy.label(s), dominators.completes(s), dominators.never_runs(s)])
    for mode in ('none', 'site'):
        def site(owner):
            if owner.name == 'rep':
                return owner, True
            if owner.name == 'once':
                return owner, False
            return None
        cycles = CycleModel(model, None if mode == 'none' else site)
        q.append(['repeats', mode, [cycles.repeats(node) for node in toy.nodes]])
    # same_as: each graph against itself built again, and against the graph of another owner
    rebuilt = toy_graphs(toy)
    keys = list(graphs)
    for index, key in enumerate(keys):
        other = keys[(index + 1) % len(keys)]
        q.append(['same_as', toy.label(graphs[key].owner), graphs[key].same_as(rebuilt[key]), graphs[key].same_as(rebuilt[other])])
    # a source from another body
    if len(keys) > 1:
        first, second = graphs[keys[0]], graphs[keys[1]]
        try:
            acfg.reachable_forward_from_any(first, [second.entry])
            error = None
        except ValueError as raised:
            error = [type(raised).__name__, str(raised)]
        q.append(['foreign', toy.label(first.owner), toy.label(second.owner), error])
    return {'kind': 'analysis', 'name': name, 'tree': spec, 'q': q}


def random_digraph(rng: random.Random):
    n = rng.randint(0, 12)
    density = rng.choice([0.05, 0.15, 0.3, 0.5])
    adj = []
    for v in range(n):
        out = [w for w in range(n) if rng.random() < density]
        rng.shuffle(out)
        if out and rng.random() < 0.1:
            out.append(out[0])
        adj.append(out)
    return n, adj


def digraph_record(name: str, n: int, adj: list[list[int]], rng: random.Random) -> dict:
    q: list = []

    def succ(v):
        return adj[v]

    def pred(v):
        return [u for u in range(n) for w in adj[u] if w == v]

    for _ in range(3):
        start = rng.sample(range(n), rng.randint(0, n))
        q.append(['scc', start, strongly_connected_components(start, succ)])
        c = Condensation(start, succ)
        info = {
            'components': [list(comp) for comp in c.components],
            'down': [list(c.downstream(k)) for k in range(len(c.components))],
            'up': [list(c.upstream(k)) for k in range(len(c.components))],
            'looped': [c.looped(k) for k in range(len(c.components))],
            'sizes': [c.size_up_to(k) for k in range(len(c.components))],
            'number_of': [c.number_of(v) for v in range(n)],
        }
        for downstream in (True, False):
            acc = c.accumulate(lambda k: frozenset({k}), frozenset.__or__, downstream=downstream)
            info['acc_down' if downstream else 'acc_up'] = [sorted(x) for x in acc]
            sums = c.accumulate(lambda k: len(c.components[k]), int.__add__, downstream=downstream)
            info['sum_down' if downstream else 'sum_up'] = sums
        q.append(['condensation', start, info])
        count = len(c.components)
        if count:
            for downstream in (True, False):
                modulus = rng.randint(2, 5)
                memo: dict[int, bool] = {}
                tested: list[int] = []

                def test(k):
                    tested.append(k)
                    return k % modulus == 0

                answers = []
                for _ in range(4):
                    k = rng.randrange(count)
                    tested.clear()
                    answers.append([k, c.holds(k, test, memo, downstream=downstream), list(tested)])
                q.append(['holds', start, downstream, modulus, answers, sorted([k, v] for k, v in memo.items())])
                memo = {}
                limit = rng.randrange(count)
                answers = []
                for _ in range(4):
                    k = rng.randrange(count)
                    tested.clear()
                    answers.append([k, c.found_within(k, test, memo, downstream=downstream, limit=limit), list(tested)])
                q.append(['found_within', start, downstream, modulus, limit, answers, sorted([k, v] for k, v in memo.items())])
    for _ in range(3):
        if not n:
            break
        entry = rng.randrange(n)
        idom, order = immediate_dominators(entry, succ, pred)
        q.append(['idom', entry, [[v, d] for v, d in idom.items()], order])
        idom, order = immediate_dominators(entry, pred, succ)
        q.append(['ipdom', entry, [[v, d] for v, d in idom.items()], order])
    return {'kind': 'digraph', 'name': name, 'n': n, 'adj': adj, 'q': q}


def written_gtrees():
    def g(op, name='', a=None, b=None, c=None, d=None, body=(), more=()):
        return [op, name, a, b, c, d, list(body), list(more)]

    def s(name='a/b'):
        return g('s', name)

    yield 'empty script', g('script')
    yield 'one statement', g('script', body=[s()])
    yield 'unreachable tail after return', g('script', body=[s(), g('return'), s('/a'), s('a/')])
    yield 'unreachable tail after throw', g('script', body=[s(), g('throw'), s('/a')])
    yield 'self loop: while with empty body', g('script', body=[g('while', '', None, None)])
    yield 'self loop: do with empty body', g('script', body=[g('do', '', None, None)])
    yield 'self loop: iterated empty switch', g('script', body=[g('switch', 'Ci', body=[g('arm'), g('arm')])])
    yield 'for with nothing', g('script', body=[g('for', '', None, None, None, None), s()])
    yield 'for with only continue', g('script', body=[g('for', '', None, None, None, g('continue')), s()])
    yield 'labelled continue out of nested loops', g('script', body=[
        g('while', 'L1', None, g('block', body=[g('while', 'L2', None, g('block', body=[s(), g('continue', 'L1'), s()]))])), s()])
    yield 'break to a label that binds no loop', g('script', body=[g('label', 'L1', g('block', body=[s(), g('break', 'L1'), s()])), s()])
    yield 'try with finally and jumps', g('script', body=[g('while', '', None, g('try', '', g('block', body=[
        s(), g('break'), g('continue'), g('return')]), g('finally', body=[s('a/')]), body=[g('handler', '', s())]))])
    yield 'nested finalizers', g('script', body=[g('while', '', None, g('try', '', g('try', 'e', g('block', body=[g('break')]),
                                                 g('finally', body=[s()])), g('finally', body=[s()])))])
    yield 'resuming trap', g('script', body=[g('trap', 'r', body=[s('a/'), s('/a'), s('qa/b')], more=[s('b/')]), s('ab/')])
    yield 'nested resuming traps', g('script', body=[g('trap', 'r', body=[s(), g('trap', 'r', body=[s(), s()], more=[s()]), s()],
                                                       more=[g('trap', 'r', body=[s()], more=[])])])
    yield 'function owns a graph', g('script', body=[s(), g('func', 'rep', g('e', 'a/'), body=[s(), g('while', '', None, s())]),
                                                     g('func', 'once', body=[s()]), s()])
    yield 'irreducible', g('script', body=[g('if', '', None, g('do', '', None, s()), g('while', '', None, s()))])


def cfg_frames(name: str, spec) -> dict:
    def passes(limit: int) -> bool:
        toy = GToy(spec)
        before = sys.getrecursionlimit()
        sys.setrecursionlimit(stack_depth() - 1 + limit)
        try:
            toy_graphs(toy)
        except RecursionError:
            return False
        finally:
            sys.setrecursionlimit(before)
        return True

    low, high = 1, 6000
    assert passes(high)
    while low < high:
        middle = (low + high) // 2
        if passes(middle):
            high = middle
        else:
            low = middle + 1
    return {'kind': 'cfgframes', 'name': name, 'tree': spec, 'need': low}


def cfg_frame_shapes():
    def g(op, name='', a=None, b=None, c=None, d=None, body=(), more=()):
        return [op, name, a, b, c, d, list(body), list(more)]

    def s(name='a/b'):
        return g('s', name)

    wrappers = {
        'block': lambda x: g('block', body=[x]),
        'block2': lambda x: g('block', body=[s(), x, s()]),
        'if': lambda x: g('if', '', None, x, None),
        'ifelse': lambda x: g('if', '', None, s(), x),
        'while': lambda x: g('while', '', None, x),
        'whilel': lambda x: g('while', 'L1', None, x),
        'do': lambda x: g('do', '', None, x),
        'for': lambda x: g('for', '', s(), g('e', 'a/'), g('e', '/a'), x),
        'forin': lambda x: g('forin', '', g('e', 'a/'), g('e', '/b'), x),
        'chain': lambda x: g('chain', '', c=x, body=[g('clause', '', g('e', 'a/'), s())]),
        'clause': lambda x: g('chain', '', body=[g('clause', '', g('e', 'a/'), x)]),
        'switch': lambda x: g('switch', 'S', body=[g('arm', body=[x])]),
        'switchi': lambda x: g('switch', 'Cxi', body=[g('arm', body=[s()]), g('arm', body=[x])]),
        'try': lambda x: g('try', '', x, None, body=[g('handler', '', s())]),
        'catch': lambda x: g('try', 'e', s(), None, body=[g('handler', '', x)]),
        'finally': lambda x: g('try', '', s(), g('finally', body=[x])),
        'label': lambda x: g('label', 'L2', x),
        'labelb': lambda x: g('labelb', 'L2', g('while', '', None, x)),
        'trap': lambda x: g('trap', '', body=[x], more=[s()]),
        'trapr': lambda x: g('trap', 'r', body=[x], more=[s()]),
        'traph': lambda x: g('trap', 'r', body=[s()], more=[x]),
        'func': lambda x: g('func', '', body=[x]),
    }
    leaves = {'stmt': s(), 'qstmt': s('qa/'), 'break': g('break'), 'continue': g('continue'), 'throw': g('throw'),
              'return': g('return')}
    for wrapper, wrap in wrappers.items():
        for leaf in ('stmt', 'break', 'return'):
            for depth in (1, 2, 6, 25):
                inside = leaves[leaf]
                for _ in range(depth):
                    inside = wrap(inside)
                yield F'{wrapper} {depth} deep around {leaf}', g('script', body=[inside])
    for leaf, inside in leaves.items():
        yield F'{leaf} alone', g('script', body=[inside])
    yield 'empty', g('script')
    mixed = s()
    for k, wrapper in enumerate(['trapr', 'finally', 'while', 'catch', 'switchi', 'trapr', 'for', 'traph', 'labelb', 'do'] * 3):
        mixed = wrappers[wrapper](mixed)
    yield 'mixed 30 deep', g('script', body=[mixed])


def analysis_main(target: Path) -> None:
    sys.setrecursionlimit(10000)
    rng = random.Random(1231)
    records = []
    for name, spec in written_gtrees():
        records.append(analysis_record(name, spec, rng))
    for number in range(360):
        size = rng.choice([3, 6, 10, 18, 30])
        resume = rng.choice([0.0, 0.03, 0.08])
        spec = random_gtree(rng, size, resume)
        records.append(analysis_record(F'random {number}', spec, rng))
    for number in range(100):
        spec = random_gtree(rng, rng.choice([6, 12, 24]), 0.25)
        records.append(analysis_record(F'random trapped {number}', spec, rng))
    for name, spec in cfg_frame_shapes():
        records.append(cfg_frames(name, spec))
    for number in range(150):
        n, adj = random_digraph(rng)
        records.append(digraph_record(F'digraph {number}', n, adj, rng))
    with open(target, 'w', encoding='utf8', newline='\n') as out:
        for record in records:
            out.write(json.dumps(record, separators=(',', ':')))
            out.write('\n')
    counts: dict[str, int] = {}
    for record in records:
        counts[record['kind']] = counts.get(record['kind'], 0) + 1
    print(F'{target}: {counts}')


def main() -> None:
    here = Path(__file__).resolve().parent.parent
    if len(sys.argv) > 1 and sys.argv[1] == 'analysis':
        analysis_main(Path(sys.argv[2]) if len(sys.argv) > 2 else here / 'core' / 'scripts_base_cfgtoy.jsonl')
        return
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else here / 'core' / 'scripts_base.jsonl'
    records: list[dict] = []
    for name, ops, flags in written_cache_scenarios():
        records.append(run_cache_scenario(name, ops, **flags))
    rng = random.Random(20261231)
    number = 0
    for family in ('names', 'reuse', 'unkept', 'plain', 'derived', 'options', 'mixed'):
        for holding in (True, False):
            for check_reuse in (False, True):
                for _ in range(40):
                    number += 1
                    ops = random_cache_scenario(rng, family)
                    records.append(run_cache_scenario(F'random {number} ({family})', ops, holding, check_reuse))
    for name, tree, cfg, start in written_unit_scenarios():
        records.append(run_unit_scenario(name, tree, cfg, start))
    for number in range(600):
        tree, cfg, start = random_unit_scenario(rng)
        records.append(run_unit_scenario(F'random {number}', tree, cfg, start))
    for walks, looks_at in ((False, None), (False, 'fn'), (True, None), (True, 'fn')):
        error = None
        try:
            pass_type({'rule': 'fn', 'walks': walks, 'looks_at': looks_at})
        except TypeError as raised:
            error = [type(raised).__name__, str(raised)]
        records.append({'kind': 'declaration', 'walks': walks, 'looks_at': looks_at, 'error': error})
    for name, tree, cfg in frame_scenarios():
        records.append(frames_needed(name, tree, cfg))
    with open(target, 'w', encoding='utf8', newline='\n') as out:
        for record in records:
            out.write(json.dumps(record, separators=(',', ':')))
            out.write('\n')
    counts: dict[str, int] = {}
    for record in records:
        counts[record['kind']] = counts.get(record['kind'], 0) + 1
    print(F'{target}: {counts}')


if __name__ == '__main__':
    main()
