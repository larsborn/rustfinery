# `crate::scripts::base`: the foundation of the script deobfuscators

A port of `refinery.lib.scripts` (`__init__.py`, `pipeline.py`, `modelcache.py`, `unitpass.py`,
`analysis/units.py`, and the flow analyses `analysis/{cfg,components,cycles,dominance,liveness,reaching}.py`
in `analysis/`) and of the unit base class `IterativeDeobfuscator` (`src/units/scripting/common.rs`). VBA
(`src/scripts/vba`, `src/units/scripting/vba`) is the first language built on it; read it as the
worked example. AutoIt (`src/scripts/au3`, `src/units/scripting/au3`) is the first that shares
analysis models between its transforms through a model cache.

## What has to be preserved

The text a deobfuscator prints must be byte-identical to the reference. That depends on

- the order in which transformers run, the fixpoint iteration and the step budget
  (`pipeline.rs` follows `pipeline.py` statement by statement);
- the order in which a pass meets nodes: `Tree::walk` pops the *last* child first, exactly like
  `Node.walk`, and `Tree::walk_in_order` is source order. Passes that collect things "in walk
  order" (dict insertion order in Python: use `indexmap::IndexMap`) depend on it;
- the order of the child fields of a node, which is the order of the dataclass fields;
- Python semantics of strings and numbers (`pystr.rs`, `pynum.rs`);
- what the reference does when it fails: an exception (the unit fails), a `DeobfuscationLimit`
  (partial result), or a `RecursionError` (the unit returns its input unchanged).

## The tree (`tree.rs`)

Python has a web of mutable node objects with parent pointers and finds children by reflection
over dataclass fields. Here:

- `Tree<K>` is an arena that owns every node of one run. A node is a `NodeId` (a `Copy` index).
  Node identity (`is`, `id(node)`) is `NodeId` equality. Nodes are never freed during a run, so
  an id never dangles; a node that was removed from its parent is merely no longer reachable.
- `K` is the node enum of the language, one variant per node class, defined with
  `crate::script_nodes!`. The macro implements `Kind`: the class name of the reference
  (`VbaBinaryExpression`), whether the node is a program root, and the child fields by name, in
  declaration order. A child field is marked `#[child]` and has one of four shapes:

  | Python field | Rust field | `SlotKind` |
  |---|---|---|
  | `Expression \| None` | `Option<NodeId>` | `Node` |
  | `list[Statement]` | `Vec<NodeId>` | `List` |
  | `list[Expression \| None]` | `Vec<Option<NodeId>>` | `Sparse` |
  | `list[tuple[..., Node, ...]]` | `Vec<T>` with `T: TupleItem` | `Tuples` |

  A single child is always `Option<NodeId>`, also where Python declares it without `None`.
  Everything else is a value field (`String`, `bool`, enums, `Vec<String>`).
- `Node<K>` adds what the base class `Node` has: `offset`, `parent`, `leading_comments`,
  `trailing_comments`, and the edit marks.
- Read with `tree.kind(id)` and a `match`/`if let`; `tree.children(id)`, `tree.child(id,
  "field")`, `tree.list(id, "field")`, `tree.parent(id)`.
- **Build** with `tree.add(kind)` / `tree.add_at(kind, offset)`. This is the constructor of the
  reference including `__post_init__`: children are adopted, except children a program holds,
  which stay where they are until the new node is installed.
- **Edit** only through the tree, as in Python: `set_child`, `set_child_list`,
  `set_sparse_list`, `set_body`, `replace_in_parent`, `replace_each_in_parent`,
  `remove_from_parent`, `BodyEdit`, `ListRemoval`, `restore`, and `tree.edit(id, |kind| ...)`
  for everything else (this is `set_value`, and the way to edit a tuple list). Each of them
  adopts, marks the edit (`tree_version`, `edited_since`, `written_since`, `mutation_epoch`) and
  records itself in an open journal. `tree.kind_mut(id)` / `tree.node_mut(id)` are the raw
  writes that move no version: for a parser filling a node it is still building, and nothing
  else (the reference appends to `clause.body` the same way).
- What Python keeps in module globals is per tree: the mutation epoch and the open
  `EditJournal`. One `Tree` may hold many roots (the program, snippets parsed apart, clones,
  detached nodes). Parse a snippet into the *same* tree if a pass grafts parts of it.
- `EditJournal`: `tree.journaled(|tree| ...)` returns the result and an `Undo`;
  `tree.apply_undo(undo)` gives the tree back. `tree.undoing(|tree| ...)` is the trial whose
  edits are not kept. An entry stores the whole node kind it overwrote instead of one field.
- Stashes (`set_stash`) and `kept_results` are maps on the tree keyed by node.
- `Walk` is the lazy form of `walk`/`walk_in_order` for code that edits the tree while it
  walks; like the Python generator, it reads the children of a node when it is resumed.
- Not ported: the `children()` memo (an optimization), and `canonical` / `is_well_formed` /
  `spells_its_source`, which only the tests of the reference and a few JS/PS1 passes use. A
  language that needs `canonical` implements it on its enum.

## Failures and the frame budget

Rust has no exceptions and no recursion limit, the reference has both, and both are visible:

- `tree.fail_with(error)` notes that the reference raises here. The first failure is kept;
  whoever started the work reads it with `tree.take_failure()`. After a failure every
  `tree.enter` answers `false`, so recursion unwinds quickly; code that loops must not rely on
  results after a failure (they are discarded).
- The reference runs under `sys.setrecursionlimit(10000)` and returns the input *unchanged*
  when a script nests deeper. A long chain like `a & b & c & ...` (2500 terms) is enough, so
  this is not a corner case. Every function that corresponds to a recursive Python function
  therefore counts the frames of the reference: `if !tree.enter(n) { return ... }` ...
  `tree.leave(n)`, where `n` is the number of Python frames between two recursion steps
  (`Visitor.visit` 1, the handler 1, `generic_visit` 1, a helper it calls 1, ...), and
  `tree.probe(n)` for a leaf call that is `n` frames deep. `generic_visit`, the pipeline and
  `clone_node` already count their own frames. Calibrate against the reference with a binary
  search over the nesting depth; `temp/vba/calib.py` does this for VBA and all of its shapes
  agree exactly.
- `common::process` runs the unit on a thread with a 1 GiB stack, so ten thousand counted
  frames never overflow the native stack.

## Transformers (`visit.rs`) and the pipeline (`pipeline.rs`)

- A transformer is a struct with a `TransformerState` that implements `Transformer<K>`:
  `visit(&mut self, tree, node) -> Option<NodeId>` returns the replacement or `None`. The
  dispatch of the reference (`visit_ClassName`) is a `match tree.kind(node)`; the default arm
  calls `generic_visit(self, tree, node)`, and a handler calls it where the reference calls
  `self.generic_visit(node)`. `mark_changed(tree)` is `self.changed = True`.
- A pass that fails calls `tree.fail_with`; one that reaches a bound sets
  `state_mut().limit = Some(message)` (`DeobfuscationLimit`).
- `TransformerSpec` is the transformer *class* (name, `self_converging`, constructor),
  `TransformerGroup` and `DeobfuscationPipeline` are the classes of the same name. `Run` holds
  what `run` takes as keyword arguments (`max_steps`, `models`, `options`, `observer`,
  `records`, `ended`); `PassRecords`, `GroupRunRecords`, `PipelineObserver` are ported.
  `Stop` is `DeobfuscationLimit` / `DeobfuscationTimeout` / any other exception.
- `PipelineObserver::fork` / `merge` are default methods, as in the reference: `fork` returns a
  boxed `NullObserver` (the base class, which records nothing) and `merge` does nothing. An
  observer that overrides both and needs its own type back in `merge` returns `Some(self)` from
  `as_any_mut` (an addition of the port: Python reads the attributes of the fork directly) and
  downcasts the fork it is handed.

## Synthesizers (`synth.rs`)

`SynthBuffer` is the output buffer of `Synthesizer` (`write`, `newline`, `depth`, `col`,
`capture`/`rewind`). A synthesizer owns one and dispatches with a `match`; it counts three
frames per visited node (`Synthesizer.visit`, `Visitor.visit`, the handler).

## Strings and numbers

- `pystr`: script text is a Rust `String`, with every lone surrogate `U+D800..U+DFFF` stored
  as `U+10F800..U+10FFFF`. Use `pystr::chr`/`ord`, `len` (code points), `slice`, `lower`,
  `upper`, `strip`, `compare`, and the predicates `is_printable`, `is_alpha`, `is_alnum`,
  `is_digit`, `is_space` (tables generated from the reference interpreter; the predicates of
  `char` differ). `decode`/`encode_utf8` are the codecs with `surrogateescape` and
  `surrogatepass`; the legacy code pages are in `codecs.bin`.
- `pynum`: `Num` (int, float, complex) with `add`, `sub`, `mul`, `truediv`, `pow` and the
  errors of Python, `int_str` (the 4300 digit limit), `complex_str`.
- Lexers work on `Vec<char>` with offsets in code points, like the reference.

## The unit (`src/units/scripting/common.rs`)

Implement `Language` (`parse`, `transform`, `synthesize`) and call `common::process` from the
`process` of the unit. It guesses the encoding, decodes, runs up to `--timeout` rounds, turns
`Stop::Limit`/`Stop::Timeout` into a partial result with the messages of the reference, and
passes the input on unchanged after a `RecursionError`. Each of the three methods receives the
`Frames` in use and calls `tree.set_frame_limit(frames.limit, frames.used + k)`, where `k` is
the number of frames of the unit's own method.

## Adding a language

1. `model.rs`: the node enum with `script_nodes!`, fields in dataclass order, inherited fields
   first; helper predicates for the base classes (`is_statement`, ...).
2. `lexer.rs`, `parser.rs`: mirror the reference method by method (its error recovery is
   observable). The parser owns the `Tree` while it parses; one `framed` call per method.
3. `synth.rs`, the transforms, and a function that builds the `DeobfuscationPipeline` with the
   groups, dependencies and invalidators of the reference.
4. The unit: a `Language` impl and `unit_entries!`.
5. Vectors: take the snippets of the Python tests, write many more, and ask the reference
   (`conformance/tools/ask.py`). Include inputs on which the reference raises, and inputs at
   the nesting limit.

## Model caches (`modelcache.rs`)

A port of `modelcache.py`. The cache of a language is a struct with one `Option<Rc<Model>>`
field per model and a `ModelCacheBase`; it implements `ModelCache` (`crate::model_slots!`
writes the slot plumbing) and `AnalysisCache`. A model is read through `lazy(tree, "slot",
|c| &mut c.slot, |cache, tree| build(...))`: the slots are dropped together when the version of
the root moves (`Tree::tree_version`) or a transformer calls `mark_changed`, and rebuilt on the
next read. `deobfuscate` creates one cache, wraps it in `Shared` and hands `shared()` to
`Run::models`; a transformer gets it back with `Cache::for_transformer(self.state_mut(), tree,
node)` and reads models inside `shared.with(|cache| ...)` (never call `mark_changed` inside
`with`: it borrows the cache to invalidate it). Kept slots (`KeptSlot`, `kept`, `derived`),
pins (`pinned`, `hold`, `renew`, `warm`) and `beside` are ported as well; AutoIt
(`src/scripts/au3/analysis/cache.rs`) uses only `lazy` and `for_transformer`. A build that
fails notes the failure on the tree like every other step; the caller checks `tree.failed()`.

## Unit passes (`unitpass.rs`)

A port of `unitpass.py` (`UnitTransformer`, `unit_visit`, `Looks`, `Reach`, `Due`). No ported
language uses it yet (VBA and AutoIt do not; JavaScript and PowerShell will).

## Flow analyses (`analysis/`)

A port of the language-independent analysis package: the per-body control-flow graphs and the
solvers that read them. A language contributes its `CfgBuilder` and the oracles; JavaScript and
PowerShell are the consumers in the reference.

- `cfg.rs`: a `CfgNode` object is a `CfgNode` handle (`Copy`, the serial of its graph and an arena
  index); `id(node)` maps become maps keyed by the handle, `frozenset[int]` results are `CfgSet`
  (an `IndexSet`; the reference's order is that of memory addresses, every caller tests membership).
  The fields of a node are read through its graph (`graph.successors(n)`, `graph.element(n)`, ...).
  A node is created in the arena and appended to `nodes` apart (`create_node` / `append_node`),
  because PowerShell's report node joins `nodes` late. `ControlFlowGraph` keeps its memos
  (`exit_reach`, `condensation`, `derived`) behind `RefCell`s, so it is shared as
  `Rc<ControlFlowGraph>`; `Graphs` is the `dict[int, ControlFlowGraph]` keyed by owner.
  The walks (`flood`, `normal_reach`, `flood_labels`, ...) take the graph explicitly: every source
  must be one of its nodes, as it is in every caller of the reference.
- `CfgBuilder` is a trait. A language implements `state`/`state_ref` (a `BuilderState`, whose
  public fields are the `cfg`, `_handlers`, `_targets`, `_finalizers`, `_resumptions` and
  `_pending_labels` of the reference; targets live in an arena so that a landing keeps naming its
  target while PowerShell swaps the stack), `body_blocks` and `statement`, and overrides `block`,
  `member`, `offers`, `escape`, `handler_body_guard`, `evaluated` or `draw` where the reference
  overrides them; `super().x` is `self.base_x`. The context manager `resumption` is
  `with_resumption` (or `open_resumption` / `close_resumption`).
- Every builder method takes the tree and counts the frames of the Python function it mirrors:
  the methods on the recursion path give up at once when the budget is exhausted, the leaves
  (edges, nodes) keep the builder consistent and only note the failure; a caller reads
  `tree.failed()` before it uses the graph. Leaf depths inside `_draw` (the `enum.Flag`
  arithmetic) are modelled; 272 calibration records of nested shapes agree exactly.
- `ElementLocator` does not hold the `apart` callback: `locate` takes it, and `ControlFlowModel`
  passes its own. `Flow` is the trait of the three methods `DominatorModel` and `CycleModel` call
  (`graph_of`, `graph_around`, `locate`), so that a language model overriding them can stand in.
  The locator of a model is an `Rc<RefCell<ElementLocator>>`, shared with the model an update
  makes from it, as in the reference.
- `components.rs`, `dominance.rs`, `liveness.rs`, `reaching.rs`, `cycles.rs` are generic over the
  vertex, value and definition types (`Clone + Hash + Eq`, equality standing for identity).
  `ReachabilityQuery` keys its candidate-set memos by the sorted members (set equality, as
  `frozenset`); `DefinitionOrder` is handed back as `Rc<RefCell<_>>` and asked with the query:
  `order.borrow_mut().reaching(&mut query, graph, use, kills, on_entry)`.
- Nothing in the package recurses except the builder, which counts its frames.

## Not ported

- `canonical`, `is_well_formed`, `spells_its_source`: only the tests of the reference use them
  (AutoIt's `test_fidelity.py`); a language that needs `canonical` implements it on its enum.

## Verification status

`modelcache.rs` is exercised end to end by the AutoIt vectors. `tests/scripts_base.rs` replays
`conformance/tools/scripts_base_vectors.py`, which drives the reference through toy languages:

- `conformance/core/scripts_base.jsonl`: 1177 scripted cache scenarios (kept slots, derived
  slots, pins, renewals, `beside`, `for_transformer`, both `holding` and `check_reuse` settings)
  agree step by step, apart from one listed divergence: `ModelCache::beside` keeps the value of a
  `make` that failed (the API has no error channel), where the reference keeps nothing when `make`
  raises. 680 unit-pass runs (order, code, trace of every hook, result, errors) and the
  declaration check agree. The frame records of unit passes do not all agree (41 of 146 differ by
  one to three frames): `unitpass.rs` leaves the leaf calls `due` (with `UnitTree.of`) and
  `takes_its_turn` uncounted, and those are the deepest frames of shallow runs; that test is
  `#[ignore]`d with the reason.
- `conformance/core/scripts_base_cfgtoy.jsonl`: 477 toy programs (every builder shape, labels,
  finalizers, resuming traps, nested functions, refused handler edges) with about 65000 queries of
  every public function of `analysis/` under both projections, 150 random digraphs (components,
  condensation, `accumulate`, `holds`, `found_within`, dominators, post-dominators), and 272 frame
  calibrations of the builder: all agree.

## Note: CPython's separate C recursion budget

In CPython 3.13, a bound-method call with star arguments (`self.f(*args)`) goes through C and
counts against a separate C recursion budget in addition to the Python frame limit. A parser
that nests such calls hits that budget first. The PHP parser models it privately
(`src/scripts/php/parser.rs`, `C_BUDGET`); a language with the same pattern needs the same.
