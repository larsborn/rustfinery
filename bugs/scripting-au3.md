# Defects in the reference found while porting the AutoIt deobfuscator (`dau3`)

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I"`.

## 1. `parse_payload` memoizes every `Execute` payload for the life of the process

What happens: `refinery/lib/scripts/au3/analysis/existence.py:124` decorates `parse_payload`
with `functools.lru_cache(maxsize=None)`. Every distinct payload text any script ever passed to
`Execute` stays alive, together with the syntax tree parsed from it, until the interpreter
exits. A long-running refinery process (a pipeline over many samples, a service) grows without
bound, and the cached trees carry parent pointers into nothing that is ever freed.

    $PY -c "from refinery.lib.scripts.au3.analysis.existence import parse_payload as p
    for k in range(100000): p('1+%d' % k)
    print(p.cache_info())"
    -> CacheInfo(hits=0, misses=100000, maxsize=None, currsize=100000)

What should happen: the memo lives as long as the run (the model cache) or is bounded.

Suggested fix: `functools.lru_cache(maxsize=4096)`, or keep the memo on `Au3ModelCache` next to
`_probes`.

Rust: deviates harmlessly; the parsed payloads are memoized per tree (a stash on the root of the
tree the call belongs to) and dropped with the tree. Output is the same, since the parse is
deterministic and the memoized trees are only read.

## 2. `Au3Script.errors` is not a child field, contrary to its annotation

What happens: `refinery/lib/scripts/au3/model.py:24` declares `errors: list[Au3ErrorNode]`, but
`_classify_fields(Au3Script)` answers `[('body', Kind.ChildList)]`: the annotation names a class
that is defined further down the module, so the field is classified as a plain value. The repair
records the parser files only there have no parent, and no walk meets them.

    $PY -c "from refinery.lib.scripts import _classify_fields
    from refinery.lib.scripts.au3.model import Au3Script
    from refinery.lib.scripts.au3.parser import Au3Parser
    print(_classify_fields(Au3Script))
    print([e.parent for e in Au3Parser('Until \$a = 1').parse().errors])"
    -> [('body', <Kind.ChildList: 2>)]
    -> [Au3Script@0, None]

The behaviour is the one the docstring asks for ("No pass reads the list"), so the output is
right; the classification is an accident of annotation order. If the class order changes, every
analysis that walks the script (the scope model's `error_nodes`, the usage census of unparsed
text) starts reading the repair records, and `Until $a = 1` keeps its dead `$a = 1`.

Suggested fix: make the intent explicit, e.g. mark the field as non-child in the model
(`field(metadata={'child': False})` or a type that `_classify_fields` skips) instead of relying
on the forward reference.

Rust: matches the reference; `errors` is a value field of `Au3::Script`
(`src/scripts/au3/model.rs`).
