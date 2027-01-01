# Defects in the semantic walker of uncompyle6 3.9.3 (`uncompyle6/semantics/`)

Paths are relative to `oracle/.venv/Lib/site-packages/uncompyle6/semantics/`. Reproductions use
the oracle interpreter `oracle/.venv/Scripts/python.exe -I`. The Rust port
(`src/decompile/uncompyle6/semantics/`) matches the reference in all of them.

## 1. `customize3.py` compares the version tuple with floats

`customize3.py:181` `if version == 3.0:` and `:218` `elif version == 3.3:` compare a tuple with a
float, which is always false. The 3.0 rules (`ifstmt30`, `ifnotstmt30`, `try_except30`,
`n_comp_iter`) and the 3.3 `n_yield_from` are never installed. Same in `make_function3.py:598`
(`self.version == 3.5`).

    python -I -c "from uncompyle6.semantics.consts import TABLE_DIRECT as T; from uncompyle6.semantics.customize import customize_for_version as c
    class D: pass
    d=D(); d.TABLE_DIRECT=dict(T); d.TABLE_R={}; c(d, False, (3, 0)); print('ifstmt30' in d.TABLE_DIRECT)"

Actual: `False`. Expected: `True`. Fix: compare with `(3, 0)` / `(3, 3)` / `(3, 5)`.

## 2. `customize.py:297` installs `n_exec_smt` instead of `n_exec_stmt`

The Python 2 `exec` action is stored under a misspelled name; it is harmless only because
`NonterminalActions.n_exec_stmt` (n_actions.py:592) has the same code.

## 3. `customize35.py:70,75` `node.kind == "call"` is a comparison, not an assignment

`async_call` of 3.5/3.6 writes the template with the node still named `async_call` (the 3.7
version in customize37.py assigns). No visible effect today because the template does not look
at the kind, but the statement is dead code.

## 4. `customize36.py:684` `unicode` is not defined

`n_joined_str` asserts `expr[0] == "LOAD_STR" or expr[0] == "LOAD_CONST" and
isinstance(expr[0].attr, unicode)`. For a `joined_str` whose part is a `LOAD_CONST` the name
lookup raises `NameError: name 'unicode' is not defined` instead of an assertion or output.
Fix: `str`.

## 5. `util.py:54` `better_repr(i)` without `version`

`better_repr` of a list with more than one item calls itself without the `version` argument:
`TypeError: better_repr() missing 1 required positional argument: 'version'`
(`python -I -c "from uncompyle6.util import better_repr; better_repr([1,2], (3,8))"`). Reached
through `n_LOAD_CONST` -> `pp_tuple` for a constant tuple that contains a list (only in mutated
bytecode). Fix: pass `version`.

## 6. `transform.py:132` the assertion on a `MAKE_FUNCTION` pattr can never hold

`assert len(mkfunc_pattr) == 4 and isinstance(mkfunc_pattr, int)` tests a tuple for being an
int; whenever `pattr` is a tuple the transform raises a bare `AssertionError`, which escapes
`build_ast` (it is raised after the parse, so it is not turned into a ParserError).
Fix: `isinstance(mkfunc_pattr[0], int)` or drop the assertion.

## 7. `make_function3.py:259` `no_paramnames` is not defined

An annotated function (3.0 to 3.5) with a `return` annotation whose parameters span several
source lines raises `NameError: name 'no_paramnames' is not defined`.

## 8. `pysource.py:1049` `build_class` mutates the shared constant `PASS`

When the class body has no tokens, `build_ast` returns the module constant `consts.PASS`, and
`build_class` then does `ast[0] = ast[0][0]` on it: every later use of `PASS` in the same
process sees `stmts -> stmt -> pass` instead of `stmts -> sstmt -> stmt -> pass`. The output is
the same ("pass"), so the port builds a fresh tree each time.

## 9. `customize36.py` / `customize37.py` update the module global `PRECEDENCE`

`customize_for_version36/37` assign into `consts.PRECEDENCE` (not a copy), so the precedences of
one decompilation leak into the next one in the same process (e.g. after a 3.7 file,
`attribute37`, `if_exp_37a`, `formatted_value2`, `dict_unpack` stay in the table of a 3.6 or 2.7
walker, and `formatted_value1` changes between 100 and 38). The port uses the table as it is
right after `customize_for_version` of the version in a fresh process; the keys that can leak
only occur in trees of the versions that set them.

## 10. `gencomp.py:518` falls into a debugger on a bad index

`comprehension_walk_newer` catches the `IndexError` of `node[in_node_index]` with a bare
`except` and runs `from trepan.api import debug; debug()`; without trepan installed this raises
`ModuleNotFoundError: No module named 'trepan'`, with trepan it stops in an interactive
debugger (a hang in a batch process).

## 11. `gencomp.py:653,696` `list_ifs.append([1])`

For a `list_if` whose first child is not an `expr`, `listcomp_closure3` appends the Python list
`[1]` and later calls `self.preorder([1])`: `AttributeError: 'list' object has no attribute
'kind'`. Probably meant `n[1]`.

## 12. `customize38.py:293` `n_set_afor` calls `template_engine` with the template unpacked

`self.template_engine(" async for %[1]{%c} in %c%c", (1, "store"), ...)` passes four
arguments: `TypeError: SourceWalker.template_engine() takes 3 positional arguments but 5 were
given` for every `set_afor` with three children. Fix: wrap the tuple.
