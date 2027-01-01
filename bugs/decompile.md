# Defects found while porting the decompilers (decompyle3, uncompyle6, spark_parser, xdis)

All reproductions use the oracle interpreter from `the repository root`: `oracle/.venv/Scripts/python.exe -I`.

## 1. spark_parser reports every syntax error at the first token

What happens: `GenericParser.parse` computes the index of the failing token as `i = min(i, 1)`
and calls `self.error(tokens, i - 1)`. The index is therefore always 0 (or -1 for a single
token, which is the same token), and decompyle3/uncompyle6 print "Parse error at or near
`<first token>' instruction at offset <its offset>" no matter where the parse failed. The
`Instruction context:` that `PythonBaseParser.error` prints is also the first line.

    import io, decompyle3.main
    from refinery.lib.py import extract_code_from_buffer
    # any pyc file of Python 3.8 whose bytecode is damaged after the first instruction, e.g. a
    # vector of conformance/core/decompile_py38_mut.jsonl whose output contains "Parse error"

Expected: the index of the last token set that was not empty, `max(i, 1) - 1` or `i - 1`.

Where: `oracle/.venv/Lib/site-packages/spark_parser/spark.py:510`.

Suggested fix: `i = max(i, 1)`.

Rust: matches the reference (`src/decompile/spark.rs`, `Parser::parse`).

## 2. `decompile_buffer` names the wrong decompiler when uncompyle6 is missing

What happens: when `uncompyle6` cannot be imported, the error comment says
`# The decompiler decompyle3 is not installed.` instead of naming uncompyle6.

Where: `refinery\lib\py.py:124`.

Suggested fix: `errors += '# The decompiler uncompyle6 is not installed.\n'`.

Rust: not reachable; both decompilers are always present in the port.

## 3. `spark_parser` can raise `KeyError` while adding an Earley item (found by reading, not observed)

What happens: `GenericParser.add` creates the list `self.links[(item, i)]` only when the item is
new in the set. An item that was first added without a predecessor (the epsilon-nonkernel
successor `(nk, i)`) and later again with a predecessor has no list, and `self.links[key]
.append(...)` raises `KeyError`. decompile_buffer reports this as `# <KeyError text>`.

Where: `oracle/.venv/Lib/site-packages/spark_parser/spark.py:646-655`.

Suggested fix: `self.links.setdefault(key, []).append((predecessor, causal))`.

Rust: matches the reference (`src/decompile/spark.rs`, `Run::add` returns the `KeyError`).

## 4. `decompile_buffer` fails on parse errors near string constants with characters above U+00FF

What happens: `decompile_buffer` runs the decompilers inside `NoLogging(NoLogging.Mode.ALL)`,
which replaces `sys.stdout` by `io.TextIOWrapper(open(os.devnull, 'wb'), encoding='latin1')`.
When a decompiler hits a parse error it prints an "Instruction context" with the formatted
tokens (`PythonParser.error`). A `LOAD_STR` of a string such as `'中文'` cannot be encoded, and the
`UnicodeEncodeError` replaces the parse error: the output says
`# 'latin-1' codec can't encode characters in position 50-51: ordinal not in range(256)` for
both decompilers instead of the parse error (positions count the `\r\n` that the wrapper
writes for `\n` on Windows).

Reproduction: vector `py38/unicode_literal:m0` of `conformance/core/decompile_py38_mut.jsonl`,
`oracle/.venv/Scripts/python.exe -I conformance/tools/decompile_vectors.py --job` with that line.

Expected: the parse error message; output that is thrown away should not be able to fail.

Where: `refinery\lib\tools.py:407,410` (`NoLogging`), used in `refinery/lib/py.py:136`.

Suggested fix: `encoding='utf8', errors='replace'` for the two wrappers, or redirect to
`io.StringIO()`.

Rust: matches the reference (`src/decompile/engine.rs`, `print_latin1`, `print_error_context`).

## 5. Bugs found by the porting agents

The agents that ported the stages listed what they found; the Rust port reproduces all of them
except the infinite loops, where it returns `NotImplemented` (marked in the code). The
uncompyle6 lists with reproductions are in `bugs/decompile_u6_scanner.md` (scanners) and
`bugs/uncompyle6_semantics.md` (semantics). decompyle3, xdis and spark_parser:

- Infinite loop, `decompyle3/scanners/scanner37base.py:837-838` (`build_statement_indices`): the
  walk `j = self.prev_op[j]` never ends at offset 0 with a store/unpack opcode there
  (`prev_op[0] == 0`). Reproduction: the "hang" lines of
  `conformance/core/decompile_stage_d3_scanmut*.jsonl`, e.g. `scanmut/py38/tuple_return/1`. The
  same loop without a `j > 0` guard exists in uncompyle6 (`scanner2.py:554/584`,
  `scanner3.py:951/968`, `scanner37base.py:748`). Rust: `NotImplemented`.
- Possible infinite loop, `decompyle3/scanner.py:229-231` (`get_inst`) when the byte at a
  non-instruction offset is 144 (found by reading). Rust: bounded, `NotImplemented`.
- `decompyle3/scanner.py:483-487` (`remove_extended_args`): `j < n` compares a byte offset with
  an instruction count; `instructions[i + 1]` raises `IndexError` for an `EXTENDED_ARG` before
  the last instruction.
- `decompyle3/scanners/scanner37base.py:1085`: typo `setup_opts_no_loop` (dead code);
  `scanner38.py:124` compares xdis names with `"JUMP_LOOP"` (never true, can wrap to
  `insts[-1]`); `scanner37base.py:639` can raise `TypeError` for string offsets (by reading).
- `decompyle3/scanners/tok.py` and uncompyle6 `tok.py:165`: `Token.format` mutates `pattr`.
- `decompyle3/parsers/p38/lambda_custom.py:312` and uncompyle6 `parse37.py:1351`,
  `parse36.py:388`: `{...} not in self.seen_ops` tests a set for membership, always true.
- `decompyle3/parsers/p38/lambda_custom.py:627`: stray `a` in the `with_as` rule.
- `decompyle3/parsers/p38/lambda_custom.py:747`, `p37/lambda_custom.py:665`, uncompyle6
  `parse37.py:1681`, `parse36.py:662`: `"""..%s..""" % "expr " * token.attr` repeats the whole
  rule text.
- `decompyle3/parsers/p37/base.py:639-649`, `p38/full_custom.py:559-569`, uncompyle6
  `parse37base.py:678`: the JUMP_IF_NOT_DEBUG rule text contains `assert2_pypy", nop_func)` and
  `COME_FROM,`, which become grammar symbols.
- `decompyle3/parsers/p38/full_custom.py:373-375,1004-1006`: typos `WITH_AWAITABLE` /
  `YEILD_FROM`; `:837-839` calls a nonexistent method (dead code).
- `decompyle3/parsers/reduce_check/testtrue.py` (`self.version != 3.7`, tuple vs float),
  `not_or_check.py` (`if inst.is_jump:` tests the bound method), `ifstmt.py` (int compared with
  a Token), `ifelsestmt.py` (duplicated/unreachable branches): checks that never decide what
  they are meant to.
- `decompyle3/parsers/p37/base.py:90-95,553`, `:60`: `IndexError`/`TypeError` instead of the
  intended assertion for damaged token streams.
- `decompyle3/semantics/pysource.py:1020-1029`: the lambda parser never gets `opc`, so four
  reduce checks always turn into parse errors there; `pysource.py:1076` catches the wrong
  `ParserError` class in exec mode.
- `decompyle3/semantics/customize37.py:1275` (`self.version >= 3.6`, tuple vs float, raises
  `TypeError`; seen in `decompile_stage_d3_38_mut_1.jsonl`), `customize37.py:1522` and
  `customize38.py:387` (`template_engine` called with too many arguments), `customize37.py:182`
  (tuple where the format string belongs), `transform.py:167` (assertion that always fails),
  `make_function36.py:112` (`closure` unbound), `gencomp.py:568` (`node[3]` with length 3).
- `decompyle3/semantics/consts.py`: `TABLE_DIRECT`, `TABLE_R`, `PRECEDENCE` are module globals
  changed in place by `customize_for_version`/`customize`, so output can depend on what the same
  process decompiled before (3.7 after 3.8, PyPy after CPython). uncompyle6 customize36/37 do the
  same with `PRECEDENCE`. Rust: always the fresh state of one version; the vectors are computed
  one file per process.
- `spark_parser/spark.py` `reduce_ast` (around line 1038): `why[0]` raises `TypeError` when the
  cause is `None`.
- `xdis/cross_dis.py:402`: `findlabels` before 3.6 reads only the low byte of the argument, so
  jump targets of 256 and more get wrong labels (e.g. `POP_JUMP_IF_FALSE 369` labels 113).
