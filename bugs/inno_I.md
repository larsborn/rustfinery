# Defects in the reference found while porting `refinery.lib.inno.ifps` and `symbols`

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`. The inputs are written by
`temp/inno/I/synth.py` into `temp/inno/corpus/ifps/`.

## 1. A documented function with an untyped parameter crashes the parser

What happens: parsing fails with `AttributeError: 'NoneType' object has no attribute 'casefold'`
when the script imports a function whose documented signature has a parameter without a type and
the import's declaration agrees with the signature in its shape. The documented functions with
such parameters are `DownloadTemporaryFileSize(const Url)`, `DownloadTemporaryFileDate(const Url)`,
`Low(var X)` and `High(var X)`. The first two are real Inno Setup 6.1+ functions with a matching
compiled declaration, so a script that calls `DownloadTemporaryFileSize` cannot be disassembled,
and `xtinno` cannot produce `embedded/script.ps` for it. `Low`/`High` crash when the import has no
declaration (external, not exported).

    $ $PY ifps < temp/inno/corpus/ifps/synth_err_none_type.bin
    failure in ifps: exception of type AttributeError; 'NoneType' object has no attribute 'casefold'
    $ $PY ifps < temp/inno/corpus/ifps/synth_err_low_nodecl.bin      (same)

What should happen: the parameter keeps no type.

Where: `refinery/lib/inno/ifps.py:1574` (`elif t := self.types_by_name.get(new.type)` with
`new.type is None`; `CaseInsensitiveDict.__getitem__` calls `None.casefold()`, which is not a
`KeyError`), and the same lookup in line 1591.

Suggested fix: `elif new.type is not None and (t := self.types_by_name.get(new.type))`, and in the
last loop `if old.type is None and new.type is not None`.

Rust: matches the reference (fails), `src/inno/ifps/mod.rs`, `Loader::load_functions`.

## 2. The order of the types added for missing names depends on the hash seed

What happens: when a documented signature names types that the script does not declare, the
parser adds them. Those of `_known_type_names` are added in the iteration order of a `set` of
strings, which changes from run to run with hash randomization. `IFPSFile.types` and the order of
`types_by_name` therefore differ between runs (the disassembly sorts its typedefs and is not
affected; the emulator sees different type indices for the added types).

    $ for i in 1 2 3 4; do oracle/.venv/Scripts/python.exe -I -c "from refinery.lib.inno.ifps import IFPSFile; print([str(t) for t in IFPSFile.Parse(open('temp/inno/corpus/ifps/synth_missing_types2.bin','rb').read()).types])"; done
    ['Variant', 'Byte', 'Boolean', 'Word', 'LongWord', 'String', 'TGUID']
    ['Variant', 'Byte', 'Boolean', 'Word', 'LongWord', 'String', 'TGUID']
    ['Variant', 'Boolean', 'Byte', 'Word', 'LongWord', 'String', 'TGUID']
    ['Variant', 'Boolean', 'Byte', 'Word', 'LongWord', 'String', 'TGUID']

What should happen: a fixed order.

Where: `refinery/lib/inno/ifps.py:1246-1258` (the values are sets) and `1352-1357` (iteration).

Suggested fix: keep the names in lists (or dicts used as ordered sets) and discard with
`list.remove` guarded by membership.

Rust: uses the order in which the names are written in the source
(`IFPSFile::parse`, `known_type_names`). The library test `tests/inno_ifps.rs` compares the added
types without their order for this reason.

## 3. A function whose body is empty makes the disassembly fail with `KeyError: 0`

What happens: an internal function of length 0 (or whose offset lies behind the end of the file,
which yields no bytes) keeps an empty `memoryview` as its body instead of a list; computing its
basic blocks deletes the only (empty) block and `_trace_stack` then looks up block 0, which no
longer exists.

    $ $PY ifps < temp/inno/corpus/ifps/synth_err_empty_body.bin
    failure in ifps: exception of type KeyError; 0
    $ $PY ifps < temp/inno/corpus/ifps/synth_body_offset_past_end.bin      (same)

What should happen: an empty function (`begin`/`end;` without instructions, or listed as having no
code).

Where: `refinery/lib/inno/ifps.py:1524-1526` (`if body := function.body` skips the conversion of
an empty body) and `769` (`bb = bbs[offset]` in `_trace_stack` without a check).

Suggested fix: `if (body := function.body) is not None: function.body = list(...)`, and return
early from `_trace_stack` when `0 not in bbs`.

Rust: matches the reference (fails), `Function::get_basic_blocks`.

## 4. Negative and decorated indices in the declaration of an exported function

What happens: `DeclSpec.ParseE` converts the type indices of the declaration with `int()`, which
accepts signs, surrounding whitespace and underscores, and then indexes the type list with the
result, so `@-1` silently names the last type of the script and `!1_0` the type 10.

    $ $PY ifps < temp/inno/corpus/ifps/synth_decl_negative_ok.bin

lists `procedure Foo(...)` with parameter types taken from the end of the type table.

What should happen: Pascal Script writes non-negative decimal numbers only; anything else should
be refused or leave the parameter untyped.

Where: `refinery/lib/inno/ifps.py:745-751`.

Suggested fix: accept only `param[1:].isdigit()` and check the range.

Rust: matches the reference (`DeclSpec::parse_e` with `text::py_int` and `text::py_index`).

## 5. `Function.get_basic_blocks` reports an error only once

What happens: the blocks are cached in `_bbs` before the stack depths are traced and the operands
are checked, so a second call returns the blocks of a function for which the first call raised
(`KeyError` of defect 3, or the `IndexError` for a local variable beyond the stack depth).

Where: `refinery/lib/inno/ifps.py:839` (`self._bbs = bbs`) before `874-888`.

Suggested fix: assign `self._bbs` after the checks.

Rust: matches the reference (`Function::get_basic_blocks`).
