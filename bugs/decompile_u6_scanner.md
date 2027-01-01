# Defects found while porting the uncompyle6 scanners (uncompyle6 3.9.3, xdis)

All reproductions use the oracle interpreter from `the repository root`: `oracle/.venv/Scripts/python.exe -I`.
Paths are relative to `oracle/.venv/Lib/site-packages`.

## 1. `Scanner2.build_statement_indices` / `Scanner3.build_statement_indices` hang on a jump at offset 0

What happens: the loop that skips preceding absolute jumps, `while code[j] == self.opc.JUMP_ABSOLUTE:
j = self.prev[j]`, has no `j > 0` guard (Scanner37Base has one). `prev[0]` is 0, so when the
instruction at offset 0 is a `JUMP_ABSOLUTE` that is reached from a later statement, the loop never
ends. The same holds for the loop over `designator_ops` in all three classes (`while code[j] in
self.designator_ops`) when the instruction at offset 0 is a store.

    oracle/.venv/Scripts/python.exe -I temp/decomp-u6scan/hang27.py
    # compiles "x = 1\ny = 2\n" with CPython 2.7, replaces the first LOAD_CONST by JUMP_ABSOLUTE 0
    # and runs get_scanner((2, 7)).ingest on it: no result after 20 seconds

Expected: an exception or tokens. Where: `uncompyle6/scanners/scanner2.py:554` and `:584`,
`uncompyle6/scanners/scanner3.py:951` and `:968`, `uncompyle6/scanners/scanner37base.py:748`.

Suggested fix: stop at `j == 0` (`while j > 0 and ...`).

Rust: returns `Error::NotImplemented` (`scanner/s2.rs`, `scanner/s3.rs`), test
`hang_jump_absolute_at_zero`.

## 2. Other loops of the scanners that do not terminate on malformed code (found by reading)

- `Scanner2.detect_control_flow`, `SETUP_EXCEPT`: the loop over the except blocks sets `i = jmp + 1`
  or `i = jmp + 3` where `jmp = next_except_jump(i)` may lie before `i`; since `next_except_jump`
  only depends on `i` and the code, a repeated `i` repeats forever (`scanner2.py:854-872`).
- `detect_control_flow`, `JUMP_FORWARD` case of Scanner3/Scanner30/Scanner37Base:
  `while i != offset: ...; i = self.prev[i]` never reaches `offset` when the target of the jump lies
  before it; `prev[0] == 0` (`scanner3.py:1484`, `scanner30.py:464`, `scanner37base.py:954`).

Rust: returns `Error::NotImplemented` where Python would repeat a state.

## 3. The scanner of Python 2.5 uses the opcodes of Python 2.6

What happens: `Scanner25.__init__` assigns `self.opc = opcode_25` and then calls
`Scanner26.__init__`, whose `Scanner.__init__` replaces it with `opcode_26` (the version is set back
to 2.5 afterwards, the opcode module is not). 2.5 bytecode is therefore disassembled with the 2.6
tables (they differ in `oppop`, e.g. for `IMPORT_NAME`, which changes `start_offset`).

    from uncompyle6.scanner import get_scanner
    print(get_scanner((2, 5)).opc.__name__)     # xdis.opcodes.opcode_26

Expected: `xdis.opcodes.opcode_25`. Where: `uncompyle6/scanners/scanner25.py:24-26`.
Suggested fix: assign `self.opc` after calling `Scanner26.__init__`, as Scanner24 and older do.

Related: all scanners of Python 1.0 to 2.5 compute their opcode classification sets
(`statement_opcodes`, `designator_ops`, `varargs_ops`, `pop_jump_if`, `setup_ops`, ...) in
`Scanner2.__init__`/`Scanner26.__init__` with the opcode numbers of 2.6, before they replace the
opcode module.

Rust: matches the reference (`Scanner::new`, test `scanner_classes`).

## 4. The scanner of PyPy 3.3 is the one of CPython 3.3

What happens: `Scanner33.__init__(self, show_asm=False, is_pypy=False)` calls
`Scanner3.__init__(self, (3, 3), show_asm)` without `is_pypy`, so `ScannerPyPy33` has
`is_pypy == False` (no `customize["PyPy"]`, no `CALL_METHOD` in `varargs_ops`, no PyPy cases in
`ingest`) and classification sets of `opcode_33`; only `self.opc` is replaced by `opcode_33pypy`.

    from uncompyle6.scanner import get_scanner
    print(get_scanner((3, 3), True).is_pypy)     # False

Where: `uncompyle6/scanners/scanner33.py:32`. Suggested fix: pass `is_pypy` on.

Rust: matches the reference.

## 5. xdis `findlabels` for bytecode before 3.6 reads only one byte of the argument

What happens: `unpack_opargs_bytecode` computes `arg = code2num(code, offset) | extended_arg`,
the low byte of the two-byte argument. Jump targets of 256 and more are computed wrongly, so the
`is_jump_target` of the instructions is wrong (missing at the real target, and set at an offset
whose value is the low byte), which `Scanner2.detect_control_flow` uses for 2.7.

    import sys; sys.path.insert(0, 'conformance/tools')
    import decompile_vectors as dv
    from refinery.lib.py import extract_code_from_buffer
    import xdis.opcodes.opcode_27 as o
    src = 'if x:\n' + ''.join('    a%d = 1\n' % k for k in range(60)) + 'b = 2\n'
    c = list(extract_code_from_buffer(dv.pyc27(bytes.fromhex(dv.compile27(dv.DEFAULT_PY27, [['t.py', src]])[0]))))[0].container
    print(o.findlabels(c.co_code, o))    # [113, 369]: POP_JUMP_IF_FALSE 369 gives the label 113

Expected: `[369]`. Where: `xdis/cross_dis.py:402`. Suggested fix:
`arg = code2num(code, offset) + code2num(code, offset + 1) * 256 | extended_arg`.

Rust: matches the reference (`decompile/xdis.rs`, `findlabels`).

## 6. Dead and inconsistent code in the scanners (found by reading)

- `Scanner37Base.ingest` tests `tokens[-1].kind == "JUMP_LOOP"`, a kind that uncompyle6 never
  makes (it makes `JUMP_BACK`), so the continue/break correction is dead; only its
  `tokens[-1]` remains, which raises `IndexError` when the first instruction is a backward
  `JUMP_ABSOLUTE` (`scanner37base.py:523`).
- `Scanner2.next_except_jump` compares an offset with opcodes: `if jmp not in self.pop_jump_if |
  self.jump_forward` (`scanner2.py:616`).
- `Scanner3.next_except_jump` and `Scanner37Base.next_except_jump` use `self.setup_opts_no_loop`,
  which does not exist (`scanner3.py:1534`, `scanner37base.py:994`); nothing calls them.
- `Scanner38.ingest`: `while tokens[j - 1] in (...)` starts at `j = i`, so for the first token it
  looks at the last one (`scanner38.py:125`).
- `Scanner3.ingest` sets `t.attr`/`t.pattr` after `Token.__init__`, so tokens of instructions
  without argument get `attr=None, pattr=""` (argrepr) instead of `None, None` as in the other
  scanners (`scanner3.py:801-803`).
- `Token.format` changes the token: `self.pattr = str(self.pattr)` for absolute jumps (`tok.py:165`,
  marked FIXME); any caller that shows tokens (debug output, the stage dumps) changes what the
  parser sees afterwards.
- `PYTHON_VERSIONS` of `uncompyle6/scanner.py` does not contain 1.2, although `scanner12.py`
  exists; `get_scanner((1, 2))` raises "Unsupported Python version".

Rust: matches the reference in all of these.
