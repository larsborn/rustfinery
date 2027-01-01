# Defects in the reference found while porting `refinery.lib.py` (pyc, pym, pymstr, kramer)

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I"`. Several defects are in xdis (installed package,
wrapped by `refinery/lib/shared/xdis.py`); they are listed because refinery's output depends on
them. The Rust port (`src/pylib`) reproduces every one of them unless noted otherwise.

## 1. `Marshal` swaps the real and imaginary part of complex numbers

    $ $PY -c "import marshal; from refinery.lib.py import Marshal; print(Marshal(marshal.dumps(1+2j)).object())"
    (2+1j)

What should happen: `(1+2j)`. Marshal writes the real part first (`TYPE_COMPLEX` and
`TYPE_BINARY_COMPLEX`).

Where: `refinery/lib/py.py:468-475`, `im` is read before `rl` in both branches.
Suggested fix: read `rl` first. Rust: matches the reference (`src/pylib/marshal.rs`).

## 2. `Marshal` decodes long integers in the wrong digit order and ignores the sign

    $ $PY -c "import marshal; from refinery.lib.py import Marshal; print(Marshal(marshal.dumps(2**40)).object())"
    1024
    $ $PY -c "import marshal; from refinery.lib.py import Marshal; print(Marshal(marshal.dumps(-2**40)).object())"
    refinery.lib.structures.EOF: Unexpected end of buffer; attempted to read 2 bytes, but got only 0.

What should happen: `1099511627776` and `-1099511627776`. `TYPE_LONG` stores a signed 32-bit
digit count (negative for negative numbers) followed by 15-bit digits, least significant first.

Where: `refinery/lib/py.py:456-463`: the count is read with `u32` and every digit is shifted in
from the right (`rv <<= 15; rv |= digit`), so the first digit becomes the most significant one.
Suggested fix: `n = self.i32(); for k in range(abs(n)): rv |= digit << (15 * k)`, negate if
`n < 0`. Rust: matches the reference.

## 3. `Marshal` misclassifies arguments that are cell variables (Python 3.11 and later)

For a 3.11+ code object, a local that is both an argument and a cell variable has the kind
`CO_FAST_LOCAL | CO_FAST_CELL` (0x60). The loop in `refinery/lib/py.py:609-620` tests
`kind & _CK.Cell` before `kind & _CK.Local`, so the name only becomes a cell variable and is
missing from `co_varnames`. `nlocals` is then too small, `CodeType(...)` fails with
`co_varnames is too small`, and `Marshal(..., dumpcode=False)` returns the argument dictionary
instead of a code object; the version guess for such code objects is not refined.

    $ $PY -c "
    import marshal
    from refinery.lib.py import Marshal
    def f(a):
        return lambda: a
    print(type(Marshal(marshal.dumps(f.__code__)).object()))"
    <class 'dict'>

What should happen: `<class 'code'>`. Suggested fix: test `Local` first and add the name to both
lists when `Cell` is also set, as CPython does. Rust: matches the reference.

## 4. `Marshal` can crash the interpreter

`Marshal._load_object` builds a native `types.CodeType` from the guessed fields of every code
object and disassembles it with all versions (`refinery/lib/py.py:655-671`). For data that is
not CPython 3.13 bytecode, the code string is interpreted as 3.13 bytecode by the constructor
and by `co_code`, and CPython 3.13 does not validate it: the opcodes `ENTER_EXECUTOR` (70),
247 and `INSTRUMENTED_LINE` (254) dereference missing data and crash the process, and an
instruction with inline caches near the end of the code makes `co_code` write past the end of a
buffer (heap corruption that crashes later). Found while generating the vectors: the generator
(`conformance/tools/pylib_vectors.py`) therefore runs the reference in worker processes that
are restarted after a crash.

This is not limited to crafted data: `pym` crashes on ordinary Python 3.14 code objects, whose
opcode numbers differ from 3.13.

    $ printf 't = 0\nfor i in range(10):\n    t += i\n' > /tmp/loops.py
    $ py -3.14 -c "import marshal; open('/tmp/loops.marshal','wb').write(marshal.dumps(compile(open('/tmp/loops.py').read(), 'loops.py', 'exec')))"
    $ $PY conformance/tools/pyunit.py pym < /tmp/loops.marshal; echo $?
    Segmentation fault
    139

The vector generator recorded 47 such inputs (all from Python 3.14 code objects plus four
synthetic ones); they have no vectors.

What should happen: an exception. Suggested fix: do not construct native code objects from
untrusted data; xdis' portable code types serve the version check equally well.
Rust: reports `Error::Critical` for these opcodes and bounds-checks the cache entries.

## 5. xdis swaps the marshal type codes of `set` and `frozenset`

    $ $PY -c "import io, marshal, xdis.unmarshal as u; print(u.load_code(io.BytesIO(marshal.dumps(frozenset({1, 2}))), 3439))"
    {1, 2}

What should happen: `frozenset({1, 2})`. Where: `xdis/unmarshal.py`, `UNMARSHAL_DISPATCH_TABLE`
maps `"<"` to `frozenset` and `">"` to `set`; CPython uses `<` for `set` and `>` for
`frozenset`. Visible in `pyc` output: `x in {1, 2}` disassembles to `load.const {1, 2}` instead of
`load.const frozenset({1, 2})` for every bytecode version except 3.13. Rust: matches.

## 6. xdis ends a dictionary at the first `None` key or value

    $ $PY -c "import io, marshal, xdis.unmarshal as u; print(u.load_code(io.BytesIO(marshal.dumps({'a': None, 'b': 1})), 3439))"
    {}

What should happen: `{'a': None, 'b': 1}`; only the NULL type code (`0`) ends a dictionary.
Where: `xdis/unmarshal.py`, `t_dict` breaks when `r_object` returns `None`, which is also the
value of `N`. The rest of the dictionary is then read as the following objects. Rust: matches.

## 7. xdis keeps the wrong object for references to large tuples and to the long integer 0

`t_tuple` (`(`, tuples with 256 or more items, or any tuple in marshal versions before 4) stores
the empty tuple that it starts with in the reference list and then builds new tuples with `+=`,
so a later `r` reference to it yields `()`. `t_long` returns early for zero without storing the
reference, so every later reference index is off by one. Where: `xdis/unmarshal.py`, `t_tuple`
and `t_long`. Rust: matches.

## 8. xdis misreads the PEP 552 flags of pyc files

xdis tests bit 0 of the *last* byte of the flags field (`pep_bits = ts[-1]`,
`xdis/load.py`, `load_module_from_file_object`) instead of the first. Hash-based pyc files
(flags 1 or 3) are therefore read as timestamp-based, and the first half of the SipHash becomes
the timestamp; `pyc` shows a date that is derived from the hash.

    $ printf 'x = 1\n' > /tmp/h.py && $PY -c "import py_compile; py_compile.compile('/tmp/h.py', cfile='/tmp/h.pyc', invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)"
    $ $PY conformance/tools/pyunit.py pyc -l < /tmp/h.pyc     (the date meta variable is random)

What should happen: no date (or the unit should report that the file has no timestamp).
Rust: matches.

## 9. Copy-and-paste error in a message of `decompile_buffer`

`refinery/lib/py.py:124`: when uncompyle6 is missing, the message says
`# The decompiler decompyle3 is not installed.` a second time. Not reachable in the reference
environment (both decompilers are installed). Rust: not applicable.

## 10. Disassembly fails for empty code objects of Python 3.6 to 3.9

`xdis/wordcode.py`, `unpack_opargs_wordcode` evaluates `isinstance(code[0], str)` and raises
`IndexError` for an empty code string, which makes `pyc` and the version guess of `Marshal` fail
for such code objects. Rust: matches.
