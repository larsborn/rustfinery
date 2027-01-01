# Defects in the reference found while porting the IFPS emulator (agent E2A)

All reproductions use the oracle interpreter from `the repository root`:
`oracle/.venv/Scripts/python.exe -I -c "..."`. The emulated functions are plain methods, so they
can be called with a stand-in variable:

    from refinery.lib.inno.emulator import IFPSEmulator as E
    class V:
        def __init__(s, x): s.x = x
        def get(s): return s.x
        def set(s, x): s.x = x

## 1. `Delete`, `Insert` and `Copy` read an index below 1 as an index from the end

What happens: the functions subtract 1 from Pascal's 1-based index and slice with the result, so
index 0 becomes the Python index -1, which counts from the end of the string.

    v = V('abc'); E.Delete(None, v, 0, 1); v.x      -> 'ababc'
    E.Copy(None, 'abcdef', 0, 3)                     -> ''
    v = V('abc'); E.Insert(None, 'X', v, 0); v.x     -> 'abXc'

What should happen (Delphi's `System.Delete`/`Insert`/`Copy`): `Delete` with an index below 1
changes nothing (`'abc'`); `Copy` reads an index below 1 as 1 (`'abc'`); `Insert` with an index
below 1 inserts at the start (`'Xabc'`). Negative indices and counts have the same problem.

Where: `refinery/lib/inno/emulator.py`, `Copy` (~2459), `Delete` (~2481), `Insert` (~2487).

Suggested fix: clamp `index` to `max(index, 1) - 1` in `Copy` and `Insert`, return early in
`Delete` when `index < 1` or `count < 1`.

Rust: matches the reference (`src/inno/emulator/externals.rs`, helper `slice` normalises negative
indices as Python does).

## 2. `Push` puts a plain value on the data stack

What happens: `Op.Push` appends `getval(op)`, a Python value, where every other instruction
appends a `Variable` (the code says "TODO: I do not actually know how this works"). Any later
instruction or call that resolves that slot as a variable fails with `AttributeError`
(`'int' object has no attribute 'deref'`), which `_interpret` turns into an `EmulatorException`
for an instruction, or which escapes uncaught from the argument conversion of an external call
(`args[k] = var.get()` at ~1380 is outside the `try`).

What should happen: Pascal Script's `Push` creates a new stack variable of the operand's type with
the operand's value (like `PushType` followed by an assignment).

Where: `refinery/lib/inno/emulator.py:1460-1462`.

Rust: keeps the plain value (`Slot::Raw`) and fails with `AttributeError` where Python does, so
the reported errors agree.

## 3. Indexing a string variable in an operand returns a character, not a variable

What happens: `getvar` checks `0 <= k < len(var)` and returns `var.at(k)`; for a string variable
`Variable.__len__` is the length of the string and `at` returns `self.deref().data[k]`, a `str`.
The caller then calls `.deref()` / `.get()` on that `str` and fails with `AttributeError`.

Where: `refinery/lib/inno/emulator.py:1287-1289` with `Variable.at` (~246).

Rust: `value::at` fails with a `TypeError` for a non-container; both end the instruction with an
`EmulatorException` (message differs in the class of the inner error only).

## 4. The depth of nested runs depends on Python's recursion limit

What happens: a run of the script that an emulated function starts (a code constant in
`ExpandConstant`, a page or `OnChange` handler) nests generators; the depth at which
`RecursionError` ends the emulation as `EmulatorMaxCalls` depends on the interpreter's recursion
limit and stack use, not on `max_call_stack`.

Rust: deviates deliberately: a fixed limit of 40 nested runs (`MAX_NESTED_RUNS` in
`src/inno/emulator/core.rs`) raises the same `EmulatorMaxCalls('Calling X exceeded the recursion
limit of Python.')`.

## 5. The time budget is processor time

Not a defect in itself, but a source of non-determinism: `_Stopwatch` measures `process_time`, so
whether an emulation ends with `EmulatorTimeout` depends on the machine. Rust measures elapsed
time while the emulator works (`Stopwatch` in `core.rs`); results agree whenever the emulation
ends before the budget.
