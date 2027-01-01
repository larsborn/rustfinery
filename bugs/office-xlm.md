# Defects in the reference found while porting the XLM interpreter (`refinery.lib.scripts.xlm`)

Reproductions build workbooks with `temp/office/xlm/corpus.py` / `probe_chain2.py` (xlsm via
`temp/office/xls/ooxmlw.py`) and run `PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`.

## 1. The loop detector never re-anchors: a loop whose state settles is never detected

What happens: `_run_entry` stores the state digest of a window of ten addresses only the first
time the window is seen (`anchors[window] = self.state_digest()`), and later only compares the
current digest with that first one. A loop that changes state for a while and then freezes
(`A1: SET.VALUE(B1,MIN(B1+1,50))`, `A2: GOTO(A1)`) never matches the first digest again, so the
run spins until the step budget of 1,000,000 steps and the unit emits ~1,000,000 chunks
(the library vector of this program needed `max_steps=3000` to stay small).

What should happen: refresh `anchors[window]` with the current digest when a comparison fails, so
that a frozen state is detected one comparison later.

Where: `refinery/lib/scripts/xlm/engine.py:1021-1032`.

Rust: matches the reference (`src/scripts/xlm/engine.rs`, `run_entry_body`).

## 2. `Kernel32.VirtualAlloc` allocates the requested size for real

What happens: `XlmRegion.__post_init__` runs `bytearray(self.size)` with the size the macro asked
for, so `=Kernel32.VirtualAlloc(0,1E+12,4096,64)` (via REGISTER/CALL) asks the host for a
terabyte: `MemoryError` (error step) or memory exhaustion of the host, depending on the machine.
A negative size raises `ValueError: negative count` (error step), after the journal already
recorded a `_RegionAlloc`, whose undo then pops a region the allocation never added.

What should happen: store regions sparsely (only written bytes), reject absurd sizes with a
partial result, and journal the allocation only after it succeeded.

Where: `refinery/lib/scripts/xlm/memory.py:37-38`, `engine.py:906-912`,
`handlers/system.py:217-229`.

Rust: deviates on purpose: regions are sparse (`src/scripts/xlm/memory.rs`); sizes above 2^40
raise the `MemoryError` step the reference raises for them, smaller sizes succeed without using
host memory (the reference succeeds or fails depending on free memory). Negative sizes match.

## 3. `HLOOKUP` treats the looked-up value as a regular expression

What happens: `_hlookup` calls `re.match(pattern, str(value))` with the needle text as pattern.
Excel compares values (with `?`/`*` wildcards); here `HLOOKUP("a.c",...)` matches `abc`, `(`
makes the whole call partial (`re.error`), and a needle such as `(a+)+$` against a long cell
backtracks exponentially (the deadline is not checked inside `re`).

What should happen: translate the needle with `_wildcard_pattern` (as `SEARCH` does) and match
case-insensitively with `fullmatch`.

Where: `refinery/lib/scripts/xlm/handlers/lookups.py:133-149`.

Rust: matches for ASCII patterns and cell texts (`crate::pyre` is a bytes engine); for non-ASCII
text the pattern runs on UTF-8 bytes, so `.` and `\w` can differ from Python's str semantics.

## 4. The output of deep programs depends on the Python stack depth of the caller

What happens: the engine runs every step under `RecursionDepth(10000)`, an absolute limit, and
`read_reference` turns a `RecursionError` into the stored value of the cell. How deep a chain of
cell references (`C1: =C2+1`, `C2: =C3+1`, ...) evaluates therefore depends on how many frames
the caller of the unit already uses: the same xlsm (5000-cell chain) gives `SET.VALUE(B1,3324)`
through `conformance/tools/pyunit.py` and `SET.VALUE(B1,3326)` through `conformance/tools/ask.py`.
CONCATENATE chains are bounded by the separate C recursion limit (~1000 on this build) instead:
997 vs 991 levels in the two contexts.

What should happen: evaluate with an explicit work stack or a depth counter of the engine's own,
independent of the interpreter stack.

Where: `refinery/lib/scripts/xlm/engine.py:490, 514, 1010`.

Rust: emulates the frame counts of the `ask.py` context (`BASE_FRAMES`, `C_BASE_FRAMES`,
probes in `engine.rs`/`evaluate.rs`); 12 of 16 recursion-limit vectors match, 4 differ by one level.

## 5. `wrap_literal` has an unreachable branch for integral floats

What happens: `is_number(data)` is tested first and is true for every finite float, so
`isinstance(data, float) and data.is_integer()` can never be reached (it is false for inf/nan):
`wrap_literal(2.0)` is `2.0`, not `2` as the branch intends. Visible in the trace of
`ISERROR`/`FSIZE`-style texts only through `unwrap()` results, which are already strings.

Where: `refinery/lib/scripts/xlm/values.py:118-130`.

Rust: matches the reference.

## 6. `OFFSET` rejects booleans and empty cells as offsets with a Python error step

What happens: `int(float(str(rows.value)))` turns `TRUE` into `'True'` and an empty cell into
`'None'`, so `=OFFSET(A1,TRUE,0)` ends the branch with the error step
`ValueError: could not convert string to float: 'True'` instead of offsetting by one row.

Where: `refinery/lib/scripts/xlm/handlers/control.py:420-421`.

Rust: matches the reference.

## 7. Unbounded work on huge ranges

What happens: `FORMULA.FILL(x, A1:IV65536)` walks and writes 16.7 million cells (creating a model
cell and a journal record for each), and `state_digest` re-synthesizes every cell of the index at
every new window of the loop detector, so such a program runs for hours unless `-t` is given.

Where: `handlers/mutate.py:135-140`, `engine.py:738-771`.

Rust: matches the reference (caches the spelling of formula nodes, so the digest is cheaper,
but the walk is the same).
