# Defects in the reference found while porting `opc`, `asm` and capstone

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`.

## 1. `opc` and `asm` crash on empty input

File: `refinery\units\formats\exe\opc.py:80` (the call `disasm(data, 0, count)`),
reached through the capstone binding `capstone/__init__.py:1171-1173`.

What happens: the chunk is a `bytearray`, so the binding takes a writable view and calls
`ctypes.c_char.from_buffer(view)`, which refuses an empty buffer.

    $ printf '' | $PY opc x32
    ValueError: Buffer size too small (0 instead of at least 1 bytes)
    $ printf '' | $PY asm x64
    failure in asm: exception of type ValueError; Buffer size too small (0 instead of at least 1 bytes)

Expected: no output (there is nothing to disassemble), as for any input that does not start with
a valid instruction.

Suggested fix: `if not data: return` at the start of `opc.process`, or pass `bytes(data)`.

Rust: deviates, produces no output and no error (`src/disasm/opc.rs`). Vectors that record the
error (one per mode and unit, input `h:`): see the final report for the ids to list in
`conformance/divergences.json`.

## 2. `opc -c` is documented as a byte count but is an instruction count

File: `refinery\units\formats\exe\opc.py:30` (help of `count`) and `:80`.

What happens: the help says "Maximum number of bytes to disassemble", but the value is passed
as the third argument of `Cs.disasm`, which is the maximum number of *instructions*.

    $ printf '\x48\x31\xc9\x48\xf7\xe1' | $PY asm x64 -c 3
    000:  xor  rcx, rcx  ; 48 31 C9  H1.
    003:  mul  rcx       ; 48 F7 E1  H..

(two instructions, six bytes; with a byte count of 3 only the first would be shown).

Expected: either the help says "instructions", or the input is truncated to `count` bytes.

Suggested fix: change the help text to "Maximum number of instructions to disassemble".

Rust: matches the behaviour (instruction count).

## 3. Negative and huge `-c` values wrap around

File: `refinery\units\formats\exe\opc.py:73,80`.

What happens: the count goes to `cs_disasm` as a `size_t`; ctypes converts Python integers
modulo 2**64 without an error, so `-c -1` means "no limit" and `-c 18446744073709551617`
means 1.

    $ printf '\x90\x90\x90' | $PY asm x32 -c -1                     ->  3 lines (nop, nop, nop)
    $ printf '\x90\x90\x90' | $PY asm x32 -c 18446744073709551617   ->  1 line (nop)

Expected: an argument error for negative counts (or treating them as "no limit" on purpose).

Rust: matches (`crate::disasm::opc::count_argument`).

## 4. Dead code in `opc`

- `opc.py:56-65`: the engine table has an `arm` entry, but `arm` is not among the choices of the
  `mode` argument (`_ARCHES`, line 13), so it can never be selected; `AttributeError('invalid
  mode')` (line 70) is unreachable for the same reason.
- `opc.py:86-91`: `str.split` cannot raise, so the `except` branch and `operands = []` are dead.

Rust: the `arm` architecture exists in `crate::disasm::Arch` but is not ported (it returns
`NotImplemented`); it is unreachable from the units.
