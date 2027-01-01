# Defects in the reference found while porting iffx, iffp, iffid, autoxor, unq, run

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`.

## 1. `run -t` never terminates a process that writes nothing

What happens: the timeout is only checked in the branch that runs after output has arrived. A
process that stays silent is never terminated; the unit waits for it to end and then returns
its (empty) output without an error.

    $ time (printf x | $PY run -t 1 python -c "import time; time.sleep(4)")
    (no output, no error, real 0m4.9s)

What should happen: the process is terminated after one second and the unit raises
`RuntimeError('timeout reached, process had no output')`.

Where: `refinery/units/misc/run.py:169-177`. The loop has `elif not err and not out: ... sleep`
before `elif timeout:`, so the timeout test is skipped whenever both queues are empty.

Suggested fix: test `timeout and monotonic() - start > timeout` at the top of the loop body,
independently of whether output arrived.

Rust: matches the reference (`src/units/misc/run.rs`, comment "The reference checks the timeout
only when output has arrived").

## 2. `run` with `-s`, `-m` or `-t` can lose output at the end of the process

What happens: when the process has ended and both queues happened to be empty, the reader threads
are joined and `done` is set. The reader threads may have queued several more pieces before
they hit the end of the pipe; the next iteration of the loop takes one piece from each queue and
then breaks on `done.is_set()`. Every further piece is dropped. The same happens after a timeout.
This is a race: it shows when the process writes its last output shortly before it exits.

Where: `refinery/units/misc/run.py:138-167` (`queue_read` takes one item; `if done.is_set():
break`).

Suggested fix: after `done` is set, drain both queues completely before breaking.

Rust: deviates; once the process has ended, everything left in the pipes is taken
(`src/units/misc/run.rs`, `drain`).

## 3. `unq` Baidu decoder only changes the first byte of each chunk

What happens: the XOR with the 16-byte key is accumulated in a single variable and written back
to the first byte only, so the remaining bytes of each decompressed chunk are returned as they
are and the first byte gets the XOR of `len(chunk)` key bytes.

Where: `refinery/lib/unquarantine.py:1134-1137`:

    b = decompressed[0]
    for i in range(len(decompressed)):
        b ^= _KEY_BAIDU[i % 16]
    decompressed[0] = b

Suggested fix: `for i in range(len(decompressed)): decompressed[i] ^= _KEY_BAIDU[i % 16]`.

Reproduction: `temp/leftovers/unq/gen.py` builds Baidu containers; the vectors with the argument
`baidu` in `conformance/vectors/extra/unq.jsonl` show outputs in which only byte 0 differs from
the zlib-decompressed chunk.

Rust: matches the reference (`src/units/misc/unq.rs`, `handle_baidu`).

## 4. `unq` Microsoft Defender (PC) magic numbers are probably read in the wrong byte order

What happens: the first two bytes are read as a little-endian `u16` and compared to `0x0BAD` and
`0xD345`, so only containers that begin with the bytes `AD 0B` or `45 D3` are recognized. The
magic numbers of these files are usually given as the byte sequences `0B AD` and `D3 45`, in which
case real containers are never decoded. Not verified against a real quarantine file (none on
this machine).

Where: `refinery/lib/unquarantine.py:843-851`.

Suggested fix: compare `view[:2]` with `b'\x0B\xAD'` and `b'\xD3\x45'` (after confirming with a
real sample).

Rust: matches the reference (`src/units/misc/unq.rs`, `handle_msdef_pc`).

## 5. `iffx` with a regular expression that evaluates to an integer matches null bytes

What happens: `iffx var:k` where `k` is an integer passes the integer to `Arg.AsRegExp`, which
calls `bytes(k)`: the pattern becomes `k` zero bytes. With `k = 0` every chunk matches, otherwise
only chunks with a run of `k` null bytes do.

    $ $PY emit xa A Zz [| put k index | iffx var:k ]   ->  xa

Where: `refinery/units/__init__.py:442-446` (`AsRegExp`: `regex = bytes(regex)` for anything that
is not a `str`), reached from `refinery/units/pattern/__init__.py` `RegexUnit._make_matcher`.

Suggested fix: convert integers with `str(regex).encode()` or reject them with an argument error.

Rust: deviates for now, but not in the unit: the shared argument layer (`src/args/multibin.rs`,
`finish_binary`) refuses to convert the integer and raises an `ArgumentTypeError`. Four stream
vectors in `conformance/vectors/extra/iffx.jsonl` fail because of this (s1b8032a9de4,
se8954d67e88, sf6628a20b0c, sf924c8d47d3).

## 6. `iffid` (and `autoxor`) crash on truncated headers

`get_structured_data_type` raises for some truncated headers instead of returning `None`, e.g. an
ICO header of 8 bytes: `ValueError: not enough values to unpack (expected 4, got 2)` from
`refinery/lib/id.py:1310`. Already described in `temp/bugs/id.md`. `iffid` and `autoxor` raise
the same error; the Rust port matches by using `id::try_get_structured_data_type` and
`id::try_get_executable_type`.
