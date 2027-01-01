# Defects in the reference found while porting `defu` and `refinery.lib.scripts.guess`

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`.

## 1. `defu` fails with `ZeroDivisionError` on empty input

What happens: for an input whose decoded text is empty, all three parsers read it without error,
`select_backend` returns the PowerShell guess with 0 errors, and the log message divides by the
length of the text. The f-string is evaluated even when the log level is off, so the unit always
fails:

    $ printf '' | $PY defu -v
    (..) comment in defu: parsing input data
    (..) failure in defu: exception of type ZeroDivisionError; division by zero

What should happen: the empty output (or the input passed on), as `dps1`, `djs` and `dvba` do.

Where: `refinery/units/scripting/deobfuscate.py:99`,
`self.log_info(F'using {guess.name} with {guess.errors / len(data) * 100:.2f}% errors')`.

Suggested fix: `share = guess.errors / len(data) if data else 0.0`, or pass a lambda to
`log_info` and return early for empty text.

Rust: matches the reference (fails with `ZeroDivision`, `src/units/scripting/defu.rs`), so the
vectors `defu` with input `t:` (with and without `-k`) pass.

## 2. `defu` runs the PowerShell and JavaScript pipelines in strict mode, unlike `dps1` and `djs`

What happens: `defu.transform` passes only `preserve_bare_output` to the PowerShell `deobfuscate`
and nothing to the JavaScript one, so `trust_eval` keeps its default `False` in both. `dps1` and
`djs` pass `trust_eval=not self.args.strict`, i.e. `True` unless `-s` is given. `defu` on a
PowerShell script therefore behaves like `dps1 -s`, although its documentation refers to `dps1`
for the semantics and says nothing about strict mode:

    $ printf '$u = "unused"\niex $code\nWrite-Host "ok"' | $PY dps1
    Invoke-Expression $code
    Write-Host "ok"
    $ printf '$u = "unused"\niex $code\nWrite-Host "ok"' | $PY dps1 -s
    $u = "unused"
    Invoke-Expression $code
    Write-Host "ok"
    $ printf '$u = "unused"\niex $code\nWrite-Host "ok"' | $PY defu
    $u = "unused"
    Invoke-Expression $code
    Write-Host "ok"

What should happen: either `defu` uses the same defaults as the language units
(`trust_eval=True`), or it documents that it is strict (or offers `-s`).

Where: `refinery/units/scripting/deobfuscate.py:102-105` (`transform`) and `_backends`
(lines 63-88), which only name `keep_output` per backend.

Suggested fix: give `_Backend` the keyword for the strictness switch as well and pass
`trust_eval=True` (or add `-s` to `defu` and pass `not strict`).

Rust: matches the reference (`trust_eval` is `false` for both backends in `defu`), as the output
is defined by the reference. Possibly intended; listed because it contradicts the pointer to
`dps1` in the documentation.

## 3. Documentation of `defu` and `guess_language` describes a different selection

What happens: the docstring of `defu` says the input is parsed "as JavaScript, PowerShell, and
VBA" and the language "whose parser produces the fewest error nodes" is selected. The code tries
PowerShell, VBA, JavaScript in that order, stops at the first one without errors, counts
*characters* of error nodes (not nodes), excludes error nodes that reach the end of the input, and
rejects the input with `ValueError` when more than half of it is unread. The docstring of
`guess_language` repeats the wrong order in its first sentence (its second paragraph has the right
one).

Where: `refinery/units/scripting/deobfuscate.py:38-41`, `refinery/lib/scripts/guess.py:77-79`.

Suggested fix: reword both docstrings after `select_backend`.

Rust: not applicable (documentation only).
