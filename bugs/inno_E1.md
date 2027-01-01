# Defects in the reference found while porting the Inno Setup host layer (agent E1)

All reproductions use the oracle interpreter from `the repository root`:
`oracle/.venv/Scripts/python.exe -I -c "..."`.

## 1. A negative index into a wizard check list crashes with `UnboundLocalError`

What happens: `CheckList.item` checks the index with a chained comparison that assigns `count` in
its second half; for a negative index the first half is false, `count` is never assigned, and the
f-string of the error raises `UnboundLocalError` instead of Delphi's list error. The same happens
in `checked`, `enabled`, `state` and `check` of a list whose choices are known, so a script that
passes -1 to `WizardForm.ComponentsList.Checked[...]` ends the emulation with a Python error.

    >>> from refinery.lib.inno.wizard import CheckList
    >>> CheckList('L').item(-1)
    UnboundLocalError: cannot access local variable 'count' where it is not associated with a value
    >>> CheckList('L').item(0)
    DelphiException: List index out of bounds (0).  TList range is 0..-1

What should happen: `DelphiException('List index out of bounds (-1).  TList range is 0..-1')`.

Where: `refinery/lib/inno/wizard.py:469-470`:
`if not 0 <= index < (count := len(self.items)):`.

Suggested fix: `count = len(self.items)` on its own line before the test.

Rust: deviates (raises the Delphi error with the count); `src/inno/wizard.rs`, `CheckList::item`.
The vectors avoid negative indices.

## 2. Notes (not defects)

- `expressions.decide` and the generator chain of `constants.expand_constants` hit Python's
  recursion limit for deeply nested expressions (about 329 parentheses or 988 `not` when called near
  the top of the stack) and constants; `host._install_mode` turns the `RecursionError` into an
  undecided install mode. The depth depends on the Python stack at the call, so the Rust port
  approximates it (`expressions::MAX_DEPTH`, `constants::MAX_NESTING`).
- `SetupConstants.temporary_directory` draws a random folder name unless the configuration sets
  `temp_path`; the archive configuration sets it to `{tmp}`, so archive output is deterministic.
