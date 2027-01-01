# Inno Setup port, agent E2C (installation.py): defects of the reference

No plain defect of `refinery/lib/inno/installation.py` was found while porting it; the 1524 traces of
`conformance/core/inno_installation.jsonl` (fake script host over 281 installers of the corpus, 119 of
them with a script; five scenarios each plus a bare-script scenario) agree between Python and Rust. Two weak spots, not reproduced as failures:

## `Installation._read` raises `KeyError` inside its error handler for an item that Setup did not add

- File: `refinery/lib/inno/installation.py:1378` (`where()` in `_read`), used by `_guarded` at 1359/1362.
- `where()` looks up `self._numbers[section][id(last[0])]`, the numbers of the components and tasks
  of the installer. If the script adds an item of its own to `WizardForm.ComponentsList` or
  `TasksList` (an emulated `AddCheckBox` on the wizard's list) and the expansion of that item's
  description fails, the lookup raises `KeyError` from inside the `except` block of `_guarded`, so
  a reported script error turns into an exception that ends the emulation.
- Reproduction: needs the emulator (a script that calls `WizardForm.TasksList.AddCheckBox(...)` with
  a description holding a failing `{code:...}` constant); not reproduced with the fake host.
- Expected: report the error without an entry location (`entry=None`).
- Rust: matches (the location closure returns `KeyError`, which is passed on).

## `NewScriptError.args` repr of a page object depends on how the page object was created

- File: `refinery/lib/inno/installation.py:1887` and `wizard.py:114` (`WizardPage.__repr__`).
- `WizardPage(PageID.wpWelcome)` prints `WizardPage(PageID.wpWelcome)`, a page object created by
  the script from the integer 1 prints `WizardPage(1)`. The Rust port keeps the page ID as an
  integer and prints `WizardPage(1)`; the text differs only for an error in an event of a standard
  page whose object Setup created itself. Cosmetic; not a defect of the procedure.
