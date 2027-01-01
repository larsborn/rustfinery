# Defects in the reference implementation: batch scripts (`bat`, `batev`, `batfs`, `cmdarg`)

Found while porting `refinery.lib.scripts.bat` and the units `refinery.units.scripting.bat` and
`refinery.units.scripting.cmdarg`. All commands are run in `the repository root` from Git Bash, with

    P="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"

A script is given to the unit on standard input; `printf '%s\n' 'line 1' 'line 2'` writes one
line per argument without changing backslashes or percent signs, and `printf '%s' 'text'`
writes text without a line break at the end.

Unless noted otherwise, Rustfinery reproduces the behaviour, including the failures: a vector
that fails in the reference has to fail here, too. The places are marked in the code with a
comment that refers to this file.

Numbers 1 to 8 are crashes on ordinary input. Numbers 9 to 16 are wrong results. Numbers 17 to
20 concern the units. The rest is minor.

## 1. A script that does not end in a line break crashes the lexer with an `IndexError`

- Reproduction: `printf '%s' 'echo %foo%' | $P bat` fails with
  `IndexError: index out of bounds on dimension 1`. The same happens for `echo %1`, `echo 100%`,
  `echo a>` and `echo Done:` as the last line of a script without a final line break.
- Expected: the line is emulated like any other; `echo %foo%` prints `echo `.
- Cause: `refinery/lib/scripts/bat/lexer.py:306`. `BatchLexer.current_char` reads
  `self.code[offset]` before the `try` block that turns an `IndexError` into `UnexpectedEOF`
  (line 317). After a percent sign, after a redirection and after a colon, the lexer asks for
  the next character (`next_char`, lines 309, 476, 719) without checking for the end of the
  script.
- Fix: check `offset < len(self.code)` in `current_char` and treat the end of the script like
  a line break in the three callers.

## 2. A statement that is cut off raises `StopIteration` inside a generator

- Reproduction: `printf '%s' 'if a' | $P bat`, `printf '%s\n' 'if' | $P bat`,
  `printf '%s\n' 'for %%i in (a' | $P bat` and `printf '%s' 'echo a |' | $P bat` all fail with
  `RuntimeError: generator raised StopIteration`. `printf '%s' 'cmd /c if' | $P cmdarg` fails the
  same way, because `_command_as_run` only expects an `EmulatorException`
  (`refinery/units/scripting/cmdarg.py:106`).
- Expected: an `UnexpectedToken` error for the line, which the parser turns into an `AstError`
  so that the emulation goes on with the next line.
- Cause: `refinery/lib/scripts/bat/parser.py:130-138`. `LookAhead.__next__` raises
  `StopIteration` when no token is left, and `LookAhead.word` (line 100), `ifthen` (line 312) and
  `forloop` (line 463) call it without a check. The parser functions run inside the generator
  `BatchParser.block`, where Python turns the `StopIteration` into a `RuntimeError`, which no
  handler of `BatchEmulator.trace` catches.
- Fix: let `LookAhead.word` and the direct `next(tokens)` calls raise
  `UnexpectedToken(self.offset(), Ctrl.EndOfFile)` when the tokens are exhausted.

## 3. A pipe at the end of a line fails with `ValueError: Empty Command`

- Reproduction: `printf '%s\n' 'echo a |' | $P bat` fails with `ValueError: Empty Command`.
- Expected: no crash; cmd.exe reports a syntax error for the line.
- Cause: `refinery/lib/scripts/bat/parser.py:277` accepts a command that consists of the line
  break only. `trace_pipeline` (`emulator.py:1445-1448`) expects the `ValueError` of
  `SynCommand` for such a command when it executes it, but the pipeline as a whole is
  synthesized before (`emulator.py:1432`), and `str()` of it creates the `SynCommand` in
  `synth.py:184` without protection. The same `ValueError` escapes from `trace_if`
  (`emulator.py:1519`), where only `synthesize(_if)` is inside of the `try`, but the error is
  raised by `str(expanded)`: `printf '%s\n' 'if 1==1 !undefined!' | $P bat t.bat -D`.
- Fix: do not create a pipeline part from a command without a verb in `BatchParser.pipeline`,
  and move `str(expanded)` into the `try` block of `trace_if`.

## 4. An empty group fails with an `IndexError`

- Reproduction: `printf '%s\n' '()' | $P bat` fails with `IndexError: list index out of range`.
- Expected: nothing, or a syntax error for the line as in cmd.exe.
- Cause: `refinery/lib/scripts/bat/synth.py:142-143,154-155`. `SynGroup.oneline` returns `True`
  for a group without fragments, and `SynGroup.pretty` then reads `fragments[0]`.
- Fix: write `()` for an empty group in `pretty`.

## 5. Labels that the first scan did not register crash the parser

- Reproduction:
  - `printf '%s\n' ':' 'echo x' | $P bat` fails with `KeyError: ''`.
  - `printf '%s\n' 'echo a & :x' | $P bat` fails with `KeyError: 'X'`.
  - `printf '%s\n' ':dup' 'echo one' ':dup' 'echo two' | $P bat` prints `echo one` and then fails
    with `RuntimeError: Expected offset for label dup to be 15, got 0 instead.`
- Expected: a line that is only a colon is ignored, a label behind `&` is a label (or ignored),
  and the second definition of a label is ignored as in cmd.exe, where GOTO finds the first one.
- Cause: `refinery/lib/scripts/bat/parser.py:565-566`. `BatchParser.label` looks every label up
  in `lexer.labels` and insists that it was found at this very offset. The scan in
  `BatchLexer.preparse` (`lexer.py:775-779`) only registers labels at the start of a line, only
  those with a name, and only the first one of each name.
- Fix: use `labels.get(...)` and drop the check; the offset is only needed by GOTO and CALL.

## 6. `GOTO :` fails with a `ValueError`

- Reproduction: `printf '%s\n' 'goto :' | $P bat` fails with
  `ValueError: not enough values to unpack (expected at least 1, got 0)`.
- Expected: the diagnostic for a missing label that the function already has
  (`No batch label specified to GOTO command.`).
- Cause: `refinery/lib/scripts/bat/emulator.py:962`, `label, *_ = label.split(maxsplit=1)`, for a
  label that is empty or whitespace.
- Fix: treat an empty label like a missing one.

## 7. `FOR /L` with more than three numbers fails with an `IndexError`

- Reproduction: `printf '%s\n' 'for /l %%i in (1,1,3,4) do echo %%i' | $P bat` fails with
  `IndexError: list assignment index out of range`.
- Expected: cmd.exe ignores the fourth number; the loop runs three times.
- Cause: `refinery/lib/scripts/bat/parser.py:499-501` fills a list of three items from all items
  of the specification.
- Fix: `for k, v in enumerate(spec[:3])`.

## 8. `set.exe`, creating a file inside `FOR /F`, and a variable named `^`

- `printf '%s\n' 'set.exe a=1' | $P bat` fails with a `RuntimeError` without a message.
  `execute_command` finds the handler of `SET` by removing the extension from the verb
  (`refinery/lib/scripts/bat/emulator.py:1361-1364`), and `execute_set` then refuses a verb that
  is not `SET` (lines 757-758). Fix: compare the name that the handler was found by.
- `printf '%s\n' 'echo one> a.txt' 'for /f %%a in (a.txt) do echo two> b.txt' | $P bat` prints
  two lines and then fails with `RuntimeError: dictionary changed size during iteration`. The
  lines of the files are read by a generator that walks `state.file_system` while the body of
  the loop runs (`emulator.py:1549-1556`). Fix: collect the lines before the loop starts,
  `lines = list(lines_from_files())`.
- The names of FOR variables are put into a character class without escaping
  (`emulator.py:404`). `printf '%s\n' 'for %%^ in (a) do echo %%^' | $P bat` prints nothing
  instead of `FOR %^ IN (a) DO echo %^`, a variable named `]` or `\` changes or breaks the
  expression, and with an outer variable `^` and an inner variable `i` the class `[^i]` matches
  every character but `i`, so that `_vars[match[3]]` raises a `KeyError`. Fix: `re.escape` each
  name.

## 9. `%~1` expands to nothing

- Reproduction: `printf '%s\n' 'echo [%~1] [%1] [%~0]' | $P bat t.bat arg` prints
  `echo [] [arg] []`.
- Expected: `echo [arg] [arg] [t.bat]`; `%~1` is the argument without surrounding quotes.
- Cause: `refinery/lib/scripts/bat/lexer.py:215-249`. `parse_arg_variable` removes the quotes
  and then only writes the parts that the other modifiers select; with the modifier `~` alone
  nothing is written.
- Fix: `if not has_path and not (flags & ~ArgVarFlags.StripQuotes): return argval` behind the
  removal of the quotes.
- Related: the path of `%~$PATH:1` is parsed into `ArgVar.path` and never used;
  `printf '%s\n' 'echo [%~$PATH:1] [%~dp$PATH:1]' | $P bat t.bat prog.exe` prints `echo [] [c:\]`.

## 10. The modifiers of FOR variables are parsed and ignored

- Reproduction: `printf '%s\n' 'for %%i in ("c:\dir\file.txt") do echo %%~nxi %%~i' | $P bat`
  prints `FOR %i IN ("c:\dir\file.txt") DO echo %~nxi %~i` for the loop; the body is run with
  `"c:\dir\file.txt" "c:\dir\file.txt"` for both references (visible with `batfs` when the
  output is redirected to a file).
- Expected: `file.txt c:\dir\file.txt`.
- Cause: `refinery/lib/scripts/bat/emulator.py:420-424`. `expand_forloop_variables.expansion`
  computes the flags of the modifier and returns `_vars[match[3]]` without using them.
- Fix: share the code of `BatchLexer.parse_arg_variable` that applies the flags to a value.

## 11. `CALL :label arguments` fails, and the arguments of a called label are never set

- Reproduction: `printf '%s\n' 'call :sub one two' 'echo back' 'exit /b' ':sub' 'echo sub %1'
  | $P bat` fails with `InvalidLabel: The following label was not found: sub one two`.
- Expected: `echo sub one`, then `echo back`.
- Cause: `refinery/lib/scripts/bat/emulator.py:897-903`. Everything behind the colon is taken as
  the label, including the arguments. Without arguments the call works, but the called code
  shares the state of the caller (`self.spawn(self.parser, std=std)`), so `%1` still refers to
  the arguments of the script.
- Fix: split the label from the arguments, and run the label with a state whose `command_line`
  is the arguments of the call.

## 12. With `-C`, a call of a label runs the whole script again

- Reproduction: `printf '%s\n' 'set /a n+=1' 'call :a' 'echo n=%n%' ':a' | $P bat t.bat -C`
  prints `echo n=100`.
- Expected: `echo n=1`. The switch is documented as "Do not trace into CALL statements;
  emulation resumes at the next line instead."
- Cause: `refinery/lib/scripts/bat/emulator.py:913-914`. `emu.execute(called=True)` does not
  pass `offset`, so the emulator that was created for the label runs the script from its first
  line, reaches the same CALL, and recurses until the nesting limit of 100 ends it.
- Fix: `emu.execute(offset, called=True)`, or do not run the code at all, as the help says.

## 13. A script argument with whitespace becomes several arguments

- Reproduction: `printf '%s\n' 'echo [%1] [%2]' | $P bat t.bat "a b" c` prints `echo [a] [b]`.
- Expected: `echo [a b] [c]` (or the quoted form `"a b"`).
- Cause: `refinery/units/scripting/bat.py:55-56` joins the arguments with spaces, and the setter
  of `BatchState.command_line` (`refinery/lib/scripts/bat/state.py:206-208`) splits the line at
  whitespace again.
- Fix: set `state.args` from the list and quote the arguments that contain whitespace when the
  command line is built.

## 14. A caret-escaped parenthesis that stands alone closes a group

- Reproduction: `printf '%s\n' '(echo a ^) b)' 'echo next' | $P bat` prints `echo a ` and
  `echo next`.
- Expected: `echo a ) b`.
- Cause: the control tokens are a `str` enumeration, and the parser compares tokens with `==`
  and `in` (`refinery/lib/scripts/bat/parser.py:60,236`, `LookAhead.pop`). The escaped
  parenthesis is a `Word` with the text `)`, which equals `Ctrl.EndGroup`. The same holds for an
  escaped `|`, `&`, `(` and `=` that form a token of their own, for example in
  `echo a |^| echo b`, which is parsed as `echo a || echo b`.
- Fix: compare with `is`, or check `isinstance(token, Ctrl)` first, as `BatchParser.command`
  does for the tokens that end a command (line 235).

## 15. The synthesized command repeats the verb, and FOR shows token numbers that are off by one

- `printf '%s\n' '"" echo x' | $P bat` prints `echo echo x`. `SynCommand.__str__`
  (`refinery/lib/scripts/bat/synth.py:130-132`) writes the verb and then all fragments but the
  first one, but the verb is the first fragment that is not empty after quotes are removed
  (line 107-109), which here is the third one. Fix: remember the index of the verb.
- `printf '%s\n' 'for /f "tokens=1,2" %%a in ("x y") do echo %%a' | $P bat` prints
  `FOR /F "tokens=0,1" %a IN ("x y") DO echo %a`. `SynFor.options` (`synth.py:206`) writes the
  indices that the parser stores, which count from zero. Fix: `str(t + 1)`; ranges and the
  asterisk are also not restored faithfully (`tokens=2*` becomes `tokens=1*`).

## 16. Further wrong results of the emulation

- Redirections of a group are ignored: `printf '%s\n' '(echo grouped)>r.txt' | $P batfs` prints
  nothing, because `trace_group` (`refinery/lib/scripts/bat/emulator.py:1609-1612`) never looks
  at `group.redirects`. Expected: a file `r.txt` with `grouped `.
- The target of a redirection is not expanded with delayed expansion:
  `printf '%s\n' 'setlocal enabledelayedexpansion' 'set f=out.txt' 'echo x>!f!' | $P batfs`
  creates a file that is named `!f!`. `expand_ast_node` copies the `RedirectIO` objects as they
  are (`emulator.py:502-525`).
- `SET /A x=y=3` sets `x` to 0 and does not set `y`
  (`printf '%s\n' 'set /a x=y=3' 'echo %x% %y%' | $P bat` prints `echo 0 `). The assignment is
  split at the first `=` only (`emulator.py:807`), and the rest `y=3` then becomes the name of
  an undefined variable. cmd.exe sets both to 3. The operator `!` (logical not) of cmd.exe is
  not supported either, because the expression is parsed as Python: `set /a x=!0` leaves `x`
  undefined instead of setting it to 1.
- `set a b=c` defines `B` instead of `A B`
  (`printf '%s\n' 'set a b=c' 'echo [%a b%] [%b%]' | $P bat` prints `echo [] [c]`): the name is
  the last token before the equals sign (`emulator.py:877`).
- `TYPE` is the only command that is executed without being reported:
  `printf '%s\n' 'echo x>f.txt' 'type f.txt' 'ver' | $P bat` prints `1>f.txt echo x` and `ver`.
  `execute_type` (`emulator.py:665-674`) lacks the `yield cmd` that all other handlers have.
- With `PATHEXT` unset, every path whose last part is the name of a built-in command is that
  command: `printf '%s\n' 'set PATHEXT=' 'c:\dir\echo hi>f.txt' | $P batfs` prints `hi`, while
  the second line alone creates no file. `''.split(';')` is `['']`, and the empty extension of
  such a verb equals that item (`emulator.py:1361-1364`). A path `c:\dir\del` would delete
  emulated files in the same way.

## 17. The switches of `bat` that select what is shown have no effect

- Reproduction: `printf '%s\n' 'set a=1' ':label' 'rem x' 'foo bar' 'echo on' | $P bat t.bat -s
  -l -r -n -j` prints nothing, exactly like the same command without the five switches.
- Expected: the assignment, the label, the comment, the junk command and the `echo on` that has
  no effect are shown.
- Cause: `refinery/units/scripting/bat.py:46-50`. `BatchEmulatorUnit._emulator` creates the
  `BatchEmulatorConfig` from `skip_goto`, `skip_call` and `skip_exit` only; `show_junk`,
  `show_labels`, `show_nops`, `show_comments` and `show_sets` of `bat` are never read. One
  consequence is that a command that is neither built in nor a path (`foo.exe arg`) can never
  be shown.
- Fix: pass the five values on (they do not exist for `batev` and `batfs`, so read them with
  `getattr(self.args, ..., False)` or build the configuration in `bat.process`).

## 18. `batfs` emits the remaining files in a different order in every run

- Reproduction: run `printf '%s\n' 'echo a>a.txt' 'echo b>b.txt' 'echo c>c.txt' 'echo d>d.txt'
  | $P batfs` several times; the order of the four lines `a` to `d` changes from run to run.
- Expected: the order in which the files were created.
- Cause: `refinery/units/scripting/bat.py:144,174`. `touched` is a `set` of strings, and the
  hash of a string differs from one Python process to the next.
- Fix: use a `dict` (`touched[path] = None`).
- Rust: emits the files in the order in which they were first written. The vectors for
  `batfs` avoid scripts that leave more than one file behind.

## 19. `batfs` asks the operating system about emulated paths and fails for other drives

- Reproduction: `printf '%s\n' 'echo hi>d:\x.txt' | $P batfs` fails with
  `ValueError: path is on mount 'd:', start on mount 'c:'`. A UNC path fails the same way.
  `printf '%s\n' 'echo hi>x\nul' | $P batfs` fails with
  `ValueError: path is on mount '\\\\.\\nul', start on mount 'c:'`, and the file of
  `printf '%s\n' 'echo hi>"a."' | $P batfs` gets the path `a` on Windows (meta variable `path`).
- Expected: the path of the emulated file, absolute if it is on another drive than the working
  directory.
- Cause: `refinery/units/scripting/bat.py:149` uses `ntpath.relpath`, which raises for paths on
  different drives and which calls `ntpath.abspath`. On Windows that is `GetFullPathNameW`: it
  removes trailing periods and spaces, maps `nul` to a device, and resolves a path like `d:x`
  against the current folder that the unit happens to run in. On other systems `abspath` is a
  different function, so the output of the unit depends on the system it runs on.
- Fix: compute the relative path from the two normalized strings, without `relpath`.
- Rust: `scripts::bat::pystr::ntpath::abspath` mimics what Windows 11 does to these paths; the
  host is never asked.

## 20. `cmdarg` fails with a `UnicodeEncodeError` for a command of cmd that is not UTF-8

- Reproduction: `printf 'cmd /c echo \xff' | $P cmdarg` fails with
  `UnicodeEncodeError: 'utf-16-le' codec can't encode character '\udcff' in position 5:
  surrogates not allowed`. `printf 'echo \xff' | $P cmdarg` and `printf 'start \xff' | $P cmdarg`
  work and return the input bytes.
- Cause: `refinery/units/scripting/cmdarg.py:261` decodes with `surrogateescape`, and the batch
  lexer encodes each line as UTF-16 (`refinery/lib/scripts/bat/lexer.py:770`).
- Fix: `line.encode('utf-16le', 'surrogatepass')` in `preparse` and the same error handler in
  `u16`.

## 21. Results that depend on the run

Not defects, but the reason why some vectors cannot be compared:

- `BatchState` gives the emulated host a random name (`refinery/lib/scripts/bat/state.py:131`),
  which is the value of `COMPUTERNAME`, `LOGONSERVER`, `USERDOMAIN` and
  `USERDOMAINROAMINGPROFILE`. Every chunk list of `batev` contains it, and so does the output
  of a bare `SET`. A fixed name such as `DESKTOP-REFINERY` would make the units reproducible.
- A script without a name is called `<uuid4>.bat` (`refinery/units/scripting/bat.py:54`), which
  is visible through `%0`.
- `%DATE%`, `%TIME%`, `%~t1` show the current time and `%RANDOM%` is random. `%TIME%` is
  formatted with a comma (`12:34:56,78`), which cmd.exe only does for some locales.

## 22. Dead code

- `refinery/units/scripting/cmdarg.py:193-195`: after `key.lstrip('-/')` the test
  `key.startswith('-')` is never true.
- `refinery/lib/scripts/bat/lexer.py:256-258,414-415`: `self.quote` and `self.white` are
  written and never read.
- `refinery/lib/scripts/bat/lexer.py:310-316`: the branch for `offset >= len(subst)` cannot be
  reached, because `consume_char` empties the buffer when its end is reached; with it the
  `UnexpectedEOF` of line 320 is never raised (see number 1).
- `refinery/lib/scripts/bat/lexer.py:289-291`: the property `BatchLexer.eof` is not used.
- `refinery/lib/scripts/bat/state.py:91-92`: `RetainVariable` is only used in annotations.
- `refinery/lib/scripts/bat/parser.py:261-262` and `284-285`: `if ast:` is always true for a
  dataclass instance, so `command` never returns `None`, and with it `pipeline` never returns
  `None` and the checks `if then_do is None` (line 335) and `if not (body := ...)` (line 473)
  never fire.
- `refinery/lib/scripts/bat/parser.py:324-325`: `extensions_version` is always 2.
