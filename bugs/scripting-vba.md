# Defects in the reference: scripting, VBA

Found while porting `refinery.lib.scripts.vba` and the unit `dvba`. Every reproduction is

```
printf '<input>' | oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py dvba
```

with the input given as the text between the fences (`\n` for a line break). Rustfinery
reproduces every one of them, because the output of the unit is compared byte by byte; each
has vectors in `conformance/vectors/extra/dvba.jsonl`. Numbers 1 to 4 change what a script
does and say nothing; 5 to 9 make the unit fail on valid VBA.

## 1. Inlining two constants of one `Const` statement deletes the statement after it

`refinery/lib/scripts/vba/deobfuscation/constants.py:117`, `_apply_constant_replacements`

Every inlined name appends `(pos, body)` of its declaration to the removals. For
`Const A = 1, B = 2` both names give the same position, the first removal takes the `Const`
statement, and the second one takes whatever statement stands at that position by then.

```
Sub S()\n  Const A = 1, B = 2\n  MsgBox A + B\n  Shell "calc"\n  MsgBox "done"\nEnd Sub
```

Actual: `Sub S()\n  Shell "calc"\n  MsgBox "done"\nEnd Sub`, the statement `MsgBox A + B` is
gone. Expected: `MsgBox 3` stays. With three names two statements are deleted. When the
declaration is the last statement the second removal raises `IndexError` in
`helpers.apply_removals` (`Const A = 1, B = 2\nF A + B` at module level gives an empty
output, because there the position is taken by the statement that moved up).

A related loss: when only one name of the statement is inlined, the whole statement is removed
together with the other declarators (`Const A = 1, B = y\nF A\nG B` gives `F 1\nG B`, and `B`
is no longer declared).

Fix: remove the declarator, not the statement; remove the statement once and only when it has
no declarators left. Deduplicate the removals in `apply_removals`.

## 2. A function is removed although statement calls of it remain

`refinery/lib/scripts/vba/deobfuscation/emulator.py:417` and `:476`,
`VbaFunctionEvaluator.visit_VbaIdentifier`, `_remove_resolved_definitions`

The definition of a function is removed when every *counted* call was replaced. A call written
as a statement (`F "b"`) is a `VbaExpressionStatement` whose expression is an identifier;
`visit_VbaIdentifier` returns before counting when the function has required parameters, so
the call is never counted. Neither is `Application.Run "F"`.

```
Function F(x)\n  F = x & "!"\nEnd Function\nSub Main()\n  MsgBox F("a")\n  F "b"\nEnd Sub
```

Actual: `Sub Main()\n  MsgBox "a!"\n  F "b"\nEnd Sub`: `F` is called and no longer defined.
Expected: the definition stays. `F y` in place of `F "b"` loses the definition in the same way.

A call whose value is discarded is replaced by its value as well: with `Call F("b")` in place
of `F "b"` the output holds `Call "b!"`, which is no statement. The parser reads `F("b")` as
the callee of the `Call` statement, and the evaluator replaces every call expression.

Fix: count every identifier that names the function and is not replaced, whatever its
position, before deciding to remove the definition; do not replace the callee of a `Call`
statement.

## 3. A block statement in a single-line `If` is printed as a block, which changes the program

`refinery/lib/scripts/vba/parser.py:822` (`_collect_single_line_body`), `synth.py:431`

The body of a single-line `If` is parsed with `_parse_statement`, which reads a `For`, `Do`,
`While`, `With` or `Select` to its end across the colons, and the synthesizer prints such a
body over several lines.

```
If a Then For i = 1 To 3: x: Next\ny = 1
```

Actual: `If a Then For i = 1 To 3\n  x:\nNext\ny = 1`. The first line is now the head of a
block `If` that has no `End If` (not valid VBA), and `x` became the label `x:`. Expected: the
line unchanged, `If a Then For i = 1 To 3: x: Next`.

The label is a defect of its own: `_parse_statement` (`parser.py:640`) takes any identifier
that is followed by a colon for a label, also in the middle of a line, so `x: y` inside a
loop body or after `Then` is a label and a call instead of two calls.

Fix: when a single-line `If` holds a block statement, print the body with colons; treat an
identifier with a colon as a label only at the start of a logical line.

## 4. Builtins are folded with Python semantics where VBA differs

`refinery/lib/scripts/vba/deobfuscation/names.py`

| Input | Actual | VBA |
|---|---|---|
| `x = Chr(65.9)` (`:313`, `chr(int(v))` truncates) | `x = "A"` | `"B"`, the argument is rounded |
| `x = String(3, 65)` (`:126`, first character of `str(65)`) | `x = "666"` | `"AAA"`, a number is a character code |
| `x = Trim(" \t a \t ")` (`:253`, `str.strip`) | `x = "a"` | only spaces are trimmed, the tabs stay |
| `x = Len(123)` (`:256`, `len(str(v))`) | `x = 3` | `2`, the size of an Integer |
| `x = Len(True)` | `x = 4` | `2` |
| `x = Asc(Empty)` (`:317`, `str(None)[0]`) | `x = 78` | run-time error 5 |
| `x = CBool("False")` (`:353`, `bool(str)`) | `x = True` | `False` |
| `x = CBool("0")` | `x = True` | `False` |
| `x = CStr(1E+20)` (`:233`) | `x = "1e+20"` | `"1E+20"` |
| `x = UCase("a\u2028b")` (`helpers.py:205`) | `x = "A" & Chr(8232) & "B"` | `Chr` accepts 0 to 255; this needs `ChrW` |

In the emulator (`emulator.py`):

- `:178`, `_exec_for`: the loop variable keeps the value of the last iteration. After
  `For i = 1 To 3 ... Next` VBA has `i = 4`.
  `Function F()\n  For i = 1 To 3\n  Next\n  F = i\nEnd Function\nx = F()` gives `x = 3`.
- `:331`, `_compare`: a Boolean is compared as the Python integer 1, while `_to_number` in
  the same class knows that `True` is -1.
  `Function F(a, b)\n  F = a = b\nEnd Function\nx = F(True, 1)\ny = F(True, -1)` gives
  `x = True\ny = False`; VBA gives the opposite.

Fix: round in `Chr`, take a number as a code in `String`, strip only `' '` in the trim
functions, do not fold `Len` of a value that is no string, refuse `Empty` in `Asc`, parse the
string in `CBool`, format floats as VBA does, emit `ChrW` above 255, leave `end + step` in the
loop variable, and compare Booleans as -1 and 0.

## 5. An identifier that is named like a key code constant is replaced wherever it stands

`refinery/lib/scripts/vba/deobfuscation/simplify.py:263`, `VbaSimplifications.visit_VbaIdentifier`

The constants of `VBA_BUILTIN_CONSTANTS` are substituted for every identifier node, also for
an assignment target, a loop variable or a call statement.

```
vbKeyA = 5
```

Actual: `65 = 5`. Also `For vbKeyA = 1 To 2\nNext` gives `For 65 = 1 To 2\nNext`, and
`Sub vbKeyA()\n  vbKeyB\nEnd Sub` gives a body `66`. Expected: unchanged; a script that
assigns the name has shadowed the constant.

Fix: substitute only where `is_identifier_read` holds and the script declares or assigns no
variable of that name.

## 6. A power of a negative number with a fractional exponent prints a Python complex number

`refinery/lib/scripts/vba/deobfuscation/simplify.py:241`, `helpers.py:104`

`lhs ** rhs` is a `complex` in Python 3 for a negative base and a fractional exponent.
`make_numeric_literal` takes everything that is no `float` for an integer.

```
x = (-8) ^ 0.5
```

Actual: `x = (1.7319121124709868e-16+2.8284271247461903j)`, which is no VBA. Expected:
unchanged (VBA raises run-time error 5 there). A further operation on that "integer" raises:
`x = ((-8) ^ 0.5) \ 2` ends the unit with `TypeError: type complex doesn't define __round__
method`. The emulator has the same hole (`_numeric_op`, `emulator.py:314`).

Fix: do not fold when the result is no `int` or `float`.

## 7. Folding raises on infinities, NaN and long integers

`refinery/lib/scripts/vba/deobfuscation/helpers.py:104` (`int(value)` in
`make_numeric_literal`), `:96` (`str(value)` in `make_integer_literal`)

The folds catch the errors of the operation but not those of building the literal:

| Input | Result |
|---|---|
| `x = -1E+999` | `OverflowError: cannot convert float infinity to integer` |
| `x = 1E+999 ^ 2` | the same |
| `x = CDbl("inf")` | the same |
| `x = CDbl("nan")` | `ValueError: cannot convert float NaN to integer` |
| `x = 10 ^ 5000` | `ValueError: Exceeds the limit (4300 digits) for integer string conversion` |
| `x = -&HFFF...F` (4000 hex digits) | the same |

Expected: the expression is left as it is. In each case the unit fails and prints nothing.

Fix: test `math.isfinite` before `int(value)`, and catch `ValueError` around `str(value)`.

## 8. Number tokens that are no numbers end the unit

`refinery/lib/scripts/vba/parser.py:118` (`int(core)`), `:1465` (`float(text)`),
`lexer.py:105` (`str.isdigit`)

The lexer takes every `str.isdigit` character for a digit, which includes superscripts and
circled digits that `int` refuses, and it takes `E`/`D` after digits for an exponent without
asking for a digit behind it.

```
x = ²
```

Actual: `ValueError: invalid literal for int() with base 10: '²'`. Likewise `x = 1E`, and
`If a Then x = 2Else y = 3`, which is valid VBA (the IDE writes it as `2 Else`), end with
`ValueError: could not convert string to float: '2E'`. A literal of more than 4300 digits
ends the unit as well. Expected: a best-effort parser does not raise.

Fix: use `str.isdecimal` in the lexer, require a digit for an exponent, and catch
`ValueError` in `_parse_primary_expression`.

## 9. A long expression makes the unit return its input unchanged

`refinery/units/scripting/__init__.py:55`, `IterativeDeobfuscator.process`

The transformers recurse with four interpreter frames per level of the tree, and a chain of
binary operators is as deep as it is long. With the limit of 10000 frames, a concatenation of
2495 terms is not deobfuscated at all:

```
x = y & "a" & "a" & ... & "a"      (2495 times `& "a"`)
```

Actual: the input unchanged and the warning `input nesting exceeded the interpreter stack;
leaving it unchanged`; with 2494 terms the chain is folded to `x = y & "aaa...a"`. Such chains
are what string obfuscation produces, so this hits real samples; the limits per shape are
2494 for binary chains and unary chains, 368 for nested parentheses, 343 for nested calls.
The exact limit depends on how deep the caller of the unit already is.

Fix: fold left-leaning chains iteratively (the tree is left-deep, a loop over `node.left`
suffices), or parse `a & b & c` into an n-ary node.

## 10. `End` followed by an unexpected token swallows that token

`refinery/lib/scripts/vba/parser.py:182` (`_eat_end`) and `:603` (`_parse_block_until`)

Both look behind an `End` token by advancing and then put the `End` token back with
`self._current = saved`. The token read behind it is not put back, because the token stream is
a generator.

```
Sub S()\n  End x\n  y\nEnd Sub
```

`x` disappears from the output (`Sub S()\n  End\n  y\nEnd Sub`). The same loses the keyword in
a mismatched `End Function` inside a `Sub`, after which the rest of the file is parsed as the
body of that `Sub`:
`Sub S()\n  x = 1\nEnd Function\nSub T()\n  y = 2\nEnd Sub` gives
`Sub S()\n  End\n  Sub T()\nEnd Sub`.

Fix: keep one token of lookahead in the parser instead of overwriting `_current`.

## 11. `On Error Resume` and unknown `Exit` targets print nothing or something else

`refinery/lib/scripts/vba/parser.py:1117` (`_parse_on_statement`), `:1156`
(`_parse_exit_statement`), `synth.py:560`

- `On Local Error GoTo 0` gives `On Error\nError GoTo\n0:`: three statements, none of them the
  input. `Local` is not known to the parser.
- `On Error Resume` gives `On Error`: the action `RESUME` exists in the model, the parser
  produces it, and the synthesizer prints it like no action.
- `Exit While` gives an empty output: a `VbaErrorNode` without text stands for the statement.
- `x = TypeOf a` gives `x = TypeOf a Is `.

Fix: accept `Local`, print `On Error Resume`, and keep the source text in the error node.

## 12. Dead code

- `refinery/lib/scripts/vba/deobfuscation/names.py:13`: `Value` does not name `complex`, see 6.
- `refinery/lib/scripts/vba/model.py:47`: `VbaOnErrorAction.RESUME` is produced by the parser
  and has no branch in the synthesizer, see 11.
- `refinery/lib/scripts/vba/token.py`: the token kinds `CLASS`, `MODULE`, `EXPLICIT`,
  `COMPARE`, `BASE`, `PRINT`, `LIB`, `ALIAS`, `PROPERTY`, `GET` are never tested by kind; the
  parser matches these words by text (`_at_keyword`).
- `refinery/lib/scripts/vba/parser.py:164`, `_expect`: the token it builds for a missing kind
  is never used; every caller discards the result, and both branches advance.
- `refinery/lib/scripts/vba/deobfuscation/emulator.py:74`: `_UnevaluableError` is documented as
  the error that `On Error Resume Next` does not suppress, and it is the error for every
  statement the interpreter does not model; but an `Exit Sub`/`Exit Do`/`Exit For` raises the
  suppressible `_VbaInterpreterError`, so under `On Error Resume Next` an `Exit Do` is skipped
  and the loop runs into the iteration limit, which is then suppressed as well.
