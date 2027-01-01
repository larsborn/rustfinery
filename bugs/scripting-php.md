# Defects in the reference: scripting, PHP

Found while porting `refinery.lib.scripts.php` and the unit `dphp`. Every reproduction is

```
printf '<input>' | oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py dphp
```

with the input given as the text between the fences (`\n` for a line break). The deobfuscation
pipeline of the reference has no passes, so every defect here is in the lexer, the parser or
the synthesizer. Rustfinery reproduces 2 and 3 byte for byte (vectors in
`conformance/vectors/extra/dphp.jsonl`); for 1 the reference never returns, and the port does
what the reference would do once its memory runs out.

## 1. A class member or trait adaptation that reads no token hangs the parser

`refinery/lib/scripts/php/parser.py:1143`, `_parse_class_body`, and `:1189`,
`_parse_trait_use`

`_parse_class_body` loops `while not self._at(K.RBRACE, K.EOF)`. When `_parse_class_member`
returns a node without consuming a token (it falls through to `_parse_property`, which builds a
property from nothing when the current token is no variable), the loop appends that node and
tries again at the same token, forever; the member list grows until memory runs out. The
`elif self._index == mark` guard only covers a member that is `None`. The adaptation loop of
`_parse_trait_use` has no guard at all. An anonymous class without a body is enough, because
`_parse_anonymous_class` always reads a class body.

```
<?php class A { 1 }
```
```
<?php class A { use T { 1 } }
```
```
<?php new class() ?: 1;
```

Actual: the unit does not return (killed after 10 s in the reproduction; memory grows without
bound). 655 distinct inputs of about 23000 random, hand-written and mutated snippets hang this way
(`temp/php/hangs.jsonl`), so malformed or truncated PHP (a classic for obfuscated droppers)
stalls the unit. Expected: an error node for the token, and the loop moves on.

Fix: in both loops, when the index did not move after a member or adaptation, consume the
token and record `self._error(tok, 'unexpected token')`, as `_parse_statement_list` does.

Rust: deviates, since it must terminate. It raises at the first iteration that reads no token,
which is what the reference does when the `MemoryError` comes: the exception travels up to the
nearest `_parse_statement_list`, which drops the statement. Checked against a reference patched
to raise `MemoryError` at that point (`temp/php/hangcheck.py`): all 655 inputs agree. Marked in
`src/scripts/php/parser.rs` (`parse_class_body`, `parse_trait_use`).

## 2. A number literal that `int` or `float` refuses drops its statement and garbles the rest

`refinery/lib/scripts/php/lexer.py:333`, `_read_number`, and
`refinery/lib/scripts/php/parser.py:1952`, `_parse_int_text` (called from `_parse_primary`)

The lexer reads digits with `str.isdigit`, which accepts superscripts and other digit
characters (`²`, `³`, `¹`, `①`, ...) that `int()` and `float()` reject. The parser converts
the literal after it has consumed it, the `ValueError` propagates to `_parse_statement_list`,
which discards the statement (`except Exception: stmt = None`), and parsing resumes at the
token after the literal, so the rest of the statement becomes statements of its own.

```
<?php $x = 1² + 2;
```

Actual: `<?php\n+2;\n`: the assignment is gone. Inside a function only the inner statement is
lost (`<?php function f() { $a = 1²; $b = 2; }` gives `function f() {\n    ;\n    $b = 2;\n}`);
a constant in a class body takes the whole class with it
(`<?php class A { const X = 1²; } $c;` gives `<?php\n;\n};\n$c;\n`). Expected: the literal is
kept verbatim (it is printed from `raw` anyway) or the lexer stops the number at the first
character that is no ASCII digit.

The same happens to a decimal literal of more than 4300 digits under `Unit.act`
(`int()` refuses it, `sys.int_info.str_digits_check_threshold`):
`<?php $a = 111...1; $b = 2;` with 4301 ones gives `<?php\n;\n$b = 2;\n`. On the command
line the reference behaves differently, because `Unit.run` calls
`sys.set_int_max_str_digits(0)` and the literal survives; the conformance vectors and the port
follow `Unit.act`.

Fix: test digits with `'0' <= c <= '9'` in the lexer, and keep the literal (value `None` or
`0`) when the conversion fails, instead of raising out of the parser.

Rust: matches (`Halt::Raised` in `src/scripts/php/parser.rs`).

## 3. Comments before a closing or opening tag are lost

`refinery/lib/scripts/php/parser.py:393`, `_parse_statement_list`

Comments are attached to the index of the token that follows them. A statement that returns
`None` after consuming tokens (the `OPEN_TAG` / `CLOSE_TAG` case of `_parse_statement`) puts
the comments back under `self._trivia[mark]`, the index it started at, which the parser has
already passed; nothing reads that index again.

```
<?php $a = 1; # note\n?>
```
```
<?php /* keep */ ?>x
```

Actual: `<?php\n$a = 1;\n` and `x`; the comments are gone. Expected: they are kept, e.g.
moved to the index the parser stands at (`self._trivia.setdefault(self._index, [])`).

Rust: matches.

## 4. Dead code

- `refinery/lib/scripts/php/lexer.py:128-133`: `PhpLexer.push_mode` / `pop_mode` and the
  mode stack are never used; the lexer only ever replaces the top mode.
- `refinery/lib/scripts/php/parser.py:387-392` (`unexpected token` in
  `_parse_statement_list`) and `:1151-1153` (the same in `_parse_class_body`): not reached by
  any of about 24000 inputs. `_parse_statement` returns `None` only after it consumed a tag,
  and `_parse_class_member` only after it consumed a `;`; an exception is raised only after a
  number token was consumed.
- `refinery/lib/scripts/php/parser.py:1955`: `_parse_int_text` returns `0` for a literal that
  is empty after removing `_`, but the lexer never produces such a token.
- `refinery/lib/scripts/php/synth.py:199-201`: the `_unescape_strings` branch (and with it
  `deobfuscation/helpers.escape_php_string`) is never enabled; `dphp` creates the synthesizer
  without it. Ported anyway (`src/scripts/php/deobfuscation/helpers.rs`).
