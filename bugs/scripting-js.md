# Defects in the reference found while porting the JavaScript front end (`refinery.lib.scripts.js`)

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`.

## 1. A clause body that is no block fails at a third of the nesting a block body handles

What happens: `ppjscript` raises `RecursionError` for an `if`, `while`, `for`, `with`, `do` or
`else` whose body is a single expression statement with about a thousand operators, while the same
statement in braces prints up to about 2,500.

    $ python -c "print('if (x) a' + ' + a' * 998 + ';')" | $PY ppjscript
    failure in ppjscript: exception of type RecursionError; maximum recursion depth exceeded
    $ python -c "print('if (x) { a' + ' + a' * 998 + '; }')" | $PY ppjscript
    if (x) {
        a + a + ... + a;
    }

What should happen: both print.

Where: `refinery/lib/scripts/js/synth.py:235-246`, `JsSynthesizer._holds_unparsed_text`, which
`_emit_statement_body` asks about every body that is no block. It recurses through
`any(self._holds_unparsed_text(child) for child in node.children())`; every level enters the
interpreter loop again from C (`any` resuming a generator), which spends CPython 3.13's separate C
recursion budget (about a thousand such entries), not the Python frame limit of 10,000 that
`convert` sets. 997 operators pass, 998 fail, for every clause kind.

Suggested fix: walk the subtree with an explicit stack (`for n in node.walk(): if n.unparsed: ...`)
and memoize per node as now.

Rust: matches the reference; the synthesizer counts the C budget (`src/scripts/js/synth.rs`,
`C_BUDGET = 999` units, one per nested `any`).

## 2. `ppjscript` fails on long but ordinary operator chains, and where it fails depends on the process

What happens: the pretty printer recurses once per operator, member access, call or template tag
of a chain, four frames each, under `sys.setrecursionlimit(10000)`. A string concatenation of
about 2,500 parts, which obfuscated scripts contain routinely, makes the unit fail:

    $ python -c "print('x = a' + ' + a' * 2495 + ';')" | $PY ppjscript
    failure in ppjscript: exception of type RecursionError; maximum recursion depth exceeded

Unlike the deobfuscation units (`IterativeDeobfuscator` returns the input unchanged after a
`RecursionError`), `ppjscript` has no fallback, so the whole chunk is lost.

The threshold is not a property of the input alone:

- it moves with the depth of the Python stack the unit is called from: `ask.py` (frame 7 at
  `JsSynthesizer.convert`) prints `function f() { return a + ... }` with 2,492 operators, a
  multiprocessing worker running the same `ask.ask` fails on it;
- the first string literal the synthesizer re-spells compiles two regular expressions inside
  `re.sub` (`escape_js_string`, `synth.py:116-136`), a few frames deeper than the literal itself.
  When that first compile happens near the limit it raises, nothing is cached, and the following
  deep inputs fail as well; the same input passes in a process that escaped any string before:
  `x = "s" + "s" + ...` with 2,492 parts fails in a fresh process and prints after a shallow
  `x = "s";` was asked first.

What should happen: a pretty printer prints these, or at least fails the same way for the same
input.

Where: `refinery/lib/scripts/js/synth.py:202-207` (`convert` under
`RecursionDepth(TREE_RECURSION_DEPTH)`), `refinery/units/sinks/ppjscript.py:30-37` (no handling).

Suggested fix: catch `RecursionError` in `ppjscript.process` and return the input unchanged with a
warning, as `IterativeDeobfuscator` does; precompile the two patterns of `escape_js_string` and
`escape_js_template_text` at import time (`re.compile` at module level) so that the depth at which
a literal is printed does not depend on whether a string was printed before.

Rust: matches the reference as recorded by `ask.py` with a warm `re` cache
(`src/units/scripting/js/ppjscript.rs`, `SYNTH_FRAMES = 6`); vectors recorded from a deeper stack
or with a cold cache at the threshold cannot match.
