# Defects in Pygments 2.21.1 found while porting the last eight hand-written lexers of `hl`

Reproductions use the oracle interpreter from `the repository root`
(`oracle/.venv/Scripts/python.exe -I`); the scripts are short enough to paste into `-c`.

## 1. Class attributes mutated by callbacks leak state between highlighted texts

What happens: `CsoundOrchestraLexer.user_defined_opcodes` (`pygments/lexers/csound.py:211`),
`HaxeLexer.preproc_stack` (`pygments/lexers/haxe.py:56`) and `XQueryLexer.xquery_parse_state`
(`pygments/lexers/webmisc.py:69`) are class attributes (a `set` and two `list`s) that the
callbacks mutate through `lexer.<attr>`. Every instance shares them, so whatever one text leaves
behind changes how the next text in the same process is highlighted.

    from pygments.lexers import CsoundOrchestraLexer, HaxeLexer, XQueryLexer
    src = 'instr 1\n  Foo 1\nendin\n'
    [t for t, v in CsoundOrchestraLexer().get_tokens(src) if v == 'Foo']   # [Token.Name]
    list(CsoundOrchestraLexer().get_tokens('opcode Foo, a, k\nendop\n'))
    [t for t, v in CsoundOrchestraLexer().get_tokens(src) if v == 'Foo']   # [Token.Name.Function]

    list(XQueryLexer().get_tokens('for $x in (1) return {\n'))            # leaves ['operator']
    XQueryLexer().get_tokens('a } b } c\n')     # 'b' and 'c' become Error instead of Name.Tag

    list(HaxeLexer().get_tokens('class A { function f() {\n#if x\n'))    # unclosed #if
    HaxeLexer().get_tokens('#else\nvar x = 1;\n')  # the stack of the previous text is restored

What should happen: the output of a text does not depend on earlier texts; the attributes should
be instance attributes initialised in `__init__` (or reset in `get_tokens_unprocessed`).

Rust: `src/units/sinks/pygments/lexers/ports.rs` (`ClassState`) keeps the three attributes in
thread-local state that is reset at the start of every top-level run (`Lexer::get_tokens`,
`pygments::lex_bytes`), i.e. it computes what Pygments computes in a fresh process; within one
run (e.g. several `<CsInstruments>` sections of a `CsoundDocumentLexer` text) the state is shared
as in Pygments. `conformance/tools/pygments_vectors.py` clears the three attributes before every
vector. (Item 10 of `bugs/hl.md` listed Haxe and Csound as unported for this reason; they are
ported now.)

## 2. `CsoundOrchestraLexer.name_callback` yields positions relative to the name

What happens: for a variable name with a type prefix (`kval`, `gaSend`) the callback yields
`name_match.start(1)` and `name_match.start(2)`, positions in the name string, not in the text
(`pygments/lexers/csound.py:228-231`).

    [x for x in CsoundOrchestraLexer().get_tokens_unprocessed('x = 1\n  kval = 1\n')
     if x[2] in ('k', 'val')]
    # [(0, Token.Keyword.Type, 'k'), (1, Token.Name, 'val')]   -- expected 8 and 9

What should happen: `match.start(1) + name_match.start(1)` etc. Only the positions are wrong; the
token values (and so `get_tokens`/highlighting) are right. Rust: matches Pygments.

## 3. The XQuery callbacks yield every group at the start of the match

What happens: callbacks such as `pushstate_operator_order_callback`, `pushstate_kindtest_callback`
or `popstate_kindtest_callback` yield groups 2 and 3 with `match.start()` as position
(`pygments/lexers/webmisc.py:186-304`). Positions only; values are right. Rust: matches.

## 4. Dead XQuery callbacks that would raise `AttributeError`

`XQueryLexer.pushstate_cdata_section_callback` and `pushstate_starttag_callback`
(`pygments/lexers/webmisc.py:174-184`) push `ctx.state.pop` onto the parse state, but
`LexerContext` has no attribute `state`. Neither callback is used by the token table, so this is
dead code. Rust: not ported (unused).

## 5. `Modula2Lexer(dialect='m2iso+xds')` is ignored

What happens: `__init__` only accepts dialects from `self.dialects[1:-1]`
(`pygments/lexers/modula2.py:1271`), which excludes the last entry `m2iso+xds`; the option falls
back to `unknown`. The dialect tag `(*!m2iso+xds*)` does select it.

    Modula2Lexer(dialect='m2iso+xds').dialect    # 'unknown'
    Modula2Lexer(dialect='m2iso').dialect        # 'm2iso'

What should happen: `self.dialects[1:]`. Rust: matches Pygments (vector with the option).

## 6. `TNTLexer` depends on the interpreter's recursion limit

`TNTLexer.formula`/`term` recurse once per nesting level and catch `RecursionError` as "not
well-formed" (`pygments/lexers/tnt.py:230`). Whether a deeply nested formula (about 1000 levels)
is highlighted or marked as `Error` therefore depends on how many Python frames the caller already
uses. Rust: uses a fixed depth of 990 nested `formula`/`term` calls (`lexers/tnt.rs`,
`RECURSION_LIMIT`); texts with a nesting depth close to 1000 may differ from Pygments. No vector
covers this.

## 7. `Perl6Lexer.brackets_callback` sets `ctx.pos` past the end of the text

For an unterminated quote (`q/never closed`) the callback sets `context.pos = end_pos + n_chars`
with `end_pos = len(text)` (`pygments/lexers/perl.py:556`). It is harmless because no rule matches
at a position past the end. Rust: clamps the position to the end of the text (same output).

## 8. Some token patterns depend on the hash seed

`SMLLexer` and `WikitextLexer` build alternations by joining a `set` of strings, so the order of
the alternatives (and the dumped pattern text) changes with `PYTHONHASHSEED`; regenerating
`src/units/sinks/pygments/data/pygments.json.z` therefore changes 17 patterns from run to run. For
the current dump the reordering did not change any recorded vector (all token vectors pass with
the regenerated data), but the highlighting of these two lexers is in principle not deterministic
where one alternative is a prefix of another.

# Defects in refinery found while clearing the leftover pending vectors (format strings, xtrpa)

Reproductions use the oracle interpreter from `the repository root`
(`oracle/.venv/Scripts/python.exe -I`); `temp/misc/dry.py <questions.jsonl>` runs questions in
the format of `conformance/tools/ask.py` without recording them.

## 9. A format modifier whose handlers return an iterator writes the address of the object

Where: `refinery/lib/meta.py:1001` (`LazyMetaOracle.format` writes `str()` of whatever
`DelayedNumSeqArgument.Apply` returns, `_write` at `meta.py:844`).

Reproduction: `{"unit": "pf", "argv": ["{x:inc}"], "input": "t:0123", "meta": {"x": {"i": "258"}}}`

Actual: `<refinery.lib.types.InfiniteIterable object at 0x0000021C847EAE40>`; the same for `dec`
and for `cycle` (`<itertools.cycle object at 0x...>`). The output changes from run to run.

Expected: an error (an unbounded sequence cannot be written), or a deterministic rendering.

Rust: `src/format/mod.rs` (`Formatter::apply`) writes the same text without the address
(`<refinery.lib.types.InfiniteIterable object>` for an unbounded, `<generator object>` for a
bounded lazy sequence). No recorded vector contains such output; the one vector that reaches it
(`xe002dedfd5e`, `pf`) fails later in the same format string in both implementations.

## 10. A unit used as a format handler on an integer processes that many zero bytes

Where: `refinery/lib/argformats.py:779` (`DelayedArgument.__call__`): the seed of the chain is
the integer itself; a unit handler receives it, and the unit turns it into `bytes(n)`.

Reproduction: `{"unit": "pf", "argv": ["{x:xor[1]}"], "input": "t:data", "meta": {"x": {"i": "258"}}}`

Actual: 258 bytes of `0x01` (`xor[1]` applied to 258 zero bytes); `{x:rev}`, `{x:esc}`, `{x:url}`
give 258 zero bytes. With `x = 10**9` this allocates a gigabyte.

Expected: the unit to be applied to the integer's text or binary form, or a type error.

Rust: matches the reference (extra vectors in `conformance/vectors/extra/pf.jsonl`).

## 11. `xtrpa`: the names of archive entries keyed by sets of strings depend on the hash seed

Where: `refinery/units/formats/archive/xtrpa.py` formats a key that is not a string into the path
of the entry; a `frozenset` key is written in its iteration order, which for strings and byte
strings depends on `PYTHONHASHSEED`.

Reproduction: `temp/misc/rpa_str.py` (an RPA-2.0 archive whose index maps
`frozenset({'alpha', 'beta', 'gamma'})` to one entry), run with `PYTHONHASHSEED=1`, `2`, `3`:
`frozenset({'beta', 'gamma', 'alpha'})`, `frozenset({'gamma', 'alpha', 'beta'})`,
`frozenset({'gamma', 'beta', 'alpha'})`. The same holds for the order in which the parts of an
entry whose value is a set are concatenated.

Expected: a deterministic name (for example with the items sorted).

Rust: `src/units/formats/archive/xtrpa.rs` models the CPython 3.13 set (`crate::pyset`) for items
whose hash does not depend on the seed (integers, booleans, floats other than NaN, `None`, empty
strings, tuples and frozensets of those) and matches the reference for them (42 vectors); for a
set with non-empty strings, byte strings or NaN it raises `NotImplemented` with a reason that
says why.
