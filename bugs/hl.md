# Defects in the reference found while porting `hl`, `hlg`, `hls`, `hlb`

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`.

## 1. `hl -s/--style` has no effect

What happens: every style name, valid or not, gives the output of the `default` style.

    $ printf 'x = 1\n' | $PY hl -s monokai python | od -c | head -1
    0000000   x     033   [   3   8   ;   5   ;   2   4   1   m   = 033   [
    $ printf 'x = 1\n' | $PY hl -s nonexistent python | od -c | head -1
    0000000   x     033   [   3   8   ;   5   ;   2   4   1   m   = 033   [

What should happen: `-s monokai` uses the monokai style, `-s nonexistent` fails with
`ClassNotFound`.

Where: `refinery/units/sinks/hl.py:144`, `tf = t256(colorscheme=style)`. `Terminal256Formatter`
has no `colorscheme` option (only `TerminalFormatter` has one, and it expects a dict); the
keyword is ignored and the formatter falls back to `style='default'`.

Suggested fix: `tf = t256(style=style)`.

Rust: matches the reference (`src/units/sinks/hl.rs`, `Highlighter::formatter`).

## 2. `hlg -l` and `hl -G -l` always fail

What happens:

    $ printf 'x = 1\n' | $PY hlg -l python
    failure in hlg: exception of type ClassNotFound; Could not find style module 'pygments.styles.github-light'.

Pygments 2.21.1 has a `github-dark` style but no `github-light`.

Where: `refinery/units/sinks/hl.py:133-134`.

Suggested fix: map the light variant of `-G` to an existing light style (for example `default`
or `friendly`), or reject `-G -l` with a clear message.

Rust: matches the reference (the formatter fails with `ValueError` for the missing style).

## 3. The name completion is not applied to guessed language names

What happens: `guess_language` names VBA scripts `vba`, but the guess loop passes the raw name to
`get_lexer_by_name`, which has no alias `vba`:

    $ oracle/.venv/Scripts/python.exe -I -c "import pygments.lexers as L; L.get_lexer_by_name('vba')"
    pygments.util.ClassNotFound: no lexer for alias 'vba' found

so a script that `guess_language` correctly identifies as VBA is not highlighted with the Visual
Basic lexer; the unit falls through to the text format, the extension and finally
`guess_lexer`. The explicit argument `hl vba` works because `_pygments_name_completion` maps it
to `VisualBasic`.

Where: `refinery/units/sinks/hl.py:113-122`.

Suggested fix: `guesses.append(self._pygments_name_completion.get(format, format))`.

Rust: matches the reference.

## 4. The decoding of non-UTF-8 input depends on the locale

What happens: for input that is not valid UTF-8, Pygments' `guess_decode` tries
`locale.getpreferredencoding()` before Latin-1. The oracle runs with cp1252, so `\x80` becomes
`€`; under a UTF-8 or another locale the same input gives different output.

Where: `pygments/util.py:276` (`guess_decode`), reached from `hl.py:197` through
`highlight(data, ...)` and from `hl.py:128` through `guess_lexer(data)`.

Rust: decodes as UTF-8, then cp1252 (the encoding of the oracle environment), then Latin-1
(`src/units/sinks/pygments/mod.rs`, `guess_decode`).

## Defects in Pygments 2.21.1 (not in refinery)

These were found while porting `analyse_text` for `guess_lexer`. The Rust port matches Pygments
in every case.

1. `AntlrLexer.analyse_text` returns a `re.Match`; `make_analysator` turns it into 0, so every
   Antlr variant scores 0 and the 0.9 of `AntlrJavaLexer` can never be reached
   (`pygments/lexers/parsers.py`).
2. `BddLexer`, `Ca65Lexer`, `GherkinLexer` and `SqlLexer` define `analyse_text(self, text)`; it is
   called with one argument, raises `TypeError` and always scores 0.
3. `MatlabLexer.analyse_text` tests `re.match(r'^\s*%', text)` where it means `line`.
4. `EasytrieveLexer.analyse_text`: `isCommentLine` ignores its argument; input made of blank or
   comment lines raises `IndexError` (score 0).
5. `GroffLexer.analyse_text` raises `IndexError` on texts of exactly three characters such as
   `.ab` (score 0).
6. `NasmLexer.analyse_text` can only return `False` or `None` (always 0).
7. `TeraTermLexer`: the command list lacks `|` separators and contains the fused word
   `setserialdelaycharsetserialdelaylinesetspeed`.
8. `Perl6Lexer`'s shebang pattern `^perl6|rakudo|niecza|pugs(...)?$` anchors only `perl6` at the
   start and only `pugs` at the end.
9. `JsonLexer` and `ErbLexer` emit tokens with an empty value (`Other ''` at the start of an ERB
   template), which formatters silently drop.
10. `HaxeLexer.preproc_stack` (`pygments/lexers/haxe.py:56`) and
    `CsoundOrchestraLexer.user_defined_opcodes` (`pygments/lexers/csound.py:211`) are class
    attributes that the callbacks mutate, so their state leaks from one highlighted text to the
    next in the same process: the output depends on what was highlighted before. Now ported with
    the state reset per top-level run, as in a fresh process; see `bugs/misc2.md` item 1.
11. `MatlabSessionLexer`: `line_start = len(insertions[-1][-1][-1])` is the length of a token
    tuple, always 3, not the length of the last prompt (`pygments/lexers/matlab.py`).
12. `ArturoLexer.handle_annotated_strings` yields `match.group(5)` (a string) in place of the
    index of the code token (`pygments/lexers/arturo.py:68`).
13. Positions that are not shifted to the outer text: `EmailHeaderLexer.get_x_header_tokens`
    with `highlight-X-header`, `language_callback` of the SQL module, `FortranFixedLexer._lex_fortran`,
    `WikitextLexer.handle_syntaxhighlight`, `NotmuchLexer._highlight_code`, and the console lexers
    that `yield from do_insertions(...)` without adding the offset of the code block.
14. `PostgresBase.get_tokens_unprocessed` stores `self.text`; a nested run of the same instance
    (through `using(this)`) overwrites it, and `language_callback` of the outer run then looks for
    `LANGUAGE` in the wrong text.

The ports of 10 lexer classes reproduce these defects (positions only matter for nested lexing).
