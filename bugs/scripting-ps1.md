
## semmodel-1. The script scope's bindings come out in hash order after an environment sweep

What happens: `Ps1SemanticModel._declare_swept` resolves a sweep pattern (`Remove-Item env:*`)
against `self._environment_keys`, a `set[str]`, and creates the root bindings in the iteration
order of that set. `Scope.bindings` (a dict) and everything that iterates it (`scopes()` consumers,
`write_sites()`, `_every_binding`) therefore depend on `PYTHONHASHSEED`.

    $ cat t.py
    from refinery.lib.scripts.ps1.analysis import model
    from refinery.lib.scripts.ps1.parser import Ps1Parser
    sm = model.build_semantic_model(Ps1Parser('Remove-Item env:*; $env:a; $env:b; $env:c; $env:d').parse())
    print(list(sm.script_scope.bindings))
    $ for s in 1 2 3; do PYTHONHASHSEED=$s oracle/.venv/Scripts/python.exe -s t.py; done
    ['env:b', 'env:a', 'env:d', 'env:c']
    ['env:c', 'env:d', 'env:b', 'env:a']
    ['env:d', 'env:b', 'env:a', 'env:c']

What should happen: the order should not depend on the hash seed.

Where: `refinery/lib/scripts/ps1/analysis/model.py:898` (`self._environment_keys: set[str]`) and
`:1208` (`tuple(key for key in spelled if sweep.matches(key))`).

Suggested fix: keep `_environment_keys` as a `dict[str, None]` (insertion order).

Rust: deviates deliberately, insertion order (`src/scripts/ps1/analysis/model.rs`). The vectors
compare the bindings of a script with a sweep without regard to order.

## worldnaming-1. Out-variable references come out in hash order

What happens: `named_references` of a command that names several out-variables lists them in an
order that depends on the string hash seed of the interpreter.

    $ cat t.py
    from refinery.lib.scripts.ps1.analysis.naming import named_references
    from refinery.lib.scripts.ps1.parser import Ps1Parser
    from refinery.lib.scripts.ps1.model import Ps1CommandInvocation
    s = Ps1Parser('Get-Process -ov a -ev b -wv c').parse()
    cmd = next(n for n in s.walk() if isinstance(n, Ps1CommandInvocation))
    print([r.key for r in named_references(cmd)])
    $ PYTHONHASHSEED=1 oracle/.venv/Scripts/python.exe t.py   ->  ['b', 'c', 'a']
    $ PYTHONHASHSEED=4 oracle/.venv/Scripts/python.exe t.py   ->  ['a', 'c', 'b']

A short spelling such as `-o x` also binds both `outvariable` and its alias `ov` (the test is
`parameter.startswith(written)`), so the same reference is reported twice.

What should happen: the references in the order the arguments are written, each once.

Where: `refinery/lib/scripts/ps1/analysis/naming.py:626`, `for parameter in
data.OUT_VARIABLE_PARAMETERS`, a `frozenset`.

Suggested fix: iterate the arguments of the command and match each against the parameters, or
iterate a sorted tuple of `OUT_VARIABLE_PARAMETERS`.

Rust: iterates `data::OUT_VARIABLE_PARAMETERS` in its own (deterministic) order and keeps the
duplicates; the vectors compare the references of one node as a sorted list.

## data-1. `parse_type_name` raises instead of answering `None` for two odd spellings

What happens: `parse_type_name` promises `None` for any text that is not a type name, but two
spellings escape its `except _TypeNameSyntaxError` and propagate out of `resolve_type`, so every
caller asking about a type literal or a cast a script writes (`is_type`, `resolve_type`, the
member queries) raises:

    $ oracle/.venv/Scripts/python.exe -I -c "from refinery.lib.scripts.ps1.dotnet import parse_type_name as p; p('a`' + '9'*5000)"
    ValueError: Exceeds the limit (4300 digits) for integer string conversion
    $ oracle/.venv/Scripts/python.exe -I -c "from refinery.lib.scripts.ps1.dotnet import parse_type_name as p; p('a['*2000 + 'b' + ']'*2000)"
    RecursionError: maximum recursion depth exceeded

A script reaches both through a type literal (`[a`999...]`, `[a[a[a[...]]]]`).

What should happen: `None` (no type has such an arity or nesting).

Where: `refinery/lib/scripts/ps1/dotnet.py:184` (`int(suffix[1])`) and the mutual recursion
`_parse_type` -> `_parse_arguments` -> `_parse_argument` -> `_parse_type` (lines 137-209), caught
only as `_TypeNameSyntaxError` at line 276.

Suggested fix: catch `(ValueError, RecursionError)` beside `_TypeNameSyntaxError` in
`parse_type_name`, or bound the arity digits and the nesting depth in the parser.

Rust: deviates. `dotnet::parse_type_name` answers `None` for an arity that does not fit `usize`
(20 digits and more, where the reference still keeps a 20..4300 digit arity; no such type
resolves either way) and parses any nesting depth without counting frames, as it has no tree to
count them on.

## lexparse-1. A variable read from a token has no offset, and every node built on it inherits -1

What happens: `Ps1Parser._parse_variable` hands the token text to `_make_variable_from_text`, which
builds `Ps1Variable(offset=-1, ...)` and nobody sets the offset of the token afterwards. Every node
whose offset is taken from its first operand (`Ps1BinaryExpression`, `Ps1MemberAccess`,
`Ps1AssignmentExpression`, `Ps1ExpressionStatement`, `Ps1PipelineElement`, ...) then reads -1 too.

    $ oracle/.venv/Scripts/python.exe -I -c "from refinery.lib.scripts.ps1.parser import Ps1Parser as P; e = P('1; $x + $y').parse().body[1].expression; print(e.offset, e.left.offset, e.right.offset)"
    -1 -1 -1

What should happen: `3 3 8`, the positions of the tokens.

Where: `refinery/lib/scripts/ps1/parser.py:1566` (`_parse_variable`) and `:1532`
(`_make_variable_from_text` builds the node with `offset=-1`; right for a variable cut out of a
string, wrong for one read from a token).

Suggested fix: in `_parse_variable`, `var = self._make_variable_from_text(tok.value); var.offset = tok.offset`.

Rust: matches the reference (`src/scripts/ps1/parser.rs`, `parse_variable`).

## lexparse-2. A string that runs to the end of the source loses its last character

What happens: an unterminated string token holds the opening quote and the rest of the source;
`_parse_string` strips one character from each end as if both were quotes, so the last character of
the text is dropped. The same `[1:-1]` cuts an unclosed `$(` inside an expandable string, where
`_parse_embedded_subexpression` then cuts one more (`text[start + 2:end - 1]` assumes a closing
parenthesis at `end - 1`):

    $ oracle/.venv/Scripts/python.exe -I -c "from refinery.lib.scripts.ps1.parser import Ps1Parser as P; print(repr(P(\"Write-Host 'abc\").parse().body[0].expression.arguments[0].value.value))"
    'ab'
    $ oracle/.venv/Scripts/python.exe -I -c "from refinery.lib.scripts.ps1.parser import Ps1Parser as P; print(P('\"\$(abc').parse().body[0].expression.parts[0].body[0].expression.name.value)"
    a

What should happen: `'abc'`, and the command `abc` inside the subexpression. `incomplete` is set in
both cases, so `read_code` refuses such text as code, but the tree the deobfuscator prints for a
truncated script loses characters.

Where: `refinery/lib/scripts/ps1/parser.py:1286-1288` (`tok.value[1:-1]`, `raw[1:-1]`), `:1459`
(`sub_text = text[start + 2:end - 1]` when `closed` is false), and the same for here-strings in
`_strip_here_string` only where the closing delimiter is missing (it checks `endswith`, so it is
right there).

Suggested fix: strip the closing quote only when the token ends with one that closes it (the lexer
knows: `ran_out`), and take `text[start + 2:end - (1 if closed else 0)]`.

Rust: matches the reference.

## lexparse-3. Note: which calls count against the recursion limit depends on CPython's call specialization

Not a defect of refinery, but a trap for anyone calibrating the frame budget: under CPython 3.13 a
call that the specializer turns into `CALL_PY_GENERAL` / `CALL_BOUND_METHOD_GENERAL` (a call that
relies on a default argument, or of a function with `*args` or keyword-only parameters) pushes its
frame without checking the recursion limit; only the next checked call inside it raises. A leaf call
on that path therefore never raises: `Ps1Lexer._peek()` (default `ahead`) is free while
`_peek(1)` costs a frame, `_read_string(SINGLE_QUOTES)` is free while
`_read_string(DOUBLE_QUOTES, expandable=True)` (keyword: generic, checked) is not, and
`_skip_quoted_raw(..., SINGLE_QUOTES)` is free. The Rust port models exactly these three leaves
(`src/scripts/ps1/lexer.rs` `peek`, `read_string`; `parser.rs` `skip_quoted_raw`). Measured with
`temp/ps1/lexparse/depth3.py`.

## semmodel-2. `Ps1SemanticModel.doubt_sources` lists a source twice (minor)

What happens: `_named_scope` records a doubt (`self._doubt(...)`, which appends to
`_doubt_sources` and sets the scope flags) every time it is asked about a reference whose target
is `Ps1NameTarget.UNREADABLE`. It is asked once while the model is populated (`_declare_named`)
and once more while def/use is attributed (`_attribute_named`), so the node is appended twice.
The second call also sets `_doubts_every_scope` after the flag has already been spread to every
scope, which is harmless only because the first call already did the same.

    from refinery.lib.scripts.ps1.analysis import model
    from refinery.lib.scripts.ps1.parser import Ps1Parser
    sm = model.build_semantic_model(Ps1Parser('function f { Set-Variable q 5 -Scope 1 }; f; $q').parse())
    print(len(sm.doubt_sources))   # 2, both the same Ps1CommandInvocation

What should happen: one entry per source; the def/use pass should not record doubts.

Where: `refinery/lib/scripts/ps1/analysis/model.py:1298-1311` (`_named_scope`) called from `:1292`
and `:1645`.

Suggested fix: split the doubt out of `_named_scope` and record it only in `_declare_named`.

Rust: matches the reference (duplicates kept), `src/scripts/ps1/analysis/model.rs`.

## vectors-1. A chained assignment `$a = $a = ... = x` costs cubic time

What happens: the time `dps1` spends on one chained assignment grows with the cube of its length;
a chain of 3000 targets does not finish within 300 seconds.

    $ for n in 200 400; do python -c "print('\$a = ' * $n + \"('a'+'b')\"); print('Write-Host \$a')" \
        | oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py dps1; done
    n=200: 1.4 s, n=400: 9.3 s (both print `Write-Host 'ab'`), n=3000: > 300 s

(measured through `conformance/tools/ask.py`; the builder is `temp/ps1/vectors/nesting.py`,
construct `assign_chain`). A profile at n=300 spends 11 of 14 seconds in 134,550 calls of
`identity._body_of`.

What should happen: time roughly linear (or at worst quadratic) in the chain length.

Where: `refinery/lib/scripts/ps1/analysis/model.py:1533-1536` (`_alias_definitions`): for each of
the n writes of the chain, the `while` loop follows `object_sources` down the rest of the chain
(O(n) steps), and every step reaches `identity._assigned` (`identity.py:283`), which calls
`_body_of(target)` (`identity.py:373`), a walk up the parent chain that is itself O(n) deep in a
nested assignment. O(n^3) overall.

Suggested fix: cache `_body_of` per node (or per tree version, as `_constraints_in` already
caches per body), and/or stop the `while` loop at the first nested assignment whose link was
already computed (memoise the resolved source per assignment node).

Rust: should match the output; the vector for depth 3000 was not recorded (oracle timeout), the
depths 1..1000 are.

## vectors-2. Where the recursion limit cuts in depends on the history of the process

What happens: `IterativeDeobfuscator.process` hands the input back unchanged on `RecursionError`,
and the nesting depth at which that happens is not a property of the input: a fresh interpreter
gives up one or two levels earlier than one that has already deobfuscated something (lazy imports,
first-call initialisation and cache misses add frames on the first run).

    construct (temp/ps1/vectors/nesting.py)      depth   warm process       fresh process
    Write-Host @(@(...'a'+'b'...))  (arrays)       906   Write-Host 'ab'    input unchanged
    Write-Host $($(...))  (subexpressions)         906   Write-Host 'ab'    input unchanged
    Write-Host (-not -not ... ('a'+'b'))          2487   Write-Host ($True) input unchanged
    Write-Host ('a'+'a'+...)  (binary_add)        2490   folded             input unchanged
    Write-Host ('a'+'b').ToString()...            2488   folded             input unchanged

Reproduce: `oracle/.venv/Scripts/python.exe -I temp/ps1/vectors/depth_check.py` (asks every depth
vector in a fresh pool worker, after a deep input, and after six ordinary inputs).

What should happen: the same output for the same input. A depth budget counted in tree levels
rather than interpreter frames would make it deterministic.

Where: `refinery/units/scripting/__init__.py:55-61` together with `TREE_RECURSION_DEPTH`
(`refinery/lib/scripts/__init__.py:27`).

Rust: cannot match a history-dependent boundary; the 8 affected vectors are listed in
`temp/ps1/vectors/nondeterministic.txt` and not stored. The boundary vectors one level further
in or out are stored and agree under all three histories.

The stack base matters in the same way: a pool worker's spawn frames put `_process` five frames
deeper than a plain `ask.py` run, and one frame more or less in the caller already moves the
boundary. A process that ran into a `RecursionError` also keeps state that changes later answers
(entry 21, `is_bare_command_name`'s `lru_cache`), so a long-lived asker can store wrong answers for
ordinary inputs after a deep one. The depth vectors were therefore asked again, each in a fresh
interpreter with one shallow warm-up question, with `ask()` called from `main()` exactly as
`conformance/tools/ask.py` does (`temp/ps1/depth_one.py`, `temp/ps1/mergedepth.py`), plus bracket
vectors on both sides of each construct's boundary (`temp/ps1/bracket.py`). The Rust port counts
from `common::BASE_FRAMES` as every other unit does; all depth vectors agree.

## vectors-3. Rare order-dependent results on small inputs in long-lived worker processes

What happens: in one recheck (3293 vectors asked again in a 12-worker pool, 7 tasks per worker,
deep-nesting inputs mixed in) three small inputs came back different, each once:

    x17d7cf8b5de []    Write-Host ('a'+'a'+'a'+'a'+'a')   stored Write-Host 'aaaaa', recheck left the sum unfolded
    x4f910b0f1d9 [-s]  $x = (-'0') -and $True              stored $x = $False, recheck left it unchanged
    x3c299f4bd32 []    Set-Alias -Name z -Value iex; z [string]::Concat(...)   recheck did not inline the iex

Each run gives the stored answer in a fresh process under PYTHONHASHSEED 0..7, after each of seven
deep inputs, and in a sequential run of 1500 other vectors; a second recheck of 4000 vectors without
deep inputs found no difference. So the trigger is some earlier task in the same worker, not
found. The shape (passes that fold nothing, output re-synthesised) fits a `RecursionError`
swallowed inside a pass, or a module-level table (`values._EVALUATIONS`, `identity._CONSTRAINED`,
`session._SESSIONS`, `cfg._DISPOSITIONS`, all keyed by node and invalidated by the global
`mutation_epoch`) holding stale state from a task that was interrupted.

Where: unknown. Rust: the three vectors are listed in `temp/ps1/vectors/nondeterministic.txt` and
not stored.

## values-1. A `Decimal` zero written with more than 29 places crashes the unit (`IndexError`)

What happens: a `d`-suffixed numeral whose value is zero and that is written with 30 or more
decimal places makes the whole deobfuscator fail:

    $ printf '%s' "'x' + 0.000000000000000000000000000000d" | $PY dps1
    failure in dps1: exception of type IndexError; tuple index out of range

(29 places are fine: `0.00000000000000000000000000000d` reads as `Decimal('0E-28')`.)

What should happen: the literal is the `System.Decimal` zero (`0E-28`, which is what the 29-place
spelling gives); the script is deobfuscated normally.

Where: `refinery/lib/scripts/ps1/analysis/values.py:3854-3859` (`_held`). The loop drops one
trailing zero per round while `exponent < -28`; for a zero coefficient the digit tuple `(0,)`
becomes `()` after one round, and the next round reads `digits[-1]` of the empty tuple. Reached
from `read` (`_numeral` -> `_decimal_numeral` -> `_decimal_at` -> `_held`), so every pass that reads
a constant hits it, and also from `_decimal_result` for any computed zero at more than 29 places.

Suggested fix: stop when the digits run out: `if exponent >= 0 or not digits or digits[-1] != 0`,
or, for a zero coefficient, return `Decimal((sign, (0,), max(exponent, -28)))` directly.

Rust: matches the reference (the exception is noted, `values::take_raised`, and the refusal is
answered), `src/scripts/ps1/analysis/values/kernel.rs` (`held_checked`).

## values-2. A `d` numeral with a large positive exponent takes quadratic time (`1e999999d`)

What happens: `_expanded` spreads a positive exponent into that many zero digits of the tuple, and
`_held` then rebuilds the coefficient digit by digit (`coefficient = coefficient * 10 + digit`),
which is quadratic in the number of digits:

    $ printf '%s' '1e99999d + 1' | $PY dps1      -> ~10 s (output unchanged)
    $ printf '%s' '1e999999d + 1' | $PY dps1     -> more than 60 s (not waited for)

What should happen: an immediate refusal; no `System.Decimal` holds a nonzero value with more than
29 integer digits, so the numeral is `UNKNOWN` (which is what the reference eventually answers).

Where: `refinery/lib/scripts/ps1/analysis/values.py:3828-3832` (`_expanded`) and `:3851-3853`
(`_held`). The same path is reached from `_decimal_result` for computed values.

Suggested fix: in `_expanded` (or `_decimal_numeral`), refuse a nonzero value whose adjusted
exponent exceeds 28 before building the digits; in `_held`, use `int(''.join(map(str, digits)))`
or compare `value.adjusted()` first.

Rust: answers `UNKNOWN` immediately (deviation in time only, never in output where the reference
finishes), `src/scripts/ps1/analysis/values/kernel.rs` (`expanded`).

## values-3. `evaluate` tests a call reader's refusal by identity (`called is not NOTHING`)

What happens: `_evaluated` returns what `Ps1Calls.outcome` answers unless it *is* the module
constant `NOTHING`. A reader that refuses with an equal but distinct `Ps1Outcome(MAYBE, UNKNOWN)`
suppresses the fallback to `resolve_expression_type` and answers `NOTHING` where the expression's
static type would have been reported.

Where: `refinery/lib/scripts/ps1/analysis/values.py:2719-2721`.

Suggested fix: compare by value (`if called != NOTHING`), or let the reader say "no fact" by
returning `None`. It is observable today: `Ps1CallReader.recorded` (`calls.py:211-212`) builds
`Ps1Outcome(throws, UNKNOWN)` for a fact that records no return type, and with `throws` MAYBE that
outcome equals `NOTHING` without being it, so `evaluate` answers it instead of the static type.

Rust: matches the reference. `values::Calls::outcome` returns `Option<Outcome>`, `None` standing
for the constant `NOTHING`, `src/scripts/ps1/analysis/values/evaluate.rs`.

## values-4. A remainder of an infinite Double crashes the unit (`ValueError: math domain error`)

What happens: a numeral too large for a Double reads as the Double `+Infinity` (documented in
`sort_key`), and `%` over it reaches `math.fmod`, which raises for an infinite dividend:

    $ printf '%s' '1e400 % 2' | $PY dps1
    failure in dps1: exception of type ValueError; math domain error

The same holds for `-1e400 % 2`, for any finite divisor (including a String that coerces to a
number) and for every pass that evaluates the expression.

What should happen: the expression is left as it is (5.1 answers `NaN`, a value the domain does
not carry; `_finite` already refuses one), and the script is deobfuscated normally.

Where: `refinery/lib/scripts/ps1/analysis/values.py:3585` (`_kernel`, `return _finite(math.fmod(a, b))`).

Suggested fix: `if math.isinf(a): return None` before the `fmod`, or catch `ValueError` there.

Rust: matches the reference (the exception is noted, `values::take_raised`),
`src/scripts/ps1/analysis/values/apply.rs` (`kernel`).

## faults-1. `Ps1FaultReach` keeps its region walks by the `id()` of readers it does not hold

What happens: `Ps1FaultReach._shared_query` keeps the walk it builds for one statement in
`_shared_queries` under `(id(graph), id(outer), id(raises), id(skips))`, and the walk's observer
closes over what `skips.observers` returned. Neither `raises` nor `skips` is held by the key, so
once a caller frees a reader, a new reader allocated at the same address inherits the walks (and
the verdicts) of the old one. The cache's own `Ps1HandlerVerdicts` lives as long as the fault
reach, so the deobfuscator itself is not affected; any other caller handing in short-lived
readers gets answers of a reader it never passed.

    $ oracle/.venv/Scripts/python.exe -I temp/ps1/faults/idreuse.py
    wrong answers out of 20: 8

(The script alternates two readers, one observing everything and one observing nothing, each made
fresh per call; on a fresh cache the first answers True and the second False every time.)

What should happen: 0 wrong answers.

Where: `refinery/lib/scripts/ps1/analysis/faults.py:1385` (`key = (id(graph), id(outer),
id(raises), id(skips))`). `_OfferedScan._owners_of` (`faults.py:1713`) is keyed the same way by
`id(fate.trapped)` of a fate that may be a temporary.

Suggested fix: key by the objects themselves (or keep a reference to them beside the entry).

Rust: deviates (harmlessly): the kept walk holds both readers weakly, so their addresses are not
reused while it is kept; `_owners_of` is keyed by the set's contents.

## effects-1. An input redirection (`<`) crashes every output-path question (`AttributeError`)

What happens: `effects._redirection_takes_output_away` reads `from_stream` off every redirection
that is not a `Ps1FileRedirection`. The parser also writes a `Ps1InputRedirection` into the
`redirections` of a command (`Get-Content < x`), which has no such attribute, so
`takes_output_away`, `unconsumed_statement`, `output_path` and `Ps1OutputFlow` raise, and so does
the unit on any script that writes `<` after a command whose output a pass weighs:

    $ printf 'function f { 1 }\n$r = f < x\nWrite-Host $r\n' | \
        oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py dps1
    failure in dps1: exception of type AttributeError; 'Ps1InputRedirection' object has no attribute 'from_stream'

What should happen: an input redirection moves no output anywhere; the question answers `False`
for it (5.1 reports the reserved operator and runs nothing, so nothing is lost either way).

Where: `refinery/lib/scripts/ps1/analysis/effects.py:1410-1415` (`_redirection_takes_output_away`).

Suggested fix: `if not isinstance(redirection, Ps1MergingRedirection): return False` before
reading the streams of a merge.

Rust: deviates: an input redirection takes nothing away (`src/scripts/ps1/analysis/effects.rs`,
`redirection_takes_output_away`). The vectors record the reference's raise as `X`
(`tests/scripts_ps1_effects.rs` counts such cells apart).

## constants-1. The expansion budget charges an indexed reference twice

What happens: `Ps1ConstantInlining._blocked_by_expansion` walks every node of the outer scope. An
index expression `$a[0]` is charged the length of the element it reads, and then the walk descends
into it and meets the receiver `$a` as a plain `Ps1Variable`, which is charged the length of the
*whole* value once more. A few element reads of a large constant array therefore block the key,
although inlining them grows the script by a few characters.

    $ oracle/.venv/Scripts/python.exe -I -c "
    from refinery.lib.scripts.ps1.parser import Ps1Parser
    from refinery.lib.scripts.ps1.deobfuscation.constants import Ps1ConstantInlining, _ConstantTable
    items = ','.join(\"'%s'\" % ('x' * 20) for _ in range(30))
    src = '\$a = @(%s); Write-Host \$a[0]; Write-Host \$a[1]; Write-Host \$a[2]' % items
    ast = Ps1Parser(src).parse()
    print(Ps1ConstantInlining()._blocked_by_expansion(ast, _ConstantTable(ast, None)))"
    {'a'}

What should happen: the three reads grow the script by about 45 characters, well under the
budget of 256; `a` should not be blocked (the substitution walk itself already skips the receiver
of an index expression through `_Inlining.handled`).

Where: `refinery/lib/scripts/ps1/deobfuscation/constants.py:788-818` (`_blocked_by_expansion`).

Suggested fix: remember the receiver of every index expression charged (as `_substitute` does with
`state.handled`) and skip it in the `Ps1Variable` branch.

Rust: matches the reference (`src/scripts/ps1/deobfuscation/constants.rs`, `blocked_by_expansion`).

## textops-1. A repeat count of more than 4300 digits crashes `-replace`, `-split` and `-match`

What happens: `dotnet_regex_pattern` keeps `{<digits>}` as a .NET quantifier and compiles the
result. `re._parser` reads the count with `int(lo)`, which raises `ValueError` ("Exceeds the limit
(4300 digits) for integer string conversion") for more than 4300 digits. `dotnet_regex_pattern`
catches only `OverflowError`/`RecursionError`, and `replace_operator`, `split_operator` and
`match_operator` catch only `re.error`/`DotnetRegexError`, so the `ValueError` escapes and fails the
unit on a script that merely contains such a pattern.

    $ oracle/.venv/Scripts/python.exe -I -c "
    from refinery.lib.scripts.ps1.analysis import textops as X, values as V
    from refinery.lib.scripts.ps1 import data
    S = data.named_type('System.String'); OA = data.named_type('System.Object[]')
    p = 'a{' + '1' * 5000 + '}'
    X.replace_operator(V.Ps1Constant(S, 'a'), V.Ps1Constant(OA, (V.Ps1Constant(S, p), V.Ps1Constant(S, 'x'))), False)"
    ValueError: Exceeds the limit (4300 digits) for integer string conversion: value has 5000 digits; ...

What should happen: the pattern is refused like any other pattern Python cannot hold (`UNKNOWN`),
or raises `DotnetRegexError` (the count is far beyond what .NET parses as well).

Where: `refinery/lib/scripts/ps1/analysis/textops.py:273-276` (`dotnet_regex_pattern`, the
`except (OverflowError, RecursionError)` clause).

Suggested fix: add `ValueError` to that clause.

Rust: deviates; `src/scripts/ps1/analysis/textops/strre.rs` (`repeat_count`) reports the count as
`re.error`, so the callers refuse the operation instead of failing.

## textops-2. `$²` in a replacement template raises instead of being a literal

What happens: `_dotnet_replacement` tests a token after `$` with `str.isdigit`, which is true for
superscripts and other non-decimal digits, then reads the run with `integer_of_digits`, which
fails for them and makes the helper raise `DotnetRegexError`. `.NET` reads only decimal digits as
a group number, so `'ab' -replace 'a', '$²'` writes `$²b` on the host; the reference refuses the
fold (no wrong output, a missed one).

    $ oracle/.venv/Scripts/python.exe -I -c "
    from refinery.lib.scripts.ps1.analysis.textops import dotnet_regex_replace
    print(dotnet_regex_replace('a', '\$²', 'ab'))"
    refinery.lib.scripts.ps1.analysis.textops.DotnetRegexError

What should happen: `$²b`.

Where: `refinery/lib/scripts/ps1/analysis/textops.py:134-140`.

Suggested fix: test `tok.isdecimal()` (and `template[j].isdecimal()`), as `int` reads exactly those.

Rust: matches the reference (`src/scripts/ps1/analysis/textops.rs`, `dotnet_replacement`).

## folding-1. `_folded_operator` asks the value domain the same question twice

What happens: for every operator that is not `-f`, `+`, `*`, `-join`, `-replace`, `-split` or
`-is`, `Ps1ConstantFolding._folded_operator` returns
`self._handle_comparison(node, op) or self._handle_arithmetic(node, op)`. Both methods are the
same expression, `_folded(apply(op, read_operand(node.left), read_operand(node.right)))`, so where
the first answers `None` the second recomputes the identical refusal: dead code that doubles the
cost of every comparison or arithmetic operator the domain does not fold (`$x -eq 1`, `$a - $b`).

    $ oracle/.venv/Scripts/python.exe -I -c "
    import inspect
    from refinery.lib.scripts.ps1.deobfuscation.folding import Ps1ConstantFolding as C
    print(inspect.getsource(C._handle_comparison).splitlines()[-1].strip())
    print(inspect.getsource(C._handle_arithmetic).splitlines()[-1].strip())"
    return _folded(apply(op, read_operand(node.left), read_operand(node.right)))
    return _folded(apply(op, read_operand(node.left), read_operand(node.right)))

What should happen: one call.

Where: `refinery/lib/scripts/ps1/deobfuscation/folding.py:1088` (and the two methods at
1119-1126 and 1150-1157).

Suggested fix: `return self._handle_comparison(node, op)` (or drop one of the two methods).

Rust: output-compatible; `src/scripts/ps1/deobfuscation/folding.rs` (`folded_operator`) asks once.

## 21. `is_bare_command_name` caches a `RecursionError` as "not bare" for the rest of the process

What happens: `is_bare_command_name` is wrapped in `functools.lru_cache` and answers `False` where
parsing the name raises `RecursionError`. Asked once near the recursion limit, the `False` is cached,
so every later question about the same name, at any depth and for any other script in the same
process, answers `False`: `set_command_name` then quotes the name and adds `&`, and
`Ps1Simplifications` stops unquoting it. The answer depends on the history of the process.

    $ oracle/.venv/Scripts/python.exe -I -c "
    import sys
    from refinery.lib.scripts.ps1.deobfuscation.helpers import is_bare_command_name as f
    def deep(n):
        return deep(n - 1) if n else f('Write-Host')
    sys.setrecursionlimit(1000)
    for d in range(990, 900, -2):
        try: r = deep(d)
        except RecursionError: continue
        print('deep', d, r); break
    print('shallow', f('Write-Host'))"
    deep 990 False
    shallow False

What should happen: `shallow True`; a refusal for want of frames is not a fact about the name.

Where: `refinery/lib/scripts/ps1/deobfuscation/helpers.py:323-338`.

Suggested fix: let the `RecursionError` propagate (or do not cache the fallback: catch it outside
the cached function).

Rust: deviates only in that case; `src/scripts/ps1/deobfuscation/helpers.rs` (`is_bare_command_name`)
keeps no cache and answers each question at the depth it is asked.

## synth-1. How a command name is printed depends on how deep in the stack the synthesizer runs

What happens: `Ps1Synthesizer.visit_Ps1CommandInvocation` asks `_the_word_it_was_read_from`, which
re-parses the bare word of an expandable command name (`C:\Users\"$env:USERNAME"\x.exe`) and
catches the `RecursionError` of that parse, answering "no word". Near the recursion limit the same
tree is then printed as `& "C:\Users\${env:USERNAME}\x.exe"` instead of the word it was read from,
without any error: the output depends on the ambient stack depth (in the unit, on how deeply the
script nests elsewhere). Reproduce with `temp/ps1/synth/calib.py`, shape `word`: the largest
padding that still converts is 10 frames more than the padding at which the word is still printed
(`total=10010` where every other shape gives `total=10000`).

What should happen: a refusal for want of frames is not a fact about the name; let the
`RecursionError` propagate so that the unit returns its input unchanged like everywhere else.

Where: `refinery/lib/scripts/ps1/synth.py:231-234`.

Rust: matches (the parse into the same tree is allowed to fail with `Failure::Recursion`, which is
taken back and answered with "no word"); `conformance/core/scripts_ps1*.jsonl` measure `need` as
the smallest budget that prints the same text, which covers this.
