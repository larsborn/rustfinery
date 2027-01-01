# Defects in the reference found while porting the JavaScript deobfuscator (`djs`)

Reproductions use the oracle interpreter from `the repository root`:
`oracle/.venv/Scripts/python.exe -I`. Agents append their entries below.

## 1. A cyclic array makes the whole deobfuscation give up (W1-values)

What happens: converting an array that holds itself recurses without end. `to_string` joins the
elements through `joined_text` and `_array_element_string`, which converts the inner array again,
four frames per round, until `RecursionError`; the pipeline then passes the input on unchanged.

    import sys; sys.path.insert(0, r'refinery'); sys.setrecursionlimit(10000)
    from refinery.lib.scripts.js.parser import JsParser
    from refinery.lib.scripts.js.deobfuscation import deobfuscate
    deobfuscate(JsParser('function f(){var a=[];a.push(a);return a.join("-")} console.log(f());').parse())
    -> RecursionError (2492 rounds of to_string / <genexpr> / _array_element_string / joined_text)

The `djs` unit returns that input unchanged (not even pretty-printed). Also directly:
`values.to_string(a)` with `a = []; a.append(a)` raises `RecursionError`.

What should happen: every engine detects the cycle in `Array.prototype.join`/`toString` and
writes the empty string for the array it is already joining (`[a].join('-')` with `a` cyclic is
`''`), so `f()` is `''`; at the least the conversion should refuse (`HostApproximated`) instead of
exhausting the stack, so that only the one fold is refused.

Where: `refinery/lib/scripts/js/values.py:377-378` (`to_string`, list branch) and `:396-405`
(`_array_element_string`).

Suggested fix: keep the ids of the arrays being converted (a context variable or a parameter);
an element that is one of them converts to `''` (as engines do) or raises `HostApproximated`.

Rust: matches the reference (`src/scripts/js/values.rs`, `to_string` counts the frames and notes
`Failure::Recursion`; a caller must set a frame limit on the tree).

## 2. Folding model reports raises `KeyError` for a binding dropped and made again (W1-keys, latent)

What happens: `_Combined.report` builds `published_bindings` from `bindings.changed` and looks each
binding up in `parts`, which only `published_bindings` of the reports fill. `_Sequence.follow`
puts a binding that one report drops and a later one (or the same one) makes into `changed`
without any published parts, and the lookup raises.

    import sys; sys.path.insert(0, r'refinery')
    from refinery.lib.scripts.js.analysis.changes import ModelChange
    a = ModelChange(dropped_bindings=frozenset({1})); b = ModelChange(new_bindings=frozenset({1}))
    ModelChange.folded([a, b])       -> KeyError: 1
    (also ModelChange.folded([ModelChange(new_bindings=frozenset({1}), dropped_bindings=frozenset({1}))]))

What should happen: the docstring of `ModelChange` says a dropped binding stays dropped and a
later one of the same name is another binding, so no real update sequence reaches this; the code
should still not crash: `parts.get(binding, Published(0))`, or leave such a binding out.

Where: `refinery/lib/scripts/js/analysis/changes.py:363` (`_Combined.report`), with
`_Sequence.follow` at `:284-302`.

Rust: deviates only on that impossible input: `src/scripts/js/analysis/changes.rs`
(`Combined::report`) uses `Published(0)` where the reference raises. The differential generator
(`temp/djs/gen/keys_vectors.py`) keeps the invariant.

## 3. Code from a text that writes a built-in under a key it does not spell is taken for inert (W1-modelfree)

What happens: `_reaches_beyond_its_names` decides whether code built from a text may replace a
built-in a fold trusts. One of its tests is `any(keys for keys in writes.keys.values())` over the
`IntrinsicWrites` of that code, where `keys` is `None` for a watched name "whose written keys this
scan cannot bound". `bool(None)` is false, so the unbounded write, the widest one, counts for
nothing, while a write under a spelled key counts:

    import sys; sys.path.insert(0, r'refinery')
    from refinery.lib.scripts.js.analysis import model as M
    from refinery.lib.scripts.js.analysis.environment import HostEnvironment as H
    M._reaches_beyond_its_names('String.prototype.x = f', False, H.universal)   -> True
    M._reaches_beyond_its_names('String.prototype[k] = f', False, H.universal)  -> False
    M._reaches_beyond_its_names('var s = String; s[k] = 1', False, H.universal) -> False

What should happen: an unbounded write is at least as wide as a bounded one: the test should be
`any(keys is None or keys for keys in writes.keys.values())`, so the site running such a text is
opaque (`_read_source` marks the reading as escaping).

Where: `refinery/lib/scripts/js/analysis/model.py:4857`.

Rust: matches the reference (`src/scripts/js/analysis/model/free_b.rs`,
`reaches_beyond_its_names`: `keys.as_ref().is_some_and(..)`, with a comment naming this file).

## 4. What `runs_code_naming_nothing_of_the_file` notes it read depends on set order (W2-queries-b)

What happens: `SemanticModel.runs_code_naming_nothing_of_the_file` (model.py:8213) asks
`any(self.looked_up_from(name, scope) is not None for name in reading.names)`, where
`reading.names` is a `frozenset` of strings. `looked_up_from` notes, in the computation in
progress, the code of every unit holding a scope the lookup passes; `any` stops at the first name
found. Which names are looked up before the first hit, and so which units a cached answer is noted
to depend on, follows the string hash order, which `PYTHONHASHSEED` randomizes per process. The
answer itself does not change; what an incremental cache invalidates on a later edit can.

What should happen: iterate `sorted(reading.names)` (or look every name up), so the notes are the
same in every run.

Where: `refinery/lib/scripts/js/analysis/model.py:8213`.

Rust: iterates the names in sorted order (`CodeReading.names` is a `BTreeSet`), the fixed order
the suggested fix gives; answers match, the notes are one of the orders the reference may take.

## 5. `SemanticModel.function_scope` raises `TypeError` for a node whose `body` is a list (W2-queries-a)

What happens: `function_scope` reads `body = getattr(func, 'body', None)` and, where it is not
`None`, answers `self.scope_of(body)`, a dict lookup. For a `JsStaticBlock` (a closure home of the
model), a `JsBlockStatement` or a `JsClassBody` the body is a `list`, and the lookup raises.

    s = JsParser('class A { static { var x = 1; } } { let y; }').parse()
    m = build_semantic_model(s)
    m.function_scope(<the JsStaticBlock>)      -> TypeError: unhashable type: 'list'
    m.function_scope(<the JsBlockStatement>)   -> TypeError: unhashable type: 'list'

What should happen: a static block introduces a var scope of its own (`ScopeKind.STATIC_BLOCK`), so
`function_scope` should answer `self.scope_of(func)` for it (and `None`, or the block's own scope,
for the other list-bodied nodes) instead of raising. No caller in the reference hands such a node
today, which is why it does not show.

Where: `refinery/lib/scripts/js/analysis/model.py:5349-5351`.

Rust: answers `None` for a list-valued `body` (`queries_a.rs`, comment at `function_scope`); it
does not raise, since no caller reaches the case.

## 6. `_scope_redeclares` never looks into a declared function, so reflection inlines a `SyntaxError` (W5a)

What happens: `_scope_redeclares` (reached from `_try_parse` through `_redeclares_a_lexical_name`)
tests `isinstance(current, JsFunctionDeclaration)` before `isinstance(current, FUNCTION_NODES)`;
the first branch records the function's name and never queues its body. A parameter redeclared by
`let` inside a function *declaration* is therefore not seen, although the docstring promises
"in any scope it holds, nested functions included" (the same text as a function *expression* is
refused, since an expression statement reaches the `walk_scope` branch).

    s = JsParser('eval("function f(a) { let a; }"); g();').parse()
    JsReflectionInlining().visit(s)
    JsSynthesizer().convert(s)   -> 'function f(a) {\n  let a;\n}\ng();'

The `eval` threw a `SyntaxError` the site could catch; the inlined text is a `SyntaxError` of the
whole file, so nothing runs (`g()` included). `_try_parse("(function (a) { let a; })")` is `None`,
`_try_parse("function f(a) { let a; }")` is a script.

What should happen: the `JsFunctionDeclaration` branch should also queue
`(current.body.body, frozenset(_parameter_names(current)))`.

Where: `refinery/lib/scripts/js/deobfuscation/reflection.py:869-871`.

Rust: matches the reference (`reflection.rs`, `scope_redeclares_framed`); the test
`model_free_helpers` records the reference's answer.

## `remove_statement` on a function body leaves a tree the synthesizer cannot write

`helpers.remove_statement(statement)` writes a `JsEmptyStatement` in place of a statement it
cannot remove from a list. Handed the block that is a function's `body` (a `Statement`), it
replaces the body, and `JsSynthesizer` then raises in `_emit_block_node`
(`AttributeError: 'JsEmptyStatement' object has no attribute 'body'`).

    s = JsParser('function w() { w = 1; }').parse()
    helpers.remove_statement(s.body[0].body)
    JsSynthesizer().convert(s)   -> AttributeError

Expected: refuse the replacement where the slot takes a block (the body of a function, of a
`try`/`catch`/`finally`, of a static block), or write an empty block there.
Where: `refinery/lib/scripts/js/deobfuscation/helpers.py:1643-1650` (with `synth.py:331`).
No pass of the reference is known to hand a function body to it; found by the W4a vectors
(`temp/djs/gen/helpers_vectors.py`, edit `rm_stmt`). Rust: `remove_statement` matches; the Rust
synthesizer writes such a tree instead of failing, so the replay compares only the edit there.

## `_convert_function_declarations` writes into a block's statement list without an edit

`cff/statemachine.py` `_convert_function_declarations` turns a namespace-local function
declaration into `H.foo = function (...) {...}` by assigning into the list it is handed
(`stmts[i] = JsExpressionStatement(...)`). For a nested block that list is `child.body`, the live
child list of the block: the write bypasses `set_child_list`, so it moves no `tree_version`, records
nothing in an open `EditJournal`, and leaves a `children()` memo the block may hold from the same
mutation epoch naming the replaced declaration. The reference's own docstring of `set_child_list`
says such a write "silently opts the tree out of that consistency check". It happens only on the
copies the recovery makes of the machine's blocks (payload clones), before they are installed, so
no model built over the live tree is stale; the children memo is the observable risk.

Reproduction: any with-redirect generator (`qualifies_namespaces`) whose case body holds
`{ function foo() {} }` with `foo` written as `scope.NS.foo` elsewhere in the switch.

Expected: `set_child_list(child, 'body', ...)` (or build the new list and install it once).
Where: `refinery/lib/scripts/js/deobfuscation/cff/statemachine.py:3748-3769`.
Rust: matches the reference's raw write (`tree.kind_mut` / `node_mut` in
`cff/statemachine/scope.rs::convert_function_declarations`); the Rust tree has no children memo, so
the stale-memo half cannot occur.

## `JsScrambleStringDecoder` raises on a password or salt holding a lone surrogate

`scramble.py` `_decode_with` builds `ScrambleCipher(instance.password, instance.salt, ...)`, whose
constructor calls `password.encode()` / `salt.encode()` (strict UTF-8) outside every `try`. A
string literal such as `'\uD800'` is a valid JavaScript string, and the parser hands it on as a
lone surrogate, so the encoder raises `UnicodeEncodeError` and the whole `djs` run fails, where
the pass should merely decline the class (the per-string `cipher.decode` is guarded by
`except Exception`).

Reproduction (pass alone, as the reference tests run it):

    class S { constructor(p, s) { this.masterKey = require('crypto').pbkdf2Sync(p, s, 1, 32, 'sha256'); }
              decode(x) { return x; } }
    var c = new S('\uD800', 'salt');
    function d(x) { return c.decode(x); }
    d('QUJD');

Expected: refuse the instance (or encode with `surrogatepass`, as the engine's UTF-8 of a lone
surrogate is U+FFFD) instead of raising.
Where: `refinery/lib/scripts/js/deobfuscation/scramble.py:281-286` (`ScrambleCipher.__init__`, :77).
Rust: matches (the run fails with the `UnicodeEncodeError` message; `scramble.rs::decode_with`).

## `JsScrambleStringDecoder` decodes calls by name, ignoring shadowing

`_substitute_calls` replaces every `name(literal)` anywhere in the script whose callee *spells*
one of the decoder names, and `_find_decode_functions` / `_find_aliases` collect those names by
spelling only. A nested function whose parameter or local shadows a decoder name has its calls
rewritten with the decoded string although they call something else:

    ... (scramble class, instance `c`, function d(x) { return c.decode(x); }) ...
    function g(d) { return d('QUJD'); }   // `d` here is g's parameter
    g(function (s) { return s.length; });

The call inside `g` becomes a string literal, changing what `g` returns. The model is built for
the look (`model_cache(self, node).model`), so resolving the callee (`model.resolve(callee)` against
the binding of the decoder declaration) would decide this.
Where: `refinery/lib/scripts/js/deobfuscation/scramble.py:413-435` (and :330-391).
Rust: matches the reference (port is output-compatible).

## `JsIIFEAccessorPromoter` raises on an array key of more than 4300 digits

`_values_read_under` tests an array key with `str(int(key)) != key` after `key.isdigit()`. For a
key of more than 4300 ASCII digits `int(key)` raises `ValueError: Exceeds the limit (4300 digits)
for integer string conversion`, which escapes the pass and fails the unit.

Reproduction (pass alone):

    key = '1' * 5000
    var X = function () { var c = [[1], [2]]; return function (p) { var t = c['<key>']; return t; }; }(); X(1);

Actual: `ValueError`. Expected: the key indexes nothing the literal holds (answers `[]`), as any
other key past the array's length does; `canonical_array_index` (which caps the length) would do.
Where: `refinery/lib/scripts/js/deobfuscation/iifeaccessor.py:262-264`.
Rust: deviates (answers no value; `iifeaccessor.rs::values_read_under`).

## `Array.prototype.flat` of an array that holds itself raises `RecursionError` out of the interpreter (W4b)

`_arr_flat` (`deobfuscation/interpreter.py:916-932`) recurses into every element that is a list
while the depth allows, with no cycle check; `flat(Infinity)` (depth `sys.maxsize`) and any depth
above the nesting of a self-holding array recurse until the interpreter's limit. The
`RecursionError` is not one of the signals `JsInterpreter.execute` turns into a refusal, and the
callers that catch only `(InterpreterError, IrreducibleExpression, _ThrowSignal)` (admission's
`interpreter_at` users, `cff/statemachine.py:5684`, the evaluator) let it through, so the whole
unit gives up and returns its input unchanged. A store makes the cycle without any coercion check
(`_set_property` does not ask `coerces_uninterceptably` of the stored value).

    from refinery.lib.scripts.js.deobfuscation.interpreter import JsInterpreter
    from refinery.lib.scripts.js.parser import JsParser
    s = JsParser('function f() { var a = [0]; a[0] = a; return a.flat(1/0); }').parse()
    JsInterpreter().execute(s.body[0], [])      # RecursionError

Expected: refuse (`InterpreterError`) a list met again on the current path, as
`_converts_without_installed_code` refuses an array that holds itself. Rust: matches (the
recursion is counted and ends the run as `Stop::Failed` with `Failure::Recursion`); vectors
`conformance/core/scripts_djs_interpreter.jsonl` record the `RecursionError`.
