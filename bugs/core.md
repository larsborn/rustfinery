# Defects in the reference: core

Argument parsing, expressions, frames and meta variables: the parts of refinery that every unit
depends on. Found while porting `refinery.lib.argformats`, `refinery.lib.argparser`,
`refinery.lib.frame`, `refinery.lib.meta` and `refinery.units.__init__`.

Number 6 is a security issue.

## 1. The log level of a unit belongs to its class, so one instance changes how another fails

`refinery/units/__init__.py`, `Unit.log_level` / `Executable.logger`

A detached unit raises its errors to the caller; an attached one logs them and produces no
output. The level is stored on the logger of the unit *class*, so assembling a second instance
re-attaches every existing instance of that class:

```python
from refinery import zl
a = zl.assemble().log_detach()
b'garbage!' | a | bytes      # raises zlib.error, as a detached unit should
b = zl.assemble()            # an unrelated second instance
b'garbage!' | a | bytes      # now returns b'' and logs instead of raising
```

Consequence: library code that relies on a detached unit to raise silently gets empty output
as soon as any other code path assembles the same unit, for example through a multibin handler
such as `zl:...` in an argument. It also makes the behaviour depend on the order of construction.

Fix: keep the level on the instance (`self.args`), and let the class logger only format.

Rustfinery: not reproduced. Whether a unit is detached is a property of the instance.

## 2. A last argument that starts with `[]` turns on squeezing even when it is data

`refinery/lib/argparser.py`, `ArgumentParserWithKeywordHooks.parse_args_with_nesting`

The last argument of a unit is inspected for the framing syntax. When it starts with `[]`, the
parser sets `squeeze=True` *before* it checks that the rest consists of brackets only. If it does
not, the argument is kept as a regular argument, but squeezing stays on:

```python
from refinery.lib.loader import load_pipeline as L
b'' | L('emit a b x')     | bytes   # b'a\nb\nx'
b'' | L('emit a b "[]x"') | bytes   # b'ab[]x'   <- outputs are fused, no line breaks
L('emit a b "[]x"').args.squeeze    # True
```

Fix: set the squeeze default only inside the two branches that accept the argument as framing
syntax.

Rustfinery: not reproduced; an argument that is not framing syntax has no effect on squeezing.

## 3. Human-readable sizes never use the unit "BYTES"

`refinery/lib/meta.py`, `SizeInt.__repr__`

The loop over the units divides by 1000 before it checks whether to stop, including in the first
round, where the unit is `None`. The branch that formats a plain byte count is therefore
unreachable, and every size is printed in kB at least:

```python
from refinery.lib.meta import SizeInt, TerseSizeInt
repr(SizeInt(5))          # '00.005 kB'   (the dead branch would give '  5 BYTES')
repr(SizeInt(0))          # '00.000 kB'
repr(TerseSizeInt(5))     # '0.0 kB'      <- the size is lost entirely
repr(TerseSizeInt(99))    # '0.1 kB'
```

Fix: test `result / step <= 0.1` before dividing, or start the loop at `'kB'` and handle values
below the first threshold up front.

## 4. `snip -s` rejects every slice that has a step

`refinery/units/strings/snip.py`, `snip.process`

```python
if opt_stream and any(b.step or 1 < 0 for b in slices):
    raise RuntimeError('Streaming is incompatible with negative step slices.')
```

`b.step or 1 < 0` parses as `b.step or (1 < 0)`, which is true for any nonzero step. The intent
is `(b.step or 1) < 0`:

```sh
$ emit abcdef | snip -s ::2
failure in snip: exception of type RuntimeError; Streaming is incompatible with negative step slices.
```

Fix: add the parentheses.

## 5. `pick` gives picked chunks the meta variables of the first chunk in the frame

`refinery/units/meta/pick.py` together with `refinery/lib/frame.py`, `Framed._generate_chunks`

`pick` yields a copy of the first chunk of the frame as a placeholder for each slice and emits
the selected chunks as the outputs for that placeholder. The frame handler then lets every
output inherit the meta variables of its input, which is the placeholder: variables that only
the first chunk had are copied onto all picked chunks.

```python
from refinery.lib.loader import load_pipeline as L
# only chunk "a" is given the variable x
b'' | L('emit a b [| scope 0 | put x 1 | scope : | pf {} {x} ]]')          | bytes   # b'a 1\nb {x}'
b'' | L('emit a b [| scope 0 | put x 1 | scope : | pick 1 | pf {} {x} ]]') | bytes   # b'b 1'
```

Chunk `b` never had a variable `x`, yet after `pick 1` it has `x = 1`.

Fix: `pick` should mark the chunks it emits as not inheriting (or the frame handler should not
merge missing variables into chunks that already belong to the frame).

## 6. A meta variable used as a slice is evaluated with `eval`: sample data can run code

`refinery/lib/argformats.py`, `sliceobj` (the branch for `is_valid_variable_name(expression)`)
and `PythonExpression.__call__`

**This one is a security issue**, because refinery is used on hostile input.

Slice arguments (`snip`, `pick`, `scope`, `copy:`/`cut:` regions, `take[...]`, `read[...]`, ...)
accept the name of a meta variable. When the argument is a variable name, `sliceobj` takes the
*value* of that variable and parses it as a slice expression again:

```python
if is_valid_variable_name(expression):
    try:
        return sliceobj(variables[expression], data, intok=intok, final=True)
```

A byte string value is decoded, split at `:`, and each part goes through
`LazyPythonExpression` → `PythonExpression.Evaluate` → `eval(..., {'__builtins__': builtins}, ...)`.
Names of builtins are explicitly allowed, including `__import__`. So if the variable holds bytes
that came from the input — a popped chunk, a `rex` group, `put x` of the chunk — the input decides
what Python code runs.

The only obstacle is accidental: the expression post-processor turns string literals into byte
strings, so `__import__('os')` fails with "module name must be a string". A string can be built
without a literal. Harmless demonstration (it only reads the working directory; the output is
the first `len(os.getcwd())` bytes of the chunk):

```python
from refinery.lib.loader import load_pipeline as L
import os
sample = b"0:len(str(__import__(bytes([111,115]).decode()).getcwd()))"
out = sample | L('put x [| snip x ]') | bytes
assert len(out) == len(os.getcwd())      # the expression from the sample was executed
```

The same holds for every unit whose argument is a slice and for the `e:` handler applied to
variable content, but there the user asks for evaluation explicitly; here a plain variable
reference is enough.

Fix, in order of preference:

1. Do not re-parse variable content as an expression. A variable used as a slice should be an
   integer, a slice, or a byte string of 1/2/4/8/16 bytes that is read as a little-endian
   integer (the conversion that `sliceobj` already applies to evaluated parts). Text that needs
   parsing can be parsed as plain integers (`int(part, 0)`).
2. Independently, evaluate expressions without builtins that reach the interpreter
   (`__import__`, `eval`, `exec`, `open`, `getattr`, `globals`, ...), and reject attribute
   access to names that start with an underscore. An allow-list of pure functions (`len`, `min`,
   `max`, `abs`, `int`, `ord`, `chr`, `hex`, `sum`, `range`, ...) covers what arguments need.

Rustfinery: not affected. Expressions are evaluated by its own evaluator (`src/pyexpr.rs`),
which has no access to an interpreter: it knows a fixed set of pure functions and nothing else.
The re-parsing of variable content as a slice expression is kept for compatibility.

## 7. A slice that starts with a negative number is rejected as an unknown option

`refinery/lib/argparser.py` (the parser inherits `_negative_number_matcher` from `argparse`)

`argparse` only lets an argument that starts with `-` through as a value if it looks like a
negative number. A slice such as `-1:` or `-4:-1` does not, so it is taken for an option, and
the command fails:

```sh
$ emit abcdef | snip -2          # works: f
$ emit abcdef | snip -1:
snip: error: unrecognized arguments: -1:
$ emit abcdef | snip -2:-1
snip: error: unrecognized arguments: -2:-1
$ emit abcdef | snip -- -1:      # the workaround
f
```

"The last n bytes" is one of the most natural things to ask of `snip`, `pick`, `scope` and the
`copy:`/`cut:` handlers; the same holds for every argument that is an expression and starts with
a minus sign, such as `-x` or `-size//2`.

Fix: give the parser a matcher that also accepts slices of negative numbers, for example
`^-\d+$|^-\d*\.\d+$|^-\d*(:-?\d*){1,2}$`, or — more generally — let a unit that has no option
starting with a digit treat every argument of the form `-<digit>...` as a value.

Rustfinery: reproduces the behaviour for now, so that a command line means the same in both.

## 8. `pick` fails when a slice with an end is followed by a slice without a start

`refinery/units/meta/pick.py`, `_PickState.discardable`

To decide whether the chunks before the end of the current slice can be thrown away, `pick`
compares the start of every later slice with that end:

```python
return all(t.start >= a.stop for t in self.slices)
```

A later slice without a start (`:1`, `::-1`) has `start = None`, and the comparison raises:

```python
from refinery.lib.loader import load_pipeline as L
b'' | L('emit a b c d [| pick :1 1:2 ]]') | bytes    # b'a\nb'
b'' | L('emit a b c d [| pick 1:2 :1 ]]') | bytes    # TypeError: '>=' not supported between
                                                      # instances of 'NoneType' and 'int'
b'' | L('emit a b c d [| pick 0 ::-1 ]]') | bytes    # TypeError, same
```

Selecting some chunks and then all of them in reverse, or re-ordering chunks with open slices,
is a normal use of `pick`.

Fix: `all((t.start or 0) >= a.stop for t in self.slices)` — a slice without a start begins at
zero and therefore needs the earlier chunks.

Rustfinery: deviates. A later slice without a start means that the chunks are kept, and the
pipeline works (`pick 1:2 :1` gives `b`, `a`).

## 9. A unit that is used as a handler turns an integer into that many zero bytes

`refinery/lib/argformats.py`, `LazyEvaluation.__call__` (unit branch, `unit.act(data)`).

When a multibin handler is the name of a unit, the value that comes from the right is passed to
`Unit.act`, which wraps it in a `Chunk`. A chunk is a `bytearray`, and `bytearray(3)` is three
zero bytes. An integer value is therefore not converted, but used as a length:

```
$ emit A | cca hex[-R]:e:3
A000000
$ emit 41424344xy | struct {x:B:add[1]} {x}      # x = 0x34 = 52: output is 52 bytes of 0x01
```

A large integer (`struct {x:Q:...}`) allocates that much memory. Expected: an error that the
unit cannot be applied to an integer, as for other values that are not buffers, or a defined
conversion (for example the minimal little-endian byte string, as `pack` would produce).

Fix: in the unit branch, reject values for which `isbuffer(data)` is false with an
`ArgumentTypeError`.

Rustfinery: matches the reference, but refuses lengths above 1 GiB.
