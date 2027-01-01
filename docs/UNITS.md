# Porting a unit

Rustfinery re-implements [Binary Refinery](https://github.com/binref/refinery) unit by unit.
The Python checkout in `refinery` is the reference: a unit here must produce the same output
for the same command line and input. Where the reference is wrong, we still match it by default
and record the defect in `PYTHON_BUGS.md` (see "Defects in the reference" below).

## Rules

- **Tests come first and come from the reference.** Expected outputs are never written by hand
  and never taken from the Rust code. They are recorded from the Python test suite
  (`conformance/vectors/{act,stream,pipeline}`) or asked from the Python implementation for
  inputs you choose (`conformance/vectors/extra`, see below).
- **Never execute test samples.** The Python test data store contains live malware. The
  recorder never fetches it, and you must not either. Do not download anything from
  `refinery-test-data`.
- **A unit's command line interface is not written by hand.** It is generated into
  `src/generated/interfaces.rs` from the Python argument parsers. You only implement behaviour
  and read arguments by their `dest` name.
- Port the algorithm of the Python unit, including its edge cases: empty input, odd lengths,
  invalid input, error or no error. Read the Python source first; it is the specification.

## Where things are

| Path | What |
|---|---|
| `refinery\units\<group>\<unit>.py` | Python source of a unit |
| `test\units\<group>\test_<unit>.py` | its Python tests |
| `conformance/units.json` | interface of every unit: arguments, types, defaults, module |
| `conformance/vectors/act/<unit>.jsonl` | recorded: one unit applied to one chunk |
| `conformance/vectors/stream/<unit>.jsonl` | recorded: one unit, bytes in, bytes out |
| `conformance/vectors/pipeline/*.jsonl` | recorded: several units |
| `conformance/vectors/extra/<unit>.jsonl` | vectors you asked the reference for |
| `src/units/<group>/` | Rust units of a group; `mod.rs` lists them |
| `src/unit.rs` | the `Unit` trait, `Out`, `Instance` |
| `src/args/mod.rs` | `Args` and its typed accessors |
| `src/units/meta/*.rs`, `src/units/strings/basic.rs` | worked examples |

## Writing a unit

One file per unit (or per family of closely related units) in `src/units/<group>/`:

```rust
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

/// Hex-decodes and encodes binary data.
#[derive(Default)]
pub struct Hex;

impl Unit for Hex {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        out.emit(decode(&data.data)?);
        Ok(())
    }

    // Only for units that the interface table marks as reversible (`-R`).
    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> { ... }

    // Only for units that implement `handles` in Python (`-F`).
    fn handles(&self, data: &[u8]) -> Option<bool> { ... }
}
```

Then register it in `src/units/<group>/mod.rs`, keeping the list sorted by name. The name is
the key in `conformance/units.json` (underscores, e.g. `carve_7z`):

```rust
pub mod hex;

crate::units::unit_entries! {
    "hex" => hex::Hex,
}
```

### Outputs

| Python | Rust |
|---|---|
| `return result` / `yield result` | `out.emit(bytes)` |
| `return data` / `yield data` (the input chunk itself, possibly modified) | `out.pass(data)` |
| `yield self.labelled(result, name=value)` | `out.emit_labelled(bytes, [("name", Value::...)])` |
| a new chunk with a path, view or several variables | build a `Chunk`, then `out.emit_chunk(chunk)` |
| `return None` from a plain (non-generator) `process` | `out.emit(Vec::new())`: an empty chunk is emitted |
| a generator that yields nothing | emit nothing |
| `raise SomeError(...)` | `return Err(Error::Value(...))` etc.; outputs emitted before stay |
| `raise RefineryPartialResult(msg, partial)` | `Err(Error::Partial { message, partial })` |

`out.pass(data)` matters: a passed chunk keeps its own visibility and variables, while new data
inherits them from the input.

### Arguments

Read arguments by the `dest` name from `conformance/units.json`. Arguments that depend on the
chunk (`cut:`, `var:`, expressions with meta variables) are already evaluated when `process`
is called.

```rust
args.flag("bigendian")        // switch
args.count("verbose")         // counted flag
args.bytes("key")?            // multibin -> &[u8];   opt_bytes for optional ones
args.str("name")?             // string;              opt_str
args.int("n")?                // BigInt;              opt_int, i64, usize, opt_usize
args.opt_float("p")?
args.opt_slice("bounds")?     // SliceVal;            args.slices("slices")? for lists
args.list("data")             // &[Arg] for nargs * / +
args.get("x")                 // the raw Arg, for numseq arguments (Arg::Seq(NumSeq::...))
args.generic.reverse / .squeeze / .nesting / .lenient / .quiet
```

What a unit's Python `__init__` does with its arguments (validation, conversion to an enum,
sorting, defaults that depend on other arguments) belongs into `fn setup(&mut self, args: &mut
Args) -> Result<()>`, which runs once when the unit is built. An error there is a command line
error, as in Python.

### Log messages

A unit that runs as a command logs to standard error in the format of the reference; a unit
that is used as a library logs nothing. Never print with `eprintln!`; use the methods of
`Args`, which also tell whether the level is enabled:

| Python | Rust |
|---|---|
| `self.log_warn('message')` | `args.log_warn("message")` |
| `self.log_info(...)` (shown with `-v`) | `args.log_info(...)` |
| `self.log_debug(...)` (shown with `-vv`) | `args.log_debug(...)` |
| `self.log_fail(...)` | `args.log_fail(...)` |
| `if self.log_debug(): ...` | `if args.logs(Level::Debug) { ... }` |

### Shared libraries in the core

| Module | Port of | Use it for |
|---|---|---|
| `crate::pyre` | Python's `re` on bytes | every regular expression; never add a regex crate |
| `crate::patterns`, `crate::regex` | `refinery.lib.patterns`, regex arguments | named patterns (`formats`, `indicators`) |
| `crate::format` | `LazyMetaOracle.format` | format strings with meta variables, Python format specs |
| `crate::id` | `refinery.lib.id`, `mime`, `magic` | identifying file formats |
| `crate::structures` | `refinery.lib.structures` | reading binary structures |
| `crate::extract` | `refinery.units.formats` base classes | units that extract named items from a container |
| `crate::xml`, `crate::json` | `refinery.lib.xml`, `refinery.lib.json` | parsing and writing these formats like the reference |
| `crate::chunks`, `crate::value`, `crate::pyexpr` | `refinery.lib.chunks`, Python values and expressions | block packing, Python arithmetic, expressions |
| `crate::random` | Python's `random` | seeded random bytes that equal Python's |

### Units that look at the whole frame

A unit whose interface has `"filter": true` overrides `filter`. It receives the chunks of the
current frame as a lazy iterator and returns one. **The iterator is advanced only when the unit
is ready to process the next chunk**, and Python units depend on that: `sep` knows in `process`
whether another chunk follows because its filter looks one chunk ahead. State shared between
`filter` and `process` lives in fields like `Rc<Cell<bool>>` that both hold. See
`src/units/meta/sep.rs` (lookahead), `pick.rs` (process pulls from the frame), `scope.rs`
(visibility), `pop.rs` (variables, `finish`).

Errors in the input iterator must be passed on: yield `Some(Err(e))` and stop.

### Values and big integers

Python integers are unbounded. Use `num_bigint::BigInt` wherever a value can exceed 64 bits
(block arithmetic with large blocks, `bigint`, RSA). `crate::value` has Python-exact arithmetic
(`floordiv`, `modulo`, shifts), `int_from_bytes`, `int_to_bytes`, and `crate::chunks::{pack,
unpack}` mirror `refinery.lib.chunks`. `crate::pyexpr` evaluates Python expressions.

## Testing a unit

```sh
# everything that is implemented
cargo test --test conformance

# one group in isolation (faster, and independent of other groups compiling)
cargo test --no-default-features --features encoding --test conformance

# only vectors that involve one unit; RF_VERBOSE=1 prints every failure
RF_UNIT=b64 cargo test --test conformance -- --nocapture
```

Vectors for units that are not implemented count as *pending* and do not fail the run. A unit
is done when all of its vectors pass. If a unit has few vectors, ask the reference for more,
choosing inputs that cover the edge cases you saw in the Python source:

```sh
cat > temp/q.jsonl <<'EOF'
{"unit": "b64", "argv": [], "input": "t:SGVsbG8"}
{"unit": "b64", "argv": ["-R"], "input": "h:00ff10"}
EOF
oracle/.venv/Scripts/python.exe -I conformance/tools/ask.py temp/q.jsonl
```

To run a Python unit by hand: `oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py b64 -R`.
The Rust equivalent is `target/debug/rf b64 -R`.

If a vector cannot pass for a reason outside the unit (it depends on the clock, the
environment, a file that only exists in the Python test), list its id in
`conformance/divergences.json` with the reason. Do not list a vector because it is hard.

## Defects in the reference

When Rust and Python disagree, the Python code may be the one that is wrong. If you find such a
case:

1. Reproduce it with the Python implementation and keep the exact command.
2. Describe it in `PYTHON_BUGS.md`: what happens, what should happen, the reproduction, and the
   file and line in `refinery`.
3. Keep the Rust unit compatible with the reference unless the reference crashes or the result
   is plainly garbage; mark the place in the code with a one-line comment that points to
   `PYTHON_BUGS.md`.
