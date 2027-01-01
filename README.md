# Rustfinery

A re-implementation of [Binary Refinery](https://github.com/binref/refinery) in Rust.

Binary Refinery is a toolkit of small command line *units* for transforming binary data —
decoding, decrypting, decompressing, carving, extracting — that are combined into pipelines.
Rustfinery aims to be a drop-in replacement: the same units, the same arguments, the same
framing syntax, and the same output.

Two things come out of this project besides the binary:

- **A conformance suite** that pins the behaviour of the Python implementation in tens of
  thousands of test vectors. The Rust implementation is only ever written against it.
- **[PYTHON_BUGS.md](PYTHON_BUGS.md)**: the defects in the Python implementation that turned up
  while comparing the two, each with a reproduction and a suggested fix.

Current numbers are in [docs/STATUS.md](docs/STATUS.md).

## Using it

```sh
cargo build --release
target/release/rf --list                    # all units; + marks the ones that are ported
target/release/rf b64 -R < file             # run one unit
echo -n OOOOOOOO | rf chop 2 [| rf ccp F | rf cca . ]
```

`rf <unit> [arguments]` reads standard input and writes standard output, like the scripts that
refinery installs. The binary also works under the name of a unit: a link or copy named `b64`
runs `b64`. Frames between units use the wire format of the Python implementation, so units of
both can be mixed in one shell pipeline:

```sh
emit data | rf chop 4 [| hex -R | rf sep ]   # emit and hex from Python, chop and sep from Rust
```

To get the units as plain commands (`b64`, `emit`, `pad`, …) rather than `rf <unit>`, install one
launcher per unit into a directory on your `PATH`:

```sh
rf --install ~/bin            # one launcher per unit, named like the unit (b64, emit, pad, …)
rf --install ~/bin r.         # optional prefix, e.g. r.b64, to sit beside the Python scripts
```

Each launcher is a hard link to the `rf` binary (a copy where hard links are not possible) and
dispatches on the name it is called as, so `b64 -R < file` is exactly `rf b64 -R < file`. Re-run
`rf --install` after rebuilding to refresh them. Without a prefix the names collide with refinery's
own Python console scripts if those are also on `PATH`; the `PATH` order decides which wins, so use
a prefix (or a dedicated directory) if you want both.

## How it is tested

Nothing here is tested against expectations that were written by hand or derived from the Rust
code. Every expected result comes from the Python implementation in `refinery`, which is
installed into `oracle/.venv`:

| What | Where | Source |
|---|---|---|
| Units and pipelines | `conformance/vectors/{act,stream,pipeline}` | recorded while refinery's own test suite runs (`conformance/tools/record.sh`, `rf_recorder.py`) |
| More unit vectors | `conformance/vectors/extra` | asked from the Python units for chosen inputs (`conformance/tools/ask.py`) |
| Command line interfaces | `src/generated/interfaces.rs` | generated from the Python argument parsers (`dump_units.py`, `gen_interfaces.py`) |
| Command line parsing | `conformance/core/argparse.jsonl` | random command lines through Python's parser |
| Expressions | `conformance/core/pyexpr.jsonl` | random and chosen expressions through refinery's evaluator |
| Argument syntax (multibin) | `conformance/core/multibin.jsonl` | refinery's argument types |
| Regular expressions | `conformance/regex` | Python's `re` on bytes, including every pattern that refinery ships |

```sh
cargo test                                   # everything
cargo test --test conformance -- --nocapture # units and pipelines, with a summary
RF_UNIT=xor cargo test --test conformance -- --nocapture
python conformance/tools/status.py           # renders docs/STATUS.md from the last run
```

Vectors for units that are not ported yet count as *pending*. The few vectors that cannot pass
for a stated reason (they depend on the environment of the Python test, or a compressor's output
is not canonical) are listed in `conformance/divergences.json`.

The test data store of refinery contains live malware. The recorder never fetches it, and
nothing in this repository executes samples.

## Layout

| Path | What |
|---|---|
| `src/args/` | command line parsing (a port of the relevant parts of `argparse`), argument types, the multibin handler syntax |
| `src/pyexpr.rs`, `src/value.rs` | Python expressions and values, as arguments use them |
| `src/chunk.rs`, `src/meta.rs` | chunks and their meta variables |
| `src/frame.rs`, `src/pipeline.rs`, `src/wire.rs` | the lazy frame engine, pipelines, the serialized frame format |
| `src/pyre/` | a regular expression engine with the semantics of Python's `re` for bytes |
| `src/unit.rs` | the `Unit` trait |
| `src/units/<group>/` | the units, grouped as in refinery; each group is a Cargo feature |
| `src/generated/interfaces.rs` | the interface of all units of the reference implementation |
| `conformance/` | vectors, the tools that produce them, known divergences |
| `bugs/`, `PYTHON_BUGS.md` | defects found in the Python implementation |
| `docs/UNITS.md` | how to port a unit |

## Differences from the Python implementation

Rustfinery reproduces the behaviour of refinery, including most of its defects, so that both
give the same output. It deviates where the reference crashes, never returns, or is unsafe; each
such case is described in `PYTHON_BUGS.md`. The most important one: arguments are Python
expressions, and refinery evaluates them with `eval`. Rustfinery has its own evaluator
(`src/pyexpr.rs`) for the expression syntax, which cannot reach an interpreter. It supports
literals, arithmetic, comparisons, conditionals, indexing and slicing, and a fixed set of pure
functions and methods; it does not support comprehensions, lambdas or arbitrary attribute access.
