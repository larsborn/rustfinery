# Defects in the reference found while driving the published pipelines (second pass)

All reproductions use the oracle interpreter from `the repository root`
(`oracle/.venv/Scripts/python.exe -I`), with `from refinery.lib.loader import load_pipeline as L`.

## 1. The format modifier `{var:h!}` of the official Flare-On 10 tutorial no longer parses

What happens: the tutorial `tutorials/notebooks/tbr-files.v0x08.flare.on.10.ipynb` (cells 32 and
one further cell) prints a brute-forced key with `pf {key:h!} {key}`. The current `pf` passes the
modifier `h!` unchanged to `DelayedNumSeqArgument.Apply`, which parses it as a reverse multibin
expression and rejects the trailing `!`:

    >>> b'abc' | L('put k [| pf {k:h!} ]') | bytes
    failure in pf: exception of type ValueError; reverse expression h! with seed abc was not fully parsed.

Recorded by the published vector of catalog entry `p708744d0fe` (the pipeline ends in this
error after the brute force has found the key).

What should happen: either the modifier syntax with the trailing `!` (meaning: apply the handler
in reverse, here hex-encode) keeps working, or the tutorial uses the current syntax.

Where: `refinery/lib/meta.py:1001` (`_write(DelayedNumSeqArgument.Apply(...))` receives the raw
modifier) and `refinery/lib/argformats.py:664` (the error).

Suggested fix: strip one trailing `!` from `modifier_resolved` before calling `Apply` (Apply
already evaluates in reverse notation), or update the two notebook cells.

Rust: the vector records the Python error; the Rust port has to reject the same way to match.

## 2. Published pipelines that use names a newer refinery renamed (documentation drift, not code defects)

These are not bugs of the code, but every one of them makes a published pipeline fail or produce
nothing on the current version; listed so the documentation owners can decide:

- `rex` stores the match position as `start` (`refinery/lib/meta.py:189`, `MV.START`); the HTB
  "Lovely Malware" writeup (`p87533000c0`) and the RisePro post (`p2071138e2a`) use `offset`, so
  `vsnip -Q 0x140001000+(offset-0x400)+...` silently yields nothing. A variant vector with
  `start` is recorded as well.
- `xthtml "html.outer"` (bin.re TA551 post, 5 pipelines) selects nothing; the current syntax is
  `xthtml -o html`. Variant vectors with `-o` are recorded.
- `vstack -s=...` (Ungarble post, `p04f5bf4fae`) is rejected: `unrecognized arguments: -s=0x00462af2`.
- `pemeta -tcH` (flare-on 12 notebook cell 139, `pa64b485540`) prints the help text and exits
  with status 0, as `-H` does not exist; the notebook is part of the repository.
- `cfmt`, `peslice`, `xtvba` are former unit names used by issue comments and blogs.
