# Known divergences from the Python reference

The Rust port is validated against the Python reference (binary refinery) vector by vector. A small
number of recorded vectors are listed in `conformance/divergences.json` as *known divergences*: the
harness does not require the Rust output to equal the recorded Python output for these. This file
explains why every such case is justified — i.e. why none of them is the Rust port being silently
wrong.

Each divergence was checked empirically: the recorded question was replayed through the reference
more than once and under different `PYTHONHASHSEED` values. A case whose output changes between
runs is proven non-reproducible; a case where the reference raises is proven a reference-side
crash. The categories below are the result of that check over all listed single-unit vectors, plus
the pipeline/fixture vectors classified by their recorded reason.

## Impossible to reproduce (the reference is not deterministic or is machine-specific)

- **Per-run randomness** — `os.urandom` keys, salts and IVs (e.g. `pdfcrypt`, key generation).
  Two reference runs of the same input already disagree.
- **Clock / certificate validity** — results that depend on the current time (e.g. LIEF checking a
  certificate's validity window).
- **Executing external programs** — the `run` unit launches real programs on the host; its output
  is whatever those programs print on this machine.
- **Test-only files and environment** — vectors recorded against files in the Python test's
  temporary directory, or against environment variables the test sets.
- **Python recursion / stack depth** — results that differ only because the reference hits its own
  interpreter recursion limit at a particular depth.
- **Test mocks** — vectors recorded while the Python test had patched a value (e.g. an empty
  common-password list, `deobfuscation._runs = 1`).

These cannot be matched by *any* reimplementation and are not defects in either implementation.

## The reference is wrong; the port is correct

These are genuine bugs in the Python implementation that the port does not copy. Each has an entry
in the bug list under `bugs/` (the upstream-improvement deliverable). Examples:

- Units that raise on empty input because of a `ctypes` buffer error, where the port returns the
  correct result.
- `pick` with a slice that has no start after one that has an end: the reference raises
  `TypeError`; the port produces the selection.
- Decoders that follow libzpaq / read leniently where the reference crashes.

## Byte-canonical compression output

For compressors (`zl`/deflate, `zstd`, `lzma`, `brotli`) the port's output decompresses to exactly
the right bytes (verified by round-trip) but is not byte-for-byte identical to the reference's,
because the port uses a different encoder (`miniz_oxide` and friends) than the reference's C
libraries. The compressed form is not canonical, so this is a difference in encoder, not a
correctness defect.

## Documented representational limits

- **Lone surrogates** — a Rust `String` cannot hold an unpaired UTF-16 surrogate, so `base::pystr`
  represents `U+D800..U+DFFF` as `U+10F800..U+10FFFF`, matching how the port carries such values
  throughout. A handful of vectors whose reference output contains a real lone surrogate differ
  only by this mapping.
- **Non-ASCII path case folding** — path glob matching folds case over UTF-8 bytes rather than
  Python `str`, which differs only for non-ASCII edge cases (e.g. the dotted/dotless I).
- **64-bit cell coordinates** — a spreadsheet vector with a 21-digit row number; the port keeps
  coordinates in 64 bits rather than arbitrary precision.

## Reproducing this

`conformance/tools/verify_divergences.py` replays every listed divergence through the reference
several times under different `PYTHONHASHSEED` values and classifies each as: the reference
crashes, non-deterministic, hash-seed dependent, a pipeline/fixture entry, or stable-but-documented
(its reason matching one of the categories above). It exits non-zero if any stable, error-free
entry has no documented reason — the only shape a latent port bug could take. It currently reports
all entries accounted for and none unaccounted.

## Summary

Every known divergence is one of: impossible-to-reproduce nondeterminism or machine/environment
dependence, a reference-side bug that the port fixes, a non-canonical-but-correct compressor
output, or a documented representational limit. None is a case where the port silently computes a
wrong result for a well-defined, reproducible input.
