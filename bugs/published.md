# Defects found while checking published pipelines

Reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I"`. The catalogue of published pipelines is
`conformance/pipelines/catalog.jsonl`; ids below refer to it.

## 1. `load_pipeline` splits some quoted command lines wrongly or crashes on them

What happens: `refinery.lib.loader.load_pipeline` zips the results of `shlex.split(posix=True)`
and `shlex.split(posix=False)` token by token. Where the two splits have a different number of
tokens or tokens of different shape (an escaped double quote inside double quotes, a quote that
is directly followed by `|`), the zip misaligns: pipes are no longer recognized and the rest of
the command line becomes arguments of one unit. For some valid command lines the non-posix split
raises.

    $PY temp/pipelines/repro_loader.py
    'emit "a\\"b" | hex'      -> b'a"b\n|\nhex'    (emit got the three arguments a"b, |, hex; expected two stages)
    'emit x | rex "\\"" | hex' -> ValueError: No closing quotation
    'emit x "["| hex'          -> b'x\n[|\nhex'     (the pipe after "[" is not recognized)

Published pipelines affected (a POSIX shell splits them fine): the TA551 walkthrough on bin.re
(`p9e2599d14d`, `p1ad53b1030`, `p16dcfbeef8`, `p4a121bb4fd`: `rex ... "...[\'\"]..."`), and
`p8255296104`, `p4712806b44` from GitHub (quote directly followed by `|`).

Where: `refinery/lib/loader.py:141-169` (`load_pipeline`).

Suggested fix: tokenize once with a tokenizer that reports for every token whether a `|` in it
was quoted (e.g. `shlex.shlex(commandline, posix=True, punctuation_chars='|')` and treat a `|`
token as a separator only when it came from unquoted input), instead of zipping two splits.

Rust: `rustfinery::pipeline::shell_split` + `Pipeline::parse` do not misalign (each token carries
a quoted flag) and split the four TA551 command lines like the shell. They have their own defect
for the last two (see the Rust section of the report: a token like `"["|` is marked quoted as a
whole, so the trailing `|` is not a pipe).

## 2. README example uses a removed option: `carve-pe -R`

What happens: README.md:273 `emit file.bin | rep 0x100 [| xor v:index | carve-pe -R | peek | dump {name} ]`
fails to assemble: `ArgparseError: unrecognized arguments: -R`. The same command is repeated in
the author's agent skill file (`binref/agent`, skills/refinery/SKILL.md).

    $PY conformance/tools/pyunit.py carve-pe -R      -> unrecognized arguments: -R

Where: `README.md:273` (documentation); `carve-pe` no longer has `-R`
(`refinery/units/formats/pe/carve_pe.py` or wherever the current option set is defined).

Suggested fix: update the example to the current option (or drop `-R`).

Rust: rejects the argument as well (parse-level vector passes).

## 3. Docstring example `emit 1234 | cca x::1 x::1` is rejected

What happens: `refinery/lib/argformats.py:32` shows `emit 1234 | cca x::1 x::1`, but `cca` takes
a single data argument: `ArgparseError: unrecognized arguments: x::1`.

Where: `refinery/lib/argformats.py:28-35` (docstring).

Suggested fix: use a unit that takes two arguments, or `cca x::1 | cca x::1`.

Rust: rejects it too.

## 4. Tutorial v0x07 (DCRat) cell 13 cannot succeed for any input

What happens: the pipeline
`emit payload.bin | carve -dlt4 b64 [| zl | rev | scope 1 | b64 | xtjson SCRT | xtjson | pf {path}{} | transpose | pop d s | scope | max size | map eat:s eat:d | b64 | xtjson H1 H2 | defang ]]`
needs `pop d s` to attach `d` and `s` to the chunks that are later selected by `max size`. But
`transpose.filter` yields invisible chunks as they arrive and its own output only at the end, so
the transposed rows (consumed by `pop`) always come after every other chunk of the frame, and
`pop` only populates chunks after it. The result is `VariableMissing: The variable s is not
defined` regardless of the input. The notebook shows a successful output, so an earlier version
must have ordered differently.

    emit aa bbbb cc [| scope 1 | chop 2 | transpose | pop x y | scope | pf {}{x}{y} ]
      -> aa{x}{y}ccbbbb      (the transposed rows bb, bb moved behind cc)

Where: `refinery/units/meta/transpose.py` (`filter`), interplay with `refinery/units/meta/pop.py`.
Low confidence that this is a defect rather than intended frame semantics; either the tutorial
or transpose should change.

Rust: matches the reference (the recorded vector expects the error).

## 5. Tutorial v0x05 cell 87 names its input with a mangled umlaut

What happens: the cell `emit 'Nur getra\u00cc\u02c6umt.img' | ...` contains the UTF-8 bytes of the
combining diaeresis U+0308 decoded as CP1252 and encoded again; the file name in the sample
store (`Nur getra\u0308umt.img`, as written elsewhere in the same notebook) does not match it.

Where: `tutorials/notebooks/tbr-files.v0x05.flare.on.9.ipynb` (cell 87 source).

## 6. Docstring example in `refinery/lib/meta.py` depends on CMD argument rules

What happens: the example at `refinery/lib/meta.py:96` uses `rex -I password:\s*(\w+) {1}`
unquoted. Under a POSIX shell (`$ ` prompt as written) the backslashes are removed
(`password:s*(w+)`) and the parenthesis is a syntax error; with refinery's own
`load_pipeline` the same happens, and the pipeline then fails with `ValueError: Not all variables
could be assigned` in `pop`. Under CMD it works. Both variants are recorded as vectors.

Suggested fix: quote the regular expression in the example.

## 7. `base` with a small alphabet crashes on a short last block

What happens: decoding pads an incomplete block with the highest digit; for bases where
`base**n > 256**m` (e.g. base 3) the padded number does not fit into `m` bytes and
`int.to_bytes` raises. The published reproduction of PR #30 still fails:

    $PY conformance/tools/pyunit.py base abc   (input: cbac)
      -> failure in base: exception of type OverflowError; int too big to convert

What should happen: a decoded value (the PR was meant to fix small alphabets), or a clear error
that the input is not a valid encoding.

Where: `refinery/units/encoding/base.py:132-147` (block decoding loop; `number.to_bytes(m, ...)`
at line 147).

Suggested fix: compute the padded block's value modulo `256**m` only after checking that the
unpadded digits fit, or decode the whole input as one big integer for bases that are not powers
of two (as the unit did before the block scheme).

Rust: matches the reference (an error; the vector only checks that an error is raised).

## 8. `decompress` prefers a 2-byte LZW result over the correct raw-deflate result

What happens: `emit h:11 | stretch 96 | zl -R | decompress` (from a third-party notebook,
`maton369/Python_Binary`) yields `2d00` instead of 96 bytes `0x11`: the input is the 6-byte raw
deflate stream `1314a42d0000`, `zl` decodes it correctly, but `decompress` settles on `lzw` with
cutoff 3 ("the decompressed result had a known format: Text/UTF16").

    emit h:1314a42d0000 | decompress -v

Where: `refinery/units/compression/decompress.py` (scoring of candidate engines; a known-format
bonus for a 2-byte UTF-16 result outweighs a 16x expansion by deflate without errors).

Rust: the published vector cannot be compared because Rust's `zl -R` produces different (valid)
deflate bytes; the variant vector `q54f0ac0905a` feeds Python's bytes to Rust's `decompress`.
