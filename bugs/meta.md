# Defects in the reference implementation: group `meta`

All commands are run in `the repository root` with the oracle:

    oracle\.venv\Scripts\python.exe -I -c "from refinery.lib.loader import load_pipeline as L; print([bytes(c) for c in b'x' | L('<pipeline>')])"

## 1. `jamv` drops the whole frame when its first visible chunk is empty

- Reproduction: `emit "" bar [| jamv v{index} ]` prints `[]`. With the chunks swapped,
  `emit bar "" [| jamv v{index} ]` prints `[b'']` and the chunk has `v0=b'bar'`, `v1=b''`.
- Expected: one empty chunk with the variables `v0=b''` and `v1=b'bar'`.
- Cause: `refinery/units/meta/jamv.py:52` tests `if head:`. A chunk is a `bytearray`, so an
  empty head chunk is false and nothing is yielded.
- Fix: `if head is not None:`.
- Rust: matches the reference (`src/units/meta/group.rs`, `Jamv::filter`).

## 2. `pad` pads too little when the padding sequence does not divide the missing length

- Reproduction: `emit abc | pad 8 xy` prints `[b'abcxyxy']`, which is 7 bytes long.
  `emit abc | pad 8 xyz` prints `[b'abcxyz']`, which is 6 bytes long.
- Expected: 8 bytes, `b'abcxyxyx'` and `b'abcxyzxy'`.
- Cause: `refinery/units/meta/pad.py:35` repeats the padding `missing // len(pad)` times, which
  rounds down, and then takes `pad[:missing]` from a sequence that is too short.
- Fix: repeat it `-(-missing // len(pad))` times (round up).
- Rust: matches the reference (`src/units/meta/apply.rs`, `Pad::process`).

## 3. `iff -ct` / `iff -in` never terminate when the container is an integer

- Reproduction: `emit abcd xyz [| iff size -ct 3 ]` does not terminate (it has to be killed).
  `emit abcd [| iff size -ct 4 ]` prints `[b'abcd']`.
- Expected: an error such as `TypeError: argument of type 'int' is not iterable`, or `False`.
- Cause: `refinery/units/meta/iff.py:48` evaluates `value in container`. An integer operand is a
  `RepeatedInteger` (`refinery/lib/types.py:461`), which is an iterator that yields itself forever,
  so the membership test only ends if the value equals the integer.
- Fix: in `__br_contains__`, reject a container that is an `int` (or compare for equality).
- Rust: deviates. An integer contains itself as in the reference; for any other value the unit
  fails with the `TypeError` above instead of hanging (`src/units/meta/cond.rs`, `contains`).

## 4. `max` and `min` do not evaluate their key as an expression

- Reproduction: `emit aaa c bb [| max size+0 ]` prints `[b'bb']`, while
  `emit aaa c bb [| max size ]` prints `[b'aaa']`.
- Expected: `[b'aaa']` in both cases. The help text of the argument says "A meta variable
  expression to sort by", and `sorted` and `dedup` do evaluate the same kind of argument.
- Cause: `refinery/units/meta/max.py:27` and `refinery/units/meta/min.py:27` call
  `metavars(chunk).get(key)`, which looks the text up as a variable name. For an expression,
  every chunk gets the value `None`, and the last chunk of the frame wins.
- Fix: use `PythonExpression.Evaluate(key, metavars(chunk))` as `dedup` does.
- Rust: matches the reference (`src/units/meta/select.rs`, `extreme`).

## 5. `urn`: the switches `-k` and `-s` select the wrong generators

- Reproduction: `emit A B C [| urn -k 2 [| sep - ]]` prints the 3 pairs `A-B`, `A-C`, `B-C`.
  `emit A B C [| urn -ks 2 [| sep - ]]` prints the 6 pairs `A-B`, `A-C`, `B-A`, `B-C`, `C-A`, `C-B`.
- Expected: the other way around. `-k` means that chunks are not returned to the urn, which
  alone gives the 6 ordered draws (permutations). `-s` means that "the order of items does not
  matter; for the output, chunks are sorted according to their original position", so `-ks`
  should give the 3 sorted pairs (combinations); `B-A` is not sorted.
- Cause: `refinery/units/meta/urn.py:60` maps `0b01` (keep) to `combinations` and line 62 maps
  `0b11` (keep and sort) to `permutations`. The docstring of the unit describes the behaviour
  as implemented, so the defect may be in the help texts of the switches instead.
- Fix: swap the two entries, or correct the help texts.
- Rust: matches the reference (`src/units/meta/group.rs`, `Urn::filter`).

## 6. `qf` fails for an argument that depends on the data when the frame starts with an invisible chunk

- Reproduction: `emit a b [| scope 1 | qf c:: ]` logs `failure in qf: exception of type
  AttributeError; the value data cannot be accessed until data is available.` and prints `[]`.
  The counterpart `emit a b [| scope 1 | qb c:: ]` prints `[b'a', b'b', b'b']`.
- Expected: `[b'b', b'a', b'b']`; the help says that such an argument "will always refer to
  the first chunk in the current frame".
- Cause: `refinery/units/meta/queue.py:31` reads `self.args.data` as soon as the first chunk of
  the frame was read. The arguments are only evaluated when the first *visible* chunk passes
  (`refinery/units/__init__.py:949`), which `qf` has not reached at that point.
- Fix: in `_queue`, read ahead to the first visible chunk before the queued chunks are built.
- Rust: matches the reference; the unit fails in the same situation
  (`src/units/meta/apply.rs`, `queue`).
