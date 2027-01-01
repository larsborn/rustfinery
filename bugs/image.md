# Defects in the reference found while porting the image units

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`.

## 1. `imgdb` emits only the last row of images with colour tuples

What happens: for images whose pixels are tuples (RGB, RGBA, LA, CMYK, ...), `imgdb` yields its
row buffer once, after the loop over all rows, so the output is a single chunk holding the last
row of pixels. Images with integer pixels (L, P, 1, I;16) correctly give one chunk per row.

    $ python -c "from PIL import Image; im=Image.new('RGB',(2,3)); im.putdata([(i,i,i) for i in range(6)]); im.save('t.png')"
    $ $PY imgdb < t.png | xxd       ->  040404050505   (one chunk: the last row only)

What should happen: one chunk per row (`000000010101`, `020202030303`, `040404050505`), as the
docstring says ("Each row of pixels is emitted as an individual chunk").

Where: `refinery/units/formats/imgdb.py:49-52`; `yield out` is indented at the level of the
`for row` loop instead of inside it.

Suggested fix: move `yield out` into the loop and yield a copy (`yield bytes(out)`), because
the same buffer is reused for every row.

Rust: matches the reference (`src/units/formats/general/imgdb.rs`).

## 2. QR reader: off-by-one in the light reference shade

What happens: `_look` picks the dark reference shade at `order[len(order) // 8]` but the light one
at `order[-len(order) // 8]`, which Python parses as `(-len(order)) // 8`. For 441 cells that is
`-56`, i.e. `order[385]`, while the symmetric counterpart of `order[55]` is `order[-55]` (386).

    $ python -c "print(-441 // 8, -(441 // 8))"     ->  -56 -55

What should happen: `light = order[-(len(order) // 8)]`.

Where: `refinery/lib/qr/finders.py:344`.

Suggested fix: add the parentheses.

Rust: matches the reference (`src/units/formats/general/qr/finders.rs`).

## 3. QR reader: hashes used as identities of candidates

What happens: `reader.py:286` keys candidates by `hash(tuple(round(...)))` and `progress.failed`
(`reader.py:336`) remembers failed grids by `hash(grid)`. Python has `hash(-1.0) == hash(-2.0)`,
so two candidates whose rounded coordinates differ only as -1.0 vs -2.0 collide and the second is
skipped; the bytes hash of a grid also depends on `PYTHONHASHSEED` (a collision there is
astronomically unlikely).

Reproduction: `python -c "print(hash(-1.0) == hash(-2.0), hash((-1.0, 3.0)) == hash((-2.0, 3.0)))"`
prints `True True`. Reaching it in the reader needs candidates with negative coordinates.

What should happen: use the tuples (and the grid bytes) themselves as keys.

Where: `refinery/lib/qr/reader.py:286`, `reader.py:336`.

Rust: reproduces the tuple hash exactly; failed grids are kept by value (identical except for a
64-bit hash collision).

## 4. QR reader: possible division by zero in `Placement.at`

What happens: `Placement.at` divides by `g * column + h * row + i`, which can be exactly 0.0 for
tilted weights; Python would raise `ZeroDivisionError`. No input was found that reaches it.

Where: `refinery/lib/qr/placement.py:278`.

Rust: gives an infinite value instead of an error (unreachable in all tested inputs).
