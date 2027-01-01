# Defects found while porting Pillow's quantizer and resampler (`imgto`/`imgtp` GIF and ICO)

These are defects of Pillow 13.0.0 (the library that `refinery.units.formats.imgto` and `imgtp`
use), not of refinery itself; refinery's output depends on them, so the Rust port reproduces
them. Reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I"`. Sources: `temp/image/src/pillow-13.0.0`.

## 1. Resizing `I;16B` and `I;16N` images byte-swaps the samples

What happens: with any filter other than NEAREST, the 16-bit resampler reads `I;16B` as little
endian and `I;16N` (native, little endian on x86) as big endian, interpolates the swapped values
and writes them back swapped.

    $ $PY -c "
    from PIL import Image; import struct
    for m, o in (('I;16','<'), ('I;16B','>'), ('I;16N','<')):
        im = Image.frombytes(m, (2, 1), struct.pack(o + '2H', 256, 3))
        print(m, list(im.resize((3, 1), Image.Resampling.BILINEAR).getdata()))"
    I;16 [256, 130, 3]
    I;16B [256, 33025, 3]
    I;16N [256, 33025, 3]

What should happen: `[256, 130, 3]` for all three modes.

Where: `src/libImaging/Resample.c`, `_ImagingResampleHorizontal_16bpc` and
`_ImagingResampleVertical_16bpc`: `bigendian` is set for `IMAGING_MODE_I_16N` on every host and for
`IMAGING_MODE_I_16B` only under `WORDS_BIGENDIAN`; the two conditions are swapped.

Suggested fix: `if (imIn->mode == IMAGING_MODE_I_16B #ifdef WORDS_BIGENDIAN || imIn->mode ==
IMAGING_MODE_I_16N #endif) bigendian = 1;`.

Rust: matches Pillow (`src/image/resample.rs`, `kind`). Reached by `imgto -f ico` for 16-bit
big endian images only through `I;16B` TIFF/PNM input.

## 2. The hash table of the quantizer never tests for primes

What happens: `_findPrime` is meant to pick a prime table size, but `!start % t` parses as
`(!start) % t`, which is always 0, so the trial division never rejects a number; the function
returns the first number whose low nibble is 1, 3, 7, 9, 11 or 13 (e.g. 25, 35, 45 ...), after a
useless loop up to `sqrt(start)`.

Where: `src/libImaging/QuantHash.c`, `_findPrime`: `if (!start % t)`.

Suggested fix: `if (!(start % t))`. This changes the iteration order of the table and therefore
the median cut's tie-breaking, i.e. the palettes of quantized images.

Rust: matches Pillow (`src/image/quant.rs`, `find_prime`), because the iteration order of the table
decides the order of equal colours in the median cut.

## 3. k-means refinement sorts its distance table incorrectly

What happens: `resort_distance_tables` is an insertion sort whose inner loop compares the two
neighbours `skRow[k - 1]` and `skRow[k]` after `skRow[k]` has been overwritten by the shift,
instead of comparing with the element being inserted. Rows are not sorted afterwards, so the
nearest-colour search (which stops at the first entry beyond `4 * bestdist`) can miss the nearest
palette entry in later k-means iterations (`Image.quantize(kmeans=n)` with n > 1).

Where: `src/libImaging/Quant.c`, `resort_distance_tables`:
`for (k = j; k && (*(skRow[k - 1]) > *(skRow[k])); k--)`.

Suggested fix: compare with the saved element: `for (k = j; k && (*(skRow[k - 1]) > *skElt); k--)`.

Rust: matches Pillow (`src/image/quant.rs`, `Distances::resort`). Not reached by refinery
(`convert('P', palette=ADAPTIVE)` uses `kmeans=0`).
