# Defects found while porting TIFF, SGI, SUN and XBM support (Pillow 13.0.0, libtiff 4.7.2)

The image units of the reference (`imgto`, `imgdb`, `imgtp`, `stego`) delegate to Pillow, so the
defects below are in Pillow or in the libtiff it bundles, not in refinery itself. All
reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I"`.

## 1. Pillow's libtiff encoder writes garbage for tuple values of core tags (PageNumber)

What happens: `PyImaging_LibTiffEncoderNew` (`src/encode.c`) passes every tuple value of a tag as
`TIFFSetField(tif, tag, count, array)` (with `passcount` left at its initial value 1), but for
core tags such as PageNumber (297) libtiff's `_TIFFVSetField` reads two 16-bit scalars. The
second "value" is the low 16 bits of the array pointer, so the written tag varies between runs.

    $ $PY -c "import io; from PIL import Image; b=io.BytesIO(); Image.new('L',(4,3)).save(b,'TIFF',compression='tiff_lzw',tiffinfo={297:(1,2)}); print(Image.open(io.BytesIO(b.getvalue())).tag_v2[297])"
    (2, 46928)

What should happen: `(1, 2)`. The same mismatch makes a two-value ExtraSamples tuple such as
`(1, 2)` arrive as `(1, 0)`, because the 32-bit array is read as 16-bit values.

This is reachable from `imgto tiff` for any compressed TIFF input that has a PageNumber tag: the
tag is copied from the source (`supplied_tags` in `TiffImagePlugin._save`).

Where: Pillow `src/encode.c`, `PyImaging_LibTiffEncoderNew`, the `is_var_length` branch for
`TIFF_SHORT`/`TIFF_LONG` core tags.

Suggested fix: for core tags with a fixed number of values (PageNumber, HalftoneHints,
YCbCrSubsampling, ...), pass the values as scalars, as is already done for YCbCrSubsampling.

Rust: deviates. `src/image/tiff/libtiff_write.rs` does not emulate the pointer value; saving
such an image reports `NotImplemented` ("TIFF written by libtiff with tag 297") instead.

## 2. A frame whose directory libtiff cannot read shows the pixels of the previous frame

What happens: `ImagingLibTiffDecode` (`src/libImaging/TiffDecode.c`) calls
`TIFFSetSubDirectory(tiff, ifd)` for the current frame and, if that fails, jumps to
`decode_err` without setting an error code. `TiffImageFile._load_libtiff` then reports success,
and because `seek` keeps the image buffer of the previous frame when mode and size agree, the
"decoded" frame is a copy of the previous one. Reproduction: the vector
`pil_1_17_9_0_tiff_adobe_deflate#flip154` in `conformance/core/tiff_open_0.jsonl` (the next-IFD
pointer of a one-page file points into the strip data, where Pillow's lenient parser finds the
same tags again while libtiff rejects the directory count):

    $ $PY -c "
    import json
    from PIL import Image
    from refinery.lib.structures import MemoryFile
    r = next(json.loads(l) for l in open('conformance/core/tiff_open_0.jsonl') if 'tiff_adobe_deflate#flip154' in l)
    im = Image.open(MemoryFile(bytes.fromhex(r['input']), output=bytes)); im.load(); a = im.tobytes()
    im.seek(1); im.load(); print(im.tobytes() == a)"
    True

What should happen: an error ("decoder error -2"), or at least a blank frame.

Where: Pillow `src/libImaging/TiffDecode.c`, `ImagingLibTiffDecode`:
`rv = TIFFSetSubDirectory(tiff, ifdoffset); if (!rv) { goto decode_err; }`.

Suggested fix: set `state->errcode = IMAGING_CODEC_BROKEN` before `goto decode_err`.

Rust: matches the reference (`TiffFile::load` keeps the previous frame's image for the next
load, `libtiff::decode` returns without an error when the sub-directory cannot be read).

## 3. libtiff cannot read its own CCITTRLEW (compression 32771) strips

What happens: libtiff's CCITTRLEW decoder aligns rows to 16-bit words by dropping prefetched
bits and by checking the parity of the input pointer. Strips written by libtiff itself then fail
to decode (in the fax vectors, 19 of libtiff's own valid strips fail), and
`Image.save(..., compression='tiff_raw_16')` followed by a reload returns wrong pixels. The
result also depends on whether the strip starts at an even or odd file offset.

Where: libtiff `tif_fax3.c`, `Fax3DecodeRLE` with `FAXMODE_WORDALIGN` (`ALIGN16` in
`tif_fax3.h`).

Rust: matches the reference (`src/image/tiff/fax.rs`, `Decoder::odd_address`).
