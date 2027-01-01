# WebP (Pillow / libwebp) defects

## decoder

### 1. VP8X without the alpha flag but with an ALPH chunk: mode RGBA, alpha ignored (libwebp)
- Where: libwebp 1.6.0 `src/dec/webp_dec.c` `ParseHeadersInternal` (sets `has_alpha |= alpha_data != NULL`)
  vs `src/demux/demux.c` `ParseSingleImage` (drops the ALPH chunk when `ALPHA_FLAG` is clear).
  Pillow picks the mode from `WebPGetFeatures().has_alpha`.
- Repro: corpus file `h_vp8x_noalpha_flag.webp` (vector in `conformance/core/webp_decode_*.jsonl`):
  `Image.open(...)` gives mode `RGBA`, but every alpha byte is 255 although the ALPH data says otherwise.
- Expected: either mode RGB, or the alpha plane applied. Two parts of libwebp disagree on whether
  the chunk counts.
- Rust port: matches (same two code paths ported).

### 2. ANMF frame size is not checked against the bitstream size (libwebp)
- Where: `src/demux/demux.c` `ParseAnimationFrame` reads width/height from ANMF, then `StoreFrame` ->
  `SetFrameInfo` overwrites them with the VP8/VP8L dimensions; the ANMF values are never compared.
- Repro: `h_anim_wrong_dims.webp` (ANMF says 5x5, bitstream is 6x4): opens and decodes without error.
- Expected: reject the frame (the container spec requires equal sizes).
- Rust port: matches.

### 3. Message of UnidentifiedImageError contains an object address (Pillow)
- Where: `PIL/Image.py` `open` (`cannot identify image file %r`) with a BytesIO argument.
- Effect: the text is not deterministic (`<_io.BytesIO object at 0x...>`); the vector generator
  strips it. Not WebP specific.

## lossy encoder

### 1. Methods 0-2: `StatLoop` treats a zero header size as an error and skips the probability update (libwebp)
- Where: libwebp 1.6.0 `src/enc/frame_enc.c` `StatLoop`: `if (size_p0 == 0) return 0;` after
  `OneStatPass`. With `method <= 2` the statistics pass uses `RD_OPT_NONE`, and
  `RefineUsingDistortion` (`src/enc/quant_enc.c`) never sets `rd->H`, so `size_p0` is only the
  segment-map cost, which is 0 whenever `SimplifySegments` merged everything into one segment
  (flat or tiny images) or the segment probabilities are all 255. `StatLoop` then returns before
  `FinalizeSkipProba`, `FinalizeTokenProbas` and `VP8CalculateLevelCosts`; `VP8EncLoop` ignores
  the return value and codes everything with the default token probabilities and without the
  skip flag.
- Repro (oracle venv): a 64x48 RGB noise image (`random.Random(1234)` bytes) saved with
  `save(b, 'WEBP', quality=50, method=2)` gives 2508 bytes; the same encoder with the probability
  update done (measured with the Rust port before the quirk was reproduced) gives 1892 bytes.
  Every file written with `method` 0, 1 or 2 whose segment map costs nothing is affected.
- Expected: the early return is meant for a progress-hook abort; it should test the hook result,
  not the size (or `RefineUsingDistortion` should fill `rd->H`).
- Rust port: matches libwebp (`src/image/webp/enc/vp8.rs`, `stat_loop`).


## lossless encoder

No Pillow or libwebp defect found in the VP8L encoder path (1296 Pillow lossless vectors,
45 Pillow alpha streams, ~1700 C-vs-Rust differential runs incl. near-lossless, all equal).
Two latent quirks of libwebp 1.6.0 that the port reproduces on purpose (neither changes output
for any reachable input; recorded so nobody "fixes" them in the port):

### L1. HistogramCombineStochastic re-evaluates pairs through a stale array slot (libwebp, benign)
- Where: `src/enc/histogram_enc.c` `HistogramCombineStochastic`: after
  `HistogramSetRemoveHistogram(image_histo, best_idx2)` the loop calls `HistoQueueUpdatePair` on
  `histograms[p->idx1]`/`histograms[p->idx2]` before `HistoQueueFixPair(image_histo->size, best_idx2, p)`
  remaps the index of the moved histogram. A pair can therefore still name index `size`, which is
  past the end of the set; the slot still holds the pointer to the histogram that was moved into
  `best_idx2`, so the result is right by accident.
- Repro: any lossless encode with more than ~10 histogram tiles at method >= 3, e.g. the
  200x150 alpha planes of `temp/webp/vp8l_tools/corpus.py`; the first Rust version (which
  dropped the slot) indexed out of bounds there.
- Rust port: matches (reads the moved histogram for index `size`, comment in `histogram.rs`).

### L2. PaletteSort(kModifiedZeng) with one color leaves the output palette unwritten (libwebp, unreachable)
- Where: `src/utils/palette.c` `PaletteSortModifiedZeng` returns 1 for `num_colors <= 1` without
  filling `palette`; `EncodeStreamHook` then encodes whatever `enc->palette` held.
- Reachable only with method 6 / quality 100, where the kMinimizeDelta config always runs first
  and has already stored the (identical) one-color palette, so the output is correct.
- Rust port: matches (keeps the previous palette).
