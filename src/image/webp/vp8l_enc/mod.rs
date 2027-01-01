//! The lossless (VP8L) encoder of libwebp 1.6.0, ported from `src/enc/vp8l_enc.c` and the files
//! it depends on (backward references, histograms, Huffman codes, predictor and cross-color
//! transforms, palettes, near-lossless preprocessing, the VP8L bit writer). Single-threaded; the
//! C code gives the same result with and without its side thread.
//!
//! This module is self-contained (std only). Entry points:
//! - [`encode_stream`]: `VP8LEncodeStream` on a fresh bit writer followed by
//!   `VP8LBitWriterFinish`, which is what `alpha_enc.c` stores for a lossless alpha plane;
//! - [`encode_image`]: what `WebPEncode` with `config.lossless = 1` hands to the writer for an
//!   ARGB picture (RIFF header, `VP8L` chunk, padding).

mod backward_refs;
mod bitwriter;
mod dsp;
mod histogram;
mod huffman;
mod palette;
mod predictor;
mod tables;

use backward_refs::{
    get_backward_references, hash_chain_fill, BackwardRefs, HashChain, PixMode, LZ77_BOX, LZ77_RLE, LZ77_STANDARD,
    MAX_COLOR_CACHE_BITS,
};
use bitwriter::BitWriter;
use dsp::*;
use histogram::{histogram_num_codes, Histogram};
use huffman::{create_compressed_huffman_tree, create_huffman_tree, HuffmanTreeCode, HuffmanTreeToken};
use palette::{get_color_palette, palette_sort, prepare_map_to_palette, search_color_no_idx, PaletteSorting};

/// The fields of `WebPConfig` that the lossless encoder reads.
#[derive(Clone, Debug)]
pub struct Config {
    pub quality: f32,
    pub method: i32,
    pub exact: bool,
    pub near_lossless: i32,
    pub use_delta_palette: bool,
    /// `WEBP_HINT_GRAPH` only changes the initial buffer size; kept for completeness.
    pub image_hint_graph: bool,
}

impl Default for Config {
    /// `WebPConfigInit`.
    fn default() -> Config {
        Config { quality: 75.0, method: 4, exact: false, near_lossless: 100, use_delta_palette: false, image_hint_graph: false }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodeError {
    /// `VP8_ENC_ERROR_INVALID_CONFIGURATION`
    InvalidConfiguration,
    /// `VP8_ENC_ERROR_BAD_DIMENSION`
    BadDimension,
    /// Inconsistent input (pixel count does not match the size).
    BadInput,
}

impl std::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EncodeError::InvalidConfiguration => write!(f, "invalid WebP encoder configuration"),
            EncodeError::BadDimension => write!(f, "bad WebP picture dimension"),
            EncodeError::BadInput => write!(f, "pixel buffer does not match the picture size"),
        }
    }
}

impl std::error::Error for EncodeError {}

const MAX_HUFF_IMAGE_SIZE: u32 = 2600;
const MAX_HUFFMAN_BITS: i32 = MIN_HUFFMAN_BITS + (1 << NUM_HUFFMAN_BITS) - 1;
const MAX_PREDICTOR_IMAGE_SIZE: u32 = 1 << 14;
const WEBP_MAX_DIMENSION: usize = 16383;

const K_DIRECT: usize = 0;
const K_SPATIAL: usize = 1;
const K_SUB_GREEN: usize = 2;
const K_SPATIAL_SUB_GREEN: usize = 3;
const K_PALETTE: usize = 4;
const K_PALETTE_AND_SPATIAL: usize = 5;
const K_NUM_ENTROPY_IX: usize = 6;

// HistoIx
const H_ALPHA: usize = 0;
const H_ALPHA_PRED: usize = 1;
const H_GREEN: usize = 2;
const H_GREEN_PRED: usize = 3;
const H_RED: usize = 4;
const H_RED_PRED: usize = 5;
const H_BLUE: usize = 6;
const H_BLUE_PRED: usize = 7;
const H_RED_SUB_GREEN: usize = 8;
const H_RED_PRED_SUB_GREEN: usize = 9;
const H_BLUE_SUB_GREEN: usize = 10;
const H_BLUE_PRED_SUB_GREEN: usize = 11;
const H_PALETTE: usize = 12;
const H_TOTAL: usize = 13;

fn hash_pix_palette(pix: u32) -> u8 {
    ((((pix as u64) + (pix >> 19) as u64).wrapping_mul(0x39c5fba7) & 0xffffffff) >> 24) as u8
}

/// `AnalyzeEntropy`: (min_entropy_ix, red_and_blue_always_zero).
fn analyze_entropy(argb: &[u32], width: usize, height: usize, use_palette: bool, palette_size: usize, transform_bits: i32) -> (usize, bool) {
    if use_palette && palette_size <= 16 {
        return (K_PALETTE, true);
    }
    let mut histo = vec![[0u32; 256]; H_TOTAL];
    let mut pix_prev = argb[0];
    for y in 0..height {
        for x in 0..width {
            let pix = argb[y * width + x];
            let pix_diff = sub_pixels(pix, pix_prev);
            pix_prev = pix;
            if pix_diff == 0 || (y > 0 && pix == argb[(y - 1) * width + x]) {
                continue;
            }
            let add = |h: &mut Vec<[u32; 256]>, p: u32, a: usize, r: usize, g: usize, b: usize| {
                h[a][((p >> 24) & 0xff) as usize] += 1;
                h[r][((p >> 16) & 0xff) as usize] += 1;
                h[g][((p >> 8) & 0xff) as usize] += 1;
                h[b][(p & 0xff) as usize] += 1;
            };
            add(&mut histo, pix, H_ALPHA, H_RED, H_GREEN, H_BLUE);
            add(&mut histo, pix_diff, H_ALPHA_PRED, H_RED_PRED, H_GREEN_PRED, H_BLUE_PRED);
            let sub_green = |h: &mut Vec<[u32; 256]>, p: u32, r: usize, b: usize| {
                let green = (p as i32) >> 8;
                h[r][((((p as i32) >> 16) - green) & 0xff) as usize] += 1;
                h[b][(((p as i32) - green) & 0xff) as usize] += 1;
            };
            sub_green(&mut histo, pix, H_RED_SUB_GREEN, H_BLUE_SUB_GREEN);
            sub_green(&mut histo, pix_diff, H_RED_PRED_SUB_GREEN, H_BLUE_PRED_SUB_GREEN);
            histo[H_PALETTE][hash_pix_palette(pix) as usize] += 1;
        }
    }
    let last_mode_to_analyze = if use_palette { K_PALETTE } else { K_SPATIAL_SUB_GREEN };
    histo[H_RED_PRED_SUB_GREEN][0] += 1;
    histo[H_BLUE_PRED_SUB_GREEN][0] += 1;
    histo[H_RED_PRED][0] += 1;
    histo[H_GREEN_PRED][0] += 1;
    histo[H_BLUE_PRED][0] += 1;
    histo[H_ALPHA_PRED][0] += 1;
    let ec: Vec<u64> = histo.iter().map(|h| histogram::bits_entropy(h)).collect();
    let mut entropy = [0u64; K_NUM_ENTROPY_IX];
    entropy[K_DIRECT] = ec[H_ALPHA].wrapping_add(ec[H_RED]).wrapping_add(ec[H_GREEN]).wrapping_add(ec[H_BLUE]);
    entropy[K_SPATIAL] = ec[H_ALPHA_PRED].wrapping_add(ec[H_RED_PRED]).wrapping_add(ec[H_GREEN_PRED]).wrapping_add(ec[H_BLUE_PRED]);
    entropy[K_SUB_GREEN] = ec[H_ALPHA].wrapping_add(ec[H_RED_SUB_GREEN]).wrapping_add(ec[H_GREEN]).wrapping_add(ec[H_BLUE_SUB_GREEN]);
    entropy[K_SPATIAL_SUB_GREEN] =
        ec[H_ALPHA_PRED].wrapping_add(ec[H_RED_PRED_SUB_GREEN]).wrapping_add(ec[H_GREEN_PRED]).wrapping_add(ec[H_BLUE_PRED_SUB_GREEN]);
    entropy[K_PALETTE] = ec[H_PALETTE];
    let tiles = (sub_sample_size(width as u32, transform_bits as u32) as u64) * (sub_sample_size(height as u32, transform_bits as u32) as u64);
    entropy[K_SPATIAL] = entropy[K_SPATIAL].wrapping_add(tiles.wrapping_mul(fast_log2(14) as u64));
    entropy[K_SPATIAL_SUB_GREEN] = entropy[K_SPATIAL_SUB_GREEN].wrapping_add(tiles.wrapping_mul(fast_log2(24) as u64));
    entropy[K_PALETTE] = entropy[K_PALETTE].wrapping_add(((palette_size as u64) * 8) << LOG_2_PRECISION_BITS);
    let mut min_ix = K_DIRECT;
    for k in K_DIRECT + 1..=last_mode_to_analyze {
        if entropy[min_ix] > entropy[k] {
            min_ix = k;
        }
    }
    const PAIRS: [[usize; 2]; 5] =
        [[H_RED, H_BLUE], [H_RED_PRED, H_BLUE_PRED], [H_RED_SUB_GREEN, H_BLUE_SUB_GREEN], [H_RED_PRED_SUB_GREEN, H_BLUE_PRED_SUB_GREEN], [H_RED, H_BLUE]];
    let rh = &histo[PAIRS[min_ix][0]];
    let bh = &histo[PAIRS[min_ix][1]];
    let mut zero = true;
    for i in 1..256 {
        if (rh[i] | bh[i]) != 0 {
            zero = false;
            break;
        }
    }
    (min_ix, zero)
}

fn clamp_bits(width: u32, height: u32, bits: i32, min_bits: i32, max_bits: i32, image_size_max: u32) -> i32 {
    let mut bits = if bits < min_bits {
        min_bits
    } else if bits > max_bits {
        max_bits
    } else {
        bits
    };
    let mut image_size = sub_sample_size(width, bits as u32) * sub_sample_size(height, bits as u32);
    while bits < max_bits && image_size > image_size_max {
        bits += 1;
        image_size = sub_sample_size(width, bits as u32) * sub_sample_size(height, bits as u32);
    }
    while bits > min_bits && image_size == 1 {
        image_size = sub_sample_size(width, (bits - 1) as u32) * sub_sample_size(height, (bits - 1) as u32);
        if image_size != 1 {
            break;
        }
        bits -= 1;
    }
    bits
}

fn get_histo_bits(method: i32, use_palette: bool, width: u32, height: u32) -> i32 {
    let histo_bits = (if use_palette { 9 } else { 7 }) - method;
    clamp_bits(width, height, histo_bits, MIN_HUFFMAN_BITS, MAX_HUFFMAN_BITS, MAX_HUFF_IMAGE_SIZE)
}

fn get_transform_bits(method: i32, histo_bits: i32) -> i32 {
    let max_transform_bits = if method < 4 {
        6
    } else if method > 4 {
        4
    } else {
        5
    };
    if histo_bits > max_transform_bits {
        max_transform_bits
    } else {
        histo_bits
    }
}

#[derive(Clone, Copy)]
struct CrunchSubConfig {
    lz77: i32,
    do_no_cache: bool,
}

#[derive(Clone)]
struct CrunchConfig {
    entropy_idx: usize,
    palette_sorting_type: PaletteSorting,
    sub_configs: Vec<CrunchSubConfig>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArgbContent {
    None,
    Argb,
    NearLossless,
    Palette,
}

struct Encoder<'a> {
    config: &'a Config,
    pic: &'a [u32],
    width: usize,
    height: usize,
    histo_bits: i32,
    predictor_transform_bits: i32,
    cross_color_transform_bits: i32,
    palette_size: usize,
    palette_sorted: Vec<u32>,
    palette: Vec<u32>,
    use_palette: bool,
    use_subtract_green: bool,
    use_predict: bool,
    use_cross_color: bool,
    cache_bits: i32,
    argb: Vec<u32>,
    argb_content: ArgbContent,
    current_width: usize,
    transform_mem_size: u64,
}

impl<'a> Encoder<'a> {
    /// `EncoderAnalyze`: (crunch configs, red_and_blue_always_zero).
    fn analyze(&mut self) -> (Vec<CrunchConfig>, bool) {
        let config = self.config;
        let method = config.method;
        let low_effort = method == 0;
        let (n, pal) = get_color_palette(self.pic, self.width, self.height);
        self.palette_size = n;
        let use_palette = self.palette_size <= MAX_PALETTE_SIZE;
        if use_palette {
            self.palette_sorted = pal;
        } else {
            self.palette_size = 0;
        }
        self.histo_bits = get_histo_bits(method, use_palette, self.width as u32, self.height as u32);
        let transform_bits = get_transform_bits(method, self.histo_bits);
        self.predictor_transform_bits = transform_bits;
        self.cross_color_transform_bits = transform_bits;
        let mut red_and_blue_always_zero = false;
        let mut configs: Vec<CrunchConfig> = Vec::new();
        let n_lz77s;
        let mut do_no_cache = false;
        if low_effort {
            configs.push(CrunchConfig {
                entropy_idx: if use_palette { K_PALETTE } else { K_SPATIAL_SUB_GREEN },
                palette_sorting_type: if use_palette { PaletteSorting::SortedDefault } else { PaletteSorting::Unused },
                sub_configs: Vec::new(),
            });
            n_lz77s = 1;
        } else {
            n_lz77s = if self.palette_size > 0 && self.palette_size <= 16 { 2 } else { 1 };
            let (min_entropy_ix, rb_zero) =
                analyze_entropy(self.pic, self.width, self.height, use_palette, self.palette_size, transform_bits);
            red_and_blue_always_zero = rb_zero;
            if method == 6 && config.quality == 100.0 {
                do_no_cache = true;
                for i in 0..K_NUM_ENTROPY_IX {
                    if (i != K_PALETTE && i != K_PALETTE_AND_SPATIAL) || use_palette {
                        if use_palette && (i == K_PALETTE || i == K_PALETTE_AND_SPATIAL) {
                            for s in [PaletteSorting::MinimizeDelta, PaletteSorting::ModifiedZeng] {
                                configs.push(CrunchConfig { entropy_idx: i, palette_sorting_type: s, sub_configs: Vec::new() });
                            }
                        } else {
                            configs.push(CrunchConfig { entropy_idx: i, palette_sorting_type: PaletteSorting::Unused, sub_configs: Vec::new() });
                        }
                    }
                }
            } else {
                configs.push(CrunchConfig {
                    entropy_idx: min_entropy_ix,
                    palette_sorting_type: if use_palette { PaletteSorting::MinimizeDelta } else { PaletteSorting::Unused },
                    sub_configs: Vec::new(),
                });
                if config.quality >= 75.0 && method == 5 {
                    do_no_cache = true;
                    if min_entropy_ix == K_PALETTE {
                        configs.push(CrunchConfig {
                            entropy_idx: K_PALETTE_AND_SPATIAL,
                            palette_sorting_type: PaletteSorting::MinimizeDelta,
                            sub_configs: Vec::new(),
                        });
                    }
                }
            }
        }
        for c in configs.iter_mut() {
            for j in 0..n_lz77s {
                c.sub_configs.push(CrunchSubConfig { lz77: if j == 0 { LZ77_STANDARD | LZ77_RLE } else { LZ77_BOX }, do_no_cache });
            }
        }
        (configs, red_and_blue_always_zero)
    }

    /// `AllocateTransformBuffer`: only the bookkeeping that decides whether `argb_content`
    /// survives (the C code resets it when it reallocates).
    fn allocate_transform_buffer(&mut self, width: usize, height: usize) {
        let image_size = (width * height) as u64;
        let argb_scratch_size: u64 = if self.use_predict { ((width + 1) * 2 + (width * 2 + 3) / 4) as u64 } else { 0 };
        let transform_data_size: u64 = if self.use_predict || self.use_cross_color {
            (sub_sample_size(width as u32, MIN_TRANSFORM_BITS as u32) as u64) * (sub_sample_size(height as u32, MIN_TRANSFORM_BITS as u32) as u64)
        } else {
            0
        };
        let max_alignment_in_words: u64 = (31 + 4 - 1) / 4;
        let mem_size = image_size + max_alignment_in_words + argb_scratch_size + max_alignment_in_words + transform_data_size;
        if self.transform_mem_size == 0 || mem_size > self.transform_mem_size {
            self.transform_mem_size = mem_size;
            self.argb_content = ArgbContent::None;
        }
        if self.argb.len() < width * height {
            self.argb.resize(width * height, 0);
        }
        self.current_width = width;
    }

    fn make_input_image_copy(&mut self) {
        self.allocate_transform_buffer(self.width, self.height);
        if self.argb_content == ArgbContent::Argb {
            return;
        }
        let n = self.width * self.height;
        self.argb[..n].copy_from_slice(&self.pic[..n]);
        self.argb_content = ArgbContent::Argb;
    }

    fn map_image_from_palette(&mut self) {
        let palette_size = self.palette_size;
        let xbits = if palette_size <= 4 {
            if palette_size <= 2 {
                3
            } else {
                2
            }
        } else if palette_size <= 16 {
            1
        } else {
            0
        };
        let w = sub_sample_size(self.width as u32, xbits as u32) as usize;
        self.allocate_transform_buffer(w, self.height);
        let mut dst = std::mem::take(&mut self.argb);
        apply_palette(self.pic, self.width, &mut dst, w, &self.palette[..palette_size], self.width, self.height, xbits);
        self.argb = dst;
        self.argb_content = ArgbContent::Palette;
    }
}

fn apply_palette(src: &[u32], src_stride: usize, dst: &mut [u32], dst_stride: usize, palette: &[u32], width: usize, height: usize, xbits: i32) {
    let palette_size = palette.len();
    let mut tmp_row = vec![0u8; width];
    let mut run = |index_of: &dyn Fn(u32) -> u32| {
        let mut prev_pix = palette[0];
        let mut prev_idx = 0u32;
        for y in 0..height {
            for x in 0..width {
                let pix = src[y * src_stride + x];
                if pix != prev_pix {
                    prev_idx = index_of(pix);
                    prev_pix = pix;
                }
                tmp_row[x] = prev_idx as u8;
            }
            bundle_color_map(&tmp_row, width, xbits, &mut dst[y * dst_stride..]);
        }
    };
    if palette_size < 4 {
        run(&|c| {
            if c == palette[0] {
                0
            } else if c == palette[1] {
                1
            } else if c == palette[2] {
                2
            } else {
                3
            }
        });
        return;
    }
    let hash0 = |c: u32| (c >> 8) & 0xff;
    let hash1 = |c: u32| (((c & 0x00ffffff) as u64).wrapping_mul(4222244071) as u32) >> (32 - 11);
    let hash2 = |c: u32| (((c & 0x00ffffff) as u64).wrapping_mul((1u64 << 31) - 1) as u32) >> (32 - 11);
    let hashes: [&dyn Fn(u32) -> u32; 3] = [&hash0, &hash1, &hash2];
    let mut buffer = vec![0xffffu16; 1 << 11];
    let mut found = 3;
    for (i, h) in hashes.iter().enumerate() {
        let mut use_lut = true;
        buffer.iter_mut().for_each(|b| *b = 0xffff);
        for (j, &p) in palette.iter().enumerate() {
            let ind = h(p) as usize;
            if buffer[ind] != 0xffff {
                use_lut = false;
                break;
            } else {
                buffer[ind] = j as u16;
            }
        }
        if use_lut {
            found = i;
            break;
        }
    }
    if found < 3 {
        let h = hashes[found];
        run(&|c| buffer[h(c) as usize] as u32);
    } else {
        let (sorted, idx_map) = prepare_map_to_palette(palette);
        run(&|c| idx_map[search_color_no_idx(&sorted, c, palette_size)]);
    }
}

// ---------------------------------------------------------------------------------------------
// Huffman code storage

fn get_huff_bit_lengths_and_codes(histos: &mut [Histogram]) -> Vec<HuffmanTreeCode> {
    let mut codes = Vec::with_capacity(5 * histos.len());
    for h in histos.iter() {
        for k in 0..5 {
            let n = if k == 0 {
                histogram_num_codes(h.palette_code_bits)
            } else if k == 4 {
                NUM_DISTANCE_CODES
            } else {
                256
            };
            codes.push(HuffmanTreeCode::new(n));
        }
    }
    for (i, h) in histos.iter_mut().enumerate() {
        let c = &mut codes[5 * i..5 * i + 5];
        create_huffman_tree(&mut h.literal, 15, &mut c[0]);
        create_huffman_tree(&mut h.red, 15, &mut c[1]);
        create_huffman_tree(&mut h.blue, 15, &mut c[2]);
        create_huffman_tree(&mut h.alpha, 15, &mut c[3]);
        create_huffman_tree(&mut h.distance, 15, &mut c[4]);
    }
    codes
}

fn store_huffman_tree_of_huffman_tree_to_bit_mask(bw: &mut BitWriter, code_length_bitdepth: &[u8]) {
    const STORAGE_ORDER: [usize; CODE_LENGTH_CODES] = [17, 18, 0, 1, 2, 3, 4, 5, 16, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let mut codes_to_store = CODE_LENGTH_CODES;
    while codes_to_store > 4 {
        if code_length_bitdepth[STORAGE_ORDER[codes_to_store - 1]] != 0 {
            break;
        }
        codes_to_store -= 1;
    }
    bw.put_bits((codes_to_store - 4) as u32, 4);
    for &o in STORAGE_ORDER.iter().take(codes_to_store) {
        bw.put_bits(code_length_bitdepth[o] as u32, 3);
    }
}

fn clear_huffman_tree_if_only_one_symbol(code: &mut HuffmanTreeCode) {
    let mut count = 0;
    for k in 0..code.num_symbols {
        if code.code_lengths[k] != 0 {
            count += 1;
            if count > 1 {
                return;
            }
        }
    }
    for k in 0..code.num_symbols {
        code.code_lengths[k] = 0;
        code.codes[k] = 0;
    }
}

fn store_huffman_tree_to_bit_mask(bw: &mut BitWriter, tokens: &[HuffmanTreeToken], code: &HuffmanTreeCode) {
    for t in tokens {
        let ix = t.code as usize;
        let extra_bits = t.extra_bits as u32;
        bw.put_bits(code.codes[ix] as u32, code.code_lengths[ix] as u32);
        match ix {
            16 => bw.put_bits(extra_bits, 2),
            17 => bw.put_bits(extra_bits, 3),
            18 => bw.put_bits(extra_bits, 7),
            _ => {}
        }
    }
}

fn store_full_huffman_code(bw: &mut BitWriter, tree: &HuffmanTreeCode) {
    let mut hc = HuffmanTreeCode::new(CODE_LENGTH_CODES);
    bw.put_bits(0, 1);
    let tokens = create_compressed_huffman_tree(tree);
    let num_tokens = tokens.len();
    {
        let mut histogram = [0u32; CODE_LENGTH_CODES];
        for t in &tokens {
            histogram[t.code as usize] += 1;
        }
        create_huffman_tree(&mut histogram, 7, &mut hc);
    }
    store_huffman_tree_of_huffman_tree_to_bit_mask(bw, &hc.code_lengths);
    clear_huffman_tree_if_only_one_symbol(&mut hc);
    let mut trailing_zero_bits = 0u32;
    let mut trimmed_length = num_tokens as i32;
    let mut i = num_tokens;
    while i > 0 {
        i -= 1;
        let ix = tokens[i].code as usize;
        if ix == 0 || ix == 17 || ix == 18 {
            trimmed_length -= 1;
            trailing_zero_bits += hc.code_lengths[ix] as u32;
            if ix == 17 {
                trailing_zero_bits += 3;
            } else if ix == 18 {
                trailing_zero_bits += 7;
            }
        } else {
            break;
        }
    }
    let write_trimmed_length = trimmed_length > 1 && trailing_zero_bits > 12;
    let length = if write_trimmed_length { trimmed_length as usize } else { num_tokens };
    bw.put_bits(write_trimmed_length as u32, 1);
    if write_trimmed_length {
        if trimmed_length == 2 {
            bw.put_bits(0, 3 + 2);
        } else {
            let nbits = bits_log2_floor((trimmed_length - 2) as u32);
            let nbitpairs = nbits / 2 + 1;
            bw.put_bits(nbitpairs - 1, 3);
            bw.put_bits((trimmed_length - 2) as u32, nbitpairs * 2);
        }
    }
    store_huffman_tree_to_bit_mask(bw, &tokens[..length], &hc);
}

fn store_huffman_code(bw: &mut BitWriter, code: &HuffmanTreeCode) {
    let mut count = 0;
    let mut symbols = [0usize; 2];
    let mut i = 0;
    while i < code.num_symbols && count < 3 {
        if code.code_lengths[i] != 0 {
            if count < 2 {
                symbols[count] = i;
            }
            count += 1;
        }
        i += 1;
    }
    if count == 0 {
        bw.put_bits(0x01, 4);
    } else if count <= 2 && symbols[0] < 256 && symbols[1] < 256 {
        bw.put_bits(1, 1);
        bw.put_bits((count - 1) as u32, 1);
        if symbols[0] <= 1 {
            bw.put_bits(0, 1);
            bw.put_bits(symbols[0] as u32, 1);
        } else {
            bw.put_bits(1, 1);
            bw.put_bits(symbols[0] as u32, 8);
        }
        if count == 2 {
            bw.put_bits(symbols[1] as u32, 8);
        }
    } else {
        store_full_huffman_code(bw, code);
    }
}

#[inline]
fn write_huffman_code(bw: &mut BitWriter, code: &HuffmanTreeCode, index: usize) {
    bw.put_bits(code.codes[index] as u32, code.code_lengths[index] as u32);
}

fn store_image_to_bit_mask(bw: &mut BitWriter, width: i32, histo_bits: i32, refs: &BackwardRefs, histogram_symbols: &[u32], codes: &[HuffmanTreeCode]) {
    let histo_xsize = if histo_bits != 0 { sub_sample_size(width as u32, histo_bits as u32) as i32 } else { 1 };
    let tile_mask: i32 = if histo_bits == 0 { 0 } else { -(1 << histo_bits) };
    let mut x = 0i32;
    let mut y = 0i32;
    let mut tile_x = x & tile_mask;
    let mut tile_y = y & tile_mask;
    let mut histogram_ix = ((histogram_symbols[0] >> 8) & 0xffff) as usize;
    let mut c = &codes[5 * histogram_ix..5 * histogram_ix + 5];
    for v in refs.iter() {
        if tile_x != (x & tile_mask) || tile_y != (y & tile_mask) {
            tile_x = x & tile_mask;
            tile_y = y & tile_mask;
            histogram_ix = ((histogram_symbols[((y >> histo_bits) * histo_xsize + (x >> histo_bits)) as usize] >> 8) & 0xffff) as usize;
            c = &codes[5 * histogram_ix..5 * histogram_ix + 5];
        }
        match v.mode {
            PixMode::Literal => {
                const ORDER: [u32; 4] = [1, 2, 0, 3];
                for k in 0..4 {
                    let code = ((v.argb_or_distance >> (ORDER[k] * 8)) & 0xff) as usize;
                    write_huffman_code(bw, &c[k], code);
                }
            }
            PixMode::CacheIdx => {
                let literal_ix = 256 + NUM_LENGTH_CODES + v.argb_or_distance as usize;
                write_huffman_code(bw, &c[0], literal_ix);
            }
            PixMode::Copy => {
                let (code, n_bits, bits) = prefix_encode(v.len as i32);
                let idx = 256 + code as usize;
                let depth = c[0].code_lengths[idx] as u32;
                let symbol = c[0].codes[idx] as u32;
                bw.put_bits(((bits as u32) << depth) | symbol, depth + n_bits as u32);
                let (code, n_bits, bits) = prefix_encode(v.argb_or_distance as i32);
                write_huffman_code(bw, &c[4], code as usize);
                bw.put_bits(bits as u32, n_bits as u32);
            }
        }
        x += v.len as i32;
        while x >= width {
            x -= width;
            y += 1;
        }
    }
}

fn new_refs() -> Vec<BackwardRefs> {
    vec![Vec::new(), Vec::new(), Vec::new()]
}

/// `EncodeImageNoHuffman`.
fn encode_image_no_huffman(bw: &mut BitWriter, argb: &[u32], width: i32, height: i32, quality: i32, low_effort: bool) {
    let mut hash_chain = HashChain::new((width * height).max(1) as usize);
    hash_chain_fill(&mut hash_chain, quality, argb, width, height, low_effort);
    let mut refs = new_refs();
    let mut cache_bits = 0;
    get_backward_references(width, height, argb, quality, false, LZ77_STANDARD | LZ77_RLE, cache_bits, false, &hash_chain, &mut refs, &mut cache_bits);
    let mut histos = vec![Histogram::zeroed(cache_bits)];
    histos[0].store_refs(&refs[0], None);
    let mut codes = get_huff_bit_lengths_and_codes(&mut histos);
    bw.put_bits(0, 1);
    for c in codes.iter_mut() {
        store_huffman_code(bw, c);
        clear_huffman_tree_if_only_one_symbol(c);
    }
    store_image_to_bit_mask(bw, width, 0, &refs[0], &[0], &codes);
}

/// `EncodeImageInternal`: returns nothing; `cache_bits` is updated.
#[allow(clippy::too_many_arguments)]
fn encode_image_internal(
    bw: &mut BitWriter,
    argb: &[u32],
    width: i32,
    height: i32,
    quality: i32,
    low_effort: bool,
    config: &CrunchConfig,
    cache_bits: &mut i32,
    histogram_bits_in: i32,
) {
    let histogram_image_xysize =
        (sub_sample_size(width as u32, histogram_bits_in as u32) * sub_sample_size(height as u32, histogram_bits_in as u32)) as usize;
    let bw_init = bw.clone();
    let mut bw_best = BitWriter::new();
    let mut bw_size_best = usize::MAX;
    let mut hash_chain = HashChain::new((width * height) as usize);
    hash_chain_fill(&mut hash_chain, quality, argb, width, height, low_effort);
    let cache_bits_init = if *cache_bits == 0 { MAX_COLOR_CACHE_BITS } else { *cache_bits };
    if config.sub_configs.len() > 1 || config.sub_configs[0].do_no_cache {
        bw_best = bw.clone();
    }
    let mut refs = new_refs();
    let mut histogram_argb = vec![0u32; histogram_image_xysize];
    for sub in &config.sub_configs {
        let mut cache_bits_best = 0;
        get_backward_references(width, height, argb, quality, low_effort, sub.lz77, cache_bits_init, sub.do_no_cache, &hash_chain, &mut refs, &mut cache_bits_best);
        let n_iter = if sub.do_no_cache { 2 } else { 1 };
        for i_cache in 0..n_iter {
            let cache_bits_tmp = if i_cache == 0 { cache_bits_best } else { 0 };
            let mut histogram_bits = histogram_bits_in;
            if i_cache == 1 && cache_bits_best == 0 {
                break;
            }
            bw.reset_to(&bw_init);
            let mut histos = histogram::get_histo_image_symbols(
                width,
                height,
                &refs[i_cache],
                quality,
                low_effort,
                histogram_bits,
                cache_bits_tmp,
                &mut histogram_argb,
            );
            let mut codes = get_huff_bit_lengths_and_codes(&mut histos);
            drop(histos);
            if cache_bits_tmp > 0 {
                bw.put_bits(1, 1);
                bw.put_bits(cache_bits_tmp as u32, 4);
            } else {
                bw.put_bits(0, 1);
            }
            let mut histogram_image_size: u32 = 0;
            for h in histogram_argb.iter_mut() {
                if *h >= histogram_image_size {
                    histogram_image_size = *h + 1;
                }
                *h <<= 8;
            }
            let write_histogram_image = histogram_image_size > 1;
            bw.put_bits(write_histogram_image as u32, 1);
            if write_histogram_image {
                histogram_bits = predictor::optimize_sampling(&mut histogram_argb, width, height, histogram_bits_in, MAX_HUFFMAN_BITS);
                bw.put_bits((histogram_bits - 2) as u32, 3);
                let hw = sub_sample_size(width as u32, histogram_bits as u32) as i32;
                let hh = sub_sample_size(height as u32, histogram_bits as u32) as i32;
                encode_image_no_huffman(bw, &histogram_argb[..(hw * hh) as usize], hw, hh, quality, low_effort);
            }
            for i in 0..5 * histogram_image_size as usize {
                store_huffman_code(bw, &codes[i]);
                clear_huffman_tree_if_only_one_symbol(&mut codes[i]);
            }
            store_image_to_bit_mask(bw, width, histogram_bits, &refs[i_cache], &histogram_argb, &codes);
            if bw.num_bytes() < bw_size_best {
                bw_size_best = bw.num_bytes();
                *cache_bits = cache_bits_tmp;
                std::mem::swap(bw, &mut bw_best);
            }
        }
    }
    std::mem::swap(bw, &mut bw_best);
}

/// `EncodeStreamHook` for the main thread (all crunch configs).
fn encode_stream_hook(enc: &mut Encoder, bw: &mut BitWriter, configs: &[CrunchConfig], red_and_blue_always_zero: bool) {
    let config = enc.config;
    let quality = config.quality as i32;
    let low_effort = config.method == 0;
    let width = enc.width;
    let height = enc.height;
    let mut best_size = usize::MAX;
    let bw_init = bw.clone();
    let mut bw_best = BitWriter::new();
    if configs.len() > 1 {
        bw_best = bw.clone();
    }
    for cc in configs {
        let entropy_idx = cc.entropy_idx;
        enc.use_palette = entropy_idx == K_PALETTE || entropy_idx == K_PALETTE_AND_SPATIAL;
        enc.use_subtract_green = entropy_idx == K_SUB_GREEN || entropy_idx == K_SPATIAL_SUB_GREEN;
        enc.use_predict = entropy_idx == K_SPATIAL || entropy_idx == K_SPATIAL_SUB_GREEN || entropy_idx == K_PALETTE_AND_SPATIAL;
        enc.use_cross_color = if low_effort || enc.use_palette { false } else if red_and_blue_always_zero { false } else { enc.use_predict };
        enc.cache_bits = 0;

        let use_near_lossless = config.near_lossless < 100 && !enc.use_palette && !enc.use_predict;
        if use_near_lossless {
            enc.allocate_transform_buffer(width, height);
            if enc.argb_content != ArgbContent::NearLossless {
                let nl = predictor::apply_near_lossless(width, height, enc.pic, config.near_lossless);
                enc.argb[..width * height].copy_from_slice(&nl);
            }
            enc.argb_content = ArgbContent::NearLossless;
        } else {
            enc.argb_content = ArgbContent::None;
        }

        if enc.use_palette {
            let prev = enc.palette.clone();
            enc.palette = palette_sort(cc.palette_sorting_type, enc.pic, width, height, &enc.palette_sorted[..enc.palette_size], &prev);
            // EncodePalette
            let palette_size = enc.palette_size;
            let pal = &enc.palette;
            let encoded_palette_size = if pal[palette_size - 1] == 0 && palette_size > 17 { palette_size - 1 } else { palette_size };
            bw.put_bits(1, 1);
            bw.put_bits(3, 2); // COLOR_INDEXING_TRANSFORM
            bw.put_bits((encoded_palette_size - 1) as u32, 8);
            let mut tmp = vec![0u32; encoded_palette_size];
            for i in (1..encoded_palette_size).rev() {
                tmp[i] = sub_pixels(pal[i], pal[i - 1]);
            }
            tmp[0] = pal[0];
            encode_image_no_huffman(bw, &tmp, encoded_palette_size as i32, 1, 20, low_effort);
            enc.map_image_from_palette();
            if enc.palette_size < (1 << MAX_COLOR_CACHE_BITS) {
                enc.cache_bits = bits_log2_floor(enc.palette_size as u32) as i32 + 1;
            }
        }
        if enc.argb_content != ArgbContent::NearLossless && enc.argb_content != ArgbContent::Palette {
            enc.make_input_image_copy();
        }
        let cw = enc.current_width;

        if enc.use_subtract_green {
            bw.put_bits(1, 1);
            bw.put_bits(2, 2); // SUBTRACT_GREEN_TRANSFORM
            subtract_green_from_blue_and_red(&mut enc.argb[..cw * height]);
        }

        if enc.use_predict {
            let near_lossless_strength = if enc.use_palette { 100 } else { config.near_lossless };
            let max_bits = clamp_bits(cw as u32, height as u32, enc.predictor_transform_bits, MIN_TRANSFORM_BITS, MAX_TRANSFORM_BITS, MAX_PREDICTOR_IMAGE_SIZE);
            let min_bits = clamp_bits(
                cw as u32,
                height as u32,
                max_bits - 2 * if config.method > 4 { config.method - 4 } else { 0 },
                MIN_TRANSFORM_BITS,
                MAX_TRANSFORM_BITS,
                MAX_PREDICTOR_IMAGE_SIZE,
            );
            let (best_bits, image) = predictor::residual_image(
                cw,
                height,
                min_bits,
                max_bits,
                low_effort,
                &mut enc.argb[..cw * height],
                near_lossless_strength,
                config.exact,
                enc.use_subtract_green,
            );
            bw.put_bits(1, 1);
            bw.put_bits(0, 2); // PREDICTOR_TRANSFORM
            bw.put_bits((best_bits - MIN_TRANSFORM_BITS) as u32, NUM_TRANSFORM_BITS as u32);
            let tw = sub_sample_size(cw as u32, best_bits as u32) as i32;
            let th = sub_sample_size(height as u32, best_bits as u32) as i32;
            encode_image_no_huffman(bw, &image[..(tw * th) as usize], tw, th, quality, low_effort);
        }

        if enc.use_cross_color {
            let (best_bits, image) = predictor::color_space_transform(cw, height, enc.cross_color_transform_bits, quality, &mut enc.argb[..cw * height]);
            bw.put_bits(1, 1);
            bw.put_bits(1, 2); // CROSS_COLOR_TRANSFORM
            bw.put_bits((best_bits - MIN_TRANSFORM_BITS) as u32, NUM_TRANSFORM_BITS as u32);
            let tw = sub_sample_size(cw as u32, best_bits as u32) as i32;
            let th = sub_sample_size(height as u32, best_bits as u32) as i32;
            encode_image_no_huffman(bw, &image[..(tw * th) as usize], tw, th, quality, low_effort);
        }

        bw.put_bits(0, 1); // no more transforms

        let argb = enc.argb[..cw * height].to_vec();
        let mut cache_bits = enc.cache_bits;
        encode_image_internal(bw, &argb, cw as i32, height as i32, quality, low_effort, cc, &mut cache_bits, enc.histo_bits);
        enc.cache_bits = cache_bits;

        if bw.num_bytes() < best_size {
            best_size = bw.num_bytes();
            std::mem::swap(bw, &mut bw_best);
        }
        if configs.len() > 1 {
            bw.reset_to(&bw_init);
        }
    }
    std::mem::swap(&mut bw_best, bw);
}

fn validate(config: &Config, argb: &[u32], width: usize, height: usize) -> Result<(), EncodeError> {
    if !(0.0..=100.0).contains(&config.quality) || config.method < 0 || config.method > 6 || config.near_lossless < 0 || config.near_lossless > 100 {
        return Err(EncodeError::InvalidConfiguration);
    }
    if width == 0 || height == 0 || width > WEBP_MAX_DIMENSION || height > WEBP_MAX_DIMENSION {
        return Err(EncodeError::BadDimension);
    }
    if argb.len() < width * height {
        return Err(EncodeError::BadInput);
    }
    Ok(())
}

fn encode_stream_into(config: &Config, argb: &[u32], width: usize, height: usize, bw: &mut BitWriter) {
    let mut enc = Encoder {
        config,
        pic: &argb[..width * height],
        width,
        height,
        histo_bits: 0,
        predictor_transform_bits: 0,
        cross_color_transform_bits: 0,
        palette_size: 0,
        palette_sorted: Vec::new(),
        palette: vec![0; MAX_PALETTE_SIZE],
        use_palette: false,
        use_subtract_green: false,
        use_predict: false,
        use_cross_color: false,
        cache_bits: 0,
        argb: Vec::new(),
        argb_content: ArgbContent::None,
        current_width: 0,
        transform_mem_size: 0,
    };
    let (configs, rb_zero) = enc.analyze();
    encode_stream_hook(&mut enc, bw, &configs, rb_zero);
}

/// `VP8LEncodeStream` on an empty `VP8LBitWriter`, then `VP8LBitWriterFinish`. `argb` holds
/// `width * height` pixels (0xAARRGGBB), row by row.
pub fn encode_stream(config: &Config, argb: &[u32], width: usize, height: usize) -> Result<Vec<u8>, EncodeError> {
    validate(config, argb, width, height)?;
    let mut bw = BitWriter::new();
    encode_stream_into(config, argb, width, height, &mut bw);
    Ok(bw.finish())
}

/// `WebPEncode` with `config.lossless = 1` on an ARGB picture: the bytes given to the writer
/// (`RIFF` header, `VP8L` chunk with signature byte, pad byte). Transparent pixels are replaced
/// by 0x00000000 unless `config.exact` (`WebPReplaceTransparentPixels`).
pub fn encode_image(config: &Config, argb: &[u32], width: usize, height: usize) -> Result<Vec<u8>, EncodeError> {
    validate(config, argb, width, height)?;
    let mut pic: Vec<u32> = argb[..width * height].to_vec();
    if !config.exact {
        for p in pic.iter_mut() {
            if (*p >> 24) == 0 {
                *p = 0;
            }
        }
    }
    let mut bw = BitWriter::new();
    bw.put_bits((width - 1) as u32, 14);
    bw.put_bits((height - 1) as u32, 14);
    let has_alpha = pic.iter().any(|&p| (p >> 24) != 0xff);
    bw.put_bits(has_alpha as u32, 1);
    bw.put_bits(0, 3);
    encode_stream_into(config, &pic, width, height, &mut bw);
    let data = bw.finish();
    let vp8l_size = 1 + data.len();
    let pad = vp8l_size & 1;
    let riff_size = 4 + 8 + vp8l_size + pad;
    let mut out = Vec::with_capacity(8 + riff_size);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(riff_size as u32).to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(b"VP8L");
    out.extend_from_slice(&(vp8l_size as u32).to_le_bytes());
    out.push(0x2f);
    out.extend_from_slice(&data);
    if pad == 1 {
        out.push(0);
    }
    Ok(out)
}
