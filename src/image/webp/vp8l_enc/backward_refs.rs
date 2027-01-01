//! Port of libwebp 1.6.0 `src/enc/backward_references_enc.c` and
//! `src/enc/backward_references_cost_enc.c`, plus `src/utils/color_cache_utils.h`.
//! The block lists of `VP8LBackwardRefs` are plain vectors here (the blocks do not influence
//! the output).

use super::dsp::*;
use super::histogram::{histogram_estimate_bits, histogram_num_codes, Histogram};

pub const MAX_COLOR_CACHE_BITS: i32 = 10;
const HASH_BITS: u32 = 18;
const HASH_SIZE: usize = 1 << HASH_BITS;
const MAX_LENGTH_BITS: u32 = 12;
const WINDOW_SIZE_BITS: u32 = 20;
pub const MAX_LENGTH: i32 = (1 << MAX_LENGTH_BITS) - 1;
const WINDOW_SIZE: i32 = (1 << WINDOW_SIZE_BITS) - 120;
const MIN_LENGTH: i32 = 4;

pub const LZ77_STANDARD: i32 = 1;
pub const LZ77_RLE: i32 = 2;
pub const LZ77_BOX: i32 = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PixMode {
    Literal,
    CacheIdx,
    Copy,
}

#[derive(Clone, Copy, Debug)]
pub struct PixOrCopy {
    pub mode: PixMode,
    pub len: u16,
    pub argb_or_distance: u32,
}

impl PixOrCopy {
    #[inline]
    pub fn copy(distance: u32, len: u16) -> PixOrCopy {
        PixOrCopy { mode: PixMode::Copy, len, argb_or_distance: distance }
    }
    #[inline]
    pub fn cache_idx(idx: u32) -> PixOrCopy {
        PixOrCopy { mode: PixMode::CacheIdx, len: 1, argb_or_distance: idx }
    }
    #[inline]
    pub fn literal(argb: u32) -> PixOrCopy {
        PixOrCopy { mode: PixMode::Literal, len: 1, argb_or_distance: argb }
    }
}

pub type BackwardRefs = Vec<PixOrCopy>;

// ---------------------------------------------------------------------------------------------
// Color cache

const HASH_MUL: u32 = 0x1e35a7bd;

#[inline]
pub fn hash_pix(argb: u32, shift: u32) -> u32 {
    argb.wrapping_mul(HASH_MUL) >> shift
}

pub struct ColorCache {
    pub colors: Vec<u32>,
    pub hash_shift: u32,
}

impl ColorCache {
    pub fn new(hash_bits: i32) -> ColorCache {
        ColorCache { colors: vec![0; 1 << hash_bits], hash_shift: (32 - hash_bits) as u32 }
    }
    #[inline]
    pub fn insert(&mut self, argb: u32) {
        let key = hash_pix(argb, self.hash_shift);
        self.colors[key as usize] = argb;
    }
    #[inline]
    pub fn get_index(&self, argb: u32) -> u32 {
        hash_pix(argb, self.hash_shift)
    }
    #[inline]
    pub fn contains(&self, argb: u32) -> i32 {
        let key = hash_pix(argb, self.hash_shift);
        if self.colors[key as usize] == argb {
            key as i32
        } else {
            -1
        }
    }
}

// ---------------------------------------------------------------------------------------------

const PLANE_TO_CODE_LUT: [u8; 128] = [
    96, 73, 55, 39, 23, 13, 5, 1, 255, 255, 255, 255, 255, 255, 255, 255, 101, 78, 58, 42, 26, 16, 8, 2, 0, 3, 9, 17,
    27, 43, 59, 79, 102, 86, 62, 46, 32, 20, 10, 6, 4, 7, 11, 21, 33, 47, 63, 87, 105, 90, 70, 52, 37, 28, 18, 14, 12,
    15, 19, 29, 38, 53, 71, 91, 110, 99, 82, 66, 48, 35, 30, 24, 22, 25, 31, 36, 49, 67, 83, 100, 115, 108, 94, 76, 64,
    50, 44, 40, 34, 41, 45, 51, 65, 77, 95, 109, 118, 113, 103, 92, 80, 68, 60, 56, 54, 57, 61, 69, 81, 93, 104, 114,
    119, 116, 111, 106, 97, 88, 84, 74, 72, 75, 85, 89, 98, 107, 112, 117,
];

pub fn distance_to_plane_code(xsize: i32, dist: i32) -> i32 {
    let yoffset = dist / xsize;
    let xoffset = dist - yoffset * xsize;
    if xoffset <= 8 && yoffset < 8 {
        PLANE_TO_CODE_LUT[(yoffset * 16 + 8 - xoffset) as usize] as i32 + 1
    } else if xoffset > xsize - 8 && yoffset < 7 {
        PLANE_TO_CODE_LUT[((yoffset + 1) * 16 + 8 + (xsize - xoffset)) as usize] as i32 + 1
    } else {
        dist + 120
    }
}

#[inline]
fn find_match_length(argb: &[u32], p1: usize, p2: usize, best_len_match: usize, max_limit: usize) -> usize {
    if argb[p1 + best_len_match] != argb[p2 + best_len_match] {
        return 0;
    }
    vector_mismatch(&argb[p1..], &argb[p2..], max_limit)
}

// ---------------------------------------------------------------------------------------------
// Hash chain

pub struct HashChain {
    pub offset_length: Vec<u32>,
}

impl HashChain {
    pub fn new(size: usize) -> HashChain {
        HashChain { offset_length: vec![0; size] }
    }
    #[inline]
    pub fn find_offset(&self, pos: usize) -> i32 {
        (self.offset_length[pos] >> MAX_LENGTH_BITS) as i32
    }
    #[inline]
    pub fn find_length(&self, pos: usize) -> i32 {
        (self.offset_length[pos] & ((1 << MAX_LENGTH_BITS) - 1)) as i32
    }
}

#[inline]
fn get_pix_pair_hash64(a0: u32, a1: u32) -> u32 {
    let mut key = a1.wrapping_mul(0xc6a4a793);
    key = key.wrapping_add(a0.wrapping_mul(0x5bd1e996));
    key >> (32 - HASH_BITS)
}

fn get_max_iters_for_quality(quality: i32) -> i32 {
    8 + (quality * quality) / 128
}

fn get_window_size_for_hash_chain(quality: i32, xsize: i32) -> i32 {
    let max_window_size = if quality > 75 {
        WINDOW_SIZE
    } else if quality > 50 {
        xsize << 8
    } else if quality > 25 {
        xsize << 6
    } else {
        xsize << 4
    };
    if max_window_size > WINDOW_SIZE {
        WINDOW_SIZE
    } else {
        max_window_size
    }
}

#[inline]
fn max_find_copy_length(len: i32) -> i32 {
    if len < MAX_LENGTH {
        len
    } else {
        MAX_LENGTH
    }
}

/// `VP8LHashChainFill`.
pub fn hash_chain_fill(p: &mut HashChain, quality: i32, argb: &[u32], xsize: i32, ysize: i32, low_effort: bool) {
    let size = (xsize * ysize) as usize;
    let iter_max = get_max_iters_for_quality(quality);
    let window_size = get_window_size_for_hash_chain(quality, xsize) as u32;
    if size <= 2 {
        p.offset_length[0] = 0;
        p.offset_length[size - 1] = 0;
        return;
    }
    let mut hash_to_first_index = vec![-1i32; HASH_SIZE];
    // The chain is stored temporarily in offset_length (as int32).
    let mut chain = vec![0i32; size];
    let mut argb_comp = argb[0] == argb[1];
    let mut pos: usize = 0;
    while pos < size - 2 {
        let argb_comp_next = argb[pos + 1] == argb[pos + 2];
        if argb_comp && argb_comp_next {
            let mut len: u32 = 1;
            let tmp0 = argb[pos];
            while pos + (len as usize) + 2 < size && argb[pos + len as usize + 2] == argb[pos] {
                len += 1;
            }
            if len > MAX_LENGTH as u32 {
                for c in chain.iter_mut().skip(pos).take((len - MAX_LENGTH as u32) as usize) {
                    *c = -1;
                }
                pos += (len - MAX_LENGTH as u32) as usize;
                len = MAX_LENGTH as u32;
            }
            while len != 0 {
                let tmp1 = len;
                len -= 1;
                let hash_code = get_pix_pair_hash64(tmp0, tmp1) as usize;
                chain[pos] = hash_to_first_index[hash_code];
                hash_to_first_index[hash_code] = pos as i32;
                pos += 1;
            }
            argb_comp = false;
        } else {
            let hash_code = get_pix_pair_hash64(argb[pos], argb[pos + 1]) as usize;
            chain[pos] = hash_to_first_index[hash_code];
            hash_to_first_index[hash_code] = pos as i32;
            pos += 1;
            argb_comp = argb_comp_next;
        }
    }
    chain[pos] = hash_to_first_index[get_pix_pair_hash64(argb[pos], argb[pos + 1]) as usize];
    drop(hash_to_first_index);

    let ol = &mut p.offset_length;
    ol[0] = 0;
    ol[size - 1] = 0;
    let mut base_position: u32 = (size - 2) as u32;
    while base_position > 0 {
        let max_len = max_find_copy_length((size - 1 - base_position as usize) as i32) as usize;
        let bp = base_position as usize;
        let mut iter = iter_max;
        let mut best_length: usize = 0;
        let mut best_distance: u32 = 0;
        let min_pos: i32 = if base_position > window_size { (base_position - window_size) as i32 } else { 0 };
        let length_max = if max_len < 256 { max_len } else { 256 };
        let mut pos: i32 = chain[bp];
        if !low_effort {
            if base_position >= xsize as u32 {
                let curr_length = find_match_length(argb, bp - xsize as usize, bp, best_length, max_len);
                if curr_length > best_length {
                    best_length = curr_length;
                    best_distance = xsize as u32;
                }
                iter -= 1;
            }
            let curr_length = find_match_length(argb, bp - 1, bp, best_length, max_len);
            if curr_length > best_length {
                best_length = curr_length;
                best_distance = 1;
            }
            iter -= 1;
            if best_length == MAX_LENGTH as usize {
                pos = min_pos - 1;
            }
        }
        let mut best_argb = argb[bp + best_length];
        while pos >= min_pos {
            iter -= 1;
            if iter == 0 {
                break;
            }
            let pu = pos as usize;
            if argb[pu + best_length] != best_argb {
                pos = chain[pu];
                continue;
            }
            let curr_length = vector_mismatch(&argb[pu..], &argb[bp..], max_len);
            if best_length < curr_length {
                best_length = curr_length;
                best_distance = base_position - pos as u32;
                best_argb = argb[bp + best_length];
                if best_length >= length_max {
                    break;
                }
            }
            pos = chain[pu];
        }
        let mut max_base_position = base_position;
        loop {
            ol[base_position as usize] = (best_distance << MAX_LENGTH_BITS) | best_length as u32;
            base_position -= 1;
            if best_distance == 0 || base_position == 0 {
                break;
            }
            if base_position < best_distance || argb[(base_position - best_distance) as usize] != argb[base_position as usize] {
                break;
            }
            if best_length == MAX_LENGTH as usize && best_distance != 1 && base_position + (MAX_LENGTH as u32) < max_base_position {
                break;
            }
            if best_length < MAX_LENGTH as usize {
                best_length += 1;
                max_base_position = base_position;
            }
        }
    }
}

fn add_single_literal(pixel: u32, cache: &mut Option<ColorCache>, refs: &mut BackwardRefs) {
    let v = match cache {
        Some(cc) => {
            let key = cc.get_index(pixel);
            if cc.colors[key as usize] == pixel {
                PixOrCopy::cache_idx(key)
            } else {
                cc.colors[key as usize] = pixel;
                PixOrCopy::literal(pixel)
            }
        }
        None => PixOrCopy::literal(pixel),
    };
    refs.push(v);
}

fn backward_references_rle(xsize: i32, ysize: i32, argb: &[u32], cache_bits: i32, refs: &mut BackwardRefs) {
    let pix_count = (xsize * ysize) as usize;
    let mut cache = if cache_bits > 0 { Some(ColorCache::new(cache_bits)) } else { None };
    refs.clear();
    add_single_literal(argb[0], &mut cache, refs);
    let mut i = 1usize;
    let xs = xsize as usize;
    while i < pix_count {
        let max_len = max_find_copy_length((pix_count - i) as i32) as usize;
        let rle_len = find_match_length(argb, i, i - 1, 0, max_len);
        let prev_row_len = if i < xs { 0 } else { find_match_length(argb, i, i - xs, 0, max_len) };
        if rle_len >= prev_row_len && rle_len >= MIN_LENGTH as usize {
            refs.push(PixOrCopy::copy(1, rle_len as u16));
            i += rle_len;
        } else if prev_row_len >= MIN_LENGTH as usize {
            refs.push(PixOrCopy::copy(xsize as u32, prev_row_len as u16));
            if let Some(cc) = cache.as_mut() {
                for k in 0..prev_row_len {
                    cc.insert(argb[i + k]);
                }
            }
            i += prev_row_len;
        } else {
            add_single_literal(argb[i], &mut cache, refs);
            i += 1;
        }
    }
}

fn backward_references_lz77(xsize: i32, ysize: i32, argb: &[u32], cache_bits: i32, hash_chain: &HashChain, refs: &mut BackwardRefs) {
    let pix_count = (xsize * ysize) as i32;
    let mut cache = if cache_bits > 0 { Some(ColorCache::new(cache_bits)) } else { None };
    let mut i_last_check: i32 = -1;
    refs.clear();
    let mut i: i32 = 0;
    while i < pix_count {
        let offset = hash_chain.find_offset(i as usize);
        let mut len = hash_chain.find_length(i as usize);
        if len >= MIN_LENGTH {
            let len_ini = len;
            let mut max_reach = 0;
            let j_max = if i + len_ini >= pix_count { pix_count - 1 } else { i + len_ini };
            i_last_check = if i > i_last_check { i } else { i_last_check };
            let mut j = i_last_check + 1;
            while j <= j_max {
                let len_j = hash_chain.find_length(j as usize);
                let reach = j + if len_j >= MIN_LENGTH { len_j } else { 1 };
                if reach > max_reach {
                    len = j - i;
                    max_reach = reach;
                    if max_reach >= pix_count {
                        break;
                    }
                }
                j += 1;
            }
        } else {
            len = 1;
        }
        if len == 1 {
            add_single_literal(argb[i as usize], &mut cache, refs);
        } else {
            refs.push(PixOrCopy::copy(offset as u32, len as u16));
            if let Some(cc) = cache.as_mut() {
                for j in i..i + len {
                    cc.insert(argb[j as usize]);
                }
            }
        }
        i += len;
    }
}

const WINDOW_OFFSETS_SIZE_MAX: usize = 32;

fn backward_references_lz77_box(
    xsize: i32,
    ysize: i32,
    argb: &[u32],
    cache_bits: i32,
    hash_chain_best: &HashChain,
    hash_chain: &mut HashChain,
    refs: &mut BackwardRefs,
) {
    let pix_count = (xsize * ysize) as usize;
    let mut window_offsets = [0i32; WINDOW_OFFSETS_SIZE_MAX];
    let mut window_offsets_new = [0i32; WINDOW_OFFSETS_SIZE_MAX];
    let mut window_offsets_size = 0usize;
    let mut window_offsets_new_size = 0usize;
    let mut counts_ini = vec![0u16; pix_count];
    let mut best_offset_prev: i32 = -1;
    let mut best_length_prev: i32 = -1;

    // counts[i] counts how many times a pixel is repeated starting at position i.
    // (C writes counts_ini[pix_count - 1] = 1 through counts[1] with counts = counts_ini + i.)
    if pix_count >= 1 {
        counts_ini[pix_count - 1] = 1;
    }
    let mut i = pix_count as isize - 2;
    while i >= 0 {
        let iu = i as usize;
        if argb[iu] == argb[iu + 1] {
            let c1 = counts_ini[iu + 1];
            counts_ini[iu] = c1 + (c1 != MAX_LENGTH as u16) as u16;
        } else {
            counts_ini[iu] = 1;
        }
        i -= 1;
    }

    for y in 0..=6 {
        for x in -6..=6 {
            let offset = y * xsize + x;
            if offset <= 0 {
                continue;
            }
            let plane_code = distance_to_plane_code(xsize, offset) - 1;
            if plane_code >= WINDOW_OFFSETS_SIZE_MAX as i32 {
                continue;
            }
            window_offsets[plane_code as usize] = offset;
        }
    }
    for i in 0..WINDOW_OFFSETS_SIZE_MAX {
        if window_offsets[i] == 0 {
            continue;
        }
        window_offsets[window_offsets_size] = window_offsets[i];
        window_offsets_size += 1;
    }
    for i in 0..window_offsets_size {
        let mut is_reachable = false;
        let mut j = 0;
        while j < window_offsets_size && !is_reachable {
            is_reachable |= window_offsets[i] == window_offsets[j] + 1;
            j += 1;
        }
        if !is_reachable {
            window_offsets_new[window_offsets_new_size] = window_offsets[i];
            window_offsets_new_size += 1;
        }
    }

    hash_chain.offset_length[0] = 0;
    for i in 1..pix_count {
        let mut best_length = hash_chain_best.find_length(i);
        let mut best_offset: i32 = 0;
        let mut do_compute = true;
        if best_length >= MAX_LENGTH {
            best_offset = hash_chain_best.find_offset(i);
            for ind in 0..window_offsets_size {
                if best_offset == window_offsets[ind] {
                    do_compute = false;
                    break;
                }
            }
        }
        if do_compute {
            let use_prev = best_length_prev > 1 && best_length_prev < MAX_LENGTH;
            let num_ind = if use_prev { window_offsets_new_size } else { window_offsets_size };
            best_length = if use_prev { best_length_prev - 1 } else { 0 };
            best_offset = if use_prev { best_offset_prev } else { 0 };
            for ind in 0..num_ind {
                let mut curr_length: i32 = 0;
                let mut j = i as i32;
                let mut j_offset = if use_prev { i as i32 - window_offsets_new[ind] } else { i as i32 - window_offsets[ind] };
                if j_offset < 0 || argb[j_offset as usize] != argb[i] {
                    continue;
                }
                loop {
                    let counts_j_offset = counts_ini[j_offset as usize] as i32;
                    let counts_j = counts_ini[j as usize] as i32;
                    if counts_j_offset != counts_j {
                        curr_length += if counts_j_offset < counts_j { counts_j_offset } else { counts_j };
                        break;
                    }
                    curr_length += counts_j_offset;
                    j_offset += counts_j_offset;
                    j += counts_j_offset;
                    if !(curr_length <= MAX_LENGTH && (j as usize) < pix_count && argb[j_offset as usize] == argb[j as usize]) {
                        break;
                    }
                }
                if best_length < curr_length {
                    best_offset = if use_prev { window_offsets_new[ind] } else { window_offsets[ind] };
                    if curr_length >= MAX_LENGTH {
                        best_length = MAX_LENGTH;
                        break;
                    } else {
                        best_length = curr_length;
                    }
                }
            }
        }
        if best_length <= MIN_LENGTH {
            hash_chain.offset_length[i] = 0;
            best_offset_prev = 0;
            best_length_prev = 0;
        } else {
            hash_chain.offset_length[i] = ((best_offset as u32) << MAX_LENGTH_BITS) | best_length as u32;
            best_offset_prev = best_offset;
            best_length_prev = best_length;
        }
    }
    hash_chain.offset_length[0] = 0;
    backward_references_lz77(xsize, ysize, argb, cache_bits, hash_chain, refs);
}

fn backward_references_2d_locality(xsize: i32, refs: &mut BackwardRefs) {
    for v in refs.iter_mut() {
        if v.mode == PixMode::Copy {
            v.argb_or_distance = distance_to_plane_code(xsize, v.argb_or_distance as i32) as u32;
        }
    }
}

fn calculate_best_cache_size(argb: &[u32], quality: i32, refs: &BackwardRefs, best_cache_bits: &mut i32) {
    let cache_bits_max = if quality <= 25 { 0 } else { *best_cache_bits };
    if cache_bits_max == 0 {
        *best_cache_bits = 0;
        return;
    }
    let mut histos: Vec<Histogram> = (0..=cache_bits_max).map(Histogram::new).collect();
    let mut caches: Vec<ColorCache> = (0..=cache_bits_max).map(|i| ColorCache::new(if i == 0 { 0 } else { i })).collect();
    let mut p = 0usize;
    for v in refs.iter() {
        if v.mode == PixMode::Literal {
            let pix = argb[p];
            p += 1;
            let a = (pix >> 24) & 0xff;
            let r = (pix >> 16) & 0xff;
            let g = (pix >> 8) & 0xff;
            let b = pix & 0xff;
            let mut key = hash_pix(pix, (32 - cache_bits_max) as u32);
            histos[0].blue[b as usize] += 1;
            histos[0].literal[g as usize] += 1;
            histos[0].red[r as usize] += 1;
            histos[0].alpha[a as usize] += 1;
            let mut i = cache_bits_max;
            while i >= 1 {
                let iu = i as usize;
                if caches[iu].colors[key as usize] == pix {
                    histos[iu].literal[NUM_LITERAL_CODES + NUM_LENGTH_CODES + key as usize] += 1;
                } else {
                    caches[iu].colors[key as usize] = pix;
                    histos[iu].blue[b as usize] += 1;
                    histos[iu].literal[g as usize] += 1;
                    histos[iu].red[r as usize] += 1;
                    histos[iu].alpha[a as usize] += 1;
                }
                i -= 1;
                key >>= 1;
            }
        } else {
            let mut len = v.len as u32;
            let mut argb_prev = argb[p] ^ 0xffffffff;
            let (code, _, _) = prefix_encode(len as i32);
            for h in histos.iter_mut() {
                h.literal[NUM_LITERAL_CODES + code as usize] += 1;
            }
            loop {
                if argb[p] != argb_prev {
                    let mut key = hash_pix(argb[p], (32 - cache_bits_max) as u32);
                    let mut i = cache_bits_max;
                    while i >= 1 {
                        caches[i as usize].colors[key as usize] = argb[p];
                        i -= 1;
                        key >>= 1;
                    }
                    argb_prev = argb[p];
                }
                p += 1;
                len -= 1;
                if len == 0 {
                    break;
                }
            }
        }
    }
    let mut entropy_min = u64::MAX;
    for i in 0..=cache_bits_max {
        let entropy = histogram_estimate_bits(&histos[i as usize]);
        if i == 0 || entropy < entropy_min {
            entropy_min = entropy;
            *best_cache_bits = i;
        }
    }
}

fn backward_refs_with_local_cache(argb: &[u32], cache_bits: i32, refs: &mut BackwardRefs) {
    let mut pixel_index = 0usize;
    let mut cc = ColorCache::new(cache_bits);
    for v in refs.iter_mut() {
        if v.mode == PixMode::Literal {
            let lit = v.argb_or_distance;
            let ix = cc.contains(lit);
            if ix >= 0 {
                *v = PixOrCopy::cache_idx(ix as u32);
            } else {
                cc.insert(lit);
            }
            pixel_index += 1;
        } else {
            for _ in 0..v.len {
                cc.insert(argb[pixel_index]);
                pixel_index += 1;
            }
        }
    }
}

/// `VP8LGetBackwardReferences`. `refs` has 3 elements (the third is scratch, or the second
/// if `do_no_cache` is false).
#[allow(clippy::too_many_arguments)]
pub fn get_backward_references(
    width: i32,
    height: i32,
    argb: &[u32],
    quality: i32,
    low_effort: bool,
    lz77_types_to_try: i32,
    cache_bits_max: i32,
    do_no_cache: bool,
    hash_chain: &HashChain,
    refs: &mut [BackwardRefs],
    cache_bits_best: &mut i32,
) {
    if low_effort {
        *cache_bits_best = cache_bits_max;
        *cache_bits_best = 0;
        let mut r = std::mem::take(&mut refs[0]);
        backward_references_lz77(width, height, argb, 0, hash_chain, &mut r);
        backward_references_2d_locality(width, &mut r);
        refs[0] = r;
        return;
    }
    let tmp_i = if do_no_cache { 2 } else { 1 };
    let mut lz77_types_best = [0i32; 2];
    let mut bit_costs_best = [u64::MAX; 2];
    let mut hash_chain_box: Option<HashChain> = None;
    let mut histo = Histogram::new(MAX_COLOR_CACHE_BITS);
    let mut lz77_types = lz77_types_to_try;
    let mut lz77_type = 1;
    let mut bit_cost: u64 = 0;
    while lz77_types != 0 {
        if lz77_types & lz77_type != 0 {
            let mut refs_tmp = std::mem::take(&mut refs[tmp_i]);
            match lz77_type {
                LZ77_RLE => backward_references_rle(width, height, argb, 0, &mut refs_tmp),
                LZ77_STANDARD => backward_references_lz77(width, height, argb, 0, hash_chain, &mut refs_tmp),
                _ => {
                    let mut hb = HashChain::new((width * height) as usize);
                    backward_references_lz77_box(width, height, argb, 0, hash_chain, &mut hb, &mut refs_tmp);
                    hash_chain_box = Some(hb);
                }
            }
            let mut i: i32 = 1;
            while i >= 0 {
                let mut cache_bits = if i == 1 { 0 } else { cache_bits_max };
                if i == 1 && !do_no_cache {
                    i -= 1;
                    continue;
                }
                if i == 0 {
                    calculate_best_cache_size(argb, quality, &refs_tmp, &mut cache_bits);
                    if cache_bits > 0 {
                        backward_refs_with_local_cache(argb, cache_bits, &mut refs_tmp);
                    }
                }
                if i == 0 && do_no_cache && cache_bits == 0 {
                    // bit_cost computed at i == 1
                } else {
                    histo.create(&refs_tmp, cache_bits);
                    bit_cost = histogram_estimate_bits(&histo);
                }
                let iu = i as usize;
                if bit_cost < bit_costs_best[iu] {
                    if i == 1 {
                        refs[1] = refs_tmp.clone();
                    } else {
                        std::mem::swap(&mut refs_tmp, &mut refs[0]);
                    }
                    bit_costs_best[iu] = bit_cost;
                    lz77_types_best[iu] = lz77_type;
                    if i == 0 {
                        *cache_bits_best = cache_bits;
                    }
                }
                i -= 1;
            }
            refs[tmp_i] = refs_tmp;
        }
        lz77_types &= !lz77_type;
        lz77_type <<= 1;
    }

    let mut i: i32 = 1;
    while i >= 0 {
        if i == 1 && !do_no_cache {
            i -= 1;
            continue;
        }
        let iu = i as usize;
        if (lz77_types_best[iu] == LZ77_STANDARD || lz77_types_best[iu] == LZ77_BOX) && quality >= 25 {
            let hc: &HashChain = if lz77_types_best[iu] == LZ77_STANDARD { hash_chain } else { hash_chain_box.as_ref().unwrap() };
            let cache_bits = if i == 1 { 0 } else { *cache_bits_best };
            let mut refs_tmp = std::mem::take(&mut refs[tmp_i]);
            backward_references_trace_backwards(width, height, argb, cache_bits, hc, &refs[iu], &mut refs_tmp);
            histo.create(&refs_tmp, cache_bits);
            let bit_cost_trace = histogram_estimate_bits(&histo);
            if bit_cost_trace < bit_costs_best[iu] {
                std::mem::swap(&mut refs_tmp, &mut refs[iu]);
            }
            refs[tmp_i] = refs_tmp;
        }
        backward_references_2d_locality(width, &mut refs[iu]);
        if i == 1 && lz77_types_best[0] == lz77_types_best[1] && *cache_bits_best == 0 {
            refs[0] = refs[1].clone();
            break;
        }
        i -= 1;
    }
}

// ---------------------------------------------------------------------------------------------
// backward_references_cost_enc.c

struct CostModel {
    alpha: [u32; 256],
    red: [u32; 256],
    blue: [u32; 256],
    distance: [u32; NUM_DISTANCE_CODES],
    literal: Vec<u32>,
}

fn convert_population_count_table_to_bit_estimates(population_counts: &[u32], output: &mut [u32]) {
    let mut sum: u32 = 0;
    let mut nonzeros = 0;
    for &c in population_counts {
        sum = sum.wrapping_add(c);
        if c > 0 {
            nonzeros += 1;
        }
    }
    if nonzeros <= 1 {
        output.iter_mut().for_each(|o| *o = 0);
    } else {
        let logsum = fast_log2(sum);
        for (o, &c) in output.iter_mut().zip(population_counts) {
            *o = logsum.wrapping_sub(fast_log2(c));
        }
    }
}

fn cost_model_build(xsize: i32, cache_bits: i32, refs: &BackwardRefs) -> CostModel {
    let mut histo = Histogram::new(cache_bits);
    histo.store_refs(refs, Some(xsize));
    let n = histogram_num_codes(histo.palette_code_bits);
    let mut m = CostModel { alpha: [0; 256], red: [0; 256], blue: [0; 256], distance: [0; NUM_DISTANCE_CODES], literal: vec![0; n] };
    convert_population_count_table_to_bit_estimates(&histo.literal[..n], &mut m.literal);
    convert_population_count_table_to_bit_estimates(&histo.red, &mut m.red);
    convert_population_count_table_to_bit_estimates(&histo.blue, &mut m.blue);
    convert_population_count_table_to_bit_estimates(&histo.alpha, &mut m.alpha);
    convert_population_count_table_to_bit_estimates(&histo.distance, &mut m.distance);
    m
}

impl CostModel {
    #[inline]
    fn literal_cost(&self, v: u32) -> i64 {
        self.alpha[(v >> 24) as usize] as i64
            + self.red[((v >> 16) & 0xff) as usize] as i64
            + self.literal[((v >> 8) & 0xff) as usize] as i64
            + self.blue[(v & 0xff) as usize] as i64
    }
    #[inline]
    fn cache_cost(&self, idx: u32) -> i64 {
        self.literal[NUM_LITERAL_CODES + NUM_LENGTH_CODES + idx as usize] as i64
    }
    #[inline]
    fn length_cost(&self, length: u32) -> i64 {
        let (code, extra_bits) = prefix_encode_bits(length as i32);
        self.literal[NUM_LITERAL_CODES + code as usize] as i64 + ((extra_bits as i64) << LOG_2_PRECISION_BITS)
    }
    #[inline]
    fn distance_cost(&self, distance: u32) -> i64 {
        let (code, extra_bits) = prefix_encode_bits(distance as i32);
        self.distance[code as usize] as i64 + ((extra_bits as i64) << LOG_2_PRECISION_BITS)
    }
}

const COST_CACHE_INTERVAL_SIZE_MAX: i32 = 500;

#[derive(Clone, Copy)]
struct CostInterval {
    cost: i64,
    start: i32,
    end: i32,
    index: i32,
    previous: Option<usize>,
    next: Option<usize>,
}

#[derive(Clone, Copy)]
struct CostCacheInterval {
    cost: i64,
    start: i32,
    end: i32,
}

struct CostManager {
    head: Option<usize>,
    count: i32,
    cache_intervals: Vec<CostCacheInterval>,
    cost_cache: Vec<i64>,
    costs: Vec<i64>,
    dist_array: Vec<u16>,
    arena: Vec<CostInterval>,
    free: Vec<usize>,
}

impl CostManager {
    fn new(pix_count: usize, cost_model: &CostModel) -> CostManager {
        let cost_cache_size = if pix_count > MAX_LENGTH as usize { MAX_LENGTH as usize } else { pix_count };
        let mut cost_cache = vec![0i64; MAX_LENGTH as usize];
        for (i, c) in cost_cache.iter_mut().enumerate().take(cost_cache_size) {
            *c = cost_model.length_cost(i as u32);
        }
        let mut cache_intervals = Vec::new();
        let mut cur = CostCacheInterval { start: 0, end: 1, cost: cost_cache[0] };
        for i in 1..cost_cache_size {
            let cost_val = cost_cache[i];
            if cost_val != cur.cost {
                cache_intervals.push(cur);
                cur = CostCacheInterval { start: i as i32, end: 0, cost: cost_val };
            }
            cur.end = i as i32 + 1;
        }
        cache_intervals.push(cur);
        CostManager {
            head: None,
            count: 0,
            cache_intervals,
            cost_cache,
            costs: vec![i64::MAX; pix_count],
            dist_array: vec![0; pix_count],
            arena: Vec::new(),
            free: Vec::new(),
        }
    }

    #[inline]
    fn update_cost(&mut self, i: i32, position: i32, cost: i64) {
        let k = i - position;
        let iu = i as usize;
        if self.costs[iu] > cost {
            self.costs[iu] = cost;
            self.dist_array[iu] = (k + 1) as u16;
        }
    }

    fn update_cost_per_interval(&mut self, start: i32, end: i32, position: i32, cost: i64) {
        for i in start..end {
            self.update_cost(i, position, cost);
        }
    }

    fn connect(&mut self, prev: Option<usize>, next: Option<usize>) {
        match prev {
            Some(p) => self.arena[p].next = next,
            None => self.head = next,
        }
        if let Some(n) = next {
            self.arena[n].previous = prev;
        }
    }

    fn pop_interval(&mut self, interval: usize) {
        let (p, n) = (self.arena[interval].previous, self.arena[interval].next);
        self.connect(p, n);
        self.free.push(interval);
        self.count -= 1;
    }

    fn update_cost_at_index(&mut self, i: i32, do_clean_intervals: bool) {
        let mut current = self.head;
        while let Some(c) = current {
            if self.arena[c].start > i {
                break;
            }
            let next = self.arena[c].next;
            if self.arena[c].end <= i {
                if do_clean_intervals {
                    self.pop_interval(c);
                }
            } else {
                let (idx, cost) = (self.arena[c].index, self.arena[c].cost);
                self.update_cost(i, idx, cost);
            }
            current = next;
        }
    }

    fn position_orphan_interval(&mut self, current: usize, previous: Option<usize>) {
        let mut previous = if previous.is_none() { self.head } else { previous };
        let cs = self.arena[current].start;
        while let Some(p) = previous {
            if cs < self.arena[p].start {
                previous = self.arena[p].previous;
            } else {
                break;
            }
        }
        while let Some(p) = previous {
            match self.arena[p].next {
                Some(n) if self.arena[n].start < cs => previous = Some(n),
                _ => break,
            }
        }
        match previous {
            Some(p) => {
                let n = self.arena[p].next;
                self.connect(Some(current), n);
            }
            None => {
                let h = self.head;
                self.connect(Some(current), h);
            }
        }
        self.connect(previous, Some(current));
    }

    fn insert_interval(&mut self, interval_in: Option<usize>, cost: i64, position: i32, start: i32, end: i32) {
        if start >= end {
            return;
        }
        if self.count >= COST_CACHE_INTERVAL_SIZE_MAX {
            self.update_cost_per_interval(start, end, position, cost);
            return;
        }
        let iv = CostInterval { cost, index: position, start, end, previous: None, next: None };
        let id = match self.free.pop() {
            Some(id) => {
                self.arena[id] = iv;
                id
            }
            None => {
                self.arena.push(iv);
                self.arena.len() - 1
            }
        };
        self.position_orphan_interval(id, interval_in);
        self.count += 1;
    }

    fn push_interval(&mut self, distance_cost: i64, position: i32, len: i32) {
        let k_skip_distance = 10;
        if len < k_skip_distance {
            for j in position..position + len {
                let k = j - position;
                let cost_tmp = distance_cost + self.cost_cache[k as usize];
                let ju = j as usize;
                if self.costs[ju] > cost_tmp {
                    self.costs[ju] = cost_tmp;
                    self.dist_array[ju] = (k + 1) as u16;
                }
            }
            return;
        }
        let mut interval = self.head;
        let mut i = 0usize;
        while i < self.cache_intervals.len() && self.cache_intervals[i].start < len {
            let ci = self.cache_intervals[i];
            let mut start = position + ci.start;
            let end = position + if ci.end > len { len } else { ci.end };
            let cost = distance_cost + ci.cost;
            while let Some(iv) = interval {
                if self.arena[iv].start >= end {
                    break;
                }
                let interval_next = self.arena[iv].next;
                if start >= self.arena[iv].end {
                    interval = interval_next;
                    continue;
                }
                if cost >= self.arena[iv].cost {
                    let start_new = self.arena[iv].end;
                    let ivs = self.arena[iv].start;
                    self.insert_interval(Some(iv), cost, position, start, ivs);
                    start = start_new;
                    if start >= end {
                        break;
                    }
                    interval = interval_next;
                    continue;
                }
                if start <= self.arena[iv].start {
                    if self.arena[iv].end <= end {
                        self.pop_interval(iv);
                    } else {
                        self.arena[iv].start = end;
                        break;
                    }
                } else if end < self.arena[iv].end {
                    let end_original = self.arena[iv].end;
                    self.arena[iv].end = start;
                    let (c, idx) = (self.arena[iv].cost, self.arena[iv].index);
                    self.insert_interval(Some(iv), c, idx, end, end_original);
                    interval = self.arena[iv].next;
                    break;
                } else {
                    self.arena[iv].end = start;
                }
                interval = interval_next;
            }
            self.insert_interval(interval, cost, position, start, end);
            i += 1;
        }
    }
}

fn add_single_literal_with_cost_model(
    argb: &[u32],
    cache: &mut Option<ColorCache>,
    m: &CostModel,
    idx: usize,
    prev_cost: i64,
    costs: &mut [i64],
    dist_array: &mut [u16],
) {
    let mut cost_val = prev_cost;
    let color = argb[idx];
    let ix = match cache {
        Some(cc) => cc.contains(color),
        None => -1,
    };
    if ix >= 0 {
        cost_val += div_round(m.cache_cost(ix as u32) * 68, 100);
    } else {
        if let Some(cc) = cache.as_mut() {
            cc.insert(color);
        }
        cost_val += div_round(m.literal_cost(color) * 82, 100);
    }
    if costs[idx] > cost_val {
        costs[idx] = cost_val;
        dist_array[idx] = 1;
    }
}

fn hash_chain_distance_only(xsize: i32, ysize: i32, argb: &[u32], cache_bits: i32, hash_chain: &HashChain, refs: &BackwardRefs) -> Vec<u16> {
    let pix_count = (xsize * ysize) as usize;
    let mut cache = if cache_bits > 0 { Some(ColorCache::new(cache_bits)) } else { None };
    let cost_model = cost_model_build(xsize, cache_bits, refs);
    let mut cm = CostManager::new(pix_count, &cost_model);
    let mut offset_prev: i32 = -1;
    let mut len_prev: i32 = -1;
    let mut offset_cost: i64 = -1;
    let mut first_offset_is_constant: i32 = -1;
    let mut reach: i32 = 0;

    cm.dist_array[0] = 0;
    {
        let CostManager { costs, dist_array, .. } = &mut cm;
        add_single_literal_with_cost_model(argb, &mut cache, &cost_model, 0, 0, costs, dist_array);
    }
    for i in 1..pix_count as i32 {
        let prev_cost = cm.costs[i as usize - 1];
        let offset = hash_chain.find_offset(i as usize);
        let len = hash_chain.find_length(i as usize);
        {
            let CostManager { costs, dist_array, .. } = &mut cm;
            add_single_literal_with_cost_model(argb, &mut cache, &cost_model, i as usize, prev_cost, costs, dist_array);
        }
        if len >= 2 {
            if offset != offset_prev {
                let code = distance_to_plane_code(xsize, offset);
                offset_cost = cost_model.distance_cost(code as u32);
                first_offset_is_constant = 1;
                cm.push_interval(prev_cost + offset_cost, i, len);
            } else {
                if first_offset_is_constant != 0 {
                    reach = i - 1 + len_prev - 1;
                    first_offset_is_constant = 0;
                }
                if i + len - 1 > reach {
                    let mut len_j = 0;
                    let mut j = i;
                    while j <= reach {
                        let offset_j = hash_chain.find_offset((j + 1) as usize);
                        len_j = hash_chain.find_length((j + 1) as usize);
                        if offset_j != offset {
                            len_j = hash_chain.find_length(j as usize);
                            break;
                        }
                        j += 1;
                    }
                    cm.update_cost_at_index(j - 1, false);
                    cm.update_cost_at_index(j, false);
                    let c = cm.costs[(j - 1) as usize] + offset_cost;
                    cm.push_interval(c, j, len_j);
                    reach = j + len_j - 1;
                }
            }
        }
        cm.update_cost_at_index(i, true);
        offset_prev = offset;
        len_prev = len;
    }
    cm.dist_array
}

fn trace_backwards(dist_array: &[u16]) -> Vec<u16> {
    let mut path = Vec::new();
    let mut cur = dist_array.len() as isize - 1;
    while cur >= 0 {
        let k = dist_array[cur as usize];
        path.push(k);
        cur -= k as isize;
    }
    path.reverse();
    path
}

fn follow_chosen_path(argb: &[u32], cache_bits: i32, chosen_path: &[u16], hash_chain: &HashChain, refs: &mut BackwardRefs) {
    let mut cache = if cache_bits > 0 { Some(ColorCache::new(cache_bits)) } else { None };
    refs.clear();
    let mut i = 0usize;
    for &len in chosen_path {
        let len = len as usize;
        if len != 1 {
            let offset = hash_chain.find_offset(i);
            refs.push(PixOrCopy::copy(offset as u32, len as u16));
            if let Some(cc) = cache.as_mut() {
                for k in 0..len {
                    cc.insert(argb[i + k]);
                }
            }
            i += len;
        } else {
            let idx = match &cache {
                Some(cc) => cc.contains(argb[i]),
                None => -1,
            };
            let v = if idx >= 0 {
                PixOrCopy::cache_idx(idx as u32)
            } else {
                if let Some(cc) = cache.as_mut() {
                    cc.insert(argb[i]);
                }
                PixOrCopy::literal(argb[i])
            };
            refs.push(v);
            i += 1;
        }
    }
}

/// `VP8LBackwardReferencesTraceBackwards`.
pub fn backward_references_trace_backwards(
    xsize: i32,
    ysize: i32,
    argb: &[u32],
    cache_bits: i32,
    hash_chain: &HashChain,
    refs_src: &BackwardRefs,
    refs_dst: &mut BackwardRefs,
) {
    let dist_array = hash_chain_distance_only(xsize, ysize, argb, cache_bits, hash_chain, refs_src);
    let path = trace_backwards(&dist_array);
    follow_chosen_path(argb, cache_bits, &path, hash_chain, refs_dst);
}
