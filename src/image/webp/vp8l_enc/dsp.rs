//! Port of the C versions of the libwebp 1.6.0 lossless DSP functions that the encoder uses
//! (`src/dsp/lossless_enc.c`, `src/dsp/lossless.c`, `src/dsp/lossless_common.h`).

use super::tables::{LOG2_TABLE, PREFIX_CODE, PREFIX_EXTRA_VALUE, SLOG2_TABLE};

pub const LOG_2_PRECISION_BITS: u32 = 23;
const LOG_2_RECIPROCAL_FIXED_DOUBLE: f64 = 12102203.161561485379934310913085937500;
const LOG_2_RECIPROCAL_FIXED: u64 = 12102203;
const APPROX_LOG_WITH_CORRECTION_MAX: u32 = 65536;
const APPROX_LOG_MAX: u32 = 4096;

pub const ARGB_BLACK: u32 = 0xff000000;
pub const NUM_LITERAL_CODES: usize = 256;
pub const NUM_LENGTH_CODES: usize = 24;
pub const NUM_DISTANCE_CODES: usize = 40;
pub const CODE_LENGTH_CODES: usize = 19;
pub const MAX_PALETTE_SIZE: usize = 256;
pub const MIN_HUFFMAN_BITS: i32 = 2;
pub const NUM_HUFFMAN_BITS: i32 = 3;
pub const MIN_TRANSFORM_BITS: i32 = 2;
pub const NUM_TRANSFORM_BITS: i32 = 3;
pub const MAX_TRANSFORM_BITS: i32 = MIN_TRANSFORM_BITS + (1 << NUM_TRANSFORM_BITS) - 1;

#[inline]
pub fn bits_log2_floor(n: u32) -> u32 {
    31 ^ n.leading_zeros()
}

#[inline]
pub fn sub_sample_size(size: u32, bits: u32) -> u32 {
    (size + (1 << bits) - 1) >> bits
}

#[inline]
pub fn near_lossless_bits(q: i32) -> i32 {
    5 - q / 20
}

#[inline]
pub fn div_round(a: i64, b: i64) -> i64 {
    if (a < 0) == (b < 0) {
        (a + b / 2) / b
    } else {
        (a - b / 2) / b
    }
}

fn fast_slog2_slow(v: u32) -> u64 {
    if v < APPROX_LOG_WITH_CORRECTION_MAX {
        let orig_v = v as u64;
        let log_cnt = (bits_log2_floor(v) - 7) as u64;
        let y: u32 = 1 << log_cnt;
        let vv = v >> log_cnt;
        let correction = LOG_2_RECIPROCAL_FIXED * (orig_v & (y as u64 - 1));
        orig_v * (LOG2_TABLE[vv as usize] as u64 + (log_cnt << LOG_2_PRECISION_BITS)) + correction
    } else {
        (LOG_2_RECIPROCAL_FIXED_DOUBLE * v as f64 * (v as f64).ln() + 0.5) as u64
    }
}

fn fast_log2_slow(v: u32) -> u32 {
    if v < APPROX_LOG_WITH_CORRECTION_MAX {
        let orig_v = v;
        let log_cnt = bits_log2_floor(v) - 7;
        let y: u32 = 1 << log_cnt;
        let vv = v >> log_cnt;
        let mut log_2 = LOG2_TABLE[vv as usize].wrapping_add(log_cnt << LOG_2_PRECISION_BITS);
        if orig_v >= APPROX_LOG_MAX {
            let correction = LOG_2_RECIPROCAL_FIXED * (orig_v & (y - 1)) as u64;
            log_2 = log_2.wrapping_add(div_round(correction as i64, orig_v as i64) as u32);
        }
        log_2
    } else {
        (LOG_2_RECIPROCAL_FIXED_DOUBLE * (v as f64).ln() + 0.5) as u32
    }
}

#[inline]
pub fn fast_log2(v: u32) -> u32 {
    if v < 256 {
        LOG2_TABLE[v as usize]
    } else {
        fast_log2_slow(v)
    }
}

#[inline]
pub fn fast_slog2(v: u32) -> u64 {
    if v < 256 {
        SLOG2_TABLE[v as usize]
    } else {
        fast_slog2_slow(v)
    }
}

/// `VP8LPrefixEncodeBits`: (code, extra_bits).
#[inline]
pub fn prefix_encode_bits(distance: i32) -> (i32, i32) {
    if distance < 512 {
        let (c, e) = PREFIX_CODE[distance as usize];
        (c as i32, e as i32)
    } else {
        let d = distance - 1;
        let highest_bit = bits_log2_floor(d as u32) as i32;
        let second = (d >> (highest_bit - 1)) & 1;
        (2 * highest_bit + second, highest_bit - 1)
    }
}

/// `VP8LPrefixEncode`: (code, extra_bits, extra_bits_value).
#[inline]
pub fn prefix_encode(distance: i32) -> (i32, i32, i32) {
    if distance < 512 {
        let (c, e) = PREFIX_CODE[distance as usize];
        (c as i32, e as i32, PREFIX_EXTRA_VALUE[distance as usize] as i32)
    } else {
        let d = distance - 1;
        let highest_bit = bits_log2_floor(d as u32) as i32;
        let second = (d >> (highest_bit - 1)) & 1;
        let extra_bits = highest_bit - 1;
        (2 * highest_bit + second, extra_bits, d & ((1 << extra_bits) - 1))
    }
}

#[inline]
pub fn add_pixels(a: u32, b: u32) -> u32 {
    let ag = (a & 0xff00ff00).wrapping_add(b & 0xff00ff00);
    let rb = (a & 0x00ff00ff).wrapping_add(b & 0x00ff00ff);
    (ag & 0xff00ff00) | (rb & 0x00ff00ff)
}

#[inline]
pub fn sub_pixels(a: u32, b: u32) -> u32 {
    let ag = 0x00ff00ffu32.wrapping_add(a & 0xff00ff00).wrapping_sub(b & 0xff00ff00);
    let rb = 0xff00ff00u32.wrapping_add(a & 0x00ff00ff).wrapping_sub(b & 0x00ff00ff);
    (ag & 0xff00ff00) | (rb & 0x00ff00ff)
}

// ---------------------------------------------------------------------------------------------
// Entropy

#[derive(Clone, Copy, Default)]
pub struct BitEntropy {
    pub entropy: u64,
    pub sum: u32,
    pub nonzeros: i32,
    pub max_val: u32,
    pub nonzero_code: u32,
}

pub const NON_TRIVIAL_SYM: u16 = 0xffff;

impl BitEntropy {
    fn init() -> BitEntropy {
        BitEntropy { entropy: 0, sum: 0, nonzeros: 0, max_val: 0, nonzero_code: NON_TRIVIAL_SYM as u32 }
    }
}

#[derive(Clone, Copy, Default)]
pub struct Streaks {
    pub counts: [i32; 2],
    pub streaks: [[i32; 2]; 2],
}

pub fn combined_shannon_entropy(x: &[u32], y: &[u32]) -> u64 {
    let mut retval: u64 = 0;
    let mut sum_x: u32 = 0;
    let mut sum_xy: u32 = 0;
    for i in 0..256 {
        let xv = x[i];
        if xv != 0 {
            let xy = xv.wrapping_add(y[i]);
            sum_x = sum_x.wrapping_add(xv);
            retval = retval.wrapping_add(fast_slog2(xv));
            sum_xy = sum_xy.wrapping_add(xy);
            retval = retval.wrapping_add(fast_slog2(xy));
        } else if y[i] != 0 {
            sum_xy = sum_xy.wrapping_add(y[i]);
            retval = retval.wrapping_add(fast_slog2(y[i]));
        }
    }
    fast_slog2(sum_x).wrapping_add(fast_slog2(sum_xy)).wrapping_sub(retval)
}

pub fn shannon_entropy(x: &[u32]) -> u64 {
    let mut retval: u64 = 0;
    let mut sum_x: u32 = 0;
    for &v in x {
        if v != 0 {
            sum_x = sum_x.wrapping_add(v);
            retval = retval.wrapping_add(fast_slog2(v));
        }
    }
    fast_slog2(sum_x).wrapping_sub(retval)
}

pub fn bits_entropy_unrefined(array: &[u32]) -> BitEntropy {
    let mut e = BitEntropy::init();
    for (i, &v) in array.iter().enumerate() {
        if v != 0 {
            e.sum = e.sum.wrapping_add(v);
            e.nonzero_code = i as u32;
            e.nonzeros += 1;
            e.entropy = e.entropy.wrapping_add(fast_slog2(v));
            if e.max_val < v {
                e.max_val = v;
            }
        }
    }
    e.entropy = fast_slog2(e.sum).wrapping_sub(e.entropy);
    e
}

#[inline]
fn entropy_helper(val: u32, i: i32, val_prev: &mut u32, i_prev: &mut i32, be: &mut BitEntropy, st: &mut Streaks) {
    let streak = i - *i_prev;
    if *val_prev != 0 {
        be.sum = be.sum.wrapping_add(val_prev.wrapping_mul(streak as u32));
        be.nonzeros += streak;
        be.nonzero_code = *i_prev as u32;
        be.entropy = be.entropy.wrapping_add(fast_slog2(*val_prev).wrapping_mul(streak as u64));
        if be.max_val < *val_prev {
            be.max_val = *val_prev;
        }
    }
    let nz = (*val_prev != 0) as usize;
    let long = (streak > 3) as usize;
    st.counts[nz] += long as i32;
    st.streaks[nz][long] += streak;
    *val_prev = val;
    *i_prev = i;
}

pub fn get_entropy_unrefined(x: &[u32]) -> (BitEntropy, Streaks) {
    let mut st = Streaks::default();
    let mut be = BitEntropy::init();
    let mut i_prev = 0i32;
    let mut x_prev = x[0];
    let length = x.len() as i32;
    for i in 1..length {
        let v = x[i as usize];
        if v != x_prev {
            entropy_helper(v, i, &mut x_prev, &mut i_prev, &mut be, &mut st);
        }
    }
    entropy_helper(0, length, &mut x_prev, &mut i_prev, &mut be, &mut st);
    be.entropy = fast_slog2(be.sum).wrapping_sub(be.entropy);
    (be, st)
}

pub fn get_combined_entropy_unrefined(x: &[u32], y: &[u32]) -> (BitEntropy, Streaks) {
    let mut st = Streaks::default();
    let mut be = BitEntropy::init();
    let mut i_prev = 0i32;
    let mut xy_prev = x[0].wrapping_add(y[0]);
    let length = x.len() as i32;
    for i in 1..length {
        let xy = x[i as usize].wrapping_add(y[i as usize]);
        if xy != xy_prev {
            entropy_helper(xy, i, &mut xy_prev, &mut i_prev, &mut be, &mut st);
        }
    }
    entropy_helper(0, length, &mut xy_prev, &mut i_prev, &mut be, &mut st);
    be.entropy = fast_slog2(be.sum).wrapping_sub(be.entropy);
    (be, st)
}

pub fn extra_cost(population: &[u32]) -> u32 {
    let length = population.len();
    let mut cost = population[4].wrapping_add(population[5]);
    let mut i = 2;
    while i < length / 2 - 1 {
        cost = cost.wrapping_add((i as u32).wrapping_mul(population[2 * i + 2].wrapping_add(population[2 * i + 3])));
        i += 1;
    }
    cost
}

// ---------------------------------------------------------------------------------------------
// Transforms

pub fn subtract_green_from_blue_and_red(data: &mut [u32]) {
    for p in data.iter_mut() {
        let argb = *p;
        let green = (argb >> 8) & 0xff;
        let new_r = (((argb >> 16) & 0xff).wrapping_sub(green)) & 0xff;
        let new_b = ((argb & 0xff).wrapping_sub(green)) & 0xff;
        *p = (argb & 0xff00ff00) | (new_r << 16) | new_b;
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Multipliers {
    pub green_to_red: u8,
    pub green_to_blue: u8,
    pub red_to_blue: u8,
}

#[inline]
fn color_transform_delta(color_pred: i8, color: i8) -> i32 {
    (color_pred as i32 * color as i32) >> 5
}

pub fn transform_color(m: &Multipliers, data: &mut [u32]) {
    for p in data.iter_mut() {
        let argb = *p;
        let green = (argb >> 8) as u8 as i8;
        let red = (argb >> 16) as u8 as i8;
        let mut new_red = (red as i32) & 0xff;
        let mut new_blue = (argb & 0xff) as i32;
        new_red -= color_transform_delta(m.green_to_red as i8, green);
        new_red &= 0xff;
        new_blue -= color_transform_delta(m.green_to_blue as i8, green);
        new_blue -= color_transform_delta(m.red_to_blue as i8, red);
        new_blue &= 0xff;
        *p = (argb & 0xff00ff00) | ((new_red as u32) << 16) | new_blue as u32;
    }
}

#[inline]
fn transform_color_red(green_to_red: u8, argb: u32) -> u8 {
    let green = (argb >> 8) as u8 as i8;
    let mut new_red = (argb >> 16) as i32;
    new_red -= color_transform_delta(green_to_red as i8, green);
    (new_red & 0xff) as u8
}

#[inline]
fn transform_color_blue(green_to_blue: u8, red_to_blue: u8, argb: u32) -> u8 {
    let green = (argb >> 8) as u8 as i8;
    let red = (argb >> 16) as u8 as i8;
    let mut new_blue = (argb & 0xff) as i32;
    new_blue -= color_transform_delta(green_to_blue as i8, green);
    new_blue -= color_transform_delta(red_to_blue as i8, red);
    (new_blue & 0xff) as u8
}

pub fn collect_color_red_transforms(argb: &[u32], stride: usize, tile_width: usize, tile_height: usize, green_to_red: i32, histo: &mut [u32; 256]) {
    for y in 0..tile_height {
        let row = &argb[y * stride..y * stride + tile_width];
        for &p in row {
            histo[transform_color_red(green_to_red as u8, p) as usize] += 1;
        }
    }
}

pub fn collect_color_blue_transforms(
    argb: &[u32],
    stride: usize,
    tile_width: usize,
    tile_height: usize,
    green_to_blue: i32,
    red_to_blue: i32,
    histo: &mut [u32; 256],
) {
    for y in 0..tile_height {
        let row = &argb[y * stride..y * stride + tile_width];
        for &p in row {
            histo[transform_color_blue(green_to_blue as u8, red_to_blue as u8, p) as usize] += 1;
        }
    }
}

#[inline]
pub fn vector_mismatch(a: &[u32], b: &[u32], length: usize) -> usize {
    let mut n = 0;
    while n < length && a[n] == b[n] {
        n += 1;
    }
    n
}

pub fn bundle_color_map(row: &[u8], width: usize, xbits: i32, dst: &mut [u32]) {
    if xbits > 0 {
        let bit_depth = 1 << (3 - xbits);
        let mask = (1 << xbits) - 1;
        let mut code: u32 = 0xff000000;
        for x in 0..width {
            let xsub = x & mask;
            if xsub == 0 {
                code = 0xff000000;
            }
            code |= (row[x] as u32) << (8 + bit_depth * xsub);
            dst[x >> xbits] = code;
        }
    } else {
        for x in 0..width {
            dst[x] = 0xff000000 | ((row[x] as u32) << 8);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Predictors (dsp/lossless.c)

#[inline]
fn average2(a0: u32, a1: u32) -> u32 {
    (((a0 ^ a1) & 0xfefefefe) >> 1).wrapping_add(a0 & a1)
}
#[inline]
fn average3(a0: u32, a1: u32, a2: u32) -> u32 {
    average2(average2(a0, a2), a1)
}
#[inline]
fn average4(a0: u32, a1: u32, a2: u32, a3: u32) -> u32 {
    average2(average2(a0, a1), average2(a2, a3))
}
#[inline]
fn clip255(a: u32) -> u32 {
    if a < 256 {
        a
    } else {
        !a >> 24
    }
}
#[inline]
fn add_subtract_component_full(a: i32, b: i32, c: i32) -> i32 {
    clip255((a + b - c) as u32) as i32
}
fn clamped_add_subtract_full(c0: u32, c1: u32, c2: u32) -> u32 {
    let a = add_subtract_component_full((c0 >> 24) as i32, (c1 >> 24) as i32, (c2 >> 24) as i32);
    let r = add_subtract_component_full(((c0 >> 16) & 0xff) as i32, ((c1 >> 16) & 0xff) as i32, ((c2 >> 16) & 0xff) as i32);
    let g = add_subtract_component_full(((c0 >> 8) & 0xff) as i32, ((c1 >> 8) & 0xff) as i32, ((c2 >> 8) & 0xff) as i32);
    let b = add_subtract_component_full((c0 & 0xff) as i32, (c1 & 0xff) as i32, (c2 & 0xff) as i32);
    ((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | b as u32
}
#[inline]
fn add_subtract_component_half(a: i32, b: i32) -> i32 {
    clip255((a + (a - b) / 2) as u32) as i32
}
fn clamped_add_subtract_half(c0: u32, c1: u32, c2: u32) -> u32 {
    let ave = average2(c0, c1);
    let a = add_subtract_component_half((ave >> 24) as i32, (c2 >> 24) as i32);
    let r = add_subtract_component_half(((ave >> 16) & 0xff) as i32, ((c2 >> 16) & 0xff) as i32);
    let g = add_subtract_component_half(((ave >> 8) & 0xff) as i32, ((c2 >> 8) & 0xff) as i32);
    let b = add_subtract_component_half((ave & 0xff) as i32, (c2 & 0xff) as i32);
    ((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | b as u32
}
#[inline]
fn sub3(a: i32, b: i32, c: i32) -> i32 {
    let pb = b - c;
    let pa = a - c;
    pb.abs() - pa.abs()
}
fn select(a: u32, b: u32, c: u32) -> u32 {
    let d = sub3((a >> 24) as i32, (b >> 24) as i32, (c >> 24) as i32)
        + sub3(((a >> 16) & 0xff) as i32, ((b >> 16) & 0xff) as i32, ((c >> 16) & 0xff) as i32)
        + sub3(((a >> 8) & 0xff) as i32, ((b >> 8) & 0xff) as i32, ((c >> 8) & 0xff) as i32)
        + sub3((a & 0xff) as i32, (b & 0xff) as i32, (c & 0xff) as i32);
    if d <= 0 {
        a
    } else {
        b
    }
}

/// `VP8LPredictors[mode](&left, top)` with `top` given as (top[-1], top[0], top[1]).
#[inline]
pub fn predict(mode: usize, left: u32, tl: u32, t: u32, tr: u32) -> u32 {
    match mode {
        0 => ARGB_BLACK,
        1 => left,
        2 => t,
        3 => tr,
        4 => tl,
        5 => average3(left, t, tr),
        6 => average2(left, tl),
        7 => average2(left, t),
        8 => average2(tl, t),
        9 => average2(t, tr),
        10 => average4(left, tl, t, tr),
        11 => select(t, left, tl),
        12 => clamped_add_subtract_full(left, t, tl),
        13 => clamped_add_subtract_half(left, t, tl),
        _ => ARGB_BLACK,
    }
}
