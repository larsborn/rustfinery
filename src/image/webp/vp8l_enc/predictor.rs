//! Port of libwebp 1.6.0 `src/enc/predictor_enc.c` and `src/enc/near_lossless_enc.c`.

use super::dsp::*;

const HISTO_SIZE: usize = 4 * 256;
const SPATIAL_PREDICTOR_BIAS: i64 = 15i64 << LOG_2_PRECISION_BITS;
const PRED_LOW_EFFORT: usize = 11;
const MASK_ALPHA: u32 = 0xff000000;
const NUM_PRED_MODES: usize = 14;

fn prediction_cost_bias(counts: &[u32], weight_0: u64, mut exp_val: u64) -> i64 {
    let significant_symbols = 256 >> 4;
    let exp_decay_factor: u64 = 6;
    let mut bits: u64 = (weight_0.wrapping_mul(counts[0] as u64)) << LOG_2_PRECISION_BITS;
    exp_val <<= LOG_2_PRECISION_BITS;
    for i in 1..significant_symbols {
        bits = bits.wrapping_add(div_round(exp_val.wrapping_mul((counts[i] as u64) + (counts[256 - i] as u64)) as i64, 100) as u64);
        exp_val = div_round(exp_decay_factor.wrapping_mul(exp_val) as i64, 10) as u64;
    }
    -div_round(bits as i64, 10)
}

fn prediction_cost_spatial_histogram(accumulated: &[u32], tile: &[u32], mode: usize, left_mode: usize, above_mode: usize) -> i64 {
    let mut retval: i64 = 0;
    for i in 0..4 {
        retval += prediction_cost_bias(&tile[i * 256..i * 256 + 256], 1, 94);
        retval = retval.wrapping_add(combined_shannon_entropy(&tile[i * 256..i * 256 + 256], &accumulated[i * 256..i * 256 + 256]) as i64);
    }
    if mode == left_mode {
        retval -= SPATIAL_PREDICTOR_BIAS;
    }
    if mode == above_mode {
        retval -= SPATIAL_PREDICTOR_BIAS;
    }
    retval
}

#[inline]
fn update_histo(h: &mut [u32], argb: u32) {
    h[(argb >> 24) as usize] += 1;
    h[256 + ((argb >> 16) & 0xff) as usize] += 1;
    h[512 + ((argb >> 8) & 0xff) as usize] += 1;
    h[768 + (argb & 0xff) as usize] += 1;
}

/// The two scratch rows (each `width + 1` pixels) and the max_diffs bytes.
struct Scratch {
    rows: [Vec<u32>; 2],
    max_diffs: Vec<u8>,
}

/// `PredictBatch` (exact mode residuals), writing `num_pixels` residuals to `out`.
fn predict_batch(mode: usize, mut x_start: usize, y: usize, mut num_pixels: usize, current: &[u32], upper: &[u32], out: &mut [u32]) {
    let mut o = 0;
    if x_start == 0 {
        if y == 0 {
            out[0] = sub_pixels(current[0], ARGB_BLACK);
        } else {
            out[0] = sub_pixels(current[0], upper[0]);
        }
        x_start += 1;
        o = 1;
        num_pixels -= 1;
    }
    for k in 0..num_pixels {
        let x = x_start + k;
        let pred = if y == 0 {
            current[x - 1]
        } else {
            match mode {
                0 => ARGB_BLACK,
                1 => current[x - 1],
                _ => predict(mode, current[x - 1], upper[x - 1], upper[x], upper[x + 1]),
            }
        };
        out[o + k] = sub_pixels(current[x], pred);
    }
}

fn max_diff_between_pixels(p1: u32, p2: u32) -> i32 {
    let da = ((p1 >> 24) as i32 - (p2 >> 24) as i32).abs();
    let dr = (((p1 >> 16) & 0xff) as i32 - ((p2 >> 16) & 0xff) as i32).abs();
    let dg = (((p1 >> 8) & 0xff) as i32 - ((p2 >> 8) & 0xff) as i32).abs();
    let db = ((p1 & 0xff) as i32 - (p2 & 0xff) as i32).abs();
    da.max(dr).max(dg.max(db))
}

fn max_diff_around_pixel(current: u32, up: u32, down: u32, left: u32, right: u32) -> i32 {
    let a = max_diff_between_pixels(current, up);
    let b = max_diff_between_pixels(current, down);
    let c = max_diff_between_pixels(current, left);
    let d = max_diff_between_pixels(current, right);
    a.max(b).max(c.max(d))
}

fn add_green_to_blue_and_red(argb: u32) -> u32 {
    let green = (argb >> 8) & 0xff;
    let mut red_blue = argb & 0x00ff00ff;
    red_blue = red_blue.wrapping_add((green << 16) | green);
    red_blue &= 0x00ff00ff;
    (argb & 0xff00ff00) | red_blue
}

/// `MaxDiffsForRow(width, stride, argb + row_off, max_diffs + md_off, ...)`.
fn max_diffs_for_row(width: usize, stride: usize, argb: &[u32], row_off: usize, max_diffs: &mut [u8], md_off: usize, used_subtract_green: bool) {
    if width <= 2 {
        return;
    }
    let mut current = argb[row_off];
    let mut right = argb[row_off + 1];
    if used_subtract_green {
        current = add_green_to_blue_and_red(current);
        right = add_green_to_blue_and_red(right);
    }
    for x in 1..width - 1 {
        let mut up = argb[row_off - stride + x];
        let mut down = argb[row_off + stride + x];
        let left = current;
        current = right;
        right = argb[row_off + x + 1];
        if used_subtract_green {
            up = add_green_to_blue_and_red(up);
            down = add_green_to_blue_and_red(down);
            right = add_green_to_blue_and_red(right);
        }
        max_diffs[md_off + x] = max_diff_around_pixel(current, up, down, left, right) as u8;
    }
}

fn near_lossless_component(value: u8, predict: u8, boundary: u8, quantization: i32) -> u8 {
    let residual = (value as i32 - predict as i32) & 0xff;
    let boundary_residual = (boundary as i32 - predict as i32) & 0xff;
    let lower = residual & !(quantization - 1);
    let upper = lower + quantization;
    let bias = (((boundary as i32 - value as i32) & 0xff) < boundary_residual) as i32;
    if residual - lower < upper - residual + bias {
        if residual > boundary_residual && lower <= boundary_residual {
            return (lower + (quantization >> 1)) as u8;
        }
        lower as u8
    } else {
        if residual <= boundary_residual && upper > boundary_residual {
            return (lower + (quantization >> 1)) as u8;
        }
        (upper & 0xff) as u8
    }
}

#[inline]
fn near_lossless_diff(a: u8, b: u8) -> u8 {
    ((a as i32 - b as i32) & 0xff) as u8
}

fn near_lossless(value: u32, predict: u32, max_quantization: i32, max_diff: i32, used_subtract_green: bool) -> u32 {
    if max_diff <= 2 {
        return sub_pixels(value, predict);
    }
    let mut quantization = max_quantization;
    while quantization >= max_diff {
        quantization >>= 1;
    }
    let a = if (value >> 24) == 0 || (value >> 24) == 0xff {
        near_lossless_diff((value >> 24) as u8, (predict >> 24) as u8)
    } else {
        near_lossless_component((value >> 24) as u8, (predict >> 24) as u8, 0xff, quantization)
    };
    let g = near_lossless_component((value >> 8) as u8, (predict >> 8) as u8, 0xff, quantization);
    let mut new_green: u8 = 0;
    let mut green_diff: u8 = 0;
    if used_subtract_green {
        new_green = (((predict >> 8) + g as u32) & 0xff) as u8;
        green_diff = near_lossless_diff(new_green, (value >> 8) as u8);
    }
    let r = near_lossless_component(near_lossless_diff((value >> 16) as u8, green_diff), (predict >> 16) as u8, 0xff - new_green, quantization);
    let b = near_lossless_component(near_lossless_diff(value as u8, green_diff), predict as u8, 0xff - new_green, quantization);
    ((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | b as u32
}

/// `GetResidual`: `upper` and `current` are the scratch rows (width + 1 each).
#[allow(clippy::too_many_arguments)]
fn get_residual(
    width: usize,
    height: usize,
    upper: &mut [u32],
    current: &mut [u32],
    max_diffs: &[u8],
    md_off: usize,
    mode: usize,
    x_start: usize,
    x_end: usize,
    y: usize,
    max_quantization: i32,
    exact: bool,
    used_subtract_green: bool,
    out: &mut [u32],
) {
    if exact {
        predict_batch(mode, x_start, y, x_end - x_start, current, upper, out);
        return;
    }
    for x in x_start..x_end {
        let predict_v = if y == 0 {
            if x == 0 {
                ARGB_BLACK
            } else {
                current[x - 1]
            }
        } else if x == 0 {
            upper[x]
        } else {
            predict(mode, current[x - 1], upper[x - 1], upper[x], upper[x + 1])
        };
        let mut residual;
        if max_quantization == 1 || mode == 0 || y == 0 || y == height - 1 || x == 0 || x == width - 1 {
            residual = sub_pixels(current[x], predict_v);
        } else {
            residual = near_lossless(current[x], predict_v, max_quantization, max_diffs[md_off + x] as i32, used_subtract_green);
            current[x] = add_pixels(predict_v, residual);
        }
        if (current[x] & MASK_ALPHA) == 0 {
            residual &= MASK_ALPHA;
            current[x] = predict_v & !MASK_ALPHA;
            if x == 0 && y != 0 {
                upper[width] = current[0];
            }
        }
        out[x - x_start] = residual;
    }
}

#[inline]
fn histo_idx(subsampling_index: usize, mode: usize) -> usize {
    (subsampling_index * NUM_PRED_MODES + mode) * HISTO_SIZE
}

#[allow(clippy::too_many_arguments)]
fn get_best_predictor_for_tile(
    all_argb: &[u32],
    subsampling_index: usize,
    tile_x: usize,
    tile_y: usize,
    tiles_per_row: usize,
    all_accumulated: &mut [u32],
    modes: &mut [u32],
    all_pred_histos: &mut [u32],
) {
    let acc = &mut all_accumulated[subsampling_index * HISTO_SIZE..(subsampling_index + 1) * HISTO_SIZE];
    let left_mode = if tile_x > 0 { ((modes[tile_y * tiles_per_row + tile_x - 1] >> 8) & 0xff) as usize } else { 0xff };
    let above_mode = if tile_y > 0 { ((modes[(tile_y - 1) * tiles_per_row + tile_x] >> 8) & 0xff) as usize } else { 0xff };
    let mut best_diff = i64::MAX;
    let mut best_mode = 0usize;
    let mut best_histo = histo_idx(0, 0);
    for mode in 0..NUM_PRED_MODES {
        let h = histo_idx(subsampling_index, mode);
        let cur_diff = prediction_cost_spatial_histogram(acc, &all_argb[h..h + HISTO_SIZE], mode, left_mode, above_mode);
        if cur_diff < best_diff {
            best_histo = h;
            best_diff = cur_diff;
            best_mode = mode;
        }
    }
    for k in 0..HISTO_SIZE {
        acc[k] = acc[k].wrapping_add(all_argb[best_histo + k]);
    }
    modes[tile_y * tiles_per_row + tile_x] = ARGB_BLACK | ((best_mode as u32) << 8);
    all_pred_histos[subsampling_index * NUM_PRED_MODES + best_mode] += 1;
}

#[allow(clippy::too_many_arguments)]
fn compute_residuals_for_tile(
    width: usize,
    height: usize,
    tile_x: usize,
    tile_y: usize,
    min_bits: usize,
    update_up_to_index: usize,
    all_argb: &mut [u32],
    scratch: &mut Scratch,
    argb: &[u32],
    max_quantization: i32,
    exact: bool,
    used_subtract_green: bool,
) {
    let start_x = tile_x << min_bits;
    let start_y = tile_y << min_bits;
    let tile_size = 1usize << min_bits;
    let max_y = tile_size.min(height - start_y);
    let max_x = tile_size.min(width - start_x);
    let have_left = (start_x > 0) as usize;
    let context_start_x = start_x - have_left;
    let context_width = max_x + have_left + (max_x < width - start_x) as usize;
    let mut residuals = [0u32; 1 << MAX_TRANSFORM_BITS];
    // upper = rows[u], current = rows[1 - u]
    for mode in 0..NUM_PRED_MODES {
        let mut u = 0usize;
        if start_y > 0 {
            let n = max_x + have_left + 1;
            let src = (start_y - 1) * width + context_start_x;
            scratch.rows[1 - u][context_start_x..context_start_x + n].copy_from_slice(&argb[src..src + n]);
        }
        for relative_y in 0..max_y {
            let y = start_y + relative_y;
            u = 1 - u;
            let n = max_x + have_left + (y + 1 < height) as usize;
            let src = y * width + context_start_x;
            scratch.rows[1 - u][context_start_x..context_start_x + n].copy_from_slice(&argb[src..src + n]);
            if max_quantization > 1 && y >= 1 && y + 1 < height {
                max_diffs_for_row(context_width, width, argb, y * width + context_start_x, &mut scratch.max_diffs, context_start_x, used_subtract_green);
            }
            let Scratch { rows, max_diffs } = scratch;
            let (r0, r1) = rows.split_at_mut(1);
            let (upper, current) = if u == 0 { (&mut r0[0], &mut r1[0]) } else { (&mut r1[0], &mut r0[0]) };
            get_residual(
                width,
                height,
                upper,
                current,
                max_diffs,
                0,
                mode,
                start_x,
                start_x + max_x,
                y,
                max_quantization,
                exact,
                used_subtract_green,
                &mut residuals,
            );
            let h = histo_idx(0, mode);
            for &r in &residuals[..max_x] {
                update_histo(&mut all_argb[h..h + HISTO_SIZE], r);
            }
            for si in 1..=update_up_to_index {
                let h = histo_idx(si, mode);
                for &r in &residuals[..max_x] {
                    update_histo(&mut all_argb[h..h + HISTO_SIZE], r);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn copy_image_with_prediction(
    width: usize,
    height: usize,
    bits: usize,
    modes: &[u32],
    scratch: &mut Scratch,
    argb: &mut [u32],
    low_effort: bool,
    max_quantization: i32,
    exact: bool,
    used_subtract_green: bool,
) {
    let tiles_per_row = sub_sample_size(width as u32, bits as u32) as usize;
    let mut u = 0usize; // upper = rows[u], current = rows[1 - u]
    // current_max_diffs at offset 0, lower_max_diffs at offset width
    let mut cur_md = 0usize;
    let mut low_md = width;
    for y in 0..height {
        u = 1 - u;
        let n = width + (y + 1 < height) as usize;
        scratch.rows[1 - u][..n].copy_from_slice(&argb[y * width..y * width + n]);
        if low_effort {
            let Scratch { rows, .. } = scratch;
            let (r0, r1) = rows.split_at_mut(1);
            let (upper, current) = if u == 0 { (&r0[0], &r1[0]) } else { (&r1[0], &r0[0]) };
            predict_batch(PRED_LOW_EFFORT, 0, y, width, current, upper, &mut argb[y * width..y * width + width]);
        } else {
            if max_quantization > 1 {
                std::mem::swap(&mut cur_md, &mut low_md);
                if y + 2 < height {
                    max_diffs_for_row(width, width, argb, (y + 1) * width, &mut scratch.max_diffs, low_md, used_subtract_green);
                }
            }
            let mut x = 0;
            while x < width {
                let mode = ((modes[(y >> bits) * tiles_per_row + (x >> bits)] >> 8) & 0xff) as usize;
                let x_end = (x + (1 << bits)).min(width);
                let Scratch { rows, max_diffs } = scratch;
                let (r0, r1) = rows.split_at_mut(1);
                let (upper, current) = if u == 0 { (&mut r0[0], &mut r1[0]) } else { (&mut r1[0], &mut r0[0]) };
                let mut out = vec![0u32; x_end - x];
                get_residual(width, height, upper, current, max_diffs, cur_md, mode, x, x_end, y, max_quantization, exact, used_subtract_green, &mut out);
                argb[y * width + x..y * width + x_end].copy_from_slice(&out);
                x = x_end;
            }
        }
    }
}

/// `VP8LOptimizeSampling`: returns the new bits; `image` is compacted in place.
pub fn optimize_sampling(image: &mut [u32], full_width: i32, full_height: i32, bits: i32, max_bits: i32) -> i32 {
    let mut width = sub_sample_size(full_width as u32, bits as u32) as usize;
    let mut height = sub_sample_size(full_height as u32, bits as u32) as usize;
    let mut best_bits = bits;
    while best_bits < max_bits {
        let new_square_size = 1usize << (best_bits + 1 - bits);
        let square_size = 1usize << (best_bits - bits);
        let mut is_good = true;
        let mut y = 0;
        while y + square_size < height {
            if image[y * width..y * width + width] != image[(y + square_size) * width..(y + square_size) * width + width] {
                is_good = false;
                break;
            }
            y += new_square_size;
        }
        if is_good {
            best_bits += 1;
        } else {
            break;
        }
    }
    if best_bits == bits {
        return bits;
    }
    while best_bits > bits {
        let mut is_good = true;
        let square_size = 1usize << (best_bits - bits);
        let mut y = 0;
        while is_good && y < height {
            let mut x = 0;
            while is_good && x < width {
                let end = (x + square_size).min(width);
                for i in x + 1..end {
                    if image[y * width + i] != image[y * width + x] {
                        is_good = false;
                        break;
                    }
                }
                x += square_size;
            }
            y += 1;
        }
        if is_good {
            break;
        }
        best_bits -= 1;
    }
    if best_bits == bits {
        return bits;
    }
    let old_width = width;
    let square_size = 1usize << (best_bits - bits);
    width = sub_sample_size(full_width as u32, best_bits as u32) as usize;
    height = sub_sample_size(full_height as u32, best_bits as u32) as usize;
    for y in 0..height {
        for x in 0..width {
            image[y * width + x] = image[square_size * (y * old_width + x)];
        }
    }
    best_bits
}

#[allow(clippy::too_many_arguments)]
fn get_best_predictors_and_sub_sampling(
    width: usize,
    height: usize,
    min_bits: usize,
    max_bits: usize,
    scratch: &mut Scratch,
    argb: &[u32],
    max_quantization: i32,
    exact: bool,
    used_subtract_green: bool,
    all_modes: &mut [Vec<u32>],
) -> (usize, usize) {
    let tiles_per_row = sub_sample_size(width as u32, min_bits as u32) as usize;
    let tiles_per_col = sub_sample_size(height as u32, min_bits as u32) as usize;
    let max_subsampling_index = max_bits - min_bits;
    let mut all_argb = vec![0u32; (max_subsampling_index + 1) * NUM_PRED_MODES * HISTO_SIZE];
    let mut all_accumulated = vec![0u32; (max_subsampling_index + 1) * HISTO_SIZE];
    let mut all_pred_histos = vec![0u32; (max_subsampling_index + 1) * NUM_PRED_MODES];
    let max_tile_size = 1usize << max_subsampling_index;
    let update_up_to_index = (4usize.min(max_bits)).max(min_bits) - min_bits;
    let (mut local_tile_x, mut local_tile_y) = (0usize, 0usize);
    let (mut max_tile_x, mut max_tile_y) = (0usize, 0usize);
    let (mut tile_x, mut tile_y) = (0usize, 0usize);

    while tile_y < tiles_per_col {
        compute_residuals_for_tile(width, height, tile_x, tile_y, min_bits, update_up_to_index, &mut all_argb, scratch, argb, max_quantization, exact, used_subtract_green);
        let mut subsampling_index = 0usize;
        loop {
            let super_tile_x = tile_x >> subsampling_index;
            let super_tile_y = tile_y >> subsampling_index;
            let super_tiles_per_row = sub_sample_size(width as u32, (min_bits + subsampling_index) as u32) as usize;
            get_best_predictor_for_tile(
                &all_argb,
                subsampling_index,
                super_tile_x,
                super_tile_y,
                super_tiles_per_row,
                &mut all_accumulated,
                &mut all_modes[subsampling_index],
                &mut all_pred_histos,
            );
            if subsampling_index == max_subsampling_index {
                break;
            }
            subsampling_index += 1;
            if subsampling_index > update_up_to_index && subsampling_index <= max_subsampling_index {
                let src = histo_idx(subsampling_index - 1, 0);
                let dst = histo_idx(subsampling_index, 0);
                let n = HISTO_SIZE * NUM_PRED_MODES;
                for k in 0..n {
                    all_argb[dst + k] = all_argb[dst + k].wrapping_add(all_argb[src + k]);
                }
            }
            let m = 1usize << subsampling_index;
            if !((tile_x == tiles_per_row - 1 || (local_tile_x + 1) % m == 0) && (tile_y == tiles_per_col - 1 || (local_tile_y + 1) % m == 0)) {
                subsampling_index -= 1;
                break;
            }
        }
        for v in all_argb[..HISTO_SIZE * NUM_PRED_MODES * (subsampling_index + 1)].iter_mut() {
            *v = 0;
        }
        if subsampling_index == max_subsampling_index {
            if tile_x == tiles_per_row - 1 {
                max_tile_x = 0;
                max_tile_y += 1;
            } else {
                max_tile_x += 1;
            }
            local_tile_x = 0;
            local_tile_y = 0;
        } else {
            let mut coord_x = local_tile_x >> subsampling_index;
            let mut coord_y = local_tile_y >> subsampling_index;
            if tile_x == tiles_per_row - 1 && coord_x % 2 == 0 {
                coord_y += 1;
            } else if coord_x % 2 == 0 {
                coord_x += 1;
            } else {
                coord_y += 1;
                coord_x -= 1;
            }
            local_tile_x = coord_x << subsampling_index;
            local_tile_y = coord_y << subsampling_index;
        }
        tile_x = max_tile_x * max_tile_size + local_tile_x;
        tile_y = max_tile_y * max_tile_size + local_tile_y;
    }

    let mut best_cost = i64::MAX;
    let mut best_bits = 0usize;
    let mut best_index = 0usize;
    for si in 0..=max_subsampling_index {
        let acc = &all_accumulated[si * HISTO_SIZE..(si + 1) * HISTO_SIZE];
        let mut cost = shannon_entropy(&all_pred_histos[si * NUM_PRED_MODES..(si + 1) * NUM_PRED_MODES]) as i64;
        for plane in 0..4 {
            cost = cost.wrapping_add(shannon_entropy(&acc[plane * 256..plane * 256 + 256]) as i64);
        }
        if cost < best_cost {
            best_cost = cost;
            best_bits = min_bits + si;
            best_index = si;
        }
    }
    let nb = optimize_sampling(&mut all_modes[best_index], width as i32, height as i32, best_bits as i32, MAX_TRANSFORM_BITS) as usize;
    (nb, best_index)
}

/// `VP8LResidualImage`: returns (best_bits, predictor image).
#[allow(clippy::too_many_arguments)]
pub fn residual_image(
    width: usize,
    height: usize,
    min_bits: i32,
    max_bits: i32,
    low_effort: bool,
    argb: &mut [u32],
    near_lossless_quality: i32,
    exact: bool,
    used_subtract_green: bool,
) -> (i32, Vec<u32>) {
    let max_quantization = 1 << near_lossless_bits(near_lossless_quality);
    let mut scratch = Scratch { rows: [vec![0u32; width + 1], vec![0u32; width + 1]], max_diffs: vec![0u8; 2 * width + 4] };
    let best_bits;
    let image: Vec<u32>;
    if low_effort {
        let tpr = sub_sample_size(width as u32, max_bits as u32) as usize;
        let tpc = sub_sample_size(height as u32, max_bits as u32) as usize;
        image = vec![ARGB_BLACK | ((PRED_LOW_EFFORT as u32) << 8); tpr * tpc];
        best_bits = max_bits;
    } else {
        let mut all_modes: Vec<Vec<u32>> = (min_bits..=max_bits)
            .map(|b| vec![0u32; (sub_sample_size(width as u32, b as u32) * sub_sample_size(height as u32, b as u32)) as usize])
            .collect();
        let (bb, idx) = get_best_predictors_and_sub_sampling(
            width,
            height,
            min_bits as usize,
            max_bits as usize,
            &mut scratch,
            argb,
            max_quantization,
            exact,
            used_subtract_green,
            &mut all_modes,
        );
        best_bits = bb as i32;
        let n = (sub_sample_size(width as u32, bb as u32) * sub_sample_size(height as u32, bb as u32)) as usize;
        image = all_modes[idx][..n].to_vec();
    }
    copy_image_with_prediction(width, height, best_bits as usize, &image, &mut scratch, argb, low_effort, max_quantization, exact, used_subtract_green);
    (best_bits, image)
}

// ---------------------------------------------------------------------------------------------
// Color transform

fn color_code_to_multipliers(color_code: u32) -> Multipliers {
    Multipliers { green_to_red: color_code as u8, green_to_blue: (color_code >> 8) as u8, red_to_blue: (color_code >> 16) as u8 }
}

fn multipliers_to_color_code(m: &Multipliers) -> u32 {
    0xff000000 | ((m.red_to_blue as u32) << 16) | ((m.green_to_blue as u32) << 8) | m.green_to_red as u32
}

fn prediction_cost_cross_color(accumulated: &[u32], counts: &[u32]) -> i64 {
    (combined_shannon_entropy(counts, accumulated) as i64).wrapping_add(prediction_cost_bias(counts, 3, 240))
}

const K3: i64 = 3i64 << LOG_2_PRECISION_BITS;

#[allow(clippy::too_many_arguments)]
fn cost_red(argb: &[u32], stride: usize, tw: usize, th: usize, prev_x: Multipliers, prev_y: Multipliers, green_to_red: i32, acc: &[u32; 256]) -> i64 {
    let mut histo = [0u32; 256];
    collect_color_red_transforms(argb, stride, tw, th, green_to_red, &mut histo);
    let mut d = prediction_cost_cross_color(acc, &histo);
    if green_to_red as u8 == prev_x.green_to_red {
        d -= K3;
    }
    if green_to_red as u8 == prev_y.green_to_red {
        d -= K3;
    }
    if green_to_red == 0 {
        d -= K3;
    }
    d
}

#[allow(clippy::too_many_arguments)]
fn get_best_green_to_red(argb: &[u32], stride: usize, tw: usize, th: usize, prev_x: Multipliers, prev_y: Multipliers, quality: i32, acc: &[u32; 256], best_tx: &mut Multipliers) {
    let max_iters = 4 + ((7 * quality) >> 8);
    let mut best = 0i32;
    let mut best_diff = cost_red(argb, stride, tw, th, prev_x, prev_y, best, acc);
    for iter in 0..max_iters {
        let delta = 32 >> iter;
        let mut offset = -delta;
        while offset <= delta {
            let cur = offset + best;
            let d = cost_red(argb, stride, tw, th, prev_x, prev_y, cur, acc);
            if d < best_diff {
                best_diff = d;
                best = cur;
            }
            offset += 2 * delta;
        }
    }
    best_tx.green_to_red = (best & 0xff) as u8;
}

#[allow(clippy::too_many_arguments)]
fn cost_blue(argb: &[u32], stride: usize, tw: usize, th: usize, prev_x: Multipliers, prev_y: Multipliers, g2b: i32, r2b: i32, acc: &[u32; 256]) -> i64 {
    let mut histo = [0u32; 256];
    collect_color_blue_transforms(argb, stride, tw, th, g2b, r2b, &mut histo);
    let mut d = prediction_cost_cross_color(acc, &histo);
    if g2b as u8 == prev_x.green_to_blue {
        d -= K3;
    }
    if g2b as u8 == prev_y.green_to_blue {
        d -= K3;
    }
    if r2b as u8 == prev_x.red_to_blue {
        d -= K3;
    }
    if r2b as u8 == prev_y.red_to_blue {
        d -= K3;
    }
    if g2b == 0 {
        d -= K3;
    }
    if r2b == 0 {
        d -= K3;
    }
    d
}

#[allow(clippy::too_many_arguments)]
fn get_best_green_red_to_blue(argb: &[u32], stride: usize, tw: usize, th: usize, prev_x: Multipliers, prev_y: Multipliers, quality: i32, acc: &[u32; 256], best_tx: &mut Multipliers) {
    const OFFSET: [[i32; 2]; 8] = [[0, -1], [0, 1], [-1, 0], [1, 0], [-1, -1], [-1, 1], [1, -1], [1, 1]];
    const DELTA_LUT: [i32; 7] = [16, 16, 8, 4, 2, 2, 2];
    let iters = if quality < 25 {
        1
    } else if quality > 50 {
        7
    } else {
        4
    };
    let mut g2b_best = 0i32;
    let mut r2b_best = 0i32;
    let mut best_diff = cost_blue(argb, stride, tw, th, prev_x, prev_y, g2b_best, r2b_best, acc);
    for iter in 0..iters {
        let delta = DELTA_LUT[iter];
        for axis in 0..8 {
            let g2b = OFFSET[axis][0] * delta + g2b_best;
            let r2b = OFFSET[axis][1] * delta + r2b_best;
            let d = cost_blue(argb, stride, tw, th, prev_x, prev_y, g2b, r2b, acc);
            if d < best_diff {
                best_diff = d;
                g2b_best = g2b;
                r2b_best = r2b;
            }
            if quality < 25 && iter == 4 {
                break;
            }
        }
        if delta == 2 && g2b_best == 0 && r2b_best == 0 {
            break;
        }
    }
    best_tx.green_to_blue = (g2b_best & 0xff) as u8;
    best_tx.red_to_blue = (r2b_best & 0xff) as u8;
}

/// `VP8LColorSpaceTransform`: returns (best_bits, image).
pub fn color_space_transform(width: usize, height: usize, bits: i32, quality: i32, argb: &mut [u32]) -> (i32, Vec<u32>) {
    let max_tile_size = 1usize << bits;
    let tile_xsize = sub_sample_size(width as u32, bits as u32) as usize;
    let tile_ysize = sub_sample_size(height as u32, bits as u32) as usize;
    let mut image = vec![0u32; tile_xsize * tile_ysize];
    let mut acc_red = [0u32; 256];
    let mut acc_blue = [0u32; 256];
    let mut prev_x = Multipliers::default();
    let mut prev_y = Multipliers::default();
    for tile_y in 0..tile_ysize {
        for tile_x in 0..tile_xsize {
            let tx_off = tile_x * max_tile_size;
            let ty_off = tile_y * max_tile_size;
            let all_x_max = (tx_off + max_tile_size).min(width);
            let all_y_max = (ty_off + max_tile_size).min(height);
            let offset = tile_y * tile_xsize + tile_x;
            if tile_y != 0 {
                prev_y = color_code_to_multipliers(image[offset - tile_xsize]);
            }
            // GetBestColorTransformForTile
            let tw = all_x_max - tx_off;
            let th = all_y_max - ty_off;
            let tile_argb = &argb[ty_off * width + tx_off..];
            let mut best_tx = Multipliers::default();
            get_best_green_to_red(tile_argb, width, tw, th, prev_x, prev_y, quality, &acc_red, &mut best_tx);
            get_best_green_red_to_blue(tile_argb, width, tw, th, prev_x, prev_y, quality, &acc_blue, &mut best_tx);
            prev_x = best_tx;
            image[offset] = multipliers_to_color_code(&prev_x);
            // CopyTileWithColorTransform
            let xscan = max_tile_size.min(width - tx_off);
            let yscan = max_tile_size.min(height - ty_off);
            for yy in 0..yscan {
                let s = (ty_off + yy) * width + tx_off;
                transform_color(&prev_x, &mut argb[s..s + xscan]);
            }
            for y in ty_off..all_y_max {
                let mut ix = y * width + tx_off;
                let ix_end = ix + all_x_max - tx_off;
                while ix < ix_end {
                    let pix = argb[ix];
                    if ix >= 2 && pix == argb[ix - 2] && pix == argb[ix - 1] {
                        ix += 1;
                        continue;
                    }
                    if ix >= width + 2 && argb[ix - 2] == argb[ix - width - 2] && argb[ix - 1] == argb[ix - width - 1] && pix == argb[ix - width] {
                        ix += 1;
                        continue;
                    }
                    acc_red[((pix >> 16) & 0xff) as usize] += 1;
                    acc_blue[(pix & 0xff) as usize] += 1;
                    ix += 1;
                }
            }
        }
    }
    let best_bits = optimize_sampling(&mut image, width as i32, height as i32, bits, MAX_TRANSFORM_BITS);
    (best_bits, image)
}

// ---------------------------------------------------------------------------------------------
// near_lossless_enc.c

fn find_closest_discretized(a: u32, bits: i32) -> u32 {
    let mask = (1u32 << bits) - 1;
    let biased = a + (mask >> 1) + ((a >> bits) & 1);
    if biased > 0xff {
        return 0xff;
    }
    biased & !mask
}

fn closest_discretized_argb(a: u32, bits: i32) -> u32 {
    (find_closest_discretized(a >> 24, bits) << 24)
        | (find_closest_discretized((a >> 16) & 0xff, bits) << 16)
        | (find_closest_discretized((a >> 8) & 0xff, bits) << 8)
        | find_closest_discretized(a & 0xff, bits)
}

fn is_near(a: u32, b: u32, limit: i32) -> bool {
    for k in 0..4 {
        let delta = ((a >> (k * 8)) & 0xff) as i32 - ((b >> (k * 8)) & 0xff) as i32;
        if delta >= limit || delta <= -limit {
            return false;
        }
    }
    true
}

fn near_lossless_pass(xsize: usize, ysize: usize, src: &[u32], limit_bits: i32) -> Vec<u32> {
    let limit = 1 << limit_bits;
    let mut dst = vec![0u32; xsize * ysize];
    for y in 0..ysize {
        let row = &src[y * xsize..(y + 1) * xsize];
        if y == 0 || y == ysize - 1 {
            dst[y * xsize..(y + 1) * xsize].copy_from_slice(row);
        } else {
            let prev = &src[(y - 1) * xsize..y * xsize];
            let next = &src[(y + 1) * xsize..(y + 2) * xsize];
            dst[y * xsize] = row[0];
            dst[y * xsize + xsize - 1] = row[xsize - 1];
            for x in 1..xsize - 1 {
                let smooth = is_near(row[x], row[x - 1], limit) && is_near(row[x], row[x + 1], limit) && is_near(row[x], prev[x], limit) && is_near(row[x], next[x], limit);
                dst[y * xsize + x] = if smooth { row[x] } else { closest_discretized_argb(row[x], limit_bits) };
            }
        }
    }
    dst
}

/// `VP8ApplyNearLossless`.
pub fn apply_near_lossless(xsize: usize, ysize: usize, argb: &[u32], quality: i32) -> Vec<u32> {
    let limit_bits = near_lossless_bits(quality);
    if (xsize < 64 && ysize < 64) || ysize < 3 {
        return argb.to_vec();
    }
    let mut out = near_lossless_pass(xsize, ysize, argb, limit_bits);
    let mut i = limit_bits - 1;
    while i != 0 {
        out = near_lossless_pass(xsize, ysize, &out, i);
        i -= 1;
    }
    out
}
