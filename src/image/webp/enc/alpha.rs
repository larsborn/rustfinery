//! Alpha plane compression of the lossy encoder (`enc/alpha_enc.c`, `utils/filters_utils.c`,
//! `dsp/filters.c`, `utils/quant_levels_utils.c`).

use super::super::vp8l_enc;

const FILTER_NONE: usize = 0;
const FILTER_HORIZONTAL: usize = 1;
const FILTER_VERTICAL: usize = 2;
const FILTER_GRADIENT: usize = 3;
const FILTER_LAST: usize = 4;
/// `WEBP_FILTER_BEST` and `WEBP_FILTER_FAST`
const FILTER_BEST: usize = 5;
const FILTER_FAST: usize = 6;

fn gradient_predictor(a: u8, b: u8, c: u8) -> u8 {
    let g = a as i32 + b as i32 - c as i32;
    if g & !0xff == 0 {
        g as u8
    } else if g < 0 {
        0
    } else {
        255
    }
}

fn predict_line(src: &[u8], pred: &[u8], dst: &mut [u8]) {
    for i in 0..dst.len() {
        dst[i] = src[i].wrapping_sub(pred[i]);
    }
}

/// `WebPFilters[filter]` with stride equal to the width.
fn apply_filter(filter: usize, data: &[u8], width: usize, height: usize, out: &mut [u8]) {
    let stride = width;
    out[0] = data[0];
    predict_line(&data[1..width], &data[0..width - 1], &mut out[1..width]);
    for row in 1..height {
        let o = row * stride;
        let p = o - stride;
        match filter {
            FILTER_HORIZONTAL => {
                out[o] = data[o].wrapping_sub(data[p]);
                let (src, pred) = (&data[o + 1..o + width], &data[o..o + width - 1]);
                predict_line(src, pred, &mut out[o + 1..o + width]);
            }
            FILTER_VERTICAL => {
                predict_line(&data[o..o + width], &data[p..p + width], &mut out[o..o + width]);
            }
            _ => {
                out[o] = data[o].wrapping_sub(data[p]);
                for w in 1..width {
                    let pred = gradient_predictor(data[o + w - 1], data[p + w], data[p + w - 1]);
                    out[o + w] = data[o + w].wrapping_sub(pred);
                }
            }
        }
    }
}

/// `WebPEstimateBestFilter`.
fn estimate_best_filter(data: &[u8], width: usize, height: usize) -> usize {
    const SMAX: usize = 16;
    let sdiff = |a: i32, b: i32| ((a - b).abs() >> 4) as usize;
    let mut bins = [[0i32; SMAX]; FILTER_LAST];
    let mut j = 2;
    while j + 1 < height {
        let p = j * width;
        let mut mean = data[p] as i32;
        let mut i = 2;
        while i + 1 < width {
            let pi = data[p + i] as i32;
            let diff0 = sdiff(pi, mean);
            let diff1 = sdiff(pi, data[p + i - 1] as i32);
            let diff2 = sdiff(pi, data[p + i - width] as i32);
            let grad = gradient_predictor(data[p + i - 1], data[p + i - width], data[p + i - width - 1]);
            let diff3 = sdiff(pi, grad as i32);
            bins[FILTER_NONE][diff0] = 1;
            bins[FILTER_HORIZONTAL][diff1] = 1;
            bins[FILTER_VERTICAL][diff2] = 1;
            bins[FILTER_GRADIENT][diff3] = 1;
            mean = (3 * mean + pi + 2) >> 2;
            i += 2;
        }
        j += 2;
    }
    let mut best_filter = FILTER_NONE;
    let mut best_score = i32::MAX;
    for filter in FILTER_NONE..FILTER_LAST {
        let mut score = 0;
        for i in 0..SMAX {
            if bins[filter][i] > 0 {
                score += i as i32;
            }
        }
        if score < best_score {
            best_score = score;
            best_filter = filter;
        }
    }
    best_filter
}

/// `QuantizeLevels`.
fn quantize_levels(data: &mut [u8], num_levels: usize) {
    const NUM_SYMBOLS: usize = 256;
    let mut freq = [0i32; NUM_SYMBOLS];
    let mut q_level = [0usize; NUM_SYMBOLS];
    let mut inv_q_level = [0f64; NUM_SYMBOLS];
    let mut min_s = 255usize;
    let mut max_s = 0usize;
    let data_size = data.len();
    let err_threshold = 1e-4 * data_size as f64;
    let mut num_levels_in = 0;
    for &d in data.iter() {
        let d = d as usize;
        num_levels_in += (freq[d] == 0) as usize;
        min_s = min_s.min(d);
        max_s = max_s.max(d);
        freq[d] += 1;
    }
    if num_levels_in <= num_levels {
        return;
    }
    for i in 0..num_levels {
        inv_q_level[i] = min_s as f64 + (max_s - min_s) as f64 * i as f64 / (num_levels - 1) as f64;
    }
    q_level[min_s] = 0;
    q_level[max_s] = num_levels - 1;
    let mut last_err = 1.0e38f64;
    for _ in 0..6 {
        let mut q_sum = [0f64; NUM_SYMBOLS];
        let mut q_count = [0f64; NUM_SYMBOLS];
        let mut slot = 0usize;
        for s in min_s..=max_s {
            while slot < num_levels - 1 && 2.0 * s as f64 > inv_q_level[slot] + inv_q_level[slot + 1] {
                slot += 1;
            }
            if freq[s] > 0 {
                q_sum[slot] += (s as i32 * freq[s]) as f64;
                q_count[slot] += freq[s] as f64;
            }
            q_level[s] = slot;
        }
        if num_levels > 2 {
            for slot in 1..num_levels - 1 {
                let count = q_count[slot];
                if count > 0.0 {
                    inv_q_level[slot] = q_sum[slot] / count;
                }
            }
        }
        let mut err = 0.0f64;
        for s in min_s..=max_s {
            let error = s as f64 - inv_q_level[q_level[s]];
            err += freq[s] as f64 * error * error;
        }
        if last_err - err < err_threshold {
            break;
        }
        last_err = err;
    }
    let mut map = [0u8; NUM_SYMBOLS];
    for s in min_s..=max_s {
        map[s] = (inv_q_level[q_level[s]] + 0.5) as u8;
    }
    for d in data.iter_mut() {
        *d = map[*d as usize];
    }
}

fn encode_alpha_internal(
    data: &[u8],
    width: usize,
    height: usize,
    mut method: i32,
    filter: usize,
    reduce_levels: bool,
    effort_level: i32,
    tmp_alpha: &mut [u8],
) -> Result<Vec<u8>, String> {
    let data_size = width * height;
    let alpha_src: &[u8] = if filter != FILTER_NONE {
        apply_filter(filter, data, width, height, tmp_alpha);
        tmp_alpha
    } else {
        data
    };
    let mut output: Option<Vec<u8>> = None;
    if method != 0 {
        // EncodeLossless: alpha in the green channel
        let argb: Vec<u32> = alpha_src.iter().map(|&a| (a as u32) << 8).collect();
        let config = vp8l_enc::Config {
            quality: if !reduce_levels && effort_level == 6 { 100.0 } else { 8.0 * effort_level as f32 },
            method: effort_level,
            exact: true,
            ..vp8l_enc::Config::default()
        };
        let bytes = vp8l_enc::encode_stream(&config, &argb, width, height).map_err(|e| e.to_string())?;
        if bytes.len() > data_size {
            method = 0;
        } else {
            output = Some(bytes);
        }
    }
    let mut header = (method as u8) | ((filter as u8) << 2);
    if reduce_levels {
        header |= 1 << 4;
    }
    let mut out = Vec::with_capacity(1 + data_size);
    out.push(header);
    match output {
        Some(b) if method != 0 => out.extend_from_slice(&b),
        _ => out.extend_from_slice(alpha_src),
    }
    Ok(out)
}

/// `EncodeAlpha` with the configuration of `CompressAlphaJob`: returns the ALPH chunk payload.
pub(super) fn encode_alpha(a: &[u8], width: usize, height: usize, quality: i32, method: i32, filtering: i32, effort_level: i32) -> Result<Vec<u8>, String> {
    let mut filter = match filtering {
        0 => FILTER_NONE,
        1 => FILTER_FAST,
        _ => FILTER_BEST,
    };
    if !(0..=100).contains(&quality) || !(0..=1).contains(&method) {
        return Err("invalid configuration".into());
    }
    if method == 0 {
        filter = FILTER_NONE;
    }
    let reduce_levels = quality < 100;
    let mut quant_alpha = a[..width * height].to_vec();
    if reduce_levels {
        let alpha_levels = if quality <= 70 { 2 + quality / 5 } else { 16 + (quality - 70) * 8 };
        quantize_levels(&mut quant_alpha, alpha_levels as usize);
    }
    // GetFilterMap
    let try_none = 1u32 << FILTER_NONE;
    let try_map: u32 = if filter == FILTER_FAST {
        let try_filter_none = effort_level > 3;
        let mut colors = [false; 256];
        for &v in &quant_alpha {
            colors[v as usize] = true;
        }
        let num_colors = colors.iter().filter(|&&c| c).count();
        let f = if num_colors <= 16 { FILTER_NONE } else { estimate_best_filter(&quant_alpha, width, height) };
        let mut m = 1u32 << f;
        if try_filter_none || num_colors > 192 {
            m |= try_none;
        }
        m
    } else if filter == FILTER_NONE {
        try_none
    } else {
        (1 << FILTER_LAST) - 1
    };
    let mut best: Option<Vec<u8>> = None;
    if try_map != try_none {
        let mut filtered = vec![0u8; width * height];
        let mut map = try_map;
        let mut f = FILTER_NONE;
        while map != 0 {
            if map & 1 != 0 {
                let trial = encode_alpha_internal(&quant_alpha, width, height, method, f, reduce_levels, effort_level, &mut filtered)?;
                if best.as_ref().map_or(true, |b| trial.len() < b.len()) {
                    best = Some(trial);
                }
            }
            f += 1;
            map >>= 1;
        }
    } else {
        best = Some(encode_alpha_internal(&quant_alpha, width, height, method, FILTER_NONE, reduce_levels, effort_level, &mut [])?);
    }
    Ok(best.unwrap())
}
