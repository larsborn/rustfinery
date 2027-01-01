//! Port of libwebp 1.6.0 `src/utils/palette.c`.

use super::backward_refs::hash_pix;
use super::dsp::{sub_pixels, MAX_PALETTE_SIZE};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PaletteSorting {
    SortedDefault = 0,
    MinimizeDelta = 1,
    ModifiedZeng = 2,
    Unused = 3,
}

fn palette_component_distance(v: u32) -> u32 {
    if v <= 128 {
        v
    } else {
        256 - v
    }
}

fn palette_color_distance(col1: u32, col2: u32) -> u32 {
    let diff = sub_pixels(col1, col2);
    let mut score = palette_component_distance(diff & 0xff);
    score += palette_component_distance((diff >> 8) & 0xff);
    score += palette_component_distance((diff >> 16) & 0xff);
    score *= 9;
    score += palette_component_distance((diff >> 24) & 0xff);
    score
}

/// `SearchColorNoIdx`.
pub fn search_color_no_idx(sorted: &[u32], color: u32, num_colors: usize) -> usize {
    let mut low = 0usize;
    let mut hi = num_colors;
    if sorted[low] == color {
        return low;
    }
    loop {
        let mid = (low + hi) >> 1;
        if sorted[mid] == color {
            return mid;
        } else if sorted[mid] < color {
            low = mid;
        } else {
            hi = mid;
        }
    }
}

/// `PrepareMapToPalette`: (sorted, idx_map).
pub fn prepare_map_to_palette(palette: &[u32]) -> (Vec<u32>, Vec<u32>) {
    let n = palette.len();
    let mut sorted = palette.to_vec();
    sorted.sort_unstable();
    let mut idx_map = vec![0u32; n];
    for (i, &c) in palette.iter().enumerate() {
        idx_map[search_color_no_idx(&sorted, c, n)] = i as u32;
    }
    (sorted, idx_map)
}

/// `GetColorPalette`: the number of colors (MAX_PALETTE_SIZE + 1 if more) and the sorted palette.
pub fn get_color_palette(argb: &[u32], width: usize, height: usize) -> (usize, Vec<u32>) {
    const COLOR_HASH_SIZE: usize = MAX_PALETTE_SIZE * 4;
    let mut in_use = [false; COLOR_HASH_SIZE];
    let mut colors = [0u32; COLOR_HASH_SIZE];
    let mut num_colors = 0usize;
    let mut last_pix = !argb[0];
    for y in 0..height {
        for x in 0..width {
            let p = argb[y * width + x];
            if p == last_pix {
                continue;
            }
            last_pix = p;
            let mut key = hash_pix(last_pix, 22) as usize;
            loop {
                if !in_use[key] {
                    colors[key] = last_pix;
                    in_use[key] = true;
                    num_colors += 1;
                    if num_colors > MAX_PALETTE_SIZE {
                        return (MAX_PALETTE_SIZE + 1, Vec::new());
                    }
                    break;
                } else if colors[key] == last_pix {
                    break;
                } else {
                    key = (key + 1) & (COLOR_HASH_SIZE - 1);
                }
            }
        }
    }
    let mut palette: Vec<u32> = (0..COLOR_HASH_SIZE).filter(|&i| in_use[i]).map(|i| colors[i]).collect();
    palette.sort_unstable();
    (palette.len(), palette)
}

fn palette_has_non_monotonous_deltas(palette: &[u32]) -> bool {
    let mut predict: u32 = 0;
    let mut sign_found: u8 = 0;
    for &p in palette {
        let diff = sub_pixels(p, predict);
        let rd = ((diff >> 16) & 0xff) as u8;
        let gd = ((diff >> 8) & 0xff) as u8;
        let bd = (diff & 0xff) as u8;
        if rd != 0 {
            sign_found |= if rd < 0x80 { 1 } else { 2 };
        }
        if gd != 0 {
            sign_found |= if gd < 0x80 { 8 } else { 16 };
        }
        if bd != 0 {
            sign_found |= if bd < 0x80 { 64 } else { 128 };
        }
        predict = p;
    }
    (sign_found & (sign_found << 1)) != 0
}

fn palette_sort_minimize_deltas(palette_sorted: &[u32]) -> Vec<u32> {
    let mut palette = palette_sorted.to_vec();
    let mut num_colors = palette.len();
    if !palette_has_non_monotonous_deltas(palette_sorted) {
        return palette;
    }
    if num_colors > 17 && palette[0] == 0 {
        num_colors -= 1;
        palette.swap(num_colors, 0);
    }
    let mut predict: u32 = 0;
    for i in 0..num_colors {
        let mut best_ix = i;
        let mut best_score = !0u32;
        for k in i..num_colors {
            let cur = palette_color_distance(palette[k], predict);
            if best_score > cur {
                best_score = cur;
                best_ix = k;
            }
        }
        palette.swap(best_ix, i);
        predict = palette[i];
    }
    palette
}

fn co_occurrence_find_max(co: &[u32], n: usize) -> (usize, usize) {
    let mut best_sum = 0u32;
    let mut c1 = 0usize;
    for i in 0..n {
        let mut sum = 0u32;
        for j in 0..n {
            sum = sum.wrapping_add(co[i * n + j]);
        }
        if sum > best_sum {
            best_sum = sum;
            c1 = i;
        }
    }
    let mut c2 = 0usize;
    let mut best = 0u32;
    for i in 0..n {
        if co[c1 * n + i] > best {
            best = co[c1 * n + i];
            c2 = i;
        }
    }
    (c1, c2)
}

fn co_occurrence_build(argb: &[u32], width: usize, height: usize, palette: &[u32]) -> Vec<u32> {
    let n = palette.len();
    let mut co = vec![0u32; n * n];
    let mut lines = vec![0u32; 2 * width];
    let (mut top, mut cur) = (0usize, width);
    let mut prev_pix = !argb[0];
    let mut prev_idx = 0u32;
    let (sorted, idx_map) = prepare_map_to_palette(palette);
    for y in 0..height {
        for x in 0..width {
            let pix = argb[y * width + x];
            if pix != prev_pix {
                prev_idx = idx_map[search_color_no_idx(&sorted, pix, n)];
                prev_pix = pix;
            }
            lines[cur + x] = prev_idx;
            if x > 0 && prev_idx != lines[cur + x - 1] {
                let left = lines[cur + x - 1] as usize;
                co[prev_idx as usize * n + left] += 1;
                co[left * n + prev_idx as usize] += 1;
            }
            if y > 0 && prev_idx != lines[top + x] {
                let t = lines[top + x] as usize;
                co[prev_idx as usize * n + t] += 1;
                co[t * n + prev_idx as usize] += 1;
            }
        }
        std::mem::swap(&mut top, &mut cur);
    }
    co
}

fn palette_sort_modified_zeng(argb: &[u32], width: usize, height: usize, palette_in: &[u32]) -> Vec<u32> {
    let num_colors = palette_in.len();
    if num_colors <= 1 {
        // The C code returns without writing the output palette.
        return Vec::new();
    }
    let co = co_occurrence_build(argb, width, height, palette_in);
    let mut remapping = [0u8; MAX_PALETTE_SIZE];
    let (c1, c2) = co_occurrence_find_max(&co, num_colors);
    remapping[0] = c1 as u8;
    remapping[1] = c2 as u8;
    let mut first = 0usize;
    let mut last = 1usize;
    let mut num_sums = num_colors - 2;
    if num_sums > 0 {
        let mut sums: Vec<(u8, u32)> = Vec::with_capacity(num_colors);
        // C: best_sum points to sums[0], which the loop overwrites first.
        let mut best_idx = 0usize;
        for i in 0..num_colors {
            if i == remapping[0] as usize || i == remapping[1] as usize {
                continue;
            }
            let s = co[i * num_colors + remapping[0] as usize] + co[i * num_colors + remapping[1] as usize];
            sums.push((i as u8, s));
            let j = sums.len() - 1;
            if s > sums[best_idx].1 {
                best_idx = j;
            }
        }
        while num_sums > 0 {
            let best_index = sums[best_idx].0 as usize;
            let mut delta: i32 = 0;
            let n = (num_colors - num_sums) as i32;
            let mut j = 0usize;
            let ind = first;
            while (ind + j) % num_colors != last + 1 {
                let l_j = remapping[(ind + j) % num_colors] as usize;
                delta += (n - 1 - 2 * j as i32) * co[best_index * num_colors + l_j] as i32;
                j += 1;
            }
            if delta > 0 {
                first = if first == 0 { num_colors - 1 } else { first - 1 };
                remapping[first] = best_index as u8;
            } else {
                last += 1;
                remapping[last] = best_index as u8;
            }
            sums[best_idx] = sums[num_sums - 1];
            num_sums -= 1;
            best_idx = 0;
            for i in 0..num_sums {
                sums[i].1 += co[best_index * num_colors + sums[i].0 as usize];
                if sums[i].1 > sums[best_idx].1 {
                    best_idx = i;
                }
            }
        }
    }
    (0..num_colors).map(|i| palette_in[remapping[(first + i) % num_colors] as usize]).collect()
}

/// `PaletteSort`. `previous` is the content of `enc->palette` before the call, which the C
/// code leaves untouched for ModifiedZeng with a single color.
pub fn palette_sort(method: PaletteSorting, argb: &[u32], width: usize, height: usize, palette_sorted: &[u32], previous: &[u32]) -> Vec<u32> {
    let n = palette_sorted.len();
    match method {
        PaletteSorting::SortedDefault => {
            if palette_sorted[0] == 0 && n > 17 {
                let mut p = palette_sorted[1..].to_vec();
                p.push(0);
                p
            } else {
                palette_sorted.to_vec()
            }
        }
        PaletteSorting::MinimizeDelta => palette_sort_minimize_deltas(palette_sorted),
        PaletteSorting::ModifiedZeng => {
            let r = palette_sort_modified_zeng(argb, width, height, palette_sorted);
            if r.is_empty() {
                let mut p = previous.to_vec();
                p.resize(n, 0);
                p
            } else {
                r
            }
        }
        PaletteSorting::Unused => palette_sorted.to_vec(),
    }
}
