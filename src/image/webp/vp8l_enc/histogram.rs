//! Port of libwebp 1.6.0 `src/enc/histogram_enc.c`.

use super::backward_refs::{PixOrCopy, PixMode};
use super::dsp::*;

const NUM_PARTITIONS: usize = 4;
const BIN_SIZE: usize = NUM_PARTITIONS * NUM_PARTITIONS * NUM_PARTITIONS;
const MAX_HISTO_GREEDY: i64 = 100;

const LITERAL: usize = 0;
const RED: usize = 1;
const BLUE: usize = 2;
const ALPHA: usize = 3;
const DISTANCE: usize = 4;

pub fn histogram_num_codes(palette_code_bits: i32) -> usize {
    NUM_LITERAL_CODES + NUM_LENGTH_CODES + if palette_code_bits > 0 { 1 << palette_code_bits } else { 0 }
}

#[derive(Clone)]
pub struct Histogram {
    pub literal: Vec<u32>,
    pub red: [u32; 256],
    pub blue: [u32; 256],
    pub alpha: [u32; 256],
    pub distance: [u32; NUM_DISTANCE_CODES],
    pub palette_code_bits: i32,
    pub trivial_symbol: [u16; 5],
    pub bit_cost: u64,
    pub costs: [u64; 5],
    pub is_used: [u8; 5],
    pub bin_id: u16,
}

impl Histogram {
    /// `VP8LAllocateHistogram` + `VP8LHistogramInit(.., init_arrays=1)`.
    pub fn new(cache_bits: i32) -> Histogram {
        let mut h = Histogram {
            literal: vec![0; histogram_num_codes(cache_bits)],
            red: [0; 256],
            blue: [0; 256],
            alpha: [0; 256],
            distance: [0; NUM_DISTANCE_CODES],
            palette_code_bits: cache_bits,
            trivial_symbol: [NON_TRIVIAL_SYM; 5],
            bit_cost: 0,
            costs: [0; 5],
            is_used: [1; 5],
            bin_id: 0,
        };
        h.stats_clear();
        h
    }

    /// A histogram as after `memset(0)` (`VP8LHistogramSetClear`).
    pub fn zeroed(cache_bits: i32) -> Histogram {
        let mut h = Histogram::new(cache_bits);
        h.trivial_symbol = [0; 5];
        h.is_used = [0; 5];
        h
    }

    fn stats_clear(&mut self) {
        self.trivial_symbol = [NON_TRIVIAL_SYM; 5];
        self.is_used = [1; 5];
        self.bit_cost = 0;
        self.costs = [0; 5];
    }

    /// `HistogramClear`.
    pub fn clear(&mut self) {
        let n = histogram_num_codes(self.palette_code_bits);
        self.literal.clear();
        self.literal.resize(n, 0);
        self.red = [0; 256];
        self.blue = [0; 256];
        self.alpha = [0; 256];
        self.distance = [0; NUM_DISTANCE_CODES];
        self.bin_id = 0;
        self.stats_clear();
    }

    fn population(&self, index: usize) -> &[u32] {
        match index {
            LITERAL => &self.literal[..histogram_num_codes(self.palette_code_bits)],
            RED => &self.red,
            BLUE => &self.blue,
            ALPHA => &self.alpha,
            _ => &self.distance,
        }
    }

    fn population_mut(&mut self, index: usize) -> &mut [u32] {
        let n = histogram_num_codes(self.palette_code_bits);
        match index {
            LITERAL => &mut self.literal[..n],
            RED => &mut self.red,
            BLUE => &mut self.blue,
            ALPHA => &mut self.alpha,
            _ => &mut self.distance,
        }
    }

    pub fn add_single(&mut self, v: &PixOrCopy, xsize_for_plane_code: Option<i32>) {
        match v.mode {
            PixMode::Literal => {
                let a = v.argb_or_distance;
                self.alpha[(a >> 24) as usize] += 1;
                self.red[((a >> 16) & 0xff) as usize] += 1;
                self.literal[((a >> 8) & 0xff) as usize] += 1;
                self.blue[(a & 0xff) as usize] += 1;
            }
            PixMode::CacheIdx => {
                let ix = NUM_LITERAL_CODES + NUM_LENGTH_CODES + v.argb_or_distance as usize;
                self.literal[ix] += 1;
            }
            PixMode::Copy => {
                let (code, _) = prefix_encode_bits(v.len as i32);
                self.literal[NUM_LITERAL_CODES + code as usize] += 1;
                let d = match xsize_for_plane_code {
                    None => v.argb_or_distance as i32,
                    Some(xs) => super::backward_refs::distance_to_plane_code(xs, v.argb_or_distance as i32),
                };
                let (code, _) = prefix_encode_bits(d);
                self.distance[code as usize] += 1;
            }
        }
    }

    /// `VP8LHistogramStoreRefs`.
    pub fn store_refs(&mut self, refs: &[PixOrCopy], xsize_for_plane_code: Option<i32>) {
        for v in refs {
            self.add_single(v, xsize_for_plane_code);
        }
    }

    /// `VP8LHistogramCreate`.
    pub fn create(&mut self, refs: &[PixOrCopy], palette_code_bits: i32) {
        if palette_code_bits >= 0 {
            self.palette_code_bits = palette_code_bits;
        }
        self.clear();
        self.store_refs(refs, None);
    }
}

fn bits_entropy_refine(e: &BitEntropy) -> u64 {
    let mix: u64;
    if e.nonzeros < 5 {
        if e.nonzeros <= 1 {
            return 0;
        }
        if e.nonzeros == 2 {
            return div_round((99u64.wrapping_mul((e.sum as u64) << LOG_2_PRECISION_BITS)).wrapping_add(e.entropy) as i64, 100) as u64;
        }
        mix = if e.nonzeros == 3 { 950 } else { 700 };
    } else {
        mix = 627;
    }
    let mut min_limit: u64 = ((2u32.wrapping_mul(e.sum)).wrapping_sub(e.max_val) as u64) << LOG_2_PRECISION_BITS;
    min_limit = div_round((mix.wrapping_mul(min_limit)).wrapping_add((1000 - mix).wrapping_mul(e.entropy)) as i64, 1000) as u64;
    if e.entropy < min_limit {
        min_limit
    } else {
        e.entropy
    }
}

/// `VP8LBitsEntropy`.
pub fn bits_entropy(array: &[u32]) -> u64 {
    bits_entropy_refine(&bits_entropy_unrefined(array))
}

fn initial_huffman_cost() -> u64 {
    let k = (CODE_LENGTH_CODES as u64) * 3;
    (k << LOG_2_PRECISION_BITS).wrapping_sub(div_round(91i64 << LOG_2_PRECISION_BITS, 10) as u64)
}

fn final_huffman_cost(st: &Streaks) -> u64 {
    let retval = initial_huffman_cost();
    let mut extra: u32 = (st.counts[0].wrapping_mul(1600).wrapping_add(240i32.wrapping_mul(st.streaks[0][1]))) as u32;
    extra = extra.wrapping_add((st.counts[1].wrapping_mul(2640).wrapping_add(720i32.wrapping_mul(st.streaks[1][1]))) as u32);
    extra = extra.wrapping_add(1840i32.wrapping_mul(st.streaks[0][0]) as u32);
    extra = extra.wrapping_add(3360i32.wrapping_mul(st.streaks[1][0]) as u32);
    retval.wrapping_add((extra as u64) << (LOG_2_PRECISION_BITS - 10))
}

fn population_cost(population: &[u32], trivial_sym: Option<&mut u16>, is_used: Option<&mut u8>) -> u64 {
    let (be, st) = get_entropy_unrefined(population);
    if let Some(t) = trivial_sym {
        *t = if be.nonzeros == 1 { be.nonzero_code as u16 } else { NON_TRIVIAL_SYM };
    }
    if let Some(u) = is_used {
        *u = (st.streaks[1][0] != 0 || st.streaks[1][1] != 0) as u8;
    }
    bits_entropy_refine(&be).wrapping_add(final_huffman_cost(&st))
}

fn get_combined_entropy(h1: &Histogram, h2: &Histogram, index: usize) -> u64 {
    let is_h1_used = h1.is_used[index] != 0;
    let is_h2_used = h2.is_used[index] != 0;
    let is_trivial = h1.trivial_symbol[index] != NON_TRIVIAL_SYM && h1.trivial_symbol[index] == h2.trivial_symbol[index];
    if is_trivial || !is_h1_used || !is_h2_used {
        if is_h1_used {
            return h1.costs[index];
        }
        return h2.costs[index];
    }
    let x = h1.population(index);
    let y = h2.population(index);
    let (be, st) = get_combined_entropy_unrefined(x, y);
    bits_entropy_refine(&be).wrapping_add(final_huffman_cost(&st))
}

/// `VP8LHistogramEstimateBits`.
pub fn histogram_estimate_bits(h: &Histogram) -> u64 {
    let mut cost: u64 = 0;
    for i in 0..5 {
        cost = cost.wrapping_add(population_cost(h.population(i), None, None));
    }
    let extra = extra_cost(&h.literal[NUM_LITERAL_CODES..NUM_LITERAL_CODES + NUM_LENGTH_CODES])
        .wrapping_add(extra_cost(&h.distance));
    cost.wrapping_add((extra as u64) << LOG_2_PRECISION_BITS)
}

fn saturate_add(a: u64, b: &mut i64) {
    if *b < 0 || (a as i64) <= i64::MAX - *b {
        *b = b.wrapping_add(a as i64);
    } else {
        *b = i64::MAX;
    }
}

fn get_combined_histogram_entropy(a: &Histogram, b: &Histogram, cost_threshold_in: i64, cost: &mut u64, costs: &mut [u64; 5]) -> bool {
    let cost_threshold = cost_threshold_in as u64;
    if cost_threshold_in <= 0 {
        return false;
    }
    *cost = 0;
    for i in 0..5 {
        costs[i] = get_combined_entropy(a, b, i);
        *cost = cost.wrapping_add(costs[i]);
        if *cost >= cost_threshold {
            return false;
        }
    }
    true
}

/// `HistogramAdd(h1, h2, hout)` where hout is distinct from both.
fn histogram_add_into(h1: &Histogram, h2: &Histogram, hout: &mut Histogram) {
    for i in 0..5 {
        let p1 = h1.population(i);
        let p2 = h2.population(i);
        let u1 = h1.is_used[i] != 0;
        let u2 = h2.is_used[i] != 0;
        let pout = hout.population_mut(i);
        if u1 {
            if u2 {
                for k in 0..pout.len() {
                    pout[k] = p1[k].wrapping_add(p2[k]);
                }
            } else {
                pout.copy_from_slice(p1);
            }
        } else if u2 {
            pout.copy_from_slice(p2);
        } else {
            pout.iter_mut().for_each(|v| *v = 0);
        }
    }
    for i in 0..5 {
        hout.trivial_symbol[i] = if h1.trivial_symbol[i] == h2.trivial_symbol[i] { h1.trivial_symbol[i] } else { NON_TRIVIAL_SYM };
        hout.is_used[i] = (h1.is_used[i] != 0 || h2.is_used[i] != 0) as u8;
    }
}

/// `HistogramAdd(h1, hout, hout)`.
fn histogram_add_eq(h1: &Histogram, hout: &mut Histogram) {
    for i in 0..5 {
        let p1 = h1.population(i);
        let u1 = h1.is_used[i] != 0;
        let uo = hout.is_used[i] != 0;
        let pout = hout.population_mut(i);
        if u1 {
            if uo {
                for k in 0..pout.len() {
                    pout[k] = pout[k].wrapping_add(p1[k]);
                }
            } else {
                pout.copy_from_slice(p1);
            }
        }
    }
    for i in 0..5 {
        hout.trivial_symbol[i] = if h1.trivial_symbol[i] == hout.trivial_symbol[i] { h1.trivial_symbol[i] } else { NON_TRIVIAL_SYM };
        hout.is_used[i] = (h1.is_used[i] != 0 || hout.is_used[i] != 0) as u8;
    }
}

fn update_histogram_cost(bit_cost: u64, costs: &[u64; 5], h: &mut Histogram) {
    h.bit_cost = bit_cost;
    h.costs = *costs;
}

fn histogram_add_eval(a: &Histogram, b: &Histogram, out: &mut Histogram, mut cost_threshold: i64) -> bool {
    let sum_cost = a.bit_cost.wrapping_add(b.bit_cost);
    let mut bit_cost = 0u64;
    let mut costs = [0u64; 5];
    saturate_add(sum_cost, &mut cost_threshold);
    if !get_combined_histogram_entropy(a, b, cost_threshold, &mut bit_cost, &mut costs) {
        return false;
    }
    histogram_add_into(a, b, out);
    update_histogram_cost(bit_cost, &costs, out);
    true
}

fn histogram_add_thresh(a: &Histogram, b: &Histogram, mut cost_threshold: i64, cost_out: &mut i64) -> bool {
    let mut cost = 0u64;
    let mut costs = [0u64; 5];
    saturate_add(a.bit_cost, &mut cost_threshold);
    if !get_combined_histogram_entropy(a, b, cost_threshold, &mut cost, &mut costs) {
        return false;
    }
    *cost_out = (cost as i64).wrapping_sub(a.bit_cost as i64);
    true
}

struct DominantCostRange {
    literal_max: u64,
    literal_min: u64,
    red_max: u64,
    red_min: u64,
    blue_max: u64,
    blue_min: u64,
}

fn compute_histogram_cost(h: &mut Histogram) {
    for i in 0..5 {
        let mut t = 0u16;
        let mut u = 0u8;
        let c = population_cost(h.population(i), Some(&mut t), Some(&mut u));
        h.costs[i] = c;
        h.trivial_symbol[i] = t;
        h.is_used[i] = u;
    }
    h.bit_cost = h.costs[LITERAL]
        .wrapping_add(h.costs[RED])
        .wrapping_add(h.costs[BLUE])
        .wrapping_add(h.costs[ALPHA])
        .wrapping_add(h.costs[DISTANCE]);
}

fn get_bin_id_for_entropy(min: u64, max: u64, val: u64) -> usize {
    let range = max.wrapping_sub(min);
    if range > 0 {
        let delta = val.wrapping_sub(min);
        ((NUM_PARTITIONS as f64 - 1e-6) * delta as f64 / range as f64) as i32 as usize
    } else {
        0
    }
}

fn get_histo_bin_index(h: &Histogram, c: &DominantCostRange, low_effort: bool) -> usize {
    let mut bin_id = get_bin_id_for_entropy(c.literal_min, c.literal_max, h.costs[LITERAL]);
    if !low_effort {
        bin_id = bin_id * NUM_PARTITIONS + get_bin_id_for_entropy(c.red_min, c.red_max, h.costs[RED]);
        bin_id = bin_id * NUM_PARTITIONS + get_bin_id_for_entropy(c.blue_min, c.blue_max, h.costs[BLUE]);
    }
    bin_id
}

fn histogram_build(xsize: i32, histo_bits: i32, refs: &[PixOrCopy], image_histo: &mut [Histogram]) {
    let mut x = 0i32;
    let mut y = 0i32;
    let histo_xsize = sub_sample_size(xsize as u32, histo_bits as u32) as i32;
    let cb = image_histo[0].palette_code_bits;
    for h in image_histo.iter_mut() {
        *h = Histogram::zeroed(cb);
    }
    for v in refs {
        let ix = ((y >> histo_bits) * histo_xsize + (x >> histo_bits)) as usize;
        image_histo[ix].add_single(v, None);
        x += v.len as i32;
        while x >= xsize {
            x -= xsize;
            y += 1;
        }
    }
}

/// Returns the copies (image_histo) and the originals (None for empty ones).
fn histogram_copy_and_analyze(orig: &mut Vec<Option<Histogram>>) -> Vec<Histogram> {
    let mut out = Vec::new();
    for slot in orig.iter_mut() {
        let h = slot.as_mut().unwrap();
        compute_histogram_cost(h);
        if h.is_used.iter().all(|&u| u == 0) {
            *slot = None;
        } else {
            out.push(h.clone());
        }
    }
    out
}

fn histogram_analyze_entropy_bin(histos: &mut [Histogram], low_effort: bool) {
    let mut c = DominantCostRange { literal_max: 0, literal_min: u64::MAX, red_max: 0, red_min: u64::MAX, blue_max: 0, blue_min: u64::MAX };
    for h in histos.iter() {
        if c.literal_max < h.costs[LITERAL] {
            c.literal_max = h.costs[LITERAL];
        }
        if c.literal_min > h.costs[LITERAL] {
            c.literal_min = h.costs[LITERAL];
        }
        if c.red_max < h.costs[RED] {
            c.red_max = h.costs[RED];
        }
        if c.red_min > h.costs[RED] {
            c.red_min = h.costs[RED];
        }
        if c.blue_max < h.costs[BLUE] {
            c.blue_max = h.costs[BLUE];
        }
        if c.blue_min > h.costs[BLUE] {
            c.blue_min = h.costs[BLUE];
        }
    }
    for h in histos.iter_mut() {
        h.bin_id = get_histo_bin_index(h, &c, low_effort) as u16;
    }
}

/// `HistogramSetRemoveHistogram`.
fn remove_histogram(set: &mut Vec<Histogram>, i: usize) {
    let last = set.pop().unwrap();
    if i < set.len() {
        set[i] = last;
    }
}

fn histogram_combine_entropy_bin(histos: &mut Vec<Histogram>, cur_combo: &mut Histogram, num_bins: usize, combine_cost_factor: i32, low_effort: bool) {
    let mut first_of = vec![-1i32; BIN_SIZE];
    let mut failures = vec![0u16; BIN_SIZE];
    let _ = num_bins;
    let mut idx = 0usize;
    while idx < histos.len() {
        let bin_id = histos[idx].bin_id as usize;
        let first = first_of[bin_id];
        if first == -1 {
            first_of[bin_id] = idx as i32;
            idx += 1;
        } else if low_effort {
            let (a, b) = two(histos, idx, first as usize);
            histogram_add_eq(a, b);
            remove_histogram(histos, idx);
        } else {
            let first = first as usize;
            let bit_cost = histos[idx].bit_cost;
            let thresh = -div_round((bit_cost as i64).wrapping_mul(combine_cost_factor as i64), 100);
            if histogram_add_eval(&histos[first], &histos[idx], cur_combo, thresh) {
                let max_combine_failures = 32;
                let mut try_combine = cur_combo.trivial_symbol[RED] != NON_TRIVIAL_SYM
                    && cur_combo.trivial_symbol[BLUE] != NON_TRIVIAL_SYM
                    && cur_combo.trivial_symbol[ALPHA] != NON_TRIVIAL_SYM;
                if !try_combine {
                    let hi = &histos[idx];
                    let hf = &histos[first];
                    try_combine = (hi.trivial_symbol[RED] == NON_TRIVIAL_SYM
                        || hi.trivial_symbol[BLUE] == NON_TRIVIAL_SYM
                        || hi.trivial_symbol[ALPHA] == NON_TRIVIAL_SYM)
                        && (hf.trivial_symbol[RED] == NON_TRIVIAL_SYM
                            || hf.trivial_symbol[BLUE] == NON_TRIVIAL_SYM
                            || hf.trivial_symbol[ALPHA] == NON_TRIVIAL_SYM);
                }
                if try_combine || failures[bin_id] >= max_combine_failures {
                    std::mem::swap(cur_combo, &mut histos[first]);
                    remove_histogram(histos, idx);
                } else {
                    failures[bin_id] += 1;
                    idx += 1;
                }
            } else {
                idx += 1;
            }
        }
    }
    if low_effort {
        for h in histos.iter_mut() {
            compute_histogram_cost(h);
        }
    }
}

/// (shared ref to `a`, mutable ref to `b`), a != b.
fn two(v: &mut [Histogram], a: usize, b: usize) -> (&Histogram, &mut Histogram) {
    assert!(a != b);
    if a < b {
        let (l, r) = v.split_at_mut(b);
        (&l[a], &mut r[0])
    } else {
        let (l, r) = v.split_at_mut(a);
        (&r[0], &mut l[b])
    }
}

fn my_rand(seed: &mut u32) -> u32 {
    *seed = ((*seed as u64 * 48271) % 2147483647) as u32;
    *seed
}

#[derive(Clone, Copy, Default)]
struct HistogramPair {
    idx1: i32,
    idx2: i32,
    cost_diff: i64,
    cost_combo: u64,
    costs: [u64; 5],
}

struct HistoQueue {
    queue: Vec<HistogramPair>,
    max_size: usize,
}

impl HistoQueue {
    fn new(max_size: usize) -> HistoQueue {
        HistoQueue { queue: Vec::new(), max_size }
    }

    fn pop_pair(&mut self, i: usize) {
        let last = self.queue.pop().unwrap();
        if i < self.queue.len() {
            self.queue[i] = last;
        }
    }

    fn update_head(&mut self, i: usize) {
        if self.queue[i].cost_diff < self.queue[0].cost_diff {
            self.queue.swap(0, i);
        }
    }
}

fn fix_pair(bad_id: i32, good_id: i32, p: &mut HistogramPair) {
    if p.idx1 == bad_id {
        p.idx1 = good_id;
    }
    if p.idx2 == bad_id {
        p.idx2 = good_id;
    }
    if p.idx1 > p.idx2 {
        std::mem::swap(&mut p.idx1, &mut p.idx2);
    }
}

fn update_pair(h1: &Histogram, h2: &Histogram, mut cost_threshold: i64, pair: &mut HistogramPair) -> bool {
    let sum_cost = h1.bit_cost.wrapping_add(h2.bit_cost) as i64;
    saturate_add(sum_cost as u64, &mut cost_threshold);
    if !get_combined_histogram_entropy(h1, h2, cost_threshold, &mut pair.cost_combo, &mut pair.costs) {
        return false;
    }
    pair.cost_diff = (pair.cost_combo as i64).wrapping_sub(sum_cost);
    true
}

fn queue_push(q: &mut HistoQueue, histos: &[Histogram], mut idx1: i32, mut idx2: i32, threshold: i64) -> i64 {
    if q.queue.len() == q.max_size {
        return 0;
    }
    if idx1 > idx2 {
        std::mem::swap(&mut idx1, &mut idx2);
    }
    let mut pair = HistogramPair { idx1, idx2, ..Default::default() };
    if !update_pair(&histos[idx1 as usize], &histos[idx2 as usize], threshold, &mut pair) {
        return 0;
    }
    q.queue.push(pair);
    let last = q.queue.len() - 1;
    q.update_head(last);
    pair.cost_diff
}

fn histogram_combine_greedy(histos: &mut Vec<Histogram>) {
    let n = histos.len();
    let mut q = HistoQueue::new(n * n);
    for i in 0..n {
        for j in i + 1..n {
            queue_push(&mut q, histos, i as i32, j as i32, 0);
        }
    }
    while !q.queue.is_empty() {
        let idx1 = q.queue[0].idx1;
        let idx2 = q.queue[0].idx2;
        {
            let (a, b) = two(histos, idx2 as usize, idx1 as usize);
            histogram_add_eq(a, b);
        }
        let head = q.queue[0];
        update_histogram_cost(head.cost_combo, &head.costs, &mut histos[idx1 as usize]);
        remove_histogram(histos, idx2 as usize);
        let mut i = 0;
        while i < q.queue.len() {
            let p = q.queue[i];
            if p.idx1 == idx1 || p.idx2 == idx1 || p.idx1 == idx2 || p.idx2 == idx2 {
                q.pop_pair(i);
            } else {
                fix_pair(histos.len() as i32, idx2, &mut q.queue[i]);
                q.update_head(i);
                i += 1;
            }
        }
        for i in 0..histos.len() as i32 {
            if i == idx1 {
                continue;
            }
            queue_push(&mut q, histos, idx1, i, 0);
        }
    }
}

fn histogram_combine_stochastic(histos: &mut Vec<Histogram>, min_cluster_size: i32) -> bool {
    let mut seed: u32 = 1;
    let mut tries_with_no_success = 0;
    let outer_iters = histos.len() as i32;
    let num_tries_no_success = outer_iters / 2;
    let mut q = HistoQueue::new(9);
    if (histos.len() as i32) < min_cluster_size {
        return true;
    }
    let mut iter = 0;
    while iter < outer_iters && histos.len() as i32 >= min_cluster_size && {
        tries_with_no_success += 1;
        tries_with_no_success < num_tries_no_success
    } {
        let mut best_cost: i64 = if q.queue.is_empty() { 0 } else { q.queue[0].cost_diff };
        let size = histos.len() as u32;
        let rand_range = (size.wrapping_sub(1)).wrapping_mul(size);
        let num_tries = (size / 2) as i32;
        let mut j = 0;
        while histos.len() >= 2 && j < num_tries {
            let size = histos.len() as u32;
            let tmp = my_rand(&mut seed) % rand_range;
            let idx1 = tmp / (size - 1);
            let mut idx2 = tmp % (size - 1);
            if idx2 >= idx1 {
                idx2 += 1;
            }
            let curr_cost = queue_push(&mut q, histos, idx1 as i32, idx2 as i32, best_cost);
            if curr_cost < 0 {
                best_cost = curr_cost;
                if q.queue.len() == q.max_size {
                    break;
                }
            }
            j += 1;
        }
        if q.queue.is_empty() {
            iter += 1;
            continue;
        }
        let best_idx1 = q.queue[0].idx1;
        let best_idx2 = q.queue[0].idx2;
        {
            let (a, b) = two(histos, best_idx2 as usize, best_idx1 as usize);
            histogram_add_eq(a, b);
        }
        let head = q.queue[0];
        update_histogram_cost(head.cost_combo, &head.costs, &mut histos[best_idx1 as usize]);
        remove_histogram(histos, best_idx2 as usize);
        let mut j = 0;
        while j < q.queue.len() {
            let p = q.queue[j];
            let is_idx1_best = p.idx1 == best_idx1 || p.idx1 == best_idx2;
            let is_idx2_best = p.idx2 == best_idx1 || p.idx2 == best_idx2;
            if is_idx1_best && is_idx2_best {
                q.pop_pair(j);
                continue;
            }
            if is_idx1_best || is_idx2_best {
                fix_pair(best_idx2, best_idx1, &mut q.queue[j]);
                let p = q.queue[j];
                let mut np = p;
                // The C array keeps a stale pointer at index `size` to the histogram that was
                // moved into best_idx2.
                let resolve = |i: i32| if i as usize == histos.len() { best_idx2 as usize } else { i as usize };
                if !update_pair(&histos[resolve(p.idx1)], &histos[resolve(p.idx2)], 0, &mut np) {
                    q.pop_pair(j);
                    continue;
                }
                q.queue[j] = np;
            }
            fix_pair(histos.len() as i32, best_idx2, &mut q.queue[j]);
            q.update_head(j);
            j += 1;
        }
        tries_with_no_success = 0;
        iter += 1;
    }
    histos.len() as i32 <= min_cluster_size
}

fn histogram_remap(in_histo: &[Option<Histogram>], out: &mut Vec<Histogram>, symbols: &mut [u32]) {
    let in_size = in_histo.len();
    let out_size = out.len();
    if out_size > 1 {
        for i in 0..in_size {
            let h = match &in_histo[i] {
                None => {
                    symbols[i] = symbols[i - 1];
                    continue;
                }
                Some(h) => h,
            };
            let mut best_out = 0u32;
            let mut best_bits = i64::MAX;
            for k in 0..out_size {
                let mut cur_bits = 0i64;
                if histogram_add_thresh(&out[k], h, best_bits, &mut cur_bits) {
                    best_bits = cur_bits;
                    best_out = k as u32;
                }
            }
            symbols[i] = best_out;
        }
    } else {
        for s in symbols.iter_mut().take(in_size) {
            *s = 0;
        }
    }
    let cb = out[0].palette_code_bits;
    for h in out.iter_mut() {
        *h = Histogram::zeroed(cb);
    }
    for i in 0..in_size {
        if let Some(h) = &in_histo[i] {
            let idx = symbols[i] as usize;
            histogram_add_eq(h, &mut out[idx]);
        }
    }
}

fn get_combine_cost_factor(histo_size: i32, quality: i32) -> i32 {
    let mut f = 16;
    if quality < 90 {
        if histo_size > 256 {
            f /= 2;
        }
        if histo_size > 512 {
            f /= 2;
        }
        if histo_size > 1024 {
            f /= 2;
        }
        if quality <= 50 {
            f /= 2;
        }
    }
    f
}

/// `VP8LGetHistoImageSymbols`: returns the final histograms (image_histo).
pub fn get_histo_image_symbols(
    xsize: i32,
    ysize: i32,
    refs: &[PixOrCopy],
    quality: i32,
    low_effort: bool,
    histogram_bits: i32,
    cache_bits: i32,
    histogram_symbols: &mut [u32],
) -> Vec<Histogram> {
    let histo_xsize = if histogram_bits != 0 { sub_sample_size(xsize as u32, histogram_bits as u32) as i32 } else { 1 };
    let histo_ysize = if histogram_bits != 0 { sub_sample_size(ysize as u32, histogram_bits as u32) as i32 } else { 1 };
    let raw_size = (histo_xsize * histo_ysize) as usize;
    let num_bins = if low_effort { NUM_PARTITIONS } else { BIN_SIZE };
    let mut orig: Vec<Histogram> = (0..raw_size).map(|_| Histogram::zeroed(cache_bits)).collect();
    histogram_build(xsize, histogram_bits, refs, &mut orig);
    let mut orig: Vec<Option<Histogram>> = orig.into_iter().map(Some).collect();
    let mut image_histo = histogram_copy_and_analyze(&mut orig);
    let entropy_combine = image_histo.len() > num_bins * 2 && quality < 100;
    let mut tmp_histo = Histogram::new(cache_bits);
    if entropy_combine {
        let f = get_combine_cost_factor(raw_size as i32, quality);
        histogram_analyze_entropy_bin(&mut image_histo, low_effort);
        histogram_combine_entropy_bin(&mut image_histo, &mut tmp_histo, num_bins, f, low_effort);
    }
    if !low_effort || !entropy_combine {
        let q = quality as i64;
        let threshold_size = (1 + div_round(q * q * q * (MAX_HISTO_GREEDY - 1), 100 * 100 * 100)) as i32;
        let do_greedy = histogram_combine_stochastic(&mut image_histo, threshold_size);
        if do_greedy {
            histogram_combine_greedy(&mut image_histo);
        }
    }
    histogram_remap(&orig, &mut image_histo, histogram_symbols);
    image_histo
}
